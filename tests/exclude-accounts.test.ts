// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Keeping named local accounts out of a machine-wide Windows node: Install-MachineNode.ps1
// -ExcludeAccounts at install time, Set-ExcludedAccounts.ps1 afterwards. Both carry one section of
// PowerShell, kept identical, that resolves the names, refuses the accounts that must never be
// excluded, stores the list, adds or lifts the Deny entries with icacls, and adds or lifts the WFP
// filters that keep the accounts off the EasyTier RPC portal.
//
// No test here can change a Windows access list, so (a) reads the scripts and checks the wiring:
// the shared section is the same in both, the installer refuses before it writes and applies the
// list after the mesh stage too, and Inno Setup passes the switch through the settings file.
// (b) runs the real section under pwsh, when pwsh is installed, with the Windows lookups and icacls
// replaced by stubs, and checks the names it accepts and refuses, the icacls command lines it
// would run, and that a second run runs none. (c) starts both scripts under pwsh and checks that
// bad arguments are refused before anything is looked up or written.
//
// Every SID here is synthetic: S-1-5-21-1-2-3-<rid> for this machine's local users.

import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { REPO_ROOT } from './support/install-harness';

const WIN_DIR = join(REPO_ROOT, 'install', 'windows');
const MACHINE_PS1 = join(WIN_DIR, 'Install-MachineNode.ps1');
const EXCLUDE_PS1 = join(WIN_DIR, 'Set-ExcludedAccounts.ps1');
const MACHINE_TEXT = readFileSync(MACHINE_PS1, 'utf8');
const EXCLUDE_TEXT = readFileSync(EXCLUDE_PS1, 'utf8');
const ISS_TEXT = readFileSync(join(WIN_DIR, 'sukarfleet.iss'), 'utf8');

const SECTION_START = '# Accounts kept out of the node';
const SECTION_END = '# End of the section kept identical in Install-MachineNode.ps1 and Set-ExcludedAccounts.ps1.';

function section(text: string): string {
  const start = text.indexOf(SECTION_START);
  const end = text.indexOf(SECTION_END);
  expect(start).toBeGreaterThan(0);
  expect(end).toBeGreaterThan(start);
  return text.slice(start, end);
}

function at(text: string, needle: string): number {
  const i = text.indexOf(needle);
  expect({ needle, found: i >= 0 }).toEqual({ needle, found: true });
  return i;
}

// ---------------------------------------------------------------------------
// (a) The wiring, read from the scripts
// ---------------------------------------------------------------------------

describe('(a) the installer, the standalone script and the docs agree', () => {
  test('the exclusion section is the same code in both scripts', () => {
    expect(section(MACHINE_TEXT)).toBe(section(EXCLUDE_TEXT));
  });

  test('the installer takes -ExcludeAccounts as a parameter and from the settings file', () => {
    expect(MACHINE_TEXT).toContain('[string[]] $ExcludeAccounts = @(),');
    expect(MACHINE_TEXT).toMatch(/^\s*ExcludeAccounts\s*=\s*'string\[\]'$/m);
    // Split after the settings file is imported, and with the function already defined.
    const split = at(MACHINE_TEXT, '$ExcludeList = @(Split-AccountList $ExcludeAccounts)');
    expect(at(MACHINE_TEXT, 'Import-InstallerSettings -Path $SettingsFile')).toBeLessThan(split);
    expect(at(MACHINE_TEXT, 'function Split-AccountList')).toBeLessThan(split);
  });

  test('names are checked and refused inside the refusals the preflight takes', () => {
    const assertFn = MACHINE_TEXT.slice(at(MACHINE_TEXT, 'function Assert-InstallInput'), at(MACHINE_TEXT, 'function Test-InstallRefusals'));
    expect(assertFn).toContain('foreach ($name in $ExcludeList) {');
    expect(assertFn).toContain('if (-not (Test-AccountNameText $name)) {');
    const refusals = MACHINE_TEXT.slice(at(MACHINE_TEXT, 'function Test-InstallRefusals'), at(MACHINE_TEXT, "if (-not $Preflight) { Write-Step"));
    // Against the service account this run settled on and the account running the install.
    expect(refusals).toContain('Resolve-ExcludedAccounts -Names $ExcludeList -ServiceSid $sid -InstallerSid (Get-CurrentUserSid)');
    expect(refusals.indexOf('Resolve-ExcludedAccounts')).toBeGreaterThan(refusals.indexOf('$sid = Get-ServiceAccountSid'));
    expect(refusals).toContain("Write-Die ('-ExcludeAccounts was refused: '");
  });

  test('the list is applied only on a real run, after the shared root and again after the mesh stage', () => {
    const preflightExit = at(MACHINE_TEXT, "Write-Host 'preflight ok'");
    const calls = [...MACHINE_TEXT.matchAll(/^Invoke-AccountExclusion -When '([^']+)'$/gm)];
    expect(calls.map((c) => c[1])).toEqual(['after the shared root', 'after the mesh stage']);
    const [first, second] = calls.map((c) => c.index!);
    expect(first!).toBeGreaterThan(preflightExit);
    expect(first!).toBeGreaterThan(at(MACHINE_TEXT, '\nSet-SharedRootAcl -Sid $ServiceSid'));
    expect(first!).toBeGreaterThan(at(MACHINE_TEXT, '\nSet-NodeDirAcl -Sid $ServiceSid'));
    // The mesh stage rewrites the EasyTier folder with inheritance off, so the second pass has to
    // come after it and before the service starts.
    expect(second!).toBeGreaterThan(at(MACHINE_TEXT, '& $InstallSukarfleet @meshArgs'));
    expect(second!).toBeLessThan(at(MACHINE_TEXT, '# Step 12:'));
    // The stored list and the new names are merged, written back, and applied.
    const fn = MACHINE_TEXT.slice(at(MACHINE_TEXT, 'function Invoke-AccountExclusion'), first!);
    expect(fn).toContain('Read-ExclusionList -Path $ExclusionList');
    expect(fn).toContain('Merge-ExcludedAccounts -Stored @($stored.Accounts) -Added $NewExclusions');
    expect(fn).toContain('Write-ExclusionList -Path $ExclusionList -Accounts $accounts');
    expect(fn).toContain('Set-AccountExclusions -Accounts $accounts -DataRoot $DataRoot -SharedRoot $SharedRoot');
    expect(MACHINE_TEXT).toContain("$ExclusionList = Join-Path $NodeDir 'excluded-accounts.json'");
    expect(EXCLUDE_TEXT).toContain("$ExclusionList = Join-Path $NodeDir 'excluded-accounts.json'");
  });

  test('every stored account is checked again against the service and the account running the install', () => {
    const fn = MACHINE_TEXT.slice(at(MACHINE_TEXT, 'function Invoke-AccountExclusion'), at(MACHINE_TEXT, "\nInvoke-AccountExclusion -When 'after the shared root'"));
    expect(fn).toContain('Split-ExclusionsToApply -Accounts $accounts -ServiceSid $ServiceSid -InstallerSid (Get-CurrentUserSid)');
    // Refused stops the run before the list is written; skipped only warns; only Apply is applied.
    expect(fn.indexOf('$sorted.Refused')).toBeLessThan(fn.indexOf('Write-ExclusionList'));
    expect(fn).toContain('$accounts = @($sorted.Apply)');
  });

  test('the standalone script asks Windows who the service logs on as, for -Add and -Reapply', () => {
    // sc.exe showsid only knows the virtual account; the logon account comes from Win32_Service.
    expect(EXCLUDE_TEXT.match(/sc\.exe/g)?.length).toBe(1);
    expect(EXCLUDE_TEXT).toContain(`Get-CimInstance -ClassName Win32_Service -Filter "Name='sukarfleet-node'" -ErrorAction Stop`);
    const add = EXCLUDE_TEXT.slice(at(EXCLUDE_TEXT, 'if ($AddList.Count -gt 0) {\n  if ($Service.Problem)'), at(EXCLUDE_TEXT, 'if ($RemoveList.Count -gt 0) {\n'));
    expect(add).toContain('Resolve-ExcludedAccounts -Names $AddList -ServiceSid $Service.Sids -InstallerSid (Get-CurrentUserSid)');
    expect(add).toContain('Get-AccountsToApply -Accounts $merged');
    expect(add.indexOf('Get-AccountsToApply')).toBeLessThan(add.indexOf('Write-StoredList'));
    const reapply = EXCLUDE_TEXT.slice(at(EXCLUDE_TEXT, 'if ($Reapply) {\n  if ($storedAccounts'), at(EXCLUDE_TEXT, '# No mode: show the stored list'));
    expect(reapply).toContain('Get-AccountsToApply -Accounts $storedAccounts');
    const helper = EXCLUDE_TEXT.slice(at(EXCLUDE_TEXT, 'function Get-AccountsToApply'), at(EXCLUDE_TEXT, 'function Write-StoredList'));
    expect(helper).toContain('if ($Service.Problem) { Write-Die');
    expect(helper).toContain('Split-ExclusionsToApply -Accounts $Accounts -ServiceSid $Service.Sids -InstallerSid (Get-CurrentUserSid)');
  });

  test('Inno Setup passes /EXCLUDEACCOUNTS into the machine-wide settings file and nowhere else', () => {
    expect(ISS_TEXT).toContain("Result := Trim(ParamValue('EXCLUDEACCOUNTS', ''));");
    const machine = ISS_TEXT.slice(at(ISS_TEXT, 'function MachineSettings('), at(ISS_TEXT, 'procedure RunScopeInstaller('));
    expect(machine).toContain("if GetExcludeAccounts() <> '' then AddJsonString(M, 'ExcludeAccounts', GetExcludeAccounts());");
    // Read in one place: the line above, which calls it twice.
    expect(ISS_TEXT.match(/(?<!function )GetExcludeAccounts\(\)/g)?.length).toBe(2);
  });

  test('the installer blocks the RPC portal wherever it applies the list, on the registered port', () => {
    const first = at(MACHINE_TEXT, "\nInvoke-AccountExclusion -When 'after the shared root'");
    const fn = MACHINE_TEXT.slice(at(MACHINE_TEXT, 'function Invoke-AccountExclusion'), first);
    expect(fn).toContain('$rpc = Resolve-RpcPortalPort -ServiceName $MeshServiceName -ConfiguredAddr $RpcAddr');
    expect(fn).toContain('Set-RpcPortalBlocks -Accounts $accounts -Port $rpc.Port');
    // Only the accounts this run may apply, and after the file entries.
    expect(fn.indexOf('Set-RpcPortalBlocks')).toBeGreaterThan(fn.indexOf('$accounts = @($sorted.Apply)'));
    expect(fn.indexOf('Set-RpcPortalBlocks')).toBeGreaterThan(fn.indexOf('Set-AccountExclusions'));
    expect(fn).toContain('if ($rpc.Problem) { Write-Die');
    // A port that is not fixed is refused with the other refusals, before anything is written,
    // for this run's accounts and for the stored ones, resolved the way the install resolves it.
    const refusals = MACHINE_TEXT.slice(at(MACHINE_TEXT, 'function Test-InstallRefusals'), at(MACHINE_TEXT, "if (-not $Preflight) { Write-Step"));
    expect(refusals).toContain('$storedExcluded = @((Read-ExclusionList -Path $ExclusionList).Accounts).Count');
    expect(refusals).toContain('if ($ExcludeList.Count -gt 0 -or $storedExcluded -gt 0) {');
    expect(refusals).toContain('$rpcCheck = Resolve-RpcPortalPort -ServiceName $MeshServiceName -ConfiguredAddr $RpcAddr');
    expect(refusals).toContain('if ($rpcCheck.Problem) {');
  });

  test('the standalone script adds, lifts, reapplies and checks the RPC portal block', () => {
    const add = EXCLUDE_TEXT.slice(at(EXCLUDE_TEXT, 'if ($AddList.Count -gt 0) {\n  if ($Service.Problem)'), at(EXCLUDE_TEXT, 'if ($RemoveList.Count -gt 0) {\n'));
    // The port is resolved before the list is written, so a bad port changes nothing.
    expect(add.indexOf('$rpc = Get-RpcPortalPort')).toBeGreaterThan(0);
    expect(add.indexOf('$rpc = Get-RpcPortalPort')).toBeLessThan(add.indexOf('Write-StoredList'));
    expect(add).toContain('Set-RpcPortalBlocks -Accounts $accounts -Port $rpc.Port');
    const remove = EXCLUDE_TEXT.slice(at(EXCLUDE_TEXT, 'if ($RemoveList.Count -gt 0) {\n'), at(EXCLUDE_TEXT, 'if ($Reapply) {\n  if ($storedAccounts'));
    // The accounts that stay keep the filters, rewritten without the lifted ones; with none left,
    // everything goes. The port is resolved before anything changes, and only when it is needed.
    expect(remove).toContain('$sorted = Split-ExclusionsToApply -Accounts $remaining -ServiceSid $Service.Sids -InstallerSid (Get-CurrentUserSid)');
    expect(remove).toContain('if ($keep.Count -gt 0) { $rpc = Get-RpcPortalPort }');
    expect(remove.indexOf('$rpc = Get-RpcPortalPort')).toBeLessThan(remove.indexOf('Remove-AccountExclusions'));
    expect(remove).toContain('if ($keep.Count -gt 0) { $filters = Set-RpcPortalBlocks -Accounts $keep -Port $rpc.Port -Lifted $lift }');
    expect(remove).toContain('else { $filters = Remove-RpcPortalBlocks -Accounts $lift }');
    expect(remove.indexOf('Remove-RpcPortalBlocks')).toBeLessThan(remove.indexOf('Write-StoredList'));
    const reapply = EXCLUDE_TEXT.slice(at(EXCLUDE_TEXT, 'if ($Reapply) {\n  if ($storedAccounts'), at(EXCLUDE_TEXT, '# No mode: show the stored list'));
    expect(reapply).toContain('Set-RpcPortalBlocks -Accounts $accounts -Port $rpc.Port');
    const check = EXCLUDE_TEXT.slice(at(EXCLUDE_TEXT, '# No mode: show the stored list'));
    expect(check).toContain('$blocked = Test-RpcPortalBlocks -Accounts $storedAccounts -Port $rpc.Port');
    // The service name and address come from the node's config, as the installer wrote them.
    const getPort = EXCLUDE_TEXT.slice(at(EXCLUDE_TEXT, 'function Get-RpcPortalPort'), at(EXCLUDE_TEXT, 'function Get-AccountsToApply'));
    expect(getPort).toContain("$et.PSObject.Properties['serviceName']");
    expect(getPort).toContain("$et.PSObject.Properties['rpcAddr']");
    expect(getPort).toContain('Resolve-RpcPortalPort -ServiceName $serviceName -ConfiguredAddr $rpcAddr');
  });

  test('the WFP objects have fixed keys of their own, and the interop is C# 5 for Windows PowerShell 5.1', () => {
    const sec = section(EXCLUDE_TEXT);
    // Fixed, so a second run finds what the first wrote, and so filters written by an earlier copy
    // of this section are the managed ones. Another tool's WFP filters use other keys.
    expect(sec).toContain("$script:RpcBlockProvider = '14d06c5d-8e1b-41b7-8ea1-e9a48d819d76'");
    expect(sec).toContain("$script:RpcBlockSubLayer = 'ae0b7c7d-2c0a-4f2b-a38a-888067615881'");
    expect(sec).toContain("$script:RpcBlockKeyPrefix = '74649eda-0efc-44b5-87be-'");
    expect(sec).toContain("$script:RpcBlockName = 'sukarfleet excluded accounts'");
    expect(sec).toContain("Family = 'IPv4'; Permit = 'a00400000000'; Block = 'b00400000000'; Legacy = '0004'");
    expect(sec).toContain("Family = 'IPv6'; Permit = 'a00600000000'; Block = 'b00600000000'; Legacy = '0006'");
    expect(sec).toContain("$script:RpcPermitGroups = @('S-1-1-0', 'S-1-15-2-1', 'S-1-15-2-2')");
    // FWPM_LAYER_ALE_AUTH_CONNECT_V4 and _V6, and the three conditions, as fwpmu.h defines them.
    expect(sec).toContain("Layer = 'c38d57d1-05a7-4c33-904f-7fbceee60e82'");
    expect(sec).toContain("Layer = '4a72393b-319f-44bc-84c3-ba54dcb3b6b4'");
    expect(sec).toContain('new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b")');
    expect(sec).toContain('new Guid("632ce23b-5167-435c-86d7-e903684aa80c")');
    expect(sec).toContain('new Guid("af043a0a-b34d-4f86-979c-c90371af6e66")');
    // Add-Type under 5.1 compiles with the .NET Framework's C# 5 compiler.
    const cs = sec.slice(sec.indexOf("$script:WfpSource = @'"), sec.indexOf("'@", sec.indexOf("$script:WfpSource = @'")));
    expect(cs.length).toBeGreaterThan(1000);
    for (const newer of ['$"', '?.', '=>', 'nameof(', 'out var ', 'is var ', '??']) {
      expect({ newer, found: cs.includes(newer) }).toEqual({ newer, found: false });
    }
    // The block is final and the permit is not; one transaction holds every delete and add.
    expect(cs).toContain('f.flags = s.Permit ? FLAG_PERSISTENT : (FLAG_PERSISTENT | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT);');
    expect(cs).toContain('f.action.type = s.Permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;');
    expect(cs.match(/FwpmTransactionBegin0\(engine/g)?.length).toBe(1);
    expect(cs.match(/FwpmTransactionCommit0\(engine/g)?.length).toBe(1);
  });

  test('the docs give the command and explain the protected-folder trap', () => {
    const security = readFileSync(join(REPO_ROOT, 'SECURITY.md'), 'utf8');
    expect(security).toContain('### Accounts that must not operate the node');
    expect(security).toContain('Set-ExcludedAccounts.ps1" -Add ci-runner');
    expect(security).toContain('-ExcludeAccounts ci-runner');
    expect(security).toContain('Bypass Traverse Checking');
    // The default and its reasoning stay.
    expect(security).toContain('on a personal machine every account');
    // The RPC portal: the exposure by default, and what the exclusion now covers.
    expect(security).toContain('### The EasyTier RPC portal');
    expect(security).toContain('node config');
    expect(security).toContain('Windows Filtering Platform');
    expect(security).toContain('sukarfleet excluded accounts');
    expect(security).toContain('deny-only');
    expect(security).toContain('**Why a permit that denies, and not a block that names the account.**');
    const readme = readFileSync(join(WIN_DIR, 'README.md'), 'utf8');
    expect(readme).toContain('/EXCLUDEACCOUNTS=<name>[,<name>]');
    expect(readme).toContain('Set-ExcludedAccounts.ps1" -Add ci-runner');
  });
});

// ---------------------------------------------------------------------------
// (b) The section, run under pwsh with Windows replaced by stubs
// ---------------------------------------------------------------------------

const PWSH = Bun.which('pwsh');
const describePwsh = PWSH ? describe : describe.skip;

async function pwsh(dir: string, args: string[], env: Record<string, string> = {}) {
  const proc = Bun.spawn([PWSH!, '-NoProfile', '-NonInteractive', ...args], {
    env: { PATH: process.env.PATH ?? '', HOME: dir, ...env },
    stdout: 'pipe',
    stderr: 'pipe',
  });
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited,
  ]);
  return { stdout, stderr, code };
}

// The lookups the section makes of Windows, answered for a machine with four local users. The
// installer runs as 'owner'. 'node-svc' is a local user the node service can be told to log on as.
const STUBS = String.raw`
function Write-Note { param([string] $m) }
function Write-Warn { param([string] $m) }
function Get-LocalUserSids {
  return @{ 'ci-runner' = 'S-1-5-21-1-2-3-1001'; 'owner' = 'S-1-5-21-1-2-3-1000'; 'kid' = 'S-1-5-21-1-2-3-1002'; 'node-svc' = 'S-1-5-21-1-2-3-1003' }
}
function ConvertTo-AccountSid {
  param([string] $Name)
  $known = @{
    'SYSTEM' = 'S-1-5-18'; 'NT AUTHORITY\SYSTEM' = 'S-1-5-18'
    'Administrators' = 'S-1-5-32-544'; 'BUILTIN\Administrators' = 'S-1-5-32-544'
    'NT SERVICE\sukarfleet-node' = 'S-1-5-80-11-22-33-44-55'
    'LocalService' = 'S-1-5-19'; 'NetworkService' = 'S-1-5-20'
    'Users' = 'S-1-5-32-545'; 'Everyone' = 'S-1-1-0'
    'OTHERDOMAIN\someone' = 'S-1-5-21-9-9-9-1105'
    'node-svc' = 'S-1-5-21-1-2-3-1003'; 'PC-01\node-svc' = 'S-1-5-21-1-2-3-1003'
  }
  if ($known.ContainsKey($Name)) { return $known[$Name] }
  return ''
}
function Get-CurrentUserSid { return 'S-1-5-21-1-2-3-1000' }
$SvcSid = 'S-1-5-80-11-22-33-44-55'
`;

describePwsh('(b) the exclusion section, run for real against stubs', () => {
  let dir: string;
  beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'sukarfleet-exclude-')); });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  /**
   * Loads the section out of the installer, then (with standalone) the service lookups out of
   * Set-ExcludedAccounts.ps1, then the stubs, then runs body; body prints JSON.
   */
  async function run(body: string, opts: { standalone?: boolean } = {}): Promise<any> {
    const file = join(dir, `case-${crypto.randomUUID()}.ps1`);
    writeFileSync(file, [
      'param([string] $Script)',
      "$ErrorActionPreference = 'Stop'",
      'Set-StrictMode -Version 2.0',
      '$text = [IO.File]::ReadAllText($Script)',
      `$start = $text.IndexOf('${SECTION_START}')`,
      `$end = $text.IndexOf('${SECTION_END}')`,
      '. ([scriptblock]::Create($text.Substring($start, $end - $start)))',
      ...(opts.standalone ? [
        `$ast = [System.Management.Automation.Language.Parser]::ParseFile('${EXCLUDE_PS1.replace(/'/g, "''")}', [ref]$null, [ref]$null)`,
        "$want = @('Get-NodeServiceStartName', 'Resolve-ServiceLogonSid', 'Get-NodeServiceSids')",
        '$fns = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $want -contains $n.Name }, $false)',
        'if (@($fns).Count -ne 3) { throw "expected 3 service functions" }',
        'foreach ($f in $fns) { . ([scriptblock]::Create($f.Extent.Text)) }',
      ] : []),
      STUBS,
      body,
    ].join('\n'));
    const r = await pwsh(dir, ['-File', file, '-Script', MACHINE_PS1]);
    expect(r.stderr).toBe('');
    expect(r.code).toBe(0);
    return JSON.parse(r.stdout);
  }

  const out = (expr: string) => `[Console]::Out.Write((ConvertTo-Json -InputObject (${expr}) -Depth 6 -Compress))`;

  test('a comma-separated list, a real list, and a mix of both all split the same way', async () => {
    const r = await run(out(`@{
      a = @(Split-AccountList 'ci-runner, kid,,  ')
      b = @(Split-AccountList @('ci-runner', 'kid'))
      c = @(Split-AccountList @('ci-runner,kid', ''))
      d = @(Split-AccountList @())
    }`));
    expect(r).toEqual({ a: ['ci-runner', 'kid'], b: ['ci-runner', 'kid'], c: ['ci-runner', 'kid'], d: [] });
  }, 30_000);

  test('only text that can be a Windows account name passes the name check', async () => {
    const good = ['ci-runner', '.\\ci-runner', 'PC-01\\ci-runner', 'NT SERVICE\\sukarfleet-node', 'Build Agent'];
    const bad = ['', 'a/b', 'a:b', 'x" & calc & "', "x' ; calc ; '", 'a,b', 'a@b', '...', 'a\\b\\c', 'x'.repeat(21), 'a\nb', 'a|b', '$(calc)[x]'];
    const r = await run(out(`@{
      good = @(${good.map((n) => `'${n.replace(/'/g, "''")}'`).join(',')} | ForEach-Object { Test-AccountNameText $_ })
      bad = @(${bad.map((n) => `"${n.replace(/`/g, '``').replace(/"/g, '`"').replace(/\$/g, '`$').replace(/\n/g, '`n')}"`).join(',')} | ForEach-Object { Test-AccountNameText $_ })
    }`));
    expect(r.good).toEqual(good.map(() => true));
    expect(r.bad).toEqual(bad.map(() => false));
  }, 30_000);

  test('SYSTEM, the service account, LocalService, Administrators, built-in groups and the installer are refused', async () => {
    const sids = {
      system: 'S-1-5-18', service: 'S-1-5-80-11-22-33-44-55', otherService: 'S-1-5-80-9-9-9-9-9',
      localService: 'S-1-5-19', networkService: 'S-1-5-20', admins: 'S-1-5-32-544', users: 'S-1-5-32-545',
      everyone: 'S-1-1-0', installer: 'S-1-5-21-1-2-3-1000', ci: 'S-1-5-21-1-2-3-1001',
    };
    const r = await run(out(`@{ ${Object.entries(sids).map(([k, v]) => `${k} = (Get-ExclusionRefusal -Sid '${v}' -ServiceSid $SvcSid -InstallerSid (Get-CurrentUserSid))`).join('; ')} }`));
    expect(r.system).toContain('SYSTEM');
    expect(r.service).toContain('the account the node service runs as');
    expect(r.otherService).toContain('service account');
    expect(r.localService).toContain('LocalService');
    expect(r.networkService).toContain('NetworkService');
    expect(r.admins).toContain('Administrators');
    expect(r.users).toContain('not a user');
    expect(r.everyone).toContain('not a user');
    expect(r.installer).toContain('the account running this');
    expect(r.ci).toBe('');
  }, 30_000);

  test('names resolve to local users, and every refused name is reported in one go', async () => {
    const names = [
      'ci-runner', '.\\kid', 'CI-RUNNER', 'SYSTEM', 'Administrators', 'NT SERVICE\\sukarfleet-node',
      'LocalService', 'owner', 'OTHERDOMAIN\\someone', 'nobody-here', 'a/b',
    ];
    const r = await run(out(`Resolve-ExcludedAccounts -Names @(${names.map((n) => `'${n}'`).join(',')}) -ServiceSid $SvcSid -InstallerSid (Get-CurrentUserSid)`));
    // CI-RUNNER is ci-runner again: Windows names are case-insensitive, and one SID is one entry.
    expect(r.Accounts).toEqual([
      { name: 'ci-runner', sid: 'S-1-5-21-1-2-3-1001' },
      { name: 'kid', sid: 'S-1-5-21-1-2-3-1002' },
    ]);
    expect(r.Problems).toEqual([
      "'SYSTEM' cannot be excluded: it is SYSTEM, which Windows and the service manager run as",
      "'Administrators' cannot be excluded: it is the Administrators group",
      "'NT SERVICE\\sukarfleet-node' cannot be excluded: it is the account the node service runs as",
      "'LocalService' cannot be excluded: it is LocalService, the account the node service falls back to",
      "'owner' cannot be excluded: it is the account running this, and it would lock you out of the node you are setting up",
      "'OTHERDOMAIN\\someone' is not a local user account on this machine. Name a local account, such as the one a CI runner runs as",
      "'nobody-here' is not an account on this machine",
      "'a/b' is not a Windows account name",
    ]);
  }, 30_000);

  test('the paths and the icacls command lines are the ones the fix needs', async () => {
    const r = await run(out(`@{
      targets = @(Get-ExclusionTargets -DataRoot 'C:\\ProgramData\\sukarfleet\\' -SharedRoot 'C:\\AI_Agent')
      dir = @(Get-ExclusionIcaclsArgs -Path 'C:\\AI_Agent' -Sid 'S-1-5-21-1-2-3-1001' -Container $true)
      file = @(Get-ExclusionIcaclsArgs -Path 'C:\\ProgramData\\sukarfleet\\node\\console-token' -Sid 'S-1-5-21-1-2-3-1001' -Container $false)
      lift = @(Get-ExclusionIcaclsArgs -Path 'C:\\AI_Agent' -Sid 'S-1-5-21-1-2-3-1001' -Container $true -Remove)
      mask = $script:ExclusionMask
    }`));
    expect(r.targets).toEqual([
      { Path: 'C:\\ProgramData\\sukarfleet', Container: true },
      { Path: 'C:\\ProgramData\\sukarfleet\\node', Container: true },
      { Path: 'C:\\ProgramData\\sukarfleet\\easytier', Container: true },
      { Path: 'C:\\ProgramData\\sukarfleet\\node\\console-token', Container: false },
      { Path: 'C:\\AI_Agent', Container: true },
    ]);
    expect(r.dir).toEqual(['C:\\AI_Agent', '/deny', '*S-1-5-21-1-2-3-1001:(OI)(CI)(M)']);
    expect(r.file).toEqual(['C:\\ProgramData\\sukarfleet\\node\\console-token', '/deny', '*S-1-5-21-1-2-3-1001:(M)']);
    expect(r.lift).toEqual(['C:\\AI_Agent', '/remove:d', '*S-1-5-21-1-2-3-1001']);
    // Modify (0x1301BF) less SYNCHRONIZE (0x100000), which Windows strips from a Deny entry.
    expect(r.mask).toBe(0x1301bf & ~0x100000);
  }, 30_000);

  // A pretend NTFS: which paths exist, which are protected, and which Deny entries each one has.
  // icacls is replaced by a function that records its argv and edits that state the way the
  // real one would.
  const FAKE_NTFS = String.raw`
$D = 'C:\ProgramData\sukarfleet'
$script:exists = @($D, "$D\node", "$D\easytier", "$D\node\console-token", 'C:\AI_Agent', "$D\node\id_sukarfleet_ed25519", "$D\node\machine-key.json")
$script:deny = @{}
$script:calls = New-Object System.Collections.Generic.List[string]
$script:failWith = 0
function Test-Path { param([string] $LiteralPath) return ($script:exists -contains $LiteralPath) }
function Get-ProtectedItems {
  param([string] $Root)
  return @(
    [pscustomobject]@{ Path = "$Root\node"; Container = $true }
    [pscustomobject]@{ Path = "$Root\easytier"; Container = $true }
    [pscustomobject]@{ Path = "$Root\node\console-token"; Container = $false }
    [pscustomobject]@{ Path = "$Root\node\id_sukarfleet_ed25519"; Container = $false }
    [pscustomobject]@{ Path = "$Root\node\machine-key.json"; Container = $false }
  )
}
function Test-ExclusionPresent {
  param([string] $Path, [string] $Sid, [bool] $Container = $true, [switch] $Any)
  return $script:deny.ContainsKey("$Path|$Sid")
}
function Invoke-Native {
  param([string] $Exe, [string[]] $Arguments)
  $script:calls.Add($Exe + ' ' + ($Arguments -join ' '))
  if ($script:failWith) { return [pscustomobject]@{ Output = @('Access is denied.'); ExitCode = $script:failWith } }
  $sid = ($Arguments[2] -replace '^\*', '') -replace ':.*$', ''
  if ($Arguments[1] -eq '/deny') { $script:deny["$($Arguments[0])|$sid"] = $true }
  if ($Arguments[1] -eq '/remove:d') { $script:deny.Remove("$($Arguments[0])|$sid") }
  return [pscustomobject]@{ Output = @(); ExitCode = 0 }
}
$ci = [pscustomobject]@{ name = 'ci-runner'; sid = 'S-1-5-21-1-2-3-1001' }
$kid = [pscustomobject]@{ name = 'kid'; sid = 'S-1-5-21-1-2-3-1002' }
function Take-Calls { $c = @($script:calls); $script:calls.Clear(); return ,$c }
`;

  test('the first run denies every target and protected item once; the second run changes nothing', async () => {
    const r = await run(`${FAKE_NTFS}
$first = Set-AccountExclusions -Accounts @($ci) -DataRoot $D -SharedRoot 'C:\\AI_Agent'
$firstCalls = Take-Calls
$second = Set-AccountExclusions -Accounts @($ci) -DataRoot $D -SharedRoot 'C:\\AI_Agent'
$secondCalls = Take-Calls
${out('@{ first = $first; firstCalls = $firstCalls; second = $second; secondCalls = $secondCalls }')}`);
    const sid = 'S-1-5-21-1-2-3-1001';
    expect(r.firstCalls).toEqual([
      `icacls.exe C:\\ProgramData\\sukarfleet /deny *${sid}:(OI)(CI)(M)`,
      `icacls.exe C:\\ProgramData\\sukarfleet\\node /deny *${sid}:(OI)(CI)(M)`,
      `icacls.exe C:\\ProgramData\\sukarfleet\\easytier /deny *${sid}:(OI)(CI)(M)`,
      `icacls.exe C:\\ProgramData\\sukarfleet\\node\\console-token /deny *${sid}:(M)`,
      `icacls.exe C:\\AI_Agent /deny *${sid}:(OI)(CI)(M)`,
      `icacls.exe C:\\ProgramData\\sukarfleet\\node\\id_sukarfleet_ed25519 /deny *${sid}:(M)`,
      `icacls.exe C:\\ProgramData\\sukarfleet\\node\\machine-key.json /deny *${sid}:(M)`,
    ]);
    expect(r.first).toBe(7);
    expect(r.second).toBe(0);
    expect(r.secondCalls).toEqual([]);
  }, 30_000);

  test('a folder that does not exist yet is skipped, and picked up by the next run', async () => {
    const r = await run(`${FAKE_NTFS}
$script:exists = @($script:exists | Where-Object { $_ -ne "$D\\easytier" })
$before = Set-AccountExclusions -Accounts @($ci) -DataRoot $D -SharedRoot 'C:\\AI_Agent'
$beforeCalls = Take-Calls
$script:exists += "$D\\easytier"
$after = Set-AccountExclusions -Accounts @($ci) -DataRoot $D -SharedRoot 'C:\\AI_Agent'
$afterCalls = Take-Calls
${out('@{ before = $before; beforeCalls = $beforeCalls; after = $after; afterCalls = $afterCalls }')}`);
    expect(r.before).toBe(6);
    expect(r.beforeCalls.some((c: string) => c.includes('easytier'))).toBe(false);
    expect(r.after).toBe(1);
    expect(r.afterCalls).toEqual(['icacls.exe C:\\ProgramData\\sukarfleet\\easytier /deny *S-1-5-21-1-2-3-1001:(OI)(CI)(M)']);
  }, 30_000);

  test('lifting takes off only that account, and a second lift changes nothing', async () => {
    const r = await run(`${FAKE_NTFS}
[void] (Set-AccountExclusions -Accounts @($ci, $kid) -DataRoot $D -SharedRoot 'C:\\AI_Agent')
[void] (Take-Calls)
$lifted = Remove-AccountExclusions -Accounts @($kid) -DataRoot $D -SharedRoot 'C:\\AI_Agent'
$liftCalls = Take-Calls
$again = Remove-AccountExclusions -Accounts @($kid) -DataRoot $D -SharedRoot 'C:\\AI_Agent'
$left = @($script:deny.Keys | Sort-Object)
${out('@{ lifted = $lifted; liftCalls = $liftCalls; again = $again; left = $left }')}`);
    expect(r.lifted).toBe(7);
    expect(r.liftCalls).toContain('icacls.exe C:\\AI_Agent /remove:d *S-1-5-21-1-2-3-1002');
    expect(r.liftCalls.every((c: string) => c.endsWith('/remove:d *S-1-5-21-1-2-3-1002'))).toBe(true);
    expect(r.again).toBe(0);
    expect(r.left).toHaveLength(7);
    expect(r.left.every((k: string) => k.endsWith('|S-1-5-21-1-2-3-1001'))).toBe(true);
  }, 30_000);

  test('an icacls failure stops the run with its exit code', async () => {
    const r = await run(`${FAKE_NTFS}
$script:failWith = 5
$msg = ''
try { [void] (Set-AccountExclusions -Accounts @($ci) -DataRoot $D -SharedRoot 'C:\\AI_Agent') } catch { $msg = $_.Exception.Message }
${out('@{ msg = $msg; calls = (Take-Calls) }')}`);
    expect(r.msg).toBe('icacls exited 5 while denying ci-runner on C:\\ProgramData\\sukarfleet: Access is denied.');
    expect(r.calls).toHaveLength(1);
  }, 30_000);

  // A pretend tree for the walk itself: Get-ChildItem and Get-Acl replaced by advanced functions,
  // so -ErrorAction and -ErrorVariable behave as they do on the real cmdlets.
  const FAKE_TREE = String.raw`
$D = 'C:\ProgramData\sukarfleet'
function New-Item2 { param([string] $Path, [switch] $Dir, [switch] $Link)
  $a = [IO.FileAttributes]::Normal
  if ($Dir) { $a = [IO.FileAttributes]::Directory }
  if ($Link) { $a = $a -bor [IO.FileAttributes]::ReparsePoint }
  return [pscustomobject]@{ FullName = $Path; PSIsContainer = [bool] $Dir; Attributes = $a }
}
$script:tree = @{
  $D = @((New-Item2 "$D\node" -Dir), (New-Item2 "$D\easytier" -Dir), (New-Item2 "$D\elsewhere" -Dir -Link), (New-Item2 "$D\install-machine.log"))
  "$D\node" = @((New-Item2 "$D\node\console-token"), (New-Item2 "$D\node\id_sukarfleet_ed25519"), (New-Item2 "$D\node\state" -Dir))
  "$D\node\state" = @((New-Item2 "$D\node\state\audit.log"))
  "$D\easytier" = @((New-Item2 "$D\easytier\fleet.toml"))
  "$D\elsewhere" = @((New-Item2 "$D\elsewhere\not-ours"))
}
$script:protected = @("$D\node", "$D\easytier", "$D\node\console-token", "$D\node\id_sukarfleet_ed25519", "$D\elsewhere")
$script:aclFail = @()
$script:listFail = @()
$script:listThrow = @()
$script:listed = New-Object System.Collections.Generic.List[string]
function Get-ChildItem {
  [CmdletBinding()]
  param([string] $LiteralPath, [switch] $Force)
  $script:listed.Add($LiteralPath)
  if ($script:listThrow -contains $LiteralPath) { throw 'The device is not ready.' }
  if ($script:listFail -contains $LiteralPath) { Write-Error "Access to the path '$LiteralPath\secrets' is denied." }
  if ($script:tree.ContainsKey($LiteralPath)) { foreach ($c in $script:tree[$LiteralPath]) { $c } }
}
function Get-Acl {
  [CmdletBinding()]
  param([string] $LiteralPath)
  if ($script:aclFail -contains $LiteralPath) { throw 'Attempted to perform an unauthorized operation.' }
  return [pscustomobject]@{ AreAccessRulesProtected = ($script:protected -contains $LiteralPath) }
}
function Test-Path { param([string] $LiteralPath) return ($LiteralPath -eq $D -or $LiteralPath -eq 'C:\AI_Agent' -or $script:tree.ContainsKey($LiteralPath) -or ($script:tree.Values | ForEach-Object { $_ } | Where-Object { $_.FullName -eq $LiteralPath })) }
function Test-ExclusionPresent { param([string] $Path, [string] $Sid, [bool] $Container = $true, [switch] $Any) return $false }
$script:calls = New-Object System.Collections.Generic.List[string]
function Invoke-Native { param([string] $Exe, [string[]] $Arguments) $script:calls.Add(($Arguments -join ' ')); return [pscustomobject]@{ Output = @(); ExitCode = 0 } }
$ci = [pscustomobject]@{ name = 'ci-runner'; sid = 'S-1-5-21-1-2-3-1001' }
function Try-Walk { param([scriptblock] $Do)
  $msg = ''
  try { [void] (& $Do) } catch { $msg = $_.Exception.Message }
  return @{ msg = $msg; calls = @($script:calls) }
}
`;

  test('the walk finds every protected item, and neither lists nor enters a link', async () => {
    const r = await run(`${FAKE_TREE}
$found = @(Get-ProtectedItems -Root $D | ForEach-Object { $_.Path })
${out('@{ found = $found; listed = @($script:listed) }')}`);
    expect(r.found).toEqual([
      'C:\\ProgramData\\sukarfleet\\node', 'C:\\ProgramData\\sukarfleet\\easytier',
      'C:\\ProgramData\\sukarfleet\\node\\console-token', 'C:\\ProgramData\\sukarfleet\\node\\id_sukarfleet_ed25519',
    ]);
    expect(r.listed).not.toContain('C:\\ProgramData\\sukarfleet\\elsewhere');
  }, 30_000);

  test('an access list that cannot be read fails the whole run, names the path, and writes nothing', async () => {
    const r = await run(`${FAKE_TREE}
$script:aclFail = @("$D\\node\\id_sukarfleet_ed25519")
$set = Try-Walk { Set-AccountExclusions -Accounts @($ci) -DataRoot $D -SharedRoot 'C:\\AI_Agent' }
$lift = Try-Walk { Remove-AccountExclusions -Accounts @($ci) -DataRoot $D -SharedRoot 'C:\\AI_Agent' }
${out('@{ set = $set; lift = $lift }')}`);
    for (const x of [r.set, r.lift]) {
      expect(x.msg).toBe('could not read everything under C:\\ProgramData\\sukarfleet, so a protected item there could be left without a deny entry: C:\\ProgramData\\sukarfleet\\node\\id_sukarfleet_ed25519 (could not read its access list: Attempted to perform an unauthorized operation.)');
      expect(x.calls).toEqual([]);
    }
  }, 30_000);

  test('a folder that cannot be listed, wholly or in part, fails the run and names every such path', async () => {
    const r = await run(`${FAKE_TREE}
$script:listFail = @("$D\\node")
$script:listThrow = @("$D\\easytier")
$set = Try-Walk { Set-AccountExclusions -Accounts @($ci) -DataRoot $D -SharedRoot 'C:\\AI_Agent' }
${out('$set')}`);
    expect(r.msg).toContain('could not read everything under C:\\ProgramData\\sukarfleet');
    expect(r.msg).toContain("C:\\ProgramData\\sukarfleet\\node (could not list all of it: Access to the path 'C:\\ProgramData\\sukarfleet\\node\\secrets' is denied.)");
    expect(r.msg).toContain('C:\\ProgramData\\sukarfleet\\easytier (could not list it: The device is not ready.)');
    // The walk carried on past the first failure, so the refusal names both.
    expect(r.calls).toEqual([]);
  }, 30_000);

  test('the standalone script refuses the account the installed service logs on as, and its virtual account', async () => {
    const r = await run(`
$script:start = '.\\node-svc'
function Get-NodeServiceStartName { if ($script:start -eq 'THROW') { throw 'RPC server is unavailable.' }; return $script:start }
function Invoke-Native { param([string] $Exe, [string[]] $Arguments) return [pscustomobject]@{ Output = @('', 'NAME: sukarfleet-node', 'SERVICE SID: S-1-5-80-11-22-33-44-55', 'STATUS: Active'); ExitCode = 0 } }
$svc = Get-NodeServiceSids
$add = Resolve-ExcludedAccounts -Names @('node-svc', 'PC-01\\node-svc', 'NT SERVICE\\sukarfleet-node', 'ci-runner') -ServiceSid $svc.Sids -InstallerSid (Get-CurrentUserSid)
$stored = @([pscustomobject]@{ name = 'node-svc'; sid = 'S-1-5-21-1-2-3-1003' }, [pscustomobject]@{ name = 'ci-runner'; sid = 'S-1-5-21-1-2-3-1001' })
$reapply = Split-ExclusionsToApply -Accounts $stored -ServiceSid $svc.Sids -InstallerSid (Get-CurrentUserSid)
$cases = @{}
foreach ($n in @('NT AUTHORITY\\LocalService', 'LocalSystem', 'NT SERVICE\\sukarfleet-node', '', 'OTHERDOMAIN\\ghost', 'THROW')) {
  $script:start = $n
  $cases[$n] = Get-NodeServiceSids
}
${out('@{ svc = $svc; add = $add; reapply = $reapply; cases = $cases }')}`, { standalone: true });
    expect(r.svc).toEqual({ Sids: ['S-1-5-80-11-22-33-44-55', 'S-1-5-21-1-2-3-1003'], StartName: '.\\node-svc', Problem: '' });
    expect(r.add.Accounts).toEqual([{ name: 'ci-runner', sid: 'S-1-5-21-1-2-3-1001' }]);
    expect(r.add.Problems).toEqual([
      "'node-svc' cannot be excluded: it is the account the node service runs as",
      "'PC-01\\node-svc' cannot be excluded: it is the account the node service runs as",
      "'NT SERVICE\\sukarfleet-node' cannot be excluded: it is the account the node service runs as",
    ]);
    expect(r.reapply.Apply).toEqual([{ name: 'ci-runner', sid: 'S-1-5-21-1-2-3-1001' }]);
    expect(r.reapply.Refused).toEqual(["'node-svc' cannot be excluded: it is the account the node service runs as"]);
    const c = r.cases;
    expect(c['NT AUTHORITY\\LocalService'].Sids).toEqual(['S-1-5-80-11-22-33-44-55', 'S-1-5-19']);
    expect(c['LocalSystem'].Sids).toEqual(['S-1-5-80-11-22-33-44-55', 'S-1-5-18']);
    expect(c['NT SERVICE\\sukarfleet-node'].Sids).toEqual(['S-1-5-80-11-22-33-44-55']);
    // Not installed: the virtual account only, and nothing to complain about.
    expect(c[''].Sids).toEqual(['S-1-5-80-11-22-33-44-55']);
    expect(c[''].Problem).toBe('');
    // A logon account that resolves to nothing, or a WMI that does not answer, is a problem: the
    // script cannot tell whether a name is the service, so it must not guess.
    expect(c['OTHERDOMAIN\\ghost'].Problem).toBe("the node service logs on as 'OTHERDOMAIN\\ghost', and Windows gives that name no SID");
    expect(c['THROW'].Problem).toBe('could not ask Windows which account the node service logs on as: RPC server is unavailable.');
  }, 30_000);

  test('a stored account that is now the account running this is skipped with a reason, not applied', async () => {
    const r = await run(`
$stored = @(
  [pscustomobject]@{ name = 'ci-runner'; sid = 'S-1-5-21-1-2-3-1001' }
  [pscustomobject]@{ name = 'owner'; sid = 'S-1-5-21-1-2-3-1000' }
  [pscustomobject]@{ name = 'kid'; sid = 'S-1-5-21-1-2-3-1002' }
)
${out('Split-ExclusionsToApply -Accounts $stored -ServiceSid @($SvcSid) -InstallerSid (Get-CurrentUserSid)')}`);
    expect(r.Apply.map((a: { name: string }) => a.name)).toEqual(['ci-runner', 'kid']);
    expect(r.Skipped).toEqual(["'owner' is not applied on this run: it is the account running this, and it would lock you out of the node you are setting up"]);
    expect(r.Refused).toEqual([]);
  }, 30_000);

  test('the stored list round-trips, is not rewritten when unchanged, and a damaged one is refused', async () => {
    const list = join(dir, 'excluded-accounts.json').replace(/'/g, "''");
    const bad = join(dir, 'bad.json').replace(/'/g, "''");
    writeFileSync(join(dir, 'bad.json'), JSON.stringify({ accounts: [{ name: 'ci-runner', sid: 'S-1-5-18' }, { name: 'a\\b', sid: 'S-1-5-21-1-2-3-4' }, 'x'] }));
    writeFileSync(join(dir, 'notjson.json'), '{ nope');
    const r = await run(`
$ci = [pscustomobject]@{ name = 'ci-runner'; sid = 'S-1-5-21-1-2-3-1001' }
$kid = [pscustomobject]@{ name = 'kid'; sid = 'S-1-5-21-1-2-3-1002' }
$missing = Read-ExclusionList -Path '${list}'
$w1 = Write-ExclusionList -Path '${list}' -Accounts @(Merge-ExcludedAccounts -Stored @($ci) -Added @($kid, $ci))
$text = [IO.File]::ReadAllText('${list}')
$w2 = Write-ExclusionList -Path '${list}' -Accounts @($ci, $kid)
$back = Read-ExclusionList -Path '${list}'
$bad = Read-ExclusionList -Path '${bad}'
$notjson = Read-ExclusionList -Path '${join(dir, 'notjson.json').replace(/'/g, "''")}'
$w3 = Write-ExclusionList -Path '${list}' -Accounts @()
$gone = Test-Path -LiteralPath '${list}'
${out('@{ missing = $missing; w1 = $w1; text = $text; w2 = $w2; back = $back; bad = $bad.Problems; badKept = @($bad.Accounts).Count; notjson = $notjson.Problems; w3 = $w3; gone = $gone }')}`);
    expect(r.missing).toEqual({ Accounts: [], Problems: [] });
    expect(r.w1).toBe(true);
    expect(r.text).toBe('{\n  "accounts": [\n    { "name": "ci-runner", "sid": "S-1-5-21-1-2-3-1001" },\n    { "name": "kid", "sid": "S-1-5-21-1-2-3-1002" }\n  ]\n}\n');
    expect(r.w2).toBe(false);
    expect(r.back.Accounts).toEqual([{ name: 'ci-runner', sid: 'S-1-5-21-1-2-3-1001' }, { name: 'kid', sid: 'S-1-5-21-1-2-3-1002' }]);
    expect(r.back.Problems).toEqual([]);
    expect(r.bad).toHaveLength(3);
    expect(r.badKept).toBe(0);
    expect(String(r.notjson)).toContain('is not JSON');
    expect(r.w3).toBe(true);
    expect(r.gone).toBe(false);
  }, 30_000);

  test('the RPC portal port is read from the mesh service command line, then from the configured address', async () => {
    const r = await run(`
$script:cmd = @{
  'easytier-fleet' = '"\\\\?\\C:\\Program Files\\EasyTier\\easytier-core.exe" -c C:\\ProgramData\\sukarfleet\\easytier\\fleet.toml -r 127.0.0.1:15888'
  'moved' = '"C:\\Program Files\\EasyTier\\easytier-core.exe" -c C:\\x.toml --rpc-portal=127.0.0.1:16001'
  'bare' = 'easytier-core.exe -c C:\\x.toml -r 15999'
  'v6' = 'easytier-core.exe -r [::1]:15777 -c C:\\x.toml'
  'norpc' = 'easytier-core.exe -c C:\\x.toml --rpc-portal-whitelist 127.0.0.1/32'
  'random' = 'easytier-core.exe -c C:\\x.toml -r 0'
}
function Get-ServiceCommandLine { param([string] $Name) if ($script:cmd.ContainsKey($Name)) { return $script:cmd[$Name] }; return '' }
$cases = [ordered]@{}
foreach ($n in @('easytier-fleet', 'moved', 'bare', 'v6', 'norpc', 'random', 'missing')) { $cases[$n] = Resolve-RpcPortalPort -ServiceName $n -ConfiguredAddr '127.0.0.1:15888' }
$cases['bad-config'] = Resolve-RpcPortalPort -ServiceName 'missing' -ConfiguredAddr 'localhost'
$ports = @('127.0.0.1:15888', '[::1]:15888', '15888', '0', '127.0.0.1:0', '127.0.0.1:70000', '', 'x') | ForEach-Object { ConvertTo-RpcPortalPort -Address $_ }
${out('@{ cases = $cases; ports = $ports }')}`);
    const c = r.cases;
    expect(c['easytier-fleet']).toEqual({ Port: 15888, Source: "the -r argument of the 'easytier-fleet' service", Problem: '' });
    expect(c.moved.Port).toBe(16001);
    expect(c.bare.Port).toBe(15999);
    expect(c.v6.Port).toBe(15777);
    // No -r on the command line, or no service at all: the configured address.
    expect(c.norpc).toEqual({ Port: 15888, Source: 'the configured EasyTier RPC address 127.0.0.1:15888', Problem: '' });
    expect(c.missing.Port).toBe(15888);
    expect(c.random.Port).toBe(0);
    expect(c.random.Problem).toContain("serves its RPC portal on '0', which is not a fixed port");
    expect(c['bad-config'].Problem).toContain("'localhost' is not a fixed port");
    expect(r.ports).toEqual([15888, 15888, 15888, 0, 0, 0, 0, 0]);
  }, 30_000);

  test('one permit per family denies every excluded account and allows everyone else; one block per family sits below it', async () => {
    const r = await run(out(`@{
      sids = @(Get-RpcBlockSids -Accounts @(
        [pscustomobject]@{ name = 'kid'; sid = 'S-1-5-21-1-2-3-1002' },
        [pscustomobject]@{ name = 'ci-runner'; sid = 'S-1-5-21-1-2-3-1001' },
        [pscustomobject]@{ name = 'ci-runner'; sid = 'S-1-5-21-1-2-3-1001' }))
      targets = @(Get-RpcBlockTargets -Sids @('S-1-5-21-1-2-3-1001', 'S-1-5-21-1-2-3-1002') -Port 15888)
      keys = @(Get-RpcBlockKeys)
      legacy = @(Get-RpcLegacyKeys -Sids @('S-1-5-21-1-2-3-1007', 'S-1-5-21-1-2-3-4294967295'))
    }`));
    // Each SID once, in a fixed order, so the same list always gives the same filters.
    expect(r.sids).toEqual(['S-1-5-21-1-2-3-1001', 'S-1-5-21-1-2-3-1002']);
    const sddl = 'O:SYG:SYD:(D;;CC;;;S-1-5-21-1-2-3-1001)(D;;CC;;;S-1-5-21-1-2-3-1002)(A;;CC;;;S-1-1-0)(A;;CC;;;S-1-15-2-1)(A;;CC;;;S-1-15-2-2)';
    const permitText = 'Lets every process except those of S-1-5-21-1-2-3-1001, S-1-5-21-1-2-3-1002 connect to loopback port 15888, the EasyTier RPC portal';
    const blockText = 'Blocks every connection to loopback port 15888, the EasyTier RPC portal, that the permit above it did not let through';
    expect(r.targets).toEqual([
      { Key: '74649eda-0efc-44b5-87be-a00400000000', Layer: 'c38d57d1-05a7-4c33-904f-7fbceee60e82', Family: 'IPv4', Permit: true, Weight: 15, Sddl: sddl,
        Name: 'sukarfleet excluded accounts: EasyTier RPC portal, everyone else may connect (IPv4)', Description: permitText },
      { Key: '74649eda-0efc-44b5-87be-a00600000000', Layer: '4a72393b-319f-44bc-84c3-ba54dcb3b6b4', Family: 'IPv6', Permit: true, Weight: 15, Sddl: sddl,
        Name: 'sukarfleet excluded accounts: EasyTier RPC portal, everyone else may connect (IPv6)', Description: permitText },
      { Key: '74649eda-0efc-44b5-87be-b00400000000', Layer: 'c38d57d1-05a7-4c33-904f-7fbceee60e82', Family: 'IPv4', Permit: false, Weight: 1, Sddl: '',
        Name: 'sukarfleet excluded accounts: EasyTier RPC portal, blocked (IPv4)', Description: blockText },
      { Key: '74649eda-0efc-44b5-87be-b00600000000', Layer: '4a72393b-319f-44bc-84c3-ba54dcb3b6b4', Family: 'IPv6', Permit: false, Weight: 1, Sddl: '',
        Name: 'sukarfleet excluded accounts: EasyTier RPC portal, blocked (IPv6)', Description: blockText },
    ]);
    expect(r.keys).toEqual([
      '74649eda-0efc-44b5-87be-a00400000000', '74649eda-0efc-44b5-87be-b00400000000',
      '74649eda-0efc-44b5-87be-a00600000000', '74649eda-0efc-44b5-87be-b00600000000',
    ]);
    // The per-account keys an earlier version wrote, so they can be cleaned up.
    expect(r.legacy).toEqual([
      '74649eda-0efc-44b5-87be-0004000003ef', '74649eda-0efc-44b5-87be-0006000003ef',
      '74649eda-0efc-44b5-87be-0004ffffffff', '74649eda-0efc-44b5-87be-0006ffffffff',
    ]);
  }, 30_000);

  // A pretend filter engine: filter key to description. The three functions that call
  // fwpuclnt.dll are replaced, and every transaction is recorded as one line.
  const FAKE_WFP = String.raw`
$script:wfp = @{}
$script:txLog = New-Object System.Collections.Generic.List[string]
$script:wfpFail = $false
$script:containerRemoved = 0
function Get-RpcBlockFilterDescription { param([string] $Key) if ($script:wfp.ContainsKey($Key)) { return $script:wfp[$Key] }; return $null }
function Invoke-RpcBlockTransaction {
  param([string[]] $Delete = @(), [object[]] $Add = @(), [int] $Port = 0)
  if ($script:wfpFail) { throw 'adding filter failed with WFP error 0x80320009' }
  $deleted = 0
  foreach ($k in @($Delete)) { if ($script:wfp.ContainsKey($k)) { $script:wfp.Remove($k); $deleted++ } }
  foreach ($t in @($Add)) { $script:wfp[$t.Key] = $t.Description }
  $script:txLog.Add("delete $(@($Delete).Count) ($deleted existed), add $(@($Add).Count) on $Port")
  return $deleted
}
function Remove-RpcBlockContainer { $script:containerRemoved++; return ($script:wfp.Count -eq 0) }
$ci = [pscustomobject]@{ name = 'ci-runner'; sid = 'S-1-5-21-1-2-3-1001' }
$kid = [pscustomobject]@{ name = 'kid'; sid = 'S-1-5-21-1-2-3-1002' }
function Take-Tx { $c = @($script:txLog); $script:txLog.Clear(); return ,$c }
`;

  test('the first run writes the four filters in one transaction; the second writes none; a new list or port rewrites all four', async () => {
    const r = await run(`${FAKE_WFP}
$first = Set-RpcPortalBlocks -Accounts @($ci) -Port 15888
$firstTx = Take-Tx
$second = Set-RpcPortalBlocks -Accounts @($ci) -Port 15888
$secondTx = Take-Tx
$present = Test-RpcPortalBlocks -Accounts @($ci) -Port 15888
$otherList = Test-RpcPortalBlocks -Accounts @($ci, $kid) -Port 15888
$added = Set-RpcPortalBlocks -Accounts @($kid, $ci) -Port 15888
$addedTx = Take-Tx
$moved = Set-RpcPortalBlocks -Accounts @($ci, $kid) -Port 16000
$movedTx = Take-Tx
$permit = $script:wfp['74649eda-0efc-44b5-87be-a00400000000']
${out('@{ first = $first; firstTx = $firstTx; second = $second; secondTx = $secondTx; present = $present; otherList = $otherList; added = $added; addedTx = $addedTx; moved = $moved; movedTx = $movedTx; permit = $permit; count = $script:wfp.Count }')}`);
    expect(r.first).toBe(4);
    expect(r.firstTx).toEqual(['delete 4 (0 existed), add 4 on 15888']);
    expect(r.second).toBe(0);
    expect(r.secondTx).toEqual([]);
    expect(r.present).toBe(true);
    expect(r.otherList).toBe(false);
    // Deleting and adding in one transaction: never a block without its permit.
    expect(r.added).toBe(4);
    expect(r.addedTx).toEqual(['delete 4 (4 existed), add 4 on 15888']);
    expect(r.moved).toBe(4);
    expect(r.movedTx).toEqual(['delete 4 (4 existed), add 4 on 16000']);
    expect(r.permit).toBe('Lets every process except those of S-1-5-21-1-2-3-1001, S-1-5-21-1-2-3-1002 connect to loopback port 16000, the EasyTier RPC portal');
    expect(r.count).toBe(4);
  }, 30_000);

  test('per-account filters an earlier version wrote are deleted in the same transaction, for kept and lifted accounts', async () => {
    const r = await run(`${FAKE_WFP}
$script:wfp['74649eda-0efc-44b5-87be-0004000003e9'] = 'Blocks S-1-5-21-1-2-3-1001 from connecting to loopback port 15888, the EasyTier RPC portal'
$script:wfp['74649eda-0efc-44b5-87be-0006000003e9'] = 'old'
$script:wfp['74649eda-0efc-44b5-87be-0004000003ea'] = 'old'
$written = Set-RpcPortalBlocks -Accounts @($ci) -Port 15888 -Lifted @($kid)
$txs = Take-Tx
$again = Set-RpcPortalBlocks -Accounts @($ci) -Port 15888
$keys = @($script:wfp.Keys | Sort-Object)
${out('@{ written = $written; tx = $txs; again = $again; keys = $keys }')}`);
    expect(r.written).toBe(4);
    expect(r.tx).toEqual(['delete 7 (3 existed), add 4 on 15888']);
    expect(r.again).toBe(0);
    expect(r.keys).toEqual([
      '74649eda-0efc-44b5-87be-a00400000000', '74649eda-0efc-44b5-87be-a00600000000',
      '74649eda-0efc-44b5-87be-b00400000000', '74649eda-0efc-44b5-87be-b00600000000',
    ]);
  }, 30_000);

  test('with no account left, every filter and the container go; an empty list is never written as filters', async () => {
    const r = await run(`${FAKE_WFP}
[void] (Set-RpcPortalBlocks -Accounts @($ci, $kid) -Port 15888)
[void] (Take-Tx)
$removed = Remove-RpcPortalBlocks -Accounts @($ci, $kid)
$txs = Take-Tx
$again = Remove-RpcPortalBlocks -Accounts @($ci)
$empty = ''
try { [void] (Set-RpcPortalBlocks -Accounts @() -Port 15888) } catch { $empty = $_.Exception.Message }
${out('@{ removed = $removed; tx = $txs; again = $again; container = $script:containerRemoved; count = $script:wfp.Count; empty = $empty }')}`);
    expect(r.removed).toBe(4);
    expect(r.tx).toEqual(['delete 8 (4 existed), add 0 on 0']);
    expect(r.again).toBe(0);
    expect(r.container).toBe(2);
    expect(r.count).toBe(0);
    // A permit that denies nobody under a block for everyone else would let everyone through
    // anyway; it is refused so the caller takes the filters off instead.
    expect(r.empty).toBe('no account to keep off the EasyTier RPC portal; take the filters off instead');
  }, 30_000);

  test('a transaction that fails stops the run with the reason', async () => {
    const r = await run(`${FAKE_WFP}
$script:wfpFail = $true
$msg = ''
try { [void] (Set-RpcPortalBlocks -Accounts @($ci) -Port 15888) } catch { $msg = $_.Exception.Message }
${out('@{ msg = $msg }')}`);
    expect(r.msg).toBe('could not write the EasyTier RPC portal filters: adding filter failed with WFP error 0x80320009');
  }, 30_000);

  test('the WFP interop compiles, and its structures have the sizes fwpmtypes.h gives them on 64-bit Windows', async () => {
    const r = await run(`
Initialize-WfpInterop
Initialize-WfpInterop
${out('@{ sizes = [Sukarfleet.RpcPortalWfp]::Sizes(); ptr = [IntPtr]::Size }')}`);
    // FWPM_PROVIDER0, FWPM_SUBLAYER0, FWPM_FILTER_CONDITION0, FWPM_FILTER0. Every 64-bit target
    // lays these out the same way, so a mistake in the declarations shows up here.
    if (r.ptr === 8) expect(r.sizes).toEqual([64, 72, 40, 200]);
  }, 60_000);
});

// ---------------------------------------------------------------------------
// (c) Both scripts refuse bad arguments before they look anything up or write anything
// ---------------------------------------------------------------------------

describePwsh('(c) bad arguments are refused up front', () => {
  let dir: string;
  beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'sukarfleet-exclude-args-')); });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  async function machinePreflight(excludeAccounts: unknown) {
    const run = join(dir, crypto.randomUUID());
    for (const d of ['pf', 'pd', 'tmp']) mkdirSync(join(run, d), { recursive: true });
    const file = join(run, 'settings.json');
    const log = join(run, 'install.log');
    writeFileSync(file, JSON.stringify({
      Preflight: true, AppDir: 'C:\\Program Files\\sukarfleet\\app', SharedRoot: 'C:\\AI_Agent', MachineName: 'alpha',
      Role: 'roamer', MeshIp: '192.0.2.3', SkipMesh: true, SkipTray: true, NoOpen: true, Adopt: false,
      ExcludeAccounts: excludeAccounts, LogFile: log,
    }));
    const r = await pwsh(dir, ['-File', MACHINE_PS1, '-SettingsFile', file], {
      ProgramFiles: join(run, 'pf'), ProgramData: join(run, 'pd'), TEMP: join(run, 'tmp'), COMPUTERNAME: 'probe',
    });
    return { ...r, log: existsSync(log) ? readFileSync(log, 'utf8') : '', programData: join(run, 'pd') };
  }

  test('the machine-wide preflight refuses a name that cannot be an account, and says which', async () => {
    const marker = join(dir, 'MARKER');
    for (const value of ['ci-runner,bad/name', ['ci-runner', `x" & echo > "${marker}" & rem "`], `$(New-Item -ItemType File -Path '${marker}')`]) {
      const r = await machinePreflight(value);
      expect({ value, code: r.code }).toEqual({ value, code: 1 });
      expect(r.log).toContain('-ExcludeAccounts');
      expect(r.log).toContain('is not a Windows account name');
      expect(r.log).toContain('Nothing was installed.');
    }
    expect(existsSync(marker)).toBe(false);
  }, 120_000);

  test('the settings reader takes a string or a list of strings, and nothing else', async () => {
    const r = await machinePreflight(7);
    expect(r.code).toBe(1);
    expect(r.log).toContain("'ExcludeAccounts' must be a string or a list of strings");
  }, 60_000);

  async function standalone(args: string[]) {
    // No ProgramData, as on a machine that is not Windows: anything that got past the argument
    // checks would stop at "this script is for a machine-wide node on Windows".
    return pwsh(dir, ['-File', EXCLUDE_PS1, ...args]);
  }

  test('Set-ExcludedAccounts.ps1 takes one mode at a time', async () => {
    for (const args of [['-Add', 'ci-runner', '-Remove', 'kid'], ['-Add', 'ci-runner', '-Reapply'], ['-Remove', 'kid', '-Reapply']]) {
      const r = await standalone(args);
      expect({ args, code: r.code }).toEqual({ args, code: 1 });
      expect(r.stdout).toContain('pass one of -Add, -Remove or -Reapply');
    }
  }, 60_000);

  test('Set-ExcludedAccounts.ps1 refuses a bad name or shared root before it looks anything up', async () => {
    let r = await standalone(['-Add', 'ci-runner,a:b']);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain("'a:b' is not a Windows account name");
    r = await standalone(['-Remove', 'a/b']);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain("'a/b' is not a Windows account name");
    r = await standalone(['-Reapply', '-SharedRoot', 'C:\\a|b']);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain('holds a character Windows does not allow in a path');
    // Good arguments get as far as the platform check, and no further.
    r = await standalone(['-Add', 'ci-runner']);
    expect(r.code).toBe(1);
    expect(r.stdout).toContain('this script is for a machine-wide node on Windows');
  }, 60_000);
});
