// SPDX-License-Identifier: AGPL-3.0-or-later
// The Windows bootstrap and payload only run on Windows, so these tests pin what can be checked
// anywhere: the decoded bootstrap, its size against cmd.exe's limit, the stdin read path, the
// payload encoding and size, and the session watch in the job runner. Where pwsh is installed
// (the CI image has it), both scripts must also parse.
import { expect, test } from 'bun:test';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  WINDOWS_BOOTSTRAP, WINDOWS_BOOTSTRAP_SCRIPT, WINDOWS_STDIN_DEADLINE_SEC, windowsRunPayload,
} from '../src/windows-access';

const PREFIX = 'powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand ';
const decoded = (): string => Buffer.from(WINDOWS_BOOTSTRAP.slice(PREFIX.length), 'base64').toString('utf16le');

test('the bootstrap is the encoded script and fits cmd.exe /c with room to spare', () => {
  expect(WINDOWS_BOOTSTRAP.startsWith(PREFIX)).toBe(true);
  expect(decoded()).toBe(WINDOWS_BOOTSTRAP_SCRIPT);
  // sshd runs `cmd.exe /c <command>` (or a DefaultShell wrapper that does). cmd.exe refuses a
  // command line over 8191 characters; keep well clear of it.
  expect(`cmd.exe /c "${WINDOWS_BOOTSTRAP}"`.length).toBeLessThan(4096);
  // Existing DefaultShell workarounds and orphan scans recognise the bootstrap by this prefix.
  expect(WINDOWS_BOOTSTRAP.slice(PREFIX.length).startsWith('JABFAHIAcgBvAHIAQQBj')).toBe(true);
});

test('the bootstrap never reads stdin through the .NET Framework console stream', () => {
  const s = WINDOWS_BOOTSTRAP_SCRIPT;
  // [Console]::In and OpenStandardInput() both wait in WaitForAvailableConsoleInput, which never
  // wakes on the overlapped named pipe Win32-OpenSSH gives the session.
  expect(s).not.toContain('[Console]::In');
  expect(s).not.toContain('OpenStandardInput');
  expect(s).not.toContain('ReadToEnd');
  // The raw stdin handle (-10), read synchronously through FileStream (isAsync $false), which
  // reports a closed pipe as EOF.
  expect(s).toContain("GetMethod('GetStdHandle',[Reflection.BindingFlags]'NonPublic,Static').Invoke($null,@(-10))");
  expect(s).toContain('New-Object IO.FileStream((New-Object Microsoft.Win32.SafeHandles.SafeFileHandle($h,$false)),([IO.FileAccess]::Read),65536,$false)');
  // Payload bytes are decoded as UTF-8, matching what the origin writes.
  expect(s).toContain('[Text.Encoding]::UTF8.GetString($m.ToArray())');
});

test('a payload that never reaches EOF ends the bootstrap with exit 126', () => {
  expect(WINDOWS_STDIN_DEADLINE_SEC).toBe(60);
  const s = WINDOWS_BOOTSTRAP_SCRIPT;
  expect(s).toContain(`if(-not $f.CopyToAsync($m).Wait(${WINDOWS_STDIN_DEADLINE_SEC * 1000})){throw`);
  // Environment.Exit ends the process even while the read is still blocked on another thread.
  expect(s.endsWith('}catch{[Console]::Error.WriteLine($_.Exception.GetBaseException().Message);[Environment]::Exit(126)}')).toBe(true);
});

test('the payload is ASCII whatever the argv, and its largest size is bounded', () => {
  const unicode = windowsRunPayload(['powershell.exe', '-Command', "Write-Output 'עברית ✓ & | %PATH%'"], 30, 'r');
  expect(/^[\x09\x0a\x0d\x20-\x7e]*$/.test(unicode)).toBe(true);
  // fleet.run caps argv at 64 KiB of JSON. The payload carries it base64-encoded, so the largest
  // payload the bootstrap must read before its deadline stays near 100 KB.
  const big = windowsRunPayload(['cmd.exe', 'x'.repeat(65536 - 20)], 30, '9ccff279-11ab-4c47-8f02-7b32d544e07c');
  expect(/^[\x09\x0a\x0d\x20-\x7e]*$/.test(big)).toBe(true);
  expect(Buffer.byteLength(big)).toBeLessThan(100 * 1024);
});

test('the job runner ends the command when the SSH session that started it ends', () => {
  const ps = windowsRunPayload(['where.exe', 'cmd.exe'], 30, 'r');
  // Win32-OpenSSH leaves a session's processes running after the client goes away. The runner
  // finds the session's sshd process and waits on it together with the command.
  expect(ps).toContain('static IntPtr SessionProcess(out bool gone)');
  expect(ps).toContain('"sshd.exe"');
  expect(ps).toContain('"sshd-session.exe"');
  expect(ps).toContain('uint wait=WaitForMultipleObjects((uint)waits.Length,waits,false,deadline);');
  expect(ps).toContain('if(wait==1) { TerminateJobObject(job,125); Environment.Exit(125); }');
  // A session that ended before the command started: refuse to start it.
  expect(ps).toContain('if(gone) Environment.Exit(125);');
  expect(ps).toContain('Environment.GetEnvironmentVariable("SSH_CONNECTION")!=null');
  // The deadline path is unchanged.
  expect(ps).toContain('if(wait==258) { Check(TerminateJobObject(job,124));');
});

const pwsh = Bun.which('pwsh');
test.skipIf(!pwsh)('the bootstrap and payload parse as PowerShell', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sf-winps-'));
  try {
    const files = { 'bootstrap.ps1': WINDOWS_BOOTSTRAP_SCRIPT, 'payload.ps1': windowsRunPayload(['where.exe', 'cmd.exe'], 30, 'r') };
    for (const [name, body] of Object.entries(files)) await writeFile(join(dir, name), body);
    const check = `$bad=0; foreach($f in Get-ChildItem -LiteralPath '${dir}' -Filter *.ps1){$t=$null;$e=$null;` +
      `[void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$t,[ref]$e);` +
      `foreach($x in $e){$bad++;Write-Output ($f.Name+': '+$x.Message)}}; exit $bad`;
    const proc = Bun.spawn([pwsh!, '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', check], { stdout: 'pipe', stderr: 'pipe' });
    const out = await new Response(proc.stdout).text();
    expect(out).toBe('');
    expect(await proc.exited).toBe(0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
