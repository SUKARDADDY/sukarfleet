# SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
  Installs sukarfleet machine-wide: one node per PC, running as a Windows service.

.DESCRIPTION
  The machine-wide half of install/windows/sukarfleet.iss. Install-Sukarfleet.ps1 installs a node
  that belongs to one account and starts when that account logs on; this installs a node that
  belongs to the machine and is answering before anyone has logged on at all.

  What that costs, stated rather than discovered later:

    - One identity per PC. A machine that already has a per-user node is refused unless you pass
      -Adopt, which moves that node's identity, config, state and repos over so the machine keeps
      its place in the fleet rather than joining it twice.

    - Every local account can operate the node. The console token is readable by BUILTIN\Users,
      because on a shared machine every account is an operator. SECURITY.md has the one icacls
      line that narrows it to a group. -ExcludeAccounts keeps named local accounts out, such as
      the account a CI runner runs as, and leaves every other account as it was.

    - The admin lane stays off, for the same reasons Install-Sukarfleet.ps1 states.

  This script never edits Install-Sukarfleet.ps1. It calls it, once, for the mesh transport, so
  there is one implementation of EasyTier on Windows and not two.

  Run with -Preflight it installs nothing. It takes every refusal it can take before the first
  write and exits 1 with that refusal as its last line, or 0 with "preflight ok".
  install\windows\sukarfleet.iss runs it that way from PrepareToInstall, before a single file is
  copied, so a machine that would be refused ends Setup with exit code 7 and an untouched disk
  rather than a success code and half an install.

.NOTES
  Windows PowerShell 5.1 only: no ternary, no null-coalescing, no PS7-only syntax. The smoke
  target is a Windows 10 Pro machine with 5.1 and no pwsh at all.
#>

[CmdletBinding()]
param(
  # The sukarfleet tree the service runs from. Defaults to the checkout this script sits in.
  [string] $AppDir = '',

  # --- identity (only used when scaffolding a NEW config.json) ---
  [string] $MachineName = $env:COMPUTERNAME,
  [ValidateSet('anchor', 'roamer')]
  [string] $Role = 'roamer',
  [string] $MeshIp = '',
  [int]    $NodePort = 7710,
  [string] $NetworkName = 'sukarfleet',

  # --- mesh, handed to Install-Sukarfleet.ps1 -Stage Elevated ---
  # Comma separated, because powershell.exe -File hands a [string[]] over as one joined string
  # and a peer URI cannot contain a comma.
  [string] $PeerUri = '',
  [int]    $ListenPort = 11010,
  [string] $RpcAddr = '127.0.0.1:15888',
  [string] $MeshServiceName = 'easytier-fleet',
  # A file holding the network secret, one line. Never the secret itself: argv is readable by
  # every process on the machine.
  [string] $MeshSecretFile = '',
  # Set by the installer for the file IT staged, so that file is shredded once consumed. A file
  # you wrote and named yourself is left alone.
  [switch] $ShredSecretSource,
  [switch] $SkipMesh,

  # --- layout ---
  [string] $SharedRoot = 'C:\AI_Agent',

  # --- adoption of an existing per-user node ---
  [switch] $Adopt,
  # Whose profile to adopt from. Resolved from the scheduled task's principal when not given.
  [string] $UserProfileDir = '',

  # --- the service account ---
  # The virtual account is the intent: it exists only for this service and holds only the rights
  # granted below. LocalService is the documented fallback for a machine that refuses to grant
  # the virtual account "log on as a service".
  [string] $ServiceAccount = 'NT SERVICE\sukarfleet-node',

  # --- accounts kept out ---
  # Local accounts that must not operate this node or write the shared root, such as the account
  # a CI runner runs as. Each gets an explicit Deny on the node's data, the console token and the
  # shared root. Comma separated, for the same reason as -PeerUri. Stored in the node folder, so
  # an upgrade applies the list again; Set-ExcludedAccounts.ps1 changes it later.
  [string[]] $ExcludeAccounts = @(),

  # --- behaviour ---
  [switch] $SkipTray,
  [string] $TrayReleaseBase = '',
  [switch] $NoOpen,

  # --- preflight ---
  # Answer "would this machine be refused?" and change nothing. install\windows\sukarfleet.iss
  # runs this from PrepareToInstall, before the first file is copied, so a refusal ends Setup
  # with its own exit code 7 rather than leaving a half-written machine behind a success code.
  # Nothing in this mode creates the node directory, writes an ACL, mints a token, edits a git
  # config or touches the profile it is asked about.
  [switch] $Preflight,
  # Preflight only, and only for the "is there a secret at all" question. The installer writes
  # its secret file at the start of the install, minutes after the preflight runs, so at
  # preflight time the file the real run will be handed does not exist yet.
  [switch] $SecretWillBeStaged,

  # --- answers from a file ---
  # A JSON file holding the answers above by parameter name, plus LogFile, the transcript this
  # run writes. install\windows\sukarfleet.iss starts this script with -SettingsFile and nothing
  # else, so no answer it collected is ever on a command line. Passed alone; see
  # Import-InstallerSettings.
  [string] $SettingsFile = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# ---------------------------------------------------------------------------
# Output. Same shape as install/quickstart.sh's log(): a tag and elapsed seconds, so a log from
# a silent install reads the same way as one from a person watching.
# ---------------------------------------------------------------------------

$script:Started = Get-Date
$script:ServiceFallback = $false
$script:Transcribing = $false
# Repos adoption decided to leave where they are. Kept because the service account can change
# after they were granted access: the LocalService fallback in step 13 has to reach them again.
$script:KeptRepoPaths = @()

# Get-Sha256Hex is NOT defined here. It lives in install\windows\Pins.ps1, which this script
# dot-sources in step 2, well before the first hash is taken in step 7. One copy, because two
# copies of a hashing function is two places for a fix to land in only one of.

function Get-Elapsed { return [int] ((Get-Date) - $script:Started).TotalSeconds }
function Write-Step { param([string] $m) Write-Host ("[machine] {0,-6} {1}" -f "t+$(Get-Elapsed)s", $m) }
function Write-Note { param([string] $m) Write-Host ("[machine] {0,-6} {1}" -f "t+$(Get-Elapsed)s", $m) -ForegroundColor DarkGray }
function Write-Warn { param([string] $m) Write-Host ("[machine] {0,-6} WARNING: {1}" -f "t+$(Get-Elapsed)s", $m) -ForegroundColor Yellow }
function Write-Die  { param([string] $m) Write-Host ("[machine] {0,-6} ERROR: {1}" -f "t+$(Get-Elapsed)s", $m) -ForegroundColor Red; exit 1 }

# StrictMode 2.0 throws on a reference to a property an object does not have, and most of what
# this script reads is optional. Every optional read goes through here. Same function as
# Install-Sukarfleet.ps1's, deliberately: two scripts reading the same config should read it the
# same way.
function Get-Prop {
  param($Object, [Parameter(Mandatory)] [string] $Name, $Default = $null)
  if ($null -eq $Object) { return $Default }
  if ($Object -is [Collections.IDictionary]) {
    if ($Object.Contains($Name)) { return $Object[$Name] }
    return $Default
  }
  $prop = $Object.PSObject.Properties[$Name]
  if ($null -eq $prop -or $null -eq $prop.Value) { return $Default }
  return $prop.Value
}

# Windows PowerShell 5.1 turns every stderr line of a native command into an ErrorRecord once
# stderr is merged, and $ErrorActionPreference = 'Stop' makes the first one terminating. The exit
# code is the signal; stderr is just text.
function Invoke-Native {
  param([Parameter(Mandatory)] [string] $Exe, [string[]] $Arguments = @())
  $ErrorActionPreference = 'Continue'
  $output = & $Exe @Arguments 2>&1
  return [pscustomobject]@{ Output = @($output); ExitCode = $LASTEXITCODE }
}

function Test-Elevated {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
}

# The safe.directory glob ends in *, and -like would read that * as a wildcard: "C:/AI_Agent/*"
# tested with -like matches "C:/AI_Agentsomethingelse/x" as happily as the real thing, so a
# neighbouring entry in someone's gitconfig could answer "already marked safe" for a path that is
# not. These checks always meant a literal substring, case-insensitively because Windows paths are.
function Test-ContainsText {
  param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Haystack,
        [Parameter(Mandatory)] [string] $Needle)
  if (-not $Haystack) { return $false }
  return ($Haystack.IndexOf($Needle, [StringComparison]::OrdinalIgnoreCase) -ge 0)
}

# Set-Content -Encoding UTF8 writes a byte order mark on 5.1, and a BOM in front of a JSON
# config or a gitconfig is a parse error somewhere downstream. Everything this script writes
# goes through here.
function Write-Utf8File {
  param([Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Content)
  $dir = Split-Path -Parent $Path
  if ($dir -and -not (Test-Path -LiteralPath $dir)) { [void] (New-Item -ItemType Directory -Force -Path $dir) }
  $utf8 = New-Object Text.UTF8Encoding($false)
  [IO.File]::WriteAllText($Path, $Content, $utf8)
}

function Invoke-Icacls {
  param([Parameter(Mandatory)] [string[]] $Arguments, [Parameter(Mandatory)] [string] $What)
  $r = Invoke-Native -Exe 'icacls.exe' -Arguments $Arguments
  if ($r.ExitCode -ne 0) {
    Write-Host ($r.Output | Out-String)
    Write-Die "icacls exited $($r.ExitCode) while $What. The output above says why. Nothing further was changed."
  }
}

# icacls looks every SID up before it writes it, and the virtual account's SID has no name until
# the service exists, which is after the directories it needs are made. Seen on a real machine:
# "No mapping between account names and security IDs was done", exit 1332. An access rule built
# from the raw SID goes into the DACL as bytes, so the grant works before the service is born.
# Only the DACL section is read and written; the owner is icacls' business elsewhere.
function Grant-SidAccess {
  param(
    [Parameter(Mandatory)] [string] $Path,
    [Parameter(Mandatory)] [string] $Sid,
    [Parameter(Mandatory)] [string] $Rights,
    [switch] $Inherit,
    [switch] $Soft,
    [Parameter(Mandatory)] [string] $What
  )
  try {
    $item = Get-Item -LiteralPath $Path -Force
    $sec = $item.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
    $id = New-Object Security.Principal.SecurityIdentifier($Sid)
    $flags = [Security.AccessControl.InheritanceFlags]::None
    if ($Inherit) { $flags = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit' }
    $rule = New-Object Security.AccessControl.FileSystemAccessRule(
      $id, [Security.AccessControl.FileSystemRights] $Rights, $flags,
      [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
    [void] $sec.AddAccessRule($rule)
    $item.SetAccessControl($sec)
  } catch {
    if ($Soft) { Write-Warn "could not grant $Rights on $Path to $Sid while $What : $($_.Exception.Message)"; return $false }
    Write-Die "could not grant $Rights on $Path to $Sid while $What : $($_.Exception.Message). Nothing further was changed."
  }
  return $true
}

# A Windows account name is not an SSH account name; src/pairing.ts validates the LOCAL bundle's
# sshUser against ^[a-z_][a-z0-9_-]{0,31}$ too. Same fold as Install-Sukarfleet.ps1's.
function ConvertTo-SshUserName {
  param([string] $Name)
  $s = ($Name -replace '[^A-Za-z0-9_-]', '-').ToLowerInvariant()
  if ($s -notmatch '^[a-z_]') { $s = 'u' + $s }
  if ($s.Length -gt 32) { $s = $s.Substring(0, 32) }
  if (-not $s) { $s = 'fleet' }
  return $s
}

function Remove-SecretFile {
  param([Parameter(Mandatory)] [string] $Path)
  if (-not (Test-Path -LiteralPath $Path)) { return }
  try {
    $len = (Get-Item -LiteralPath $Path).Length
    if ($len -gt 0) { [IO.File]::WriteAllBytes($Path, (New-Object byte[] $len)) }
  } catch { }
  Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
}

# ---------------------------------------------------------------------------
# Answers read from a settings file
#
# install\windows\sukarfleet.iss writes every answer it collected to a JSON file, in a directory
# it has just created and restricted, and starts this script with -SettingsFile <that file> and
# nothing else. It used to put the answers on a cmd.exe command line, where a value holding a
# double quote and an ampersand ran as a second command, elevated. A value read from the file is
# a string, a number or a boolean. Nothing evaluates it, expands it or puts it on a command line,
# and it gets the same checks afterwards as a value passed as a parameter.
#
# Everything from here to the end of this section is kept identical in Install-Sukarfleet.ps1
# and Install-MachineNode.ps1, and tests/installer-settings.test.ts fails when the two differ.
# Each script has its own $SettingsSchema, because each takes different answers.
# ---------------------------------------------------------------------------

# A control character is never part of a name, an address or a path. A newline in one is how a
# value pretends to be two lines of a log or a config file.
function Test-InstallerText {
  param([AllowEmptyString()] [string] $Text)
  return ($Text -notmatch '[\x00-\x1f\x7f]')
}

# The characters Windows refuses in a path, plus control characters. Everything else, an
# ampersand or a percent sign included, is a legal path character and is used as it is, because
# no shell ever reads it.
function Test-InstallerPath {
  param([AllowEmptyString()] [string] $Path)
  if (-not $Path) { return $true }
  return ($Path -notmatch '[\x00-\x1f\x7f"*?<>|]')
}

# Reads the settings file against a schema of name -> kind, where kind is 'string', 'string[]',
# 'bool' or 'port'. A name the schema does not list is refused, not ignored: a typo in a setting
# should not quietly install with the default. Returns @{ Answers; Problems } rather than stopping
# at the first problem, so the caller can open the log the file names before it reports anything.
function Read-InstallerSettings {
  param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [hashtable] $Schema)
  $values = @{}
  $problems = New-Object System.Collections.Generic.List[string]
  $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
  if (-not $item -or $item.PSIsContainer) {
    $problems.Add("there is no settings file at $Path")
    return @{ Answers = $values; Problems = $problems.ToArray() }
  }
  if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    $problems.Add("$Path is a link, and a settings file is only read from a plain file")
    return @{ Answers = $values; Problems = $problems.ToArray() }
  }
  if ($item.Length -gt 65536) {
    $problems.Add("$Path is larger than any settings file the installer writes")
    return @{ Answers = $values; Problems = $problems.ToArray() }
  }
  $parsed = $null
  try {
    $parsed = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($item.FullName))
  } catch {
    $problems.Add("$Path is not JSON: $($_.Exception.Message)")
    return @{ Answers = $values; Problems = $problems.ToArray() }
  }
  if (-not ($parsed -is [Management.Automation.PSCustomObject])) {
    $problems.Add("$Path must hold one JSON object")
    return @{ Answers = $values; Problems = $problems.ToArray() }
  }
  foreach ($prop in @($parsed.PSObject.Properties)) {
    $name = [string] $prop.Name
    $value = $prop.Value
    if (-not (Test-InstallerText $name) -or -not $Schema.ContainsKey($name)) {
      $problems.Add("'$name' is not a setting this script takes")
      continue
    }
    $kind = [string] $Schema[$name]
    if ($kind -eq 'bool') {
      if ($value -is [bool]) { $values[$name] = $value }
      else { $problems.Add("'$name' must be true or false") }
    } elseif ($kind -eq 'port') {
      if (($value -is [int] -or $value -is [long]) -and $value -ge 1 -and $value -le 65535) { $values[$name] = [int] $value }
      else { $problems.Add("'$name' must be a whole number from 1 to 65535") }
    } elseif ($kind -eq 'string') {
      if ($value -isnot [string]) { $problems.Add("'$name' must be a string") }
      elseif (-not (Test-InstallerText $value)) { $problems.Add("'$name' holds a control character") }
      else { $values[$name] = $value }
    } elseif ($kind -eq 'string[]') {
      $list = @()
      $ok = $true
      if ($value -is [string]) { $list = @($value) }
      elseif ($value -is [Array]) { $list = @($value) }
      else { $ok = $false }
      foreach ($entry in $list) {
        if ($entry -isnot [string] -or -not (Test-InstallerText $entry)) { $ok = $false }
      }
      if ($ok) { $values[$name] = [string[]] $list }
      else { $problems.Add("'$name' must be a string or a list of strings, with no control characters") }
    } else {
      $problems.Add("'$name' has a kind this script does not know")
    }
  }
  return @{ Answers = $values; Problems = $problems.ToArray() }
}

# Where the output of a run started from a settings file goes. Setup used to redirect it through
# cmd.exe. It is a transcript now, which records everything this script prints, a refusal
# included, and the installer reads it back to show why a run was refused. A log that cannot be
# opened costs the record, not the install, so it is a warning.
function Start-InstallerLog {
  param([Parameter(Mandatory)] [string] $Path)
  if (-not (Test-InstallerPath $Path) -or -not [IO.Path]::IsPathRooted($Path)) {
    Write-Warn 'the log path in the settings file is not a usable full path, so this run is only on screen.'
    return
  }
  try {
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { [void] (New-Item -ItemType Directory -Force -Path $dir) }
    $existing = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($existing -and (($existing.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
      Write-Warn "$Path is a link. This run is not logged through it, so it is only on screen."
      return
    }
    [void] (Start-Transcript -LiteralPath $Path -Force)
  } catch {
    Write-Warn "could not open the log at $Path : $($_.Exception.Message). The run carries on; its output is only on screen."
  }
}

# Applies a settings file to this script's parameters. -SettingsFile is passed alone: a run that
# mixed it with other parameters would have two sources for one answer and no rule for which wins.
# Assigning through Set-Variable keeps each parameter's own type and ValidateSet, so a value the
# parameter would have refused on the command line is refused here too.
function Import-InstallerSettings {
  param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [hashtable] $Schema,
        [Parameter(Mandatory)] [int] $BoundCount)
  if ($BoundCount -gt 1) {
    Write-Die '-SettingsFile carries every answer, so it is passed alone. Put the other values in the file, or leave -SettingsFile out. Nothing was installed.'
  }
  $read = Read-InstallerSettings -Path $Path -Schema $Schema
  if ($read.Answers.ContainsKey('LogFile')) { Start-InstallerLog -Path ([string] $read.Answers['LogFile']) }
  if (@($read.Problems).Count -gt 0) {
    Write-Die ("the settings file $Path was refused: " + (@($read.Problems) -join '; ') + '. Nothing was installed.')
  }
  foreach ($name in @($read.Answers.Keys)) {
    if ($name -eq 'LogFile') { continue }
    try { Set-Variable -Scope Script -Name $name -Value $read.Answers[$name] }
    catch { Write-Die "the setting '$name' in $Path was refused: $($_.Exception.Message) Nothing was installed." }
  }
}

# ---------------------------------------------------------------------------
# End of the section kept identical in both install scripts.
# ---------------------------------------------------------------------------

# The answers sukarfleet.iss writes for this script. AppDir to Adopt are the parameters of the
# same name; LogFile is where Start-InstallerLog keeps the transcript.
$SettingsSchema = @{
  AppDir             = 'string'
  MachineName        = 'string'
  Role               = 'string'
  MeshIp             = 'string'
  PeerUri            = 'string'
  MeshSecretFile     = 'string'
  ShredSecretSource  = 'bool'
  SkipMesh           = 'bool'
  SharedRoot         = 'string'
  Adopt              = 'bool'
  SkipTray           = 'bool'
  NoOpen             = 'bool'
  Preflight          = 'bool'
  SecretWillBeStaged = 'bool'
  ExcludeAccounts    = 'string[]'
  LogFile            = 'string'
}

if ($SettingsFile) {
  Import-InstallerSettings -Path $SettingsFile -Schema $SettingsSchema -BoundCount $PSBoundParameters.Count
}

# ---------------------------------------------------------------------------
# Accounts kept out of the node
#
# A machine-wide node lets every local account read the console token and write the shared root,
# because on a personal PC every account is an operator (SECURITY.md). A PC that also runs CI as
# its own local account, a GitHub Actions runner for example, has one account that is not. Every
# job it runs could read the token, drive the node, and write synced content that reaches every
# paired machine. This section keeps named local accounts out and leaves everyone else as they
# were.
#
# Each excluded account gets an explicit Deny Modify, which takes away read as well as write, on:
#   - the data folder (C:\ProgramData\sukarfleet), inherited by everything under it that inherits;
#   - the node folder, the EasyTier folder and the console token, by name;
#   - every other folder or file under the data folder whose access list does not inherit;
#   - the shared root, inherited by everything under it.
# It is also kept off the EasyTier RPC portal by WFP filters, described where that part starts
# below, because the portal is a TCP port and no access list reaches it.
# The middle two are the trap. The node folder, the EasyTier folder and the token are created
# with inheritance turned off, so a Deny on the data folder alone reaches none of them. Windows
# grants Bypass Traverse Checking to everyone, so a user can open a file by its full path
# whenever that file's own access list lets them, whatever its parent folder says.
#
# The accounts are stored by name and SID in excluded-accounts.json in the node folder, which
# only SYSTEM, Administrators and the service can read, so an upgrade applies them again.
#
# Everything from here to the end of this section is kept identical in Install-MachineNode.ps1
# and Set-ExcludedAccounts.ps1, and tests/exclude-accounts.test.ts fails when the two differ. The
# script that holds it defines Write-Note and Invoke-Native.
# ---------------------------------------------------------------------------

# Modify without SYNCHRONIZE. Windows leaves SYNCHRONIZE out of a Deny entry, so a check for the
# whole Modify mask would never find the entry it had just written.
$script:ExclusionMask = 0x000301BF

# A comma-separated list, as powershell.exe -File hands a [string[]] over, or a real list, or a
# mix of both. A Windows account name cannot contain a comma.
function Split-AccountList {
  param([AllowEmptyCollection()] [AllowEmptyString()] [string[]] $Text = @())
  $out = @()
  foreach ($part in @($Text)) {
    if ($null -eq $part) { continue }
    foreach ($name in ([string] $part -split ',')) {
      $trimmed = $name.Trim()
      if ($trimmed) { $out += $trimmed }
    }
  }
  return $out
}

# A user name, optionally behind a machine or domain name and a backslash. Windows refuses these
# characters in a user name, and a user name is at most 20 characters.
function Test-AccountNameText {
  param([AllowEmptyString()] [string] $Name)
  if ($Name -notmatch '^(?:(?:\.|[A-Za-z0-9 ._-]{1,63})\\)?([^\\\x00-\x1f\x7f"/\[\]:;|=,+*?<>@]{1,20})\z') { return $false }
  return ($Matches[1] -notmatch '^[. ]+\z')
}

# Local user accounts, name to SID. WMI answers the same under Windows PowerShell 5.1 and 7 and
# in a 32-bit process, which Get-LocalUser does not. The tests replace this function.
function Get-LocalUserSids {
  $map = @{}
  foreach ($u in @(Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop)) {
    $map[[string] $u.Name] = [string] $u.SID
  }
  return $map
}

# The SID Windows gives a name that is not a local user, or '' when it gives none. Asked so a
# refusal can say "that is SYSTEM" rather than "no such user". The tests replace this function.
function ConvertTo-AccountSid {
  param([Parameter(Mandatory)] [string] $Name)
  try {
    return (New-Object Security.Principal.NTAccount($Name)).Translate([Security.Principal.SecurityIdentifier]).Value
  } catch {
    return ''
  }
}

# The tests replace this function too.
function Get-CurrentUserSid {
  return [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}

# Why an account may not be excluded, or '' when it may. Excluding any of these would lock the node
# out of its own files, or lock out the person setting it up. -ServiceSid takes more than one SID:
# the standalone script refuses both the virtual account and the logon account the service has.
function Get-ExclusionRefusal {
  param([Parameter(Mandatory)] [string] $Sid, [AllowEmptyCollection()] [AllowEmptyString()] [string[]] $ServiceSid = @(),
        [string] $InstallerSid = '')
  if ($Sid -eq 'S-1-5-18') { return 'it is SYSTEM, which Windows and the service manager run as' }
  if (@($ServiceSid) -contains $Sid) { return 'it is the account the node service runs as' }
  if ($Sid -eq 'S-1-5-19') { return 'it is LocalService, the account the node service falls back to' }
  if ($Sid -eq 'S-1-5-20') { return 'it is NetworkService, a built-in service account' }
  if ($Sid -like 'S-1-5-80-*') { return 'it is a service account' }
  if ($Sid -eq 'S-1-5-32-544') { return 'it is the Administrators group' }
  if ($InstallerSid -and $Sid -eq $InstallerSid) { return 'it is the account running this, and it would lock you out of the node you are setting up' }
  if ($Sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+\z') { return 'it is a built-in account or group, not a user' }
  return ''
}

# Turns names into @{ Accounts = @(name and SID); Problems = @() }. Every name is checked and every
# problem is reported, so one refusal names them all. A name may carry '.\' or this machine's name
# in front; another machine's or a domain's name means an account that is not local.
function Resolve-ExcludedAccounts {
  param([AllowEmptyCollection()] [string[]] $Names = @(),
        [AllowEmptyCollection()] [AllowEmptyString()] [string[]] $ServiceSid = @(), [string] $InstallerSid = '')
  $accounts = @()
  $problems = @()
  if (@($Names).Count -eq 0) { return @{ Accounts = $accounts; Problems = $problems } }
  $locals = Get-LocalUserSids
  $seen = @{}
  foreach ($name in @($Names)) {
    if (-not (Test-AccountNameText $name)) {
      $problems += "'$name' is not a Windows account name"
      continue
    }
    $prefix = ''
    $user = $name
    $cut = $name.IndexOf('\')
    if ($cut -ge 0) {
      $prefix = $name.Substring(0, $cut)
      $user = $name.Substring($cut + 1)
    }
    $localPrefix = (-not $prefix) -or ($prefix -eq '.') -or ($env:COMPUTERNAME -and $prefix -eq $env:COMPUTERNAME)
    $sid = ''
    $isLocalUser = $false
    if ($localPrefix -and $locals.ContainsKey($user)) {
      $sid = [string] $locals[$user]
      $isLocalUser = $true
    } else {
      $lookup = $name
      if ($prefix -eq '.') { $lookup = $user }
      $sid = [string] (ConvertTo-AccountSid -Name $lookup)
    }
    if (-not $sid) {
      $problems += "'$name' is not an account on this machine"
      continue
    }
    $why = Get-ExclusionRefusal -Sid $sid -ServiceSid $ServiceSid -InstallerSid $InstallerSid
    if ($why) {
      $problems += "'$name' cannot be excluded: $why"
      continue
    }
    if (-not $isLocalUser) {
      $problems += "'$name' is not a local user account on this machine. Name a local account, such as the one a CI runner runs as"
      continue
    }
    if ($seen.ContainsKey($sid)) { continue }
    $seen[$sid] = $true
    $accounts += [pscustomobject]@{ name = $user; sid = $sid }
  }
  return @{ Accounts = $accounts; Problems = $problems }
}

# Sorts a stored or merged list for this run. An account that can never be excluded, the service
# account among them, is refused: the run fails and the list has to be fixed. One that is now the
# account running this is skipped with a warning and stays in the list, so the run does not lock
# out the person running it, and the entries go back on once someone else runs it.
function Split-ExclusionsToApply {
  param([AllowEmptyCollection()] [object[]] $Accounts = @(),
        [AllowEmptyCollection()] [AllowEmptyString()] [string[]] $ServiceSid = @(), [string] $InstallerSid = '')
  $apply = @()
  $skipped = @()
  $refused = @()
  foreach ($a in @($Accounts)) {
    $why = Get-ExclusionRefusal -Sid $a.sid -ServiceSid $ServiceSid
    if ($why) { $refused += "'$($a.name)' cannot be excluded: $why"; continue }
    $why = Get-ExclusionRefusal -Sid $a.sid -ServiceSid $ServiceSid -InstallerSid $InstallerSid
    if ($why) { $skipped += "'$($a.name)' is not applied on this run: $why"; continue }
    $apply += $a
  }
  return @{ Apply = $apply; Skipped = $skipped; Refused = $refused }
}

# The stored list. Missing means nobody is excluded. Anything in it that is not a user name and a
# local user SID is a problem, not something to skip: a list that cannot be read must not
# quietly turn into "nobody is excluded".
function Read-ExclusionList {
  param([Parameter(Mandatory)] [string] $Path)
  $accounts = @()
  $problems = @()
  if (-not (Test-Path -LiteralPath $Path)) { return @{ Accounts = $accounts; Problems = $problems } }
  $parsed = $null
  try {
    $parsed = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($Path))
  } catch {
    $problems += "$Path is not JSON: $($_.Exception.Message)"
    return @{ Accounts = $accounts; Problems = $problems }
  }
  $list = $null
  if ($parsed -is [Management.Automation.PSCustomObject] -and $parsed.PSObject.Properties['accounts']) { $list = $parsed.accounts }
  if ($null -eq $list) {
    $problems += "$Path must hold an object with an accounts list"
    return @{ Accounts = $accounts; Problems = $problems }
  }
  foreach ($entry in @($list)) {
    $name = $null
    $sid = $null
    if ($entry -is [Management.Automation.PSCustomObject]) {
      if ($entry.PSObject.Properties['name']) { $name = $entry.name }
      if ($entry.PSObject.Properties['sid']) { $sid = $entry.sid }
    }
    if (($name -is [string]) -and ($sid -is [string]) -and (Test-AccountNameText $name) -and
        ($name -notmatch '\\') -and ($sid -match '^S-1-5-21-\d+-\d+-\d+-\d+\z')) {
      $accounts += [pscustomobject]@{ name = $name; sid = $sid }
    } else {
      $problems += "$Path holds an entry that is not a user name and a local account SID"
    }
  }
  return @{ Accounts = $accounts; Problems = $problems }
}

# The stored accounts first, then any new ones, one entry per SID.
function Merge-ExcludedAccounts {
  param([AllowEmptyCollection()] [object[]] $Stored = @(), [AllowEmptyCollection()] [object[]] $Added = @())
  $out = @()
  $seen = @{}
  foreach ($a in (@($Stored) + @($Added))) {
    if ($null -eq $a -or $seen.ContainsKey([string] $a.sid)) { continue }
    $seen[[string] $a.sid] = $true
    $out += $a
  }
  return $out
}

# Written by hand rather than by ConvertTo-Json, whose layout differs between 5.1 and 7, so the
# same list is always the same bytes and an unchanged list is never rewritten.
function ConvertTo-ExclusionListText {
  param([AllowEmptyCollection()] [object[]] $Accounts = @())
  $lines = @()
  foreach ($a in @($Accounts)) {
    $n = ([string] $a.name).Replace('\', '\\').Replace('"', '\"')
    $lines += ('    { "name": "' + $n + '", "sid": "' + [string] $a.sid + '" }')
  }
  if ($lines.Count -eq 0) { return "{`n  `"accounts`": []`n}`n" }
  return "{`n  `"accounts`": [`n" + ($lines -join ",`n") + "`n  ]`n}`n"
}

# Returns $true when the file changed. An empty list removes the file.
function Write-ExclusionList {
  param([Parameter(Mandatory)] [string] $Path, [AllowEmptyCollection()] [object[]] $Accounts = @())
  if (@($Accounts).Count -eq 0) {
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force; return $true }
    return $false
  }
  $text = ConvertTo-ExclusionListText -Accounts $Accounts
  if ((Test-Path -LiteralPath $Path) -and ([IO.File]::ReadAllText($Path) -ceq $text)) { return $false }
  [IO.File]::WriteAllText($Path, $text, (New-Object Text.UTF8Encoding($false)))
  return $true
}

# The paths every excluded account is denied by name. Built with a literal backslash so the
# answer is the same on any machine the tests run on.
function Get-ExclusionTargets {
  param([Parameter(Mandatory)] [string] $DataRoot, [Parameter(Mandatory)] [string] $SharedRoot)
  $d = $DataRoot.TrimEnd('\')
  return @(
    [pscustomobject]@{ Path = $d; Container = $true }
    [pscustomobject]@{ Path = "$d\node"; Container = $true }
    [pscustomobject]@{ Path = "$d\easytier"; Container = $true }
    [pscustomobject]@{ Path = "$d\node\console-token"; Container = $false }
    [pscustomobject]@{ Path = $SharedRoot.TrimEnd('\'); Container = $true }
  )
}

# The icacls argv for one entry. A folder's entry is inherited by the files and folders in it. The
# removal takes every Deny entry for that account off that one item, which also clears an entry
# added by hand before this option existed.
function Get-ExclusionIcaclsArgs {
  param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Sid,
        [bool] $Container = $true, [switch] $Remove)
  if ($Remove) { return @($Path, '/remove:d', "*$Sid") }
  if ($Container) { return @($Path, '/deny', "*${Sid}:(OI)(CI)(M)") }
  return @($Path, '/deny', "*${Sid}:(M)")
}

# Whether the item already carries the entry this section writes. With -Any, whether it carries
# any explicit Deny entry for the account at all.
function Test-ExclusionPresent {
  param([Parameter(Mandatory)] [string] $Path, [Parameter(Mandatory)] [string] $Sid,
        [bool] $Container = $true, [switch] $Any)
  $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
  foreach ($rule in @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))) {
    if ([string] $rule.AccessControlType -ne 'Deny') { continue }
    if ($rule.IdentityReference.Value -ne $Sid) { continue }
    if ($Any) { return $true }
    if (([int] $rule.FileSystemRights -band $script:ExclusionMask) -ne $script:ExclusionMask) { continue }
    if ($Container) {
      $want = [int] [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
      if (([int] $rule.InheritanceFlags -band $want) -ne $want) { continue }
      if ([int] $rule.PropagationFlags -ne 0) { continue }
    }
    return $true
  }
  return $false
}

# Every folder and file under $Root whose access list does not inherit, which an inherited Deny
# never reaches. A link is neither listed nor entered, so the walk cannot be carried outside the
# tree it was asked about.
#
# A folder that cannot be listed, or an item whose access list cannot be read, could be exactly
# the protected item that needs an entry. So the walk does not skip it: it carries on to collect
# every such path, then throws naming them, and the caller reports failure instead of success.
function Get-ProtectedItems {
  param([Parameter(Mandatory)] [string] $Root)
  $found = @()
  $failures = @()
  $queue = New-Object System.Collections.Generic.Queue[string]
  $queue.Enqueue($Root)
  while ($queue.Count -gt 0) {
    $dir = $queue.Dequeue()
    $children = @()
    $listErrors = @()
    try {
      $children = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue -ErrorVariable listErrors)
    } catch {
      $failures += "$dir (could not list it: $($_.Exception.Message))"
      continue
    }
    foreach ($e in @($listErrors)) { $failures += "$dir (could not list all of it: $($e.Exception.Message))" }
    foreach ($child in $children) {
      if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
      $acl = $null
      try { $acl = Get-Acl -LiteralPath $child.FullName -ErrorAction Stop }
      catch { $failures += "$($child.FullName) (could not read its access list: $($_.Exception.Message))" }
      if ($acl -and $acl.AreAccessRulesProtected) {
        $found += [pscustomobject]@{ Path = $child.FullName; Container = [bool] $child.PSIsContainer }
      }
      if ($child.PSIsContainer) { $queue.Enqueue($child.FullName) }
    }
  }
  if ($failures.Count -gt 0) {
    $more = ''
    if ($failures.Count -gt 10) { $more = "; and $($failures.Count - 10) more" }
    throw ("could not read everything under $Root, so a protected item there could be left without a deny entry: " +
      (@($failures | Select-Object -First 10) -join '; ') + $more)
  }
  return $found
}

# Everything one account is denied on: the named targets that exist, then every protected item
# under the data folder, each path once. A target that does not exist yet is left out: the
# EasyTier folder appears only once the mesh is installed, and the installer runs this again
# after that.
function Get-ExclusionItems {
  param([Parameter(Mandatory)] [string] $DataRoot, [Parameter(Mandatory)] [string] $SharedRoot)
  $items = @()
  $seen = @{}
  $all = @(Get-ExclusionTargets -DataRoot $DataRoot -SharedRoot $SharedRoot)
  if (Test-Path -LiteralPath $DataRoot) { $all += @(Get-ProtectedItems -Root $DataRoot) }
  foreach ($t in $all) {
    if ($seen.ContainsKey($t.Path)) { continue }
    $seen[$t.Path] = $true
    if (Test-Path -LiteralPath $t.Path) { $items += $t }
  }
  return $items
}

# Adds the Deny entries. One already in place is left alone, so a second run writes nothing.
# Returns the number of entries written. Throws on the first icacls failure, and before writing
# anything when the walk under the data folder could not read everything.
function Set-AccountExclusions {
  param([AllowEmptyCollection()] [object[]] $Accounts = @(),
        [Parameter(Mandatory)] [string] $DataRoot, [Parameter(Mandatory)] [string] $SharedRoot)
  $written = 0
  if (@($Accounts).Count -eq 0) { return $written }
  $items = @(Get-ExclusionItems -DataRoot $DataRoot -SharedRoot $SharedRoot)
  foreach ($a in @($Accounts)) {
    foreach ($t in $items) {
      if (Test-ExclusionPresent -Path $t.Path -Sid $a.sid -Container $t.Container) { continue }
      $r = Invoke-Native -Exe 'icacls.exe' -Arguments (Get-ExclusionIcaclsArgs -Path $t.Path -Sid $a.sid -Container $t.Container)
      if ($r.ExitCode -ne 0) {
        throw "icacls exited $($r.ExitCode) while denying $($a.name) on $($t.Path): $(($r.Output | Out-String).Trim())"
      }
      Write-Note "  denied $($a.name) on $($t.Path)"
      $written++
    }
  }
  return $written
}

# Takes the Deny entries off again. Returns the number of items changed. Throws on the first
# icacls failure, and before changing anything when the walk could not read everything.
function Remove-AccountExclusions {
  param([AllowEmptyCollection()] [object[]] $Accounts = @(),
        [Parameter(Mandatory)] [string] $DataRoot, [Parameter(Mandatory)] [string] $SharedRoot)
  $changed = 0
  if (@($Accounts).Count -eq 0) { return $changed }
  $items = @(Get-ExclusionItems -DataRoot $DataRoot -SharedRoot $SharedRoot)
  foreach ($a in @($Accounts)) {
    foreach ($t in $items) {
      if (-not (Test-ExclusionPresent -Path $t.Path -Sid $a.sid -Container $t.Container -Any)) { continue }
      $r = Invoke-Native -Exe 'icacls.exe' -Arguments (Get-ExclusionIcaclsArgs -Path $t.Path -Sid $a.sid -Container $t.Container -Remove)
      if ($r.ExitCode -ne 0) {
        throw "icacls exited $($r.ExitCode) while lifting the entry for $($a.name) on $($t.Path): $(($r.Output | Out-String).Trim())"
      }
      Write-Note "  lifted the entry for $($a.name) on $($t.Path)"
      $changed++
    }
  }
  return $changed
}

# ---------------------------------------------------------------------------
# The EasyTier RPC portal
#
# EasyTier serves a management portal on loopback, 127.0.0.1:15888 by default, and the portal asks
# for no credentials. Any local account can point easytier-cli at it: "node config" prints the
# mesh's network secret, and the connector, port-forward, whitelist and credential commands change
# the mesh. A Deny entry on a file does nothing here, because this is a TCP connection, and Windows
# Defender Firewall rules do not filter loopback. The Windows Filtering Platform (WFP) does.
#
# Two persistent WFP filters per address family, at FWPM_LAYER_ALE_AUTH_CONNECT_V4 and _V6, both on
# loopback connections (to 127.0.0.1, ::1 or any of this machine's own addresses) to the portal's
# port:
#   - a PERMIT at the higher weight, for a process whose token passes an access check against a
#     descriptor that denies every excluded account and then allows Everyone and the two app
#     package groups;
#   - a BLOCK below it with no user condition, for everything the permit did not let through.
# A filter that matched on the excluded account instead would be an allow entry for that SID, and
# an allow entry does not match a SID that is marked deny-only. Any standard user can start a child
# from a restricted copy of its own token with its user SID deny-only, without a privilege, and
# that child would no longer match. A deny entry does match a deny-only SID, so here that child
# fails the permit and falls to the block. So does a token that disables Everyone, or adds
# restricting SIDs. Everyone else passes the permit: the node service, SYSTEM, administrators, and
# the other local accounts, including their app container processes.
#
# The filters live under their own provider and sublayer, "sukarfleet excluded accounts", with fixed
# keys, so nothing else that manages WFP filters deletes them, and they stay across a restart of the
# services and of the machine. They are rewritten together in one WFP transaction whenever the list
# or the port changes, so there is no moment with the block in place and the permit missing, which
# would lock the node out of its own mesh. The permit's description names the excluded SIDs and the
# port, so a run with nothing new writes nothing. An earlier version of this section wrote one block
# filter per account, keyed by the account's RID; those are deleted in the same transaction.
#
# The port is read from how the installer registered EasyTier: the -r argument on the mesh
# service's command line, or the configured rpcAddr when the service is not there yet.
# ---------------------------------------------------------------------------

$script:RpcBlockProvider = '14d06c5d-8e1b-41b7-8ea1-e9a48d819d76'
$script:RpcBlockSubLayer = 'ae0b7c7d-2c0a-4f2b-a38a-888067615881'
$script:RpcBlockKeyPrefix = '74649eda-0efc-44b5-87be-'
$script:RpcBlockName = 'sukarfleet excluded accounts'
$script:RpcBlockLayers = @(
  [pscustomobject]@{ Family = 'IPv4'; Permit = 'a00400000000'; Block = 'b00400000000'; Legacy = '0004'; Layer = 'c38d57d1-05a7-4c33-904f-7fbceee60e82' }
  [pscustomobject]@{ Family = 'IPv6'; Permit = 'a00600000000'; Block = 'b00600000000'; Legacy = '0006'; Layer = '4a72393b-319f-44bc-84c3-ba54dcb3b6b4' }
)
# Allowed after the excluded accounts are denied: Everyone, ALL APPLICATION PACKAGES and ALL
# RESTRICTED APPLICATION PACKAGES. An app container token passes an access check only when the
# descriptor also allows its package group.
$script:RpcPermitGroups = @('S-1-1-0', 'S-1-15-2-1', 'S-1-15-2-2')

# The address after -r or --rpc-portal on a service command line, or '' when there is none.
function Get-RpcPortalAddress {
  param([AllowEmptyString()] [string] $CommandLine)
  if ($CommandLine -match '(?:^|\s)(?:-r|--rpc-portal)(?:=|\s+)"?([^\s"]+)') { return $Matches[1] }
  return ''
}

# The port in an RPC portal address: '127.0.0.1:15888', '[::1]:15888' or a bare '15888'. 0 when
# there is no fixed port, as for '0', which makes EasyTier pick one at random.
function ConvertTo-RpcPortalPort {
  param([AllowEmptyString()] [string] $Address)
  $a = $Address.Trim()
  $p = 0
  if ($a -match '^\d{1,5}\z') { $p = [int] $a }
  elseif ($a -match ':(\d{1,5})\z') { $p = [int] $Matches[1] }
  if ($p -lt 1 -or $p -gt 65535) { return 0 }
  return $p
}

# A service's command line as the service manager starts it, or '' when there is no such service.
# The tests replace this function.
function Get-ServiceCommandLine {
  param([Parameter(Mandatory)] [string] $Name)
  $key = $null
  try { $key = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -Name 'ImagePath' -ErrorAction SilentlyContinue }
  catch { return '' }
  if ($key -and $key.PSObject.Properties['ImagePath']) { return [string] $key.ImagePath }
  return ''
}

# @{ Port; Source; Problem }. The mesh service's own -r argument wins, because that is where the
# portal really listens. The configured address is the answer when the service is not registered
# yet, or was registered without -r.
function Resolve-RpcPortalPort {
  param([Parameter(Mandatory)] [string] $ServiceName, [AllowEmptyString()] [string] $ConfiguredAddr = '')
  $cmd = Get-ServiceCommandLine -Name $ServiceName
  $addr = ''
  if ($cmd) { $addr = Get-RpcPortalAddress -CommandLine $cmd }
  if ($addr) {
    $port = ConvertTo-RpcPortalPort -Address $addr
    if ($port -eq 0) { return @{ Port = 0; Source = ''; Problem = "the '$ServiceName' service serves its RPC portal on '$addr', which is not a fixed port, so it cannot be blocked by port" } }
    return @{ Port = $port; Source = "the -r argument of the '$ServiceName' service"; Problem = '' }
  }
  $port = ConvertTo-RpcPortalPort -Address $ConfiguredAddr
  if ($port -eq 0) { return @{ Port = 0; Source = ''; Problem = "the configured EasyTier RPC address '$ConfiguredAddr' is not a fixed port, so it cannot be blocked by port" } }
  return @{ Port = $port; Source = "the configured EasyTier RPC address $ConfiguredAddr"; Problem = '' }
}

# The accounts' SIDs, each once, in a fixed order, so the same list always gives the same filters.
function Get-RpcBlockSids {
  param([AllowEmptyCollection()] [object[]] $Accounts = @())
  $seen = @{}
  $out = New-Object System.Collections.Generic.List[string]
  foreach ($a in @($Accounts)) {
    if ($null -eq $a) { continue }
    $sid = [string] $a.sid
    if (-not $sid -or $seen.ContainsKey($sid)) { continue }
    $seen[$sid] = $true
    $out.Add($sid)
  }
  $sorted = $out.ToArray()
  [Array]::Sort($sorted, [StringComparer]::Ordinal)
  return $sorted
}

# The descriptor the permit's FWPM_CONDITION_ALE_USER_ID matches against. A process matches when an
# access check against it grants FWP_ACTRL_MATCH_FILTER, the CC right. The deny entries come first,
# as an access check reads them in order.
function Get-RpcPermitSddl {
  param([Parameter(Mandatory)] [string[]] $Sids)
  $deny = (@($Sids) | ForEach-Object { "(D;;CC;;;$_)" }) -join ''
  $allow = ($script:RpcPermitGroups | ForEach-Object { "(A;;CC;;;$_)" }) -join ''
  return "O:SYG:SYD:$deny$allow"
}

# The four filters for this list and port: the two permits, then the two blocks.
function Get-RpcBlockTargets {
  param([Parameter(Mandatory)] [string[]] $Sids, [Parameter(Mandatory)] [int] $Port)
  $sddl = Get-RpcPermitSddl -Sids $Sids
  $permits = @()
  $blocks = @()
  foreach ($l in $script:RpcBlockLayers) {
    $permits += [pscustomobject]@{
      Key = $script:RpcBlockKeyPrefix + $l.Permit; Layer = $l.Layer; Family = $l.Family; Permit = $true; Weight = 15; Sddl = $sddl
      Name = "$($script:RpcBlockName): EasyTier RPC portal, everyone else may connect ($($l.Family))"
      Description = "Lets every process except those of $(@($Sids) -join ', ') connect to loopback port $Port, the EasyTier RPC portal"
    }
    $blocks += [pscustomobject]@{
      Key = $script:RpcBlockKeyPrefix + $l.Block; Layer = $l.Layer; Family = $l.Family; Permit = $false; Weight = 1; Sddl = ''
      Name = "$($script:RpcBlockName): EasyTier RPC portal, blocked ($($l.Family))"
      Description = "Blocks every connection to loopback port $Port, the EasyTier RPC portal, that the permit above it did not let through"
    }
  }
  return @($permits + $blocks)
}

# The keys of the four filters, whatever list and port they were written for.
function Get-RpcBlockKeys {
  $out = @()
  foreach ($l in $script:RpcBlockLayers) { $out += @(($script:RpcBlockKeyPrefix + $l.Permit), ($script:RpcBlockKeyPrefix + $l.Block)) }
  return $out
}

# The keys an earlier version of this section gave its one block filter per account.
function Get-RpcLegacyKeys {
  param([AllowEmptyCollection()] [string[]] $Sids = @())
  $out = @()
  foreach ($sid in @($Sids)) {
    $rid = [uint32] ($sid.Substring($sid.LastIndexOf('-') + 1))
    foreach ($l in $script:RpcBlockLayers) { $out += ('{0}{1}{2:x8}' -f $script:RpcBlockKeyPrefix, $l.Legacy, $rid) }
  }
  return $out
}

$script:WfpSource = @'
using System;
using System.Runtime.InteropServices;

namespace Sukarfleet {
  // One filter to add: a permit, with the user condition, or a block, without one.
  public class RpcFilterSpec {
    public Guid Key; public Guid Layer; public string Name; public string Description;
    public bool Permit; public byte Weight; public ushort Port; public byte[] UserSd;
  }

  public static class RpcPortalWfp {
    [StructLayout(LayoutKind.Sequential)] struct DisplayData { public IntPtr name; public IntPtr description; }
    [StructLayout(LayoutKind.Sequential)] struct ByteBlob { public uint size; public IntPtr data; }
    [StructLayout(LayoutKind.Sequential)] struct Provider {
      public Guid providerKey; public DisplayData displayData; public uint flags; public ByteBlob providerData; public IntPtr serviceName;
    }
    [StructLayout(LayoutKind.Sequential)] struct SubLayer {
      public Guid subLayerKey; public DisplayData displayData; public uint flags; public IntPtr providerKey; public ByteBlob providerData; public ushort weight;
    }
    [StructLayout(LayoutKind.Sequential)] struct Value { public uint type; public IntPtr value; }
    [StructLayout(LayoutKind.Sequential)] struct Condition { public Guid fieldKey; public uint matchType; public Value conditionValue; }
    [StructLayout(LayoutKind.Sequential)] struct Action { public uint type; public Guid filterType; }
    [StructLayout(LayoutKind.Sequential)] struct Filter {
      public Guid filterKey; public DisplayData displayData; public uint flags; public IntPtr providerKey; public ByteBlob providerData;
      public Guid layerKey; public Guid subLayerKey; public Value weight; public uint numFilterConditions; public IntPtr filterCondition;
      public Action action; public ulong providerContext0; public ulong providerContext1; public IntPtr reserved; public ulong filterId;
      public Value effectiveWeight;
    }

    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineOpen0(IntPtr serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderAdd0(IntPtr engine, ref Provider provider, IntPtr sd);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmProviderDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerAdd0(IntPtr engine, ref SubLayer subLayer, IntPtr sd);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterAdd0(IntPtr engine, ref Filter filter, IntPtr sd, out ulong id);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport("fwpuclnt.dll")] static extern uint FwpmFilterGetByKey0(IntPtr engine, ref Guid key, out IntPtr filter);
    [DllImport("fwpuclnt.dll")] static extern void FwpmFreeMemory0(ref IntPtr p);

    const uint RPC_C_AUTHN_WINNT = 10;
    const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;
    const uint FWP_E_PROVIDER_NOT_FOUND = 0x80320005;
    const uint FWP_E_SUBLAYER_NOT_FOUND = 0x80320007;
    const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    const uint FWP_E_IN_USE = 0x8032000A;
    const uint FLAG_PERSISTENT = 0x1;
    const uint FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT = 0x8;
    const uint FWP_UINT8 = 1;
    const uint FWP_UINT16 = 2;
    const uint FWP_UINT32 = 3;
    const uint FWP_SECURITY_DESCRIPTOR_TYPE = 14;
    const uint FWP_MATCH_EQUAL = 0;
    const uint FWP_MATCH_FLAGS_ALL_SET = 6;
    const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x1;
    const uint FWP_ACTION_BLOCK = 0x1001;
    const uint FWP_ACTION_PERMIT = 0x1002;
    static readonly Guid CONDITION_IP_REMOTE_PORT = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    static readonly Guid CONDITION_FLAGS = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
    static readonly Guid CONDITION_ALE_USER_ID = new Guid("af043a0a-b34d-4f86-979c-c90371af6e66");

    static void Check(uint rc, string what) {
      if (rc != 0) { throw new InvalidOperationException(string.Format("{0} failed with WFP error 0x{1:X8}", what, rc)); }
    }

    static IntPtr Open() {
      IntPtr engine;
      Check(FwpmEngineOpen0(IntPtr.Zero, RPC_C_AUTHN_WINNT, IntPtr.Zero, IntPtr.Zero, out engine), "opening the filter engine");
      return engine;
    }

    // The description of the filter with this key, or null when there is none.
    public static string GetFilterDescription(Guid key) {
      IntPtr engine = Open();
      try {
        IntPtr p;
        uint rc = FwpmFilterGetByKey0(engine, ref key, out p);
        if (rc == FWP_E_FILTER_NOT_FOUND) { return null; }
        Check(rc, "reading filter " + key);
        try {
          Filter f = (Filter) Marshal.PtrToStructure(p, typeof(Filter));
          string d = Marshal.PtrToStringUni(f.displayData.description);
          return d == null ? "" : d;
        } finally { FwpmFreeMemory0(ref p); }
      } finally { FwpmEngineClose0(engine); }
    }

    // In one transaction: the provider and sublayer when there is anything to add, then every
    // filter in deleteKeys deleted, then every filter in adds added. Either all of it happens or
    // none of it does. Returns how many of deleteKeys existed.
    public static int Apply(Guid providerKey, Guid subLayerKey, string containerName, string[] deleteKeys, RpcFilterSpec[] adds) {
      IntPtr engine = Open();
      var allocated = new System.Collections.Generic.List<IntPtr>();
      Func<string, IntPtr> str = delegate (string s) { IntPtr x = Marshal.StringToHGlobalUni(s); allocated.Add(x); return x; };
      Func<int, IntPtr> mem = delegate (int n) { IntPtr x = Marshal.AllocHGlobal(n); allocated.Add(x); return x; };
      bool open = false;
      int deleted = 0;
      try {
        Check(FwpmTransactionBegin0(engine, 0), "starting a WFP transaction");
        open = true;

        IntPtr providerKeyPtr = mem(16);
        Marshal.StructureToPtr(providerKey, providerKeyPtr, false);

        if (adds.Length > 0) {
          Provider prov = new Provider();
          prov.providerKey = providerKey;
          prov.displayData.name = str(containerName);
          prov.displayData.description = str("Filters sukarfleet adds for local accounts kept out of the node");
          prov.flags = FLAG_PERSISTENT;
          uint prc = FwpmProviderAdd0(engine, ref prov, IntPtr.Zero);
          if (prc != FWP_E_ALREADY_EXISTS) { Check(prc, "adding the WFP provider"); }

          SubLayer sub = new SubLayer();
          sub.subLayerKey = subLayerKey;
          sub.displayData.name = str(containerName);
          sub.displayData.description = str("Keeps the local accounts kept out of the sukarfleet node off the EasyTier RPC portal");
          sub.flags = FLAG_PERSISTENT;
          sub.providerKey = providerKeyPtr;
          sub.weight = 0xFFFF;
          uint src = FwpmSubLayerAdd0(engine, ref sub, IntPtr.Zero);
          if (src != FWP_E_ALREADY_EXISTS) { Check(src, "adding the WFP sublayer"); }
        }

        foreach (string k in deleteKeys) {
          Guid key = new Guid(k);
          uint rc = FwpmFilterDeleteByKey0(engine, ref key);
          if (rc == FWP_E_FILTER_NOT_FOUND) { continue; }
          Check(rc, "deleting filter " + key);
          deleted++;
        }

        int condSize = Marshal.SizeOf(typeof(Condition));
        foreach (RpcFilterSpec s in adds) {
          int count = s.UserSd == null ? 2 : 3;
          Condition[] conds = new Condition[count];
          conds[0].fieldKey = CONDITION_IP_REMOTE_PORT;
          conds[0].matchType = FWP_MATCH_EQUAL;
          conds[0].conditionValue.type = FWP_UINT16;
          conds[0].conditionValue.value = new IntPtr((int) s.Port);
          conds[1].fieldKey = CONDITION_FLAGS;
          conds[1].matchType = FWP_MATCH_FLAGS_ALL_SET;
          conds[1].conditionValue.type = FWP_UINT32;
          conds[1].conditionValue.value = new IntPtr((int) FWP_CONDITION_FLAG_IS_LOOPBACK);
          if (s.UserSd != null) {
            IntPtr sdPtr = mem(s.UserSd.Length);
            Marshal.Copy(s.UserSd, 0, sdPtr, s.UserSd.Length);
            IntPtr blobPtr = mem(Marshal.SizeOf(typeof(ByteBlob)));
            ByteBlob blob = new ByteBlob();
            blob.size = (uint) s.UserSd.Length;
            blob.data = sdPtr;
            Marshal.StructureToPtr(blob, blobPtr, false);
            conds[2].fieldKey = CONDITION_ALE_USER_ID;
            conds[2].matchType = FWP_MATCH_EQUAL;
            conds[2].conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
            conds[2].conditionValue.value = blobPtr;
          }
          IntPtr condPtr = mem(condSize * count);
          for (int i = 0; i < count; i++) {
            Marshal.StructureToPtr(conds[i], new IntPtr(condPtr.ToInt64() + (long) (i * condSize)), false);
          }

          Filter f = new Filter();
          f.filterKey = s.Key;
          f.displayData.name = str(s.Name);
          f.displayData.description = str(s.Description);
          // The block is final, so a permit in a lower sublayer cannot undo it. The permit is not,
          // so a block that another program adds in a lower sublayer still applies.
          f.flags = s.Permit ? FLAG_PERSISTENT : (FLAG_PERSISTENT | FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT);
          f.providerKey = providerKeyPtr;
          f.layerKey = s.Layer;
          f.subLayerKey = subLayerKey;
          f.weight.type = FWP_UINT8;
          f.weight.value = new IntPtr((int) s.Weight);
          f.numFilterConditions = (uint) count;
          f.filterCondition = condPtr;
          f.action.type = s.Permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
          ulong id;
          Check(FwpmFilterAdd0(engine, ref f, IntPtr.Zero, out id), "adding filter " + s.Key);
        }

        Check(FwpmTransactionCommit0(engine), "committing the WFP transaction");
        open = false;
        return deleted;
      } finally {
        if (open) { FwpmTransactionAbort0(engine); }
        FwpmEngineClose0(engine);
        foreach (IntPtr x in allocated) { Marshal.FreeHGlobal(x); }
      }
    }

    // Deletes the sublayer, then the provider, unless something still uses them. True when both
    // are gone afterwards.
    public static bool DeleteContainer(Guid providerKey, Guid subLayerKey) {
      IntPtr engine = Open();
      try {
        uint rc = FwpmSubLayerDeleteByKey0(engine, ref subLayerKey);
        if (rc == FWP_E_IN_USE) { return false; }
        if (rc != FWP_E_SUBLAYER_NOT_FOUND) { Check(rc, "deleting the WFP sublayer"); }
        rc = FwpmProviderDeleteByKey0(engine, ref providerKey);
        if (rc == FWP_E_IN_USE) { return false; }
        if (rc != FWP_E_PROVIDER_NOT_FOUND) { Check(rc, "deleting the WFP provider"); }
        return true;
      } finally { FwpmEngineClose0(engine); }
    }

    // The sizes of the native structures in this process, so the tests can check the layout:
    // FWPM_PROVIDER0, FWPM_SUBLAYER0, FWPM_FILTER_CONDITION0 and FWPM_FILTER0.
    public static int[] Sizes() {
      return new int[] { Marshal.SizeOf(typeof(Provider)), Marshal.SizeOf(typeof(SubLayer)),
                         Marshal.SizeOf(typeof(Condition)), Marshal.SizeOf(typeof(Filter)) };
    }
  }
}
'@

# Compiles the interop once per process. Only the WFP calls below need it, and the tests replace
# those, so the section loads on a machine that has no fwpuclnt.dll.
function Initialize-WfpInterop {
  if (-not ('Sukarfleet.RpcPortalWfp' -as [type])) { Add-Type -TypeDefinition $script:WfpSource -Language CSharp }
}

# The description of the filter under this key, or $null when there is none. The tests replace
# this function, Invoke-RpcBlockTransaction and Remove-RpcBlockContainer.
function Get-RpcBlockFilterDescription {
  param([Parameter(Mandatory)] [string] $Key)
  Initialize-WfpInterop
  return [Sukarfleet.RpcPortalWfp]::GetFilterDescription([guid] $Key)
}

# Deletes the filters under -Delete and adds the -Add targets, in one WFP transaction. Returns how
# many of -Delete existed.
function Invoke-RpcBlockTransaction {
  param([AllowEmptyCollection()] [string[]] $Delete = @(), [AllowEmptyCollection()] [object[]] $Add = @(), [int] $Port = 0)
  Initialize-WfpInterop
  $specs = New-Object System.Collections.Generic.List[Sukarfleet.RpcFilterSpec]
  foreach ($t in @($Add)) {
    $s = New-Object Sukarfleet.RpcFilterSpec
    $s.Key = [guid] $t.Key
    $s.Layer = [guid] $t.Layer
    $s.Name = $t.Name
    $s.Description = $t.Description
    $s.Permit = [bool] $t.Permit
    $s.Weight = [byte] $t.Weight
    $s.Port = [uint16] $Port
    if ($t.Sddl) {
      $sd = New-Object Security.AccessControl.RawSecurityDescriptor($t.Sddl)
      $bytes = New-Object byte[] ($sd.BinaryLength)
      $sd.GetBinaryForm($bytes, 0)
      $s.UserSd = $bytes
    }
    $specs.Add($s)
  }
  return [Sukarfleet.RpcPortalWfp]::Apply([guid] $script:RpcBlockProvider, [guid] $script:RpcBlockSubLayer, $script:RpcBlockName,
    [string[]] @($Delete), $specs.ToArray())
}

function Remove-RpcBlockContainer {
  Initialize-WfpInterop
  return [Sukarfleet.RpcPortalWfp]::DeleteContainer([guid] $script:RpcBlockProvider, [guid] $script:RpcBlockSubLayer)
}

# Whether the four filters are there, written for exactly these accounts and this port.
function Test-RpcPortalBlocks {
  param([AllowEmptyCollection()] [object[]] $Accounts = @(), [Parameter(Mandatory)] [int] $Port)
  $sids = @(Get-RpcBlockSids -Accounts $Accounts)
  if ($sids.Count -eq 0) { return $false }
  foreach ($t in @(Get-RpcBlockTargets -Sids $sids -Port $Port)) {
    if ([string] (Get-RpcBlockFilterDescription -Key $t.Key) -cne $t.Description) { return $false }
  }
  return $true
}

# Keeps -Accounts, the whole list, off the portal on -Port. When the filters already say exactly
# that, and no filter of the earlier per-account kind is left for these accounts or the -Lifted
# ones, nothing is written. Otherwise all four filters are rewritten, and the per-account ones
# deleted, in one transaction. Returns the number of filters written.
function Set-RpcPortalBlocks {
  param([AllowEmptyCollection()] [object[]] $Accounts = @(), [Parameter(Mandatory)] [int] $Port,
        [AllowEmptyCollection()] [object[]] $Lifted = @())
  $sids = @(Get-RpcBlockSids -Accounts $Accounts)
  if ($sids.Count -eq 0) { throw 'no account to keep off the EasyTier RPC portal; take the filters off instead' }
  $targets = @(Get-RpcBlockTargets -Sids $sids -Port $Port)
  $legacy = @(Get-RpcLegacyKeys -Sids @(Get-RpcBlockSids -Accounts (@($Accounts) + @($Lifted))) |
    Where-Object { $null -ne (Get-RpcBlockFilterDescription -Key $_) })
  $stale = @($targets | Where-Object { [string] (Get-RpcBlockFilterDescription -Key $_.Key) -cne $_.Description })
  if ($stale.Count -eq 0 -and $legacy.Count -eq 0) { return 0 }
  try { [void] (Invoke-RpcBlockTransaction -Delete (@($targets | ForEach-Object { $_.Key }) + $legacy) -Add $targets -Port $Port) }
  catch { throw "could not write the EasyTier RPC portal filters: $($_.Exception.Message)" }
  $names = @($Accounts | ForEach-Object { $_.name }) -join ', '
  Write-Note "  kept $names off the EasyTier RPC portal on port $Port (a permit and a block filter for IPv4 and IPv6)"
  if ($legacy.Count -gt 0) { Write-Note "  deleted $($legacy.Count) per-account filters an earlier version wrote" }
  return $targets.Count
}

# Takes every filter off, the four and any per-account ones left for -Accounts, in one
# transaction, then the provider and sublayer. For when no account is kept out any more. Returns
# the number of filters deleted.
function Remove-RpcPortalBlocks {
  param([AllowEmptyCollection()] [object[]] $Accounts = @())
  $keys = @(Get-RpcBlockKeys) + @(Get-RpcLegacyKeys -Sids @(Get-RpcBlockSids -Accounts $Accounts))
  $deleted = 0
  try { $deleted = [int] (Invoke-RpcBlockTransaction -Delete $keys -Add @()) }
  catch { throw "could not take the EasyTier RPC portal filters off: $($_.Exception.Message)" }
  if ($deleted -gt 0) { Write-Note "  took the EasyTier RPC portal filters off ($deleted)" }
  [void] (Remove-RpcBlockContainer)
  return $deleted
}

# ---------------------------------------------------------------------------
# End of the section kept identical in Install-MachineNode.ps1 and Set-ExcludedAccounts.ps1.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Paths. Every one of them is machine-wide: nothing this script writes lives in a profile,
# because a profile is not mounted when the service starts at boot.
# ---------------------------------------------------------------------------

$ServiceId    = 'sukarfleet-node'
$TaskName     = 'sukarfleet'

$ProgramRoot  = Join-Path $env:ProgramFiles 'sukarfleet'
$BunDir       = Join-Path $ProgramRoot 'bun'
$BunExe       = Join-Path $BunDir 'bun.exe'
$WinSwExe     = Join-Path $ProgramRoot 'sukarfleet-node.exe'
$WinSwXml     = Join-Path $ProgramRoot 'sukarfleet-node.xml'
$TrayExe      = Join-Path $ProgramRoot 'sukarfleet-tray.exe'

$DataRoot     = Join-Path $env:ProgramData 'sukarfleet'
$NodeDir      = Join-Path $env:ProgramData 'sukarfleet\node'
$StateDir     = Join-Path $NodeDir 'state'
$SecretsDir   = Join-Path $NodeDir 'secrets'
$LogDir       = Join-Path $NodeDir 'logs'
$TmpDir       = Join-Path $NodeDir 'tmp'
$NoHooksDir   = Join-Path $NodeDir 'no-hooks'
$ConfigFile   = Join-Path $NodeDir 'config.json'
$TokenFile    = Join-Path $NodeDir 'console-token'
$ServiceGitConfig = Join-Path $NodeDir 'gitconfig'
$NodeSshKey   = Join-Path $NodeDir 'id_sukarfleet_ed25519'
$NodeAuthKeys = Join-Path $NodeDir 'authorized_keys'
$NodeMachineKey = Join-Path $NodeDir 'machine-key.json'
$StagedSecret = Join-Path $StateDir 'pending-easytier-secret'
$TaskBackup   = Join-Path $NodeDir 'adopted-task-sukarfleet.xml'
$ExclusionList = Join-Path $NodeDir 'excluded-accounts.json'
# Where adoption stages the files it has to READ out of the profile rather than copy into place.
# Under the node directory, so it carries the node directory's ACL and not the profile's.
$AdoptStage   = Join-Path $TmpDir 'adopt'

$SystemGitConfig = Join-Path $env:ProgramData 'Git\config'
$HklmRunKey   = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
$RunValueName = 'sukarfleet-tray'

$MeshCli      = Join-Path $env:ProgramFiles 'EasyTier\easytier-cli.exe'

# Well-known SIDs rather than names. BUILTIN\Users is "Utilisateurs" on a French Windows and
# icacls takes the local spelling, so a name here is a machine this refuses to install on.
$SidSystem    = 'S-1-5-18'
$SidAdmins    = 'S-1-5-32-544'
$SidUsers     = 'S-1-5-32-545'
$SidLocalSvc  = 'S-1-5-19'

$SafeDirectoryGlob = ($SharedRoot -replace '\\', '/') + '/*'

$PeerList = @($PeerUri -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$ExcludeList = @(Split-AccountList $ExcludeAccounts)

# ---------------------------------------------------------------------------
# Source tree
# ---------------------------------------------------------------------------

function Resolve-AppDir {
  if ($AppDir) {
    if (-not (Test-Path -LiteralPath (Join-Path $AppDir 'src\node.ts'))) {
      Write-Die "-AppDir $AppDir does not look like a sukarfleet tree: there is no src\node.ts in it."
    }
    return (Resolve-Path -LiteralPath $AppDir).Path.TrimEnd('\')
  }
  $here = Split-Path -Parent $PSCommandPath
  $guess = (Resolve-Path (Join-Path $here '..\..')).Path.TrimEnd('\')
  if (Test-Path -LiteralPath (Join-Path $guess 'src\node.ts')) { return $guess }
  Write-Die 'cannot find the sukarfleet source. Pass -AppDir <dir>, or put this script back in the checkout''s install\windows folder.'
}

# ---------------------------------------------------------------------------
# Identities
# ---------------------------------------------------------------------------

# The virtual account's SID exists whether or not the service does -- Windows derives it from
# the service name -- and sc.exe will print it either way, which is the only way to get it
# before the service is registered.
function Get-ServiceAccountSid {
  param([Parameter(Mandatory)] [string] $Account)
  if ($Account -match '^(NT AUTHORITY\\)?LocalService$') { return $SidLocalSvc }
  if ($Account -match '^NT SERVICE\\(.+)$') {
    $name = $Matches[1]
    $r = Invoke-Native -Exe 'sc.exe' -Arguments @('showsid', $name)
    foreach ($line in $r.Output) {
      $s = [string] $line
      if ($s -match 'S-1-5-80-[0-9-]+') { return $Matches[0] }
    }
    Write-Die "could not work out the SID of the service account '$Account' (sc.exe showsid $name printed nothing usable). Re-run with -ServiceAccount LocalService."
  }
  try {
    return (New-Object Security.Principal.NTAccount($Account)).Translate(
      [Security.Principal.SecurityIdentifier]).Value
  } catch {
    Write-Die "'$Account' is not an account this machine knows: $($_.Exception.Message)"
  }
}

# ---------------------------------------------------------------------------
# Adoption: the half that only reads
#
# Everything in this section answers questions about the per-user node being adopted and writes
# nothing outside the staging directory it is handed. It sits above the refusals below because
# the refusals call it: a -Preflight pass takes the entire adoption plan without touching this
# machine, and the real run takes the same plan, from the same function, immediately before the
# step that stops the old node.
# ---------------------------------------------------------------------------

function Resolve-AdoptProfile {
  param($Task)
  if ($UserProfileDir) { return $UserProfileDir.TrimEnd('\') }
  $uid = ''
  if ($Task) { $uid = [string] (Get-Prop -Object $Task.Principal -Name 'UserId' -Default '') }
  if (-not $uid) {
    Write-Die "the '$TaskName' task does not say which account it runs as, so there is no profile to adopt from. Re-run with -UserProfileDir pointing at that account's profile folder."
  }
  $sid = ''
  if ($uid -match '^S-1-') { $sid = $uid }
  else {
    try { $sid = (New-Object Security.Principal.NTAccount($uid)).Translate([Security.Principal.SecurityIdentifier]).Value }
    catch { Write-Die "could not resolve '$uid', the account behind the '$TaskName' task, into a SID: $($_.Exception.Message). Re-run with -UserProfileDir." }
  }
  $profileKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
  $img = [string] (Get-Prop -Object (Get-ItemProperty -LiteralPath $profileKey -ErrorAction SilentlyContinue) -Name 'ProfileImagePath' -Default '')
  if (-not $img) {
    Write-Die "Windows has no profile folder recorded for $uid ($sid), so there is nothing to adopt. Re-run with -UserProfileDir."
  }
  return ([Environment]::ExpandEnvironmentVariables($img)).TrimEnd('\')
}

# Every read of the adopted profile goes through this function or Copy-FileBackup, and both run
# robocopy in backup mode (/B). That is not a precaution: a per-user config directory is ACL'd to
# its owner's SID alone, so an administrator reading it plainly is refused, and robocopy without
# /B walks away having copied a subdirectory and nothing else. /B turns on the backup privilege
# an administrator already holds, which is exactly the case it exists for.
#
# There is no Test-Path guard for the same reason: Test-Path answers "no" to a refused read, so a
# directory that is there would be reported as one that is not. robocopy's exit code answers
# instead -- 16 is "no such source directory", which is a normal profile without that directory,
# and 8 to 15 is a real failure.
#
# /COPY:DAT leaves the S flag out on purpose: the copy takes the destination's ACL by
# inheritance rather than carrying the profile owner's over.
function Copy-Tree {
  param([Parameter(Mandatory)] [string] $From, [Parameter(Mandatory)] [string] $To, [string[]] $ExcludeFiles = @())
  # Not $args: that is an automatic variable and writing to it is a trap waiting for the next
  # person to add a parameter to this function.
  $rcArgs = @($From, $To, '/E', '/B', '/COPY:DAT', '/R:1', '/W:1', '/NFL', '/NDL', '/NJH', '/NJS', '/NP')
  if ($ExcludeFiles.Count -gt 0) { $rcArgs += @('/XF') + $ExcludeFiles }
  $r = Invoke-Native -Exe 'robocopy.exe' -Arguments $rcArgs
  if ($r.ExitCode -ge 16) { return $false }
  if ($r.ExitCode -ge 8) {
    Write-Host ($r.Output | Out-String)
    Write-Die "robocopy failed (exit $($r.ExitCode)) copying $From to $To."
  }
  return $true
}

# One file out of a directory this administrator may not be able to read plainly. Same backup
# mode and the same reasoning as Copy-Tree. robocopy cannot rename, so the file keeps its name
# and the caller chooses the directory it lands in. The answer is a Test-Path against the
# DESTINATION, which is a question that can be asked honestly, because the destination is ours.
function Copy-FileBackup {
  param([Parameter(Mandatory)] [string] $From, [Parameter(Mandatory)] [string] $ToDir)
  $dir = Split-Path -Parent $From
  $leaf = Split-Path -Leaf $From
  if (-not (Test-Path -LiteralPath $ToDir)) { [void] (New-Item -ItemType Directory -Force -Path $ToDir) }
  $r = Invoke-Native -Exe 'robocopy.exe' -Arguments @(
    $dir, $ToDir, $leaf, '/B', '/COPY:DAT', '/R:1', '/W:1', '/NFL', '/NDL', '/NJH', '/NJS', '/NP')
  if ($r.ExitCode -ge 8 -and $r.ExitCode -lt 16) {
    Write-Host ($r.Output | Out-String)
    Write-Die "robocopy failed (exit $($r.ExitCode)) copying $From into $ToDir."
  }
  return (Test-Path -LiteralPath (Join-Path $ToDir $leaf))
}

# What adoption does with one repo, and the sentence that says why.
#
#   Move   the repo sits directly under the profile root, or under a subdirectory of it that is
#          not a dot-directory. A service account has no profile to reach into, so the repo goes
#          to the shared root and a junction stays where it was.
#   Keep   any part of the path under the profile is a dot-directory, or the repo is not under
#          that profile at all. A dot-directory belongs to the tool that made it -- an agent's
#          memory store, a dotfile source tree -- and that tool looks for it there and nowhere
#          else, so moving it would break the tool to tidy a path. It stays, and is made
#          reachable where it is instead.
#
# Grant is false only for a repo already under the shared root: steps 5 and 6 gave that tree the
# service account's ACE and its safe.directory entry already.
function Get-RepoAdoptionPlan {
  param([Parameter(Mandatory)] [string] $RepoPath, [Parameter(Mandatory)] [string] $ProfileDir)
  $full = $RepoPath.TrimEnd('\')
  $root = $ProfileDir.TrimEnd('\')
  $shared = $SharedRoot.TrimEnd('\')
  $cmp = [StringComparison]::OrdinalIgnoreCase
  if ($full.Equals($shared, $cmp) -or $full.StartsWith($shared + '\', $cmp)) {
    return @{ Move = $false; Grant = $false; Why = 'it is already under the shared root' }
  }
  if (-not $full.StartsWith($root + '\', $cmp)) {
    return @{ Move = $false; Grant = $true; Why = 'it is outside the profile being adopted' }
  }
  foreach ($seg in @($full.Substring($root.Length + 1) -split '\\')) {
    if ($seg.StartsWith('.')) {
      return @{ Move = $false; Grant = $true; Why = "it sits under '$seg', which belongs to one account rather than to this machine" }
    }
  }
  return @{ Move = $true; Grant = $false; Why = 'a service has no profile to reach into' }
}

# Where the adopted node's fleet SSH key really is. admin.keyPath in the adopted config wins; an
# unset one means the per-user default, ~/.ssh/id_sukarfleet_ed25519. "~" and %USERPROFILE%
# mean the profile being adopted, not the administrator running this script. Any other %VAR%, or
# a relative path, is refused: the node would resolve it against an environment this script
# cannot see, and guessing wrong here copies the wrong key or none.
#
# Strict is true when the config names a key somewhere other than the default. That key carries
# the SSH trust every peer already has in this machine, so a copy that cannot be made refuses
# the adoption. A node that never created its default key has no trust to lose, so for the
# default path a missing key stays what it was: the node makes a new one at startup.
function Resolve-AdoptKeyPath {
  param([Parameter(Mandatory)] $Cfg, [Parameter(Mandatory)] [string] $ProfileDir)
  $root = $ProfileDir.TrimEnd('\', '/')
  $default = $root + '\.ssh\id_sukarfleet_ed25519'
  $configured = [string] (Get-Prop -Object (Get-Prop -Object $Cfg -Name 'admin') -Name 'keyPath' -Default '')
  $configured = $configured.Trim()
  if (-not $configured) { return [pscustomobject]@{ Path = $default; Strict = $false } }
  $path = $configured
  if ($path -match '^~([\\/].*)?$') { $path = $root + $Matches[1] }
  elseif ($path -match '^%USERPROFILE%([\\/].*)?$') { $path = $root + $Matches[1] }
  if ($path -match '%') {
    Write-Die "admin.keyPath in the adopted config is '$configured', which this installer cannot resolve. Set it to a full path or to a path starting with ~, then re-run. Nothing was stopped and nothing was moved."
  }
  if ($path -notmatch '^([A-Za-z]:[\\/]|\\\\)' -and -not $path.StartsWith($root)) {
    Write-Die "admin.keyPath in the adopted config is '$configured', which is not a full path. Set it to one, then re-run. Nothing was stopped and nothing was moved."
  }
  $same = $path.Replace('/', '\').Equals($default.Replace('/', '\'), [StringComparison]::OrdinalIgnoreCase)
  return [pscustomobject]@{ Path = $path; Strict = (-not $same) }
}

# Copies the adopted node's SSH key pair to $NodeSshKey and $NodeSshKey.pub. It lands under the
# default name whatever the old file was called, because Set-MachineConfigPaths points
# admin.keyPath there. Both halves are checked at the destination, the private one for
# non-empty. A strict key (see Resolve-AdoptKeyPath) that fails any step stops the install.
# The caller runs this before the old node is stopped, so a refusal here costs nothing.
# -Check does the read and the checks and writes nothing outside $StageDir.
function Copy-AdoptedSshKey {
  param([Parameter(Mandatory)] $Key, [Parameter(Mandatory)] [string] $StageDir, [switch] $Check)
  $staged = Join-Path $StageDir 'key'
  $leaf = $Key.Path -replace '^.*[\\/]', ''
  $refusal = "Nothing was stopped and nothing was moved."
  try {
    if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged -Recurse -Force -ErrorAction SilentlyContinue }
    $privOk = Copy-FileBackup -From $Key.Path -ToDir $staged
    if ($privOk -and ((Get-Item -LiteralPath (Join-Path $staged $leaf)).Length -le 0)) { $privOk = $false }
    $pubOk = Copy-FileBackup -From ($Key.Path + '.pub') -ToDir $staged
    if ($Key.Strict -and -not ($privOk -and $pubOk)) {
      $problem = if (-not $privOk) { 'that file is missing or empty' } else { 'its .pub file is missing' }
      Write-Die "the adopted config's admin.keyPath names $($Key.Path), but $problem. Copying the key pair is what keeps this machine's SSH trust with its peers; a new key would break that. Restore the key, or fix admin.keyPath, then re-run. $refusal"
    }
    if ($Check) { return ($privOk -and $pubOk) }
    $destDir = Split-Path -Parent $NodeSshKey
    if (-not (Test-Path -LiteralPath $destDir)) { [void] (New-Item -ItemType Directory -Force -Path $destDir) }
    if ($privOk) { Copy-Item -LiteralPath (Join-Path $staged $leaf) -Destination $NodeSshKey -Force }
    if ($pubOk) { Copy-Item -LiteralPath (Join-Path $staged ($leaf + '.pub')) -Destination ($NodeSshKey + '.pub') -Force }
    $privDone = (Test-Path -LiteralPath $NodeSshKey) -and ((Get-Item -LiteralPath $NodeSshKey).Length -gt 0)
    $pubDone = Test-Path -LiteralPath ($NodeSshKey + '.pub')
    if ($Key.Strict -and -not ($privDone -and $pubDone)) {
      Write-Die "copied the adopted SSH key, but $NodeSshKey or its .pub is not there afterwards. Nothing was stopped and nothing was moved."
    }
    if ($privDone) { Write-Step "copied the fleet SSH key from $($Key.Path)" }
    else { Write-Warn "no fleet SSH key at $($Key.Path). The node will make a new one at startup, and peers will have to trust it again." }
    return $privDone
  } finally {
    Remove-Item -LiteralPath $staged -Recurse -Force -ErrorAction SilentlyContinue
  }
}

# The whole question "can this per-user node be adopted?", asked and answered without changing
# anything. The caller hands in the directory the config is staged into: the real run stages it
# under the node directory, and a -Preflight pass stages it under TEMP and deletes it again,
# because at preflight time the node directory must not come into existence at all.
# The state of a repository this script is about to adopt, as a list of changed paths, read
# without letting the repository run anything. This runs elevated, against a tree the adopted
# account controls: `git status` would run that tree's core.fsmonitor program, and on a stat-dirty
# file its clean filter, as an administrator. So no porcelain command is used. Three plumbing
# reads cover what status would have said:
#   diff-index --cached   staged changes: the index against HEAD, no work tree read at all
#   diff-files            unstaged changes: by stat alone, never re-hashing, so no filter runs.
#                         A file that was only touched reads as changed; the refusal says to run
#                         `git status` as that account, which refreshes the index, and re-run.
#   ls-files --others     untracked files, through the ignore rules only
# Every call pins core.fsmonitor off and points core.hooksPath at nothing, from the command line,
# above anything the repository's own config says. -c safe.directory=* because the repository is
# owned by the account being adopted, and --no-optional-locks so the -Preflight pass never writes
# inside it. Returns the changed paths, or a one-element array holding $AdoptGitFailed.
$AdoptGitFailed = '<git failed>'
function Get-AdoptedRepoChanges {
  param([Parameter(Mandatory)] [string] $RepoPath)
  $inert = @('-c', 'safe.directory=*', '-c', 'core.fsmonitor=false', '-c', "core.hooksPath=$NoHooksDir",
    '--no-optional-locks', '-C', $RepoPath)
  $out = @()
  foreach ($cmd in @(
      @('diff-index', '--cached', '--name-only', '--no-ext-diff', '--no-textconv', 'HEAD', '--'),
      @('diff-files', '--name-only', '--no-ext-diff', '--no-textconv', '--'),
      @('ls-files', '--others', '--exclude-standard'))) {
    $r = Invoke-Native -Exe 'git' -Arguments ($inert + $cmd)
    if ($r.ExitCode -ne 0) {
      Write-Host ($r.Output | Out-String)
      return ,@($AdoptGitFailed)
    }
    $out += @($r.Output | ForEach-Object { ([string] $_).Trim() } | Where-Object { $_ })
  }
  return ,@($out | Select-Object -Unique)
}

function Get-AdoptionPlan {
  param([Parameter(Mandatory)] $Task, [Parameter(Mandatory)] [string] $StageDir)

  $profileDir   = Resolve-AdoptProfile -Task $Task
  $srcConfigDir = Join-Path $profileDir '.config\sukarfleet'
  $srcConfig    = Join-Path $srcConfigDir 'config.json'

  # That config directory is ACL'd to its owner and to nobody else, so it is staged in backup
  # mode and read from the copy. A plain read here comes back as access denied, and a plain
  # Test-Path comes back as "no such file", which is the same answer a missing profile gives.
  if (Test-Path -LiteralPath $StageDir) { Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue }
  if (-not (Copy-FileBackup -From $srcConfig -ToDir $StageDir)) {
    Write-Die "there is no config.json at $srcConfig, so the '$TaskName' task's node cannot be adopted. Remove the task and install fresh, or pass -UserProfileDir for the right profile."
  }

  $raw = Get-Content -LiteralPath (Join-Path $StageDir 'config.json') -Raw
  if ([string]::IsNullOrWhiteSpace($raw)) { Write-Die "$srcConfig has no JSON in it." }
  $cfg = $null
  try { $cfg = $raw | ConvertFrom-Json }
  catch { Write-Die "could not read $srcConfig as JSON, so nothing was adopted and nothing was moved." }

  # --- the whole plan, BEFORE anything is stopped or moved -------------------
  # Every refusal that can be known from the config and the disk is taken here, in one pass, while
  # the old node is still registered and every repository is still where its owner left it. The
  # loop that moves things further down executes a plan that has already passed: a refusal raised
  # halfway through that loop would land after the scheduled task was unregistered and after some
  # repositories had already been renamed, which is the worst moment on this whole path to stop.
  # The SSH key too: a configured key that cannot be read is a refusal here, in the pass that
  # -Preflight runs, and not a surprise after the old node is stopped.
  $adoptKey = Resolve-AdoptKeyPath -Cfg $cfg -ProfileDir $profileDir
  if ($adoptKey.Strict) { [void] (Copy-AdoptedSshKey -Key $adoptKey -StageDir $StageDir -Check) }

  $repos = @(Get-Prop -Object $cfg -Name 'repos' -Default @())
  $repoPlans = @()
  $claimedDests = @{}
  foreach ($repo in $repos) {
    $path = [string] (Get-Prop -Object $repo -Name 'path' -Default '')
    $name = [string] (Get-Prop -Object $repo -Name 'name' -Default '(unnamed)')
    if (-not $path) { continue }
    if (-not (Test-Path -LiteralPath (Join-Path $path '.git'))) {
      Write-Die "repo '$name' is listed at $path, which is not a git repository. Fix the config or remove the entry, then re-run. Nothing was stopped and nothing was moved."
    }
    # Not wrapped in @(...): the function already returns one array (its unary comma keeps an
    # empty one an array), and a second wrapping turns a clean repository's empty answer into one
    # element, which reads as one uncommitted change.
    $dirty = Get-AdoptedRepoChanges -RepoPath $path
    if ($dirty.Count -eq 1 -and $dirty[0] -eq $AdoptGitFailed) {
      Write-Die "git could not read the state of '$name' at $path. Nothing was stopped and nothing was moved."
    }
    $plan = Get-RepoAdoptionPlan -RepoPath $path -ProfileDir $profileDir
    if ($dirty.Count -gt 0) {
      $show = ($dirty | Select-Object -First 10) -join "`n    "
      # The refusal covers both outcomes. A repo that stays where it is is not moved, but it is
      # handed to a daemon that will start syncing it, which is no kinder to uncommitted work.
      $what = 'this install is about to hand that directory to a daemon that syncs it'
      if ($plan.Move) { $what = 'this install would move that directory' }
      Write-Die "repo '$name' at $path has $($dirty.Count) uncommitted change(s), and $what. Commit or discard them first, then re-run. A file that was only touched also counts here: running ``git status`` in that repository as its own account clears those. Nothing was stopped and nothing was moved.`n    $show"
    }
    $dest = ''
    if ($plan.Move) {
      $leaf = Split-Path -Leaf $path.TrimEnd('\')
      $dest = Join-Path $SharedRoot $leaf
      if ((Test-Path -LiteralPath $dest) -and @(Get-ChildItem -LiteralPath $dest -Force).Count -gt 0) {
        Write-Die "'$name' would move to $dest, and there is already something there. Move or remove it, then re-run. Nothing was stopped and nothing was moved."
      }
      $key = $dest.ToLowerInvariant()
      if ($claimedDests.ContainsKey($key)) {
        Write-Die "'$name' and '$($claimedDests[$key])' would both move to $dest, because they have the same folder name in different places. Rename one of them, or point its config entry somewhere else, then re-run. Nothing was stopped and nothing was moved."
      }
      $claimedDests[$key] = $name
      # A rename needs one volume; the move loop below uses [IO.Directory]::Move and nothing else.
      $srcRoot = [IO.Path]::GetPathRoot($path)
      $dstRoot = [IO.Path]::GetPathRoot($dest)
      if ($srcRoot -ne $dstRoot) {
        Write-Die "'$name' is on $srcRoot and the shared root is on $dstRoot. Adoption moves a repository by renaming it, which needs one volume. Pick a shared root on $srcRoot, or move the repository yourself and point the config at it, then re-run. Nothing was stopped and nothing was moved."
      }
    }
    $repoPlans += @{ Repo = $repo; Name = $name; Path = $path; Plan = $plan; Dest = $dest }
  }

  return [pscustomobject]@{
    ProfileDir = $profileDir
    ConfigDir  = $srcConfigDir
    ConfigPath = $srcConfig
    Raw        = $raw
    Config     = $cfg
    Key        = $adoptKey
    RepoPlans  = $repoPlans
  }
}

# ---------------------------------------------------------------------------
# Step 1-2: refusals
#
# Every refusal that can be taken before the first byte is written, in one function, called by
# the real run before it writes anything and called by -Preflight instead of installing. Two
# copies of these checks would be two answers to "would this machine be refused?", and the
# installer asks that question minutes before it asks for the install itself.
#
# The contract is read-only. Nothing here creates the node directory, writes an ACL, mints a
# token, edits a git config or touches the profile being adopted; the only thing written is a
# copy of the adopted config.json into $StageDir, which the caller makes and removes.
#
# Four refusals are NOT here, and cannot be: -AppDir has to look like a sukarfleet tree, and
# Install-Sukarfleet.ps1, the pins file, the service xml and Pins.ps1 have to be in it. At
# preflight time the installer has not copied a single file into {app} yet, so those are asked
# below, on the real run, where the answer means something.
# ---------------------------------------------------------------------------

# The answers that become a name, an address, a URI or a path, checked here whether they arrived
# as parameters or from a settings file. The first thing Test-InstallRefusals does, so a value
# refused here is refused by the preflight: Setup exits 7 and nothing is installed.
function Assert-InstallInput {
  if ($MachineName -notmatch '^[A-Za-z0-9._-]{1,64}\z') {
    Write-Die "'$MachineName' is not a machine name the fleet accepts. Use 1 to 64 letters, digits, dots, underscores or hyphens; pairing refuses anything else. Nothing was installed."
  }
  if ($MeshIp -and $MeshIp -notmatch '^\d{1,3}(\.\d{1,3}){3}\z') {
    Write-Die "'$MeshIp' is not an IPv4 address. Pass this machine's mesh address, e.g. 192.0.2.3. Nothing was installed."
  }
  foreach ($peer in $PeerList) {
    if ($peer -notmatch '^[A-Za-z][A-Za-z0-9+.-]{0,15}://[A-Za-z0-9._~:/\[\]-]{1,255}\z') {
      Write-Die "'$peer' is not a peer address. Use the form tcp://198.51.100.7:11010, comma separated for more than one. Nothing was installed."
    }
  }
  foreach ($pair in @(@('-AppDir', $AppDir), @('-SharedRoot', $SharedRoot), @('-MeshSecretFile', $MeshSecretFile), @('-UserProfileDir', $UserProfileDir))) {
    if (-not (Test-InstallerPath $pair[1])) {
      Write-Die "$($pair[0]) '$($pair[1])' holds a character Windows does not allow in a path. Nothing was installed."
    }
  }
  foreach ($name in $ExcludeList) {
    if (-not (Test-AccountNameText $name)) {
      Write-Die "-ExcludeAccounts '$name' is not a Windows account name. Use the local account's name, comma separated for more than one. Nothing was installed."
    }
  }
}

function Test-InstallRefusals {
  param([Parameter(Mandatory)] [string] $StageDir)

  Assert-InstallInput

  # -SecretWillBeStaged answers "is there a secret at all" for a file that does not exist yet,
  # which is only true of a preflight. A real run that took it would install a mesh stage with
  # no secret to hand it and find out at the prompt nobody is watching. Refused here rather
  # than documented, because a switch that is only honoured by convention is honoured until it
  # is not.
  if ($SecretWillBeStaged -and -not $Preflight) {
    Write-Die '-SecretWillBeStaged is a preflight-only switch: a real run has to be handed the secret file itself. Nothing was installed.'
  }

  if (-not (Test-Elevated)) {
    Write-Die 'this installs a Windows service, writes under C:\ProgramData and C:\Program Files, and edits the system git config. It needs administrator rights. Nothing was installed.'
  }

  # git is asked for here rather than at step 5, where this used to be. Step 5 runs after the
  # node directory, its ACLs and the console token are already on disk, so a machine without git
  # was refused only once it had been half written. The elevated stage needs git, the node shells
  # out to it for every repo it syncs, and the system config edited in step 5 is written with it.
  if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Die 'git is not on PATH. Install Git for Windows (winget install --id Git.Git), open a new terminal, then re-run. Nothing was installed.'
  }
  # The service xml pins core.hooksPath and core.fsmonitor with GIT_CONFIG_COUNT, which git reads
  # from 2.31 on. An older git ignores those variables without a word, and the service would then
  # run whatever hook a repository's own config names. Refused rather than installed unprotected.
  $gitVersionText = (& git --version 2>&1 | Out-String).Trim()
  if ($gitVersionText -notmatch '(\d+)\.(\d+)\.(\d+)') {
    Write-Die "could not read the version from 'git --version' (got: $gitVersionText). The service needs git 2.31 or newer. Nothing was installed."
  }
  $gitVersion = [Version] ('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3])
  if ($gitVersion -lt [Version] '2.31.0') {
    Write-Die "git $gitVersion is too old. The service pins its hook and fsmonitor settings with GIT_CONFIG_COUNT, which needs git 2.31 or newer. Update Git for Windows (winget upgrade --id Git.Git), open a new terminal, then re-run. Nothing was installed."
  }

  $arch = ''
  switch ($env:PROCESSOR_ARCHITECTURE) {
    'AMD64' { $arch = 'x86_64' }
    'ARM64' { $arch = 'arm64' }
    default { Write-Die "unsupported processor architecture '$env:PROCESSOR_ARCHITECTURE'." }
  }

  $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  $adopt = [bool] $Adopt
  if ($task -and -not $adopt) {
    Write-Die "this machine already runs a per-user sukarfleet node: the scheduled task '$TaskName' is registered. One identity per PC, or the fleet sees this machine twice and the two halves fight over the same repos. Re-run with -Adopt (the installer's ""adopt the existing node"" checkbox) to move that node's identity, config, state and repos into the machine-wide install, or remove the task first if you want a fresh identity."
  }
  if ($adopt -and -not $task) {
    Write-Warn "-Adopt was passed, but there is no scheduled task named '$TaskName' on this machine. There is nothing to adopt, so this carries on as a fresh machine-wide install."
    $adopt = $false
  }

  # A path that was passed is checked here whatever -SkipMesh says. The file is only READ at the
  # mesh stage, minutes later, and a typo that is only noticed there is a typo noticed after the
  # service account, the shared root and the system git config have all been changed.
  if ($MeshSecretFile -and -not (Test-Path -LiteralPath $MeshSecretFile)) {
    Write-Die "no such file: $MeshSecretFile. That is the file that should hold the network secret, one line. Fix the path, or pass -SkipMesh if the mesh transport is already installed here. Nothing was installed."
  }
  if (-not $SkipMesh) {
    if (-not $MeshIp) {
      Write-Die 'no -MeshIp. The mesh stage would sit at a prompt nobody is watching. Pass this machine''s mesh address, or -SkipMesh if the mesh transport is already installed here.'
    }
    # -SecretWillBeStaged is the installer saying "the operator typed a secret; it is not on disk
    # yet". It answers this one question and no other, and only a preflight ever passes it: a run
    # that took it for a path would be answering for a file nobody has seen.
    if ((-not $MeshSecretFile) -and (-not $SecretWillBeStaged)) {
      Write-Die 'no -MeshSecretFile. The mesh stage would sit at a secret prompt nobody is watching. Pass a file holding the network secret, or -SkipMesh if the mesh transport is already installed here.'
    }
  }

  # One spelling, so the fallback in step 13 can tell "already LocalService" from "try
  # LocalService". sc.exe showsid only reads; the account does not have to exist yet.
  $account = $ServiceAccount
  if ($account -match '^(NT AUTHORITY\\)?LocalService$') { $account = 'NT AUTHORITY\LocalService' }
  $sid = Get-ServiceAccountSid -Account $account

  if ($adopt) { [void] (Get-AdoptionPlan -Task $task -StageDir $StageDir) }

  # The accounts to keep out, refused here when one is SYSTEM, Administrators, the service account
  # or the account running this, so the preflight refuses them before a file is copied. Read
  # only: WMI and a name lookup.
  $excluded = Resolve-ExcludedAccounts -Names $ExcludeList -ServiceSid $sid -InstallerSid (Get-CurrentUserSid)
  if (@($excluded.Problems).Count -gt 0) {
    Write-Die ('-ExcludeAccounts was refused: ' + (@($excluded.Problems) -join '; ') + '. Nothing was installed.')
  }
  # Excluded accounts, this run's or the stored ones, are kept off the EasyTier RPC portal by port,
  # so it needs a fixed one. Resolved the way the install resolves it: the registered mesh
  # service's -r first, then -RpcAddr. Read only: a registry value and the stored list.
  $storedExcluded = 0
  if (Test-Path -LiteralPath $ExclusionList) { $storedExcluded = @((Read-ExclusionList -Path $ExclusionList).Accounts).Count }
  if ($ExcludeList.Count -gt 0 -or $storedExcluded -gt 0) {
    $rpcCheck = Resolve-RpcPortalPort -ServiceName $MeshServiceName -ConfiguredAddr $RpcAddr
    if ($rpcCheck.Problem) {
      Write-Die "$($rpcCheck.Problem). The excluded accounts could not be kept off the EasyTier RPC portal. Pass an -RpcAddr such as 127.0.0.1:15888. Nothing was installed."
    }
  }

  return @{ Task = $task; Adopt = $adopt; Arch = $arch; ServiceAccount = $account; ServiceSid = $sid; Excluded = @($excluded.Accounts) }
}

if (-not $Preflight) { Write-Step "sukarfleet machine-wide install on $MachineName" }

# Where the adoption pre-flight stages its copy of the profile config. Under TEMP rather than
# under the node directory: at this point in the run that directory does not exist yet, and a
# -Preflight pass must not be the thing that brings it into being.
$RefusalStage = Join-Path $env:TEMP ('sukarfleet-preflight-' + [Guid]::NewGuid().ToString('N'))
$Refusals = $null
try {
  $Refusals = Test-InstallRefusals -StageDir $RefusalStage
} finally {
  # Runs on the way out of a Write-Die too: `exit` inside a try is still an unwind.
  if (Test-Path -LiteralPath $RefusalStage) { Remove-Item -LiteralPath $RefusalStage -Recurse -Force -ErrorAction SilentlyContinue }
}

if ($Preflight) {
  # The only line a passing preflight prints. sukarfleet.iss reads the exit code; a person
  # reading the log wants a sentence. A refused one has already exited 1 from Write-Die, with
  # the refusal as its last line.
  Write-Host 'preflight ok'
  exit 0
}

$existingTask   = $Refusals.Task
$doAdopt        = [bool] $Refusals.Adopt
$arch           = [string] $Refusals.Arch
$ServiceAccount = [string] $Refusals.ServiceAccount
$ServiceSid     = [string] $Refusals.ServiceSid
$NewExclusions  = @($Refusals.Excluded)

$AppDir = Resolve-AppDir
Write-Step "sukarfleet source at $AppDir"

$InstallSukarfleet = Join-Path $AppDir 'install\windows\Install-Sukarfleet.ps1'
$PinsFile = Join-Path $AppDir 'install\easytier-pins.txt'
$XmlTemplate = Join-Path $AppDir 'install\windows\sukarfleet-node.xml'
$PinsLib = Join-Path $AppDir 'install\windows\Pins.ps1'
foreach ($needed in @($InstallSukarfleet, $PinsFile, $XmlTemplate, $PinsLib)) {
  if (-not (Test-Path -LiteralPath $needed)) { Write-Die "$needed is missing from the source tree. Nothing was installed." }
}
. $PinsLib

# ---------------------------------------------------------------------------
# Step 3: the node directory and its ACLs
# ---------------------------------------------------------------------------

function Set-NodeDirAcl {
  param([Parameter(Mandatory)] [string] $Sid)
  Invoke-Icacls -Arguments @($NodeDir, '/inheritance:r') -What "removing inherited access from $NodeDir"
  Invoke-Icacls -Arguments @(
    $NodeDir, '/grant:r',
    "*${SidSystem}:(OI)(CI)(F)",
    "*${SidAdmins}:(OI)(CI)(F)") -What "granting access to $NodeDir"
  [void] (Grant-SidAccess -Path $NodeDir -Sid $Sid -Rights 'Modify' -Inherit -What "granting the service account access to $NodeDir")
  Invoke-Icacls -Arguments @($NodeDir, '/setowner', "*$SidAdmins") -What "taking ownership of $NodeDir"
}

foreach ($d in @($NodeDir, $StateDir, $SecretsDir, $LogDir, $TmpDir, $NoHooksDir)) {
  if (-not (Test-Path -LiteralPath $d)) { [void] (New-Item -ItemType Directory -Force -Path $d) }
}
Set-NodeDirAcl -Sid $ServiceSid
Write-Step "node directory $NodeDir (SYSTEM and Administrators full, the service account modify, nothing inherited)"

# From here on everything is also written down. A machine-wide install is normally silent, run
# by an installer or a scheduled task, with no console anyone will ever read; without this the
# only record of why it failed is gone the moment the window closes.
$InstallLog = Join-Path $LogDir 'install.log'
try {
  [void] (Start-Transcript -LiteralPath $InstallLog -Append)
  $script:Transcribing = $true
} catch {
  $script:Transcribing = $false
  Write-Warn "could not open a transcript at $InstallLog : $($_.Exception.Message). The install carries on; its output is only on screen."
}

# ---------------------------------------------------------------------------
# Step 4: the console token
# ---------------------------------------------------------------------------

# 32 bytes from the OS CSPRNG, base64url so it survives a copy out of a terminal and a paste
# into a browser prompt, one trailing newline so `type` and `cat` both show it on its own line.
# The file is not rotated on a re-run: the tray and every operator who already pasted it would
# be locked out by an upgrade.
$TokenCreated = $false
if (Test-Path -LiteralPath $TokenFile) {
  Write-Note "console token already at $TokenFile - left as it is, so anyone holding it keeps working"
} else {
  $bytes = New-Object byte[] 32
  $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
  try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
  $token = [Convert]::ToBase64String($bytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')
  Write-Utf8File -Path $TokenFile -Content ($token + "`n")
  $token = $null
  $TokenCreated = $true
  Write-Step "wrote the console token to $TokenFile"
}
# Readable by every account on this machine, and that is the ruling, not an oversight: a
# machine-wide node is operated by whoever is sitting at the machine. SECURITY.md carries the
# one icacls line that narrows it to a group instead.
# The default is applied only to a token this run created. On a re-run the ACL belongs to the
# administrator: SECURITY.md tells them to remove BUILTIN\Users from it, and granting Users read
# again on every upgrade would hand the token back to the accounts they excluded. The service
# account reads the token through the access the node directory passes down, which
# Set-NodeDirAcl above has just rewritten; the explicit entry below keeps that read working even
# if an administrator has cut inheritance on the file.
if ($TokenCreated) {
  Invoke-Icacls -Arguments @($TokenFile, '/grant', "*${SidUsers}:(R)") -What "letting local accounts read $TokenFile"
  Write-Note '  every local account can read that file, and so operate this node. Narrow it with the lines in SECURITY.md (they cover the shared root too) if this machine is shared with someone who should not.'
} else {
  Write-Note '  the token file access list is left as the administrator set it'
}
[void] (Grant-SidAccess -Path $TokenFile -Sid $ServiceSid -Rights 'Read' -Soft -What "letting the service account read $TokenFile")

# ---------------------------------------------------------------------------
# Step 5: git
# ---------------------------------------------------------------------------

# The service reads this one and nothing else: GIT_CONFIG_GLOBAL in the service xml points at
# it. Hooks off, because a repo that syncs in from another machine can carry them and the
# service account must not run what a peer wrote. This file is the lowest layer, though: a
# repository's own .git/config beats it, so sukarfleet-node.xml also pins core.hooksPath and
# core.fsmonitor with GIT_CONFIG_COUNT, which beats the repository. autocrlf off, because the tree is shared with
# Linux machines. The shared root marked safe, because the tree is owned by Administrators and
# git refuses a tree it does not think is yours.
$serviceGit = @(
  '# Written by install\windows\Install-MachineNode.ps1. The sukarfleet service reads this file'
  '# and no other: GIT_CONFIG_GLOBAL in sukarfleet-node.xml points here.'
  '[core]'
  "`thooksPath = $($NoHooksDir -replace '\\', '/')"
  "`tautocrlf = false"
  "`tlongpaths = true"
  '[safe]'
  "`tdirectory = $SafeDirectoryGlob"
  '[user]'
  "`tname = sukarfleet"
  "`temail = fleet@sukarfleet.local"
  '[credential]'
  "`thelper ="
  ''
) -join "`r`n"
Write-Utf8File -Path $ServiceGitConfig -Content $serviceGit
Write-Step "wrote the service git config to $ServiceGitConfig (hooks off, autocrlf off, $SafeDirectoryGlob marked safe)"

# The system config is the one every INTERACTIVE account on this machine reads, and without it
# the second account's `git status` in the shared tree exits 128. Appended, never rewritten:
# this file is not ours, and something else may already be in it.
# git is on PATH: Test-InstallRefusals proved it before any of the above was written.

$systemGitText = ''
if (Test-Path -LiteralPath $SystemGitConfig) { $systemGitText = Get-Content -LiteralPath $SystemGitConfig -Raw }
if ($null -eq $systemGitText) { $systemGitText = '' }
if (Test-ContainsText -Haystack $systemGitText -Needle $SafeDirectoryGlob) {
  Write-Note "$SystemGitConfig already marks $SafeDirectoryGlob safe"
} else {
  $addition = "[safe]`r`n`tdirectory = $SafeDirectoryGlob`r`n"
  if ($systemGitText -and -not $systemGitText.EndsWith("`n")) { $addition = "`r`n" + $addition }
  Write-Utf8File -Path $SystemGitConfig -Content ($systemGitText + $addition)
  Write-Step "marked $SafeDirectoryGlob safe in $SystemGitConfig"
}

# Exit 0 is not evidence, and neither is a file on disk: Git for Windows reads more than one
# machine-wide config and writing the wrong one fails silently until somebody's git dies in the
# shared tree. Ask git where it read the value from, and believe only an answer that names a
# machine-wide file.
function Test-SafeDirectoryVisible {
  $scoped = Invoke-Native -Exe 'git' -Arguments @('config', '--system', '--show-origin', '--get-all', 'safe.directory')
  if (Test-ContainsText -Haystack ($scoped.Output | Out-String) -Needle $SafeDirectoryGlob) { return $true }
  # Git for Windows reads C:\ProgramData\Git\config ahead of the system file and does not
  # always report it under --system. --list answers the wider question: does git read this
  # value at all, and out of which file. The origin has to be the file this script wrote, or a
  # safe.directory in the installing administrator's own global config would pass for it.
  $wanted = $SystemGitConfig -replace '\\', '/'
  $all = Invoke-Native -Exe 'git' -Arguments @('config', '--list', '--show-origin')
  foreach ($line in $all.Output) {
    $s = [string] $line
    if ((Test-ContainsText -Haystack $s -Needle "safe.directory=$SafeDirectoryGlob") -and
        (Test-ContainsText -Haystack $s -Needle $wanted)) { return $true }
  }
  return $false
}

if (-not (Test-SafeDirectoryVisible)) {
  # One more try, letting git pick its own file rather than this script picking it.
  $add = Invoke-Native -Exe 'git' -Arguments @('config', '--system', '--add', 'safe.directory', $SafeDirectoryGlob)
  if ($add.ExitCode -ne 0) { Write-Host ($add.Output | Out-String) }
}
if (-not (Test-SafeDirectoryVisible)) {
  $why = Invoke-Native -Exe 'git' -Arguments @('config', '--system', '--show-origin', '--get-all', 'safe.directory')
  Write-Host ($why.Output | Out-String)
  Write-Die "git does not read $SafeDirectoryGlob out of any machine-wide config, so every account on this machine except the service would still be refused by the shared tree. It was written to $SystemGitConfig; git's own answer is above. Add it by hand (git config --system --add safe.directory '$SafeDirectoryGlob') and re-run."
}
Write-Step "git reads safe.directory $SafeDirectoryGlob from a machine-wide config"

# ---------------------------------------------------------------------------
# Step 6: the shared root
# ---------------------------------------------------------------------------

# Written once the full shared-root ACL below has been laid down on this machine. From then on the
# ACL belongs to the administrator: SECURITY.md tells them to take write access away from accounts
# they exclude, and re-granting BUILTIN\Users Modify on every upgrade would hand those accounts back
# the ability to make git run their code as the service. Later runs only make sure the service
# account itself can still write there.
$SharedRootAclMarker = Join-Path $NodeDir 'shared-root-acl.applied'

function Set-SharedRootAcl {
  param([Parameter(Mandatory)] [string] $Sid)
  if (Test-Path -LiteralPath $SharedRootAclMarker) {
    [void] (Grant-SidAccess -Path $SharedRoot -Sid $Sid -Rights 'Modify' -Inherit -What "granting the service account access to $SharedRoot")
    Write-Note "  $SharedRoot keeps the access list it has; only the service account's access was checked"
    return
  }
  Invoke-Icacls -Arguments @($SharedRoot, '/inheritance:r') -What "removing inherited access from $SharedRoot"
  # Not CREATOR OWNER. A file an operator creates in this tree has to stay writable by the
  # daemon, or the first commit after someone edits a file by hand fails on a permission.
  Invoke-Icacls -Arguments @(
    $SharedRoot, '/grant:r',
    "*${SidAdmins}:(OI)(CI)(F)",
    "*${SidUsers}:(OI)(CI)(M)") -What "granting access to $SharedRoot"
  [void] (Grant-SidAccess -Path $SharedRoot -Sid $Sid -Rights 'Modify' -Inherit -What "granting the service account access to $SharedRoot")
  Invoke-Icacls -Arguments @($SharedRoot, '/setowner', "*$SidAdmins") -What "taking ownership of $SharedRoot"
  Write-Utf8File -Path $SharedRootAclMarker -Content ("shared root access list applied " + (Get-Date -Format o) + "`n")
}

if (-not (Test-Path -LiteralPath $SharedRoot)) { [void] (New-Item -ItemType Directory -Force -Path $SharedRoot) }
Set-SharedRootAcl -Sid $ServiceSid
Write-Step "shared root $SharedRoot (owned by Administrators; the service and every local account can write in it)"

# ---------------------------------------------------------------------------
# Step 6, continued: accounts kept out
# ---------------------------------------------------------------------------

# The stored list plus any -ExcludeAccounts this run was given, written back to the node folder,
# then applied. Called twice: here, as soon as the node folder, the token and the shared root
# exist, and again after step 11. The second call is the one that reaches the EasyTier folder,
# which the mesh stage creates, and which it rewrites with inheritance turned off on every run,
# dropping any entry that was on it. An entry already in place is left alone, so a re-run with
# nothing new writes nothing.
function Invoke-AccountExclusion {
  param([Parameter(Mandatory)] [string] $When)
  $stored = Read-ExclusionList -Path $ExclusionList
  if (@($stored.Problems).Count -gt 0) {
    Write-Die ("the list of excluded accounts could not be read: " + (@($stored.Problems) -join '; ') + ". Fix or delete $ExclusionList, then re-run. Until then the accounts in it may have access again.")
  }
  # Every account is checked again, the stored ones included: the service account this run settled
  # on is not necessarily the one the list was written under, and the account running this install
  # may be one of them now.
  $accounts = @(Merge-ExcludedAccounts -Stored @($stored.Accounts) -Added $NewExclusions)
  if ($accounts.Count -eq 0) { return }
  $sorted = Split-ExclusionsToApply -Accounts $accounts -ServiceSid $ServiceSid -InstallerSid (Get-CurrentUserSid)
  if (@($sorted.Refused).Count -gt 0) {
    Write-Die ("$ExclusionList was refused: " + (@($sorted.Refused) -join '; ') + ". Remove those with Set-ExcludedAccounts.ps1 -Remove <name>, then re-run.")
  }
  foreach ($line in @($sorted.Skipped)) { Write-Warn "$line. Remove it with Set-ExcludedAccounts.ps1 -Remove <name> if it should have access." }
  if (Write-ExclusionList -Path $ExclusionList -Accounts $accounts) {
    Write-Step "stored the excluded accounts in $ExclusionList ($(@($accounts | ForEach-Object { $_.name }) -join ', '))"
  }
  $accounts = @($sorted.Apply)
  if ($accounts.Count -eq 0) { return }
  $written = 0
  try { $written = Set-AccountExclusions -Accounts $accounts -DataRoot $DataRoot -SharedRoot $SharedRoot }
  catch { Write-Die "$($_.Exception.Message). The accounts in $ExclusionList may still have access; re-run, or run Set-ExcludedAccounts.ps1 -Reapply." }
  $names = @($accounts | ForEach-Object { $_.name }) -join ', '
  if ($written -gt 0) { Write-Step "kept $names out of $DataRoot and $SharedRoot ($written new deny entries, $When)" }
  else { Write-Note "$names already kept out of $DataRoot and $SharedRoot ($When)" }
  # The RPC portal, on the port the mesh service is registered with, or the one this run registers
  # it with when it is not registered yet. Before the mesh stage that is the old registration, and
  # the second call moves the filters to the new port if it changed. The filters name the accounts
  # this run applies; one skipped above, as the account running this, is not kept off until a run
  # by someone else.
  $rpc = Resolve-RpcPortalPort -ServiceName $MeshServiceName -ConfiguredAddr $RpcAddr
  if ($rpc.Problem) { Write-Die "$($rpc.Problem). The accounts in $ExclusionList can still read the mesh secret from the EasyTier RPC portal; fix -RpcAddr, then re-run." }
  $filters = 0
  try { $filters = Set-RpcPortalBlocks -Accounts $accounts -Port $rpc.Port }
  catch { Write-Die "$($_.Exception.Message). The accounts in $ExclusionList can still read the mesh secret from the EasyTier RPC portal; re-run, or run Set-ExcludedAccounts.ps1 -Reapply." }
  if ($filters -gt 0) { Write-Step "kept $names off the EasyTier RPC portal on port $($rpc.Port) ($filters filters written, $When; port from $($rpc.Source))" }
  else { Write-Note "$names already kept off the EasyTier RPC portal on port $($rpc.Port) ($When)" }
}

Invoke-AccountExclusion -When 'after the shared root'

# ---------------------------------------------------------------------------
# Step 7: Bun and WinSW, both against the pins
# ---------------------------------------------------------------------------

if (-not (Test-Path -LiteralPath $ProgramRoot)) { [void] (New-Item -ItemType Directory -Force -Path $ProgramRoot) }
# Read and execute, plus write-attributes. Bun opens the file it is asked to run with more than
# read access, and a principal holding only read-and-execute gets "EPERM reading src\node.ts"
# from it, seen on a real machine as both a service account and an ordinary user. Write-attributes
# is the smallest addition that satisfies it; write-data does not, and is not granted.
[void] (Grant-SidAccess -Path $ProgramRoot -Sid $ServiceSid -Rights 'ReadAndExecute, WriteAttributes' -Inherit -What "letting the service account read $ProgramRoot")

if (Test-Path -LiteralPath $BunExe) {
  Write-Note "Bun already at $BunExe - left untouched (delete that folder to force a re-fetch)"
} else {
  $bunZip = ''
  try {
    $bunZip = Get-PinnedAsset -PinsFile $PinsFile -AssetPrefix 'bun-windows-' -Arch $arch `
      -UrlFormat 'https://github.com/oven-sh/bun/releases/download/bun-v{0}/{1}' -Label 'Bun'
  } catch { Write-Die "$($_.Exception.Message)" }

  $unzip = Join-Path $env:TEMP "sukarfleet-bun-$([Guid]::NewGuid().ToString('N'))"
  try {
    Expand-Archive -LiteralPath $bunZip -DestinationPath $unzip -Force
    $found = @(Get-ChildItem -LiteralPath $unzip -Filter 'bun.exe' -Recurse -File) | Select-Object -First 1
    if (-not $found) { Write-Die 'the Bun archive unpacked to something with no bun.exe in it. Nothing further was installed.' }
    if (-not (Test-Path -LiteralPath $BunDir)) { [void] (New-Item -ItemType Directory -Force -Path $BunDir) }
    Copy-Item -LiteralPath $found.FullName -Destination $BunExe -Force
  } finally {
    Remove-Item -LiteralPath $unzip -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $bunZip -Force -ErrorAction SilentlyContinue
  }
  Write-Step "installed Bun to $BunExe"
}
$bunVersion = ''
$bunCheck = Invoke-Native -Exe $BunExe -Arguments @('--version')
if ($bunCheck.ExitCode -eq 0) { $bunVersion = (($bunCheck.Output | Out-String).Trim() -split "`n")[0] }
if ($bunVersion) { Write-Step "bun $bunVersion at $BunExe" }
else { Write-Warn "bun.exe is in place but would not report its version. The service may not start." }

# WinSW is renamed on the way in: it finds its configuration by its own filename, so the exe
# must be sukarfleet-node.exe for it to read sukarfleet-node.xml.
$winswPin = $null
try { $winswPin = Get-Pin -PinsFile $PinsFile -AssetPrefix 'WinSW-' -Arch $arch }
catch { Write-Die "$($_.Exception.Message)" }
$haveWinsw = $false
if ($winswPin -and -not $winswPin.Unfilled -and (Test-Path -LiteralPath $WinSwExe)) {
  $onDisk = (Get-Sha256Hex -Path $WinSwExe)
  if ($onDisk -eq $winswPin.Sha.ToLower()) {
    $haveWinsw = $true
    Write-Note "WinSW already at $WinSwExe and on its pin - left untouched"
  }
}
if (-not $haveWinsw) {
  $winswTmp = ''
  try {
    $winswTmp = Get-PinnedAsset -PinsFile $PinsFile -AssetPrefix 'WinSW-' -Arch $arch `
      -UrlFormat 'https://github.com/winsw/winsw/releases/download/v{0}/{1}' -Label 'WinSW'
  } catch { Write-Die "$($_.Exception.Message)" }
  # A running service holds its own image open, so it has to stop before it can be replaced.
  $svcNow = Get-Service -Name $ServiceId -ErrorAction SilentlyContinue
  if ($svcNow -and $svcNow.Status -ne 'Stopped') {
    Stop-Service -Name $ServiceId -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
  }
  Move-Item -LiteralPath $winswTmp -Destination $WinSwExe -Force
  # A file moved within a volume keeps the ACL of the directory it came from, so a binary that
  # arrived from a temp directory carries none of the entries Program Files would have given it
  # and the service controller answers "Access is denied" when it tries to start it. Seen on a
  # fresh hosted runner; a second run on a real machine had already re-propagated the grant and
  # hid it. A reset makes the file inherit from where it now lives.
  Invoke-Icacls -Arguments @($WinSwExe, '/reset', '/Q') -What "resetting the ACL on $WinSwExe"
  Write-Step "installed WinSW as $WinSwExe (SHA256 pinned)"
}

# ---------------------------------------------------------------------------
# Step 8: the service definition
# ---------------------------------------------------------------------------

# Every value substituted into the service xml is a path or an account name this script did not
# choose: -AppDir comes off a command line, ProgramFiles and ProgramData follow the machine's
# locale and its administrator's taste, and & < > " are all legal in a Windows path. Unescaped,
# one of them turns a working service definition into a file WinSW cannot parse, and the failure
# arrives as a service that will not start rather than as anything naming the character.
function ConvertTo-XmlText {
  param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Value)
  if (-not $Value) { return '' }
  return [System.Security.SecurityElement]::Escape($Value)
}

function Write-NodeServiceXml {
  param([Parameter(Mandatory)] [string] $Account)
  $xml = Get-Content -LiteralPath $XmlTemplate -Raw
  # A dependency on a service that does not exist is not a soft edge: Windows refuses to start
  # the dependent service at all. On a machine installed with -SkipMesh there is no
  # easytier-fleet, so the element goes away rather than wedging the node.
  $depend = ''
  if (Get-Service -Name $MeshServiceName -ErrorAction SilentlyContinue) {
    $depend = "<depend>$(ConvertTo-XmlText -Value $MeshServiceName)</depend>"
  }
  $xml = $xml.Replace('__BUN_EXE__', (ConvertTo-XmlText -Value $BunExe))
  $xml = $xml.Replace('__APP_DIR__', (ConvertTo-XmlText -Value $AppDir))
  $xml = $xml.Replace('__SERVICE_ACCOUNT__', (ConvertTo-XmlText -Value $Account))
  $xml = $xml.Replace('__NODE_DIR__', (ConvertTo-XmlText -Value $NodeDir))
  $xml = $xml.Replace('__LOG_DIR__', (ConvertTo-XmlText -Value $LogDir))
  # Not escaped: this one is the element built two lines up, not a value.
  $xml = $xml.Replace('__DEPEND_BLOCK__', $depend)
  Write-Utf8File -Path $WinSwXml -Content $xml
  if ($depend) { Write-Note "  the service will wait for '$MeshServiceName' at boot" }
  else { Write-Note "  no '$MeshServiceName' service on this machine, so the node declares no dependency" }
}

# ---------------------------------------------------------------------------
# Step 9: dependencies
# ---------------------------------------------------------------------------

# package.json carries devDependencies only, so this is parity with the Linux install rather
# than something the node needs to boot. A machine installing offline should still get a node.
$savedTemp = $env:TEMP
$savedTmp = $env:TMP
Push-Location $AppDir
try {
  # The same temp directory the service will use, so a bun that works here works there too.
  $env:TEMP = $TmpDir
  $env:TMP = $TmpDir
  $install = Invoke-Native -Exe $BunExe -Arguments @('install')
  if ($install.ExitCode -eq 0) { Write-Step 'bun install' }
  else { Write-Warn "bun install exited $($install.ExitCode). The node runs from source and needs no runtime dependency, so this is not fatal; the dev tooling in this tree will not work until it succeeds." }
} finally {
  Pop-Location
  $env:TEMP = $savedTemp
  $env:TMP = $savedTmp
}

# ---------------------------------------------------------------------------
# Step 10: identity -- adopt the per-user node, or scaffold a fresh config
# ---------------------------------------------------------------------------

function Test-ConfigRoundTrip {
  param([Parameter(Mandatory)] [string] $OriginalJson, [Parameter(Mandatory)] [string] $NewJson)
  try {
    $before = $OriginalJson | ConvertFrom-Json
    $after = $NewJson | ConvertFrom-Json
  } catch {
    Write-Warn "the rewritten config does not parse: $($_.Exception.Message)"
    return $false
  }
  foreach ($k in $before.PSObject.Properties.Name) {
    if ($after.PSObject.Properties.Name -notcontains $k) { Write-Warn "the rewrite lost the top-level key '$k'"; return $false }
  }
  foreach ($k in @('peers', 'repos', 'unionPaths')) {
    $b = @(Get-Prop -Object $before -Name $k -Default @()).Count
    $a = @(Get-Prop -Object $after -Name $k -Default @()).Count
    if ($a -ne $b) { Write-Warn "the rewrite changed $k from $b entries to $a"; return $false }
  }
  return $true
}

function Set-MachineConfigPaths {
  param([Parameter(Mandatory)] $Cfg)
  if (-not (Get-Prop -Object $Cfg -Name 'admin')) {
    $Cfg | Add-Member -NotePropertyName admin -NotePropertyValue ([pscustomobject]@{}) -Force
  }
  $Cfg.admin | Add-Member -NotePropertyName keyPath -NotePropertyValue $NodeSshKey -Force
  $Cfg.admin | Add-Member -NotePropertyName knownHostsPath -NotePropertyValue (Join-Path $StateDir 'known_hosts') -Force
  $Cfg.admin | Add-Member -NotePropertyName authorizedKeysPath -NotePropertyValue $NodeAuthKeys -Force
  $Cfg.admin | Add-Member -NotePropertyName secretsDir -NotePropertyValue $SecretsDir -Force
  $Cfg.admin | Add-Member -NotePropertyName consoleTokenFile -NotePropertyValue $TokenFile -Force
  $Cfg.admin | Add-Member -NotePropertyName enabled -NotePropertyValue $false -Force
  if (-not (Get-Prop -Object $Cfg -Name 'notifications')) {
    $Cfg | Add-Member -NotePropertyName notifications -NotePropertyValue ([pscustomobject]@{}) -Force
  }
  # Session 0 has no desktop. A notification nobody can see is a notification that fails.
  $Cfg.notifications | Add-Member -NotePropertyName os -NotePropertyValue $false -Force
}

# Appends one safe.directory line to a git config unless that exact line is already in it. A
# repeated [safe] section is legal git config, and rewriting either of these two files is not an
# option: neither of them is entirely ours.
function Add-SafeDirectory {
  param([Parameter(Mandatory)] [string] $ConfigPath, [Parameter(Mandatory)] [string] $GitPath)
  $text = ''
  if (Test-Path -LiteralPath $ConfigPath) { $text = Get-Content -LiteralPath $ConfigPath -Raw }
  if ($null -eq $text) { $text = '' }
  foreach ($line in @($text -split "`r?`n")) {
    if ($line.Trim() -eq "directory = $GitPath") { return $false }
  }
  $addition = "[safe]`r`n`tdirectory = $GitPath`r`n"
  if ($text -and -not $text.EndsWith("`n")) { $addition = "`r`n" + $addition }
  Write-Utf8File -Path $ConfigPath -Content ($text + $addition)
  return $true
}

# Resets the ACLs under a tree that has just been renamed into the shared root, so that what is
# in it inherits the shared root's access rather than keeping the profile owner's.
#
# NOT `icacls <root> /reset /T`. icacls walks reparse points: a symlink or a junction inside a
# repository points somewhere else on this machine, and /T follows it and resets whatever it
# finds on the other side. These trees are known to contain links -- robocopy refused them by
# name during adoption ("untrusted mount point") -- so the tree is walked here instead, a
# reparse point is counted and stepped over rather than entered, and every real item is reset on
# its own. The root is reset first, without /T, because that is what makes anything created
# under it later inherit from the shared root.
#
# One icacls per item is slower than one icacls per tree. That is the price of not resetting a
# directory that was never part of this install, and the count below is printed so a long pause
# reads as work rather than as a hang.
function Reset-MovedTreeAcl {
  param([Parameter(Mandatory)] [string] $Root)
  Invoke-Icacls -Arguments @($Root, '/reset', '/Q') -What "resetting the ACL on $Root"
  $reset = 0
  $skipped = 0
  $stack = New-Object System.Collections.Stack
  $stack.Push($Root)
  while ($stack.Count -gt 0) {
    $dir = [string] $stack.Pop()
    $children = @()
    try { $children = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) }
    catch {
      Write-Warn "could not list $dir while resetting ACLs: $($_.Exception.Message). What is in it keeps the access it had."
      continue
    }
    foreach ($child in $children) {
      if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq [IO.FileAttributes]::ReparsePoint) {
        $skipped++
        continue
      }
      $r = Invoke-Native -Exe 'icacls.exe' -Arguments @($child.FullName, '/reset', '/Q')
      if ($r.ExitCode -eq 0) { $reset++ }
      else { Write-Warn "icacls exited $($r.ExitCode) resetting $($child.FullName); it keeps the access it had." }
      if ($child.PSIsContainer) { [void] $stack.Push($child.FullName) }
      if ((($reset + $skipped) % 2000) -eq 0) { Write-Note "  reset $reset item(s) so far under $Root" }
    }
  }
  Write-Note "  reset the ACL on $reset item(s) under $Root, and skipped $skipped reparse point(s), which lead out of this tree"
}

# A repo that stays where it is has to work for two accounts: the daemon, which runs as the
# service account and reads the service gitconfig, and the person at the keyboard, who reads the
# system one. So the service account gets Modify, inherited by what is already in the tree, and
# the exact path is marked safe in both configs. Inheritance is left alone and the owner is not
# changed: the directory belongs to the profile it sits in, not to this install.
function Grant-RepoInPlace {
  param([Parameter(Mandatory)] [string] $RepoPath)
  $granted = Grant-SidAccess -Path $RepoPath -Sid $ServiceSid -Rights 'Modify' -Inherit -Soft -What "giving the service account write access to $RepoPath"
  if (-not $granted) {
    Write-Warn "the node can read $RepoPath but not sync it until the service account has write access there."
  }
  # A repo under a profile sits below directories the service account cannot even pass through:
  # a profile root admits its owner, SYSTEM and Administrators, and SYSTEM only reached the repo
  # because it bypasses traverse checks. The service account does not, so every directory from
  # the profile root down to the repo gets a traverse-only entry for this folder alone, which
  # opens the path and nothing in it. Seen on a real machine as "not adopted" for exactly the two
  # repos kept in place, right after the service stopped being SYSTEM.
  $dir = Split-Path -Parent ($RepoPath.TrimEnd('\'))
  $root = [IO.Path]::GetPathRoot($RepoPath)
  while ($dir -and ($dir.Length -gt $root.Length)) {
    $rel = $dir.Substring($root.Length).Trim('\')
    if (($rel -split '\\').Count -lt 2) { break }
    [void] (Grant-SidAccess -Path $dir -Sid $ServiceSid -Rights 'Traverse' -Soft -What "letting the service account pass through $dir")
    $dir = Split-Path -Parent $dir
  }
  $gitPath = $RepoPath.TrimEnd('\') -replace '\\', '/'
  [void] (Add-SafeDirectory -ConfigPath $ServiceGitConfig -GitPath $gitPath)
  [void] (Add-SafeDirectory -ConfigPath $SystemGitConfig -GitPath $gitPath)
  Write-Note "  the service account can write there, and $gitPath is marked safe for the service and for every account on this machine"
}

# The per-user installer (Install-Sukarfleet.ps1) starts the tray two ways: an HKCU Run value
# named 'sukarfleet-tray' and a Start menu shortcut named 'sukarfleet console.lnk'. Neither passes
# --token-file, so after adoption the tray they launch cannot operate the machine-wide node. This
# removes both for the adopted profile and leaves the machine-wide HKLM Run value as the only
# launcher. The elevated process runs as an administrator whose HKCU is not the adopted user's,
# so it works in that user's hive: HKEY_USERS\<sid> when they are signed in, otherwise
# NTUSER.DAT loaded for the length of the edit. Nothing here stops the adoption: a registration
# that cannot be removed is reported with the command that removes it.
$UserTrayShortcutName = 'sukarfleet console.lnk'

function Get-AdoptedUserSid {
  param($Task, [Parameter(Mandatory)] [string] $ProfileDir)
  $uid = ''
  if ($Task) { $uid = [string] (Get-Prop -Object $Task.Principal -Name 'UserId' -Default '') }
  if ($uid -match '^S-1-') { return $uid }
  if ($uid) {
    try { return (New-Object Security.Principal.NTAccount($uid)).Translate([Security.Principal.SecurityIdentifier]).Value }
    catch { }
  }
  # -UserProfileDir names a profile with no account attached, so find the SID the other way:
  # the ProfileList entry whose folder is this one.
  $want = $ProfileDir.TrimEnd('\')
  foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
    $img = [string] (Get-Prop -Object (Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue) -Name 'ProfileImagePath' -Default '')
    if ($img -and ([Environment]::ExpandEnvironmentVariables($img)).TrimEnd('\') -ieq $want) { return [string] $k.PSChildName }
  }
  return ''
}

function Remove-AdoptedTrayStartup {
  param($Task, [Parameter(Mandatory)] [string] $ProfileDir)

  $shortcut = Join-Path $ProfileDir ('AppData\Roaming\Microsoft\Windows\Start Menu\Programs\' + $UserTrayShortcutName)
  if (Test-Path -LiteralPath $shortcut) {
    try {
      Remove-Item -LiteralPath $shortcut -Force -ErrorAction Stop
      Write-Note "  removed the adopted user's Start menu shortcut $shortcut (it started a tray with no token file)"
    } catch {
      Write-Warn "could not remove $shortcut : $($_.Exception.Message). Delete it; it starts a tray that cannot operate this node."
    }
  }

  $sid = Get-AdoptedUserSid -Task $Task -ProfileDir $ProfileDir
  if (-not $sid) {
    Write-Warn "could not tell which account owns $ProfileDir, so its '$RunValueName' sign-in entry was not checked. Remove the HKCU Run value '$RunValueName' for that account."
    return
  }
  $mount = ''
  $hiveName = ''
  if (Test-Path -LiteralPath "Registry::HKEY_USERS\$sid") {
    $mount = "Registry::HKEY_USERS\$sid"
  } else {
    $name = 'sukarfleet-adopt-' + [Guid]::NewGuid().ToString('N')
    $ntuser = Join-Path $ProfileDir 'NTUSER.DAT'
    $r = Invoke-Native -Exe 'reg.exe' -Arguments @('load', "HKU\$name", $ntuser)
    if ($r.ExitCode -ne 0) {
      Write-Warn "could not load $ntuser to remove the '$RunValueName' sign-in entry: $((($r.Output | Out-String)).Trim()). Remove the HKCU Run value '$RunValueName' for that account."
      return
    }
    $hiveName = $name
    $mount = "Registry::HKEY_USERS\$name"
  }
  try {
    $runKey = "$mount\Software\Microsoft\Windows\CurrentVersion\Run"
    $cur = [string] (Get-Prop -Object (Get-ItemProperty -LiteralPath $runKey -Name $RunValueName -ErrorAction SilentlyContinue) -Name $RunValueName -Default '')
    if (-not $cur) {
      Write-Note "  the adopted user has no '$RunValueName' sign-in entry"
    } elseif ($cur -like '*--token-file*') {
      Write-Note "  the adopted user's '$RunValueName' sign-in entry already passes a token file; left as it is"
    } else {
      Remove-ItemProperty -LiteralPath $runKey -Name $RunValueName -ErrorAction Stop
      Write-Note "  removed the adopted user's HKCU Run value '$RunValueName' ($cur): it started a tray with no token file, and the machine-wide Run value starts the right one"
    }
  } catch {
    Write-Warn "could not remove the '$RunValueName' sign-in entry for $sid : $($_.Exception.Message). Remove the HKCU Run value '$RunValueName' for that account."
  } finally {
    if ($hiveName) {
      # PowerShell keeps a handle on keys it has opened until the garbage collector runs, and
      # reg unload refuses while one is open.
      for ($i = 0; $i -lt 5; $i++) {
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
        $u = Invoke-Native -Exe 'reg.exe' -Arguments @('unload', "HKU\$hiveName")
        if ($u.ExitCode -eq 0) { break }
        if ($i -eq 4) { Write-Warn "could not unload the loaded hive of $ProfileDir ($((($u.Output | Out-String)).Trim())). It unloads at the next restart." }
        else { Start-Sleep -Seconds 1 }
      }
    }
  }
}

function Invoke-Adoption {
  param([Parameter(Mandatory)] $Task)

  # Taken again here, out of the same function the refusals at the top called, and deliberately
  # not carried over from that pass: minutes have gone by since, a repository can have been
  # edited in them, and the answer that matters is the one that is true immediately before the
  # old node is stopped.
  $adoptPlan    = Get-AdoptionPlan -Task $Task -StageDir $AdoptStage
  $profileDir   = [string] $adoptPlan.ProfileDir
  $srcConfigDir = [string] $adoptPlan.ConfigDir
  $srcConfig    = [string] $adoptPlan.ConfigPath
  $raw          = [string] $adoptPlan.Raw
  $cfg          = $adoptPlan.Config
  $repoPlans    = @($adoptPlan.RepoPlans)
  $srcState     = Join-Path $profileDir '.local\state\sukarfleet'
  $srcSsh       = Join-Path $profileDir '.ssh'
  Write-Step "adopting the per-user node in $profileDir"

  # --- the rollback copy, before the task stops existing ---------------------
  try {
    $taskXml = Export-ScheduledTask -TaskName $TaskName
    Write-Utf8File -Path $TaskBackup -Content ([string] $taskXml)
    Write-Step "exported the '$TaskName' task to $TaskBackup (re-register it with Register-ScheduledTask -Xml to undo this)"
  } catch {
    Write-Die "could not export the '$TaskName' task: $($_.Exception.Message). That export is the only way back, so nothing was changed."
  }

  # --- the fleet SSH key, while the old node is still running ----------------
  # A key that cannot be copied refuses the adoption here, before anything has been stopped.
  [void] (Copy-AdoptedSshKey -Key $adoptPlan.Key -StageDir $AdoptStage)

  # --- stop the old node ----------------------------------------------------
  try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch { }
  Start-Sleep -Seconds 2
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
  Write-Step "unregistered the scheduled task '$TaskName'"
  $trayProcs = @(Get-Process -Name 'sukarfleet-tray' -ErrorAction SilentlyContinue)
  if ($trayProcs.Count -gt 0) {
    $trayProcs | Stop-Process -Force -ErrorAction SilentlyContinue
    Write-Note '  stopped the running tray; the machine-wide install starts its own at the next sign-in'
  }
  Remove-AdoptedTrayStartup -Task $Task -ProfileDir $profileDir

  # --- identity -------------------------------------------------------------
  $srcKey = Join-Path $srcConfigDir 'machine-key.json'
  if (Copy-FileBackup -From $srcKey -ToDir (Split-Path -Parent $NodeMachineKey)) {
    Write-Step 'copied machine-key.json: this machine keeps its fleet identity and does not re-pair'
  } else {
    Write-Warn "no machine-key.json at $srcKey. The node will mint a new identity, and every peer will have to pair with this machine again."
  }
  # The sealed twin is deliberately NOT copied. DPAPI seals to the account that sealed it, and
  # the service runs as a different account, so the copy would be an undecryptable file that
  # looks like a working one. Said rather than tested for: a Test-Path in that directory answers
  # "no" whether the file is absent or the read was refused.
  Write-Note '  any DPAPI-sealed copy of that key stays behind: it is sealed to that account and the service cannot open it'

  # A profile with no secrets directory is an ordinary profile, so that one says nothing.
  [void] (Copy-Tree -From (Join-Path $srcConfigDir 'secrets') -To $SecretsDir)
  # The whole state directory: host key, known_hosts, the audit log and its siblings, the gossip
  # counters, the fleet repo. Enumerating them is how one gets forgotten. The staged mesh secret
  # is the one file that must not travel.
  if (Copy-Tree -From $srcState -To $StateDir -ExcludeFiles @('pending-easytier-secret')) {
    Write-Step 'copied secrets and state (host key, known hosts, audit log, gossip counters)'
  } else {
    Write-Warn "there is no state directory at $srcState. The node starts with a fresh host key and an empty audit log, and every peer that pinned the old host key will refuse it until they pair again."
  }

  # Only the lines this project wrote. A real authorized_keys carries keys for unrelated
  # services, and none of those belong to a service account.
  $srcAuth = Join-Path $srcSsh 'authorized_keys'
  if (Copy-FileBackup -From $srcAuth -ToDir $AdoptStage) {
    $marked = @(Get-Content -LiteralPath (Join-Path $AdoptStage 'authorized_keys') | Where-Object { $_ -like '*# sukarfleet:*' })
    Write-Utf8File -Path $NodeAuthKeys -Content (($marked -join "`r`n") + "`r`n")
    Write-Step "copied $($marked.Count) sukarfleet line(s) out of authorized_keys"
  } else {
    Write-Utf8File -Path $NodeAuthKeys -Content ''
  }

  # --- repos ----------------------------------------------------------------
  # Executes the plan built above and decides nothing: every refusal this could have raised was
  # raised before the task was unregistered. Two outcomes, one printed line each, and
  # Get-RepoAdoptionPlan holds the rule. What decides is where the repo sits: a working tree under
  # the profile moves into the shared root, and a repo inside a dot-directory of that profile
  # stays where the tool that owns it expects to find it.
  foreach ($entry in $repoPlans) {
    $repo = $entry.Repo
    $path = [string] $entry.Path
    $name = [string] $entry.Name
    $plan = $entry.Plan
    if (-not $plan.Move) {
      Write-Step "keeping '$name' where it is at $path : $($plan.Why)"
      if ($plan.Grant) {
        Grant-RepoInPlace -RepoPath $path
        $script:KeptRepoPaths += $path
      }
      continue
    }
    $dest = [string] $entry.Dest
    Write-Step "moving '$name' from $path to $dest : $($plan.Why)"
    # A rename, never a copy: one volume, one atomic call, links kept as links. robocopy /MOVE
    # deleted files out of the source as it copied them and then refused the tree's symlinks
    # ("the path cannot be traversed because it contains an untrusted mount point", error 448),
    # which left a real repository split across both paths. A rename either happens or does not.
    # The one-volume check is in the plan above, taken before anything was stopped.
    if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue }
    try { [IO.Directory]::Move($path, $dest) }
    catch { Write-Die "could not move '$name' from $path to $dest : $($_.Exception.Message). Nothing was moved." }
    Reset-MovedTreeAcl -Root $dest
    # A junction at the old path, so the account that owned this tree keeps its habits: its
    # shell, its editor and its agent sessions all still find it where it used to be.
    if (-not (Test-Path -LiteralPath $path)) {
      $link = Invoke-Native -Exe 'cmd.exe' -Arguments @('/c', 'mklink', '/J', $path, $dest)
      if ($link.ExitCode -eq 0) { Write-Note "  left a junction at $path" }
      else { Write-Warn "could not leave a junction at $path : $(($link.Output | Out-String).Trim()). The repo is at $dest." }
    } else {
      Write-Warn "$path still exists after the move, so no junction was made there. The repo is at $dest."
    }
    $repo | Add-Member -NotePropertyName path -NotePropertyValue $dest -Force
  }

  # --- rewrite the config ---------------------------------------------------
  Set-MachineConfigPaths -Cfg $cfg
  $newJson = (ConvertTo-Json $cfg -Depth 12) + "`r`n"
  if (-not (Test-ConfigRoundTrip -OriginalJson $raw -NewJson $newJson)) {
    Write-Die "rewriting the adopted config would have changed more than the paths, so it was not written. $srcConfig is still there; copy it to $ConfigFile by hand and fix the admin paths yourself."
  }
  Write-Utf8File -Path $ConfigFile -Content $newJson
  Write-Step "wrote $ConfigFile from the adopted config"
  # The staging copies have been read; the originals are still in the profile.
  Remove-Item -LiteralPath $AdoptStage -Recurse -Force -ErrorAction SilentlyContinue
  Write-Note "  the old profile keeps $srcConfigDir and $srcState. Nothing was deleted from it."
}

function New-MachineConfig {
  $easytier = [ordered]@{
    rpcAddr     = $RpcAddr
    serviceName = $MeshServiceName
    cliPath     = $MeshCli
  }
  $cfg = [ordered]@{
    machine       = $MachineName
    role          = $Role
    meshIp        = $MeshIp
    nodePort      = $NodePort
    networkName   = $NetworkName
    peers         = @()
    repos         = @()
    unionPaths    = @('workspace-manifest.json', 'workspace-removals.json')
    easytier      = $easytier
    notifications = [ordered]@{ os = $false }
    admin         = [ordered]@{
      enabled            = $false
      acceptIncoming     = $false
      sshUser            = (ConvertTo-SshUserName -Name $env:USERNAME)
      uiEnabled          = $true
      keyPath            = $NodeSshKey
      knownHostsPath     = (Join-Path $StateDir 'known_hosts')
      authorizedKeysPath = $NodeAuthKeys
      secretsDir         = $SecretsDir
      consoleTokenFile   = $TokenFile
    }
  }
  Write-Utf8File -Path $ConfigFile -Content ((ConvertTo-Json $cfg -Depth 8) + "`r`n")
  foreach ($f in @($NodeAuthKeys, (Join-Path $StateDir 'known_hosts'))) {
    if (-not (Test-Path -LiteralPath $f)) { Write-Utf8File -Path $f -Content '' }
  }
  $shownIp = $MeshIp
  if (-not $shownIp) { $shownIp = '<unset>' }
  Write-Step "wrote $ConfigFile (machine=$MachineName role=$Role meshIp=$shownIp)"
  Write-Note '  peers[] is empty by design; pair from the console. repos[] is empty until you add a repo under the shared root.'
}

if ($doAdopt) {
  Invoke-Adoption -Task $existingTask
} elseif (Test-Path -LiteralPath $ConfigFile) {
  Write-Note "config exists at $ConfigFile; left untouched."
} else {
  New-MachineConfig
}

# Every run, not only an adoption: a repo the config keeps outside the shared root needs the
# service account let in, and a re-install after the account changed (the LocalService fallback,
# or an upgrade of this script) has to reach those repos again. Idempotent: an access rule that
# is already there is merged, and safe.directory lines are added once.
try {
  $cfgNow = Get-Content -LiteralPath $ConfigFile -Raw | ConvertFrom-Json
  $sharedPrefix = $SharedRoot.TrimEnd('\') + '\'
  foreach ($repo in @(Get-Prop -Object $cfgNow -Name 'repos' -Default @())) {
    $rp = [string] (Get-Prop -Object $repo -Name 'path' -Default '')
    if (-not $rp) { continue }
    if ($rp.StartsWith($sharedPrefix, [StringComparison]::OrdinalIgnoreCase)) { continue }
    if (-not (Test-Path -LiteralPath $rp)) { Write-Warn "repo path $rp in the config does not exist; nothing to grant there."; continue }
    if ($script:KeptRepoPaths -notcontains $rp) {
      Write-Step "repo outside the shared root at $rp : letting the service account in"
      Grant-RepoInPlace -RepoPath $rp
      $script:KeptRepoPaths += $rp
    }
  }
} catch {
  Write-Warn "could not read the repos out of $ConfigFile to grant the service account access: $($_.Exception.Message)"
}

# Nothing copied in above carries an ACL of its own: every copy is robocopy with /COPY:DAT,
# which deliberately leaves the S (security) flag out, so the copies take this machine's ACL
# rather than the profile owner's. The node directory's ACE set reaches all of it by
# inheritance, and there is no recursive icacls pass here -- `icacls <dir> /reset` would replace
# the ACL this script just wrote on the node directory itself with the inherited one.

# ---------------------------------------------------------------------------
# Step 11: the mesh transport
# ---------------------------------------------------------------------------

# One implementation of EasyTier on Windows, and it lives in Install-Sukarfleet.ps1. The secret
# is staged inside the node's own state directory and SUKARFLEET_STATE points there, which is
# what makes that script's Test-StagedSecretPath recognise the file as the installer's and
# shred it once the TOML has it.
$meshRan = $false
if ($MeshSecretFile -and -not $SkipMesh) {
  Write-Utf8File -Path $StagedSecret -Content ((Get-Content -LiteralPath $MeshSecretFile -Raw).Trim() + "`n")
  Invoke-Icacls -Arguments @($StagedSecret, '/inheritance:r') -What "removing inherited access from the staged mesh secret"
  Invoke-Icacls -Arguments @($StagedSecret, '/grant:r', "*${SidSystem}:(F)", "*${SidAdmins}:(F)") -What "restricting the staged mesh secret"
} elseif ($MeshSecretFile) {
  # -SkipMesh: the transport the secret belongs to is not being installed here, so the secret is
  # never opened, never copied and never handed on. The finally block below still shreds a file
  # the installer staged, because a secret left lying on disk is worse than one that went unused.
  Write-Note '  -SkipMesh: the network secret file is not read'
}

$savedState = $env:SUKARFLEET_STATE
$env:SUKARFLEET_STATE = $StateDir
try {
  $meshArgs = @{
    Stage           = 'Elevated'
    MachineName     = $MachineName
    Role            = $Role
    NodePort        = $NodePort
    NetworkName     = $NetworkName
    ListenPort      = $ListenPort
    RpcAddr         = $RpcAddr
    MeshServiceName = $MeshServiceName
    UserProfileDir  = $NodeDir
  }
  if ($MeshIp) { $meshArgs['MeshIp'] = $MeshIp }
  if ($PeerList.Count -gt 0) { $meshArgs['PeerUri'] = $PeerList }
  if ((-not $SkipMesh) -and (Test-Path -LiteralPath $StagedSecret)) { $meshArgs['MeshSecretFile'] = $StagedSecret }
  if ($SkipMesh) { $meshArgs['SkipMesh'] = $true }

  if ($SkipMesh) { Write-Step 'mesh transport skipped (-SkipMesh); running the elevated stage for the machine-wide settings it also owns' }
  else { Write-Step 'installing the mesh transport through Install-Sukarfleet.ps1 -Stage Elevated' }
  # & does not throw for a child .ps1 that called `exit 1`: the catch below would never see it,
  # and $meshRan would say "the stage ran" for a stage that refused. $LASTEXITCODE is the only
  # thing that child leaves behind, so it is zeroed first -- a stale code from any native command
  # earlier in this script must not be read as this stage's answer.
  $global:LASTEXITCODE = 0
  & $InstallSukarfleet @meshArgs
  if ($LASTEXITCODE -ne 0) {
    Write-Warn "Install-Sukarfleet.ps1 -Stage Elevated exited $LASTEXITCODE. Its output is above."
  } else {
    $meshRan = $true
  }
} catch {
  Write-Warn "the mesh stage did not finish: $($_.Exception.Message)"
} finally {
  $env:SUKARFLEET_STATE = $savedState
  Remove-SecretFile -Path $StagedSecret
  if ($ShredSecretSource -and $MeshSecretFile) { Remove-SecretFile -Path $MeshSecretFile }
}

if (-not $SkipMesh) {
  $meshSvc = Get-Service -Name $MeshServiceName -ErrorAction SilentlyContinue
  if (-not $meshSvc) {
    Write-Die "the mesh stage left no '$MeshServiceName' service behind. Its output is above. Fix the mesh, then re-run with -SkipMesh to carry on from here."
  }
  Write-Step "mesh transport service '$MeshServiceName' is $($meshSvc.Status)"
}
if (-not $meshRan) { Write-Warn 'carrying on without a confirmed mesh stage.' }

# The mesh stage has just created or rewritten the EasyTier folder with inheritance turned off.
Invoke-AccountExclusion -When 'after the mesh stage'

# ---------------------------------------------------------------------------
# Step 12: wait for the mesh address to exist on an interface
# ---------------------------------------------------------------------------

# "The service is running" and "the overlay address is on an adapter" are two different moments,
# and the node binds to that address. Fifteen seconds, then carry on and say so: a node that
# binds late restarts itself, a node nobody installed does not.
if ($MeshIp) {
  $addrUp = $false
  for ($i = 0; $i -lt 30 -and -not $addrUp; $i++) {
    try {
      $addrUp = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -eq $MeshIp }).Count -gt 0
    } catch { $addrUp = $false }
    if (-not $addrUp) { Start-Sleep -Milliseconds 500 }
  }
  if ($addrUp) { Write-Step "mesh address $MeshIp is up on an adapter" }
  else { Write-Warn "$MeshIp is not on any adapter after 15s. The node will start anyway and bind it when the mesh brings it up; if it never does, check Get-Service $MeshServiceName." }
}

# ---------------------------------------------------------------------------
# Step 13: the service
# ---------------------------------------------------------------------------

function Uninstall-NodeServiceIfPresent {
  $svc = Get-Service -Name $ServiceId -ErrorAction SilentlyContinue
  if (-not $svc) { return }
  if ($svc.Status -ne 'Stopped') {
    [void] (Invoke-Native -Exe $WinSwExe -Arguments @('stop'))
    Start-Sleep -Seconds 2
  }
  [void] (Invoke-Native -Exe $WinSwExe -Arguments @('uninstall'))
  Start-Sleep -Seconds 2
}

# Returns $true only when the service manager says the service is Running. Exit codes are not
# evidence here: WinSW can register a service it then cannot log on as, and the failure arrives
# as a stopped service rather than a non-zero exit.
function Install-NodeService {
  param([Parameter(Mandatory)] [string] $Account)
  Write-NodeServiceXml -Account $Account
  Uninstall-NodeServiceIfPresent

  $r = Invoke-Native -Exe $WinSwExe -Arguments @('install')
  if ($r.ExitCode -ne 0) {
    Write-Host ($r.Output | Out-String)
    return $false
  }
  Start-Sleep -Seconds 1
  if (-not (Get-Service -Name $ServiceId -ErrorAction SilentlyContinue)) {
    Write-Host ($r.Output | Out-String)
    return $false
  }
  # The account is set through the service controller, not the xml. WinSW 2.12 reads a v2
  # <serviceaccount> and quietly registered the service as LocalSystem on a real machine while
  # this script said otherwise. sc config takes a virtual account with no password, and sc qc
  # is then read back, because the account this service runs as is the whole point of it.
  $cfg = Invoke-Native -Exe 'sc.exe' -Arguments @('config', $ServiceId, 'obj=', $Account)
  if ($cfg.ExitCode -ne 0) {
    Write-Host ($cfg.Output | Out-String)
    return $false
  }
  $qc = Invoke-Native -Exe 'sc.exe' -Arguments @('qc', $ServiceId)
  $qcText = ($qc.Output | Out-String)
  if ($qcText -notmatch ('SERVICE_START_NAME\s*:\s*' + [regex]::Escape($Account))) {
    Write-Host $qcText
    Write-Warn "sc qc does not show $Account as the account of '$ServiceId'"
    return $false
  }
  $s = Invoke-Native -Exe $WinSwExe -Arguments @('start')
  if ($s.ExitCode -ne 0) { Write-Host ($s.Output | Out-String) }
  for ($i = 0; $i -lt 20; $i++) {
    $svc = Get-Service -Name $ServiceId -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') { return $true }
    Start-Sleep -Seconds 1
  }
  return $false
}

$serviceUp = Install-NodeService -Account $ServiceAccount
if (-not $serviceUp -and $ServiceAccount -ne 'NT AUTHORITY\LocalService') {
  Write-Warn "the service would not run as $ServiceAccount. That is the virtual account, and some machines refuse to grant it ""log on as a service""; the output above says what Windows said. Falling back to NT AUTHORITY\LocalService, which is a shared account rather than one that exists only for this service."
  $ServiceAccount = 'NT AUTHORITY\LocalService'
  $ServiceSid = $SidLocalSvc
  # Inheritance is dynamic, so rewriting the two roots reaches everything under them.
  Set-NodeDirAcl -Sid $ServiceSid
  Set-SharedRootAcl -Sid $ServiceSid
  # Same rule as step 4: the Users default only for a token this run created, so an upgrade that
  # falls back to LocalService does not undo an administrator's narrowing of the file.
  if ($TokenCreated) {
    Invoke-Icacls -Arguments @($TokenFile, '/grant', "*${SidUsers}:(R)") -What "letting local accounts read $TokenFile"
  }
  [void] (Grant-SidAccess -Path $TokenFile -Sid $ServiceSid -Rights 'Read' -Soft -What "letting LocalService read $TokenFile")
  [void] (Grant-SidAccess -Path $ProgramRoot -Sid $ServiceSid -Rights 'ReadAndExecute, WriteAttributes' -Inherit -What "letting LocalService read $ProgramRoot")
  # A repo adoption left in place was granted to the account this install has just stopped using,
  # and nothing under a profile inherits from the two roots above.
  foreach ($kept in $script:KeptRepoPaths) { Grant-RepoInPlace -RepoPath $kept }
  $script:ServiceFallback = $true
  $serviceUp = Install-NodeService -Account $ServiceAccount
}
if (-not $serviceUp) {
  Write-Die "the '$ServiceId' service is registered but will not run. Read $LogDir\sukarfleet-node.wrapper.log and $LogDir\sukarfleet-node.err.log, then re-run. Everything else on this machine is installed."
}
Write-Step "service '$ServiceId' is running as $ServiceAccount"

# ---------------------------------------------------------------------------
# Step 14: /health
# ---------------------------------------------------------------------------

$port = $NodePort
try {
  $liveCfg = Get-Content -LiteralPath $ConfigFile -Raw | ConvertFrom-Json
  $p = [int] (Get-Prop -Object $liveCfg -Name 'nodePort' -Default 0)
  if ($p -gt 0) { $port = $p }
} catch { }

$healthy = $false
for ($i = 0; $i -lt 40; $i++) {
  try {
    $r = Invoke-WebRequest -Uri "http://127.0.0.1:$port/health" -UseBasicParsing -TimeoutSec 2
    if ($r.StatusCode -eq 200) { $healthy = $true; break }
  } catch { }
  Start-Sleep -Milliseconds 500
}
if ($healthy) { Write-Step "node healthy on 127.0.0.1:$port" }
else { Write-Warn "the node did not answer /health within 20s. Check Get-Service $ServiceId and $LogDir." }

# ---------------------------------------------------------------------------
# Step 15: the tray
# ---------------------------------------------------------------------------

# Nothing here can fail the install. A machine with a daemon and a browser is installed; a
# machine with half a binary in Program Files is not.
$tray = @{ Installed = $false; Reason = '' }
if ($SkipTray) {
  $tray.Reason = '-SkipTray was passed'
} else {
  $base = $TrayReleaseBase
  if (-not $base) { $base = $env:SUKARFLEET_RELEASE_BASE }
  $urlFormat = 'https://github.com/SUKARDADDY/sukarfleet/releases/download/v{0}/{1}'
  if ($base) { $urlFormat = $base.TrimEnd('/') + '/{1}' }
  try {
    $trayTmp = Get-PinnedAsset -PinsFile $PinsFile -AssetPrefix 'sukarfleet-tray-windows-' -Arch $arch `
      -UrlFormat $urlFormat -Label 'the Windows tray'
    $running = @(Get-Process -Name 'sukarfleet-tray' -ErrorAction SilentlyContinue)
    if ($running.Count -gt 0) {
      $running | Stop-Process -Force -ErrorAction SilentlyContinue
      Start-Sleep -Seconds 1
    }
    Move-Item -LiteralPath $trayTmp -Destination $TrayExe -Force
    # Same reason as the WinSW binary above: every account on the machine starts this tray.
    Invoke-Icacls -Arguments @($TrayExe, '/reset', '/Q') -What "resetting the ACL on $TrayExe"
    $tray.Installed = $true
    Write-Step "installed $TrayExe (SHA256 pinned)"
  } catch {
    $tray.Reason = $_.Exception.Message
  }
}

if ($tray.Installed) {
  # HKLM, not HKCU: one value, every account, started with the endpoint and the token file it
  # needs. The tray's own "Start at login" checkbox reads HKCU and is hidden in service mode, so
  # there is one switch for this behaviour and not two that disagree.
  try {
    if (-not (Test-Path -LiteralPath $HklmRunKey)) { [void] (New-Item -Path $HklmRunKey -Force) }
    $cmd = '"' + $TrayExe + '" --endpoint http://127.0.0.1:' + $port + ' --token-file "' + $TokenFile + '"'
    Set-ItemProperty -LiteralPath $HklmRunKey -Name $RunValueName -Value $cmd
    Write-Step "the tray starts for every account at sign-in (HKLM Run value '$RunValueName')"
  } catch {
    Write-Warn "could not register the tray to start at sign-in: $($_.Exception.Message)"
  }
} else {
  Write-Step "no tray on this machine: $($tray.Reason)"
  Write-Note '  the console is the browser GUI below, which works the same way.'
}

# ---------------------------------------------------------------------------
# Step 16: the banner
# ---------------------------------------------------------------------------

$uiUrl = "http://127.0.0.1:$port/ui/"
Write-Host ''
Write-Host '  ------------------------------------------------------------------------'
Write-Host "  sukarfleet is installed machine-wide on $MachineName."
Write-Host ''
Write-Host "  Service:      $ServiceId, running as $ServiceAccount"
if ($script:ServiceFallback) {
  Write-Host '                (the virtual account was refused, so this is the shared LocalService'
  Write-Host '                 account. Other services run as it too; see SECURITY.md.)'
}
Write-Host "                Get-Service $ServiceId"
Write-Host "  Logs:         $LogDir"
Write-Host "  Console:      $uiUrl"
Write-Host "  Token:        $TokenFile"
Write-Host '                The console asks for it once. Any account on this machine can read it.'
Write-Host "  Shared root:  $SharedRoot"
Write-Host '                Clone the repos you want synced in there, then add them in the console.'
Write-Host ''
Write-Host '  It is running now and it starts at boot, with nobody logged in.'
Write-Host ''
Write-Host '  Two things this machine still cannot do, so you are not surprised later:'
Write-Host '    - The admin lane is off. Windows has no sudo. Drive admin from a Linux machine.'
Write-Host '    - NTFS carries ACLs rather than mode bits, so the credential store refuses to'
Write-Host '      hold a password. See docs/PLATFORMS.md.'
Write-Host '  ------------------------------------------------------------------------'
Write-Host ''

# Session 0 has no desktop and a silent install has nobody watching, so this only ever opens a
# browser when a person ran the installer from a session with one.
if (-not $NoOpen -and -not $tray.Installed -and [Environment]::UserInteractive) {
  Start-Process $uiUrl -ErrorAction SilentlyContinue
}

if ($script:Transcribing) { try { [void] (Stop-Transcript) } catch { } }
exit 0
