# SPDX-License-Identifier: AGPL-3.0-or-later
<#
.SYNOPSIS
  Keeps named local accounts out of a machine-wide sukarfleet node that is already installed, or
  lets them back in.

.DESCRIPTION
  The same thing Install-MachineNode.ps1 -ExcludeAccounts does at install time, for a node that is
  already running, without a reinstall. Use it for an account that must not operate the node or
  write the shared root, such as the local account a GitHub Actions runner runs as.

    Set-ExcludedAccounts.ps1 -Add ci-runner           keep ci-runner out, and store it
    Set-ExcludedAccounts.ps1 -Remove ci-runner        let ci-runner back in, and forget it
    Set-ExcludedAccounts.ps1 -Reapply                 apply the stored list again
    Set-ExcludedAccounts.ps1                          show the stored list and check each entry

  More than one name goes comma separated. The list is stored in
  C:\ProgramData\sukarfleet\node\excluded-accounts.json, and every later install or upgrade applies
  it again. Running -Add or -Reapply twice changes nothing the second time.

  Each excluded account is also kept off the EasyTier RPC portal, which serves the mesh secret to
  any local account that asks. Persistent Windows Filtering Platform filters, under the provider
  and sublayer "sukarfleet excluded accounts", let every process connect to the portal's loopback
  port except those of the excluded accounts, including their restricted-token children. The port
  is read from the -r argument the mesh service was registered with.

  An account is refused when it is SYSTEM, LocalService, NetworkService, a service account, the
  account the installed node service logs on as, Administrators or another built-in group, the
  account running this, or not a local user. If anything under the data folder cannot be listed or
  read, the run fails and names the paths. SECURITY.md, "Accounts that must not operate the node",
  says what the entries are and why each protected folder needs its own.

  -Remove takes off every Deny entry for that account on the paths this script manages, which also
  clears entries added by hand before this script existed, and rewrites the filters without it.
  When the last account goes, the filters, the provider and the sublayer go too. It does not touch
  the account's access anywhere else.

.NOTES
  Windows PowerShell 5.1 only: no ternary, no null-coalescing, no PS7-only syntax. Run it elevated.
#>

[CmdletBinding()]
param(
  # Accounts to keep out. Comma separated, or a list.
  [string[]] $Add = @(),
  # Accounts to let back in. Comma separated, or a list.
  [string[]] $Remove = @(),
  # Apply the stored list again, for example after someone changed an access list by hand.
  [switch] $Reapply,
  # The shared root. Read from the value the installer wrote under HKLM\Software\sukarfleet when
  # it is not given.
  [string] $SharedRoot = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$script:Started = Get-Date
function Get-Elapsed { return [int] ((Get-Date) - $script:Started).TotalSeconds }
function Write-Step { param([string] $m) Write-Host ("[exclude] {0,-6} {1}" -f "t+$(Get-Elapsed)s", $m) }
function Write-Note { param([string] $m) Write-Host ("[exclude] {0,-6} {1}" -f "t+$(Get-Elapsed)s", $m) -ForegroundColor DarkGray }
function Write-Warn { param([string] $m) Write-Host ("[exclude] {0,-6} WARNING: {1}" -f "t+$(Get-Elapsed)s", $m) -ForegroundColor Yellow }
function Write-Die  { param([string] $m) Write-Host ("[exclude] {0,-6} ERROR: {1}" -f "t+$(Get-Elapsed)s", $m) -ForegroundColor Red; exit 1 }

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
# Who the node service is. Install-MachineNode.ps1 takes -ServiceAccount, so the service can log on
# as a local user rather than its virtual account, and excluding that user would lock the running
# node out of its own data and the shared root. Both identities are refused: the virtual account,
# whose SID Windows derives from the service name whether or not the service exists, and the
# account the installed service really logs on as. LocalService, the installer's fallback, is
# refused by Get-ExclusionRefusal on its own.
# ---------------------------------------------------------------------------

# The installed service's logon account, as Windows records it, or '' when the service is not
# installed. The tests replace this function.
function Get-NodeServiceStartName {
  $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='sukarfleet-node'" -ErrorAction Stop
  if ($svc) { return [string] $svc.StartName }
  return ''
}

# The SID of a logon account as Win32_Service spells it. The built-in names are matched rather than
# looked up, because Windows spells NT AUTHORITY in the local language and a lookup of the English
# name can fail on a French or German machine.
function Resolve-ServiceLogonSid {
  param([AllowEmptyString()] [string] $StartName)
  $n = $StartName.Trim()
  if (-not $n) { return '' }
  if ($n -match '^(NT AUTHORITY\\)?(LocalSystem|SYSTEM)\z') { return 'S-1-5-18' }
  if ($n -match '^(NT AUTHORITY\\)?LocalService\z') { return 'S-1-5-19' }
  if ($n -match '^(NT AUTHORITY\\)?NetworkService\z') { return 'S-1-5-20' }
  if ($n.StartsWith('.\')) { $n = $n.Substring(2) }
  return [string] (ConvertTo-AccountSid -Name $n)
}

# @{ Sids; StartName; Problem }. A logon account that cannot be resolved is a problem, not a gap:
# without its SID this script cannot tell whether a name it is asked to exclude is the service.
function Get-NodeServiceSids {
  $sids = @()
  $sc = Invoke-Native -Exe 'sc.exe' -Arguments @('showsid', 'sukarfleet-node')
  foreach ($line in $sc.Output) {
    if ([string] $line -match 'S-1-5-80-[0-9-]+') { $sids += $Matches[0]; break }
  }
  $start = ''
  try { $start = Get-NodeServiceStartName }
  catch { return @{ Sids = $sids; StartName = ''; Problem = "could not ask Windows which account the node service logs on as: $($_.Exception.Message)" } }
  if (-not $start) { return @{ Sids = $sids; StartName = ''; Problem = '' } }
  $sid = Resolve-ServiceLogonSid -StartName $start
  if (-not $sid) { return @{ Sids = $sids; StartName = $start; Problem = "the node service logs on as '$start', and Windows gives that name no SID" } }
  if ($sids -notcontains $sid) { $sids += $sid }
  return @{ Sids = $sids; StartName = $start; Problem = '' }
}

# ---------------------------------------------------------------------------
# What was asked. Checked before anything is looked up, so a mistyped command is refused the same
# way on any machine.
# ---------------------------------------------------------------------------

$AddList = @(Split-AccountList $Add)
$RemoveList = @(Split-AccountList $Remove)
$modes = 0
if ($AddList.Count -gt 0) { $modes++ }
if ($RemoveList.Count -gt 0) { $modes++ }
if ($Reapply) { $modes++ }
if ($modes -gt 1) {
  Write-Die 'pass one of -Add, -Remove or -Reapply, or none of them to show the stored list. Nothing was changed.'
}
foreach ($name in ($AddList + $RemoveList)) {
  if (-not (Test-AccountNameText $name)) {
    Write-Die "'$name' is not a Windows account name. Use the local account's name, comma separated for more than one. Nothing was changed."
  }
}
if ($SharedRoot -and ($SharedRoot -match '[\x00-\x1f\x7f"*?<>|]')) {
  Write-Die "-SharedRoot '$SharedRoot' holds a character Windows does not allow in a path. Nothing was changed."
}

if (-not $env:ProgramData) {
  Write-Die 'this script is for a machine-wide node on Windows. Nothing was changed.'
}
if (-not (Test-Elevated)) {
  Write-Die 'changing access lists under C:\ProgramData and the shared root needs administrator rights. Run this from an elevated PowerShell. Nothing was changed.'
}

$DataRoot = Join-Path $env:ProgramData 'sukarfleet'
$NodeDir = Join-Path $DataRoot 'node'
$ExclusionList = Join-Path $NodeDir 'excluded-accounts.json'
if (-not (Test-Path -LiteralPath (Join-Path $NodeDir 'config.json'))) {
  Write-Die "there is no machine-wide node here: $NodeDir\config.json does not exist. Use Install-MachineNode.ps1 -ExcludeAccounts for a new install. Nothing was changed."
}
if (-not $SharedRoot) {
  $recorded = Get-ItemProperty -LiteralPath 'HKLM:\Software\sukarfleet' -Name 'SharedRoot' -ErrorAction SilentlyContinue
  if ($recorded -and $recorded.PSObject.Properties['SharedRoot'] -and $recorded.SharedRoot) { $SharedRoot = [string] $recorded.SharedRoot }
  else { $SharedRoot = 'C:\AI_Agent' }
}

$Service = Get-NodeServiceSids

# The mesh service and the RPC address the installer registered, from the node's config, where the
# installer writes both. Resolved before anything is changed, and only by the modes that add or
# check the RPC portal block: -Remove lifts the filters by key, whatever port they were written for.
function Get-RpcPortalPort {
  $serviceName = 'easytier-fleet'
  $rpcAddr = '127.0.0.1:15888'
  $cfg = $null
  try { $cfg = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $NodeDir 'config.json'))) }
  catch { Write-Die "could not read $NodeDir\config.json: $($_.Exception.Message). Nothing was changed." }
  if ($cfg -and $cfg.PSObject.Properties['easytier'] -and $cfg.easytier) {
    $et = $cfg.easytier
    if ($et.PSObject.Properties['serviceName'] -and $et.serviceName) { $serviceName = [string] $et.serviceName }
    if ($et.PSObject.Properties['rpcAddr'] -and $et.rpcAddr) { $rpcAddr = [string] $et.rpcAddr }
  }
  if ($serviceName -notmatch '^[A-Za-z0-9_.-]{1,80}\z') {
    Write-Die "easytier.serviceName '$serviceName' in $NodeDir\config.json is not a Windows service name. Nothing was changed."
  }
  $rpc = Resolve-RpcPortalPort -ServiceName $serviceName -ConfiguredAddr $rpcAddr
  if ($rpc.Problem) { Write-Die "$($rpc.Problem). Nothing was changed." }
  return $rpc
}

$stored = Read-ExclusionList -Path $ExclusionList
if (@($stored.Problems).Count -gt 0) {
  Write-Die ("the stored list could not be read: " + (@($stored.Problems) -join '; ') + ". Fix or delete $ExclusionList, then run this again. Nothing was changed.")
}
$storedAccounts = @($stored.Accounts)

# Adding and reapplying both need to know who the service is, and both check every account they
# are about to apply, the stored ones included.
function Get-AccountsToApply {
  param([AllowEmptyCollection()] [object[]] $Accounts = @())
  if ($Service.Problem) { Write-Die "$($Service.Problem). Nothing was changed." }
  $sorted = Split-ExclusionsToApply -Accounts $Accounts -ServiceSid $Service.Sids -InstallerSid (Get-CurrentUserSid)
  if (@($sorted.Refused).Count -gt 0) {
    Write-Die ('refused: ' + (@($sorted.Refused) -join '; ') + '. Remove those with -Remove <name>. Nothing was changed.')
  }
  foreach ($line in @($sorted.Skipped)) { Write-Warn "$line. Remove it with -Remove <name> if it should have access." }
  return @($sorted.Apply)
}

function Write-StoredList {
  param([AllowEmptyCollection()] [object[]] $Accounts = @())
  if (Write-ExclusionList -Path $ExclusionList -Accounts $Accounts) {
    if (@($Accounts).Count -eq 0) { Write-Step "no accounts are excluded any more; removed $ExclusionList" }
    else { Write-Step "stored the excluded accounts in $ExclusionList ($(@($Accounts | ForEach-Object { $_.name }) -join ', '))" }
  }
}

if ($AddList.Count -gt 0) {
  if ($Service.Problem) { Write-Die "$($Service.Problem). Nothing was changed." }
  $resolved = Resolve-ExcludedAccounts -Names $AddList -ServiceSid $Service.Sids -InstallerSid (Get-CurrentUserSid)
  if (@($resolved.Problems).Count -gt 0) {
    Write-Die ('refused: ' + (@($resolved.Problems) -join '; ') + '. Nothing was changed.')
  }
  $merged = @(Merge-ExcludedAccounts -Stored $storedAccounts -Added @($resolved.Accounts))
  $accounts = @(Get-AccountsToApply -Accounts $merged)
  $rpc = Get-RpcPortalPort
  Write-StoredList -Accounts $merged
  $written = 0
  try { $written = Set-AccountExclusions -Accounts $accounts -DataRoot $DataRoot -SharedRoot $SharedRoot }
  catch { Write-Die "$($_.Exception.Message). Run this again with -Reapply once the cause is fixed." }
  $filters = 0
  try { $filters = Set-RpcPortalBlocks -Accounts $accounts -Port $rpc.Port }
  catch { Write-Die "$($_.Exception.Message). Run this again with -Reapply once the cause is fixed." }
  Write-Step "$(@($accounts | ForEach-Object { $_.name }) -join ', ') kept out of $DataRoot and $SharedRoot ($written new deny entries) and off the EasyTier RPC portal on port $($rpc.Port) ($filters filters written)"
  exit 0
}

if ($RemoveList.Count -gt 0) {
  # A stored name is matched first, so an account that has since been deleted can still be
  # forgotten. Any other name must be a local user: it may carry entries added by hand. The service
  # account is not refused here: lifting an entry can only give access back.
  $lift = @()
  $others = @()
  foreach ($name in $RemoveList) {
    $short = $name
    if ($name.IndexOf('\') -ge 0) { $short = $name.Substring($name.IndexOf('\') + 1) }
    $hit = @($storedAccounts | Where-Object { $_.name -eq $short })
    if ($hit.Count -gt 0) { $lift += $hit } else { $others += $name }
  }
  if ($others.Count -gt 0) {
    $resolved = Resolve-ExcludedAccounts -Names $others
    if (@($resolved.Problems).Count -gt 0) {
      Write-Die ('refused: ' + (@($resolved.Problems) -join '; ') + '. Nothing was changed.')
    }
    $lift += @($resolved.Accounts)
  }
  $lift = @(Merge-ExcludedAccounts -Added $lift)
  $liftSids = @($lift | ForEach-Object { $_.sid })
  $remaining = @($storedAccounts | Where-Object { $liftSids -notcontains $_.sid })
  # The accounts that stay are kept off the RPC portal by the same filters, rewritten without the
  # ones let back in, so the port is resolved now, before anything changes. With none left, the
  # filters, the provider and the sublayer all go.
  $keep = @()
  if ($remaining.Count -gt 0) {
    $sorted = Split-ExclusionsToApply -Accounts $remaining -ServiceSid $Service.Sids -InstallerSid (Get-CurrentUserSid)
    foreach ($line in @($sorted.Refused) + @($sorted.Skipped)) { Write-Warn "$line, so the RPC portal filters leave it out." }
    $keep = @($sorted.Apply)
  }
  $rpc = $null
  if ($keep.Count -gt 0) { $rpc = Get-RpcPortalPort }
  $changed = 0
  try { $changed = Remove-AccountExclusions -Accounts $lift -DataRoot $DataRoot -SharedRoot $SharedRoot }
  catch { Write-Die "$($_.Exception.Message). The stored list was left as it was; run this again once the cause is fixed." }
  $filters = 0
  try {
    if ($keep.Count -gt 0) { $filters = Set-RpcPortalBlocks -Accounts $keep -Port $rpc.Port -Lifted $lift }
    else { $filters = Remove-RpcPortalBlocks -Accounts $lift }
  } catch { Write-Die "$($_.Exception.Message). The stored list was left as it was; run this again once the cause is fixed." }
  Write-StoredList -Accounts $remaining
  $what = "$filters RPC portal filters rewritten"
  if ($keep.Count -eq 0) { $what = "$filters RPC portal filters taken off" }
  Write-Step "$(@($lift | ForEach-Object { $_.name }) -join ', ') let back in ($changed items changed, $what). They have the access every local account has."
  exit 0
}

if ($Reapply) {
  if ($storedAccounts.Count -eq 0) { Write-Step 'no accounts are stored, so there is nothing to apply'; exit 0 }
  $accounts = @(Get-AccountsToApply -Accounts $storedAccounts)
  if ($accounts.Count -eq 0) { Write-Step 'no stored account can be applied on this run'; exit 0 }
  $rpc = Get-RpcPortalPort
  $written = 0
  try { $written = Set-AccountExclusions -Accounts $accounts -DataRoot $DataRoot -SharedRoot $SharedRoot }
  catch { Write-Die "$($_.Exception.Message). Run this again once the cause is fixed." }
  $filters = 0
  try { $filters = Set-RpcPortalBlocks -Accounts $accounts -Port $rpc.Port }
  catch { Write-Die "$($_.Exception.Message). Run this again once the cause is fixed." }
  Write-Step "$(@($accounts | ForEach-Object { $_.name }) -join ', ') kept out of $DataRoot and $SharedRoot ($written new deny entries) and off the EasyTier RPC portal on port $($rpc.Port) ($filters filters written)"
  exit 0
}

# No mode: show the stored list and whether each entry is in place. Reads only.
if ($storedAccounts.Count -eq 0) {
  Write-Step "no accounts are excluded on this node. Every local account can read the console token, write $SharedRoot, and read the mesh secret from the EasyTier RPC portal."
  exit 0
}
$rpc = Get-RpcPortalPort
$items = @()
try { $items = @(Get-ExclusionItems -DataRoot $DataRoot -SharedRoot $SharedRoot) }
catch { Write-Die "$($_.Exception.Message). The check is incomplete." }
$blocked = $false
try { $blocked = Test-RpcPortalBlocks -Accounts $storedAccounts -Port $rpc.Port }
catch { Write-Die "could not read the WFP filters: $($_.Exception.Message). The check is incomplete." }
$missing = 0
foreach ($a in $storedAccounts) {
  Write-Step "$($a.name) ($($a.sid))"
  foreach ($t in $items) {
    $present = $false
    try { $present = Test-ExclusionPresent -Path $t.Path -Sid $a.sid -Container $t.Container }
    catch { Write-Die "could not read the access list of $($t.Path): $($_.Exception.Message). The check is incomplete." }
    if ($present) { Write-Note "  denied on $($t.Path)" }
    else { Write-Warn "  NOT denied on $($t.Path)"; $missing++ }
  }
  if ($blocked) { Write-Note "  blocked from the EasyTier RPC portal on port $($rpc.Port)" }
  else { Write-Warn "  NOT blocked from the EasyTier RPC portal on port $($rpc.Port)"; $missing++ }
}
if ($missing -gt 0) { Write-Warn "$missing entries are missing. Run this again with -Reapply to put them back."; exit 2 }
exit 0
