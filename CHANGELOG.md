# Changelog

Notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Versioning

[Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the version is `0.x`, the wire
protocol may still change: any change to the bytes two machines exchange is a **minor** bump, never
a patch, and it is called out in its entry. Two machines on the same minor version can talk to each
other. Anything else has to be read here first.

## [Unreleased]

The next release is a minor one. The bytes of every message two machines exchange are unchanged, and
0.1 and 0.2 machines pair and talk with this version, but the `/git/*` routes are gone.

### Removed

- **Git sync.** The daemon no longer syncs repositories between machines. It commits nothing, merges
  nothing, serves no git over the mesh and pushes nothing to a remote. sukarfleet manages machines:
  presence, commands, screenshots and the audit log. Repositories a machine was syncing stay where
  they are, on the branch they were on. Read
  [upgrading from 0.2](docs/OPERATIONS.md#upgrading-from-02-or-older) first if you used it.
  - The MCP tools `fleet.sync_status` and `fleet.repo_add`. `fleet.pair_code` and `fleet.pair_redeem`
    stay. Their audit entries are now called `pair-setup-requested` and `pair-setup-completed`.
  - The `syncStale` field in `fleet.peers`, and `sync` in the access tools.
  - The sync column in `sukarfleet-cli status`, and the repository lists in the console and the tray.
  - The sync alarms. One that was active during the upgrade disappears without a "recovered" message.
  - `scripts/fleet-guard.sh`, and `-Repo` in `Install-Sukarfleet.ps1`.

### Changed

- **Each machine checks its own audit log**, at start and every ten minutes. The check used to run
  only as part of the sync, over a shared copy, so a machine that synced nothing never checked at all.
  A log that already has a hole or unreadable bytes will say so after the upgrade.
  `src/audit-baseline.ts` reads the machine's own log and takes no path any more.
- **A config with sync settings still loads.** They do nothing, stay in the file, and the daemon names
  the repositories it no longer syncs at each start.
- **Adopting a per-user Windows node leaves its repositories alone.** The machine-wide installer used
  to move them into the shared root, or give the service account write access to them.

### Security

- **Excluded accounts can no longer read the mesh secret from the EasyTier RPC portal.** EasyTier
  serves an unauthenticated management portal on 127.0.0.1:15888, and on a machine-wide Windows node
  any local account could run `easytier-cli node config` against it and read the network secret,
  or change the mesh. `-ExcludeAccounts` and `Set-ExcludedAccounts.ps1` now also add persistent Windows
  Filtering Platform filters: a permit for every process except the excluded accounts', then a
  block for the rest. A restricted-token child of an excluded account, with its user SID
  deny-only, is refused too. Run `Set-ExcludedAccounts.ps1 -Reapply` on a node excluded before this change.
- **The Windows installer no longer passes wizard answers through a command shell.** Setup used to
  start its PowerShell scripts through `cmd.exe`, with each answer spliced between double quotes.
  A peer address, machine name or other field holding a double quote and an ampersand ran the rest
  of the field as a command, under the installer's elevated token, before any script checked it.
  Setup now writes every answer to a JSON settings file and starts `powershell.exe` directly with
  fixed switches, the script path and the settings file path. The scripts read the file with
  `-SettingsFile`, check the machine name, mesh address, peer URIs and paths, and keep their own
  log. A value that fails a check is refused like any other refusal: a machine-wide install exits
  7 with nothing installed. The per-user script's elevated stage and the machine-wide uninstaller
  no longer take answers on their command lines either.
- **The typed mesh secret is never written under a wider access list.** Setup used to write the
  secret first, then run `icacls`, and carry on with the inherited access list if `icacls`
  failed. It now creates a fresh directory, restricts it to Administrators and SYSTEM (and the
  installing account on a per-user install) before writing anything, and refuses links. If the
  restriction cannot be applied, Setup removes the directory and stops the install without
  writing the secret.

### Changed

- **The macOS bootstrap uses the project's own names.** `install/macos.ts` creates the node's
  LaunchAgent as `org.sukarfleet.node`. `fleet.node_init` takes optional `easytierCliPath` and
  `easytierServiceName` for the EasyTier install it runs over, defaulting to
  `/usr/local/bin/easytier-cli` and `org.sukarfleet.easytier`. A node set up before this keeps its
  existing labels: the bootstrap only runs where no configuration exists.
- **Release tray binaries carry no build-machine paths.** The Windows tray workflow and the new
  `clients/tray/tools/build-release.sh` rewrite the cargo registry and checkout paths with
  `--remap-path-prefix`, and the workflow fails if a `C:\Users\` path survives.
- **The privacy guard reads its maintainers' own names from outside the repository.**
  `tests/no-personal-data.test.ts` keeps its shape checks and loads literal names from
  `$SUKARFLEET_PRIVATE_DENYLIST` or `~/.config/sukarfleet/private-denylist.txt`, skipping that part
  when the file is absent, so the check no longer publishes the names it guards.

## [0.2.0] - 2026-10-26

Every machine in a fleet can now be driven from one agent through MCP: full nodes, machines reached
over SSH only, and native Windows accounts. Windows gains an installer with a machine-wide service,
sync heals the stale locks and lost commits that used to need a person, and a mesh peer that loses
its route on one node is detected and re-announced without a restart. **Wire change:**
`/pair/hello` accepts an optional `enrollId` (see the enrollment entry below); a hello without one
is unchanged, so 0.1 and 0.2 machines pair and sync with each other.

### Added

- **MCP access to machines that run no node.** `fleet.access_register` records an existing SSH
  account on another machine, with its private key and a pinned host key, and `fleet.run` runs an
  audited command there with a deadline that ends the whole process group. `fleet.screenshot`
  returns a macOS machine's screen as an inline PNG, through a GUI permission broker when the login
  session needs one. These machines sync nothing and are listed apart from full nodes in
  `fleet.peers`. SSH ignores ambient configuration and forwarding, and a transport failure reports
  the command's completion as unknown and is never retried.
- **Native Windows commands through `fleet.run`.** A Windows account registers with
  `platform: "windows"`. The command runs in Windows PowerShell 5.1 inside a kill-on-close Job
  Object, so the deadline ends everything it started. Nothing is installed on the target, and
  `asRoot` is refused because the lane cannot elevate there.
- **Peer-only Git sync, set up through MCP.** `fleet.repo_add` adopts an existing checkout for sync
  between machines without a restart, and a fresh macOS machine can be paired and initialised from
  MCP. A peer-only repository never pushes a branch or a derived `main` to origin, and it syncs on
  its own loop, so retries in another repository do not hold it up. macOS vets its clock with a
  read-only SNTP measurement, so auto-commit works there.

- **One-click enrollment, generated from the console.** The Fleet screen has an "Add a machine" card
  that writes a single double-clickable `.cmd` for a Windows machine that is not here yet. It
  carries the fleet's network name, its mesh secret, a mesh address allocated at mint, and a
  single-use enrollment token. Copy it to the machine, double-click it, accept one UAC prompt, and
  the machine installs itself and pairs with the one that generated it. Nothing is typed on the
  other end. New: [`src/enroll.ts`](src/enroll.ts) (the token store),
  [`src/meshalloc.ts`](src/meshalloc.ts) (the address allocator),
  [`src/installer.ts`](src/installer.ts) (rendering and issuing), and `/api/ui/enroll` on the
  console API. **Wire change:** `/pair/hello` accepts an optional `enrollId` in its payload, naming
  which credential the MAC is taken under. A hello without one canonicalises exactly as before, so
  a machine on an older version pairs with a machine on this one as it always did.
  - The token is 256 bits, single use, bound to one machine name and one mesh address, and expires
    after 24 hours. The daemon stores the key derived from it, never the token.
  - **The generated file is a bearer credential**: it carries the mesh secret, so anyone holding it
    can join the mesh until it expires. Revoking closes pairing and does not rotate the secret. The
    file says so at the top, in plain text, above the payload. See
    [`SECURITY.md`](SECURITY.md#trust-model).

- **A Windows installer that can install machine-wide.** One EXE,
  `sukarfleet-setup-windows-x86_64.exe`, built by
  [`.github/workflows/installer-windows.yml`](.github/workflows/installer-windows.yml) and asking
  which scope you want. **Per-user** is the install Windows has always had here: a scheduled task
  named `sukarfleet`, running as you, gone when you sign out. **Machine-wide** is new: a Windows
  service named `sukarfleet-node`, start type `Automatic`, running as the virtual account
  `NT SERVICE\sukarfleet-node` rather than as SYSTEM, up at boot with nobody signed in. It keeps one
  fleet identity for the PC in `C:\ProgramData\sukarfleet\node` and one shared checkout at
  `C:\AI_Agent`, and it can adopt an existing per-user install in place rather than pairing again.
  New: `install/windows/sukarfleet.iss`, `Install-MachineNode.ps1`, `Uninstall-MachineNode.ps1`,
  `Pins.ps1` and `sukarfleet-node.xml`. `Add-To-Fleet.cmd` is unchanged, and one-click
  enrollment still generates the `.cmd`. `Install-Sukarfleet.ps1` now reads the tray pin through
  the shared `Pins.ps1` instead of its own copy of the parser.
  - The EXE is **not signed**. SmartScreen warns, and the SHA256 the build prints is the check that
    is available until a certificate exists.
  - Uninstall removes the service, the program and the registry entries and keeps the node
    directory, the shared checkout and the mesh service, and says so.
  - The service pins `core.hooksPath`, `core.fsmonitor=false` and `commit.gpgsign=false` with
    `GIT_CONFIG_COUNT`, which ranks above a repository's own config. The shared root is writable
    by every local account, so a repository's config is not trusted; the global gitconfig alone
    lost to it. This needs git 2.31, and the installer refuses an older git. Filter and merge
    drivers have no such switch: [`SECURITY.md`](SECURITY.md) says to remove write access to the
    shared root for any account you exclude from the console token.
  - Adoption copies the key named by the adopted config's `admin.keyPath` (and its `.pub`), not
    only `~/.ssh/id_sukarfleet_ed25519`, and checks both copies before the old node is stopped. A
    configured key that cannot be read refuses the install with nothing changed.

- **A console token, for a node more than one account can reach.** A machine-wide node shares its
  loopback with every account on the PC, and loopback is not a caller identity, so `/api/ui/*` and
  `POST /mcp` now accept an optional bearer token. Set `admin.consoleTokenFile` and the node reads
  that file and compares in constant time; leave it absent and nothing changes, which is what a
  per-user install does. A refused request is `401` with `error: "console-token-required"`; the
  browser console asks for the token on exactly that, holds it in `sessionStorage`, and the tray
  takes `--token-file`. `sukarfleet-cli audit tail` and `admin run|status|trust` read the same
  `admin.consoleTokenFile` from their config and send the header themselves; a file that is set but
  unreadable stops them with a message naming the path. `POST /pair/hello`, `/health`, `/status` and the peer routes are untouched:
  a machine that is pairing does not have the token yet. **Who may read that file on a machine-wide
  install, and how to narrow it, is in [`SECURITY.md`](SECURITY.md).**

- **`SUKARFLEET_CONFIG_DIR`.** The directory holding the machine key, the sealed credential and the
  secrets directory can now be moved, which `SUKARFLEET_CONFIG` and `SUKARFLEET_STATE` could not do.
  Absent, it is `~/.config/sukarfleet` exactly as before. The Windows service is what needed it: a
  service account has no profile worth writing an identity into.

- **CI builds the Windows installer and installs with it.**
  `.github/workflows/installer-windows.yml` parses every `install/windows/*.ps1` under Windows
  PowerShell 5.1 and PowerShell 7, compiles the EXE, then runs it silently in both scopes on the
  runner and checks what it left behind: a scheduled task and a `/health` of 200 for per-user, a
  running service and a `401` that turns into a `200` with the token for machine-wide. `ci.yml`
  gains a `pwsh-parse` job so the same parse runs on every pull request. The scripts had no test
  cover of any kind before this.

- **The tray console on Windows.** A Windows machine gets the same tray icon and console window a
  Linux one gets, rather than a URL to paste into a browser.
  [`.github/workflows/tray.yml`](.github/workflows/tray.yml) builds the binary on a Windows runner,
  and `Install-Sukarfleet.ps1` fetches it, checks it against the SHA256 pinned in
  [`install/easytier-pins.txt`](install/easytier-pins.txt), puts it in the Start menu and registers
  it to start at sign-in. Nothing about it can fail an install: an unreleased, unpinned or
  undownloadable tray leaves the machine with the browser console and says which of those it was.
- The tray now follows the platform it runs on. Left click opens the console on Windows and the
  menu on Linux, which is each platform's own convention and, on Linux, the only option, since SNI
  trays deliver no click events. For a node that is not answering it copies the scheduled task's
  start command on Windows instead of systemd's.

### Fixed

- **A stale git lock wedged a repo's sync for twelve days.** The daemon exited over a running git on
  stop, systemd SIGKILLed the git, and the `index.lock` it left made every later `git add` fail.
  Shutdown now drains its children (wait up to 30 s, then SIGTERM, then SIGKILL with the orphaned
  locks removed). A git step the daemon has to SIGKILL no longer leaves its locks behind. Each cycle
  also removes a lock older than `thresholds.staleGitLockMin` (new, default 10 minutes) when no live
  process can still own it, and then carries on in the same tick. A lock someone still holds, such as
  a `git commit` waiting on its editor, is left alone. The rule is machine-wide: nothing is removed
  while anything has the lock open for writing (asked of the kernel with a lease on Linux) or any
  lock-capable git other than the daemon's own is running anywhere on the machine. A cycle
  blocked by a lock, or by a merge someone left open, is deferred instead of reported as a critical
  error, and a merge the daemon itself left half-done is aborted and redone, never committed. See
  [`docs/OPERATIONS.md`](docs/OPERATIONS.md#an-orphaned-git-lock-clears-itself).
- **A push rejected as non-fast-forward stayed rejected.** When origin holds commits on this
  machine's own sync branch that the local branch lost, the cycle now merges origin's copy back under
  the peer-merge conflict rules and retries the push. It never forces.
- **A Linux machine committed a file Windows cannot check out,** `_tmp/x/check:css.log`, and the
  Windows peer's merge failed every cycle after. The auto-commit now leaves out every path Windows
  refuses (`<>:"|?*\`, control characters, a trailing dot or space, reserved names like `CON`) and
  takes any already in the index out of it with `git rm --cached`, leaving the file on disk. The same
  check runs before every commit the daemon makes, merges and `postMerge` output included.
- **A single sync error was 226,000 characters long.** It carried the whole `git add -A -- <every
  path>` argv into `/status`, gossip and the MCP tools. Sync errors are now capped at 2,000
  characters and keep git's `fatal:` and `error:` lines.
- **A peer that drops off one node's routing table while staying on the mesh is now detected and
  healed without a restart.** EasyTier 2.6.4 can delete a peer's route metadata after a short
  outage on one node while that node's route-sync partner never sends it again (upstream
  [EasyTier #2597](https://github.com/EasyTier/EasyTier/issues/2597), fixed in 2.7.0). The peer's
  connection stays up and every other node still routes to it, but this node drops its traffic.
  The daemon now compares `peer-center` with `peer list` on every transport poll and raises a
  critical `peer-route-missing` alarm, named by hostname when it has seen one, after three
  consecutive polls. On the other side, a node that routes to a peer, sees it alive in the peer
  center, and still gets no gossip from it re-announces its own route info. That is the only fix
  for this fault short of a restart. 2.6.4 has no direct command for it, so the daemon creates
  and revokes a throwaway credential, the one runtime field its CLI can change. No connection
  drops. It runs at most once per 15 minutes. `sukarfleet-cli mesh reannounce` does the same by
  hand. See [`docs/OPERATIONS.md`](docs/OPERATIONS.md#a-peer-is-on-the-mesh-but-has-no-route-here).

- **A laptop that was simply asleep raised a critical alarm, then kept raising it.** `peer-offline`
  fired the moment gossip presence lapsed, at critical urgency, and repeated every
  `alarmRepeatMin` for as long as the machine stayed away. A roamer shut for the weekend was worth
  a hundred desktop notifications, none of which anyone could act on, which is how an operator
  learns to ignore the ones that matter. Presence and fault are now two different questions. A
  peer has to be out of contact for `thresholds.peerOfflineAlarmMin` (new, default 720 minutes)
  before its absence is a fault at all, that fault is `normal` rather than `critical`, and it
  notifies once per absence instead of on every repeat. It stays latched and visible in `/status`
  and the tray the whole time, and it still announces its own recovery. Set the threshold to `0`
  for a fleet where every machine is meant to be on, and offline is a fault the second presence
  lapses. An anchor going dark is untouched by any of this: that is `anchor-unreachable`, raised
  from the transport, still immediate and still critical.
- **A latched fault kept the severity it was born with.** `evaluate` refreshed an existing fault's
  message every tick but never its urgency, so a `peer-offline` latched as `critical` under the old
  rules went on reporting `critical` in `/status`, the tray and any monitor reading the fault list
  after the daemon had started calling it `normal`. Found on a live anchor minutes after the change
  above shipped. Urgency is now refreshed the same way the message is. Reclassifying is not an
  event: the latch keeps its `firstSeenMs` and notifies nobody.
- **One machine being off lit two alarms.** A peer that is not on the mesh cannot have a reachable
  SSH admin lane, so `admin-peer-unreachable` was restating `peer-offline` in different words. It
  is now suppressed for a peer presence already reports as offline, and says what it was for: a
  machine that is up and whose lane will not answer.
- **A Windows machine with a capitalised account name could not pair at all.** The installer wrote
  `admin.sshUser` straight from `%USERNAME%`, and `sanitizeBundle` validates every bundle's
  `sshUser` against `^[a-z_][a-z0-9_-]{0,31}$` — including the machine's own. So a box whose user
  was `Alex` failed its own local validation and pairing died with "This machine has no usable SSH
  identity yet", which named the symptom and not the cause. The installer now folds the account name
  into a name that validator accepts. The value is inert on Windows anyway: the admin lane is off and
  nothing dials it.
- **The Windows installer opened the firewall for the mesh transport but not for the node's own
  port,** so a machine could join the mesh and answer nothing. It now adds an inbound rule for the
  node port scoped to the mesh subnet, which is what the Linux elevated stage has always done.
- **A fresh Windows machine held every commit as "clock unvetted"** because stock W32Time is not
  running. The elevated stage now starts the time service and asks it to resync. A failure is a
  warning: an unvetted clock costs commits, not the install.
- **`docs/PLATFORMS.md` and the installer banner still said pairing does not work on Windows.**
  `e6a2841` fixed that and validated it end to end on a real Windows 10 node; the prose never moved.

### Changed

- The Linux tray pin lookup asks for `sukarfleet-tray-linux-` rather than `sukarfleet-tray-`, which
  the Windows lines also match. Two pins for one version and architecture are refused, not guessed
  between, so leaving it would have cost Linux its tray the moment Windows got one.
- The Windows lane now fetches and bundles third-party code, which it did not before, so
  [`THIRD-PARTY.md`](THIRD-PARTY.md) says so: the Inno Setup loader is bundled inside the EXE this
  project publishes (licence text in [`LICENSES/InnoSetup.txt`](LICENSES/InnoSetup.txt)), and WinSW
  2.12.0 and Bun are fetched against SHA256 pins in
  [`install/easytier-pins.txt`](install/easytier-pins.txt), on the same terms as EasyTier. An
  unfilled pin is a refusal, not an unverified download.

## [0.1.0] - 2026-09-05

First public release. It has run the maintainers' own two-machine fleet daily since 2026-08-04.

### Added

- **The daemon.** A per-machine service that keeps configured git repositories in sync between
  paired machines over a mesh: real commits and real merges, no last-write-wins store. Gossip,
  pairing, health, a loopback console and a loopback MCP server for an agent to read the peer table
  and the audit log. AGPL-3.0-or-later.
- **The tray console.** A native tray application built on Tauri, showing fleet health, and running
  the pairing and setup screens without a terminal. Separate binary, MIT.
- **The Linux installer.** One command on Debian or Ubuntu clones the repository at a release tag
  and installs from the checkout you can read first. Exactly one step asks for a password, and it
  is the one that installs the mesh transport and opens the listener ports. Idempotent: re-running
  it with a newer tag is the upgrade path. Every failure message and its exit code are specified in
  [`docs/INSTALL-FLOW.md`](docs/INSTALL-FLOW.md).
- **The Windows installer, as beta.** `install/windows/Add-To-Fleet.cmd` does both stages behind one
  UAC prompt. Sync, gossip, pairing and the console are implemented and were run end to end on a
  Windows 11 VM on 2026-09-05. It is labelled beta because that VM is the whole of the evidence.
  The admin lane cannot elevate on Windows and says so by name rather than failing at the first
  real call.
- **Security.** The pairing code is 12 characters, stretched with scrypt, so a captured code is not
  crackable offline in the window it is valid for. The audit log is a per-machine hash chain: a
  broken link is a critical fault rather than a silent edit. The threat model, including what the
  credential sealing does not protect you from, is [`SECURITY.md`](SECURITY.md).
- **A frozen wire protocol.** `tests/freeze/` pins the bytes two machines exchange, including the
  canonical-JSON encoder that feeds every signature. A change there breaks a running fleet
  silently, because a signature that stops verifying looks exactly like a peer that went offline.
- **Licensing and contribution.** AGPL-3.0-or-later daemon, MIT edges, DCO sign-off, no CLA.
  [`LICENSING.md`](LICENSING.md), [`CONTRIBUTING.md`](CONTRIBUTING.md),
  [`THIRD-PARTY.md`](THIRD-PARTY.md).

### Known limits

- Linux is the only tested platform. macOS and Windows are implemented and thinly tried;
  [`docs/PLATFORMS.md`](docs/PLATFORMS.md) is specific about which seam is which.
- There is no aarch64 tray build, and the installer says so and prints the web console URL instead.

[Unreleased]: https://github.com/SUKARDADDY/sukarfleet/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/SUKARDADDY/sukarfleet/releases/tag/v0.2.0
[0.1.0]: https://github.com/SUKARDADDY/sukarfleet/releases/tag/v0.1.0
