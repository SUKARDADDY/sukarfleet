# Security

This document is written to be useful rather than reassuring. Where a protection is weaker than it
sounds, that is said here in the same words the code uses.

## Reporting a vulnerability

Open a private security advisory on the repository. Please do not open a public issue for anything
that would give an attacker a working recipe before there is a fix.

## What this software is

A daemon that runs on each of your machines and keeps a set of git repositories in sync between
them over a private mesh, so an agent working on one machine sees what it wrote on another. It also
ships an **admin lane**, off by default, which lets one machine run a privileged command on another.

The two halves have very different risk profiles and are documented separately below.

## Trust model

- **Machines are peers, and each machine trusts every machine it is paired with.** There is no
  central authority and no hierarchy. Pairing is mutual and explicit: a code shown on one machine,
  typed on the other. The code is 12 Crockford base32 characters, 60 bits, live for 300 seconds,
  and burned by five bad attempts or by one good one. Both sides stretch it with scrypt
  (N=2^15, r=8, p=1: 32 MiB and tens of milliseconds per guess) before it keys the handshake HMAC.
  That cost is the defence that matters, because `/pair/hello` is the one unauthenticated route on
  the daemon and a captured request is a complete offline oracle: an attacker who has it guesses on
  their own hardware, where the five-attempt burn cannot reach them. Online guessing is still
  bounded by the burn, at five tries against 2^60 codes per code minted.
- **A pairing can also be authorised in advance, by an enrollment token.** The console can generate
  a one-click installer for a machine that does not exist yet; that file carries a 256-bit token
  which keys the same `/pair/hello` handshake in place of the typed code. It is single use, bound at
  mint to one machine name and one mesh address, expires 24 hours later, and can be revoked from the
  console that made it. No scrypt here, and that is deliberate rather than a shortcut: the token is
  never typed, so it is 256 bits, and at 256 bits a memory-hard KDF buys nothing while a 32 MiB
  derivation on an unauthenticated route buys an attacker a CPU sink.
- **A generated installer is a bearer credential, and the fleet's mesh secret is in it.** It has to
  be: a machine cannot join a coordinator-less overlay without the secret. Anyone holding that file
  can join the mesh network until the token expires, whether or not they ever redeem it. Revoking the
  token closes pairing; it does **not** rotate the mesh secret. Send the file the way you would send
  a password, and delete it once the machine is in. What joining the mesh alone buys is bounded by
  the next point.
- **Identity is an ECDSA P-256 keypair per machine**, generated locally and never transmitted. The
  private key lives at `~/.config/sukarfleet/machine-key.json`, mode 0600.
- **Every peer-to-peer message is signed** — gossip envelopes, endpoint files, audit entries — and
  verified against the peer's enrolled public key. HTTP requests between machines carry an
  `x-fleet-auth` header signed over the method, path, timestamp and machine, with a 120-second
  window.
- **The mesh is not the security boundary.** Signature verification is. A machine that joins the
  mesh without being paired can reach the ports and gets nothing.

## Access-only SSH machines

Access-only registration grants agents the authority of an existing SSH account without
installing a node or syncing repositories on that machine. These targets are separate from
paired peers. Registration requires an existing private key and host-key pin on the origin,
the enabled admin lane, and `admin.agentOrigin: "allow"`. Replacing a registration's settings
requires an explicit `replace:true` request. Files remain on the origin; keys are not copied.

Execution ignores ambient SSH configuration, agent keys, forwarding and multiplexed
connections. Host-key checking is strict. Commands have bounded capture and an independent
remote process-group deadline. Requests are signed and audited before dispatch. Completion
records contain status and byte counts, never command output. There is no target-side node
or second audit record. Losing SSH can leave the origin unable to tell whether a command
finished, so it reports unknown completion and never retries automatically.

The registered account's existing privileges are the boundary. `asRoot:true` invokes
`sudo -n` and succeeds only with target-local noninteractive authorization. This transport
does not collect, store or transmit a sudo password. macOS screen capture and desktop control
also require the operating system's local privacy grants; SSH access alone does not grant them.

## The admin lane

Off by default. Turning it on lets a paired machine run a command as root on this one.

### The invariant it is built around

**A sudo password never crosses the network.** Each machine stores only its own. The origin sends a
request with no credential field; the target unseals its own password locally, inside a single
function, and pipes it to `sudo` on stdin. That plaintext is never returned, logged, audited, put
in argv, put in the environment, or written anywhere except the sealed store. Errors raised inside
that frame are replaced with fixed strings before they can travel.

### What sealing the credential does and does not buy

The credential is sealed at rest by the platform's own store: `systemd-creds --user` on Linux, the
login Keychain on macOS, DPAPI at CurrentUser scope on Windows.

**What that buys:** the sealed blob is bound to this user on this host. A credential that leaks
through a synced repository, a backup, or a copied directory is inert to whoever reads it.

**What it does not buy, stated plainly:**

- **No protection from another process running as the same user.** Any process running as the
  daemon's user can ask the operating system to decrypt the credential, because that is exactly
  what the daemon does. If an attacker can execute code as you, they have the credential.
- **No protection from whole-disk theft when the disk is not encrypted.** The host key that the
  seal is bound to lives on the same disk. **This software does not enable full-disk encryption and
  cannot tell you whether you have it.** If you run the admin lane on a machine without FDE, treat
  a stolen disk as a disclosed sudo password.
- **TPM sealing is attempted first and usually loses.** System-scope TPM sealing requires
  privileges an unprivileged daemon does not have; on real hardware it fails or hangs. The scope
  actually used is recorded in the credential metadata, so what you get is never a guess.

### Who may drive the lane

Enabling the lane and letting an agent use it are **two separate switches**, because they are two
different risks.

| `admin.agentOrigin` | Behaviour |
|---|---|
| `refuse` *(default)* | Runs arriving over the MCP tool are refused and audited. Status stays readable. A human drives the GUI. |
| `allow` | Any origin may drive the lane. |

**What "agent origin" actually means, because the word promises more than the mechanism
delivers.** The origin label is chosen by *which local endpoint the request arrived on*, not by
any authentication. The MCP server stamps its callers `agent`; the GUI's own JSON API stamps its
callers `operator`, and that API is guarded by loopback, Host-pinning and cross-site checks — none
of which a non-browser process on your machine has to satisfy. So `refuse` stops your agent from
using the *tool built for it*; it does not stop a program running as you from posting to the GUI
endpoint and being labelled an operator. That is a mistake-preventer, in the same family as the
command patterns below, and it is bounded by the same-user limitation at the end of this file.

With `allow`, the honest sentence is: **an agent can become root on every paired machine,
unattended.** That may be exactly what you want on a machine you own and control. It should be a
decision you made, not a default you inherited.

A third mode, `confirm` — park the run and require an operator click within N seconds — is the
intended upgrade and is **not implemented**. It is deliberately absent from the config union rather
than present and inert, because a switch that reads as a restriction and behaves as none is worse
than a missing feature.

Upgrading a deployment that predates this switch writes `agentOrigin: "allow"` explicitly and logs
a warning, rather than silently tightening and breaking working automation. The value is then
visible in your config file, which is the point.

### Command restrictions are a tripwire, not a boundary

The lane matches submitted commands against a list of destructive patterns (`rm -rf`, `mkfs`,
`dd of=`, `shutdown`, …) and requires a typed confirmation. **`bash -c` defeats every one of them.**
They exist to catch mistakes, not attackers, which is why they drive a confirmation rather than a
refusal. Do not mistake this for sandboxing: an authorized origin has root.

### What is recorded

Every admin call, refusal and pairing is appended to a signed audit log, replicated to every
machine. Each entry is signed individually and carries a per-machine monotonic sequence number.

**What checking happens, and what it cannot see:**

- **Signatures are verified on every sync tick.** The daemon cross-checks the replicated file it
  just regenerated: an entry whose signature does not verify against the signer's enrolled key, or
  that claims a machine with no enrolled key at all, raises a fault the same way a sync error does.
  Two signed entries claiming one sequence number, and gaps in a machine's sequence, are reported
  too. The check reads and never repairs — deleting a bad line would propagate that deletion to
  every machine, and a tampered log that is loudly flagged is worth more than a quietly fixed one.
- **Entries are chained per machine, from that machine's genesis forward.** Each entry carries
  `prev`, the SHA-256 of the previous entry that machine appended, inside the signed body. A
  machine's genesis is the lowest sequence number it ever signed a `prev` into, so it is readable
  out of the log itself; entries below it predate the chain, can never be rewritten to add a link,
  and are checked by signature and sequence only. From genesis forward the chain catches the one
  thing sequence numbers alone cannot: an interior entry swapped for another that the same key
  signed at the same number, which leaves the run contiguous and every signature verifying. A
  removed interior entry is caught too, but by the sequence gap rather than by the link. Line order
  in the file is not an attack surface either way — the regenerator sorts every entry by machine,
  sequence and bytes before any check runs. A broken link is checked over verified entries only, so
  an unsigned line cannot move a machine's genesis, and it raises a critical health fault of its
  own, separate from the signature one.
- **Truncating the newest entries of a machine's run still leaves no evidence.** A chain proves
  each entry follows the one before it. It says nothing about where the chain is supposed to end,
  so lopping off the tail leaves a remainder that verifies perfectly. **Do not read this log as
  tamper-evident for its tail.** Closing that needs a per-machine high-water mark kept outside the
  log, which does not exist yet.

Two content rules are enforced by convention and by review:

1. The **full argv** is recorded. A truncated argv makes the log useless as forensics.
2. **Command output is never recorded** — only byte counts. The audit file reaches every machine
   and may be pushed to a remote, so command output is precisely the sink through which a captured
   secret would leak.

## The sync lane

- Repositories are synced over the mesh with signed HTTP. A conflict resolves by union merge for
  configured union paths and newest-wins otherwise.
- **Sync moves whatever is in the directories you configure.** If you sync a directory containing
  secrets, those secrets reach every machine in the fleet, and any remote you have configured. This
  software has no opinion about your file contents.
- The daemon runs unprivileged and never needs root to sync.
- **A `postMerge` hook turns sync into remote code execution, by design and worth saying out
  loud.** The hook's argv comes from your own config and no peer can rewrite it. But the argv
  commonly *names a script that lives inside the synced tree* — a regenerator, a `chezmoi apply`
  over a dotfiles source — and the tree is exactly what a peer can write. A paired machine that
  commits a modified script gets it executed as your user, on every machine, after the next clean
  merge. No conflict is needed. This follows from flat peer trust, but the amplification is worth
  a decision: keep hook targets outside the directories you sync, or accept that pairing a machine
  grants it code execution on the rest of the fleet.
- **Newest-wins is decided by the git author timestamp, which the author controls.** A peer that
  stamps a future date wins every non-union conflict. The losing side is preserved under
  `.sync-conflicts/`, so this demotes content rather than destroying it.

## The machine-wide Windows node

The Windows installer offers two scopes, and they do not share a trust model. A per-user install is
what the rest of this document describes: a daemon running as you, under your account, while you are
signed in. A machine-wide install is a Windows service that runs whether or not anybody is signed in,
with one fleet identity for the whole PC. This section is the second one.

**Who may drive it.** Loopback is not a caller identity, and on a machine-wide node every local
account shares that loopback. So the node requires a bearer token on `/api/ui/*`, on `POST /mcp` and
on `GET /exec/audit/tail`. The token is 32 random bytes, base64url, generated at install and written
to `C:\ProgramData\sukarfleet\node\console-token`. A request without it is refused with 401 and a body
naming `console-token-required`; the browser console asks for the token on that refusal and the tray
and `sukarfleet-cli` read the file.

Three loopback routes stay ungated on a machine-wide node, and that is the whole list:

| Route | Why it is not gated |
| --- | --- |
| `GET /health` | `{ ok: true }` and nothing else. It is what a service manager polls, and it says nothing a local account could not learn from `Get-Service`. |
| `GET /status` | Loopback-only, as before: this machine's own presence, peers and faults, which is the read every local account already gets from the console after pasting the token. It carries no secret and no admin verb. |
| `POST /pair/hello` | A frozen mesh route, authenticated by the MAC on its own payload. A machine that is pairing does not have this node's console token and never will, so a gate here would make pairing with a machine-wide node impossible by construction. |

`GET /exec/audit/tail` is **gated**, and was not before this scope existed. It returns this
machine's whole signed audit log: every admin call, every peer it has talked to. On a per-user node
that is the owner's own record; on a machine-wide node, reachable by every account on the PC, it is
the node's operating history, and it is behind the same token as the console.

**The token file is readable by every local account, and that is a decision rather than an
oversight.** Its ACL grants `BUILTIN\Users` read. The reasoning: on a personal machine every account
is an operator, and an install-time page asking which accounts may drive the node would be answered
wrong more often than it would be answered well. Stated plainly: **any account that can sign in to
that PC can operate the node**, which means reading the peer table, the audit log and the config, and
changing the config.

Narrowing it is one line, run after the install:

```powershell
icacls C:\ProgramData\sukarfleet\node\console-token /remove:g "BUILTIN\Users" /grant "sukarfleet-operators:(R)"
```

Create the group first and put the accounts you trust in it. The installer grants `Users` read only
when it creates the token, so a later upgrade keeps your narrowed list. The daemon reads the file on
every request, so leave the service account's own read entry alone. Nothing else in the install depends on
`Users` being able to read that file.

**The token ACL alone is not a boundary against an account that can write the checkout.** An account
that can write a repository's `.git` can make git run its code as the service account: a filter
driver, a merge driver, `diff.external` and similar settings live in that repository's own config
and run during `git add`, `git status` and `git merge`, and the service account can read the token
and the machine identity. The service pins `core.hooksPath` and `core.fsmonitor` above repository
config (see "git hooks" below), and git has no switch that covers the rest. So when you narrow the token to a group,
take write access to the shared root away from the accounts you exclude in the same step:

```powershell
icacls C:\AI_Agent /T /remove:g "BUILTIN\Users"
icacls C:\AI_Agent /T /grant:r "sukarfleet-operators:(OI)(CI)(M)"
```

Use the same group as for the token. An account outside it loses both read and write access to that
tree. Repositories the installer left outside the
shared root, because they sit under a dot-directory of an adopted profile, carry their own access
list: apply the same two commands to each of them. The installer lays down the shared root's
access list once, on the first machine-wide install, and records that in
`C:\ProgramData\sukarfleet\node\shared-root-acl.applied`. Later upgrades leave your list as it is
and only check the service account's own access, so narrow it once, after the first install.

With the default, every local account is trusted, as stated above, and none of this applies.

**The service is not SYSTEM.** It runs as the virtual account `NT SERVICE\sukarfleet-node`, which has
no password, cannot sign in interactively, and is granted only what the install gives it: modify on
`C:\ProgramData\sukarfleet\node`, modify on the shared root, and read, execute and write-attributes on the
program files (Bun opens the file it runs with more than read access; write-data is not granted).
Code execution inside the daemon is code execution as that account, not as the machine. Where the
virtual account cannot be granted the service logon right, the installer falls back to `LocalService`
and says so in its log, and `sc qc sukarfleet-node` is how you check which one you got.

**git hooks do not run under the service account.** The service is handed a `GIT_CONFIG_GLOBAL` of its
own, and that file points `core.hooksPath` at an empty directory. A peer that commits a `post-merge`
script into a synced repository gets nothing on a machine-wide Windows node. A repository's own
`.git/config` ranks above the global file, so the service also sets `GIT_CONFIG_COUNT` with
`GIT_CONFIG_KEY_<n>` and `GIT_CONFIG_VALUE_<n>` (the ranking of `git -c`, above every config file)
to pin `core.hooksPath`, `core.fsmonitor=false` and `commit.gpgsign=false`. Those entries need git
2.31 or newer; the installer refuses an older git. Filter, merge and diff drivers are not covered
by any switch, which is why the access list on the shared root matters (see above). **This does not disable
the `postMerge` hook in this project's own config**, which is argv you wrote in your config file: the
amplification described under "The sync lane" is unchanged, and so is the advice to keep hook targets
outside the directories you sync.

**The shared root is writable by every local account.** A machine-wide install keeps the synced
repositories in one tree, `C:\AI_Agent`, and grants `BUILTIN\Users` modify on it, because two accounts
working in one tree is the whole point of the scope. Whatever any local account writes there is
committed by the daemon and reaches every paired machine. Read write access to that directory as
write access to the fleet's synced content.

**"Same-user processes are trusted" reads differently in each scope.** Per-user, it is the sentence at
the top of "Known limitations": code running as you has what you have. Machine-wide, the daemon's user
is a service account nobody signs in as, so the equivalent sentence is about the token and the tree:
code running as any local account can read the token, drive the node, and write into the synced
content the whole fleet receives.

### Accounts that must not operate the node

The default above assumes every account on the PC belongs to a person you trust. A PC that also
runs CI under its own local account breaks that, for example a GitHub Actions runner that runs as
`ci-runner`. Every job that runner picks up can read the console token and drive the node (peers,
audit log, config), and can write synced content that reaches every paired machine. The operators
group above is all or nothing: it would also cut off family accounts that should keep normal access.

**Exclude CI and service accounts on a machine-wide node.** The installer takes a list of local
accounts to keep out, and stores it, so every upgrade applies it again:

```powershell
# At install time (Inno Setup: /EXCLUDEACCOUNTS=ci-runner)
powershell -NoProfile -ExecutionPolicy Bypass -File .\Install-MachineNode.ps1 -ExcludeAccounts ci-runner ...

# On a node that is already installed, from an elevated PowerShell
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\sukarfleet\app\install\windows\Set-ExcludedAccounts.ps1" -Add ci-runner
```

`Set-ExcludedAccounts.ps1 -Remove ci-runner` lets the account back in, `-Reapply` puts back any entry
that went missing, and running it with no switch lists the stored accounts and checks each entry.
More than one name goes comma separated. The list lives in
`C:\ProgramData\sukarfleet\node\excluded-accounts.json`. SYSTEM, LocalService, NetworkService, any
service account, the account the node service logs on as (a local user, if the node was installed
with `-ServiceAccount`), Administrators and other built-in groups, the account running the command,
and anything that is not a local user are refused. A stored account that has since become the
account running the command is skipped with a warning rather than applied.

Each excluded account gets an explicit Deny Modify entry, which takes away read as well as write, on
`C:\ProgramData\sukarfleet` and on `C:\AI_Agent` (both inherited by everything below that inherits),
and on every item under `C:\ProgramData\sukarfleet` that does not inherit. If any folder there
cannot be listed, or any item's access list cannot be read, the command fails and names the paths,
because the item it could not read may be one that needs an entry. It is also kept off the EasyTier
RPC portal, which no access list reaches; see "The EasyTier RPC portal" below.

**The trap: a Deny on the parent folder is not enough.** The `node` and `easytier` folders are created
with inheritance turned off, and on a real install so was the console token. A Deny on `C:\ProgramData\sukarfleet` reaches
none of them, so `id_sukarfleet_ed25519`, `machine-key.json`, the token and `easytier\fleet.toml`
stay readable. Windows grants Bypass Traverse Checking to every account, so a user can open a file
by its full path whenever the file's own access list allows it, whatever the folders above it say.
That is why the script puts an entry on each protected item by name. The mesh stage rewrites the
`easytier` folder's access list whenever it writes the mesh config, which drops any entry on it, so
the installer applies the list again after that stage. If you set this up by hand, run `icacls <path> /deny
ci-runner:(OI)(CI)(M)` on `C:\ProgramData\sukarfleet`, on `node`, on `easytier` and on
`C:\AI_Agent`, and `icacls <token> /deny ci-runner:(M)` on the token file.

Two limits. A Deny entry does not stop an administrator, who can take ownership and remove it, so
exclude standard accounts only. And the walk covers protected items under `C:\ProgramData\sukarfleet`
only: a folder inside the shared root whose inheritance you turned off yourself, or a repository
adopted in place outside the shared root, needs its own entry.

### The EasyTier RPC portal

EasyTier, the mesh transport, serves a management portal on loopback. The installer registers the
mesh service with `-r 127.0.0.1:15888`. The portal asks for no credentials, so any process that can
open a TCP connection to that port can drive it with `easytier-cli -p 127.0.0.1:15888`:

- `easytier-cli node config` prints the running config, and the mesh's network secret is in it.
- `connector`, `port-forward`, `whitelist` and `credential` change the mesh.

**By default every local account on the PC can do this.** Any account that can sign in, and any CI
job that runs as a local account, can read the network secret and change the mesh. A Deny entry on
`easytier\fleet.toml` does not help, because the portal hands out what is in the file, and Windows
Defender Firewall rules do not filter loopback traffic. A leaked secret lets a machine join the mesh
network. What that alone buys is bounded by "The mesh is not the security boundary" above, but
replacing the secret means giving every machine in the fleet a new one.

**What the exclusion covers.** The excluded accounts are kept off the portal by persistent
Windows Filtering Platform (WFP) filters, two for IPv4 at `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and two
for IPv6 at `_V6`. Both pairs act on loopback connections (127.0.0.1, ::1 or any of the machine's own
addresses) to the portal's port:

- A permit filter, at the higher weight, matches a process whose token passes an access check
  against a descriptor that first denies every excluded account and then allows Everyone, ALL
  APPLICATION PACKAGES and ALL RESTRICTED APPLICATION PACKAGES.
- A block filter below it, with no user condition, refuses everything the permit did not let
  through. The excluded account's `easytier-cli` then fails, and a raw connect gets "An attempt was
  made to access a socket in a way forbidden by its access permissions".

**Why a permit that denies, and not a block that names the account.** An allow entry for a SID
does not match a token in which that SID is marked deny-only. Any standard user can start a child
from a restricted copy of its own token with its own user SID deny-only, as a browser sandbox does,
and that needs no privilege. A filter that blocked "processes of `ci-runner`" would not match that
child, and the child could read the mesh secret. An earlier version of this change did exactly
that, and the child connected on a real node. A deny entry does match a deny-only SID, so the child
fails the permit and falls to the block. A token that disables Everyone, or carries restricting
SIDs, fails the permit too. A low-integrity child of an excluded account is refused as well. Every
other account passes the permit: the node service, which drives the portal, SYSTEM,
administrators, and the other local users. App container processes are kept off loopback by
Windows itself unless they are exempted, and the package groups in the descriptor let an exempted
one of a non-excluded user through.

The filters live under a WFP provider and sublayer of their own, both named `sukarfleet excluded
accounts`, with fixed keys, so another program that manages WFP filters does not remove them. They
stay across service restarts and reboots. One permit names every excluded account, so the filters
are rewritten whenever the list or the port changes, all four in one WFP transaction: there is no
moment with the block in place and the permit missing, which would also lock the node service out
of its own mesh. With no account excluded, they are all removed, with the provider and sublayer.
The same commands manage them as manage the Deny entries: `-ExcludeAccounts` at install time, and
`Set-ExcludedAccounts.ps1` with `-Add`, `-Remove`, `-Reapply`, or no switch to check. Running any of
them twice changes nothing the second time. The port comes from the `-r` argument the mesh service
was registered with, or from `easytier.rpcAddr` in the node config when that service is not there
yet.

On a node that already has excluded accounts, apply the filters with:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\sukarfleet\app\install\windows\Set-ExcludedAccounts.ps1" -Reapply
```

`netsh wfp show filters` writes every filter to `filters.xml`; search it for
`sukarfleet excluded accounts`. Two limits. An administrator can delete the filters, as with the Deny
entries. And an account you do not exclude can still read the secret, which matches the default
above: every local account is an operator.

## Known limitations

- **Same-user processes are trusted.** This is the big one; see above.
- **A machine-wide Windows node is operated by every local account on that PC.** The console
  token is readable by `BUILTIN\Users` by default and one `icacls` line narrows it to a group;
  the shared root is writable by them too, and any of them can read the mesh's network secret from
  the EasyTier RPC portal. Exclude CI and service accounts with `-ExcludeAccounts`. See "The
  machine-wide Windows node" above.
- **The Windows installer is not signed yet.** SmartScreen warns on a downloaded EXE and there
  is nothing in the file itself that says where it came from. The SHA256 the build prints, and
  the pin recorded in `install/easytier-pins.txt`, are the whole of the check until a signing
  certificate exists.
- **No FDE detection.** See above.
- **`confirm` mode does not exist yet.** See above.
- **Non-Linux platforms are experimental.** Every platform-specific seam is gated by a live
  round-trip self-test rather than a capability query, so an untested backend fails closed rather
  than dangerously. But "experimental" means the maintainers have not run it. See
  [`docs/PLATFORMS.md`](docs/PLATFORMS.md).
- **Loopback is not a caller identity.** Local HTTP surfaces reject cross-origin and cross-site
  requests, because a web page in a browser on your machine can reach `127.0.0.1`. If you run
  untrusted local code, it can reach these surfaces.
- **Clock skew matters.** Signed requests carry a timestamp with a 120-second window. A badly wrong
  clock breaks sync rather than weakening it. A paired peer that reports a wildly wrong clock can
  push a small fleet's median past the threshold and stall its own peers' syncing.
- **Request signatures do not cover the request body,** and there is no replay cache inside the
  120-second window. On the read-only git routes this grants a replayer nothing the captured
  header already granted.
- **The audit log is chained, but not at its tail.** An entry edited or replaced after a machine's
  genesis is detected; a machine truncating its own most recent entries still leaves nothing to
  detect. See "What is recorded" above.
- **An enrollment token is only as private as the file carrying it.** The daemon stores the derived
  HMAC key rather than the token, and writes both the state file and the generated installer at mode
  0600, but the installer then travels by whatever means you choose. There is no transport for it
  and no expiry shorter than 24 hours.
- **WAN address discovery calls third parties.** Endpoint publication asks `api.ipify.org` and
  `icanhazip.com` for this machine's public address. That module is inert unless you configure a
  fleet-repo remote, but the calls are outbound traffic you did not explicitly ask for.

## Cryptography

No custom cryptography. ECDSA P-256 with SHA-256 via WebCrypto for signatures; HMAC-SHA-256 for
the pairing handshake, over a key stretched from the one-shot code with scrypt (N=2^15, r=8, p=1);
SHA-256 for digests and for the audit log's per-machine chain. Signatures are computed over a
canonical JSON encoding whose byte-exactness is pinned by
[`tests/freeze/`](tests/freeze/README.md) — a change to that encoder silently invalidates every
signature a peer produces, which is why it is treated as a wire format.
