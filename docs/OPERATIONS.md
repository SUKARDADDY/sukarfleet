# Operating a fleet

Running sukarfleet on machines you care about: how to restart and upgrade a node, how to tell that it
works, and what the less obvious alarms mean.

## Restarting a node

`systemctl --user restart sukarfleet`. The daemon stops taking new work, gives what is in flight up
to 30 seconds to finish, and then stops its own children. The whole thing takes at most 40 seconds.

## Upgrading from 0.2 or older

Versions up to 0.2 also synced git repositories between machines. That is gone, and an upgrade
changes three things on a machine that used it.

- **The repositories stay where they are, and nothing touches them any more.** They are left on the
  branch `sync/<machine>` with whatever was committed. Before you upgrade, make sure anything another
  machine needs has arrived there. Afterwards, `git switch main` and an ordinary remote are the way to
  share them. The remotes named `fleet-<machine>` no longer answer and can be removed.
- **The config still loads.** `repos`, `unionPaths`, `intervals.syncSec`, `thresholds.syncStaleMin`,
  `thresholds.staleGitLockMin` and `admin.auditRepo` do nothing now. The daemon leaves them in the
  file, so going back to 0.2 finds them, and logs a warning at each start that names the repositories
  still listed. Remove `repos` to silence it.
- **The audit log is local.** Each machine keeps and checks its own (see below). A shared copy that
  0.2 kept inside a synced repository is an ordinary file now. Keep it if you want the history of
  machines that are gone.

**Stop an old daemon gently.** A 0.2 daemon may be in the middle of a git step. Stop it with
`systemctl --user stop sukarfleet`, let that finish, and check each repository with `git fsck` before
you start the new one. `install/quickstart.sh` refuses to restart a running daemon while the config
lists repositories, unless you pass `--restart`, for exactly this reason.

Two MCP tools left with the sync: `fleet.sync_status` and `fleet.repo_add`.

## Verifying a node is actually working

A daemon that starts is not a fleet. Three live checks:

- `sukarfleet-cli status` on each machine lists the others as online.
- The console serves on both machines.
- If the admin lane is enabled, an admin command works in both directions. A lane that works one way
  and not the other is a grant that did not get written, not a network problem.

## Mixed versions are a supported state

**One machine can run a newer version than another and they keep talking.** That is what the wire
protocol freeze in `tests/freeze/` buys, and it is why you upgrade a fleet one machine at a time
rather than scheduling an outage.

Two consequences worth planning around:

- **Upgrade the machine you can afford to lose first.** A laptop that is not always on is a better
  canary than the desktop everything else depends on. Run the roamer on the new version,
  live, before the always-on machine follows.
- **Keep a rollback on disk until the fleet is boring again.** A version bump is two moves and a
  restart; so is undoing it, but only if the old checkout still exists. Delete it when you have run
  the new version for long enough to believe it, not on the day you upgrade.

The guarantee has a boundary, and it is the version number. While sukarfleet is `0.x`, a change to
the bytes two machines exchange is a minor bump. Machines on the same minor version talk to each
other; across a minor bump, read `CHANGELOG.md` before you split the fleet.

## A Windows node's host key, and re-pairing after an upgrade

A Windows node cannot read its own SSH host key. `%ProgramData%\ssh` is Administrator-only, and the
node runs unprivileged: it can list the directory and see `ssh_host_ed25519_key.pub` sitting there,
and it is refused when it opens it. The `.pub` files are locked down alongside the private ones.

It therefore learns its host keys by asking its own sshd over loopback, which is what an SSH server
hands to any client that connects. If nothing is listening, it falls back to minting a key under
the state dir, which keeps a node with no sshd pairable at all.

**A node that paired before this needs re-pairing.** The older behaviour advertised the minted key
even when sshd was running, so its peers pinned an identity sshd never presents and every approach
on the admin lane failed `hostkey-mismatch`, permanently. Changing what the node advertises does not
update a pin somebody else already took. Re-pair the two machines and the new pin carries the key
sshd actually serves.

How to tell you are looking at this rather than at something hostile: the fingerprint the lane
reports as "presented" will match what the machine has been serving all along, which you can check
against any `known_hosts` entry written when someone last connected by hand. A key that changed is a
different event and deserves the suspicion the refusal implies.

## The audit log is checked on the machine that wrote it

Each machine keeps its own signed log in `audit-log.jsonl` under the state dir. The daemon reads the
whole file at start and every ten minutes, and raises an `audit-integrity` fault when a signature does
not verify, when a link in the chain does not match, when two entries claim one number, or when
entries are missing. It never changes the file.

Renaming a machine changes nothing here: it keeps its key. A machine that lost its key and made a new
one cannot vouch for the entries signed with the old one, and says so as failed signatures. Move the
old `audit-log.jsonl` and `audit-seq.json` aside together and restart the daemon to begin a new log.

## The audit log itself is damaged

`this machine's audit log has N unreadable byte(s)` means bytes in `audit-log.jsonl` under the
state dir are no longer entries. The usual cause is an unclean shutdown: the filesystem kept the file's length but lost the data blocks, so a region comes back as
NULs. NUL is not a newline, so a region that held thousands of entries reads as a single
unreadable line. That is why the fault counts bytes and not just lines.

It is said once and then stays quiet. The damage is a fixed historical fact, the count never moves,
and repeating it every half hour would only train you to ignore it. It stays visible in `/status`
and the tray, and speaks again only to say it cleared.

**Nothing repairs it, on purpose.** Trimming the unreadable region would mean rewriting an audit log
to silence an alarm about a damaged audit log, which is indistinguishable from a machine trimming
its own history. What to do instead:

1. Find out what caused it. `journalctl --list-boots`; a boot that ends with no shutdown sequence
   is a crash, and the entries lost are the ones written in the minutes before it.
2. If entries are missing, they show up separately as a seq gap (below). That is the fault that speaks
   to lost history; this one speaks to a damaged file.

## An audit gap that is never coming back

`N gap(s) in an audit sequence` means signed entries are missing from a machine's run. There is no
repair: entries are signed over their seq, so the missing ones cannot be re-minted or renumbered
away. The fault stays active and re-notifies every `thresholds.alarmRepeatMin` until you say
otherwise.

First find out what took them. An unclean shutdown is the common answer, and the entries lost are
the ones written in the minutes before it:

```bash
journalctl --list-boots        # a boot that ends with no shutdown sequence is a crash
```

If that explains it, accept the gaps that exist right now:

```bash
bun run src/audit-baseline.ts --gaps --dry-run   # look first
bun run src/audit-baseline.ts --gaps
```

Run it from the checkout the daemon runs from. The fault clears at the next check. Each accepted gap is keyed by its edges, so if more entries later
vanish from the same run, the gap's edges move and it alarms again. Accepting one hole can never
bless a bigger one.

`--gaps` is opt-in and stays opt-in. Do not reach for it to quiet a noisy board. A gap is also what
a machine erasing its own history looks like, and the only thing that can tell that apart from a
power cut is a human who knows what happened.

## A machine that is asleep is not a fault

A roamer is shut, carried, and opened somewhere else. That whole arc is normal, so the daemon does
not alarm on it. `/status` shows the peer offline the moment presence lapses, as it always has, but
the `peer-offline` fault only appears once the peer has been out of contact for
`thresholds.peerOfflineAlarmMin` (default 720 minutes, half a day). By then it is more than somebody
closing a lid.

When it does fire, it fires once. The fault stays latched in `/status` and the tray for as long as
the peer is away, and speaks again only to report the recovery. A peer the daemon has never heard
from has no absence to measure and is reported straight away.

Two knobs, for a fleet that is not built around roamers:

```jsonc
"thresholds": {
  "peerOfflineFactor": 3,      // presence: how many missed gossip rounds read as "not here"
  "peerOfflineAlarmMin": 0     // fault: 0 alarms the second presence lapses
}
```

An anchor going dark is a different fault and none of this applies to it. A roamer that cannot
reach the anchor raises `anchor-unreachable` from the transport, immediately, at critical urgency.

## When a peer looks offline but is not

A signature that stops verifying looks exactly like a peer that went offline: the envelope arrives,
fails its check, and is dropped. Nothing in the logs says "your two machines disagree about the
encoding".

So before concluding a peer is down, check that it is reachable on the mesh at all. If it is
reachable and still silent, and one of the machines recently changed version, suspect the protocol
rather than the network and read `CHANGELOG.md` for that version's entry.

## A peer is on the mesh but has no route here

The `peer-route-missing` alarm means the EasyTier peer center lists a peer, often with a live
connection to this node, but this node's `peer list` and `route` have no row for it. The peer is
fine: other nodes reach it. Traffic from this node to it is dropped, so it reads as offline here and
SSH to its mesh address times out.

The cause is an EasyTier 2.6.4 route-sync bug, upstream
[#2597](https://github.com/EasyTier/EasyTier/issues/2597), fixed in 2.7.0. After a short outage,
this node deletes the peer's route metadata. Its route-sync partner still records it as holding that
version, and its incremental cursor has moved past the record, so the record never travels again.
It travels only when the peer publishes a new version of its own route info. EasyTier does that
once an hour, so the fault can last up to an hour.

What happens next:

- The peer notices on its side. It routes to this node and sees it alive in the peer center, yet
  gets no gossip back. After three polls it re-announces itself, and the alarm here clears within a
  minute. The re-announce creates and revokes a throwaway credential, the one runtime change
  EasyTier 2.6.4 accepts that bumps a node's route info. It drops no connection.
- If the alarm stays, run `sukarfleet-cli mesh reannounce` on the peer the alarm names.
- Restarting EasyTier on this node also clears it, but it drops every peer for about 15 seconds,
  so do not do that. Restarting it on the named peer works too, and drops only that peer's links.
  Re-announcing on this node, or on the sync partner, does nothing: only the named peer can
  republish its own route info.

The lasting fix is EasyTier 2.7.0 on both ends of every route-sync session.

