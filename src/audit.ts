// SPDX-License-Identifier: AGPL-3.0-or-later
// Append-only, per-machine-sequenced signed audit log (p2-exec-audit). Owns:
//
//  - AuditLog: local append. State-dir-persisted (mirrors gossip.ts's seq-file pattern), a
//    strictly monotonic per-machine `seq` minted before every entry, every entry signed via
//    trust.ts's signAuditEntry (house pattern #2 -- nobody reimplements JSON signing here), and
//    every entry carrying `prev` -- the sha256 of the previous local entry -- so a machine's run
//    is a hash chain from its genesis forward. Mint, sign and append all happen under ONE hold of
//    the seq lock, because a chain cannot tolerate two processes minting n and n+1 and then
//    appending them in the other order.
//
//  - checkEntries: a pure reader over one log that flags signature tampering, missing entries, two
//    different entries under one seq, and broken chain links.
//
//  - checkLocalLog: runs that reader over this machine's own log. node.ts calls it on a loop and
//    hands the verdict to health.ts.
//
// Each machine keeps its own log. Nothing here copies entries to another machine.
//
// File format: JSONL -- one canonicalJson(AuditEntry) per line, trailing newline on every line
// including the last.

import { join } from 'node:path';
import { open, rm, stat } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import type { AuditEntry, MachineKey } from './types';
import { atomicWrite, canonicalJson, ensureDir, log, nowMs, sleep } from './util';
import { stateDir } from './config';
import { signAuditEntry, verifyAuditEntry } from './trust';

// AuditEntry.kind stays a plain string on the wire (types.ts deliberately does not close the union), so
// a log can hold kinds this version no longer writes. They are checked like any other entry.
//
// SSH admin lane (p3-ssh-admin). Split across the two machines on purpose: the origin appends
// admin-run-requested before dialling and admin-run-completed after, the target appends its own
// admin-run-completed, so reading both logs shows a leg that never happened as an unmatched entry
// rather than as silence.
export const AUDIT_KIND_ADMIN_RUN_REQUESTED = 'admin-run-requested';
export const AUDIT_KIND_ADMIN_RUN_COMPLETED = 'admin-run-completed';
export const AUDIT_KIND_ADMIN_RUN_REFUSED = 'admin-run-refused';
export const AUDIT_KIND_PAIR_ACCEPTED = 'pair-accepted';
export const AUDIT_KIND_CREDENTIAL_SET = 'credential-set';
export const AUDIT_KIND_CREDENTIAL_REMOVED = 'credential-removed';
export const AUDIT_KIND_CREDENTIAL_STALE = 'credential-stale';

// admin-* detail contract, binding on every producer:
//   admin-run-requested: { runId, targetMachine, argv: string[], reason, requestedBy, timeoutSec }
//   admin-run-completed: { runId, originMachine|targetMachine, argv, exitCode, durationMs,
//                          transport, stdoutBytes, stderrBytes, truncated }
//   admin-run-refused:   { runId, targetMachine, argv, reason, refusal: AdminRefusalReason }
//   pair-accepted:       { peerMachine, sshKeyFingerprint, mode }
//   credential-*:        { user } -- and nothing else
//
// Two content rules, and this file is the last place they can be enforced by convention before
// the entries are signed and can no longer be changed:
//   1. Record the FULL argv. A truncated argv makes the log unusable as forensics, and argv is
//      not secret -- the credential broker never puts a password in one.
//   2. NEVER record stdout/stderr CONTENT, only byte counts. Entries are readable over MCP and
//      through `audit tail`, and people copy logs around; command output is exactly the sink a
//      captured secret would leak through. Likewise never record a password, its hash, or its length.

// The `prev` a machine's very first chained entry carries when its local log was empty. A literal
// rather than an absent field, so "this is a genesis entry" is a positive, SIGNED statement: an
// entry that simply lacks `prev` after the genesis is a break, not a second genesis. 'genesis' can
// never collide with a real link, which is always 64 hex characters.
export const GENESIS_PREV = 'genesis';

function localLogPath(): string {
  return join(stateDir(), 'audit-log.jsonl');
}

function seqPath(): string {
  return join(stateDir(), 'audit-seq.json');
}

function seqLockPath(): string {
  return join(stateDir(), 'audit-seq.lock');
}

async function readSeqFile(): Promise<number> {
  const file = Bun.file(seqPath());
  if (!(await file.exists())) return 0;
  try {
    const data = JSON.parse(await file.text()) as { seq?: unknown };
    return Number.isInteger(data.seq) && (data.seq as number) >= 0 ? (data.seq as number) : 0;
  } catch {
    return 0;
  }
}

const SEQ_LOCK_WAIT_MS = 5_000;
const SEQ_LOCK_STALE_MS = 30_000;

// A lock FILE, not an in-process mutex: the two writers are separate processes (daemon and SSH
// forced command), so an in-memory guard cannot see the other side. O_EXCL create is the
// primitive both agree on without a dependency.
//
// A lock older than SEQ_LOCK_STALE_MS is treated as a crashed holder and broken. That is the
// deliberate trade: a killed process must never permanently wedge minting, because a run this
// machine cannot record is a run it does not perform (cli.ts) -- an audit lane that deadlocks
// takes the admin lane down with it.
async function withSeqLock<T>(fn: () => Promise<T>): Promise<T> {
  const lock = seqLockPath();
  await ensureDir(stateDir());
  const deadline = nowMs() + SEQ_LOCK_WAIT_MS;
  for (;;) {
    try {
      const fh = await open(lock, 'wx');
      await fh.close();
      break;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
      let brokeStale = false;
      try {
        const st = await stat(lock);
        if (nowMs() - st.mtimeMs > SEQ_LOCK_STALE_MS) {
          await rm(lock, { force: true });
          brokeStale = true;
        }
      } catch {
        // Vanished between EEXIST and stat: the holder just released it, so retry immediately.
        continue;
      }
      if (brokeStale) continue;
      if (nowMs() > deadline) {
        throw new Error(`audit: timed out waiting for the seq lock at ${lock}`);
      }
      await sleep(20);
    }
  }
  try {
    return await fn();
  } finally {
    await rm(lock, { force: true });
  }
}

function isAuditEntryShape(v: unknown): v is AuditEntry {
  if (typeof v !== 'object' || v === null) return false;
  const o = v as Record<string, unknown>;
  return (
    o.v === 1 &&
    typeof o.machine === 'string' &&
    o.machine.length > 0 &&
    Number.isInteger(o.seq) &&
    (o.seq as number) >= 0 &&
    typeof o.tsMs === 'number' &&
    Number.isFinite(o.tsMs) &&
    typeof o.kind === 'string' &&
    o.kind.length > 0 &&
    typeof o.detail === 'object' &&
    o.detail !== null &&
    !Array.isArray(o.detail) &&
    typeof o.sigB64 === 'string'
  );
}

function parseJsonlLines(raw: string): { entries: AuditEntry[]; malformed: number; malformedBytes: number } {
  const entries: AuditEntry[] = [];
  let malformed = 0;
  let malformedBytes = 0;
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (trimmed.length === 0) continue;
    try {
      const value: unknown = JSON.parse(trimmed);
      if (isAuditEntryShape(value)) {
        entries.push(value);
      } else {
        malformed++;
        malformedBytes += line.length;
      }
    } catch {
      malformed++;
      malformedBytes += line.length;
    }
  }
  return { entries, malformed, malformedBytes };
}

// What one read of a log file found that was NOT an entry. Bytes as well as lines, because the
// shape of real damage is one enormous unreadable "line": a lost page cache zero-fills a region
// that contained thousands of entries, and since NUL is not a newline the whole region parses as a
// single malformed line. "1 bad line" and "296366 bad bytes" describe the same event, and only the
// second one tells you the log is gone.
export interface LogDamage {
  malformedLines: number;
  malformedBytes: number;
  totalBytes: number;
}

async function readJsonlFile(
  path: string,
): Promise<{ raw: string; entries: AuditEntry[]; malformed: number; damage: LogDamage }> {
  const file = Bun.file(path);
  const raw = (await file.exists()) ? await file.text() : '';
  const { entries, malformed, malformedBytes } = parseJsonlLines(raw);
  return {
    raw,
    entries,
    malformed,
    damage: { malformedLines: malformed, malformedBytes, totalBytes: raw.length },
  };
}

// Appends one already-serialized JSONL line to `path`, creating it (and parent dirs, via
// util.atomicWrite) if absent. Read-modify-write + atomic rename, matching the rest of the
// codebase's no-partial-write house style (util.atomicWrite, health.ts's persist(), gossip.ts's
// nextSeq()) rather than a raw fs append, which can interleave with a crash mid-write.
async function appendLineAtomic(path: string, canonicalLine: string): Promise<void> {
  const file = Bun.file(path);
  const existing = (await file.exists()) ? await file.text() : '';
  const sep = existing.length > 0 && !existing.endsWith('\n') ? '\n' : '';
  await atomicWrite(path, existing + sep + canonicalLine + '\n');
}

// Local, per-machine append-only audit log. `machine`/`key` bind every minted entry to this
// machine's identity and signing key.
//
// NOT one instance per machine: cli.ts's defaultExecLocalAdmin (the SSH forced command) builds
// its own AuditLog in a short-lived PROCESS every time this machine is the target of an admin
// run, while the daemon holds one for its whole lifetime. Both mint from the same state dir, so
// seq minting has to be safe across processes -- see nextSeq.
export class AuditLog {
  private seqValue = 0;

  constructor(
    private readonly machine: string,
    private readonly key: MachineKey,
  ) {}

  // Re-reads the counter on EVERY mint. Caching it in memory was a lost update: the daemon kept a
  // stale value while the forced-command process advanced the file, then re-minted a seq that was
  // already taken. The two entries then shared one (machine, seq) -- indistinguishable from a
  // stolen key signing a second entry, which is precisely the condition checkEntries exists
  // to alarm on. 33 such pairs accumulated on the live fleet before anyone read the journal.
  //
  // The CALLER holds the seq lock. withSeqLock is an O_EXCL lock file, so taking it again in here
  // would deadlock against append's own hold, not nest.
  private async nextSeqLocked(): Promise<number> {
    // The in-memory value is a floor, never the source of truth: it only defends against a
    // counter file truncated or rolled back underneath a running process.
    const next = Math.max(await readSeqFile(), this.seqValue) + 1;
    await atomicWrite(seqPath(), canonicalJson({ seq: next }));
    this.seqValue = next;
    return next;
  }

  // The `prev` link for the entry about to be minted: the digest of the last entry currently in
  // this machine's local log, or GENESIS_PREV when the log is empty. Also caller-holds-the-lock --
  // reading it outside the lock is the whole bug the widened hold closes, since the other writer
  // could append between this read and ours and both entries would then claim the same parent.
  //
  // "Last" is by seq, not by file position, and the two agree because everything that appends here
  // does so under this lock. If the seq counter is ever AHEAD of the log (a log file lost while
  // audit-seq.json survived), the link points at a seq that is not seq-1 and the cross-check flags
  // both a seq-gap and a chain-broken -- which is the truth: entries really are missing.
  private async prevDigestLocked(): Promise<string> {
    const { entries } = await readJsonlFile(localLogPath());
    let last: AuditEntry | null = null;
    for (const e of entries) if (last === null || e.seq >= last.seq) last = e;
    return last === null ? GENESIS_PREV : entryDigest(canonicalJson(last));
  }

  // Mints the next per-machine seq, links, signs, and durably appends a new AuditEntry. `tsMsArg`
  // is an injectable-clock test seam; production callers omit it and get nowMs().
  //
  // ONE hold of the seq lock covers mint, link, sign AND append. It used to cover only the mint,
  // which was enough for uniqueness but not for a chain: two processes could mint n and n+1, then
  // append in the other order, so n+1's `prev` named an entry that was not yet its predecessor.
  // The two writers are separate PROCESSES (this daemon and cli.ts's SSH forced command), so the
  // lock file is the only thing that can order them.
  async append(kind: string, detail: Record<string, unknown>, tsMsArg?: number): Promise<AuditEntry> {
    return await withSeqLock(async () => {
      const seq = await this.nextSeqLocked();
      const prev = await this.prevDigestLocked();
      const unsigned: Omit<AuditEntry, 'sigB64'> = {
        v: 1,
        machine: this.machine,
        seq,
        tsMs: tsMsArg ?? nowMs(),
        kind,
        detail,
        prev,
      };
      const entry = await signAuditEntry(unsigned, this.key);
      await appendLineAtomic(localLogPath(), canonicalJson(entry));
      return entry;
    });
  }

  // Every entry this machine has locally appended, in seq order (a single machine's own log is
  // append-only in seq order already, so no re-sort is needed here).
  async readAll(): Promise<AuditEntry[]> {
    return (await readLocalLog()).entries;
  }
}

// This machine's log as it is on disk: the entries, and what was found that is not an entry.
export async function readLocalLog(): Promise<{ entries: AuditEntry[]; damage: LogDamage }> {
  const { entries, damage } = await readJsonlFile(localLogPath());
  return { entries, damage };
}

function forkBaselinePath(): string {
  return join(stateDir(), 'audit-fork-baseline.json');
}

// Identifies the SET of distinct lines under one (machine, seq). Accepting a fork accepts
// exactly the variants present when the baseline was taken: if a THIRD line later joins that
// key, the fingerprint changes and it alarms again. Keyed by content, not by position, so it
// says nothing about line order.
function forkFingerprint(key: string, variantBytes: string[]): string {
  const h = createHash('sha256');
  h.update(key);
  for (const bytes of [...variantBytes].sort()) {
    h.update('\0');
    h.update(bytes);
  }
  return h.digest('hex');
}

// Forks this machine has been told are known-benign.
export async function loadForkBaseline(): Promise<Set<string>> {
  const file = Bun.file(forkBaselinePath());
  if (!(await file.exists())) return new Set();
  try {
    const data = JSON.parse(await file.text()) as { fingerprints?: unknown };
    if (!Array.isArray(data.fingerprints)) return new Set();
    return new Set(data.fingerprints.filter((f): f is string => typeof f === 'string'));
  } catch {
    // An unreadable baseline accepts NOTHING. Failing open would silence the alarm exactly when
    // the file guarding it has been corrupted.
    return new Set();
  }
}

export async function writeForkBaseline(fingerprints: readonly string[]): Promise<void> {
  await atomicWrite(forkBaselinePath(), canonicalJson({ v: 1, fingerprints: [...fingerprints].sort() }));
}

function gapBaselinePath(): string {
  return join(stateDir(), 'audit-gap-baseline.json');
}

// One gap's identity: the machine and the two seqs it sits between. Keyed by its EDGES, so a gap
// that later widens -- the run either side of it losing entries too -- is a different gap and
// alarms again. That is the property that makes accepting one safe: accepting "367 to 371 is
// missing" can never silently absorb a later "367 to 400 is missing".
export function gapFingerprint(machine: string, fromExclusive: number, toExclusive: number): string {
  const h = createHash('sha256');
  h.update(machine);
  h.update('\0');
  h.update(String(fromExclusive));
  h.update('\0');
  h.update(String(toExclusive));
  return h.digest('hex');
}

// Gaps this machine has been told are known-lost.
//
// Nothing writes this automatically, and nothing should. A gap means signed entries are missing,
// which is exactly what a machine quietly deleting its own history looks like; the only thing
// that can tell "power cut" from "cover-up" is a human who knows what happened. The daemon's job
// is to keep saying so until that human answers.
export async function loadGapBaseline(): Promise<Set<string>> {
  const file = Bun.file(gapBaselinePath());
  if (!(await file.exists())) return new Set();
  try {
    const data = JSON.parse(await file.text()) as { fingerprints?: unknown };
    if (!Array.isArray(data.fingerprints)) return new Set();
    return new Set(data.fingerprints.filter((f): f is string => typeof f === 'string'));
  } catch {
    // An unreadable baseline accepts NOTHING, mirroring loadForkBaseline: failing open would
    // silence the alarm exactly when the file guarding it has been corrupted.
    return new Set();
  }
}

export async function writeGapBaseline(fingerprints: readonly string[]): Promise<void> {
  await atomicWrite(gapBaselinePath(), canonicalJson({ v: 1, fingerprints: [...fingerprints].sort() }));
}

export interface GapRecord {
  fromExclusive: number;
  toExclusive: number;
  fingerprint: string;
  detail: string;
}

// Every hole in one log's sequence, including a leading one (AuditLog always starts at 1, so a lowest
// seq above 1 means the earliest entries are gone). The check below and the accept tool both ask this
// function, so a gap that was accepted is exactly the gap that stops alarming.
//
// Named after the entry on the far side of the hole. The sequence runs on when a machine is renamed,
// so one log can hold two names, and a gap keeps its fingerprint across a later rename.
export function logGaps(entries: readonly AuditEntry[]): GapRecord[] {
  const nameAt = new Map<number, string>();
  for (const e of entries) {
    const seen = nameAt.get(e.seq);
    if (seen === undefined || e.machine < seen) nameAt.set(e.seq, e.machine);
  }
  const seqs = [...nameAt.keys()].sort((a, b) => a - b);
  const gaps: GapRecord[] = [];
  let from = 0;
  for (const to of seqs) {
    const missing = to - from - 1;
    if (missing > 0) {
      const machine = nameAt.get(to)!;
      const plural = missing === 1 ? 'y' : 'ies';
      gaps.push({
        fromExclusive: from,
        toExclusive: to,
        fingerprint: gapFingerprint(machine, from, to),
        detail:
          from === 0
            ? `${machine}: audit log starts at seq ${to} instead of 1 (missing ${missing} earliest entr${plural})`
            : `${machine}: audit seq gap between ${from} and ${to} (missing ${missing} entr${plural})`,
      });
    }
    from = to;
  }
  return gaps;
}

export interface ForkRecord {
  seq: number;
  key: string; // "<machine> <seq>"
  fingerprint: string;
}

// Every seq in one log that holds two or more entries whose bytes differ, with the fingerprint the
// baseline matches on. A line that simply appears twice is not a fork: an honest appender mints a seq
// once, together with its entry, so only DIFFERENT entries under one seq are a conflict.
export function logForks(entries: readonly AuditEntry[]): ForkRecord[] {
  const variants = new Map<number, Map<string, string>>(); // seq -> bytes -> machine
  for (const e of entries) {
    let group = variants.get(e.seq);
    if (!group) variants.set(e.seq, (group = new Map()));
    group.set(canonicalJson(e), e.machine);
  }
  const forks: ForkRecord[] = [];
  for (const [seq, group] of variants) {
    if (group.size < 2) continue;
    const key = `${[...group.values()].sort()[0]} ${seq}`;
    forks.push({ seq, key, fingerprint: forkFingerprint(key, [...group.keys()]) });
  }
  return forks;
}

export type AuditFlagKind = 'signature-invalid' | 'seq-gap' | 'seq-fork' | 'chain-broken';

export interface AuditFlag {
  kind: AuditFlagKind;
  detail: string; // names a machine, a seq and a kind -- never the entry's own detail, which can hold an argv
}

export interface CheckEntriesOptions {
  // The one key that signed this log. A machine keeps its key when it is renamed (keys.ts binds the
  // identity to the key, not to the name), so every entry in its log verifies against this key,
  // whatever name the entry carries. The name is inside the signed bytes: an entry whose name was
  // edited fails here like any other edit.
  publicKeyJwk: JsonWebKey;
  // Forks and gaps this machine has been told about -- loadForkBaseline() and loadGapBaseline().
  // Without them, damage that can never be repaired (entries are signed over their seq) would alarm
  // for ever, and an alarm that always fires is an alarm nobody reads. Both match by fingerprint, so
  // a fork that gains a third variant, or a gap that widens, alarms again.
  acceptedForkFingerprints?: ReadonlySet<string>;
  acceptedGapFingerprints?: ReadonlySet<string>;
  // Caller-owned cache of canonical-bytes digests already known to verify. READ AND UPDATED IN
  // PLACE. Entries are immutable once signed, so a digest that verified once verifies forever;
  // anything whose bytes differ is a different entry and gets checked. Without it every pass
  // re-verifies the whole log, and the file only grows. Failures are never cached: a bad entry is
  // re-flagged every pass until it is gone.
  verifiedDigests?: Set<string>;
}

function entryDigest(canonicalBytes: string): string {
  return createHash('sha256').update(canonicalBytes).digest('hex');
}

// Reads one machine's log and says what is wrong with it. One log, one key, one sequence. Never
// throws: verifyAuditEntry does not, and the rest is pure data inspection. Every pass works by seq, so
// line order in the file carries no information to attack. Flags:
//
//   signature-invalid  the entry does not verify against this machine's key.
//   seq-gap            one or more seqs are missing, including before the first one present.
//   seq-fork           two different entries share a seq, which an honest appender mints once.
//   chain-broken       from the GENESIS forward (the lowest seq carrying `prev`), an entry lacks
//                      `prev` or carries one that is not the digest of the entry at seq-1. This
//                      catches the INTERIOR EDIT that seq alone cannot: replacing one entry with
//                      another the same key signed at the same seq leaves the run contiguous and
//                      every signature valid, but orphans the link the next entry carries.
//
// What it does NOT catch is TRAILING truncation: lopping the newest entries off moves the observable
// end of the chain and leaves the remainder internally consistent. Nothing in a pure reader over one
// log can see that. Do not read a chained log as tamper-evident for its tail.
export async function checkEntries(entries: readonly AuditEntry[], opts: CheckEntriesOptions): Promise<AuditFlag[]> {
  const flags: AuditFlag[] = [];
  const label = (e: AuditEntry): string => `${e.machine}#${e.seq} (kind=${e.kind})`;

  const verified: { entry: AuditEntry; digest: string }[] = [];
  for (const entry of entries) {
    const digest = entryDigest(canonicalJson(entry));
    if (!opts.verifiedDigests?.has(digest)) {
      if (!(await verifyAuditEntry(entry, opts.publicKeyJwk))) {
        flags.push({ kind: 'signature-invalid', detail: `${label(entry)} failed signature verification` });
        continue;
      }
      opts.verifiedDigests?.add(digest);
    }
    verified.push({ entry, digest });
  }

  for (const fork of logForks(entries)) {
    if (opts.acceptedForkFingerprints?.has(fork.fingerprint)) continue;
    flags.push({
      kind: 'seq-fork',
      detail: `${fork.key}: conflicting entries share this seq (possible key compromise or forked log)`,
    });
  }

  for (const gap of logGaps(entries)) {
    if (opts.acceptedGapFingerprints?.has(gap.fingerprint)) continue;
    flags.push({ kind: 'seq-gap', detail: gap.detail });
  }

  // The chain, over VERIFIED entries only, both for the genesis and for the links. An entry that failed
  // verification is already flagged above. Letting it also set the genesis or stand in as somebody's
  // parent was a denial-of-forensics hole: one UNSIGNED line at seq 0 carrying prev:'genesis' lowered
  // the genesis to 0 and turned every legitimate pre-chain entry above it into a chain-broken flag,
  // with the one true finding buried under them.
  const digestsAt = new Map<number, Set<string>>();
  let genesis = Infinity;
  for (const { entry, digest } of verified) {
    const set = digestsAt.get(entry.seq);
    if (set) set.add(digest);
    else digestsAt.set(entry.seq, new Set([digest]));
    if (typeof entry.prev === 'string') genesis = Math.min(genesis, entry.seq);
  }
  for (const { entry } of verified) {
    // Everything below the genesis predates the chain, is signed, and can never be rewritten to add a
    // link. The genesis entry's own link points into that history, so only its successors are checked.
    if (entry.seq <= genesis) continue;
    // No VERIFIED entry at seq-1: it is missing or did not verify, and both are flagged by name above.
    const parents = digestsAt.get(entry.seq - 1);
    if (!parents) continue;
    if (typeof entry.prev !== 'string') {
      flags.push({
        kind: 'chain-broken',
        detail: `${label(entry)} carries no prev although the chain starts at seq ${genesis}`,
      });
    } else if (!parents.has(entry.prev)) {
      // Compared against the whole same-seq SET, not one chosen entry: seq-1 may be a historical
      // accepted fork, and an honest successor links to whichever side its appender actually saw.
      flags.push({
        kind: 'chain-broken',
        detail: `${label(entry)} links to a parent that is not the entry at seq ${entry.seq - 1} -- an entry was edited or replaced after the chain began`,
      });
    }
  }

  return flags;
}

export interface LocalLogCheck {
  entries: number;
  damage: LogDamage;
  flags: AuditFlag[];
}

// Checks this machine's own log. Reads only: it never rewrites, quarantines or drops a line, because a
// tampered log that is loudly flagged is worth more than a quietly repaired one.
export async function checkLocalLog(publicKeyJwk: JsonWebKey, verifiedDigests?: Set<string>): Promise<LocalLogCheck> {
  const { entries, damage } = await readLocalLog();
  const flags = await checkEntries(entries, {
    publicKeyJwk,
    acceptedForkFingerprints: await loadForkBaseline(),
    acceptedGapFingerprints: await loadGapBaseline(),
    verifiedDigests,
  });
  return { entries: entries.length, damage, flags };
}
