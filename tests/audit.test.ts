// SPDX-License-Identifier: AGPL-3.0-or-later
// Tests for the audit lane. Exercises src/audit.ts against the shared layer (types.ts/util.ts/
// config.ts) and the trust kernel (src/trust.ts) only.

import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadOrCreateMachineKey } from '../src/keys';
import type { AuditEntry, MachineKey } from '../src/types';
import { signAuditEntry } from '../src/trust';
import { canonicalJson } from '../src/util';
import {
  type AuditFlag,
  AuditLog,
  type CheckEntriesOptions,
  GENESIS_PREV,
  checkEntries,
  checkLocalLog,
  gapFingerprint,
  loadForkBaseline,
  loadGapBaseline,
  logForks,
  logGaps,
  writeForkBaseline,
  writeGapBaseline,
} from '../src/audit';

let keyDir: string;
let stateRoot: string;

beforeEach(async () => {
  keyDir = await mkdtemp(join(tmpdir(), 'sukarfleet-audit-keys-'));
  stateRoot = await mkdtemp(join(tmpdir(), 'sukarfleet-audit-state-'));
  process.env.SUKARFLEET_STATE = stateRoot;
});

afterEach(async () => {
  delete process.env.SUKARFLEET_STATE;
  await rm(keyDir, { recursive: true, force: true });
  await rm(stateRoot, { recursive: true, force: true });
});

async function freshKey(machine: string): Promise<MachineKey> {
  return loadOrCreateMachineKey(machine, { keyPath: join(keyDir, `${machine}-${Math.random()}.json`) });
}

// Builds a signed AuditEntry directly (bypassing AuditLog's local-file/seq bookkeeping), for
// tests that need full control over machine/seq/kind/detail/tsMs combinations.
async function makeEntry(
  machine: string,
  key: MachineKey,
  seq: number,
  kind: string,
  detail: Record<string, unknown>,
  tsMs = 1_000_000,
  prev?: string,
): Promise<AuditEntry> {
  const unsigned: Omit<AuditEntry, 'sigB64'> = { v: 1, machine, seq, tsMs, kind, detail, ...(prev ? { prev } : {}) };
  return signAuditEntry(unsigned, key);
}

// The link an entry's successor must carry: sha256 over the canonicalJson of the FULL signed line.
// Spelled out here rather than imported, so a change to how audit.ts computes it has to be made
// twice on purpose.
function digestOf(entry: AuditEntry): string {
  return createHash('sha256').update(canonicalJson(entry)).digest('hex');
}

async function chainedRun(machine: string, key: MachineKey, length: number): Promise<AuditEntry[]> {
  const alog = new AuditLog(machine, key);
  const out: AuditEntry[] = [];
  for (let i = 1; i <= length; i++) out.push(await alog.append('probe', { i }));
  return out;
}

function check(entries: AuditEntry[], key: MachineKey, extra: Partial<CheckEntriesOptions> = {}): Promise<AuditFlag[]> {
  return checkEntries(entries, { publicKeyJwk: key.publicKeyJwk, ...extra });
}

describe('AuditLog.append / readAll', () => {
  test('mints strictly increasing per-machine seq and every entry verifies', async () => {
    const key = await freshKey('alpha');
    const alog = new AuditLog('alpha', key);

    const e1 = await alog.append('probe', { jobId: 'job-1', targetMachine: 'beta' });
    const e2 = await alog.append('probe', { jobId: 'job-1', originMachine: 'alpha' });

    expect(e1.seq).toBe(1);
    expect(e2.seq).toBe(2);
    expect(e1.machine).toBe('alpha');
    expect(e1.v).toBe(1);

    const all = await alog.readAll();
    expect(all).toHaveLength(2);
    expect(all[0]!.seq).toBe(1);
    expect(all[1]!.seq).toBe(2);
  });

  test('seq survives a fresh AuditLog instance over the same state dir (restart)', async () => {
    const key = await freshKey('alpha');
    const first = new AuditLog('alpha', key);
    await first.append('probe', { jobId: 'job-1', targetMachine: 'beta' });
    await first.append('probe', { jobId: 'job-2', targetMachine: 'beta' });

    const second = new AuditLog('alpha', key);
    const e3 = await second.append('probe', { jobId: 'job-3', targetMachine: 'beta' });
    expect(e3.seq).toBe(3);

    const all = await second.readAll();
    expect(all.map((e) => e.seq)).toEqual([1, 2, 3]);
  });

  test('two machines (each its own process/state-dir) mint independent seq streams', async () => {
    // AuditLog's local seq file is process/state-dir scoped, matching gossip.ts's identical
    // pattern -- one running daemon process is always exactly one machine's identity. Two
    // machines are modeled here as two separate state dirs, swapping SUKARFLEET_STATE between
    // them the same way beforeEach/afterEach do for the whole file.
    const laptopState = await mkdtemp(join(tmpdir(), 'sukarfleet-audit-state-laptop-'));
    try {
      const popKey = await freshKey('alpha');
      const popLog = new AuditLog('alpha', popKey);
      const p1 = await popLog.append('probe', { jobId: 'job-1', targetMachine: 'beta' });

      process.env.SUKARFLEET_STATE = laptopState;
      const laptopKey = await freshKey('beta');
      const laptopLog = new AuditLog('beta', laptopKey);
      const l1 = await laptopLog.append('probe', { jobId: 'job-1', originMachine: 'alpha' });

      expect(p1.machine).toBe('alpha');
      expect(p1.seq).toBe(1);
      expect(l1.machine).toBe('beta');
      expect(l1.seq).toBe(1);
    } finally {
      process.env.SUKARFLEET_STATE = stateRoot;
      await rm(laptopState, { recursive: true, force: true });
    }
  });

  // Two AuditLog instances over ONE state dir model the real deployment: the daemon holds one for
  // its whole lifetime while cli.ts's SSH forced command builds another in a short-lived process
  // every time this machine is an admin-run target. The counter used to be cached in memory, so
  // the daemon re-minted a seq the forced command had already taken and the pair surfaced as a
  // same-(machine,seq) fork -- the signature of a stolen key. 33 of them reached the live fleet.
  test('a second process minting in between does not make the first re-use a seq (audit-seq-fork)', async () => {
    const key = await freshKey('alpha');
    const daemon = new AuditLog('alpha', key);
    const forcedCommand = new AuditLog('alpha', key);

    const a = await daemon.append('admin-run-requested', { runId: 'r1' });
    const b = await forcedCommand.append('admin-run-completed', { runId: 'r1' });
    const c = await daemon.append('admin-run-requested', { runId: 'r2' });

    expect([a.seq, b.seq, c.seq]).toEqual([1, 2, 3]);
    const seqs = (await daemon.readAll()).map((e) => e.seq);
    expect(new Set(seqs).size).toBe(seqs.length);
  });

  test('concurrent mints across instances are all distinct and contiguous', async () => {
    const key = await freshKey('alpha');
    const logs = [new AuditLog('alpha', key), new AuditLog('alpha', key), new AuditLog('alpha', key)];
    const minted = await Promise.all(
      Array.from({ length: 12 }, (_, i) => logs[i % logs.length]!.append('probe', { i })),
    );
    const seqs = minted.map((e) => e.seq).sort((x, y) => x - y);
    expect(seqs).toEqual(Array.from({ length: 12 }, (_, i) => i + 1));

    // And the chain survives the contention, which is the whole reason the seq lock now covers
    // sign-and-append and not just the mint: with only the mint inside it, two writers could take
    // n and n+1 and then append in the other order, leaving n+1's prev naming an entry that was
    // not yet its parent.
    const all = (await logs[0]!.readAll()).sort((a, b) => a.seq - b.seq);
    for (let i = 1; i < all.length; i++) expect(all[i]!.prev).toBe(digestOf(all[i - 1]!));
    const report = await check(all, key);
    expect(report).toEqual([]);
  });
});

describe('AuditLog: the per-machine hash chain', () => {
  test('the first entry declares genesis and every later one links to its predecessor', async () => {
    const key = await freshKey('alpha');
    const alog = new AuditLog('alpha', key);

    const e1 = await alog.append('probe', { i: 1 });
    const e2 = await alog.append('probe', { i: 2 });
    const e3 = await alog.append('probe', { i: 3 });

    expect(e1.prev).toBe(GENESIS_PREV);
    expect(e2.prev).toBe(digestOf(e1));
    expect(e3.prev).toBe(digestOf(e2));

    expect(await check(await alog.readAll(), key)).toEqual([]);
  });

  test('the first chained entry over unchained history links back into it, not to genesis', async () => {
    // The real upgrade shape: this machine already has entries from before the chain existed.
    const key = await freshKey('alpha');
    const old1 = await makeEntry('alpha', key, 1, 'probe', { i: 1 });
    const old2 = await makeEntry('alpha', key, 2, 'probe', { i: 2 });
    await Bun.write(join(stateRoot, 'audit-log.jsonl'), `${canonicalJson(old1)}\n${canonicalJson(old2)}\n`);
    await Bun.write(join(stateRoot, 'audit-seq.json'), canonicalJson({ seq: 2 }));

    const e3 = await new AuditLog('alpha', key).append('probe', { i: 3 });
    expect(e3.seq).toBe(3);
    expect(e3.prev).toBe(digestOf(old2));

    // Genesis is seq 3, so the two unchained entries below it are not chain-checked and the whole
    // run reads clean -- an upgrade must not turn every pre-chain entry into an alarm.
    const report = await check([old1, old2, e3], key);
    expect(report).toEqual([]);
  });
});

describe('checkEntries: the hash chain from genesis forward', () => {
  test('an interior entry swapped for another the same key signed is caught as chain-broken', async () => {
    // The attack seq alone cannot see: a stolen key re-signs entry 2 at the SAME seq and the
    // original line is removed, so the run stays contiguous and every signature verifies. Only
    // entry 3's link, which still names the entry that was there before, disagrees.
    const key = await freshKey('alpha');
    const [e1, e2, e3] = await chainedRun('alpha', key, 3);
    const forged = await makeEntry('alpha', key, 2, 'probe', { i: 'rewritten' }, e2!.tsMs, e2!.prev);

    const report = await check([e1!, forged, e3!], key);

    expect(report.filter((f) => f.kind === 'signature-invalid')).toEqual([]);
    expect(report.filter((f) => f.kind === 'seq-gap')).toEqual([]);
    const broken = report.filter((f) => f.kind === 'chain-broken');
    expect(broken).toHaveLength(1);
    expect(broken[0]!.detail).toContain('alpha#3 ');
  });

  test('an entry appended after genesis with no prev at all is caught', async () => {
    const key = await freshKey('alpha');
    const [e1, e2] = await chainedRun('alpha', key, 2);
    const unlinked = await makeEntry('alpha', key, 3, 'probe', { i: 3 });

    const report = await check([e1!, e2!, unlinked], key);
    const broken = report.filter((f) => f.kind === 'chain-broken');
    expect(broken).toHaveLength(1);
    expect(broken[0]!.detail).toContain('alpha#3 ');
    expect(broken[0]!.detail).toContain('no prev');
  });

  test('a clean run is silent, and reordering it does not change the verdict', async () => {
    const key = await freshKey('alpha');
    const run = await chainedRun('alpha', key, 4);
    const shuffled = [run[2]!, run[0]!, run[3]!, run[1]!];
    const report = await check(shuffled, key);
    expect(report).toEqual([]);
  });

  test('history below genesis is never chain-checked, accepted forks and all', async () => {
    // The live fleet's shape: 33 same-seq forks from the old seq-minting race, signed and
    // therefore impossible to renumber, sitting under entries that DO carry a link.
    const key = await freshKey('alpha');
    const old1 = await makeEntry('alpha', key, 1, 'probe', { i: 1 });
    const forkA = await makeEntry('alpha', key, 2, 'probe', { i: '2a' });
    const forkB = await makeEntry('alpha', key, 2, 'probe', { i: '2b' });
    // Chained from here on, linking to whichever side of the fork this machine actually appended
    // after. Either side must be accepted: the appender saw one of them, and neither can be
    // withdrawn.
    const e3 = await makeEntry('alpha', key, 3, 'probe', { i: 3 }, 1_000_000, digestOf(forkB));
    const e4 = await makeEntry('alpha', key, 4, 'probe', { i: 4 }, 1_000_000, digestOf(e3));

    const fingerprints = logForks([forkA, forkB]).map((f) => f.fingerprint);

    const report = await check([old1, forkA, forkB, e3, e4], key, { acceptedForkFingerprints: new Set(fingerprints) });
    expect(report).toEqual([]);

    // The genesis entry itself (seq 3 here) is not link-checked -- what it points at may predate
    // anything the caller was handed -- but its successor is: point seq 4 somewhere else and the
    // break shows up even though every signature still verifies.
    const forged = await makeEntry('alpha', key, 4, 'probe', { i: 4 }, 1_000_000, digestOf(old1));
    const bad = await check([old1, forkA, forkB, e3, forged], key, { acceptedForkFingerprints: new Set(fingerprints) });
    expect(bad.filter((f) => f.kind === 'chain-broken')).toHaveLength(1);
    expect(bad.filter((f) => f.kind === 'signature-invalid')).toEqual([]);
  });

  test('after genesis, a successor of a same-seq fork may link to EITHER side of it', async () => {
    // A fork that happened after the chain existed: both variants carry a link, so both are
    // legitimate parents as far as the reader can tell, and whichever one the appender saw must
    // be accepted. Rejecting one side would turn a permanent, already-accepted fork into a
    // permanent chain alarm.
    const key = await freshKey('alpha');
    const e1 = await makeEntry('alpha', key, 1, 'probe', { i: 1 }, 1_000_000, GENESIS_PREV);
    const forkA = await makeEntry('alpha', key, 2, 'probe', { i: '2a' }, 1_000_000, digestOf(e1));
    const forkB = await makeEntry('alpha', key, 2, 'probe', { i: '2b' }, 1_000_000, digestOf(e1));

    const accepted = new Set(logForks([forkA, forkB]).map((f) => f.fingerprint));

    for (const parent of [forkA, forkB]) {
      const e3 = await makeEntry('alpha', key, 3, 'probe', { i: 3 }, 1_000_000, digestOf(parent));
      const report = await check([e1, forkA, forkB, e3], key, { acceptedForkFingerprints: accepted });
      expect(report).toEqual([]);
    }

    // A third parent that is neither side is still a break.
    const orphan = await makeEntry('alpha', key, 3, 'probe', { i: 3 }, 1_000_000, digestOf(e1));
    const bad = await check([e1, forkA, forkB, orphan], key, { acceptedForkFingerprints: accepted });
    expect(bad.filter((f) => f.kind === 'chain-broken')).toHaveLength(1);
  });

  // DENIAL OF FORENSICS, and the reason the chain pass runs over verified entries only. Anyone who
  // can write the file can append a line to it -- they just cannot sign one. Before the fix, an UNSIGNED line at seq 0
  // carrying prev:'genesis' set this machine's genesis to 0, and every honest pre-chain entry above it was then "missing" the
  // link it was never supposed to have: six alarms from one injected line, with the single true
  // finding buried among them. Six is not a magic number; it is however many entries the machine
  // happens to have, so the flood scales with the honest log.
  test('an unsigned entry injected below genesis cannot flood the pre-chain run with alarms', async () => {
    const key = await freshKey('alpha');
    const run: AuditEntry[] = [];
    for (let i = 1; i <= 6; i++) run.push(await makeEntry('alpha', key, i, 'probe', { i }));

    // Not signed, and it does not need to be: the whole point is that an attacker who can only
    // append cannot produce a signature this machine's enrolled key would verify.
    const injected: AuditEntry = {
      v: 1,
      machine: 'alpha',
      seq: 0,
      tsMs: 1_000_000,
      kind: 'probe',
      detail: { i: 0 },
      prev: GENESIS_PREV,
      sigB64: '',
    };

    const report = await check([injected, ...run], key);

    expect(report.filter((f) => f.kind === 'chain-broken')).toEqual([]);
    const invalid = report.filter((f) => f.kind === 'signature-invalid');
    expect(invalid).toHaveLength(1);
    expect(invalid[0]!.detail).toContain('alpha#0 ');
    // And nothing else: the one line that was tampered with is the whole verdict.
    expect(report).toHaveLength(1);
  });

  test('an unsigned entry cannot stand in as somebody\'s parent either', async () => {
    // The same rule on the link side. Replace a chained entry with an unsigned line at its seq:
    // the signature check names it, and its successor is NOT additionally flagged for linking to
    // the entry that was really there. One tamper, one finding. A forgery signed by a STOLEN key
    // still verifies and is still caught as chain-broken -- that is the test above.
    const key = await freshKey('alpha');
    const [e1, e2, e3] = await chainedRun('alpha', key, 3);
    const unsigned: AuditEntry = { ...e2!, detail: { i: 'rewritten' }, sigB64: '' };

    const report = await check([e1!, unsigned, e3!], key);
    expect(report.filter((f) => f.kind === 'chain-broken')).toEqual([]);
    expect(report.filter((f) => f.kind === 'signature-invalid')).toHaveLength(1);
  });

  // THE HONEST LIMIT, and it is not small. A chain links each entry to the one before it, so it
  // proves nothing about where the chain ENDS: lop the newest entries off a machine's run and what
  // remains is internally perfect. Detecting that needs a per-machine high-water mark the checker
  // is given from outside, which this pure reader does not have.
  // What the chain adds over seq alone is the interior edit -- an entry replaced by another the
  // same key signed at the same seq -- from genesis forward, and nothing about the tail.
  test('trailing truncation is STILL undetectable -- the chain does not close that hole', async () => {
    const key = await freshKey('alpha');
    const run = await chainedRun('alpha', key, 4);
    const truncated = run.slice(0, 2);
    const report = await check(truncated, key);
    expect(report).toEqual([]);
  });
});

describe('logForks', () => {
  test('finds different entries under one seq, and ignores a line that merely appears twice', async () => {
    const key = await freshKey('beta');
    const a = await makeEntry('beta', key, 1, 'probe', { i: 'a' });
    const b = await makeEntry('beta', key, 1, 'probe', { i: 'b' });
    const c = await makeEntry('beta', key, 2, 'probe', { i: 'c' });
    expect(logForks([a, a, c, c])).toEqual([]);
    const forks = logForks([a, b, c, a]);
    expect(forks.map((f) => f.key)).toEqual(['beta 1']);
    // Keyed by the set of variants, not by their order in the file.
    expect(logForks([b, a])).toEqual(forks);
  });
});

describe('checkLocalLog', () => {
  const localPath = () => join(stateRoot, 'audit-log.jsonl');
  const checkLog = (key: MachineKey) => checkLocalLog(key.publicKeyJwk);
  async function writtenLog(key: MachineKey, n: number): Promise<string[]> {
    const alog = new AuditLog(key.machine, key);
    for (let i = 1; i <= n; i++) await alog.append('probe', { i });
    return (await Bun.file(localPath()).text()).trimEnd().split('\n');
  }

  test('a missing log and an honest one are both clean', async () => {
    const key = await freshKey('alpha');
    expect(await checkLog(key)).toEqual({ entries: 0, damage: { malformedLines: 0, malformedBytes: 0, totalBytes: 0 }, flags: [] });
    await writtenLog(key, 4);
    const report = await checkLog(key);
    expect(report.entries).toBe(4);
    expect(report.flags).toEqual([]);
    expect(report.damage.malformedLines).toBe(0);
  });

  test('an entry edited on disk is caught, and the file is left exactly as it was', async () => {
    const key = await freshKey('alpha');
    const lines = await writtenLog(key, 4);
    lines[1] = lines[1]!.replace('"i":2', '"i":9');
    const edited = lines.join('\n') + '\n';
    await Bun.write(localPath(), edited);
    const kinds = (await checkLog(key)).flags.map((f) => f.kind);
    expect(kinds).toContain('signature-invalid');
    expect(await Bun.file(localPath()).text()).toBe(edited);
  });

  test('an entry removed from the middle is a gap, until a person accepts exactly that gap', async () => {
    const key = await freshKey('alpha');
    const lines = await writtenLog(key, 5);
    await Bun.write(localPath(), [lines[0], lines[1], lines[3], lines[4]].join('\n') + '\n');
    expect((await checkLog(key)).flags.map((f) => f.kind)).toEqual(['seq-gap']);

    await writeGapBaseline([gapFingerprint('alpha', 2, 4)]);
    expect((await checkLog(key)).flags).toEqual([]);

    await Bun.write(localPath(), [lines[0], lines[1], lines[4]].join('\n') + '\n');
    expect((await checkLog(key)).flags.map((f) => f.kind)).toEqual(['seq-gap']);
  });

  // Entries are signed over their seq, so a fork already written can never be renumbered away: the
  // historical ones are permanent. Without a baseline the warning fires forever and stops being
  // read, which is exactly how a real forked key would slip past.
  test('an accepted fork stops warning; a new variant under the same seq alarms again', async () => {
    const key = await freshKey('alpha');
    const a = await makeEntry('alpha', key, 1, 'probe', { i: 'a' });
    const b = await makeEntry('alpha', key, 1, 'probe', { i: 'b' });
    await Bun.write(localPath(), `${canonicalJson(a)}\n${canonicalJson(b)}\n`);
    expect((await checkLog(key)).flags.map((f) => f.kind)).toEqual(['seq-fork']);

    await writeForkBaseline(logForks([a, b]).map((f) => f.fingerprint));
    expect((await loadForkBaseline()).size).toBe(1);
    expect((await checkLog(key)).flags).toEqual([]);

    const c = await makeEntry('alpha', key, 1, 'probe', { i: 'c' });
    await Bun.write(localPath(), [a, b, c].map((e) => canonicalJson(e)).join('\n') + '\n');
    expect((await checkLog(key)).flags.map((f) => f.kind)).toEqual(['seq-fork']);
  });

  test('a NUL-blasted log reports its damage in bytes, and still judges what survived', async () => {
    // Reproduces the shape of real damage. An unclean shutdown loses the page cache but keeps the
    // inode's size, so the file comes back the right length and full of zeros. NUL is not a
    // newline, so the whole lost region is ONE unreadable line -- which is why this asserts on bytes.
    const key = await freshKey('alpha');
    const lines = await writtenLog(key, 2);
    const damaged = `${'\0'.repeat(4096)}\n${lines[1]}\n`;
    await Bun.write(localPath(), damaged);
    const report = await checkLog(key);
    expect(report.damage).toEqual({ malformedLines: 1, malformedBytes: 4096, totalBytes: damaged.length });
    expect(report.entries).toBe(1);
    expect(report.flags.map((f) => f.kind)).toEqual(['seq-gap']); // the entry at seq 1 is gone
    expect(await Bun.file(localPath()).text()).toBe(damaged);
  });

  test('a renamed machine keeps its key, so the log stays one sequence that is checked throughout', async () => {
    const key = await freshKey('alpha');
    await writtenLog(key, 4);
    const renamed = new AuditLog('gamma', key); // keys.ts returns the stored key whatever the config calls the machine
    for (let i = 5; i <= 7; i++) await renamed.append('probe', { i });
    expect((await checkLog(key)).flags).toEqual([]);

    const lines = (await Bun.file(localPath()).text()).trimEnd().split('\n');
    const write = (l: (string | undefined)[]) => Bun.write(localPath(), l.join('\n') + '\n');
    // An entry from before the rename is protected like any other: edited, or gone.
    await write(lines.map((l, i) => (i === 1 ? l.replace('"i":2', '"i":9') : l)));
    expect((await checkLog(key)).flags.map((f) => f.kind)).toEqual(['signature-invalid']);
    await write(lines.filter((_, i) => i !== 1));
    expect((await checkLog(key)).flags.map((f) => f.kind)).toEqual(['seq-gap']);

    // What the accept tool writes is what the check then leaves alone, on both sides of a rename.
    await writeGapBaseline(logGaps(lines.filter((_, i) => i !== 1).map((l) => JSON.parse(l) as AuditEntry)).map((g) => g.fingerprint));
    expect((await checkLog(key)).flags).toEqual([]);
    await write(lines.filter((_, i) => i !== 1 && i !== 2));
    expect((await checkLog(key)).flags.map((f) => f.kind)).toEqual(['seq-gap']);
  });

  test('an entry edited and relabelled with another machine name does not pass as old history', async () => {
    // Needs no key and no rename: change what entry 3 recorded, and its machine name, in the file.
    const key = await freshKey('alpha');
    const lines = await writtenLog(key, 5);
    const forged = { ...(JSON.parse(lines[2]!) as AuditEntry), machine: 'alphb', detail: { i: 'rewritten' } };
    lines[2] = canonicalJson(forged);
    await Bun.write(localPath(), lines.join('\n') + '\n');
    expect((await checkLog(key)).flags.map((f) => f.kind)).toEqual(['signature-invalid']);
  });

  test('a line signed by somebody else under this name is a bad signature', async () => {
    const key = await freshKey('alpha');
    await writtenLog(key, 1);
    const stranger = await freshKey('alpha');
    const forged = await makeEntry('alpha', stranger, 2, 'probe', { i: 2 });
    await Bun.write(localPath(), (await Bun.file(localPath()).text()) + canonicalJson(forged) + '\n');
    expect((await checkLog(key)).flags.map((f) => f.kind)).toContain('signature-invalid');
  });
});

describe('checkEntries: baseline-accepted forks and the verification cache', () => {
  // Builds a real fork (two validly-signed entries claiming one seq) and returns the fingerprint
  // the way production gets it: from logForks, which is what audit-baseline.ts writes.
  async function forkedPair(): Promise<{ entries: AuditEntry[]; fingerprint: string; key: MachineKey }> {
    const key = await freshKey('alpha');
    const a = await makeEntry('alpha', key, 7, 'probe', { jobId: 'j1', targetMachine: 'beta' });
    const b = await makeEntry('alpha', key, 7, 'probe', { jobId: 'j2', targetMachine: 'beta' });
    const forks = logForks([a, b]);
    expect(forks).toHaveLength(1);
    return { entries: [a, b], fingerprint: forks[0]!.fingerprint, key };
  }

  test('a fork is flagged when no baseline is supplied', async () => {
    const { entries, key } = await forkedPair();
    const report = await check(entries, key);
    expect(report.filter((f) => f.kind === 'seq-fork')).toHaveLength(1);
  });

  test('the same fork is silent once its fingerprint is in the accepted set', async () => {
    const { entries, fingerprint, key } = await forkedPair();
    const report = await check(entries, key, { acceptedForkFingerprints: new Set([fingerprint]) });
    expect(report.filter((f) => f.kind === 'seq-fork')).toHaveLength(0);
  });

  test('accepting a fork does not accept a THIRD variant appearing later', async () => {
    const { entries, fingerprint, key } = await forkedPair();
    // The whole reason accepting a fork is safe: the fingerprint covers the SET of variants, so a
    // new line under the same seq changes it and the alarm returns.
    const third = await makeEntry('alpha', key, 7, 'probe', { jobId: 'j3', targetMachine: 'beta' });
    const report = await check([...entries, third], key, { acceptedForkFingerprints: new Set([fingerprint]) });
    expect(report.filter((f) => f.kind === 'seq-fork')).toHaveLength(1);
  });

  test('a clean pass fills the cache, and a cached digest is not re-verified', async () => {
    const key = await freshKey('alpha');
    const entry = await makeEntry('alpha', key, 1, 'probe', { jobId: 'j1', targetMachine: 'beta' });
    const cache = new Set<string>();
    const first = await check([entry], key, { verifiedDigests: cache });
    expect(first).toHaveLength(0);
    expect(cache.size).toBe(1);

    // Proves the cache is actually consulted rather than merely populated: the SAME bytes are now
    // presented with a key that cannot verify them. Un-cached, this is signature-invalid.
    const otherKey = await freshKey('gamma');
    const second = await check([entry], otherKey, { verifiedDigests: cache });
    expect(second.filter((f) => f.kind === 'signature-invalid')).toHaveLength(0);
  });

  test('a failed verification is never cached, so it is re-flagged every pass', async () => {
    const key = await freshKey('alpha');
    const entry = await makeEntry('alpha', key, 1, 'probe', { jobId: 'j1', targetMachine: 'beta' });
    const tampered: AuditEntry = { ...entry, detail: { jobId: 'j1', targetMachine: 'attacker' } };
    const cache = new Set<string>();
    const opts = { verifiedDigests: cache };

    const first = await check([tampered], key, opts);
    const second = await check([tampered], key, opts);

    expect(first.filter((f) => f.kind === 'signature-invalid')).toHaveLength(1);
    expect(second.filter((f) => f.kind === 'signature-invalid')).toHaveLength(1);
    expect(cache.size).toBe(0);
  });
});

describe('checkEntries: tampering, gaps and forks', () => {
  test('any edit to a signed entry is a bad signature, its machine name and kind included', async () => {
    const key = await freshKey('alpha');
    const run = await chainedRun('alpha', key, 5);
    const edits: Partial<AuditEntry>[] = [
      { detail: { i: 'rewritten' } }, { machine: 'other' }, { machine: 'other', detail: { i: 'rewritten' } },
      { kind: 'other' }, { tsMs: 1 }, { prev: GENESIS_PREV },
    ];
    for (const edit of edits) {
      const log = run.map((e, i) => (i === 2 ? { ...e, ...edit } : e));
      expect((await check(log, key)).map((f) => f.kind)).toEqual(['signature-invalid']);
    }
  });

  test('a leading and an interior gap are flagged, and a duplicate line or the file order is not', async () => {
    const key = await freshKey('alpha');
    const e = await Promise.all([1, 2, 3, 5, 6].map((seq) => makeEntry('alpha', key, seq, 'probe', { seq })));
    expect(logGaps(e.slice(0, 3))).toEqual([]);
    expect(logGaps([])).toEqual([]);
    expect(logGaps([e[2]!, e[0]!, e[1]!, e[1]!])).toEqual([]);
    expect(logGaps(e).map((g) => [g.fromExclusive, g.toExclusive])).toEqual([[3, 5]]);
    expect(logGaps(e.slice(3)).map((g) => [g.fromExclusive, g.toExclusive])).toEqual([[0, 5]]);
    expect((await check(e, key)).map((f) => f.kind)).toEqual(['seq-gap']);
    expect((await check([e[0]!, e[0]!], key))).toEqual([]);
  });

  test('an accepted gap stops flagging, and a WIDER one at the same place does not inherit that', async () => {
    // The field case: a power cut took seqs 368-370 with them. Those entries were signed and are
    // gone, so nothing can repair this -- either the operator can say "I know what took them" once
    // and be believed, or the check alarms every 30 minutes forever and stops being read.
    const key = await freshKey('alpha');
    const e1 = await makeEntry('alpha', key, 1, 'probe', { i: 1 });
    const e4 = await makeEntry('alpha', key, 4, 'probe', { i: 4 });
    const e7 = await makeEntry('alpha', key, 7, 'probe', { i: 7 });
    const acceptedGapFingerprints = new Set([gapFingerprint('alpha', 1, 4)]);
    expect(await check([e1, e4], key, { acceptedGapFingerprints })).toEqual([]);

    // Now MORE entries vanish from the same run. The gap's edges moved, so it is a different gap
    // and the old acceptance says nothing about it. This is the property that makes accepting one
    // safe: a machine cannot quietly widen an already-blessed hole in its own history.
    expect((await check([e1, e7], key, { acceptedGapFingerprints })).map((f) => f.kind)).toEqual(['seq-gap']);
  });

  test('accepting a gap never silences a fork or a bad signature', async () => {
    const key = await freshKey('alpha');
    const e1 = await makeEntry('alpha', key, 1, 'probe', { i: 1 }, 1000, GENESIS_PREV);
    const e4a = await makeEntry('alpha', key, 4, 'probe', { i: '4a' }, 2000, digestOf(e1));
    const e4b = await makeEntry('alpha', key, 4, 'probe', { i: '4b' }, 2000, digestOf(e1));
    const acceptedGapFingerprints = new Set([gapFingerprint('alpha', 1, 4)]);
    const kinds = (await check([e1, e4a, { ...e4b, tsMs: 3 }], key, { acceptedGapFingerprints })).map((f) => f.kind);
    expect(kinds).toEqual(['signature-invalid', 'seq-fork']);
  });

  test('the baselines are read back, and an unreadable one accepts nothing', async () => {
    expect(await loadGapBaseline()).toEqual(new Set());
    await writeGapBaseline([gapFingerprint('alpha', 1, 4), gapFingerprint('beta', 9, 12)]);
    expect((await loadGapBaseline()).size).toBe(2);
    expect(await loadGapBaseline()).toContain(gapFingerprint('alpha', 1, 4));

    // Fails CLOSED, mirroring loadForkBaseline: a corrupted baseline must not silence the alarm
    // it guards, which is exactly when an attacker would want it to.
    await Bun.write(join(stateRoot, 'audit-gap-baseline.json'), 'not json {');
    expect(await loadGapBaseline()).toEqual(new Set());
  });

  test('a flag never carries what the entry recorded', async () => {
    const key = await freshKey('alpha');
    const e = await makeEntry('alpha', key, 1, 'admin-run-requested', { argv: ['mysql', '-pSECRET'] });
    expect(JSON.stringify(await check([{ ...e, tsMs: 5 }], key))).not.toContain('SECRET');
  });
});
