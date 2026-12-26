// SPDX-License-Identifier: AGPL-3.0-or-later
// Graceful shutdown: drainChildren (util.ts) and the two node.ts pieces shutdown() is built from
// (scheduleLoop's idle() and the time budget). The failure these exist for: the daemon exited over a
// running child, the service manager SIGKILLed it, and what the child was writing stayed half done.

import { afterEach, beforeEach, describe, expect, test } from 'bun:test';
import { mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { allowChildSpawns, drainChildren, liveChildCount, run, runBytes, RUN_REFUSED_SHUTTING_DOWN } from '../src/util';
import {
  scheduleLoop,
  SHUTDOWN_KILL_WAIT_MS,
  SHUTDOWN_SETTLE_MS,
  SHUTDOWN_TERM_GRACE_MS,
  SYSTEMD_DEFAULT_TIMEOUT_STOP_MS,
} from '../src/node';

let base: string;

beforeEach(async () => {
  base = await mkdtemp(join(tmpdir(), 'sukarfleet-shutdown-'));
});

afterEach(async () => {
  // A drain leaves spawning refused, as it must for a daemon about to exit; the suite carries on.
  allowChildSpawns();
  await rm(base, { recursive: true, force: true });
});

async function exists(p: string): Promise<boolean> {
  try {
    await stat(p);
    return true;
  } catch {
    return false;
  }
}

async function waitFor(cond: () => Promise<boolean>, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await cond()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error('condition not met in time');
}

// A child that holds `file` while it works, and removes it when it finishes or is told to stop: what
// any well-behaved tool with a lock or a temp file does.
function childHolding(file: string, seconds: number) {
  const script = `f="$1"; trap 'rm -f "$f"; exit 143' TERM; : > "$f"; sleep ${seconds} & wait $!; rm -f "$f"`;
  return run(['sh', '-c', script, 'sh', file], { timeoutMs: 120_000 });
}

describe('drainChildren', () => {
  test.skipIf(process.platform === 'win32')('waits for an in-flight child to finish on its own', async () => {
    const lock = join(base, 'lock');
    const child = childHolding(lock, 1);
    await waitFor(() => exists(lock));

    const t0 = Date.now();
    const drained = await drainChildren({ settleMs: 10_000, termGraceMs: 4000, killWaitMs: 2000 });

    expect(drained).toEqual({ terminated: 0, killed: 0, abandoned: 0 });
    expect(Date.now() - t0).toBeGreaterThanOrEqual(500); // it really waited
    expect((await child).code).toBe(0);
    expect(await exists(lock)).toBe(false);
  });

  test.skipIf(process.platform === 'win32')('past the bound, SIGTERM: the child cleans up on the way out', async () => {
    const lock = join(base, 'lock');
    // The orphaned sleep keeps the output pipe open for a while, which is what termGraceMs has to
    // cover (util's pipe drain gives up after 2 s).
    const child = childHolding(lock, 6);
    await waitFor(() => exists(lock));

    const t0 = Date.now();
    const drained = await drainChildren({ settleMs: 300, termGraceMs: 4000, killWaitMs: 2000 });

    expect(drained).toEqual({ terminated: 1, killed: 0, abandoned: 0 });
    expect(Date.now() - t0).toBeLessThan(5000);
    expect((await child).code).not.toBe(0);
    expect(await exists(lock)).toBe(false);
    expect(liveChildCount()).toBe(0);
  });

  test.skipIf(process.platform === 'win32')('a child that ignores SIGTERM is SIGKILLed', async () => {
    const lock = join(base, 'lock');
    const child = runBytes(['sh', '-c', 'trap "" TERM; : > "$1"; exec sleep 30', 'sh', lock], { timeoutMs: 120_000 });
    await waitFor(() => exists(lock));

    const drained = await drainChildren({ settleMs: 200, termGraceMs: 300, killWaitMs: 5000 });

    expect(drained).toEqual({ terminated: 1, killed: 1, abandoned: 0 });
    expect((await child).signalCode).toBe('SIGKILL');
  });

  test('a wedged await cannot hold shutdown: the bound wins', async () => {
    const t0 = Date.now();
    const drained = await drainChildren({ settled: new Promise(() => {}), settleMs: 200, termGraceMs: 100, killWaitMs: 100 });
    expect(Date.now() - t0).toBeLessThan(1500);
    expect(drained).toEqual({ terminated: 0, killed: 0, abandoned: 0 });
  });

  test('once drained, nothing new is started', async () => {
    await drainChildren({ settleMs: 0, termGraceMs: 0, killWaitMs: 0 });
    const r = await run(['git', '--version']);
    expect(r.code).toBe(RUN_REFUSED_SHUTTING_DOWN);
    expect(r.stderr).toContain('shutting down');
    allowChildSpawns();
    expect((await run(['git', '--version'])).code).toBe(0);
  });
});

describe('node.ts shutdown pieces', () => {
  test('the whole drain budget fits inside systemd\'s default TimeoutStopSec, with room to spare', () => {
    const budget = SHUTDOWN_SETTLE_MS + SHUTDOWN_TERM_GRACE_MS + SHUTDOWN_KILL_WAIT_MS;
    expect(budget).toBeLessThanOrEqual(SYSTEMD_DEFAULT_TIMEOUT_STOP_MS / 2);
    expect(SHUTDOWN_SETTLE_MS).toBeGreaterThanOrEqual(30_000);
  });

  test('scheduleLoop idle() resolves when the in-flight iteration ends, and stop() starts no other', async () => {
    let release: () => void = () => {};
    let runs = 0;
    const loop = scheduleLoop('test', 10, async () => {
      runs++;
      await new Promise<void>((r) => {
        release = r;
      });
    });
    await waitFor(async () => runs === 1);
    loop.stop();
    let idle = false;
    const p = loop.idle().then(() => {
      idle = true;
    });
    await new Promise((r) => setTimeout(r, 30));
    expect(idle).toBe(false);
    release();
    await p;
    expect(idle).toBe(true);
    await new Promise((r) => setTimeout(r, 50));
    expect(runs).toBe(1);
    await loop.idle(); // settled for good
  });
});
