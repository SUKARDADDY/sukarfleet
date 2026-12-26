#!/usr/bin/env bun
// SPDX-License-Identifier: AGPL-3.0-or-later
// Accepts the same-seq forks currently in this machine's audit log as known-benign, so the audit
// check stops warning about them and warns only about NEW ones. With --gaps it does the same for
// seq gaps: runs of entries that are missing and are never coming back.
//
// Usage:
//   bun run src/audit-baseline.ts --dry-run
//   bun run src/audit-baseline.ts
//   bun run src/audit-baseline.ts --gaps
//
// --gaps is opt-in, and stays opt-in. A fork is two signed entries where there should be one,
// which is odd but recoverable reading. A gap is signed entries that are GONE, which is also what
// a machine erasing its own history looks like -- run it only when you know what took them (an
// unclean shutdown is the usual answer, and `journalctl --list-boots` is where you check).
//
// Why this exists at all: entries are signed OVER their seq, so a fork that has already been
// recorded cannot be renumbered away without invalidating the signatures. The historical forks
// are permanent. Either the alarm learns to ignore exactly those, or it fires forever and stops
// being read -- which is how a real forked key would have gone unnoticed.
//
// Accepting is deliberately explicit: nothing here runs automatically, and the baseline is keyed to
// the exact set of variants seen now, so a third entry appearing under an accepted seq alarms again.

import {
  allSeqForks,
  allSeqGaps,
  loadForkBaseline,
  loadGapBaseline,
  readLocalLog,
  writeForkBaseline,
  writeGapBaseline,
} from './audit';
import { log } from './util';

async function main(): Promise<number> {
  const args = process.argv.slice(2);
  const unknown = args.find((a) => a !== '--dry-run' && a !== '--gaps');
  if (unknown !== undefined) {
    // Up to 0.2 the first argument was the path of a shared log. There is only one log now.
    console.error('usage: audit-baseline.ts [--dry-run] [--gaps]   (reads this machine\'s own audit log)');
    return 2;
  }
  const dryRun = args.includes('--dry-run');

  try {
    const { entries } = await readLocalLog();
    const forks = allSeqForks(entries);
    const already = await loadForkBaseline();
    const fresh = forks.filter((f) => !already.has(f.fingerprint));
    log('info', 'audit-baseline: forks in the audit log', {
      entries: entries.length,
      forks: forks.length,
      alreadyAccepted: forks.length - fresh.length,
      newlyAccepted: dryRun ? 0 : fresh.length,
      dryRun,
      keys: fresh.map((f) => f.key).slice(0, 40),
    });

    if (args.includes('--gaps')) {
      const gaps = allSeqGaps(entries);
      const acceptedGaps = await loadGapBaseline();
      const freshGaps = gaps.filter((g) => !acceptedGaps.has(g.fingerprint));
      log('info', 'audit-baseline: seq gaps in the audit log', {
        gaps: gaps.length,
        alreadyAccepted: gaps.length - freshGaps.length,
        newlyAccepted: dryRun ? 0 : freshGaps.length,
        dryRun,
        details: freshGaps.map((g) => g.detail).slice(0, 40),
      });
      if (!dryRun && freshGaps.length > 0) {
        await writeGapBaseline([...acceptedGaps, ...freshGaps.map((g) => g.fingerprint)]);
        log('info', 'audit-baseline: gap baseline written', { accepted: acceptedGaps.size + freshGaps.length });
      }
    }

    // Added to what is already accepted, never replacing it.
    if (!dryRun && fresh.length > 0) {
      await writeForkBaseline([...already, ...fresh.map((f) => f.fingerprint)]);
      log('info', 'audit-baseline: fork baseline written', { accepted: already.size + fresh.length });
    }
    return 0;
  } catch (err) {
    log('error', 'audit-baseline: failed', { error: String(err) });
    return 1;
  }
}

process.exit(await main());
