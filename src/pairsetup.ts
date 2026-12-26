// SPDX-License-Identifier: AGPL-3.0-or-later
// The two pairing tools an agent can call over MCP. Both go through the same Pairing object the
// console uses, and both need the admin lane and agent-origin access.
import { randomUUID } from 'node:crypto';
import type { FleetConfig } from './types';
import type { Pairing } from './pairing';

export interface PairSetupDeps {
  cfg: FleetConfig;
  pairing: Pick<Pairing, 'mintCode' | 'redeem'>;
  auditAppend: (kind: string, detail: Record<string, unknown>) => Promise<unknown>;
}

export class PairSetup {
  private queue: Promise<unknown> = Promise.resolve();
  constructor(private readonly deps: PairSetupDeps) {}

  // One at a time: minting a code while another call redeems one would race for the single
  // active code Pairing holds.
  async call(name: string, args: Record<string, unknown>): Promise<unknown> {
    const perform = () => this.perform(name, args);
    const pending = this.queue.then(perform, perform);
    this.queue = pending.catch(() => {});
    return pending;
  }

  private async perform(name: string, args: Record<string, unknown>): Promise<unknown> {
    const { cfg, auditAppend, pairing } = this.deps;
    if (!cfg.admin.enabled || cfg.admin.agentOrigin !== 'allow') throw new Error('pairing over MCP requires the admin lane and agent-origin access');
    if (typeof args.reason !== 'string' || !args.reason.trim() || args.reason.length > 1024) throw new Error('a reason of 1-1024 characters is required');
    const runId = randomUUID();
    if (name === 'fleet.pair_code') {
      await auditAppend('pair-setup-requested', { runId, operation: name, reason: args.reason });
      const result = pairing.mintCode();
      // Pairing codes are returned to the caller, never copied to the audit trail.
      await auditAppend('pair-setup-completed', { runId, operation: name });
      return result;
    }
    if (name !== 'fleet.pair_redeem') throw new Error('unknown pairing operation');
    if (typeof args.code !== 'string' || !/^[A-Za-z0-9 -]{12,64}$/.test(args.code) ||
        typeof args.host !== 'string' || !/^[A-Za-z0-9.:-]{1,253}$/.test(args.host) ||
        !Number.isInteger(args.port) || (args.port as number) < 1 || (args.port as number) > 65535) throw new Error('invalid pairing code, host or port');
    await auditAppend('pair-setup-requested', { runId, operation: name, host: args.host, port: args.port, reason: args.reason });
    const result = await pairing.redeem({ code: args.code, host: args.host, port: args.port as number });
    await auditAppend('pair-setup-completed', { runId, operation: name, ok: result.ok });
    if (!result.ok) throw new Error(`pairing refused: ${JSON.stringify(result)}`);
    return result;
  }
}
