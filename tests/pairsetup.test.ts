// SPDX-License-Identifier: AGPL-3.0-or-later
import { afterEach, expect, test } from 'bun:test';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { defaultConfig, loadConfig, patchConfig } from '../src/config';
import { createMcpFetchHandler } from '../src/mcp';
import { PairSetup } from '../src/pairsetup';

const dirs: string[] = [];
afterEach(async () => { for (const dir of dirs.splice(0)) await rm(dir, { recursive: true, force: true }); });

function harness(redeem: () => Promise<any> = async () => ({ ok: true, peer: 'beta' })) {
  const cfg = defaultConfig('alpha');
  cfg.admin.enabled = true;
  cfg.admin.agentOrigin = 'allow';
  const audit: { kind: string; detail: Record<string, unknown> }[] = [];
  const setup = new PairSetup({
    cfg,
    pairing: { mintCode: () => ({ display: '1234-5678-9ABC', expiresMs: 123 }), redeem: redeem as any },
    auditAppend: async (kind, detail) => { audit.push({ kind, detail }); },
  });
  return { cfg, setup, audit };
}

const redeemArgs = { code: '1234-5678-9ABC', host: '192.0.2.1', port: 7710, reason: 'join fleet' };

test('minting and redeeming are audited, and the code never enters the audit log', async () => {
  const h = harness();
  const code = (await h.setup.call('fleet.pair_code', { reason: 'pair Mac' })) as { display: string };
  await h.setup.call('fleet.pair_redeem', { ...redeemArgs, code: code.display });
  expect(h.audit.map((a) => a.kind)).toEqual([
    'pair-setup-requested', 'pair-setup-completed', 'pair-setup-requested', 'pair-setup-completed',
  ]);
  expect(JSON.stringify(h.audit)).not.toContain(code.display);
});

test('refused without the lane, agent-origin access, a reason or valid arguments, and nothing is audited', async () => {
  const h = harness();
  h.cfg.admin.agentOrigin = 'refuse';
  await expect(h.setup.call('fleet.pair_code', { reason: 'x' })).rejects.toThrow('agent-origin');
  h.cfg.admin.agentOrigin = 'allow';
  h.cfg.admin.enabled = false;
  await expect(h.setup.call('fleet.pair_code', { reason: 'x' })).rejects.toThrow('admin lane');
  h.cfg.admin.enabled = true;
  await expect(h.setup.call('fleet.pair_code', { reason: ' ' })).rejects.toThrow('reason');
  await expect(h.setup.call('fleet.pair_redeem', { ...redeemArgs, port: 0 })).rejects.toThrow('invalid');
  await expect(h.setup.call('fleet.pair_redeem', { ...redeemArgs, host: 'a b' })).rejects.toThrow('invalid');
  await expect(h.setup.call('fleet.repo_add', { reason: 'x' })).rejects.toThrow('unknown pairing operation');
  expect(h.audit).toEqual([]);
});

test('a refused pairing is an error to the caller and recorded as not ok', async () => {
  const h = harness(async () => ({ ok: false, reason: 'bad-mac' }));
  await expect(h.setup.call('fleet.pair_redeem', redeemArgs)).rejects.toThrow('pairing refused');
  expect(h.audit.at(-1)).toMatchObject({ kind: 'pair-setup-completed', detail: { ok: false } });
  // One failure does not block the queue for the next call.
  expect(await h.setup.call('fleet.pair_code', { reason: 'again' })).toMatchObject({ display: '1234-5678-9ABC' });
});

test('over MCP: pairing answers, the removed sync tools are unknown, node_init stays installer-only', async () => {
  const h = harness();
  const handler = createMcpFetchHandler({ cfg: h.cfg, listPeers: () => [], tailAudit: async () => [], adminStatus: async () => [],
    adminRun: async () => { throw new Error(); }, pairSetup: h.setup });
  const call = async (name: string, args: Record<string, unknown> = {}) => {
    const response = await handler(new Request('http://127.0.0.1/mcp', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }) }));
    return (await response.json()) as any;
  };
  expect((await call('fleet.pair_code', { reason: 'pair' })).result.isError).toBeUndefined();
  expect((await call('fleet.pair_redeem', { ...redeemArgs, port: 'x' })).result.isError).toBe(true);
  expect((await call('fleet.node_init')).result.isError).toBe(true);
  for (const name of ['fleet.sync_status', 'fleet.repo_add']) {
    expect((await call(name, { name: 'r', path: '/tmp', reason: 'x' })).error.message).toContain('unknown tool');
  }
});

test('SSH access can coexist with a full peer only when its address matches', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sukarfleet-pairsetup-'));
  dirs.push(dir);
  const configPath = join(dir, 'config.json');
  await writeFile(configPath, JSON.stringify(defaultConfig('alpha')));
  const target = { name: 'beta', host: '192.0.2.4', port: 22, user: 'operator', identityFile: '/tmp/key', knownHostsFile: '/tmp/pin', platform: 'macos' };
  await patchConfig((raw) => { raw.accessTargets = [target]; raw.peers = [{ name: 'beta', meshIp: '192.0.2.4', nodePort: 7710, publicKeyJwk: null }]; }, configPath);
  expect((await loadConfig(configPath)).accessTargets?.[0]?.name).toBe('beta');
  const before = await readFile(configPath, 'utf8');
  await expect(patchConfig((raw) => { (raw.peers as any[])[0].meshIp = '192.0.2.5'; }, configPath)).rejects.toThrow('same address');
  expect(await readFile(configPath, 'utf8')).toBe(before);
});
