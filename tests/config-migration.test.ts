// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The exec block dropped with the signed-job ceremony, and a field that surviving code reads used
// to live inside it: mcpPort, the loopback MCP listen port -- the agent's whole way in. Git sync
// dropped later, and its settings are still in every config written before that.
//
// These tests run against the SHAPE of a real deployed config (values sanitized), because that is
// the shape the migration actually has to survive on cutover day.

import { afterEach, describe, expect, test } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { configDir, defaultConfig, loadConfig, patchConfig, persistLegacyMigration, retiredSyncRepos, secretsDir } from '../src/config';

const dirs: string[] = [];

function writeConfig(obj: unknown): string {
  const dir = mkdtempSync(join(tmpdir(), 'sukarfleet-cfg-'));
  dirs.push(dir);
  const p = join(dir, 'config.json');
  writeFileSync(p, JSON.stringify(obj, null, 2) + '\n');
  return p;
}

afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

// The shape of a real deployed config, values sanitized. Note what it carries: a full legacy exec
// block with enabled:true, and the settings of the Git sync that no longer exists.
function deployedShape(): Record<string, unknown> {
  return {
    machine: 'alpha',
    role: 'anchor',
    meshIp: '192.0.2.1',
    nodePort: 7710,
    networkName: 'sukarfleet',
    peers: [
      {
        name: 'beta',
        meshIp: '192.0.2.2',
        nodePort: 7710,
        publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'AAAA', y: 'BBBB' },
        sshUser: 'fleet',
        sshPublicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      },
    ],
    repos: [
      { name: 'workspace', path: '/tmp/workspace', postMerge: [['/usr/bin/true']] },
      { name: 'memory', path: '/tmp/memory' },
    ],
    unionPaths: ['sukarfleet-audit.jsonl'],
    easytier: { rpcAddr: '127.0.0.1:15888', serviceName: 'mesh.service', cliPath: '/opt/mesh/cli' },
    wan: { udpPort: 11010, tcpPort: 44310 },
    exec: { enabled: true, helperSudo: true, auditRepo: 'workspace' },
    admin: { sshUser: 'fleet', uiEnabled: true, enabled: true },
  };
}

describe('a config from the pre-extraction daemon still loads', () => {
  test('the legacy exec block does not fail validation', async () => {
    const cfg = await loadConfig(writeConfig(deployedShape()));
    expect(cfg.machine).toBe('alpha');
    expect(cfg.admin.enabled).toBe(true);
  });

  test('mcpPort falls back to its default when the legacy block never set one', async () => {
    const cfg = await loadConfig(writeConfig(deployedShape()));
    expect(cfg.mcpPort).toBe(7719);
  });

  test('exec.mcpPort is migrated to the top level when present', async () => {
    const raw = deployedShape();
    (raw.exec as Record<string, unknown>).mcpPort = 7801;
    const cfg = await loadConfig(writeConfig(raw));
    expect(cfg.mcpPort).toBe(7801);
  });

  test('the extracted daemon reads no field from the exec block itself', async () => {
    const raw = deployedShape();
    delete raw.exec;
    const cfg = await loadConfig(writeConfig(raw));
    expect(cfg.mcpPort).toBe(7719);
  });
});

describe('the new locations are authoritative', () => {
  test('top-level mcpPort wins over legacy exec.mcpPort', async () => {
    const raw = deployedShape();
    raw.mcpPort = 7900;
    (raw.exec as Record<string, unknown>).mcpPort = 7801;
    const cfg = await loadConfig(writeConfig(raw));
    expect(cfg.mcpPort).toBe(7900);
  });
});

describe('a config that still carries the settings of the removed Git sync', () => {
  const withSync = (): Record<string, unknown> => ({
    ...deployedShape(),
    intervals: { syncSec: 120 },
    thresholds: { syncStaleMin: 30, staleGitLockMin: 10 },
    admin: { sshUser: 'fleet', uiEnabled: true, enabled: true, auditRepo: 'workspace', agentOrigin: 'refuse' },
  });

  test('loads, and names the repositories the daemon must say are no longer synced', async () => {
    const cfg = await loadConfig(writeConfig(withSync()));
    expect(retiredSyncRepos(cfg)).toEqual(['workspace', 'memory']);
    expect(retiredSyncRepos(defaultConfig('alpha'))).toEqual([]);
  });

  test('a malformed leftover does not stop the daemon from starting', async () => {
    for (const repos of ['nonsense', null, 7, [null, 'x', { path: '/tmp/a' }]]) {
      const cfg = await loadConfig(writeConfig({ ...withSync(), repos, unionPaths: 5, thresholds: { syncStaleMin: 'soon' } }));
      expect(retiredSyncRepos(cfg)).toEqual(Array.isArray(repos) ? ['(unnamed)', '(unnamed)', '(unnamed)'] : []);
    }
  });

  test('a write by this version leaves every one of them in the file, so 0.2 can be put back', async () => {
    const p = writeConfig(withSync());
    const before = JSON.parse(readFileSync(p, 'utf8')) as Record<string, unknown>;
    await patchConfig((raw) => { raw.nodePort = 7711; }, p);
    expect(JSON.parse(readFileSync(p, 'utf8'))).toEqual({ ...before, nodePort: 7711 });
  });
});

describe('notifications.os (P5): default true, explicit false round-trips', () => {
  test('a config with no notifications key defaults os to true', async () => {
    const cfg = await loadConfig(writeConfig({ machine: 'alpha' }));
    expect(cfg.notifications.os).toBe(true);
  });

  test('an explicit notifications.os:false round-trips through loadConfig', async () => {
    const cfg = await loadConfig(writeConfig({ machine: 'alpha', notifications: { os: false } }));
    expect(cfg.notifications.os).toBe(false);
  });

  test('a real deployed-shape config (no notifications block) still defaults to true', async () => {
    const cfg = await loadConfig(writeConfig(deployedShape()));
    expect(cfg.notifications.os).toBe(true);
  });
});

describe('admin.uiAssets (P6): default true, explicit false round-trips', () => {
  test('a config with no admin.uiAssets key defaults it to true', async () => {
    const cfg = await loadConfig(writeConfig({ machine: 'alpha' }));
    expect(cfg.admin.uiAssets).toBe(true);
  });

  test('an explicit admin.uiAssets:false round-trips through loadConfig', async () => {
    const cfg = await loadConfig(writeConfig({ machine: 'alpha', admin: { uiAssets: false } }));
    expect(cfg.admin.uiAssets).toBe(false);
  });

  test('a real deployed-shape config (no uiAssets key) still defaults to true', async () => {
    const cfg = await loadConfig(writeConfig(deployedShape()));
    expect(cfg.admin.uiAssets).toBe(true);
  });

  test('uiEnabled:false round-trips unchanged, independent of uiAssets', async () => {
    const raw = deployedShape();
    (raw.admin as Record<string, unknown>).uiEnabled = false;
    const cfg = await loadConfig(writeConfig(raw));
    expect(cfg.admin.uiEnabled).toBe(false);
    expect(cfg.admin.uiAssets).toBe(true);
  });

  test('a non-boolean uiAssets fails validation', async () => {
    const raw = deployedShape();
    (raw.admin as Record<string, unknown>).uiAssets = 'nope';
    await expect(loadConfig(writeConfig(raw))).rejects.toThrow(/admin\.uiAssets must be a boolean/);
  });
});

describe('admin.consoleTokenFile: absent means no gate, present is validated', () => {
  test('a config with no admin.consoleTokenFile leaves it undefined', async () => {
    const cfg = await loadConfig(writeConfig({ machine: 'alpha' }));
    expect(cfg.admin.consoleTokenFile).toBeUndefined();
  });

  test('a real deployed-shape config (no consoleTokenFile key) still has no gate', async () => {
    const cfg = await loadConfig(writeConfig(deployedShape()));
    expect(cfg.admin.consoleTokenFile).toBeUndefined();
  });

  test('an explicit path round-trips through loadConfig', async () => {
    const raw = deployedShape();
    (raw.admin as Record<string, unknown>).consoleTokenFile = '/var/lib/sukarfleet/console-token';
    const cfg = await loadConfig(writeConfig(raw));
    expect(cfg.admin.consoleTokenFile).toBe('/var/lib/sukarfleet/console-token');
  });

  test('a non-string consoleTokenFile fails validation', async () => {
    const raw = deployedShape();
    (raw.admin as Record<string, unknown>).consoleTokenFile = true;
    await expect(loadConfig(writeConfig(raw))).rejects.toThrow(/admin\.consoleTokenFile must be a non-empty string/);
  });

  // A gate switched on with no file behind it can never be passed, which would brick the console
  // on the machine that needs it most. It is refused at load, where the operator can still read
  // the reason, rather than at the first request.
  test('an empty consoleTokenFile fails validation', async () => {
    const raw = deployedShape();
    (raw.admin as Record<string, unknown>).consoleTokenFile = '';
    await expect(loadConfig(writeConfig(raw))).rejects.toThrow(/admin\.consoleTokenFile must be a non-empty string/);
  });
});

describe('SUKARFLEET_CONFIG_DIR: the identity directory is relocatable', () => {
  // A machine-wide node runs as a service account with no usable home, so the machine key, its
  // sealed twin and the default secrets dir all have to follow one env var.
  test('configDir honours the env var, and falls back to the home default without it', () => {
    const previous = process.env.SUKARFLEET_CONFIG_DIR;
    try {
      process.env.SUKARFLEET_CONFIG_DIR = '/var/lib/sukarfleet/node';
      expect(configDir()).toBe('/var/lib/sukarfleet/node');
      expect(secretsDir()).toBe(join('/var/lib/sukarfleet/node', 'secrets'));
      expect(defaultConfig('alpha').admin.secretsDir).toBe(join('/var/lib/sukarfleet/node', 'secrets'));

      delete process.env.SUKARFLEET_CONFIG_DIR;
      expect(configDir()).toMatch(/\.config\/sukarfleet$/);
    } finally {
      if (previous === undefined) delete process.env.SUKARFLEET_CONFIG_DIR;
      else process.env.SUKARFLEET_CONFIG_DIR = previous;
    }
  });

  test('an explicit admin.secretsDir still wins over the env var', async () => {
    const previous = process.env.SUKARFLEET_CONFIG_DIR;
    try {
      process.env.SUKARFLEET_CONFIG_DIR = '/var/lib/sukarfleet/node';
      const raw = deployedShape();
      (raw.admin as Record<string, unknown>).secretsDir = '/srv/elsewhere/secrets';
      const cfg = await loadConfig(writeConfig(raw));
      expect(secretsDir(cfg)).toBe('/srv/elsewhere/secrets');
    } finally {
      if (previous === undefined) delete process.env.SUKARFLEET_CONFIG_DIR;
      else process.env.SUKARFLEET_CONFIG_DIR = previous;
    }
  });
});

describe('unknown top-level blocks survive', () => {
  test('a block the running build has never heard of does not fail the load', async () => {
    const raw = deployedShape();
    raw.somethingFromAFutureVersion = { nested: { deeply: true } };
    const cfg = await loadConfig(writeConfig(raw));
    expect(cfg.machine).toBe('alpha');
  });
});

describe('persisting the migration', () => {
  test('writes the new locations and LEAVES the legacy block in place', async () => {
    const p = writeConfig(deployedShape());
    const changed = await persistLegacyMigration(p);
    expect(changed).toBe(true);

    const after = JSON.parse(readFileSync(p, 'utf8')) as Record<string, unknown>;
    expect((after.admin as Record<string, unknown>).agentOrigin).toBe('allow');
    // Deliberately NOT deleted: an inert unknown block costs nothing, and leaving it means a
    // rollback to the pre-extraction daemon finds its config exactly as it left it.
    expect(after.exec).toBeDefined();
    expect((after.exec as Record<string, unknown>).auditRepo).toBe('workspace');
  });

  test('is idempotent -- a second run reports nothing to do', async () => {
    const p = writeConfig(deployedShape());
    expect(await persistLegacyMigration(p)).toBe(true);
    expect(await persistLegacyMigration(p)).toBe(false);
  });

  test('a config with no legacy block is left alone', async () => {
    const raw = deployedShape();
    delete raw.exec;
    const p = writeConfig(raw);
    const before = readFileSync(p, 'utf8');
    expect(await persistLegacyMigration(p)).toBe(false);
    expect(readFileSync(p, 'utf8')).toBe(before);
  });

  test('the migrated file still loads and validates', async () => {
    const p = writeConfig(deployedShape());
    await persistLegacyMigration(p);
    const cfg = await loadConfig(p);
    expect(cfg.admin.agentOrigin).toBe('allow');
    expect(cfg.mcpPort).toBe(7719);
  });
});

describe('thresholds.peerOfflineAlarmMin: inherited by every config already on disk', () => {
  test('a deployed-shape config with a thresholds block it predates still gets the grace period', async () => {
    // The upgrade path that matters: nobody edits a config to stop being nagged. A machine that
    // has been running since before this threshold existed picks it up on the next daemon start.
    const raw = deployedShape();
    raw.thresholds = { syncStaleMin: 30, alarmRepeatMin: 30, peerOfflineFactor: 3, clockSkewMaxMs: 5000, wedgePolls: 3 };
    const cfg = await loadConfig(writeConfig(raw));
    expect(cfg.thresholds.peerOfflineAlarmMin).toBe(720);
    expect(cfg.thresholds.wedgePolls).toBe(3);
  });

  test('zero is a setting, not a validation failure', async () => {
    const raw = deployedShape();
    raw.thresholds = { peerOfflineAlarmMin: 0 };
    const cfg = await loadConfig(writeConfig(raw));
    expect(cfg.thresholds.peerOfflineAlarmMin).toBe(0);
  });

  test('a negative grace period is rejected', async () => {
    const raw = deployedShape();
    raw.thresholds = { peerOfflineAlarmMin: -1 };
    await expect(loadConfig(writeConfig(raw))).rejects.toThrow(/peerOfflineAlarmMin/);
  });
});
