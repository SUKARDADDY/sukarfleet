// SPDX-License-Identifier: AGPL-3.0-or-later
// sukarfleet node daemon entry point. Wires config, keys, gossip, health, the audit
// log, transport/clock and endpoints into one unprivileged Bun process.

import type {
  AuditEntry,
  FleetConfig,
  IdentityPatch,
  MeshSecretState,
  PairBundle,
  PeerConfig,
  GossipEnvelope,
  PresencePayload,
  PeerView,
  UiAdminLaneView,
  UiState,
} from './types';
import { expandHome, loadConfig, patchConfig, persistLegacyMigration, retiredSyncRepos, stateDir } from './config';
import { Enrollments } from './enroll';
import { DEFAULT_REPO_URL, EnrollmentIssuer } from './installer';
import { atomicWrite, clockDriftMs, drainChildren, log, nowMs, run, sdNotify, readJsonFile } from './util';

import { loadOrCreateMachineKey, writeSecretFile } from './keys';
import { Gossip } from './gossip';
import { Health, type HealthSelf } from './health';
import { Transport, ClockSentinel, ReannounceGate, SUSPEND_JUMP_MS } from './transport';
import * as endpoints from './endpoints';
import { join } from 'node:path';
import { networkInterfaces } from 'node:os';

import {
  AuditLog,
  AUDIT_KIND_CREDENTIAL_SET,
  AUDIT_KIND_CREDENTIAL_REMOVED,
  AUDIT_KIND_ADMIN_RUN_COMPLETED,
  AUDIT_KIND_ADMIN_RUN_REFUSED,
  checkLocalLog,
  type CrossCheckFlagKind,
} from './audit';
import { startMcpServer, type McpDeps, type McpServerHandle } from './mcp';
import { AccessOnly } from './access';
import { PairSetup } from './pairsetup';
import { readCappedBody, DEFAULT_MAX_BODY_BYTES, BODY_READ_TIMEOUT_MS } from './http';

// --- SSH admin lane wiring ------------------------------------------------
// Constructed unconditionally: the GUI that switches this lane on has to be reachable on a machine
// where every admin flag is still false. Each module refuses internally -- sshadmin.ts on
// cfg.admin.enabled (origin leg), cfg.admin.acceptIncoming (target leg) and cfg.admin.agentOrigin
// (who may drive it), uiserve.ts on cfg.admin.uiEnabled -- so "constructed" never means
// "permitted".
import { randomBytes } from 'node:crypto';
import { SshAdmin } from './sshadmin';
import { Pairing } from './pairing';
import { currentPlatform } from './platform';
import {
  UiRoutes,
  consoleTokenRefusal,
  elevatedInstallCommand,
  makeConsoleTokenCheck,
  type ConsoleTokenCheck,
  type UiRoutesDeps,
} from './uiserve';
import * as secrets from './secrets';

const LOOPBACK_ADDRS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

// Durable record of the peers whose last dial hit a pinned-host-key mismatch, `{ machine: atMs }`
// under stateDir(). It exists because the fault it feeds is one docs/RUNBOOK-P3.md says never
// auto-heals: sshadmin.ts's run registry is a 20-entry in-memory map that stop() clears and newer
// runs evict, so deriving the fault from it let a restart -- or twenty unrelated runs -- silence a
// critical alarm while the lane kept refusing every call.
const HOSTKEY_ALERTS_FILE = 'admin-hostkey-alerts.json';

// Operator-facing loopback routes, matched EXACTLY. A prefix test here shadowed the mesh route
// /exec/membership-witness (see the dispatch site for the full account).
const OPERATOR_LOOPBACK_ROUTES = new Set(['/exec/audit/tail']);

// The operator loopback route family, lifted out of the fetch handler so it can be driven by a
// test without standing a daemon up. Three gates, in this order:
//
//   locality  loopback is a network boundary, and off-box is answered before anything else,
//   CSRF      a page in a browser on this machine is a local caller too (see rejectCrossSite),
//   identity  and on a machine-wide node loopback stops saying WHICH local account is calling.
//
// That last one is why `tokenCheck` is here. `audit tail` returns this machine's whole signed
// audit log -- every admin call, every peer it has talked to -- and on a machine-wide install
// every account on the PC can reach 127.0.0.1. It carries the same gate as /api/ui/* and POST
// /mcp, from the same check object, and answers the same refusal bytes. Absent, which is every
// per-user install, it passes: loopback stays the whole boundary, exactly as before.
export async function handleOperatorLoopbackRoute(
  req: Request,
  url: URL,
  deps: {
    isLoopback: () => boolean;
    readAudit: () => Promise<AuditEntry[]>;
    tokenCheck?: ConsoleTokenCheck;
  },
): Promise<Response> {
  if (!deps.isLoopback()) return new Response('forbidden', { status: 403 });
  const csrf = rejectCrossSite(req);
  if (csrf) return csrf;
  if (deps.tokenCheck && !(await deps.tokenCheck(req))) return consoleTokenRefusal();

  if (req.method === 'GET' && url.pathname === '/exec/audit/tail') {
    const limitParam = Number(url.searchParams.get('limit'));
    const limit = Number.isFinite(limitParam) && limitParam > 0 ? Math.floor(limitParam) : 20;
    const all = await deps.readAudit();
    return jsonResponse({ entries: all.slice(-limit).reverse() }); // most-recent-first
  }

  return new Response('not found', { status: 404 });
}

// Rejects any request that a browser could have issued cross-origin. Loopback-only is a network
// boundary, not an authentication boundary: a web page the operator visits can POST to
// 127.0.0.1, and a text/plain body makes that a CORS-"simple" request needing no preflight. The
// Origin/Sec-Fetch-Site checks catch browser-issued requests; requiring application/json forces a
// preflight this handler never answers. A non-browser local client (curl, the CLI) sends neither
// header and sets the correct content type, so it is unaffected.
function rejectCrossSite(req: Request): Response | null {
  if (req.method !== 'POST' && req.method !== 'PUT' && req.method !== 'DELETE') return null;
  if (req.headers.get('origin') !== null) {
    return jsonResponse({ error: 'cross-origin requests are not accepted on operator routes' }, 403);
  }
  const site = req.headers.get('sec-fetch-site');
  if (site !== null && site !== 'same-origin' && site !== 'none') {
    return jsonResponse({ error: 'cross-site requests are not accepted on operator routes' }, 403);
  }
  const ctype = (req.headers.get('content-type') ?? '').split(';')[0]!.trim().toLowerCase();
  if (ctype !== 'application/json') {
    return jsonResponse({ error: 'content-type must be application/json' }, 415);
  }
  return null;
}

// Bounded JSON read for the operator loopback routes, mirroring execroutes.ts's mesh-side cap.
async function readCappedJson(req: Request): Promise<unknown> {
  const res = await readCappedBody(req, DEFAULT_MAX_BODY_BYTES, BODY_READ_TIMEOUT_MS);
  if (!res.ok) throw new Error(`body read failed: ${res.reason}`);
  return JSON.parse(new TextDecoder().decode(res.bytes));
}

// How often this machine re-reads and re-verifies its own audit log (see the audit loop in main). The
// whole file is parsed each time, which takes about half a second at 20,000 entries.
const AUDIT_CHECK_INTERVAL_MS = 600_000;

interface LoopHandle {
  stop(): void;
  // Resolves once no iteration is running: immediately when idle, else when the current one ends.
  // A stopped loop starts no new iteration, so after stop() this settles for good. Shutdown waits
  // on it with a bound (drainChildren), never bare: an iteration wedged on an await with no
  // deadline would otherwise hang the exit forever.
  idle(): Promise<void>;
}

interface MinimalServer {
  requestIP(req: Request): { address: string } | null;
  stop(force?: boolean): void;
}

// Exported for tests/node-exec.test.ts -- the exec loop below reuses this exact mechanism, so
// tests exercise the real scheduling primitive rather than a stand-in.
export function scheduleLoop(name: string, intervalMs: number, fn: () => Promise<void>): LoopHandle {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let stopped = false;
  let inFlight: Promise<void> | null = null;

  const tick = async (): Promise<void> => {
    if (stopped) return;
    let finished: () => void = () => {};
    inFlight = new Promise<void>((resolve) => {
      finished = resolve;
    });
    try {
      await fn();
    } catch (err) {
      log('error', `${name} loop iteration failed`, { error: String(err) });
    } finally {
      inFlight = null;
      finished();
      if (!stopped) {
        timer = setTimeout(tick, intervalMs);
        (timer as unknown as { unref?: () => void }).unref?.();
      }
    }
  };

  // First tick runs immediately: a loop whose first run waits a full interval
  // races the systemd watchdog when intervalMs >= WatchdogSec, and an immediate
  // first gossip is what the operator expects at startup anyway.
  timer = setTimeout(tick, 0);
  (timer as unknown as { unref?: () => void }).unref?.();

  return {
    stop(): void {
      stopped = true;
      if (timer) clearTimeout(timer);
    },
    idle(): Promise<void> {
      return inFlight ?? Promise.resolve();
    },
  };
}

// Pure watchdog-freshness predicate, exported so tests/node-exec.test.ts can pin exact boundary
// behavior without spinning up the daemon (age strictly less than the window).
export function isLoopFresh(nowMsVal: number, lastOkMs: number, windowMs: number): boolean {
  return nowMsVal - lastOkMs < windowMs;
}

// Graceful-shutdown budget (see shutdown() in main). Exported so a test can pin the sum against
// systemd's default TimeoutStopSec rather than trust this comment.
export const SHUTDOWN_SETTLE_MS = 30_000;
export const SHUTDOWN_TERM_GRACE_MS = 5_000;
export const SHUTDOWN_KILL_WAIT_MS = 5_000;
export const SYSTEMD_DEFAULT_TIMEOUT_STOP_MS = 90_000;

// P4 watchdog grace-window arithmetic (Class B fix). Pulled out of watchdogLoop's body so the
// safety-critical part -- deciding whether THIS tick earns a fresh post-resume grace window -- is
// pure and directly testable, rather than only reachable by driving the live scheduled loop.
//
// Grants a fresh window (nowMs + windowMs) ONLY when driftMs is a genuine jump (> SUSPEND_JUMP_MS)
// AND the previous window has already expired (nowMs >= prevGraceUntilMs). That second condition
// is the hardening the panel asked for: without it, a suspend/resume cycle that lands WHILE an
// earlier grace window is still open would extend that window indefinitely -- back-to-back suspend
// cycles must not add up to continuous grace, since grace exists to cover one resume's catch-up
// time, not to become a standing exemption from the watchdog. A merely-stale tick (driftMs at or
// below the threshold) never renews anything, jump or not: the return value is prevGraceUntilMs,
// byte-identical, so callers can detect "did a grant just happen" with `!==`.
export function nextWatchdogGrace(prevGraceUntilMs: number, driftMs: number, nowMs: number, windowMs: number): number {
  if (nowMs < prevGraceUntilMs) return prevGraceUntilMs; // previous window still open: refuse a new grant
  if (driftMs > SUSPEND_JUMP_MS) return nowMs + windowMs; // fresh jump, no open window: grant
  return prevGraceUntilMs; // merely stale (including driftMs === SUSPEND_JUMP_MS exactly): unchanged
}

// P4 watchdog suspend-awareness. A fresh gossip mark always pings. A stale one still pings while
// nowMs is inside the one-shot post-resume grace window (graceUntilMs) -- granted once by
// watchdogLoop when its own tick-to-tick clockDriftMs exceeds SUSPEND_JUMP_MS, and never renewed by
// a later stale tick, so a real wedge that happens to span a suspend still withholds once the grace
// expires. graceUntilMs of 0 (the pre-jump default) never satisfies nowMs < graceUntilMs, so a
// daemon that never suspends behaves exactly as before P4. Exported so tests/node-exec.test.ts can
// pin every boundary without a live loop.
export function watchdogShouldPing(gossipFresh: boolean, nowMsVal: number, graceUntilMs: number): boolean {
  return gossipFresh || nowMsVal < graceUntilMs;
}

function isLoopback(server: MinimalServer, req: Request): boolean {
  const ip = server.requestIP(req);
  if (!ip) return false; // unix socket / unknown: fail closed
  return LOOPBACK_ADDRS.has(ip.address);
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

// Class G: pulled out of buildUiState's admin object literal so the additive uiAssets field (and
// the rest of the admin lane view) is directly testable without spinning up the daemon --
// buildUiState itself is a closure inside main() and cannot be exercised any other way. Pure
// projection: every input is already resolved by the caller (adminLaneConfigured(), secrets.status,
// sshAdmin.trust()), so this does no I/O of its own.
export interface BuildAdminLaneViewArgs {
  cfg: FleetConfig;
  configured: boolean;
  credential: {
    present: boolean;
    stale: boolean;
    sealed: 'tpm2' | 'user' | 'plaintext' | null;
    setAtMs: number | null;
  };
  sshKeyFingerprint: string | null;
}

export function buildAdminLaneView(args: BuildAdminLaneViewArgs): UiAdminLaneView {
  const { cfg, configured, credential, sshKeyFingerprint } = args;
  return {
    enabled: cfg.admin.enabled,
    acceptIncoming: cfg.admin.acceptIncoming,
    uiEnabled: cfg.admin.uiEnabled,
    configured,
    credentialPresent: credential.present,
    credentialStale: credential.stale,
    credentialSealed: credential.sealed,
    credentialSetAtMs: credential.setAtMs,
    sshUser: cfg.admin.sshUser,
    sshKeyFingerprint,
    runTimeoutSec: cfg.admin.runTimeoutSec,
    maxRunTimeoutSec: cfg.admin.maxRunTimeoutSec,
    ratePerMin: cfg.admin.ratePerMin,
    // config.ts's mergeDefaults always fills this (default true), so the ?? is defensive only --
    // a raw FleetConfig built by hand (e.g. in a test) without it still gets the pre-P6 meaning.
    uiAssets: cfg.admin.uiAssets ?? true,
  };
}

// --- Where the peer-facing server binds (Class H: the fresh-machine deadlock) ------------------
//
// cfg.meshIp is set by the console's Identity card, but the address itself only exists once
// EasyTier is installed and up, which is the sudo step AFTER that card. A daemon that insists on
// binding it in between dies at boot, systemd restarts it every 3s, and the console the user needs
// in order to reach the sudo step is gone. So a mesh address that is not on this machine yet is a
// reason to listen on 0.0.0.0 and say so, not a reason to fail.
//
// The bind error cannot be trusted to tell the two cases apart. Bun 1.3.14 reports
// `code: 'EADDRINUSE'`, `errno: 0` and "Failed to start server. Is port N in use?" for a genuine
// in-use port AND for EADDRNOTAVAIL -- verified by binding 192.0.2.1 (TEST-NET-1, on no
// interface) on a free port. What does distinguish them is the machine's own address list, so
// that is what these two decide on; the error code is only consulted to keep a real in-use port
// from being read as an absent address.

/** Bind hosts that are not an address of this machine's: they mean "every interface". */
const WILDCARD_BIND_HOSTS = new Set(['0.0.0.0', '::', '']);

/** Case, surrounding space, and the `%zone` suffix networkInterfaces() puts on link-local IPv6. */
function normalizeAddress(addr: string): string {
  const zone = addr.indexOf('%');
  return (zone === -1 ? addr : addr.slice(0, zone)).trim().toLowerCase();
}

function isLocalAddress(host: string, localAddresses: readonly string[]): boolean {
  const want = normalizeAddress(host);
  return localAddresses.some((a) => normalizeAddress(a) === want);
}

export interface BindChoice {
  /** The hostname to hand Bun.serve. */
  host: string;
  /** True iff a mesh address was configured and this is 0.0.0.0 instead of it. */
  fallback: boolean;
}

/**
 * Picks the peer-facing bind host before anything is bound. Pure: `localAddresses` is every
 * address of every interface on this machine (node.ts passes networkInterfaces()).
 */
export function chooseBindHost(meshIp: string, localAddresses: readonly string[]): BindChoice {
  if (meshIp.length === 0) return { host: '0.0.0.0', fallback: false };
  if (isLocalAddress(meshIp, localAddresses)) return { host: meshIp, fallback: false };
  return { host: '0.0.0.0', fallback: true };
}

export type BindFailure = 'in-use' | 'address-unavailable';

/**
 * Reads a Bun.serve bind failure. 'in-use' means the port is genuinely taken and the caller must
 * let the error through with Bun's own message; 'address-unavailable' means the host is not an
 * address this machine has, and listening on 0.0.0.0 instead is the right answer.
 */
export function classifyBindError(host: string, err: unknown, localAddresses: readonly string[]): BindFailure {
  // A wildcard bind cannot fail for want of an address, so only the port can be the problem.
  if (WILDCARD_BIND_HOSTS.has(normalizeAddress(host))) return 'in-use';
  // Bun mislabels EADDRNOTAVAIL as EADDRINUSE, so the address list outranks the code.
  if (!isLocalAddress(host, localAddresses)) return 'address-unavailable';
  const code = typeof err === 'object' && err !== null && 'code' in err ? String((err as { code?: unknown }).code) : '';
  return code === 'EADDRINUSE' ? 'in-use' : 'address-unavailable';
}

/** The one sentence the daemon logs and the console repeats when the mesh address is not up. */
export function meshBindFallbackWarning(meshIp: string): string {
  return `node: mesh address ${meshIp} is not on any interface yet -- listening on all interfaces until the mesh is up and the daemon restarts`;
}

/** Every address of every interface on this machine, in networkInterfaces() order. */
function localBindAddresses(): string[] {
  const out: string[] = [];
  for (const addrs of Object.values(networkInterfaces())) {
    for (const a of addrs ?? []) out.push(a.address);
  }
  return out;
}

async function main(): Promise<void> {
  const cfg: FleetConfig = await loadConfig();
  // Write the legacy-exec migration into config.json so the migrated values are VISIBLE in the
  // file rather than re-derived on every boot. Best effort by construction: mergeDefaults already
  // applied the same answer in memory, which is what this process runs on, so a failed write costs
  // a repeated log line and nothing else.
  await persistLegacyMigration();
  const key = await loadOrCreateMachineKey(cfg.machine);
  const enrolledPeers = new Set(cfg.peers.filter((p) => p.publicKeyJwk !== null).map((p) => p.name));
  for (const p of cfg.peers) {
    if (!enrolledPeers.has(p.name)) {
      log('warn', 'peer configured without a public key -- pending enrollment, excluded from health alarms', {
        peer: p.name,
      });
    }
  }

  log('info', 'sukarfleet node starting', {
    machine: cfg.machine,
    role: cfg.role,
    port: cfg.nodePort,
  });

  const retired = retiredSyncRepos(cfg);
  if (retired.length > 0) {
    log('warn', 'config lists repositories, but Git sync was removed -- they stay on this machine and are not synced', {
      repos: retired,
      hint: 'remove "repos" from config.json to silence this. The files and their git history are untouched.',
    });
  }

  const transport = new Transport(cfg);

  // Mutable runtime state consulted by /status and the loops below.
  // Initialized to boot time, not 0: "hasn't been due yet" must read as fresh,
  // or the watchdog starves before a slow first cycle can complete.
  let gossipLoopOkMs = nowMs();
  // Set by shutdown() below, so a second signal does not start a second shutdown.
  let shuttingDown = false;
  let lastTransportSummary: unknown = null;
  let lastTransportRestartOk: boolean | null = null;
  const reannounceGate = new ReannounceGate();
  let lastReannounce: { atMs: number; silentPeers: string[]; ok: boolean } | null = null;
  // P4 watchdog suspend-awareness. watchdogLoop keeps its OWN mono/wall baseline -- deliberately
  // separate from clockSentinel's, which only resets on a detected jump -- so it always measures
  // drift since the immediately preceding tick, not since the last resume. graceUntilMs is 0 until
  // a jump is first detected, so a daemon that never suspends never enters the grace branch below.
  let watchdogPrevMonoNs = Bun.nanoseconds();
  let watchdogPrevWallMs = nowMs();
  let watchdogGraceUntilMs = 0;

  // Builds (and, if changed, publishes) this machine's signed endpoint file. Used both
  // at startup and as ClockSentinel's post-resume republish step.
  async function republishEndpoint(): Promise<void> {
    try {
      const [wanIp, lanIpAddr] = await Promise.all([endpoints.probeWanIp(), endpoints.lanIp(undefined, { meshIp: cfg.meshIp })]);
      if (lanIpAddr === null) {
        log('warn', 'endpoint publish skipped: no LAN IPv4 address detected');
        return;
      }
      await endpoints.publishEndpointFile(cfg, key, { wanIp, lanIp: lanIpAddr });
    } catch (err) {
      log('error', 'endpoint publish failed', { error: String(err) });
    }
  }

  const clockSentinel = new ClockSentinel(cfg, {
    pollTransport: async (nowMsVal: number) => {
      const poll = await transport.pollOnce(nowMsVal);
      lastTransportSummary = poll;
      return poll;
    },
    isWedged: (nowMsVal: number) => transport.wedged(nowMsVal),
    restartTransport: async () => {
      const ok = await transport.restartTransport();
      lastTransportRestartOk = ok;
      log(ok ? 'warn' : 'error', 'transport wedged -- restart attempted', { restarted: ok });
      return ok;
    },
    onEndpointRepublish: republishEndpoint,
  });

  function buildPresencePayload(): PresencePayload {
    const flags: string[] = [];
    if (!clockSentinel.isClockVetted()) flags.push('clock-unvetted');
    if (lastTransportRestartOk === false) flags.push('transport-restart-failed');
    return { repos: {}, githubPushOkMs: {}, clockMs: nowMs(), flags };
  }

  const gossip = new Gossip(cfg, key, buildPresencePayload);
  await gossip.restore();

  // The audit log. The admin lane records every call, refusal and pairing into it.
  // Every entry this machine appends carries `prev`, so its run is hash-chained from its genesis
  // forward: an entry edited or replaced after that genesis is detectable, trailing truncation of
  // the newest entries is not (see audit.ts's crossCheckAuditLog). Construction touches no disk and opens no
  // port -- AuditLog reads its sequence lazily on the first append -- so a node that appends
  // nothing is byte-identical to one that never built it.
  const auditLog = new AuditLog(cfg.machine, key);
  const auditAppend = (kind: string, detail: Record<string, unknown>): Promise<AuditEntry> =>
    auditLog.append(kind, detail);
  // Most-recent-first, per McpDeps.tailAudit's and UiRoutesDeps.tailAudit's shared contract.
  const tailAudit = async (limit: number): Promise<AuditEntry[]> => {
    const all = await auditLog.readAll();
    return all.slice(-limit).reverse();
  };

  const health = new Health(cfg);

  // Publish our endpoint file and attempt an initial clock vet before serving traffic.
  // Steady-state re-vetting (the transport loop, below) is the only other place this is
  // ever retried -- without this call the clock could otherwise stay unvetted forever.
  await republishEndpoint();
  await clockSentinel.vet();

  // The MCP server handle. Declared here so shutdown() and fetchHandler below can reference it
  // unconditionally; it is started further down regardless of any other lane.
  let mcpHandle: McpServerHandle | null = null;

  // --- SSH admin lane -----------------------------------------------------
  // Everything below is constructed unconditionally; see the import block's note. The only
  // structural coupling to the rest of main() is that applyPeer mutates cfg.peers in place -- every
  // consumer reads cfg.peers at call time, so a pair takes effect without a restart.
  const bootMs = nowMs();

  // The file is the authority (see HOSTKEY_ALERTS_FILE); this Map is a mirror, loaded once here, so
  // the 30s health tick stays synchronous and never reads disk on the alarm path.
  const hostkeyAlertsPath = join(stateDir(), HOSTKEY_ALERTS_FILE);
  const hostkeyAlerts = new Map<string, number>();
  for (const [machine, atMs] of Object.entries((await readJsonFile<Record<string, unknown>>(hostkeyAlertsPath)) ?? {})) {
    if (typeof atMs === 'number' && Number.isFinite(atMs)) hostkeyAlerts.set(machine, atMs);
  }

  async function persistHostkeyAlerts(): Promise<void> {
    await atomicWrite(hostkeyAlertsPath, `${JSON.stringify(Object.fromEntries(hostkeyAlerts))}\n`);
  }

  // Cleared on exactly the two events docs/RUNBOOK-P3.md names as recovery: a later run to that
  // machine that completed (the pin matched again), or a successful re-pin through pairing.
  async function clearHostkeyAlert(machine: string): Promise<void> {
    if (!hostkeyAlerts.delete(machine)) return;
    await persistHostkeyAlerts();
    log('info', 'admin: host-key mismatch alert cleared', { machine });
  }

  // Every admin-run outcome already passes through an audit append, so the origin leg's
  // hostkey-mismatch refusal is observable here with no second channel into sshadmin.ts. Only
  // origin-leg entries carry targetMachine -- the target leg records originMachine instead, and is
  // deliberately ignored, since only the dialling side can observe a pin mismatch at all. The
  // append is what must not be lost: a failure to persist the alert degrades to a log, mirroring
  // sshadmin.ts's own audit() contract that a bookkeeping failure never costs the run its result.
  const adminAuditAppend = async (kind: string, detail: Record<string, unknown>): Promise<AuditEntry> => {
    const entry = await auditAppend(kind, detail);
    const machine = typeof detail.targetMachine === 'string' ? detail.targetMachine : '';
    if (machine) {
      try {
        if (kind === AUDIT_KIND_ADMIN_RUN_REFUSED && detail.refusal === 'hostkey-mismatch') {
          if (!hostkeyAlerts.has(machine)) {
            hostkeyAlerts.set(machine, nowMs());
            await persistHostkeyAlerts();
          }
        } else if (kind === AUDIT_KIND_ADMIN_RUN_COMPLETED) {
          await clearHostkeyAlert(machine);
        }
      } catch (err) {
        log('error', 'admin: host-key alert state write failed', { machine, error: String(err) });
      }
    }
    return entry;
  };

  const sshAdmin = new SshAdmin({
    cfg,
    auditAppend: adminAuditAppend,
    peerView: (name) => gossip.getPeerViews(nowMs()).find((p) => p.name === name) ?? null,
    now: nowMs,
  });

  // Best-effort: quickstart.sh normally created this key already. A machine without one still
  // serves its GUI and its status -- it simply cannot pair or originate a call, which is exactly
  // what the preflight below and the admin-lane-unconfigured fault report.
  try {
    const identity = await sshAdmin.ensureSshIdentity();
    if (identity.created) log('info', 'admin: generated the fleet ssh identity', { keyPath: cfg.admin.keyPath });
  } catch (err) {
    log('warn', 'admin: no usable fleet ssh identity -- pairing and admin runs stay refused', {
      keyPath: cfg.admin.keyPath,
      error: String(err),
    });
  }

  // "Configured" is the pair of files an admin call cannot proceed without: this machine's fleet
  // ssh key, and a known_hosts carrying at least one pinned peer.
  async function adminLaneConfigured(): Promise<boolean> {
    const [hasKey, hasKnownHosts] = await Promise.all([
      Bun.file(expandHome(cfg.admin.keyPath)).exists().catch(() => false),
      Bun.file(expandHome(cfg.admin.knownHostsPath)).exists().catch(() => false),
    ]);
    return hasKey && hasKnownHosts;
  }

  // The ONLY place peer configuration is mutated at runtime, and it is all-or-nothing. Order is
  // load-bearing, and the ordering invariant is a trust one, not a convenience one:
  //   1. config.json, through patchConfig -- it validates BEFORE it writes, so a bundle that would
  //      produce an unloadable config leaves the file byte-identical and this throws instead;
  //   2. the in-memory cfg.peers array, which every consumer reads at call time, so the pair is
  //      live with no restart;
  //   3. known_hosts (pinHostKeys) -- it reads cfg.peers for the peer's port and sshHost override,
  //      so it must run after step 2;
  //   4. authorized_keys (writeAuthorizedKey) LAST. It is the grant that lets the peer open a
  //      root-capable channel into this machine, and every check that grant relies on -- including
  //      the pin from step 3 -- must already be on disk when it lands. The most-trusting,
  //      least-reversible step goes last, never before what it depends on.
  // All four are wrapped: any throw restores the pre-call state and rethrows, so pairing.ts's 500
  // ("nothing was paired") is true rather than a description of a half-trusted machine.
  async function applyPeer(bundle: PairBundle): Promise<void> {
    const priorPeer = cfg.peers.find((p) => p.name === bundle.machine) ?? null;
    const priorEnrolled = enrolledPeers.has(bundle.machine);

    const merged = await patchConfig((raw) => {
      const peers = Array.isArray(raw.peers) ? [...(raw.peers as unknown[])] : [];
      const fields: Record<string, unknown> = {
        name: bundle.machine,
        meshIp: bundle.meshIp,
        nodePort: bundle.nodePort,
        publicKeyJwk: bundle.publicKeyJwk,
      };
      // The peer's own account name, validated against SSH_USER_RE by pairing.ts before it reaches
      // here. Stored per peer because the origin leg dials `-l <peer.sshUser ?? admin.sshUser>`:
      // without it a peer whose account name differs from ours pairs successfully and then fails
      // every single run with Permission denied (publickey), with no config field to correct it.
      // Absent means "the same account name this machine uses".
      if (typeof bundle.sshUser === 'string' && bundle.sshUser.length > 0) fields.sshUser = bundle.sshUser;
      // Persisted so the acceptIncoming switch can remove and rebuild this peer's grant without
      // destroying the pairing -- before this, the authorized_keys line was the only copy. Public
      // key material only, already validated as a single bare key line by pairing.ts.
      if (typeof bundle.sshPublicKey === 'string' && bundle.sshPublicKey.length > 0) {
        fields.sshPublicKey = bundle.sshPublicKey;
      }
      const at = peers.findIndex(
        (p) => typeof p === 'object' && p !== null && (p as Record<string, unknown>).name === bundle.machine,
      );
      if (at >= 0) {
        // Re-pairing carries the mesh identity, not the operator's local overrides: sshHost,
        // sshPort, sshFallbackHost and a hand-set sshUser on an existing entry survive untouched.
        const existing = peers[at] as Record<string, unknown>;
        const entry = { ...existing, ...fields };
        if (typeof existing.sshUser === 'string' && existing.sshUser.length > 0) entry.sshUser = existing.sshUser;
        peers[at] = entry;
      } else {
        peers.push(fields);
      }
      raw.peers = peers;
    });

    cfg.peers.length = 0;
    cfg.peers.push(...merged.peers);
    // Without this the freshly paired peer stays out of the health loop's alarm set until the next
    // restart, so a machine that went offline an hour after pairing would never raise peer-offline.
    for (const p of merged.peers) {
      if (p.publicKeyJwk !== null) enrolledPeers.add(p.name);
    }

    try {
      await sshAdmin.pinHostKeys(bundle);
      await sshAdmin.writeAuthorizedKey(bundle);
    } catch (err) {
      await rollbackPeer(bundle.machine, priorPeer, priorEnrolled);
      throw err;
    }

    // A fresh pin IS the runbook's recovery path for a mismatch, so pairing closes the alarm the
    // same way a subsequent clean run does.
    await clearHostkeyAlert(bundle.machine).catch((err: unknown) => {
      log('error', 'admin: could not clear the host-key alert after pairing', {
        machine: bundle.machine,
        error: String(err),
      });
    });
  }

  // Undo for a failed applyPeer. The SSH files are cleared with revokePeer rather than restored to
  // their previous lines: for a half-applied pairing the only safe direction is less trust, and a
  // peer whose apply threw has to be paired again regardless. config.json and the in-memory arrays
  // ARE restored exactly, so an operator's sshHost/sshPort/sshFallbackHost overrides on a peer that
  // was already there survive a failed re-pair. Both halves are independently guarded: a rollback
  // that itself fails must still report the original failure, which is what pairing.ts surfaces.
  async function rollbackPeer(machine: string, prior: PeerConfig | null, priorEnrolled: boolean): Promise<void> {
    try {
      await sshAdmin.revokePeer(machine);
    } catch (err) {
      log('error', 'admin: rolling back a failed pairing could not clear the ssh trust files', {
        machine,
        error: String(err),
      });
    }
    try {
      const merged = await patchConfig((raw) => {
        const peers = Array.isArray(raw.peers) ? [...(raw.peers as unknown[])] : [];
        const at = peers.findIndex(
          (p) => typeof p === 'object' && p !== null && (p as Record<string, unknown>).name === machine,
        );
        if (at >= 0) {
          if (prior) peers[at] = { ...prior };
          else peers.splice(at, 1);
        } else if (prior) {
          peers.push({ ...prior });
        }
        raw.peers = peers;
      });
      cfg.peers.length = 0;
      cfg.peers.push(...merged.peers);
    } catch (err) {
      log('error', 'admin: rolling back a failed pairing could not restore config.json', {
        machine,
        error: String(err),
      });
    }
    if (!priorEnrolled) enrolledPeers.delete(machine);
  }

  // --- enrollment: the credential behind a console-generated one-click installer ---------------
  //
  // Three environment overrides, and all three exist for the same reason get.sh has its own: a
  // maintainer testing a branch, or a fleet installing from a mirror, must be able to point the
  // generated installer somewhere other than this project's GitHub release without editing a
  // generated file by hand.
  //
  //   SUKARFLEET_RELEASE_REF   the tag the installer downloads. Bumped at release.
  //   SUKARFLEET_REPO_URL      the repository the archive URL is built from.
  //   SUKARFLEET_MESH_PORT     the mesh listener port a fresh machine dials. 11010 is what both
  //                            installers open and what cli.ts falls back to; it lives in
  //                            fleet.toml, which is root-owned, so the daemon cannot read it.
  const enrollments = new Enrollments({ auditAppend, now: nowMs });
  const enrollIssuer = new EnrollmentIssuer({
    cfg,
    enrollments,
    revealMeshSecret: () => networkSecretPort.reveal(),
    outputDir: join(stateDir(), 'installers'),
    repoUrl: Bun.env.SUKARFLEET_REPO_URL ?? DEFAULT_REPO_URL,
    ref: Bun.env.SUKARFLEET_RELEASE_REF ?? 'v0.1.0',
    listenPort: Number(Bun.env.SUKARFLEET_MESH_PORT ?? '11010') || 11010,
    now: nowMs,
  });

  const pairing = new Pairing({
    cfg,
    auditAppend,
    localBundle: () => sshAdmin.localBundle(),
    applyPeer,
    now: nowMs,
    enrollments,
  });

  // secrets.ts owns the credential; this adapter owns its audit trail. The detail is `{ user }`
  // and nothing else -- audit.ts's content contract forbids the password, its hash and its length.
  // `pw` is forwarded to secrets.setSudoPassword and is not read, logged, or interpolated anywhere
  // in this scope; the outcome's `message` is dropped by uiserve.ts before any response is built.
  const secretsPort: UiRoutesDeps['secrets'] = {
    status: () => secrets.status(cfg),
    set: async (pw) => {
      const outcome = await secrets.setSudoPassword(cfg, pw);
      if (outcome.ok) {
        const { user } = await secrets.status(cfg);
        // The credential is already on disk; a failed audit append must not turn a successful
        // store into a 500 the operator would retype their password over. Logged and degraded.
        await auditAppend(AUDIT_KIND_CREDENTIAL_SET, { user }).catch((err: unknown) => {
          log('error', 'admin: credential-set audit append failed', { error: String(err) });
        });
      }
      return outcome;
    },
    remove: async () => {
      const { user } = await secrets.status(cfg);
      await secrets.removeSudoPassword(cfg);
      await auditAppend(AUDIT_KIND_CREDENTIAL_REMOVED, { user }).catch((err: unknown) => {
        log('error', 'admin: credential-removed audit append failed', { error: String(err) });
      });
    },
    sealAvailable: () => secrets.sealAvailable(),
  };

  // The mesh secret staged by the GUI's setup card for install-elevated.sh --adopt-pending-secret,
  // which reads this file and shreds it. Written 0600 and never passed as an argument to anything,
  // so the secret reaches no command line, no shell history and no ps output.
  const pendingSecretPath = join(stateDir(), 'pending-easytier-secret');

  // The GUI polls /api/ui/state every 3s and this is the only field behind a subprocess, so the
  // service probe is memoized. Short enough that the setup card still reflects the one root step
  // within a poll or two of it finishing.
  const MESH_STATE_TTL_MS = 10_000;
  let meshServiceActive: { atMs: number; active: boolean } | null = null;

  // 'installed' is read from the mesh service, not from /etc/easytier/fleet.toml: that directory
  // is 0700 root-owned, so an unprivileged stat there always answers "absent". A staged file
  // outranks a running service -- it means a secret is queued that the installer has not adopted.
  async function meshSecretState(): Promise<MeshSecretState> {
    if (await Bun.file(pendingSecretPath).exists().catch(() => false)) return 'pending';
    const now = nowMs();
    if (!meshServiceActive || now - meshServiceActive.atMs >= MESH_STATE_TTL_MS) {
      // Asked of the platform's service manager, and never allowed to throw: this runs on every
      // console poll, and a missing systemctl (Windows) used to take the whole state builder down.
      const platform = currentPlatform();
      const argv =
        platform === 'windows'
          ? ['sc', 'query', 'easytier-fleet']
          : ['systemctl', 'is-active', 'easytier-fleet.service'];
      let active = false;
      try {
        const res = await run(argv, { timeoutMs: 5000 });
        active = res.code === 0 && (platform !== 'windows' || /\bRUNNING\b/.test(res.stdout));
      } catch {
        active = false;
      }
      meshServiceActive = { atMs: now, active };
    }
    return meshServiceActive.active ? 'installed' : 'none';
  }

  // The staged file has two shapes and the elevated stage reads both: a bare secret and a newline,
  // or the JSON object below. Building that object is the whole of what "name a machine already in
  // the fleet" costs -- `peers` is the only thing the bare form has no room for, and without it a
  // second machine has no way onto the mesh at all, because pairing itself travels over the mesh.
  //
  // The identity fields come off DISK, not off this process's cfg. patchIdentity deliberately does
  // not mutate the live cfg (a machine that signs gossip as one name and reports another is worse
  // than a stale one), so between an Identity save and the restart that applies it, cfg.meshIp is
  // the old address while config.json already holds the new one. The bare form has always taken
  // those fields from config.json; a JSON form that copied the stale ones would OUTRANK it in
  // install-elevated.sh (`${STAGED_MESHIP:-$CFG_MESH_IP}`) and quietly install the wrong address.
  async function stagedMeshDetails(secret: string, peer: string): Promise<Record<string, unknown>> {
    const disk = await loadConfig().catch(() => cfg);
    const out: Record<string, unknown> = {};
    if (disk.networkName) out.networkName = disk.networkName;
    out.networkSecret = secret;
    if (disk.meshIp) out.meshIp = disk.meshIp;
    // The reader's key for the machine name is `hostname`, not `machine`: it is the name EasyTier
    // is given, and an unknown key is dropped on the floor there without a word.
    if (disk.machine) out.hostname = disk.machine;
    out.peers = [peer];
    return out;
  }

  const networkSecretPort: UiRoutesDeps['networkSecret'] = {
    reveal: async () => {
      const file = Bun.file(pendingSecretPath);
      if (!(await file.exists().catch(() => false))) return null;
      const text = (await file.text()).trim();
      if (text.length === 0) return null;
      // Same discrimination as the elevated reader: a leading `{` is the JSON shape, anything else
      // is the bare secret. The card's "copy it to the other machines" field shows the SECRET
      // either way -- it is the secret that gets copied, never the file.
      if (!text.startsWith('{')) return text;
      try {
        const obj = JSON.parse(text) as Record<string, unknown>;
        const secret = typeof obj.networkSecret === 'string' ? obj.networkSecret.trim() : '';
        return secret.length > 0 ? secret : null;
      } catch {
        return null;
      }
    },
    stage: async (s, peer) => {
      const secret = s.trim();
      const body = peer ? `${JSON.stringify(await stagedMeshDetails(secret, peer))}\n` : `${secret}\n`;
      await writeSecretFile(pendingSecretPath, body);
      log('info', 'admin: mesh secret staged for the installer', {
        path: pendingSecretPath,
        ...(peer ? { peer } : {}),
      });
    },
    generate: async () => {
      const secret = randomBytes(32).toString('base64');
      await writeSecretFile(pendingSecretPath, `${secret}\n`);
      log('info', 'admin: mesh secret generated and staged', { path: pendingSecretPath });
      return secret;
    },
    state: meshSecretState,
  };

  // Identity fields are consumed once at boot -- the servers bind cfg.nodePort, gossip signs as
  // cfg.machine -- so a change is written to disk and takes effect on the next start; the GUI's
  // Restart button is the second half of this flow. cfg is deliberately NOT mutated here: a live
  // cfg.machine that disagrees with the key this process is already signing with is worse than a
  // stale one.
  async function patchIdentity(id: IdentityPatch): Promise<{ ok: boolean; message?: string }> {
    try {
      await patchConfig((raw) => {
        if (id.machine !== undefined) raw.machine = id.machine;
        if (id.role !== undefined) raw.role = id.role;
        if (id.meshIp !== undefined) raw.meshIp = id.meshIp;
        if (id.nodePort !== undefined) raw.nodePort = id.nodePort;
        if (id.networkName !== undefined) raw.networkName = id.networkName;
      });
      log('info', 'admin: identity patched -- restart to apply', { fields: Object.keys(id) });
      return { ok: true };
    } catch (err) {
      // config.ts's validation messages name the offending field and carry no secret material.
      return { ok: false, message: String(err) };
    }
  }

  // The operator's two lane switches. Both directions of the lane are patched here because both are
  // read per call and neither needs a restart: sshadmin.ts's origin leg gates on cfg.admin.enabled,
  // its target leg on cfg.admin.acceptIncoming. `enabled` in particular had no operator surface at
  // all, which left the whole lane inert on a machine whose config predates it -- there is no
  // enable path anywhere else, and auto-flipping a privileged lane on upgrade is not one.
  async function setLane(patch: { enabled?: boolean; acceptIncoming?: boolean }): Promise<void> {
    await patchConfig((raw) => {
      const admin =
        typeof raw.admin === 'object' && raw.admin !== null && !Array.isArray(raw.admin)
          ? (raw.admin as Record<string, unknown>)
          : {};
      if (patch.enabled !== undefined) admin.enabled = patch.enabled;
      if (patch.acceptIncoming !== undefined) admin.acceptIncoming = patch.acceptIncoming;
      raw.admin = admin;
    });
    // Only after the file is written: a live cfg that disagrees with disk is the state a crash
    // between the two would leave behind, and the disk copy is what the next boot fails closed on.
    if (patch.enabled !== undefined) cfg.admin.enabled = patch.enabled;
    if (patch.acceptIncoming !== undefined) cfg.admin.acceptIncoming = patch.acceptIncoming;

    // acceptIncoming is the inbound door, so flipping it moves the authorized_keys grant itself
    // rather than only changing what the forced command decides. Off must mean sshd turns the peer
    // away, not that the peer authenticates and is refused one layer later.
    if (patch.acceptIncoming !== undefined) await applyInboundDoor('lane switch');
  }

  // Single place that reconciles the grant files with cfg.admin.acceptIncoming. Called on the
  // switch and once at startup, so a hand-edited config or a config restored from backup converges
  // to the same state as the GUI would produce. Never throws into a caller: a grant file that
  // cannot be written is logged and alarmed, and the daemon keeps running.
  async function applyInboundDoor(why: string): Promise<void> {
    try {
      if (cfg.admin.acceptIncoming) {
        const { restored, missingKey } = await sshAdmin.openInboundDoor();
        if (restored.length) log('info', 'admin: inbound grants installed', { why, peers: restored });
        if (missingKey.length) {
          log('warn', 'admin: peer has no stored ssh key -- re-pair to reopen the lane for it', {
            why,
            peers: missingKey,
          });
        }
      } else {
        const { removed } = await sshAdmin.closeInboundDoor();
        if (removed.length) {
          log('info', 'admin: inbound grants removed, peers can no longer authenticate here', {
            why,
            peers: removed,
          });
        }
      }
    } catch (err) {
      log('error', 'admin: could not reconcile the inbound grant files', { why, error: String(err) });
    }
  }

  // systemd tears this process down mid-call, so this await never resolves normally -- the SIGTERM
  // handler below runs instead. uiserve.ts has already written its 200 before scheduling this.
  async function restartDaemon(): Promise<void> {
    await run(['systemctl', '--user', 'restart', 'sukarfleet.service'], { timeoutMs: 10000 });
  }

  // Set once, at the bind below, and read by buildUiState on every poll. Declared here rather
  // than next to the bind because the closure that reads it is defined first; the bind runs long
  // before any request can arrive, so a poll never sees the initial value by accident.
  let meshBindFallback = false;

  async function buildUiState(): Promise<UiState> {
    const now = nowMs();
    const views = new Map(gossip.getPeerViews(now).map((p) => [p.name, p]));
    const healthState = await health.getState();
    const credential = await secrets.status(cfg);
    const trust = await sshAdmin.trust().catch(() => null);
    const meshSecret = await meshSecretState();

    const identityReady = cfg.machine.length > 0 && cfg.meshIp.length > 0;
    const credentialReady = credential.present && !credential.stale;
    const paired = cfg.peers.some((p) => p.publicKeyJwk !== null);

    return {
      v: 1,
      nowMs: now,
      self: {
        machine: cfg.machine,
        role: cfg.role,
        meshIp: cfg.meshIp,
        nodePort: cfg.nodePort,
        uptimeSec: Math.floor((now - bootMs) / 1000),
      },
      peers: cfg.peers.map((p) => {
        const view = views.get(p.name) ?? null;
        return {
          name: p.name,
          meshIp: p.meshIp,
          nodePort: p.nodePort,
          online: view?.online ?? false,
          lastSeenMs: view?.lastSeenMs ?? null,
          paired: p.publicKeyJwk !== null,
          sshHost: p.sshHost ?? null,
          sshFallbackHost: p.sshFallbackHost ?? null,
        };
      }),
      repos: [],
      faults: healthState.faults.map((f) => ({
        key: f.key,
        faultClass: f.faultClass,
        message: f.message,
        urgency: f.urgency,
        firstSeenMs: f.firstSeenMs,
      })),
      admin: buildAdminLaneView({
        cfg,
        configured: await adminLaneConfigured(),
        credential,
        sshKeyFingerprint: trust?.sshKeyFingerprint || null,
      }),
      setup: {
        complete: identityReady && meshSecret === 'installed' && credentialReady && paired,
        identity: identityReady,
        meshSecret,
        credential: credentialReady,
        paired,
        meshBindFallback,
        // import.meta.dir is src/, so its parent is the checkout get.sh made --
        // and it survives the daemon being started from any cwd, or from none,
        // which is what a systemd unit does.
        elevatedCommand: elevatedInstallCommand(join(import.meta.dir, '..'), stateDir()),
      },
      pairing: pairing.codeState(),
    };
  }

  // The console token gate. Off unless the config names a token file, which only a machine-wide
  // installer writes: a per-user node keeps loopback as its whole boundary, exactly as before. One
  // check object serves both gated surfaces, so the console and the MCP port can never disagree
  // about which token is current.
  let tokenCheck: ConsoleTokenCheck | undefined;
  if (cfg.admin.consoleTokenFile) {
    tokenCheck = makeConsoleTokenCheck(cfg.admin.consoleTokenFile);
    log('info', 'uiserve: console token gate on -- /api/ui/* and POST /mcp require its bearer token', {
      consoleTokenFile: cfg.admin.consoleTokenFile,
    });
  }

  const uiRoutes = new UiRoutes({
    cfg,
    // Adapts node.ts's isLoopback (which takes the fuller server shape this file uses) to
    // types.ts's MinimalServer. The predicate itself is untouched -- it is the one gate every
    // operator-facing route in this daemon already shares.
    isLoopback: (srv, req) => isLoopback(srv as MinimalServer, req),
    buildState: buildUiState,
    secrets: secretsPort,
    sshAdmin,
    pairing,
    tailAudit,
    patchIdentity,
    networkSecret: networkSecretPort,
    setLane,
    restartDaemon,
    enroll: {
      list: () => enrollments.list(),
      suggest: () => enrollIssuer.suggest(),
      issue: (input) => enrollIssuer.issue(input),
      revoke: (id) => enrollments.revoke(id),
    },
    tokenCheck,
  });

  // A host-key mismatch is only observable by attempting a connection, so it is recorded when the
  // dial refuses and read back here from the durable alert file -- never from the run registry,
  // whose lifetime (20 entries, cleared on stop) is shorter than the fault's, which the runbook
  // says never auto-heals. Filtered to configured peers so an entry for a peer the operator has
  // since removed cannot hold a critical fault open forever.
  function hostkeyMismatchPeers(): string[] {
    return [...hostkeyAlerts.keys()].filter((machine) => cfg.peers.some((p) => p.name === machine));
  }

  // Startup preflight. The fault itself is raised by the health loop (through HealthSelf.admin);
  // this is the one log line that says so at boot, when the operator is actually looking.
  if (cfg.admin.enabled && !(await adminLaneConfigured())) {
    log('warn', 'admin: lane enabled but not configured -- pair a peer from the GUI before using it', {
      keyPath: cfg.admin.keyPath,
      knownHostsPath: cfg.admin.knownHostsPath,
    });
  }

  // Backfill peers[].sshPublicKey for pairings made before it was persisted. This MUST run before
  // the reconcile below: for those peers the live authorized_keys line is the only copy of the
  // key, so closing the door first would lose it and force a re-pair to ever reopen.
  try {
    const recovered = await sshAdmin.recoverStoredPeerKeys();
    const needed = cfg.peers.filter((p) => recovered.has(p.name) && !p.sshPublicKey);
    if (needed.length > 0) {
      await patchConfig((raw) => {
        const peers = Array.isArray(raw.peers) ? (raw.peers as Record<string, unknown>[]) : [];
        for (const p of peers) {
          const key = typeof p.name === 'string' ? recovered.get(p.name) : undefined;
          if (key && !p.sshPublicKey) p.sshPublicKey = key;
        }
      });
      for (const p of cfg.peers) {
        const key = recovered.get(p.name);
        if (key && !p.sshPublicKey) p.sshPublicKey = key;
      }
      log('info', 'admin: recovered peer ssh keys from the live grants', {
        peers: needed.map((p) => p.name),
      });
    }
  } catch (err) {
    log('warn', 'admin: could not backfill peer ssh keys', { error: String(err) });
  }

  // Converge the grant files onto the switch. A config edited by hand, restored from a backup, or
  // left behind by a crash mid-toggle ends up in the same state the GUI would have produced.
  await applyInboundDoor('startup');

  // Loopback-only MCP surface: the wedge, and the way an agent reaches this fleet. Started
  // unconditionally -- an agent has to be able to READ fleet state (peers, audit tail, admin
  // status) even on a machine where the admin lane is off or refuses agent-origin runs. Deps
  // mirror mcp.ts's McpDeps contract exactly.
  mcpHandle = startMcpServer(
    {
      cfg,
      listPeers: () => gossip.getPeerViews(nowMs()),
      tailAudit,
      adminRun: (req) => sshAdmin.runAdmin(req),
      adminStatus: () => sshAdmin.status(),
      access: new AccessOnly({ cfg, auditAppend: adminAuditAppend }),
      pairSetup: new PairSetup({ cfg, pairing, auditAppend }),
      tokenCheck,
    },
    { port: cfg.mcpPort },
  );

  // --- HTTP server -----------------------------------------------------
  async function fetchHandler(req: Request, srv: MinimalServer): Promise<Response> {
    const url = new URL(req.url);

    if (req.method === 'POST' && url.pathname === '/gossip') {
      let envelope: GossipEnvelope;
      try {
        // Capped like every other body-accepting route. This one faces the mesh and its signature
        // is checked only after the body is in hand, so an unpaired member that can reach the port
        // could otherwise make us allocate first and reject afterwards.
        envelope = (await readCappedJson(req)) as GossipEnvelope;
      } catch {
        return new Response('bad json', { status: 400 });
      }
      try {
        const accepted = await gossip.receive(envelope, cfg.peers);
        if (!accepted) return new Response(null, { status: 401 });
        clockSentinel.offerPeerClock(envelope.machine, envelope.payload.clockMs, nowMs());
        return new Response(null, { status: 204 });
      } catch (err) {
        log('error', 'gossip receive failed', { error: String(err) });
        return new Response(null, { status: 401 });
      }
    }

    if (req.method === 'GET' && url.pathname === '/status') {
      if (!isLoopback(srv, req)) return new Response('forbidden', { status: 403 });
      const presence = buildPresencePayload();
      const healthState = await health.getState();
      return jsonResponse({
        nowMs: nowMs(),
        self: {
          machine: cfg.machine,
          role: cfg.role,
          clockVetted: clockSentinel.isClockVetted(),
          transport: lastTransportSummary,
          meshRoutes: { unrouted: transport.unroutedPeers(), lastReannounce },
          flags: presence.flags,
        },
        peers: gossip.getPeerViews(nowMs()),
        alarms: healthState.faults.map((f) => ({
          message: f.message,
          faultClass: f.faultClass,
          since: f.firstSeenMs,
        })),
        health: healthState,
      });
    }

    if (req.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true });
    }

    // The SSH admin lane's GUI, its JSON API, and the mesh-reachable POST /pair/hello
    // (p3-ssh-admin). One line by design: UiRoutes owns /ui, /api/ui/ and /pair/ wholesale and
    // returns null for anything outside them, so it can neither shadow nor be shadowed by any
    // branch above or below -- the prefixes are disjoint from /gossip, /status, /health and
    // /exec/*, which makes the position of this line a readability choice, not a semantic one.
    const uiRes = await uiRoutes.handle(req, srv);
    if (uiRes) return uiRes;

    // --- Loopback-only CLI-facing routes -------------------------------------------------
    // `audit tail` is what remains of this group after the signed-job verbs were dropped. The path
    // still says /exec/ after the layer it was named for went away. Renaming it is safe in
    // principle -- loopback routes are machine-local and are not part of the frozen cross-machine
    // contract, since a CLI only ever talks to its own daemon -- but it buys nothing operationally,
    // so it waits for a release that is already changing this surface.
    //
    // Loopback is NOT a caller identity: any local process, including a web page in a browser on
    // this machine, can reach 127.0.0.1. A CORS-"simple" cross-origin request needs no preflight
    // and would otherwise land here with operator authority, so any Origin or cross-site fetch
    // marker is rejected outright.
    if (OPERATOR_LOOPBACK_ROUTES.has(url.pathname)) {
      return await handleOperatorLoopbackRoute(req, url, {
        isLoopback: () => isLoopback(srv, req),
        readAudit: () => auditLog.readAll(),
        tokenCheck,
      });
    }

    return new Response('not found', { status: 404 });
  }

  // Peer-facing surfaces (/gossip, /pair/hello) are bound to the mesh interface only, not every
  // interface on the host; /status additionally gets a dedicated loopback-only listener so
  // the CLI (which always dials 127.0.0.1) keeps working without widening the peer surface.
  //
  // cfg.meshIp is configured one step BEFORE the address exists (see chooseBindHost above), so a
  // mesh address that is not on any interface yet means "listen everywhere and say so", never a
  // failed boot. The pre-check decides; the catch is the race between checking and binding.
  const localAddresses = localBindAddresses();
  const choice = chooseBindHost(cfg.meshIp, localAddresses);
  let meshBindHost = choice.host;
  meshBindFallback = choice.fallback;
  if (cfg.meshIp.length === 0) {
    log('warn', 'node: no meshIp configured -- peer-facing server binding to 0.0.0.0 (all interfaces)', {});
  } else if (meshBindFallback) {
    log('warn', meshBindFallbackWarning(cfg.meshIp), { port: cfg.nodePort });
  }
  const serveOn = (hostname: string): MinimalServer =>
    Bun.serve({
      hostname,
      port: cfg.nodePort,
      idleTimeout: 0,
      fetch: fetchHandler,
    }) as unknown as MinimalServer;
  let meshServer: MinimalServer;
  try {
    meshServer = serveOn(meshBindHost);
  } catch (err) {
    if (classifyBindError(meshBindHost, err, localAddresses) === 'in-use') {
      // Genuinely taken. Bun's own message names the port, and a daemon that quietly listened
      // somewhere else instead would be worse than one that refuses to start.
      log('error', 'node: peer-facing port is already in use', { host: meshBindHost, port: cfg.nodePort });
      throw err;
    }
    log('warn', meshBindFallbackWarning(meshBindHost), { port: cfg.nodePort, error: String(err) });
    meshBindHost = '0.0.0.0';
    meshBindFallback = true;
    meshServer = serveOn(meshBindHost);
  }
  const statusServer =
    meshBindHost === '127.0.0.1' || meshBindHost === '::1' || meshBindHost === '0.0.0.0'
      ? null
      : serveOn('127.0.0.1');

  // --- Loops -------------------------------------------------------------
  const gossipLoop = scheduleLoop('gossip', cfg.intervals.gossipSec * 1000, async () => {
    const now = nowMs();
    await gossip.broadcastOnce();
    await gossip.persistEvery(now);
    gossipLoopOkMs = now;
  });

  // Verdict of the last check of this machine's audit log, fed to health.ts. `undefined` until the
  // first check finishes -- an absent verdict raises nothing, exactly like an absent `admin` block.
  let auditIntegrity: HealthSelf['auditIntegrity'];
  // Digests of entries already known to verify. Entries are immutable once signed, so this only
  // ever saves work; anything whose bytes differ is a different entry and gets checked. Lives for
  // the daemon's lifetime, so a restart re-verifies the whole log from scratch.
  const auditVerifiedDigests = new Set<string>();

  // Reads only, and must never throw past its own loop: a bad audit line is a finding for a human,
  // not a reason for the daemon to stop doing its job.
  const auditLoop = scheduleLoop('audit', AUDIT_CHECK_INTERVAL_MS, async () => {
    try {
      const report = await checkLocalLog(cfg.machine, key.publicKeyJwk, {
        nowMs: nowMs(),
        verifiedDigests: auditVerifiedDigests,
      });
      if (report.damage.malformedLines > 0) {
        log('error', 'audit: local log contains unreadable bytes -- entries may have been lost', { ...report.damage });
      }
      const count = (kind: CrossCheckFlagKind): number => report.flags.filter((f) => f.kind === kind).length;
      const verdict = {
        invalidSignatures: count('signature-invalid'),
        unacceptedForks: count('seq-fork'),
        seqGaps: count('seq-gap'),
        chainBreaks: count('chain-broken'),
        localLog: report.damage,
      };
      if (report.flags.length > 0) {
        log('error', 'audit: found problems in the local log', {
          ...verdict,
          // Details name machines, seqs and kinds -- never an argv, which an audit detail can carry.
          examples: report.flags.slice(0, 5).map((f) => `${f.kind}: ${f.detail}`),
        });
      } else {
        log('debug', 'audit: local log clean', { entries: report.entries, cached: auditVerifiedDigests.size });
      }
      auditIntegrity = verdict;
    } catch (err) {
      // Deliberately does NOT clear auditIntegrity: a check that failed is a reason to keep showing
      // the last verdict, not to silently retract a forgery alarm.
      log('error', 'audit: check failed', { error: String(err) });
    }
  });

  // Owns the only clockSentinel.check() call in the process: check() consumes its own
  // "did we just jump" signal (it returns true exactly once per suspend/resume event), so
  // calling it from more than one loop would let a second caller silently miss the event.
  const transportLoop = scheduleLoop('transport', cfg.intervals.transportPollSec * 1000, async () => {
    const now = nowMs();
    const jumped = await clockSentinel.check(now);
    if (jumped) {
      log('warn', 'suspend/resume jump detected -- running resume sequence', { machine: cfg.machine });
      // The loop-freshness mark is wall-clock based, so hours of suspend read as
      // hours of staleness the instant we resume — the watchdog would withhold
      // pings and systemd would kill a perfectly healthy process before the first
      // post-resume cycle can complete. Sleep time is not loop time; reset it.
      gossipLoopOkMs = now;
      await clockSentinel.resumeSequence(now);
      return;
    }
    const poll = await transport.pollOnce(now);
    lastTransportSummary = poll;
    // The other side of the route audit. When a peer this node routes to has gone silent while the
    // peer center shows it alive, the likeliest cause is that the PEER lost this node's route
    // (upstream EasyTier #2597), and only this node can repair that, by publishing a new version
    // of its own route info. Gated on a streak and a rate limit; see ReannounceGate.
    if (poll !== null) {
      const silent = gossip
        .getPeerViews(now)
        .filter((p) => enrolledPeers.has(p.name) && !p.online)
        .map((p) => p.name);
      const fire = reannounceGate.observe(now, transport.oneWaySuspects(silent));
      if (fire.length > 0) {
        const ok = await transport.reannounceSelf(now);
        lastReannounce = { atMs: now, silentPeers: fire, ok };
        log(ok ? 'warn' : 'error', 'transport: re-announced this node on the mesh (one-way route suspected)', {
          silentPeers: fire,
          ok,
        });
      }
    }
    if (transport.wedged(now)) {
      lastTransportRestartOk = await transport.restartTransport();
      log(lastTransportRestartOk ? 'warn' : 'error', 'transport wedged', {
        restarted: lastTransportRestartOk,
      });
    }
    if (!clockSentinel.isClockVetted()) {
      await clockSentinel.vet();
    }
  });

  const healthLoop = scheduleLoop('health', 30 * 1000, async () => {
    const now = nowMs();
    // Admin-lane facts for health.ts's four p3 fault branches. Booleans and machine names only --
    // nothing credential-shaped can reach a desktop notification through this. A failure here
    // degrades to "no admin faults this tick" rather than taking the health loop down: the lane
    // being unreadable is not itself an emergency, and scheduleLoop would otherwise log an
    // iteration failure every 30s.
    let adminSelf: HealthSelf['admin'];
    try {
      const credential = await secrets.status(cfg);
      const entries = await sshAdmin.status();
      adminSelf = {
        credentialStale: credential.present && credential.stale,
        hostkeyMismatch: hostkeyMismatchPeers(),
        unreachablePeers: entries
          .filter((e) => !e.self && e.paired && e.reachable === false)
          .map((e) => e.machine),
        // A machine that never switched the lane on is not "unconfigured", it is uninvolved: only
        // cfg.admin.enabled makes the missing key/known_hosts worth alarming about (plan L6.6).
        configured: !cfg.admin.enabled || (await adminLaneConfigured()),
      };
    } catch (err) {
      log('warn', 'health: admin lane state unavailable this tick', { error: String(err) });
      adminSelf = undefined;
    }

    await health.evaluate(
      now,
      {
        clockVetted: clockSentinel.isClockVetted(),
        transportWedged: transport.wedged(now),
        anchorReachable: transport.anchorReachable(),
        transportFault: transport.diagnosis()?.fault ?? null,
        unroutedPeers: transport.unroutedPeers(),
        admin: adminSelf,
        auditIntegrity,
      },
      // A peer with no enrolled public key cannot gossip verifiably yet —
      // "pending enrollment", not "offline". Alarming on it would nag the
      // operator about a machine that was never expected online. /status
      // still lists every configured peer.
      gossip.getPeerViews(now).filter((p) => enrolledPeers.has(p.name)),
    );
  });

  const watchdogIntervalMs = Math.max(1000, (cfg.intervals.watchdogSec / 3) * 1000);
  const watchdogLoop = scheduleLoop('watchdog', watchdogIntervalMs, async () => {
    const now = nowMs();
    const freshWindowMs = cfg.intervals.watchdogSec * 1000;

    // Suspend/resume detection local to this loop (separate from clockSentinel's -- see the
    // baseline declarations above): a drift since the PREVIOUS tick beyond SUSPEND_JUMP_MS means
    // something happened between ticks that wall-clock loop-freshness marks cannot tell apart from
    // a wedge. Baseline always advances, jump or not, so this always measures since-last-tick.
    const nowMonoNs = Bun.nanoseconds();
    const drift = clockDriftMs(watchdogPrevMonoNs, watchdogPrevWallMs, nowMonoNs, now);
    watchdogPrevMonoNs = nowMonoNs;
    watchdogPrevWallMs = now;
    // nextWatchdogGrace (Class B fix) is a no-op unless this tick both crosses SUSPEND_JUMP_MS AND
    // the previous grant has already expired -- a fresh jump landing mid an already-open window is
    // refused, not extended, so back-to-back suspend cycles can't add up to continuous grace.
    const nextGrace = nextWatchdogGrace(watchdogGraceUntilMs, drift, now, freshWindowMs);
    if (nextGrace !== watchdogGraceUntilMs) {
      watchdogGraceUntilMs = nextGrace;
      log('info', 'watchdog: clock jump detected mid-tick, granting post-resume grace', {
        driftMs: drift,
        graceUntilMs: watchdogGraceUntilMs,
      });
    }

    const gossipFresh = isLoopFresh(now, gossipLoopOkMs, freshWindowMs);

    if (watchdogShouldPing(gossipFresh, now, watchdogGraceUntilMs)) {
      sdNotify('WATCHDOG=1');
      if (!gossipFresh) {
        log('info', 'watchdog: pinging despite a stale mark (post-resume grace)', {
          graceUntilMs: watchdogGraceUntilMs,
        });
      }
    } else {
      log('warn', 'watchdog ping withheld -- the gossip loop is stale or wedged', {
        gossipAgeMs: now - gossipLoopOkMs,
      });
    }
  });

  sdNotify('READY=1');
  log('info', 'sukarfleet node ready', {
    machine: cfg.machine,
    role: cfg.role,
    port: cfg.nodePort,
  });

  // Graceful shutdown. Nothing new is scheduled, the work in flight is given time to end on its own,
  // and only then are children stopped -- SIGTERM first, SIGKILL as the last resort. See
  // drainChildren for the order and why it is safe.
  //
  // Budget: SHUTDOWN_SETTLE_MS + SHUTDOWN_TERM_GRACE_MS + SHUTDOWN_KILL_WAIT_MS is 40 s, well inside
  // systemd's default TimeoutStopSec of 90 s, so the service manager's own SIGKILL is not what
  // ends a child unless one outlives SIGKILL itself. The watchdog loop stops first and pings no
  // more. A stop systemd started has already left the watchdog behind; for a SIGTERM from anywhere
  // else, the last ping is at most watchdogSec/3 old, and at the default watchdogSec of 120 that
  // plus 40 s is still under it. Every wait is bounded by a timer, not by the work, so an await
  // wedged on something with no deadline costs the budget and never hangs the exit.
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    log('info', 'shutting down', { signal });
    gossipLoop.stop();
    auditLoop.stop();
    transportLoop.stop();
    healthLoop.stop();
    watchdogLoop.stop();
    sshAdmin.stop();
    mcpHandle?.stop();
    meshServer.stop();
    statusServer?.stop();
    const drained = await drainChildren({
      settled: Promise.all([
        gossipLoop.idle(),
        auditLoop.idle(),
        transportLoop.idle(),
        healthLoop.idle(),
      ]),
      settleMs: SHUTDOWN_SETTLE_MS,
      termGraceMs: SHUTDOWN_TERM_GRACE_MS,
      killWaitMs: SHUTDOWN_KILL_WAIT_MS,
    });
    log(drained.terminated > 0 ? 'warn' : 'info', 'shutdown: in-flight work drained', { ...drained });
    try {
      await gossip.snapshot();
    } catch (err) {
      log('error', 'final gossip snapshot failed', { error: String(err) });
    }
    process.exit(0);
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

// Guarded so tests/node-exec.test.ts can import this module (for scheduleLoop/isLoopFresh) without
// the whole daemon springing to life -- import.meta.main is true only when this file is the actual
// entry point (`bun run src/node.ts`), which is unchanged from before this guard was added.
if (import.meta.main) {
  main().catch((err) => {
    log('error', 'sukarfleet node failed to start', { error: String(err) });
    process.exit(1);
  });
}
