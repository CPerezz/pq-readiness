/**
 * PQ readiness for wallets: what the post-quantum findings registry says about an account, a transaction, a
 * signature request, or an account about to turn its ECDSA key off.
 *
 *   const pq = createClient({ base: 'https://pq.example.org', publicKey: PINNED_KEY, storage });
 *   const account = await resolve(provider, address);          // state, delegate, running code: the wallet's RPC
 *   const report = await pq.checkAccount(account, { holdings }); // decided on the device
 *
 * Snapshot mode (the default) downloads one signed file a day and answers every question locally: nothing about the
 * user leaves the device and no network call sits on the signing path. API mode posts the request to the server.
 * Zero dependencies. No call throws; every call resolves within `timeoutMs` with a report or `unavailable`.
 */
import { BadRequest, decide, type Indicator, type Snapshot } from './lookup';
import type { Account, CheckRequest, Finding, Level, Report, Result, Surface, Tx, TypedDataRef, Unavailable } from './types';

export * from './types';
export { addressArgs, decide, type Snapshot } from './lookup';

/** Shown under every list of alerts. Fixed here, not in data. */
export const FOOTER =
  'This is a read-only note from the public post-quantum registry. Nobody from this effort will ask for your keys, a signature, an approval or a transaction.';

/** The registry's public site. A wallet links findings from here only, never from a URL that arrived in data. */
export const REGISTRY_ORIGIN = 'https://ethereum.github.io/pq-chain-analysis/';

export function learnMoreUrl(f: Pick<Finding, 'address'>, origin: string = REGISTRY_ORIGIN): string {
  return /^0x[0-9a-fA-F]{40}$/.test(f.address) ? `${origin}#${f.address.toLowerCase()}` : origin;
}

export interface Storage {
  get(key: string): Promise<string | null | undefined>;
  set(key: string, value: string): Promise<void>;
}

export interface Manifest {
  schema: number;
  version: string;
  serial: number;
  built_at: string;
  expires_at: string;
  chain_id: number;
  registry_commit: string;
  layout: string;
  snapshot: { path: string; sha256: string; bytes: number };
  changes: Record<string, { status: string }>;
}

export interface ClientOptions {
  /** Serves `/v1/manifest.json`, `/v1/manifest.json.sig`, `/v1/data/<snapshot>` and (API mode) `/v1/check`. */
  base: string;
  mode?: 'snapshot' | 'api';
  /** Ed25519 public key (hex) the manifest must be signed with. */
  publicKey?: string;
  /** Accept an unsigned dataset (development only). */
  allowUnsigned?: boolean;
  storage?: Storage;
  fetch?: typeof fetch;
  /** Upper bound of one call. Default 1500 ms. */
  timeoutMs?: number;
  /** How often the snapshot is refreshed in the background. Default a day. */
  refreshMs?: number;
  /** The wallet's cap: no alert above this level. */
  maxLevel?: Level;
  /** Only alerts for these surfaces. */
  surfaces?: Surface[];
  /** Overrides for runtimes without WebCrypto Ed25519 or SHA-256. */
  verify?: (publicKeyHex: string, message: Uint8Array, signatureHex: string) => Promise<boolean>;
  sha256?: (bytes: Uint8Array) => Promise<string>;
  now?: () => number;
}

export interface Client {
  check(req: CheckRequest): Promise<Result>;
  checkAccount(account: Account, o?: Extra): Promise<Result>;
  checkAccounts(accounts: Account[], o?: Extra): Promise<Result[]>;
  checkTransaction(account: Account, tx: Tx, o?: Extra): Promise<Result>;
  checkTypedData(account: Account, typedData: unknown, o?: Extra): Promise<Result>;
  /** The wallet's own "turn the key off" flow. `destination`: the logic the account will run, when it changes. */
  checkMigration(account: Account, o?: Extra & { destination?: string }): Promise<Result>;
  refresh(): Promise<void>;
  status(): { version?: string; serial?: number; expires_at?: string; error?: string };
}

export interface Extra {
  holdings?: string[];
  approved?: string[];
  chainId?: number;
}

const LEVELS: Level[] = ['critical', 'warning', 'info'];
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (s: string) => {
  const h = s.trim().replace(/^0x/, '');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
};

export function unavailable(reason: string): Unavailable {
  return { status: 'unavailable', reason, alerts: [] };
}

async function webSha256(bytes: Uint8Array): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(bytes))));
}

async function webVerify(publicKeyHex: string, message: Uint8Array, signatureHex: string): Promise<boolean> {
  const key = await crypto.subtle.importKey('raw', unhex(publicKeyHex), { name: 'Ed25519' }, false, ['verify']);
  return crypto.subtle.verify({ name: 'Ed25519' }, key, unhex(signatureHex), new Uint8Array(message));
}

/** The shape this client relies on, checked on every report that comes from the network. */
export function isReport(r: unknown): r is Report {
  if (!r || typeof r !== 'object') return false;
  const o = r as Record<string, unknown>;
  return o.schema === 1 && typeof o.status === 'string' && Array.isArray(o.alerts) && typeof o.findings === 'object';
}

function isManifest(m: unknown): m is Manifest {
  if (!m || typeof m !== 'object') return false;
  const o = m as Record<string, unknown>;
  const s = o.snapshot as Record<string, unknown> | undefined;
  return o.schema === 1 && o.layout === 'snapshot' && typeof o.serial === 'number' && typeof o.expires_at === 'string' && !!s && typeof s.path === 'string' && typeof s.sha256 === 'string';
}

/** The verifying contract and every address-valued field of an EIP-712 request (`eth_signTypedData_v4`). */
export function typedDataRef(typedData: unknown, account?: string): TypedDataRef {
  let td: unknown = typedData;
  if (typeof td === 'string') {
    try {
      td = JSON.parse(td);
    } catch {
      return {};
    }
  }
  const field = (o: unknown, k: string): unknown => (o && typeof o === 'object' && k in o ? (o as Record<string, unknown>)[k] : undefined);
  const out = new Set<string>();
  const walk = (v: unknown, depth: number) => {
    if (depth > 8) return;
    if (typeof v === 'string' && ADDRESS.test(v)) out.add(v.toLowerCase());
    else if (Array.isArray(v)) v.slice(0, 64).forEach((x) => walk(x, depth + 1));
    else if (v && typeof v === 'object') Object.values(v).slice(0, 64).forEach((x) => walk(x, depth + 1));
  };
  walk(field(td, 'message'), 0);
  const vc = field(field(td, 'domain'), 'verifyingContract');
  const verifying = typeof vc === 'string' && ADDRESS.test(vc) ? vc.toLowerCase() : undefined;
  if (account) out.delete(account.toLowerCase());
  if (verifying) out.delete(verifying);
  return { verifying_contract: verifying, addresses: [...out].slice(0, 32) };
}

// ---------------- reading an account through the wallet's own RPC ----------------

export interface Provider {
  request(a: { method: string; params?: unknown[] }): Promise<unknown>;
}

const SLOT_IMPL = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const SLOT_BEACON = '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50';
const SLOT_ZOS = '0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036a5a723fd8ee048ed3f8c3';
export const DEFAULT_INDICATORS: Indicator[] = [
  { prefix: '0xef0100', len: 23, state: 'delegated', delegate: true },
  { prefix: '0xef01018141', len: 5, state: 'keyed' },
  { prefix: '0xef0101', len: 23, state: 'key-off', delegate: true },
];

const slotAddress = (v: unknown) => {
  const s = typeof v === 'string' ? v.toLowerCase() : '';
  return /^0x0{24}[0-9a-f]{40}$/.test(s) && !/^0x0+$/.test(s) ? '0x' + s.slice(26) : undefined;
};

/**
 * The account's state and the code it runs, as the registry site's own live check reads them: an EIP-7702 or
 * key-off delegate, EIP-1167 clones, EIP-1967, beacon and zOS proxies, Safe proxies, one inner proxy hop, and the
 * code hashes (`eth_getProof`) of what runs. A failed read gives state `unknown`; nothing throws.
 */
export async function resolve(provider: Provider, address: string, indicators: Indicator[] = DEFAULT_INDICATORS): Promise<Account> {
  const rpc = (method: string, params: unknown[]) => provider.request({ method, params });
  try {
    const a = address.toLowerCase();
    const code = String(await rpc('eth_getCode', [a, 'latest'])).toLowerCase();
    const size = (code.length - 2) / 2;
    if (code === '0x' || size === 0) return { address: a, state: 'eoa' };
    const ind = indicators.find((i) => code.startsWith(i.prefix) && size === i.len);
    const account: Account = { address: a };
    const running: string[] = [];
    let ownHash = false;
    // Only a delegate or a clone's target is followed one hop further (a proxy behind it), as the site does.
    let hop = false;
    if (ind) {
      account.state = ind.state as Account['state'];
      account.code = code;
      if (ind.delegate) {
        account.delegate = '0x' + code.slice(8, 48);
        running.push(account.delegate);
        hop = true;
      }
    } else {
      account.state = 'contract';
      ownHash = true;
      if (code.startsWith('0x363d3d373d3d3d363d73')) {
        running.push('0x' + code.slice(22, 62));
        hop = true;
      } else {
        const [impl, beacon, zos, slot0] = await Promise.all([
          rpc('eth_getStorageAt', [a, SLOT_IMPL, 'latest']),
          rpc('eth_getStorageAt', [a, SLOT_BEACON, 'latest']),
          rpc('eth_getStorageAt', [a, SLOT_ZOS, 'latest']),
          rpc('eth_getStorageAt', [a, '0x0', 'latest']),
        ]);
        const b = slotAddress(beacon);
        const target =
          slotAddress(impl) ??
          (b ? slotAddress(await rpc('eth_call', [{ to: b, data: '0x5c60da1b' }, 'latest'])) : undefined) ??
          slotAddress(zos) ??
          (size < 1500 && code.includes('a619486e') ? slotAddress(slot0) : undefined);
        if (target) running.push(target);
      }
    }
    if (hop) {
      const inner = slotAddress(await rpc('eth_getStorageAt', [running[0], SLOT_IMPL, 'latest']).catch(() => undefined));
      if (inner && !running.includes(inner)) running.push(inner);
    }
    if (running.length) account.running = running.filter((r) => r !== account.delegate);
    const hashed = [...(ownHash ? [a] : []), ...running];
    const proofs = await Promise.all(hashed.map((x) => rpc('eth_getProof', [x, [], 'latest']).catch(() => undefined)));
    const hashes = proofs
      .map((p) => (p && typeof p === 'object' ? (p as Record<string, unknown>).codeHash : undefined))
      .filter((h): h is string => typeof h === 'string' && /^0x[0-9a-fA-F]{64}$/.test(h))
      .map((h) => h.toLowerCase());
    if (hashes.length) account.code_hashes = [...new Set(hashes)];
    if (account.running?.length === 0) delete account.running;
    return account;
  } catch {
    return { address: address.toLowerCase(), state: 'unknown' };
  }
}

// ---------------- the client ----------------

class HttpError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

async function get(f: typeof fetch, url: string, ms: number, init?: RequestInit): Promise<Response> {
  const r = await f(url, { ...init, signal: AbortSignal.timeout(Math.max(1, ms)) });
  if (!r.ok) throw new HttpError(`${url}: ${r.status}`, r.status);
  return r;
}

const join = (base: string, path: string) => base.replace(/\/+$/, '') + path;

interface Loaded {
  manifest: Manifest;
  snapshot: Snapshot;
  checkedAt: number;
}

export function createClient(o: ClientOptions): Client {
  const f = o.fetch ?? fetch.bind(globalThis);
  const timeoutMs = o.timeoutMs ?? 1500;
  const refreshMs = o.refreshMs ?? 86_400_000;
  const now = o.now ?? Date.now;
  const sha256 = o.sha256 ?? webSha256;
  const verify = o.verify ?? webVerify;
  const textSha = async (t: string) => sha256(new TextEncoder().encode(t));
  let loaded: Loaded | undefined;
  let refreshing: Promise<void> | undefined;
  let lastError: string | undefined;

  /** Accepts a manifest only when it is signed (unless allowed otherwise), not older than one seen, not expired. */
  async function accept(manifestText: string, sig: string | undefined, seenSerial: number): Promise<Manifest> {
    if (o.publicKey) {
      if (!sig || !(await verify(o.publicKey, new TextEncoder().encode(manifestText), sig.trim()))) throw new Error('manifest signature does not verify');
    } else if (!o.allowUnsigned) {
      throw new Error('no public key to check the dataset against (set publicKey, or allowUnsigned for development)');
    }
    const m: unknown = JSON.parse(manifestText);
    if (!isManifest(m)) throw new Error('not a schema 1 snapshot manifest');
    if (m.serial < seenSerial) throw new Error(`manifest serial ${m.serial} is older than ${seenSerial}`);
    if (new Date(m.expires_at).getTime() <= now()) throw new Error('the dataset has expired');
    return m;
  }

  async function snapshotOf(m: Manifest, text: string): Promise<Snapshot> {
    if ((await textSha(text)) !== m.snapshot.sha256) throw new Error('snapshot hash differs from the manifest');
    const s = JSON.parse(text) as Snapshot;
    if (s.schema !== 1 || !Array.isArray(s.findings) || !Array.isArray(s.variants)) throw new Error('not a schema 1 snapshot');
    return s;
  }

  async function fromStorage(): Promise<void> {
    if (loaded || !o.storage) return;
    const [mt, sig, st] = await Promise.all([o.storage.get('pqr.manifest'), o.storage.get('pqr.sig'), o.storage.get('pqr.snapshot')]);
    if (!mt || !st) return;
    const m = await accept(mt, sig ?? undefined, 0);
    loaded = { manifest: m, snapshot: await snapshotOf(m, st), checkedAt: 0 };
  }

  async function doRefresh(): Promise<void> {
    const seen = Math.max(loaded?.manifest.serial ?? 0, Number((await o.storage?.get('pqr.serial')) ?? 0) || 0);
    const mt = await (await get(f, join(o.base, '/v1/manifest.json'), 10_000)).text();
    const sig = o.publicKey ? await (await get(f, join(o.base, '/v1/manifest.json.sig'), 10_000)).text() : undefined;
    const m = await accept(mt, sig, seen);
    if (loaded && loaded.manifest.version === m.version) {
      loaded = { ...loaded, manifest: m, checkedAt: now() };
    } else {
      const st = await (await get(f, join(o.base, '/v1/data/' + encodeURIComponent(m.snapshot.path)), 60_000)).text();
      loaded = { manifest: m, snapshot: await snapshotOf(m, st), checkedAt: now() };
      if (o.storage) {
        await o.storage.set('pqr.snapshot', st);
        await o.storage.set('pqr.manifest', mt);
        if (sig) await o.storage.set('pqr.sig', sig);
      }
    }
    await o.storage?.set('pqr.serial', String(m.serial));
    lastError = undefined;
  }

  function refresh(): Promise<void> {
    refreshing ??= doRefresh()
      .catch((e: unknown) => {
        lastError = e instanceof Error ? e.message : String(e);
      })
      .finally(() => {
        refreshing = undefined;
      });
    return refreshing;
  }

  /** The snapshot to answer from now; a refresh runs in the background when it is due. */
  async function current(deadline: number): Promise<Loaded | undefined> {
    if (!loaded) await fromStorage().catch((e: unknown) => (lastError = e instanceof Error ? e.message : String(e)));
    if (!loaded || now() - loaded.checkedAt > refreshMs) {
      const r = refresh();
      if (!loaded) await Promise.race([r, new Promise((res) => setTimeout(res, Math.max(0, deadline - now())))]);
    }
    return loaded;
  }

  function capped(r: Report): Report {
    const max = o.maxLevel ? LEVELS.indexOf(o.maxLevel) : 0;
    const alerts = r.alerts
      .filter((a) => !o.surfaces || o.surfaces.includes(a.surface))
      .map((a) => (LEVELS.indexOf(a.level) < max ? { ...a, level: LEVELS[max] } : a));
    const verdict = r.status === 'ok' ? (alerts.map((a) => a.level).sort((x, y) => LEVELS.indexOf(x) - LEVELS.indexOf(y))[0] ?? 'none') : undefined;
    return { ...r, alerts, ...(verdict ? { verdict } : {}) };
  }

  async function check(req: CheckRequest): Promise<Result> {
    const deadline = now() + timeoutMs;
    try {
      if (o.mode === 'api') {
        const r = await (await get(f, join(o.base, '/v1/check'), timeoutMs, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(req) })).json();
        return isReport(r) ? capped(r) : unavailable('the server answered something that is not a report');
      }
      const l = await current(deadline);
      if (!l) return unavailable(lastError ?? 'no dataset yet');
      if (new Date(l.manifest.expires_at).getTime() <= now()) {
        void refresh();
        return unavailable('the dataset has expired');
      }
      return capped(await decide(l.snapshot, l.manifest.version, req, textSha));
    } catch (e) {
      if (e instanceof BadRequest) return unavailable(`bad request: ${e.message}`);
      return unavailable(e instanceof Error ? e.message : String(e));
    }
  }

  return {
    check,
    checkAccount: (account, x) => check({ chain_id: x?.chainId, account, intent: 'view', holdings: x?.holdings, approved: x?.approved }),
    checkAccounts: (accounts, x) => Promise.all(accounts.map((account) => check({ chain_id: x?.chainId, account, intent: 'view', holdings: x?.holdings, approved: x?.approved }))),
    checkTransaction: (account, tx, x) => check({ chain_id: x?.chainId, account, intent: 'transact', tx, holdings: x?.holdings }),
    checkTypedData: (account, typedData, x) => check({ chain_id: x?.chainId, account, intent: 'sign', typed_data: typedDataRef(typedData, account.address) }),
    checkMigration: (account, x) =>
      check({ chain_id: x?.chainId, account, intent: 'migrate', holdings: x?.holdings, approved: x?.approved, ...(x?.destination ? { migration: { delegate: x.destination } } : {}) }),
    refresh,
    status: () => ({ version: loaded?.manifest.version, serial: loaded?.manifest.serial, expires_at: loaded?.manifest.expires_at, error: lastError }),
  };
}
