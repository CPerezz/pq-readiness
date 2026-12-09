/**
 * PQ readiness for wallets: what the post-quantum findings registry says about an account, a transaction, a
 * signature request, or an account about to turn its ECDSA key off.
 *
 *   const pq = createClient({ base: 'https://pq.example.org', publicKeys: [PINNED_KEY], storage });
 *   const account = await resolve(provider, address);          // state, delegate, running code: the wallet's RPC
 *   const report = await pq.checkAccount(account, { holdings }); // decided on the device
 *
 * Snapshot mode (the default) downloads one signed file a day and answers every question locally: nothing about the
 * user leaves the device and no network call sits on the signing path. API mode posts the request to the server,
 * and trusts it: nothing in an API answer is signed.
 * Zero dependencies. No call throws; every call resolves within `timeoutMs` with a report or `unavailable`.
 */
import { BadRequest, decide, type Indicator, type Snapshot } from './lookup.js';
import type { Account, Alert, CheckRequest, Finding, Level, Report, Result, Surface, Tx, TypedDataRef, Unavailable, When } from './types.js';

export * from './types.js';
export { addressArgs, decide, type Snapshot } from './lookup.js';

/** Shown under every list of alerts. Fixed here, not in data. */
export const FOOTER =
  'This is a read-only note built from public post-quantum findings. Nobody from this effort will ask for your keys, a signature, an approval or a transaction.';

/** The registry's public site. A wallet links findings from here (or, for a curated one, from `CURATED_PAGE`) only,
 * never from a URL that arrived in data. */
export const REGISTRY_ORIGIN = 'https://ethereum.github.io/pq-chain-analysis/';

/** The page of the findings this repository keeps itself, for contracts the registry does not list. */
export const CURATED_PAGE = 'https://github.com/CPerezz/pq-readiness/blob/main/curated/README.md';

export function learnMoreUrl(f: Pick<Finding, 'address' | 'curated'>, origin: string = REGISTRY_ORIGIN): string {
  const page = f.curated ? CURATED_PAGE : origin;
  return /^0x[0-9a-fA-F]{40}$/.test(f.address) ? `${page}#${f.address.toLowerCase()}` : page;
}

const shortAddress = (a: string) => (a.length > 13 ? `${a.slice(0, 6)}...${a.slice(-4)}` : a);

/**
 * Why this user sees the alert, from its relation, in one sentence a wallet can show under it. `labels` maps
 * addresses to the wallet's own names (token symbols).
 */
export function whyText(a: Pick<Alert, 'relation' | 'finding'>, findings: Record<string, Finding>, labels?: Record<string, string>): string {
  const f = findings[a.finding];
  const r = a.relation;
  const hash = /^0x[0-9a-f]{64}$/.test(r.key);
  const k = hash ? 'the code of a contract the registry lists' : shortAddress(r.key);
  const name = f?.project || shortAddress(f?.address || '');
  const label = (x: string) => (labels?.[x.toLowerCase()] ? `${labels[x.toLowerCase()]} (${shortAddress(x)})` : shortAddress(x));
  switch (r.context) {
    case 'self':
      if (r.kind === 'party') {
        if (r.role === 'fixer') return `This address can change ${name}.`;
        if (r.role === 'recent') return `This address signed the latest signature check on record at ${name}.`;
        return `This address is ${r.role === 'member' ? 'a committee member' : r.role === 'owner' ? 'an owner' : 'a signer'} that ${name} trusts.`;
      }
      return r.kind === 'runs' ? `This account runs ${hash ? k : `the code of ${k}`}.` : 'This address is the contract the registry lists.';
    case 'delegate':
      return `This account runs, or would run, ${hash ? k : `the logic at ${k}`}.`;
    case 'new_delegate':
      return `This transaction delegates this account to ${k}.`;
    case 'target':
      if (r.kind === 'component') return `This transaction calls ${k}, which relies on ${name}'s contract ${shortAddress(f?.address || '')}.`;
      return r.via === 'recipient' ? `This transaction sends to ${k}.` : `This transaction calls ${k}.`;
    case 'verifying':
      return `This signature is for ${k}.`;
    case 'approved':
      if (r.via === 'message') return `This signature lets ${k} spend for this account.`;
      return r.via ? `This transaction approves ${k}.` : `This account approved ${k}.`;
    case 'holding':
      return `This account holds ${label(r.key)}.`;
    default:
      return '';
  }
}

/** Where a user reports a note that looks wrong: the registry's public issues. */
export const REPORT_URL = 'https://github.com/ethereum/pq-chain-analysis/issues';

/** Where to report the notes of a list: this repository's issues when every one comes from a curated finding, which
 * the registry does not list; else `REPORT_URL`. */
export function reportUrl(findings: Pick<Finding, 'curated'>[]): string {
  return findings.length > 0 && findings.every((f) => f.curated) ? 'https://github.com/CPerezz/pq-readiness/issues' : REPORT_URL;
}

/**
 * How the cards behind an alert were made, over every card it covers (a folded line covers several): the state
 * date and the review, never the registry's severity, which rates the contract for its team, not the user. A curated
 * finding says who keeps it.
 */
export function provenance(a: Pick<Alert, 'finding' | 'also'>, findings: Record<string, Finding>): string {
  const cards = [a.finding, ...(a.also ?? [])].map((id) => findings[id]).filter((f): f is Finding => !!f);
  if (!cards.length) return '';
  const dates = [...new Set(cards.map((f) => f.as_of).filter(Boolean))].sort();
  const unreviewed = cards.filter((f) => !(f.evidence?.reviews > 0)).length;
  const ai = cards.some((f) => f.evidence?.by?.includes('ai-assisted'));
  // `by` covers who reported and who reviewed: all AI-assisted means the review was too.
  const aiOnly = cards.every((f) => f.evidence?.by?.length && f.evidence.by.every((b) => b === 'ai-assisted'));
  const state = dates.length ? `State of ${dates[dates.length - 1]}` : 'State date unknown';
  const made = ai ? 'written with AI assistance' : 'written by the registry';
  const review =
    unreviewed === 0 ? (aiOnly ? 'checked by a second AI-assisted pass' : 'reviewed') : unreviewed === cards.length ? (cards.length === 1 ? 'not independently reviewed' : 'none independently reviewed') : `${unreviewed} of ${cards.length} not independently reviewed`;
  const kept = cards.every((f) => f.curated) ? ', kept by pq-readiness' : '';
  return `${state}, ${made}, ${review}${kept}.`;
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
  /** Serves `/v1/manifest.signed.json`, `/v1/data/<snapshot>` and (API mode) `/v1/check`. */
  base: string;
  mode?: 'snapshot' | 'api';
  /** Ed25519 public keys (hex), any of which may sign the manifest: the current one and its successor. */
  publicKeys?: string[];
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
  /** The wallet's own "turn the key off" flow. `destination`: the logic the account will run, when it changes;
   * pass what `resolve` read for it, so a copy or a proxy of that logic is found too. */
  checkMigration(account: Account, o?: Extra & { destination?: string | Account }): Promise<Result>;
  refresh(): Promise<void>;
  status(): { version?: string; serial?: number; expires_at?: string; error?: string };
}

export interface Extra {
  holdings?: string[];
  approved?: string[];
  chainId?: number;
}

const LEVELS: Level[] = ['critical', 'warning', 'info'];
const WHENS: When[] = ['now', 'before-key-off', 'before-fork', 'long-term'];
const SURFACES: Surface[] = ['account', 'signing', 'migration'];
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
/** The first retry after a failed refresh; each further failure doubles it, up to `refreshMs`. */
const RETRY_MS = 300_000;
/** Upper bound of one refresh (manifest, snapshot, storage), so a stuck one never blocks the next. */
const REFRESH_MS = 90_000;
/** Largest envelope and API answer read; the snapshot's own limit is the size its signed manifest gives. */
const ENVELOPE_MAX = 64 * 1024;
const REPORT_MAX = 1024 * 1024;
/** Longest life a release may claim: a later expiry is refused (a wrong clock at build would freeze clients). */
const MAX_LIFE_MS = 30 * 86_400_000;
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const unhex = (s: string) => {
  const h = s.trim().replace(/^0x/, '');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
};
const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function unavailable(reason: string): Unavailable {
  return { status: 'unavailable', reason, alerts: [] };
}

async function webSha256(bytes: Uint8Array): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes as BufferSource)));
}

async function webVerify(publicKeyHex: string, msg: Uint8Array, signatureHex: string): Promise<boolean> {
  const key = await crypto.subtle.importKey('raw', unhex(publicKeyHex) as BufferSource, { name: 'Ed25519' }, false, ['verify']);
  return crypto.subtle.verify({ name: 'Ed25519' }, key, unhex(signatureHex) as BufferSource, msg as BufferSource);
}

/** Resolves to `fallback` once `ms` have passed, whatever `p` does. */
function within<T>(p: Promise<T>, ms: number, fallback: T): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([p, new Promise<T>((res) => (timer = setTimeout(() => res(fallback), Math.max(0, ms))))]).finally(() => timer !== undefined && clearTimeout(timer));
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

/**
 * The verifying contract of an EIP-712 request (`eth_signTypedData_v4`) and the spenders and operators it names
 * (fields `spender` and `operator`, at any depth): only those act for the account. Other addresses (tokens, zones,
 * receivers) are not looked up.
 */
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
    if (depth > 8 || !v || typeof v !== 'object') return;
    if (Array.isArray(v)) return v.slice(0, 64).forEach((x) => walk(x, depth + 1));
    for (const [k, x] of Object.entries(v).slice(0, 64)) {
      if (/^(spender|operator)$/i.test(k) && typeof x === 'string' && ADDRESS.test(x)) out.add(x.toLowerCase());
      else walk(x, depth + 1);
    }
  };
  walk(field(td, 'message'), 0);
  const vc = field(field(td, 'domain'), 'verifyingContract');
  const verifying = typeof vc === 'string' && ADDRESS.test(vc) ? vc.toLowerCase() : undefined;
  if (account) out.delete(account.toLowerCase());
  return { verifying_contract: verifying, addresses: [...out].slice(0, 32) };
}

// ---------------- reading an account through the wallet's own RPC ----------------

export interface Provider {
  request(a: { method: string; params?: unknown[] }): Promise<unknown>;
}

export interface ResolveOptions {
  /** Upper bound of the whole read. Default 3000 ms; past it the state is `unknown`. */
  timeoutMs?: number;
  /** Keccak-256 of 0x-hex bytes, as 0x-hex: code hashes are then computed from `eth_getCode`; without it they come
   * from `eth_getProof`, which some endpoints refuse. */
  keccak256?: (hex: string) => string;
}

const SLOT_IMPL = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const SLOT_BEACON = '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50';
const SLOT_ZOS = '0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036a5a723fd8ee048ed3f8c3';
/** Short code whose 20 bytes after the 3-byte prefix name a delegate. Which state such code means is read from the
 * snapshot's own indicator table when the report is decided, so a new indicator is a data update. */
const DELEGATING = ['0xef0100', '0xef0101'];

const slotAddress = (v: unknown) => {
  const s = typeof v === 'string' ? v.toLowerCase() : '';
  return /^0x0{24}[0-9a-f]{40}$/.test(s) && !/^0x0+$/.test(s) ? '0x' + s.slice(26) : undefined;
};

/**
 * The account and the code it runs, as the registry site's own live check reads them: an EIP-7702 or key-off
 * delegate, EIP-1167 clones, EIP-1967, beacon and zOS proxies, Safe proxies, one inner proxy hop, and the code
 * hashes of what runs. Code of at most 23 bytes is returned as `code` for the decision to classify. A failed read
 * of the code gives state `unknown`; a failed proxy read keeps what was read. Nothing throws.
 */
export async function resolve(provider: Provider, address: string, o: ResolveOptions = {}): Promise<Account> {
  const a = address.toLowerCase();
  const read = async (): Promise<Account> => {
    const rpc = (method: string, params: unknown[]) => provider.request({ method, params });
    const getCode = async (x: string) => String(await rpc('eth_getCode', [x, 'latest'])).toLowerCase();
    const code = await getCode(a);
    if (!/^0x([0-9a-f]{2})*$/.test(code)) return { address: a, state: 'unknown' };
    const size = (code.length - 2) / 2;
    if (size === 0) return { address: a, state: 'eoa' };
    const account: Account = { address: a };
    const running: string[] = [];
    // Only a delegate or a clone's target is followed one hop further (a proxy behind it), as the site does.
    let hop = false;
    if (size <= 23) {
      account.code = code;
      if (size === 23 && DELEGATING.some((p) => code.startsWith(p))) {
        account.delegate = '0x' + code.slice(8, 48);
        running.push(account.delegate);
        hop = true;
      }
    } else {
      account.state = 'contract';
      if (code.startsWith('0x363d3d373d3d3d363d73')) {
        running.push('0x' + code.slice(22, 62));
        hop = true;
      } else {
        const slot = (s: string) => rpc('eth_getStorageAt', [a, s, 'latest']).catch(() => undefined);
        const [impl, beacon, zos, slot0] = await Promise.all([slot(SLOT_IMPL), slot(SLOT_BEACON), slot(SLOT_ZOS), slot('0x0')]);
        const b = slotAddress(beacon);
        const target =
          slotAddress(impl) ??
          (b ? slotAddress(await rpc('eth_call', [{ to: b, data: '0x5c60da1b' }, 'latest']).catch(() => undefined)) : undefined) ??
          slotAddress(zos) ??
          (size < 1500 && code.includes('a619486e') ? slotAddress(slot0) : undefined);
        if (target) running.push(target);
      }
    }
    if (hop) {
      const inner = slotAddress(await rpc('eth_getStorageAt', [running[0], SLOT_IMPL, 'latest']).catch(() => undefined));
      if (inner && !running.includes(inner)) running.push(inner);
    }
    const others = running.filter((r) => r !== account.delegate);
    if (others.length) account.running = others;
    const hashed = [...(account.state === 'contract' ? [a] : []), ...running];
    const hashOf = async (x: string): Promise<unknown> => {
      if (o.keccak256) return o.keccak256(x === a ? code : await getCode(x));
      const p = await rpc('eth_getProof', [x, [], 'latest']);
      return p && typeof p === 'object' ? (p as Record<string, unknown>).codeHash : undefined;
    };
    const hashes = (await Promise.all(hashed.map((x) => hashOf(x).catch(() => undefined))))
      .filter((h): h is string => typeof h === 'string' && /^0x[0-9a-fA-F]{64}$/.test(h))
      .map((h) => h.toLowerCase());
    if (hashes.length) account.code_hashes = [...new Set(hashes)];
    return account;
  };
  return within(read().catch((): Account => ({ address: a, state: 'unknown' })), o.timeoutMs ?? 3000, { address: a, state: 'unknown' });
}

// ---------------- the client ----------------

class HttpError extends Error {
  constructor(msg: string, readonly status: number) {
    super(msg);
  }
}

/**
 * The body of `url` as text, within `ms` from the request to its last byte and at most `max` bytes: a host that
 * stalls or sends without end costs a bounded wait and bounded memory. AbortController rather than
 * AbortSignal.timeout, which some runtimes (React Native) lack.
 */
async function getText(f: typeof fetch, url: string, ms: number, max: number, init?: RequestInit): Promise<string> {
  const ctl = new AbortController();
  const timedOut = new Promise<never>((_, reject) => ctl.signal.addEventListener('abort', () => reject(new Error(`${url}: timed out`))));
  timedOut.catch(() => {});
  const timer = setTimeout(() => ctl.abort(), Math.max(1, ms));
  try {
    const r = await Promise.race([f(url, { ...init, signal: ctl.signal }), timedOut]);
    if (!r.ok) throw new HttpError(`${url}: ${r.status}`, r.status);
    if (Number(r.headers.get('content-length')) > max) throw new Error(`${url}: more than ${max} bytes`);
    if (!r.body) {
      const t = await Promise.race([r.text(), timedOut]);
      if (t.length > max) throw new Error(`${url}: more than ${max} bytes`);
      return t;
    }
    const reader = r.body.getReader();
    const chunks: Uint8Array[] = [];
    let n = 0;
    try {
      for (;;) {
        const { done, value } = await Promise.race([reader.read(), timedOut]);
        if (done) break;
        n += value.byteLength;
        if (n > max) throw new Error(`${url}: more than ${max} bytes`);
        chunks.push(value);
      }
    } catch (e) {
      reader.cancel().catch(() => {});
      throw e;
    }
    const all = new Uint8Array(n);
    let at = 0;
    for (const c of chunks) {
      all.set(c, at);
      at += c.byteLength;
    }
    return new TextDecoder().decode(all);
  } finally {
    clearTimeout(timer);
  }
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
  const keys = o.publicKeys ?? [];
  const textSha = async (t: string) => sha256(new TextEncoder().encode(t));
  let loaded: Loaded | undefined;
  let restoring: Promise<void> | undefined;
  let refreshing: Promise<void> | undefined;
  let lastError: string | undefined;
  let failures = 0;
  let retryAt = 0;

  /** Accepts an envelope (`{ manifest, sigs: [{ key, sig }] }`) only when a pinned key signed it (unless allowed
   * otherwise), its manifest not older than one seen and not expired. */
  async function accept(envelopeText: string, seenSerial: number): Promise<Manifest> {
    const env: unknown = JSON.parse(envelopeText);
    const text = env && typeof env === 'object' ? (env as Record<string, unknown>).manifest : undefined;
    const sigs = env && typeof env === 'object' ? (env as Record<string, unknown>).sigs : undefined;
    if (typeof text !== 'string') throw new Error('not a signed manifest');
    if (keys.length) {
      const bytes = new TextEncoder().encode(text);
      const list = (Array.isArray(sigs) ? sigs : []).map((x) => (x && typeof x === 'object' ? (x as Record<string, unknown>).sig : undefined)).filter((x): x is string => typeof x === 'string');
      const tries = list.flatMap((sig) => keys.map((k) => verify(k, bytes, sig.trim()).catch(() => false)));
      if (!(await Promise.all(tries)).some(Boolean)) throw new Error('manifest signature does not verify');
    } else if (!o.allowUnsigned) {
      throw new Error('no public key to check the dataset against (set publicKeys, or allowUnsigned for development)');
    }
    const m: unknown = JSON.parse(text);
    if (!isManifest(m)) throw new Error('not a schema 1 snapshot manifest');
    if (m.serial < seenSerial) throw new Error(`manifest serial ${m.serial} is older than ${seenSerial}`);
    const expires = new Date(m.expires_at).getTime();
    if (!(expires > now())) throw new Error('the dataset has expired');
    if (!(expires - new Date(m.built_at).getTime() <= MAX_LIFE_MS)) throw new Error('the dataset claims a life longer than 30 days');
    return m;
  }

  async function snapshotOf(m: Manifest, text: string): Promise<Snapshot> {
    if ((await textSha(text)) !== m.snapshot.sha256) throw new Error('snapshot hash differs from the manifest');
    const s = JSON.parse(text) as Snapshot;
    if (s.schema !== 1 || !Array.isArray(s.findings) || !Array.isArray(s.variants)) throw new Error('not a schema 1 snapshot');
    return s;
  }

  /** The stored snapshot, read once however many checks ask for it at the same time, within 2 s: a storage that
   * never answers costs one wait, not every later refresh. */
  function fromStorage(): Promise<void> {
    if (loaded || !o.storage) return Promise.resolve();
    const st = o.storage;
    restoring ??= within(
      (async () => {
        const [env, snap, checked] = await Promise.all([st.get('pqr.envelope'), st.get('pqr.snapshot'), st.get('pqr.checked')]);
        if (!env || !snap || loaded) return;
        const m = await accept(env, 0);
        loaded = { manifest: m, snapshot: await snapshotOf(m, snap), checkedAt: Number(checked) || 0 };
      })(),
      2000,
      undefined
    )
      .catch((e: unknown) => void (lastError = message(e)))
      .finally(() => (restoring = undefined));
    return restoring;
  }

  async function doRefresh(): Promise<void> {
    const stored = o.storage ? await within(o.storage.get('pqr.serial'), 2000, undefined) : undefined;
    const seen = Math.max(loaded?.manifest.serial ?? 0, Number(stored ?? 0) || 0);
    const env = await getText(f, join(o.base, '/v1/manifest.signed.json'), 10_000, ENVELOPE_MAX);
    const m = await accept(env, seen);
    if (loaded && loaded.manifest.snapshot.sha256 === m.snapshot.sha256) {
      loaded = { ...loaded, manifest: m, checkedAt: now() };
    } else {
      const st = await getText(f, join(o.base, '/v1/data/' + encodeURIComponent(m.snapshot.path)), 60_000, m.snapshot.bytes);
      loaded = { manifest: m, snapshot: await snapshotOf(m, st), checkedAt: now() };
      await o.storage?.set('pqr.snapshot', st);
    }
    await o.storage?.set('pqr.envelope', env);
    await o.storage?.set('pqr.serial', String(m.serial));
    await o.storage?.set('pqr.checked', String(loaded.checkedAt));
    lastError = undefined;
    failures = 0;
  }

  /** Brings the snapshot up to date: the stored one first, then the network when it is due (and not backing off
   * from a failure). Calling it at every wake-up costs nothing while the stored snapshot is fresh. */
  function refresh(): Promise<void> {
    refreshing ??= fromStorage()
      .then(() => {
        if (loaded && now() - loaded.checkedAt <= refreshMs) return;
        if (now() < retryAt) return;
        return within(doRefresh().then(() => true), REFRESH_MS, false).then((done) => {
          if (!done) throw new Error('refresh timed out');
        });
      })
      .catch((e: unknown) => {
        lastError = message(e);
        failures++;
        retryAt = now() + Math.min(refreshMs, RETRY_MS * 2 ** (failures - 1));
      })
      .finally(() => {
        refreshing = undefined;
      });
    return refreshing;
  }

  /** The snapshot to answer from by `deadline`; a refresh runs in the background when it is due. */
  async function current(deadline: number): Promise<Loaded | undefined> {
    if (!loaded) await within(fromStorage(), deadline - now(), undefined);
    const due = !loaded || now() - loaded.checkedAt > refreshMs;
    if (due && now() >= retryAt) {
      const r = refresh();
      if (!loaded) await within(r, deadline - now(), undefined);
    }
    return loaded;
  }

  /** The wallet's caps, and nothing this client does not know: an alert with an unknown level, time frame or
   * surface is dropped, never promoted. */
  function capped(r: Report): Report {
    const max = o.maxLevel ? LEVELS.indexOf(o.maxLevel) : 0;
    const alerts = r.alerts
      .filter((a) => LEVELS.includes(a.level) && WHENS.includes(a.when) && SURFACES.includes(a.surface))
      .filter((a) => !o.surfaces || o.surfaces.includes(a.surface))
      .map((a) => (LEVELS.indexOf(a.level) < max ? { ...a, level: LEVELS[max] } : a));
    const verdict = r.status === 'ok' ? (alerts.map((a) => a.level).sort((x, y) => LEVELS.indexOf(x) - LEVELS.indexOf(y))[0] ?? 'none') : undefined;
    return { ...r, alerts, ...(verdict ? { verdict } : {}) };
  }

  async function check(req: CheckRequest): Promise<Result> {
    const deadline = now() + timeoutMs;
    try {
      if (o.mode === 'api') {
        const text = await getText(f, join(o.base, '/v1/check'), timeoutMs, REPORT_MAX, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(req) });
        const r: unknown = JSON.parse(text);
        return isReport(r) ? capped(r) : unavailable('the server answered something that is not a report');
      }
      const l = await current(deadline);
      if (!l) return unavailable(lastError ?? 'no dataset yet');
      if (!(new Date(l.manifest.expires_at).getTime() > now())) {
        void refresh();
        return unavailable('the dataset has expired');
      }
      return capped(await decide(l.snapshot, l.manifest.version, req, textSha));
    } catch (e) {
      if (e instanceof BadRequest) return unavailable(`bad request: ${e.message}`);
      return unavailable(message(e));
    }
  }

  return {
    check,
    checkAccount: (account, x) => check({ chain_id: x?.chainId, account, intent: 'view', holdings: x?.holdings, approved: x?.approved }),
    checkAccounts: (accounts, x) => Promise.all(accounts.map((account) => check({ chain_id: x?.chainId, account, intent: 'view', holdings: x?.holdings, approved: x?.approved }))),
    checkTransaction: (account, tx, x) => check({ chain_id: x?.chainId, account, intent: 'transact', tx, holdings: x?.holdings }),
    checkTypedData: (account, typedData, x) => check({ chain_id: x?.chainId, account, intent: 'sign', typed_data: typedDataRef(typedData, account.address) }),
    checkMigration: (account, x) => {
      const d = x?.destination;
      const migration = typeof d === 'string' ? { delegate: d } : d ? { delegate: d.address, running: d.running, code_hashes: d.code_hashes } : undefined;
      return check({ chain_id: x?.chainId, account, intent: 'migrate', holdings: x?.holdings, approved: x?.approved, ...(migration ? { migration } : {}) });
    },
    refresh,
    status: () => ({ version: loaded?.manifest.version, serial: loaded?.manifest.serial, expires_at: loaded?.manifest.expires_at, error: lastError }),
  };
}
