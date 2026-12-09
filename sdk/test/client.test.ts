// The client's promises to a wallet: it never throws and never waits past its timeout; it accepts only a signed,
// unexpired dataset whose serial does not go back; it answers from the snapshot it holds when the network fails.
import { expect, test } from 'bun:test';
import { createClient, type ClientOptions, type Finding, FOOTER, learnMoreUrl, provenance, REPORT_URL, reportUrl, resolve, typedDataRef, type Storage } from '../src/index';

const root = new URL('../../spec/', import.meta.url);
const dir = new URL('fixture/data/current/', root);
const envelopeText = await Bun.file(new URL('manifest.signed.json', dir)).text();
const manifestText: string = JSON.parse(envelopeText).manifest;
const manifest = JSON.parse(manifestText);
const snapshotText = await Bun.file(new URL(manifest.snapshot.path, dir)).text();
const publicKey = (await Bun.file(new URL('test-signing.pub', root)).text()).trim();
const built = new Date(manifest.built_at).getTime();

// The fixture's test key, to sign releases the tests make up (a reissue, a rollback).
const b64url = (b: Uint8Array) => Buffer.from(b).toString('base64url');
const fromHex = (h: string) => Uint8Array.from(Buffer.from(h.trim(), 'hex'));
const seed = await Bun.file(new URL('test-signing.key', root)).text();
const signingKey = await crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'Ed25519', d: b64url(fromHex(seed)), x: b64url(fromHex(publicKey)) }, { name: 'Ed25519' }, false, ['sign']);
const sha = async (t: string) => Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t))).toString('hex');
async function release(changes: Record<string, unknown>, snapshot = snapshotText) {
  const digest = await sha(snapshot);
  const m = { ...manifest, version: digest.slice(0, 16), snapshot: { path: `snapshot.${digest.slice(0, 16)}.json`, sha256: digest, bytes: snapshot.length }, ...changes };
  const text = JSON.stringify(m);
  const sig = Buffer.from(await crypto.subtle.sign({ name: 'Ed25519' }, signingKey, new TextEncoder().encode(text))).toString('hex');
  return { m, files: { '/v1/manifest.signed.json': JSON.stringify({ manifest: text, sigs: [{ key: publicKey, sig }] }), [`/v1/data/${m.snapshot.path}`]: snapshot } as Files };
}

const signer = { address: '0x8c4d6660946b028860f5e01fc60fea18ef3bbdff', state: 'eoa' as const };

type Files = Record<string, string | (() => Response | Promise<Response>)>;
function server(files: Files) {
  const calls: string[] = [];
  const f = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = new URL(String(input)).pathname;
    calls.push(path);
    const body = files[path];
    if (body === undefined) return new Response('not found', { status: 404 });
    if (typeof body === 'function') {
      const signal = init?.signal;
      return await Promise.race([
        body(),
        new Promise<Response>((_, reject) => signal?.addEventListener('abort', () => reject(new Error('aborted')))),
      ]);
    }
    return new Response(body);
  }) as typeof fetch;
  return { f, calls };
}

const good: Files = {
  '/v1/manifest.signed.json': envelopeText,
  [`/v1/data/${manifest.snapshot.path}`]: snapshotText,
};

const client = (files: Files, extra: Partial<ClientOptions> = {}) =>
  createClient({ base: 'https://pq.test', publicKeys: [publicKey], fetch: server(files).f, now: () => built + 1000, ...extra });

test('answers from a signed snapshot', async () => {
  const r = await client(good).checkAccount(signer);
  expect(r.status).toBe('ok');
  expect(r.alerts.map((a) => a.rule)).toEqual(['party-notice']);
});

test('refuses a manifest whose signature does not verify', async () => {
  const env = JSON.parse(envelopeText);
  const tampered = JSON.stringify({ ...env, manifest: manifestText.replace('"serial": ', '"serial": 1') });
  const r = await client({ ...good, '/v1/manifest.signed.json': tampered }).checkAccount(signer);
  expect(r.status).toBe('unavailable');
});

test('a host that sends headers and then stalls, or sends without end, costs a bounded wait', async () => {
  const stalled = () => new Response(new ReadableStream({ start: (c) => c.enqueue(new TextEncoder().encode('{"schema":')) }));
  const t0 = Date.now();
  const api = await createClient({ base: 'https://pq.test', mode: 'api', fetch: server({ '/v1/check': stalled }).f, timeoutMs: 200 }).checkAccount(signer);
  expect(api.status).toBe('unavailable');
  expect(Date.now() - t0).toBeLessThan(1000);
  const endless = () =>
    new Response(new ReadableStream({ pull: (c) => c.enqueue(new Uint8Array(65536)) }));
  const c = createClient({ base: 'https://pq.test', publicKeys: [publicKey], fetch: server({ '/v1/manifest.signed.json': endless }).f, timeoutMs: 200 });
  expect((await c.checkAccount(signer)).status).toBe('unavailable');
  await c.refresh();
  expect(c.status().error).toContain('more than');
});

test('a release that claims more than 30 days of life is refused', async () => {
  const long = await release({ serial: manifest.serial + 1, expires_at: new Date(built + 40 * 86_400_000).toISOString() });
  const r = await client(long.files).checkAccount(signer);
  expect(r.status === 'unavailable' && r.reason).toContain('30 days');
});

test('a storage read that never answers costs one wait, not every later refresh', async () => {
  let calls = 0;
  const storage: Storage = { get: (k) => (calls++ === 0 ? new Promise(() => {}) : Promise.resolve(undefined)), set: async () => {} };
  const srv = server(good);
  const c = createClient({ base: 'https://pq.test', publicKeys: [publicKey], fetch: srv.f, now: () => built + 1000, storage, timeoutMs: 100 });
  await c.refresh();
  expect(srv.calls.some((p) => p.endsWith('manifest.signed.json'))).toBe(true);
  expect((await c.checkAccount(signer)).status).toBe('ok');
}, 10_000);

test('a cold refresh at wake-up restores the stored snapshot and asks the network only when it is due', async () => {
  const mem = new Map<string, string>();
  const storage: Storage = { get: async (k) => mem.get(k), set: async (k, v) => void mem.set(k, v) };
  await client(good, { storage }).checkAccount(signer);
  const srv = server(good);
  const c = createClient({ base: 'https://pq.test', publicKeys: [publicKey], fetch: srv.f, now: () => built + 2000, storage });
  await c.refresh();
  expect(srv.calls).toEqual([]);
  expect(c.status().version).toBe(manifest.version);
});

test('without any snapshot, a failing host is asked again only after the backoff', async () => {
  const srv = server({ '/v1/manifest.signed.json': () => new Response('down', { status: 503 }) });
  let t = built;
  const c = createClient({ base: 'https://pq.test', publicKeys: [publicKey], fetch: srv.f, now: () => t, timeoutMs: 100 });
  for (let i = 0; i < 10; i++) {
    expect((await c.checkAccount(signer)).status).toBe('unavailable');
    t += 1000;
  }
  expect(srv.calls.length).toBe(1);
  t += 300_000;
  await c.checkAccount(signer);
  expect(srv.calls.length).toBe(2);
});

test('provenance covers every finding of a folded alert', () => {
  const card = (id: string, reviews: number) => ({ id, as_of: '2026-11-18', evidence: { reviews, by: ['ai-assisted'] } }) as unknown as Finding;
  const findings = { a: card('a', 2), b: card('b', 0), c: card('c', 0) };
  expect(provenance({ finding: 'a', also: ['b', 'c'] }, findings)).toBe('State of 2026-11-18, written with AI assistance, 2 of 3 not independently reviewed.');
  // Reported and reviewed only with AI assistance: the review is said to be one too.
  expect(provenance({ finding: 'a' }, findings)).toBe('State of 2026-11-18, written with AI assistance, checked by a second AI-assisted pass.');
  const team = { ...card('d', 1), evidence: { reviews: 1, by: ['ai-assisted', 'project-team'] } } as Finding;
  expect(provenance({ finding: 'd' }, { d: team })).toBe('State of 2026-11-18, written with AI assistance, reviewed.');
  expect(provenance({ finding: 'b' }, findings)).toBe('State of 2026-11-18, written with AI assistance, not independently reviewed.');
  // A curated finding says who keeps it, since the registry does not list it.
  expect(provenance({ finding: 'e' }, { e: { ...card('e', 2), curated: true } })).toBe('State of 2026-11-18, written with AI assistance, checked by a second AI-assisted pass, kept by pq-readiness.');
});

test('accepts a manifest signed by any pinned key (key rotation)', async () => {
  const r = await client(good, { publicKeys: ['00'.repeat(32), publicKey] }).checkAccount(signer);
  expect(r.status).toBe('ok');
});

test('refuses an unsigned dataset without a key unless told otherwise', async () => {
  const r = await createClient({ base: 'https://pq.test', fetch: server(good).f, now: () => built }).checkAccount(signer);
  expect(r.status).toBe('unavailable');
  const dev = await createClient({ base: 'https://pq.test', fetch: server(good).f, now: () => built, allowUnsigned: true }).checkAccount(signer);
  expect(dev.status).toBe('ok');
});

test('refuses a snapshot whose hash differs from the manifest', async () => {
  const r = await client({ ...good, [`/v1/data/${manifest.snapshot.path}`]: snapshotText.replace('Orderly', 'Orderlx') }).checkAccount(signer);
  expect(r.status).toBe('unavailable');
});

test('treats an expired dataset as unavailable', async () => {
  const r = await client(good, { now: () => new Date(manifest.expires_at).getTime() + 1 }).checkAccount(signer);
  expect(r.status).toBe('unavailable');
});

test('refuses a serial lower than one it has seen', async () => {
  const mem = new Map<string, string>([['pqr.serial', String(manifest.serial + 1)]]);
  const storage: Storage = { get: async (k) => mem.get(k), set: async (k, v) => void mem.set(k, v) };
  const r = await client(good, { storage }).checkAccount(signer);
  expect(r.status).toBe('unavailable');
});

test('resolves within its timeout when the network hangs, and never throws', async () => {
  const hang = () => new Promise<Response>(() => {});
  const t0 = Date.now();
  const r = await createClient({ base: 'https://pq.test', publicKeys: [publicKey], fetch: server({ '/v1/manifest.signed.json': hang }).f, timeoutMs: 200 }).checkAccount(signer);
  expect(r.status).toBe('unavailable');
  expect(Date.now() - t0).toBeLessThan(1000);
  const stuck: Storage = { get: () => new Promise(() => {}), set: async () => {} };
  const t1 = Date.now();
  const s = await createClient({ base: 'https://pq.test', publicKeys: [publicKey], fetch: server({ '/v1/manifest.signed.json': hang }).f, storage: stuck, timeoutMs: 200 }).checkAccount(signer);
  expect(s.status).toBe('unavailable');
  expect(Date.now() - t1).toBeLessThan(1000);
  const t2 = Date.now();
  expect((await resolve({ request: hang }, '0x' + '44'.repeat(20), { timeoutMs: 200 })).state).toBe('unknown');
  expect(Date.now() - t2).toBeLessThan(1000);
  const api = await createClient({ base: 'https://pq.test', mode: 'api', fetch: server({ '/v1/check': hang }).f, timeoutMs: 200 }).checkAccount(signer);
  expect(api.status).toBe('unavailable');
});

test('keeps answering from the snapshot it holds when a refresh fails', async () => {
  let up = true;
  const files: Files = Object.fromEntries(Object.entries(good).map(([k, v]) => [k, () => (up ? new Response(v as string) : new Response('down', { status: 503 }))]));
  let t = built + 1000;
  const c = createClient({ base: 'https://pq.test', publicKeys: [publicKey], fetch: server(files).f, now: () => t, refreshMs: 1000 });
  expect((await c.checkAccount(signer)).status).toBe('ok');
  up = false;
  t += 5000;
  expect((await c.checkAccount(signer)).status).toBe('ok');
  await c.refresh();
  expect(c.status().error).toContain('503');
  expect((await c.checkAccount(signer)).status).toBe('ok');
});

test('after a failed refresh it waits before trying again, and restores the snapshot once for many checks', async () => {
  let up = true;
  const files: Files = Object.fromEntries(Object.entries(good).map(([k, v]) => [k, () => (up ? new Response(v as string) : new Response('down', { status: 503 }))]));
  const srv = server(files);
  let t = built + 1000;
  const mem = new Map<string, string>();
  let reads = 0;
  const storage: Storage = { get: async (k) => (reads++, mem.get(k)), set: async (k, v) => void mem.set(k, v) };
  await createClient({ base: 'https://pq.test', publicKeys: [publicKey], fetch: srv.f, now: () => t, storage }).checkAccount(signer);
  up = false;
  t += 86_400_000 + 1;
  const c = createClient({ base: 'https://pq.test', publicKeys: [publicKey], fetch: srv.f, now: () => t, storage });
  reads = 0;
  srv.calls.length = 0;
  const all = await Promise.all(Array.from({ length: 20 }, () => c.checkAccount(signer)));
  expect(all.every((r) => r.status === 'ok')).toBe(true);
  expect(reads).toBeLessThanOrEqual(4);
  const manifests = () => srv.calls.filter((p) => p.endsWith('manifest.signed.json')).length;
  await new Promise((r) => setTimeout(r, 20));
  for (let i = 0; i < 10; i++) await c.checkAccount(signer);
  expect(manifests()).toBe(1);
  t += 300_001;
  await c.checkAccount(signer);
  expect(manifests()).toBe(2);
});

test('a rollback published as a reissue reaches a client that saw the later release', async () => {
  const b = await release({ serial: manifest.serial + 1 }, snapshotText.replaceAll('Nothing to do today.', 'Nothing to do yet.'));
  const back = await release({ serial: manifest.serial + 2 });
  let files: Files = good;
  let t = built + 1000;
  const c = createClient({ base: 'https://pq.test', publicKeys: [publicKey], fetch: ((i: RequestInfo | URL, init?: RequestInit) => server(files).f(i, init)) as typeof fetch, now: () => t, refreshMs: 1 });
  const action = async () => {
    const r = await c.checkAccount(signer);
    return r.status === 'ok' ? r.alerts[0].action : r.reason;
  };
  const a = await action();
  files = b.files;
  t += 10;
  await c.refresh();
  expect(await action()).toContain('Nothing to do yet.');
  files = back.files;
  t += 10;
  await c.refresh();
  expect(await action()).toBe(a);
  expect(c.status().serial).toBe(manifest.serial + 2);
});

test('an alert with a level, time frame or surface the client does not know is dropped, never promoted', async () => {
  const alert = { id: 'x:self', rev: '1', level: 'notice', when: 'now', surface: 'account', template: 't', params: {}, headline: 'h', body: 'b', action: 'a', rule: 'r', relation: { context: 'self', kind: 'contract', key: '0x' }, depends_on: [], finding: 'x' };
  const files: Files = { '/v1/check': () => new Response(JSON.stringify({ schema: 1, status: 'ok', verdict: 'critical', alerts: [alert, { ...alert, level: 'info', when: 'someday' }], findings: {}, dataset: {}, coverage: {} })) };
  const r = await createClient({ base: 'https://pq.test', mode: 'api', fetch: server(files).f }).checkAccount(signer);
  expect(r.status === 'ok' && [r.alerts, r.verdict]).toEqual([[], 'none']);
});

test('survives a restart from storage without the network', async () => {
  const mem = new Map<string, string>();
  const storage: Storage = { get: async (k) => mem.get(k), set: async (k, v) => void mem.set(k, v) };
  await client(good, { storage }).checkAccount(signer);
  const offline = await client({}, { storage }).checkAccount(signer);
  expect(offline.status).toBe('ok');
});

test('a malformed request is reported, not thrown', async () => {
  const r = await client(good).checkAccount({ address: '0x12' });
  expect(r.status).toBe('unavailable');
  expect(r.status === 'unavailable' && r.reason).toContain('bad request');
});

test('wallet caps: a maximum level and surfaces', async () => {
  const req = { account: signer, intent: 'migrate' as const };
  const full = await client(good).check(req);
  expect(full.alerts[0].level).toBe('warning');
  const capped = await client(good, { maxLevel: 'info' }).check(req);
  expect(capped.alerts[0].level).toBe('info');
  expect(capped.status === 'ok' && capped.verdict).toBe('info');
  const none = await client(good, { surfaces: ['signing'] }).check(req);
  expect(none.alerts).toEqual([]);
});

test('API mode posts the request and checks the answer', async () => {
  const files: Files = { '/v1/check': () => new Response(JSON.stringify({ schema: 1, status: 'ok', verdict: 'none', alerts: [], findings: {}, dataset: {}, coverage: {} })) };
  const ok = await createClient({ base: 'https://pq.test', mode: 'api', fetch: server(files).f }).checkAccount(signer);
  expect(ok.status).toBe('ok');
  const junk = await createClient({ base: 'https://pq.test', mode: 'api', fetch: server({ '/v1/check': 'hello' }).f }).checkAccount(signer);
  expect(junk.status).toBe('unavailable');
});

test('resolve reads delegation, key-off, proxies and code hashes through the provider', async () => {
  const d = '5a7fc11397e9a8ad41bf10bf13f22b0a63f96f6d';
  const impl = '0x' + '00'.repeat(12) + '41675c099f32341bf84bfc5382af534df5c7461a';
  const hash = '0x' + 'ab'.repeat(32);
  const provider = (code: string, slots: Record<string, string> = {}) => ({
    request: async ({ method, params }: { method: string; params?: unknown[] }) => {
      if (method === 'eth_getCode') return code;
      if (method === 'eth_getStorageAt') return slots[String((params as string[])[1])] ?? '0x' + '00'.repeat(32);
      if (method === 'eth_getProof') return { codeHash: hash };
      throw new Error(method);
    },
  });
  expect(await resolve(provider('0x'), '0xAA' + '00'.repeat(19))).toEqual({ address: '0xaa' + '00'.repeat(19), state: 'eoa' });
  // Short code is left for the decision to classify with the snapshot's indicator table.
  const del = await resolve(provider('0xef0100' + d), '0x' + '11'.repeat(20));
  expect([del.state, del.code, del.delegate, del.code_hashes]).toEqual([undefined, '0xef0100' + d, '0x' + d, [hash]]);
  const off = await resolve(provider('0xef0101' + d), '0x' + '11'.repeat(20));
  expect([off.state, off.delegate]).toEqual([undefined, '0x' + d]);
  expect((await resolve(provider('0xef01018141'), '0x' + '11'.repeat(20))).code).toBe('0xef01018141');
  const long = '0x6080' + '00'.repeat(40);
  const proxy = await resolve(provider(long, { '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc': impl }), '0x' + '22'.repeat(20));
  expect(proxy.state).toBe('contract');
  expect(proxy.running).toEqual(['0x41675c099f32341bf84bfc5382af534df5c7461a']);
  const broken = await resolve({ request: async () => { throw new Error('rpc down'); } }, '0x' + '33'.repeat(20));
  expect(broken.state).toBe('unknown');
  // Code read, proxy slots refused: still a contract.
  const partial = await resolve({ request: async ({ method }) => { if (method === 'eth_getCode') return long; throw new Error('refused'); } }, '0x' + '55'.repeat(20));
  expect(partial.state).toBe('contract');
  // With a keccak, code hashes come from the code itself, without eth_getProof.
  const k = await resolve({ request: async ({ method }) => { if (method === 'eth_getCode') return long; if (method === 'eth_getStorageAt') return '0x' + '00'.repeat(32); throw new Error(method); } }, '0x' + '66'.repeat(20), { keccak256: () => hash });
  expect(k.code_hashes).toEqual([hash]);
});

test('typed data: the verifying contract and the spenders or operators of the message, nothing else', () => {
  const me = '0x' + '11'.repeat(20);
  const r = typedDataRef(JSON.stringify({ domain: { verifyingContract: '0x6B175474E89094C44Da98b954EedeAC495271d0F' }, message: { holder: me, spender: '0x' + '22'.repeat(20), nested: { x: ['0x' + '33'.repeat(20)], operator: '0x' + '44'.repeat(20) }, zone: '0x' + '55'.repeat(20) } }), me);
  expect(r).toEqual({ verifying_contract: '0x6b175474e89094c44da98b954eedeac495271d0f', addresses: ['0x' + '22'.repeat(20), '0x' + '44'.repeat(20)] });
  expect(typedDataRef('not json')).toEqual({});
});

test('links point at the pinned registry origin only', () => {
  expect(learnMoreUrl({ address: '0xFD1E02B42694E845FBF28741E5CE9881507D9551' })).toBe('https://ethereum.github.io/pq-chain-analysis/#0xfd1e02b42694e845fbf28741e5ce9881507d9551');
  expect(learnMoreUrl({ address: '0xCE172CE1F20EC0B3728C9965470EAF994A03557A', curated: true })).toBe('https://github.com/CPerezz/pq-readiness/blob/main/curated/README.md#0xce172ce1f20ec0b3728c9965470eaf994a03557a');
  expect(learnMoreUrl({ address: 'javascript:alert(1)' })).toBe('https://ethereum.github.io/pq-chain-analysis/');
  expect(FOOTER).toContain('Nobody from this effort will ask');
  // Reports about notes that all come from curated findings go to this repository, not the registry.
  expect(reportUrl([{ curated: true }])).toBe('https://github.com/CPerezz/pq-readiness/issues');
  expect(reportUrl([{ curated: true }, {}])).toBe(REPORT_URL);
  expect(reportUrl([])).toBe(REPORT_URL);
});
