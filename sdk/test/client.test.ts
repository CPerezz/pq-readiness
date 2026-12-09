// The client's promises to a wallet: it never throws and never waits past its timeout; it accepts only a signed,
// unexpired dataset whose serial does not go back; it answers from the snapshot it holds when the network fails.
import { expect, test } from 'bun:test';
import { createClient, FOOTER, learnMoreUrl, resolve, typedDataRef, type Storage } from '../src/index';

const root = new URL('../../spec/', import.meta.url);
const dir = new URL('fixture/data/current/', root);
const manifestText = await Bun.file(new URL('manifest.json', dir)).text();
const sig = await Bun.file(new URL('manifest.json.sig', dir)).text();
const manifest = JSON.parse(manifestText);
const snapshotText = await Bun.file(new URL(manifest.snapshot.path, dir)).text();
const publicKey = (await Bun.file(new URL('test-signing.pub', root)).text()).trim();
const built = new Date(manifest.built_at).getTime();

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
  '/v1/manifest.json': manifestText,
  '/v1/manifest.json.sig': sig,
  [`/v1/data/${manifest.snapshot.path}`]: snapshotText,
};

const client = (files: Files, extra: Partial<Parameters<typeof createClient>[0]> = {}) =>
  createClient({ base: 'https://pq.test', publicKey, fetch: server(files).f, now: () => built + 1000, ...extra });

test('answers from a signed snapshot', async () => {
  const r = await client(good).checkAccount(signer);
  expect(r.status).toBe('ok');
  expect(r.alerts.map((a) => a.rule)).toEqual(['party-notice']);
});

test('refuses a manifest whose signature does not verify', async () => {
  const tampered = manifestText.replace('"serial": ', '"serial": 1');
  const r = await client({ ...good, '/v1/manifest.json': tampered }).checkAccount(signer);
  expect(r.status).toBe('unavailable');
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
  const r = await createClient({ base: 'https://pq.test', publicKey, fetch: server({ '/v1/manifest.json': hang }).f, timeoutMs: 200 }).checkAccount(signer);
  expect(r.status).toBe('unavailable');
  expect(Date.now() - t0).toBeLessThan(1000);
  const api = await createClient({ base: 'https://pq.test', mode: 'api', fetch: server({ '/v1/check': hang }).f, timeoutMs: 200 }).checkAccount(signer);
  expect(api.status).toBe('unavailable');
});

test('keeps answering from the snapshot it holds when a refresh fails', async () => {
  let up = true;
  const files: Files = Object.fromEntries(Object.entries(good).map(([k, v]) => [k, () => (up ? new Response(v as string) : new Response('down', { status: 503 }))]));
  let t = built + 1000;
  const c = createClient({ base: 'https://pq.test', publicKey, fetch: server(files).f, now: () => t, refreshMs: 1000 });
  expect((await c.checkAccount(signer)).status).toBe('ok');
  up = false;
  t += 5000;
  expect((await c.checkAccount(signer)).status).toBe('ok');
  await c.refresh();
  expect(c.status().error).toContain('503');
  expect((await c.checkAccount(signer)).status).toBe('ok');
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
  const del = await resolve(provider('0xef0100' + d), '0x' + '11'.repeat(20));
  expect(del.state).toBe('delegated');
  expect(del.delegate).toBe('0x' + d);
  expect(del.code_hashes).toEqual([hash]);
  expect((await resolve(provider('0xef0101' + d), '0x' + '11'.repeat(20))).state).toBe('key-off');
  expect((await resolve(provider('0xef01018141'), '0x' + '11'.repeat(20))).state).toBe('keyed');
  const proxy = await resolve(provider('0x6080', { '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc': impl }), '0x' + '22'.repeat(20));
  expect(proxy.state).toBe('contract');
  expect(proxy.running).toEqual(['0x41675c099f32341bf84bfc5382af534df5c7461a']);
  const broken = await resolve({ request: async () => { throw new Error('rpc down'); } }, '0x' + '33'.repeat(20));
  expect(broken.state).toBe('unknown');
});

test('typed data: the verifying contract and the addresses of the message, never the account itself', () => {
  const me = '0x' + '11'.repeat(20);
  const r = typedDataRef(JSON.stringify({ domain: { verifyingContract: '0x6B175474E89094C44Da98b954EedeAC495271d0F' }, message: { holder: me, spender: '0x' + '22'.repeat(20), nested: { x: ['0x' + '33'.repeat(20)] } } }), me);
  expect(r).toEqual({ verifying_contract: '0x6b175474e89094c44da98b954eedeac495271d0f', addresses: ['0x' + '22'.repeat(20), '0x' + '33'.repeat(20)] });
  expect(typedDataRef('not json')).toEqual({});
});

test('links point at the pinned registry origin only', () => {
  expect(learnMoreUrl({ address: '0xCE172CE1F20EC0B3728C9965470EAF994A03557A' })).toBe('https://ethereum.github.io/pq-chain-analysis/#0xce172ce1f20ec0b3728c9965470eaf994a03557a');
  expect(learnMoreUrl({ address: 'javascript:alert(1)' })).toBe('https://ethereum.github.io/pq-chain-analysis/');
  expect(FOOTER).toContain('Nobody from this effort will ask');
});
