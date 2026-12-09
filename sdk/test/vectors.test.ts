// The SDK's decision equals the server's on every case of spec/vectors.json (expectations written by
// `UPDATE_VECTORS=1 cargo test --test vectors`).
import { expect, test } from 'bun:test';
import { BadRequest, decide, type Snapshot } from '../src/lookup';

const root = new URL('../../spec/', import.meta.url);
const dir = new URL('fixture/data/current/', root);
const manifest = JSON.parse(await Bun.file(new URL('manifest.json', dir)).text());
const snapshot: Snapshot = JSON.parse(await Bun.file(new URL(manifest.snapshot.path, dir)).text());
const cases: { name: string; request: never; expect: Record<string, unknown> }[] = JSON.parse(await Bun.file(new URL('vectors.json', root)).text());

const sha = async (t: string) =>
  [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t)))].map((b) => b.toString(16).padStart(2, '0')).join('');

for (const c of cases) {
  test(c.name, async () => {
    if ('error' in c.expect) {
      await expect(decide(snapshot, manifest.version, c.request, sha)).rejects.toBeInstanceOf(BadRequest);
    } else {
      expect(await decide(snapshot, manifest.version, c.request, sha)).toEqual(c.expect as never);
    }
  });
}
