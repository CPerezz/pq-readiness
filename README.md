# pq-readiness

What the post-quantum findings registry ([ethereum/pq-chain-analysis](https://github.com/ethereum/pq-chain-analysis))
says about an address a wallet handles, a transaction or signature it is about to sign, or an account about to turn
its ECDSA key off: alerts a wallet can show as they are. Design and its review history: [DESIGN.md](DESIGN.md).

## For a wallet

```ts
import { createClient, resolve, FOOTER, learnMoreUrl } from '@pq-readiness/client';

const pq = createClient({ base: 'https://pq.example.org', publicKey: PINNED_ED25519_KEY, storage });

const account = await resolve(provider, address);                 // state, delegate, running code: your own RPC
const report = await pq.checkAccount(account, { holdings, approved }); // decided on the device
// before signing:
await pq.checkTransaction(account, { to, data, authorization_list });
await pq.checkTypedData(account, typedData);
// in your own "turn the key off" flow:
await pq.checkMigration(account, { holdings, destination });
```

Every call resolves within `timeoutMs` (default 1.5 s) with a report or `{ status: 'unavailable' }`; nothing
throws. A report has `alerts` (each with `level` critical/warning/info, `when`, `surface`, `headline`, `body`,
`action`, a stable `id` and a `rev` for dismissals, the `relation` that explains why this user sees it) and the
`findings` they cite. `verdict` is never a positive state. Render text as text; build links with `learnMoreUrl`;
show `FOOTER` under any list of alerts. Caps: `maxLevel`, `surfaces`.

Rules a wallet should keep (they are why the demo looks the way it does):

- A note never blocks a signature and never sits in the security engine's gate; it is a separate, grey-or-orange
  line labelled "Quantum readiness".
- Signing screens show only `surface: 'signing'` alerts (what the action reaches); the account's own notes live on
  the account view. `critical` exists only for the wallet's own "turn the key off" flow and for an account whose
  key is already off.
- No alert means nothing to show: never a green "safe" state. `unavailable` means "could not check", never "clear".
- Say why the user sees it (`relation`), the registry's own rating for the contract's team, and the state date.
- No buttons that sign, send or approve inside an alert; "Learn more" goes to the pinned registry origin only.
- Dismissals are stored by `id` and shown again when `rev` changes.

The SDK downloads one signed snapshot a day (about 1.8 MB gzipped today) and looks everything up locally: nothing
about the user leaves the device. `mode: 'api'` posts requests to the server instead.

## Running it

```
# 1. the registry's SQLite copy, with its own importer
uv run --with pyyaml python <registry>/tools/ingest.py <registry> registry.db
# 2. a snapshot, a diff against the published one; nothing is published yet
cargo run --release -- build --registry-db registry.db --rules rules.toml --out data \
  --families <registry>/studies/eip-8151-impact/results/code_family.csv.gz --links links.tsv
# 3. a person reads data/<version>/diff.json, then signs and publishes
cargo run --release -- keygen --out signing.key          # once; prints the public key wallets pin
cargo run --release -- publish --data data --version <version> --sign-key signing.key
# 4. serve (reloads data/current every 30 s; only verified datasets with --pubkey)
cargo run --release -- serve --data data --addr 0.0.0.0:8080 --pubkey <hex>
```

Endpoints: `POST /v1/check`, `GET /v1/health`, `GET /v1/manifest.json`, `GET /v1/manifest.json.sig`,
`GET /v1/data/<snapshot>`. The last three are static files any CDN or mirror can serve.

## Layout

| Path | What |
|---|---|
| `rules.toml` | Relevance rules, protocol-change caps, account-state indicators, every sentence users see |
| `links.tsv` | Curated links (contracts that rely on a finding's contract where no card check shows it) |
| `src/` | `build` (registry to snapshot), `compose` (request to report), `serve`, `sign`, `dataset` |
| `sdk/` | TypeScript client, zero dependencies: `resolve`, snapshot and API modes, the same lookup |
| `spec/` | Fixture dataset and `vectors.json`: expected reports both implementations must give |
| `demo/` | The Rabby integration demo |

## Checks

```
cargo test                      # unit tests, the builder's self-check, the vectors
cd sdk && bun test              # the SDK against the same vectors, and its network behaviour
sh spec/make-fixture.sh FULL.db CODE_FAMILY.csv.gz && UPDATE_VECTORS=1 cargo test --test vectors   # after a rules change: review the diff
```
