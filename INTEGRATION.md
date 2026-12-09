# Integrating pq-readiness

How to add the alerts to a wallet or an app, and how to run your own feed.

## The hosted feed

`https://cperezz.github.io/pq-readiness` serves the two files the SDK reads, signed with this key:

```
6b2ce7d76feb442b63fc782e2143286935b1c82f9073fa2d21fdf2ea5077a5bc
```

It follows the registry's `main`. Every 15 minutes [the feed workflow](.github/workflows/feed.yml) looks for a change
in the registry or in the rules, then rebuilds, signs and deploys, and it renews a release a week before it expires.
GitHub starts scheduled runs on a best-effort basis, so an update can come later; a missed run delays an update, and
the live release still has at least a week to run. CI publishes without a person reading the diff; each run's summary
says what changed. The key is a secret of this repository's Pages environment, read by one step of that workflow.
The feed has no `POST /v1/check`: for that, [run your own server](#run-it-yourself).

## Hook it into a wallet

**1. Add the SDK.** Build it from a checkout: ES modules and types, no runtime dependencies.

```sh
git clone https://github.com/CPerezz/pq-readiness && cd pq-readiness/sdk
npm install && npm pack     # builds dist/ and writes pq-readiness-client-0.1.0.tgz
```

Then `npm install /path/to/pq-readiness-client-0.1.0.tgz` in your wallet, or copy `sdk/dist/` into your tree as the
Rabby demo does.

**2. Create one client** where your background code starts.

```ts
import { createClient, resolve, whyText, learnMoreUrl, FOOTER } from '@pq-readiness/client';

const pq = createClient({
  base: 'https://cperezz.github.io/pq-readiness', // the hosted feed, or your own
  // pinned: a manifest signed by any other key is refused
  publicKeys: ['6b2ce7d76feb442b63fc782e2143286935b1c82f9073fa2d21fdf2ea5077a5bc'],
  storage: {                                  // any async store for strings
    get: async (key) => (await chrome.storage.local.get(key))[key],
    set: (key, value) => chrome.storage.local.set({ [key]: value }),
  },
});
void pq.refresh();                            // at start-up; downloads at most once a day
```

The snapshot is stored as one string of about 11 MB, so `chrome.storage.local` needs the `unlimitedStorage`
permission; IndexedDB or a file work as well.

**3. Ask at four moments.** `resolve` reads the account through your own RPC provider; every check then runs on the
device.

```ts
const account = await resolve(provider, address);         // state, delegate, code it runs

await pq.checkAccount(account, { holdings, approved });   // when the wallet opens
await pq.checkTransaction(account, { to, data });         // before signing a transaction
await pq.checkTypedData(account, typedData);              // before signing EIP-712 data
await pq.checkMigration(account, { holdings, approved }); // in your "turn the key off" flow
```

`provider` is your EIP-1193 provider (`{ request({ method, params }) }`). `holdings` and `approved` are the addresses
of the tokens the account holds and of the spenders it approved, as your wallet already lists them; both are
optional. Each call resolves within 1.5 s to `{ status: 'ok', alerts, findings, coverage }` or to
`{ status: 'unavailable', reason }`. Most answers carry no alert.

**4. Show the alerts.**

```ts
const report = await pq.checkTransaction(account, tx);
if (report.status !== 'ok') return;        // could not check: show nothing, never "clear"

for (const a of report.alerts.filter((a) => a.surface === 'signing')) {
  render({
    level: a.level,                        // 'critical' | 'warning' | 'info'
    when: a.when,                          // 'now' | 'before-key-off' | 'before-fork' | ...
    title: a.headline,                     // plain text, as are body and action
    text: a.body,
    todo: a.action,
    why: whyText(a, report.findings),      // "This transaction calls 0x12d6...b8fc, which ..."
    link: learnMoreUrl(report.findings[a.finding]),
    dismissKey: `${a.id}:${a.rev}`,        // a dismissal lasts until rev changes
  });
}
renderFooter(FOOTER);                      // the fixed line under every list of alerts
```

Five rules keep it safe to ship:

1. A note never blocks or delays a signature, and no button inside it signs, sends or approves.
2. No alert means nothing to show. Never a green "safe" state; `unavailable` means "could not check".
3. Render text as text. Build links with `learnMoreUrl` only, and show `FOOTER` under every list of alerts.
4. A signing screen shows only `surface: 'signing'` alerts. The account's own notes belong on the account view.
5. Colour by `level` in your own palette, never with your "safe" green or your "blocked" colour.

[sdk/README.md](sdk/README.md) has every option, the report's fields, the helpers, and how to
[test your UI](sdk/README.md#testing-your-ui) against every level. The Rabby patch is a complete integration to copy
from: one background service and one UI file.

## From any other language

Ask your own server ([Run it yourself](#run-it-yourself)) in one request. On the sample data:

```sh
curl -s http://127.0.0.1:8080/v1/check -H 'content-type: application/json' -d '{
  "account": { "address": "0x1111111111111111111111111111111111111111", "state": "eoa" },
  "tx": { "to": "0x12d66f87a04a9e220743712ce6d9bb1b5616b8fc" } }'
```

```json
{ "schema": 1, "status": "ok", "verdict": "warning",
  "alerts": [{
    "level": "warning", "when": "long-term", "surface": "signing",
    "headline": "This contract relies on a verifier a quantum computer could break, with no fix",
    "body": "Its verifier is Tornado Cash's contract at 0xce17...557a, which cannot be ...",
    "action": "If you deposit, plan to withdraw; do not keep funds here for the long term.",
    "id": "verifier-ce172ce1-forged-withdraw-proof:target:signing", "rev": "c4b6a879135c",
    "finding": "verifier-ce172ce1-forged-withdraw-proof" }],
  "findings": { "verifier-ce172ce1-forged-withdraw-proof": {
    "title": "Quantum-forged proofs could empty Tornado Cash pools that use this verifier",
    "severity": "CRITICAL", "curated": true, "...": "..." } },
  "coverage": { "state": "eoa", "state_unknown": false, "as_of": "2026-11-18" } }
```

(Shortened where `...` stands; [spec/README.md](spec/README.md) has every field.) The server sees the address and
nothing in its answer is signed. To keep what the SDK gives, fetch the hosted feed's two files and decide on the
device: that is one page to implement, [spec/README.md](spec/README.md), with 79 cases to pass in
`spec/vectors.json`.

## Run it yourself

The repository carries sample data (45 findings) and a test key that anyone can sign with:

```sh
cargo build --release && alias pqready=./target/release/pqready

pqready build --registry-db spec/fixture/registry.db --families spec/fixture/code_family.csv.gz \
  --curated curated/findings.sql --rules rules.toml --links links.tsv --facts facts.tsv --out data
PUB=$(cat spec/test-signing.pub)
pqready publish --data data --ack --sign-key spec/test-signing.key --pubkey $PUB
pqready serve --data data --pubkey $PUB       # http://127.0.0.1:8080
```

Point the SDK at `http://127.0.0.1:8080` with the contents of `spec/test-signing.pub` as its public key, or run the
`curl` above. One report without a server:

```sh
pqready check --data data --address 0xfd1e02b42694e845fbf28741e5ce9881507d9551 --state contract
```

For every finding, build from the registry and sign with your own key:

```sh
git clone https://github.com/ethereum/pq-chain-analysis registry
uv run --with pyyaml python registry/tools/ingest.py registry registry.db
pqready keygen --out signing.key              # once; prints the public key wallets pin
pqready build --registry-db registry.db --curated curated/findings.sql \
  --families registry/studies/eip-8151-impact/results/code_family.csv.gz \
  --rules rules.toml --links links.tsv --facts facts.tsv --out data
pqready publish --data data --sign-key signing.key --pubkey <public key>
```

`publish` takes the newest release. When the change needs a person to look, it stops and names the release's
`diff.json`; pass `--ack` once you have read it. The first publish always needs it, since everything is new.

A release expires after 14 days, so renew it at least weekly: build again, or when no finding changed run
`pqready reissue --data data`, which writes a new release of the live snapshot. Then publish with the same command.

Any static host can serve the two files of `data/current/` under `/v1/`; `pqready serve` adds `POST /v1/check` and
`GET /v1/health`. [The feed workflow](.github/workflows/feed.yml) does all of this on GitHub Pages: a fork that sets
its own `BASE`, `PUBKEY` and `PQREADY_FEED_KEY` secret serves its own feed.
[ARCHITECTURE.md](ARCHITECTURE.md#releases) covers hosting, rollback, key rotation and the key's safety.
