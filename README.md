# pq-readiness

Tells a wallet which post-quantum findings are linked to its user, and what the user can do about each one.

The [post-quantum findings registry](https://github.com/ethereum/pq-chain-analysis) lists the mainnet contracts that
would stop working or lock funds under proposed protocol changes (EIP-8151, a draft), and the ones a quantum computer
could forge. pq-readiness links those findings to what a wallet already knows: the account and the code it runs, the
contracts that trust its key, the tokens it holds, the transaction or message it is about to sign. It returns alerts
ready to show: a level, a time frame, a headline and one action.

- **Private.** The wallet downloads one signed snapshot a day (1.3 MB gzipped) and decides on the device. No
  address leaves it.
- **Never in the way.** No call throws or blocks. When anything fails, the answer is "could not check".
- **Small.** A TypeScript SDK with no dependencies, or one HTTP request from any language.

> **Status: prototype.** Nobody hosts a dataset yet, so you [run your own](#run-it-yourself). EIP-8151 is a draft:
> every alert that depends on it is a preview and says "would".

## What a wallet can show

[Rabby](https://github.com/RabbyHub/Rabby) with the SDK added, on real mainnet accounts. The whole change is one patch
([demo/](demo/)). A [one-minute video](demo/pq-readiness-demo.mp4) shows them in motion.

<table>
  <tr>
    <th width="33%">Opening the wallet</th>
    <th width="33%">Before signing</th>
    <th width="33%">Before turning the key off</th>
  </tr>
  <tr>
    <td valign="top"><img src="demo/shots/dash-vitalik.png" alt="A strip under the balance on Rabby's dashboard"></td>
    <td valign="top"><img src="demo/shots/sign-tornado.png" alt="A row on the signing screen of a deposit"></td>
    <td valign="top"><img src="demo/shots/migrate-vitalik.png" alt="The checklist before turning the key off"></td>
  </tr>
  <tr>
    <td valign="top">A strip when a finding is linked to the account: the logic its EIP-7702 delegation runs
      accepts only its own key, a contract trusts its key as signer or owner, its wallet contract would stop
      working.</td>
    <td valign="top">A row when the transaction reaches an affected contract, such as a deposit into a pool whose
      proof verifier can never be replaced (Tornado Cash, 0xbow).</td>
    <td valign="top">What to do first: move the tokens whose permits the old key could still sign, give the
      account's logic another key, have this key replaced where a contract stores it.</td>
  </tr>
</table>

A note opens to a picture of who is tied to what, when it matters and one thing to do
([screenshot](demo/shots/drawer-vitalik.png)). Nothing is shown when nothing applies, and nothing is ever
shown as "safe".

## Hook it into a wallet

**1. Add the SDK.** It is not on npm yet. Build it from a checkout: ES modules and types, no runtime dependencies.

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
  base: 'https://pq.example.org',             // the host that serves the signed snapshot
  publicKeys: ['<Ed25519 public key, hex>'],  // pinned: other signers are refused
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

Ask a server, which is one request:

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
    "severity": "CRITICAL", "...": "..." } },
  "coverage": { "state": "eoa", "state_unknown": false, "as_of": "2026-11-18" } }
```

(Shortened where `...` stands; [spec/README.md](spec/README.md) has every field.) The server sees the address and
nothing in its answer is signed. To keep what the SDK gives, fetch the two static files and decide on the device:
that is one page to implement, [spec/README.md](spec/README.md), with 79 cases to pass in `spec/vectors.json`.

## Run it yourself

The repository carries sample data (45 findings) and a test key that anyone can sign with:

```sh
cargo build --release && alias pqready=./target/release/pqready

pqready build --registry-db spec/fixture/registry.db --families spec/fixture/code_family.csv.gz \
  --rules rules.toml --links links.tsv --facts facts.tsv --out data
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
pqready build --registry-db registry.db \
  --families registry/studies/eip-8151-impact/results/code_family.csv.gz \
  --rules rules.toml --links links.tsv --facts facts.tsv --out data
pqready publish --data data --sign-key signing.key --pubkey <public key>
```

`publish` takes the newest release. When the change needs a person to look, it stops and names the release's
`diff.json`; pass `--ack` once you have read it. The first publish always needs it, since everything is new.

A release expires after 14 days, so renew it at least weekly: build again, or when no finding changed run
`pqready reissue --data data`, which writes a new release of the live snapshot. Then publish with the same command.

Any static host can serve the two files of `data/current/` under `/v1/`; `pqready serve` adds `POST /v1/check` and
`GET /v1/health`. [ARCHITECTURE.md](ARCHITECTURE.md#releases) covers hosting, rollback, key rotation and who should
hold the key.

## How it works

```mermaid
flowchart LR
  R["findings registry"] --> B["pqready build<br>links + rules.toml"]
  B --> P["pqready publish<br>a person signs the release"]
  P --> H["static host<br>or pqready serve"]
  H -- "signed snapshot, once a day" --> S["SDK in the wallet<br>decides on the device"]
  H -- "POST /v1/check" --> A["clients without the SDK"]
```

- **Build** links each finding to the addresses and code hashes it concerns (the contract, the logic an account
  delegates to, the keys a contract trusts, the pools that rely on a verifier) and resolves `rules.toml` into
  ready-made answers per link: which level, time frame and sentence, for which account state and intent.
- **Publish** signs the release with Ed25519 after a person has read what changed. Releases are never rewritten and
  carry a serial, so a rollback is a new release that clients accept.
- **The SDK** checks the signature and the hash, keeps the snapshot, and answers with set lookups. It holds no rule
  logic, so an old SDK cannot misread new rules. Every sentence is one of our templates with a few safe parameters;
  registry text travels as data and never enters a sentence.

[ARCHITECTURE.md](ARCHITECTURE.md) has the data model, every kind of alert, the failure modes and the security model.

## Limits

- The findings are the registry's: written with AI assistance from chain state read on 2026-11-18, and 8,364 of the
  9,340 have no second review (`provenance()` says which, per alert). A hand check found 76 of 93 alerts fully backed
  by their finding. Its causes were fixed and the check has not been repeated, so expect some that are not.
- EIP-8151 is a draft, and no account can turn its ECDSA key off on mainnet today.
- No alert is not a clearance. The registry does not cover every contract, and 74 findings about a stored signer
  name a key that `build` cannot link, so that key hears nothing.
- Ethereum mainnet only.
- Not decided: who hosts the dataset and holds its signing key, and two questions about what to show
  ([ARCHITECTURE.md](ARCHITECTURE.md#open-decisions)).

An alert that looks wrong is a finding to correct: open an issue in the
[registry](https://github.com/ethereum/pq-chain-analysis/issues). A fault that someone could use today, as opposed to
one that needs a quantum computer or a protocol change, goes to the registry privately, through its Security tab.

## Repository

| Path | What |
|---|---|
| `sdk/` | The TypeScript SDK |
| `src/` | `pqready` (Rust): `build`, `publish`, `reissue`, `serve`, `check`, `keygen` |
| `rules.toml` | Every rule and every sentence a user can see |
| `links.tsv`, `facts.tsv` | Curated links and facts the findings do not carry, each with its evidence |
| `spec/` | The protocol, the sample data, and the cases both implementations must pass |
| `demo/` | The Rabby patch, a demo dapp, the screenshots and the video |
| `AGENTS.md` | Orientation for coding agents (`CLAUDE.md` points at it) |

```sh
cargo test             # the builder, the release flow, the decision on every case
cd sdk && bun test     # the SDK on the same cases, and its behaviour on a failing network
```

Released under [CC0-1.0](LICENSE).
