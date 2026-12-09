# pq-readiness

What the post-quantum findings registry ([ethereum/pq-chain-analysis](https://github.com/ethereum/pq-chain-analysis))
says about an address a wallet handles, a transaction or signature it is about to sign, or an account about to turn
its ECDSA key off: alerts a wallet can show as they are. Design and its review history: [DESIGN.md](DESIGN.md).

## For a wallet

```ts
import { createClient, resolve, FOOTER, learnMoreUrl } from '@pq-readiness/client';

const pq = createClient({ base: 'https://pq.example.org', publicKeys: [PINNED_ED25519_KEY], storage });

const account = await resolve(provider, address, { keccak256 });   // delegate, running code: your own RPC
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
`findings` they cite, and `coverage` (the account state it was decided for; `state_unknown` when the code could not
be read; `skipped` for holdings or spenders that were not addresses). `verdict` is never a positive state. Render
text as text; build links with `learnMoreUrl`; show `FOOTER` under any list of alerts. Caps: `maxLevel`, `surfaces`.
Alerts with a level, time frame or surface the SDK does not know are dropped. Ethereum mainnet only.

Rules a wallet should keep (they are why the demo looks the way it does):

- A note never blocks a signature and never sits in the security engine's gate; it is a separate line labelled
  "Quantum readiness" with its own mark, behind its own error boundary. Colour by level in the wallet's own palette
  (red, orange, blue), never its "safe" green or its "blocked" colour.
- Lead with a picture and an action, words on request: the demo's card shows a mark for what the note is about, who
  is tied to what (you, the contract, the key, the token), when it matters and what to do; the body, the registry's
  text and the card link sit behind "More details".
- Signing screens show only `surface: 'signing'` alerts (what the action reaches); the account's own notes live on
  the account view. While EIP-8151 is a draft, nothing that depends on it is above `info` outside the wallet's own
  "turn the key off" flow (where it is at most `warning`); once it is scheduled, `critical` marks what locks or breaks
  unless the user acts first. Quantum exposure depends on no draft: a deposit into a pool whose verifier cannot be
  replaced (Tornado Cash, 0xbow) is a `warning` on the signing screen.
- No alert means nothing to show: never a green "safe" state. `unavailable` means "could not check", never "clear".
- Say why the user sees it: `whyText(alert, findings, labels)`; and how the cards were made: `provenance(alert, findings)` gives the state
  date and the review over every card a folded line covers. The registry's severity rates the contract for its
  team, not the user: keep it off the user's line. `REPORT_URL` is where a user reports a wrong note.
- No buttons that sign, send or approve inside an alert; "Learn more" goes to the pinned registry origin only.
- Dismissals are stored per account by `id` and shown again when `rev` changes.
- Say when something could not be checked (`coverage.state_unknown`, holdings your wallet could not read).

The SDK downloads one signed snapshot a day (about 1.3 MB gzipped, 11 MB as stored: give it storage that holds that,
such as `chrome.storage.local` with `unlimitedStorage`, or IndexedDB) and looks everything up locally: nothing
about the user leaves the device. `mode: 'api'` posts requests to the server instead, and trusts it: nothing in an
API answer is signed.

## Limits (say them when showing this)

- The sentences are our templates over the registry's cards: every state read on 2026-11-18, every card written
  with AI assistance, and "reviewed" means a second AI-assisted pass (8,364 of 9,340 cards have none). Hand samples
  against the cards: 60 of 80 alerts backed in review 3, 76 of 93 in review 4 (17 of review 3's 20 then read true);
  the classes review 4 found were fixed after it, and that sample has not been drawn again.
- EIP-8151 is a draft and no key can be turned off on mainnet: every alert that depends on it is a preview. The
  `warning` on a deposit into a pool whose verifier cannot be replaced depends on no draft.
- A key the builder cannot place hears nothing: 74 cards about a stored signer name an account with no code and
  link no key (`build` lists them; `facts.tsv` takes curated ones). No alert is not a clearance: the registry does
  not cover every contract either.
- The snapshot ships 5,129 admin links (card admins, marked "not shown" on the card page, public on chain): drop
  them if the registry wants them unshown (DESIGN section 11).
- Not decided or not built: who holds the signing key, a `notified` gate before a project's name appears, a built
  package with types, JSON Schema next to `spec/README.md`.

## Running it

```
# 1. the registry's SQLite copy, with its own importer
uv run --with pyyaml python <registry>/tools/ingest.py <registry> registry.db
# 2. a new release data/<serial>-<version>, with a diff against the published one; nothing is published yet
cargo run --release -- build --registry-db registry.db --rules rules.toml --out data \
  --families <registry>/studies/eip-8151-impact/results/code_family.csv.gz --links links.tsv --facts facts.tsv
# 3. publish: it recomputes the diff against what is live and asks for --ack after a person read diff.json/diff.tsv
cargo run --release -- keygen --out signing.key          # once; prints the public key wallets pin
cargo run --release -- publish --data data --release <release> --sign-key signing.key --pubkey <hex>
#    (two keys while rotating: --sign-key old.key,new.key --pubkey old,new)
# 4. serve (reloads data/current every 30 s; only verified datasets with --pubkey)
cargo run --release -- serve --data data --addr 0.0.0.0:8080 --pubkey <hex>
# nothing changed today, or roll back: a new release of an existing snapshot, then publish it
cargo run --release -- reissue --data data --release <release>
```

A release expires 14 days after it is built; `publish` refuses one with less than three days left, and
`/v1/health` says `days_to_expiry`. Build or reissue, then publish, at least weekly. Releases are never rewritten; a
rollback is a reissue of the older release, which clients accept because its serial is higher. Whoever holds the
signing key can make every pinning wallet say anything: keep it off the build host (DESIGN section 5).

Endpoints: `POST /v1/check`, `GET /v1/health`, `GET /v1/manifest.signed.json` (the manifest's exact text and its
signatures in one file), `GET /v1/manifest.json`, `GET /v1/data/<snapshot>`. All but the first two are static
files of `data/current/` (a static host maps `/v1/data/<name>` and `/v1/<name>` to `data/current/<name>`).

## Layout

| Path | What |
|---|---|
| `rules.toml` | Relevance rules, protocol-change caps, account-state indicators, every sentence users see |
| `links.tsv` | Curated links (contracts that rely on a finding's contract where no card check shows it), each with evidence anyone can re-run |
| `facts.tsv` | Curated facts about cards the registry has no field for yet (logic that takes other keys), each with the card's own words |
| `src/` | `build` (registry to snapshot), `compose` (request to report), `serve`, `sign`, `dataset` |
| `sdk/` | TypeScript client, zero dependencies: `resolve`, snapshot and API modes, the same lookup |
| `spec/` | Fixture dataset and `vectors.json`: expected reports both implementations must give. `test-signing.key` signs the fixture only: never anything real |
| `demo/` | The Rabby integration demo |

## Checks

```
cargo test                      # unit tests, the builder's self-check, the vectors
cd sdk && bun test              # the SDK against the same vectors, and its network behaviour
sh spec/make-fixture.sh FULL.db CODE_FAMILY.csv.gz && UPDATE_VECTORS=1 cargo test --test vectors   # after a rules change: review the diff
```
