# AGENTS.md

Orientation for a coding agent. [README.md](README.md) is the overview, [INTEGRATION.md](INTEGRATION.md) the
integrator's guide, [ARCHITECTURE.md](ARCHITECTURE.md) the design, [spec/README.md](spec/README.md) the protocol.

## What this is

pq-readiness turns the post-quantum findings registry (`ethereum/pq-chain-analysis`: one finding per contract and
issue, which the registry calls a card) into alerts a wallet shows its user. Three parts:

- **`pqready`** (Rust, `src/`): builds a snapshot from the registry's SQLite copy, signs and publishes releases,
  serves them, and answers `POST /v1/check`.
- **The SDK** (TypeScript, `sdk/`): downloads the signed snapshot and decides on the device.
- **The data that drives both**: `rules.toml` (the rules and every sentence a user can see), `links.tsv` and
  `facts.tsv` (curated links and facts, each with evidence).

## How a request becomes alerts

1. `build` ties each finding to keys (addresses and code hashes) with **links**: `contract` (the finding's own
   contract), `runs` (code it runs: a delegate, an implementation, a code hash), `party` (a key the contract trusts,
   or its admin), `component` (a contract that relies on it).
2. `build` resolves `rules.toml` for every link against every context, account state and intent, into a few disjoint
   **variants**: `{ contexts, states, intents, level, when, template }`.
3. The **snapshot** is findings + links + variants + templates. The **manifest** names it by hash, with a serial and
   an expiry. `publish` signs the manifest.
4. **Deciding** (`compose::check` in Rust, `decide` in TypeScript): request → subjects `(key, context)` → for each
   link of each subject, the first variant that contains (context, state, intent) → one alert per finding → folded
   by template → words filled in → ordered.

Subjects: the account is `self`; its delegate, implementation and code hashes are `delegate` (`self` for a
contract); `tx.to` and decoded recipients are `target`; decoded spenders and `approved` are `approved`; an
EIP-7702 authorization is `new_delegate`; typed data's verifying contract is `verifying`; `holdings` are `holding`
(spec/README.md, step 3). The draft caps are applied at build, in `src/rules.rs`. A client holds no rule logic and
needs no network to decide.

## Where things are

| Path | What |
|---|---|
| `src/build.rs` | Registry database → links → release; `diff`, `publish`, `reissue` |
| `src/rules.rs` | `rules.toml` → variants; the draft caps; template checks |
| `src/compose.rs` | The decision (Rust) |
| `src/model.rs` | Snapshot, manifest, request and report types |
| `src/serve.rs`, `src/dataset.rs`, `src/sign.rs` | HTTP server, loading and verifying a release, Ed25519 |
| `sdk/src/lookup.ts` | The decision (TypeScript). Must stay equal to `compose.rs` |
| `sdk/src/index.ts` | The client: fetch, verify, store, refresh; `resolve`; helpers for showing an alert |
| `sdk/src/types.ts` | Request and report types. Must stay equal to `model.rs` |
| `spec/vectors.json` | 79 requests with the reports both implementations must give |
| `spec/fixture/` | The sample release the vectors are decided on, frozen at 2026-12-09 |
| `demo/` | Rabby patch (vendors `sdk/dist`), demo dapp, the tour that takes the screenshots |
| `.github/workflows/feed.yml` | The hosted feed: every 15 minutes, build from the registry's `main`, publish with the feed key, deploy to GitHub Pages |
| `curated/` | Findings this repository keeps itself, for contracts the registry does not list (`findings.sql`, in the registry's database format), and their page (`README.md`) |

## Query it yourself

```sh
# offline, on the sample release
cargo run -q -- check --data spec/fixture/data --state contract \
  --address 0xfd1e02b42694e845fbf28741e5ce9881507d9551
cargo run -q -- check --data spec/fixture/data --request request.json   # any request of spec/README.md

# over HTTP, against `pqready serve`
curl -s localhost:8080/v1/check -H 'content-type: application/json' -d '{"account":{"address":"0x…"}}'
```

In TypeScript, `decide(snapshot, version, request, sha256)` is the pure decision (`sdk/test/vectors.test.ts` loads a
snapshot from disk and calls it) and `createClient(...)` the client.

## Hooking a wallet or an app in

INTEGRATION.md, "Hook it into a wallet", is the four steps and the five rules; `sdk/README.md` is the API. A complete
example is `demo/rabby.patch`: `src/background/service/pqReadiness/index.ts` is the wiring (one client, `resolve`,
the four checks, dismissals) and `src/ui/component/PQReadiness/index.tsx` the UI. A backend that cannot hold the
snapshot posts the same request to `/v1/check`.

## What must keep holding

- No check throws or outlives its deadline. A failure is `unavailable`, never an empty report.
- No positive state anywhere: no "safe", no "clear". `verdict` is `none` or a level.
- Nothing blocks a signature, and no alert asks to sign, send or approve.
- Every sentence is a template of `rules.toml` or a fixed string in `sdk/src/index.ts` (`whyText`, `provenance`,
  `FOOTER`). Finding text and deployer-chosen names never enter a sentence. Templates are ASCII, without markup or
  links.
- An alert that depends on a draft protocol change says "would" and is capped (`info`, or `warning` in the key-off
  flow). EIP-8151 is a draft.
- Say only what the finding backs. A fact the finding does not carry goes in `facts.tsv` with the finding's own
  words, which `build` checks.
- A finding in the snapshot has its public fields only: no checks, no reviewer notes, no `admin` field. The admin's
  address does appear as the key of a `party` link with role `fixer`, so an admin hears it can change the contract.
- Rust and TypeScript give the same report for the same request. A change to one is a change to both, to
  `spec/README.md`, and to the vectors.
- Releases are never rewritten. A client refuses a lower serial, an expired manifest and a signature no pinned key
  verifies; `publish` and `serve` refuse the same.
- The server logs no address.
- A fault that someone could use today, as opposed to one that needs a quantum computer or a protocol change, never
  goes into this repository: report it privately to the registry.
- Tornado Cash's verifier and its 19 pools always get their cryptography alert, from the curated finding, and no
  text a wallet shows speaks of sanctions: an alert's reason is the cryptography or a protocol change.

## Changing things

| To change | Do |
|---|---|
| A rule or a sentence | Edit `rules.toml` and bump its `version` (the date and a counter, by convention). Then `sh spec/make-fixture.sh && UPDATE_VECTORS=1 cargo test --test vectors`, and read the diff of `spec/vectors.json`: it is what users will see. `build` refuses a headline, body or action that can exceed 90, 330 or 170 characters. New words change the `rev` of every alert that uses them, so dismissed alerts come back, and the next `publish` wants `--ack`. "Would" for a draft is kept by hand. The SDK needs no rebuild |
| The decision | `src/compose.rs`, `sdk/src/lookup.ts` and the steps in `spec/README.md`, together |
| A request or report field | `src/model.rs`, `sdk/src/types.ts`, `spec/README.md` |
| What links a key to a finding | `card_links` and `party_role` in `src/build.rs`; a curated row in `links.tsv` or `facts.tsv` when the finding does not carry it |
| A finding the registry does not list | Its rows in `curated/findings.sql` (the registry's database format, as `sqlite3 <db> .dump` writes it), a section in `curated/README.md` headed by its address, then `sh spec/make-fixture.sh` |
| The SDK | Relative imports end in `.js`. After a change, rebuild `dist/` and vendor it into the Rabby patch again (`demo/README.md`, "Changing the patch") |

```sh
cargo test                                   # the builder, the release flow, the vectors
cd sdk && bun test && npm run typecheck      # the SDK on the same vectors, and on a failing network
cargo clippy --all-targets
```

`spec/README.md`, "Vectors and sample data", has the commands that rebuild the sample release and the vectors.

## Gotchas

- The sample release in `spec/fixture/` has a frozen clock and expires on 2026-12-23. Tests pass their own clock. To
  serve something the SDK accepts after that, build and publish a fresh release (INTEGRATION.md, "Run it yourself").
- `spec/test-signing.key` is public. It signs sample data only.
- `publish` takes the newest release and `reissue` the live one unless `--release` names another. `publish` wants
  `--ack` on a first release and whenever the diff needs a person to look.
- `build` refuses a registry database that was not built from the registry's `main` (`--any-branch` for development).
- A comment that starts with `ponytail:` marks a deliberate shortcut, with its ceiling and what would replace it.
- `demo/shots/` is written by `demo/tour.mjs`. Do not edit the images by hand.
- The hosted feed signs with the `PQREADY_FEED_KEY` secret of the `github-pages` environment; its public key is
  `PUBKEY` in the workflow and in INTEGRATION.md. GitHub turns off a public repository's scheduled workflows after
  60 days without a commit, and a release expires 14 days after its last renewal: push a commit or enable the
  workflow again in the Actions tab before then. GitHub can also be slow to start a schedule (none fired in the first
  hours of this one): `gh workflow run feed.yml` publishes by hand, and disabling and enabling the workflow
  registers its schedule again.
