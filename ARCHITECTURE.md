# Architecture

How pq-readiness turns registry findings into the alerts a wallet shows. To hook a wallet in, read
[INTEGRATION.md](INTEGRATION.md). For the wire format and the exact decision procedure, read
[spec/README.md](spec/README.md).

## Principles

1. **Ship a signed snapshot; decide on the device.** The wallet downloads one file a day and answers every question
   locally. Nothing about the user leaves it, no network call sits on the signing path, and an outage of the host
   changes nothing until the snapshot expires (14 days).
2. **The wallet passes what it already holds.** The account, the code at it, the tokens and approvals it lists, the
   transaction or typed data. This system links, ranks and words.
3. **Relevance is link × situation.** The registry's severity rates a contract for its team. An alert's level rates
   a situation for a user: the same finding is `info` to a token holder today and `warning` in the flow that turns
   the key off.
4. **Advisory.** Nothing blocks a signature. "Could not check" is never shown as "nothing found", and nothing is
   ever shown as "safe".
5. **Say only what a finding backs, in fixed words.** Only confirmed and reproduced findings are used. Every
   sentence is a template with a few safe parameters, or a fixed string in the SDK. Registry text and
   deployer-chosen names never enter a sentence. Effects of a draft EIP say "would", and their level is capped.

## Pipeline

```mermaid
flowchart LR
  R["registry main<br>findings/, studies/"] -- "tools/ingest.py" --> DB["registry.db"]
  DB --> B["pqready build"]
  IN["rules.toml, links.tsv, facts.tsv<br>curated/, code_family.csv.gz"] --> B
  B --> REL["data/&lt;serial&gt;-&lt;version&gt;/<br>manifest.json, snapshot, diff"]
  REL -- "pqready publish<br>(checks the diff, signs)" --> CUR["data/current<br>+ manifest.signed.json"]
  REL -. "pqready reissue" .-> REL
  CUR --> HOST["static host or pqready serve"]
  HOST -- "manifest + snapshot, daily" --> SDK["SDK: verify, store, decide"]
  HOST -- "POST /v1/check" --> API["clients without the snapshot"]
```

| Stage | Code | What it does |
|---|---|---|
| Link | `src/build.rs` | Reads the registry's SQLite copy and ties each finding to addresses and code hashes |
| Resolve | `src/rules.rs` | Turns `rules.toml` into a few ready-made answers per link |
| Release | `src/build.rs`, `src/sign.rs` | Writes, diffs, signs and publishes immutable releases |
| Serve | `src/serve.rs` | Static files, `POST /v1/check`, `GET /v1/health` |
| Decide | `src/compose.rs`, `sdk/src/lookup.ts` | Request to report. The two are the same procedure, kept equal by `spec/vectors.json` |
| Fetch | `sdk/src/index.ts` | Download, verify, store and refresh the snapshot; read the account through the wallet's RPC |

## Links: what ties an address to a finding

A finding is about one contract. A user is tied to it through a link from a key (an address or a code hash).

| Kind | Key | Built from |
|---|---|---|
| `contract` | address | The finding's own contract |
| `runs` | address or code hash | Code that contract runs: its EIP-7702 delegate, its proxy implementation, the code hashes of its family (`code_family.csv.gz`) |
| `party` | address | An account the finding's own checks name as having no code. Its role comes from the check's wording: `signer`, `owner` or `member` for a key the contract trusts, `recent` for the signer of the latest signature on record (a past transaction, not contract state). `fixer` is the finding's `admin`, so an admin hears that it can change the contract: the registry's site does not display that field, but the address is public on chain and in the registry's files |
| `component` | address | A contract that relies on the finding's contract: another contract returns the finding's address from `verifier()`, `oracle()`, `lightClient()` and the like (the 19 Tornado Cash pools rely on one verifier) |

Zero, burn and precompile addresses are never parties, and neither are senders, relayers or sample holders of
replayed transactions. Three curated inputs add what the registry's findings do not carry:

- `links.tsv`: `component` links, each with evidence anyone can check again (an `eth_call` for 0xbow's pools, an
  immutable in the runtime code for the FOOM lottery).
- `facts.tsv`: facts about a finding quoted from its own text (its logic accepts other keys once the account adds
  them; it names another way out than the account's signature; a key it says the contract trusts). `build` refuses a
  row whose words are no longer in the finding.
- `curated/findings.sql`: findings this repository keeps itself, for contracts the registry does not list but whose
  users still need the warning (Tornado Cash's verifier). They use the registry's database format, reach a release
  marked `curated`, and a wallet links them to `curated/README.md` instead of the registry's site.

## Rules, variants and caps

`rules.toml` is an ordered list of rules. A rule has conditions on the link (kind, role, and the finding's category,
pattern, severity, impact and a few flags) and on the request (context, account state, intent), and gives a level, a
time frame and a template, or drops the link. The first rule that matches decides.

The client never sees rules. For every link, `build` evaluates the rules against every combination of context, state
and intent, and writes a few disjoint **variants**: `{ contexts, states, intents, level, when, template }`. Deciding
is three set-membership tests, so an old SDK cannot misread a new rule, and wording is fixed by publishing data.

| Request side | Values |
|---|---|
| Context: how the key reached the request | `self`, `delegate`, `new_delegate` (an EIP-7702 authorization), `target`, `verifying`, `approved`, `holding` |
| Account state | `eoa`, `delegated`, `key-off`, `keyed`, `contract`, `unknown` |
| Intent | `view`, `transact`, `sign`, `migrate` |

| Alert side | Values |
|---|---|
| Level | `critical` (the account loses something unless the user acts first), `warning` (plan for it), `info` |
| Time frame | `now`, `before-key-off`, `before-fork`, `long-term` (needs a quantum computer; none exists) |
| Surface | `account`, `signing`, `migration`: where the alert belongs in a wallet |

**Caps.** Every finding except quantum exposure depends on EIP-8151, whose status lives in `rules.toml`
(`[changes.eip-8151]`, `draft` today). While a change is a draft, an alert that depends on it is at most `info`, and
at most `warning` in the wallet's own "turn the key off" flow for what that step changes. `scheduled` lifts the caps;
`live` turns `before-fork` into `now`. The status and the "would" wording ship in the same release.

**Templates** are plain ASCII with ten parameters: the registry's project name, short addresses, a role, a note, a
category in our words, a date and a count. `build` refuses markup, links and unknown parameters. Alerts of one
template fold into one line ("Move 14 token balances before turning this key off").

## What a user can be told

The main rows, with the caps lifted; under today's cap every row that depends on EIP-8151 is `info`, or `warning` in
the key-off flow. `rules.toml` is the full list, and a link no rule keeps is not shown.

| The account… | Situation | Alert |
|---|---|---|
| is a key a contract stores as signer, owner or member | key-off flow | `warning`, or `critical` when funds would lock: have this key replaced there first. When nothing can replace it: act there before turning it off |
| | key already off | `warning`, now |
| | otherwise | `info`: a contract trusts this key |
| runs logic that accepts only its own key (through an EIP-7702 delegation or the same code) | key-off flow | `critical`: turning the key off with this logic would lock the account. When the logic takes other keys once added: `warning`, make sure another key is set |
| | key already off | `critical`, now (`warning` when the logic takes other keys once added) |
| | otherwise | `info`: keep the delegation as it is |
| is, runs or delegates to a wallet whose signature checks have a fixed gas budget | any | `critical`, before the fork: it would stop working if EIP-8151 activates |
| is a wallet with ECDSA owners, or one of its owners | any | `info`, long term: as exposed as a plain account |
| is a contract with a quantum-exposure or stored-signer finding | any | `info` (`warning` when funds would lock) |
| can change a contract that has a finding (its admin) | any | `info`: read the finding before changing it |
| calls, or holds a position in, a contract with a fixed gas budget for signature checks | any | `warning`, before the fork |
| calls a contract that relies on a verifier which cannot be replaced, or that verifier | transaction | `warning`, long term. No draft is involved, so no cap applies |
| calls or holds a position where only its own signature releases funds | key working | `warning`: withdraw before turning the key off. `info` when the finding names another way out |
| | key off | `critical`, now |
| holds a token whose permits its key signs | key-off flow | `warning`, one folded line: move these balances first, or wait until EIP-8151 is active |
| | key off | `info` |
| approved a spender that accepts ECDSA-signed orders | account view: `info`; key-off flow: `warning` | revoke first |
| signs a permit or a signed request for a contract that takes them only from ECDSA keys | key off | `info`: it would not work for this account; use a direct call |
| signs an EIP-7702 authorization | to own-key logic: `info`; to fixed-gas logic: `critical` | |
| calls a contract with another serious quantum exposure | transaction | `info`, long term |

Also: the signer of a contract's latest recorded signature check is told as a past fact ("check whether it still
uses this key"); a position where joining or trading needs the account's own signature and funds would lock gets
"withdraw first"; a contract that checks again later a signature others relied on gets an `info`.

Signing screens stay quiet on purpose. An order signature or an approval to a well-known protocol gets no row,
because the user has no decision to make there; approved spenders are listed in the key-off flow instead.

## Account states

| State | Code at the address | ECDSA key |
|---|---|---|
| `eoa` | none | works |
| `delegated` | `0xef0100 ‖ delegate` (EIP-7702) | works; EIP-8151 exempts it |
| `key-off` | `0xef0101 ‖ delegate` (EIP-7851) | off |
| `keyed` | `0xef0101 ‖ 0x8141` (EIP-8141 default code) | off |
| `contract` | other code | none |
| `unknown` | could not be read | |

The indicator table ships in the snapshot, so a new indicator is a data update. "Turn the key off" is the step; an
EIP-7702 delegation alone keeps the key working and is never called a migration.

## Releases

A release is a directory `data/<serial>-<version>/`, never rewritten:

- `snapshot.<hash>.json`: findings, links, variants, templates, indicators. About 13 MB, 1.6 MB gzipped.
- `manifest.json`: `serial` (grows with every build), `version` (the snapshot's hash), `built_at`, `expires_at`
  (14 days later), the snapshot's name, size and SHA-256, the status of each protocol change, and the hashes of the
  inputs so anyone can rebuild it.
- `diff.json`, `diff.tsv`: what changed against the live release.
- `manifest.signed.json`, written by `publish`: the manifest's exact text and its Ed25519 signatures in one file, so a
  client never pairs a manifest with another's signature.

| Command | What it guarantees |
|---|---|
| `build` | Refuses a registry database that was not built from the registry's `main`. Lists findings that a rule cannot reach as it should |
| `publish` | Needs `--ack` when a link can newly reach `critical`, more than 5 % of `warning`-or-above links change, a fifth of the keys disappear, a project name enters a sentence for the first time, template words change, or a protocol change moves. Refuses what a client would refuse: no signature, a signature no pinned key verifies, less than three days of life, a clock that is off, a serial not above the live one. Then it points `current` at the release with one rename |
| `reissue` | A new release of an existing snapshot with a new serial and expiry: the weekly renewal when nothing changed, and the rollback |
| `serve` | Loads `current`, checks it every 30 s, and never swaps in a release that fails to load, has expired or has a lower serial. Keeps the previous snapshot for clients that read its manifest just before a publish |

**Rollback.** Clients refuse a lower serial, so republishing an old release reaches nobody. Reissue the last good
release and publish that.

**Key rotation.** `publish --sign-key old.key,new.key --pubkey <old>,<new>` signs with both. Ship the new key in
wallets (`publicKeys: [old, new]`), then drop the old one.

**Hosting.** A static host serves `data/current/manifest.signed.json` as `/v1/manifest.signed.json` and
`data/current/<snapshot>` as `/v1/data/<snapshot>`, gzipped, with CORS open. `pqready serve` does the same and adds
`POST /v1/check` and `GET /v1/health` (which reports `days_to_expiry`). It is stateless and logs no address.

**The hosted feed.** `.github/workflows/feed.yml` does this on GitHub Pages, at
`https://cperezz.github.io/pq-readiness`. Every 15 minutes a small job compares the live manifest's
`registry_commit`, input hashes and expiry with the registry's `main` and this repository's files. On a change, or
with less than a week of life left, the second job ingests the registry and builds a probe release to learn the
snapshot's hash. When the hash differs, or the release needs renewing, it restores the live release from the site,
builds against it (so the run summary carries the diff), publishes with `--ack` and the key in the
`PQREADY_FEED_KEY` secret, and deploys the manifest, the new snapshot and the previous one, which clients holding
the previous manifest still fetch. A push that changes the rules, the curated files or the code runs it at once.

## The SDK

- **Snapshot mode** (default). `refresh()` restores the stored snapshot first and asks the network only when a day
  has passed, with a doubling backoff after a failure. It accepts a manifest only when a pinned key signed it, its
  serial is not lower than one seen before, it has not expired and it claims at most 30 days of life; it accepts a
  snapshot only when its SHA-256 matches. Reads are bounded in time and size.
- **Checks** never throw and resolve within `timeoutMs` to a report or to `unavailable`. An expired snapshot answers
  `unavailable`.
- **`resolve()`** reads the account through the wallet's own RPC: an EIP-7702 or key-off delegate, EIP-1167 clones,
  EIP-1967, beacon and Safe proxies, one inner hop, and the code hashes of what runs.
- **API mode** (`mode: 'api'`) posts the request to `/v1/check`. It trusts the host: the answer is not signed.

## Failure modes

| Failure | Effect on users | Handling |
|---|---|---|
| The host is down | none | The stored snapshot answers until it expires, then `unavailable` |
| A bad registry commit | wrong alerts | Built from `main` only. `publish` stops on new criticals and mass changes until `--ack`; the feed's CI gives it, and its run summary says what changed |
| A bad release is published | wrong alerts | Reissue the last good release and publish it: its serial is higher, so every client takes it |
| A tampered mirror | injected text | Signature over the manifest, hash of the snapshot, pinned keys, lower serials refused |
| A finding is withdrawn | a stale alert | The next release drops it; a snapshot lives 14 days at most |
| The wallet's RPC is down | less to say | State `unknown`: links to the account itself still answer, notes that need its state stay silent, and `coverage.state_unknown` says so |
| A malformed holding or spender | none | Skipped and counted in `coverage.skipped` |
| A future format | none until the snapshot expires | A client refuses a manifest whose `schema` or `layout` it does not know, and keeps the snapshot it holds |

## Privacy and security

- Snapshot mode sends nothing about the user. API mode receives addresses; the server logs none and keeps no body.
- The signing key can make every wallet that pins it say anything. The feed's key is a secret of the repository's
  `github-pages` environment, which deploys from `main` only. One step of the feed workflow reads it; the workflow
  runs on a schedule, on a push to `main` and by hand, never for a pull request, and its job runs only GitHub's own
  actions. Whoever can push to `main` can therefore sign. A wallet that wants its key held offline runs its own feed.
- Text reaching a user is ours: ASCII templates with parameters limited to a reviewed project name, short addresses
  and fixed words, and a few fixed strings in the SDK (`whyText`, `provenance`, `FOOTER`). Finding texts carried for
  display have web addresses and domain-like words masked.
- A wallet builds its "learn more" link from a pinned origin and the finding's address. No URL comes from data.
- The footer is fixed in the SDK, because any "move your funds" note resembles a phishing template. It ends: "Nobody
  from this effort will ask for your keys, a signature, an approval or a transaction."

## Open decisions

- **Outreach first.** Whether an alert may name a project before its team has been told (a `notified` date per
  finding would gate it).

## Left for later

- A `filter + shards` layout when the snapshot outgrows a few MB: a local filter of all keys, shards fetched on a hit.
  The manifest's `layout` field is there for it.
- A registry file that lists each finding's parties and says which contracts are tokens and whose key can be
  replaced. It would replace the three heuristics in `src/build.rs` (marked `ponytail:`) that read those from the
  findings' wording and names.
- Chains other than mainnet, translations by template id, reading parties again at the chain head.
