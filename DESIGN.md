# PQ readiness for wallets: design (draft 2, 2026-12-09)

A wallet asks what the post-quantum findings registry (`ethereum/pq-chain-analysis`) says about an account it
handles, a transaction or signature it is about to sign, or an account about to turn its ECDSA key off, and gets
alerts it can display as they are: how much it matters to this user, when, why, and what the user can do.

Draft 1 was reviewed twice (architecture and wallet integration, `.work/review-*-1.md`); section 10 lists what
changed and why.

## 1. What the registry gives us

- 10,551 cards (`findings/*.md`), one contract and one issue each, every state read at one block (26,438,999,
  2026-11-18). 9,717 confirmed or reproduced; 834 candidates. 9,683 are EIP-8151 migration notices (INFORMATIONAL),
  245 break at activation, 49 voided by migration, 574 quantum exposure.
- 95 % of the cards describe effects of EIP-8151, a draft that is not scheduled. Quantum-exposure cards assume it
  does not exist; the other three categories assume it does.
- Cards are about contracts. A user is tied to a card through: being the contract (a Safe, a fixed-gas wallet);
  running the same code (an EIP-7702 delegate, a proxy's implementation, a family's code hash); being a key the
  contract trusts (a signer, a wallet owner, a committee member); being able to fix it (`admin`, an owner that can
  replace the signer); calling it, approving it or holding it.
- All of a wallet's needs fit in about 1.3 MB gzipped (at `main` `d02272d`: 9,340 cards that some rule can speak
  for, about 15,900 keys).
- Every source and review entry is `by: ai-assisted`; 8,250 confirmed notices have no review entry.

## 2. Principles

1. **Ship a signed snapshot; look up locally.** The default integration downloads one signed file a day and answers
   every question on the device: nothing about the user leaves it, no network call sits on the signing path, an
   outage of ours changes nothing for a day and the snapshot expires after 14. A server answers the same questions
   for clients that cannot hold the file.
2. **The wallet passes what it holds; we link, rank and word.** Accounts, the code at them, the tokens and approvals
   it lists, the transaction or typed data. The SDK reads the account's code through the wallet's own RPC and
   decodes calldata on the device.
3. **Relevance is relation x situation.** The registry's severity is the contract team's scale. Ours is the user's:
   a level (`critical`, `warning`, `info`), a time frame, and the surface it belongs on.
4. **Advisory, never in the way.** Nothing blocks a signature; a wallet caps our levels; "could not check" is never
   shown as "nothing found", and nothing is ever shown as "safe".
5. **Say only what a card backs, in our words.** Confirmed and reproduced cards only. Every relation names the
   check of the card behind it. Our sentences are fixed templates with a few safe parameters; card free text and
   deployer-chosen names are never put into them (they stay in `finding`, marked as registry text). Effects of a
   draft EIP say "would" and are capped while the EIP is a draft.

## 3. Account states and the migration step

| State | Code at the address | ECDSA key |
|---|---|---|
| `eoa` | none | works |
| `delegated` | `0xef0100 ‖ delegate` (EIP-7702) | works (EIP-8151 exempts it) |
| `key-off` | `0xef0101 ‖ delegate` (EIP-7851 `SETSELFDELEGATE`) | off |
| `keyed` | `0xef0101 ‖ 0x8141` (set-key, EIP-8141 default code) | off |
| `contract` | real code | no key |
| `unknown` | could not read | |

The indicator table ships in the manifest, so a new indicator is a data update. "Migrate" in our words is "turn
off this account's ECDSA key", never "move to real code": in hegota-devnet-0 the step is `SETSELFDELEGATE`. An
EIP-7702 authorization is not a migration (`new_delegate` context); the migration check names the destination
logic when there is one, and the delegate rules apply to the logic the account will run after the step.

## 4. Data model

### Relations (built from the cards)

| kind | key | from | extends the card to the user? |
|---|---|---|---|
| `contract` | address | the card's `contract.address` | yes |
| `runs` | address or code hash | the card's own `code` check `target` (the delegate logic of the 74 PQ-20 cards), `proxy_of`, the family's code hashes | only for patterns decided by code (PQ-1/2/3, 7, 8, 14, 16, 19, 20, 21); state-dependent patterns as a generic `info` line; PQ-18 never |
| `party` (role `signer`, `owner`, `member`, `recent`, `fixer`) | address | a `code` check saying the address has no code (or a delegation), classified by whole words of the check's own wording (a function name only for a wallet's owners list); `recent` for the signer of the latest signature check on record; `fixer` only from the card's `contract.admin` | yes; `fixer` gets "you can change it", never "it trusts your key" |
| `component` | address | a `call` check of the card showing that another contract returns the card's address from a reliance function (`verifier()`, `oracle()`, `lightClient()`, ...): Tornado Cash's 19 pools rely on its verifier card; plus curated rows in `links.tsv`, each with its evidence | yes |

Zero, burn and precompile addresses are never parties. Senders, relayers and sample holders of replayed
transactions are not parties.

### Request

```json
{ "chain_id": 1,
  "account": { "address": "0x…", "state": "delegated", "delegate": "0x…", "running": ["0x…"], "code_hashes": ["0x…"] },
  "intent": "view | transact | sign | migrate",
  "migration": { "delegate": "0x…" },
  "tx": { "to": "0x…", "data": "0x…", "authorization_list": [{ "address": "0x…" }] },
  "typed_data": { "verifying_contract": "0x…", "addresses": ["0x…"] },
  "holdings": ["0x…"], "approved": ["0x…"] }
```

The SDK fills `account` from `eth_getCode`, the proxy slots and `eth_getProof` (the registry site's own live check,
ported), and turns `tx` and `typed_data` into subjects on the device. The server accepts the same body.

Each subject gets a context: `self` (the account), `delegate` (the logic it runs), `new_delegate` (an EIP-7702
authorization), `target` (the transaction's `to`), `verifying` (typed data's verifying contract), `approved` (a
spender in an approval, a permit or a message, which acts on the account's behalf), `holding` (a token it holds).
When one finding reaches the account by several subjects, the alert keeps the most specific one (the delegate's
logic, then the account itself, a new delegate, target, verifying, approved, holding): an account that runs a
carded logic hears about the logic it runs.

### Alert

```json
{ "id": "biz-235f7d42-7702-own-key-only:delegate:account", "rev": "3f2a…",
  "level": "info", "when": "before-key-off", "surface": "account",
  "template": "delegate-own-key", "params": { "project": "Trust Wallet", "key": "0xd2e2...30fb" },
  "headline": "…", "body": "…", "action": "…",
  "relation": { "context": "delegate", "kind": "runs", "key": "0xd2e2…30fb" },
  "depends_on": ["eip-8151"], "finding": "biz-235f7d42-7702-own-key-only", "also": [] }
```

`rev` changes when the level, time frame, template or card claims change: a wallet stores a dismissal by `id` and
shows the alert again on a new `rev`. The report carries `findings` (public card fields, registry text marked as
such, evidence and review facts), `verdict` (`none | info | warning | critical`, only when `status` is `ok`), and
`coverage` (`as_of`, the account `state` the report was decided for, `state_unknown` when its code could not be read).

### Rules, resolved at build

`rules.toml` holds an ordered list of rules over finding-side conditions (category, pattern, severity, impact,
kind, role, whether the card's contract is a token) and request-side ones (context, state, intent), a cap per
protocol-change status, the templates, and `[names]` for project slugs that capitalisation gets wrong.
The builder evaluates every relation against every request-side combination and writes, per relation, a few
disjoint variants `{contexts, states, intents, level, when, surface, template}`. Clients test three set
memberships: no rule language in the SDK, and an old SDK cannot misread a new rule.

Alerts of one template fold into one line (`headline_many`, `body_many`, `action_many`, `also` lists the rest). A
finding reached through shared code (`runs`) is dropped when the account's own card (or its delegate's) has the same
pattern. A `rev` covers the folded findings too, so a new contract joining a dismissed line shows it again.

Caps: `manifest.changes["eip-8151"].status` is `draft` today. While draft, an alert that depends on it is at most
`info`, and at most `warning` in the wallet's own migration flow for what turning the key off changes (time frame
`before-key-off`). `scheduled` lifts the caps; `live` turns
`before-fork` into `now`. A flip is a dataset update: the status and the templates' "a draft"/"would" wording both
live in `rules.toml`, so they change in the same release.

The table's intent, with the caps lifted:

| Relation | Situation | Level, time frame |
|---|---|---|
| self is a `signer`/`owner`/`member` of a PQ-17 card | turning its key off | critical if funds-locked or funds-loss, else warning: "have this key replaced first; the card says who can" (never "the admin": many sets replace their own members); when nothing can replace the key (a fixed-signer card): critical "act there first" for funds, warning "signing there stops for good" for liveness |
| same | key already off | warning, now: "the contract no longer accepts this key until it is replaced" (or: nobody can replace it) |
| self is the signer of the latest signature check on record (a past transaction, not state) | any | the same levels, worded "signed for {name} in its latest recorded check; check whether it still uses this key" |
| self on a PQ-19 card (signed shortcut) | any | none: the key still acts by its own call |
| self is a `fixer` | any | info: "as its admin, read the card" |
| self is the contract of a PQ-17 card whose signers cannot be replaced | any | info (warning if funds lock): "before one of its signers turns its key off, move what depends on them" |
| delegate runs own-key-only logic (PQ-20), funds locked | turning the key off with it | critical; otherwise info "keep the delegation as it is"; liveness only: info "its signatures would stop counting". Never through the card's sample account itself. Logic that takes other keys once the account adds them (curated in `facts.tsv` with the card's words: Ambire, Calibur, Nexus, Kernel, ...): "make sure another key is set first", warning at most |
| self is or runs a fixed-gas wallet (PQ-14, CRITICAL) | any | critical, before the fork |
| self is, or co-signs, a Safe or wallet with ECDSA owners (PQ-12) | any | info, long term (as exposed as a plain account); for a wallet whose signers cannot change: "plan with the other signers to move what it holds" |
| target or holding, PQ-16 (own signature releases funds), funds locked or lost, no other exit on the card | `eoa`, `delegated` | warning, before key-off; `key-off`/`keyed`: critical, now |
| same, liveness only, or another exit on the card (`facts.tsv`) | any | info: "some requests there need this account's own signature" |
| target or holding, PQ-21 (entry by own signature) with funds locked | `eoa`, `delegated`: warning "withdraw first"; `key-off`: critical, now | otherwise info on entry, never "nothing is affected" |
| signing a permit (verifying), PQ-19 permit token; signing for a PQ-19 non-token; PQ-21 | `key-off`, `keyed` | info, now ("approve, or use the direct call") |
| holding a token whose permits this key signs (PQ-1/2, or PQ-19 when the card's signed path is a permit) | migration: warning "unless EIP-8151 is active when you turn the key off, the old key could still sign permits: move the balance first" (one folded line); key already off: info | none in the plain account view (nothing to do there) |
| holding a PQ-19 token whose signed path is a vote delegation or a relayed call | any | none: no balance moves by it |
| holding anything permit-related | `contract`, `unknown` | none (no key recovers to a contract; a state not read says nothing) |
| target or component of a CRITICAL, funds-loss exposure (Tornado Cash's 19 pools, 0xbow's 12 pools, the FOOM lottery) | transact | warning, long term |
| other quantum exposure at signing | | info for CRITICAL/HIGH, else none |
| an approved spender that accepts ECDSA-signed orders (PQ-1/2) | view: info; migration: warning "revoke first" | never on signing screens: nothing to decide there |

## 5. Architecture

```mermaid
flowchart LR
  R["registry main (findings/, studies/)"] -->|"tools/ingest.py (existing)"| DB["registry.db"]
  DB --> B["pqready build"]
  F["code_family.csv.gz"] --> B
  L["links.tsv"] --> B
  RU["rules.toml"] --> B
  B -->|"diff vs current"| ST["out/&lt;serial&gt;-&lt;version&gt;/: manifest.json, snapshot.&lt;hash&gt;.json, diff"]
  ST -->|"pqready publish --sign-key --pubkey (a person, after the diff)"| C["out/current: + manifest.signed.json"]
  ST -.->|"pqready reissue (new serial, same snapshot)"| ST
  C --> S["pqready serve (Rust, axum)"]
  C --> CDN["any static host"]
  CDN -->|"daily: manifest.signed.json, snapshot"| SDK["SDK in the wallet: lookups on the device"]
  S -->|"POST /v1/check (opt-in)"| W["clients without the snapshot"]
```

- **`pqready build`** refuses a registry database not built from branch `main` (unless told otherwise for
  development) and writes a new release `out/<serial>-<version>/`, never over an existing one, with `diff.json` (counts,
  new project names, changed templates, moved change statuses) and `diff.tsv` (every changed link). It lists the
  CRITICAL no-fix cards whose pools no link reaches.
- **`pqready publish`** recomputes the diff against what is live, refuses without `--ack` when it adds a `critical`,
  changes more than 5 % of the `warning` and above, drops 20 % of the keys, brings new project names into sentences,
  changes template words or moves a change status; refuses what a pinning client would refuse (no signature unless
  `--unsigned`, a release expiring within three days by the real clock, a serial not above the live one); signs
  `manifest.json` (ed25519, over the exact bytes, with one or two keys while rotating), writes
  `manifest.signed.json` (the manifest's text and its signatures in one file, so a client never pairs a manifest
  with another's signature), checks it against the keys wallets pin (`--pubkey`), and points `current` at the
  release with one rename. The server likewise never swaps in a release that is expired or has a lower serial.
- **`pqready reissue`** makes a new release of an existing snapshot with a new serial and expiry: the daily job on a
  day nothing changed, and the rollback (reissue the older release, publish it; clients accept it because its serial
  is higher).
- **Manifest:** schema, version (content hash), `serial` (monotonic), `built_at`, `expires_at` (+14 days), registry
  commit, the change statuses, `layout: "snapshot"`, the snapshot's file name and SHA-256, and `inputs` (rules
  version, SHA-256 of rules, links and families) so anyone can rebuild it.
- **Server:** loads `current` into memory, re-checks it every 30 s (another directory or another manifest), keeps the
  old one if a new one fails to load, keeps serving the previous release's snapshot for clients that read its
  manifest just before a publish, gzips the snapshot once. `POST /v1/check`, `GET /v1/health`, and the static
  files. No address is logged. Stateless: replicas and a CDN go in front without code changes.
- **SDK (TypeScript, zero dependencies):** snapshot mode by default (fetch, verify signature and hash, keep in a
  storage adapter the wallet gives, refresh daily with backoff after a failure, refuse a lower serial or an expired
  snapshot, several pinned keys for rotation); `resolve()` with a deadline, and code hashes from a keccak the wallet
  gives (else `eth_getProof`); `checkAccount`, `checkAccounts`, `checkTransaction`, `checkTypedData`,
  `checkMigration`; wallet caps (`maxLevel`, `surfaces`); unknown levels, time frames and surfaces dropped. Never
  throws; every call within its deadline, storage and RPC included. API mode is opt-in and trusts its host.

## 6. Failure modes

| Failure | Effect | Handling |
|---|---|---|
| Our host down | nothing new | the snapshot keeps answering until it expires (14 days); then `unavailable` |
| A bad registry commit | wrong alerts | built from `main` only; diff report; a person publishes; refusals on new criticals and mass changes |
| A tampered mirror | injected text | signature over the manifest, hash of the snapshot, pinned key in the SDK; lower serials refused |
| A card removed as not affected | stale alert | the snapshot expires; a dataset update removes it within a day |
| A wrong alert reaches users | trust lost | candidates excluded; rules reviewed with vectors; kill path: a rule drops a finding or a pattern, published within a day |
| RPC of the wallet down | state unknown | state `unknown` after the deadline; the account's own relations still answer; notes that need the state (holdings, delegation) stay silent and `coverage.state_unknown` says so |
| A malformed holding or spender | | skipped and counted (`coverage.skipped`); the rest of the report stands |
| A bad release published | wrong alerts | reissue the last good release and publish it: every client takes it, since its serial is higher |
| Traffic spike | | static files; server stateless |

## 7. Privacy and security

- Snapshot mode sends nothing about the user. API mode receives addresses and roles; the server logs no address,
  keeps no body, and `GET` URLs carry no address.
- `party` links of kind `fixer` name who controls a contract. They ship only inside the snapshot, without values;
  there is no lookup page for them.
- Text: templates are ours, ASCII, with parameters limited to a humanised project slug (with a reviewed `[names]`
  table), short addresses, a role, a date and a count. Card texts the snapshot carries for display are ASCII with
  web addresses and domain-like words masked, since deployer-chosen names reach them. The anti-phishing footer is fixed in the SDK: "This is a read-only note from the public
  registry. Nobody from this effort will ask for your keys, a signature, an approval or a transaction."
- The wallet builds "Learn more" from a pinned origin and the card's address; no URL comes from data.

Key custody (open, see section 11): the key that signs releases can make any wallet that pins it say anything, at
any level. A daily job that reissues needs that key online. Until there is a second, offline content key (TUF's
split: an offline key signs the snapshot, an online key signs only freshness), a person should reissue and publish,
weekly or more often, and keep the key off the build host. The envelope's signature list already lets a release
carry the old and the new key during a rotation.

## 8. Doors left open

- `layout: "filter+shards"` when the snapshot passes a few MB: a local filter of all keys, shards fetched on a hit.
- A registry sidecar `parties.tsv` written by the recipes, which would replace the wording classifier (whole words of
  each check's `says`; never a function name alone), and an `is_token` field, which would replace the issue-slug
  heuristic.
- Re-reading parties at the chain head; holders and approvals indexes; locales by template id; signed diffs.
- Scale: CDN, replicas, per-IP limits.

## 9. Wallet demo (Rabby)

Rabby is the only candidate where watch-only accounts reach the full signing screens with Sign disabled, so the demo
runs on real mainnet addresses and nothing can be signed. The change is a separate, non-blocking lane next to
Rabby's security engine (whose warnings disable Sign): one background service, one UI file, four mount points
(dashboard strip, transaction row, typed-data row, the EIP-7702 reject screen), each behind its own error boundary,
coloured by level in Rabby's palette under the atom mark (cards lead with a picture of the relation, when it matters and
the action; the words behind "More details"), with dismissals per account. Accounts: vitalik.eth (EIP-7702 delegation to Ambire's logic; DAI and USDe), a Trust Wallet
delegated account, Orderly's swap signer, the EF DeFi multisig, a fixed-gas wallet, and a throwaway key account
for the dapp's requests (Tornado Cash deposit, Railgun, a send to the fixed-gas wallet, a 1inch approval, a
Seaport order, a DAI permit, an EIP-7702 authorization). `demo/README.md` runs it; `demo/tour.mjs` takes every
screenshot.

## 10. Changes from draft 1

| Draft 1 | Draft 2 | Why |
|---|---|---|
| 4,096 shards, buckets, API by default | one signed snapshot, local lookups | 1 MB of data; buckets leak across lookups and by timing |
| "migrate" = real code | key-off states, mechanism-neutral wording, 7702 authorization is not a migration | hegota-devnet-0's step is `SETSELFDELEGATE` |
| key links by function name | parties classified by the checks' wording; `fixer` separate | owners that can call a setter are not trusted keys; many signers had no `call` check |
| delegate looked up as a card address | `runs` from the cards' delegation targets and `proxy_of` | the 74 PQ-20 cards sit on accounts, never on the delegate |
| same code inherits the card's text | code-level templates; per-pattern extension | a card's text is about its sample account |
| levels as if EIP-8151 were scheduled | caps by change status | a draft cannot drive critical alerts |
| card text inside our sentences | fixed templates, safe parameters | names are deployer-chosen; text is for the team |
| unsigned data | ed25519-signed manifest, serial, expiry | the feed reaches every user of a wallet |
| rule engine in every client | rules resolved to variants at build | an old SDK cannot misread a new rule |
| curated components only | components from the cards' own reliance checks | the evidence is already in the cards |
| `clear` verdict | no positive verdict; `coverage` | silence has many causes |
| quantum exposure warnings at signing | info, except a deposit into a pool with no fix | about 29,000 warnings a day on the busiest contracts |

Changed after the implementation review (`.work/review-impl-1.md`): releases by serial and never rewritten, reissue
for expiry and rollback, one signed envelope, several pinned keys; party rules limited to PQ-17 (with fixed keys)
and PQ-15; own-key rules through the delegate only; one rule for ECDSA-only permit tokens whatever the study;
order signatures and approvals off the signing screens; typed data looked up by its spender and operator only;
card texts masked; the SDK's deadlines cover storage and RPC; unknown words dropped; 0xbow's and FOOM's pools
linked.

Changed after review 2 (`.work/review-impl-2.md`): permit alerts only for cards whose signed path is a permit (774
vote-delegation tokens had been told the old key could sign permits); permit holdings only in the migration preview
and once the key is off, so the strip means something about the account itself; party advice without "the admin"
(many sets replace their own members), fixed wallets under PQ-12 too, the latest signer on record worded as a past
fact, fixed-key liveness at warning; the review line counts every covered card; `publish` refuses releases clients
would refuse and the server never swaps one in; signature lists for rotation; the SDK restores before it refreshes
and backs off without a snapshot too; the migration destination's code is looked up; a random differential run
joins the parity check; masking checked by a pattern independent of the builder's list.

Changed after review 3 (`.work/review-impl-3.md`, a hand sample of 80 alerts against their cards: 20 had a sentence
the card does not back): own-key logic that takes other keys gets "make sure another key is set" (`facts.tsv`,
curated with the card's words); an admin only from the card's `admin` field; fixed-key wording for sets ("once the
keys it needs are off"); PQ-16 and PQ-21 by impact, without the one reassuring sentence; a code hash said as code,
not as an address; "why you see this" and the review line in the SDK; the SDK bounds every body by time and size and
refuses a release claiming more than 30 days; `publish` needs the pinned keys and a sane clock; the draft cap's
migration exception only for what turning the key off changes.

Changed after review 4 (`.work/review-impl-4.md`: 76 of 93 new alerts backed, 17 of review 3's 20 now true): the
EIP-7702 authorization note for logic that takes other keys; curated parties in `facts.tsv` (17 keys the cards say
their contracts trust and no check's words place) and every curated fact's words checked against its card at build;
a check's words outrank the getter's name; an owner of a manager or of an owner Safe is no party; "signer" for one
stored key (a committee member only where the card says committee); PQ-16 with another exit and PQ-20 with liveness
only say "some requests" or "signatures would stop counting"; PQ-21 and fixed signer sets worded from the card; no
pool warning on the account view; delegate exposure only for passkey logic; no holding exposure; reviews counted
only when they accept the card, and an AI-assisted review said as one.

Kept against a review: templates ship in the (signed) data, not compiled into the SDK, so wording can be fixed
without an SDK release; wallets may override any template by id. The server also accepts a raw transaction, for
clients without the SDK.

## 11. Open questions for Anon

- Party links (signers, owners, fixers) are read from public card headers, but the card page does not show them
  (`admin` is marked "not shown"). The snapshot ships 5,131 `fixer` links whose keys are those admins, so a reader
  can map card to admin; the invariant PQR-PUBLIC-ONLY holds only in the letter (no `admin` field). The addresses
  are public on chain and in the repository. Ship them (and reword the row), or drop `fixer` links?
- Outreach first: should a named protocol's alert appear only some days after its team was told (a `notified` date)?
- Who promotes a dataset to stable, and where does the signing key live?
