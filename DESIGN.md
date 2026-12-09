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
- All of a wallet's needs fit in about 1 MB gzipped (9,717 public cards, about 29,000 keys).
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
| `party` (role `signer`, `owner`, `member`, `fixer`) | address | a `code` check saying the address has no code (or a delegation), classified by the check's own wording and the function that returned it; `contract.admin` as `fixer` | yes; `fixer` gets "you can fix it", never "it trusts your key" |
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

### Alert

```json
{ "id": "biz-235f7d42-7702-own-key-only:delegate", "rev": "3f2a…",
  "level": "info", "when": "before-key-off", "surface": "account",
  "template": "delegate-own-key", "params": { "project": "Trust Wallet", "key": "0xd2e2...30fb" },
  "headline": "…", "body": "…", "action": "…",
  "relation": { "context": "delegate", "kind": "runs", "key": "0xd2e2…30fb" },
  "depends_on": ["eip-8151"], "finding": "biz-235f7d42-7702-own-key-only", "also": [] }
```

`rev` changes when the level, time frame, template or card claims change: a wallet stores a dismissal by `id` and
shows the alert again on a new `rev`. The report carries `findings` (public card fields, registry text marked as
such, evidence and review facts), `verdict` (`none | info | warning | critical`, only when `status` is `ok`), and
`coverage` (`as_of`, subjects that could not be resolved).

### Rules, resolved at build

`rules.toml` holds an ordered list of rules over finding-side conditions (category, pattern, severity, impact,
kind, role) and request-side ones (context, state, intent), a cap per protocol-change status, and the templates.
The builder evaluates every relation against every request-side combination and writes, per relation, a few
disjoint variants `{contexts, states, intents, level, when, surface, template}`. Clients test three set
memberships: no rule language in the SDK, and an old SDK cannot misread a new rule.

Caps: `manifest.changes["eip-8151"].status` is `draft` today. While draft, an alert that depends on it is at most
`info`, and at most `warning` in the wallet's own migration flow. `scheduled` lifts the caps and names the fork;
`live` turns `before-fork` into `now`. A flip is a dataset update.

The table's intent, with the caps lifted:

| Relation | Situation | Level, time frame |
|---|---|---|
| self is a `signer`/`owner`/`member` (PQ-17, PQ-15) | turning its key off | critical if funds-locked or funds-loss, else warning; "replace this key at the contract first" |
| self is a `signer` | key already off | warning, now: "the contract no longer accepts this key; its admin has to replace it" |
| self is a `fixer` | any | info: "you can fix it" |
| self or delegate runs own-key-only logic (PQ-20) | turning the key off with it | critical; otherwise info "keep the delegation as it is" |
| self is or runs a fixed-gas wallet (PQ-14, CRITICAL) | any | critical, before the fork |
| self is a Safe or wallet with ECDSA owners (PQ-12) | any | warning, long term |
| target or holding, PQ-16 (own signature releases funds) | `eoa`, `delegated` | warning, before key-off; `key-off`/`keyed`: critical, now |
| target, PQ-19 or PQ-21 | `key-off`, `keyed` | info, now ("use the direct call") |
| holding a PQ-1/2 token | `eoa`/`delegated` view or migration | info ("if EIP-8151 ships, turning the key off closes it; if not, move the balance when you migrate") |
| holding anything permit-related | `contract` | none (no key recovers to a contract) |
| target or component of a CRITICAL, funds-loss exposure (Tornado Cash pools) | transact | warning, long term |
| other quantum exposure at signing | | info for CRITICAL/HIGH, else none |
| an approved spender with a PQ-1/2/4 card | view, approve | info |

## 5. Architecture

```mermaid
flowchart LR
  R["registry main (findings/, studies/)"] -->|"tools/ingest.py (existing)"| DB["registry.db"]
  DB --> B["pqready build"]
  F["code_family.csv.gz"] --> B
  L["links.tsv"] --> B
  RU["rules.toml"] --> B
  B -->|"diff report vs stable"| ST["out/&lt;version&gt;/: manifest.json, snapshot.&lt;hash&gt;.json"]
  ST -->|"pqready publish --sign-key (a person, after the diff)"| C["out/current + manifest.json.sig"]
  C --> S["pqready serve (Rust, axum)"]
  C --> CDN["any static host"]
  CDN -->|"daily: manifest, sig, snapshot"| SDK["SDK in the wallet: lookups on the device"]
  S -->|"POST /v1/check (opt-in)"| W["clients without the snapshot"]
```

- **`pqready build`** refuses a registry database not built from `main` of the canonical repository (unless told
  otherwise for development), writes `out/<version>/` and a diff report against `current`.
- **`pqready publish`** signs `manifest.json` (ed25519; the signature is `manifest.json.sig`, over the exact bytes)
  and points `current` at the version with one rename. It refuses without `--ack` when the diff adds a `critical`,
  changes more than 5 % of the `warning` and above, or drops 20 % of the keys. Rollback is `publish` of an older
  version.
- **Manifest:** schema, version (content hash), `serial` (monotonic), `built_at`, `expires_at` (+14 days), registry
  commit, the change statuses, the state indicators, `layout: "snapshot"`, the snapshot's file name and SHA-256.
- **Server:** loads `current` into memory, re-checks it every 30 s, keeps the old one if a new one fails to load.
  `POST /v1/check`, `GET /v1/health`, and the static files. No address is logged. Stateless: replicas and a CDN go in
  front without code changes.
- **SDK (TypeScript, zero dependencies):** snapshot mode by default (fetch, verify signature and hash, keep in a
  storage adapter the wallet gives, refresh daily, refuse a lower serial or an expired snapshot); `resolve()`;
  `checkAccount`, `checkAccounts`, `checkTransaction`, `checkTypedData`, `checkMigration`; wallet caps (`maxLevel`,
  `surfaces`). Never throws. API mode is opt-in.

## 6. Failure modes

| Failure | Effect | Handling |
|---|---|---|
| Our host down | nothing new | the snapshot keeps answering until it expires (14 days); then `unavailable` |
| A bad registry commit | wrong alerts | built from `main` only; diff report; a person publishes; refusals on new criticals and mass changes |
| A tampered mirror | injected text | signature over the manifest, hash of the snapshot, pinned key in the SDK; lower serials refused |
| A card removed as not affected | stale alert | the snapshot expires; a dataset update removes it within a day |
| A wrong alert reaches users | trust lost | candidates excluded; rules reviewed with vectors; kill path: a rule drops a finding or a pattern, published within a day |
| RPC of the wallet down | state unknown | state `unknown`; the account's own relations still answer; `coverage` says what was not resolved |
| Traffic spike | | static files; server stateless |

## 7. Privacy and security

- Snapshot mode sends nothing about the user. API mode receives addresses and roles; the server logs no address,
  keeps no body, and `GET` URLs carry no address.
- `party` links of kind `fixer` name who controls a contract. They ship only inside the snapshot, without values;
  there is no lookup page for them.
- Text: templates are ours, ASCII, with parameters limited to a humanised project slug, short addresses, a role, a
  date and a count. The anti-phishing footer is fixed in the SDK: "This is a read-only note from the public
  registry. Nobody from this effort will ask for your keys, a signature, an approval or a transaction."
- The wallet builds "Learn more" from a pinned origin and the card's address; no URL comes from data.

## 8. Doors left open

- `layout: "filter+shards"` when the snapshot passes a few MB: a local filter of all keys, shards fetched on a hit.
- A registry sidecar `parties.tsv` written by the recipes, which would replace the wording classifier.
- Re-reading parties at the chain head; holders and approvals indexes; locales by template id; signed diffs.
- Scale: CDN, replicas, per-IP limits.

## 9. Wallet demo (Rabby)

Rabby is the only candidate where watch-only accounts reach the full signing screens with Sign disabled, so the demo
runs on real mainnet addresses and nothing can be signed. The change is a separate, non-blocking lane next to
Rabby's security engine (whose warnings disable Sign): one background service, one hook, one row, one drawer, six
mount points (dashboard strip, account-list dot, transaction row, typed-data row, the EIP-7702 reject screen, the
delegation list). Accounts: vitalik.eth (EIP-7702 delegation to Ambire's logic; DAI and USDe), a Trust Wallet
delegated account, Orderly's swap signer, the EF DeFi multisig, a fixed-gas wallet, and a fresh account for the
Tornado Cash deposit.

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

Kept against a review: templates ship in the (signed) data, not compiled into the SDK, so wording can be fixed
without an SDK release; wallets may override any template by id. The server also accepts a raw transaction, for
clients without the SDK.

## 11. Open questions for Anon

- Party links (signers, owners, fixers) are read from public card headers, but the card page does not show them.
  Shipped in the snapshot only, as above?
- Outreach first: should a named protocol's alert appear only some days after its team was told (a `notified` date)?
- Who promotes a dataset to stable, and where does the signing key live?
