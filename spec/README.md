# Protocol

What a client fetches, what it sends and gets, and how a request is decided. `src/compose.rs` and `sdk/src/lookup.ts`
implement the decision below. A client in another language implements this page and passes `vectors.json`.

## Endpoints

| | |
|---|---|
| `GET /v1/manifest.signed.json` | The manifest's exact text and its signatures. Static |
| `GET /v1/manifest.json` | The manifest alone, as signed. Static |
| `GET /v1/data/<snapshot>` | The snapshot the manifest names. Static, immutable |
| `POST /v1/check` | A request, answered with a report. Only `pqready serve`; the answer is not signed |
| `GET /v1/health` | The release being served and its days to expiry. Only `pqready serve` |

## Getting the snapshot

1. Fetch `/v1/manifest.signed.json` (at most 64 KB): `{ "manifest": "<text>", "sigs": [{ "key": "<hex>", "sig":
   "<hex>" }] }`. Accept it when one signature verifies (Ed25519, over the exact UTF-8 bytes of `manifest`) with one
   of your pinned public keys.
2. Parse the manifest. Refuse it when `schema != 1`, `layout != "snapshot"`, `serial` is lower than the highest
   serial seen before, `expires_at` is not in the future, or it is more than 30 days after `built_at`.
3. Fetch `/v1/data/<manifest.snapshot.path>`, reading at most `manifest.snapshot.bytes`; refuse it unless its
   SHA-256 is `manifest.snapshot.sha256`. Bound every read by time, body included.
4. Keep both; answer from them until a newer manifest verifies or the manifest expires (then answer
   "unavailable"). Refresh once a day; after a failure, wait (5 minutes, doubling) before trying again.

The snapshot is one JSON object:

| Field | |
|---|---|
| `schema`, `chain_id`, `as_of` | `1`, `1`, and the date of the chain state behind the findings |
| `registry_commit`, `changes` | The registry commit the findings come from, and the status of each protocol change: `{ "eip-8151": { "status": "draft" } }` |
| `indicators` | `[{ prefix, len, state, delegate }]`: short code that tells an account's state |
| `findings` | The findings, sorted by id. Links point at them by index. `curated: true` marks one this repository keeps itself (`curated/findings.sql`) because the registry does not list it; its page is `curated/README.md` |
| `relations` | `{ "<address or code hash>": [{ f, k, r, n, v }] }`: the links of a key. `f` indexes `findings`, `k` is the kind (`contract`, `runs`, `party`, `component`), `r` the role, `n` a note, `v` indexes `variants` |
| `variants` | `[[{ contexts, states, intents, level, when, template, rule }]]`: for one link, where it becomes an alert. The variants of one set never overlap |
| `templates` | `{ "<id>": { headline, body, action, headline_many, body_many, action_many, fold } }` |

## Request and report

```json
{ "chain_id": 1,
  "account": { "address": "0x…", "state": "delegated", "code": "0xef0100…", "delegate": "0x…",
               "running": ["0x…"], "code_hashes": ["0x…"] },
  "intent": "view | transact | sign | migrate",
  "migration": { "delegate": "0x…", "running": ["0x…"], "code_hashes": ["0x…"] },
  "tx": { "to": "0x…", "data": "0x…", "authorization_list": [{ "address": "0x…" }] },
  "typed_data": { "verifying_contract": "0x…", "addresses": ["0x…"] },
  "holdings": ["0x…"], "approved": ["0x…"] }
```

Only `account.address` is required. Give `account.state`, or `account.code` (the account's code when it is at most 23
bytes) and let the decision classify it. `running` and `code_hashes` are the addresses and code hashes of the code the
account runs (a proxy's implementation, a delegate's implementation).

```json
{ "schema": 1, "status": "ok", "verdict": "info",
  "dataset": { "version": "8e0cd5063cd000b1", "registry_commit": "d02272d3…", "as_of": "2026-11-18" },
  "coverage": { "as_of": "2026-11-18", "state": "delegated", "state_unknown": false },
  "alerts": [{
    "id": "ambireaccount7702-66b71dc6-7702-own-key-only:delegate:account", "rev": "af572866227f",
    "level": "info", "when": "before-key-off", "surface": "account",
    "template": "own-key-check", "rule": "own-key-check",
    "params": { "name": "Ambire", "key": "0x5a7f...6f6d", "count": "2", "…": "…" },
    "headline": "Before turning this key off, give this account's logic another key",
    "body": "…", "action": "…",
    "relation": { "context": "delegate", "kind": "runs",
                  "key": "0x5a7fc11397e9a8ad41bf10bf13f22b0a63f96f6d" },
    "depends_on": ["eip-8151"],
    "finding": "ambireaccount7702-66b71dc6-7702-own-key-only",
    "also": ["ambireaccount7702-9701ae64-7702-own-key-only"] }],
  "findings": {
    "ambireaccount7702-66b71dc6-7702-own-key-only": {
      "title": "Ambire account's funds lock if it takes its wallet logic as real code",
      "address": "0x66b71dc6f3c3ab6ffab508d9b5266f68bb39e67c", "severity": "INFORMATIONAL", "…": "…" },
    "ambireaccount7702-9701ae64-7702-own-key-only": { "…": "…" } } }
```

This is the answer for an account whose code is an EIP-7702 delegation to `0x5a7f…6f6d`, shortened where `…` stands.
`status` is `ok` or `unsupported_chain`. `verdict` is `none`, `info`, `warning` or `critical`, never a positive
state. The types are in `src/model.rs` and `sdk/src/types.ts`.

## Deciding one request

1. **State.** `account.state` if given; else from `account.code`: `0x` is `eoa`; the first of
   `snapshot.indicators` whose `prefix` starts the code and whose `len` is the code's length gives the state (and,
   with `delegate`, the delegate is the 20 bytes after the 3-byte prefix); other code is `contract`. No code and no
   state: `delegated` if `account.delegate` is given, else `unknown`.
2. **Intent.** `intent` if given; else `transact` with `tx`, `sign` with `typed_data`, else `view`.
3. **Subjects** (key, context), all lowercase:
   - the account: `self`;
   - in `migrate` with `migration.delegate`: that address, each of `migration.running` and each of
     `migration.code_hashes` as `delegate`, and nothing else the account runs;
     otherwise the delegate as `delegate`, and each of `account.running` and `account.code_hashes` as `delegate`
     when the state is `delegated` or `key-off`, else as `self`;
   - `tx.to`: `target`; addresses decoded from `tx.data` (`approve`, `increaseAllowance`, Permit2 `approve`:
     spender; `setApprovalForAll`: operator; transfers: recipient): spenders and operators `approved`, recipients
     `target`; each `tx.authorization_list[].address`: `new_delegate`;
   - `typed_data.verifying_contract`: `verifying`; each `typed_data.addresses` (the message's `spender` and
     `operator` fields): `approved`;
   - each of `holdings`: `holding`; each of `approved`: `approved`.

   A malformed required field (account, delegate, running, code hashes, `tx.to`, `tx.data`, the verifying
   contract) rejects the request. A malformed holding, approval or typed-data spender is skipped and counted in
   `coverage.skipped`. More than 200 subjects reject the request.
4. **Matches.** For each subject, each link in `snapshot.relations[key]`: the first variant of
   `snapshot.variants[link.v]` whose `contexts`, `states` and `intents` contain the subject's context, the state and
   the intent. Keep one match per finding: the lowest level rank (critical, warning, info), then the context first
   in this order: delegate, self, new_delegate, target, verifying, approved, holding.
5. **Same pattern.** Drop a `runs` match when a `contract` match in context `self` or `delegate` has a finding of the
   same pattern.
6. **Fold.** Group matches by (level, template, when, context, and the key unless the template has `fold`). In a
   group, order findings by severity (CRITICAL first) then id; the first speaks, the others go in `also`.
7. **Words.** Parameters of the speaking finding: `name` (its project, else "the contract"; at most 32
   characters), `Name` (its project, else "The contract"), `contract` and `key` (short addresses, `0x1234...abcd`;
   a 32-byte key is "the code of a listed contract"), `role` (signer, owner, committee member, admin; a `recent`
   party is a signer; else "key"), `a_role` (the same with "a" or "an"), `note` (else "dependency"), `category`
   (fixed words per category, in `compose.rs`), `date` (the finding's `as_of`), `count` (the group's size). With
   more than one finding, use `headline_many`, `body_many`, `action_many` when the template has them. Fill `{param}`
   in one pass and collapse whitespace.
8. **Ids.** `id` is `<finding>:<context>:<surface>`; `rev` is the first 12 hex digits of the SHA-256 of
   `level|when|template|finding id|severity|status|title|what_happens|team_action|<ids of the group, comma-joined>`.
9. **Order.** By level, then severity, then finding id. `verdict` is the first alert's level, else `none`.
   `surface`: `migration` in `migrate`; `signing` for target, verifying, approved and new_delegate outside `view`;
   else `account`.

Drop any alert whose level, time frame or surface you do not know. `chain_id` other than the snapshot's gives
`unsupported_chain` with no alerts.

## Vectors and sample data

- `vectors.json`: 79 cases, each `{ name, request, expect }`, where `expect` is the whole report or `{ "error": … }`
  for a request that must be rejected.
- `fixture/data/current/`: the release the cases are decided on (`manifest.json`, `manifest.signed.json`, the
  snapshot), built from `fixture/registry.db` (a cut of the registry with the 45 findings of `fixture-ids.txt`) and
  `../curated/findings.sql`. 45 reach the snapshot: 44 of the registry's (one has no link that a rule keeps) and the
  curated one.
- `test-signing.key`, `test-signing.pub`: the key that signs the sample release. It is public: never pin it in
  anything real.

The sample release has a frozen clock (2026-12-09) so that it is reproducible; its manifest expires on 2026-12-23,
after which a live client refuses it. After a change to `rules.toml`, `links.tsv` or `facts.tsv`:

```sh
sh spec/make-fixture.sh                        # rebuilds the release from fixture/registry.db
UPDATE_VECTORS=1 cargo test --test vectors     # rewrites every `expect`
cd sdk && bun test
```

To add or remove a finding, edit `fixture-ids.txt` and give the script a full registry database to cut again:
`sh spec/make-fixture.sh registry.db registry/studies/eip-8151-impact/results/code_family.csv.gz`.

Read the diff of `vectors.json` before committing it: it is what users will see.
