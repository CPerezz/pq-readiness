# @pq-readiness/client

The wallet side of [pq-readiness](../README.md). It downloads the signed snapshot, keeps it, and decides on the
device which registry findings are linked to an account, a transaction or a signature request. ES modules with
types, no runtime dependencies.

## Install

From a checkout:

```sh
cd sdk && npm install && npm pack                    # builds dist/, writes pq-readiness-client-0.1.0.tgz
npm install /path/to/pq-readiness-client-0.1.0.tgz   # in your project
```

It runs where `fetch`, `AbortController` and WebCrypto exist: browsers, extension service workers, Node and Bun.
WebCrypto Ed25519 is recent in Chromium, so an extension should pass its own `verify`, as the Rabby demo does:

```ts
import { ed25519 } from '@noble/curves/ed25519';
import { hexToBytes } from '@noble/hashes/utils';

const verify = async (publicKey: string, message: Uint8Array, signature: string) =>
  ed25519.verify(hexToBytes(signature), message, hexToBytes(publicKey));

const pq = createClient({ base, publicKeys, storage, verify });
```

## Use

```ts
import { createClient, resolve, whyText, provenance, learnMoreUrl, FOOTER } from '@pq-readiness/client';

const pq = createClient({
  base: 'https://cperezz.github.io/pq-readiness',
  publicKeys: ['6b2ce7d76feb442b63fc782e2143286935b1c82f9073fa2d21fdf2ea5077a5bc'],
  storage,
});
void pq.refresh();

const account = await resolve(provider, address);
const report = await pq.checkAccount(account, { holdings, approved });

if (report.status === 'ok') {
  for (const a of report.alerts) {
    // a.level, a.when, a.surface, a.headline, a.body, a.action
    // whyText(a, report.findings), provenance(a, report.findings)
    // learnMoreUrl(report.findings[a.finding])
  }
  // FOOTER under the list
}
```

## `createClient(options)`

| Option | Default | |
|---|---|---|
| `base` | required | The host. It serves `/v1/manifest.signed.json` and `/v1/data/<snapshot>` |
| `publicKeys` | none | Ed25519 public keys, hex. The manifest must be signed by one of them. Two entries while a key rotates |
| `storage` | none | `{ get(key), set(key, value) }`, both returning promises, for strings under four keys that start with `pqr.`. The snapshot is one string of about 11 MB: `chrome.storage.local` needs the `unlimitedStorage` permission; IndexedDB or a file also work. Without storage the snapshot is downloaded again after every restart |
| `timeoutMs` | `1500` | Upper bound of one check |
| `refreshMs` | one day | How often the snapshot is refreshed |
| `maxLevel` | none | Your cap: no alert above this level |
| `surfaces` | all | Only alerts for these surfaces |
| `verify` | WebCrypto | `(publicKeyHex, messageBytes, signatureHex) => Promise<boolean>`, for a runtime without WebCrypto Ed25519. The Rabby demo passes `@noble/curves` |
| `sha256` | WebCrypto | `(bytes) => Promise<hex>` |
| `mode` | `'snapshot'` | `'api'` posts every request to `base + /v1/check` instead. The host then sees the addresses, and its answer is not signed |
| `allowUnsigned` | `false` | Accept a dataset with no `publicKeys`. Development only |
| `fetch`, `now` | globals | For tests |

## The checks

Every check resolves within `timeoutMs` and never throws.

| Call | When | Pass |
|---|---|---|
| `checkAccount(account, { holdings, approved })` | The wallet opens or the account changes | Token and position contracts the account holds; spenders it approved. Both optional |
| `checkAccounts(accounts)` | An account list | |
| `checkTransaction(account, { to, data, authorization_list })` | Before signing a transaction | The raw transaction. Spenders, operators and recipients are decoded from `data` |
| `checkTypedData(account, typedData)` | Before signing EIP-712 data | The `eth_signTypedData_v4` payload, as an object or a string |
| `checkMigration(account, { holdings, approved, destination })` | Your "turn the key off" flow | `destination`: the logic the account will run afterwards, when it changes (an address, or what `resolve` returns for it) |
| `refresh()` | Start-up, and whenever the wallet wakes | Brings the snapshot up to date. It costs nothing while the stored one is fresh |
| `status()` | Diagnostics | `{ version, serial, expires_at, error }` |

One request takes at most 200 addresses (the account, holdings and approvals together). The Rabby demo passes the
150 largest positions. Ethereum mainnet only: with `chainId` in the options (the last argument), another chain
answers `status: 'unsupported_chain'` with no alerts.

## A report

| Field | |
|---|---|
| `status` | `'ok'`, `'unsupported_chain'`, or `'unavailable'` with a `reason`: could not check |
| `alerts` | Most important first. Empty is the usual answer: most accounts and most requests have no finding |
| `findings` | The findings the alerts cite, by id |
| `coverage.state` | The account state the report was decided for: `eoa`, `delegated`, `key-off`, `keyed`, `contract`, `unknown` |
| `coverage.state_unknown` | The account's code could not be read, so notes about its delegation and its tokens may be missing. Say so |
| `coverage.skipped` | Holdings or spenders that were not addresses and were left out |
| `verdict` | The highest level, or `'none'`. Never a positive state |

An alert:

| Field | |
|---|---|
| `level` | `critical`: the account loses something unless the user acts first. `warning`: plan for it. `info`: worth knowing |
| `when` | `now`, `before-key-off`, `before-fork` (if EIP-8151 ships), `long-term` (needs a quantum computer; none exists) |
| `surface` | `account`, `signing` or `migration`: where it belongs. A check before signing also returns the account's own notes, so filter on `signing` there |
| `headline`, `body`, `action` | Plain ASCII text, ready to show |
| `id`, `rev` | Store a dismissal under `id`, per account. Show the alert again when `rev` changes: its level, its words or the finding changed |
| `relation` | Why this user sees it: `{ context, kind, role, key }`. `whyText` says it in a sentence |
| `finding`, `also` | Ids into `findings`. `also` lists further findings folded into this line |
| `template`, `params` | For a wallet that words alerts itself |

A finding carries the registry's public fields, among them `title`, `what_happens` and `team_action` (registry text
written for the contract's team: show it labelled as such, never as your own words), `address`, `project`, `as_of`,
`evidence`, and `severity`, which rates the contract for its team. Do not show `severity` as the user's level.
`curated: true` marks a finding this repository keeps itself because the registry does not list it
([curated/](../curated/README.md)). `src/types.ts` has them all.

## Showing an alert

| Helper | |
|---|---|
| `whyText(alert, findings, labels?)` | "This account holds DAI (0x6b17...1d0f)." `labels` maps addresses to your own token symbols |
| `provenance(alert, findings)` | "State of 2026-11-18, written with AI assistance, 9 of 14 not independently reviewed." A curated finding adds "kept by pq-readiness" |
| `learnMoreUrl(finding)` | The finding's page on the registry's site, or on [curated/README.md](../curated/README.md) for a curated one. Never open a URL that arrived in data |
| `FOOTER` | The fixed line under every list of alerts: nobody will ask for keys, signatures, approvals or transactions |
| `REPORT_URL` | Where a user reports a note that looks wrong: the registry's issues |
| `reportUrl(findings)` | Where to report the notes of a list: this repository's issues when they all come from curated findings, else `REPORT_URL` |

Keep the five rules of [INTEGRATION.md](../INTEGRATION.md#hook-it-into-a-wallet), and two more:

- Keep the notes out of your security engine's gate: their own label and mark, behind their own error boundary.
- Lead with the headline and the action. The Rabby demo keeps `body` and the registry's text behind "More details".

## Testing your UI

- `../spec/vectors.json` holds 79 requests, each with the whole report it gets on the sample data: feed the reports
  to your renderer.
- They carry `info` and `warning` only. No request gives `critical` while EIP-8151 is a draft. To see what a
  scheduled EIP-8151 looks like, build the sample data with the status changed, from the repository root:

  ```sh
  sed 's/^status = "draft"/status = "scheduled"/' rules.toml > rules-scheduled.toml
  pqready build --registry-db spec/fixture/registry.db --families spec/fixture/code_family.csv.gz \
    --rules rules-scheduled.toml --links links.tsv --facts facts.tsv --out data-scheduled
  pqready publish --data data-scheduled --ack --sign-key spec/test-signing.key \
    --pubkey "$(cat spec/test-signing.pub)"
  pqready check --data data-scheduled --state contract \
    --address 0xfd1e02b42694e845fbf28741e5ce9881507d9551
  ```

  The last command prints a `critical` alert; `pqready serve --data data-scheduled` serves the same to the SDK.

## Reading the account: `resolve(provider, address, options?)`

`provider` is an EIP-1193 provider: `{ request({ method, params }) }`. `resolve` returns the account with its state,
its EIP-7702 or key-off delegate, the implementation behind a proxy or clone, and the code hashes of what it runs. It
makes one call for a plain account and a handful for a proxy, never throws, and answers `state: 'unknown'` after
`timeoutMs` (default 3000). Cache the result; the Rabby demo keeps it five minutes.

Pass `keccak256: (hex) => hex` (viem's fits) so that code hashes come from `eth_getCode`. Without it they come from
`eth_getProof`, which some endpoints refuse.

## Other exports

- `decide(snapshot, version, request, sha256)`: the decision itself, a pure function over a snapshot.
- `typedDataRef(typedData, account?)`: the verifying contract of an EIP-712 payload and the spenders it names.
- `addressArgs(data)`: the spender, operator or recipient in a transaction's calldata.
- The types of the request and the report: `Account`, `CheckRequest`, `Report`, `Alert`, `Finding`, `Result`.

## Develop

```sh
bun test             # the shared cases of ../spec/vectors.json, and the client on a failing network
npm run typecheck
npm run build        # dist/
```

Imports inside `src/` carry `.js` extensions, so the build runs in Node as it is.
