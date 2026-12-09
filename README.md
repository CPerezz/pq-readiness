# pq-readiness

Tells a wallet which post-quantum findings are linked to its user, and what the user can do about each one.

The [post-quantum findings registry](https://github.com/ethereum/pq-chain-analysis) lists the mainnet contracts that
would stop working or lock funds under proposed protocol changes (EIP-8151, a draft), and the ones a quantum computer
could forge. pq-readiness links those findings to what a wallet already knows: the account and the code it runs, the
contracts that trust its key, the tokens it holds, the transaction or message it is about to sign. It returns alerts
ready to show: a level, a time frame, a headline and one action.

- **Private.** The wallet downloads one signed snapshot a day (about 1.6 MB gzipped) and decides on the device. No
  address leaves it.
- **Never in the way.** No call throws or blocks. When anything fails, the answer is "could not check".
- **Small.** A TypeScript SDK with no dependencies, or one HTTP request from any language.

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
    <td valign="top"><img src="demo/shots/sign-oxbow.png" alt="A row on the signing screen of a deposit"></td>
    <td valign="top"><img src="demo/shots/migrate-vitalik.png" alt="The checklist before turning the key off"></td>
  </tr>
  <tr>
    <td valign="top">A strip when a finding is linked to the account: the logic its EIP-7702 delegation runs
      accepts only its own key, a contract trusts its key as signer or owner, its wallet contract would stop
      working.</td>
    <td valign="top">A row when the transaction reaches a contract with a finding, such as a deposit into 0xbow
      Privacy Pools, whose proof verifiers a quantum computer could break.</td>
    <td valign="top">What to do first: move the tokens whose permits the old key could still sign, give the
      account's logic another key, have this key replaced where a contract stores it.</td>
  </tr>
</table>

A note opens to a picture of who is tied to what, when it matters and one thing to do
([screenshot](demo/shots/drawer-vitalik.png)). Nothing is shown when nothing applies, and nothing is ever
shown as "safe".

## Integrate it

The hosted feed follows the registry's `main`: CI looks every 15 minutes, then rebuilds, signs and deploys.

```ts
const pq = createClient({
  base: 'https://cperezz.github.io/pq-readiness',
  publicKeys: ['6b2ce7d76feb442b63fc782e2143286935b1c82f9073fa2d21fdf2ea5077a5bc'],
  storage,
});
```

[INTEGRATION.md](INTEGRATION.md) has the four steps to add the SDK, the five rules that keep it safe to ship, the
one HTTP request for other languages, and how to run your own feed. [AGENTS.md](AGENTS.md) orients a coding agent.

## How it works

```mermaid
flowchart LR
  R["findings registry"] --> B["pqready build<br>links + rules.toml"]
  B --> P["pqready publish<br>checks the diff, signs"]
  P --> H["static host<br>or pqready serve"]
  H -- "signed snapshot, once a day" --> S["SDK in the wallet<br>decides on the device"]
  H -- "POST /v1/check" --> A["clients without the SDK"]
```

- **Build** links each finding to the addresses and code hashes it concerns (the contract, the logic an account
  delegates to, the keys a contract trusts, the pools that rely on a verifier) and resolves `rules.toml` into
  ready-made answers per link: which level, time frame and sentence, for which account state and intent.
- **Publish** signs the release with Ed25519 and refuses what a client would refuse. A change that needs a person to
  look waits for `--ack`; the feed's CI gives it and writes what changed into its run summary. Releases are never
  rewritten and carry a serial, so a rollback is a new release that clients accept.
- **The SDK** checks the signature and the hash, keeps the snapshot, and answers with set lookups. It holds no rule
  logic, so an old SDK cannot misread new rules. Every sentence is one of our templates with a few safe parameters;
  registry text travels as data and never enters a sentence.

[ARCHITECTURE.md](ARCHITECTURE.md) has the data model, every kind of alert, the failure modes and the security model.

## Limits

- The findings are the registry's: written with AI assistance from chain state, most of them without a second review
  (`provenance()` says which, per alert). A hand check found 76 of 93 alerts fully backed by their finding. Its
  causes were fixed and the check has not been repeated, so expect some that are not.
- EIP-8151 is a draft, and no account can turn its ECDSA key off on mainnet today.
- No alert is not a clearance. The registry does not cover every contract, and some findings about a stored signer
  name a key that `build` cannot link (it lists them), so that key hears nothing.
- Ethereum mainnet only.

An alert that looks wrong is a finding to correct: open an issue in the
[registry](https://github.com/ethereum/pq-chain-analysis/issues). A fault that someone could use today, as opposed to
one that needs a quantum computer or a protocol change, goes to the registry privately, through its Security tab.
