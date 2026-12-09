# Rabby demo

Rabby (MIT) with the readiness notes added, run against real mainnet accounts imported watch-only: Rabby shows a
watch-only account's full signing screens with Sign disabled, so nothing can be signed. `rabby.patch` is the whole
change, against Rabby `0ed467e`:

| Part | Lines |
|---|---|
| `src/background/service/pqReadiness/index.ts`: reads the account through Rabby's RPC (code hashes with Rabby's keccak), holdings from Rabby's portfolio API, dismissals per account in Rabby's store, Rabby's Ed25519 | 145 |
| `src/background/service/pqReadiness/sdk/`: a copy of `sdk/src` | 703 |
| `src/ui/component/PQReadiness/index.tsx`: strip, signing row, drawer, key-off preview, EIP-7702 note, each behind an error boundary | 470 |
| Rabby's own files (controller methods, service registration, four mount points) | about 40 |

## Run it

1. Snapshot and server (from the repository root):

   ```sh
   cargo build --release
   ./target/release/pqready keygen --out .work/demo-signing.key          # prints the public key
   ./target/release/pqready build --registry-db <registry.db> --rules rules.toml --out .work/data \
     --families <registry>/studies/eip-8151-impact/results/code_family.csv.gz --links links.tsv --facts facts.tsv
   ./target/release/pqready publish --data .work/data --release <release printed by build> \
     --sign-key .work/demo-signing.key --pubkey <public key> --ack
   ./target/release/pqready serve --data .work/data --addr 127.0.0.1:8787 --pubkey <public key>
   ```

   `registry.db` is the registry's own database (`tools/ingest.py` in `pq-chain-analysis`, built from `main`).

2. Rabby: clone `RabbyHub/Rabby` at `0ed467e`, `git apply demo/rabby.patch`, set `PQ_READINESS_BASE`
   (`http://127.0.0.1:8787`) and `PQ_READINESS_PUBLIC_KEYS` in `src/background/service/pqReadiness/index.ts`,
   then `yarn && yarn build:dev`. The build needs about 8 GB of memory.

3. The dapp: `python3 -m http.server 8788 -d demo/dapp`.

4. The tour: `cd demo && bun install && DIST=<Rabby>/dist CHROME=<Chrome for Testing> bun tour.mjs`. It starts
   Chrome with a fresh profile, onboards with a throwaway key, imports the five accounts and saves a screenshot of
   every surface to `demo/shots/`. Start the demo dapp first (step 3). Use a fresh profile after each rebuild: Chrome keeps the service worker's
   imported scripts across restarts of the same profile, so an old background would keep running.

## What it shows

| Account or request | What Rabby shows |
|---|---|
| vitalik.eth (EIP-7702 to Ambire's logic) | strip: before turning the key off, give this logic another key (Ambire's logic takes keys the account adds). Key-off preview: make sure another key is set; move the balances of the tokens whose permits the old key could still sign first |
| Trust Wallet account (EIP-7702) | strip: keep the delegation; preview: this logic would lock the account with the key off |
| Orderly swap signer | strip: a contract trusts this key; preview: have it replaced at Orderly first |
| EF DeFi multisig (Safe, ECDSA owners) | strip: its owners sign with keys a quantum computer could forge (long term, nothing to do today); no key-off preview, a contract has no key |
| Fixed-gas wallet | strip: would stop working if EIP-8151 activates (a draft) |
| A deposit into 0xbow Privacy Pools or a Tornado Cash pool | a row on the signing screen: its verifiers cannot be replaced; plan to withdraw |
| A send to the fixed-gas wallet | a row: that contract would stop working if EIP-8151 activates |
| A Railgun transaction, a 1inch approval, a Seaport order, a DAI permit | nothing: no decision for the user there today (approvals show in the key-off preview instead) |
| An EIP-7702 authorization to Ambire's logic | a note on Rabby's "not supported" screen: fine as a delegation; the logic takes other keys once the account adds them, so add one before turning the key off |
| Server stopped | the same notes, from the stored snapshot |

Every note carries its level's colour (red, orange, blue) and a mark for what it is about, opens to a picture of who
is tied to what, when it matters and the action (words behind "More details"), never touches Sign, and renders
nothing if it fails. Not built: a setting to turn the notes off, translations, and an approvals-page integration (the SDK
accepts `approved` spenders for it).
