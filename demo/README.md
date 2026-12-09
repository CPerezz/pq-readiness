# Rabby demo

[Rabby](https://github.com/RabbyHub/Rabby) with the SDK added. The accounts are real mainnet accounts imported
watch-only ([the list](shots/switcher.png)): Rabby shows a watch-only account's full signing screens with Sign
disabled, so nothing can be signed.

`pq-readiness-demo.mp4` is a one-minute recording of four of the screens below, with captions.

`rabby.patch` is the whole change, against Rabby `0ed467e`:

| Part | |
|---|---|
| `src/background/service/pqReadiness/index.ts` (210 lines) | The wiring: one client, the account read through Rabby's RPC, token holdings from Rabby's portfolio API, dismissals in Rabby's store, Rabby's own Ed25519 |
| `src/background/service/pqReadiness/sdk/` | A copy of the built SDK (`sdk/dist`) |
| `src/ui/component/PQReadiness/index.tsx` | The UI: dashboard strip, signing row, drawer, key-off preview, EIP-7702 note, each behind its own error boundary |
| Nine of Rabby's own files, 49 lines | Controller methods, the service's registration, four mount points, a lint ignore |

Rabby is MIT-licensed; the patch's context lines are Rabby's code.

## Run it

1. A server with every finding. Build `registry.db` and the release as
   [INTEGRATION.md](../INTEGRATION.md#run-it-yourself) says (its second block), but sign with the test key and serve
   on port 8787, which is what the patch pins
   (`PQ_READINESS_PUBLIC_KEYS` and `PQ_READINESS_BASE` in the service file):

   ```sh
   PUB=$(cat spec/test-signing.pub)
   pqready publish --data data --ack --sign-key spec/test-signing.key --pubkey $PUB
   pqready serve --data data --addr 127.0.0.1:8787 --pubkey $PUB
   ```

2. Rabby (Node 22, Yarn 4, about 8 GB of memory):

   ```sh
   git clone https://github.com/RabbyHub/Rabby && cd Rabby && git checkout 0ed467e
   git apply /path/to/pq-readiness/demo/rabby.patch
   yarn && yarn build:dev        # a watch build into dist/
   ```

3. The demo dapp, whose buttons send the requests: `python3 -m http.server 8788 -d demo/dapp`.

4. Load `Rabby/dist` as an unpacked extension, or let the tour do it:

   ```sh
   cd demo && bun install
   DIST=/path/to/Rabby/dist CHROME=/path/to/chrome-for-testing bun tour.mjs
   ```

   The tour starts the browser with a fresh profile, sets Rabby up with a throwaway key, imports the five accounts
   watch-only, sends every request of the dapp and writes `shots/`. `CHROME` must be a Chromium that still loads
   unpacked extensions from the command line, such as Chrome for Testing (`bunx playwright install chromium`).

## What it shows

| Account or request | What Rabby shows | Screens |
|---|---|---|
| vitalik.eth, with an EIP-7702 delegation to Ambire's logic | Before turning the key off, give this logic another key: it takes keys the account adds. In the key-off preview: move the tokens whose permits the old key could still sign | [strip](shots/dash-vitalik.png), [note](shots/drawer-vitalik.png), [preview](shots/migrate-vitalik.png) |
| An account delegated to Trust Wallet's logic | Keep the delegation as it is. In the preview: this logic would lock the account once the key is off | [strip](shots/dash-trust.png), [note](shots/drawer-trust.png), [preview](shots/migrate-trust.png) |
| Orderly's swap signer | A contract trusts this key as a signer. In the preview: have it replaced there first | [strip](shots/dash-orderly.png), [note](shots/drawer-orderly.png), [preview](shots/migrate-orderly.png) |
| The EF DeFi multisig, a Safe with ECDSA owners | Its owners sign with keys a quantum computer could forge: long term, nothing to do today. No key-off preview, since a contract has no key | [strip](shots/dash-efsafe.png), [note](shots/drawer-efsafe.png) |
| A wallet with a fixed gas budget for signature checks | It would stop working if EIP-8151 activates | [strip](shots/dash-fixedgas.png), [note](shots/drawer-fixedgas.png) |
| A deposit into a Tornado Cash pool or into 0xbow Privacy Pools | A row on the signing screen: the verifier cannot be replaced; plan to withdraw | [Tornado Cash](shots/sign-tornado.png), [its note](shots/sign-tornado-drawer.png), [0xbow](shots/sign-oxbow.png) |
| A send to the fixed-gas wallet | A row: that contract would stop working if EIP-8151 activates | [row](shots/sign-fixedgas.png) |
| A Railgun call, a 1inch approval, a Seaport order, a DAI permit | Nothing: the user has no decision to make there today | [Railgun](shots/sign-railgun.png), [approval](shots/sign-approve1inch.png), [order](shots/sign-seaport.png), [permit](shots/sign-permit.png) |
| An EIP-7702 authorization to Ambire's logic | A note on Rabby's "not supported" screen: fine as a delegation; add another key to this logic before turning the key off | [note](shots/sign-auth7702.png) |
| The server stopped | The same notes, from the stored snapshot | |

Not built: a setting to turn the notes off, translations, and the approvals page (the SDK takes `approved` spenders
for it).

## Changing the patch

Edit the files in the Rabby checkout. After an SDK change, run `npm run build` in `sdk/` and copy `sdk/dist/*` over
`src/background/service/pqReadiness/sdk/`. Then write the patch again, from the Rabby checkout:

```sh
git add -N src/background/service/pqReadiness src/ui/component/PQReadiness
git diff > /path/to/pq-readiness/demo/rabby.patch
```
