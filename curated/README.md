# Curated findings

Findings this repository keeps itself, for contracts the registry does not list but whose users still need the
warning. `findings.sql` holds them in the registry's own database format; `pqready build --curated
curated/findings.sql` adds them to a release, marked `curated`, and a wallet's "learn more" link for one of them
opens this page. A note from one of them that looks wrong is reported in
[this repository's issues](https://github.com/CPerezz/pq-readiness/issues), not the registry's.

## 0xce172ce1f20ec0b3728c9965470eaf994a03557a

**Tornado Cash's verifier: forged proofs could empty the pools that use it.**

Tornado Cash's 19 classic pools pay whoever presents a proof that this contract accepts: a Groth16 proof over the
BN254 curve, checked against a key fixed in the contract's code. No pool can switch to another verifier. A quantum
computer could derive the setup's secret from that key and forge proofs that empty the pools.

BN254 is weaker than its design even without one: the Ethereum Foundation advised on 2026-12-06 to treat it as
insecure against classical attackers, and Tornado Cash users to withdraw their funds calmly in the coming weeks
([its warning](https://blog.ethereum.org/en/2026/12/06/bn254-security-warning)).

- The verifier:
  [0xce17...557a on Etherscan](https://etherscan.io/address/0xce172ce1f20ec0b3728c9965470eaf994a03557a#code).
- The finding is the registry's card of 2026-11-18 (CC0), without its Reviewer notes.
