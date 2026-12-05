# Two-leg atomic swap (BTC ↔ XBT) on regtest

The whole point of the fork, demonstrated end to end on two real regtest nodes:
Bob (has BTC, wants XBT) and Alice (has XBT, wants BTC) complete an atomic swap
linked by a single preimage. It runs `xbt-htlc`'s integration test
`tests/two_leg_swap.rs`.

## The protocol it exercises

1. **Bob locks BTC** in an HTLC claimable by Alice with the preimage `p`,
   refundable by Bob after `t_btc`.
2. **Alice locks XBT** in an HTLC committing to the *same* `H = sha256(p)`,
   claimable by Bob with `p`, refundable by Alice after `t_xbt`, with
   **`t_xbt < t_btc`**.
3. **Bob claims the XBT**, revealing `p` on the XBT chain (XBT leg signed `0x21`).
4. **Alice reads `p`** from the XBT chain and **claims the BTC** (BTC leg signed
   ordinary `0x01`, the correct choice — the BTC funding UTXO is a post-split coin
   that exists only on BTC).

The timelocks guarantee safety: if Bob stalls, Alice refunds XBT at `t_xbt` and
Bob refunds BTC at `t_btc`; if Bob claims, Alice has until `t_btc > t_xbt` to
claim in turn. Neither party can take both legs.

## Two nodes

Both are Bitcoin Knots `v29.4.2.knots20260508` regtest; only one has the BLAKE2b
fork enabled. The test asserts the identities: the wall-clock node reports **no**
top-level `blake2b` (it is the BTC chain, 80-byte headers), the other reports
`blake2b.active = true` (XBT, 164-byte headers).

```bash
B=/home/start9packaging/from-codex-ln-stuff/swap-development-lab-build-20261107/bitcoind
# BTC leg (plain regtest):
"$B" -regtest -daemon -datadir=/tmp/btc -rpcuser=r -rpcpassword=r \
      -fallbackfee=0.0001 -txindex=1 -rpcport=18703 -listen=0
# XBT leg (blake2b regtest):
"$B" -regtest -daemon -datadir=/tmp/xbt -blake2b_headline=htlc \
      -testactivationheight=blake2b@20 -rpcuser=r -rpcpassword=r \
      -fallbackfee=0.0001 -txindex=1 -rpcport=18593 -listen=0
```

## How to reproduce

```bash
export PATH=$HOME/.cargo/bin:$PATH
BTC_REGTEST_RPC_PORT=18703 XBT_REGTEST_RPC_PORT=18593 \
  XBT_REGTEST_RPC_USER=r XBT_REGTEST_RPC_PASS=r \
  cargo test -p xbt-htlc --test two_leg_swap -- --nocapture
```

Self-skips (green) unless both RPC ports are set.

## Captured output (2026-12-05)

```
Bob locked BTC at f0c105317b02f4fdb3072815b50c4d347a30e7cfc7a2f61bebd5413c1851623e:0; Alice locked XBT at ab7fc850808154bc3be16d4ab977d624ce4178f803a76fbfcabca1ee9264d6b7:1
Bob claimed XBT (0x21): 5360b5de5ff136585c50fd1b73b353671e13b0c9816e821f9ee528141d4a644e
Alice claimed BTC (0x01): 91b5ed5e034418a8860b9f82ec73b1d027bf90cc2b327d00a4e1c0438e2ed275
test btc_xbt_atomic_swap ... ok
```

## What this establishes

* The HTLC construction works on **both** chains; the XBT leg is replay-protected
  (`0x21`) and the BTC leg is ordinary (`0x01`).
* The atomic-linkage works: the XBT claim reveals the preimage that unlocks BTC.
* Both spend paths (and, separately in `HTLC-ROUNDTRIP.md`, the refund path with
  its CSV timelock) are accepted by the real nodes under default Knots policy.

What is **not** yet built: the production state machines, P2P message flow, and
persistence (Phases 4–5). This test drives the swaps directly.
