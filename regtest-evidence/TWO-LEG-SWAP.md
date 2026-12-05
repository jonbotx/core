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
Bob locked BTC at a11bffdeae9a46bcc04e21bbd35ad11f945543190f27f02ec7b4e21f7474e2f4:1; Alice locked XBT at 437e7b20f496f354e744738ae865f9d0ef0c45971447714eb5909490d6a9d5a5:1
Bob claimed XBT (0x21): 652c2cc7fe41e458881d1f240dace1d6bfbbf0a86267a41d5a49b109c701ce33
Alice claimed BTC (0x01): 2b2b51b9b47d13595419940f7ccae08d77cb506b00d1d7d03bc947b85aa5b5b0
Fallback: Alice refunded XBT (153aa7d3806555bc083743f0688f6cd24cb2c8842bb24559484b9b2dce91561d); Bob refunded BTC (6cec3214c787abe607d38c7c6a87af14ffc8bbc8641199fdb9c63760080747bd)
on BTC, a 0x21 claim: [{"allowed":false,"reject-details":"mempool-script-verify-flag-failed (Signature opts in to the hardfork, which is not active here)",...}]
on BTC, the 0x01 twin: [{"allowed":true,...}]
test btc_xbt_atomic_swap ... ok
```

The test runs **both** outcomes:

* the happy path (above: Bob claims XBT, Alice claims BTC), and
* the **safety path** — Bob stalls, so after the timelocks Alice refunds the XBT
  (`0x21`) and Bob refunds the BTC (`0x01`). Both refunds are accepted and
  confirmed, proving neither party can be stuck.

## What this establishes

* The HTLC construction works on **both** chains; the XBT leg is replay-protected
  (`0x21`) and the BTC leg is ordinary (`0x01`).
* **The replay protection is real**: the *same* HTLC funded on the BTC node
  accepts the `0x01`-signed claim but **rejects** the `0x21`-signed twin with
  `Signature opts in to the hardfork, which is not active here`. So an XBT-leg
  signature can never be mined on the BTC chain.
* The atomic-linkage works: the XBT claim reveals the preimage that unlocks BTC.
* Both spend paths (claim **and** refund, with the CSV ordering `t_xbt < t_btc`)
  are accepted by the real nodes under default Knots policy.

What is **not** yet built: the production state machines, P2P message flow, and
persistence (Phases 4–5). This test drives the swaps directly.
