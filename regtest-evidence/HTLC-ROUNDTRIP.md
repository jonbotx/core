# Phase 3 — HTLC script + spend round-trip against a live Knots BLAKE2b node

This proves the swap's core building block: a real P2WSH **hash-time-locked
contract** funded on XBT, then **claimed** with the preimage and **refunded**
after its CSV delay — every XBT-leg spend signed with the opt-in unified hash
(`0x21`). It runs `xbt-htlc`'s integration test `tests/regtest_htlc.rs`.

## Script

```text
  OP_IF
      OP_SHA256 <payment_hash> OP_EQUALVERIFY <receiver_pubkey> OP_CHECKSIG
  OP_ELSE
      <csv_delay> OP_CHECKSEQUENCEVERIFY OP_DROP <sender_pubkey> OP_CHECKSIG
  OP_ENDIF
```

P2WSH (`OP_0 <sha256(script)>`, 34 bytes). The receiver claims by revealing the
preimage; the sender refunds after `csv_delay` relative blocks. Both chains are
Bitcoin lineage, so the *same* construction serves the BTC leg (signed with
ordinary `0x01`) and the XBT leg (signed `0x21`).

## What it proves

1. A claim signed `0x21` is **accepted and confirmed**; the confirmed witness
   reveals the 32-byte preimage and the signature tail is `0x21`.
2. A refund attempted **before** the CSV delay is **rejected**
   (`non-BIP68-final`) — the timelock actually binds.
3. A refund **after** the delay, signed `0x21`, is **accepted and confirmed**.

## How to reproduce

```bash
# On the x86_64 build VM, with a Knots BLAKE2b regtest node at :18593
# (see WALLET-ROUNDTRIP.md for the node recipe):
export PATH=$HOME/.cargo/bin:$PATH
XBT_REGTEST_RPC_PORT=18593 XBT_REGTEST_RPC_USER=r XBT_REGTEST_RPC_PASS=r \
  cargo test -p xbt-htlc --test regtest_htlc -- --nocapture
```

The test self-skips (green) when `XBT_REGTEST_RPC_PORT` is unset.

## Captured output (2026-12-05)

```
HTLC claim (0x21) testmempoolaccept: [{"allowed":true,...,"txid":"040cfae94e7e59c04a0cfda36ad6e6957ee286581e6eaf3277d40043779a9583",...}]
HTLC claimed & confirmed 040cfae94e7e59c04a0cfda36ad6e6957ee286581e6eaf3277d40043779a9583
HTLC early refund testmempoolaccept: [{"allowed":false,"reject-details":"non-BIP68-final",...}]
HTLC mature refund (0x21) testmempoolaccept: [{"allowed":true,...,"txid":"7cac16613b1193364aeac154b4e65b368e9a68f97fb79d9bedb1460dfadfc946",...}]
HTLC refunded & confirmed 7cac16613b1193364aeac154b4e65b368e9a68f97fb79d9bedb1460dfadfc946
```

## Note: a Knots policy gotcha (diagnosed)

The very first attempt was rejected by Knots' default mempool policy with
`txn-datacarrier-nonstandard`. The cause was **our bug**, not the design: a
native-P2WSH witness was missing its final element (the witness script), so
Knots' data-carrier heuristic inspected the wrong "script" (the `0x01` selector)
and counted it as data. Appending the witness script (correct P2WSH) fixed the
transaction *and* the policy verdict: it now passes under Knots **default**
policy (`-rejectdeadbranches=1`, `-acceptnonstddatacarrier=0`). The two
diagnostic nodes (`-rejectdeadbranches=0`, `-acceptnonstddatacarrier=1`,
`-corepolicy=1`) all then failed identically on `Witness program hash mismatch`,
confirming the missing script element as the single root cause.
