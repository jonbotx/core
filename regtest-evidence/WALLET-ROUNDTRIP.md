# Phase 1 — XBT wallet signing round-trip against a live Knots BLAKE2b node

This is the end-to-end proof that the fork's Rust signing path produces a
consensus-valid XBT spend. It runs `xbt-wallet`'s integration test
`tests/regtest_roundtrip.rs` against a real Bitcoin Knots BLAKE2b regtest node.

## What it proves

1. The node is genuinely XBT: `getdeploymentinfo` reports a **top-level**
   `blake2b` object, `{"active":false,"height":20}` before the activation height
   and `{"active":true,...}` after mining past it. (No reliance on name/HRP/genesis.)
2. A P2WPKH spend signed with the **opt-in unified hash (`0x21`)** — computed by
   `xbt-sighash`, our port of Knots' `SignatureHashUnified` — is **accepted**
   (`testmempoolaccept → allowed:true`) and confirms with a witness signature tail
   of `0x21`.
3. The **same** spend signed with the **legacy `0x01`** hash is **also accepted**
   — i.e. it is replayable on Bitcoin. This is the hazard every XBT-leg spend must
   opt out of, and is exactly why the wallet routes signing through `xbt-sighash`.

## How to reproduce

```bash
# On the x86_64 build VM (bitcoind = Bitcoin Knots v29.4.2.knots20260508):
B=/home/start9packaging/from-codex-ln-stuff/swap-development-lab-build-20261107/bitcoind
D=/home/start9packaging/deepseek/xbt-wallet-regtest-$$
mkdir -p "$D"
"$B" -regtest -daemon -datadir="$D" \
    -blake2b_headline="xbt wallet test" -testactivationheight=blake2b@20 \
    -rdtsexpiry=2000000000 -rpcuser=r -rpcpassword=r -fallbackfee=0.0001 \
    -txindex=1 -rpcport=18593 -port=18594 -listen=0

export PATH=$HOME/.cargo/bin:$PATH
XBT_REGTEST_RPC_PORT=18593 XBT_REGTEST_RPC_USER=r XBT_REGTEST_RPC_PASS=r \
  cargo test -p xbt-wallet --test regtest_roundtrip -- --nocapture
```

The test self-skips (green) when `XBT_REGTEST_RPC_PORT` is unset, so plain
`cargo test` needs no node.

## Captured output (2026-12-05)

```
blake2b deployment (pre-fork): {"active":false,"height":20}
blake2b hardfork: {"active":true,"height":20}
unified (0x21) testmempoolaccept: [{"allowed":true,...,"txid":"30b025ea6536e36edb79ba3fbd304ec479ab7b60013b4e28e03bdf74e861e57b",...}]
legacy (0x01) testmempoolaccept: [{"allowed":true,...,"txid":"30b025ea6536e36edb79ba3fbd304ec479ab7b60013b4e28e03bdf74e861e57b",...}]
broadcast & confirmed 30b025ea6536e36edb79ba3fbd304ec479ab7b60013b4e28e03bdf74e861e57b, witness sig tail 0x21
```

Note the two `testmempoolaccept` results share the **same txid** (identical tx)
but different **wtxid** (different signature): the transaction is byte-identical
apart from the sighash byte, and both are valid on XBT. Only the `0x21` variant is
*not* also valid on Bitcoin.
