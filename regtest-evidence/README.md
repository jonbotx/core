# XBT BLAKE2b regtest evidence

Captured 2026-12-05 against **Bitcoin Knots `v29.4.2.knots20260508`**, running on
the x86 build VM (`start9packaging@192.168.8.176`). Binary:
`/home/start9packaging/from-codex-ln-stuff/swap-development-lab-build-20261107/bitcoind`
(the same build also has `bitcoin-cli`, not used here — RPC is driven directly).

These scripts are the reproducible source of the facts encoded in
`../XBT-CHAIN-NOTES.md` and in the `xbt-chain` crate. Run:
`python3 xbt_spike3.py` (or `4`) on the VM.

## Node

```
bitcoind -regtest -daemon -datadir=<D> \
  -blake2b_headline="spike" \
  -testactivationheight=blake2b@20 \
  -rdtsexpiry=2000000000 \
  -rpcuser=r -rpcpassword=r -fallbackfee=0.0001 -txindex=1
```

`-blake2b_headline` is mandatory; `-testactivationheight=blake2b@20` activates the
fork at block 20; `-rdtsexpiry` schedules RDTS; `-txindex` lets us fetch confirmed
raw transactions.

## Results

**Header size — 80 → 164 bytes at activation** (`xbt_spike2.py`):

```
blk19 bytes=80   header_version=0
blk20 bytes=164  header_version=2
```

**`getdeploymentinfo` — `blake2b` is a TOP-LEVEL key, not under `deployments`**:

```
top keys: ['hash', 'height', 'deployments', 'blake2b']
blake2b: {"height": 20, "active": true}
reduced_data: {"type":"flagday","height":20,"expiry_time":2000000000,"active":true}
deployments names: ['bip34','bip66','bip65','csv','segwit','testdummy','taproot','reduced_data']
```

**Unified sighash — the node wallet signs `0x21` post-fork** (`xbt_spike3.py`):

```
witness items: 2  sig: 3044...9d6821  last byte: 21
```

**Unified bit is floor-stamped regardless of requested base type** (`xbt_spike4.py`):

```
sighashtype=ALL    -> sig tail=21  allowed=True
sighashtype=NONE   -> sig tail=22  allowed=True
sighashtype=SINGLE -> sig tail=23  allowed=True
sighashtype=DEFAULT-> sig tail=21  allowed=True
```

**RDTS output limits enforced** (`xbt_spike3.py`): a 40-byte `OP_RETURN` reached
fee policy (script accepted); an **84-byte `OP_RETURN` was rejected with
`-26 scriptpubkey`** (the 83-byte `MAX_OUTPUT_DATA_SIZE`).

## Source cross-check

`v29.4.2.knots20260508` source at `/home/start9packaging/deepseek/knots-bpub`:

- `src/rpc/blockchain.cpp` — `getdeploymentinfo` pushes `blake2b` **top-level**
  (`DeploymentInfo` sets it after `deployments`); RDTS as `reduced_data` flagday.
- `src/script/interpreter.cpp` — digest selection
  `if (sighash_rules == UNIFIED && (nHashType & SIGHASH_UNIFIED)) → SignatureHashUnified else → SignatureHash`.
  i.e. **legacy sigs stay valid; unified is opt-in per signature.**
- `src/consensus/consensus.h` — `MAX_OUTPUT_SCRIPT_SIZE=34`,
  `MAX_OUTPUT_DATA_SIZE=83`, `REDUCED_DATA_MAX_BLOCK_WEIGHT=800000`,
  `COINBASE_MATURITY=100`.
- `src/script/script.h` — `MAX_SCRIPT_ELEMENT_SIZE_REDUCED=256`.
- `src/kernel/chainparams.cpp` — mainnet `Blake2bHeight=961640`,
  `RdtsExpiryTime=1819756800`, `CoinbaseMaturityLong=180*144` from `979919`,
  headline `8-30 NYPost Deride And Conquer`.
