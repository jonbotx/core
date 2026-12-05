# XBT chain facts for the Eigen BTC→XBT fork

Verified reference for implementing the XBT side of the swap. Sources: the
`blake2b-bitcoin` skill (`references/xbt-blake2b.md`, `references/this-machine.md`),
the canonical `chain_identity.py`, and the **Shrike** review
(`/var/lib/opencode/workspace/shrike-review/`). These are what the code must
encode; do not assert from memory.

## What XBT is (and is not)

- A **proof-of-work fork of Bitcoin** (Bitcoin Knots lineage, "BIP-110/RDTS" →
  BLAKE2b). **Same money, keys, addresses, sighash algorithm, supply, emission**
  as BTC. Only **proof of work** (SHA-256d → BLAKE2b) is permanently changed; the
  RDTS data limits (~Sep 2027) are temporary.
- **Not Monero.** XBT is script-capable and UTXO-based exactly like Bitcoin, so
  the swap does **not** need Monero's adaptor-signature/multisig coupling — a
  plain **hash-time-locked contract (HTLC)** pair links the legs (see `XBT.md`).

## Identity anchors (the only safe way to name the chain)

- **Activation height `961640`** (first BLAKE2b block, 30 Aug 2026).
- **Activation hash**
  `0000000000000050c1e5f69672f459293be14f46e5a494e7a8c8541396f18eeb`.
- Device-declared (**local** backend "RDTS" fork), whereas the **local operator** / chain follows XBT.
  split at `961632`.
- **Wire identity masquerades as Bitcoin:** network name `bitcoin` / `main`,
  BOLT11 HRP `bc`, **shared genesis and address prefixes**. Identity must be
  proven by **feature bits + activation pin + `getdeploymentinfo`**, never by
  name/HRP/genesis.
- **`getdeploymentinfo` reports `blake2b` at the top level** (a sibling of
  `deployments`, present only when the fork is scheduled) — **not** inside the
  `deployments` map:
  `{"hash":…, "height":…, "deployments":{…}, "blake2b":{"height":961640,"active":true}}`.
  So the check is `deploymentinfo.blake2b == { height: 961640, active: true }`
  **plus** the activation-block-hash pin. (Verified on a live node; see
  `regtest-evidence/`.) The `xbt-chain` crate models this exactly.
- Mainnet fork constants from Knots `v29.4.2.knots20260508`
  `kernel/chainparams.cpp`: headline **`8-30 NYPost Deride And Conquer`**,
  `Blake2bTargetShift = 22`, stale-peer common height **`961631`**.
- Legacy XBT profile (`xbt-experimental-v1`) uses network `xbt`, HRP `xbt`;
  the current profile (`xbt-privkeyio-v1`) uses `bitcoin`/`bc`. Eigen talks to
  the current profile.

## Block header + PoW

- **80-byte header → 164-byte BLAKE2b header** from activation onward.
  `getblockheader … false` returns **328 hex chars (164 bytes)** post-activation
  vs 160 (80) pre. Verbose `getblockheader` has `header_version` = 0 before / **2**
  after.
- Consequence: **light clients/Electrum servers need XBT-aware header handling**;
  Dashjr declared standard light-client compatibility out of scope. XBT Fulcrum /
  XBT-aware Electrum exists (Shrike uses a Fulcrum backend); Bitcoin Core
  (bitcoind RPC) also works and is the simplest backend for a full node.

## Replay protection — `SIGHASH_UNIFIED`

- BTC and XBT **share history to 961632**; an ordinary signature is valid on
  **both** chains → a broadcast can be replayed. `SIGHASH_UNIFIED` is the
  **opt-in, directional** protection.
- On-wire form: the signature's final hash-type byte is **`0x21`**
  (`0x20` = unified opt-in bit | `0x01` = SIGHASH_ALL); `NONE`→`0x22`,
  `SINGLE`→`0x23`, `|0x80` for `ANYONECANPAY`. Pre-fork txs carry `0x01`.
- **Opt-in is per signature and genuinely optional at consensus** (verified in
  Knots `interpreter.cpp` + on a live regtest): post-fork, verification does
  `if (unified_rules_active && (hash_type & 0x20)) { unified digest } else { legacy digest }`.
  So **legacy `0x01` signatures stay valid on XBT after the fork — they are just
  replayable to BTC.** A wallet that wants replay safety **must** set `0x20`.
  The Knots wallet sets it automatically at/after the fork (verified: asking the
  wallet for `ALL` still yields `0x21`).
- **The unified message** is a single SHA-256 of a tagged preimage, tag
  **`"UnifiedSighash"`**, laid out like BIP341 (epoch byte `0`; hash type byte;
  tx version; a **5-byte** locktime; per-input aggregates of prevouts / spent
  amounts / spent scripts / sequences / outputs; a **script-type** separator
  byte `0`=base `1`=witness_v0 `2`=taproot `3`=tapscript; `nIn` or the
  ANYONECANPAY prevout/spent-output/sequence; scriptCode / annex; etc.). See
  `xbt-chain/src/sighash.rs` for the recorded layout and constants.
- **rust-bitcoin 0.32 / BDK do not know `SIGHASH_UNIFIED`** (they compute only
  the legacy/BIP143 digests and stamp `0x01`). Signing XBT-leg transactions
  with unified sighash requires either patching rust-bitcoin's sighash
  computation or a small in-tree signer. This is an **open integration item**
  and the deepest dependency risk (see `XBT.md` Phase 2).
- Opt-in must be **on for every XBT-leg spend** (matches Shrike).

## RDTS data limits (temporary, ~Sep 2027)

- Exact constants from Knots `consensus/consensus.h` (verified): output script
  size ≤ **34 bytes** (`MAX_OUTPUT_SCRIPT_SIZE`), `OP_RETURN` data ≤ **83**
  (`MAX_OUTPUT_DATA_SIZE`), script element / witness push ≤ **256**
  (`MAX_SCRIPT_ELEMENT_SIZE_REDUCED`; normal 520), block weight ≤ **800,000**
  (`REDUCED_DATA_MAX_BLOCK_WEIGHT`; normal 4,000,000).
- RDTS is a **flag-day** deployment, not versionbits: active for blocks from the
  activation height until the parent block's median-time-past reaches the
  expiry. Mainnet expiry **`1819756800` = 2027-09-01 00:00 UTC**. A node reports
  it under `deployments.reduced_data` as
  `{"type":"flagday","height":<activation>,"expiry_time":…,"active":…}`
  (only when scheduled; regtest schedules it with `-rdtsexpiry=<time>`).
- **HTLC scripts fit easily** — a P2WSH or P2TR output is exactly 34 bytes,
  right at the limit. But the **Apollo-style `OP_RETURN` backup** is constrained
  by the 83-byte `OP_RETURN` limit — a reason to drop Apollo (see backlog
  item 5) rather than port it.

## Coinbase maturity

- Default is **100 blocks** (`COINBASE_MATURITY`). XBT additionally adds a
  **long-maturity** rule: from height **`979919`**, newly-mined coinbase rewards
  require **`25,920` blocks (~180 days)** (`CoinbaseMaturityLong = 180 * 144`),
  active until RDTS. (There is also a historical PR419 window at `973440`–`979920`.)
  **BTC stays 100 blocks.** Only matters if we ever touch coinbase outputs; swap
  funding uses ordinary UTXOs — but it does mean a **maker cannot rely on freshly
  mined XBT** for liquidity for ~6 months.

## Testing / regtest

- Knots (`v29.4.1.knots20260508` or newer) regtest activates everything at one
  deployment:
  ```
  bitcoind -regtest -daemon -datadir=$HOME/xbt-regtest \
    -blake2b_headline="BLAKE2b regtest" \
    -testactivationheight=blake2b@20 \
    -rpcuser=regtest -rpcpassword=regtest -fallbackfee=0.0001
  ```
  `-blake2b_headline` is **mandatory** or the node refuses to start. RPC port
  **18443** (regtest default). Add `-rdtsexpiry=<unix>` to schedule RDTS (it then
  shows as `deployments.reduced_data`), `-txindex=1` to fetch confirmed raw txs.
  After activation: `getdeploymentinfo` → top-level `.blake2b` =
  `{"height":20,"active":true}`.
- Verify unified sighash: the wallet signs `0x21` at/after the fork, so
  `getrawtransaction <txid> true` (or `decoderawtransaction`) shows the first
  witness item's **last byte `0x21`**. Asking `signrawtransactionwithwallet`
  for `ALL`/`NONE`/`SINGLE` yields `0x21`/`0x22`/`0x23` — the node floors the bit.
- Shrike env var for network selection is `SPARROW_NETWORK` (kept from Sparrow).

## Verified evidence

- `regtest-evidence/` holds the scripts and captured output of a live
  `v29.4.2.knots20260508` BLAKE2b regtest run (header 80→164 at block 20,
  `blake2b` top-level, wallet `0x21`, 84-byte `OP_RETURN` rejected, RDTS flagday).
- Knots source used: `/home/start9packaging/deepseek/knots-bpub` on the x86 build
  VM (`start9packaging@192.168.8.176`); binaries at
  `/home/start9packaging/from-codex-ln-stuff/swap-development-lab-build-20261107/bitcoind`.

## Tickers / venues (context)

- Tickers: **XBT** (this user, Neoxa/NeoxEX), **BTCB2/BTC2B**, "Bitcoin BIP110
  (BLAKE2b)" (NonKYC), BIP110/USDT (SafeTrade). `XBT` is *also* the ISO code for
  ordinary BTC elsewhere — never identify the chain by ticker.
- Thin liquidity, single-digit-millions market cap, opt-in replay protection,
  51% exposure. Say so plainly; do not quote a headline price as reliable.
