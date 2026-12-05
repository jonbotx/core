# XBT — Bitcoin→XBT fork of eigenwallet

**Goal:** a fork of eigenwallet in which the taker locks **BTC (SHA-256d Bitcoin)**
and receives **XBT (Bitcoin Blake2b)** — i.e. the *counterparty asset* is changed
from Monero (XMR) to XBT. Only this direction is in scope ("don't worry about the
reverse direction"); the taker flow (`Bob`, `buy-xmr`) is the whole product.

**Non-goals:** Monero support of any kind; the XBT→BTC (maker-sells) direction;
porting Monero's Hermes/Apollo/subaddress machinery (it is deleted, not adapted).

This document is the plan of record. Facts about XBT itself live in
`XBT-CHAIN-NOTES.md` and should be encoded by `xbt-chain/`.

> Status: **plan + foundation.** See "Deliverables" at the bottom. Base is
> upstream **5.1.0** (`93839a2d`, 2026-12-02), branch `xbt/btc-to-xbt`.

---

## 1. Why this is a protocol substitution, not a rename

eigenwallet implements the COMIT **XMR↔BTC atomic swap** (arXiv 2101.12332 §3).
The XMR leg is not a generic "second asset": it is built around Monero's *lack of
scripts*. The two legs are cryptographically welded together by a **cross-curve
DLEQ** (`swap-machine/src/common/mod.rs`, `CROSS_CURVE_PROOF_SYSTEM`) that binds a
secp256k1 secret on the Bitcoin leg to an **ed25519** secret on the Monero leg
(`S_a_monero`/`S_b_monero`, `s_a`/`s_b`, view keys `v`/`v_a`/`v_b`). Redeeming BTC
reveals `s_a`; refunding/locking XMR reveals `s_b`; the XMR is a transfer to a
stealth address derived from `s_a+s_b`.

**XBT is a Bitcoin-lineage chain.** It shares Bitcoin's addresses, keys, signature
algorithm, transaction and script formats — only the proof of work (SHA-256d →
BLAKE2b, 164-byte headers) and the RDTS data limits differ. Crucially, **XBT is
script-capable**, so the Monero-specific coupling is unnecessary. A BTC↔XBT swap
is the classical **hash-time-locked contract (HTLC)** swap between two Bitcoin-like
chains, and the XBT leg can reuse the very same script/tx primitives eigenwallet
already uses on its Bitcoin leg (`swap-core/src/bitcoin/`).

So "rip out all the Monero stuff" is correct, but it removes the *entire*
cryptographic coupling and the XMR wallet; a new (simpler) coupling — a SHA-256
hashlock — replaces it.

### Recommended protocol: HTLC pair (BTC ↔ XBT)

Roles keep eigenwallet's meaning: **Bob = taker** (has BTC, wants XBT, this app),
**Alice = maker** (has XBT, wants BTC; runs the ASB-equivalent).

1. Bob draws `s ←$ {0,1}^256`, `H = SHA256(s)`.
2. Bob locks BTC in `HTLC_btc`:
   *claim:* `<H> OP_SHA256 OP_EQUALVERIFY <Bob> OP_CHECKSIG`, **or**
   *refund:* `<t_btc> OP_CSV OP_DROP <Bob> OP_CHECKSIG`.
3. Alice locks XBT in `HTLC_xbt`:
   *claim:* `<H> OP_SHA256 OP_EQUALVERIFY <Alice> OP_CHECKSIG`, **or**
   *refund:* `<t_xbt> OP_CSV OP_DROP <Alice> OP_CHECKSIG`, with **`t_xbt < t_btc`**.
4. Bob claims XBT with `(s, sig_Bob)`, publishing `s` on the XBT chain.
5. Alice reads `s` from step 4 and claims BTC with `(s, sig_Alice)`.
6. Fallbacks: if Bob never claims, both refund; if Alice never claims, Bob refunds
   BTC after `t_btc` (and Alice can refund XBT after `t_xbt < t_btc`).

Safety ordering (`t_xbt < t_btc`) is what makes it atomic: Alice always has time
to claim BTC (step 5) before Bob could refund it, and Bob always has time to claim
XBT before Alice could refund it.

**Why not adapt the existing adaptor-signature design?** Because that design exists
*only* to move a secret across a non-scriptable chain. Running it between two
scriptable chains is more code and more audit surface for no benefit. The plan
reuses eigenwallet's Bitcoin-side building blocks (`TxLock`/miniscript builder,
timelock math, BDK wallet, electrum pool) for **both** legs; the adaptor-specific
and cross-curve pieces are deleted.

**Replay / `SIGHASH_UNIFIED`.** BTC and XBT share history to block 961631, so an
ordinary (`0x01`) signature is valid on both. The XBT leg is signed with
**`SIGHASH_UNIFIED`** (hash-type byte **`0x21`**) so an XBT-leg transaction cannot
be replayed to BTC; BTC-leg transactions stay ordinary. **This is opt-in per
signature and only the *wallet* enforces it** — verified in Knots and on a live
regtest: post-fork the verifier does
`if (unified_rules_active && (hash_type & 0x20)) { unified digest } else { legacy digest }`,
so any XBT-leg input we sign with a plain `0x01` is replayable to BTC. Every XBT-leg
spend must therefore opt in. Funding UTXOs are post-fork on each chain, so no other
cross-chain replay applies. (rust-bitcoin 0.32/BDK do not know `SIGHASH_UNIFIED` →
see §4 Phase 2.)

**RDTS data limits.** HTLC scripts are far below the 256-byte push / 34-byte output
limits. The **on-chain Apollo backup is dropped** (RDTS caps `OP_RETURN` at 83 bytes;
the existing blob allows 1500) — local recovery only. This also satisfies backlog
item 5.

---

## 2. What is removed (the whole Monero surface — from the 5.0.5 map)

**Crates (delete):** `monero-wallet`, `monero-wallet-ng`, `monero-sys`,
`monero-rpc-pool`, `monero-oxide-ext`, `monero-tests`, `monero-harness`; the
`monero-oxide` git deps and the `monero-sys/monero` submodule; `swap-core/src/monero*`,
`swap/src/monero*`, `swap/src/protocol/hermes.rs`.

**Cryptography (delete/replace):** `CROSS_CURVE_PROOF_SYSTEM` and its Pedersen
generators (`swap-machine/src/common/mod.rs`); the ed25519 halves of
`swap-machine/src/bob/secret_keys.rs` (scopes `MONERO`); `private_key_from_secp256k1_scalar`
(`swap-core/src/monero/primitives.rs`); `extract_monero_private_key*`
(`full_refund.rs`, `partial_refund.rs`); `monero_oxide_ext` key types.

**Protocol/state:** the Monero-typed payloads in `swap-machine/src/bob/{mod.rs,apollo.rs}`
and `alice/mod.rs` (restore height, `TransferProof`, XMR tx objects, `hermes_*`),
the `transfer_proof` / `encrypted_signature` / `cooperative_xmr_redeem_after_punish`
p2p protocols, `Message0..4`'s Monero fields.

**Persistence:** `swap-db/src/{bob,alice}.rs` Monero fields; the `monero_addresses`
and `*_monero_*` migrations; `monero-sys/migrations`.

**Config/UX:** `swap-env` `[monero]` config + `monero_*` env (daemon URL, node pool,
trusted daemon, password, subaddresses, restore height); the CLI/Tauri commands
`*_monero_*`/`buy_xmr` (`swap/src/cli/api/request.rs`, `src-tauri/src/commands.rs`);
the whole GUI Monero wallet page and Monero swap-flow pages
(`src-gui/.../pages/monero`, `components/modal/swap`, `MoneroAddressTextField`,
`MoneroIcon`, …); `swap-feed`'s XMR/BTC rate → **XBT/BTC**.

**Seed/backup:** the wallet seed is currently a **Monero mnemonic**
(`swap/src/seed.rs::from_monero_wallet/from_mnemonic`). It becomes a Bitcoin-style
(BIP-39) mnemonic or the raw 32-byte seed. Apollo (`apollo.rs`) is deleted (Phase 5).

## 3. What is added

- **`xbt-chain/`** (new crate, foundation done): XBT network identity & parameters —
  activation height/hash, 164-byte header, RDTS limits, coinbase maturity, and a
  `getdeploymentinfo`-based identity check (the `blake2b` object is **top-level**,
  not under `deployments`). Plus a `sighash` module recording the opt-in
  `SIGHASH_UNIFIED` byte and digest layout. Chain-agnostic, no Monero/BDK deps.
- **`xbt-sighash/`** (new crate, done): the `SIGHASH_UNIFIED` digest, a port of Knots
  `SignatureHashUnified`, validated against the 166 upstream test vectors.
- **`xbt-htlc/`** (new crate, HTLC done & proven): the P2WSH hash-time-locked
  contract and its claim/refund witnesses, with per-leg sighash selection
  (`SignedWith::Legacy` for BTC, `SignedWith::Unified`/`0x21` for XBT).
- **`xbt-swap/`** (new crate, machine core done & proven): the one-direction
  BTC→XBT swap state machine (`BobState0..3`, `AliceState0..3`) over the HTLC pair,
  with `Message0..3`, and a pure API (builds claim/refund spends, verifies locks).
  Both states JSON-round-trip (persistence-ready) and a live two-node handshake
  passes — `regtest-evidence/STATE-MACHINE.md`.
- **`xbt-wallet/`** (new crate, signing + funding done): the XBT signing + chain
  backend layer. `sign_p2wpkh_unified` produces the `0x21` witness via `xbt-sighash`;
  `sign_p2wpkh_legacy_all` produces the BTC-leg `0x01` witness. `funding` is a
  minimal single-key P2WPKH wallet — order-preserving coin selection, transaction
  build, and per-leg signing — proven by funding a live swap's locks on both chains
  (`xbt-swap/tests/wallet_handshake.rs`). `rpc` is a minimal node JSON-RPC client
  (node RPC is the chosen backend, since 164-byte headers break stock Electrum
  clients). **Proven end-to-end** against a live Knots BLAKE2b regtest node: the
  `0x21` spend is accepted and confirmed while the `0x01` twin is also accepted
  (replayable) — see `regtest-evidence/WALLET-ROUNDTRIP.md`.
- **`xbt-db/`** (new crate, done): persistence for the new swap states — a
  `SwapDatabase` trait (save/load/list/delete, keyed by swap ID) with an in-memory
  and an atomic on-disk (one JSON file per swap) implementation. The XBT-only
  replacement for the Monero-designed `swap-db`; 4 tests including stay-across-reopen.
- **XBT wallet**: reuse `bitcoin-wallet`'s `BitcoinWallet` trait + BDK, parameterised
  for XBT (a second wallet instance / an `AssetChain` param). Backend = an XBT
  Electrum/Fulcrum server or the XBT node RPC; both must speak the **164-byte
  header**. `SIGHASH_UNIFIED` signing (§4 Phase 2).
- **`swap-core/src/xbt/`** (or a standalone `xbt-htlc` crate, started): HTLC script
  builders — P2WSH `IF <sha256(payment_hash)> … ELSE <csv_delay> CSV … ENDIF` — plus
  claim (`[sig preimage 1 script]`) and refund (`[sig "" script]`) witnesses. Both legs
  reuse the same construction; the XBT leg signs `0x21`. **Proven on a live Knots
  BLAKE2b regtest node** (claim accepted+confirmed; early refund rejected; mature refund
  accepted) — see `regtest-evidence/HTLC-ROUNDTRIP.md`. The eventual home is
  `swap-core/src/xbt/`; it lives in its own crate now for fast iteration.
- **New state machines**: Bob (taker) locks BTC → waits for XBT HTLC → claims XBT →
  refund branch; Alice (maker) mirrors it. `Message0..4` replaced by an HTLC swap
  message set on the existing `swap_setup` stream.
- **XBT/BTC price feed** for maker quoting.

---

## 4. Phased migration

Each phase leaves a compiling tree; nothing is deleted until its replacement exists.

- **Phase 0 — foundation (done).** `xbt-chain` crate (identity + params + sighash
  constants, 16 unit tests) + this plan + `XBT-CHAIN-NOTES.md` + `regtest-evidence/`.
  Verified against a live Knots BLAKE2b regtest node. No behaviour change.
- **Phase 1 — XBT wallet.** *(Signing path: DONE & proven; BDK wallet integration: open.)*
  `xbt-wallet` now signs P2WPKH spends with `xbt-sighash` and a minimal node JSON-RPC
  client is in place. **Proven against a live Knots BLAKE2b regtest node**: the node
  reports top-level `blake2b` going `active` past height 20; a `0x21`-signed spend is
  accepted and confirms with a `0x21` witness tail; the same spend signed `0x01` is also
  accepted (replayable). See `regtest-evidence/WALLET-ROUNDTRIP.md`. Remaining: fold
  this into a `BitcoinWallet`-shaped XBT wallet (BDK descriptor/UTXO/balance) and handle
  164-byte headers in `electrum-pool`.
- **Phase 2 — unified sighash signing.** *(Digest: DONE; signer wired for P2WPKH.)*
  rust-bitcoin 0.32/BDK compute only the legacy/BIP143 digest and stamp `0x01`; there
  is **no** off-the-shelf `SIGHASH_UNIFIED`. The digest itself is now implemented in
  **`xbt-sighash`** — a faithful port of Knots `SignatureHashUnified` — and is
  **validated against all 166 upstream `unified_sighash.json` vectors** (all four
  script types) plus end-to-end against the node. `xbt-wallet::sign_p2wpkh_unified`
  stamps `0x20` and signs the digest. Remaining: the P2WSH/HTLC (Phase 3) and Taproot
  signing paths, and either wrapping BDK or patching rust-bitcoin so *all* wallet
  spends opt in. Also confirm a `0x21` tx is rejected on a BTC-chain node.
- **Phase 3 — HTLC script + tx layer.** *(Script + claim/refund spends + a full two-leg
  swap: DONE & proven on regtest.)* `xbt-htlc` builds the P2WSH HTLC and the
  claim/refund witnesses and was validated against a live Knots BLAKE2b regtest node
  (claim accepted+confirmed, early refund rejected `non-BIP68-final`, mature refund
  accepted). A **two-node BTC↔XBT atomic swap** also completes end to end
  (`tests/two_leg_swap.rs`): Bob locks BTC, Alice locks XBT on the same hash, Bob claims
  XBT (`0x21`) revealing the preimage, Alice claims BTC (`0x01`), both confirmed — see
  `regtest-evidence/TWO-LEG-SWAP.md`. Remaining: fold the references into
  `swap-core/src/xbt/`, mirror the BTC leg, add the full claim/refund/cancel/punish tx
  sets, fee handling, and property tests. Reuse `swap-core/src/bitcoin` idioms.
- **Phase 4 — swap machine + p2p.** *(Machine core: DONE & proven.)* A new
  self-contained crate **`xbt-swap`** implements the one-direction BTC→XBT machine
  (`BobState0..3`, `AliceState0..3`) over an HTLC pair, with `Message0..3` and no
  Monero/DLEQ/Hermes/Apollo. It is pure (builds the claim/refund spends, verifies the
  counterparty's lock; funding is the wallet's job). Proven by an offline JSON
  round-trip of every state/message and by a live **two-node** handshake (happy path +
  safe-abort refunds) — `regtest-evidence/STATE-MACHINE.md`. Remaining: the libp2p
  transport for `Message0..3` (replacing the `/comit/xmr/btc/` swap_setup protocol) and
  the chain-watching run-loop.
- **Phase 5 — persistence + seed.** *(Both done.)* `xbt-swap/src/keys.rs`
  derives every per-swap key from one seed plus the swap ID (HKDF-SHA256,
  domain-separated by role and leg), so a swap is restorable from `(seed, swap_id)`
  alone; the derivation is pinned by a stable-vector test because it is part of the
  backup format. `xbt-db` provides the `SwapDatabase` (a `SwapState` enum over all
  eight states) with in-memory and atomic-file implementations, replacing `swap-db`.
  Remaining: deleting Apollo and wiring the store into the app's run-loop.
- **Phase 6 — CLI/Tauri/GUI.** Replace Monero surfaces with XBT wallet + swap pages;
  XBT node settings.
- **Phase 7 — ASB/maker + price feed.** Maker holds XBT, quotes XBT/BTC.
- **Phase 8 — end-to-end on two Knots regtests (BTC + XBT)**, then a self-hosted
  mainnet maker.

## 5. Testing

- Unit: `xbt-chain` identity vectors; sighash vectors; HTLC script/SPEND tests.
- Integration: Knots **BLAKE2b regtest** (`-testactivationheight=blake2b@20`,
  `-blake2b_headline`, port 18443) for the XBT leg; a BTC regtest for the BTC leg;
  drive a full Bob↔Alice swap between them.
- Node binary available on-box (`knots-pr525/bitcoind`, x86-64 → run on the build VM
  or under `xbuild` qemu).
- Preserve evidence discipline: synthetic checks ≠ funded regtest ≠ live mainnet.

## 6. Risks / open questions

1. **`SIGHASH_UNIFIED` in Rust** (Phase 2) — *de-risked end-to-end*: `xbt-sighash`
   matches all 166 upstream vectors, and `xbt-wallet`'s `0x21` spend is accepted and
   confirmed by a live Knots BLAKE2b node. Remaining: cover the P2WSH/HTLC and Taproot
   signing paths, and make *every* wallet spend opt in (wrap BDK or patch rust-bitcoin).
   A wallet that signs XBT-leg txs *without* it is replayable.
2. **Light-client headers** — 164-byte headers break stock Electrum clients; needs an
   XBT-aware server (Fulcrum) or node RPC. Node RPC is simplest to start.
3. **Liquidity** — there are no XBT makers on eigenwallet's network. The maker is
   self-hosted / point-to-point (accepted).
4. **Seed/backup format change** — breaks compatibility with existing eigenwallet
   wallets; acceptable for a fork (use a fresh seed).
5. **Scope** — this is a from-scratch protocol; see the phase list. It is not a
   relabel.

## 7. Deliverables (this session)

- Branch `xbt/btc-to-xbt` on the 5.1.0 base (local + `jonbotx/core`).
- `xbt-chain/` crate: XBT identity + parameters + sighash constants, 16 tests passing.
- `xbt-sighash/` crate: `SIGHASH_UNIFIED` digest, 4 tests passing incl. **all 166
  upstream vectors**.
- `xbt-wallet/` crate: unified-sighash P2WPKH signing + a minimal single-key funding
  wallet (coin selection, build, per-leg sign) + node RPC client, **9 unit tests
  passing**, **plus an integration test proven against a live Knots BLAKE2b regtest
  node** (`0x21` spend accepted & confirmed; `0x01` twin also accepted → replayable).
- `xbt-htlc/` crate: the P2WSH HTLC + claim/refund witnesses, 5 unit tests, **plus an
  integration test proven on the regtest node** (claim accepted+confirmed with the
  preimage; early refund rejected; mature refund accepted) — `regtest-evidence/HTLC-ROUNDTRIP.md` —
  **and a two-node BTC↔XBT atomic swap that completes end to end** —
  `regtest-evidence/TWO-LEG-SWAP.md`.
- `xbt-swap/` crate: the BTC→XBT swap state machine (`BobState0..3`, `AliceState0..3`,
  `Message0..3`), **7 unit tests** (incl. seed-based key derivation and a pinned backup
  vector) + an offline JSON round-trip of every state/message + **a live two-node
  handshake** (happy path and safe-abort refunds) **and a wallet-funded handshake**
  (each side funds its HTLC from `xbt-wallet`) — `regtest-evidence/STATE-MACHINE.md`.
- `xbt-db/` crate: `SwapDatabase` persistence over a `SwapState` enum of all eight
  states, with in-memory and atomic-file stores, 4 tests (incl. across-reopen).
- This plan (`XBT.md`), `XBT-CHAIN-NOTES.md`, and `regtest-evidence/` (all in-repo).
- Backlog entry in `EIGEN-BACKLOG.md`.
- Next: the libp2p transport for `Message0..3` + the chain-watching run-loop (Phase 4
  remainder), then the HD wallet and GUI/CLI.
