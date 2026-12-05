# Phase 4 — the `xbt-swap` state machine (BTC → XBT), proven end to end

`xbt-swap` is a **new, self-contained** swap state machine for the one supported
direction. It replaces the Monero-specific `swap-machine` for our fork: because
both chains are Bitcoin lineage the swap is an **HTLC pair**, so none of the
cross-curve adaptor signatures, DLEQ proofs, Hermes channel, or Apollo on-chain
backup are needed.

## Roles

* **Bob — the taker.** Has BTC, wants XBT. Picks the preimage, locks BTC first,
  later claims XBT (revealing the preimage). Can refund BTC after `t_btc`.
* **Alice — the maker.** Has XBT, wants BTC. Locks XBT second (only after Bob's
  BTC lock exists), claims BTC once Bob's XBT claim reveals the preimage. Can
  refund XBT after `t_xbt`.

Timelocks are ordered **`t_xbt < t_btc`**, which the code enforces at construction.

## Messages

```text
 Bob ── Message0 (swap_id, H, Bob keys, Bob addresses) ──▶ Alice
 Bob ◀─ Message1 (Alice keys, Alice addresses, amounts, t_btc, t_xbt) ── Alice
 Bob locks BTC  (wallet pays btc_amount to the BTC HTLC)
 Bob ── Message2 (signed BTC lock tx) ──▶ Alice
 Alice verifies the BTC HTLC output
 Alice locks XBT (wallet pays xbt_amount to the XBT HTLC)
 Bob ◀─ Message3 (signed XBT lock tx) ── Alice
 Bob verifies the XBT HTLC output and claims XBT  → reveals p on the XBT chain
 Alice reads p and claims BTC
```

`H = SHA256(p)`. Every XBT-leg spend is signed with the opt-in unified hash
(`0x21`) so it cannot be replayed to BTC; every BTC-leg spend uses ordinary
`SIGHASH_ALL` (`0x01`).

## Recoverable keys

`xbt-swap/src/keys.rs` derives every per-swap key from a single seed plus the
public swap ID (`HKDF-SHA256`, domain-separated by role `BOB`/`ALICE` and leg
`BTC`/`XBT`), so a swap is restorable from `(seed, swap_id)` alone. The derivation
is part of the backup format and is pinned by a **stable-vector unit test**, so an
accidental change to the scheme is caught. (A swap ID must never be reused for a
different swap.)

## What the tests prove

Three independent test binaries:

* `tests/offline_handshake.rs` — the whole flow with **no node**: walk
  `Message0..3`, JSON-round-trip **every message and every state** (so the states
  are persistence-ready), build the claim and refund spends, and check the
  negative paths (altered terms rejected, unsafe timelocks rejected up front).
* `tests/handshake.rs` — the same flow against **two live regtest nodes** (one
  BTC, one XBT), including chain-identity assertions, plus a second scenario
  where Bob stalls and **both parties refund** through the state machines.
* `tests/wallet_handshake.rs` — the same swap again, but each side funds its HTLC
  from a [`SingleKeyWallet`](../xbt-wallet/src/funding.rs) (the fork's own wallet)
  rather than the node's built-in `sendtoaddress`: Bob funds the BTC HTLC from a
  BTC-leg wallet (signed `0x01`), Alice funds the XBT HTLC from an XBT-leg wallet
  (signed `0x21`). Proves the wallet can build *and sign* a swap lock on each leg.

### Captured output (2026-12-05)

```
handshake: Bob<->Alice agreed terms over Message0/Message1
Bob locked BTC to the HTLC
Alice locked XBT to the HTLC
Bob claimed XBT (0x21): b739706a1eefa0aaf2c6bbca3aefccdbb84b49f04ae752d12c1b6c0e1c2e1304
Alice claimed BTC (0x01): 2d8484810c08e111564003c9c3d0ead99323d58023bf9f12c529369f33ffde68
safe abort: Alice refunded XBT (987440495799741a806de4b13801bb434e7a72ce5110793c5ff53aeddcc70dc0); Bob refunded BTC (f4c142e1c0d8023b020c0b1154091c42c486d6fbe19c2e7a209645ea22361f3a)
test btc_to_xbt_handshake ... ok
```

```
handshake: terms agreed
Bob funded the BTC HTLC from his wallet
Alice funded the XBT HTLC from her wallet
swap complete: XBT claimed (0f4551537c74705edff8e234b033148c515d72e92a5499588be632c6e0b23116), BTC claimed (f5cb2ab63328775739e715856e6d96d0425fd1c19276d604e0acab3586e15bab)
test swap_funded_from_own_wallets ... ok
```

## How to reproduce

```bash
# On the x86_64 build VM. The two regtest nodes are the same Knots build; only
# one has the BLAKE2b fork (see TWO-LEG-SWAP.md for the node recipe).
export PATH=$HOME/.cargo/bin:$PATH
cargo test -p xbt-swap                                     # offline + unit
BTC_REGTEST_RPC_PORT=18703 XBT_REGTEST_RPC_PORT=18593 \
  XBT_REGTEST_RPC_USER=r XBT_REGTEST_RPC_PASS=r \
  cargo test -p xbt-swap -- --nocapture                    # live (both)
```

The live tests self-skip (green) when the ports are unset.

## What is *not* yet done (Phases 5–8)

This crate is the protocol core. Remaining engineering:

* **Phase 5 — persistence + seed.** A `Database` for the new states (the states
  already serialise) and key derivation from a seed — the derivation
  (`xbt-swap/src/keys.rs`) is done and pinned; the database is not.
* **Phase 6 — p2p + orchestration.** A libp2p `swap_setup`-style transport for
  `Message0..3` and a run-loop that watches both chains and drives the state
  transitions (confirmations, timelock waits).
* **Phase 7 — wallets.** A single-key funding wallet exists
  (`xbt-wallet/src/funding.rs`, proven by `wallet_handshake.rs`); what remains is
  multi-key/HD management, fee estimation, and confirmation tracking.
* **Phase 8 — GUI/CLI.** Replace the Monero balance/address/seed surface.
