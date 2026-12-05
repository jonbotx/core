//! The four setup messages, one wire format each.
//!
//! These carry only public data and the counterparty's lock transaction; secret
//! keys and the preimage never appear. Each message is `serde`-derivable so a
//! transport (libp2p, borrowed from `swap-p2p`) can frame it.

use bitcoin::{Address, Amount, PublicKey, Transaction};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Bob → Alice: Bob's half of the parameters.
///
/// Bob commits to the payment hash `H = SHA256(preimage)` and hands over the
/// two public keys of his HTLC legs and the addresses his payouts go to.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Message0 {
    pub swap_id: Uuid,
    /// `SHA256(preimage)`, shared by both HTLCs.
    pub payment_hash: [u8; 32],
    /// Bob's key that can refund the BTC HTLC (the BTC `sender`).
    pub b_btc_refund: PublicKey,
    /// Bob's key that can claim the XBT HTLC (the XBT `receiver`).
    pub b_xbt_claim: PublicKey,
    /// Where Bob's BTC refund is paid if the swap aborts.
    #[serde(with = "swap_serde::bitcoin::address_serde")]
    pub btc_refund_address: Address,
    /// Where Bob's XBT claim is paid on success.
    #[serde(with = "swap_serde::bitcoin::address_serde")]
    pub xbt_claim_address: Address,
}

/// Alice → Bob: Alice's half and the agreed swap terms.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Message1 {
    /// Alice's key that can claim the BTC HTLC (the BTC `receiver`).
    pub a_btc_claim: PublicKey,
    /// Alice's key that can refund the XBT HTLC (the XBT `sender`).
    pub a_xbt_refund: PublicKey,
    /// Where Alice's BTC claim is paid on success.
    #[serde(with = "swap_serde::bitcoin::address_serde")]
    pub btc_claim_address: Address,
    /// Where Alice's XBT refund is paid if the swap aborts.
    #[serde(with = "swap_serde::bitcoin::address_serde")]
    pub xbt_refund_address: Address,
    /// The BTC Bob pays.
    pub btc_amount: Amount,
    /// The XBT Alice pays. Must satisfy `xbt_csv_delay < btc_csv_delay`.
    pub xbt_amount: Amount,
    /// Bob's BTC refund delay (`t_btc`).
    pub btc_csv_delay: u16,
    /// Alice's XBT refund delay (`t_xbt`), strictly shorter than `t_btc`.
    pub xbt_csv_delay: u16,
}

/// Bob → Alice: the signed BTC funding transaction, sent after Bob broadcasts.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Message2 {
    pub btc_lock_tx: Transaction,
}

/// Alice → Bob: the signed XBT funding transaction, sent after Alice broadcasts.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Message3 {
    pub xbt_lock_tx: Transaction,
}
