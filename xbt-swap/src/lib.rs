//! State-machine protocol for a **BTC → XBT** atomic swap.
//!
//! This is the production successor to the (Monero-specific) `swap-machine`
//! crate. Both chains are Bitcoin lineage, so the swap is a plain **HTLC pair**
//! (see [`xbt_htlc`]) instead of cross-curve adaptor signatures: one preimage
//! `p` links the two legs.
//!
//! Roles and direction (only one direction is supported):
//!
//! * **Bob** is the taker: he has **BTC** and wants **XBT**. Bob picks the
//!   preimage, locks BTC first, and later claims XBT by revealing `p`.
//! * **Alice** is the maker: she has **XBT** and wants **BTC**. She locks XBT
//!   second and claims BTC once Bob's XBT claim reveals `p`.
//!
//! The ordering keeps both sides safe: Bob can always refund BTC after
//! `t_btc`; Alice only locks XBT after Bob's BTC lock exists, and the timelocks
//! are ordered `t_xbt < t_btc` so she can claim BTC in the window between Bob
//! claiming XBT and her own XBT refund becoming spendable.
//!
//! # Messages
//!
//! ```text
//!  Bob ── Message0 (swap_id, H, Bob keys, Bob addresses) ──▶ Alice
//!  Bob ◀─ Message1 (Alice keys, Alice addresses, amounts, t_btc, t_xbt) ── Alice
//!  Bob locks BTC, broadcasts
//!  Bob ── Message2 (signed BTC lock tx) ──▶ Alice
//!  Alice verifies the BTC lock
//!  Alice locks XBT, broadcasts
//!  Bob ◀─ Message3 (signed XBT lock tx) ── Alice
//!  Bob verifies the XBT lock and claims XBT (reveals p)
//!  Alice sees p on the XBT chain and claims BTC
//! ```
//!
//! Every XBT-leg spend is signed with the opt-in unified hash (`0x21`) so it
//! cannot be replayed onto the BTC chain; every BTC-leg spend uses ordinary
//! `SIGHASH_ALL`.
//!
//! The state machine is **pure**: it builds and signs the HTLC *spends* and
//! verifies the counterparty's lock, but it never touches a wallet. Funding a
//! lock is the wallet's job (pay `amount` to [`Htlc::address`]); this crate then
//! verifies the resulting output and can spend it.

pub mod alice;
pub mod bob;
pub mod keys;
pub mod message;

pub use alice::{AliceState0, AliceState1, AliceState2, AliceState3};
pub use bob::{BobState0, BobState1, BobState2, BobState3};
pub use keys::{Role, SwapKeys, derive_swap_keys};
pub use message::{Message0, Message1, Message2, Message3};

use anyhow::{Context as _, Result, ensure};
use bitcoin::{
    Amount, OutPoint, PrivateKey, PublicKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    transaction::Version,
};
use xbt_htlc::{Htlc, SignedWith, claim_witness, refund_sequence, refund_witness};

/// Which leg a transaction belongs to. Determines the sighash a spend uses.
///
/// The BTC leg is ordinary `SIGHASH_ALL` (`0x01`); the XBT leg opts in to the
/// unified hash (`0x21`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leg {
    Bitcoin,
    Xbt,
}

impl Leg {
    pub const fn signed_with(self) -> SignedWith {
        match self {
            Leg::Bitcoin => SignedWith::Legacy,
            Leg::Xbt => SignedWith::Unified,
        }
    }
}

/// A public/secret key pair used as an HTLC script key.
#[derive(Clone, Debug)]
pub struct Keypair {
    pub secret: PrivateKey,
    pub public: PublicKey,
}

impl Keypair {
    pub fn new(secret: PrivateKey) -> Self {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let public = PublicKey::from_private_key(&secp, &secret);
        Self { secret, public }
    }
}

/// Reject a swap whose timelocks do not order the legs safely.
pub(crate) fn ensure_timelocks_safe(btc_csv_delay: u16, xbt_csv_delay: u16) -> Result<()> {
    ensure!(
        xbt_csv_delay > 0 && btc_csv_delay > 0,
        "both timelocks must be positive"
    );
    ensure!(
        xbt_csv_delay < btc_csv_delay,
        "the XBT timelock ({xbt_csv_delay}) must be shorter than the BTC one ({btc_csv_delay})"
    );
    Ok(())
}

/// The `(value, script_pubkey)` this output needs to be, for spend builders.
fn spent_output(value: Amount, htlc: &Htlc) -> xbt_sighash::SpentOutput {
    xbt_htlc::spent_output(value, htlc)
}

/// Find the output of `tx` that pays `htlc` exactly `expected_value`, returning
/// its index. Recomputes the script from the agreed parameters.
pub(crate) fn find_htlc_output(
    tx: &Transaction,
    htlc: &Htlc,
    expected_value: Amount,
) -> Result<u32> {
    tx.output
        .iter()
        .position(|output| {
            output.script_pubkey == htlc.script_pubkey() && output.value == expected_value
        })
        .map(|vout| vout as u32)
        .with_context(|| {
            format!(
                "no output pays {expected_value} to the expected HTLC script {}",
                htlc.script_pubkey()
            )
        })
}

/// Build and sign a **claim** spend of `htlc`, sending `value - fee` to
/// `destination`. The caller must hold the receiver key and know the preimage.
pub(crate) fn build_claim(
    htlc: &Htlc,
    outpoint: OutPoint,
    value: Amount,
    preimage: &[u8; 32],
    receiver: &Keypair,
    destination: ScriptBuf,
    fee: Amount,
    leg: Leg,
) -> Result<Transaction> {
    let output_value = value
        .checked_sub(fee)
        .context("fee is larger than the HTLC output")?;
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: output_value,
            script_pubkey: destination,
        }],
    };
    let spent = [spent_output(value, htlc)];
    let witness = claim_witness(
        &tx.clone(),
        0,
        &spent,
        htlc,
        preimage,
        &receiver.secret,
        leg.signed_with(),
    )?;
    tx.input[0].witness = witness;
    Ok(tx)
}

/// Build and sign a **refund** spend of `htlc` after `htlc.csv_delay`, sending
/// `value - fee` to `destination`. The caller must hold the sender key.
pub(crate) fn build_refund(
    htlc: &Htlc,
    outpoint: OutPoint,
    value: Amount,
    sender: &Keypair,
    destination: ScriptBuf,
    fee: Amount,
    leg: Leg,
) -> Result<Transaction> {
    let output_value = value
        .checked_sub(fee)
        .context("fee is larger than the HTLC output")?;
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: refund_sequence(htlc.csv_delay),
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: output_value,
            script_pubkey: destination,
        }],
    };
    let spent = [spent_output(value, htlc)];
    let witness = refund_witness(
        &tx.clone(),
        0,
        &spent,
        htlc,
        &sender.secret,
        leg.signed_with(),
    )?;
    tx.input[0].witness = witness;
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xbt_htlc::Htlc;

    fn keypair(seed: u8) -> Keypair {
        Keypair::new(PrivateKey::new(
            bitcoin::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap(),
            bitcoin::Network::Regtest,
        ))
    }

    fn htlc(receiver: PublicKey, sender: PublicKey) -> Htlc {
        Htlc {
            receiver_pubkey: receiver,
            sender_pubkey: sender,
            payment_hash: Htlc::payment_hash_for(&[0xab; 32]),
            csv_delay: 12,
        }
    }

    #[test]
    fn timelock_ordering_is_enforced() {
        assert!(ensure_timelocks_safe(24, 12).is_ok());
        assert!(ensure_timelocks_safe(12, 12).is_err());
        assert!(ensure_timelocks_safe(12, 24).is_err());
        assert!(ensure_timelocks_safe(12, 0).is_err());
    }

    #[test]
    fn claim_opts_in_on_xbt_and_not_on_btc() {
        let receiver = keypair(1);
        let sender = keypair(2);
        let htlc = htlc(receiver.public, sender.public);
        let outpoint = OutPoint::null();
        let value = Amount::from_sat(100_000);

        let xbt = build_claim(
            &htlc,
            outpoint,
            value,
            &[0xab; 32],
            &receiver,
            ScriptBuf::new(),
            Amount::from_sat(1_000),
            Leg::Xbt,
        )
        .unwrap();
        assert_eq!(xbt.input[0].witness.to_vec()[0].last().copied(), Some(0x21));

        let btc = build_claim(
            &htlc,
            outpoint,
            value,
            &[0xab; 32],
            &receiver,
            ScriptBuf::new(),
            Amount::from_sat(1_000),
            Leg::Bitcoin,
        )
        .unwrap();
        assert_eq!(btc.input[0].witness.to_vec()[0].last().copied(), Some(0x01));
    }

    #[test]
    fn refund_sets_the_csv_sequence() {
        let receiver = keypair(3);
        let sender = keypair(4);
        let htlc = htlc(receiver.public, sender.public);
        let tx = build_refund(
            &htlc,
            OutPoint::null(),
            Amount::from_sat(100_000),
            &sender,
            ScriptBuf::new(),
            Amount::from_sat(1_000),
            Leg::Xbt,
        )
        .unwrap();
        assert_eq!(tx.input[0].sequence, refund_sequence(12));
        assert_eq!(tx.input[0].witness.to_vec()[0].last().copied(), Some(0x21));
    }
}
