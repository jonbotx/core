//! Hash-time-locked contract (HTLC) scripts and spends.
//!
//! This is the heart of the BTC ↔ XBT swap. Both chains are Bitcoin lineage, so
//! unlike eigenwallet's Monero leg (cross-curve adaptor signatures) the two legs
//! are just **HTLCs**: a hashlock plus a counterparty timelock. Reproducing the
//! same preimage on both chains is what atomically links them.
//!
//! Script (P2WSH, witness v0):
//!
//! ```text
//!   OP_IF
//!       OP_SHA256 <payment_hash> OP_EQUALVERIFY <receiver_pubkey> OP_CHECKSIG
//!   OP_ELSE
//!       <csv_delay> OP_CHECKSEQUENCEVERIFY OP_DROP <sender_pubkey> OP_CHECKSIG
//!   OP_ENDIF
//! ```
//!
//! * **claim** (taker of this output reveals the preimage): witness
//!   `[<sig> <preimage> <1>]`, takable by `receiver_pubkey` at any time.
//! * **refund** (after `csv_delay` relative blocks): witness `[<sig> <>]`,
//!   takable by `sender_pubkey` once the input's sequence is at least `csv_delay`.
//!
//! On the **XBT** leg every spend is signed with the opt-in unified signature
//! hash (`0x21`) so it cannot be replayed to BTC; on the **BTC** leg ordinary
//! `SIGHASH_ALL` is used. The caller chooses via [`SignedWith`].

use anyhow::{Context, Result, ensure};
use bitcoin::hashes::{Hash, sha256};
use bitcoin::opcodes::all::{
    OP_CHECKSIG, OP_CSV, OP_DROP, OP_ELSE, OP_ENDIF, OP_EQUALVERIFY, OP_IF, OP_SHA256,
};
use bitcoin::script::Builder;
use bitcoin::secp256k1::{Message, Secp256k1, ecdsa::Signature as SecpSignature};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{
    Address, Amount, Network, PrivateKey, PublicKey, ScriptBuf, Sequence, Transaction, Witness,
    WScriptHash,
};
use xbt_sighash::{
    ScriptType, SIGHASH_ALL, SIGHASH_UNIFIED, SpentOutput, signature_hash_unified,
};

/// `SIGHASH_UNIFIED | SIGHASH_ALL` — the XBT-leg hash-type byte, `0x21`.
pub const UNIFIED_ALL: u8 = SIGHASH_ALL | SIGHASH_UNIFIED;

/// Which sighash a leg's spends use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignedWith {
    /// BTC leg: ordinary `SIGHASH_ALL` (`0x01`), the value rust-bitcoin/BDK emit.
    Legacy,
    /// XBT leg: opt-in unified `SIGHASH_ALL` (`0x21`), replay-protected.
    Unified,
}

impl SignedWith {
    fn to_bytes(self) -> Vec<u8> {
        let byte = match self {
            Self::Legacy => SIGHASH_ALL,
            Self::Unified => UNIFIED_ALL,
        };
        vec![byte]
    }

    fn hash_type(self) -> i32 {
        match self {
            Self::Legacy => SIGHASH_ALL as i32,
            Self::Unified => UNIFIED_ALL as i32,
        }
    }
}

/// A single HTLC: a hashlock to `receiver`, refundable to `sender` after
/// `csv_delay` (relative blocks).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Htlc {
    /// Key that can claim by revealing the preimage.
    pub receiver_pubkey: PublicKey,
    /// Key that can refund after the delay.
    pub sender_pubkey: PublicKey,
    /// SHA-256 of the shared preimage.
    pub payment_hash: [u8; 32],
    /// Relative timelock (in blocks) before the refund branch is spendable.
    pub csv_delay: u16,
}

impl Htlc {
    /// The witness script.
    pub fn script(&self) -> ScriptBuf {
        Builder::new()
            .push_opcode(OP_IF)
            .push_opcode(OP_SHA256)
            .push_slice(self.payment_hash)
            .push_opcode(OP_EQUALVERIFY)
            .push_key(&self.receiver_pubkey)
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_ELSE)
            .push_int(i64::from(self.csv_delay))
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_key(&self.sender_pubkey)
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_ENDIF)
            .into_script()
    }

    /// The P2WSH script pubkey (`OP_0 <sha256(script)>`).
    pub fn script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::new_p2wsh(&WScriptHash::hash(self.script().as_bytes()))
    }

    /// The HTLC address on `network`.
    pub fn address(&self, network: Network) -> Address {
        Address::from_script(&self.script_pubkey(), network)
            .expect("P2WSH script is a valid address script")
    }

    /// Check a preimage against the payment hash.
    pub fn check_preimage(&self, preimage: &[u8; 32]) -> bool {
        sha256::Hash::hash(preimage).to_byte_array() == self.payment_hash
    }

    /// Commit the payment hash as `SHA256(preimage)`.
    pub fn payment_hash_for(preimage: &[u8; 32]) -> [u8; 32] {
        sha256::Hash::hash(preimage).to_byte_array()
    }
}

/// The `(value, script_pubkey)` of the HTLC output being spent.
pub fn spent_output(value: Amount, htlc: &Htlc) -> SpentOutput {
    SpentOutput {
        value: value.to_sat(),
        script_pubkey: htlc.script_pubkey(),
    }
}

fn sign_digest(key: &PrivateKey, digest: [u8; 32]) -> Vec<u8> {
    let secp = Secp256k1::new();
    let signature: SecpSignature = secp.sign_ecdsa(&Message::from_digest(digest), &key.inner);
    signature.serialize_der().to_vec()
}

/// Compute the ECDSA signature for input `in_idx` under the chosen sighash
/// scheme, over the HTLC witness script.
fn signature(
    tx: &Transaction,
    in_idx: usize,
    spent: &[SpentOutput],
    htlc: &Htlc,
    key: &PrivateKey,
    signed_with: SignedWith,
) -> Result<Vec<u8>> {
    let script_code = htlc.script();
    let mut der = match signed_with {
        SignedWith::Unified => {
            let digest = signature_hash_unified(
                tx,
                &script_code,
                in_idx,
                SignedWith::Unified.hash_type(),
                ScriptType::WitnessV0,
                spent,
                None,
            )
            .context("unified sighash is undefined for this HTLC input")?;
            sign_digest(key, digest)
        }
        SignedWith::Legacy => {
            let amount = spent
                .get(in_idx)
                .context("spent output for this input is required")?
                .value;
            let mut cache = SighashCache::new(tx);
            let digest = cache
                .p2wsh_signature_hash(
                    in_idx,
                    &script_code,
                    Amount::from_sat(amount),
                    EcdsaSighashType::All,
                )
                .context("computing the legacy BIP143 P2WSH sighash")?;
            sign_digest(key, digest.to_byte_array())
        }
    };
    der.extend_from_slice(&signed_with.to_bytes());
    Ok(der)
}

/// Build the **claim** witness for input `in_idx` of `tx`: `[<sig> <preimage> <1>]`.
///
/// The caller must be the receiver and must already have validated the preimage
/// (the script enforces it, so a wrong preimage simply fails on-chain).
pub fn claim_witness(
    tx: &Transaction,
    in_idx: usize,
    spent: &[SpentOutput],
    htlc: &Htlc,
    preimage: &[u8; 32],
    receiver_key: &PrivateKey,
    signed_with: SignedWith,
) -> Result<Witness> {
    ensure!(
        htlc.check_preimage(preimage),
        "preimage does not match the HTLC payment hash"
    );
    let sig = signature(tx, in_idx, spent, htlc, receiver_key, signed_with)?;
    // P2WSH witness: [<sig> <preimage> <1> <witnessScript>].
    let script = htlc.script();
    Ok(Witness::from_slice(&[
        sig.as_slice(),
        preimage.as_slice(),
        &[1u8][..],
        script.as_bytes(),
    ]))
}

/// Build the **refund** witness for input `in_idx` of `tx`: `[<sig> <>]`.
///
/// The caller must ensure `tx.input[in_idx].sequence` is at least the HTLC's
/// `csv_delay` (see [`refund_sequence`]).
pub fn refund_witness(
    tx: &Transaction,
    in_idx: usize,
    spent: &[SpentOutput],
    htlc: &Htlc,
    sender_key: &PrivateKey,
    signed_with: SignedWith,
) -> Result<Witness> {
    let sig = signature(tx, in_idx, spent, htlc, sender_key, signed_with)?;
    // P2WSH witness: [<sig> <> <witnessScript>] (empty item selects the ELSE branch).
    let script = htlc.script();
    Ok(Witness::from_slice(&[
        sig.as_slice(),
        &[] as &[u8],
        script.as_bytes(),
    ]))
}

/// The input sequence that satisfies a `csv_delay` relative-block timelock.
pub fn refund_sequence(csv_delay: u16) -> Sequence {
    // BIP68: relative-block lock, no disable flag.
    Sequence::from_consensus(u32::from(csv_delay))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> (PrivateKey, PrivateKey, PublicKey, PublicKey) {
        let secp = Secp256k1::new();
        // Two deterministic regtest keys.
        let a = PrivateKey::new(
            bitcoin::secp256k1::SecretKey::from_slice(&[1u8; 32]).unwrap(),
            Network::Regtest,
        );
        let b = PrivateKey::new(
            bitcoin::secp256k1::SecretKey::from_slice(&[2u8; 32]).unwrap(),
            Network::Regtest,
        );
        let pa = PublicKey::from_private_key(&secp, &a);
        let pb = PublicKey::from_private_key(&secp, &b);
        (a, b, pa, pb)
    }

    #[test]
    fn script_is_a_p2wsh_htlc() {
        let (_, _, receiver, sender) = keys();
        let htlc = Htlc {
            receiver_pubkey: receiver,
            sender_pubkey: sender,
            payment_hash: Htlc::payment_hash_for(&[7u8; 32]),
            csv_delay: 144,
        };
        let script = htlc.script();
        // The scriptPubKey is OP_0 <32 bytes> = 34 bytes.
        assert_eq!(htlc.script_pubkey().len(), 34);
        assert!(htlc.script_pubkey().is_p2wsh());
        // The witness script itself is well under the RDTS 256-byte push limit.
        assert!(script.len() < 256, "script is {} bytes", script.len());
    }

    #[test]
    fn preimage_round_trips() {
        let preimage = [42u8; 32];
        let hash = Htlc::payment_hash_for(&preimage);
        let (_, _, receiver, sender) = keys();
        let htlc = Htlc {
            receiver_pubkey: receiver,
            sender_pubkey: sender,
            payment_hash: hash,
            csv_delay: 10,
        };
        assert!(htlc.check_preimage(&preimage));
        assert!(!htlc.check_preimage(&[0u8; 32]));
    }

    #[test]
    fn claim_and_refund_witnesses_are_shaped_right() {
        let (receiver_key, sender_key, receiver, sender) = keys();
        let preimage = [3u8; 32];
        let htlc = Htlc {
            receiver_pubkey: receiver,
            sender_pubkey: sender,
            payment_hash: Htlc::payment_hash_for(&preimage),
            csv_delay: 10,
        };
        let spent = vec![spent_output(Amount::from_sat(100_000), &htlc)];
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: refund_sequence(10),
                witness: Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let claim = claim_witness(
            &tx,
            0,
            &spent,
            &htlc,
            &preimage,
            &receiver_key,
            SignedWith::Unified,
        )
        .unwrap();
        let items = claim.to_vec();
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].last().copied(), Some(0x21), "XBT claim opts in");
        assert_eq!(items[1], preimage);
        assert_eq!(items[2], vec![1u8]);
        assert_eq!(items[3], htlc.script().as_bytes(), "witness ends with the script");

        let refund = refund_witness(&tx, 0, &spent, &htlc, &sender_key, SignedWith::Unified).unwrap();
        let items = refund.to_vec();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].last().copied(), Some(0x21), "XBT refund opts in");
        assert!(items[1].is_empty(), "refund selects the ELSE branch");
        assert_eq!(items[2], htlc.script().as_bytes());
    }

    #[test]
    fn legacy_and_unified_signatures_differ() {
        let (receiver_key, _sender_key, receiver, sender) = keys();
        let preimage = [9u8; 32];
        let htlc = Htlc {
            receiver_pubkey: receiver,
            sender_pubkey: sender,
            payment_hash: Htlc::payment_hash_for(&preimage),
            csv_delay: 10,
        };
        let spent = vec![spent_output(Amount::from_sat(100_000), &htlc)];
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: refund_sequence(10),
                witness: Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let unified = claim_witness(&tx, 0, &spent, &htlc, &preimage, &receiver_key, SignedWith::Unified)
            .unwrap()
            .to_vec()[0]
            .clone();
        let legacy = claim_witness(&tx, 0, &spent, &htlc, &preimage, &receiver_key, SignedWith::Legacy)
            .unwrap()
            .to_vec()[0]
            .clone();
        assert_ne!(unified, legacy);
    }

    #[test]
    fn claim_rejects_a_wrong_preimage() {
        let (receiver_key, _, receiver, sender) = keys();
        let preimage = [1u8; 32];
        let htlc = Htlc {
            receiver_pubkey: receiver,
            sender_pubkey: sender,
            payment_hash: Htlc::payment_hash_for(&preimage),
            csv_delay: 10,
        };
        let spent = vec![spent_output(Amount::from_sat(100_000), &htlc)];
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: refund_sequence(10),
                witness: Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        assert!(
            claim_witness(&tx, 0, &spent, &htlc, &[2u8; 32], &receiver_key, SignedWith::Unified)
                .is_err()
        );
    }
}
