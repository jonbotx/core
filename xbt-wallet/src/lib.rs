//! XBT (Bitcoin Blake2b) wallet building blocks.
//!
//! This is the seed of the fork's XBT wallet: the pieces the swap machine needs
//! from a chain wallet that the stock `bitcoin-wallet` crate cannot give,
//! because on XBT every spend must opt in to the **unified signature hash**
//! ([`xbt_sighash`]) or it is replayable on Bitcoin.
//!
//! What lives here so far:
//! - [`funding`] — a minimal single-key wallet that funds a swap HTLC: coin
//!   selection, transaction building, and per-leg signing (XBT `0x21`, BTC
//!   `0x01`).
//! - [`sign_p2wpkh_unified`] — sign a segwit-v0 input with the opt-in unified
//!   digest and produce the witness stack.
//! - [`rpc`] — a tiny node JSON-RPC client (the chain backend; node RPC is
//!   preferred over Electrum because 164-byte headers break stock clients).
//!
//! The full `BitcoinWallet`-shaped interface (balance, UTXO selection, HTLC
//! outputs, confirmation tracking) is the next Phase-1 step; see `XBT.md`.

pub mod funding;
pub mod rpc;

use anyhow::{Context, Result};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::{PrivateKey, PublicKey, ScriptBuf, Transaction, Witness};
use xbt_sighash::{
    SIGHASH_ALL, SIGHASH_UNIFIED, ScriptType, SpentOutput, signature_hash_unified,
};

/// The `SIGHASH_UNIFIED | SIGHASH_ALL` hash-type byte: `0x21`.
pub const UNIFIED_ALL: u8 = SIGHASH_ALL | SIGHASH_UNIFIED;

/// The scriptCode for spending a P2WPKH output controlled by `public_key`:
/// the P2PKH script over its hash160.
pub fn p2wpkh_script_code(public_key: &PublicKey) -> ScriptBuf {
    ScriptBuf::new_p2pkh(&public_key.pubkey_hash())
}

/// Sign input `in_idx` of `tx` as a P2WPKH spend, using the opt-in unified
/// signature hash.
///
/// `spent` must hold the spent output for **every** input (the unified digest
/// commits to all of them). `key` is the key for *this* input. Returns the
/// witness stack `[<DER signature || 0x21>, <pubkey>]`; the caller assigns it to
/// `tx.input[in_idx].witness`.
pub fn sign_p2wpkh_unified(
    tx: &Transaction,
    in_idx: usize,
    spent: &[SpentOutput],
    key: &PrivateKey,
) -> Result<Witness> {
    let secp = Secp256k1::new();
    let public_key = PublicKey::from_private_key(&secp, key);
    let script_code = p2wpkh_script_code(&public_key);

    let digest = signature_hash_unified(
        tx,
        &script_code,
        in_idx,
        UNIFIED_ALL as i32,
        ScriptType::WitnessV0,
        spent,
        None,
    )
    .context("unified sighash is undefined for this input")?;

    let signature = secp.sign_ecdsa(&Message::from_digest(digest), &key.inner);
    let mut der = signature.serialize_der().to_vec();
    der.push(UNIFIED_ALL);

    Ok(Witness::from_slice(&[der, public_key.to_bytes()]))
}

/// Build the legacy (BIP143) `SIGHASH_ALL` signature for a P2WPKH input.
///
/// This exists only to demonstrate the replay hazard: it labels the signature
/// `0x01`, so the identical transaction is valid on Bitcoin too. The fork's
/// wallet must never use it for an XBT-leg spend.
pub fn sign_p2wpkh_legacy_all(
    tx: &Transaction,
    in_idx: usize,
    spent: &SpentOutput,
    key: &PrivateKey,
) -> Result<Witness> {
    use bitcoin::EcdsaSighashType;
    use bitcoin::sighash::SighashCache;

    let secp = Secp256k1::new();
    let public_key = PublicKey::from_private_key(&secp, key);

    let mut cache = SighashCache::new(tx);
    let digest = cache
        .p2wpkh_signature_hash(
            in_idx,
            &spent.script_pubkey,
            bitcoin::Amount::from_sat(spent.value),
            EcdsaSighashType::All,
        )
        .context("computing the legacy BIP143 sighash")?;

    let signature = secp.sign_ecdsa(
        &Message::from_digest(digest.to_byte_array()),
        &key.inner,
    );
    let mut der = signature.serialize_der().to_vec();
    der.push(EcdsaSighashType::All as u8); // 0x01

    Ok(Witness::from_slice(&[der, public_key.to_bytes()]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::{Amount, OutPoint, Sequence, TxIn, TxOut, Txid, transaction::Version};

    /// The same fixed regtest key for every test.
    fn key() -> PrivateKey {
        PrivateKey::from_wif("cVt4o7BGAig1UXywgGSmARhxMdzP5qvQsxKkSsc1XEkw3tDTQFpy")
            .expect("valid regtest WIF")
    }

    /// A one-input, one-output unsigned tx plus the spent P2WPKH output for
    /// `key().` The spent script must be the real P2WPKH of the key for the
    /// legacy BIP143 path to compute a digest.
    fn dummy_tx() -> (Transaction, SpentOutput) {
        let secp = Secp256k1::new();
        let public_key = PublicKey::from_private_key(&secp, &key());
        let spent = SpentOutput {
            value: 100_000,
            script_pubkey: ScriptBuf::new_p2wpkh(
                &public_key.wpubkey_hash().expect("compressed key"),
            ),
        };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::all_zeros(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        (tx, spent)
    }

    #[test]
    fn unified_signature_carries_the_opt_in_byte() {
        let (tx, spent) = dummy_tx();
        let witness = sign_p2wpkh_unified(&tx, 0, std::slice::from_ref(&spent), &key()).unwrap();

        let items: Vec<Vec<u8>> = witness.to_vec();
        assert_eq!(items.len(), 2, "witness is [sig, pubkey]");
        assert_eq!(items[0].last().copied(), Some(0x21), "sig opts in");
        assert_eq!(items[1].len(), 33, "compressed pubkey");
    }

    #[test]
    fn legacy_signature_carries_the_plain_byte() {
        let (tx, spent) = dummy_tx();
        let witness = sign_p2wpkh_legacy_all(&tx, 0, &spent, &key()).unwrap();
        assert_eq!(witness.to_vec()[0].last().copied(), Some(0x01));
    }

    #[test]
    fn unified_and_legacy_messages_differ() {
        // Same key, same input: the two hash types must produce different
        // signatures (different messages), which is what breaks replay.
        let (tx, spent) = dummy_tx();
        let unified = sign_p2wpkh_unified(&tx, 0, std::slice::from_ref(&spent), &key()).unwrap();
        let legacy = sign_p2wpkh_legacy_all(&tx, 0, &spent, &key()).unwrap();
        assert_ne!(unified.to_vec()[0], legacy.to_vec()[0]);
    }
}
