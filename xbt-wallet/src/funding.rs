//! A minimal single-key segwit wallet that can fund a swap HTLC.
//!
//! The swap state machines deliberately do **not** fund their locks; the wallet
//! does. This is the smallest thing that does that job for one chain: given the
//! UTXOs the node reports for the wallet's address, select coins, build a
//! transaction paying the HTLC, and sign it.
//!
//! The only thing that differs between the two chains is the signature hash. On
//! the **XBT** leg every input is signed with the opt-in unified hash (`0x21`),
//! so the transaction cannot be replayed on Bitcoin; on the **BTC** leg ordinary
//! `SIGHASH_ALL` (`0x01`) is used. That choice is fixed at construction
//! ([`SingleKeyWallet::xbt`] / [`SingleKeyWallet::bitcoin`]), not per call, so a
//! wallet cannot accidentally sign an XBT spend the replayable way.

use anyhow::{Context, Result, bail, ensure};
use bitcoin::absolute::LockTime;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{
    Address, Amount, Network, OutPoint, PrivateKey, PublicKey, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Witness, transaction::Version,
};
use xbt_sighash::SpentOutput;

use crate::{sign_p2wpkh_legacy_all, sign_p2wpkh_unified};

/// The standard dust threshold for a P2WPKH output: change below this is not
/// worth an output and is given to the miner instead.
const DUST: Amount = Amount::from_sat(294);

/// A UTXO owned by a wallet, as the chain backend reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Utxo {
    pub outpoint: OutPoint,
    pub value: Amount,
    /// The script of the output being spent (the wallet's own P2WPKH script).
    pub script_pubkey: ScriptBuf,
}

/// A signed funding transaction and its accounting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Funding {
    pub transaction: Transaction,
    /// The fee actually paid (the requested fee plus any change too small to
    /// keep as an output).
    pub fee: Amount,
    /// The change output value (`0` when it was rolled into the fee).
    pub change: Amount,
}

/// A single-key native-segwit (P2WPKH) wallet for one chain.
pub struct SingleKeyWallet {
    key: PrivateKey,
    network: Network,
    /// `true` for the XBT leg: sign with the opt-in unified hash (`0x21`).
    unified: bool,
}

impl SingleKeyWallet {
    /// A wallet on the **XBT** leg. Every spend opts in to the unified hash.
    pub fn xbt(key: PrivateKey, network: Network) -> Self {
        Self {
            key,
            network,
            unified: true,
        }
    }

    /// A wallet on the **BTC** leg. Spends use ordinary `SIGHASH_ALL`.
    pub fn bitcoin(key: PrivateKey, network: Network) -> Self {
        Self {
            key,
            network,
            unified: false,
        }
    }

    fn public_key(&self) -> Result<PublicKey> {
        Ok(PublicKey::from_private_key(&Secp256k1::new(), &self.key))
    }

    /// The wallet's own P2WPKH script.
    pub fn script_pubkey(&self) -> Result<ScriptBuf> {
        let pubkey_hash = self
            .public_key()?
            .wpubkey_hash()
            .context("wallet key must be compressed")?;
        Ok(ScriptBuf::new_p2wpkh(&pubkey_hash))
    }

    /// The wallet's address on its own network.
    pub fn address(&self) -> Result<Address> {
        Address::from_script(&self.script_pubkey()?, self.network)
            .context("building the wallet address")
    }

    /// Select UTXOs in the given order until they cover `target`.
    ///
    /// Deliberately simple and predictable: no fancier coin selection is needed
    /// while a swap spends a single, freshly funded UTXO.
    fn select<'a>(&self, utxos: &'a [Utxo], target: Amount) -> Result<Vec<&'a Utxo>> {
        let mut selected = Vec::new();
        let mut total = Amount::ZERO;
        for utxo in utxos {
            selected.push(utxo);
            total = total
                .checked_add(utxo.value)
                .context("UTXO total overflowed")?;
            if total >= target {
                return Ok(selected);
            }
        }
        bail!("insufficient funds: {total} available, {target} required");
    }

    /// Build and sign a transaction paying `amount` to `to`, spending `utxos`
    /// and paying `fee`. Change goes back to this wallet.
    pub fn fund(
        &self,
        utxos: &[Utxo],
        to: ScriptBuf,
        amount: Amount,
        fee: Amount,
    ) -> Result<Funding> {
        ensure!(amount > Amount::ZERO, "funding amount must be positive");
        ensure!(fee > Amount::ZERO, "fee must be positive");

        let target = amount.checked_add(fee).context("amount + fee overflowed")?;
        let selected = self.select(utxos, target)?;
        let total: Amount = selected.iter().map(|utxo| utxo.value).sum();
        let change = total
            .checked_sub(target)
            .context("selected UTXOs do not cover amount + fee")?;

        let mut output = vec![TxOut {
            value: amount,
            script_pubkey: to,
        }];
        let change_kept = if change > DUST {
            output.push(TxOut {
                value: change,
                script_pubkey: self.script_pubkey()?,
            });
            change
        } else {
            Amount::ZERO
        };

        let input = selected
            .iter()
            .map(|utxo| TxIn {
                previous_output: utxo.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect();

        let mut transaction = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input,
            output,
        };

        let spent: Vec<SpentOutput> = selected
            .iter()
            .map(|utxo| SpentOutput {
                value: utxo.value.to_sat(),
                script_pubkey: utxo.script_pubkey.clone(),
            })
            .collect();

        for index in 0..transaction.input.len() {
            let witness = if self.unified {
                sign_p2wpkh_unified(&transaction, index, &spent, &self.key)?
            } else {
                sign_p2wpkh_legacy_all(&transaction, index, &spent[index], &self.key)?
            };
            transaction.input[index].witness = witness;
        }

        let fee = total - amount - change_kept;
        Ok(Funding {
            transaction,
            fee,
            change: change_kept,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::Txid;
    use bitcoin::hashes::Hash;

    fn key(seed: u8) -> PrivateKey {
        PrivateKey::new(
            bitcoin::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap(),
            Network::Bitcoin,
        )
    }

    fn utxo(value: u64, script: ScriptBuf) -> Utxo {
        Utxo {
            outpoint: OutPoint::new(Txid::all_zeros(), 0),
            value: Amount::from_sat(value),
            script_pubkey: script,
        }
    }

    fn recipient() -> ScriptBuf {
        ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([9; 20]))
    }

    #[test]
    fn xbt_wallet_opts_in_and_btc_wallet_does_not() {
        let xbt = SingleKeyWallet::xbt(key(1), Network::Regtest);
        let funding = xbt
            .fund(&[utxo(500_000, xbt.script_pubkey().unwrap())], recipient(), Amount::from_sat(200_000), Amount::from_sat(1_000))
            .unwrap();
        assert_eq!(
            funding.transaction.input[0].witness.to_vec()[0].last().copied(),
            Some(0x21)
        );

        let btc = SingleKeyWallet::bitcoin(key(2), Network::Regtest);
        let funding = btc
            .fund(&[utxo(500_000, btc.script_pubkey().unwrap())], recipient(), Amount::from_sat(200_000), Amount::from_sat(1_000))
            .unwrap();
        assert_eq!(
            funding.transaction.input[0].witness.to_vec()[0].last().copied(),
            Some(0x01)
        );
    }

    #[test]
    fn funding_pays_the_recipient_and_returns_change() {
        let wallet = SingleKeyWallet::xbt(key(3), Network::Regtest);
        let own = wallet.script_pubkey().unwrap();
        let funding = wallet
            .fund(
                &[utxo(500_000, own.clone())],
                recipient(),
                Amount::from_sat(200_000),
                Amount::from_sat(1_000),
            )
            .unwrap();

        let to_recipient = &funding.transaction.output[0];
        assert_eq!(to_recipient.value, Amount::from_sat(200_000));
        assert_eq!(to_recipient.script_pubkey, recipient());

        let to_change = &funding.transaction.output[1];
        assert_eq!(to_change.script_pubkey, own);
        assert_eq!(to_change.value, Amount::from_sat(299_000));

        // The inputs' value equals outputs plus the fee.
        let out: Amount = funding.transaction.output.iter().map(|o| o.value).sum();
        assert_eq!(out + funding.fee, Amount::from_sat(500_000));
        assert_eq!(funding.fee, Amount::from_sat(1_000));
        assert_eq!(funding.change, Amount::from_sat(299_000));
    }

    #[test]
    fn dust_change_is_rolled_into_the_fee() {
        let wallet = SingleKeyWallet::xbt(key(4), Network::Regtest);
        let own = wallet.script_pubkey().unwrap();
        // Change = 200_000 - 199_000 - 100 = 900 ... make it below dust: pay 199_900.
        let funding = wallet
            .fund(
                &[utxo(200_000, own)],
                recipient(),
                Amount::from_sat(199_900),
                Amount::from_sat(50),
            )
            .unwrap();
        assert_eq!(funding.transaction.output.len(), 1, "no dust change output");
        assert_eq!(funding.change, Amount::ZERO);
        assert_eq!(funding.fee, Amount::from_sat(100));
    }

    #[test]
    fn insufficient_funds_is_an_error() {
        let wallet = SingleKeyWallet::xbt(key(5), Network::Regtest);
        let own = wallet.script_pubkey().unwrap();
        let err = wallet
            .fund(
                &[utxo(10_000, own)],
                recipient(),
                Amount::from_sat(200_000),
                Amount::from_sat(1_000),
            )
            .unwrap_err();
        assert!(err.to_string().contains("insufficient funds"));
    }

    #[test]
    fn several_utxos_are_accumulated_in_order() {
        let wallet = SingleKeyWallet::bitcoin(key(6), Network::Regtest);
        let own = wallet.script_pubkey().unwrap();
        let funding = wallet
            .fund(
                &[utxo(60_000, own.clone()), utxo(60_000, own), utxo(999_000, recipient())],
                recipient(),
                Amount::from_sat(100_000),
                Amount::from_sat(1_000),
            )
            .unwrap();
        assert_eq!(funding.transaction.input.len(), 2, "took the first two UTXOs");
    }
}
