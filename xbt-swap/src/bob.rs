//! Bob — the **taker**. He has BTC and wants XBT.
//!
//! Bob picks the preimage, locks BTC first, and later claims XBT by revealing
//! the preimage. He can always refund BTC after `t_btc`.

use crate::{
    Keypair, Leg, Message0, Message1, Message2, Message3,
    build_claim, build_refund, ensure_timelocks_safe, find_htlc_output,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Address, Amount, OutPoint, PrivateKey, PublicKey, Transaction};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use xbt_htlc::Htlc;

/// Bob's secret parameters, fixed at the start and carried through every state.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BobTerms {
    pub swap_id: Uuid,
    pub preimage: [u8; 32],
    pub b_btc_refund: PrivateKey,
    pub b_xbt_claim: PrivateKey,
    #[serde(with = "swap_serde::bitcoin::address_serde")]
    pub btc_refund_address: Address,
    #[serde(with = "swap_serde::bitcoin::address_serde")]
    pub xbt_claim_address: Address,
    pub btc_amount: Amount,
    pub xbt_amount: Amount,
}

impl BobTerms {
    pub fn payment_hash(&self) -> [u8; 32] {
        Htlc::payment_hash_for(&self.preimage)
    }
}

/// Alice's public parameters, learned from [`Message1`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AliceTerms {
    pub a_btc_claim: PublicKey,
    pub a_xbt_refund: PublicKey,
    #[serde(with = "swap_serde::bitcoin::address_serde")]
    pub btc_claim_address: Address,
    #[serde(with = "swap_serde::bitcoin::address_serde")]
    pub xbt_refund_address: Address,
    pub btc_csv_delay: u16,
    pub xbt_csv_delay: u16,
}

/// Bob before the handshake: he only has his own terms.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BobState0 {
    pub terms: BobTerms,
}

/// Bob after [`Message1`]: the full swap parameters are known.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BobState1 {
    pub terms: BobTerms,
    pub alice: AliceTerms,
}

/// Bob once he has broadcast the BTC lock.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BobState2 {
    pub terms: BobTerms,
    pub alice: AliceTerms,
    pub btc_lock_outpoint: OutPoint,
    pub btc_lock_value: Amount,
}

/// Bob once Alice's XBT lock is verified; he can claim the XBT.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BobState3 {
    pub terms: BobTerms,
    pub alice: AliceTerms,
    pub btc_lock_outpoint: OutPoint,
    pub btc_lock_value: Amount,
    pub xbt_lock_outpoint: OutPoint,
    pub xbt_lock_value: Amount,
}

impl BobState0 {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        swap_id: Uuid,
        preimage: [u8; 32],
        b_btc_refund: PrivateKey,
        b_xbt_claim: PrivateKey,
        btc_refund_address: Address,
        xbt_claim_address: Address,
        btc_amount: Amount,
        xbt_amount: Amount,
    ) -> Result<Self> {
        ensure!(btc_amount > Amount::ZERO, "BTC amount must be positive");
        ensure!(xbt_amount > Amount::ZERO, "XBT amount must be positive");
        Ok(Self {
            terms: BobTerms {
                swap_id,
                preimage,
                b_btc_refund,
                b_xbt_claim,
                btc_refund_address,
                xbt_claim_address,
                btc_amount,
                xbt_amount,
            },
        })
    }

    pub fn payment_hash(&self) -> [u8; 32] {
        self.terms.payment_hash()
    }

    /// `Message0`: Bob's half of the swap parameters.
    pub fn next_message(&self) -> Message0 {
        let terms = &self.terms;
        Message0 {
            swap_id: terms.swap_id,
            payment_hash: terms.payment_hash(),
            b_btc_refund: Keypair::new(terms.b_btc_refund).public,
            b_xbt_claim: Keypair::new(terms.b_xbt_claim).public,
            btc_refund_address: terms.btc_refund_address.clone(),
            xbt_claim_address: terms.xbt_claim_address.clone(),
        }
    }

    /// Consume Alice's [`Message1`] and agree the terms.
    pub fn receive(self, message: Message1) -> Result<BobState1> {
        ensure_timelocks_safe(message.btc_csv_delay, message.xbt_csv_delay)?;
        ensure!(message.btc_amount > Amount::ZERO, "BTC amount must be positive");
        ensure!(message.xbt_amount > Amount::ZERO, "XBT amount must be positive");
        ensure!(
            message.xbt_amount == self.terms.xbt_amount,
            "Alice changed the XBT amount: {} != {}",
            message.xbt_amount,
            self.terms.xbt_amount
        );
        Ok(BobState1 {
            terms: self.terms,
            alice: AliceTerms {
                a_btc_claim: message.a_btc_claim,
                a_xbt_refund: message.a_xbt_refund,
                btc_claim_address: message.btc_claim_address,
                xbt_refund_address: message.xbt_refund_address,
                btc_csv_delay: message.btc_csv_delay,
                xbt_csv_delay: message.xbt_csv_delay,
            },
        })
    }
}

impl BobState1 {
    /// The BTC HTLC Bob must fund: Alice claims it, Bob refunds it.
    pub fn btc_htlc(&self) -> Htlc {
        Htlc {
            receiver_pubkey: self.alice.a_btc_claim,
            sender_pubkey: Keypair::new(self.terms.b_btc_refund).public,
            payment_hash: self.terms.payment_hash(),
            csv_delay: self.alice.btc_csv_delay,
        }
    }

    /// The XBT HTLC Alice must fund: Bob claims it, Alice refunds it.
    pub fn xbt_htlc(&self) -> Htlc {
        Htlc {
            receiver_pubkey: Keypair::new(self.terms.b_xbt_claim).public,
            sender_pubkey: self.alice.a_xbt_refund,
            payment_hash: self.terms.payment_hash(),
            csv_delay: self.alice.xbt_csv_delay,
        }
    }

    /// Bob pays `btc_amount` to the BTC HTLC (his wallet builds that funding
    /// transaction). This verifies it and produces the [`Message2`] to send.
    pub fn btc_locked(self, btc_lock_tx: Transaction) -> Result<(Message2, BobState2)> {
        let htlc = self.btc_htlc();
        let btc_lock_value = self.terms.btc_amount;
        let vout = find_htlc_output(&btc_lock_tx, &htlc, btc_lock_value)
            .context("Bob's BTC lock does not pay the agreed HTLC")?;
        let outpoint = OutPoint::new(btc_lock_tx.compute_txid(), vout);
        let message = Message2 {
            btc_lock_tx: btc_lock_tx.clone(),
        };
        Ok((
            message,
            BobState2 {
                terms: self.terms,
                alice: self.alice,
                btc_lock_outpoint: outpoint,
                btc_lock_value,
            },
        ))
    }
}

impl BobState2 {
    pub fn btc_htlc(&self) -> Htlc {
        Htlc {
            receiver_pubkey: self.alice.a_btc_claim,
            sender_pubkey: Keypair::new(self.terms.b_btc_refund).public,
            payment_hash: self.terms.payment_hash(),
            csv_delay: self.alice.btc_csv_delay,
        }
    }

    pub fn xbt_htlc(&self) -> Htlc {
        Htlc {
            receiver_pubkey: Keypair::new(self.terms.b_xbt_claim).public,
            sender_pubkey: self.alice.a_xbt_refund,
            payment_hash: self.terms.payment_hash(),
            csv_delay: self.alice.xbt_csv_delay,
        }
    }

    /// Consume Alice's [`Message3`], verifying her XBT lock.
    pub fn receive(self, message: Message3) -> Result<BobState3> {
        let htlc = self.xbt_htlc();
        let xbt_lock_value = self.terms.xbt_amount;
        let vout = find_htlc_output(&message.xbt_lock_tx, &htlc, xbt_lock_value)
            .context("Alice's XBT lock does not pay the agreed HTLC")?;
        let outpoint = OutPoint::new(message.xbt_lock_tx.compute_txid(), vout);
        Ok(BobState3 {
            terms: self.terms,
            alice: self.alice,
            btc_lock_outpoint: self.btc_lock_outpoint,
            btc_lock_value: self.btc_lock_value,
            xbt_lock_outpoint: outpoint,
            xbt_lock_value,
        })
    }

    /// Refund BTC after `t_btc` (the caller must wait out the timelock). Sends
    /// `btc_lock_value - fee` to Bob's BTC refund address.
    pub fn refund_btc(&self, fee: Amount) -> Result<Transaction> {
        build_refund(
            &self.btc_htlc(),
            self.btc_lock_outpoint,
            self.btc_lock_value,
            &Keypair::new(self.terms.b_btc_refund),
            self.terms.btc_refund_address.script_pubkey(),
            fee,
            Leg::Bitcoin,
        )
    }
}

impl BobState3 {
    pub fn btc_htlc(&self) -> Htlc {
        Htlc {
            receiver_pubkey: self.alice.a_btc_claim,
            sender_pubkey: Keypair::new(self.terms.b_btc_refund).public,
            payment_hash: self.terms.payment_hash(),
            csv_delay: self.alice.btc_csv_delay,
        }
    }

    pub fn xbt_htlc(&self) -> Htlc {
        Htlc {
            receiver_pubkey: Keypair::new(self.terms.b_xbt_claim).public,
            sender_pubkey: self.alice.a_xbt_refund,
            payment_hash: self.terms.payment_hash(),
            csv_delay: self.alice.xbt_csv_delay,
        }
    }

    /// Claim the XBT, revealing the preimage. Signed `0x21` (XBT leg); sends
    /// `xbt_lock_value - fee` to Bob's XBT claim address.
    pub fn claim_xbt(&self, fee: Amount) -> Result<Transaction> {
        build_claim(
            &self.xbt_htlc(),
            self.xbt_lock_outpoint,
            self.xbt_lock_value,
            &self.terms.preimage,
            &Keypair::new(self.terms.b_xbt_claim),
            self.terms.xbt_claim_address.script_pubkey(),
            fee,
            Leg::Xbt,
        )
    }

    /// Refund BTC after `t_btc` if Alice never claims.
    pub fn refund_btc(&self, fee: Amount) -> Result<Transaction> {
        build_refund(
            &self.btc_htlc(),
            self.btc_lock_outpoint,
            self.btc_lock_value,
            &Keypair::new(self.terms.b_btc_refund),
            self.terms.btc_refund_address.script_pubkey(),
            fee,
            Leg::Bitcoin,
        )
    }
}
