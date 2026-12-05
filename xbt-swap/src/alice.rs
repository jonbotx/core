//! Alice — the **maker**. She has XBT and wants BTC.
//!
//! Alice locks XBT second (only after Bob's BTC lock exists) and claims BTC once
//! Bob's XBT claim reveals the preimage. She can refund XBT after `t_xbt`.

use crate::{
    Keypair, Leg, Message0, Message1, Message2, Message3,
    build_claim, build_refund, ensure_timelocks_safe, find_htlc_output,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Address, Amount, OutPoint, PrivateKey, PublicKey, Transaction};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use xbt_htlc::Htlc;

/// Alice's secret parameters, fixed at the start.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AliceSecret {
    pub a_btc_claim: PrivateKey,
    pub a_xbt_refund: PrivateKey,
    #[serde(with = "swap_serde::bitcoin::address_serde")]
    pub btc_claim_address: Address,
    #[serde(with = "swap_serde::bitcoin::address_serde")]
    pub xbt_refund_address: Address,
    pub btc_amount: Amount,
    pub xbt_amount: Amount,
    pub btc_csv_delay: u16,
    pub xbt_csv_delay: u16,
}

/// Bob's public parameters, learned from [`Message0`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BobPublic {
    pub swap_id: Uuid,
    pub payment_hash: [u8; 32],
    pub b_btc_refund: PublicKey,
    pub b_xbt_claim: PublicKey,
    #[serde(with = "swap_serde::bitcoin::address_serde")]
    pub btc_refund_address: Address,
    #[serde(with = "swap_serde::bitcoin::address_serde")]
    pub xbt_claim_address: Address,
}

/// Alice before the handshake.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AliceState0 {
    pub secret: AliceSecret,
}

/// Alice after [`Message0`]: full parameters known, she can send [`Message1`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AliceState1 {
    pub secret: AliceSecret,
    pub bob: BobPublic,
}

/// Alice once Bob's BTC lock is verified.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AliceState2 {
    pub secret: AliceSecret,
    pub bob: BobPublic,
    pub btc_lock_outpoint: OutPoint,
    pub btc_lock_value: Amount,
}

/// Alice once she has broadcast the XBT lock.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AliceState3 {
    pub secret: AliceSecret,
    pub bob: BobPublic,
    pub btc_lock_outpoint: OutPoint,
    pub btc_lock_value: Amount,
    pub xbt_lock_outpoint: OutPoint,
    pub xbt_lock_value: Amount,
}

impl AliceState0 {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        a_btc_claim: PrivateKey,
        a_xbt_refund: PrivateKey,
        btc_claim_address: Address,
        xbt_refund_address: Address,
        btc_amount: Amount,
        xbt_amount: Amount,
        btc_csv_delay: u16,
        xbt_csv_delay: u16,
    ) -> Result<Self> {
        ensure_timelocks_safe(btc_csv_delay, xbt_csv_delay)?;
        ensure!(btc_amount > Amount::ZERO, "BTC amount must be positive");
        ensure!(xbt_amount > Amount::ZERO, "XBT amount must be positive");
        Ok(Self {
            secret: AliceSecret {
                a_btc_claim,
                a_xbt_refund,
                btc_claim_address,
                xbt_refund_address,
                btc_amount,
                xbt_amount,
                btc_csv_delay,
                xbt_csv_delay,
            },
        })
    }

    /// Consume Bob's [`Message0`].
    pub fn receive(self, message: Message0) -> Result<AliceState1> {
        ensure!(
            message.payment_hash != [0u8; 32],
            "Bob's payment hash must not be all zeroes"
        );
        ensure!(
            message.b_btc_refund != message.b_xbt_claim,
            "Bob reused one key for both legs"
        );
        Ok(AliceState1 {
            secret: self.secret,
            bob: BobPublic {
                swap_id: message.swap_id,
                payment_hash: message.payment_hash,
                b_btc_refund: message.b_btc_refund,
                b_xbt_claim: message.b_xbt_claim,
                btc_refund_address: message.btc_refund_address,
                xbt_claim_address: message.xbt_claim_address,
            },
        })
    }
}

impl AliceState1 {
    /// The BTC HTLC Bob funds: Alice claims it, Bob refunds it.
    pub fn btc_htlc(&self) -> Htlc {
        Htlc {
            receiver_pubkey: Keypair::new(self.secret.a_btc_claim).public,
            sender_pubkey: self.bob.b_btc_refund,
            payment_hash: self.bob.payment_hash,
            csv_delay: self.secret.btc_csv_delay,
        }
    }

    /// The XBT HTLC Alice funds: Bob claims it, Alice refunds it.
    pub fn xbt_htlc(&self) -> Htlc {
        Htlc {
            receiver_pubkey: self.bob.b_xbt_claim,
            sender_pubkey: Keypair::new(self.secret.a_xbt_refund).public,
            payment_hash: self.bob.payment_hash,
            csv_delay: self.secret.xbt_csv_delay,
        }
    }

    /// `Message1`: Alice's half and the agreed terms.
    pub fn next_message(&self) -> Message1 {
        let secret = &self.secret;
        Message1 {
            a_btc_claim: Keypair::new(secret.a_btc_claim).public,
            a_xbt_refund: Keypair::new(secret.a_xbt_refund).public,
            btc_claim_address: secret.btc_claim_address.clone(),
            xbt_refund_address: secret.xbt_refund_address.clone(),
            btc_amount: secret.btc_amount,
            xbt_amount: secret.xbt_amount,
            btc_csv_delay: secret.btc_csv_delay,
            xbt_csv_delay: secret.xbt_csv_delay,
        }
    }

    /// Consume Bob's [`Message2`], verifying his BTC lock.
    pub fn receive(self, message: Message2) -> Result<AliceState2> {
        let htlc = self.btc_htlc();
        let btc_lock_value = self.secret.btc_amount;
        let vout = find_htlc_output(&message.btc_lock_tx, &htlc, btc_lock_value)
            .context("Bob's BTC lock does not pay the agreed HTLC")?;
        let outpoint = OutPoint::new(message.btc_lock_tx.compute_txid(), vout);
        Ok(AliceState2 {
            secret: self.secret,
            bob: self.bob,
            btc_lock_outpoint: outpoint,
            btc_lock_value,
        })
    }
}

impl AliceState2 {
    pub fn btc_htlc(&self) -> Htlc {
        Htlc {
            receiver_pubkey: Keypair::new(self.secret.a_btc_claim).public,
            sender_pubkey: self.bob.b_btc_refund,
            payment_hash: self.bob.payment_hash,
            csv_delay: self.secret.btc_csv_delay,
        }
    }

    pub fn xbt_htlc(&self) -> Htlc {
        Htlc {
            receiver_pubkey: self.bob.b_xbt_claim,
            sender_pubkey: Keypair::new(self.secret.a_xbt_refund).public,
            payment_hash: self.bob.payment_hash,
            csv_delay: self.secret.xbt_csv_delay,
        }
    }

    /// Alice pays `xbt_amount` to the XBT HTLC (her wallet builds that funding
    /// transaction). This verifies it and produces the [`Message3`] to send.
    pub fn xbt_locked(self, xbt_lock_tx: Transaction) -> Result<(Message3, AliceState3)> {
        let htlc = self.xbt_htlc();
        let xbt_lock_value = self.secret.xbt_amount;
        let vout = find_htlc_output(&xbt_lock_tx, &htlc, xbt_lock_value)
            .context("Alice's XBT lock does not pay the agreed HTLC")?;
        let outpoint = OutPoint::new(xbt_lock_tx.compute_txid(), vout);
        let message = Message3 {
            xbt_lock_tx: xbt_lock_tx.clone(),
        };
        Ok((
            message,
            AliceState3 {
                secret: self.secret,
                bob: self.bob,
                btc_lock_outpoint: self.btc_lock_outpoint,
                btc_lock_value: self.btc_lock_value,
                xbt_lock_outpoint: outpoint,
                xbt_lock_value,
            },
        ))
    }
}

impl AliceState3 {
    pub fn btc_htlc(&self) -> Htlc {
        Htlc {
            receiver_pubkey: Keypair::new(self.secret.a_btc_claim).public,
            sender_pubkey: self.bob.b_btc_refund,
            payment_hash: self.bob.payment_hash,
            csv_delay: self.secret.btc_csv_delay,
        }
    }

    pub fn xbt_htlc(&self) -> Htlc {
        Htlc {
            receiver_pubkey: self.bob.b_xbt_claim,
            sender_pubkey: Keypair::new(self.secret.a_xbt_refund).public,
            payment_hash: self.bob.payment_hash,
            csv_delay: self.secret.xbt_csv_delay,
        }
    }

    /// Claim the BTC once Bob's XBT claim revealed the preimage. Signed `0x01`
    /// (BTC leg); sends `btc_lock_value - fee` to Alice's BTC claim address.
    pub fn claim_btc(&self, preimage: &[u8; 32], fee: Amount) -> Result<Transaction> {
        ensure!(
            self.btc_htlc().check_preimage(preimage),
            "preimage does not match the BTC HTLC hash"
        );
        build_claim(
            &self.btc_htlc(),
            self.btc_lock_outpoint,
            self.btc_lock_value,
            preimage,
            &Keypair::new(self.secret.a_btc_claim),
            self.secret.btc_claim_address.script_pubkey(),
            fee,
            Leg::Bitcoin,
        )
    }

    /// Refund XBT after `t_xbt` if Bob never claims.
    pub fn refund_xbt(&self, fee: Amount) -> Result<Transaction> {
        build_refund(
            &self.xbt_htlc(),
            self.xbt_lock_outpoint,
            self.xbt_lock_value,
            &Keypair::new(self.secret.a_xbt_refund),
            self.secret.xbt_refund_address.script_pubkey(),
            fee,
            Leg::Xbt,
        )
    }
}

/// Read the preimage out of a claim transaction's witness, checking it against
/// `htlc`. Alice uses this on Bob's on-chain XBT claim.
pub fn preimage_from_claim_tx(tx: &Transaction, htlc: &Htlc) -> Result<[u8; 32]> {
    let witness = tx
        .input
        .first()
        .context("claim transaction has no input")?
        .witness
        .to_vec();
    let bytes = witness
        .get(1)
        .context("claim witness has no second element")?;
    let preimage: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .context("claim preimage is not 32 bytes")?;
    ensure!(
        htlc.check_preimage(&preimage),
        "claim preimage does not match the HTLC payment hash"
    );
    Ok(preimage)
}
