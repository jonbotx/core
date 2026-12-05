//! Offline round-trip of the state machines: walk `Message0..3`, serialise every
//! message and every state through JSON, and build the claim/refund spends — all
//! without a node. Proves the flow and that the states are persistable.

use anyhow::Result;
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash as _;
use bitcoin::{
    Address, Amount, Network, PrivateKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    WPubkeyHash, Witness, transaction::Version,
};
use uuid::Uuid;
use xbt_swap::alice::{AliceState0, preimage_from_claim_tx};
use xbt_swap::bob::BobState0;
use xbt_swap::{Message1, Message2, Message3};

fn key(seed: u8) -> PrivateKey {
    PrivateKey::new(
        bitcoin::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap(),
        Network::Regtest,
    )
}

/// A placeholder payout address; the state machine only uses it as a destination.
fn address() -> Address {
    Address::from_script(
        &ScriptBuf::new_p2wpkh(&WPubkeyHash::all_zeros()),
        Network::Regtest,
    )
    .unwrap()
}

/// A stand-in funding transaction that pays `value` to `script`.
fn fake_lock(script: ScriptBuf, value: Amount) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: bitcoin::OutPoint::new(Txid::all_zeros(), 7),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value,
            script_pubkey: script,
        }],
    }
}

fn round_trip<T>(value: &T) -> Result<T>
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    Ok(serde_json::from_str(&serde_json::to_string(value)?)?)
}

#[test]
fn offline_handshake_round_trips_and_builds_spends() -> Result<()> {
    let btc_amount = Amount::from_sat(200_000);
    let xbt_amount = Amount::from_sat(500_000);
    let preimage = [0x11_u8; 32];

    let bob0 = BobState0::new(
        Uuid::new_v4(),
        preimage,
        key(1),
        key(2),
        address(),
        address(),
        btc_amount,
        xbt_amount,
    )?;
    let alice0 = AliceState0::new(
        key(3),
        key(4),
        address(),
        address(),
        btc_amount,
        xbt_amount,
        12,
        6,
    )?;

    // Message0 and AliceState1 round-trip.
    let message0 = round_trip(&bob0.next_message())?;
    assert_eq!(message0, bob0.next_message());
    let alice1 = alice0.receive(message0)?;
    assert_eq!(alice1.clone(), round_trip(&alice1)?);

    // Message1 and BobState1 round-trip.
    let message1: Message1 = round_trip(&alice1.next_message())?;
    let bob1 = bob0.clone().receive(message1.clone())?;
    assert_eq!(bob1.clone(), round_trip(&bob1)?);

    // Bob rejects altered terms.
    let mut tampered = alice1.clone().next_message();
    tampered.xbt_amount = xbt_amount - Amount::ONE_SAT;
    assert!(bob0.receive(tampered).is_err());

    // Bob pays BTC to the HTLC and hands the funding tx over as Message2.
    let btc_lock = fake_lock(bob1.btc_htlc().script_pubkey(), btc_amount);
    let (message2, bob2) = bob1.btc_locked(btc_lock)?;
    assert_eq!(message2.clone(), round_trip(&message2)?);
    assert_eq!(bob2.clone(), round_trip(&bob2)?);

    let alice2 = alice1.receive(round_trip::<Message2>(&message2)?)?;
    assert_eq!(alice2.clone(), round_trip(&alice2)?);

    // Alice pays XBT to the HTLC and hands the funding tx over as Message3.
    let xbt_lock = fake_lock(alice2.xbt_htlc().script_pubkey(), xbt_amount);
    let (message3, alice3) = alice2.xbt_locked(xbt_lock)?;
    assert_eq!(message3.clone(), round_trip(&message3)?);
    let bob3 = bob2.receive(round_trip::<Message3>(&message3)?)?;
    assert_eq!(bob3.clone(), round_trip(&bob3)?);

    // Bob claims XBT (revealing the preimage); Alice uses it to claim BTC.
    let xbt_claim = bob3.claim_xbt(Amount::from_sat(1_000))?;
    assert_eq!(
        xbt_claim.input[0].witness.to_vec()[0].last().copied(),
        Some(0x21)
    );
    let revealed = preimage_from_claim_tx(&xbt_claim, &bob3.xbt_htlc())?;
    assert_eq!(revealed, preimage);

    let btc_claim = alice3.claim_btc(&revealed, Amount::from_sat(1_000))?;
    assert_eq!(
        btc_claim.input[0].witness.to_vec()[0].last().copied(),
        Some(0x01)
    );

    // Both refund spends are constructible.
    assert!(bob3.refund_btc(Amount::from_sat(1_000)).is_ok());
    assert!(alice3.refund_xbt(Amount::from_sat(1_000)).is_ok());

    // Unsafe timelocks are rejected up front (XBT delay must be shorter).
    assert!(
        AliceState0::new(
            key(3),
            key(4),
            address(),
            address(),
            btc_amount,
            xbt_amount,
            6,
            12,
        )
        .is_err()
    );

    Ok(())
}
