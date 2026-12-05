//! A full **two-leg atomic swap** on regtest: BTC on one node, XBT on another.
//!
//! Alice has XBT and wants BTC; Bob has BTC and wants XBT. They share one
//! preimage. Bob locks BTC; Alice locks XBT with the same hash; Bob claims the
//! XBT (revealing the preimage, signed `0x21`), and Alice uses that revealed
//! preimage to claim the BTC (ordinary `0x01`). Neither can cheat: the
//! timelocks are ordered `t_xbt < t_btc`.
//!
//! Both nodes are plain Bitcoin Knots regtest — one built *with* the BLAKE2b
//! fork active (XBT), one without (BTC). Skipped unless both RPC ports are set:
//!
//! ```text
//! BTC_REGTEST_RPC_PORT=18703 XBT_REGTEST_RPC_PORT=18593 \
//!   XBT_REGTEST_RPC_USER=r XBT_REGTEST_RPC_PASS=r \
//!   cargo test -p xbt-htlc --test two_leg_swap -- --nocapture
//! ```

use std::str::FromStr;

use anyhow::{Context, Result, ensure};
use bitcoin::absolute::LockTime;
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::{
    Address, Amount, Network, OutPoint, PrivateKey, PublicKey, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Txid, Witness, transaction::Version,
};
use serde_json::json;
use xbt_htlc::{
    Htlc, SignedWith, claim_witness, refund_sequence, refund_witness, spent_output,
};
use xbt_wallet::rpc::Rpc;

fn rpc(port_var: &str) -> Option<Rpc> {
    let port = std::env::var(port_var).ok()?;
    let user = std::env::var("XBT_REGTEST_RPC_USER").unwrap_or_else(|_| "r".to_owned());
    let pass = std::env::var("XBT_REGTEST_RPC_PASS").unwrap_or_else(|_| "r".to_owned());
    Some(Rpc::new("127.0.0.1", port.parse().unwrap(), &user, &pass))
}

fn ensure_only_wallet(rpc: &mut Rpc, target: &str) -> Result<()> {
    if let Ok(wallets) = rpc.call("listwallets", json!([])) {
        for name in wallets.as_array().into_iter().flatten() {
            let name = name.as_str().unwrap();
            if name != target {
                let _ = rpc.call("unloadwallet", json!([name]));
            }
        }
    }
    if rpc
        .call("createwallet", json!([target, false, false, "", false, false]))
        .is_err()
    {
        let _ = rpc.call("loadwallet", json!([target]));
    }
    Ok(())
}

fn key(secret: u8) -> PrivateKey {
    PrivateKey::new(
        bitcoin::secp256k1::SecretKey::from_slice(&[secret; 32]).unwrap(),
        Network::Regtest,
    )
}

fn fund(rpc: &mut Rpc, address: &Address, amount: Amount, miner: &str) -> Result<(OutPoint, Amount)> {
    let txid = Txid::from_str(
        rpc.call("sendtoaddress", json!([address.to_string(), amount.to_btc()]))?
            .as_str()
            .context("sendtoaddress")?,
    )?;
    rpc.call("generatetoaddress", json!([1, miner]))?;
    let tx: Transaction = deserialize(&hex::decode(
        rpc.call("getrawtransaction", json!([txid.to_string()]))?
            .as_str()
            .unwrap(),
    )?)?;
    let (vout, output) = tx
        .output
        .iter()
        .enumerate()
        .find(|(_, o)| o.script_pubkey == address.script_pubkey())
        .context("funding transaction has no HTLC output")?;
    Ok((OutPoint::new(txid, vout as u32), output.value))
}

/// Build, sign (claim path), broadcast and confirm a spend of `htlc`.
fn claim(
    rpc: &mut Rpc,
    htlc: &Htlc,
    outpoint: OutPoint,
    value: Amount,
    preimage: &[u8; 32],
    key: &PrivateKey,
    signed_with: SignedWith,
    miner: &str,
) -> Result<String> {
    let spent = vec![spent_output(value, htlc)];
    let destination = Address::from_str(
        rpc.call("getnewaddress", json!(["", "bech32"]))?
            .as_str()
            .unwrap(),
    )?
    .assume_checked();
    let unsigned = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: value - Amount::from_sat(1_000),
            script_pubkey: destination.script_pubkey(),
        }],
    };
    let header = unsigned.clone();
    let mut tx = unsigned;
    tx.input[0].witness = claim_witness(&header, 0, &spent, htlc, preimage, key, signed_with)?;

    let expected_tail = match signed_with {
        SignedWith::Legacy => 0x01,
        SignedWith::Unified => 0x21,
    };
    assert_eq!(tx.input[0].witness.to_vec()[0].last().copied(), Some(expected_tail));

    let hex_tx = hex::encode(serialize(&tx));
    let accept = rpc.call("testmempoolaccept", json!([[hex_tx]]))?;
    ensure!(accept[0]["allowed"] == json!(true), "claim not accepted: {accept}");
    let txid = rpc.call("sendrawtransaction", json!([hex_tx]))?
        .as_str()
        .unwrap()
        .to_owned();
    rpc.call("generatetoaddress", json!([1, miner]))?;
    let confirmed = rpc.call("getrawtransaction", json!([txid, true]))?;
    assert_eq!(
        confirmed["vin"][0]["txinwitness"][0].as_str().unwrap().get(
            confirmed["vin"][0]["txinwitness"][0].as_str().unwrap().len() - 2..
        ).unwrap(),
        format!("{expected_tail:02x}")
    );
    Ok(txid)
}

#[test]
fn btc_xbt_atomic_swap() -> Result<()> {
    let (Some(mut btc), Some(mut xbt)) = (rpc("BTC_REGTEST_RPC_PORT"), rpc("XBT_REGTEST_RPC_PORT"))
    else {
        eprintln!("BTC_REGTEST_RPC_PORT / XBT_REGTEST_RPC_PORT not set; skipping two-leg swap");
        return Ok(());
    };

    // Identity: the XBT node has the blake2b fork, the BTC node does not.
    ensure_only_wallet(&mut btc, "btcswapper")?;
    ensure_only_wallet(&mut xbt, "xbtswapper")?;
    let btc_miner = btc.call("getnewaddress", json!(["", "bech32"]))?.as_str().unwrap().to_owned();
    let xbt_miner = xbt.call("getnewaddress", json!(["", "bech32"]))?.as_str().unwrap().to_owned();
    btc.call("generatetoaddress", json!([110, btc_miner]))?;
    xbt.call("generatetoaddress", json!([110, xbt_miner]))?;

    assert!(
        btc.call("getdeploymentinfo", json!([]))?.get("blake2b").is_none(),
        "the BTC node must not have the blake2b fork"
    );
    assert_eq!(
        xbt.call("getdeploymentinfo", json!([]))?["blake2b"]["active"],
        json!(true),
        "the XBT node must have blake2b active"
    );

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let alice = PublicKey::from_private_key(&secp, &key(31));
    let bob = PublicKey::from_private_key(&secp, &key(32));

    // Bob picks the preimage; both HTLCs commit to the same hash.
    let preimage = [0x77_u8; 32];
    let payment_hash = Htlc::payment_hash_for(&preimage);

    // Timelock ordering: Bob's XBT claim window closes before Alice's BTC one.
    let t_xbt = 6u16;
    let t_btc = 12u16;
    assert!(t_xbt < t_btc, "the XBT timelock must be shorter");

    // Bob's BTC HTLC: claimable by Alice (with the preimage), refundable by Bob.
    let btc_htlc = Htlc {
        receiver_pubkey: alice,
        sender_pubkey: bob,
        payment_hash,
        csv_delay: t_btc,
    };
    // Alice's XBT HTLC: claimable by Bob (with the preimage), refundable by Alice.
    let xbt_htlc = Htlc {
        receiver_pubkey: bob,
        sender_pubkey: alice,
        payment_hash,
        csv_delay: t_xbt,
    };

    let (btc_outpoint, btc_value) = fund(
        &mut btc,
        &btc_htlc.address(Network::Regtest),
        Amount::from_sat(200_000),
        &btc_miner,
    )?;
    let (xbt_outpoint, xbt_value) = fund(
        &mut xbt,
        &xbt_htlc.address(Network::Regtest),
        Amount::from_sat(500_000),
        &xbt_miner,
    )?;
    eprintln!("Bob locked BTC at {btc_outpoint}; Alice locked XBT at {xbt_outpoint}");

    // Bob claims the XBT, revealing the preimage (XBT leg signed 0x21).
    let xbt_claim_txid = claim(
        &mut xbt,
        &xbt_htlc,
        xbt_outpoint,
        xbt_value,
        &preimage,
        &key(32), // Bob holds the receiver key
        SignedWith::Unified,
        &xbt_miner,
    )?;
    eprintln!("Bob claimed XBT (0x21): {xbt_claim_txid}");

    // Alice reads the revealed preimage from the XBT chain and claims BTC
    // (BTC leg signed with ordinary 0x01).
    let revealed = xbt.call("getrawtransaction", json!([xbt_claim_txid, true]))?["vin"][0]
        ["txinwitness"][1]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(revealed, hex::encode(preimage), "the preimage is public on XBT");

    let btc_claim_txid = claim(
        &mut btc,
        &btc_htlc,
        btc_outpoint,
        btc_value,
        &preimage,
        &key(31), // Alice holds the receiver key
        SignedWith::Legacy,
        &btc_miner,
    )?;
    eprintln!("Alice claimed BTC (0x01): {btc_claim_txid}");

    // Both legs confirmed: the swap completed atomically.
    for (rpc, txid) in [(&mut xbt, &xbt_claim_txid), (&mut btc, &btc_claim_txid)] {
        let entry = rpc.call("getrawtransaction", json!([txid, true]))?;
        assert!(
            entry.get("confirmations").and_then(|c| c.as_i64()).unwrap_or(0) >= 1,
            "claim {txid} must be confirmed"
        );
    }

    // ---- Safety path: Bob stalls, so both parties refund after their timelocks ----
    let (btc_refund_txid, xbt_refund_txid) = refund_fallback(
        &mut btc,
        &mut xbt,
        &btc_miner,
        &xbt_miner,
        alice,
        bob,
        t_btc,
        t_xbt,
    )?;
    eprintln!("Fallback: Alice refunded XBT ({xbt_refund_txid}); Bob refunded BTC ({btc_refund_txid})");

    // ---- Replay protection: a 0x21-signed XBT spend is invalid on BTC ----
    replay_protection(&mut btc, &btc_miner, alice, bob)?;

    Ok(())
}

/// Fund the same HTLC shape on the BTC node and show that the **opt-in unified
/// signature (`0x21`) is rejected** there, while the ordinary `0x01` signature
/// is accepted. This is the property that makes the XBT leg non-replayable.
fn replay_protection(btc: &mut Rpc, miner: &str, alice: PublicKey, bob: PublicKey) -> Result<()> {
    let preimage = [0x42_u8; 32];
    let htlc = Htlc {
        receiver_pubkey: alice,
        sender_pubkey: bob,
        payment_hash: Htlc::payment_hash_for(&preimage),
        csv_delay: 12,
    };
    let (outpoint, value) = fund(
        btc,
        &htlc.address(Network::Regtest),
        Amount::from_sat(200_000),
        miner,
    )?;
    let spent = vec![spent_output(value, &htlc)];
    let destination = Address::from_str(
        btc.call("getnewaddress", json!(["", "bech32"]))?
            .as_str()
            .unwrap(),
    )?
    .assume_checked();

    let build = |signed_with: SignedWith| -> Result<String> {
        let unsigned = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: value - Amount::from_sat(1_000),
                script_pubkey: destination.script_pubkey(),
            }],
        };
        let header = unsigned.clone();
        let mut tx = unsigned;
        tx.input[0].witness =
            claim_witness(&header, 0, &spent, &htlc, &preimage, &key(31), signed_with)?;
        Ok(hex::encode(serialize(&tx)))
    };

    let unified = build(SignedWith::Unified)?;
    let accept = btc.call("testmempoolaccept", json!([[unified]]))?;
    eprintln!("on BTC, a 0x21 claim: {accept}");
    assert_eq!(
        accept[0]["allowed"],
        json!(false),
        "a unified-signed spend must be invalid on BTC (replay protection)"
    );

    let legacy = build(SignedWith::Legacy)?;
    let accept = btc.call("testmempoolaccept", json!([[legacy]]))?;
    eprintln!("on BTC, the 0x01 twin: {accept}");
    assert_eq!(
        accept[0]["allowed"],
        json!(true),
        "the ordinary-signed twin is valid on BTC"
    );
    Ok(())
}

/// Bob never claims, so Alice refunds the XBT after `t_xbt` and Bob refunds the
/// BTC after `t_btc`. Demonstrates both refund branches on the real nodes.
#[allow(clippy::too_many_arguments)]
fn refund_fallback(
    btc: &mut Rpc,
    xbt: &mut Rpc,
    btc_miner: &str,
    xbt_miner: &str,
    alice: PublicKey,
    bob: PublicKey,
    t_btc: u16,
    t_xbt: u16,
) -> Result<(String, String)> {
    let preimage = [0x33_u8; 32];
    let payment_hash = Htlc::payment_hash_for(&preimage);
    let btc_htlc = Htlc {
        receiver_pubkey: alice,
        sender_pubkey: bob,
        payment_hash,
        csv_delay: t_btc,
    };
    let xbt_htlc = Htlc {
        receiver_pubkey: bob,
        sender_pubkey: alice,
        payment_hash,
        csv_delay: t_xbt,
    };

    let (btc_outpoint, btc_value) = fund(
        btc,
        &btc_htlc.address(Network::Regtest),
        Amount::from_sat(200_000),
        btc_miner,
    )?;
    let (xbt_outpoint, xbt_value) = fund(
        xbt,
        &xbt_htlc.address(Network::Regtest),
        Amount::from_sat(500_000),
        xbt_miner,
    )?;

    // Mine past each delay, shortest (XBT) first.
    xbt.call("generatetoaddress", json!([t_xbt, xbt_miner]))?;
    btc.call("generatetoaddress", json!([t_btc, btc_miner]))?;

    let xbt_refund_txid = refund(
        xbt,
        &xbt_htlc,
        xbt_outpoint,
        xbt_value,
        &key(31), // Alice is the sender/refunder
        SignedWith::Unified,
        xbt_miner,
    )?;
    let btc_refund_txid = refund(
        btc,
        &btc_htlc,
        btc_outpoint,
        btc_value,
        &key(32), // Bob is the sender/refunder
        SignedWith::Legacy,
        btc_miner,
    )?;
    Ok((btc_refund_txid, xbt_refund_txid))
}

/// Build, sign (refund path), broadcast and confirm a refund of `htlc`.
#[allow(clippy::too_many_arguments)]
fn refund(
    rpc: &mut Rpc,
    htlc: &Htlc,
    outpoint: OutPoint,
    value: Amount,
    key: &PrivateKey,
    signed_with: SignedWith,
    miner: &str,
) -> Result<String> {
    let spent = vec![spent_output(value, htlc)];
    let destination = Address::from_str(
        rpc.call("getnewaddress", json!(["", "bech32"]))?
            .as_str()
            .unwrap(),
    )?
    .assume_checked();
    let unsigned = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: refund_sequence(htlc.csv_delay),
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: value - Amount::from_sat(1_000),
            script_pubkey: destination.script_pubkey(),
        }],
    };
    let header = unsigned.clone();
    let mut tx = unsigned;
    tx.input[0].witness = refund_witness(&header, 0, &spent, htlc, key, signed_with)?;

    let hex_tx = hex::encode(serialize(&tx));
    let accept = rpc.call("testmempoolaccept", json!([[hex_tx]]))?;
    ensure!(accept[0]["allowed"] == json!(true), "refund not accepted: {accept}");
    let txid = rpc.call("sendrawtransaction", json!([hex_tx]))?
        .as_str()
        .unwrap()
        .to_owned();
    rpc.call("generatetoaddress", json!([1, miner]))?;
    Ok(txid)
}
