//! End-to-end HTLC round-trip against a live Knots BLAKE2b regtest node.
//!
//! Funds a real P2WSH HTLC, then:
//!   * **claims** it with the preimage, signed with the opt-in unified hash
//!     (`0x21`), and confirms the node accepts and mines it;
//!   * **refunds** it after the CSV delay, signed `0x21`, and confirms the node
//!     *rejects* the refund before the delay elapses.
//!
//! Skipped unless `XBT_REGTEST_RPC_PORT` is set:
//!
//! ```text
//! XBT_REGTEST_RPC_PORT=18593 XBT_REGTEST_RPC_USER=r XBT_REGTEST_RPC_PASS=r \
//!   cargo test -p xbt-htlc --test regtest_htlc -- --nocapture
//! ```

use std::str::FromStr;

use anyhow::{Context, Result};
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

fn rpc() -> Option<Rpc> {
    let port = std::env::var("XBT_REGTEST_RPC_PORT").ok()?;
    let user = std::env::var("XBT_REGTEST_RPC_USER").unwrap_or_else(|_| "r".to_owned());
    let pass = std::env::var("XBT_REGTEST_RPC_PASS").unwrap_or_else(|_| "r".to_owned());
    Some(Rpc::new("127.0.0.1", port.parse().unwrap(), &user, &pass))
}

/// Leave exactly one wallet loaded: `target`. Node wallet RPCs are ambiguous
/// when several are loaded, so tests that share a node must not rely on order.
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

/// Send `amount` to `address`, mine a block, and return `(outpoint, value, spk)`.
fn fund(rpc: &mut Rpc, address: &Address, amount: Amount, miner: &str) -> Result<(OutPoint, Amount, ScriptBuf)> {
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
    Ok((
        OutPoint::new(txid, vout as u32),
        output.value,
        output.script_pubkey.clone(),
    ))
}

#[test]
fn htlc_claim_and_refund_round_trip() -> Result<()> {
    let Some(mut rpc) = rpc() else {
        eprintln!("XBT_REGTEST_RPC_PORT not set; skipping HTLC regtest roundtrip");
        return Ok(());
    };

    // Must be a real XBT node (top-level blake2b).
    let deployment = rpc.call("getdeploymentinfo", json!([]))?;
    assert!(
        deployment.get("blake2b").is_some(),
        "node is not an XBT node"
    );

    ensure_only_wallet(&mut rpc, "htlcwallet")?;
    let miner = rpc
        .call("getnewaddress", json!(["", "bech32"]))?
        .as_str()
        .unwrap()
        .to_owned();
    rpc.call("generatetoaddress", json!([110, miner]))?;

    // Make sure blake2b is active before signing.
    let blob = rpc.call("getdeploymentinfo", json!([]))?;
    assert_eq!(blob["blake2b"]["active"], json!(true));

    let secp = bitcoin::secp256k1::Secp256k1::new();
    let receiver_key = key(11);
    let sender_key = key(22);
    let receiver = PublicKey::from_private_key(&secp, &receiver_key);
    let sender = PublicKey::from_private_key(&secp, &sender_key);

    // ---------- claim path ----------
    let preimage = [0x5a_u8; 32];
    let csv_delay = 5u16;
    let htlc = Htlc {
        receiver_pubkey: receiver,
        sender_pubkey: sender,
        payment_hash: Htlc::payment_hash_for(&preimage),
        csv_delay,
    };
    let (outpoint, value, spk) = fund(&mut rpc, &htlc.address(Network::Regtest), Amount::from_sat(100_000), &miner)?;
    assert_eq!(spk, htlc.script_pubkey());
    let spent = vec![spent_output(value, &htlc)];

    let destination = Address::from_str(
        rpc.call("getnewaddress", json!(["", "bech32"]))?.as_str().unwrap(),
    )?
    .assume_checked();

    let claim = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: claim_witness(
                &Transaction {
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
                },
                0,
                &spent,
                &htlc,
                &preimage,
                &receiver_key,
                SignedWith::Unified,
            )?,
        }],
        output: vec![TxOut {
            value: value - Amount::from_sat(1_000),
            script_pubkey: destination.script_pubkey(),
        }],
    };
    assert_eq!(
        claim.input[0].witness.to_vec()[0].last().copied(),
        Some(0x21)
    );
    let claim_hex = hex::encode(serialize(&claim));
    eprintln!("HTLC claim hex: {claim_hex}");
    let accept = rpc.call("testmempoolaccept", json!([[claim_hex]]))?;
    eprintln!("HTLC claim (0x21) testmempoolaccept: {accept}");
    assert_eq!(accept[0]["allowed"], json!(true), "claim must be accepted");
    let claim_txid = rpc.call("sendrawtransaction", json!([hex::encode(serialize(&claim))]))?
        .as_str()
        .unwrap()
        .to_owned();
    rpc.call("generatetoaddress", json!([1, miner]))?;
    let confirmed = rpc.call("getrawtransaction", json!([claim_txid, true]))?;
    let w0 = confirmed["vin"][0]["txinwitness"][0].as_str().unwrap();
    assert!(w0.ends_with("21"), "confirmed claim opts in: {w0}");
    // The revealed preimage is in the witness too.
    assert_eq!(
        confirmed["vin"][0]["txinwitness"][1].as_str().unwrap(),
        hex::encode(preimage)
    );
    eprintln!("HTLC claimed & confirmed {claim_txid}");

    // ---------- refund path ----------
    let refund_htlc = Htlc {
        receiver_pubkey: receiver,
        sender_pubkey: sender,
        payment_hash: Htlc::payment_hash_for(&[0x11_u8; 32]),
        csv_delay,
    };
    let (r_outpoint, r_value, _) =
        fund(&mut rpc, &refund_htlc.address(Network::Regtest), Amount::from_sat(100_000), &miner)?;
    let r_spent = vec![spent_output(r_value, &refund_htlc)];
    let r_dest = Address::from_str(
        rpc.call("getnewaddress", json!(["", "bech32"]))?.as_str().unwrap(),
    )?
    .assume_checked();

    let build_refund = |sequence: Sequence| Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: r_outpoint,
            script_sig: ScriptBuf::new(),
            sequence,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: r_value - Amount::from_sat(1_000),
            script_pubkey: r_dest.script_pubkey(),
        }],
    };

    // Too early: sequence below the delay must be rejected.
    let mut early = build_refund(refund_sequence(csv_delay - 1));
    early.input[0].witness = refund_witness(
        &early,
        0,
        &r_spent,
        &refund_htlc,
        &sender_key,
        SignedWith::Unified,
    )?;
    let early_accept = rpc.call("testmempoolaccept", json!([[hex::encode(serialize(&early))]]))?;
    eprintln!("HTLC early refund testmempoolaccept: {early_accept}");
    assert_eq!(
        early_accept[0]["allowed"],
        json!(false),
        "refund before the CSV delay must not be allowed"
    );

    // Mine past the delay, then the refund is valid.
    rpc.call("generatetoaddress", json!([csv_delay, miner]))?;
    let mut refund = build_refund(refund_sequence(csv_delay));
    refund.input[0].witness = refund_witness(
        &refund,
        0,
        &r_spent,
        &refund_htlc,
        &sender_key,
        SignedWith::Unified,
    )?;
    assert_eq!(refund.input[0].witness.to_vec()[0].last().copied(), Some(0x21));
    let accept = rpc.call("testmempoolaccept", json!([[hex::encode(serialize(&refund))]]))?;
    eprintln!("HTLC mature refund (0x21) testmempoolaccept: {accept}");
    assert_eq!(accept[0]["allowed"], json!(true), "mature refund must be accepted");
    let refund_txid = rpc.call("sendrawtransaction", json!([hex::encode(serialize(&refund))]))?
        .as_str()
        .unwrap()
        .to_owned();
    rpc.call("generatetoaddress", json!([1, miner]))?;
    eprintln!("HTLC refunded & confirmed {refund_txid}");

    Ok(())
}
