//! End-to-end proof against a live Knots BLAKE2b regtest node.
//!
//! Sign a real P2WPKH spend with the opt-in unified hash (`0x21`) using
//! [`xbt_wallet`], broadcast it, and confirm the node accepts it — then show
//! that the *same* spend signed legacy (`0x01`) is also accepted, i.e. it is
//! replayable on Bitcoin.
//!
//! Skipped unless `XBT_REGTEST_RPC_PORT` is set, so `cargo test` is green
//! without a node:
//!
//! ```text
//! XBT_REGTEST_RPC_PORT=18543 XBT_REGTEST_RPC_USER=r XBT_REGTEST_RPC_PASS=r \
//!   cargo test -p xbt-wallet --test regtest_roundtrip -- --nocapture
//! ```

use std::str::FromStr;

use anyhow::{Context, Result};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::{Address, Amount, OutPoint, PrivateKey, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness, transaction::Version};
use bitcoin::absolute::LockTime;
use serde_json::json;
use xbt_sighash::SpentOutput;
use xbt_wallet::rpc::Rpc;
use xbt_wallet::{sign_p2wpkh_legacy_all, sign_p2wpkh_unified};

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
    // Create it (loads it) if new; otherwise it already exists on disk — load
    // it, tolerating the case where it is already loaded.
    if rpc
        .call("createwallet", json!([target, false, false, "", false, false]))
        .is_err()
    {
        let _ = rpc.call("loadwallet", json!([target]));
    }
    Ok(())
}

#[test]
fn unified_signed_spend_is_accepted_and_legacy_is_replayable() -> Result<()> {
    let Some(mut rpc) = rpc() else {
        eprintln!("XBT_REGTEST_RPC_PORT not set; skipping regtest roundtrip");
        return Ok(());
    };

    // The node must actually be XBT (blake2b hardfork present), not Bitcoin.
    let deployments = rpc.call("getdeploymentinfo", json!([]))?;
    let blake2b = deployments
        .get("blake2b")
        .context("node is not an XBT node: getdeploymentinfo has no blake2b")?;
    eprintln!("blake2b deployment (pre-fork): {blake2b}");

    // Fund a bech32 (P2WPKH) address we hold the key for. A legacy
    // (non-descriptor) wallet so `dumpprivkey` returns the WIF.
    ensure_only_wallet(&mut rpc, "xbtwallet")?;
    let address = rpc.call("getnewaddress", json!(["", "bech32"]))?
        .as_str()
        .context("getnewaddress")?
        .to_owned();

    // Mine past the hardfork activation height (20) and into coinbase maturity.
    rpc.call("generatetoaddress", json!([110, address]))?;

    let deployments = rpc.call("getdeploymentinfo", json!([]))?;
    let blake2b = deployments
        .get("blake2b")
        .context("node is not an XBT node: getdeploymentinfo has no blake2b")?;
    assert_eq!(blake2b["active"], json!(true), "blake2b must be active");
    eprintln!("blake2b hardfork: {blake2b}");

    let unspent = rpc.call("listunspent", json!([1]))?;
    let utxo = &unspent[0];
    let txid = Txid::from_str(utxo["txid"].as_str().unwrap())?;
    let vout = utxo["vout"].as_u64().unwrap() as u32;

    // Exact value in sats from the raw funding transaction.
    let funding_hex = rpc.call("getrawtransaction", json!([txid.to_string(), true]))?["hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let funding: Transaction = deserialize(&hex::decode(funding_hex)?)?;
    let value = funding.output[vout as usize].value.to_sat();
    let spk = funding.output[vout as usize].script_pubkey.clone();

    let wif = rpc.call("dumpprivkey", json!([address]))?.as_str().unwrap().to_owned();
    let key = PrivateKey::from_wif(&wif)?;

    let destination = rpc.call("getnewaddress", json!(["", "bech32"]))?;
    let destination = Address::from_str(destination.as_str().unwrap())?.assume_checked();

    let build_unsigned = || Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(txid, vout),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value - 1_000),
            script_pubkey: destination.script_pubkey(),
        }],
    };
    let spent = vec![SpentOutput { value, script_pubkey: spk }];

    // 1. Sign with the opt-in unified hash and check mempool acceptance.
    let mut unified = build_unsigned();
    unified.input[0].witness = sign_p2wpkh_unified(&unified, 0, &spent, &key)?;
    let unified_witness = unified.input[0].witness.to_vec();
    assert_eq!(unified_witness[0].last().copied(), Some(0x21), "sig opts in");
    let unified_hex = hex::encode(serialize(&unified));
    let accept = rpc.call("testmempoolaccept", json!([[unified_hex]]))?;
    eprintln!("unified (0x21) testmempoolaccept: {accept}");
    assert_eq!(accept[0]["allowed"], json!(true), "unified spend must be accepted");

    // 2. Sign the *same* spend legacy (0x01). It is accepted too — which is
    //    exactly why it is replayable on Bitcoin.
    let mut legacy = build_unsigned();
    legacy.input[0].witness = sign_p2wpkh_legacy_all(&legacy, 0, &spent[0], &key)?;
    assert_eq!(legacy.input[0].witness.to_vec()[0].last().copied(), Some(0x01));
    let legacy_hex = hex::encode(serialize(&legacy));
    let accept = rpc.call("testmempoolaccept", json!([[legacy_hex]]))?;
    eprintln!("legacy (0x01) testmempoolaccept: {accept}");
    assert_eq!(accept[0]["allowed"], json!(true), "legacy spend is accepted (replayable)");

    // 3. Broadcast the unified one and mine it.
    let broadcast_hex = hex::encode(serialize(&unified));
    let new_txid = rpc.call("sendrawtransaction", json!([broadcast_hex]))?
        .as_str()
        .unwrap()
        .to_owned();
    rpc.call("generatetoaddress", json!([1, address]))?;
    let confirmed = rpc.call("getrawtransaction", json!([new_txid, true]))?;
    let witness0 = confirmed["vin"][0]["txinwitness"][0].as_str().unwrap();
    assert!(witness0.ends_with("21"), "confirmed witness opts in: {witness0}");
    eprintln!("broadcast & confirmed {new_txid}, witness sig tail 0x21");

    Ok(())
}
