//! End-to-end handshake of the `xbt-swap` state machines on two regtest nodes.
//!
//! Bob (has BTC, wants XBT) and Alice (has XBT, wants BTC) exchange
//! `Message0`..`Message3`, fund their HTLCs, and complete the swap: Bob claims
//! the XBT (revealing the preimage, signed `0x21`) and Alice uses that preimage
//! to claim the BTC (signed `0x01`). A second scenario exercises the safe-abort
//! path, where each party refunds its own leg after the timelock.
//!
//! One node is plain Bitcoin Knots (BTC), the other has the BLAKE2b fork active
//! (XBT). Both legs are HTLCs; only the XBT-leg sighash differs.
//!
//! Skipped unless both RPC ports are set:
//!
//! ```text
//! BTC_REGTEST_RPC_PORT=18703 XBT_REGTEST_RPC_PORT=18593 \
//!   XBT_REGTEST_RPC_USER=r XBT_REGTEST_RPC_PASS=r \
//!   cargo test -p xbt-swap --test handshake -- --nocapture
//! ```

use std::str::FromStr;

use anyhow::{Context, Result, ensure};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::{Address, Amount, Network, PrivateKey, Transaction, Txid};
use serde_json::json;
use uuid::Uuid;
use xbt_swap::alice::{AliceState0, preimage_from_claim_tx};
use xbt_swap::bob::BobState0;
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

fn key(secret: u8, network: Network) -> PrivateKey {
    PrivateKey::new(
        bitcoin::secp256k1::SecretKey::from_slice(&[secret; 32]).unwrap(),
        network,
    )
}

fn new_address(rpc: &mut Rpc) -> Result<Address> {
    Ok(Address::from_str(
        rpc.call("getnewaddress", json!(["", "bech32"]))?
            .as_str()
            .context("getnewaddress")?,
    )?
    .assume_checked())
}

/// Pay `amount` to `address`, confirm it, and return the funding transaction.
fn fund(rpc: &mut Rpc, address: &Address, amount: Amount, miner: &str) -> Result<Transaction> {
    let txid = Txid::from_str(
        rpc.call("sendtoaddress", json!([address.to_string(), amount.to_btc()]))?
            .as_str()
            .context("sendtoaddress")?,
    )?;
    rpc.call("generatetoaddress", json!([1, miner]))?;
    let raw = rpc
        .call("getrawtransaction", json!([txid.to_string()]))?
        .as_str()
        .context("getrawtransaction")?
        .to_owned();
    Ok(deserialize(&hex::decode(raw)?)?)
}

/// Broadcast `tx`, confirm it, and return its txid.
fn publish_and_confirm(rpc: &mut Rpc, tx: &Transaction, miner: &str) -> Result<Txid> {
    let hex_tx = hex::encode(serialize(tx));
    let accept = rpc.call("testmempoolaccept", json!([[hex_tx]]))?;
    ensure!(accept[0]["allowed"] == json!(true), "rejected: {accept}");
    let txid = rpc.call("sendrawtransaction", json!([hex_tx]))?;
    rpc.call("generatetoaddress", json!([1, miner]))?;
    Ok(Txid::from_str(txid.as_str().unwrap())?)
}

fn miner(rpc: &mut Rpc) -> Result<String> {
    Ok(rpc
        .call("getnewaddress", json!(["", "bech32"]))?
        .as_str()
        .unwrap()
        .to_owned())
}

const BTC_CSV: u16 = 12;
const XBT_CSV: u16 = 6;
const FEE: u64 = 1_000;

#[test]
fn btc_to_xbt_handshake() -> Result<()> {
    let (Some(mut btc), Some(mut xbt)) = (rpc("BTC_REGTEST_RPC_PORT"), rpc("XBT_REGTEST_RPC_PORT"))
    else {
        eprintln!("BTC_REGTEST_RPC_PORT / XBT_REGTEST_RPC_PORT not set; skipping");
        return Ok(());
    };

    // Identity: the XBT node runs the BLAKE2b fork, the BTC node does not.
    assert!(btc.call("getdeploymentinfo", json!([]))?.get("blake2b").is_none());
    assert_eq!(
        xbt.call("getdeploymentinfo", json!([]))?["blake2b"]["active"],
        json!(true)
    );

    ensure_only_wallet(&mut btc, "btcswapper")?;
    ensure_only_wallet(&mut xbt, "xbtswapper")?;
    let btc_miner = miner(&mut btc)?;
    let xbt_miner = miner(&mut xbt)?;
    btc.call("generatetoaddress", json!([110, btc_miner]))?;
    xbt.call("generatetoaddress", json!([110, xbt_miner]))?;

    let btc_amount = Amount::from_sat(200_000);
    let xbt_amount = Amount::from_sat(500_000);
    let preimage = [0x5a_u8; 32];

    // ---- Setup: the message handshake ----
    let bob0 = BobState0::new(
        Uuid::new_v4(),
        preimage,
        key(41, Network::Bitcoin),
        key(42, Network::Bitcoin),
        new_address(&mut btc)?,
        new_address(&mut xbt)?,
        btc_amount,
        xbt_amount,
    )?;
    let alice0 = AliceState0::new(
        key(51, Network::Bitcoin),
        key(52, Network::Bitcoin),
        new_address(&mut btc)?,
        new_address(&mut xbt)?,
        btc_amount,
        xbt_amount,
        BTC_CSV,
        XBT_CSV,
    )?;

    let message0 = bob0.next_message();
    let alice1 = alice0.receive(message0)?;
    let message1 = alice1.next_message();
    let bob1 = bob0.receive(message1)?;
    eprintln!("handshake: Bob<->Alice agreed terms over Message0/Message1");

    // ---- Bob locks BTC ----
    let btc_lock = fund(
        &mut btc,
        &bob1.btc_htlc().address(Network::Regtest),
        btc_amount,
        &btc_miner,
    )?;
    let (message2, bob2) = bob1.btc_locked(btc_lock)?;
    let alice2 = alice1.receive(message2)?;
    eprintln!("Bob locked BTC to the HTLC");

    // ---- Alice locks XBT ----
    let xbt_lock = fund(
        &mut xbt,
        &alice2.xbt_htlc().address(Network::Regtest),
        xbt_amount,
        &xbt_miner,
    )?;
    let (message3, alice3) = alice2.xbt_locked(xbt_lock)?;
    let bob3 = bob2.receive(message3)?;
    eprintln!("Alice locked XBT to the HTLC");

    // ---- Bob claims XBT (reveals the preimage, XBT leg signed 0x21) ----
    let xbt_claim = bob3.claim_xbt(Amount::from_sat(FEE))?;
    assert_eq!(
        xbt_claim.input[0].witness.to_vec()[0].last().copied(),
        Some(0x21)
    );
    let xbt_claim_txid = publish_and_confirm(&mut xbt, &xbt_claim, &xbt_miner)?;
    let raw = xbt
        .call("getrawtransaction", json!([xbt_claim_txid.to_string()]))?
        .as_str()
        .unwrap()
        .to_owned();
    let on_chain_claim: Transaction = deserialize(&hex::decode(raw)?)?;
    let revealed = preimage_from_claim_tx(&on_chain_claim, &bob3.xbt_htlc())?;
    assert_eq!(revealed, preimage, "the XBT claim reveals the preimage");
    eprintln!("Bob claimed XBT (0x21): {xbt_claim_txid}");

    // ---- Alice reads the preimage and claims BTC (BTC leg signed 0x01) ----
    let btc_claim = alice3.claim_btc(&revealed, Amount::from_sat(FEE))?;
    assert_eq!(
        btc_claim.input[0].witness.to_vec()[0].last().copied(),
        Some(0x01)
    );
    let btc_claim_txid = publish_and_confirm(&mut btc, &btc_claim, &btc_miner)?;
    eprintln!("Alice claimed BTC (0x01): {btc_claim_txid}");

    // Both legs confirmed: the swap completed.
    for (rpc, txid) in [(&mut xbt, xbt_claim_txid), (&mut btc, btc_claim_txid)] {
        let entry = rpc.call("getrawtransaction", json!([txid.to_string(), true]))?;
        assert!(
            entry
                .get("confirmations")
                .and_then(|c| c.as_i64())
                .unwrap_or(0)
                >= 1,
            "claim {txid} must be confirmed"
        );
    }

    // ---- Scenario 2: safe abort (Bob stalls, both refund) ----
    safe_abort(&mut btc, &mut xbt, &btc_miner, &xbt_miner)?;

    Ok(())
}

/// Bob never claims, so Alice refunds XBT after `t_xbt` and Bob refunds BTC
/// after `t_btc` — both driven by the state machines.
fn safe_abort(btc: &mut Rpc, xbt: &mut Rpc, btc_miner: &str, xbt_miner: &str) -> Result<()> {
    let btc_amount = Amount::from_sat(200_000);
    let xbt_amount = Amount::from_sat(500_000);
    let preimage = [0x6b_u8; 32];

    let bob0 = BobState0::new(
        Uuid::new_v4(),
        preimage,
        key(61, Network::Bitcoin),
        key(62, Network::Bitcoin),
        new_address(btc)?,
        new_address(xbt)?,
        btc_amount,
        xbt_amount,
    )?;
    let alice0 = AliceState0::new(
        key(71, Network::Bitcoin),
        key(72, Network::Bitcoin),
        new_address(btc)?,
        new_address(xbt)?,
        btc_amount,
        xbt_amount,
        BTC_CSV,
        XBT_CSV,
    )?;

    let message0 = bob0.next_message();
    let alice1 = alice0.receive(message0)?;
    let message1 = alice1.next_message();
    let bob1 = bob0.receive(message1)?;

    let btc_lock = fund(
        btc,
        &bob1.btc_htlc().address(Network::Regtest),
        btc_amount,
        btc_miner,
    )?;
    let (message2, bob2) = bob1.btc_locked(btc_lock)?;
    let alice2 = alice1.receive(message2)?;

    let xbt_lock = fund(
        xbt,
        &alice2.xbt_htlc().address(Network::Regtest),
        xbt_amount,
        xbt_miner,
    )?;
    let (message3, alice3) = alice2.xbt_locked(xbt_lock)?;
    let bob3 = bob2.receive(message3)?;

    // Let both timelocks elapse.
    xbt.call("generatetoaddress", json!([XBT_CSV, xbt_miner]))?;
    btc.call("generatetoaddress", json!([BTC_CSV, btc_miner]))?;

    let xbt_refund = alice3.refund_xbt(Amount::from_sat(FEE))?;
    assert_eq!(
        xbt_refund.input[0].witness.to_vec()[0].last().copied(),
        Some(0x21)
    );
    let xbt_refund_txid = publish_and_confirm(xbt, &xbt_refund, xbt_miner)?;

    let btc_refund = bob3.refund_btc(Amount::from_sat(FEE))?;
    assert_eq!(
        btc_refund.input[0].witness.to_vec()[0].last().copied(),
        Some(0x01)
    );
    let btc_refund_txid = publish_and_confirm(btc, &btc_refund, btc_miner)?;

    eprintln!("safe abort: Alice refunded XBT ({xbt_refund_txid}); Bob refunded BTC ({btc_refund_txid})");
    Ok(())
}
