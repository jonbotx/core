//! End-to-end handshake where each side funds its HTLC from **its own wallet**,
//! not the node's built-in `sendtoaddress`.
//!
//! This closes the loop left by `handshake.rs`: there the node's wallet funded
//! the HTLCs, which proves the state machine but not that the fork's wallet can
//! build the funding. Here Bob funds the BTC HTLC from a BTC-leg
//! [`SingleKeyWallet`] (signed `0x01`) and Alice funds the XBT HTLC from an
//! XBT-leg wallet (signed `0x21`); the swap then completes as before.
//!
//! Skipped unless both RPC ports are set:
//!
//! ```text
//! BTC_REGTEST_RPC_PORT=18703 XBT_REGTEST_RPC_PORT=18593 \
//!   XBT_REGTEST_RPC_USER=r XBT_REGTEST_RPC_PASS=r \
//!   cargo test -p xbt-swap --test wallet_handshake -- --nocapture
//! ```

use std::str::FromStr;

use anyhow::{Context, Result, ensure};
use bitcoin::consensus::{deserialize, serialize};
use bitcoin::{Address, Amount, Network, OutPoint, PrivateKey, Transaction, Txid};
use serde_json::json;
use uuid::Uuid;
use xbt_swap::alice::AliceState0;
use xbt_swap::bob::BobState0;
use xbt_wallet::funding::{SingleKeyWallet, Utxo};
use xbt_wallet::rpc::Rpc;

fn rpc(port_var: &str) -> Option<Rpc> {
    let port = std::env::var(port_var).ok()?;
    let user = std::env::var("XBT_REGTEST_RPC_USER").unwrap_or_else(|_| "r".to_owned());
    let pass = std::env::var("XBT_REGTEST_RPC_PASS").unwrap_or_else(|_| "r".to_owned());
    Some(Rpc::new(
        "127.0.0.1",
        port.parse().unwrap(),
        &user,
        &pass,
    ))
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
        Network::Bitcoin,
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

fn miner(rpc: &mut Rpc) -> Result<String> {
    Ok(rpc
        .call("getnewaddress", json!(["", "bech32"]))?
        .as_str()
        .unwrap()
        .to_owned())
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

/// Send `amount` to `address` from the node's own wallet (the "faucet"), confirm
/// it, and return the resulting output as a wallet [`Utxo`].
fn faucet_utxo(rpc: &mut Rpc, address: &Address, amount: Amount, miner: &str) -> Result<Utxo> {
    let txid = Txid::from_str(
        rpc.call(
            "sendtoaddress",
            json!([address.to_string(), amount.to_btc()]),
        )?
        .as_str()
        .context("sendtoaddress")?,
    )?;
    rpc.call("generatetoaddress", json!([1, miner]))?;

    let raw = rpc
        .call("getrawtransaction", json!([txid.to_string()]))?
        .as_str()
        .context("getrawtransaction")?
        .to_owned();
    let tx: Transaction = deserialize(&hex::decode(raw)?)?;

    let script = address.script_pubkey();
    let vout = tx
        .output
        .iter()
        .position(|output| output.script_pubkey == script && output.value == amount)
        .context("faucet transaction does not pay the wallet")?;
    Ok(Utxo {
        outpoint: OutPoint::new(txid, vout as u32),
        value: amount,
        script_pubkey: script,
    })
}

const BTC_CSV: u16 = 12;
const XBT_CSV: u16 = 6;
const FEE: u64 = 1_000;

#[test]
fn swap_funded_from_own_wallets() -> Result<()> {
    let (Some(mut btc), Some(mut xbt)) = (rpc("BTC_REGTEST_RPC_PORT"), rpc("XBT_REGTEST_RPC_PORT"))
    else {
        eprintln!("BTC_REGTEST_RPC_PORT / XBT_REGTEST_RPC_PORT not set; skipping");
        return Ok(());
    };

    ensure_only_wallet(&mut btc, "btcswapper")?;
    ensure_only_wallet(&mut xbt, "xbtswapper")?;
    let btc_miner = miner(&mut btc)?;
    let xbt_miner = miner(&mut xbt)?;
    btc.call("generatetoaddress", json!([110, btc_miner]))?;
    xbt.call("generatetoaddress", json!([110, xbt_miner]))?;

    let btc_amount = Amount::from_sat(200_000);
    let xbt_amount = Amount::from_sat(500_000);
    let preimage = [0x3c_u8; 32];

    // ---- The two funding wallets (not the node's built-in wallet) ----
    let bob_btc_wallet = SingleKeyWallet::bitcoin(key(101), Network::Regtest);
    let alice_xbt_wallet = SingleKeyWallet::xbt(key(102), Network::Regtest);

    // The handshake uses separate swap keys and node-provided payout addresses.
    let bob0 = BobState0::new(
        Uuid::new_v4(),
        preimage,
        key(41),
        key(42),
        new_address(&mut btc)?,
        new_address(&mut xbt)?,
        btc_amount,
        xbt_amount,
    )?;
    let alice0 = AliceState0::new(
        key(51),
        key(52),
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
    eprintln!("handshake: terms agreed");

    // ---- Bob funds the BTC HTLC from his own BTC wallet ----
    let utxo = faucet_utxo(
        &mut btc,
        &bob_btc_wallet.address()?,
        Amount::from_sat(300_000),
        &btc_miner,
    )?;
    let btc_funding = bob_btc_wallet.fund(
        std::slice::from_ref(&utxo),
        bob1.btc_htlc().script_pubkey(),
        btc_amount,
        Amount::from_sat(FEE),
    )?;
    assert_eq!(
        btc_funding.transaction.input[0].witness.to_vec()[0]
            .last()
            .copied(),
        Some(0x01),
        "BTC-leg funding is signed 0x01"
    );
    let (message2, bob2) = bob1.btc_locked(btc_funding.transaction)?;
    let alice2 = alice1.receive(message2.clone())?;
    publish_and_confirm(&mut btc, &message2.btc_lock_tx, &btc_miner)?;
    eprintln!("Bob funded the BTC HTLC from his wallet");

    // ---- Alice funds the XBT HTLC from her own XBT wallet ----
    let utxo = faucet_utxo(
        &mut xbt,
        &alice_xbt_wallet.address()?,
        Amount::from_sat(600_000),
        &xbt_miner,
    )?;
    let xbt_funding = alice_xbt_wallet.fund(
        std::slice::from_ref(&utxo),
        alice2.xbt_htlc().script_pubkey(),
        xbt_amount,
        Amount::from_sat(FEE),
    )?;
    assert_eq!(
        xbt_funding.transaction.input[0].witness.to_vec()[0]
            .last()
            .copied(),
        Some(0x21),
        "XBT-leg funding opts in with 0x21"
    );
    let (message3, alice3) = alice2.xbt_locked(xbt_funding.transaction)?;
    let bob3 = bob2.receive(message3.clone())?;
    publish_and_confirm(&mut xbt, &message3.xbt_lock_tx, &xbt_miner)?;
    eprintln!("Alice funded the XBT HTLC from her wallet");

    // ---- Complete the swap: Bob claims XBT, Alice claims BTC ----
    let xbt_claim = bob3.claim_xbt(Amount::from_sat(FEE))?;
    let xbt_claim_txid = publish_and_confirm(&mut xbt, &xbt_claim, &xbt_miner)?;

    let raw = xbt
        .call("getrawtransaction", json!([xbt_claim_txid.to_string()]))?
        .as_str()
        .unwrap()
        .to_owned();
    let on_chain_claim: Transaction = deserialize(&hex::decode(raw)?)?;
    let revealed =
        xbt_swap::alice::preimage_from_claim_tx(&on_chain_claim, &bob3.xbt_htlc())?;
    assert_eq!(revealed, preimage);

    let btc_claim = alice3.claim_btc(&revealed, Amount::from_sat(FEE))?;
    let btc_claim_txid = publish_and_confirm(&mut btc, &btc_claim, &btc_miner)?;
    eprintln!("swap complete: XBT claimed ({xbt_claim_txid}), BTC claimed ({btc_claim_txid})");

    Ok(())
}
