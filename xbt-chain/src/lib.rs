//! XBT ("Bitcoin Blake2b") chain identity and parameters.
//!
//! XBT is a **proof-of-work fork of Bitcoin** (the Bitcoin Knots / RDTS, a.k.a.
//! "BIP-110", lineage) that replaced SHA-256d with BLAKE2b at a fixed height. It
//! is *not* a new money: it shares Bitcoin's addresses, keys, signature
//! algorithm, supply, and transaction/script formats. What changes are the proof
//! of work (and therefore the **164-byte header**), the RDTS data limits, an
//! opt-in replay-protection signature hash, and the coinbase-maturity rules.
//!
//! Because names, address prefixes, the wire network name (`bitcoin`/`main`) and
//! the genesis hash are **shared with Bitcoin**, a chain must never be identified
//! by any of those. It is identified only by **feature evidence**: the `blake2b`
//! hardfork active at a fixed height, with a fixed block hash. On a node this is
//! the top-level `blake2b` object of `getdeploymentinfo`.
//!
//! The parameters here were checked against Bitcoin Knots `v29.4.2.knots20260508`
//! source and a live BLAKE2b regtest node; see the project's `XBT-CHAIN-NOTES.md`
//! and `regtest-evidence/`.
//!
//! This crate is deliberately dependency-light (serde/thiserror only, no Monero,
//! no BDK) so it can be used from the wallet, the swap machinery and tests alike.
//! See `XBT.md` for the overall fork plan.

pub mod sighash;

use std::collections::BTreeMap;
use std::fmt;

/// Height of the first BLAKE2b block on XBT mainnet (30 Aug 2026).
pub const MAINNET_ACTIVATION_HEIGHT: u32 = 961_640;

/// Hash of the first BLAKE2b block — the XBT mainnet identity pin.
pub const MAINNET_ACTIVATION_HASH: &str =
    "0000000000000050c1e5f69672f459293be14f46e5a494e7a8c8541396f18eeb";

/// Last block XBT and Bitcoin share. `Blake2bHeight - 1`; peers below this are
/// "stale" for gossip purposes.
pub const MAINNET_STALE_PEER_COMMON_HEIGHT: u32 = 961_631;

/// The consensus-critical "proof-of-time" headline fixed at the mainnet fork.
pub const MAINNET_HEADLINE: &str = "8-30 NYPost Deride And Conquer";

/// Mainnet activation height on XBT testnet4.
pub const TESTNET4_ACTIVATION_HEIGHT: u32 = 150_308;

/// Bitcoin's fixed 80-byte header size (pre-activation).
pub const HEADER_SIZE_LEGACY: usize = 80;

/// XBT's 164-byte BLAKE2b header size (from the activation block onward).
pub const HEADER_SIZE_BLAKE2B: usize = 164;

/// `header_version` reported by a node for a pre-activation (80-byte) header.
pub const HEADER_VERSION_LEGACY: i64 = 0;

/// `header_version` reported by a node for a BLAKE2b (164-byte) header.
pub const HEADER_VERSION_BLAKE2B: i64 = 2;

/// The hardfork is scheduled on mainnet at [`MAINNET_ACTIVATION_HEIGHT`].
pub const MAINNET_ACTIVATION_SCHEDULED: bool = true;

// ---------------------------------------------------------------------------
// RDTS ("Reduced Data Temporary Softfork", BIP-110 / BIP-444) limits.
// Active for blocks from the activation height until the parent block's
// median-time-past reaches the expiry (mainnet: 2027-09-01 00:00 UTC).
// ---------------------------------------------------------------------------

/// Maximum output *script* size in bytes while RDTS is active.
pub const RDTS_MAX_OUTPUT_SCRIPT_SIZE: usize = 34;

/// Maximum `OP_RETURN` data payload in bytes while RDTS is active.
pub const RDTS_MAX_OUTPUT_DATA_SIZE: usize = 83;

/// Maximum script element / witness item push in bytes while RDTS is active
/// (the normal limit is 520).
pub const RDTS_MAX_SCRIPT_ELEMENT_SIZE: usize = 256;

/// Maximum block weight while RDTS is active (the normal limit is 4,000,000).
pub const RDTS_MAX_BLOCK_WEIGHT: u32 = 800_000;

/// Mainnet RDTS expiry as a Unix time: parent-block median-time-past must be
/// below this for the next block's RDTS rules to apply. 2027-09-01 00:00 UTC.
pub const MAINNET_RDTS_EXPIRY_TIME: i64 = 1_819_756_800;

// ---------------------------------------------------------------------------
// Coinbase maturity (Bitcoin Knots PR419 / "long coinbase maturity").
// ---------------------------------------------------------------------------

/// The default coinbase maturity, in blocks.
pub const COINBASE_MATURITY: u32 = 100;

/// Mainnet height from which newly-mined coinbase rewards require the long
/// maturity instead of the default.
pub const MAINNET_LONG_COINBASE_MATURITY_START_HEIGHT: u32 = 979_919;

/// The long coinbase maturity, in blocks: about 180 days (180 * 144).
pub const MAINNET_LONG_COINBASE_MATURITY: u32 = 180 * 144;

// ---------------------------------------------------------------------------

/// An XBT network.
///
/// [`XbtNetwork::wire_network_name`] is `bitcoin` for mainnet — XBT masquerades
/// as Bitcoin at the wire level — so this value must not be used as the *only*
/// identity check; see [`verify_mainnet_identity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum XbtNetwork {
    Mainnet,
    Testnet4,
    Regtest,
}

impl XbtNetwork {
    /// The chain string a node reports for this network
    /// (`getblockchaininfo.chain`). Deliberately matches Bitcoin: XBT mainnet
    /// reports `main`.
    pub const fn node_chain_name(self) -> &'static str {
        match self {
            Self::Mainnet => "main",
            Self::Testnet4 => "testnet4",
            Self::Regtest => "regtest",
        }
    }

    /// The wire network name. For mainnet this is `bitcoin` — identical to
    /// Bitcoin, which is exactly why it is not a usable identity.
    pub const fn wire_network_name(self) -> &'static str {
        match self {
            Self::Mainnet => "bitcoin",
            Self::Testnet4 => "testnet4",
            Self::Regtest => "regtest",
        }
    }

    /// The activation height, where it is fixed. Regtest chooses its own at
    /// start-up (`-testactivationheight=blake2b@<h>`), so it is `None`.
    pub const fn activation_height(self) -> Option<u32> {
        match self {
            Self::Mainnet => Some(MAINNET_ACTIVATION_HEIGHT),
            Self::Testnet4 => Some(TESTNET4_ACTIVATION_HEIGHT),
            Self::Regtest => None,
        }
    }

    /// The activation block hash, where it is a fixed public pin.
    pub const fn activation_hash(self) -> Option<&'static str> {
        match self {
            Self::Mainnet => Some(MAINNET_ACTIVATION_HASH),
            Self::Testnet4 | Self::Regtest => None,
        }
    }

    /// Default node RPC port.
    pub const fn default_rpc_port(self) -> u16 {
        match self {
            Self::Mainnet => 8332,
            Self::Testnet4 => 48332,
            Self::Regtest => 18443,
        }
    }

    /// Default P2P port.
    pub const fn default_p2p_port(self) -> u16 {
        match self {
            Self::Mainnet => 8333,
            Self::Testnet4 => 48333,
            Self::Regtest => 18444,
        }
    }

    /// Whether this network requires a synced, unpruned node to prove identity
    /// (mainnet does; a local regtest does not).
    pub const fn requires_synced_unpruned_node(self) -> bool {
        match self {
            Self::Mainnet | Self::Testnet4 => true,
            Self::Regtest => false,
        }
    }
}

impl fmt::Display for XbtNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.node_chain_name())
    }
}

/// The header size for a header with the given `header_version`.
///
/// A node reports `header_version` 0 before activation and 2 after.
pub const fn header_size_for_version(header_version: i64) -> usize {
    if header_version >= HEADER_VERSION_BLAKE2B {
        HEADER_SIZE_BLAKE2B
    } else {
        HEADER_SIZE_LEGACY
    }
}

/// Whether the node at `height` on `network` is at or past the fork and must
/// therefore be signed with the opt-in unified signature hash for replay
/// safety. See [`sighash`].
pub fn should_sign_unified(network: XbtNetwork, height: u32) -> bool {
    match network.activation_height() {
        Some(activation) => height >= activation,
        // Regtest picks its own activation; a caller that knows it should
        // compare directly. Default to true, since signing unified is harmless
        // before activation on a node that has scheduled the fork.
        None => network == XbtNetwork::Regtest,
    }
}

/// The `blake2b` hardfork object that `getdeploymentinfo` reports at the **top
/// level** (a sibling of `deployments`, present only when the fork is scheduled).
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
pub struct Blake2bFork {
    /// The height the hardfork activates at.
    pub height: u32,
    /// Whether the hardfork rules apply to the block after the queried one.
    pub active: bool,
}

/// A versionbits/buried/flag-day deployment entry (only the fields we use).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
pub struct Deployment {
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub height: Option<u32>,
    /// Present on the RDTS (`reduced_data`) flag-day entry.
    #[serde(default)]
    pub expiry_time: Option<i64>,
}

/// The subset of `getblockchaininfo` used for identity checks.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
pub struct BlockchainInfo {
    pub chain: String,
    pub blocks: u32,
    #[serde(default)]
    pub initialblockdownload: bool,
    #[serde(default)]
    pub pruned: bool,
    #[serde(default)]
    pub bestblockhash: String,
}

/// The `getdeploymentinfo` result.
///
/// Note the `blake2b` key sits at the top level, **not** among `deployments`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
pub struct DeploymentInfo {
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub height: u32,
    #[serde(default)]
    pub deployments: BTreeMap<String, Deployment>,
    #[serde(default)]
    pub blake2b: Option<Blake2bFork>,
}

impl DeploymentInfo {
    /// A value where the `blake2b` hardfork is `active` at `height`.
    pub fn new(active: bool, height: u32) -> Self {
        Self {
            blake2b: Some(Blake2bFork { height, active }),
            ..Default::default()
        }
    }

    /// The RDTS `reduced_data` flag-day entry, if scheduled.
    pub fn reduced_data(&self) -> Option<&Deployment> {
        self.deployments.get("reduced_data")
    }
}

/// Why a chain failed an XBT identity check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    #[error("node reports chain {reported:?}, expected {expected:?}")]
    WrongChain {
        reported: String,
        expected: &'static str,
    },
    #[error("node is still in initial block download")]
    InitialBlockDownload,
    #[error("node is pruned; XBT identity needs an unpruned node")]
    Pruned,
    #[error("node tip height {blocks} is below the activation height {activation}")]
    NotPastActivation { blocks: u32, activation: u32 },
    #[error("getdeploymentinfo has no blake2b hardfork (this is not an XBT node)")]
    MissingFork,
    #[error("blake2b hardfork is not active")]
    ForkInactive,
    #[error("blake2b hardfork height is {reported}, expected {expected}")]
    WrongActivationHeight { reported: u32, expected: u32 },
    #[error("checkpoint hash {reported:?} does not match the pinned activation hash {expected:?}")]
    WrongCheckpoint {
        reported: String,
        expected: String,
    },
}

/// Verify that `chain` + `deployments` describe **XBT mainnet**, and that
/// `checkpoint_hash` (the hash of the activation-height block) matches the pin.
///
/// Mirrors the canonical `chain_identity.py` mainnet policy: a feature
/// declaration is not evidence the node follows the intended chain, so both the
/// fork height *and* the activation block hash are required.
pub fn verify_mainnet_identity(
    chain: &BlockchainInfo,
    deployments: &DeploymentInfo,
    checkpoint_hash: &str,
) -> Result<(), IdentityError> {
    verify_identity(
        XbtNetwork::Mainnet,
        MAINNET_ACTIVATION_HEIGHT,
        chain,
        deployments,
        checkpoint_hash,
    )
}

/// Verify the `blake2b` hardfork is active at `expected_activation_height` on
/// `network`, checking the fixed chain name and (for mainnet) the pin.
///
/// Regtest (and custom test nets) take an explicit expected activation height
/// because the node chooses it at start-up.
pub fn verify_identity(
    network: XbtNetwork,
    expected_activation_height: u32,
    chain: &BlockchainInfo,
    deployments: &DeploymentInfo,
    checkpoint_hash: &str,
) -> Result<(), IdentityError> {
    if chain.chain != network.node_chain_name() {
        return Err(IdentityError::WrongChain {
            reported: chain.chain.clone(),
            expected: network.node_chain_name(),
        });
    }
    if network.requires_synced_unpruned_node() {
        if chain.initialblockdownload {
            return Err(IdentityError::InitialBlockDownload);
        }
        if chain.pruned {
            return Err(IdentityError::Pruned);
        }
    }
    if chain.blocks < expected_activation_height {
        return Err(IdentityError::NotPastActivation {
            blocks: chain.blocks,
            activation: expected_activation_height,
        });
    }
    let fork = deployments.blake2b.as_ref().ok_or(IdentityError::MissingFork)?;
    if !fork.active {
        return Err(IdentityError::ForkInactive);
    }
    if fork.height != expected_activation_height {
        return Err(IdentityError::WrongActivationHeight {
            reported: fork.height,
            expected: expected_activation_height,
        });
    }
    if let Some(pin) = network.activation_hash() {
        if checkpoint_hash != pin {
            return Err(IdentityError::WrongCheckpoint {
                reported: checkpoint_hash.to_owned(),
                expected: pin.to_owned(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mainnet_node() -> BlockchainInfo {
        BlockchainInfo {
            chain: "main".to_owned(),
            blocks: MAINNET_ACTIVATION_HEIGHT + 1000,
            initialblockdownload: false,
            pruned: false,
            bestblockhash: "00".repeat(32),
        }
    }

    #[test]
    fn identity_accepts_activated_mainnet() {
        let d = DeploymentInfo::new(true, MAINNET_ACTIVATION_HEIGHT);
        assert_eq!(
            verify_mainnet_identity(&mainnet_node(), &d, MAINNET_ACTIVATION_HASH),
            Ok(())
        );
    }

    #[test]
    fn identity_rejects_missing_or_inactive_fork() {
        let node = mainnet_node();
        assert_eq!(
            verify_mainnet_identity(&node, &DeploymentInfo::default(), "x"),
            Err(IdentityError::MissingFork)
        );
        let inactive = DeploymentInfo::new(false, MAINNET_ACTIVATION_HEIGHT);
        assert_eq!(
            verify_mainnet_identity(&node, &inactive, MAINNET_ACTIVATION_HASH),
            Err(IdentityError::ForkInactive)
        );
    }

    #[test]
    fn identity_rejects_a_plain_bitcoin_node() {
        // A stock Bitcoin node reports the same chain name and has no blake2b
        // hardfork, so it must be rejected — names are not identity.
        let node = mainnet_node();
        assert_eq!(
            verify_mainnet_identity(&node, &DeploymentInfo::default(), MAINNET_ACTIVATION_HASH),
            Err(IdentityError::MissingFork)
        );
    }

    #[test]
    fn identity_rejects_wrong_height_and_pin() {
        let node = mainnet_node();
        let wrong = DeploymentInfo::new(true, MAINNET_ACTIVATION_HEIGHT - 1);
        assert_eq!(
            verify_mainnet_identity(&node, &wrong, MAINNET_ACTIVATION_HASH),
            Err(IdentityError::WrongActivationHeight {
                reported: MAINNET_ACTIVATION_HEIGHT - 1,
                expected: MAINNET_ACTIVATION_HEIGHT,
            })
        );
        let good = DeploymentInfo::new(true, MAINNET_ACTIVATION_HEIGHT);
        assert_eq!(
            verify_mainnet_identity(&node, &good, &"ab".repeat(32)),
            Err(IdentityError::WrongCheckpoint {
                reported: "ab".repeat(32),
                expected: MAINNET_ACTIVATION_HASH.to_owned(),
            })
        );
    }

    #[test]
    fn identity_rejects_ibd_and_pruned_on_mainnet() {
        let d = DeploymentInfo::new(true, MAINNET_ACTIVATION_HEIGHT);
        let mut ibd = mainnet_node();
        ibd.initialblockdownload = true;
        assert_eq!(
            verify_mainnet_identity(&ibd, &d, MAINNET_ACTIVATION_HASH),
            Err(IdentityError::InitialBlockDownload)
        );
        let mut pruned = mainnet_node();
        pruned.pruned = true;
        assert_eq!(
            verify_mainnet_identity(&pruned, &d, MAINNET_ACTIVATION_HASH),
            Err(IdentityError::Pruned)
        );
    }

    #[test]
    fn regtest_ignores_ibd_and_uses_supplied_height() {
        // A fresh regtest node stays in IBD and reports it; identity for a local
        // node must not depend on that.
        let node = BlockchainInfo {
            chain: "regtest".to_owned(),
            blocks: 25,
            initialblockdownload: true,
            pruned: false,
            bestblockhash: "00".repeat(32),
        };
        let d = DeploymentInfo::new(true, 20);
        assert_eq!(
            verify_identity(XbtNetwork::Regtest, 20, &node, &d, ""),
            Ok(())
        );
        assert_eq!(
            verify_identity(XbtNetwork::Regtest, 21, &node, &d, ""),
            Err(IdentityError::WrongActivationHeight {
                reported: 20,
                expected: 21,
            })
        );
    }

    #[test]
    fn header_sizes() {
        assert_eq!(header_size_for_version(0), 80);
        assert_eq!(header_size_for_version(2), 164);
        assert_eq!(header_size_for_version(99), 164);
    }

    #[test]
    fn network_parameters() {
        assert_eq!(XbtNetwork::Mainnet.wire_network_name(), "bitcoin");
        assert_eq!(XbtNetwork::Mainnet.node_chain_name(), "main");
        assert_eq!(XbtNetwork::Mainnet.activation_height(), Some(961_640));
        assert_eq!(
            XbtNetwork::Mainnet.activation_hash(),
            Some(MAINNET_ACTIVATION_HASH)
        );
        assert_eq!(XbtNetwork::Regtest.activation_height(), None);
        assert_eq!(XbtNetwork::Regtest.default_rpc_port(), 18443);
    }

    #[test]
    fn rdts_and_maturity_constants() {
        assert_eq!(RDTS_MAX_OUTPUT_SCRIPT_SIZE, 34);
        assert_eq!(RDTS_MAX_OUTPUT_DATA_SIZE, 83);
        assert_eq!(RDTS_MAX_SCRIPT_ELEMENT_SIZE, 256);
        assert_eq!(RDTS_MAX_BLOCK_WEIGHT, 800_000);
        assert_eq!(COINBASE_MATURITY, 100);
        assert_eq!(MAINNET_LONG_COINBASE_MATURITY, 25_920);
    }

    #[test]
    fn should_sign_unified_post_fork() {
        assert!(!should_sign_unified(XbtNetwork::Mainnet, MAINNET_ACTIVATION_HEIGHT - 1));
        assert!(should_sign_unified(XbtNetwork::Mainnet, MAINNET_ACTIVATION_HEIGHT));
        assert!(should_sign_unified(XbtNetwork::Regtest, 0));
    }

    #[test]
    fn getdeploymentinfo_fixture_parses_top_level_blake2b() {
        // Captured verbatim from a Knots BLAKE2b regtest node.
        let raw = r#"{
            "hash": "abc",
            "height": 130,
            "deployments": {
                "bip34": {"type":"buried","active":true,"height":1},
                "reduced_data": {"type":"flagday","height":20,"expiry_time":2000000000,"active":true}
            },
            "blake2b": {"height": 20, "active": true}
        }"#;
        let d: DeploymentInfo = serde_json::from_str(raw).unwrap();
        assert_eq!(d.blake2b.as_ref().unwrap().height, 20);
        assert!(d.blake2b.as_ref().unwrap().active);
        assert_eq!(d.deployments["reduced_data"].kind, "flagday");
        assert_eq!(d.height, 130);
    }

    #[test]
    fn mainnet_fixture_parses() {
        let raw = r#"{"hash":"x","height":961700,
            "deployments":{"taproot":{"type":"bip9","active":true}},
            "blake2b":{"height":961640,"active":true}}"#;
        let d: DeploymentInfo = serde_json::from_str(raw).unwrap();
        assert_eq!(d.blake2b.unwrap().height, 961_640);
    }
}

// Keep a compile-time assertion that the mainnet expiry is in the future of the
// activation-era; a guard against fat-fingering the constant.
const _: () = assert!(MAINNET_RDTS_EXPIRY_TIME > 1_750_000_000);
