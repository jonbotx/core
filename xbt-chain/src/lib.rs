//! XBT ("Bitcoin Blake2b") chain identity and parameters.
//!
//! XBT is a **proof-of-work fork of Bitcoin** (the Bitcoin Knots / RDTS lineage)
//! that replaced SHA-256d with BLAKE2b at a fixed height. It is *not* a new
//! money: it shares Bitcoin's addresses, keys, signature algorithm, supply and
//! transaction/script formats. What changes are the proof of work (and therefore
//! the **164-byte header**), the RDTS data limits, and an opt-in replay-protection
//! sighash.
//!
//! Because names, address prefixes, the wire network name (`bitcoin`/`main`) and
//! the genesis hash are **shared with Bitcoin**, a chain must never be identified
//! by any of those. It is identified only by **feature activation evidence**: the
//! `blake2b` deployment active at a fixed height, with a fixed block hash.
//!
//! This crate is deliberately dependency-light (no Monero, no BDK) so it can be
//! used from the wallet, the swap machinery and tests alike. See `XBT.md` for the
//! overall fork plan.
//!
//! Facts and their sources are recorded in the project's `XBT-CHAIN-NOTES.md`.

use std::collections::BTreeMap;
use std::fmt;

/// Height of the first BLAKE2b block on XBT mainnet (30 Aug 2026).
pub const MAINNET_ACTIVATION_HEIGHT: u32 = 961_640;

/// Hash of the first BLAKE2b block — the XBT mainnet identity pin.
pub const MAINNET_ACTIVATION_HASH: &str =
    "0000000000000050c1e5f69672f459293be14f46e5a494e7a8c8541396f18eeb";

/// Height of the BIP-110 / RDTS split block on Bitcoin (8 Aug 2026). XBT and BTC
/// share history up to here.
pub const MAINNET_BIP110_SPLIT_HEIGHT: u32 = 961_632;

/// Bitcoin's fixed 80-byte header size.
pub const HEADER_SIZE_LEGACY: usize = 80;

/// XBT's 164-byte BLAKE2b header size, used from the activation block onward.
pub const HEADER_SIZE_BLAKE2B: usize = 164;

/// `header_version` reported by a node for a pre-activation (80-byte) header.
pub const HEADER_VERSION_LEGACY: i64 = 0;

/// `header_version` reported by a node for a BLAKE2b (164-byte) header.
pub const HEADER_VERSION_BLAKE2B: i64 = 2;

/// The opt-in bit OR'd into a signature's hash-type byte to opt in to unified
/// signature hashing (replay protection).
pub const SIGHASH_UNIFIED_OPT_IN_BIT: u8 = 0x20;

/// The on-wire `SIGHASH_UNIFIED` hash-type byte: the opt-in bit | `SIGHASH_ALL`.
pub const SIGHASH_UNIFIED: u8 = SIGHASH_UNIFIED_OPT_IN_BIT | 0x01;

/// `SIGHASH_ALL`, the legacy default hash type.
pub const SIGHASH_ALL: u8 = 0x01;

/// RDTS (temporary) maximum `OP_RETURN` payload, in bytes.
pub const RDTS_OP_RETURN_MAX_BYTES: usize = 83;

/// RDTS (temporary) maximum script push / witness item, in bytes.
pub const RDTS_MAX_PUSH_BYTES: usize = 256;

/// An XBT network.
///
/// Note that [`XbtNetwork::wire_network_name`] is `bitcoin` for mainnet — XBT
/// masquerades as Bitcoin at the wire level — so this value must not be used as
/// the *only* identity check; see [`verify_mainnet_identity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum XbtNetwork {
    Mainnet,
    Testnet4,
    Regtest,
}

impl XbtNetwork {
    /// The `chain` string a node reports for this network
    /// (`getblockchaininfo.chain`). This deliberately matches Bitcoin: XBT
    /// mainnet reports `main`.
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

    /// The activation height, if it is fixed for this network. Regtest chooses
    /// its own activation height at start-up (see the notes), so it is `None`.
    pub const fn activation_height(self) -> Option<u32> {
        match self {
            Self::Mainnet => Some(MAINNET_ACTIVATION_HEIGHT),
            // XBT testnet4 activation (per the Shrike fork's Network table).
            Self::Testnet4 => Some(150_308),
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

/// Whether a signature's hash-type byte opts in to unified signing.
pub const fn is_unified_sighash(hash_type_byte: u8) -> bool {
    hash_type_byte == SIGHASH_UNIFIED
}

/// Stamp the unified opt-in bit onto a base hash type (e.g. `SIGHASH_ALL`).
pub const fn with_unified_opt_in(hash_type_byte: u8) -> u8 {
    hash_type_byte | SIGHASH_UNIFIED_OPT_IN_BIT
}

/// A `blake2b` deployment entry as returned by `getdeploymentinfo`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
pub struct Deployment {
    /// Whether the deployment is active at the queried tip.
    #[serde(default)]
    pub active: bool,
    /// The height the deployment activated at, if the node reports one.
    #[serde(default)]
    pub height: Option<u32>,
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

/// The `getdeploymentinfo` result, tolerating either `deployments` or
/// `deployment` as the map key across node versions.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
pub struct DeploymentInfo {
    #[serde(default, alias = "deployment")]
    pub deployments: BTreeMap<String, Deployment>,
}

impl DeploymentInfo {
    /// A value for the `getdeploymentinfo` map where the `blake2b` deployment is
    /// active at `height` with `active`.
    pub fn new(active: bool, height: Option<u32>) -> Self {
        let mut deployments = BTreeMap::new();
        deployments.insert("blake2b".to_owned(), Deployment { active, height });
        Self { deployments }
    }

    pub fn blake2b(&self) -> Option<&Deployment> {
        self.deployments.get("blake2b")
    }
}

/// Why a chain failed an XBT identity check.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    #[error("node reports chain {reported:?}, expected {expected:?}")]
    WrongChain { reported: String, expected: &'static str },
    #[error("node is still in initial block download")]
    InitialBlockDownload,
    #[error("node is pruned; XBT identity needs an unpruned node")]
    Pruned,
    #[error("node tip height {blocks} is below the activation height {activation}")]
    NotPastActivation { blocks: u32, activation: u32 },
    #[error("getdeploymentinfo has no blake2b deployment")]
    MissingDeployment,
    #[error("blake2b deployment is not active")]
    DeploymentInactive,
    #[error("blake2b deployment height is {reported:?}, expected {expected}")]
    WrongActivationHeight {
        reported: Option<u32>,
        expected: u32,
    },
    #[error("checkpoint hash {reported:?} does not match the pinned activation hash {expected:?}")]
    WrongCheckpoint { reported: String, expected: String },
}

/// Verify that `chain` + `deployments` describe **XBT mainnet**, and that
/// `checkpoint_hash` (the hash of the activation-height block) matches the pin.
///
/// This mirrors the canonical `chain_identity.py` mainnet backend policy: a
/// feature declaration is not evidence the node follows the intended chain, so
/// the deployment height *and* the activation block hash are both required.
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

/// Verify the `blake2b` deployment is active at `expected_activation_height` on
/// the given `network`, checking the fixed chain name and (for mainnet) the pin.
///
/// Regtest (and, in principle, custom test nets) take an explicit expected
/// activation height because the node chooses it at start-up.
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
    if chain.initialblockdownload {
        return Err(IdentityError::InitialBlockDownload);
    }
    if chain.pruned {
        return Err(IdentityError::Pruned);
    }
    if chain.blocks < expected_activation_height {
        return Err(IdentityError::NotPastActivation {
            blocks: chain.blocks,
            activation: expected_activation_height,
        });
    }
    let deployment = deployments
        .blake2b()
        .ok_or(IdentityError::MissingDeployment)?;
    if !deployment.active {
        return Err(IdentityError::DeploymentInactive);
    }
    if deployment.height != Some(expected_activation_height) {
        return Err(IdentityError::WrongActivationHeight {
            reported: deployment.height,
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
            blocks: MAINNET_ACTIVATION_HEIGHT + 100,
            initialblockdownload: false,
            pruned: false,
            bestblockhash: "00".repeat(32),
        }
    }

    #[test]
    fn identity_accepts_activated_mainnet() {
        let deployments = DeploymentInfo::new(true, Some(MAINNET_ACTIVATION_HEIGHT));
        assert_eq!(
            verify_mainnet_identity(&mainnet_node(), &deployments, MAINNET_ACTIVATION_HASH),
            Ok(())
        );
    }

    #[test]
    fn identity_rejects_inactive_or_absent_deployment() {
        let node = mainnet_node();
        assert_eq!(
            verify_mainnet_identity(&node, &DeploymentInfo::default(), "x"),
            Err(IdentityError::MissingDeployment)
        );
        let inactive = DeploymentInfo::new(false, Some(MAINNET_ACTIVATION_HEIGHT));
        assert_eq!(
            verify_mainnet_identity(&node, &inactive, MAINNET_ACTIVATION_HASH),
            Err(IdentityError::DeploymentInactive)
        );
    }

    #[test]
    fn identity_rejects_stale_height_and_wrong_pin() {
        let node = mainnet_node();
        let wrong_height = DeploymentInfo::new(true, Some(MAINNET_ACTIVATION_HEIGHT - 1));
        assert_eq!(
            verify_mainnet_identity(&node, &wrong_height, MAINNET_ACTIVATION_HASH),
            Err(IdentityError::WrongActivationHeight {
                reported: Some(MAINNET_ACTIVATION_HEIGHT - 1),
                expected: MAINNET_ACTIVATION_HEIGHT,
            })
        );

        let good = DeploymentInfo::new(true, Some(MAINNET_ACTIVATION_HEIGHT));
        assert_eq!(
            verify_mainnet_identity(&node, &good, &"ab".repeat(32)),
            Err(IdentityError::WrongCheckpoint {
                reported: "ab".repeat(32),
                expected: MAINNET_ACTIVATION_HASH.to_owned(),
            })
        );
    }

    #[test]
    fn identity_rejects_a_plain_bitcoin_node() {
        // A stock Bitcoin node reports the same chain name and has no blake2b
        // deployment, so it must be rejected — names are not identity.
        let node = mainnet_node();
        assert_eq!(
            verify_mainnet_identity(&node, &DeploymentInfo::default(), MAINNET_ACTIVATION_HASH),
            Err(IdentityError::MissingDeployment)
        );
    }

    #[test]
    fn identity_rejects_ibd_and_pruned() {
        let deployments = DeploymentInfo::new(true, Some(MAINNET_ACTIVATION_HEIGHT));
        let mut ibd = mainnet_node();
        ibd.initialblockdownload = true;
        assert_eq!(
            verify_mainnet_identity(&ibd, &deployments, MAINNET_ACTIVATION_HASH),
            Err(IdentityError::InitialBlockDownload)
        );
        let mut pruned = mainnet_node();
        pruned.pruned = true;
        assert_eq!(
            verify_mainnet_identity(&pruned, &deployments, MAINNET_ACTIVATION_HASH),
            Err(IdentityError::Pruned)
        );
    }

    #[test]
    fn regtest_identity_uses_the_supplied_height() {
        let node = BlockchainInfo {
            chain: "regtest".to_owned(),
            blocks: 25,
            initialblockdownload: false,
            pruned: false,
            bestblockhash: "00".repeat(32),
        };
        let deployments = DeploymentInfo::new(true, Some(20));
        assert_eq!(
            verify_identity(XbtNetwork::Regtest, 20, &node, &deployments, "00".repeat(32).as_str()),
            Ok(())
        );
        assert_eq!(
            verify_identity(XbtNetwork::Regtest, 21, &node, &deployments, "00".repeat(32).as_str()),
            Err(IdentityError::WrongActivationHeight {
                reported: Some(20),
                expected: 21,
            })
        );
    }

    #[test]
    fn sighash_helpers() {
        assert_eq!(SIGHASH_UNIFIED, 0x21);
        assert!(is_unified_sighash(0x21));
        assert!(!is_unified_sighash(SIGHASH_ALL));
        assert_eq!(with_unified_opt_in(SIGHASH_ALL), 0x21);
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
        assert_eq!(
            XbtNetwork::Mainnet.activation_height(),
            Some(961_640)
        );
        assert_eq!(
            XbtNetwork::Mainnet.activation_hash(),
            Some(MAINNET_ACTIVATION_HASH)
        );
        assert_eq!(XbtNetwork::Regtest.activation_height(), None);
        assert_eq!(XbtNetwork::Regtest.default_rpc_port(), 18443);
    }

    #[test]
    fn deployment_info_parses_both_key_spellings() {
        let plural: DeploymentInfo =
            serde_json::from_str(r#"{"deployments":{"blake2b":{"active":true,"height":961640}}}"#)
                .unwrap();
        assert_eq!(plural.blake2b().unwrap().height, Some(961_640));

        let aliased: DeploymentInfo =
            serde_json::from_str(r#"{"deployment":{"blake2b":{"active":true,"height":20}}}"#)
                .unwrap();
        assert_eq!(aliased.blake2b().unwrap().height, Some(20));
    }
}
