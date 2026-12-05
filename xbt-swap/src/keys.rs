//! Deterministic, recoverable swap keys.
//!
//! A single seed plus the public swap ID derives every key a party needs, so a
//! swap can be restored from the seed and its ID alone. The derivation is part
//! of the backup format and must stay stable, so it is written out explicitly
//! (HKDF-SHA256) rather than relying on a dependency's key generator.

use crate::Leg;
use anyhow::Result;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Network, PrivateKey};
use hkdf::Hkdf;
use sha2::Sha256;
use uuid::Uuid;

/// HKDF salt/domain separating this scheme from any other use of the seed.
pub const KEY_DOMAIN: &[u8] = b"xbt-swap/swap-keys/v1";

/// Which party is deriving keys. Bob and Alice must never share a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Bob,
    Alice,
}

impl Role {
    fn label(self) -> &'static [u8] {
        match self {
            Role::Bob => b"BOB",
            Role::Alice => b"ALICE",
        }
    }
}

impl Leg {
    fn label(self) -> &'static [u8] {
        match self {
            Leg::Bitcoin => b"BTC",
            Leg::Xbt => b"XBT",
        }
    }
}

/// The two keys one party uses in a swap: the BTC-leg key and the XBT-leg key.
#[derive(Clone)]
pub struct SwapKeys {
    pub btc: PrivateKey,
    pub xbt: PrivateKey,
}

impl std::fmt::Debug for SwapKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SwapKeys(..)")
    }
}

/// Derive both of `role`'s keys for `swap_id` from `seed`.
///
/// A swap ID must never be reused for a different swap: the keys depend only on
/// `(seed, swap_id, role, leg)`.
pub fn derive_swap_keys(seed: &[u8; 32], swap_id: Uuid, role: Role) -> Result<SwapKeys> {
    Ok(SwapKeys {
        btc: derive_one(seed, swap_id, role, Leg::Bitcoin)?,
        xbt: derive_one(seed, swap_id, role, Leg::Xbt)?,
    })
}

fn derive_one(seed: &[u8; 32], swap_id: Uuid, role: Role, leg: Leg) -> Result<PrivateKey> {
    let hkdf = Hkdf::<Sha256>::new(Some(KEY_DOMAIN), seed);

    // The secp256k1 group order is just below 2^256, so a random 32-byte value
    // is out of range with negligible probability. Rather than reduce (which
    // would need a dependency-specific API), reject and retry with a counter:
    // deterministic, and the loop ends with overwhelming probability.
    for counter in 0u8..=u8::MAX {
        let mut okm = [0u8; 32];
        hkdf.expand_multi_info(
            &[swap_id.as_bytes(), role.label(), leg.label(), &[counter]],
            &mut okm,
        )
        .expect("32 bytes is a valid HKDF output length");
        if let Ok(secret) = SecretKey::from_slice(&okm) {
            return Ok(PrivateKey::new(secret, Network::Bitcoin));
        }
    }

    anyhow::bail!("could not derive a valid secp256k1 key")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_is_deterministic() {
        let id = Uuid::from_u128(0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00);
        let a = derive_swap_keys(&[7; 32], id, Role::Bob).unwrap();
        let b = derive_swap_keys(&[7; 32], id, Role::Bob).unwrap();
        assert_eq!(a.btc, b.btc);
        assert_eq!(a.xbt, b.xbt);
    }

    #[test]
    fn keys_differ_by_role_leg_and_swap_id() {
        let id = Uuid::from_u128(1);
        let other = Uuid::from_u128(2);
        let bob = derive_swap_keys(&[7; 32], id, Role::Bob).unwrap();
        let alice = derive_swap_keys(&[7; 32], id, Role::Alice).unwrap();
        let other_swap = derive_swap_keys(&[7; 32], other, Role::Bob).unwrap();
        let other_seed = derive_swap_keys(&[8; 32], id, Role::Bob).unwrap();

        // The two legs of one party differ.
        assert_ne!(bob.btc, bob.xbt);
        // Different roles, swap IDs and seeds all differ.
        assert_ne!(bob.btc, alice.btc);
        assert_ne!(bob.btc, other_swap.btc);
        assert_ne!(bob.btc, other_seed.btc);
    }

    #[test]
    fn derived_keys_make_keypairs() {
        let keys = derive_swap_keys(&[1; 32], Uuid::nil(), Role::Alice).unwrap();
        for key in [keys.btc, keys.xbt] {
            let secp = bitcoin::secp256k1::Secp256k1::new();
            // A valid secret key always has a public key.
            let _ = bitcoin::PublicKey::from_private_key(&secp, &key);
        }
        assert_eq!(format!("{keys:?}"), "SwapKeys(..)");
    }

    /// The derivation is part of the backup format: a swap restored from a seed
    /// and its ID must produce the same keys forever. This pins the output of the
    /// scheme for a fixed input so an accidental change is caught.
    #[test]
    fn stable_backup_vector() {
        let keys = derive_swap_keys(&[7; 32], Uuid::nil(), Role::Bob).unwrap();
        assert_eq!(
            keys.btc.inner.secret_bytes(),
            [
                106, 148, 107, 162, 248, 154, 216, 150, 12, 243, 158, 0, 107, 113, 52, 44, 149,
                173, 229, 76, 37, 248, 200, 20, 106, 82, 158, 178, 21, 186, 174, 101
            ]
        );
        assert_eq!(
            keys.xbt.inner.secret_bytes(),
            [
                158, 52, 98, 119, 229, 200, 152, 174, 214, 164, 16, 212, 111, 138, 145, 81, 15,
                228, 58, 33, 233, 125, 11, 156, 109, 21, 61, 186, 63, 156, 0, 193
            ]
        );
    }
}
