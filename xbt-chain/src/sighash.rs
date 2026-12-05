//! `SIGHASH_UNIFIED`: XBT's opt-in signature hash (replay protection).
//!
//! XBT and Bitcoin share history up to the fork, so an ordinary (`SIGHASH_ALL`,
//! byte `0x01`) signature is valid on **both** chains and a transaction can be
//! replayed. XBT adds a *per-signature, opt-in* alternative message, selected by
//! setting bit [`OPT_IN_BIT`] (`0x20`) in the signature's hash-type byte. A
//! signature that opts in (`0x21` for `ALL`) commits to the spent outputs and
//! amounts and is **not valid on Bitcoin** — that is the replay protection.
//!
//! Verified behaviour, from Bitcoin Knots `v29.4.2.knots20260508`
//! `src/script/interpreter.cpp` and a live BLAKE2b regtest node:
//!
//! * The opt-in bit is a hash-type bit, OR'd onto the base type: `ALL` -> `0x21`,
//!   `NONE` -> `0x22`, `SINGLE` -> `0x23`; combined with `ANYONECANPAY` (`0x80`)
//!   as usual.
//! * Verification chooses the message **per signature**:
//!   `if unified_rules_active && (hash_type & 0x20) { unified digest } else { legacy digest }`.
//!   So **legacy signatures remain consensus-valid** on XBT after the fork —
//!   they are just replayable. A wallet that cares about replay safety must opt
//!   in to `0x20`. The Knots wallet does this automatically at/after the fork.
//! * The digest is a single SHA-256 of a tagged preimage, tag
//!   [`TAG`] (`"UnifiedSighash"`), i.e. `SHA256(tag_hash || tag_hash || msg)`
//!   where `tag_hash = SHA256(TAG)`.
//!
//! This module does **not** compute the digest (that needs the transaction
//! types and lives with the signer, see `XBT.md` Phase 2). It records the parts
//! of the spec that are consensus-relevant and are easy to get wrong, so the
//! eventual signer and its tests have one place to agree on them.
//!
//! The message layout, "laid out as BIP341 lays out its message":
//!
//! ```text
//!   EPOCH (u8) = 0
//!   hash_type (u8)                       // the signature's last byte, e.g. 0x21
//!   tx.version (i32 LE)
//!   nLockTime (u32 LE) then u8 0         // locktime is a *5-byte* field
//!   if !anyonecanpay:
//!       prevouts_single_hash (32)
//!       spent_amounts_single_hash (32)
//!       spent_scripts_single_hash (32)
//!       sequences_single_hash (32)
//!   if output_type not in {NONE, SINGLE}:
//!       outputs_single_hash (32)
//!   script_type (u8)                     // domain separation, see ScriptType
//!   if anyonecanpay:
//!       prevout (36) ; spent_output (CTxOut) ; sequence (u32 LE)
//!   else:
//!       nIn (u32 LE)
//!   if !taproot: scriptCode (with length prefix)
//!   else:        annex_present (u8) [; annex_hash (32)]
//!   if SINGLE:   SHA256(tx.vout[nIn]) (32)
//!   if TAPSCRIPT: tapleaf_hash (32) ; key_version (u8)=0 ; codeseparator_pos
//! ```

/// The BIP-340-style tagged-hash tag for the unified message.
pub const TAG: &[u8] = b"UnifiedSighash";

/// The opt-in bit OR'd into a signature's hash-type byte.
pub const OPT_IN_BIT: u8 = 0x20;

/// A base (non-opt-in) hash type: `SIGHASH_ALL`.
pub const ALL: u8 = 0x01;
/// A base (non-opt-in) hash type: `SIGHASH_NONE`.
pub const NONE: u8 = 0x02;
/// A base (non-opt-in) hash type: `SIGHASH_SINGLE`.
pub const SINGLE: u8 = 0x03;
/// The `ANYONECANPAY` modifier.
pub const ANYONECANPAY: u8 = 0x80;

/// The on-wire hash-type byte for an opt-in `SIGHASH_ALL`: `0x21`.
pub const UNIFIED_ALL: u8 = OPT_IN_BIT | ALL;

/// The message's `EPOCH` field. Zero, kept for a later revision to move.
pub const EPOCH: u8 = 0;

/// Script-type domain separator committed to by the digest, so a signature made
/// for one script type is never valid for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ScriptType {
    /// Bare (pre-segwit) script.
    Base = 0,
    /// Segwit v0 (P2WSH / P2WPKH).
    WitnessV0 = 1,
    /// Taproot key path (BIP341).
    Taproot = 2,
    /// Taproot script path (tapscript).
    Tapscript = 3,
}

impl ScriptType {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Whether a signature's hash-type byte opts in to the unified message.
pub const fn is_opt_in(hash_type_byte: u8) -> bool {
    hash_type_byte & OPT_IN_BIT != 0
}

/// Stamp the opt-in bit onto a base hash type: `ALL` -> `0x21`.
pub const fn opt_in(hash_type_byte: u8) -> u8 {
    hash_type_byte | OPT_IN_BIT
}

/// Remove the opt-in bit, recovering the base hash type: `0x21` -> `0x01`.
pub const fn base_hash_type(hash_type_byte: u8) -> u8 {
    hash_type_byte & !OPT_IN_BIT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opt_in_byte_is_0x21() {
        assert_eq!(UNIFIED_ALL, 0x21);
        assert_eq!(opt_in(ALL), 0x21);
        assert_eq!(opt_in(NONE), 0x22);
        assert_eq!(opt_in(SINGLE), 0x23);
        assert_eq!(opt_in(ALL | ANYONECANPAY), 0xa1);
    }

    #[test]
    fn round_trips_through_opt_in() {
        for base in [ALL, NONE, SINGLE] {
            assert!(is_opt_in(opt_in(base)));
            assert_eq!(base_hash_type(opt_in(base)), base);
        }
        assert!(!is_opt_in(ALL));
    }

    #[test]
    fn script_type_discriminants() {
        assert_eq!(ScriptType::Base.as_u8(), 0);
        assert_eq!(ScriptType::WitnessV0.as_u8(), 1);
        assert_eq!(ScriptType::Taproot.as_u8(), 2);
        assert_eq!(ScriptType::Tapscript.as_u8(), 3);
    }

    #[test]
    fn tag_is_ascii() {
        assert_eq!(TAG, b"UnifiedSighash");
        assert_eq!(EPOCH, 0);
    }
}
