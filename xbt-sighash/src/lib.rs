//! `SIGHASH_UNIFIED` — XBT's opt-in signature hash, in Rust.
//!
//! XBT (Bitcoin Blake2b) and Bitcoin share history up to block 961631, so an
//! ordinary (`0x01`) signature is valid on both. Setting the **opt-in bit**
//! `0x20` in a signature's hash-type byte (`0x21` for `ALL`) commits to a
//! different message — this module's digest — which is *not* valid on Bitcoin.
//! That is the replay protection.
//!
//! This is a faithful port of `SignatureHashUnified` from Bitcoin Knots
//! `src/script/interpreter.cpp`, validated against the upstream test vectors in
//! `test-vectors/unified_sighash.json` (166 of them, all four script types).
//!
//! Message layout (BIP341-like), all integers little-endian:
//!
//! ```text
//!   EPOCH (u8 = 0)
//!   hash_type (u8)                     the signature's last byte, e.g. 0x21
//!   tx.version (i32)
//!   nLockTime (u32) ; u8 0             locktime is a 5-byte field
//!   if !ANYONECANPAY:
//!       sha_prevouts (32)
//!       sha_spent_amounts (32)         single SHA-256 of all spent amounts
//!       sha_spent_scripts (32)
//!       sha_sequences (32)
//!   if output_type not in {NONE, SINGLE}:
//!       sha_outputs (32)
//!   script_type (u8)                   domain separator, see ScriptType
//!   if ANYONECANPAY:
//!       prevout (36) ; spent output (TxOut) ; sequence (u32)
//!   else:
//!       nIn (u32)
//!   if !taproot:  scriptCode (CompactSize || bytes)
//!   else:         annex_present (u8) [; annex_hash (32)]
//!   if SINGLE:    SHA256(tx.vout[nIn]) (32)
//!   if TAPSCRIPT: tapleaf_hash (32) ; key_version (u8 = 0) ; codeseparator_pos (u32)
//! ```
//!
//! and the digest is the BIP-340 tagged hash `SHA256(tag||tag||msg)` with tag
//! `"UnifiedSighash"`.

use bitcoin::ScriptBuf;
use bitcoin::Transaction;
use bitcoin::consensus::encode::serialize;
use sha2::{Digest, Sha256};

/// The opt-in hash-type bit.
pub const SIGHASH_UNIFIED: u8 = 0x20;

/// `SIGHASH_ALL`.
pub const SIGHASH_ALL: u8 = 0x01;
/// `SIGHASH_NONE`.
pub const SIGHASH_NONE: u8 = 0x02;
/// `SIGHASH_SINGLE`.
pub const SIGHASH_SINGLE: u8 = 0x03;
/// `ANYONECANPAY`.
pub const SIGHASH_ANYONECANPAY: u8 = 0x80;

/// The tagged-hash tag.
pub const TAG: &[u8] = b"UnifiedSighash";

/// Script-type domain separator committed to by the digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ScriptType {
    /// Bare (pre-segwit) script.
    Base = 0,
    /// Segwit v0 (P2WSH / P2WPKH).
    WitnessV0 = 1,
    /// Taproot key-path (BIP341).
    Taproot = 2,
    /// Taproot script-path (tapscript).
    Tapscript = 3,
}

impl ScriptType {
    /// Parse the script-type ordinal used in vectors and on the wire.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Base,
            1 => Self::WitnessV0,
            2 => Self::Taproot,
            3 => Self::Tapscript,
            _ => return None,
        })
    }

    fn is_taproot(self) -> bool {
        matches!(self, Self::Taproot | Self::Tapscript)
    }
}

/// A spent output, one per input, in input order.
#[derive(Clone, Debug)]
pub struct SpentOutput {
    pub value: u64,
    pub script_pubkey: ScriptBuf,
}

/// Taproot-only context, supplied by the interpreter rather than the transaction.
#[derive(Clone, Debug, Default)]
pub struct TaprootContext {
    /// The annex, if present.
    pub annex: Option<Vec<u8>>,
    /// The tapleaf hash (tapscript only).
    pub tapleaf_hash: Option<[u8; 32]>,
    /// The last `OP_CODESEPARATOR` position (tapscript only).
    pub codeseparator_pos: Option<u32>,
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// `SHA256(tag_hash || tag_hash || msg)` with `tag_hash = SHA256(tag)`.
fn tagged_hash(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let tag_hash = sha256(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(msg);
    hasher.finalize().into()
}

/// The tapleaf hash used for tapscript vectors: `TaggedHash("TapLeaf", leaf)`.
pub fn tapleaf_hash(leaf_version: u8, script: &ScriptBuf) -> [u8; 32] {
    let mut data = Vec::with_capacity(1 + 9 + script.len());
    data.push(leaf_version);
    write_compact_size(script.len() as u64, &mut data);
    data.extend_from_slice(script.as_bytes());
    tagged_hash(b"TapLeaf", &data)
}

fn write_compact_size(value: u64, out: &mut Vec<u8>) {
    if value < 0xfd {
        out.push(value as u8);
    } else if value <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(value as u16).to_le_bytes());
    } else if value <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(value as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&value.to_le_bytes());
    }
}

/// Serialize a `TxOut` (value i64 LE || CompactSize script len || script).
fn serialize_txout(value: u64, script: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 9 + script.len());
    out.extend_from_slice(&(value as i64).to_le_bytes());
    write_compact_size(script.len() as u64, &mut out);
    out.extend_from_slice(script);
    out
}

/// Compute the `SIGHASH_UNIFIED` digest.
///
/// Returns `None` when the message is not defined: the signature did not opt in
/// (bit `0x20` clear), a spent output is missing, `SIGHASH_SINGLE` names no
/// output, or a taproot hash type is undefined.
pub fn signature_hash_unified(
    tx: &Transaction,
    script_code: &ScriptBuf,
    in_idx: usize,
    hash_type: i32,
    script_type: ScriptType,
    spent: &[SpentOutput],
    taproot: Option<&TaprootContext>,
) -> Option<[u8; 32]> {
    let ht = hash_type as u8;
    if ht & SIGHASH_UNIFIED == 0 {
        return None;
    }
    if in_idx >= tx.input.len() {
        return None;
    }
    // The message commits to every spent output; without them it cannot be computed.
    if spent.len() != tx.input.len() {
        return None;
    }

    let output_type = (ht & 0x1f) as u8;
    let anyonecanpay = ht & SIGHASH_ANYONECANPAY != 0;
    let is_taproot = script_type.is_taproot();

    // Taproot keeps BIP341's reading and refuses a hash type it does not define.
    if is_taproot {
        if ht & !(0x1f | SIGHASH_ANYONECANPAY | SIGHASH_UNIFIED) != 0 {
            return None;
        }
        if !matches!(output_type, SIGHASH_ALL | SIGHASH_NONE | SIGHASH_SINGLE) {
            return None;
        }
    }

    if output_type == SIGHASH_SINGLE && in_idx >= tx.output.len() {
        return None;
    }

    // Single-SHA256 aggregates, in input order.
    let mut prevouts = Vec::new();
    let mut amounts = Vec::new();
    let mut spent_scripts = Vec::new();
    let mut sequences = Vec::new();
    for (i, input) in tx.input.iter().enumerate() {
        prevouts.extend_from_slice(&serialize(&input.previous_output));
        amounts.extend_from_slice(&(spent[i].value as i64).to_le_bytes());
        spent_scripts.extend_from_slice(&serialize(&spent[i].script_pubkey));
        sequences.extend_from_slice(&input.sequence.0.to_le_bytes());
    }
    let sha_prevouts = sha256(&prevouts);
    let sha_spent_amounts = sha256(&amounts);
    let sha_spent_scripts = sha256(&spent_scripts);
    let sha_sequences = sha256(&sequences);

    let mut outputs = Vec::new();
    for o in &tx.output {
        outputs.extend_from_slice(&serialize(o));
    }
    let sha_outputs = sha256(&outputs);

    // Assemble the preimage.
    let mut msg = Vec::new();
    msg.push(0); // EPOCH
    msg.push(ht);
    msg.extend_from_slice(&tx.version.0.to_le_bytes());
    msg.extend_from_slice(&tx.lock_time.to_consensus_u32().to_le_bytes());
    msg.push(0);
    if !anyonecanpay {
        msg.extend_from_slice(&sha_prevouts);
        msg.extend_from_slice(&sha_spent_amounts);
        msg.extend_from_slice(&sha_spent_scripts);
        msg.extend_from_slice(&sha_sequences);
    }
    if output_type != SIGHASH_NONE && output_type != SIGHASH_SINGLE {
        msg.extend_from_slice(&sha_outputs);
    }
    msg.push(script_type as u8);
    if anyonecanpay {
        let input = &tx.input[in_idx];
        msg.extend_from_slice(&serialize(&input.previous_output));
        msg.extend_from_slice(&serialize_txout(spent[in_idx].value, spent[in_idx].script_pubkey.as_bytes()));
        msg.extend_from_slice(&input.sequence.0.to_le_bytes());
    } else {
        msg.extend_from_slice(&(in_idx as u32).to_le_bytes());
    }

    if !is_taproot {
        msg.extend_from_slice(&serialize(script_code));
    } else {
        let default_ctx = TaprootContext::default();
        let ctx = taproot.unwrap_or(&default_ctx);
        match &ctx.annex {
            Some(annex) => {
                msg.push(1);
                msg.extend_from_slice(&sha256(annex));
            }
            None => msg.push(0),
        }
    }

    if output_type == SIGHASH_SINGLE {
        msg.extend_from_slice(&sha256(&serialize(&tx.output[in_idx])));
    }

    if script_type == ScriptType::Tapscript {
        let ctx = taproot?;
        msg.extend_from_slice(&ctx.tapleaf_hash?);
        msg.push(0); // key version
        msg.extend_from_slice(&ctx.codeseparator_pos?.to_le_bytes());
    }

    Some(tagged_hash(TAG, &msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::consensus::deserialize;

    struct Vector {
        script_code: ScriptBuf,
        tx: Transaction,
        in_idx: usize,
        hash_type: i32,
        script_type: ScriptType,
        spent: Vec<SpentOutput>,
        expected: [u8; 32],
    }

    fn load_vectors() -> Vec<Vector> {
        let raw = include_str!("../test-vectors/unified_sighash.json");
        let all: Vec<serde_json::Value> = serde_json::from_str(raw).unwrap();
        all.iter()
            .skip(1) // header row
            .map(|row| {
                let r = row.as_array().unwrap();
                let script_code =
                    ScriptBuf::from_bytes(hex::decode(r[0].as_str().unwrap()).unwrap());
                let tx_bytes = hex::decode(r[1].as_str().unwrap()).unwrap();
                let tx: Transaction = deserialize(&tx_bytes).unwrap();
                let in_idx = r[2].as_u64().unwrap() as usize;
                let hash_type = r[3].as_i64().unwrap() as i32;
                let script_type = ScriptType::from_u8(r[4].as_u64().unwrap() as u8).unwrap();
                let spent = r[5]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| {
                        let s = s.as_array().unwrap();
                        SpentOutput {
                            value: s[0].as_i64().unwrap() as u64,
                            script_pubkey: ScriptBuf::from_bytes(
                                hex::decode(s[1].as_str().unwrap()).unwrap(),
                            ),
                        }
                    })
                    .collect();
                let expected: [u8; 32] =
                    hex::decode(r[6].as_str().unwrap()).unwrap().try_into().unwrap();
                Vector {
                    script_code,
                    tx,
                    in_idx,
                    hash_type,
                    script_type,
                    spent,
                    expected,
                }
            })
            .collect()
    }

    #[test]
    fn all_upstream_vectors_match() {
        let vectors = load_vectors();
        assert_eq!(vectors.len(), 166);
        let mut checked = 0;
        for (i, v) in vectors.iter().enumerate() {
            let taproot_ctx = if v.script_type.is_taproot() {
                let leaf = if v.script_type == ScriptType::Tapscript {
                    Some(tapleaf_hash(0xc0, &v.script_code))
                } else {
                    None
                };
                Some(TaprootContext {
                    annex: None,
                    tapleaf_hash: leaf,
                    codeseparator_pos: Some(0xffff_ffff),
                })
            } else {
                None
            };
            let got = signature_hash_unified(
                &v.tx,
                &v.script_code,
                v.in_idx,
                v.hash_type,
                v.script_type,
                &v.spent,
                taproot_ctx.as_ref(),
            )
            .unwrap_or_else(|| panic!("vector {i} should be computable"));
            assert_eq!(
                got,
                v.expected,
                "vector {i} mismatch: got {} want {}",
                hex::encode(got),
                hex::encode(v.expected)
            );
            checked += 1;
        }
        assert_eq!(checked, 166);
    }

    #[test]
    fn a_plain_01_signature_is_not_opted_in() {
        let vectors = load_vectors();
        let v = &vectors[0];
        assert!(
            signature_hash_unified(
                &v.tx,
                &v.script_code,
                v.in_idx,
                SIGHASH_ALL as i32,
                v.script_type,
                &v.spent,
                None
            )
            .is_none()
        );
    }

    #[test]
    fn missing_spent_outputs_fail() {
        let vectors = load_vectors();
        let v = vectors.iter().find(|v| v.spent.len() >= 1).unwrap();
        assert!(
            signature_hash_unified(
                &v.tx,
                &v.script_code,
                v.in_idx,
                (SIGHASH_ALL | SIGHASH_UNIFIED) as i32,
                v.script_type,
                &[],
                None
            )
            .is_none()
        );
    }

    #[test]
    fn tagged_hash_is_bip340_style() {
        // SHA256(tag||tag||msg) — spot-check against a manual computation.
        let tag = b"UnifiedSighash";
        let th = sha256(tag);
        let msg = b"hello";
        let mut h = Sha256::new();
        h.update(th);
        h.update(th);
        h.update(msg);
        let manual: [u8; 32] = h.finalize().into();
        assert_eq!(tagged_hash(tag, msg), manual);
    }
}
