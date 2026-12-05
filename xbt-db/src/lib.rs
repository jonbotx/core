//! Persistence for the BTC→XBT swap state machines ([`xbt_swap`]).
//!
//! A swap must survive a restart: after a crash the wallet reloads the latest
//! state of each swap and resumes. This crate defines the storage interface and
//! two implementations — an in-memory one for tests and a small on-disk one — as
//! the XBT-only replacement for the Monero-designed `swap-db`.
//!
//! States are stored as JSON, keyed by `(swap_id, state)`. The swap ID is
//! supplied by the caller rather than carried inside the state:
//! [`AliceState0`](xbt_swap::AliceState0) does not yet know its swap ID, and
//! keying externally keeps the states free of storage concerns.
//!
//! The trait is **synchronous**, matching the rest of the `xbt-*` crates (which
//! talk to the node over blocking JSON-RPC). An async shim can wrap it later if
//! the application's run-loop needs one.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use xbt_swap::{
    AliceState0, AliceState1, AliceState2, AliceState3, BobState0, BobState1, BobState2,
    BobState3,
};

/// The persisted state of one swap: one role's state at a point in the swap.
///
/// Serialised as a JSON object with a `state` tag naming the variant, so a stored
/// document is self-describing and a future variant is a readable migration.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state")]
pub enum SwapState {
    Bob0(BobState0),
    Bob1(BobState1),
    Bob2(BobState2),
    Bob3(BobState3),
    Alice0(AliceState0),
    Alice1(AliceState1),
    Alice2(AliceState2),
    Alice3(AliceState3),
}

impl SwapState {
    /// Whether this is Bob's (taker) or Alice's (maker) side of the swap.
    pub fn is_bob(&self) -> bool {
        matches!(
            self,
            SwapState::Bob0(_) | SwapState::Bob1(_) | SwapState::Bob2(_) | SwapState::Bob3(_)
        )
    }

    /// The position in the swap as a number (`0..=3`), handy for "has the swap
    /// reached at least state N" checks in a run-loop.
    pub fn stage(&self) -> u8 {
        match self {
            SwapState::Bob0(_) | SwapState::Alice0(_) => 0,
            SwapState::Bob1(_) | SwapState::Alice1(_) => 1,
            SwapState::Bob2(_) | SwapState::Alice2(_) => 2,
            SwapState::Bob3(_) | SwapState::Alice3(_) => 3,
        }
    }
}

/// Where swap states are kept.
///
/// Saving a swap's newest state overwrites the previous one: only the latest
/// state of a swap is needed to resume it.
pub trait SwapDatabase {
    /// Store `state` as the latest state of `swap_id`, replacing any previous one.
    fn save(&mut self, swap_id: Uuid, state: &SwapState) -> Result<()>;

    /// The latest stored state of `swap_id`, or `None` if the swap is unknown.
    fn load(&self, swap_id: Uuid) -> Result<Option<SwapState>>;

    /// Every known swap ID.
    fn list(&self) -> Result<Vec<Uuid>>;

    /// Forget `swap_id`. Succeeds whether or not it was present.
    fn delete(&mut self, swap_id: Uuid) -> Result<()>;
}

/// A [`SwapDatabase`] that keeps everything in memory. For tests.
#[derive(Debug, Default)]
pub struct MemoryDatabase {
    swaps: HashMap<Uuid, SwapState>,
}

impl MemoryDatabase {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SwapDatabase for MemoryDatabase {
    fn save(&mut self, swap_id: Uuid, state: &SwapState) -> Result<()> {
        self.swaps.insert(swap_id, state.clone());
        Ok(())
    }

    fn load(&self, swap_id: Uuid) -> Result<Option<SwapState>> {
        Ok(self.swaps.get(&swap_id).cloned())
    }

    fn list(&self) -> Result<Vec<Uuid>> {
        Ok(self.swaps.keys().copied().collect())
    }

    fn delete(&mut self, swap_id: Uuid) -> Result<()> {
        self.swaps.remove(&swap_id);
        Ok(())
    }
}

/// A [`SwapDatabase`] that keeps one JSON file per swap in a directory.
///
/// Writes are atomic (write to a temporary file, then rename), so a crash never
/// leaves a half-written state behind. The directory is created on demand.
#[derive(Debug, Clone)]
pub struct FileDatabase {
    dir: PathBuf,
}

impl FileDatabase {
    /// Open (creating if needed) a directory of per-swap JSON files.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)
            .with_context(|| format!("creating swap database directory {}", dir.display()))?;
        Ok(Self { dir })
    }

    fn path(&self, swap_id: Uuid) -> PathBuf {
        self.dir.join(format!("{swap_id}.json"))
    }
}

impl SwapDatabase for FileDatabase {
    fn save(&mut self, swap_id: Uuid, state: &SwapState) -> Result<()> {
        let json = serde_json::to_vec_pretty(state).context("serialising swap state")?;
        let path = self.path(swap_id);
        // Write beside the target and rename, so the swap file is only ever the
        // old or the new state, never a partial one.
        let tmp = self.dir.join(format!(".{swap_id}.json.tmp"));
        fs::write(&tmp, &json).with_context(|| format!("writing {}", tmp.display()))?;
        fs::rename(&tmp, &path)
            .with_context(|| format!("moving into place {}", path.display()))?;
        Ok(())
    }

    fn load(&self, swap_id: Uuid) -> Result<Option<SwapState>> {
        let path = self.path(swap_id);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", path.display()));
            }
        };
        let state = serde_json::from_slice(&bytes)
            .with_context(|| format!("parsing swap state from {}", path.display()))?;
        Ok(Some(state))
    }

    fn list(&self) -> Result<Vec<Uuid>> {
        let mut swaps = Vec::new();
        for entry in fs::read_dir(&self.dir)
            .with_context(|| format!("listing {}", self.dir.display()))?
        {
            let path = entry?.path();
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            // Skip temporary files (`.<id>.json.tmp`).
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(swap_id) = Uuid::parse_str(stem) {
                swaps.push(swap_id);
            }
        }
        Ok(swaps)
    }

    fn delete(&mut self, swap_id: Uuid) -> Result<()> {
        match fs::remove_file(self.path(swap_id)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => {
                let path = self.path(swap_id);
                Err(error).with_context(|| format!("removing {}", path.display()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::{
        Address, Amount, Network, OutPoint, PrivateKey, ScriptBuf, Sequence, Transaction, TxIn,
        TxOut, Txid, WPubkeyHash, Witness, transaction::Version,
    };
    use xbt_swap::alice::AliceState0;
    use xbt_swap::bob::BobState0;

    fn key(seed: u8) -> PrivateKey {
        PrivateKey::new(
            bitcoin::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap(),
            Network::Bitcoin,
        )
    }

    fn address() -> Address {
        Address::from_script(
            &ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([9; 20])),
            Network::Regtest,
        )
        .unwrap()
    }

    /// A stand-in funding transaction paying `value` to `script`.
    fn fake_lock(script: ScriptBuf, value: Amount) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::all_zeros(), 7),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value,
                script_pubkey: script,
            }],
        }
    }

    /// Drive both machines to produce a real state for every variant.
    fn all_states() -> Vec<SwapState> {
        let btc_amount = Amount::from_sat(200_000);
        let xbt_amount = Amount::from_sat(500_000);

        let bob0 = BobState0::new(
            Uuid::new_v4(),
            [0x11; 32],
            key(1),
            key(2),
            address(),
            address(),
            btc_amount,
            xbt_amount,
        )
        .unwrap();
        let alice0 = AliceState0::new(
            key(3),
            key(4),
            address(),
            address(),
            btc_amount,
            xbt_amount,
            12,
            6,
        )
        .unwrap();

        let alice1 = alice0.clone().receive(bob0.next_message()).unwrap();
        let bob1 = bob0.clone().receive(alice1.next_message()).unwrap();

        let btc_lock = fake_lock(bob1.btc_htlc().script_pubkey(), btc_amount);
        let (message2, bob2) = bob1.clone().btc_locked(btc_lock).unwrap();
        let alice2 = alice1.clone().receive(message2).unwrap();

        let xbt_lock = fake_lock(alice2.xbt_htlc().script_pubkey(), xbt_amount);
        let (message3, alice3) = alice2.clone().xbt_locked(xbt_lock).unwrap();
        let bob3 = bob2.clone().receive(message3).unwrap();

        vec![
            SwapState::Bob0(bob0),
            SwapState::Bob1(bob1),
            SwapState::Bob2(bob2),
            SwapState::Bob3(bob3),
            SwapState::Alice0(alice0),
            SwapState::Alice1(alice1),
            SwapState::Alice2(alice2),
            SwapState::Alice3(alice3),
        ]
    }

    fn exercise<D: SwapDatabase>(db: &mut D) -> Result<()> {
        // Unknown swaps load as None and delete cleanly.
        let unknown = Uuid::new_v4();
        assert!(db.load(unknown)?.is_none());
        db.delete(unknown)?;

        // Every variant round-trips through the store.
        for state in all_states() {
            let swap_id = Uuid::new_v4();
            db.save(swap_id, &state)?;
            assert_eq!(db.load(swap_id)?.as_ref(), Some(&state));
            assert!(db.list()?.contains(&swap_id));
        }

        // Saving again replaces the previous state.
        let swap_id = Uuid::new_v4();
        let states = all_states();
        db.save(swap_id, &states[0])?;
        db.save(swap_id, &states[1])?;
        assert_eq!(db.load(swap_id)?.as_ref(), Some(&states[1]));
        assert_eq!(
            db.list()?.iter().filter(|id| **id == swap_id).count(),
            1,
            "one entry per swap"
        );

        // Delete removes it.
        db.delete(swap_id)?;
        assert!(db.load(swap_id)?.is_none());
        assert!(!db.list()?.contains(&swap_id));

        Ok(())
    }

    #[test]
    fn memory_database_round_trips() -> Result<()> {
        exercise(&mut MemoryDatabase::new())
    }

    #[test]
    fn file_database_round_trips() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("xbt-db-test-{}", Uuid::new_v4()));
        let mut db = FileDatabase::open(&dir)?;
        let result = exercise(&mut db);
        let _ = fs::remove_dir_all(&dir);
        result
    }

    #[test]
    fn file_database_survives_reopen() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("xbt-db-reopen-{}", Uuid::new_v4()));
        let swap_id = Uuid::new_v4();
        let state = &all_states()[3];

        {
            let mut db = FileDatabase::open(&dir)?;
            db.save(swap_id, state)?;
        }

        // A fresh handle to the same directory sees the swap.
        let db = FileDatabase::open(&dir)?;
        assert_eq!(db.load(swap_id)?.as_ref(), Some(state));
        assert_eq!(db.list()?, vec![swap_id]);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn swap_state_reports_role_and_stage() {
        let states = all_states();
        assert!(states[0].is_bob() && states[0].stage() == 0);
        assert!(states[3].is_bob() && states[3].stage() == 3);
        assert!(!states[4].is_bob() && states[4].stage() == 0);
        assert!(!states[7].is_bob() && states[7].stage() == 3);
    }
}
