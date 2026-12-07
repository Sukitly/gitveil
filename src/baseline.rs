//! Baseline persistence: per-pair baseline records under `.git/gitveil/state/`.
//!
//! The store is a correctness-optional cache. A missing or unreadable record
//! degrades `open`/`status` to conservative behavior; it never fails a command.

use std::fs;
use std::path::PathBuf;

use rand::RngExt;
use sha2::{Digest, Sha256};

use crate::error::{GitveilError, Result};
use crate::path::ManagedPath;
use crate::runtime::write_private_atomic;

mod record;

pub use record::{BaselineDiff, BaselineError, BaselineRecord, CipherSummary};

pub(crate) struct BaselineStore {
    directory: PathBuf,
}

impl BaselineStore {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    /// Loads the record for a managed pair, returning `None` if absent or unreadable.
    pub(crate) fn load(&self, path: &ManagedPath) -> Option<BaselineRecord> {
        let bytes = fs::read(self.record_path(path)).ok()?;
        BaselineRecord::from_json(&bytes).ok()
    }

    /// Atomically persists the record for a managed pair with owner-only permissions.
    pub(crate) fn save(&self, path: &ManagedPath, record: &BaselineRecord) -> Result<()> {
        let bytes = record
            .to_json()
            .map_err(|error| GitveilError::configuration(error.to_string()))?;
        let target = self.record_path(path);
        write_private_atomic(&self.directory, &target, "baseline-", &bytes)
    }

    pub(crate) fn fresh_salt() -> [u8; 32] {
        rand::rng().random()
    }

    fn record_path(&self, path: &ManagedPath) -> PathBuf {
        let mut hasher = Sha256::new();
        hasher.update(path.as_str().as_bytes());
        let name = format!("{}.json", hex::encode(hasher.finalize()));
        self.directory.join(name)
    }
}
