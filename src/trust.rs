//! Local recipient-policy trust store under `.git/gitveil/trust.json`.
//!
//! Because `.gitveilrc.json` is repository-tracked, a pulled commit or hand
//! edit could add an unexpected recipient to a policy before the first seal.
//! Recording locally approved `(policy_name -> exact sorted recipients)` sets
//! in `.git/gitveil/trust.json` ensures first-time encryption only proceeds
//! when the user explicitly created, modified, or trusted that exact policy.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCategory, GitveilError, Result};
use crate::recipient::AgeRecipientPolicy;
use crate::runtime::write_private_atomic;

const TRUST_VERSION: u32 = 1;
const TRUST_FILE_NAME: &str = "trust.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustRecord {
    version: u32,
    policies: BTreeMap<String, Vec<String>>,
}

pub(crate) struct PolicyTrustStore {
    root: PathBuf,
}

impl PolicyTrustStore {
    pub(crate) fn new(runtime_root: PathBuf) -> Self {
        Self { root: runtime_root }
    }

    fn path(&self) -> PathBuf {
        self.root.join(TRUST_FILE_NAME)
    }

    /// Returns `true` when the exact sorted recipient set of `policy` matches
    /// the locally approved entry for `policy.name()`.
    pub(crate) fn is_approved(&self, policy: &AgeRecipientPolicy) -> Result<bool> {
        let Some(record) = self.load()? else {
            return Ok(false);
        };
        Ok(record.policies.get(policy.name().as_str()) == Some(&sorted_recipients(policy)))
    }

    /// Records `policy`'s exact sorted recipient set as locally approved.
    pub(crate) fn approve(&self, policy: &AgeRecipientPolicy) -> Result<()> {
        let mut record = self.load()?.unwrap_or(TrustRecord {
            version: TRUST_VERSION,
            policies: BTreeMap::new(),
        });
        record
            .policies
            .insert(policy.name().as_str().to_owned(), sorted_recipients(policy));
        self.save(&record)
    }

    /// Removes any local approval for `policy_name`.
    pub(crate) fn revoke(&self, policy_name: &str) -> Result<()> {
        let Some(mut record) = self.load()? else {
            return Ok(());
        };
        if record.policies.remove(policy_name).is_some() {
            self.save(&record)?;
        }
        Ok(())
    }

    fn load(&self) -> Result<Option<TrustRecord>> {
        let path = self.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(GitveilError::io("read policy trust", Some(path), &error)),
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Err(GitveilError::new(
                ErrorCategory::Integrity,
                format!(
                    "policy trust file at {} is not a regular file",
                    path.display()
                ),
            ));
        }
        let bytes = fs::read(&path)
            .map_err(|error| GitveilError::io("read policy trust", Some(path.clone()), &error))?;
        let record: TrustRecord = serde_json::from_slice(&bytes).map_err(|_| {
            GitveilError::new(
                ErrorCategory::Integrity,
                format!("policy trust file at {} is corrupt", path.display()),
            )
        })?;
        if record.version != TRUST_VERSION {
            return Err(GitveilError::new(
                ErrorCategory::Integrity,
                format!(
                    "unsupported policy trust version {} at {}",
                    record.version,
                    path.display()
                ),
            ));
        }
        Ok(Some(record))
    }

    fn save(&self, record: &TrustRecord) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(record).map_err(|_| {
            GitveilError::new(ErrorCategory::Integrity, "could not serialize policy trust")
        })?;
        let target = self.path();
        write_private_atomic(&self.root, &target, "trust-", &bytes)
    }
}

fn sorted_recipients(policy: &AgeRecipientPolicy) -> Vec<String> {
    let mut recipients: Vec<String> = policy
        .recipients()
        .iter()
        .map(|recipient| recipient.as_str().to_owned())
        .collect();
    recipients.sort();
    recipients
}
