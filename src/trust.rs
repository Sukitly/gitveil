//! Local recipient-policy trust store under `.git/gitveil/trust.json`.
//!
//! Because `.gitveilrc.json` is repository-tracked, a pulled commit or hand
//! edit could add an unexpected recipient to a policy before the first seal.
//! Recording locally approved `(policy_name -> exact sorted recipients)` sets
//! in `.git/gitveil/trust.json` ensures first-time encryption only proceeds
//! when the user explicitly created, modified, or trusted that exact policy.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::Builder;

use crate::error::{ErrorCategory, GitveilError, Result};
use crate::recipient::AgeRecipientPolicy;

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
        fs::create_dir_all(&self.root).map_err(|error| {
            GitveilError::io("create runtime directory", Some(self.root.clone()), &error)
        })?;
        set_owner_only_dir(&self.root)?;
        let bytes = serde_json::to_vec_pretty(record).map_err(|_| {
            GitveilError::new(ErrorCategory::Integrity, "could not serialize policy trust")
        })?;
        let mut temp = Builder::new()
            .prefix("trust-")
            .tempfile_in(&self.root)
            .map_err(|error| {
                GitveilError::io("create policy trust temp", Some(self.root.clone()), &error)
            })?;
        set_owner_only_file(temp.path())?;
        temp.as_file_mut()
            .write_all(&bytes)
            .and_then(|()| temp.as_file_mut().sync_all())
            .map_err(|error| {
                GitveilError::io(
                    "write policy trust",
                    Some(temp.path().to_path_buf()),
                    &error,
                )
            })?;
        let target = self.path();
        temp.persist(&target).map_err(|error| {
            GitveilError::io("persist policy trust", Some(target), &error.error)
        })?;
        Ok(())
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

#[cfg(unix)]
fn set_owner_only_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|error| {
        GitveilError::io("set runtime permissions", Some(path.to_path_buf()), &error)
    })
}

#[cfg(unix)]
fn set_owner_only_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| {
        GitveilError::io(
            "set trust file permissions",
            Some(path.to_path_buf()),
            &error,
        )
    })
}

#[cfg(not(unix))]
fn set_owner_only_dir(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn set_owner_only_file(_path: &Path) -> Result<()> {
    Ok(())
}
