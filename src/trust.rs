//! Local approval of recipient policies for first-time encryption.
//!
//! The manifest travels through Git, so editing it must never grant
//! decryption on its own. Sealing a file for the first time takes its
//! recipients from the policy, so `seal` requires that this machine approved
//! the policy's exact recipient set: implicitly through a local authorization
//! command (`init`, `policy add`, `recipient add`, `recipient remove`) or
//! explicitly with `gitveil policy trust`. Approvals live under the private
//! `.git/gitveil/` directory and are never committed. A missing or corrupt
//! approval file approves nothing.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{GitveilError, Result};
use crate::recipient::{AgeRecipient, AgeRecipientPolicy, PolicyName};

const FILE_NAME: &str = "trust.json";
const VERSION: u32 = 1;
const DOMAIN: &[u8] = b"gitveil-policy-approval-v1";

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalDocument {
    version: u32,
    policies: BTreeMap<String, String>,
}

pub(crate) struct TrustStore {
    directory: PathBuf,
}

impl TrustStore {
    pub(crate) fn new(runtime: &Path) -> Self {
        Self {
            directory: runtime.to_path_buf(),
        }
    }

    /// Answers whether this machine approved exactly the policy's current
    /// recipient set.
    pub(crate) fn is_approved(&self, policy: &AgeRecipientPolicy) -> bool {
        self.load()
            .policies
            .get(policy.name().as_str())
            .is_some_and(|recorded| *recorded == approval_digest(policy))
    }

    /// Records the policy's current recipient set as approved.
    pub(crate) fn approve(&self, policy: &AgeRecipientPolicy) -> Result<()> {
        let mut document = self.load();
        document
            .policies
            .insert(policy.name().as_str().to_owned(), approval_digest(policy));
        self.save(&document)
    }

    /// Forgets the approval of a removed policy.
    pub(crate) fn forget(&self, name: &PolicyName) -> Result<()> {
        let mut document = self.load();
        if document.policies.remove(name.as_str()).is_none() {
            return Ok(());
        }
        self.save(&document)
    }

    fn path(&self) -> PathBuf {
        self.directory.join(FILE_NAME)
    }

    fn load(&self) -> ApprovalDocument {
        fs::read(self.path())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<ApprovalDocument>(&bytes).ok())
            .filter(|document| document.version == VERSION)
            .unwrap_or_default()
    }

    fn save(&self, document: &ApprovalDocument) -> Result<()> {
        fs::create_dir_all(&self.directory).map_err(|error| {
            GitveilError::io(
                "create private runtime directory",
                Some(self.directory.clone()),
                &error,
            )
        })?;
        fs::set_permissions(&self.directory, fs::Permissions::from_mode(0o700)).map_err(
            |error| {
                GitveilError::io(
                    "secure private runtime directory",
                    Some(self.directory.clone()),
                    &error,
                )
            },
        )?;
        let bytes = serde_json::to_vec(&ApprovalDocument {
            version: VERSION,
            policies: document.policies.clone(),
        })
        .map_err(|error| GitveilError::configuration(error.to_string()))?;
        let target = self.path();
        let mut temporary = tempfile::NamedTempFile::new_in(&self.directory).map_err(|error| {
            GitveilError::io(
                "create policy approval record",
                Some(self.directory.clone()),
                &error,
            )
        })?;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .and_then(|()| temporary.write_all(&bytes))
            .and_then(|()| temporary.as_file_mut().sync_all())
            .map_err(|error| {
                GitveilError::io("write policy approval record", Some(target.clone()), &error)
            })?;
        temporary.persist(&target).map_err(|error| {
            GitveilError::io("replace policy approval record", Some(target), &error.error)
        })?;
        crate::confine::sync_directory(&self.directory)
    }
}

/// Order-independent digest of a policy's recipient set.
fn approval_digest(policy: &AgeRecipientPolicy) -> String {
    let mut recipients = policy
        .recipients()
        .iter()
        .map(AgeRecipient::as_str)
        .collect::<Vec<_>>();
    recipients.sort_unstable();
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    for recipient in recipients {
        hasher.update((recipient.len() as u64).to_be_bytes());
        hasher.update(recipient.as_bytes());
    }
    hex::encode(hasher.finalize())
}
