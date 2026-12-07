//! Workspace discovery and the file boundary shared by every command.
//!
//! A workspace is anchored by `.gitveilrc.json`. Inside a Git repository the
//! manifest must live at the repository root and the private runtime and
//! baseline state live under `.git/gitveil/`; outside a repository the
//! workspace still works with an ephemeral runtime and no persistent
//! baseline (conservative mode).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::baseline::{BaselineRecord, BaselineStore};
use crate::confine;
use crate::crypto;
use crate::envelope::{CiphertextEnvelope, ciphertext_has_conflict_markers};
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::git::{IgnoreMatch, Repository};
use crate::identity;
use crate::manifest::{MANIFEST_FILE_NAME, Manifest, ManifestEntry, ResolvedManifestEntry};
use crate::path::ManagedPath;
use crate::profile::ProfileName;
use crate::recipient::AgeRecipientPolicy;
use crate::runtime::{OperationLock, PrivateRuntime, acquire_lock};
use crate::source::SourceDocument;
use crate::sync::IndexConflictState;
use crate::trust::PolicyTrustStore;

const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) struct Workspace {
    root: PathBuf,
    current: PathBuf,
    manifest: Manifest,
    repository: Option<Repository>,
    runtime: PrivateRuntime,
    _ephemeral: Option<tempfile::TempDir>,
}

impl Workspace {
    pub(crate) fn discover(start: &Path) -> Result<Self> {
        let (root, repository) = match Repository::discover(start) {
            Ok(repository) => {
                let root = repository.root().to_path_buf();
                if !root.join(MANIFEST_FILE_NAME).is_file() {
                    return Err(GitveilError::configuration(format!(
                        "{MANIFEST_FILE_NAME} not found at the repository root; \
                         run gitveil init first"
                    )));
                }
                (root, Some(repository))
            }
            Err(_) => (find_manifest_root(start)?, None),
        };
        let manifest_path = root.join(MANIFEST_FILE_NAME);
        let bytes = fs::read(&manifest_path).map_err(|error| {
            GitveilError::io("read manifest", Some(manifest_path.clone()), &error)
        })?;
        let manifest = Manifest::parse(&bytes)
            .map_err(|error| GitveilError::configuration(error.to_string()))?;
        let (runtime, ephemeral) = if let Some(repository) = &repository {
            (
                PrivateRuntime::open(repository.runtime_path().to_path_buf())?,
                None,
            )
        } else {
            let directory = tempfile::tempdir()
                .map_err(|error| GitveilError::io("create ephemeral runtime", None, &error))?;
            let runtime = PrivateRuntime::open(directory.path().join("gitveil"))?;
            (runtime, Some(directory))
        };
        Ok(Self {
            root,
            current: start.to_path_buf(),
            manifest,
            repository,
            runtime,
            _ephemeral: ephemeral,
        })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub(crate) fn repository(&self) -> Option<&Repository> {
        self.repository.as_ref()
    }

    pub(crate) fn require_repository(&self) -> Result<&Repository> {
        let repository = self.repository.as_ref().ok_or_else(|| {
            GitveilError::new(
                ErrorCategory::Configuration,
                "this command requires a Git repository",
            )
        })?;
        repository.ensure_supported_version()?;
        Ok(repository)
    }

    /// Resolves entries selected by managed paths and an optional profile.
    ///
    /// No selectors means every manifest entry. Paths and profile compose as
    /// a constrained intersection: every requested path must belong to the
    /// profile, and the complete selection is validated before effects begin.
    pub(crate) fn entries<'a>(
        &'a self,
        paths: &[String],
        profile: Option<&str>,
    ) -> Result<Vec<ResolvedManifestEntry<'a>>> {
        let prefix = self.subdirectory_prefix();
        let paths = paths
            .iter()
            .map(|raw| self.resolve_cli_path(raw, prefix.as_deref()))
            .collect::<Result<Vec<_>>>()?;
        let profile = profile
            .map(ProfileName::new)
            .transpose()
            .map_err(|error| GitveilError::configuration(error.to_string()))?;
        self.manifest
            .select(&paths, profile.as_ref())
            .map_err(|error| GitveilError::configuration(error.to_string()))?
            .into_iter()
            .map(|entry| self.resolve_entry(entry))
            .collect()
    }

    fn subdirectory_prefix(&self) -> Option<String> {
        let root = self.root.canonicalize().ok()?;
        let current = self.current.canonicalize().ok()?;
        let relative = current.strip_prefix(&root).ok()?;
        if relative.as_os_str().is_empty() {
            return None;
        }
        let text = relative.to_str()?;
        Some(text.replace('\\', "/"))
    }

    fn resolve_cli_path(&self, raw: &str, prefix: Option<&str>) -> Result<ManagedPath> {
        if let Some(prefix) = prefix {
            let trimmed = raw.strip_prefix("./").unwrap_or(raw);
            let joined = format!("{prefix}/{trimmed}");
            if let Ok(candidate) = ManagedPath::new(&joined)
                && self.manifest.find(&candidate).is_some()
            {
                return Ok(candidate);
            }
        }
        let trimmed = raw.strip_prefix("./").unwrap_or(raw);
        ManagedPath::new(trimmed)
            .map_err(|error| GitveilError::new(ErrorCategory::Path, error.to_string()))
    }

    fn resolve_entry<'a>(&'a self, entry: &'a ManifestEntry) -> Result<ResolvedManifestEntry<'a>> {
        self.manifest.resolve_entry(entry).ok_or_else(|| {
            GitveilError::new(
                ErrorCategory::Integrity,
                format!(
                    "validated manifest entry {} lost recipient policy {}",
                    entry.path(),
                    entry.recipient_policy()
                ),
            )
        })
    }

    /// Reads a workspace file directly through its confined descriptor; missing
    /// files yield `None`.
    pub(crate) fn read(&self, path: &ManagedPath) -> Result<Option<Vec<u8>>> {
        confine::read_existing(&self.root, path, "read workspace file")
    }

    /// Atomically writes a plaintext file with owner-only permissions.
    pub(crate) fn write_plaintext(&self, path: &ManagedPath, bytes: &[u8]) -> Result<()> {
        write_managed_file(&self.root, path, bytes, 0o600)
    }

    /// Atomically writes a ciphertext file with conventional permissions.
    pub(crate) fn write_ciphertext(&self, path: &ManagedPath, bytes: &[u8]) -> Result<()> {
        write_ciphertext_file(&self.root, path, bytes)
    }

    /// Baseline store; `None` outside a Git repository (conservative mode).
    pub(crate) fn baseline_store(&self) -> Option<BaselineStore> {
        self.repository
            .as_ref()
            .map(|repository| BaselineStore::new(repository.runtime_path().join("state")))
    }

    /// Local policy trust store; `None` outside a Git repository.
    pub(crate) fn policy_trust(&self) -> Option<PolicyTrustStore> {
        self.repository
            .as_ref()
            .map(|repository| PolicyTrustStore::new(repository.runtime_path().to_path_buf()))
    }

    /// Approves `policy`'s exact recipient set in `.git/gitveil/trust.json`.
    pub(crate) fn approve_policy(&self, policy: &AgeRecipientPolicy) -> Result<()> {
        if let Some(store) = self.policy_trust() {
            store.approve(policy)?;
        }
        Ok(())
    }

    /// Ensures `policy`'s exact recipient set has been locally approved before
    /// first-time encryption inside a Git repository.
    pub(crate) fn ensure_policy_trusted(&self, policy: &AgeRecipientPolicy) -> Result<()> {
        let Some(store) = self.policy_trust() else {
            return Ok(());
        };
        if store.is_approved(policy)? {
            return Ok(());
        }
        Err(GitveilError::configuration(format!(
            "recipient policy '{}' is not locally trusted; inspect its recipients in \
             {MANIFEST_FILE_NAME} and run `gitveil policy trust {}` before first seal",
            policy.name(),
            policy.name()
        )))
    }

    /// Reads and validates a managed ciphertext file: rejects merge conflict
    /// markers, parses the v2 envelope, and checks that the envelope format
    /// matches the manifest declaration.
    pub(crate) fn read_ciphertext_envelope(
        &self,
        entry: &ResolvedManifestEntry<'_>,
    ) -> Result<Option<(Vec<u8>, CiphertextEnvelope)>> {
        let cipher_path = entry.ciphertext_path();
        let Some(bytes) = self.read(&cipher_path)? else {
            return Ok(None);
        };
        if ciphertext_has_conflict_markers(&bytes) {
            return Err(GitveilError::new(
                ErrorCategory::Conflict,
                format!("{cipher_path} contains merge conflict markers; run gitveil resolve first"),
            ));
        }
        let envelope = CiphertextEnvelope::parse_any(&bytes)
            .map_err(|error| GitveilError::ciphertext(&cipher_path, &error.to_string()))?;
        if envelope.format() != entry.format() {
            return Err(GitveilError::configuration(format!(
                "{cipher_path} carries format {} but the manifest declares {}",
                envelope.format(),
                entry.format()
            )));
        }
        Ok(Some((bytes, envelope)))
    }

    /// Probes `.gitignore` and index tracking for a batch of managed plaintext
    /// paths in a constant number of Git invocations.
    pub(crate) fn probe_plaintext_protection(
        &self,
        paths: &[ManagedPath],
    ) -> Result<PlaintextProtection> {
        let Some(repository) = &self.repository else {
            return Ok(PlaintextProtection::unrestricted());
        };
        if paths.is_empty() {
            return Ok(PlaintextProtection::unrestricted());
        }
        let tracked = repository.tracked_paths(paths)?;
        let ignores = repository.ignore_matches(paths)?;
        Ok(PlaintextProtection {
            enforced: true,
            tracked,
            ignores,
        })
    }

    /// Returns the unmerged index stage hashes for `cipher_path` if Git
    /// currently marks it conflicted in the index.
    pub(crate) fn index_conflict_state(
        &self,
        cipher_path: &ManagedPath,
    ) -> Result<Option<IndexConflictState>> {
        let Some(repository) = &self.repository else {
            return Ok(None);
        };
        if !repository
            .unmerged_paths(std::slice::from_ref(cipher_path))?
            .contains(cipher_path)
        {
            return Ok(None);
        }
        self.index_conflict_stages(cipher_path).map(Some)
    }

    /// Reads stage 2 (`ours`) and stage 3 (`theirs`) hashes for a path already
    /// known to be unmerged in the Git index.
    pub(crate) fn index_conflict_stages(
        &self,
        cipher_path: &ManagedPath,
    ) -> Result<IndexConflictState> {
        let Some(repository) = &self.repository else {
            return Ok(IndexConflictState {
                ours_sha256: None,
                theirs_sha256: None,
            });
        };
        let ours_sha256 = repository
            .index_blob(cipher_path, 2)?
            .map(|bytes| sha256_hex(&bytes));
        let theirs_sha256 = repository
            .index_blob(cipher_path, 3)?
            .map(|bytes| sha256_hex(&bytes));
        Ok(IndexConflictState {
            ours_sha256,
            theirs_sha256,
        })
    }

    /// Records a synchronized baseline (including the public ciphertext
    /// envelope so future `open`/`seal`/`status` can decrypt the exact base).
    pub(crate) fn record_baseline(
        &self,
        path: &ManagedPath,
        document: &SourceDocument,
        envelope_bytes: &[u8],
    ) -> Result<()> {
        let Some(store) = self.baseline_store() else {
            return Ok(());
        };
        let salt = BaselineStore::fresh_salt();
        let record = BaselineRecord::capture(document, envelope_bytes, salt)
            .map_err(|error| GitveilError::new(ErrorCategory::Integrity, error.to_string()))?;
        store.save(path, &record)
    }

    /// Records a baseline for a `resolve` conflict that left conflict markers
    /// in the plaintext while keeping `ours` in the working ciphertext.
    pub(crate) fn record_conflict_baseline(
        &self,
        path: &ManagedPath,
        ours_doc: &SourceDocument,
        ours_bytes: &[u8],
        theirs_bytes: &[u8],
    ) -> Result<()> {
        let Some(store) = self.baseline_store() else {
            return Ok(());
        };
        let salt = BaselineStore::fresh_salt();
        let record = BaselineRecord::capture(ours_doc, ours_bytes, salt)
            .map_err(|error| GitveilError::new(ErrorCategory::Integrity, error.to_string()))?
            .with_pending_conflict(sha256_hex(theirs_bytes));
        store.save(path, &record)
    }

    /// Decrypts the recorded baseline envelope into its `SourceDocument`, if
    /// decryptable with `identities`.
    pub(crate) fn decrypt_baseline_doc(
        baseline: &BaselineRecord,
        format: crate::config::SourceFormat,
        identities: &[age::pq::Identity],
    ) -> Option<SourceDocument> {
        crypto::decrypt_source(identities, baseline.base_envelope(), format).ok()
    }

    /// Loads post-quantum identities from the configured identity file.
    pub(crate) fn identities(&self) -> Result<Vec<age::pq::Identity>> {
        identity::load_identities(&self.current, None)
    }

    pub(crate) fn lock(&self) -> Result<OperationLock> {
        acquire_lock(&self.runtime, LOCK_TIMEOUT)
    }
}

/// Batch result of Git tracking and `.gitignore` checks for managed plaintexts.
pub(crate) struct PlaintextProtection {
    enforced: bool,
    tracked: HashSet<ManagedPath>,
    ignores: HashMap<ManagedPath, IgnoreMatch>,
}

impl PlaintextProtection {
    fn unrestricted() -> Self {
        Self {
            enforced: false,
            tracked: HashSet::new(),
            ignores: HashMap::new(),
        }
    }

    pub(crate) fn ensure(&self, path: &ManagedPath) -> Result<()> {
        if !self.enforced {
            return Ok(());
        }
        if self.tracked.contains(path) {
            return Err(GitveilError::configuration(format!(
                "{path} is tracked in Git; run `git rm --cached {path}` and ignore it in .gitignore first"
            )));
        }
        if !self.ignores.get(path).is_some_and(IgnoreMatch::is_ignored) {
            return Err(GitveilError::configuration(format!(
                "{path} is not ignored by Git; add it to .gitignore before running gitveil"
            )));
        }
        Ok(())
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Single source of the ciphertext write policy (mode `0644`, confinement,
/// atomic replacement, directory sync) for every writer of managed ciphertext.
pub(crate) fn write_ciphertext_file(root: &Path, path: &ManagedPath, bytes: &[u8]) -> Result<()> {
    write_managed_file(root, path, bytes, 0o644)
}

fn write_managed_file(root: &Path, path: &ManagedPath, bytes: &[u8], mode: u32) -> Result<()> {
    confine::write_atomic(root, path, bytes, mode, true)
}

fn find_manifest_root(start: &Path) -> Result<PathBuf> {
    let start = start.canonicalize().map_err(|error| {
        GitveilError::io(
            "resolve working directory",
            Some(start.to_path_buf()),
            &error,
        )
    })?;
    let mut current = Some(start.as_path());
    while let Some(directory) = current {
        if directory.join(MANIFEST_FILE_NAME).is_file() {
            return Ok(directory.to_path_buf());
        }
        current = directory.parent();
    }
    Err(GitveilError::configuration(format!(
        "{MANIFEST_FILE_NAME} not found in this directory or any parent; \
         run gitveil init first"
    )))
}
