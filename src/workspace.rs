//! Workspace discovery and the file boundary shared by every command.
//!
//! A workspace is anchored by `.gitveilrc.json`. Inside a Git repository the
//! manifest must live at the repository root and the private runtime and
//! baseline state live under `.git/gitveil/`; outside a repository the
//! workspace still works with an ephemeral runtime and no persistent
//! baseline (conservative mode).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::baseline::BaselineStore;
use crate::confine;
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::git::{IgnoreMatch, Repository};
use crate::identity;
use crate::manifest::{MANIFEST_FILE_NAME, Manifest, ManifestEntry, ResolvedManifestEntry};
use crate::path::ManagedPath;
use crate::profile::ProfileName;
use crate::runtime::{OperationLock, PrivateRuntime, acquire_lock};
use crate::trust::TrustStore;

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

    /// Returns the selected plaintext paths that Git would track: paths no
    /// ignore rule excludes, or paths already present in the index.
    ///
    /// Commands that read or write plaintext refuse these paths, so plaintext
    /// is never materialized where `git add` would pick it up. Outside a Git
    /// repository there is nothing to protect against.
    pub(crate) fn unprotected_plaintext(
        &self,
        entries: &[ResolvedManifestEntry<'_>],
    ) -> Result<HashSet<ManagedPath>> {
        let Some(repository) = &self.repository else {
            return Ok(HashSet::new());
        };
        let paths = entries
            .iter()
            .map(|entry| entry.path().clone())
            .collect::<Vec<_>>();
        let ignores = repository.ignore_matches(&paths)?;
        let mut unprotected = repository.tracked_paths(&paths)?;
        unprotected.extend(
            paths
                .into_iter()
                .filter(|path| !ignores.get(path).is_some_and(IgnoreMatch::is_ignored)),
        );
        Ok(unprotected)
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

    /// Local policy approval store; `None` outside a Git repository.
    pub(crate) fn trust_store(&self) -> Option<TrustStore> {
        self.repository
            .as_ref()
            .map(|repository| TrustStore::new(repository.runtime_path()))
    }

    /// Loads post-quantum identities from the configured identity file.
    pub(crate) fn identities(&self) -> Result<Vec<age::pq::Identity>> {
        identity::load_identities(&self.current, None)
    }

    pub(crate) fn lock(&self) -> Result<OperationLock> {
        acquire_lock(&self.runtime, LOCK_TIMEOUT)
    }
}

/// Fails closed for a plaintext path that Git would track.
pub(crate) fn ensure_plaintext_protected(
    unprotected: &HashSet<ManagedPath>,
    path: &ManagedPath,
) -> Result<()> {
    if unprotected.contains(path) {
        return Err(GitveilError::configuration(format!(
            "{path} is not protected from Git (it is not ignored or it is tracked); \
             run gitveil add {path} to restore the managed .gitignore rule, and \
             git rm --cached -- {path} if it is tracked, then retry"
        )));
    }
    Ok(())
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
