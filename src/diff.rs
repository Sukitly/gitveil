//! `gitveil diff`: redacted structural diff between local plaintext and
//! decrypted ciphertext. Never prints secret values or decrypted comments.

use crate::crypto;
use crate::envelope::{CiphertextEnvelope, ciphertext_has_conflict_markers};
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::manifest::ResolvedManifestEntry;
use crate::path::ManagedPath;
use crate::semantic::{self, Change};
use crate::source::parse;
use crate::workspace::Workspace;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DiffOutcome {
    Clean,
    Changed {
        changes: Vec<Change>,
        layout_changed: bool,
    },
    PlaintextMissing,
    CiphertextMissing,
}

pub(crate) struct DiffReport {
    pub path: ManagedPath,
    pub result: Result<DiffOutcome>,
}

pub(crate) fn diff(
    workspace: &Workspace,
    paths: &[String],
    profile: Option<&str>,
) -> Result<Vec<DiffReport>> {
    let entries = workspace.entries(paths, profile)?;
    let identities = workspace.identities()?;
    Ok(entries
        .into_iter()
        .map(|entry| DiffReport {
            path: entry.path().clone(),
            result: diff_entry(workspace, &identities, &entry),
        })
        .collect())
}

fn diff_entry(
    workspace: &Workspace,
    identities: &[age::pq::Identity],
    entry: &ResolvedManifestEntry<'_>,
) -> Result<DiffOutcome> {
    let path = entry.path();
    let cipher_path = entry.ciphertext_path();
    let (plaintext, ciphertext) = match (workspace.read(path)?, workspace.read(&cipher_path)?) {
        (Some(plaintext), Some(ciphertext)) => (plaintext, ciphertext),
        (None, Some(_)) => return Ok(DiffOutcome::PlaintextMissing),
        (_, None) => return Ok(DiffOutcome::CiphertextMissing),
    };
    if ciphertext_has_conflict_markers(&ciphertext) {
        return Err(GitveilError::new(
            ErrorCategory::Conflict,
            format!("{cipher_path} contains merge conflict markers; run gitveil resolve first"),
        ));
    }
    let envelope = CiphertextEnvelope::parse_any(&ciphertext)
        .map_err(|error| GitveilError::ciphertext(&cipher_path, &error.to_string()))?;
    if envelope.format() != entry.format() {
        return Err(GitveilError::configuration(format!(
            "{cipher_path} carries format {} but the manifest declares {}",
            envelope.format(),
            entry.format()
        )));
    }
    let remote = crypto::decrypt_source(identities, &ciphertext, entry.format())?;
    let local = parse(entry.format(), &plaintext)
        .map_err(|error| GitveilError::source(path, entry.format(), &error.to_string()))?;
    let mut changes = semantic::diff(remote.root(), local.root());
    let remote_raw = remote.effective_raw_scalars();
    let local_raw = local.effective_raw_scalars();
    let mut raw_paths: Vec<&crate::source::NodePath> =
        remote_raw.keys().chain(local_raw.keys()).copied().collect();
    raw_paths.sort();
    raw_paths.dedup();
    for raw_path in raw_paths {
        if remote_raw.get(raw_path) != local_raw.get(raw_path)
            && !changes.iter().any(|change| change.path() == raw_path)
        {
            changes.push(Change::modified(raw_path.clone()));
        }
    }
    let layout_changed = remote.layout() != local.layout();
    if changes.is_empty() && !layout_changed {
        Ok(DiffOutcome::Clean)
    } else {
        Ok(DiffOutcome::Changed {
            changes,
            layout_changed,
        })
    }
}
