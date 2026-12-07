//! `gitveil diff`: redacted structural diff between local plaintext and
//! decrypted ciphertext. Never prints secret values or decrypted comments.

use crate::crypto;
use crate::error::{GitveilError, Result};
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
    let Some(plaintext) = workspace.read(path)? else {
        return Ok(if workspace.read(&entry.ciphertext_path())?.is_some() {
            DiffOutcome::PlaintextMissing
        } else {
            DiffOutcome::CiphertextMissing
        });
    };
    let Some((ciphertext, _)) = workspace.read_ciphertext_envelope(entry)? else {
        return Ok(DiffOutcome::CiphertextMissing);
    };
    let remote = crypto::decrypt_source(identities, &ciphertext, entry.format())?;
    let local = parse(entry.format(), &plaintext)
        .map_err(|error| GitveilError::source(path, entry.format(), &error.to_string()))?;
    let changes = semantic::diff(remote.root(), local.root());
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
