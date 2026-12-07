//! `gitveil open`: ciphertext -> plaintext with unified three-way merging.

use crate::crypto;
use crate::envelope::{CiphertextEnvelope, ciphertext_has_conflict_markers};
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::manifest::ResolvedManifestEntry;
use crate::path::ManagedPath;
use crate::source::{SourceError, parse};
use crate::workspace::Workspace;

mod plan;

pub(crate) use plan::OpenConflict;

use plan::plan_open;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OpenOutcome {
    /// The plaintext file was written (created or merged).
    Opened,
    /// The plaintext file already held the result.
    UpToDate,
    /// Some paths or layout could not be arbitrated; the local side was kept.
    Conflicts(Vec<OpenConflict>),
}

pub(crate) struct OpenReport {
    pub path: ManagedPath,
    pub result: Result<OpenOutcome>,
}

/// Opens the selected managed pairs; per-pair failures do not abort the
/// remaining pairs.
pub(crate) fn open(
    workspace: &Workspace,
    paths: &[String],
    profile: Option<&str>,
) -> Result<Vec<OpenReport>> {
    let entries = workspace.entries(paths, profile)?;
    let _lock = workspace.lock()?;
    let identities = workspace.identities();
    Ok(entries
        .into_iter()
        .map(|entry| OpenReport {
            path: entry.path().clone(),
            result: open_entry(workspace, identities.as_deref(), &entry),
        })
        .collect())
}

fn open_entry(
    workspace: &Workspace,
    identities: std::result::Result<&[age::pq::Identity], &GitveilError>,
    entry: &ResolvedManifestEntry<'_>,
) -> Result<OpenOutcome> {
    let path = entry.path();
    let cipher_path = entry.ciphertext_path();
    workspace.ensure_plaintext_protected(path)?;

    let ciphertext = workspace.read(&cipher_path)?.ok_or_else(|| {
        GitveilError::configuration(format!(
            "ciphertext {cipher_path} is missing; run gitveil seal first"
        ))
    })?;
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

    let identities =
        identities.map_err(|error| GitveilError::new(error.category(), error.to_string()))?;
    let remote = crypto::decrypt_source(identities, &ciphertext, entry.format())?;
    let local = match workspace.read(path)? {
        None => None,
        Some(bytes) => Some(parse(entry.format(), &bytes).map_err(|error| match error {
            SourceError::ConflictMarkers { .. } => GitveilError::new(
                ErrorCategory::Conflict,
                format!(
                    "{path} contains conflict markers; edit it and run gitveil seal to finish \
                     the resolution"
                ),
            ),
            error => GitveilError::source(path, entry.format(), &error.to_string()),
        })?),
    };

    let base = workspace
        .baseline_store()
        .and_then(|store| store.load(path))
        .and_then(|record| Workspace::decrypt_baseline_doc(&record, entry.format(), identities));

    let plan = plan_open(local.as_ref(), &remote, base.as_ref());
    let needs_write = match &local {
        None => true,
        Some(local_doc) => !local_doc.semantic_eq(&plan.document),
    };
    if needs_write {
        let (bytes, _) = plan.document.render_verified().map_err(|error| {
            GitveilError::new(
                ErrorCategory::Integrity,
                format!("rendered plaintext failed verification at {path}: {error}"),
            )
        })?;
        workspace.write_plaintext(path, &bytes)?;
    }

    // Always anchor the baseline to the synchronized remote ciphertext so
    // unsealed local edits (including kept conflicts) remain visible as local
    // changes ready for `gitveil seal` and future `open` merges against this
    // remote revision.
    workspace.record_baseline(path, &remote, &envelope, &ciphertext)?;

    if !plan.conflicts.is_empty() {
        return Ok(OpenOutcome::Conflicts(plan.conflicts));
    }
    Ok(if needs_write {
        OpenOutcome::Opened
    } else {
        OpenOutcome::UpToDate
    })
}
