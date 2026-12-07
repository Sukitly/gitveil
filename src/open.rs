//! `gitveil open`: ciphertext → plaintext with key-wise merging.

use crate::baseline::{BaselineRecord, BaselineStore, CipherSummary};
use crate::crypto;
use crate::envelope::{CiphertextEnvelope, ciphertext_has_conflict_markers};
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::manifest::ResolvedManifestEntry;
use crate::path::ManagedPath;
use crate::source::{SourceDocument, SourceError, parse};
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
    /// Some keys could not be arbitrated; the local side was kept for them.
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
    let store = workspace.baseline_store();
    Ok(entries
        .into_iter()
        .map(|entry| OpenReport {
            path: entry.path().clone(),
            result: open_entry(workspace, identities.as_deref(), store.as_ref(), &entry),
        })
        .collect())
}

fn open_entry(
    workspace: &Workspace,
    identities: std::result::Result<&[age::pq::Identity], &GitveilError>,
    store: Option<&BaselineStore>,
    entry: &ResolvedManifestEntry<'_>,
) -> Result<OpenOutcome> {
    let path = entry.path();
    let cipher_path = entry.ciphertext_path();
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
    let baseline = store.and_then(|store| store.load(path));
    let outcome = plan_open(local.as_ref(), &remote, baseline.as_ref());
    let final_document = match &outcome.document {
        Some(document) => {
            let bytes = document
                .generate()
                .map_err(|error| GitveilError::source(path, entry.format(), &error.to_string()))?;
            let written = parse(entry.format(), &bytes).map_err(|error| {
                GitveilError::new(
                    ErrorCategory::Integrity,
                    format!("rendered plaintext does not re-parse at {path}: {error}"),
                )
            })?;
            let preserved = if entry.format() == crate::config::SourceFormat::Dotenv {
                written.semantic_eq(document)
            } else {
                written.data_eq(document)
            };
            if !preserved {
                return Err(GitveilError::new(
                    ErrorCategory::Integrity,
                    format!("rendered plaintext changed semantics at {path}"),
                ));
            }
            workspace.write_plaintext(path, &bytes)?;
            Some(written)
        }
        None => None,
    };
    if !outcome.conflicts.is_empty() {
        return Ok(OpenOutcome::Conflicts(outcome.conflicts));
    }
    if let Some(store) = store {
        let synced = match (&final_document, &local) {
            (Some(document), _) => Some(document),
            (None, Some(local)) => Some(local),
            (None, None) => None,
        };
        if let Some(synced) = synced {
            record_baseline(store, entry, synced, &envelope)?;
        }
    }
    Ok(match final_document {
        Some(_) => OpenOutcome::Opened,
        None => OpenOutcome::UpToDate,
    })
}

fn record_baseline(
    store: &BaselineStore,
    entry: &ResolvedManifestEntry<'_>,
    document: &SourceDocument,
    envelope: &CiphertextEnvelope,
) -> Result<()> {
    let record = BaselineRecord::capture(
        document,
        &CipherSummary::from_envelope(envelope),
        BaselineStore::fresh_salt(),
    );
    store.save(entry.path(), &record)
}
