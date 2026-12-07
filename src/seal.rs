//! `gitveil seal`: plaintext -> incremental post-quantum ciphertext.

use crate::baseline::CipherSummary;
use crate::crypto;
use crate::envelope::{CiphertextEnvelope, ciphertext_has_conflict_markers};
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::manifest::ResolvedManifestEntry;
use crate::path::ManagedPath;
use crate::recipient::RecipientSetDiff;
use crate::source::{SourceDocument, parse};
use crate::sync::{CiphertextState, PairSnapshot, PairSyncState, PlaintextState, classify_pair};
use crate::workspace::{Workspace, sha256_hex};

mod plan;

use plan::{SealAction, plan_seal, resembles_envelope, result_matches};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealOutcome {
    Sealed,
    Unchanged,
}

pub(crate) struct SealReport {
    pub path: ManagedPath,
    pub result: Result<SealOutcome>,
}

/// Seals the selected managed pairs; per-pair failures do not abort the
/// remaining pairs.
pub(crate) fn seal(
    workspace: &Workspace,
    paths: &[String],
    profile: Option<&str>,
) -> Result<Vec<SealReport>> {
    let entries = workspace.entries(paths, profile)?;
    let _lock = workspace.lock()?;
    let identities = workspace.identities();
    Ok(entries
        .into_iter()
        .map(|entry| SealReport {
            path: entry.path().clone(),
            result: seal_entry(workspace, identities.as_deref(), &entry),
        })
        .collect())
}

fn seal_entry(
    workspace: &Workspace,
    identities: std::result::Result<&[age::pq::Identity], &GitveilError>,
    entry: &ResolvedManifestEntry<'_>,
) -> Result<SealOutcome> {
    let path = entry.path();
    let cipher_path = entry.ciphertext_path();
    workspace.ensure_plaintext_protected(path)?;

    let plaintext = workspace.read(path)?.ok_or_else(|| {
        GitveilError::configuration(format!(
            "plaintext {path} is missing; run gitveil open or remove the manifest entry"
        ))
    })?;
    if resembles_envelope(&plaintext) {
        return Err(GitveilError::source(
            path,
            entry.format(),
            "plaintext looks like a gitveil envelope; restore the real plaintext first",
        ));
    }
    let desired = parse(entry.format(), &plaintext)
        .map_err(|error| GitveilError::source(path, entry.format(), &error.to_string()))?;

    let existing_bytes = workspace.read(&cipher_path)?;
    if let Some(bytes) = &existing_bytes
        && ciphertext_has_conflict_markers(bytes)
    {
        return Err(GitveilError::new(
            ErrorCategory::Conflict,
            format!("{cipher_path} contains merge conflict markers; run gitveil resolve first"),
        ));
    }
    let existing_envelope = existing_bytes
        .as_deref()
        .map(|bytes| {
            let envelope = CiphertextEnvelope::parse_any(bytes)
                .map_err(|error| GitveilError::ciphertext(&cipher_path, &error.to_string()))?;
            if envelope.format() != entry.format() {
                return Err(GitveilError::configuration(format!(
                    "{cipher_path} carries format {} but the manifest declares {}",
                    envelope.format(),
                    entry.format()
                )));
            }
            Ok(envelope)
        })
        .transpose()?;

    // Seal is a data command and never changes authorization: any recipient
    // drift fails closed keyless before decryption. On a first seal, require
    // both sibling ciphertext alignment and explicit local policy trust.
    if let Some(envelope) = &existing_envelope {
        let drift = entry.recipient_policy().diff(envelope.age_recipients());
        if !drift.is_empty() {
            return Err(recipient_drift_error(&cipher_path, entry, drift));
        }
    } else {
        ensure_policy_ciphertexts_aligned(workspace, entry)?;
        workspace.ensure_policy_trusted(entry.recipient_policy())?;
    }

    let identities =
        identities.map_err(|error| GitveilError::new(error.category(), error.to_string()))?;

    // Decrypt existing ciphertext when present; seal never blindly rebuilds
    // ciphertext it cannot read.
    let remote_doc = existing_bytes
        .as_deref()
        .map(|bytes| crypto::decrypt_source(identities, bytes, entry.format()))
        .transpose()?;

    // Enforce the unified synchronization state machine so seal cannot silently
    // overwrite un-opened remote ciphertext updates.
    if let (Some(bytes), Some(envelope)) = (existing_bytes.as_deref(), existing_envelope.as_ref()) {
        ensure_sync_ready(
            workspace,
            entry,
            &desired,
            bytes,
            envelope,
            remote_doc.as_ref(),
            identities,
        )?;
    }

    let action = plan_seal(&desired, remote_doc.as_ref());
    let ciphertext = match action {
        SealAction::EncryptNew => crypto::encrypt_new(&desired, entry.recipient_policy())?,
        SealAction::PreserveBaseline => {
            let bytes = existing_bytes.as_deref().ok_or_else(|| {
                GitveilError::new(
                    ErrorCategory::Integrity,
                    "seal plan disagrees with baseline presence",
                )
            })?;
            let envelope = existing_envelope.as_ref().ok_or_else(|| {
                GitveilError::new(
                    ErrorCategory::Integrity,
                    "seal plan disagrees with baseline envelope",
                )
            })?;
            workspace.record_baseline(path, &desired, envelope, bytes)?;
            return Ok(SealOutcome::Unchanged);
        }
        SealAction::EditExisting => {
            let bytes = existing_bytes.as_deref().ok_or_else(|| {
                GitveilError::new(
                    ErrorCategory::Integrity,
                    "seal plan disagrees with baseline presence",
                )
            })?;
            crypto::edit_existing(bytes, &desired, identities)?
        }
    };

    let final_envelope = verify_result(identities, &ciphertext, &desired, entry)?;
    workspace.write_ciphertext(&cipher_path, &ciphertext)?;
    workspace.record_baseline(path, &desired, &final_envelope, &ciphertext)?;
    Ok(SealOutcome::Sealed)
}

fn ensure_sync_ready(
    workspace: &Workspace,
    entry: &ResolvedManifestEntry<'_>,
    desired: &SourceDocument,
    existing_bytes: &[u8],
    existing_envelope: &CiphertextEnvelope,
    remote_doc: Option<&SourceDocument>,
    identities: &[age::pq::Identity],
) -> Result<()> {
    let path = entry.path();
    let cipher_path = entry.ciphertext_path();
    let summary = CipherSummary::from_envelope(existing_envelope);
    let bytes_sha256 = sha256_hex(existing_bytes);
    let index_conflict = workspace.index_conflict_state(&cipher_path)?;
    let baseline = workspace
        .baseline_store()
        .and_then(|store| store.load(path));
    let base_doc = baseline
        .as_ref()
        .and_then(|record| Workspace::decrypt_baseline_doc(record, entry.format(), identities));
    let state = classify_pair(&PairSnapshot {
        plaintext: PlaintextState::Parsed(desired),
        ciphertext: CiphertextState::Valid {
            summary: &summary,
            bytes_sha256: &bytes_sha256,
        },
        index_conflict: index_conflict.as_ref(),
        baseline: baseline.as_ref(),
        decrypted_remote: remote_doc,
        decrypted_base: base_doc.as_ref(),
    });
    if !state.allows_seal(workspace.repository().is_some()) {
        return Err(seal_blocked_error(path, &cipher_path, state));
    }
    Ok(())
}

fn seal_blocked_error(
    path: &ManagedPath,
    cipher_path: &ManagedPath,
    state: PairSyncState,
) -> GitveilError {
    match state {
        PairSyncState::CiphertextConflicted => GitveilError::new(
            ErrorCategory::Conflict,
            format!("{cipher_path} has an unresolved merge conflict; run gitveil resolve first"),
        ),
        PairSyncState::RemoteUpdates | PairSyncState::Diverged => GitveilError::new(
            ErrorCategory::Conflict,
            format!(
                "{cipher_path} has remote changes not yet opened into {path}; \
                 run gitveil open first so remote edits are not overwritten"
            ),
        ),
        PairSyncState::NoBaseline => GitveilError::new(
            ErrorCategory::Conflict,
            format!(
                "{cipher_path} differs from {path} without a synchronized baseline; \
                 run gitveil open first to reconcile"
            ),
        ),
        _ => GitveilError::new(
            ErrorCategory::Conflict,
            format!("{path} cannot be sealed in its current state; run gitveil status"),
        ),
    }
}

fn recipient_drift_error(
    cipher_path: &ManagedPath,
    entry: &ResolvedManifestEntry<'_>,
    drift: RecipientSetDiff,
) -> GitveilError {
    GitveilError::configuration(format!(
        "{cipher_path} recipient set differs from policy {} (add {}, remove {}); \
         data commands never change authorization; run gitveil recipient add or \
         gitveil recipient remove first",
        entry.recipient_policy().name(),
        drift.added,
        drift.removed
    ))
}

/// First-seal policy cross-check: every other existing ciphertext under the
/// same policy must be aligned before a new file is encrypted to it.
fn ensure_policy_ciphertexts_aligned(
    workspace: &Workspace,
    entry: &ResolvedManifestEntry<'_>,
) -> Result<()> {
    for other in workspace.manifest().entries() {
        if other.path() == entry.path()
            || other.recipient_policy() != entry.recipient_policy().name()
        {
            continue;
        }
        let cipher = other.ciphertext_path();
        let Some(bytes) = workspace.read(&cipher)? else {
            continue;
        };
        let envelope = CiphertextEnvelope::parse(&bytes, other.format()).map_err(|error| {
            GitveilError::ciphertext(
                &cipher,
                &format!("cannot verify policy alignment before a first seal: {error}"),
            )
        })?;
        let drift = entry.recipient_policy().diff(envelope.age_recipients());
        if !drift.is_empty() {
            return Err(GitveilError::configuration(format!(
                "policy {} has drifted ciphertext at {cipher} (add {}, remove {}); \
                 run gitveil recipient add or gitveil recipient remove before \
                 sealing new files under this policy",
                entry.recipient_policy().name(),
                drift.added,
                drift.removed
            )));
        }
    }
    Ok(())
}

fn verify_result(
    identities: &[age::pq::Identity],
    ciphertext: &[u8],
    desired: &SourceDocument,
    entry: &ResolvedManifestEntry<'_>,
) -> Result<CiphertextEnvelope> {
    let envelope = CiphertextEnvelope::parse(ciphertext, entry.format())
        .map_err(|error| GitveilError::ciphertext(entry.path(), &error.to_string()))?;
    verify_recipient_policy(&envelope, entry)?;
    let actual = crypto::decrypt_source(identities, ciphertext, entry.format())?;
    if !result_matches(desired, &actual) {
        return Err(GitveilError::new(
            ErrorCategory::Integrity,
            format!(
                "encrypted result does not match desired source at {}",
                entry.path()
            ),
        ));
    }
    actual.render_verified().map_err(|error| {
        GitveilError::new(
            ErrorCategory::Integrity,
            format!(
                "sealed ciphertext cannot be rendered back to valid plaintext at {}: {error}",
                entry.path()
            ),
        )
    })?;
    Ok(envelope)
}

fn verify_recipient_policy(
    envelope: &CiphertextEnvelope,
    entry: &ResolvedManifestEntry<'_>,
) -> Result<()> {
    if entry.recipient_policy().matches(envelope.age_recipients()) {
        return Ok(());
    }
    Err(GitveilError::new(
        ErrorCategory::Integrity,
        format!(
            "encrypted result recipients do not match policy {} at {}",
            entry.recipient_policy().name(),
            entry.path()
        ),
    ))
}
