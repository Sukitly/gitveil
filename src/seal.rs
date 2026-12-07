//! `gitveil seal`: plaintext → incremental post-quantum ciphertext.

use crate::baseline::{BaselineRecord, BaselineStore, CipherSummary};
use crate::crypto;
use crate::envelope::{CiphertextEnvelope, ciphertext_has_conflict_markers};
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::manifest::ResolvedManifestEntry;
use crate::path::ManagedPath;
use crate::recipient::RecipientSetDiff;
use crate::source::{SourceDocument, parse};
use crate::workspace::{Workspace, ensure_plaintext_protected};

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
    let unprotected = workspace.unprotected_plaintext(&entries)?;
    let identities = workspace.identities();
    let store = workspace.baseline_store();
    Ok(entries
        .into_iter()
        .map(|entry| SealReport {
            path: entry.path().clone(),
            result: ensure_plaintext_protected(&unprotected, entry.path()).and_then(|()| {
                seal_entry(workspace, identities.as_deref(), store.as_ref(), &entry)
            }),
        })
        .collect())
}

fn seal_entry(
    workspace: &Workspace,
    identities: std::result::Result<&[age::pq::Identity], &GitveilError>,
    store: Option<&BaselineStore>,
    entry: &ResolvedManifestEntry<'_>,
) -> Result<SealOutcome> {
    let path = entry.path();
    let cipher_path = entry.ciphertext_path();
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
    let baseline_bytes = workspace.read(&cipher_path)?;
    if let Some(bytes) = &baseline_bytes
        && ciphertext_has_conflict_markers(bytes)
    {
        return Err(GitveilError::new(
            ErrorCategory::Conflict,
            format!("{cipher_path} contains merge conflict markers; run gitveil resolve first"),
        ));
    }
    let baseline_envelope = baseline_bytes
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
    // drift fails closed here, keyless, before any decryption or effect.
    // Authorization changes only through `gitveil recipient add/remove`.
    match &baseline_envelope {
        Some(envelope) => {
            let drift = entry.recipient_policy().diff(envelope.age_recipients());
            if !drift.is_empty() {
                return Err(recipient_drift_error(&cipher_path, entry, drift));
            }
        }
        // A first seal has no envelope to anchor authorization, so the
        // policy's other existing ciphertexts serve as the anchor: drift
        // there blocks encrypting new files to a possibly tampered policy.
        None => ensure_policy_ciphertexts_aligned(workspace, entry)?,
    }

    let identities =
        identities.map_err(|error| GitveilError::new(error.category(), error.to_string()))?;

    // The incremental edit path requires decrypting the existing ciphertext,
    // so an unavailable identity fails here without touching any file; seal
    // never blindly rebuilds ciphertext it cannot read.
    let baseline_document = baseline_bytes
        .as_deref()
        .map(|bytes| crypto::decrypt_source(identities, bytes, entry.format()))
        .transpose()?;
    let action = plan_seal(&desired, baseline_document.as_ref());

    let baseline_ciphertext = || {
        baseline_bytes.as_deref().ok_or_else(|| {
            GitveilError::new(
                ErrorCategory::Integrity,
                "seal plan disagrees with baseline presence",
            )
        })
    };
    let ciphertext = match action {
        SealAction::EncryptNew => crypto::encrypt_new(&desired, entry.recipient_policy())?,
        SealAction::PreserveBaseline => {
            // Aligned and semantically unchanged: byte-idempotent.
            update_baseline(store, entry, &desired, baseline_ciphertext()?)?;
            return Ok(SealOutcome::Unchanged);
        }
        SealAction::EditExisting => {
            if let Some(current) = &baseline_document {
                ensure_ciphertext_synced(store, entry, current)?;
            }
            crypto::edit_existing(baseline_ciphertext()?, &desired, identities)?
        }
    };
    verify_result(identities, &ciphertext, &desired, entry)?;
    workspace.write_ciphertext(&cipher_path, &ciphertext)?;
    update_baseline(store, entry, &desired, &ciphertext)?;
    Ok(SealOutcome::Sealed)
}

/// Refuses to overwrite ciphertext content that this workspace never merged.
///
/// The baseline records the ciphertext content at the last `open`, `seal`,
/// `resolve`, or authorization change. When the current ciphertext decrypts
/// to different content (for example after `git pull`), sealing the local
/// plaintext would silently revert those changes, so `open` must merge them
/// first. Re-encryption alone (rotation, rewrap) leaves the content equal and
/// does not block. Without any baseline the ciphertext state is unknown.
fn ensure_ciphertext_synced(
    store: Option<&BaselineStore>,
    entry: &ResolvedManifestEntry<'_>,
    current: &SourceDocument,
) -> Result<()> {
    let Some(store) = store else {
        return Ok(());
    };
    let path = entry.path();
    let cipher_path = entry.ciphertext_path();
    match store.load(path) {
        Some(record) if record.diff_plain(current).is_empty() => Ok(()),
        Some(_) => Err(GitveilError::new(
            ErrorCategory::Conflict,
            format!(
                "{cipher_path} changed since this workspace last synchronized it; \
                 run gitveil open to merge those changes, review, then seal"
            ),
        )),
        None => Err(GitveilError::new(
            ErrorCategory::Conflict,
            format!(
                "no synchronization baseline for {path}; run gitveil open first so \
                 seal cannot overwrite ciphertext changes this workspace has not seen"
            ),
        )),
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
    if let Some(trust) = workspace.trust_store()
        && !trust.is_approved(entry.recipient_policy())
    {
        let policy = entry.recipient_policy().name();
        return Err(GitveilError::configuration(format!(
            "policy {policy} has not been approved on this machine for first-time encryption; \
             editing .gitveilrc.json alone never grants access; inspect its recipients with \
             `gitveil policy list` and run `gitveil policy trust {policy}`"
        )));
    }
    Ok(())
}

fn update_baseline(
    store: Option<&BaselineStore>,
    entry: &ResolvedManifestEntry<'_>,
    desired: &SourceDocument,
    ciphertext: &[u8],
) -> Result<()> {
    let Some(store) = store else {
        return Ok(());
    };
    let envelope = CiphertextEnvelope::parse(ciphertext, entry.format())
        .map_err(|error| GitveilError::ciphertext(entry.path(), &error.to_string()))?;
    let record = BaselineRecord::capture(
        desired,
        &CipherSummary::from_envelope(&envelope),
        BaselineStore::fresh_salt(),
    );
    store.save(entry.path(), &record)
}

fn verify_result(
    identities: &[age::pq::Identity],
    ciphertext: &[u8],
    desired: &SourceDocument,
    entry: &ResolvedManifestEntry<'_>,
) -> Result<()> {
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
    Ok(())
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
