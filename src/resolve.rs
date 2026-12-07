//! `gitveil resolve`: three-way semantic merge of conflicted ciphertext
//! files using Git index stages 1 (base), 2 (ours), and 3 (theirs).

use crate::baseline::{BaselineRecord, BaselineStore, CipherSummary};
use crate::crypto;
use crate::envelope::CiphertextEnvelope;
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::manifest::ResolvedManifestEntry;
use crate::path::ManagedPath;
use crate::recipient::{AgeRecipient, AgeRecipientPolicy};
use crate::source::{Layout, LineEnding, Node, NodePath, SourceDocument, SourceError, parse};
use crate::workspace::{Workspace, ensure_plaintext_protected};

mod plan;

use plan::{MergePlan, plan_merge};

const MARKER_SIZE: usize = 7;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ResolveOutcome {
    /// Clean three-way merge: working ciphertext and plaintext both hold the
    /// merged result; the user reviews and runs `git add`.
    /// `data_key_rotated` reports that policy-removed recipients were excluded
    /// from the merged content by re-encrypting under a fresh data key;
    /// `recipient_drift` reports pending additions for `gitveil recipient`.
    Resolved {
        data_key_rotated: bool,
        recipient_drift: bool,
    },
    /// Same-key conflicts remain: the plaintext holds a conflict document to
    /// edit, the working ciphertext was normalized to the local (ours) side,
    /// and `gitveil seal` finishes the resolution.
    ConflictWritten(NodePath),
}

pub(crate) struct ResolveReport {
    pub path: ManagedPath,
    pub result: Result<ResolveOutcome>,
}

pub(crate) fn resolve(workspace: &Workspace, paths: &[String]) -> Result<Vec<ResolveReport>> {
    let repository = workspace.require_repository()?;
    let entries = workspace.entries(paths, None)?;
    let _lock = workspace.lock()?;
    let unprotected = workspace.unprotected_plaintext(&entries)?;
    let identities = workspace.identities()?;
    let store = workspace.baseline_store();
    let mut reports = Vec::new();
    for entry in entries {
        let cipher_path = entry.ciphertext_path();
        let ours = repository.index_blob(&cipher_path, 2)?;
        let theirs = repository.index_blob(&cipher_path, 3)?;
        let (Some(ours), Some(theirs)) = (ours, theirs) else {
            continue;
        };
        let base = repository.index_blob(&cipher_path, 1)?;
        reports.push(ResolveReport {
            path: entry.path().clone(),
            result: ensure_plaintext_protected(&unprotected, entry.path()).and_then(|()| {
                resolve_entry(
                    workspace,
                    &identities,
                    store.as_ref(),
                    &entry,
                    base.as_deref(),
                    &ours,
                    &theirs,
                )
            }),
        });
    }
    if reports.is_empty() {
        return Err(GitveilError::new(
            ErrorCategory::Conflict,
            "no conflicted managed ciphertext in the index; nothing to resolve",
        ));
    }
    Ok(reports)
}

fn resolve_entry(
    workspace: &Workspace,
    identities: &[age::pq::Identity],
    store: Option<&BaselineStore>,
    entry: &ResolvedManifestEntry<'_>,
    base: Option<&[u8]>,
    ours: &[u8],
    theirs: &[u8],
) -> Result<ResolveOutcome> {
    let path = entry.path();
    let cipher_path = entry.ciphertext_path();
    let base_document = match base {
        Some(bytes) => decrypt_stage(identities, bytes, entry, "base")?,
        None => empty_document(entry),
    };
    let ours_document = decrypt_stage(identities, ours, entry, "ours")?;
    ensure_no_unsealed_local_edits(workspace, store, entry, &ours_document)?;
    let theirs_document = decrypt_stage(identities, theirs, entry, "theirs")?;
    match plan_merge(
        &base_document,
        &ours_document,
        &theirs_document,
        MARKER_SIZE,
    )
    .map_err(|error| GitveilError::source(path, entry.format(), &error.to_string()))?
    {
        MergePlan::Merged(merged) => {
            // Encrypt exactly what the plaintext will hold: rendering may
            // normalize the merged layout (for example a reconciled template
            // after concurrent key additions), and the pair must stay in sync.
            let (plaintext, merged) = merged.render_verified().map_err(|error| {
                GitveilError::new(
                    ErrorCategory::Integrity,
                    format!("merged plaintext failed round-trip verification at {path}: {error}"),
                )
            })?;
            // Resolve is a data command: it never extends access. The merged
            // content (which includes theirs-side values) is encrypted to the
            // intersection of the ours-side envelope set and the policy, so a
            // policy-removed recipient never gains the merged values, and no
            // recipient outside the ours envelope is granted anything.
            // Pending additions stay for `gitveil recipient add`.
            let ours_envelope = CiphertextEnvelope::parse(ours, entry.format())
                .map_err(|error| GitveilError::ciphertext(path, &error.to_string()))?;
            let policy_recipients = entry.recipient_policy().recipients();
            let target = ours_envelope
                .age_recipients()
                .iter()
                .filter(|recipient| policy_recipients.contains(recipient))
                .cloned()
                .collect::<Vec<_>>();
            if target.is_empty() {
                return Err(GitveilError::configuration(format!(
                    "no recipient of {cipher_path} remains in policy {}; converge \
                     authorization with gitveil recipient before resolving",
                    entry.recipient_policy().name()
                )));
            }
            let data_key_rotated = target.len() != ours_envelope.age_recipients().len();
            let ciphertext = if data_key_rotated {
                let narrowed = AgeRecipientPolicy::new(
                    entry.recipient_policy().name().clone(),
                    target.clone(),
                )
                .map_err(|error| {
                    GitveilError::new(
                        ErrorCategory::Integrity,
                        format!("narrowed recipient set is invalid at {path}: {error}"),
                    )
                })?;
                crypto::encrypt_new(&merged, &narrowed)?
            } else {
                crypto::edit_existing(ours, &merged, identities)?
            };
            let envelope = CiphertextEnvelope::parse(&ciphertext, entry.format())
                .map_err(|error| GitveilError::ciphertext(path, &error.to_string()))?;
            verify_recipients_exact(&envelope, &target, path)?;
            let verified = crypto::decrypt_source(identities, &ciphertext, entry.format())?;
            if !verified.semantic_eq(&merged) {
                return Err(GitveilError::new(
                    ErrorCategory::Integrity,
                    format!("merge result failed semantic verification at {path}"),
                ));
            }
            workspace.write_ciphertext(&cipher_path, &ciphertext)?;
            workspace.write_plaintext(path, &plaintext)?;
            if let Some(store) = store {
                let record = BaselineRecord::capture(
                    &merged,
                    &CipherSummary::from_envelope(&envelope),
                    BaselineStore::fresh_salt(),
                );
                store.save(path, &record)?;
            }
            let recipient_drift = !entry
                .recipient_policy()
                .diff(envelope.age_recipients())
                .is_empty();
            Ok(ResolveOutcome::Resolved {
                data_key_rotated,
                recipient_drift,
            })
        }
        MergePlan::Conflict {
            path: node,
            document,
        } => {
            workspace.write_ciphertext(&cipher_path, ours)?;
            workspace.write_plaintext(path, document.as_slice())?;
            record_conflict_baseline(store, entry, &ours_document, ours, theirs)?;
            Ok(ResolveOutcome::ConflictWritten(node))
        }
    }
}

fn record_conflict_baseline(
    store: Option<&BaselineStore>,
    entry: &ResolvedManifestEntry<'_>,
    ours_document: &SourceDocument,
    ours: &[u8],
    theirs: &[u8],
) -> Result<()> {
    let Some(store) = store else {
        return Ok(());
    };
    let ours_envelope = CiphertextEnvelope::parse(ours, entry.format())
        .map_err(|error| GitveilError::ciphertext(entry.path(), &error.to_string()))?;
    let record = BaselineRecord::capture(
        ours_document,
        &CipherSummary::from_envelope(&ours_envelope),
        BaselineStore::fresh_salt(),
    )
    .resolving(theirs);
    store.save(entry.path(), &record)
}

fn ensure_no_unsealed_local_edits(
    workspace: &Workspace,
    store: Option<&BaselineStore>,
    entry: &ResolvedManifestEntry<'_>,
    ours: &SourceDocument,
) -> Result<()> {
    let path = entry.path();
    let Some(local_bytes) = workspace.read(path)? else {
        return Ok(());
    };
    let local = parse(entry.format(), &local_bytes).map_err(|error| match error {
        SourceError::ConflictMarkers { .. } => GitveilError::new(
            ErrorCategory::Conflict,
            format!(
                "{path} already contains conflict markers; finish editing and run gitveil seal"
            ),
        ),
        error => GitveilError::new(
            ErrorCategory::Conflict,
            format!(
                "{path} has unsealed local edits that could not be parsed ({error}); \
                 back up or fix local changes before running gitveil resolve"
            ),
        ),
    })?;
    if local.semantic_eq(ours) {
        return Ok(());
    }
    if let Some(baseline) = store.and_then(|store| store.load(path))
        && baseline.diff_plain(&local).is_empty()
    {
        return Ok(());
    }
    Err(GitveilError::new(
        ErrorCategory::Conflict,
        format!(
            "{path} has unsealed local edits; seal, discard, or back up local changes \
             before running gitveil resolve"
        ),
    ))
}

fn verify_recipients_exact(
    envelope: &CiphertextEnvelope,
    target: &[AgeRecipient],
    path: &ManagedPath,
) -> Result<()> {
    let mut actual = envelope
        .age_recipients()
        .iter()
        .map(AgeRecipient::as_str)
        .collect::<Vec<_>>();
    let mut expected = target.iter().map(AgeRecipient::as_str).collect::<Vec<_>>();
    actual.sort_unstable();
    expected.sort_unstable();
    if actual == expected {
        return Ok(());
    }
    Err(GitveilError::new(
        ErrorCategory::Integrity,
        format!("merge produced an envelope outside the narrowed recipient set at {path}"),
    ))
}

fn decrypt_stage(
    identities: &[age::pq::Identity],
    ciphertext: &[u8],
    entry: &ResolvedManifestEntry<'_>,
    stage: &str,
) -> Result<SourceDocument> {
    CiphertextEnvelope::parse(ciphertext, entry.format()).map_err(|error| {
        GitveilError::ciphertext(
            entry.path(),
            &format!("invalid {stage} ciphertext: {error}"),
        )
    })?;
    crypto::decrypt_source(identities, ciphertext, entry.format())
}

fn empty_document(entry: &ResolvedManifestEntry<'_>) -> SourceDocument {
    SourceDocument::new(
        entry.format(),
        Node::Mapping(indexmap::IndexMap::new()),
        Layout::new_for_format(entry.format(), LineEnding::Lf, true),
    )
}
