//! `gitveil recipient add` / `gitveil recipient remove`: the only commands
//! that change which recipients can decrypt managed ciphertext.
//!
//! Data commands (`seal`, `resolve`) fail closed on recipient drift; this
//! module is the single authorization entry point. Each command converges
//! envelopes only in its own direction and only for the recipients named on
//! the command line; residual drift against the policy is reported and keeps
//! `seal` fail-closed. The manifest is published before file convergence, so
//! any mid-run failure leaves drift that an idempotent rerun converges.

mod plan;

use std::path::Path;
use std::time::Duration;

use crate::baseline::{BaselineRecord, BaselineStore};
use crate::crypto;
use crate::envelope::CiphertextEnvelope;
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::identity;
use crate::manifest::{Manifest, ManifestEntry, ResolvedManifestEntry};
use crate::manifest_document::{
    load_manifest, mutation_repository, publish_if_fresh, read_optional, select_recipient_policy,
    serialize_manifest,
};
use crate::path::ManagedPath;
use crate::recipient::{AgeRecipient, AgeRecipientPolicy, PolicyName};
use crate::runtime::{PrivateRuntime, acquire_lock};
use crate::source::SourceDocument;
use crate::workspace::write_ciphertext_file;

pub(crate) use plan::{ConvergenceAction, PolicyDelta};
use plan::{FilePlan, FileRecipientFacts, RecipientMutation, plan_authorization};

const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecipientFileOutcome {
    Rewrapped,
    DataKeyRotated,
    /// The named recipients required no change on this envelope.
    NoChangeNeeded,
}

/// One file's committed convergence result plus the residual drift that
/// remains against the policy.
pub(crate) struct FileConvergence {
    pub outcome: RecipientFileOutcome,
    pub pending_additions: Vec<AgeRecipient>,
    pub pending_removals: Vec<AgeRecipient>,
}

pub(crate) struct RecipientFileReport {
    pub path: ManagedPath,
    pub result: Result<FileConvergence>,
}

/// What happened to the manifest document itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ManifestDisposition {
    /// The policy already carried the requested state.
    Unchanged,
    Published,
    /// Nothing was published: every required convergence failed preflight.
    Withheld,
}

pub(crate) struct AuthorizationOutcome {
    pub policy: PolicyName,
    /// Manifest-level effects; the CLI renders them only after publication.
    pub deltas: Vec<PolicyDelta>,
    pub manifest: ManifestDisposition,
    pub reports: Vec<RecipientFileReport>,
}

pub(crate) fn add(
    current: &Path,
    policy: Option<&str>,
    recipients: &[String],
) -> Result<AuthorizationOutcome> {
    authorize(current, policy, recipients, Direction::Add)
}

pub(crate) fn remove(
    current: &Path,
    policy: Option<&str>,
    recipients: &[String],
) -> Result<AuthorizationOutcome> {
    authorize(current, policy, recipients, Direction::Remove)
}

/// Rotates the data encryption key for every aligned ciphertext under the
/// selected policy without modifying recipient membership.
pub(crate) fn rotate(
    current: &Path,
    requested_policy: Option<&str>,
) -> Result<AuthorizationOutcome> {
    let repository = mutation_repository(current)?;
    let runtime = PrivateRuntime::open(repository.runtime_path().to_path_buf())?;
    let _lock = acquire_lock(&runtime, LOCK_TIMEOUT)?;
    let root = repository.root().to_path_buf();
    let store = BaselineStore::new(repository.runtime_path().join("state"));

    let (_manifest_preparation, manifest) = load_manifest(&root)?;
    let policy_name = select_recipient_policy(&manifest, requested_policy, "--policy")?;
    let policy = manifest.recipient_policy(&policy_name).ok_or_else(|| {
        GitveilError::new(
            ErrorCategory::Integrity,
            "selected recipient policy disappeared from the parsed manifest",
        )
    })?;

    let files = collect_policy_files(&root, &manifest, &policy_name)?;
    let mut reports = files.broken;
    let file_plans: Vec<FilePlan> = files
        .facts
        .iter()
        .filter_map(|facts| {
            let envelope = facts.envelope_recipients.as_deref()?;
            let pending_additions = policy
                .recipients()
                .iter()
                .filter(|recipient| !envelope.contains(recipient))
                .cloned()
                .collect();
            let pending_removals = envelope
                .iter()
                .filter(|recipient| !policy.recipients().contains(recipient))
                .cloned()
                .collect();
            // Rotate keeps the envelope's exact current recipient set (never
            // silently grants or revokes recipients).
            Some(FilePlan {
                path: facts.path.clone(),
                action: ConvergenceAction::Rotate,
                target_recipients: envelope.to_vec(),
                pending_additions,
                pending_removals,
            })
        })
        .collect();

    let mut convergences = Vec::new();
    for file_plan in &file_plans {
        let file = files
            .affected
            .iter()
            .find(|file| file.entry.path() == &file_plan.path)
            .ok_or_else(|| {
                GitveilError::new(
                    ErrorCategory::Integrity,
                    format!("rotation plan references unknown file {}", file_plan.path),
                )
            })?;
        convergences.push((file, file_plan));
    }

    let engine = ConvergenceEngine {
        current,
        root: &root,
        store: &store,
        manifest: &manifest,
        policy_name: &policy_name,
    };
    let manifest_disposition = engine.run(convergences, &mut reports, false, || Ok(()))?;
    Ok(AuthorizationOutcome {
        policy: policy_name,
        deltas: Vec::new(),
        manifest: manifest_disposition,
        reports,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    Add,
    Remove,
}

struct AffectedFile<'a> {
    entry: &'a ManifestEntry,
    ciphertext: Vec<u8>,
}

fn authorize(
    current: &Path,
    requested_policy: Option<&str>,
    requested: &[String],
    direction: Direction,
) -> Result<AuthorizationOutcome> {
    let repository = mutation_repository(current)?;
    let runtime = PrivateRuntime::open(repository.runtime_path().to_path_buf())?;
    let _lock = acquire_lock(&runtime, LOCK_TIMEOUT)?;
    let root = repository.root().to_path_buf();
    let store = BaselineStore::new(repository.runtime_path().join("state"));

    let (manifest_preparation, manifest) = load_manifest(&root)?;
    let policy_name = select_recipient_policy(&manifest, requested_policy, "--policy")?;
    let policy = manifest.recipient_policy(&policy_name).ok_or_else(|| {
        GitveilError::new(
            ErrorCategory::Integrity,
            "selected recipient policy disappeared from the parsed manifest",
        )
    })?;

    let files = collect_policy_files(&root, &manifest, &policy_name)?;
    let mut reports = files.broken;

    let parsed = match direction {
        Direction::Add => parse_requested(requested)?,
        Direction::Remove => resolve_removal_selectors(requested, policy, &files.facts)?,
    };

    let mutation = match direction {
        Direction::Add => RecipientMutation::Add(parsed),
        Direction::Remove => RecipientMutation::Remove(parsed),
    };
    let plan = plan_authorization(policy, &mutation, &files.facts)
        .map_err(|rejection| GitveilError::configuration(rejection.to_string()))?;

    let mut candidate = manifest.clone();
    candidate
        .set_policy_recipients(&policy_name, plan.desired_recipients.clone())
        .map_err(|error| GitveilError::new(ErrorCategory::Integrity, error.to_string()))?;
    let candidate_bytes = serialize_manifest(&candidate)?;

    let mut convergences = Vec::new();
    for file_plan in &plan.files {
        if file_plan.action == ConvergenceAction::AlreadyAligned {
            reports.push(RecipientFileReport {
                path: file_plan.path.clone(),
                result: Ok(FileConvergence {
                    outcome: RecipientFileOutcome::NoChangeNeeded,
                    pending_additions: file_plan.pending_additions.clone(),
                    pending_removals: file_plan.pending_removals.clone(),
                }),
            });
            continue;
        }
        let file = files
            .affected
            .iter()
            .find(|file| file.entry.path() == &file_plan.path)
            .ok_or_else(|| {
                GitveilError::new(
                    ErrorCategory::Integrity,
                    format!(
                        "authorization plan references unknown file {}",
                        file_plan.path
                    ),
                )
            })?;
        convergences.push((file, file_plan));
    }

    let trust_store = crate::trust::PolicyTrustStore::new(repository.runtime_path().to_path_buf());
    let prior_policy_approved = trust_store.is_approved(policy)?;

    let engine = ConvergenceEngine {
        current,
        root: &root,
        store: &store,
        manifest: &manifest,
        policy_name: &policy_name,
    };
    let manifest_disposition =
        engine.run(convergences, &mut reports, plan.manifest_changed, || {
            publish_if_fresh(
                &root,
                &manifest_preparation,
                &candidate_bytes,
                "gitveil recipient",
            )
        })?;
    let all_converged = reports.iter().all(|report| {
        matches!(
            &report.result,
            Ok(convergence)
                if convergence.pending_additions.is_empty()
                    && convergence.pending_removals.is_empty()
        )
    });
    if prior_policy_approved
        && all_converged
        && !matches!(manifest_disposition, ManifestDisposition::Withheld)
        && let Some(updated_policy) = candidate.recipient_policy(&policy_name)
    {
        trust_store.approve(updated_policy)?;
    }

    Ok(AuthorizationOutcome {
        policy: policy_name,
        deltas: plan.deltas,
        manifest: manifest_disposition,
        reports,
    })
}

fn parse_requested(requested: &[String]) -> Result<Vec<AgeRecipient>> {
    requested
        .iter()
        .enumerate()
        .map(|(index, value)| {
            AgeRecipient::new(value).map_err(|error| {
                GitveilError::configuration(format!(
                    "invalid post-quantum age recipient at index {index}: {error}"
                ))
            })
        })
        .collect()
}

/// Resolves removal selectors: accepts either full canonical `age1pq1...`
/// recipients or short `fp:<16-hex>` fingerprints matching any known policy or
/// ciphertext recipient.
fn resolve_removal_selectors(
    requested: &[String],
    policy: &AgeRecipientPolicy,
    files: &[FileRecipientFacts],
) -> Result<Vec<AgeRecipient>> {
    let mut known: Vec<AgeRecipient> = policy.recipients().to_vec();
    for facts in files {
        if let Some(envelope) = &facts.envelope_recipients {
            for recipient in envelope {
                if !known.contains(recipient) {
                    known.push(recipient.clone());
                }
            }
        }
    }
    requested
        .iter()
        .enumerate()
        .map(|(index, selector)| {
            if selector.starts_with("fp:") {
                let matches: Vec<&AgeRecipient> = known
                    .iter()
                    .filter(|recipient| recipient.matches_selector(selector))
                    .collect();
                return match matches.as_slice() {
                    [only] => Ok((*only).clone()),
                    [] => Err(GitveilError::configuration(format!(
                        "fingerprint {selector} does not match any recipient in the policy or managed ciphertext"
                    ))),
                    _ => Err(GitveilError::configuration(format!(
                        "fingerprint {selector} is ambiguous; pass the full age1pq1... recipient"
                    ))),
                };
            }
            AgeRecipient::new(selector).map_err(|error| {
                GitveilError::configuration(format!(
                    "invalid post-quantum age recipient at index {index}: {error}"
                ))
            })
        })
        .collect()
}

struct PolicyFiles<'a> {
    facts: Vec<FileRecipientFacts>,
    affected: Vec<AffectedFile<'a>>,
    broken: Vec<RecipientFileReport>,
}

fn collect_policy_files<'a>(
    root: &Path,
    manifest: &'a Manifest,
    policy_name: &PolicyName,
) -> Result<PolicyFiles<'a>> {
    let mut files = PolicyFiles {
        facts: Vec::new(),
        affected: Vec::new(),
        broken: Vec::new(),
    };
    for entry in manifest.entries() {
        if entry.recipient_policy() != policy_name {
            continue;
        }
        let cipher_path = entry.ciphertext_path();
        match read_optional(root, &cipher_path)? {
            None => files.facts.push(FileRecipientFacts {
                path: entry.path().clone(),
                envelope_recipients: None,
            }),
            Some(bytes) => match CiphertextEnvelope::parse(&bytes, entry.format()) {
                Ok(envelope) => {
                    files.facts.push(FileRecipientFacts {
                        path: entry.path().clone(),
                        envelope_recipients: Some(envelope.age_recipients().to_vec()),
                    });
                    files.affected.push(AffectedFile {
                        entry,
                        ciphertext: bytes,
                    });
                }
                Err(error) => files.broken.push(RecipientFileReport {
                    path: entry.path().clone(),
                    result: Err(GitveilError::ciphertext(&cipher_path, &error.to_string())),
                }),
            },
        }
    }
    Ok(files)
}

struct ConvergenceEngine<'a> {
    current: &'a Path,
    root: &'a Path,
    store: &'a BaselineStore,
    manifest: &'a Manifest,
    policy_name: &'a PolicyName,
}

impl ConvergenceEngine<'_> {
    fn run(
        &self,
        convergences: Vec<(&AffectedFile<'_>, &FilePlan)>,
        reports: &mut Vec<RecipientFileReport>,
        manifest_changed: bool,
        publish: impl FnOnce() -> Result<()>,
    ) -> Result<ManifestDisposition> {
        let disposition = |published: bool| {
            if published {
                ManifestDisposition::Published
            } else {
                ManifestDisposition::Unchanged
            }
        };
        if convergences.is_empty() {
            if manifest_changed {
                publish()?;
            }
            return Ok(disposition(manifest_changed));
        }
        let identities = match identity::load_identities(self.current, None) {
            Ok(identities) => identities,
            Err(error) => {
                for (file, _) in convergences {
                    reports.push(RecipientFileReport {
                        path: file.entry.path().clone(),
                        result: Err(GitveilError::new(error.category(), error.to_string())),
                    });
                }
                return Ok(ManifestDisposition::Withheld);
            }
        };

        // Preflight: prove the current envelopes are decryptable before any
        // publication. When nothing can be decrypted (no identity, or every
        // file failed) the manifest is withheld and nothing changes.
        let mut ready = Vec::new();
        let mut failures = Vec::new();
        for (file, file_plan) in convergences {
            let resolved = self.manifest.resolve_entry(file.entry).ok_or_else(|| {
                GitveilError::new(
                    ErrorCategory::Integrity,
                    format!(
                        "manifest entry {} lost its recipient policy",
                        file.entry.path()
                    ),
                )
            })?;
            match crypto::decrypt_source(&identities, &file.ciphertext, resolved.format()) {
                Ok(document) => ready.push((file, file_plan, resolved, document)),
                Err(error) => failures.push(RecipientFileReport {
                    path: file.entry.path().clone(),
                    result: Err(error),
                }),
            }
        }
        if ready.is_empty() {
            reports.extend(failures);
            return Ok(ManifestDisposition::Withheld);
        }

        if manifest_changed {
            publish()?;
        }

        for (file, file_plan, resolved, document) in ready {
            let result = self
                .converge_file(
                    &identities,
                    &resolved,
                    &file.ciphertext,
                    &document,
                    file_plan,
                )
                .map(|outcome| FileConvergence {
                    outcome,
                    pending_additions: file_plan.pending_additions.clone(),
                    pending_removals: file_plan.pending_removals.clone(),
                });
            reports.push(RecipientFileReport {
                path: file.entry.path().clone(),
                result,
            });
        }
        reports.extend(failures);
        Ok(disposition(manifest_changed))
    }

    fn converge_file(
        &self,
        identities: &[age::pq::Identity],
        resolved: &ResolvedManifestEntry<'_>,
        ciphertext: &[u8],
        document: &SourceDocument,
        file_plan: &FilePlan,
    ) -> Result<RecipientFileOutcome> {
        let path = resolved.path();
        let cipher_path = resolved.ciphertext_path();
        let target = AgeRecipientPolicy::new(
            self.policy_name.clone(),
            file_plan.target_recipients.clone(),
        )
        .map_err(|error| {
            GitveilError::new(
                ErrorCategory::Integrity,
                format!("authorization plan produced an invalid target set: {error}"),
            )
        })?;
        let (converged, outcome) = match file_plan.action {
            ConvergenceAction::AlreadyAligned => {
                return Ok(RecipientFileOutcome::NoChangeNeeded);
            }
            ConvergenceAction::Rewrap => {
                let rewrapped = crypto::rewrap(ciphertext, resolved.format(), &target, identities)?;
                verify_rewrap(ciphertext, &rewrapped, resolved, &target)?;
                (rewrapped, RecipientFileOutcome::Rewrapped)
            }
            ConvergenceAction::Rotate => {
                let rotated = crypto::rotate(ciphertext, resolved.format(), &target, identities)?;
                let envelope = CiphertextEnvelope::parse(&rotated, resolved.format())
                    .map_err(|error| GitveilError::ciphertext(path, &error.to_string()))?;
                verify_target_recipients(&envelope, &target, path)?;
                (rotated, RecipientFileOutcome::DataKeyRotated)
            }
        };
        write_ciphertext_file(self.root, &cipher_path, &converged)?;
        let record = BaselineRecord::capture(document, &converged, BaselineStore::fresh_salt())
            .map_err(|error| GitveilError::new(ErrorCategory::Integrity, error.to_string()))?;
        self.store.save(path, &record)?;
        Ok(outcome)
    }
}

/// Verifies a rewrap changed only the wrapped data key: the recipient set
/// is exactly the per-file target and every encrypted leaf stayed
/// byte-for-byte stable.
fn verify_rewrap(
    before: &[u8],
    after: &[u8],
    resolved: &ResolvedManifestEntry<'_>,
    target: &AgeRecipientPolicy,
) -> Result<()> {
    let path = resolved.path();
    let before = CiphertextEnvelope::parse(before, resolved.format())
        .map_err(|error| GitveilError::ciphertext(path, &error.to_string()))?;
    let after = CiphertextEnvelope::parse(after, resolved.format())
        .map_err(|error| GitveilError::ciphertext(path, &error.to_string()))?;
    verify_target_recipients(&after, target, path)?;
    if before.leaf_ciphertexts() != after.leaf_ciphertexts()
        || before.layout_ciphertext() != after.layout_ciphertext()
        || before.mac() != after.mac()
    {
        return Err(GitveilError::new(
            ErrorCategory::Integrity,
            format!("recipient rewrap changed encrypted data at {path}"),
        ));
    }
    Ok(())
}

fn verify_target_recipients(
    envelope: &CiphertextEnvelope,
    target: &AgeRecipientPolicy,
    path: &ManagedPath,
) -> Result<()> {
    if target.matches(envelope.age_recipients()) {
        return Ok(());
    }
    Err(GitveilError::new(
        ErrorCategory::Integrity,
        format!("result recipients do not match the authorized target set at {path}"),
    ))
}
