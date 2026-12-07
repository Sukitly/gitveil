//! `gitveil status`: keyless, direction-aware data and recipient drift per
//! managed pair, driven by the unified `sync::classify_pair` state machine.

use std::fmt;

use crate::baseline::{BaselineDiff, BaselineRecord, CipherSummary};
use crate::envelope::{CiphertextEnvelope, ciphertext_has_conflict_markers};
use crate::error::Result;
use crate::manifest::ResolvedManifestEntry;
use crate::path::ManagedPath;
use crate::recipient::RecipientSetDiff;
use crate::source::{SourceDocument, SourceError, parse};
use crate::sync::{CiphertextState, PairSnapshot, PairSyncState, PlaintextState, classify_pair};
use crate::workspace::{Workspace, sha256_hex};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PairDataStatus {
    Clean,
    /// Plaintext is ahead of the ciphertext: run `seal`.
    LocalEdits(BaselineDiff),
    /// Ciphertext is ahead of the plaintext: run `open`.
    Behind(BaselineDiff),
    /// Both sides changed since the last sync.
    Diverged {
        local: BaselineDiff,
        remote: BaselineDiff,
    },
    /// No baseline: only key-set differences are observable without a key.
    Differs {
        keys: Vec<String>,
    },
    /// No baseline and identical key sets: value drift is not observable
    /// without a key.
    Unknown,
    /// Merge conflict markers in the ciphertext or an unmerged index entry.
    Conflicted,
    /// Conflict markers were written to the plaintext awaiting manual edits and `seal`.
    PlaintextConflicted(ManagedPath),
    /// Conflict was resolved in the working tree; the index still awaits `git add`.
    ResolvedPendingAdd(ManagedPath),
    PlaintextMissing,
    CiphertextMissing,
    /// Neither side of the pair exists yet.
    Missing,
    /// A side exists but cannot be parsed.
    Corrupt(String),
}

impl fmt::Display for PairDataStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Clean => formatter.write_str("clean"),
            Self::LocalEdits(diff) => {
                write!(
                    formatter,
                    "local edits ({}); run gitveil seal",
                    render(diff)
                )
            }
            Self::Behind(diff) => {
                write!(
                    formatter,
                    "ciphertext updated ({}); run gitveil open",
                    render(diff)
                )
            }
            Self::Diverged { local, remote } => write!(
                formatter,
                "diverged (local: {}; remote: {}); run gitveil open, review, then seal",
                render(local),
                render(remote)
            ),
            Self::Differs { keys } => write!(
                formatter,
                "differs without a baseline (keys: {}); run gitveil open to reconcile",
                keys.join(", ")
            ),
            Self::Unknown => formatter.write_str("no baseline; run gitveil open to establish one"),
            Self::Conflicted => formatter.write_str("merge conflict; run gitveil resolve"),
            Self::PlaintextConflicted(plain_path) => write!(
                formatter,
                "conflict markers in plaintext; edit {plain_path} and run gitveil seal {plain_path}"
            ),
            Self::ResolvedPendingAdd(cipher_path) => {
                write!(formatter, "resolved; run git add {cipher_path}")
            }
            Self::PlaintextMissing => formatter.write_str("plaintext missing; run gitveil open"),
            Self::CiphertextMissing => formatter.write_str("ciphertext missing; run gitveil seal"),
            Self::Missing => formatter.write_str("neither file exists yet"),
            Self::Corrupt(reason) => write!(formatter, "corrupt: {reason}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RecipientStatus {
    Aligned,
    Drift {
        policy: String,
        diff: RecipientSetDiff,
    },
    /// Recipient metadata cannot exist when ciphertext is missing or cannot
    /// be inspected because a higher-priority pair state applies.
    NotApplicable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PairStatus {
    data: PairDataStatus,
    recipients: RecipientStatus,
}

impl PairStatus {
    pub(crate) const fn new(data: PairDataStatus, recipients: RecipientStatus) -> Self {
        Self { data, recipients }
    }

    pub(crate) const fn is_clean(&self) -> bool {
        matches!(self.data, PairDataStatus::Clean)
            && matches!(self.recipients, RecipientStatus::Aligned)
    }

    pub(crate) const fn is_bad(&self) -> bool {
        matches!(
            self.data,
            PairDataStatus::Conflicted
                | PairDataStatus::PlaintextConflicted(_)
                | PairDataStatus::Corrupt(_)
        )
    }
}

impl fmt::Display for PairStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.data)?;
        if let RecipientStatus::Drift { policy, diff } = &self.recipients {
            let action = if diff.removed > 0 && diff.added > 0 {
                "run gitveil recipient add and gitveil recipient remove (removal rotates the file data key)"
            } else if diff.removed > 0 {
                "run gitveil recipient remove (rotates the file data key)"
            } else {
                "run gitveil recipient add"
            };
            write!(
                formatter,
                "; recipient drift (policy {policy}; add {}; remove {}); {action}",
                diff.added, diff.removed
            )?;
        }
        Ok(())
    }
}

fn render(diff: &BaselineDiff) -> String {
    let mut parts = Vec::new();
    if !diff.changed.is_empty() {
        parts.push(format!("changed {}", diff.changed.join(", ")));
    }
    if !diff.added.is_empty() {
        parts.push(format!("added {}", diff.added.join(", ")));
    }
    if !diff.removed.is_empty() {
        parts.push(format!("removed {}", diff.removed.join(", ")));
    }
    if diff.layout_changed {
        parts.push("layout".to_owned());
    }
    if parts.is_empty() {
        parts.push("no observable change".to_owned());
    }
    parts.join("; ")
}

pub(crate) struct StatusReport {
    pub path: ManagedPath,
    pub result: Result<PairStatus>,
}

pub(crate) fn status(
    workspace: &Workspace,
    paths: &[String],
    profile: Option<&str>,
) -> Result<Vec<StatusReport>> {
    let entries = workspace.entries(paths, profile)?;
    let cipher_paths = entries
        .iter()
        .map(ResolvedManifestEntry::ciphertext_path)
        .collect::<Vec<_>>();
    let unmerged = workspace
        .repository()
        .map(|repository| repository.unmerged_paths(&cipher_paths))
        .transpose()?
        .unwrap_or_default();
    Ok(entries
        .into_iter()
        .map(|entry| StatusReport {
            path: entry.path().clone(),
            result: status_entry(workspace, &unmerged, &entry),
        })
        .collect())
}

enum CipherObservation {
    Missing,
    ConflictMarkers,
    Valid {
        summary: CipherSummary,
        bytes_sha256: String,
    },
}

enum PlainObservation {
    Missing,
    ConflictMarkers,
    Parsed(SourceDocument),
}

fn status_entry(
    workspace: &Workspace,
    unmerged: &std::collections::HashSet<ManagedPath>,
    entry: &ResolvedManifestEntry<'_>,
) -> Result<PairStatus> {
    let path = entry.path();
    let cipher_path = entry.ciphertext_path();
    let plaintext = workspace.read(path)?;
    let ciphertext = workspace.read(&cipher_path)?;
    let index_conflict = if unmerged.contains(&cipher_path) {
        Some(workspace.index_conflict_stages(&cipher_path)?)
    } else {
        None
    };

    let (cipher_obs, recipients) = match ciphertext.as_deref() {
        None => (CipherObservation::Missing, RecipientStatus::NotApplicable),
        Some(bytes) if ciphertext_has_conflict_markers(bytes) => (
            CipherObservation::ConflictMarkers,
            RecipientStatus::NotApplicable,
        ),
        Some(bytes) => match CiphertextEnvelope::parse(bytes, entry.format()) {
            Ok(envelope) => {
                let diff = entry.recipient_policy().diff(envelope.age_recipients());
                let recipients = if diff.is_empty() {
                    RecipientStatus::Aligned
                } else {
                    RecipientStatus::Drift {
                        policy: entry.recipient_policy().name().as_str().to_owned(),
                        diff,
                    }
                };
                (
                    CipherObservation::Valid {
                        summary: CipherSummary::from_envelope(&envelope),
                        bytes_sha256: sha256_hex(bytes),
                    },
                    recipients,
                )
            }
            Err(error) => {
                if index_conflict.is_some() {
                    return Ok(not_applicable(PairDataStatus::Conflicted));
                }
                return Ok(not_applicable(PairDataStatus::Corrupt(format!(
                    "{cipher_path}: {error}"
                ))));
            }
        },
    };

    let plain_obs = match plaintext.as_deref() {
        None => PlainObservation::Missing,
        Some(_) if matches!(cipher_obs, CipherObservation::Missing) => {
            return Ok(not_applicable(PairDataStatus::CiphertextMissing));
        }
        Some(bytes) => match parse(entry.format(), bytes) {
            Ok(document) => PlainObservation::Parsed(document),
            Err(SourceError::ConflictMarkers { .. }) => PlainObservation::ConflictMarkers,
            Err(error) => {
                if index_conflict.is_some()
                    || matches!(cipher_obs, CipherObservation::ConflictMarkers)
                {
                    return Ok(PairStatus::new(PairDataStatus::Conflicted, recipients));
                }
                return Ok(PairStatus::new(
                    PairDataStatus::Corrupt(format!("{path}: {error}")),
                    recipients,
                ));
            }
        },
    };

    let baseline = workspace
        .baseline_store()
        .and_then(|store| store.load(path));
    let data = render_sync_state(
        path,
        cipher_path,
        &plain_obs,
        &cipher_obs,
        index_conflict.as_ref(),
        baseline.as_ref(),
    );
    Ok(PairStatus::new(data, recipients))
}

fn render_sync_state(
    path: &ManagedPath,
    cipher_path: ManagedPath,
    plain_obs: &PlainObservation,
    cipher_obs: &CipherObservation,
    index_conflict: Option<&crate::sync::IndexConflictState>,
    baseline: Option<&BaselineRecord>,
) -> PairDataStatus {
    let plaintext_state = match plain_obs {
        PlainObservation::Missing => PlaintextState::Missing,
        PlainObservation::ConflictMarkers => PlaintextState::ConflictMarkers,
        PlainObservation::Parsed(doc) => PlaintextState::Parsed(doc),
    };
    let ciphertext_state = match cipher_obs {
        CipherObservation::Missing => CiphertextState::Missing,
        CipherObservation::ConflictMarkers => CiphertextState::ConflictMarkers,
        CipherObservation::Valid {
            summary,
            bytes_sha256,
        } => CiphertextState::Valid {
            summary,
            bytes_sha256,
        },
    };
    let state = classify_pair(&PairSnapshot {
        plaintext: plaintext_state,
        ciphertext: ciphertext_state,
        index_conflict,
        baseline,
        decrypted_remote: None,
        decrypted_base: None,
    });
    let local_opt = match plain_obs {
        PlainObservation::Parsed(doc) => Some(doc),
        _ => None,
    };
    let summary_opt = match cipher_obs {
        CipherObservation::Valid { summary, .. } => Some(summary),
        _ => None,
    };

    match state {
        PairSyncState::Clean => PairDataStatus::Clean,
        PairSyncState::LocalEdits => PairDataStatus::LocalEdits(
            baseline
                .zip(local_opt)
                .map_or_default(|(record, local)| record.diff_plain(local)),
        ),
        PairSyncState::RemoteUpdates => PairDataStatus::Behind(
            baseline
                .zip(summary_opt)
                .map_or_default(|(record, summary)| record.diff_cipher(summary)),
        ),
        PairSyncState::Diverged => {
            let local = baseline
                .zip(local_opt)
                .map_or_default(|(record, local)| record.diff_plain(local));
            let remote = baseline
                .zip(summary_opt)
                .map_or_default(|(record, summary)| record.diff_cipher(summary));
            PairDataStatus::Diverged { local, remote }
        }
        PairSyncState::CiphertextConflicted => PairDataStatus::Conflicted,
        PairSyncState::PlaintextConflicted => PairDataStatus::PlaintextConflicted(path.clone()),
        PairSyncState::ResolvedPendingAdd => PairDataStatus::ResolvedPendingAdd(cipher_path),
        PairSyncState::NoBaseline => match (local_opt, summary_opt) {
            (Some(local), Some(summary)) => keyless_status(local, summary),
            _ => PairDataStatus::Unknown,
        },
        PairSyncState::BothMissing => PairDataStatus::Missing,
        PairSyncState::PlaintextOnly => PairDataStatus::CiphertextMissing,
        PairSyncState::CiphertextOnly => PairDataStatus::PlaintextMissing,
    }
}

const fn not_applicable(data: PairDataStatus) -> PairStatus {
    PairStatus::new(data, RecipientStatus::NotApplicable)
}

/// Without a baseline and without a key, only the key sets are comparable.
fn keyless_status(local: &SourceDocument, summary: &CipherSummary) -> PairDataStatus {
    let local_keys: Vec<String> = local.root().mapping_keys().map_or_else(
        || vec![BaselineRecord::ROOT_UNIT.to_owned()],
        |keys| keys.into_iter().map(str::to_owned).collect(),
    );
    let remote_keys: Vec<String> = summary.unit_names().map(str::to_owned).collect();
    let mut differing: Vec<String> = local_keys
        .iter()
        .filter(|key| !remote_keys.contains(key))
        .chain(remote_keys.iter().filter(|key| !local_keys.contains(key)))
        .cloned()
        .collect();
    differing.dedup();
    if differing.is_empty() {
        PairDataStatus::Unknown
    } else {
        PairDataStatus::Differs { keys: differing }
    }
}
