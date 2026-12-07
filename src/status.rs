//! `gitveil status`: keyless, direction-aware data and recipient drift per managed pair.

use std::fmt;

use crate::baseline::{BaselineDiff, BaselineRecord, CipherSummary};
use crate::crypto;
use crate::envelope::{CiphertextEnvelope, ciphertext_has_conflict_markers};
use crate::error::Result;
use crate::manifest::ResolvedManifestEntry;
use crate::path::ManagedPath;
use crate::recipient::RecipientSetDiff;
use crate::source::{SourceDocument, SourceError, parse};
use crate::workspace::Workspace;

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
            // Data commands fail closed on drift; only the authorization
            // commands converge it, and a removal rotates the data key.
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
    let store = workspace.baseline_store();
    // Status stays keyless; an available identity only sharpens the remote
    // side from "ciphertext tokens changed" to "content changed".
    let identities = workspace.identities().ok();
    let context = StatusContext {
        workspace,
        store: store.as_ref(),
        identities: identities.as_deref(),
        unmerged: &unmerged,
    };
    Ok(entries
        .into_iter()
        .map(|entry| StatusReport {
            path: entry.path().clone(),
            result: status_entry(&context, &entry),
        })
        .collect())
}

struct StatusContext<'a> {
    workspace: &'a Workspace,
    store: Option<&'a crate::baseline::BaselineStore>,
    identities: Option<&'a [age::pq::Identity]>,
    unmerged: &'a std::collections::HashSet<ManagedPath>,
}

fn status_entry(
    context: &StatusContext<'_>,
    entry: &ResolvedManifestEntry<'_>,
) -> Result<PairStatus> {
    let workspace = context.workspace;
    let unmerged = context.unmerged;
    let cipher_path = entry.ciphertext_path();
    let plaintext = workspace.read(entry.path())?;
    let ciphertext = workspace.read(&cipher_path)?;
    let (plaintext, ciphertext) = match (plaintext, ciphertext) {
        (None, None) => return Ok(not_applicable(PairDataStatus::Missing)),
        (Some(_), None) => return Ok(not_applicable(PairDataStatus::CiphertextMissing)),
        (plaintext, Some(ciphertext)) => (plaintext, ciphertext),
    };
    if ciphertext_has_conflict_markers(&ciphertext) {
        return Ok(not_applicable(PairDataStatus::Conflicted));
    }
    let index_conflicted = unmerged.contains(&cipher_path);
    let envelope = match CiphertextEnvelope::parse(&ciphertext, entry.format()) {
        Ok(envelope) => envelope,
        Err(error) => {
            if index_conflicted {
                return Ok(not_applicable(PairDataStatus::Conflicted));
            }
            return Ok(not_applicable(PairDataStatus::Corrupt(format!(
                "{cipher_path}: {error}"
            ))));
        }
    };
    let recipients = {
        let diff = entry.recipient_policy().diff(envelope.age_recipients());
        if diff.is_empty() {
            RecipientStatus::Aligned
        } else {
            RecipientStatus::Drift {
                policy: entry.recipient_policy().name().as_str().to_owned(),
                diff,
            }
        }
    };
    let Some(plaintext) = plaintext else {
        if index_conflicted {
            return Ok(PairStatus::new(PairDataStatus::Conflicted, recipients));
        }
        return Ok(PairStatus::new(
            PairDataStatus::PlaintextMissing,
            recipients,
        ));
    };
    let local = match parse(entry.format(), &plaintext) {
        Ok(document) => document,
        Err(SourceError::ConflictMarkers { .. }) => {
            return Ok(PairStatus::new(
                PairDataStatus::PlaintextConflicted(entry.path().clone()),
                recipients,
            ));
        }
        Err(error) => {
            if index_conflicted {
                return Ok(PairStatus::new(PairDataStatus::Conflicted, recipients));
            }
            return Ok(PairStatus::new(
                PairDataStatus::Corrupt(format!("{}: {error}", entry.path())),
                recipients,
            ));
        }
    };
    let summary = CipherSummary::from_envelope(&envelope);
    let baseline = context.store.and_then(|store| store.load(entry.path()));
    let data = if let Some(baseline) = &baseline {
        let mut remote_diff = baseline.diff_cipher(&summary);
        if !remote_diff.is_empty()
            && let Some(identities) = context.identities
            && let Ok(remote) = crypto::decrypt_source(identities, &ciphertext, entry.format())
        {
            remote_diff = baseline.diff_plain(&remote);
        }
        baseline_status(baseline.diff_plain(&local), remote_diff)
    } else {
        keyless_status(&local, &summary)
    };
    if index_conflicted {
        let data = index_conflict_status(
            workspace,
            &cipher_path,
            &ciphertext,
            baseline.as_ref(),
            data,
        );
        return Ok(PairStatus::new(data, recipients));
    }
    Ok(PairStatus::new(data, recipients))
}

fn index_conflict_status(
    workspace: &Workspace,
    cipher_path: &ManagedPath,
    ciphertext: &[u8],
    baseline: Option<&BaselineRecord>,
    data: PairDataStatus,
) -> PairDataStatus {
    let stage = |number| {
        workspace
            .repository()
            .and_then(|repo| repo.index_blob(cipher_path, number).ok().flatten())
    };
    let ours = stage(2);
    let resolving = stage(3)
        .zip(baseline)
        .is_some_and(|(theirs, baseline)| baseline.is_resolving(&theirs));
    match data {
        // `resolve` merged cleanly, or the user finished editing the
        // conflict document `resolve` wrote: only the index still records
        // the conflict.
        PairDataStatus::Clean
            if resolving || ours.as_ref().is_some_and(|ours| *ours != ciphertext) =>
        {
            PairDataStatus::ResolvedPendingAdd(cipher_path.clone())
        }
        // `resolve` wrote a conflict document and kept the ours ciphertext;
        // the user edited the plaintext and must seal it.
        PairDataStatus::LocalEdits(diff)
            if ours.as_ref().is_some_and(|ours| *ours == ciphertext) =>
        {
            PairDataStatus::LocalEdits(diff)
        }
        _ => PairDataStatus::Conflicted,
    }
}

const fn not_applicable(data: PairDataStatus) -> PairStatus {
    PairStatus::new(data, RecipientStatus::NotApplicable)
}

fn baseline_status(local_diff: BaselineDiff, remote_diff: BaselineDiff) -> PairDataStatus {
    match (local_diff.is_empty(), remote_diff.is_empty()) {
        (true, true) => PairDataStatus::Clean,
        (false, true) => PairDataStatus::LocalEdits(local_diff),
        (true, false) => PairDataStatus::Behind(remote_diff),
        (false, false) => PairDataStatus::Diverged {
            local: local_diff,
            remote: remote_diff,
        },
    }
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
