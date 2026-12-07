//! Unified synchronization state machine for a managed `(plaintext, ciphertext)`
//! pair.
//!
//! `status`, `seal`, `open`, and `resolve` share this pure classification so
//! every command agrees on whether a pair is clean, locally modified, behind
//! remote, diverged, conflicted, or pending `git add`.

use crate::baseline::{BaselineRecord, CipherSummary};
use crate::source::SourceDocument;

/// Snapshot of the plaintext file in the working tree.
pub(crate) enum PlaintextState<'a> {
    Missing,
    ConflictMarkers,
    Parsed(&'a SourceDocument),
}

/// Snapshot of the ciphertext file in the working tree.
pub(crate) enum CiphertextState<'a> {
    Missing,
    ConflictMarkers,
    Valid {
        summary: &'a CipherSummary,
        bytes_sha256: &'a str,
    },
}

/// Snapshot of Git's unmerged index stages for the ciphertext path, if any.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IndexConflictState {
    pub ours_sha256: Option<String>,
    pub theirs_sha256: Option<String>,
}

/// Pure input describing all observations available for one managed pair.
pub(crate) struct PairSnapshot<'a> {
    pub plaintext: PlaintextState<'a>,
    pub ciphertext: CiphertextState<'a>,
    pub index_conflict: Option<&'a IndexConflictState>,
    pub baseline: Option<&'a BaselineRecord>,
    /// Decrypted working-tree ciphertext when an identity is available.
    pub decrypted_remote: Option<&'a SourceDocument>,
    /// Decrypted baseline ciphertext when an identity is available and the
    /// baseline carries its recorded envelope.
    pub decrypted_base: Option<&'a SourceDocument>,
}

/// Canonical synchronization state of a managed pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PairSyncState {
    /// Neither plaintext nor ciphertext exists.
    BothMissing,
    /// Only plaintext exists; ready for initial `gitveil seal`.
    PlaintextOnly,
    /// Only ciphertext exists; ready for `gitveil open`.
    CiphertextOnly,
    /// Git merge conflict markers or unresolved index conflict on ciphertext.
    CiphertextConflicted,
    /// Unresolved conflict markers remain in plaintext; edit then `gitveil seal`.
    PlaintextConflicted,
    /// Index conflict has been resolved in working ciphertext; run `git add`.
    ResolvedPendingAdd,
    /// Plaintext and ciphertext are synchronized.
    Clean,
    /// Plaintext changed since baseline while ciphertext matches baseline.
    LocalEdits,
    /// Ciphertext changed since baseline while plaintext matches baseline.
    RemoteUpdates,
    /// Both plaintext and ciphertext changed since baseline.
    Diverged,
    /// Both files exist and differ (or cannot be compared) with no baseline.
    NoBaseline,
}

impl PairSyncState {
    /// Whether `gitveil seal` may proceed without risking silently overwriting
    /// unsynchronized remote ciphertext changes.
    pub(crate) const fn allows_seal(self, has_git_repo: bool) -> bool {
        match self {
            Self::PlaintextOnly | Self::Clean | Self::LocalEdits | Self::ResolvedPendingAdd => true,
            Self::NoBaseline => !has_git_repo,
            Self::BothMissing
            | Self::CiphertextOnly
            | Self::CiphertextConflicted
            | Self::PlaintextConflicted
            | Self::RemoteUpdates
            | Self::Diverged => false,
        }
    }
}

pub(crate) fn classify_pair(snapshot: &PairSnapshot<'_>) -> PairSyncState {
    if matches!(snapshot.ciphertext, CiphertextState::ConflictMarkers) {
        return PairSyncState::CiphertextConflicted;
    }
    if matches!(snapshot.plaintext, PlaintextState::ConflictMarkers) {
        return PairSyncState::PlaintextConflicted;
    }

    match (&snapshot.plaintext, &snapshot.ciphertext) {
        (PlaintextState::Missing, CiphertextState::Missing) => PairSyncState::BothMissing,
        (PlaintextState::Parsed(_), CiphertextState::Missing) => PairSyncState::PlaintextOnly,
        (PlaintextState::Missing, CiphertextState::Valid { .. }) => {
            if snapshot.index_conflict.is_some() {
                PairSyncState::CiphertextConflicted
            } else {
                PairSyncState::CiphertextOnly
            }
        }
        (
            PlaintextState::Parsed(local),
            CiphertextState::Valid {
                summary,
                bytes_sha256,
            },
        ) => {
            if let Some(conflict) = snapshot.index_conflict {
                return classify_index_conflict(
                    local,
                    bytes_sha256,
                    conflict,
                    snapshot.baseline,
                    snapshot.decrypted_remote,
                );
            }
            classify_normal_pair(
                local,
                summary,
                snapshot.baseline,
                snapshot.decrypted_remote,
                snapshot.decrypted_base,
            )
        }
        _ => unreachable!("handled above"),
    }
}

fn classify_index_conflict(
    local: &SourceDocument,
    working_cipher_sha256: &str,
    conflict: &IndexConflictState,
    baseline: Option<&BaselineRecord>,
    decrypted_remote: Option<&SourceDocument>,
) -> PairSyncState {
    let matches_ours_stage = conflict
        .ours_sha256
        .as_deref()
        .is_some_and(|ours| ours == working_cipher_sha256);

    if matches_ours_stage {
        let user_ran_resolve = baseline
            .and_then(BaselineRecord::pending_conflict)
            .zip(conflict.theirs_sha256.as_deref())
            .is_some_and(|(recorded, theirs)| recorded == theirs);
        if !user_ran_resolve {
            return PairSyncState::CiphertextConflicted;
        }
    }

    // Working ciphertext was already updated by `resolve`/`seal`, or the user
    // resolved conflict markers back to `ours`. Check if local plaintext still
    // has edits not yet sealed into the working ciphertext.
    if let Some(remote) = decrypted_remote {
        return if local.semantic_eq(remote) {
            PairSyncState::ResolvedPendingAdd
        } else {
            PairSyncState::LocalEdits
        };
    }
    if let Some(record) = baseline
        && !record.diff_plain(local).is_empty()
    {
        return PairSyncState::LocalEdits;
    }
    PairSyncState::ResolvedPendingAdd
}

fn classify_normal_pair(
    local: &SourceDocument,
    summary: &CipherSummary,
    baseline: Option<&BaselineRecord>,
    decrypted_remote: Option<&SourceDocument>,
    decrypted_base: Option<&SourceDocument>,
) -> PairSyncState {
    if let Some(remote) = decrypted_remote {
        if local.semantic_eq(remote) {
            return PairSyncState::Clean;
        }
        if let Some(base) = decrypted_base {
            let plain_dirty = !local.semantic_eq(base);
            let remote_dirty = !remote.semantic_eq(base);
            return match (plain_dirty, remote_dirty) {
                (true, false) => PairSyncState::LocalEdits,
                (false, true) => PairSyncState::RemoteUpdates,
                (true, true) | (false, false) => PairSyncState::Diverged,
            };
        }
        if let Some(record) = baseline {
            let plain_dirty = !record.diff_plain(local).is_empty();
            let cipher_dirty = !record.diff_cipher(summary).is_empty();
            return match (plain_dirty, cipher_dirty) {
                (true, false) => PairSyncState::LocalEdits,
                (false, true) => PairSyncState::RemoteUpdates,
                (true, true) | (false, false) => PairSyncState::Diverged,
            };
        }
        return PairSyncState::NoBaseline;
    }

    // Keyless path (e.g. `gitveil status` without an identity loaded).
    let Some(record) = baseline else {
        return PairSyncState::NoBaseline;
    };
    let plain_dirty = !record.diff_plain(local).is_empty();
    let cipher_dirty = !record.diff_cipher(summary).is_empty();
    match (plain_dirty, cipher_dirty) {
        (false, false) => PairSyncState::Clean,
        (true, false) => PairSyncState::LocalEdits,
        (false, true) => PairSyncState::RemoteUpdates,
        (true, true) => PairSyncState::Diverged,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SourceFormat;
    use crate::source::parse;

    fn doc(body: &str) -> SourceDocument {
        parse(SourceFormat::Dotenv, body.as_bytes()).expect("valid fixture")
    }

    fn record(base: &SourceDocument) -> BaselineRecord {
        BaselineRecord::capture(base, &CipherSummary::empty_for_tests(), [7; 32])
    }

    #[test]
    fn keyed_identical_documents_are_clean_even_after_dek_rotation() {
        let base = doc("A=1\n");
        let summary = CipherSummary::empty_for_tests();
        let state = classify_pair(&PairSnapshot {
            plaintext: PlaintextState::Parsed(&base),
            ciphertext: CiphertextState::Valid {
                summary: &summary,
                bytes_sha256: "rotated",
            },
            index_conflict: None,
            baseline: None,
            decrypted_remote: Some(&base),
            decrypted_base: None,
        });
        assert_eq!(state, PairSyncState::Clean);
        assert!(state.allows_seal(true));
    }

    #[test]
    fn keyed_classification_detects_local_remote_and_diverged_precisely() {
        let base = doc("A=1\nB=2\n");
        let local = doc("A=local\nB=2\n");
        let remote = doc("A=1\nB=remote\n");
        let summary = CipherSummary::empty_for_tests();
        let rec = record(&base);

        assert_eq!(
            classify_pair(&PairSnapshot {
                plaintext: PlaintextState::Parsed(&local),
                ciphertext: CiphertextState::Valid {
                    summary: &summary,
                    bytes_sha256: "c1",
                },
                index_conflict: None,
                baseline: Some(&rec),
                decrypted_remote: Some(&base),
                decrypted_base: Some(&base),
            }),
            PairSyncState::LocalEdits
        );

        assert_eq!(
            classify_pair(&PairSnapshot {
                plaintext: PlaintextState::Parsed(&base),
                ciphertext: CiphertextState::Valid {
                    summary: &summary,
                    bytes_sha256: "c2",
                },
                index_conflict: None,
                baseline: Some(&rec),
                decrypted_remote: Some(&remote),
                decrypted_base: Some(&base),
            }),
            PairSyncState::RemoteUpdates
        );

        let diverged = classify_pair(&PairSnapshot {
            plaintext: PlaintextState::Parsed(&local),
            ciphertext: CiphertextState::Valid {
                summary: &summary,
                bytes_sha256: "c2",
            },
            index_conflict: None,
            baseline: Some(&rec),
            decrypted_remote: Some(&remote),
            decrypted_base: Some(&base),
        });
        assert_eq!(diverged, PairSyncState::Diverged);
        assert!(!diverged.allows_seal(true));
    }

    #[test]
    fn post_resolve_conflict_markers_and_manual_ours_resolution_are_classified() {
        let ours = doc("A=ours\n");
        let edited = doc("A=merged\n");
        let summary = CipherSummary::empty_for_tests();
        let conflict = IndexConflictState {
            ours_sha256: Some("ours-sha".to_owned()),
            theirs_sha256: Some("theirs-sha".to_owned()),
        };

        // Before `resolve` runs, working ciphertext matching `ours` without
        // pending_conflict is still a ciphertext conflict.
        assert_eq!(
            classify_pair(&PairSnapshot {
                plaintext: PlaintextState::Parsed(&ours),
                ciphertext: CiphertextState::Valid {
                    summary: &summary,
                    bytes_sha256: "ours-sha",
                },
                index_conflict: Some(&conflict),
                baseline: None,
                decrypted_remote: Some(&ours),
                decrypted_base: None,
            }),
            PairSyncState::CiphertextConflicted
        );

        // After `resolve` records `pending_conflict`, keeping `ours` verbatim
        // transitions to `ResolvedPendingAdd`, and editing to `merged`
        // transitions to `LocalEdits`.
        let rec = record(&ours).with_pending_conflict("theirs-sha".to_owned());
        assert_eq!(
            classify_pair(&PairSnapshot {
                plaintext: PlaintextState::Parsed(&ours),
                ciphertext: CiphertextState::Valid {
                    summary: &summary,
                    bytes_sha256: "ours-sha",
                },
                index_conflict: Some(&conflict),
                baseline: Some(&rec),
                decrypted_remote: Some(&ours),
                decrypted_base: Some(&ours),
            }),
            PairSyncState::ResolvedPendingAdd
        );
        assert_eq!(
            classify_pair(&PairSnapshot {
                plaintext: PlaintextState::Parsed(&edited),
                ciphertext: CiphertextState::Valid {
                    summary: &summary,
                    bytes_sha256: "ours-sha",
                },
                index_conflict: Some(&conflict),
                baseline: Some(&rec),
                decrypted_remote: Some(&ours),
                decrypted_base: Some(&ours),
            }),
            PairSyncState::LocalEdits
        );
    }
}
