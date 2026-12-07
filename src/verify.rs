//! `gitveil verify`: read-only history scan.
//!
//! Detects the two irreversible accidents of the standalone architecture:
//! a manifest plaintext path that ever entered a commit tree, and a
//! ciphertext path whose historical blob is not a valid gitveil envelope.
//! Both checks are structural and need no private key.

use std::fmt;

use crate::envelope::{CiphertextEnvelope, is_legacy_v1_sops_envelope};
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::manifest::ManifestEntry;
use crate::path::ManagedPath;
use crate::workspace::Workspace;

mod policy;

use policy::validate_revision_range;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Violation {
    /// The plaintext path was added or modified by this commit.
    PlaintextInHistory { commit: String, path: ManagedPath },
    /// The ciphertext blob at this commit is not a valid envelope.
    InvalidCiphertext {
        commit: String,
        path: ManagedPath,
        reason: String,
    },
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlaintextInHistory { commit, path } => {
                write!(formatter, "{commit}: plaintext {path} entered this commit")
            }
            Self::InvalidCiphertext {
                commit,
                path,
                reason,
            } => write!(
                formatter,
                "{commit}: {path} is not a valid gitveil envelope ({reason})"
            ),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct VerifyReport {
    pub scanned_blobs: usize,
    pub violations: Vec<Violation>,
}

pub(crate) fn verify(workspace: &Workspace, range: Option<&str>) -> Result<VerifyReport> {
    let repository = workspace.require_repository()?;
    if let Some(range) = range {
        validate_revision_range(range)
            .map_err(|error| GitveilError::configuration(error.to_string()))?;
    }
    let mut report = VerifyReport::default();
    for entry in workspace.manifest().entries() {
        scan_plaintext_history(repository, entry, range, &mut report)?;
        scan_ciphertext_history(repository, entry, range, &mut report)?;
    }
    Ok(report)
}

fn scan_plaintext_history(
    repository: &crate::git::Repository,
    entry: &ManifestEntry,
    range: Option<&str>,
    report: &mut VerifyReport,
) -> Result<()> {
    let commits = touching_commits(repository, entry.path(), range)?;
    for (commit, blob) in repository.revision_blobs_batch(&commits, entry.path())? {
        let Some(bytes) = blob else {
            // The commit removed the path; nothing leaked by it.
            continue;
        };
        // Historical commits may contain valid v2 envelopes or legacy v1 SOPS
        // ciphertext blobs from pre-v2 repositories; those are encrypted
        // ciphertext, not plaintext leaks.
        if is_valid_envelope(&bytes) {
            continue;
        }
        report.violations.push(Violation::PlaintextInHistory {
            commit,
            path: entry.path().clone(),
        });
    }
    Ok(())
}

fn is_valid_envelope(bytes: &[u8]) -> bool {
    CiphertextEnvelope::parse_any(bytes).is_ok() || is_legacy_v1_sops_envelope(bytes)
}

fn scan_ciphertext_history(
    repository: &crate::git::Repository,
    entry: &ManifestEntry,
    range: Option<&str>,
    report: &mut VerifyReport,
) -> Result<()> {
    let cipher_path = entry.ciphertext_path();
    let commits = touching_commits(repository, &cipher_path, range)?;
    for (commit, blob) in repository.revision_blobs_batch(&commits, &cipher_path)? {
        let Some(bytes) = blob else {
            // The commit removed the path; nothing to validate.
            continue;
        };
        report.scanned_blobs += 1;
        if is_legacy_v1_sops_envelope(&bytes) {
            // Repositories upgraded from Gitveil 0.1/0.2 carry historical v1 SOPS
            // ciphertext commits. Accept those read-only in history scans while
            // still rejecting fake or plaintext blobs.
            continue;
        }
        let outcome = CiphertextEnvelope::parse_any(&bytes)
            .map_err(|error| error.to_string())
            .and_then(|envelope| {
                if envelope.format() == entry.format() {
                    Ok(())
                } else {
                    Err(format!(
                        "carries format {} but the manifest declares {}",
                        envelope.format(),
                        entry.format()
                    ))
                }
            });
        if let Err(reason) = outcome {
            report.violations.push(Violation::InvalidCiphertext {
                commit,
                path: cipher_path.clone(),
                reason,
            });
        }
    }
    Ok(())
}

/// Lists the commits in the range (default: all refs) that added, modified,
/// or removed the path. A path that ever existed is always touched by at
/// least one commit.
fn touching_commits(
    repository: &crate::git::Repository,
    path: &ManagedPath,
    range: Option<&str>,
) -> Result<Vec<String>> {
    let mut args = vec!["rev-list".to_owned()];
    match range {
        Some(range) => args.push(range.to_owned()),
        None => args.push("--all".to_owned()),
    }
    let output = repository.run_git_literal_path(args, path)?;
    let text = std::str::from_utf8(&output).map_err(|_| {
        GitveilError::new(ErrorCategory::Protocol, "git rev-list output is not UTF-8")
    })?;
    Ok(text.lines().map(str::to_owned).collect())
}
