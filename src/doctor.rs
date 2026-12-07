//! `gitveil doctor`: read-only repository health and security audit.

use std::path::Path;

use serde::Serialize;

use crate::confine;
use crate::envelope::CiphertextEnvelope;
use crate::error::Result;
use crate::git::{IgnoreMatch, Repository};
use crate::identity;
use crate::manifest::Manifest;
use crate::workspace::Workspace;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum CheckSeverity {
    Ok,
    Warning,
    Error,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct DoctorCheck {
    pub name: String,
    pub severity: CheckSeverity,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub(crate) fn has_issues(&self) -> bool {
        self.checks
            .iter()
            .any(|check| check.severity != CheckSeverity::Ok)
    }
}

pub(crate) fn doctor(current: &Path) -> Result<DoctorReport> {
    let workspace = Workspace::discover(current)?;
    let manifest = workspace.manifest();
    let mut checks = vec![
        DoctorCheck {
            name: "manifest".to_owned(),
            severity: CheckSeverity::Ok,
            detail: format!(
                "valid v2 manifest ({} policies, {} managed files)",
                manifest.policy_names().len(),
                manifest.entries().len()
            ),
        },
        check_identity(current),
    ];

    if let Some(repository) = workspace.repository() {
        checks.push(check_git_index(repository, manifest)?);
        checks.push(check_gitignore(repository, manifest)?);
        checks.push(check_policy_trust(&workspace));
    }

    let (perm_check, env_check) = check_workspace_files(&workspace)?;
    checks.push(perm_check);
    checks.push(env_check);
    Ok(DoctorReport { checks })
}

fn check_identity(current: &Path) -> DoctorCheck {
    match identity::recipients(current, None) {
        Ok(recipients) => {
            let fps = recipients
                .iter()
                .map(crate::recipient::AgeRecipient::fingerprint)
                .collect::<Vec<_>>()
                .join(", ");
            DoctorCheck {
                name: "identity".to_owned(),
                severity: CheckSeverity::Ok,
                detail: format!("post-quantum identity available ({fps})"),
            }
        }
        Err(error) if error.to_string().contains("overly permissive mode") => DoctorCheck {
            name: "identity".to_owned(),
            severity: CheckSeverity::Error,
            detail: error.to_string(),
        },
        Err(_) => DoctorCheck {
            name: "identity".to_owned(),
            severity: CheckSeverity::Warning,
            detail: "no post-quantum identity configured; keyless commands only".to_owned(),
        },
    }
}

fn check_git_index(repository: &Repository, manifest: &Manifest) -> Result<DoctorCheck> {
    let plaintext_paths = manifest
        .entries()
        .iter()
        .map(|entry| entry.path().clone())
        .collect::<Vec<_>>();
    let tracked = repository.tracked_paths(&plaintext_paths)?;
    if tracked.is_empty() {
        return Ok(DoctorCheck {
            name: "git-index".to_owned(),
            severity: CheckSeverity::Ok,
            detail: "no managed plaintext paths are tracked in the Git index".to_owned(),
        });
    }
    let mut names: Vec<String> = tracked
        .iter()
        .map(|path| path.as_str().to_owned())
        .collect();
    names.sort();
    Ok(DoctorCheck {
        name: "git-index".to_owned(),
        severity: CheckSeverity::Error,
        detail: format!("tracked plaintext in Git index: {}", names.join(", ")),
    })
}

fn check_gitignore(repository: &Repository, manifest: &Manifest) -> Result<DoctorCheck> {
    let mut all_paths = Vec::with_capacity(manifest.entries().len() * 2);
    for entry in manifest.entries() {
        all_paths.push(entry.path().clone());
        all_paths.push(entry.ciphertext_path());
    }
    let ignores = repository.ignore_matches(&all_paths)?;
    let mut issues = Vec::new();
    for entry in manifest.entries() {
        if !ignores
            .get(entry.path())
            .is_some_and(IgnoreMatch::is_ignored)
        {
            issues.push(format!("{} is not ignored", entry.path()));
        }
        let cipher = entry.ciphertext_path();
        if ignores.get(&cipher).is_some_and(IgnoreMatch::is_ignored) {
            issues.push(format!("{cipher} is unexpectedly ignored"));
        }
    }
    Ok(if issues.is_empty() {
        DoctorCheck {
            name: "gitignore".to_owned(),
            severity: CheckSeverity::Ok,
            detail: "all managed plaintext paths are ignored and ciphertexts are visible"
                .to_owned(),
        }
    } else {
        DoctorCheck {
            name: "gitignore".to_owned(),
            severity: CheckSeverity::Error,
            detail: issues.join("; "),
        }
    })
}

fn check_policy_trust(workspace: &Workspace) -> DoctorCheck {
    let Some(store) = workspace.policy_trust() else {
        return DoctorCheck {
            name: "policy-trust".to_owned(),
            severity: CheckSeverity::Ok,
            detail: "policy trust applies only inside Git repositories".to_owned(),
        };
    };
    let manifest = workspace.manifest();
    let mut untrusted = Vec::new();
    for name in manifest.policy_names() {
        let Some(policy) = manifest.recipient_policy(name) else {
            continue;
        };
        let has_unsealed = manifest
            .entries()
            .iter()
            .filter(|entry| entry.recipient_policy() == name)
            .any(|entry| {
                workspace
                    .read(&entry.ciphertext_path())
                    .ok()
                    .flatten()
                    .is_none()
            });
        if !has_unsealed {
            continue;
        }
        match store.is_approved(policy) {
            Ok(true) => {}
            Ok(false) => untrusted.push(name.as_str().to_owned()),
            Err(error) => {
                return DoctorCheck {
                    name: "policy-trust".to_owned(),
                    severity: CheckSeverity::Error,
                    detail: error.to_string(),
                };
            }
        }
    }
    if untrusted.is_empty() {
        DoctorCheck {
            name: "policy-trust".to_owned(),
            severity: CheckSeverity::Ok,
            detail: "all policies with unsealed entries are locally trusted".to_owned(),
        }
    } else {
        DoctorCheck {
            name: "policy-trust".to_owned(),
            severity: CheckSeverity::Warning,
            detail: format!(
                "untrusted recipient policy for first seal ({}); review .gitveilrc.json and run gitveil policy trust <policy>",
                untrusted.join(", ")
            ),
        }
    }
}

fn check_workspace_files(workspace: &Workspace) -> Result<(DoctorCheck, DoctorCheck)> {
    let manifest = workspace.manifest();
    let mut perm_issues = Vec::new();
    let mut envelope_issues = Vec::new();
    for entry in manifest.entries() {
        if let Some(mode) = confine::file_mode(workspace.root(), entry.path())?
            && mode & 0o077 != 0
        {
            perm_issues.push(format!(
                "{} has mode {:04o} (expected 0600)",
                entry.path(),
                mode
            ));
        }
        let cipher_path = entry.ciphertext_path();
        if let Some(bytes) = workspace.read(&cipher_path)? {
            match CiphertextEnvelope::parse(&bytes, entry.format()) {
                Ok(envelope) => {
                    if let Some(policy) = manifest.recipient_policy(entry.recipient_policy()) {
                        let drift = policy.diff(envelope.age_recipients());
                        if !drift.is_empty() {
                            envelope_issues.push(format!(
                                "{cipher_path} has recipient drift (add {}, remove {})",
                                drift.added, drift.removed
                            ));
                        }
                    }
                }
                Err(error) => {
                    envelope_issues.push(format!("{cipher_path} is corrupt: {error}"));
                }
            }
        }
    }
    let perm_check = if perm_issues.is_empty() {
        DoctorCheck {
            name: "permissions".to_owned(),
            severity: CheckSeverity::Ok,
            detail: "all present plaintext files have owner-only permissions".to_owned(),
        }
    } else {
        DoctorCheck {
            name: "permissions".to_owned(),
            severity: CheckSeverity::Warning,
            detail: perm_issues.join("; "),
        }
    };
    let env_check = if envelope_issues.is_empty() {
        DoctorCheck {
            name: "envelopes".to_owned(),
            severity: CheckSeverity::Ok,
            detail: "all present ciphertext envelopes are valid and aligned with policy".to_owned(),
        }
    } else {
        DoctorCheck {
            name: "envelopes".to_owned(),
            severity: CheckSeverity::Error,
            detail: envelope_issues.join("; "),
        }
    };
    Ok((perm_check, env_check))
}
