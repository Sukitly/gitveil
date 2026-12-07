//! `gitveil policy list | add | remove`: first-class recipient policy CRUD.

use std::path::Path;
use std::time::Duration;

use serde::Serialize;

use crate::error::{GitveilError, Result};
use crate::manifest_document::{
    load_manifest, mutation_repository, publish_if_fresh, serialize_manifest,
};
use crate::recipient::{AgeRecipient, AgeRecipientPolicy, PolicyName};
use crate::runtime::{PrivateRuntime, acquire_lock};
use crate::trust::TrustStore;
use crate::workspace::Workspace;

const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Serialize)]
pub(crate) struct PolicySummary {
    pub name: String,
    pub recipients: Vec<RecipientSummary>,
    pub file_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct RecipientSummary {
    pub fingerprint: String,
    pub recipient: String,
}

pub(crate) fn list(current: &Path) -> Result<Vec<PolicySummary>> {
    let workspace = Workspace::discover(current)?;
    let manifest = workspace.manifest();
    let mut summaries = Vec::new();
    for name in manifest.policy_names() {
        let Some(policy) = manifest.recipient_policy(name) else {
            continue;
        };
        let file_count = manifest
            .entries()
            .iter()
            .filter(|entry| entry.recipient_policy() == name)
            .count();
        let recipients = policy
            .recipients()
            .iter()
            .map(|recipient| RecipientSummary {
                fingerprint: recipient.fingerprint(),
                recipient: recipient.as_str().to_owned(),
            })
            .collect();
        summaries.push(PolicySummary {
            name: name.as_str().to_owned(),
            recipients,
            file_count,
        });
    }
    Ok(summaries)
}

pub(crate) fn add(current: &Path, name: &str, recipients: &[String]) -> Result<PolicySummary> {
    let repository = mutation_repository(current)?;
    let runtime = PrivateRuntime::open(repository.runtime_path().to_path_buf())?;
    let _lock = acquire_lock(&runtime, LOCK_TIMEOUT)?;
    let root = repository.root();
    let (preparation, mut manifest) = load_manifest(root)?;

    let policy_name =
        PolicyName::new(name).map_err(|error| GitveilError::configuration(error.to_string()))?;
    let parsed = recipients
        .iter()
        .enumerate()
        .map(|(index, value)| {
            AgeRecipient::new(value).map_err(|error| {
                GitveilError::configuration(format!(
                    "invalid post-quantum age recipient at index {index}: {error}"
                ))
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let policy = AgeRecipientPolicy::new(policy_name.clone(), parsed)
        .map_err(|error| GitveilError::configuration(error.to_string()))?;
    let summary = PolicySummary {
        name: policy_name.as_str().to_owned(),
        recipients: policy
            .recipients()
            .iter()
            .map(|recipient| RecipientSummary {
                fingerprint: recipient.fingerprint(),
                recipient: recipient.as_str().to_owned(),
            })
            .collect(),
        file_count: 0,
    };
    let approved_policy = policy.clone();
    manifest
        .add_policy(policy)
        .map_err(|error| GitveilError::configuration(error.to_string()))?;
    let candidate = serialize_manifest(&manifest)?;
    publish_if_fresh(root, &preparation, &candidate, "gitveil policy add")?;
    TrustStore::new(repository.runtime_path()).approve(&approved_policy)?;
    Ok(summary)
}

pub(crate) fn remove(current: &Path, name: &str) -> Result<PolicyName> {
    let repository = mutation_repository(current)?;
    let runtime = PrivateRuntime::open(repository.runtime_path().to_path_buf())?;
    let _lock = acquire_lock(&runtime, LOCK_TIMEOUT)?;
    let root = repository.root();
    let (preparation, mut manifest) = load_manifest(root)?;

    let policy_name =
        PolicyName::new(name).map_err(|error| GitveilError::configuration(error.to_string()))?;
    manifest
        .remove_policy(&policy_name)
        .map_err(|error| GitveilError::configuration(error.to_string()))?;
    let candidate = serialize_manifest(&manifest)?;
    publish_if_fresh(root, &preparation, &candidate, "gitveil policy remove")?;
    TrustStore::new(repository.runtime_path()).forget(&policy_name)?;
    Ok(policy_name)
}

/// Explicitly approves an existing manifest policy's current recipient set on
/// this machine for first-time encryption (`gitveil seal`).
pub(crate) fn trust(current: &Path, name: &str) -> Result<PolicySummary> {
    let repository = mutation_repository(current)?;
    let runtime = PrivateRuntime::open(repository.runtime_path().to_path_buf())?;
    let _lock = acquire_lock(&runtime, LOCK_TIMEOUT)?;
    let root = repository.root();
    let (_, manifest) = load_manifest(root)?;

    let policy_name =
        PolicyName::new(name).map_err(|error| GitveilError::configuration(error.to_string()))?;
    let policy = manifest.recipient_policy(&policy_name).ok_or_else(|| {
        GitveilError::configuration(format!(
            "recipient policy {policy_name} is not declared in .gitveilrc.json"
        ))
    })?;
    TrustStore::new(repository.runtime_path()).approve(policy)?;
    let file_count = manifest
        .entries()
        .iter()
        .filter(|entry| entry.recipient_policy() == &policy_name)
        .count();
    Ok(PolicySummary {
        name: policy_name.as_str().to_owned(),
        recipients: policy
            .recipients()
            .iter()
            .map(|recipient| RecipientSummary {
                fingerprint: recipient.fingerprint(),
                recipient: recipient.as_str().to_owned(),
            })
            .collect(),
        file_count,
    })
}
