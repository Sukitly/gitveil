//! Pure planning for `gitveil open`.
//!
//! Delegates three-way merging to the unified `semantic::merge_documents`
//! engine so `open` and `resolve` share identical nested-key, scalar-literal,
//! and format-layout semantics. When no synchronized base document exists,
//! falls back to a conservative merge that never overwrites local edits.

use indexmap::IndexMap;

use crate::semantic::{DocumentConflict, merge_documents};
use crate::source::{Node, NodePath, SourceDocument};

/// A conflict encountered while merging remote ciphertext into local plaintext.
/// Never carries secret values, only structural paths and reasons.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OpenConflict {
    /// Both local plaintext and remote ciphertext changed this path.
    Key(String),
    /// Local modified this path while remote removed it.
    DeletedRemotely(String),
    /// Local removed this path while remote modified it.
    DeletedLocally(String),
    /// Both sides altered non-key layout (comments, line endings, or structure).
    Layout,
}

impl OpenConflict {
    pub(crate) fn describe(&self) -> String {
        match self {
            Self::Key(path) => format!("key {path} (changed locally and remotely; kept local)"),
            Self::DeletedRemotely(path) => {
                format!("key {path} (changed locally, removed remotely; kept local)")
            }
            Self::DeletedLocally(path) => {
                format!("key {path} (removed locally, changed remotely; kept local)")
            }
            Self::Layout => {
                "file layout (comments or line endings changed on both sides; kept local)"
                    .to_owned()
            }
        }
    }
}

pub(super) struct OpenPlan {
    pub document: SourceDocument,
    pub conflicts: Vec<OpenConflict>,
}

pub(super) fn plan_open(
    local: Option<&SourceDocument>,
    remote: &SourceDocument,
    base: Option<&SourceDocument>,
) -> OpenPlan {
    let Some(local) = local else {
        return OpenPlan {
            document: remote.clone(),
            conflicts: Vec::new(),
        };
    };

    if local.semantic_eq(remote) {
        return OpenPlan {
            document: local.clone(),
            conflicts: Vec::new(),
        };
    }

    if let Some(base) = base {
        if local.semantic_eq(base) {
            return OpenPlan {
                document: remote.clone(),
                conflicts: Vec::new(),
            };
        }
        if remote.semantic_eq(base) {
            return OpenPlan {
                document: local.clone(),
                conflicts: Vec::new(),
            };
        }
        return plan_three_way(base, local, remote);
    }

    plan_conservative(local, remote)
}

fn plan_three_way(
    base: &SourceDocument,
    local: &SourceDocument,
    remote: &SourceDocument,
) -> OpenPlan {
    let merged = merge_documents(base, local, remote);
    let conflicts = merged
        .conflicts
        .iter()
        .map(|conflict| classify_conflict(conflict, local, remote))
        .collect();
    OpenPlan {
        document: merged.ours_merged,
        conflicts,
    }
}

fn classify_conflict(
    conflict: &DocumentConflict,
    local: &SourceDocument,
    remote: &SourceDocument,
) -> OpenConflict {
    match conflict {
        DocumentConflict::Layout => OpenConflict::Layout,
        DocumentConflict::Path(path) => {
            if path.segments().is_empty() {
                return OpenConflict::Key(NodePath::root().to_string());
            }
            let label = path.to_string();
            match (local.root().at_path(path), remote.root().at_path(path)) {
                (Some(_), None) => OpenConflict::DeletedRemotely(label),
                (None, Some(_)) => OpenConflict::DeletedLocally(label),
                _ => OpenConflict::Key(label),
            }
        }
    }
}

/// Without a synchronized base document, never overwrite local values: pull in
/// remote-only keys, keep local-only keys, and report any differing shared key
/// (keeping local).
fn plan_conservative(local: &SourceDocument, remote: &SourceDocument) -> OpenPlan {
    let (Node::Mapping(local_map), Node::Mapping(remote_map)) = (local.root(), remote.root())
    else {
        let conflicts = if local.root() == remote.root() {
            Vec::new()
        } else {
            vec![OpenConflict::Key(NodePath::root().to_string())]
        };
        return OpenPlan {
            document: local.clone(),
            conflicts,
        };
    };

    let mut merged = IndexMap::with_capacity(local_map.len().max(remote_map.len()));
    let mut conflicts = Vec::new();
    for (key, local_value) in local_map {
        if let Some(remote_value) = remote_map.get(key)
            && remote_value != local_value
        {
            conflicts.push(OpenConflict::Key(key.clone()));
        }
        merged.insert(key.clone(), local_value.clone());
    }
    for (key, remote_value) in remote_map {
        if !local_map.contains_key(key) {
            merged.insert(key.clone(), remote_value.clone());
        }
    }
    let layout = local.layout().supplement_dotenv(remote.layout());
    OpenPlan {
        document: SourceDocument::new(local.format(), Node::Mapping(merged), layout),
        conflicts,
    }
}

#[cfg(test)]
mod tests {
    use super::{OpenConflict, plan_open};
    use crate::config::SourceFormat;
    use crate::source::{SourceDocument, parse};

    fn doc(format: SourceFormat, body: &str) -> SourceDocument {
        parse(format, body.as_bytes()).expect("valid test document")
    }

    fn text(document: &SourceDocument) -> String {
        String::from_utf8(document.generate().expect("generate")).expect("utf8")
    }

    #[test]
    fn missing_local_materializes_remote_verbatim() {
        let remote = doc(SourceFormat::Dotenv, "# header\n\nA=1\nB=2\n");
        let plan = plan_open(None, &remote, None);
        assert!(plan.conflicts.is_empty());
        assert_eq!(text(&plan.document), "# header\n\nA=1\nB=2\n");
    }

    #[test]
    fn clean_local_fast_forwards_to_remote() {
        let base = doc(SourceFormat::Dotenv, "A=1\nB=2\n");
        let remote = doc(SourceFormat::Dotenv, "A=1\nB=remote\nC=new\n");
        let plan = plan_open(Some(&base), &remote, Some(&base));
        assert!(plan.conflicts.is_empty());
        assert_eq!(text(&plan.document), "A=1\nB=remote\nC=new\n");
    }

    #[test]
    fn clean_remote_preserves_local_edits() {
        let base = doc(SourceFormat::Dotenv, "A=1\nB=2\n");
        let local = doc(SourceFormat::Dotenv, "A=local\nB=2\n");
        let plan = plan_open(Some(&local), &base, Some(&base));
        assert!(plan.conflicts.is_empty());
        assert_eq!(text(&plan.document), "A=local\nB=2\n");
    }

    #[test]
    fn disjoint_nested_edits_merge_cleanly_in_open() {
        let base = doc(
            SourceFormat::Yaml,
            "# config\ndb:\n  host: base\n  port: 5432\n",
        );
        let local = doc(
            SourceFormat::Yaml,
            "# config\ndb:\n  host: local\n  port: 5432\n",
        );
        let remote = doc(
            SourceFormat::Yaml,
            "# config\ndb:\n  host: base\n  port: 5433\n",
        );
        let plan = plan_open(Some(&local), &remote, Some(&base));
        assert!(plan.conflicts.is_empty());
        let rendered = text(&plan.document);
        assert!(rendered.contains("host: local"));
        assert!(rendered.contains("port: 5433"));
    }

    #[test]
    fn conflicting_key_keeps_local_and_merges_other_keys() {
        let base = doc(SourceFormat::Dotenv, "A=1\nB=2\n");
        let local = doc(SourceFormat::Dotenv, "A=local\nB=2\n");
        let remote = doc(SourceFormat::Dotenv, "A=remote\nB=remote_b\n");
        let plan = plan_open(Some(&local), &remote, Some(&base));
        assert_eq!(plan.conflicts, vec![OpenConflict::Key("A".to_owned())]);
        assert_eq!(text(&plan.document), "A=local\nB=remote_b\n");
    }

    #[test]
    fn remote_delete_of_locally_modified_key_conflicts_and_keeps_local() {
        let base = doc(SourceFormat::Dotenv, "A=1\nB=2\n");
        let local = doc(SourceFormat::Dotenv, "A=local\nB=2\n");
        let remote = doc(SourceFormat::Dotenv, "B=2\n");
        let plan = plan_open(Some(&local), &remote, Some(&base));
        assert_eq!(
            plan.conflicts,
            vec![OpenConflict::DeletedRemotely("A".to_owned())]
        );
        assert_eq!(text(&plan.document), "A=local\nB=2\n");
    }

    #[test]
    fn local_delete_of_remotely_modified_key_conflicts_and_keeps_local() {
        let base = doc(SourceFormat::Dotenv, "A=1\nB=2\n");
        let local = doc(SourceFormat::Dotenv, "B=2\n");
        let remote = doc(SourceFormat::Dotenv, "A=remote\nB=2\n");
        let plan = plan_open(Some(&local), &remote, Some(&base));
        assert_eq!(
            plan.conflicts,
            vec![OpenConflict::DeletedLocally("A".to_owned())]
        );
        assert_eq!(text(&plan.document), "B=2\n");
    }

    #[test]
    fn blank_line_dotenv_header_merges_independently_of_first_key() {
        let base = doc(SourceFormat::Dotenv, "# header\n\nA=1\n");
        let local = doc(SourceFormat::Dotenv, "# header local\n\nA=1\n");
        let remote = doc(SourceFormat::Dotenv, "# header\n\nA=remote\n");
        let plan = plan_open(Some(&local), &remote, Some(&base));
        assert!(plan.conflicts.is_empty());
        assert_eq!(text(&plan.document), "# header local\n\nA=remote\n");
    }

    #[test]
    fn without_baseline_divergent_shared_key_conflicts_conservatively() {
        let local = doc(SourceFormat::Dotenv, "A=local\nB=only_local\n");
        let remote = doc(SourceFormat::Dotenv, "A=remote\nC=only_remote\n");
        let plan = plan_open(Some(&local), &remote, None);
        assert_eq!(plan.conflicts, vec![OpenConflict::Key("A".to_owned())]);
        assert_eq!(
            text(&plan.document),
            "A=local\nB=only_local\nC=only_remote\n"
        );
    }
}
