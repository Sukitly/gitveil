//! Unified three-way semantic document merge shared by `open` and `resolve`.
//!
//! Combines recursive `Node` three-way merging (including nested mappings and
//! scalar `Leaf` formatting literals) with format-aware `Layout` three-way
//! merging (YAML/TOML/JSON templates and dotenv header/per-key/trailing layout).

use crate::config::SourceFormat;
use crate::semantic::merge::merge_partial;
use crate::source::{Layout, Node, NodePath, SourceDocument};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocumentConflict {
    Path(NodePath),
    Layout,
}

impl DocumentConflict {
    pub fn label(&self) -> String {
        match self {
            Self::Path(path) => path.to_string(),
            Self::Layout => "<layout>".to_owned(),
        }
    }
}

pub struct DocumentMerge {
    pub ours_merged: SourceDocument,
    pub theirs_merged: SourceDocument,
    pub conflicts: Vec<DocumentConflict>,
    pub has_root_or_order_conflict: bool,
}

impl DocumentMerge {
    pub fn is_clean(&self) -> bool {
        self.conflicts.is_empty()
    }

    pub fn has_layout_conflict(&self) -> bool {
        self.conflicts
            .iter()
            .any(|conflict| matches!(conflict, DocumentConflict::Layout))
    }
}

/// Three-way merges `ours` and `theirs` relative to `base` across both data
/// (`Node` trees) and presentation (`Layout`).
///
/// Non-conflicting edits at every depth (including nested mappings, non-overlapping
/// template comments, and independent dotenv header/key/trailing entries) are
/// applied into both `ours_merged` and `theirs_merged`. Every conflicting path
/// keeps `ours` in `ours_merged` and `theirs` in `theirs_merged`.
pub fn merge_documents(
    base: &SourceDocument,
    ours: &SourceDocument,
    theirs: &SourceDocument,
) -> DocumentMerge {
    let format = ours.format();
    let mut partial = merge_partial(base.root(), ours.root(), theirs.root());
    let mut layout_merge =
        Layout::merge_three_way_detailed(base.layout(), ours.layout(), theirs.layout());

    let mut conflicts: Vec<DocumentConflict> = partial
        .conflicts
        .iter()
        .map(|conflict| DocumentConflict::Path(conflict.path().clone()))
        .collect();

    if format == SourceFormat::Dotenv {
        reconcile_dotenv_key_units(
            base,
            ours,
            theirs,
            &mut partial.ours_merged,
            &mut partial.theirs_merged,
            &mut layout_merge.ours_layout,
            &mut layout_merge.theirs_layout,
            &layout_merge.dotenv_key_conflicts,
            &mut conflicts,
        );
    }

    if layout_merge.layout_conflict {
        conflicts.push(DocumentConflict::Layout);
    }

    let ours_layout = layout_merge
        .ours_layout
        .supplement_dotenv(&layout_merge.theirs_layout);
    let theirs_layout = layout_merge
        .theirs_layout
        .supplement_dotenv(&layout_merge.ours_layout);

    DocumentMerge {
        ours_merged: SourceDocument::new(format, partial.ours_merged, ours_layout),
        theirs_merged: SourceDocument::new(format, partial.theirs_merged, theirs_layout),
        conflicts,
        has_root_or_order_conflict: partial.has_root_or_order_conflict,
    }
}

/// In dotenv files, a key's value and its attached `DotenvLayout` (directly
/// preceding comments with no blank line, quote style, `export`, inline comment)
/// form one logical unit:
/// - If one side edited a key's value (or deleted the key) while the other side
///   edited that key's attached layout, that key conflicts.
/// - Whenever a key conflicts (on value, layout, or cross-side value/layout),
///   `ours_merged` keeps both `ours`'s value and `ours`'s layout for that key,
///   and `theirs_merged` keeps both `theirs`'s value and `theirs`'s layout.
#[allow(clippy::too_many_arguments)]
fn reconcile_dotenv_key_units(
    base: &SourceDocument,
    ours: &SourceDocument,
    theirs: &SourceDocument,
    ours_merged_root: &mut Node,
    theirs_merged_root: &mut Node,
    ours_merged_layout: &mut Layout,
    theirs_merged_layout: &mut Layout,
    dotenv_key_conflicts: &[String],
    conflicts: &mut Vec<DocumentConflict>,
) {
    let mut keys = Vec::new();
    for doc in [ours, theirs, base] {
        if let Some(doc_keys) = doc.root().mapping_keys() {
            for key in doc_keys {
                if !keys.iter().any(|existing| existing == key) {
                    keys.push(key.to_owned());
                }
            }
        }
    }

    let mut restored_ours_keys = false;
    let mut restored_theirs_keys = false;
    for key in &keys {
        let key_path = NodePath::root().child_key(key);
        let data_conflict = conflicts
            .iter()
            .any(|conflict| matches!(conflict, DocumentConflict::Path(path) if path == &key_path));
        let layout_conflict = dotenv_key_conflicts.iter().any(|item| item == key);

        let base_val = base.root().get(key);
        let our_val = ours.root().get(key);
        let their_val = theirs.root().get(key);

        let base_entry = base.layout().dotenv().iter().find(|e| e.key == *key);
        let our_entry = ours.layout().dotenv().iter().find(|e| e.key == *key);
        let their_entry = theirs.layout().dotenv().iter().find(|e| e.key == *key);

        let our_val_changed = our_val != base_val;
        let their_val_changed = their_val != base_val;
        let our_layout_changed = our_entry != base_entry;
        let their_layout_changed = their_entry != base_entry;

        let sides_differ = our_val != their_val || our_entry != their_entry;
        let cross_unit_conflict = sides_differ
            && ((our_val_changed && their_layout_changed)
                || (their_val_changed && our_layout_changed));

        if data_conflict || layout_conflict || cross_unit_conflict {
            if !data_conflict {
                conflicts.push(DocumentConflict::Path(key_path));
            }
            restored_ours_keys |= set_mapping_key(ours_merged_root, key, our_val.cloned());
            restored_theirs_keys |= set_mapping_key(theirs_merged_root, key, their_val.cloned());
            ours_merged_layout.set_dotenv_entry(key, our_entry.cloned());
            theirs_merged_layout.set_dotenv_entry(key, their_entry.cloned());
        }
    }
    if restored_ours_keys {
        reorder_mapping(ours_merged_root, &keys);
    }
    if restored_theirs_keys {
        reorder_mapping(theirs_merged_root, &keys);
    }
}

fn set_mapping_key(root: &mut Node, key: &str, value: Option<Node>) -> bool {
    if let Node::Mapping(entries) = root {
        match value {
            Some(node) => {
                let inserted_new = !entries.contains_key(key);
                entries.insert(key.to_owned(), node);
                return inserted_new;
            }
            None => {
                entries.shift_remove(key);
            }
        }
    }
    false
}

fn reorder_mapping(root: &mut Node, desired_order: &[String]) {
    if let Node::Mapping(entries) = root {
        let mut reordered = indexmap::IndexMap::with_capacity(entries.len());
        for key in desired_order {
            if let Some(value) = entries.shift_remove(key) {
                reordered.insert(key.clone(), value);
            }
        }
        for (key, value) in entries.drain(..) {
            reordered.insert(key, value);
        }
        *entries = reordered;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::parse;

    fn doc(format: SourceFormat, body: &str) -> SourceDocument {
        parse(format, body.as_bytes()).expect("valid fixture")
    }

    #[test]
    fn yaml_merges_nested_keys_concurrently() {
        let base = doc(
            SourceFormat::Yaml,
            "# config\ndb:\n  host: base\n  port: 5432\n",
        );
        let ours = doc(
            SourceFormat::Yaml,
            "# config\ndb:\n  host: local\n  port: 5432\n",
        );
        let theirs = doc(
            SourceFormat::Yaml,
            "# config\ndb:\n  host: base\n  port: 5433\n",
        );

        let merged = merge_documents(&base, &ours, &theirs);
        assert!(merged.is_clean(), "conflicts: {:?}", merged.conflicts);
        let rendered = String::from_utf8(merged.ours_merged.generate().expect("render")).unwrap();
        assert!(rendered.contains("# config"), "rendered: {rendered}");
        assert!(rendered.contains("host: local"), "rendered: {rendered}");
        assert!(rendered.contains("port: 5433"), "rendered: {rendered}");
    }

    #[test]
    fn yaml_nested_conflict_preserves_other_nested_automerge() {
        let base = doc(
            SourceFormat::Yaml,
            "db:\n  host: base\n  port: 5432\n  user: app\n",
        );
        let ours = doc(
            SourceFormat::Yaml,
            "db:\n  host: local\n  port: 5432\n  user: local-app\n",
        );
        let theirs = doc(
            SourceFormat::Yaml,
            "db:\n  host: remote\n  port: 5433\n  user: app\n",
        );

        let merged = merge_documents(&base, &ours, &theirs);
        assert_eq!(
            merged.conflicts,
            vec![DocumentConflict::Path(
                NodePath::root().child_key("db").child_key("host")
            )]
        );
        let ours_text = String::from_utf8(merged.ours_merged.generate().expect("ours")).unwrap();
        let theirs_text =
            String::from_utf8(merged.theirs_merged.generate().expect("theirs")).unwrap();
        assert!(ours_text.contains("host: local"));
        assert!(ours_text.contains("port: 5433"));
        assert!(ours_text.contains("user: local-app"));
        assert!(theirs_text.contains("host: remote"));
        assert!(theirs_text.contains("port: 5433"));
        assert!(theirs_text.contains("user: local-app"));
    }

    #[test]
    fn toml_merges_nested_tables_concurrently() {
        let base = doc(
            SourceFormat::Toml,
            "# header\n\n[db]\nhost = \"base\"\nport = 5432\n",
        );
        let ours = doc(
            SourceFormat::Toml,
            "# header\n\n[db]\nhost = \"local\"\nport = 5432\n",
        );
        let theirs = doc(
            SourceFormat::Toml,
            "# header\n\n[db]\nhost = \"base\"\nport = 5433\n",
        );

        let merged = merge_documents(&base, &ours, &theirs);
        assert!(merged.is_clean(), "conflicts: {:?}", merged.conflicts);
        let rendered = String::from_utf8(merged.ours_merged.generate().expect("render")).unwrap();
        assert!(rendered.contains("# header"));
        assert!(rendered.contains("host = \"local\""));
        assert!(rendered.contains("port = 5433"));
    }

    #[test]
    fn json_merges_nested_objects_concurrently() {
        let base = doc(
            SourceFormat::Json,
            "{\n  \"db\": {\n    \"host\": \"base\",\n    \"port\": 5432\n  }\n}\n",
        );
        let ours = doc(
            SourceFormat::Json,
            "{\n  \"db\": {\n    \"host\": \"local\",\n    \"port\": 5432\n  }\n}\n",
        );
        let theirs = doc(
            SourceFormat::Json,
            "{\n  \"db\": {\n    \"host\": \"base\",\n    \"port\": 5433\n  }\n}\n",
        );

        let merged = merge_documents(&base, &ours, &theirs);
        assert!(merged.is_clean(), "conflicts: {:?}", merged.conflicts);
        let rendered = String::from_utf8(merged.ours_merged.generate().expect("render")).unwrap();
        assert!(rendered.contains("\"host\": \"local\""));
        assert!(rendered.contains("\"port\": 5433"));
    }

    #[test]
    fn dotenv_blank_line_header_is_independent_of_first_key() {
        let base = doc(SourceFormat::Dotenv, "# header\n\nA=1\nB=2\n");
        let ours = doc(SourceFormat::Dotenv, "# header local\n\nA=1\nB=2\n");
        let theirs = doc(SourceFormat::Dotenv, "# header\n\nA=remote\nB=2\n");

        let merged = merge_documents(&base, &ours, &theirs);
        assert!(merged.is_clean(), "conflicts: {:?}", merged.conflicts);
        let rendered = String::from_utf8(merged.ours_merged.generate().expect("render")).unwrap();
        assert_eq!(rendered, "# header local\n\nA=remote\nB=2\n");
    }

    #[test]
    fn dotenv_attached_comment_conflicts_with_first_key_value_edit() {
        let base = doc(SourceFormat::Dotenv, "# for A\nA=1\nB=2\n");
        let ours = doc(SourceFormat::Dotenv, "# for A local\nA=1\nB=2\n");
        let theirs = doc(SourceFormat::Dotenv, "# for A\nA=remote\nB=2\n");

        let merged = merge_documents(&base, &ours, &theirs);
        assert_eq!(
            merged.conflicts,
            vec![DocumentConflict::Path(NodePath::root().child_key("A"))]
        );
        let ours_text = String::from_utf8(merged.ours_merged.generate().expect("ours")).unwrap();
        let theirs_text =
            String::from_utf8(merged.theirs_merged.generate().expect("theirs")).unwrap();
        assert_eq!(ours_text, "# for A local\nA=1\nB=2\n");
        assert_eq!(theirs_text, "# for A\nA=remote\nB=2\n");
    }

    #[test]
    fn dotenv_attached_comment_conflicts_with_remote_deletion() {
        let base = doc(SourceFormat::Dotenv, "# for A\nA=1\nB=2\n");
        let ours = doc(SourceFormat::Dotenv, "# for A local\nA=1\nB=2\n");
        let theirs = doc(SourceFormat::Dotenv, "B=2\n");

        let merged = merge_documents(&base, &ours, &theirs);
        assert_eq!(
            merged.conflicts,
            vec![DocumentConflict::Path(NodePath::root().child_key("A"))]
        );
        let ours_text = String::from_utf8(merged.ours_merged.generate().expect("ours")).unwrap();
        assert_eq!(ours_text, "# for A local\nA=1\nB=2\n");
    }

    #[test]
    fn literal_only_edit_merges_cleanly_via_leaf() {
        let base = doc(SourceFormat::Toml, "count = 0x1F\nname = \"base\"\n");
        let ours = doc(SourceFormat::Toml, "count = 31\nname = \"base\"\n");
        let theirs = doc(SourceFormat::Toml, "count = 0x1F\nname = \"remote\"\n");

        let merged = merge_documents(&base, &ours, &theirs);
        assert!(merged.is_clean(), "conflicts: {:?}", merged.conflicts);
        let rendered = String::from_utf8(merged.ours_merged.generate().expect("render")).unwrap();
        assert!(rendered.contains("count = 31"), "rendered: {rendered}");
        assert!(
            rendered.contains("name = \"remote\""),
            "rendered: {rendered}"
        );
    }
}
