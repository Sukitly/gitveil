use std::collections::BTreeMap;

use similar::{DiffTag, TextDiff};

use crate::error::SecretBytes;
use crate::semantic::merge_partial;
use crate::source::{FormatLayout, Layout, NodePath, RawScalar, SourceDocument, SourceError};

pub(super) enum MergePlan {
    Merged(SourceDocument),
    Conflict {
        path: NodePath,
        document: SecretBytes,
    },
}

pub(super) fn plan_merge(
    base: &SourceDocument,
    ours: &SourceDocument,
    theirs: &SourceDocument,
    marker_size: usize,
) -> Result<MergePlan, SourceError> {
    let partial = merge_partial(base.root(), ours.root(), theirs.root());
    let merged_layout = Layout::merge_three_way(base.layout(), ours.layout(), theirs.layout());
    match (partial.conflicts.is_empty(), merged_layout) {
        (true, Some(layout)) => {
            let raw_scalars = merge_raw_scalars(base, ours, theirs, true);
            Ok(MergePlan::Merged(SourceDocument::with_raw_scalars(
                ours.format(),
                partial.ours_merged,
                layout,
                raw_scalars,
            )))
        }
        (data_clean, merged_layout) => {
            let path = if data_clean {
                NodePath::root()
            } else {
                partial
                    .conflicts
                    .first()
                    .map_or_else(NodePath::root, |conflict| conflict.path().clone())
            };
            let document = if partial.has_root_or_order_conflict {
                build_conflict(ours, theirs, marker_size)?
            } else {
                let (ours_layout, theirs_layout) = match merged_layout {
                    Some(layout) => (layout.clone(), layout),
                    None => (
                        fill_missing_dotenv_entries(ours.layout(), theirs.layout()),
                        fill_missing_dotenv_entries(theirs.layout(), ours.layout()),
                    ),
                };
                let ours_doc = SourceDocument::with_raw_scalars(
                    ours.format(),
                    partial.ours_merged,
                    ours_layout,
                    merge_raw_scalars(base, ours, theirs, true),
                );
                let theirs_doc = SourceDocument::with_raw_scalars(
                    ours.format(),
                    partial.theirs_merged,
                    theirs_layout,
                    merge_raw_scalars(base, ours, theirs, false),
                );
                match (ours_doc.generate(), theirs_doc.generate()) {
                    (Ok(o), Ok(t)) if o != t => build_conflict_bytes(&o, &t, marker_size),
                    _ => build_conflict(ours, theirs, marker_size)?,
                }
            };
            Ok(MergePlan::Conflict { path, document })
        }
    }
}

fn fill_missing_dotenv_entries(primary: &Layout, secondary: &Layout) -> Layout {
    let FormatLayout::Dotenv { entries, .. } = primary.format_layout() else {
        return primary.clone();
    };
    let mut updated = primary.clone();
    let mut merged_entries = entries.clone();
    for entry in secondary.dotenv() {
        if !merged_entries.iter().any(|item| item.key == entry.key) {
            merged_entries.push(entry.clone());
        }
    }
    updated.set_dotenv(merged_entries);
    updated
}

fn merge_raw_scalars(
    base: &SourceDocument,
    ours: &SourceDocument,
    theirs: &SourceDocument,
    prefer_ours: bool,
) -> BTreeMap<NodePath, RawScalar> {
    let mut paths: Vec<&NodePath> = Vec::new();
    for map in [ours.raw_scalars(), theirs.raw_scalars(), base.raw_scalars()] {
        for path in map.keys() {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    let mut out = BTreeMap::new();
    for path in paths {
        let b = base.raw_scalars().get(path);
        let o = ours.raw_scalars().get(path);
        let t = theirs.raw_scalars().get(path);
        let chosen = match (b, o, t) {
            (_, Some(ov), Some(tv)) if ov == tv => Some(ov),
            (Some(bv), Some(ov), Some(tv)) if ov == bv => Some(tv),
            (Some(bv), Some(ov), Some(tv)) if tv == bv => Some(ov),
            (_, Some(ov), Some(tv)) => Some(if prefer_ours { ov } else { tv }),
            (_, Some(ov), None) => Some(ov),
            (_, None, Some(tv)) => Some(tv),
            (_, None, None) => None,
        };
        if let Some(raw) = chosen {
            out.insert(path.clone(), raw.clone());
        }
    }
    out
}

fn build_conflict(
    ours: &SourceDocument,
    theirs: &SourceDocument,
    marker_size: usize,
) -> Result<SecretBytes, SourceError> {
    let ours_bytes = SecretBytes::new(ours.generate()?);
    let theirs_bytes = SecretBytes::new(theirs.generate()?);
    Ok(build_conflict_bytes(
        ours_bytes.as_slice(),
        theirs_bytes.as_slice(),
        marker_size,
    ))
}

fn build_conflict_bytes(ours_bytes: &[u8], theirs_bytes: &[u8], marker_size: usize) -> SecretBytes {
    let marker = "<".repeat(marker_size);
    let divider = "=".repeat(marker_size);
    let end = ">".repeat(marker_size);

    let (Ok(ours_str), Ok(theirs_str)) = (
        std::str::from_utf8(ours_bytes),
        std::str::from_utf8(theirs_bytes),
    ) else {
        return whole_file_conflict(ours_bytes, theirs_bytes, &marker, &divider, &end);
    };

    let ours_lines: Vec<&str> = ours_str.split_inclusive('\n').collect();
    let theirs_lines: Vec<&str> = theirs_str.split_inclusive('\n').collect();
    let diff = TextDiff::from_lines(ours_str, theirs_str);
    let mut output =
        Vec::with_capacity(ours_bytes.len() + theirs_bytes.len() + marker.len() * 3 + 32);
    for op in diff.ops() {
        match op.tag() {
            DiffTag::Equal => {
                for line in &ours_lines[op.old_range()] {
                    output.extend_from_slice(line.as_bytes());
                }
            }
            DiffTag::Delete | DiffTag::Insert | DiffTag::Replace => {
                output.extend_from_slice(marker.as_bytes());
                output.extend_from_slice(b" ours\n");
                let mut wrote_ours = false;
                for line in &ours_lines[op.old_range()] {
                    output.extend_from_slice(line.as_bytes());
                    wrote_ours = true;
                }
                if wrote_ours && !output.ends_with(b"\n") {
                    output.push(b'\n');
                }
                output.extend_from_slice(divider.as_bytes());
                output.push(b'\n');
                let mut wrote_theirs = false;
                for line in &theirs_lines[op.new_range()] {
                    output.extend_from_slice(line.as_bytes());
                    wrote_theirs = true;
                }
                if wrote_theirs && !output.ends_with(b"\n") {
                    output.push(b'\n');
                }
                output.extend_from_slice(end.as_bytes());
                output.extend_from_slice(b" theirs\n");
            }
        }
    }
    SecretBytes::new(output)
}

fn whole_file_conflict(
    ours: &[u8],
    theirs: &[u8],
    marker: &str,
    divider: &str,
    end: &str,
) -> SecretBytes {
    let mut output = Vec::with_capacity(ours.len() + theirs.len() + marker.len() * 3 + 32);
    output.extend_from_slice(marker.as_bytes());
    output.extend_from_slice(b" ours\n");
    output.extend_from_slice(ours);
    if !ours.ends_with(b"\n") {
        output.push(b'\n');
    }
    output.extend_from_slice(divider.as_bytes());
    output.push(b'\n');
    output.extend_from_slice(theirs);
    if !theirs.ends_with(b"\n") {
        output.push(b'\n');
    }
    output.extend_from_slice(end.as_bytes());
    output.extend_from_slice(b" theirs\n");
    SecretBytes::new(output)
}

#[cfg(test)]
mod tests {
    use crate::config::SourceFormat;
    use crate::source::parse;

    use super::{MergePlan, plan_merge};

    fn document(input: &[u8]) -> crate::source::SourceDocument {
        parse(SourceFormat::Dotenv, input).expect("document")
    }

    #[test]
    fn different_data_and_layout_changes_produce_one_merged_document() {
        let base = document(b"# a base\nA=base-a\n# b base\nB=base-b\n");
        let ours = document(b"# a ours\nA=ours-a\n# b base\nB=base-b\n");
        let theirs = document(b"# a base\nA=base-a\n# b theirs\nB=theirs-b\n");

        let MergePlan::Merged(merged) = plan_merge(&base, &ours, &theirs, 7).expect("merge plan")
        else {
            panic!("different nodes should merge");
        };
        let generated = String::from_utf8(merged.generate().expect("generate")).expect("UTF-8");
        assert!(generated.contains("A=ours-a"));
        assert!(generated.contains("B=theirs-b"));
        assert!(generated.contains("# a ours"));
        assert!(generated.contains("# b theirs"));
    }

    #[test]
    fn root_conflict_reports_path_and_builds_redacted_secret_document() {
        let base = document(b"A=base\n");
        let ours = document(b"A=ours-secret\n");
        let theirs = document(b"A=theirs-secret\n");

        let MergePlan::Conflict { path, document } =
            plan_merge(&base, &ours, &theirs, 5).expect("merge plan")
        else {
            panic!("same node should conflict");
        };
        assert_eq!(path.to_string(), "A");
        let text = String::from_utf8(document.copy_out()).expect("conflict UTF-8");
        assert!(text.contains("<<<<< ours"));
        assert!(text.contains("====="));
        assert!(text.contains(">>>>> theirs"));
        assert_eq!(format!("{document:?}"), "SecretBytes(<redacted>)");
    }

    #[test]
    fn incompatible_layout_changes_conflict_at_root() {
        let base = document(b"# base\nA=value\n");
        let ours = document(b"# ours\nA=value\n");
        let theirs = document(b"# theirs\nA=value\n");

        let MergePlan::Conflict { path, .. } =
            plan_merge(&base, &ours, &theirs, 7).expect("merge plan")
        else {
            panic!("layout changes should conflict");
        };
        assert_eq!(path.to_string(), "$");
    }

    #[test]
    fn marker_size_is_applied_without_entering_diagnostics() {
        let base = document(b"A=base\n");
        let ours = document(b"A=ours\n");
        let theirs = document(b"A=theirs\n");
        let MergePlan::Conflict { document, .. } =
            plan_merge(&base, &ours, &theirs, 3).expect("merge plan")
        else {
            panic!("conflict");
        };
        let text = String::from_utf8(document.copy_out()).expect("UTF-8");
        assert!(text.starts_with("<<< ours\n"));
        assert!(text.contains("\n===\n"));
        assert!(text.ends_with(">>> theirs\n"));
    }

    #[test]
    fn partial_conflict_auto_merges_non_conflicting_keys_outside_markers() {
        let base = document(b"A=1\nB=1\n");
        let ours = document(b"A=ours\nB=1\nC=ours-only\n");
        let theirs = document(b"A=theirs\nB=theirs-only\n");
        let MergePlan::Conflict { path, document } =
            plan_merge(&base, &ours, &theirs, 7).expect("merge plan")
        else {
            panic!("A should conflict");
        };
        assert_eq!(path.to_string(), "A");
        let text = String::from_utf8(document.copy_out()).expect("UTF-8");
        assert_eq!(
            text,
            "<<<<<<< ours\nA=ours\n=======\nA=theirs\n>>>>>>> theirs\nB=theirs-only\nC=ours-only\n"
        );
    }

    #[test]
    fn layout_conflict_keeps_one_sided_data_changes_outside_markers() {
        let base = document(b"# c\nA=1\nB=1\n");
        let ours = document(b"# ours\nA=1\nB=1\n");
        let theirs = document(b"# theirs\nA=1\nB=theirs-only\n");
        let MergePlan::Conflict { path, document } =
            plan_merge(&base, &ours, &theirs, 7).expect("merge plan")
        else {
            panic!("comment conflict expected");
        };
        assert_eq!(path.to_string(), "$");
        let text = String::from_utf8(document.copy_out()).expect("UTF-8");
        assert_eq!(
            text,
            "<<<<<<< ours\n# ours\n=======\n# theirs\n>>>>>>> theirs\nA=1\nB=theirs-only\n"
        );

        // YAML: comment conflict + ours adds `y: 2` must keep `y: 2` outside markers.
        let y_base = parse(SourceFormat::Yaml, b"# c\nx: 1\n").expect("yaml base");
        let y_ours = parse(SourceFormat::Yaml, b"# ours\nx: 1\ny: 2\n").expect("yaml ours");
        let y_theirs = parse(SourceFormat::Yaml, b"# theirs\nx: 1\n").expect("yaml theirs");
        let MergePlan::Conflict {
            document: y_doc, ..
        } = plan_merge(&y_base, &y_ours, &y_theirs, 7).expect("yaml merge plan")
        else {
            panic!("yaml comment conflict expected");
        };
        let y_text = String::from_utf8(y_doc.copy_out()).expect("UTF-8");
        assert_eq!(
            y_text,
            "<<<<<<< ours\n# ours\n=======\n# theirs\n>>>>>>> theirs\nx: 1\ny: 2\n"
        );
    }
}
