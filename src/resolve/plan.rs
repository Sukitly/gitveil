use similar::{DiffTag, TextDiff};

use crate::error::SecretBytes;
use crate::semantic::{MergeResult, merge};
use crate::source::{Layout, NodePath, SourceDocument, SourceError};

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
    let merged_root = merge(base.root(), ours.root(), theirs.root());
    let merged_layout = Layout::merge_three_way(base.layout(), ours.layout(), theirs.layout());
    match (merged_root, merged_layout) {
        (MergeResult::Merged(root), Some(layout)) => Ok(MergePlan::Merged(SourceDocument::new(
            ours.format(),
            root,
            layout,
        ))),
        (MergeResult::Conflict(conflicts), _) => {
            let path = conflicts
                .first()
                .map_or_else(NodePath::root, |conflict| conflict.path().clone());
            Ok(MergePlan::Conflict {
                path,
                document: build_conflict(ours, theirs, marker_size)?,
            })
        }
        (MergeResult::Merged(_), None) => Ok(MergePlan::Conflict {
            path: NodePath::root(),
            document: build_conflict(ours, theirs, marker_size)?,
        }),
    }
}

fn build_conflict(
    ours: &SourceDocument,
    theirs: &SourceDocument,
    marker_size: usize,
) -> Result<SecretBytes, SourceError> {
    let ours_bytes = SecretBytes::new(ours.generate()?);
    let theirs_bytes = SecretBytes::new(theirs.generate()?);
    let marker = "<".repeat(marker_size);
    let divider = "=".repeat(marker_size);
    let end = ">".repeat(marker_size);

    let (Ok(ours_str), Ok(theirs_str)) = (
        std::str::from_utf8(ours_bytes.as_slice()),
        std::str::from_utf8(theirs_bytes.as_slice()),
    ) else {
        return Ok(whole_file_conflict(
            ours_bytes.as_slice(),
            theirs_bytes.as_slice(),
            &marker,
            &divider,
            &end,
        ));
    };

    let ours_lines: Vec<&str> = ours_str.split_inclusive('\n').collect();
    let theirs_lines: Vec<&str> = theirs_str.split_inclusive('\n').collect();
    let diff = TextDiff::from_lines(ours_str, theirs_str);
    let mut output = Vec::with_capacity(
        ours_bytes.as_slice().len() + theirs_bytes.as_slice().len() + marker.len() * 3 + 32,
    );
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
    Ok(SecretBytes::new(output))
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
}
