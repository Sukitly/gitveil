//! Pure conflict-marker planning for `gitveil resolve`.
//!
//! Delegates three-way merging to `semantic::merge_documents` so `resolve` and
//! `open` share one merge engine, then renders hunk-level conflict markers when
//! manual resolution is required.

use similar::{DiffTag, TextDiff};

use crate::error::SecretBytes;
use crate::semantic::{DocumentConflict, merge_documents};
use crate::source::{NodePath, SourceDocument, SourceError};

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
    let merged = merge_documents(base, ours, theirs);
    if merged.is_clean() {
        return Ok(MergePlan::Merged(merged.ours_merged));
    }

    let path = merged
        .conflicts
        .iter()
        .find_map(|conflict| match conflict {
            DocumentConflict::Path(path) => Some(path.clone()),
            DocumentConflict::Layout => None,
        })
        .unwrap_or_else(NodePath::root);

    let document = if merged.has_root_or_order_conflict {
        build_conflict(ours, theirs, marker_size)?
    } else {
        match (
            merged.ours_merged.generate(),
            merged.theirs_merged.generate(),
        ) {
            (Ok(o), Ok(t)) if o != t => build_conflict_bytes(&o, &t, marker_size),
            _ => build_conflict(ours, theirs, marker_size)?,
        }
    };
    Ok(MergePlan::Conflict { path, document })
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

    if ours_bytes == theirs_bytes {
        return whole_file_conflict(ours_bytes, theirs_bytes, &marker, &divider, &end);
    }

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
            plan_merge(&base, &ours, &theirs, 7).expect("conflict plan")
        else {
            panic!("conflicting edits must fail closed");
        };
        assert_eq!(path.to_string(), "A");
        let debug = format!("{document:?}");
        assert!(!debug.contains("ours-secret"));
        assert!(!debug.contains("theirs-secret"));
        let text = String::from_utf8(document.as_slice().to_vec()).expect("UTF-8");
        assert!(text.contains("<<<<<<< ours\nA=ours-secret\n=======\nA=theirs-secret\n>>>>>>>"));
    }

    #[test]
    fn layout_only_conflict_preserves_automerge_data_changes() {
        let base = parse(SourceFormat::Yaml, b"# header\na: 1\nb: 2\n").expect("base");
        let ours = parse(SourceFormat::Yaml, b"# ours header\na: 10\nb: 2\n").expect("ours");
        let theirs = parse(SourceFormat::Yaml, b"# theirs header\na: 1\nb: 20\n").expect("theirs");

        let MergePlan::Conflict { document, .. } =
            plan_merge(&base, &ours, &theirs, 7).expect("conflict plan")
        else {
            panic!("overlapping comment edit should produce conflict markers");
        };
        let text = String::from_utf8(document.as_slice().to_vec()).expect("UTF-8");
        assert!(text.contains("<<<<<<< ours"));
        assert!(text.contains("a: 10"), "ours data edit preserved: {text}");
        assert!(text.contains("b: 20"), "theirs data edit preserved: {text}");
    }
}
