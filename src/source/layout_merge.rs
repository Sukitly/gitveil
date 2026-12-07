//! Three-way layout and template merging for lossless source documents.

use std::collections::BTreeMap;

use similar::{DiffTag, TextDiff};

use super::{DotenvLayout, FormatLayout, JsonIndent, Layout, Placeholder, Template};

impl Layout {
    pub fn merge_three_way(base: &Self, ours: &Self, theirs: &Self) -> Option<Self> {
        let merged = Self::merge_three_way_detailed(base, ours, theirs);
        if merged.layout_conflict || !merged.dotenv_key_conflicts.is_empty() {
            None
        } else {
            Some(merged.ours_layout)
        }
    }

    /// Three-way merges layout metadata while preserving per-key dotenv
    /// granularity. Non-conflicting dotenv entry styles and non-conflicting
    /// residual layout fields merge cleanly into both sides; any conflicting
    /// dotenv entry keeps `ours` in `ours_layout` and `theirs` in
    /// `theirs_layout` while naming the key in `dotenv_key_conflicts`.
    pub(crate) fn merge_three_way_detailed(base: &Self, ours: &Self, theirs: &Self) -> LayoutMerge {
        if ours == theirs {
            return LayoutMerge::clean(ours.clone());
        }
        if ours == base {
            return LayoutMerge::clean(theirs.clone());
        }
        if theirs == base {
            return LayoutMerge::clean(ours.clone());
        }

        let mut layout_conflict = false;
        let (ours_le, theirs_le) = merge_field_sides(
            &base.line_ending(),
            &ours.line_ending(),
            &theirs.line_ending(),
            &mut layout_conflict,
        );
        let (ours_nl, theirs_nl) = merge_field_sides(
            &base.trailing_newline(),
            &ours.trailing_newline(),
            &theirs.trailing_newline(),
            &mut layout_conflict,
        );
        let (ours_format, theirs_format, dotenv_key_conflicts) = merge_format_layout(
            base.format_layout(),
            ours.format_layout(),
            theirs.format_layout(),
            &mut layout_conflict,
        );

        LayoutMerge {
            ours_layout: Self::from_parts(ours_le, ours_nl, ours_format),
            theirs_layout: Self::from_parts(theirs_le, theirs_nl, theirs_format),
            dotenv_key_conflicts,
            layout_conflict,
        }
    }
}

pub(crate) struct LayoutMerge {
    pub ours_layout: Layout,
    pub theirs_layout: Layout,
    pub dotenv_key_conflicts: Vec<String>,
    pub layout_conflict: bool,
}

impl LayoutMerge {
    fn clean(layout: Layout) -> Self {
        Self {
            ours_layout: layout.clone(),
            theirs_layout: layout,
            dotenv_key_conflicts: Vec::new(),
            layout_conflict: false,
        }
    }
}

fn merge_field<T: Clone + PartialEq>(base: &T, ours: &T, theirs: &T) -> Option<T> {
    if ours == theirs {
        Some(ours.clone())
    } else if ours == base {
        Some(theirs.clone())
    } else if theirs == base {
        Some(ours.clone())
    } else {
        None
    }
}

fn merge_field_sides<T: Clone + PartialEq>(
    base: &T,
    ours: &T,
    theirs: &T,
    conflict: &mut bool,
) -> (T, T) {
    if let Some(merged) = merge_field(base, ours, theirs) {
        (merged.clone(), merged)
    } else {
        *conflict = true;
        (ours.clone(), theirs.clone())
    }
}

fn merge_template_sides(
    base: Option<&Template>,
    ours: Option<&Template>,
    theirs: Option<&Template>,
    conflict: &mut bool,
) -> (Option<Template>, Option<Template>) {
    if let Ok(merged) = merge_template(base, ours, theirs) {
        (merged.clone(), merged)
    } else {
        *conflict = true;
        (ours.cloned(), theirs.cloned())
    }
}

fn merge_format_layout(
    base: &FormatLayout,
    ours: &FormatLayout,
    theirs: &FormatLayout,
    layout_conflict: &mut bool,
) -> (FormatLayout, FormatLayout, Vec<String>) {
    match (base, ours, theirs) {
        (
            FormatLayout::Dotenv {
                leading_comments: base_leading,
                entries: base_entries,
                trailing_comments: base_trailing,
            },
            FormatLayout::Dotenv {
                leading_comments: our_leading,
                entries: our_entries,
                trailing_comments: our_trailing,
            },
            FormatLayout::Dotenv {
                leading_comments: their_leading,
                entries: their_entries,
                trailing_comments: their_trailing,
            },
        ) => merge_dotenv_format_layout(
            (base_leading, base_entries, base_trailing),
            (our_leading, our_entries, our_trailing),
            (their_leading, their_entries, their_trailing),
            layout_conflict,
        ),
        (
            FormatLayout::Json {
                indent: base_indent,
                colon_space: base_colon,
                template: base_tpl,
            },
            FormatLayout::Json {
                indent: left_indent,
                colon_space: left_colon,
                template: left_tpl,
            },
            FormatLayout::Json {
                indent: right_indent,
                colon_space: right_colon,
                template: right_tpl,
            },
        ) => merge_json_layout(
            (*base_indent, *base_colon, base_tpl.as_ref()),
            (*left_indent, *left_colon, left_tpl.as_ref()),
            (*right_indent, *right_colon, right_tpl.as_ref()),
            layout_conflict,
        ),
        (
            FormatLayout::Yaml { template: base_tpl },
            FormatLayout::Yaml { template: left_tpl },
            FormatLayout::Yaml {
                template: right_tpl,
            },
        ) => {
            let (ours_tpl, theirs_tpl) = merge_template_sides(
                base_tpl.as_ref(),
                left_tpl.as_ref(),
                right_tpl.as_ref(),
                layout_conflict,
            );
            (
                FormatLayout::Yaml { template: ours_tpl },
                FormatLayout::Yaml {
                    template: theirs_tpl,
                },
                Vec::new(),
            )
        }
        (
            FormatLayout::Toml { template: base_tpl },
            FormatLayout::Toml { template: left_tpl },
            FormatLayout::Toml {
                template: right_tpl,
            },
        ) => {
            let (ours_tpl, theirs_tpl) = merge_template_sides(
                base_tpl.as_ref(),
                left_tpl.as_ref(),
                right_tpl.as_ref(),
                layout_conflict,
            );
            (
                FormatLayout::Toml { template: ours_tpl },
                FormatLayout::Toml {
                    template: theirs_tpl,
                },
                Vec::new(),
            )
        }
        _ => {
            *layout_conflict = true;
            (ours.clone(), theirs.clone(), Vec::new())
        }
    }
}

fn merge_dotenv_format_layout(
    base: (&Vec<String>, &[DotenvLayout], &Vec<String>),
    ours: (&Vec<String>, &[DotenvLayout], &Vec<String>),
    theirs: (&Vec<String>, &[DotenvLayout], &Vec<String>),
    layout_conflict: &mut bool,
) -> (FormatLayout, FormatLayout, Vec<String>) {
    let (ours_lead, theirs_lead) = merge_field_sides(base.0, ours.0, theirs.0, layout_conflict);
    let (ours_trail, theirs_trail) = merge_field_sides(base.2, ours.2, theirs.2, layout_conflict);
    let dotenv_merge = merge_dotenv_detailed(base.1, ours.1, theirs.1);
    if dotenv_merge.order_conflict {
        *layout_conflict = true;
    }
    (
        FormatLayout::Dotenv {
            leading_comments: ours_lead,
            entries: dotenv_merge.ours_entries,
            trailing_comments: ours_trail,
        },
        FormatLayout::Dotenv {
            leading_comments: theirs_lead,
            entries: dotenv_merge.theirs_entries,
            trailing_comments: theirs_trail,
        },
        dotenv_merge.key_conflicts,
    )
}

fn merge_json_layout(
    base: (JsonIndent, bool, Option<&Template>),
    left: (JsonIndent, bool, Option<&Template>),
    right: (JsonIndent, bool, Option<&Template>),
    layout_conflict: &mut bool,
) -> (FormatLayout, FormatLayout, Vec<String>) {
    let (ours_indent, theirs_indent) =
        merge_field_sides(&base.0, &left.0, &right.0, layout_conflict);
    let (ours_colon, theirs_colon) = merge_field_sides(&base.1, &left.1, &right.1, layout_conflict);
    // JSON carries no comments; if both sides structurally altered the text in
    // overlapping lines, drop the template and let the formatter render the
    // merged tree with preserved indent and colon spacing.
    let merged_tpl = merge_template(base.2, left.2, right.2).ok().flatten();
    (
        FormatLayout::Json {
            indent: ours_indent,
            colon_space: ours_colon,
            template: merged_tpl.clone(),
        },
        FormatLayout::Json {
            indent: theirs_indent,
            colon_space: theirs_colon,
            template: merged_tpl,
        },
        Vec::new(),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LineHunk {
    start: usize,
    end: usize,
    replacement: String,
}

fn merge_template(
    base: Option<&Template>,
    ours: Option<&Template>,
    theirs: Option<&Template>,
) -> std::result::Result<Option<Template>, ()> {
    if ours == theirs {
        return Ok(ours.cloned());
    }
    if ours == base {
        return Ok(theirs.cloned());
    }
    if theirs == base {
        return Ok(ours.cloned());
    }
    let (Some(base), Some(ours), Some(theirs)) = (base, ours, theirs) else {
        return Err(());
    };
    let body = if ours.body() == theirs.body() {
        ours.body().to_owned()
    } else if ours.body() == base.body() {
        theirs.body().to_owned()
    } else if theirs.body() == base.body() {
        ours.body().to_owned()
    } else {
        merge_text_lines(base.body(), ours.body(), theirs.body()).ok_or(())?
    };
    let placeholders = merge_placeholders(
        &body,
        base.placeholders(),
        ours.placeholders(),
        theirs.placeholders(),
    );
    Ok(Some(Template::new(body, placeholders)))
}

fn merge_placeholders(
    merged_body: &str,
    base: &[Placeholder],
    ours: &[Placeholder],
    theirs: &[Placeholder],
) -> Vec<Placeholder> {
    let base_map: BTreeMap<String, &Placeholder> = base
        .iter()
        .map(|entry| (entry.path().canonical_key(), entry))
        .collect();
    let ours_map: BTreeMap<String, &Placeholder> = ours
        .iter()
        .map(|entry| (entry.path().canonical_key(), entry))
        .collect();
    let theirs_map: BTreeMap<String, &Placeholder> = theirs
        .iter()
        .map(|entry| (entry.path().canonical_key(), entry))
        .collect();

    let mut ordered_keys = Vec::new();
    for list in [ours, theirs, base] {
        for entry in list {
            let key = entry.path().canonical_key();
            if !ordered_keys.contains(&key) {
                ordered_keys.push(key);
            }
        }
    }

    let mut merged = Vec::new();
    for key in ordered_keys {
        let base_p = base_map.get(&key).copied();
        let our_p = ours_map.get(&key).copied();
        let their_p = theirs_map.get(&key).copied();
        let chosen = match (base_p, our_p, their_p) {
            (_, Some(our), Some(their)) if our == their => our.clone(),
            (Some(b), Some(our), Some(their)) if our == b => their.clone(),
            (Some(b), Some(our), Some(their)) if their == b => our.clone(),
            (_, Some(our), Some(their)) => {
                if merged_body.contains(our.token()) {
                    our.clone()
                } else {
                    their.clone()
                }
            }
            (_, Some(our), None) => our.clone(),
            (_, None, Some(their)) => their.clone(),
            (Some(b), None, None) => b.clone(),
            (None, None, None) => continue,
        };
        if merged_body.contains(chosen.token()) {
            merged.push(chosen);
        }
    }
    merged
}

fn merge_text_lines(base: &str, ours: &str, theirs: &str) -> Option<String> {
    let mut hunks = line_hunks(base, ours);
    for their_hunk in line_hunks(base, theirs) {
        if let Some(our_hunk) = hunks
            .iter_mut()
            .find(|hunk| line_hunks_overlap(hunk, &their_hunk))
        {
            if *our_hunk == their_hunk {
                continue;
            }
            if is_pure_key_insert(our_hunk) && is_pure_key_insert(&their_hunk) {
                if !our_hunk.replacement.ends_with('\n') {
                    our_hunk.replacement.push('\n');
                }
                our_hunk.replacement.push_str(&their_hunk.replacement);
                continue;
            }
            return None;
        }
        hunks.push(their_hunk);
    }
    hunks.sort_by_key(|hunk| (hunk.start, hunk.end));
    let lines = base.split_inclusive('\n').collect::<Vec<_>>();
    let mut merged = String::with_capacity(base.len());
    let mut cursor = 0;
    for hunk in hunks {
        if hunk.start < cursor || hunk.end > lines.len() {
            return None;
        }
        merged.push_str(&lines[cursor..hunk.start].concat());
        merged.push_str(&hunk.replacement);
        cursor = hunk.end;
    }
    merged.push_str(&lines[cursor..].concat());
    Some(merged)
}

/// Returns true only when a hunk is a pure insertion (zero replaced/deleted
/// base lines) consisting exclusively of non-comment placeholder key-value
/// lines (no comment additions or edits that could conflict silently).
fn is_pure_key_insert(hunk: &LineHunk) -> bool {
    if hunk.start != hunk.end || hunk.replacement.is_empty() {
        return false;
    }
    hunk.replacement.lines().all(|line| {
        let trimmed = line.trim();
        !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !trimmed.contains(" #")
            && !trimmed.contains("\t#")
            && (trimmed.contains("\u{001f}GV_") || trimmed.contains("__GV_"))
    })
}

fn line_hunks(base: &str, side: &str) -> Vec<LineHunk> {
    let side_lines = side.split_inclusive('\n').collect::<Vec<_>>();
    TextDiff::from_lines(base, side)
        .ops()
        .iter()
        .filter(|operation| operation.tag() != DiffTag::Equal)
        .map(|operation| LineHunk {
            start: operation.old_range().start,
            end: operation.old_range().end,
            replacement: side_lines[operation.new_range()].concat(),
        })
        .collect()
}

fn line_hunks_overlap(left: &LineHunk, right: &LineHunk) -> bool {
    if left.start == left.end && right.start == right.end {
        return left.start == right.start;
    }
    left.start < right.end && right.start < left.end
        || left.start == right.start
        || left.end == right.end && left.start != left.end && right.start != right.end
}

struct DotenvEntriesMerge {
    ours_entries: Vec<DotenvLayout>,
    theirs_entries: Vec<DotenvLayout>,
    key_conflicts: Vec<String>,
    order_conflict: bool,
}

fn merge_dotenv_detailed(
    base: &[DotenvLayout],
    ours: &[DotenvLayout],
    theirs: &[DotenvLayout],
) -> DotenvEntriesMerge {
    let shared = base
        .iter()
        .filter(|entry| {
            ours.iter().any(|other| other.key == entry.key)
                && theirs.iter().any(|other| other.key == entry.key)
        })
        .map(|entry| entry.key.clone())
        .collect::<Vec<_>>();
    let shared_order = |entries: &[DotenvLayout]| {
        entries
            .iter()
            .filter(|entry| shared.contains(&entry.key))
            .map(|entry| entry.key.clone())
            .collect::<Vec<_>>()
    };
    let base_shared = shared_order(base);
    let ours_shared = shared_order(ours);
    let theirs_shared = shared_order(theirs);
    let (primary, secondary, order_conflict) = if ours_shared == theirs_shared {
        (ours, theirs, false)
    } else if ours_shared == base_shared {
        (theirs, ours, false)
    } else if theirs_shared == base_shared {
        (ours, theirs, false)
    } else {
        (ours, theirs, true)
    };
    let mut order = Vec::with_capacity(base.len().max(ours.len()).max(theirs.len()));
    for entries in [primary, secondary, base] {
        for entry in entries {
            if !order.contains(&entry.key) {
                order.push(entry.key.clone());
            }
        }
    }
    let mut ours_entries = Vec::with_capacity(order.len());
    let mut theirs_entries = Vec::with_capacity(order.len());
    let mut key_conflicts = Vec::new();
    for key in order {
        let base_entry = base.iter().find(|entry| entry.key == key);
        let our_entry = ours.iter().find(|entry| entry.key == key);
        let their_entry = theirs.iter().find(|entry| entry.key == key);
        if let Some(entry) = merge_field(&base_entry, &our_entry, &their_entry) {
            if let Some(entry) = entry {
                ours_entries.push(entry.clone());
                theirs_entries.push(entry.clone());
            }
        } else {
            key_conflicts.push(key);
            if let Some(entry) = our_entry {
                ours_entries.push(entry.clone());
            }
            if let Some(entry) = their_entry {
                theirs_entries.push(entry.clone());
            }
        }
    }
    DotenvEntriesMerge {
        ours_entries,
        theirs_entries,
        key_conflicts,
        order_conflict,
    }
}
