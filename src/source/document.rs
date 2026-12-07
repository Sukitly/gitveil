use std::collections::BTreeMap;
use std::fmt;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use similar::{DiffTag, TextDiff};
use thiserror::Error;
use zeroize::Zeroize;

use crate::config::SourceFormat;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum Scalar {
    String(String),
    Integer(String),
    Float(String),
    Bool(bool),
    Null,
    DateTime(String),
}

impl Drop for Scalar {
    fn drop(&mut self) {
        match self {
            Self::String(value)
            | Self::Integer(value)
            | Self::Float(value)
            | Self::DateTime(value) => value.zeroize(),
            Self::Bool(value) => *value = false,
            Self::Null => {}
        }
    }
}

impl fmt::Debug for Scalar {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::String(_) => "string",
            Self::Integer(_) => "integer",
            Self::Float(_) => "float",
            Self::Bool(_) => "bool",
            Self::Null => "null",
            Self::DateTime(_) => "datetime",
        };
        formatter.write_str("<redacted:")?;
        formatter.write_str(kind)?;
        formatter.write_str(">")
    }
}

/// A typed scalar leaf together with its optional non-canonical original source
/// literal (for example `'single'`, `0x1F`, or `\u00e9`). Both semantic value
/// and formatting literal travel together as one atomic unit through diffing,
/// merging, encryption, and rendering.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leaf {
    scalar: Scalar,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw: Option<String>,
}

impl Leaf {
    fn new(scalar: Scalar) -> Self {
        Self { scalar, raw: None }
    }

    pub(crate) fn with_raw(scalar: Scalar, raw: Option<String>) -> Self {
        Self { scalar, raw }
    }

    pub(crate) fn scalar(&self) -> &Scalar {
        &self.scalar
    }

    pub(crate) fn raw(&self) -> Option<&str> {
        self.raw.as_deref()
    }

    pub(crate) fn set_raw(&mut self, raw: String) {
        self.raw = Some(raw);
    }
}

impl From<Scalar> for Leaf {
    fn from(scalar: Scalar) -> Self {
        Self::new(scalar)
    }
}

impl Drop for Leaf {
    fn drop(&mut self) {
        if let Some(raw) = &mut self.raw {
            raw.zeroize();
        }
    }
}

impl fmt::Debug for Leaf {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.scalar.fmt(formatter)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "node", content = "value", rename_all = "snake_case")]
pub enum Node {
    Mapping(IndexMap<String, Node>),
    Sequence(Vec<Node>),
    Scalar(Leaf),
    Tagged { tag: String, value: Box<Node> },
}

impl PartialEq for Node {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Mapping(left), Self::Mapping(right)) => {
                left.len() == right.len()
                    && left.iter().zip(right).all(
                        |((left_key, left_value), (right_key, right_value))| {
                            left_key == right_key && left_value == right_value
                        },
                    )
            }
            (Self::Sequence(left), Self::Sequence(right)) => left == right,
            (Self::Scalar(left), Self::Scalar(right)) => left == right,
            (
                Self::Tagged {
                    tag: left_tag,
                    value: left_value,
                },
                Self::Tagged {
                    tag: right_tag,
                    value: right_value,
                },
            ) => left_tag == right_tag && left_value == right_value,
            _ => false,
        }
    }
}

impl Eq for Node {}

impl fmt::Debug for Node {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mapping(values) => formatter.debug_map().entries(values.iter()).finish(),
            Self::Sequence(values) => formatter.debug_list().entries(values).finish(),
            Self::Scalar(value) => value.fmt(formatter),
            Self::Tagged { tag, value } => formatter
                .debug_struct("Tagged")
                .field("tag", tag)
                .field("value", value)
                .finish(),
        }
    }
}

impl Node {
    pub(crate) fn remove_at_path(&mut self, path: &NodePath) -> bool {
        self.remove_at_segments(path.segments())
    }

    fn remove_at_segments(&mut self, segments: &[PathSegment]) -> bool {
        let Some((head, tail)) = segments.split_first() else {
            return false;
        };
        if tail.is_empty() {
            return match (self, head) {
                (Self::Mapping(values), PathSegment::Key(key)) => {
                    values.shift_remove(key).is_some()
                }
                (Self::Sequence(values), PathSegment::Index(index)) if *index < values.len() => {
                    values.remove(*index);
                    true
                }
                _ => false,
            };
        }
        match (self, head) {
            (Self::Mapping(values), PathSegment::Key(key)) => values
                .get_mut(key)
                .is_some_and(|value| value.remove_at_segments(tail)),
            (Self::Sequence(values), PathSegment::Index(index)) => values
                .get_mut(*index)
                .is_some_and(|value| value.remove_at_segments(tail)),
            (Self::Tagged { value, .. }, _) => value.remove_at_segments(segments),
            _ => false,
        }
    }

    pub fn mapping_keys(&self) -> Option<Vec<&str>> {
        let Self::Mapping(values) = self else {
            return None;
        };
        Some(values.keys().map(String::as_str).collect())
    }

    pub fn get(&self, key: &str) -> Option<&Self> {
        let Self::Mapping(values) = self else {
            return None;
        };
        values.get(key)
    }

    pub fn at_path(&self, path: &NodePath) -> Option<&Self> {
        let mut current = self;
        for segment in path.segments() {
            while let Self::Tagged { value, .. } = current {
                current = value;
            }
            current = match (segment, current) {
                (PathSegment::Key(key), Self::Mapping(values)) => values.get(key)?,
                (PathSegment::Index(index), Self::Sequence(values)) => values.get(*index)?,
                _ => return None,
            };
        }
        Some(current)
    }

    pub fn scalar_value(scalar: Scalar) -> Self {
        Self::Scalar(Leaf::new(scalar))
    }

    pub(crate) fn at_path_mut(&mut self, path: &NodePath) -> Option<&mut Self> {
        let mut current = self;
        for segment in path.segments() {
            while let Self::Tagged { value, .. } = current {
                current = value;
            }
            current = match (segment, current) {
                (PathSegment::Key(key), Self::Mapping(values)) => values.get_mut(key)?,
                (PathSegment::Index(index), Self::Sequence(values)) => values.get_mut(*index)?,
                _ => return None,
            };
        }
        Some(current)
    }

    pub(crate) fn leaf(&self) -> Option<&Leaf> {
        match self {
            Self::Scalar(leaf) => Some(leaf),
            Self::Tagged { value, .. } => value.leaf(),
            Self::Mapping(_) | Self::Sequence(_) => None,
        }
    }

    pub(crate) fn leaf_mut(&mut self) -> Option<&mut Leaf> {
        match self {
            Self::Scalar(leaf) => Some(leaf),
            Self::Tagged { value, .. } => value.leaf_mut(),
            Self::Mapping(_) | Self::Sequence(_) => None,
        }
    }

    pub fn scalar(&self) -> Option<&Scalar> {
        self.leaf().map(Leaf::scalar)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PathSegment {
    Key(String),
    Index(usize),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodePath(Vec<PathSegment>);

impl NodePath {
    pub fn root() -> Self {
        Self::default()
    }

    pub fn child_key(&self, key: impl Into<String>) -> Self {
        let mut segments = self.0.clone();
        segments.push(PathSegment::Key(key.into()));
        Self(segments)
    }

    pub fn child_index(&self, index: usize) -> Self {
        let mut segments = self.0.clone();
        segments.push(PathSegment::Index(index));
        Self(segments)
    }

    pub(crate) fn segments(&self) -> &[PathSegment] {
        &self.0
    }

    /// Unambiguous canonical encoding of the path segments (`$/k:.../i:...`),
    /// immune to keys containing `.`, `[`, `/`, or `~`.
    pub(crate) fn canonical_key(&self) -> String {
        let mut encoded = String::from("$");
        for segment in &self.0 {
            encoded.push('/');
            match segment {
                PathSegment::Key(key) => {
                    encoded.push_str("k:");
                    encoded.push_str(&key.replace('~', "~0").replace('/', "~1"));
                }
                PathSegment::Index(index) => {
                    encoded.push_str("i:");
                    encoded.push_str(&index.to_string());
                }
            }
        }
        encoded
    }

    /// Deterministic 128-bit hex identifier derived from `canonical_key()`,
    /// stable across unrelated sibling additions/deletions for lossless
    /// three-way template merging.
    pub(crate) fn stable_token_id(&self) -> String {
        let digest = Sha256::digest(self.canonical_key().as_bytes());
        hex::encode(&digest[..16])
    }

    /// Top-level synchronization unit key, or `"$"` when the root is not a
    /// mapping.
    pub(crate) fn top_level_unit(&self) -> &str {
        match self.0.first() {
            Some(PathSegment::Key(key)) => key.as_str(),
            _ => "$",
        }
    }
}

impl fmt::Display for NodePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return formatter.write_str("$");
        }
        for (index, segment) in self.0.iter().enumerate() {
            match segment {
                PathSegment::Key(key) => {
                    if index > 0 {
                        formatter.write_str(".")?;
                    }
                    formatter.write_str(key)?;
                }
                PathSegment::Index(value) => write!(formatter, "[{value}]")?,
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LineEnding {
    Lf,
    CrLf,
}

impl LineEnding {
    pub(crate) fn detect(input: &str) -> Self {
        if input.contains("\r\n") {
            Self::CrLf
        } else {
            Self::Lf
        }
    }

    pub(crate) fn apply(self, value: &str) -> String {
        match self {
            Self::Lf => value.replace("\r\n", "\n"),
            Self::CrLf => value.replace("\r\n", "\n").replace('\n', "\r\n"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placeholder {
    token: String,
    path: NodePath,
}

impl Placeholder {
    pub(crate) fn new(token: String, path: NodePath) -> Self {
        Self { token, path }
    }

    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    pub(crate) fn path(&self) -> &NodePath {
        &self.path
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Template {
    body: String,
    placeholders: Vec<Placeholder>,
}

impl fmt::Debug for Template {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Template")
            .field("body", &"<redacted>")
            .field("placeholders", &self.placeholders.len())
            .finish()
    }
}

impl Drop for Template {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}

impl Template {
    pub(crate) fn new(body: String, placeholders: Vec<Placeholder>) -> Self {
        Self { body, placeholders }
    }

    pub(crate) fn body(&self) -> &str {
        &self.body
    }

    pub(crate) fn placeholders(&self) -> &[Placeholder] {
        &self.placeholders
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DotenvLayout {
    pub key: String,
    pub(crate) exported: bool,
    pub(crate) quote: QuoteStyle,
    pub(crate) leading: Vec<String>,
    pub(crate) inline_comment: Option<String>,
}

impl fmt::Debug for DotenvLayout {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DotenvLayout")
            .field("key", &self.key)
            .field("exported", &self.exported)
            .field("quote", &self.quote)
            .field("leading_lines", &self.leading.len())
            .field("has_inline_comment", &self.inline_comment.is_some())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuoteStyle {
    Unquoted,
    Single,
    Double,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "style", content = "size", rename_all = "snake_case")]
pub enum JsonIndent {
    Compact,
    Spaces(u8),
    Tab,
}

impl Default for JsonIndent {
    fn default() -> Self {
        Self::Spaces(2)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FormatLayout {
    Dotenv {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        leading_comments: Vec<String>,
        entries: Vec<DotenvLayout>,
        trailing_comments: Vec<String>,
    },
    Json {
        indent: JsonIndent,
        #[serde(default)]
        colon_space: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        template: Option<Template>,
    },
    Yaml {
        template: Option<Template>,
    },
    Toml {
        template: Option<Template>,
    },
}

impl fmt::Debug for FormatLayout {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dotenv {
                leading_comments,
                entries,
                trailing_comments,
            } => formatter
                .debug_struct("Dotenv")
                .field("leading_comment_count", &leading_comments.len())
                .field("entries", entries)
                .field("trailing_comment_count", &trailing_comments.len())
                .finish(),
            Self::Json {
                indent,
                colon_space,
                template,
            } => formatter
                .debug_struct("Json")
                .field("indent", indent)
                .field("colon_space", colon_space)
                .field("template", template)
                .finish(),
            Self::Yaml { template } => formatter
                .debug_struct("Yaml")
                .field("template", template)
                .finish(),
            Self::Toml { template } => formatter
                .debug_struct("Toml")
                .field("template", template)
                .finish(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Layout {
    line_ending: LineEnding,
    trailing_newline: bool,
    format: FormatLayout,
}

impl fmt::Debug for Layout {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Layout")
            .field("line_ending", &self.line_ending)
            .field("trailing_newline", &self.trailing_newline)
            .field("format", &self.format)
            .finish()
    }
}

impl Drop for Layout {
    fn drop(&mut self) {
        match &mut self.format {
            FormatLayout::Dotenv {
                leading_comments,
                entries,
                trailing_comments,
            } => {
                for comment in leading_comments {
                    comment.zeroize();
                }
                for comment in trailing_comments {
                    comment.zeroize();
                }
                for entry in entries {
                    for line in &mut entry.leading {
                        line.zeroize();
                    }
                    if let Some(comment) = &mut entry.inline_comment {
                        comment.zeroize();
                    }
                }
            }
            FormatLayout::Json { template, .. }
            | FormatLayout::Yaml { template }
            | FormatLayout::Toml { template } => {
                if let Some(template) = template {
                    template.body.zeroize();
                }
            }
        }
    }
}

impl Layout {
    pub fn new(line_ending: LineEnding, trailing_newline: bool) -> Self {
        Self::new_for_format(SourceFormat::Json, line_ending, trailing_newline)
    }

    pub(crate) fn new_for_format(
        format: SourceFormat,
        line_ending: LineEnding,
        trailing_newline: bool,
    ) -> Self {
        let format = match format {
            SourceFormat::Dotenv => FormatLayout::Dotenv {
                leading_comments: Vec::new(),
                entries: Vec::new(),
                trailing_comments: Vec::new(),
            },
            SourceFormat::Json => FormatLayout::Json {
                indent: JsonIndent::default(),
                colon_space: false,
                template: None,
            },
            SourceFormat::Yaml => FormatLayout::Yaml { template: None },
            SourceFormat::Toml => FormatLayout::Toml { template: None },
        };
        Self {
            line_ending,
            trailing_newline,
            format,
        }
    }

    pub(crate) fn line_ending(&self) -> LineEnding {
        self.line_ending
    }

    pub(crate) fn trailing_newline(&self) -> bool {
        self.trailing_newline
    }

    pub(crate) fn format_layout(&self) -> &FormatLayout {
        &self.format
    }

    pub(crate) fn set_leading_comments(&mut self, comments: Vec<String>) {
        if let FormatLayout::Dotenv {
            leading_comments, ..
        } = &mut self.format
        {
            *leading_comments = comments;
        }
    }

    pub(crate) fn leading_comments(&self) -> &[String] {
        match &self.format {
            FormatLayout::Dotenv {
                leading_comments, ..
            } => leading_comments,
            _ => &[],
        }
    }

    pub(crate) fn set_trailing_comments(&mut self, comments: Vec<String>) {
        if let FormatLayout::Dotenv {
            trailing_comments, ..
        } = &mut self.format
        {
            *trailing_comments = comments;
        }
    }

    pub(crate) fn trailing_comments(&self) -> &[String] {
        match &self.format {
            FormatLayout::Dotenv {
                trailing_comments, ..
            } => trailing_comments,
            _ => &[],
        }
    }

    pub(crate) fn set_dotenv(&mut self, new_entries: Vec<DotenvLayout>) {
        match &mut self.format {
            FormatLayout::Dotenv { entries, .. } => *entries = new_entries,
            other => {
                if !new_entries.is_empty() {
                    *other = FormatLayout::Dotenv {
                        leading_comments: Vec::new(),
                        entries: new_entries,
                        trailing_comments: Vec::new(),
                    };
                }
            }
        }
    }

    pub fn dotenv(&self) -> &[DotenvLayout] {
        match &self.format {
            FormatLayout::Dotenv { entries, .. } => entries,
            _ => &[],
        }
    }

    pub(crate) fn set_json_indent(&mut self, new_indent: JsonIndent) {
        if let FormatLayout::Json { indent, .. } = &mut self.format {
            *indent = new_indent;
        }
    }

    pub(crate) fn json_indent(&self) -> JsonIndent {
        match self.format {
            FormatLayout::Json { indent, .. } => indent,
            _ => JsonIndent::default(),
        }
    }

    pub(crate) fn set_json_colon_space(&mut self, enabled: bool) {
        if let FormatLayout::Json { colon_space, .. } = &mut self.format {
            *colon_space = enabled;
        }
    }

    pub(crate) fn json_colon_space(&self) -> bool {
        match self.format {
            FormatLayout::Json { colon_space, .. } => colon_space,
            _ => false,
        }
    }

    pub(crate) fn set_template(&mut self, new_template: Template) {
        match &mut self.format {
            FormatLayout::Json { template, .. }
            | FormatLayout::Yaml { template }
            | FormatLayout::Toml { template } => {
                *template = Some(new_template);
            }
            FormatLayout::Dotenv { .. } => {}
        }
    }

    pub(crate) fn template(&self) -> Option<&Template> {
        match &self.format {
            FormatLayout::Json { template, .. }
            | FormatLayout::Yaml { template }
            | FormatLayout::Toml { template } => template.as_ref(),
            FormatLayout::Dotenv { .. } => None,
        }
    }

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
            &base.line_ending,
            &ours.line_ending,
            &theirs.line_ending,
            &mut layout_conflict,
        );
        let (ours_nl, theirs_nl) = merge_field_sides(
            &base.trailing_newline,
            &ours.trailing_newline,
            &theirs.trailing_newline,
            &mut layout_conflict,
        );
        let (ours_format, theirs_format, dotenv_key_conflicts) = merge_format_layout(
            &base.format,
            &ours.format,
            &theirs.format,
            &mut layout_conflict,
        );

        LayoutMerge {
            ours_layout: Self {
                line_ending: ours_le,
                trailing_newline: ours_nl,
                format: ours_format,
            },
            theirs_layout: Self {
                line_ending: theirs_le,
                trailing_newline: theirs_nl,
                format: theirs_format,
            },
            dotenv_key_conflicts,
            layout_conflict,
        }
    }

    /// Ensures every dotenv entry present in `fallback` is also represented in
    /// `self` when a key was introduced from the opposite side.
    pub(crate) fn supplement_dotenv(&self, fallback: &Self) -> Self {
        let mut cloned = self.clone();
        if let (
            FormatLayout::Dotenv { entries, .. },
            FormatLayout::Dotenv {
                entries: fallback_entries,
                ..
            },
        ) = (&mut cloned.format, &fallback.format)
        {
            for entry in fallback_entries {
                if !entries.iter().any(|existing| existing.key == entry.key) {
                    entries.push(entry.clone());
                }
            }
        }
        cloned
    }

    /// Replaces the `DotenvLayout` entry for `key` with `entry` (or removes it
    /// if `None`), used when a key conflict resolves to a specific side.
    pub(crate) fn set_dotenv_entry(&mut self, key: &str, entry: Option<DotenvLayout>) {
        if let FormatLayout::Dotenv { entries, .. } = &mut self.format {
            if let Some(existing) = entries.iter_mut().find(|item| item.key == key) {
                if let Some(replacement) = entry {
                    *existing = replacement;
                } else {
                    entries.retain(|item| item.key != key);
                }
            } else if let Some(replacement) = entry {
                entries.push(replacement);
            }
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
    let body = if ours.body == theirs.body {
        ours.body.clone()
    } else if ours.body == base.body {
        theirs.body.clone()
    } else if theirs.body == base.body {
        ours.body.clone()
    } else {
        merge_text_lines(&base.body, &ours.body, &theirs.body).ok_or(())?
    };
    let placeholders = merge_placeholders(
        &body,
        &base.placeholders,
        &ours.placeholders,
        &theirs.placeholders,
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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceDocument {
    format: SourceFormat,
    root: Node,
    layout: Layout,
}

impl fmt::Debug for SourceDocument {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SourceDocument")
            .field("format", &self.format)
            .field("root", &self.root)
            .field("layout", &self.layout)
            .finish()
    }
}

impl SourceDocument {
    pub fn new(format: SourceFormat, root: Node, layout: Layout) -> Self {
        Self {
            format,
            root,
            layout,
        }
    }

    pub(crate) fn format(&self) -> SourceFormat {
        self.format
    }

    pub fn root(&self) -> &Node {
        &self.root
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn semantic_eq(&self, other: &Self) -> bool {
        self.format == other.format && self.root == other.root && self.layout == other.layout
    }

    /// Compares format and semantic data (all mapping keys and scalar values,
    /// allowing CST-reconciled key insertion order in TOML/YAML).
    pub fn data_eq(&self, other: &Self) -> bool {
        self.format == other.format && nodes_data_eq(&self.root, &other.root)
    }

    pub fn generate(&self) -> Result<Vec<u8>, SourceError> {
        super::generate(self)
    }

    /// Generates plaintext bytes and verifies that re-parsing them reproduces
    /// the same semantic document (and layout for dotenv). Prevents writing
    /// any ciphertext or plaintext that cannot round-trip cleanly.
    pub fn render_verified(&self) -> Result<(Vec<u8>, Self), SourceError> {
        let bytes = self.generate()?;
        let reparsed =
            super::parse(self.format, &bytes).map_err(|error| SourceError::Generate {
                format: self.format,
                reason: format!("rendered plaintext does not re-parse: {error}"),
            })?;
        let preserved = if self.format == SourceFormat::Dotenv {
            reparsed.semantic_eq(self)
        } else {
            reparsed.data_eq(self)
        };
        if !preserved {
            return Err(SourceError::Generate {
                format: self.format,
                reason: "rendered plaintext changed semantics".to_owned(),
            });
        }
        Ok((bytes, reparsed))
    }
}

fn nodes_data_eq(left: &Node, right: &Node) -> bool {
    match (left, right) {
        (Node::Mapping(left_map), Node::Mapping(right_map)) => {
            left_map.len() == right_map.len()
                && left_map.iter().all(|(key, left_value)| {
                    right_map
                        .get(key)
                        .is_some_and(|right_value| nodes_data_eq(left_value, right_value))
                })
        }
        (Node::Sequence(left_seq), Node::Sequence(right_seq)) => {
            left_seq.len() == right_seq.len()
                && left_seq
                    .iter()
                    .zip(right_seq)
                    .all(|(l, r)| nodes_data_eq(l, r))
        }
        (Node::Scalar(l), Node::Scalar(r)) => l.scalar() == r.scalar(),
        (Node::Tagged { tag: lt, value: lv }, Node::Tagged { tag: rt, value: rv }) => {
            lt == rt && nodes_data_eq(lv, rv)
        }
        _ => false,
    }
}

#[derive(Debug, Error)]
pub enum SourceError {
    #[error("{format} input is not UTF-8")]
    NonUtf8 { format: SourceFormat },
    #[error("{format} input begins with a UTF-8 BOM; remove the BOM before sealing")]
    Utf8Bom { format: SourceFormat },
    #[error("invalid {format} document")]
    Parse {
        format: SourceFormat,
        reason: String,
    },
    #[error("duplicate key {path} in {format} document")]
    DuplicateKey {
        format: SourceFormat,
        path: NodePath,
    },
    #[error("unsupported key at {path} in {format} document")]
    UnsupportedKey {
        format: SourceFormat,
        path: NodePath,
    },
    #[error("unresolved conflict markers in {format} document")]
    ConflictMarkers { format: SourceFormat },
    #[error("could not generate {format} document")]
    Generate {
        format: SourceFormat,
        reason: String,
    },
    #[error("layout does not match semantic node at {0}")]
    LayoutMismatch(NodePath),
}
