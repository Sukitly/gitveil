use std::fmt;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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

    pub(super) const fn from_parts(
        line_ending: LineEnding,
        trailing_newline: bool,
        format: FormatLayout,
    ) -> Self {
        Self {
            line_ending,
            trailing_newline,
            format,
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
