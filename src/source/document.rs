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

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "node", content = "value", rename_all = "snake_case")]
pub enum Node {
    Mapping(IndexMap<String, Node>),
    Sequence(Vec<Node>),
    Scalar(Scalar),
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

    pub(crate) fn scalar(&self) -> Option<&Scalar> {
        match self {
            Self::Scalar(value) => Some(value),
            Self::Tagged { value, .. } => value.scalar(),
            Self::Mapping(_) | Self::Sequence(_) => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum PathSegment {
    Key(String),
    Index(usize),
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    pub fn canonical_key(&self) -> String {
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
    pub fn top_level_unit(&self) -> &str {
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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placeholder {
    token: String,
    path: NodePath,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_scalar: Option<Scalar>,
}

impl fmt::Debug for Placeholder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Placeholder")
            .field("token", &self.token)
            .field("path", &self.path)
            .field(
                "raw_source",
                &self.raw_source.as_ref().map(|_| "<redacted>"),
            )
            .field("original_scalar", &self.original_scalar)
            .finish()
    }
}

impl Drop for Placeholder {
    fn drop(&mut self) {
        if let Some(raw) = &mut self.raw_source {
            raw.zeroize();
        }
    }
}

impl Placeholder {
    pub(crate) fn new(token: String, path: NodePath) -> Self {
        Self {
            token,
            path,
            raw_source: None,
            original_scalar: None,
        }
    }

    pub(crate) fn with_raw(
        token: String,
        path: NodePath,
        raw_source: String,
        original_scalar: Scalar,
    ) -> Self {
        Self {
            token,
            path,
            raw_source: Some(raw_source),
            original_scalar: Some(original_scalar),
        }
    }

    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    pub(crate) fn path(&self) -> &NodePath {
        &self.path
    }

    pub(crate) fn raw_source(&self) -> Option<&str> {
        self.raw_source.as_deref()
    }

    pub(crate) fn original_scalar(&self) -> Option<&Scalar> {
        self.original_scalar.as_ref()
    }

    pub(crate) fn set_raw(&mut self, raw_source: Option<String>, original_scalar: Option<Scalar>) {
        self.raw_source = raw_source;
        self.original_scalar = original_scalar;
    }

    /// Returns the original source literal when the semantic scalar at this
    /// path has not changed since parsing.
    pub(crate) fn preserved_raw(&self, current: &Scalar) -> Option<&str> {
        if self.original_scalar.as_ref() == Some(current) {
            self.raw_source.as_deref()
        } else {
            None
        }
    }

    pub(crate) fn without_raw(&self) -> Self {
        Self {
            token: self.token.clone(),
            path: self.path.clone(),
            raw_source: None,
            original_scalar: None,
        }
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

    pub(crate) fn placeholders_mut(&mut self) -> &mut [Placeholder] {
        &mut self.placeholders
    }

    pub(crate) fn without_raw(&self) -> Self {
        Self {
            body: self.body.clone(),
            placeholders: self
                .placeholders
                .iter()
                .map(Placeholder::without_raw)
                .collect(),
        }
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
                entries,
                trailing_comments,
            } => formatter
                .debug_struct("Dotenv")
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
                entries,
                trailing_comments,
            } => {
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

    pub fn new_for_format(
        format: SourceFormat,
        line_ending: LineEnding,
        trailing_newline: bool,
    ) -> Self {
        let format = match format {
            SourceFormat::Dotenv => FormatLayout::Dotenv {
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

    /// Returns a copy stripped of per-leaf raw scalar literals so baseline
    /// layout digests and structural comparisons do not treat pure value edits
    /// as layout changes.
    pub(crate) fn without_raw_scalars(&self) -> Self {
        let format = match &self.format {
            FormatLayout::Dotenv {
                entries,
                trailing_comments,
            } => FormatLayout::Dotenv {
                entries: entries.clone(),
                trailing_comments: trailing_comments.clone(),
            },
            FormatLayout::Json {
                indent,
                colon_space,
                template,
            } => FormatLayout::Json {
                indent: *indent,
                colon_space: *colon_space,
                template: template.as_ref().map(Template::without_raw),
            },
            FormatLayout::Yaml { template } => FormatLayout::Yaml {
                template: template.as_ref().map(Template::without_raw),
            },
            FormatLayout::Toml { template } => FormatLayout::Toml {
                template: template.as_ref().map(Template::without_raw),
            },
        };
        Self {
            line_ending: self.line_ending,
            trailing_newline: self.trailing_newline,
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

    pub(crate) fn template_mut(&mut self) -> Option<&mut Template> {
        match &mut self.format {
            FormatLayout::Json { template, .. }
            | FormatLayout::Yaml { template }
            | FormatLayout::Toml { template } => template.as_mut(),
            FormatLayout::Dotenv { .. } => None,
        }
    }

    pub fn merge_three_way(base: &Self, ours: &Self, theirs: &Self) -> Option<Self> {
        if ours == theirs {
            return Some(ours.clone());
        }
        if ours == base {
            return Some(theirs.clone());
        }
        if theirs == base {
            return Some(ours.clone());
        }
        let line_ending = merge_field(&base.line_ending, &ours.line_ending, &theirs.line_ending)?;
        let trailing_newline = merge_field(
            &base.trailing_newline,
            &ours.trailing_newline,
            &theirs.trailing_newline,
        )?;
        let format = match (&base.format, &ours.format, &theirs.format) {
            (
                FormatLayout::Dotenv {
                    entries: base_entries,
                    trailing_comments: base_trailing,
                },
                FormatLayout::Dotenv {
                    entries: our_entries,
                    trailing_comments: our_trailing,
                },
                FormatLayout::Dotenv {
                    entries: their_entries,
                    trailing_comments: their_trailing,
                },
            ) => FormatLayout::Dotenv {
                entries: merge_dotenv(base_entries, our_entries, their_entries)?,
                trailing_comments: merge_field(base_trailing, our_trailing, their_trailing)?,
            },
            (
                FormatLayout::Json {
                    indent: base_i,
                    colon_space: base_cs,
                    template: base_t,
                },
                FormatLayout::Json {
                    indent: our_i,
                    colon_space: our_cs,
                    template: our_t,
                },
                FormatLayout::Json {
                    indent: their_i,
                    colon_space: their_cs,
                    template: their_t,
                },
            ) => FormatLayout::Json {
                indent: merge_field(base_i, our_i, their_i)?,
                colon_space: merge_field(base_cs, our_cs, their_cs)?,
                // JSON carries no comments; if both sides structurally altered
                // the text in overlapping lines, drop the template and let the
                // formatter render the merged tree with preserved indent/spacing.
                template: merge_template(base_t.as_ref(), our_t.as_ref(), their_t.as_ref())
                    .ok()
                    .flatten(),
            },
            (
                FormatLayout::Yaml { template: base_t },
                FormatLayout::Yaml { template: our_t },
                FormatLayout::Yaml { template: their_t },
            ) => FormatLayout::Yaml {
                template: merge_template(base_t.as_ref(), our_t.as_ref(), their_t.as_ref()).ok()?,
            },
            (
                FormatLayout::Toml { template: base_t },
                FormatLayout::Toml { template: our_t },
                FormatLayout::Toml { template: their_t },
            ) => FormatLayout::Toml {
                template: merge_template(base_t.as_ref(), our_t.as_ref(), their_t.as_ref()).ok()?,
            },
            _ => return None,
        };
        Some(Self {
            line_ending,
            trailing_newline,
            format,
        })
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
                // Both sides exist; pick the token that actually appears in the
                // merged body and prefer the side whose raw literal changed.
                let mut entry = if merged_body.contains(our.token()) {
                    our.clone()
                } else {
                    their.clone()
                };
                if base_p.is_some_and(|b| b.raw_source() == our.raw_source())
                    && merged_body.contains(their.token())
                {
                    entry.set_raw(
                        their.raw_source().map(str::to_owned),
                        their.original_scalar().cloned(),
                    );
                }
                entry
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

fn merge_dotenv(
    base: &[DotenvLayout],
    ours: &[DotenvLayout],
    theirs: &[DotenvLayout],
) -> Option<Vec<DotenvLayout>> {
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
    let (primary, secondary) = if ours_shared == theirs_shared {
        (ours, theirs)
    } else if ours_shared == base_shared {
        (theirs, ours)
    } else if theirs_shared == base_shared {
        (ours, theirs)
    } else {
        return None;
    };
    let mut order = Vec::with_capacity(base.len().max(ours.len()).max(theirs.len()));
    for entries in [primary, secondary, base] {
        for entry in entries {
            if !order.contains(&entry.key) {
                order.push(entry.key.clone());
            }
        }
    }
    let mut merged = Vec::with_capacity(order.len());
    for key in order {
        let base_entry = base.iter().find(|entry| entry.key == key);
        let our_entry = ours.iter().find(|entry| entry.key == key);
        let their_entry = theirs.iter().find(|entry| entry.key == key);
        let entry = merge_field(&base_entry, &our_entry, &their_entry)?;
        if let Some(entry) = entry {
            merged.push(entry.clone());
        }
    }
    Some(merged)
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

    /// Compares format and semantic data (all mapping keys and values,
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
        (Node::Scalar(l), Node::Scalar(r)) => l == r,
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
