use std::collections::BTreeMap;
use std::io;

use serde::Serialize;
use serde::de::DeserializeSeed;
use serde_json::ser::{CompactFormatter, Formatter, PrettyFormatter, Serializer};

use super::strict::NodeSeed;
use super::{
    JsonIndent, Layout, LineEnding, Node, NodePath, Placeholder, RawScalar, Scalar, SourceDocument,
    SourceError, Template,
};
use crate::config::SourceFormat;

pub(super) fn parse(input: &str) -> Result<SourceDocument, SourceError> {
    let mut deserializer = serde_json::Deserializer::from_str(input);
    let root = NodeSeed::root(SourceFormat::Json)
        .deserialize(&mut deserializer)
        .map_err(|error| SourceError::Parse {
            format: SourceFormat::Json,
            reason: error.to_string(),
        })?;
    deserializer.end().map_err(|error| SourceError::Parse {
        format: SourceFormat::Json,
        reason: error.to_string(),
    })?;
    let mut layout = Layout::new_for_format(
        SourceFormat::Json,
        LineEnding::detect(input),
        input.ends_with('\n'),
    );
    let indent = detect_indent(input);
    layout.set_json_indent(indent);
    layout.set_json_colon_space(detect_compact_colon_space(input, indent));
    let mut raw_scalars = BTreeMap::new();
    if let Some((template, scalars)) = build_json_template(input, &root) {
        layout.set_template(template);
        raw_scalars = scalars;
    }
    Ok(SourceDocument::with_raw_scalars(
        SourceFormat::Json,
        root,
        layout,
        raw_scalars,
    ))
}

pub(super) fn generate(document: &SourceDocument) -> Result<Vec<u8>, SourceError> {
    if let Some(template) = document.layout().template()
        && template_matches_structure(template, document.root())
    {
        let output = substitute_single_pass(template, document.root(), document.raw_scalars())?;
        return Ok(document.layout().line_ending().apply(&output).into_bytes());
    }

    let value = to_value(document.root())?;
    let mut output = match document.layout().json_indent() {
        JsonIndent::Compact => {
            if document.layout().json_colon_space() {
                serialize_compact_spaced(&value)?
            } else {
                serde_json::to_string(&value).map_err(|error| SourceError::Generate {
                    format: SourceFormat::Json,
                    reason: error.to_string(),
                })?
            }
        }
        JsonIndent::Tab => serialize_with_indent(&value, b"\t")?,
        JsonIndent::Spaces(count) => {
            let indent = vec![b' '; usize::from(count.max(1))];
            serialize_with_indent(&value, &indent)?
        }
    };
    if document.layout().trailing_newline() {
        output.push('\n');
    }
    Ok(document.layout().line_ending().apply(&output).into_bytes())
}

fn template_matches_structure(template: &Template, root: &Node) -> bool {
    let mut leaf_count = 0_usize;
    count_leaves(root, &mut leaf_count);
    if leaf_count != template.placeholders().len() {
        return false;
    }
    template.placeholders().iter().all(|placeholder| {
        root.at_path(placeholder.path())
            .and_then(Node::scalar)
            .is_some()
    })
}

fn count_leaves(node: &Node, count: &mut usize) {
    match node {
        Node::Mapping(values) => {
            for value in values.values() {
                count_leaves(value, count);
            }
        }
        Node::Sequence(values) => {
            for value in values {
                count_leaves(value, count);
            }
        }
        Node::Scalar(_) => *count += 1,
        Node::Tagged { value, .. } => count_leaves(value, count),
    }
}

fn substitute_single_pass(
    template: &Template,
    root: &Node,
    raw_scalars: &BTreeMap<NodePath, RawScalar>,
) -> Result<String, SourceError> {
    let body = template.body();
    let mut spans = Vec::with_capacity(template.placeholders().len());
    for placeholder in template.placeholders() {
        let Some(start) = body.find(placeholder.token()) else {
            return Err(SourceError::LayoutMismatch(placeholder.path().clone()));
        };
        let end = start + placeholder.token().len();
        let Some(node) = root.at_path(placeholder.path()) else {
            return Err(SourceError::LayoutMismatch(placeholder.path().clone()));
        };
        let Some(scalar) = node.scalar() else {
            return Err(SourceError::LayoutMismatch(placeholder.path().clone()));
        };
        let replacement = if let Some(raw) = raw_scalars
            .get(placeholder.path())
            .and_then(|entry| entry.preserved_raw(scalar))
        {
            raw.to_owned()
        } else {
            let value = to_value(node)?;
            serde_json::to_string(&value).map_err(|error| SourceError::Generate {
                format: SourceFormat::Json,
                reason: error.to_string(),
            })?
        };
        spans.push((start, end, replacement));
    }
    spans.sort_by_key(|(start, _, _)| *start);
    let mut output = String::with_capacity(body.len());
    let mut cursor = 0_usize;
    for (start, end, replacement) in spans {
        if start < cursor {
            return Err(SourceError::Generate {
                format: SourceFormat::Json,
                reason: "overlapping JSON placeholder spans".to_owned(),
            });
        }
        output.push_str(&body[cursor..start]);
        output.push_str(&replacement);
        cursor = end;
    }
    output.push_str(&body[cursor..]);
    Ok(output)
}

struct JsonReplacement {
    start: usize,
    end: usize,
    token: String,
    path: NodePath,
    raw_source: String,
}

fn build_json_template(
    input: &str,
    root: &Node,
) -> Option<(Template, BTreeMap<NodePath, RawScalar>)> {
    let normalized = input.replace("\r\n", "\n");
    let mut scanner = JsonScanner::new(&normalized);
    let mut replacements = Vec::new();
    scanner.scan_value(&NodePath::root(), &mut replacements)?;
    scanner.skip_ws();
    if scanner.pos != normalized.len() {
        return None;
    }
    replacements.sort_by_key(|replacement| std::cmp::Reverse(replacement.start));
    let mut body = normalized.clone();
    for replacement in &replacements {
        body.replace_range(replacement.start..replacement.end, &replacement.token);
    }
    replacements.reverse();
    let mut placeholders = Vec::with_capacity(replacements.len());
    let mut raw_scalars = BTreeMap::new();
    for replacement in replacements {
        if let Some(scalar) = root.at_path(&replacement.path).and_then(Node::scalar) {
            let default_rendered = to_value(&Node::Scalar(scalar.clone()))
                .ok()
                .and_then(|value| serde_json::to_string(&value).ok());
            if default_rendered.as_deref() != Some(replacement.raw_source.as_str()) {
                raw_scalars.insert(
                    replacement.path.clone(),
                    RawScalar::new(replacement.raw_source, scalar.clone()),
                );
            }
        }
        placeholders.push(Placeholder::new(replacement.token, replacement.path));
    }
    Some((Template::new(body, placeholders), raw_scalars))
}

struct JsonScanner<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonScanner<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn scan_value(
        &mut self,
        path: &NodePath,
        replacements: &mut Vec<JsonReplacement>,
    ) -> Option<()> {
        self.skip_ws();
        let &first = self.bytes.get(self.pos)?;
        match first {
            b'{' => self.scan_object(path, replacements),
            b'[' => self.scan_array(path, replacements),
            b'"' => {
                let start = self.pos;
                self.scan_string()?;
                self.push_scalar(start, self.pos, path, replacements);
                Some(())
            }
            _ => {
                let start = self.pos;
                while let Some(&b) = self.bytes.get(self.pos) {
                    if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b',' | b'}' | b']') {
                        break;
                    }
                    self.pos += 1;
                }
                if self.pos == start {
                    return None;
                }
                self.push_scalar(start, self.pos, path, replacements);
                Some(())
            }
        }
    }

    fn push_scalar(
        &self,
        start: usize,
        end: usize,
        path: &NodePath,
        replacements: &mut Vec<JsonReplacement>,
    ) {
        let token = format!("\u{001f}GV_{}\u{001f}", path.stable_token_id());
        replacements.push(JsonReplacement {
            start,
            end,
            token,
            path: path.clone(),
            raw_source: self.input[start..end].to_owned(),
        });
    }

    fn scan_object(
        &mut self,
        path: &NodePath,
        replacements: &mut Vec<JsonReplacement>,
    ) -> Option<()> {
        self.pos += 1; // '{'
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Some(());
        }
        loop {
            self.skip_ws();
            let key_start = self.pos;
            self.scan_string()?;
            let key: String = serde_json::from_str(&self.input[key_start..self.pos]).ok()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return None;
            }
            self.pos += 1;
            let child_path = path.child_key(key);
            self.scan_value(&child_path, replacements)?;
            self.skip_ws();
            match self.bytes.get(self.pos)? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn scan_array(
        &mut self,
        path: &NodePath,
        replacements: &mut Vec<JsonReplacement>,
    ) -> Option<()> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Some(());
        }
        let mut index = 0_usize;
        loop {
            self.scan_value(&path.child_index(index), replacements)?;
            index += 1;
            self.skip_ws();
            match self.bytes.get(self.pos)? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    fn scan_string(&mut self) -> Option<()> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return None;
        }
        self.pos += 1;
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'\\' => {
                    self.bytes.get(self.pos)?;
                    self.pos += 1;
                }
                b'"' => return Some(()),
                _ => {}
            }
        }
        None
    }
}

struct SpacedCompactFormatter;

impl Formatter for SpacedCompactFormatter {
    fn begin_object_key<W>(&mut self, writer: &mut W, first: bool) -> io::Result<()>
    where
        W: ?Sized + io::Write,
    {
        if !first {
            writer.write_all(b", ")?;
        }
        Ok(())
    }

    fn begin_object_value<W>(&mut self, writer: &mut W) -> io::Result<()>
    where
        W: ?Sized + io::Write,
    {
        writer.write_all(b": ")
    }

    fn begin_array_value<W>(&mut self, writer: &mut W, first: bool) -> io::Result<()>
    where
        W: ?Sized + io::Write,
    {
        if !first {
            writer.write_all(b", ")?;
        }
        Ok(())
    }

    fn write_null<W>(&mut self, writer: &mut W) -> io::Result<()>
    where
        W: ?Sized + io::Write,
    {
        CompactFormatter.write_null(writer)
    }
}

fn serialize_compact_spaced(value: &serde_json::Value) -> Result<String, SourceError> {
    let mut buffer = Vec::new();
    let mut serializer = Serializer::with_formatter(&mut buffer, SpacedCompactFormatter);
    value
        .serialize(&mut serializer)
        .map_err(|error| SourceError::Generate {
            format: SourceFormat::Json,
            reason: error.to_string(),
        })?;
    String::from_utf8(buffer).map_err(|error| SourceError::Generate {
        format: SourceFormat::Json,
        reason: error.to_string(),
    })
}

fn serialize_with_indent(value: &serde_json::Value, indent: &[u8]) -> Result<String, SourceError> {
    let mut buffer = Vec::new();
    let formatter = PrettyFormatter::with_indent(indent);
    let mut serializer = Serializer::with_formatter(&mut buffer, formatter);
    value
        .serialize(&mut serializer)
        .map_err(|error| SourceError::Generate {
            format: SourceFormat::Json,
            reason: error.to_string(),
        })?;
    String::from_utf8(buffer).map_err(|error| SourceError::Generate {
        format: SourceFormat::Json,
        reason: error.to_string(),
    })
}

fn detect_indent(input: &str) -> JsonIndent {
    let normalized = input.replace("\r\n", "\n");
    if !normalized.trim_end().contains('\n') {
        return JsonIndent::Compact;
    }
    for line in normalized.lines().skip(1) {
        if let Some(first) = line.bytes().next() {
            if first == b'\t' {
                return JsonIndent::Tab;
            }
            if first == b' ' {
                let spaces = line.bytes().take_while(|byte| *byte == b' ').count();
                if let Ok(count) = u8::try_from(spaces.min(16))
                    && count > 0
                {
                    return JsonIndent::Spaces(count);
                }
            }
        }
    }
    JsonIndent::default()
}

fn detect_compact_colon_space(input: &str, indent: JsonIndent) -> bool {
    if indent != JsonIndent::Compact {
        return false;
    }
    let bytes = input.as_bytes();
    let mut in_string = false;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        if b == b'"' {
            in_string = true;
        } else if b == b':' {
            return bytes.get(idx + 1) == Some(&b' ');
        }
    }
    false
}

fn to_value(node: &Node) -> Result<serde_json::Value, SourceError> {
    match node {
        Node::Mapping(values) => values
            .iter()
            .map(|(key, value)| Ok((key.clone(), to_value(value)?)))
            .collect::<Result<serde_json::Map<_, _>, _>>()
            .map(serde_json::Value::Object),
        Node::Sequence(values) => values
            .iter()
            .map(to_value)
            .collect::<Result<Vec<_>, _>>()
            .map(serde_json::Value::Array),
        Node::Scalar(Scalar::String(value)) => Ok(serde_json::Value::String(value.clone())),
        Node::Scalar(Scalar::Integer(value) | Scalar::Float(value)) => value
            .parse::<serde_json::Number>()
            .map(serde_json::Value::Number)
            .map_err(|error| SourceError::Generate {
                format: SourceFormat::Json,
                reason: error.to_string(),
            }),
        Node::Scalar(Scalar::Bool(value)) => Ok(serde_json::Value::Bool(*value)),
        Node::Scalar(Scalar::Null) => Ok(serde_json::Value::Null),
        Node::Scalar(Scalar::DateTime(_)) | Node::Tagged { .. } => Err(SourceError::Generate {
            format: SourceFormat::Json,
            reason: "unsupported JSON node type".to_owned(),
        }),
    }
}
