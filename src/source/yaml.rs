use std::collections::BTreeMap;

use serde::de::DeserializeSeed;
use yaml_edit::{Mapping, YamlFile, YamlNode};

use super::strict::NodeSeed;
use super::{
    Layout, LineEnding, Node, NodePath, Placeholder, RawScalar, Scalar, SourceDocument,
    SourceError, Template,
};
use crate::config::SourceFormat;

pub(super) fn parse(input: &str) -> Result<SourceDocument, SourceError> {
    let syntax = validate_lossless_syntax(input)?;
    let mut documents = Vec::new();
    for deserializer in yaml_serde::Deserializer::from_str(input) {
        documents.push(
            NodeSeed::root(SourceFormat::Yaml)
                .deserialize(deserializer)
                .map_err(|error| SourceError::Parse {
                    format: SourceFormat::Yaml,
                    reason: error.to_string(),
                })?,
        );
    }
    let document_count = documents.len();
    let root = match document_count {
        0 => Node::Scalar(Scalar::Null),
        1 => documents.remove(0),
        _ => Node::Sequence(documents),
    };
    let mut root = strip_tags(root);
    let mut layout = Layout::new_for_format(
        SourceFormat::Yaml,
        LineEnding::detect(input),
        input.ends_with('\n'),
    );
    let (body, replacements, aliases) = scrub_lossless_template(&syntax, input, document_count)?;
    for path in aliases {
        if !root.remove_at_path(&path) {
            return Err(SourceError::LayoutMismatch(path));
        }
    }
    let mut placeholders = Vec::with_capacity(replacements.len());
    let mut raw_scalars = BTreeMap::new();
    for replacement in replacements {
        if let Some(scalar) = root.at_path(&replacement.path).and_then(Node::scalar) {
            let default_rendered = body.find(&replacement.token).and_then(|token_start| {
                render_scalar_in_context(&Node::Scalar(scalar.clone()), &body, token_start, None)
                    .ok()
            });
            if default_rendered.as_deref() != Some(replacement.raw_source.as_str()) {
                raw_scalars.insert(
                    replacement.path.clone(),
                    RawScalar::new(replacement.raw_source, scalar.clone()),
                );
            }
        }
        placeholders.push(Placeholder::new(replacement.token, replacement.path));
    }
    layout.set_template(Template::new(body, placeholders));
    Ok(SourceDocument::with_raw_scalars(
        SourceFormat::Yaml,
        root,
        layout,
        raw_scalars,
    ))
}

pub(super) fn generate(document: &SourceDocument) -> Result<Vec<u8>, SourceError> {
    let Some(template) = document.layout().template() else {
        return Err(SourceError::Generate {
            format: SourceFormat::Yaml,
            reason: "YAML layout template is missing".to_owned(),
        });
    };

    let exact_match = template_matches_structure(template, document.root());
    if exact_match {
        let output =
            substitute_single_pass(template, document.root(), document.raw_scalars(), false)?;
        return Ok(document.layout().line_ending().apply(&output).into_bytes());
    }

    // Structural change (e.g. concurrent key addition or deletion): substitute
    // surviving placeholders into a valid CST, then reconcile the mapping via
    // `yaml-edit` to preserve existing comments and formatting.
    let populated =
        substitute_single_pass(template, document.root(), document.raw_scalars(), true)?;
    let syntax = populated
        .parse::<YamlFile>()
        .map_err(|error| generate_error(error.to_string()))?;
    let mut docs = syntax.documents();
    let Some(yaml_doc) = docs.next() else {
        return Err(generate_error("YAML CST has no document to reconcile"));
    };
    if docs.next().is_some() {
        return Err(generate_error(
            "structural reconciliation is unsupported for multi-document YAML",
        ));
    }
    let Some(mapping) = yaml_doc.as_mapping() else {
        return Err(generate_error(
            "structural reconciliation requires a YAML mapping root",
        ));
    };
    reconcile_yaml_mapping(&mapping, document.root(), &NodePath::root())?;
    let mut output = syntax.to_string();
    if document.layout().trailing_newline() && !output.ends_with('\n') {
        output.push('\n');
    } else if !document.layout().trailing_newline() {
        while output.ends_with('\n') {
            output.pop();
        }
    }
    Ok(document.layout().line_ending().apply(&output).into_bytes())
}

fn template_matches_structure(template: &Template, root: &Node) -> bool {
    if template.placeholders().is_empty() && matches!(root, Node::Scalar(Scalar::Null)) {
        return true;
    }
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

/// Replaces all template placeholders in a single pass using byte spans from
/// the original template body, preventing rendered secret values from ever
/// colliding with subsequent placeholder tokens.
fn substitute_single_pass(
    template: &Template,
    root: &Node,
    raw_scalars: &BTreeMap<NodePath, RawScalar>,
    allow_missing: bool,
) -> Result<String, SourceError> {
    let body = template.body();
    let mut spans = Vec::with_capacity(template.placeholders().len());
    for placeholder in template.placeholders() {
        let Some(start) = body.find(placeholder.token()) else {
            return Err(SourceError::LayoutMismatch(placeholder.path().clone()));
        };
        let end = start + placeholder.token().len();
        let raw_entry = raw_scalars.get(placeholder.path());
        let replacement = match root.at_path(placeholder.path()) {
            Some(node) => match node.scalar() {
                Some(scalar) => {
                    if let Some(raw) = raw_entry.and_then(|entry| entry.preserved_raw(scalar)) {
                        raw.to_owned()
                    } else {
                        render_scalar_in_context(
                            node,
                            body,
                            start,
                            raw_entry.map(RawScalar::raw_source),
                        )?
                    }
                }
                None if allow_missing => "null".to_owned(),
                None => return Err(SourceError::LayoutMismatch(placeholder.path().clone())),
            },
            None if allow_missing => "null".to_owned(),
            None => return Err(SourceError::LayoutMismatch(placeholder.path().clone())),
        };
        spans.push((start, end, replacement));
    }
    spans.sort_by_key(|(start, _, _)| *start);
    let mut output = String::with_capacity(body.len());
    let mut cursor = 0_usize;
    for (start, end, replacement) in spans {
        if start < cursor {
            return Err(generate_error("overlapping YAML placeholder spans"));
        }
        output.push_str(&body[cursor..start]);
        output.push_str(&replacement);
        cursor = end;
    }
    output.push_str(&body[cursor..]);
    Ok(output)
}

fn reconcile_yaml_mapping(
    mapping: &Mapping,
    node: &Node,
    path: &NodePath,
) -> Result<(), SourceError> {
    let Node::Mapping(values) = node else {
        return Err(SourceError::LayoutMismatch(path.clone()));
    };
    let existing_keys: Vec<String> = mapping
        .entries()
        .filter_map(|entry| entry.key_node().and_then(|k| k.as_scalar().cloned()))
        .map(|scalar| scalar.as_string())
        .collect();
    for key in &existing_keys {
        if !values.contains_key(key) {
            mapping.remove(key.as_str());
        }
    }
    for entry in mapping.entries() {
        let Some(key) = entry
            .key_node()
            .and_then(|k| k.as_scalar().cloned())
            .map(|s| s.as_string())
        else {
            continue;
        };
        let Some(target) = values.get(&key) else {
            continue;
        };
        let child_path = path.child_key(&key);
        if let Some(value_node) = entry.value_node() {
            if let (Some(child_map), Node::Mapping(_)) = (value_node.as_mapping(), target) {
                reconcile_yaml_mapping(child_map, target, &child_path)?;
            } else if value_node.as_scalar().is_none() || target.scalar().is_none() {
                mapping.set(key.as_str(), node_to_yaml_edit(target)?);
            }
        }
    }
    for (key, child) in values {
        if !existing_keys.contains(key) {
            mapping.set(key.as_str(), node_to_yaml_edit(child)?);
        }
    }
    Ok(())
}

fn node_to_yaml_edit(node: &Node) -> Result<YamlNode, SourceError> {
    let rendered = match node.scalar() {
        Some(Scalar::String(text) | Scalar::DateTime(text))
            if text.contains('\n') || text.contains('\r') =>
        {
            format!("{}\n", render_double_quoted_yaml_string(text))
        }
        _ => {
            let value = to_yaml_value(node)?;
            yaml_serde::to_string(&value).map_err(|error| generate_error(error.to_string()))?
        }
    };
    let file = rendered
        .parse::<YamlFile>()
        .map_err(|error| generate_error(error.to_string()))?;
    let doc = file
        .document()
        .ok_or_else(|| generate_error("could not build YAML node"))?;
    if let Some(mapping) = doc.as_mapping() {
        Ok(YamlNode::Mapping(mapping))
    } else if let Some(sequence) = doc.as_sequence() {
        Ok(YamlNode::Sequence(sequence))
    } else if let Some(scalar) = doc.as_scalar() {
        Ok(YamlNode::Scalar(scalar))
    } else {
        Err(generate_error("unsupported YAML node"))
    }
}

fn strip_tags(node: Node) -> Node {
    match node {
        Node::Mapping(values) => Node::Mapping(
            values
                .into_iter()
                .map(|(key, value)| (key, strip_tags(value)))
                .collect(),
        ),
        Node::Sequence(values) => Node::Sequence(values.into_iter().map(strip_tags).collect()),
        Node::Tagged { value, .. } => strip_tags(*value),
        Node::Scalar(_) => node,
    }
}

fn validate_lossless_syntax(input: &str) -> Result<YamlFile, SourceError> {
    let file = input
        .parse::<YamlFile>()
        .map_err(|error| SourceError::Parse {
            format: SourceFormat::Yaml,
            reason: error.to_string(),
        })?;
    if file.to_string() != input {
        return Err(SourceError::Parse {
            format: SourceFormat::Yaml,
            reason: "YAML syntax could not be represented losslessly".to_owned(),
        });
    }
    Ok(file)
}

#[derive(Debug)]
struct YamlReplacement {
    start: usize,
    end: usize,
    token: String,
    path: NodePath,
    raw_source: String,
}

fn scrub_lossless_template(
    file: &YamlFile,
    input: &str,
    document_count: usize,
) -> Result<(String, Vec<YamlReplacement>, Vec<NodePath>), SourceError> {
    let mut replacements = Vec::new();
    let mut references = Vec::new();
    for (index, document) in file.documents().enumerate() {
        let path = if document_count > 1 {
            NodePath::root().child_index(index)
        } else {
            NodePath::root()
        };
        if let Some(mapping) = document.as_mapping() {
            walk_yaml_mapping(&mapping, &path, &mut replacements, &mut references)?;
        } else if let Some(sequence) = document.as_sequence() {
            walk_yaml_sequence(&sequence, &path, &mut replacements, &mut references)?;
        } else if let Some(scalar) = document.as_scalar() {
            add_yaml_scalar(&scalar, path, &mut replacements);
        }
    }
    replacements.sort_by_key(|replacement| std::cmp::Reverse(replacement.start));
    let mut body = input.to_owned();
    for replacement in &mut replacements {
        if replacement.start > replacement.end
            || replacement.end > body.len()
            || !body.is_char_boundary(replacement.start)
            || !body.is_char_boundary(replacement.end)
        {
            return Err(SourceError::Parse {
                format: SourceFormat::Yaml,
                reason: "invalid YAML scalar range".to_owned(),
            });
        }
        let original = &input[replacement.start..replacement.end];
        let suffix = if original.ends_with("\r\n") {
            "\r\n"
        } else if original.ends_with('\n') {
            "\n"
        } else {
            ""
        };
        original[..original.len() - suffix.len()].clone_into(&mut replacement.raw_source);
        body.replace_range(
            replacement.start..replacement.end,
            &format!("{}{suffix}", replacement.token),
        );
    }
    replacements.reverse();
    Ok((body, replacements, references))
}

fn walk_yaml_mapping(
    mapping: &Mapping,
    path: &NodePath,
    replacements: &mut Vec<YamlReplacement>,
    references: &mut Vec<NodePath>,
) -> Result<(), SourceError> {
    for entry in mapping.entries() {
        let key = entry
            .key_node()
            .and_then(|node| node.as_scalar().cloned())
            .ok_or_else(|| SourceError::UnsupportedKey {
                format: SourceFormat::Yaml,
                path: path.clone(),
            })?;
        if key.as_i64().is_some()
            || key.as_f64().is_some()
            || key.as_bool().is_some()
            || key.is_null()
        {
            return Err(SourceError::UnsupportedKey {
                format: SourceFormat::Yaml,
                path: path.clone(),
            });
        }
        let key = key.as_string();
        let child_path = path.child_key(key);
        if let Some(value) = entry.value_node() {
            walk_yaml_node(&value, &child_path, replacements, references)?;
        }
    }
    Ok(())
}

fn walk_yaml_sequence(
    sequence: &yaml_edit::Sequence,
    path: &NodePath,
    replacements: &mut Vec<YamlReplacement>,
    references: &mut Vec<NodePath>,
) -> Result<(), SourceError> {
    let mut semantic_index = 0;
    for value in sequence.values() {
        let child_path = path.child_index(semantic_index);
        if value.as_alias().is_some() {
            references.push(child_path);
        } else {
            walk_yaml_node(&value, &child_path, replacements, references)?;
            semantic_index += 1;
        }
    }
    Ok(())
}

fn walk_yaml_node(
    node: &YamlNode,
    path: &NodePath,
    replacements: &mut Vec<YamlReplacement>,
    references: &mut Vec<NodePath>,
) -> Result<(), SourceError> {
    if node.as_alias().is_some() {
        references.push(path.clone());
    } else if let Some(scalar) = node.as_scalar() {
        add_yaml_scalar(scalar, path.clone(), replacements);
    } else if let Some(mapping) = node.as_mapping() {
        walk_yaml_mapping(mapping, path, replacements, references)?;
    } else if let Some(sequence) = node.as_sequence() {
        walk_yaml_sequence(sequence, path, replacements, references)?;
    } else if let Some(tagged) = node.as_tagged() {
        let scalar = tagged.value().ok_or_else(|| SourceError::Parse {
            format: SourceFormat::Yaml,
            reason: "tagged non-scalar values are unsupported".to_owned(),
        })?;
        add_yaml_scalar(&scalar, path.clone(), replacements);
    }
    Ok(())
}

fn add_yaml_scalar(
    scalar: &yaml_edit::Scalar,
    path: NodePath,
    replacements: &mut Vec<YamlReplacement>,
) {
    let range = scalar.byte_range();
    let token = format!("\u{001f}GV_{}\u{001f}", path.stable_token_id());
    replacements.push(YamlReplacement {
        start: range.start as usize,
        end: range.end as usize,
        token,
        path,
        raw_source: String::new(),
    });
}

fn render_scalar_in_context(
    node: &Node,
    body: &str,
    token_start: usize,
    original_raw: Option<&str>,
) -> Result<String, SourceError> {
    if let Some(Scalar::String(text) | Scalar::DateTime(text)) = node.scalar() {
        if text.contains('\n') || text.contains('\r') {
            let in_flow = is_in_flow_context(body, token_start);
            let prefer_literal_block = original_raw.is_none_or(|raw| raw.starts_with('|'));
            if !in_flow && prefer_literal_block && can_render_literal_block(text) {
                let base_indent = line_leading_spaces(body, token_start);
                return Ok(render_literal_block_scalar(text, base_indent + 2));
            }
            return Ok(render_double_quoted_yaml_string(text));
        }
        let value = to_yaml_value(node)?;
        let rendered = yaml_serde::to_string(&value).map_err(|error| SourceError::Generate {
            format: SourceFormat::Yaml,
            reason: error.to_string(),
        })?;
        let trimmed = rendered.trim_end_matches('\n');
        if trimmed.is_empty() || trimmed.contains('\n') || trimmed.starts_with("---") {
            return Ok(render_double_quoted_yaml_string(text));
        }
        return Ok(trimmed.to_owned());
    }
    let value = to_yaml_value(node)?;
    let rendered = yaml_serde::to_string(&value).map_err(|error| SourceError::Generate {
        format: SourceFormat::Yaml,
        reason: error.to_string(),
    })?;
    Ok(rendered.trim_end_matches('\n').to_owned())
}

fn is_in_flow_context(body: &str, offset: usize) -> bool {
    let prefix = &body[..offset];
    let mut depth = 0_usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut in_comment = false;
    let mut prev: Option<char> = None;

    for ch in prefix.chars() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
            }
            prev = Some(ch);
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            prev = Some(ch);
            continue;
        }
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            prev = Some(ch);
            continue;
        }
        match ch {
            '#' if prev.is_none() || matches!(prev, Some(' ' | '\t' | '\n' | '\r')) => {
                in_comment = true;
            }
            '\'' => in_single = true,
            '"' => in_double = true,
            '[' | '{' => depth += 1,
            ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        prev = Some(ch);
    }
    depth > 0
}

fn line_leading_spaces(body: &str, offset: usize) -> usize {
    let line_start = body[..offset].rfind('\n').map_or(0, |idx| idx + 1);
    body[line_start..offset]
        .bytes()
        .take_while(|byte| *byte == b' ')
        .count()
}

fn can_render_literal_block(text: &str) -> bool {
    !text.contains('\r')
        && text
            .chars()
            .all(|ch| ch == '\n' || ch == '\t' || !ch.is_control())
}

fn render_literal_block_scalar(text: &str, content_indent: usize) -> String {
    let chomping = if !text.ends_with('\n') {
        "-"
    } else if text.ends_with("\n\n") || text == "\n" {
        "+"
    } else {
        ""
    };
    let explicit_indent = if text.starts_with(' ') { "2" } else { "" };
    let body = text.strip_suffix('\n').unwrap_or(text);
    let pad = " ".repeat(content_indent);
    let mut output = format!("|{explicit_indent}{chomping}");
    for line in body.split('\n') {
        output.push('\n');
        if !line.is_empty() {
            output.push_str(&pad);
            output.push_str(line);
        }
    }
    output
}

fn render_double_quoted_yaml_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                use std::fmt::Write;
                let code = u32::from(c);
                if code <= 0xFF {
                    let _ = write!(out, "\\x{code:02x}");
                } else if code <= 0xFFFF {
                    let _ = write!(out, "\\u{code:04x}");
                } else {
                    let _ = write!(out, "\\U{code:08x}");
                }
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn to_yaml_value(node: &Node) -> Result<yaml_serde::Value, SourceError> {
    match node {
        Node::Mapping(values) => {
            let mut mapping = yaml_serde::Mapping::new();
            for (key, value) in values {
                mapping.insert(
                    yaml_serde::Value::String(key.clone()),
                    to_yaml_value(value)?,
                );
            }
            Ok(yaml_serde::Value::Mapping(mapping))
        }
        Node::Sequence(values) => values
            .iter()
            .map(to_yaml_value)
            .collect::<Result<Vec<_>, _>>()
            .map(yaml_serde::Value::Sequence),
        Node::Scalar(Scalar::String(value) | Scalar::DateTime(value)) => {
            Ok(yaml_serde::Value::String(value.clone()))
        }
        Node::Scalar(Scalar::Integer(value)) => value
            .parse::<i64>()
            .map(yaml_serde::Number::from)
            .or_else(|_| value.parse::<u64>().map(yaml_serde::Number::from))
            .map(yaml_serde::Value::Number)
            .map_err(|error| generate_error(error.to_string())),
        Node::Scalar(Scalar::Float(value)) => value
            .parse::<f64>()
            .map(yaml_serde::Number::from)
            .map(yaml_serde::Value::Number)
            .map_err(|error| generate_error(error.to_string())),
        Node::Scalar(Scalar::Bool(value)) => Ok(yaml_serde::Value::Bool(*value)),
        Node::Scalar(Scalar::Null) => Ok(yaml_serde::Value::Null),
        Node::Tagged { tag, value } => Ok(yaml_serde::Value::Tagged(Box::new(
            yaml_serde::value::TaggedValue {
                tag: yaml_serde::value::Tag::new(tag),
                value: to_yaml_value(value)?,
            },
        ))),
    }
}

fn generate_error(reason: impl Into<String>) -> SourceError {
    SourceError::Generate {
        format: SourceFormat::Yaml,
        reason: reason.into(),
    }
}
