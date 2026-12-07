use indexmap::IndexMap;
use toml_edit::{Array, ArrayOfTables, DocumentMut, InlineTable, Item, Table, Value};

use super::{
    Layout, LineEnding, Node, NodePath, Placeholder, Scalar, SourceDocument, SourceError, Template,
};
use crate::config::SourceFormat;

pub(super) fn parse(input: &str) -> Result<SourceDocument, SourceError> {
    let mut syntax = input
        .parse::<DocumentMut>()
        .map_err(|error| SourceError::Parse {
            format: SourceFormat::Toml,
            reason: error.to_string(),
        })?;
    let mut root = extract_table(syntax.as_table(), &NodePath::root())?;
    let mut placeholders = Vec::new();
    scrub_table(
        syntax.as_table_mut(),
        &NodePath::root(),
        &mut root,
        &mut placeholders,
    );
    let mut layout = Layout::new_for_format(
        SourceFormat::Toml,
        LineEnding::detect(input),
        input.ends_with('\n'),
    );
    layout.set_template(Template::new(syntax.to_string(), placeholders));
    Ok(SourceDocument::new(SourceFormat::Toml, root, layout))
}

pub(super) fn generate(document: &SourceDocument) -> Result<Vec<u8>, SourceError> {
    let Some(template) = document.layout().template() else {
        return Err(generate_error("TOML layout template is missing"));
    };
    let mut syntax = template
        .body()
        .parse::<DocumentMut>()
        .map_err(|error| generate_error(error.to_string()))?;
    reconcile_table(syntax.as_table_mut(), document.root(), &NodePath::root())?;
    let mut output = syntax.to_string();
    if !document.layout().trailing_newline() {
        while output.ends_with('\n') {
            output.pop();
        }
    }
    Ok(document.layout().line_ending().apply(&output).into_bytes())
}

fn extract_table(table: &Table, path: &NodePath) -> Result<Node, SourceError> {
    let mut entries = IndexMap::with_capacity(table.len());
    for (key, item) in table {
        let child_path = path.child_key(key);
        entries.insert(key.to_owned(), extract_item(item, &child_path)?);
    }
    Ok(Node::Mapping(entries))
}

fn extract_item(item: &Item, path: &NodePath) -> Result<Node, SourceError> {
    match item {
        Item::None => Err(SourceError::Parse {
            format: SourceFormat::Toml,
            reason: format!("empty TOML item at {path}"),
        }),
        Item::Value(value) => extract_value(value, path),
        Item::Table(table) => extract_table(table, path),
        Item::ArrayOfTables(tables) => {
            let mut out = Vec::with_capacity(tables.len());
            for (index, table) in tables.iter().enumerate() {
                out.push(extract_table(table, &path.child_index(index))?);
            }
            Ok(Node::Sequence(out))
        }
    }
}

fn extract_value(value: &Value, path: &NodePath) -> Result<Node, SourceError> {
    match value {
        Value::String(formatted) => Ok(Node::scalar_value(Scalar::String(
            formatted.value().clone(),
        ))),
        Value::Integer(formatted) => Ok(Node::scalar_value(Scalar::Integer(
            formatted.value().to_string(),
        ))),
        Value::Float(formatted) => {
            let raw = *formatted.value();
            if !raw.is_finite() {
                return Err(SourceError::Parse {
                    format: SourceFormat::Toml,
                    reason: "non-finite floats are not supported".to_owned(),
                });
            }
            Ok(Node::scalar_value(Scalar::Float(raw.to_string())))
        }
        Value::Boolean(formatted) => Ok(Node::scalar_value(Scalar::Bool(*formatted.value()))),
        Value::Datetime(formatted) => Ok(Node::scalar_value(Scalar::DateTime(
            formatted.value().to_string(),
        ))),
        Value::Array(array) => {
            let mut out = Vec::with_capacity(array.len());
            for (index, item) in array.iter().enumerate() {
                out.push(extract_value(item, &path.child_index(index))?);
            }
            Ok(Node::Sequence(out))
        }
        Value::InlineTable(table) => {
            let mut entries = IndexMap::with_capacity(table.len());
            for (key, item) in table {
                entries.insert(key.to_owned(), extract_value(item, &path.child_key(key))?);
            }
            Ok(Node::Mapping(entries))
        }
    }
}

fn scrub_table(
    table: &mut Table,
    path: &NodePath,
    root: &mut Node,
    placeholders: &mut Vec<Placeholder>,
) {
    for (key, item) in table.iter_mut() {
        let child = path.child_key(key.get());
        scrub_item(item, &child, root, placeholders);
    }
}

fn scrub_item(
    item: &mut Item,
    path: &NodePath,
    root: &mut Node,
    placeholders: &mut Vec<Placeholder>,
) {
    match item {
        Item::None => {}
        Item::Value(value) => scrub_value(value, path, root, placeholders),
        Item::Table(table) => scrub_table(table, path, root, placeholders),
        Item::ArrayOfTables(tables) => {
            scrub_array_of_tables(tables, path, root, placeholders);
        }
    }
}

fn scrub_array_of_tables(
    tables: &mut ArrayOfTables,
    path: &NodePath,
    root: &mut Node,
    placeholders: &mut Vec<Placeholder>,
) {
    for (index, table) in tables.iter_mut().enumerate() {
        scrub_table(table, &path.child_index(index), root, placeholders);
    }
}

fn raw_toml_literal(value: &Value) -> String {
    let mut plain = value.clone();
    plain.decor_mut().clear();
    plain.to_string()
}

fn scrub_value(
    value: &mut Value,
    path: &NodePath,
    root: &mut Node,
    placeholders: &mut Vec<Placeholder>,
) {
    match value {
        Value::Array(array) => {
            for (index, value) in array.iter_mut().enumerate() {
                scrub_value(value, &path.child_index(index), root, placeholders);
            }
        }
        Value::InlineTable(table) => {
            for (key, value) in table.iter_mut() {
                scrub_value(value, &path.child_key(key.get()), root, placeholders);
            }
        }
        Value::String(formatted) => {
            let style = toml_string_style(formatted.display_repr().as_ref());
            let raw_source = raw_toml_literal(value);
            let token = format!("__GV_{}__@{style}", path.stable_token_id());
            let decor = value.decor().clone();
            *value = Value::from(token.clone());
            *value.decor_mut() = decor;
            if let Some(leaf) = root.at_path_mut(path).and_then(Node::leaf_mut) {
                let default_rendered = match leaf.scalar() {
                    Scalar::String(text) => styled_toml_string(text, style)
                        .ok()
                        .map(|val| raw_toml_literal(&val)),
                    other => node_to_edit_value(&Node::scalar_value(other.clone()), path)
                        .ok()
                        .map(|val| raw_toml_literal(&val)),
                };
                if default_rendered.as_deref() != Some(raw_source.as_str()) {
                    leaf.set_raw(raw_source);
                }
            }
            placeholders.push(Placeholder::new(token, path.clone()));
        }
        Value::Integer(_) | Value::Float(_) | Value::Boolean(_) | Value::Datetime(_) => {
            let raw_source = raw_toml_literal(value);
            let token = format!("__GV_{}__", path.stable_token_id());
            let decor = value.decor().clone();
            *value = Value::from(token.clone());
            *value.decor_mut() = decor;
            if let Some(leaf) = root.at_path_mut(path).and_then(Node::leaf_mut) {
                let default_rendered =
                    node_to_edit_value(&Node::scalar_value(leaf.scalar().clone()), path)
                        .ok()
                        .map(|val| raw_toml_literal(&val));
                if default_rendered.as_deref() != Some(raw_source.as_str()) {
                    leaf.set_raw(raw_source);
                }
            }
            placeholders.push(Placeholder::new(token, path.clone()));
        }
    }
}

/// Reconciles a scrubbed `toml_edit::Table` CST against the target semantic
/// `Node::Mapping`: existing keys are updated in place (preserving comments,
/// decor, and quote style), deleted keys are removed, and newly added keys are
/// inserted cleanly.
fn reconcile_table(table: &mut Table, node: &Node, path: &NodePath) -> Result<(), SourceError> {
    let Node::Mapping(values) = node else {
        return Err(SourceError::LayoutMismatch(path.clone()));
    };

    // Preserve a file-level header comment separated by a blank line from the
    // first root key when that first key is removed.
    let preserved_root_header = if path.segments().is_empty() {
        table.iter().next().and_then(|(first_key, _)| {
            if values.contains_key(first_key) {
                return None;
            }
            let prefix = table.key(first_key)?.leaf_decor().prefix()?.as_str()?;
            extract_header_prefix(prefix)
        })
    } else {
        None
    };

    // Remove keys that no longer exist in the target mapping.
    let to_remove: Vec<String> = table
        .iter()
        .map(|(key, _)| key.to_owned())
        .filter(|key| !values.contains_key(key))
        .collect();
    for key in to_remove {
        table.remove(&key);
    }

    // Update existing keys in place to preserve CST comments and decor.
    for (key, item) in table.iter_mut() {
        let child_path = path.child_key(key.get());
        if let Some(child) = values.get(key.get()) {
            reconcile_item(item, child, &child_path)?;
        }
    }

    // Insert newly added keys in semantic order.
    for (key, child) in values {
        if !table.contains_key(key) {
            let child_path = path.child_key(key);
            let item = node_to_edit_item(child, &child_path)?;
            table.insert(key, item);
        }
    }

    if let Some(header) = preserved_root_header {
        if let Some((mut first_key, _)) = table.iter_mut().next() {
            let existing = first_key
                .leaf_decor()
                .prefix()
                .and_then(|raw| raw.as_str())
                .unwrap_or("")
                .to_owned();
            first_key
                .leaf_decor_mut()
                .set_prefix(format!("{header}{existing}"));
        } else {
            let existing = table
                .decor()
                .prefix()
                .and_then(|raw| raw.as_str())
                .unwrap_or("")
                .to_owned();
            table.decor_mut().set_prefix(format!("{header}{existing}"));
        }
    }

    Ok(())
}

/// Extracts any comment/blank-line header up through the last blank line in a
/// TOML key's leading decor prefix.
fn extract_header_prefix(prefix: &str) -> Option<String> {
    let lines: Vec<&str> = prefix.split_inclusive('\n').collect();
    let last_blank = lines.iter().rposition(|line| line.trim().is_empty())?;
    let header: String = lines[..=last_blank].concat();
    header.contains('#').then_some(header)
}

fn reconcile_item(item: &mut Item, node: &Node, path: &NodePath) -> Result<(), SourceError> {
    match item {
        Item::None => {
            *item = node_to_edit_item(node, path)?;
            Ok(())
        }
        Item::Value(value) => match node {
            Node::Mapping(_) if !matches!(value, Value::InlineTable(_)) => {
                *item = node_to_edit_item(node, path)?;
                Ok(())
            }
            _ => reconcile_value(value, node, path),
        },
        Item::Table(table) => {
            if matches!(node, Node::Mapping(_)) {
                reconcile_table(table, node, path)
            } else {
                *item = node_to_edit_item(node, path)?;
                Ok(())
            }
        }
        Item::ArrayOfTables(tables) => {
            let Node::Sequence(values) = node else {
                *item = node_to_edit_item(node, path)?;
                return Ok(());
            };
            if tables.len() == values.len() {
                for (index, (table, value)) in tables.iter_mut().zip(values).enumerate() {
                    reconcile_table(table, value, &path.child_index(index))?;
                }
                Ok(())
            } else {
                *item = node_to_edit_item(node, path)?;
                Ok(())
            }
        }
    }
}

fn reconcile_value(value: &mut Value, node: &Node, path: &NodePath) -> Result<(), SourceError> {
    match value {
        Value::Array(array) => {
            let Node::Sequence(values) = node else {
                let decor = value.decor().clone();
                *value = node_to_edit_value(node, path)?;
                *value.decor_mut() = decor;
                return Ok(());
            };
            if array.len() == values.len() {
                for (index, (item, node)) in array.iter_mut().zip(values).enumerate() {
                    reconcile_value(item, node, &path.child_index(index))?;
                }
                Ok(())
            } else {
                let decor = value.decor().clone();
                *value = node_to_edit_value(node, path)?;
                *value.decor_mut() = decor;
                Ok(())
            }
        }
        Value::InlineTable(table) => {
            let Node::Mapping(values) = node else {
                let decor = value.decor().clone();
                *value = node_to_edit_value(node, path)?;
                *value.decor_mut() = decor;
                return Ok(());
            };
            let to_remove: Vec<String> = table
                .iter()
                .map(|(key, _)| key.to_owned())
                .filter(|key| !values.contains_key(key))
                .collect();
            for key in to_remove {
                table.remove(&key);
            }
            for (key, item) in table.iter_mut() {
                let child_path = path.child_key(key.get());
                if let Some(child) = values.get(key.get()) {
                    reconcile_value(item, child, &child_path)?;
                }
            }
            for (key, child) in values {
                if !table.contains_key(key) {
                    let child_path = path.child_key(key);
                    table.insert(key, node_to_edit_value(child, &child_path)?);
                }
            }
            Ok(())
        }
        Value::String(token) if token.value().starts_with("__GV_") => {
            let token_str = token.value().clone();
            let decor = value.decor().clone();
            if let Some(raw) = node.leaf().and_then(|leaf| leaf.raw()) {
                *value = parse_toml_literal(raw)?;
                *value.decor_mut() = decor;
                return Ok(());
            }
            let style = token_str
                .split_once("__@")
                .map(|(_, style)| style.to_owned());
            *value = match (node.scalar(), style.as_deref()) {
                (Some(Scalar::String(value)), Some(style)) => styled_toml_string(value, style)?,
                _ => node_to_edit_value(node, path)?,
            };
            *value.decor_mut() = decor;
            Ok(())
        }
        _ => {
            let decor = value.decor().clone();
            *value = node_to_edit_value(node, path)?;
            *value.decor_mut() = decor;
            Ok(())
        }
    }
}

fn parse_toml_literal(literal: &str) -> Result<Value, SourceError> {
    let document = format!("value = {literal}\n")
        .parse::<DocumentMut>()
        .map_err(|error| generate_error(error.to_string()))?;
    document
        .get("value")
        .and_then(Item::as_value)
        .cloned()
        .ok_or_else(|| generate_error("could not restore original TOML scalar"))
}

fn node_to_edit_item(node: &Node, path: &NodePath) -> Result<Item, SourceError> {
    match node {
        Node::Mapping(entries) => {
            let mut table = Table::new();
            for (key, value) in entries {
                let child_path = path.child_key(key);
                table.insert(key, node_to_edit_item(value, &child_path)?);
            }
            Ok(Item::Table(table))
        }
        _ => Ok(Item::Value(node_to_edit_value(node, path)?)),
    }
}

fn toml_string_style(repr: &str) -> &'static str {
    let repr = repr.trim();
    if repr.starts_with("\"\"\"") {
        "mb"
    } else if repr.starts_with("'''") {
        "ml"
    } else if repr.starts_with('\'') {
        "sl"
    } else {
        "sb"
    }
}

fn styled_toml_string(value: &str, style: &str) -> Result<Value, SourceError> {
    let literal = match style {
        "sl" if !value.contains('\'') && !value.contains(['\n', '\r']) => format!("'{value}'"),
        "ml" if !value.contains("'''") && !value.starts_with(['\n', '\r']) => {
            format!("'''{value}'''")
        }
        "mb" => {
            let mut escaped = String::with_capacity(value.len() + 8);
            if value.starts_with('\n') {
                escaped.push('\n');
            }
            let mut chars = value.chars().peekable();
            while let Some(ch) = chars.next() {
                match ch {
                    '\\' => escaped.push_str("\\\\"),
                    '"' if chars.peek() == Some(&'"') => escaped.push_str("\\\""),
                    '\r' => escaped.push_str("\\r"),
                    '\u{0008}' => escaped.push_str("\\b"),
                    '\u{000c}' => escaped.push_str("\\f"),
                    c if c.is_control() && c != '\n' && c != '\t' => {
                        use std::fmt::Write;
                        let _ = write!(escaped, "\\u{:04x}", u32::from(c));
                    }
                    other => escaped.push(other),
                }
            }
            if escaped.ends_with('"') {
                escaped.pop();
                escaped.push_str("\\\"");
            }
            format!("\"\"\"{escaped}\"\"\"")
        }
        _ => serde_json::to_string(value).map_err(|error| generate_error(error.to_string()))?,
    };
    let document = format!("value = {literal}\n")
        .parse::<DocumentMut>()
        .map_err(|error| generate_error(error.to_string()))?;
    document
        .get("value")
        .and_then(Item::as_value)
        .cloned()
        .ok_or_else(|| generate_error("could not preserve TOML string style"))
}

fn node_to_edit_value(node: &Node, path: &NodePath) -> Result<Value, SourceError> {
    match node {
        Node::Scalar(leaf) => match leaf.scalar() {
            Scalar::String(value) => Ok(Value::from(value.clone())),
            Scalar::Integer(value) => value
                .parse::<i64>()
                .map(Value::from)
                .map_err(|error| generate_error(error.to_string())),
            Scalar::Float(value) => value
                .parse::<f64>()
                .map(Value::from)
                .map_err(|error| generate_error(error.to_string())),
            Scalar::Bool(value) => Ok(Value::from(*value)),
            Scalar::DateTime(value) => value
                .parse::<toml_edit::Datetime>()
                .map(Value::from)
                .map_err(|error| generate_error(error.to_string())),
            Scalar::Null => Err(SourceError::LayoutMismatch(path.clone())),
        },
        Node::Sequence(values) => {
            let mut array = Array::new();
            for (index, value) in values.iter().enumerate() {
                array.push(node_to_edit_value(value, &path.child_index(index))?);
            }
            Ok(Value::Array(array))
        }
        Node::Mapping(values) => {
            let mut table = InlineTable::new();
            for (key, value) in values {
                table.insert(key, node_to_edit_value(value, &path.child_key(key))?);
            }
            Ok(Value::InlineTable(table))
        }
        Node::Tagged { .. } => Err(SourceError::LayoutMismatch(path.clone())),
    }
}

fn generate_error(reason: impl Into<String>) -> SourceError {
    SourceError::Generate {
        format: SourceFormat::Toml,
        reason: reason.into(),
    }
}
