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
    let root = extract_table(syntax.as_table(), &NodePath::root())?;
    let mut placeholders = Vec::new();
    scrub_table(syntax.as_table_mut(), &NodePath::root(), &mut placeholders);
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
        Value::String(formatted) => Ok(Node::Scalar(Scalar::String(formatted.value().clone()))),
        Value::Integer(formatted) => {
            Ok(Node::Scalar(Scalar::Integer(formatted.value().to_string())))
        }
        Value::Float(formatted) => {
            let raw = *formatted.value();
            if !raw.is_finite() {
                return Err(SourceError::Parse {
                    format: SourceFormat::Toml,
                    reason: "non-finite floats are not supported".to_owned(),
                });
            }
            Ok(Node::Scalar(Scalar::Float(raw.to_string())))
        }
        Value::Boolean(formatted) => Ok(Node::Scalar(Scalar::Bool(*formatted.value()))),
        Value::Datetime(formatted) => Ok(Node::Scalar(Scalar::DateTime(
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

fn scrub_table(table: &mut Table, path: &NodePath, placeholders: &mut Vec<Placeholder>) {
    for (key, item) in table.iter_mut() {
        let child = path.child_key(key.get());
        scrub_item(item, &child, placeholders);
    }
}

fn scrub_item(item: &mut Item, path: &NodePath, placeholders: &mut Vec<Placeholder>) {
    match item {
        Item::None => {}
        Item::Value(value) => scrub_value(value, path, placeholders),
        Item::Table(table) => scrub_table(table, path, placeholders),
        Item::ArrayOfTables(tables) => scrub_array_of_tables(tables, path, placeholders),
    }
}

fn scrub_array_of_tables(
    tables: &mut ArrayOfTables,
    path: &NodePath,
    placeholders: &mut Vec<Placeholder>,
) {
    for (index, table) in tables.iter_mut().enumerate() {
        scrub_table(table, &path.child_index(index), placeholders);
    }
}

fn scrub_value(value: &mut Value, path: &NodePath, placeholders: &mut Vec<Placeholder>) {
    match value {
        Value::Array(array) => {
            for (index, value) in array.iter_mut().enumerate() {
                scrub_value(value, &path.child_index(index), placeholders);
            }
        }
        Value::InlineTable(table) => {
            for (key, value) in table.iter_mut() {
                scrub_value(value, &path.child_key(key.get()), placeholders);
            }
        }
        Value::String(formatted) => {
            let token = format!(
                "__GITVEIL_VALUE_{:04}__@{}",
                placeholders.len(),
                toml_string_style(formatted.display_repr().as_ref())
            );
            let decor = value.decor().clone();
            *value = Value::from(token.clone());
            *value.decor_mut() = decor;
            placeholders.push(Placeholder::new(token, path.clone()));
        }
        Value::Integer(_) | Value::Float(_) | Value::Boolean(_) | Value::Datetime(_) => {
            let token = format!("__GITVEIL_VALUE_{:04}__", placeholders.len());
            let decor = value.decor().clone();
            *value = Value::from(token.clone());
            *value.decor_mut() = decor;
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

    Ok(())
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
        Value::String(token) if token.value().starts_with("__GITVEIL_VALUE_") => {
            let style = token
                .value()
                .split_once("__@")
                .map(|(_, style)| style.to_owned());
            let decor = value.decor().clone();
            *value = match (node, style.as_deref()) {
                (Node::Scalar(Scalar::String(value)), Some(style)) => {
                    styled_toml_string(value, style)?
                }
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
            let escaped = value
                .replace('\\', "\\\\")
                .replace("\"\"\"", "\\\"\\\"\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
                .replace('\u{0008}', "\\b")
                .replace('\u{000c}', "\\f");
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
        Node::Scalar(Scalar::String(value)) => Ok(Value::from(value.clone())),
        Node::Scalar(Scalar::Integer(value)) => value
            .parse::<i64>()
            .map(Value::from)
            .map_err(|error| generate_error(error.to_string())),
        Node::Scalar(Scalar::Float(value)) => value
            .parse::<f64>()
            .map(Value::from)
            .map_err(|error| generate_error(error.to_string())),
        Node::Scalar(Scalar::Bool(value)) => Ok(Value::from(*value)),
        Node::Scalar(Scalar::DateTime(value)) => value
            .parse::<toml_edit::Datetime>()
            .map(Value::from)
            .map_err(|error| generate_error(error.to_string())),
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
        Node::Scalar(Scalar::Null) | Node::Tagged { .. } => {
            Err(SourceError::LayoutMismatch(path.clone()))
        }
    }
}

fn generate_error(reason: impl Into<String>) -> SourceError {
    SourceError::Generate {
        format: SourceFormat::Toml,
        reason: reason.into(),
    }
}
