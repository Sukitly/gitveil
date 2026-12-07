use serde::Serialize;
use serde::de::DeserializeSeed;
use serde_json::ser::{PrettyFormatter, Serializer};

use super::strict::NodeSeed;
use super::{JsonIndent, Layout, LineEnding, Node, Scalar, SourceDocument, SourceError};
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
    layout.set_json_indent(detect_indent(input));
    Ok(SourceDocument::new(SourceFormat::Json, root, layout))
}

pub(super) fn generate(document: &SourceDocument) -> Result<Vec<u8>, SourceError> {
    let value = to_value(document.root())?;
    let mut output = match document.layout().json_indent() {
        JsonIndent::Compact => {
            serde_json::to_string(&value).map_err(|error| SourceError::Generate {
                format: SourceFormat::Json,
                reason: error.to_string(),
            })?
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
