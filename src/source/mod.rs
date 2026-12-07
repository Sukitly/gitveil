mod document;
mod dotenv;
mod json;
mod layout_merge;
mod strict;
mod toml;
mod yaml;

pub use document::{
    DotenvLayout, FormatLayout, JsonIndent, Layout, Leaf, LineEnding, Node, NodePath, PathSegment,
    Placeholder, QuoteStyle, Scalar, SourceDocument, SourceError, Template,
};
pub(crate) use layout_merge::LayoutMerge;

use crate::config::SourceFormat;

pub fn parse(format: SourceFormat, input: &[u8]) -> Result<SourceDocument, SourceError> {
    let text = std::str::from_utf8(input).map_err(|_| SourceError::NonUtf8 { format })?;
    if text.starts_with('\u{feff}')
        && matches!(
            format,
            SourceFormat::Dotenv | SourceFormat::Json | SourceFormat::Toml
        )
    {
        return Err(SourceError::Utf8Bom { format });
    }
    if has_conflict_markers(text) {
        return Err(SourceError::ConflictMarkers { format });
    }
    match format {
        SourceFormat::Dotenv => dotenv::parse(text),
        SourceFormat::Json => json::parse(text),
        SourceFormat::Yaml => yaml::parse(text),
        SourceFormat::Toml => toml::parse(text),
    }
}

fn generate(document: &SourceDocument) -> Result<Vec<u8>, SourceError> {
    match document.format() {
        SourceFormat::Dotenv => dotenv::generate(document),
        SourceFormat::Json => json::generate(document),
        SourceFormat::Yaml => yaml::generate(document),
        SourceFormat::Toml => toml::generate(document),
    }
}

fn has_conflict_markers(input: &str) -> bool {
    input.lines().any(|line| {
        let trimmed = line.trim_end_matches('\r');
        trimmed.starts_with("<<<<<<< ")
            || trimmed == "<<<<<<<"
            || trimmed.starts_with(">>>>>>> ")
            || trimmed == ">>>>>>>"
    })
}
