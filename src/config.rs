use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::path::ManagedPath;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceFormat {
    Dotenv,
    Json,
    Yaml,
    Toml,
}

impl SourceFormat {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Dotenv => "dotenv",
            Self::Json => "json",
            Self::Yaml => "yaml",
            Self::Toml => "toml",
        }
    }

    /// Infers a source format from a managed filename when unambiguous.
    pub(crate) fn infer_from_path(path: &ManagedPath) -> Option<Self> {
        let name = path.as_str().rsplit('/').next()?;
        if name.eq_ignore_ascii_case(".env") || name.starts_with(".env.") {
            return Some(Self::Dotenv);
        }
        let extension = std::path::Path::new(name).extension()?.to_str()?;
        if extension.eq_ignore_ascii_case("env") {
            Some(Self::Dotenv)
        } else if extension.eq_ignore_ascii_case("json") {
            Some(Self::Json)
        } else if extension.eq_ignore_ascii_case("yaml") || extension.eq_ignore_ascii_case("yml") {
            Some(Self::Yaml)
        } else if extension.eq_ignore_ascii_case("toml") {
            Some(Self::Toml)
        } else {
            None
        }
    }
}

impl std::str::FromStr for SourceFormat {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "dotenv" => Ok(Self::Dotenv),
            "json" => Ok(Self::Json),
            "yaml" => Ok(Self::Yaml),
            "toml" => Ok(Self::Toml),
            _ => Err(ConfigError::UnsupportedFormat(value.to_owned())),
        }
    }
}

impl fmt::Display for SourceFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("unsupported source format {0:?}")]
    UnsupportedFormat(String),
}
