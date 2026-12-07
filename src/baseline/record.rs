//! Baseline record persisted per managed pair under `.git/gitveil/state/`.
//!
//! Stores:
//! - Salted per-unit and residual-layout digests of the synchronized plaintext
//!   so keyless `gitveil status` detects local edits without storing secrets.
//! - The synchronized public ciphertext envelope JSON so keyless `status` can
//!   compare ciphertext units directly and keyed `open`/`seal` can decrypt the
//!   exact three-way base document.
//! - An optional `pending_conflict` SHA-256 digest of `theirs` recorded while
//!   a `gitveil resolve` conflict awaits manual edits.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::envelope::CiphertextEnvelope;
use crate::source::{DotenvLayout, FormatLayout, Layout, Node, SourceDocument};

const VERSION: u32 = 2;
const SALT_BYTES: usize = 32;
const KEY_DOMAIN: &[u8] = b"gitveil-baseline-key-v2";
const LAYOUT_DOMAIN: &[u8] = b"gitveil-baseline-layout-v2";

struct UnitView<'a> {
    node: &'a Node,
    entry: Option<&'a DotenvLayout>,
    layout: Option<&'a Layout>,
}

fn units_of(document: &SourceDocument) -> Vec<(String, UnitView<'_>)> {
    match document.root() {
        Node::Mapping(values) => values
            .iter()
            .map(|(key, node)| {
                (
                    key.clone(),
                    UnitView {
                        node,
                        entry: document
                            .layout()
                            .dotenv()
                            .iter()
                            .find(|entry| entry.key == *key),
                        layout: None,
                    },
                )
            })
            .collect(),
        root => vec![(
            BaselineRecord::ROOT_UNIT.to_owned(),
            UnitView {
                node: root,
                entry: None,
                layout: Some(document.layout()),
            },
        )],
    }
}

/// The layout no key owns: line ending, trailing newline, and file-level
/// header/trailing comments. For non-dotenv formats the whole layout is residual.
fn residual_layout(document: &SourceDocument) -> Layout {
    let layout = document.layout();
    match layout.format_layout() {
        FormatLayout::Dotenv {
            leading_comments,
            trailing_comments,
            ..
        } => {
            let mut residual = Layout::new_for_format(
                document.format(),
                layout.line_ending(),
                layout.trailing_newline(),
            );
            residual.set_leading_comments(leading_comments.clone());
            residual.set_trailing_comments(trailing_comments.clone());
            residual
        }
        _ => layout.clone(),
    }
}

fn unit_bytes(view: &UnitView<'_>) -> Zeroizing<Vec<u8>> {
    let mut bytes =
        Zeroizing::new(serde_json::to_vec(view.node).expect("baseline unit node serializes"));
    bytes.push(0);
    if let Some(entry) = view.entry {
        bytes.extend(serde_json::to_vec(entry).expect("baseline dotenv entry serializes"));
    }
    bytes.push(0);
    if let Some(layout) = view.layout {
        bytes.extend(serde_json::to_vec(layout).expect("baseline layout serializes"));
    }
    bytes
}

/// Per-unit fingerprints of a ciphertext envelope.
///
/// Thanks to per-leaf ciphertext stability, comparing the raw leaf tokens
/// answers "did this unit change" without decryption, keeping `status` keyless.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CipherSummary {
    units: BTreeMap<String, String>,
    layout: String,
}

impl CipherSummary {
    pub fn from_envelope(envelope: &CiphertextEnvelope) -> Self {
        let mut units: BTreeMap<String, String> = BTreeMap::new();
        for (path, leaf) in envelope.leaf_entries() {
            let unit = path.top_level_unit();
            let entry = units.entry(unit.to_owned()).or_default();
            entry.push_str(&path.canonical_key());
            entry.push('=');
            entry.push_str(leaf);
            entry.push('\n');
        }
        Self {
            units,
            layout: envelope.layout_ciphertext().to_owned(),
        }
    }

    pub(crate) fn unit_names(&self) -> impl Iterator<Item = &str> {
        self.units.keys().map(String::as_str)
    }

    /// Empty summary for pure unit tests that do not involve ciphertext.
    #[cfg(test)]
    pub(crate) fn empty_for_tests() -> Self {
        Self {
            units: BTreeMap::new(),
            layout: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineRecord {
    version: u32,
    salt: String,
    keys: BTreeMap<String, String>,
    layout: String,
    /// Public ciphertext envelope JSON recorded at the last synchronization
    /// point. Never holds plaintext.
    envelope: String,
    /// SHA-256 hex of the unresolved `theirs` stage ciphertext written when
    /// `gitveil resolve` left conflict markers in the plaintext.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_conflict: Option<String>,
}

/// Directionless difference sets against the recorded baseline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaselineDiff {
    pub changed: Vec<String>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub layout_changed: bool,
}

impl BaselineDiff {
    pub fn is_empty(&self) -> bool {
        self.changed.is_empty()
            && self.added.is_empty()
            && self.removed.is_empty()
            && !self.layout_changed
    }
}

impl BaselineRecord {
    /// Unit name used when the document root is not a mapping and the whole
    /// document is treated as a single unit.
    pub const ROOT_UNIT: &'static str = "$";

    pub fn capture(
        document: &SourceDocument,
        envelope_bytes: &[u8],
        salt: [u8; 32],
    ) -> Result<Self, BaselineError> {
        let envelope_str = std::str::from_utf8(envelope_bytes)
            .map_err(|_| BaselineError::InvalidEnvelope("envelope is not UTF-8".to_owned()))?;
        CiphertextEnvelope::parse_any(envelope_bytes)
            .map_err(|error| BaselineError::InvalidEnvelope(error.to_string()))?;
        let keys = units_of(document)
            .into_iter()
            .map(|(key, view)| {
                (
                    key.clone(),
                    digest(KEY_DOMAIN, &salt, key.as_bytes(), &unit_bytes(&view)),
                )
            })
            .collect();
        Ok(Self {
            version: VERSION,
            salt: hex::encode(salt),
            keys,
            layout: digest(
                LAYOUT_DOMAIN,
                &salt,
                b"",
                &layout_bytes(&residual_layout(document)),
            ),
            envelope: envelope_str.to_owned(),
            pending_conflict: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn capture_for_tests(document: &SourceDocument, salt: [u8; 32]) -> Self {
        let keys = units_of(document)
            .into_iter()
            .map(|(key, view)| {
                (
                    key.clone(),
                    digest(KEY_DOMAIN, &salt, key.as_bytes(), &unit_bytes(&view)),
                )
            })
            .collect();
        Self {
            version: VERSION,
            salt: hex::encode(salt),
            keys,
            layout: digest(
                LAYOUT_DOMAIN,
                &salt,
                b"",
                &layout_bytes(&residual_layout(document)),
            ),
            envelope: String::new(),
            pending_conflict: None,
        }
    }

    #[must_use]
    pub(crate) fn with_pending_conflict(mut self, theirs_sha256: String) -> Self {
        self.pending_conflict = Some(theirs_sha256);
        self
    }

    pub fn base_envelope(&self) -> &[u8] {
        self.envelope.as_bytes()
    }

    pub(crate) fn pending_conflict(&self) -> Option<&str> {
        self.pending_conflict.as_deref()
    }

    /// Diffs the current plaintext document against the recorded plain-side
    /// digests.
    pub fn diff_plain(&self, document: &SourceDocument) -> BaselineDiff {
        let salt = self.salt_bytes();
        let current: BTreeMap<String, String> = units_of(document)
            .into_iter()
            .map(|(key, view)| {
                (
                    key.clone(),
                    digest(KEY_DOMAIN, &salt, key.as_bytes(), &unit_bytes(&view)),
                )
            })
            .collect();
        let layout_changed = digest(
            LAYOUT_DOMAIN,
            &salt,
            b"",
            &layout_bytes(&residual_layout(document)),
        ) != self.layout;
        diff_maps(&self.keys, &current, layout_changed)
    }

    /// Diffs the current ciphertext summary against the recorded envelope;
    /// requires no decryption.
    pub fn diff_cipher(&self, current: &CipherSummary) -> BaselineDiff {
        let recorded = CiphertextEnvelope::parse_any(self.envelope.as_bytes()).map_or_else(
            |_| CipherSummary {
                units: BTreeMap::new(),
                layout: String::new(),
            },
            |envelope| CipherSummary::from_envelope(&envelope),
        );
        let layout_changed = recorded.layout != current.layout;
        diff_maps(&recorded.units, &current.units, layout_changed)
    }

    pub fn to_json(&self) -> Result<Vec<u8>, BaselineError> {
        serde_json::to_vec(self).map_err(|error| BaselineError::Serialize(error.to_string()))
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, BaselineError> {
        let record: Self = serde_json::from_slice(bytes)
            .map_err(|error| BaselineError::Deserialize(error.to_string()))?;
        if record.version != VERSION {
            return Err(BaselineError::UnsupportedVersion(record.version));
        }
        match hex::decode(&record.salt) {
            Ok(salt) if salt.len() == SALT_BYTES => {}
            _ => {
                return Err(BaselineError::Deserialize(
                    "baseline salt is not 32 hexadecimal bytes".to_owned(),
                ));
            }
        }
        CiphertextEnvelope::parse_any(record.envelope.as_bytes())
            .map_err(|error| BaselineError::InvalidEnvelope(error.to_string()))?;
        Ok(record)
    }

    fn salt_bytes(&self) -> Vec<u8> {
        hex::decode(&self.salt).expect("baseline salt is validated at construction")
    }
}

fn layout_bytes(layout: &Layout) -> Vec<u8> {
    serde_json::to_vec(layout).expect("baseline layout serializes")
}

fn diff_maps(
    recorded: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
    layout_changed: bool,
) -> BaselineDiff {
    let mut diff = BaselineDiff {
        layout_changed,
        ..BaselineDiff::default()
    };
    for (key, value) in current {
        match recorded.get(key) {
            None => diff.added.push(key.clone()),
            Some(recorded) if recorded != value => diff.changed.push(key.clone()),
            Some(_) => {}
        }
    }
    for key in recorded.keys() {
        if !current.contains_key(key) {
            diff.removed.push(key.clone());
        }
    }
    diff
}

fn digest(domain: &[u8], salt: &[u8], name: &[u8], body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update((salt.len() as u64).to_be_bytes());
    hasher.update(salt);
    hasher.update((name.len() as u64).to_be_bytes());
    hasher.update(name);
    hasher.update((body.len() as u64).to_be_bytes());
    hasher.update(body);
    hex::encode(hasher.finalize())
}

#[derive(Debug, Error)]
pub enum BaselineError {
    #[error("could not serialize baseline record: {0}")]
    Serialize(String),
    #[error("could not deserialize baseline record: {0}")]
    Deserialize(String),
    #[error("unsupported baseline record version {0}")]
    UnsupportedVersion(u32),
    #[error("invalid baseline ciphertext envelope: {0}")]
    InvalidEnvelope(String),
}
