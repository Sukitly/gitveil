//! Pure Gitveil v2 ciphertext envelope model, validation, and canonical
//! cryptographic transcript framing.
//!
//! Format specification (`*.gitveil`, canonical UTF-8 JSON):
//! - `version`: `2`
//! - `format`: `"dotenv" | "json" | "yaml" | "toml"`
//! - `cipher`: `"xchacha20poly1305"`
//! - `recipients`: non-empty list of `{ scheme: "age-mlkem768x25519", recipient: "age1pq1...", wrappedKey: "<armored age>" }`
//! - `data`: JSON tree mirroring the source structure where every scalar leaf
//!   is a `GV2[<base64url(nonce24 || ciphertext || tag16)>]` token
//! - `layout`: encrypted layout `GV2[...]` token
//! - `mac`: 64-char lowercase hex HMAC-SHA256 over the canonical envelope

use std::collections::HashSet;

use base64::Engine as _;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::SourceFormat;
use crate::recipient::AgeRecipient;
use crate::source::{NodePath, PathSegment, Scalar};

pub const ENVELOPE_VERSION: u32 = 2;
pub const ENVELOPE_CIPHER: &str = "xchacha20poly1305";
pub const RECIPIENT_SCHEME: &str = "age-mlkem768x25519";
pub const LEAF_TOKEN_PREFIX: &str = "GV2[";
pub const LEAF_TOKEN_SUFFIX: &str = "]";
pub const LEAF_NONCE_BYTES: usize = 24;
pub const LEAF_TAG_BYTES: usize = 16;
pub const MAC_BYTES: usize = 32;

const AGE_ARMOR_HEADER: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
const AGE_ARMOR_FOOTER: &str = "-----END AGE ENCRYPTED FILE-----";

const SCALAR_TAG_STRING: u8 = 0x01;
const SCALAR_TAG_INTEGER: u8 = 0x02;
const SCALAR_TAG_FLOAT: u8 = 0x03;
const SCALAR_TAG_BOOL: u8 = 0x04;
const SCALAR_TAG_NULL: u8 = 0x05;
const SCALAR_TAG_DATETIME: u8 = 0x06;
/// Bucket size in bytes for leaf plaintext padding to conceal short scalar
/// types (`null`, `bool`, empty string) and exact short secret lengths.
pub(crate) const LEAF_PADDING_BUCKET: usize = 32;
const LEAF_LEN_PREFIX_BYTES: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedRecipient {
    recipient: AgeRecipient,
    wrapped_key: String,
}

impl WrappedRecipient {
    pub fn new(recipient: AgeRecipient, wrapped_key: String) -> Result<Self, EnvelopeError> {
        validate_wrapped_key(&wrapped_key)?;
        Ok(Self {
            recipient,
            wrapped_key,
        })
    }

    pub fn recipient(&self) -> &AgeRecipient {
        &self.recipient
    }

    pub fn wrapped_key(&self) -> &str {
        &self.wrapped_key
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncryptedNode {
    Mapping(IndexMap<String, EncryptedNode>),
    Sequence(Vec<EncryptedNode>),
    Leaf(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CiphertextEnvelope {
    format: SourceFormat,
    recipients: Vec<WrappedRecipient>,
    age_recipients: Vec<AgeRecipient>,
    data: EncryptedNode,
    layout: String,
    mac: String,
    leaves: IndexMap<String, String>,
    leaf_entries: Vec<(NodePath, String)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnvelope {
    version: u32,
    format: String,
    cipher: String,
    recipients: Vec<RawRecipient>,
    data: serde_json::Value,
    layout: String,
    mac: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecipient {
    scheme: String,
    recipient: String,
    #[serde(rename = "wrappedKey")]
    wrapped_key: String,
}

#[derive(Serialize)]
struct SerializedEnvelope<'a> {
    version: u32,
    format: &'a str,
    cipher: &'a str,
    recipients: Vec<SerializedRecipient<'a>>,
    data: serde_json::Value,
    layout: &'a str,
    mac: &'a str,
}

#[derive(Serialize)]
struct SerializedRecipient<'a> {
    scheme: &'a str,
    recipient: &'a str,
    #[serde(rename = "wrappedKey")]
    wrapped_key: &'a str,
}

impl CiphertextEnvelope {
    /// Constructs a validated envelope from already-encrypted components.
    pub(crate) fn from_parts(
        format: SourceFormat,
        recipients: Vec<WrappedRecipient>,
        data: EncryptedNode,
        layout: String,
        mac: String,
    ) -> Result<Self, EnvelopeError> {
        if recipients.is_empty() {
            return Err(EnvelopeError::InvalidMetadata("recipient list is empty"));
        }
        let mut seen = HashSet::with_capacity(recipients.len());
        let mut age_recipients = Vec::with_capacity(recipients.len());
        for entry in &recipients {
            validate_wrapped_key(entry.wrapped_key())?;
            if !seen.insert(entry.recipient().as_str()) {
                return Err(EnvelopeError::InvalidMetadata(
                    "recipient list contains a duplicate recipient",
                ));
            }
            age_recipients.push(entry.recipient().clone());
        }
        if !is_valid_leaf_token(&layout) {
            return Err(EnvelopeError::PlaintextLeaf(
                NodePath::root().child_key("layout"),
            ));
        }
        validate_mac_hex(&mac)?;
        let mut leaves = IndexMap::new();
        let mut leaf_entries = Vec::new();
        collect_encrypted_leaves(&data, &NodePath::root(), &mut leaves, &mut leaf_entries)?;
        Ok(Self {
            format,
            recipients,
            age_recipients,
            data,
            layout,
            mac,
            leaves,
            leaf_entries,
        })
    }

    /// Parses and validates a Gitveil v2 ciphertext envelope without requiring
    /// any private key.
    pub fn parse_any(input: &[u8]) -> Result<Self, EnvelopeError> {
        let text = std::str::from_utf8(input).map_err(|_| EnvelopeError::NonUtf8)?;
        let raw: RawEnvelope =
            serde_json::from_str(text).map_err(|error| EnvelopeError::Json(error.to_string()))?;
        if raw.version != ENVELOPE_VERSION {
            return Err(EnvelopeError::UnsupportedVersion(raw.version));
        }
        let format = raw
            .format
            .parse::<SourceFormat>()
            .map_err(|_| EnvelopeError::FormatMismatch)?;
        if raw.cipher != ENVELOPE_CIPHER {
            return Err(EnvelopeError::UnsupportedCipher(raw.cipher));
        }
        if raw.recipients.is_empty() {
            return Err(EnvelopeError::InvalidMetadata("recipient list is empty"));
        }
        let mut recipients = Vec::with_capacity(raw.recipients.len());
        let mut seen = HashSet::with_capacity(raw.recipients.len());
        for item in raw.recipients {
            if item.scheme != RECIPIENT_SCHEME {
                return Err(EnvelopeError::InvalidMetadata(
                    "only age-mlkem768x25519 recipients are supported",
                ));
            }
            let recipient = AgeRecipient::new(&item.recipient)
                .map_err(|_| EnvelopeError::InvalidMetadata("age recipient is invalid"))?;
            if !seen.insert(recipient.clone()) {
                return Err(EnvelopeError::InvalidMetadata(
                    "recipient list contains a duplicate recipient",
                ));
            }
            recipients.push(WrappedRecipient::new(recipient, item.wrapped_key)?);
        }
        let data = parse_encrypted_node(&raw.data, &NodePath::root())?;
        Self::from_parts(format, recipients, data, raw.layout, raw.mac)
    }

    /// Detects the source format carried by a v2 ciphertext envelope.
    pub fn detect_format(input: &[u8]) -> Result<SourceFormat, EnvelopeError> {
        Self::parse_any(input).map(|envelope| envelope.format)
    }

    /// Parses and validates an envelope while asserting its declared format.
    pub fn parse(input: &[u8], expected_format: SourceFormat) -> Result<Self, EnvelopeError> {
        let envelope = Self::parse_any(input)?;
        if envelope.format != expected_format {
            return Err(EnvelopeError::FormatMismatch);
        }
        Ok(envelope)
    }

    /// Serializes the envelope as canonical pretty-printed JSON with a
    /// trailing newline.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        let serialized = SerializedEnvelope {
            version: ENVELOPE_VERSION,
            format: self.format.as_str(),
            cipher: ENVELOPE_CIPHER,
            recipients: self
                .recipients
                .iter()
                .map(|entry| SerializedRecipient {
                    scheme: RECIPIENT_SCHEME,
                    recipient: entry.recipient().as_str(),
                    wrapped_key: entry.wrapped_key(),
                })
                .collect(),
            data: encrypted_node_to_json(&self.data),
            layout: &self.layout,
            mac: &self.mac,
        };
        let mut bytes = serde_json::to_vec_pretty(&serialized)
            .map_err(|error| EnvelopeError::Json(error.to_string()))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    pub const fn format(&self) -> SourceFormat {
        self.format
    }

    pub fn recipients(&self) -> &[WrappedRecipient] {
        &self.recipients
    }

    pub fn age_recipients(&self) -> &[AgeRecipient] {
        &self.age_recipients
    }

    pub fn data(&self) -> &EncryptedNode {
        &self.data
    }

    pub fn layout_ciphertext(&self) -> &str {
        &self.layout
    }

    pub fn mac(&self) -> &str {
        &self.mac
    }

    /// Map from canonical `NodePath::canonical_key()` to encrypted leaf token.
    pub fn leaf_ciphertexts(&self) -> &IndexMap<String, String> {
        &self.leaves
    }

    /// Ordered `(NodePath, token)` entries for every encrypted leaf in `data`.
    pub(crate) fn leaf_entries(&self) -> &[(NodePath, String)] {
        &self.leaf_entries
    }

    /// Returns the canonical byte transcript authenticated by the envelope MAC.
    pub fn mac_input(&self) -> Vec<u8> {
        build_mac_input(self.format, &self.data, &self.layout)
    }
}

/// Builds the unambiguous length-prefixed MAC transcript covering envelope
/// version, source format, cipher identifier, ordered encrypted data tree, and
/// encrypted layout token.
pub(crate) fn build_mac_input(
    format: SourceFormat,
    data: &EncryptedNode,
    layout_token: &str,
) -> Vec<u8> {
    let mut buffer = Vec::with_capacity(256);
    push_bytes(&mut buffer, b"gitveil-v2-mac");
    buffer.extend_from_slice(&ENVELOPE_VERSION.to_be_bytes());
    push_bytes(&mut buffer, format.as_str().as_bytes());
    push_bytes(&mut buffer, ENVELOPE_CIPHER.as_bytes());
    encode_encrypted_node_for_mac(data, &mut buffer);
    buffer.push(0xF0);
    push_bytes(&mut buffer, layout_token.as_bytes());
    buffer
}

/// Builds the unambiguous length-prefixed AAD binding a leaf ciphertext to the
/// envelope version, source format, and exact `NodePath` segments.
pub(crate) fn leaf_aad(format: SourceFormat, path: &NodePath) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    push_bytes(&mut aad, b"gitveil-v2-leaf");
    aad.extend_from_slice(&ENVELOPE_VERSION.to_be_bytes());
    push_bytes(&mut aad, format.as_str().as_bytes());
    let segments = path.segments();
    aad.extend_from_slice(&(segments.len() as u64).to_be_bytes());
    for segment in segments {
        match segment {
            PathSegment::Key(key) => {
                aad.push(0x01);
                push_bytes(&mut aad, key.as_bytes());
            }
            PathSegment::Index(index) => {
                aad.push(0x02);
                aad.extend_from_slice(&(*index as u64).to_be_bytes());
            }
        }
    }
    aad
}

/// Builds the unambiguous length-prefixed AAD binding the encrypted layout
/// blob to the envelope version and source format.
pub(crate) fn layout_aad(format: SourceFormat) -> Vec<u8> {
    let mut aad = Vec::with_capacity(48);
    push_bytes(&mut aad, b"gitveil-v2-layout");
    aad.extend_from_slice(&ENVELOPE_VERSION.to_be_bytes());
    push_bytes(&mut aad, format.as_str().as_bytes());
    aad
}

/// Encodes a typed scalar into its length-prefixed, bucket-padded binary
/// plaintext representation: `[len_u32_be][tag][payload][0x00 padding]`,
/// padded to the next multiple of `LEAF_PADDING_BUCKET` bytes.
pub(crate) fn encode_scalar(scalar: &Scalar) -> Vec<u8> {
    let raw = match scalar {
        Scalar::String(value) => tagged_bytes(SCALAR_TAG_STRING, value.as_bytes()),
        Scalar::Integer(value) => tagged_bytes(SCALAR_TAG_INTEGER, value.as_bytes()),
        Scalar::Float(value) => tagged_bytes(SCALAR_TAG_FLOAT, value.as_bytes()),
        Scalar::Bool(value) => vec![SCALAR_TAG_BOOL, u8::from(*value)],
        Scalar::Null => vec![SCALAR_TAG_NULL],
        Scalar::DateTime(value) => tagged_bytes(SCALAR_TAG_DATETIME, value.as_bytes()),
    };
    let unpadded_total = LEAF_LEN_PREFIX_BYTES + raw.len();
    let padded_total = unpadded_total.div_ceil(LEAF_PADDING_BUCKET).max(1) * LEAF_PADDING_BUCKET;
    let mut out = vec![0_u8; padded_total];
    let len = u32::try_from(raw.len()).unwrap_or(u32::MAX);
    out[..LEAF_LEN_PREFIX_BYTES].copy_from_slice(&len.to_be_bytes());
    out[LEAF_LEN_PREFIX_BYTES..unpadded_total].copy_from_slice(&raw);
    out
}

/// Decodes a bucket-padded tagged binary plaintext payload back into a typed
/// `Scalar`, rejecting malformed length prefixes or non-zero padding bytes.
pub(crate) fn decode_scalar(bytes: &[u8]) -> Result<Scalar, EnvelopeError> {
    if bytes.len() < LEAF_PADDING_BUCKET || !bytes.len().is_multiple_of(LEAF_PADDING_BUCKET) {
        return Err(EnvelopeError::InvalidScalar);
    }
    let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let unpadded_end = LEAF_LEN_PREFIX_BYTES
        .checked_add(len)
        .ok_or(EnvelopeError::InvalidScalar)?;
    if len == 0 || unpadded_end > bytes.len() {
        return Err(EnvelopeError::InvalidScalar);
    }
    let expected_padded = unpadded_end.div_ceil(LEAF_PADDING_BUCKET).max(1) * LEAF_PADDING_BUCKET;
    if bytes.len() != expected_padded || bytes[unpadded_end..].iter().any(|&b| b != 0) {
        return Err(EnvelopeError::InvalidScalar);
    }
    let inner = &bytes[LEAF_LEN_PREFIX_BYTES..unpadded_end];
    let Some((&tag, payload)) = inner.split_first() else {
        return Err(EnvelopeError::InvalidScalar);
    };
    match tag {
        SCALAR_TAG_STRING => std::str::from_utf8(payload)
            .map(|value| Scalar::String(value.to_owned()))
            .map_err(|_| EnvelopeError::InvalidScalar),
        SCALAR_TAG_INTEGER => std::str::from_utf8(payload)
            .map(|value| Scalar::Integer(value.to_owned()))
            .map_err(|_| EnvelopeError::InvalidScalar),
        SCALAR_TAG_FLOAT => std::str::from_utf8(payload)
            .map(|value| Scalar::Float(value.to_owned()))
            .map_err(|_| EnvelopeError::InvalidScalar),
        SCALAR_TAG_BOOL => match payload {
            [0] => Ok(Scalar::Bool(false)),
            [1] => Ok(Scalar::Bool(true)),
            _ => Err(EnvelopeError::InvalidScalar),
        },
        SCALAR_TAG_NULL if payload.is_empty() => Ok(Scalar::Null),
        SCALAR_TAG_DATETIME => std::str::from_utf8(payload)
            .map(|value| Scalar::DateTime(value.to_owned()))
            .map_err(|_| EnvelopeError::InvalidScalar),
        _ => Err(EnvelopeError::InvalidScalar),
    }
}

/// Formats a 24-byte nonce and AEAD ciphertext+tag into a `GV2[...]` token.
pub(crate) fn encode_leaf_token(nonce: &[u8; LEAF_NONCE_BYTES], ciphertext: &[u8]) -> String {
    let mut raw = Vec::with_capacity(LEAF_NONCE_BYTES + ciphertext.len());
    raw.extend_from_slice(nonce);
    raw.extend_from_slice(ciphertext);
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw);
    format!("{LEAF_TOKEN_PREFIX}{encoded}{LEAF_TOKEN_SUFFIX}")
}

/// Decodes a `GV2[...]` token into `(nonce24, ciphertext_with_tag)`.
pub(crate) fn decode_leaf_token(
    token: &str,
) -> Result<([u8; LEAF_NONCE_BYTES], Vec<u8>), EnvelopeError> {
    let Some(inner) = token
        .strip_prefix(LEAF_TOKEN_PREFIX)
        .and_then(|rest| rest.strip_suffix(LEAF_TOKEN_SUFFIX))
    else {
        return Err(EnvelopeError::InvalidToken);
    };
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(inner)
        .map_err(|_| EnvelopeError::InvalidToken)?;
    if raw.len() < LEAF_NONCE_BYTES + LEAF_TAG_BYTES {
        return Err(EnvelopeError::InvalidToken);
    }
    let mut nonce = [0_u8; LEAF_NONCE_BYTES];
    nonce.copy_from_slice(&raw[..LEAF_NONCE_BYTES]);
    Ok((nonce, raw[LEAF_NONCE_BYTES..].to_vec()))
}

pub(crate) fn is_valid_leaf_token(token: &str) -> bool {
    decode_leaf_token(token).is_ok()
}

/// Detects Git merge conflict markers in a ciphertext file.
pub(crate) fn ciphertext_has_conflict_markers(input: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(input) else {
        return false;
    };
    text.lines().any(|line| {
        line.starts_with("<<<<<<<") || line.starts_with("=======") || line.starts_with(">>>>>>>")
    })
}

/// Read-only structural recognizer for legacy v1 (Gitveil 0.1/0.2 SOPS)
/// ciphertext blobs in Git history. Used strictly by `gitveil verify` so
/// repositories upgraded from 0.2.0 do not treat historical v1 SOPS ciphertext
/// commits as plaintext leaks or corrupt v2 envelopes. Gitveil never decrypts
/// or writes SOPS envelopes.
pub fn is_legacy_v1_sops_envelope(input: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(input) else {
        return false;
    };
    if !text.contains("ENC[AES256_GCM,data:") {
        return false;
    }
    // Dotenv SOPS format: flat `sops_*` keys at the bottom of the file.
    if text
        .lines()
        .any(|line| line.starts_with("sops_mac=ENC[AES256_GCM,"))
        && text
            .lines()
            .any(|line| line.starts_with("sops_lastmodified="))
        && text.lines().any(|line| line.starts_with("sops_version="))
    {
        return true;
    }
    // JSON SOPS format: top-level `"sops"` object with `mac`, `lastmodified`, and `version`.
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(text)
        && let Some(serde_json::Value::Object(sops)) = map.get("sops")
    {
        return sops
            .get("mac")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|mac| mac.starts_with("ENC[AES256_GCM,"))
            && sops.contains_key("lastmodified")
            && sops.contains_key("version");
    }
    // TOML / YAML SOPS format: `[sops]` table or `sops:` mapping with `mac`, `lastmodified`, `version`.
    let has_sops_section = text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "sops:" || trimmed == "[sops]"
    });
    let has_mac = text.contains("mac: ENC[AES256_GCM,")
        || text.contains("mac = \"ENC[AES256_GCM,")
        || text.contains("mac = 'ENC[AES256_GCM,");
    let has_lastmodified = text.contains("lastmodified:") || text.contains("lastmodified =");
    let has_version = text.contains("version:") || text.contains("version =");
    has_sops_section && has_mac && has_lastmodified && has_version
}

fn tagged_bytes(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + payload.len());
    out.push(tag);
    out.extend_from_slice(payload);
    out
}

fn push_bytes(buffer: &mut Vec<u8>, bytes: &[u8]) {
    buffer.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buffer.extend_from_slice(bytes);
}

fn encode_encrypted_node_for_mac(node: &EncryptedNode, buffer: &mut Vec<u8>) {
    match node {
        EncryptedNode::Mapping(entries) => {
            buffer.push(0x01);
            buffer.extend_from_slice(&(entries.len() as u64).to_be_bytes());
            for (key, value) in entries {
                push_bytes(buffer, key.as_bytes());
                encode_encrypted_node_for_mac(value, buffer);
            }
        }
        EncryptedNode::Sequence(items) => {
            buffer.push(0x02);
            buffer.extend_from_slice(&(items.len() as u64).to_be_bytes());
            for item in items {
                encode_encrypted_node_for_mac(item, buffer);
            }
        }
        EncryptedNode::Leaf(token) => {
            buffer.push(0x03);
            push_bytes(buffer, token.as_bytes());
        }
    }
}

fn parse_encrypted_node(
    value: &serde_json::Value,
    path: &NodePath,
) -> Result<EncryptedNode, EnvelopeError> {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries = IndexMap::with_capacity(map.len());
            for (key, child) in map {
                let child_path = path.child_key(key);
                entries.insert(key.clone(), parse_encrypted_node(child, &child_path)?);
            }
            Ok(EncryptedNode::Mapping(entries))
        }
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                out.push(parse_encrypted_node(item, &path.child_index(index))?);
            }
            Ok(EncryptedNode::Sequence(out))
        }
        serde_json::Value::String(token) if is_valid_leaf_token(token) => {
            Ok(EncryptedNode::Leaf(token.clone()))
        }
        _ => Err(EnvelopeError::PlaintextLeaf(path.clone())),
    }
}

fn encrypted_node_to_json(node: &EncryptedNode) -> serde_json::Value {
    match node {
        EncryptedNode::Mapping(entries) => {
            let mut map = serde_json::Map::with_capacity(entries.len());
            for (key, value) in entries {
                map.insert(key.clone(), encrypted_node_to_json(value));
            }
            serde_json::Value::Object(map)
        }
        EncryptedNode::Sequence(items) => {
            serde_json::Value::Array(items.iter().map(encrypted_node_to_json).collect())
        }
        EncryptedNode::Leaf(token) => serde_json::Value::String(token.clone()),
    }
}

fn collect_encrypted_leaves(
    node: &EncryptedNode,
    path: &NodePath,
    leaves: &mut IndexMap<String, String>,
    leaf_entries: &mut Vec<(NodePath, String)>,
) -> Result<(), EnvelopeError> {
    match node {
        EncryptedNode::Mapping(entries) => {
            for (key, child) in entries {
                collect_encrypted_leaves(child, &path.child_key(key), leaves, leaf_entries)?;
            }
            Ok(())
        }
        EncryptedNode::Sequence(items) => {
            for (index, item) in items.iter().enumerate() {
                collect_encrypted_leaves(item, &path.child_index(index), leaves, leaf_entries)?;
            }
            Ok(())
        }
        EncryptedNode::Leaf(token) => {
            if !is_valid_leaf_token(token) {
                return Err(EnvelopeError::PlaintextLeaf(path.clone()));
            }
            leaves.insert(path.canonical_key(), token.clone());
            leaf_entries.push((path.clone(), token.clone()));
            Ok(())
        }
    }
}

fn validate_wrapped_key(value: &str) -> Result<(), EnvelopeError> {
    let trimmed = value.trim();
    if trimmed.starts_with(AGE_ARMOR_HEADER) && trimmed.ends_with(AGE_ARMOR_FOOTER) {
        Ok(())
    } else {
        Err(EnvelopeError::InvalidMetadata(
            "wrappedKey must be an ASCII-armored age block",
        ))
    }
}

fn validate_mac_hex(mac: &str) -> Result<(), EnvelopeError> {
    if mac.len() != MAC_BYTES * 2
        || !mac
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(EnvelopeError::InvalidMetadata(
            "mac must be 64 lowercase hexadecimal characters",
        ));
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum EnvelopeError {
    #[error("envelope is not UTF-8")]
    NonUtf8,
    #[error("invalid envelope JSON: {0}")]
    Json(String),
    #[error("unsupported envelope version {0}; expected {ENVELOPE_VERSION}")]
    UnsupportedVersion(u32),
    #[error("unsupported envelope cipher {0:?}; expected {ENVELOPE_CIPHER:?}")]
    UnsupportedCipher(String),
    #[error("envelope format does not match managed path")]
    FormatMismatch,
    #[error("plaintext or malformed leaf at {0}")]
    PlaintextLeaf(NodePath),
    #[error("invalid envelope metadata: {0}")]
    InvalidMetadata(&'static str),
    #[error("invalid encrypted leaf token")]
    InvalidToken,
    #[error("invalid decrypted scalar payload")]
    InvalidScalar,
}
