//! Native post-quantum cryptographic engine for Gitveil v2.
//!
//! Primitives:
//! - Key wrapping: `age` hybrid post-quantum `mlkem768x25519` (ML-KEM-768 + X25519 via HPKE/X-Wing)
//! - Key derivation: `HKDF-SHA256` with strict domain separation (`leaf_key` vs `mac_key`)
//! - Leaf and layout encryption: `XChaCha20-Poly1305` (256-bit key, 192-bit random nonce)
//! - Whole-envelope integrity: `HMAC-SHA256` with constant-time verification

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fmt;
use std::io::Read;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use indexmap::IndexMap;
use rand::Rng;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::config::SourceFormat;
use crate::envelope::{
    CiphertextEnvelope, ENVELOPE_VERSION, EncryptedNode, LEAF_NONCE_BYTES, WrappedRecipient,
    build_mac_input, decode_leaf_token, decode_scalar, encode_leaf_token, encode_scalar,
    layout_aad, leaf_aad,
};
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::recipient::{AgeRecipient, AgeRecipientPolicy};
use crate::source::{Layout, Node, NodePath, RawScalar, SourceDocument};

const DATA_KEY_BYTES: usize = 32;
const WRAPPED_PAYLOAD_BYTES: usize = 1 + DATA_KEY_BYTES + 32;
const HKDF_SALT: &[u8] = b"gitveil-v2-hkdf-salt";
const LEAF_KEY_INFO: &[u8] = b"gitveil-v2-leaf-aead";
const MAC_KEY_INFO: &[u8] = b"gitveil-v2-envelope-mac";

type HmacSha256 = Hmac<Sha256>;

/// A 256-bit per-file data encryption key, zeroized on drop and never printed.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DataKey([u8; DATA_KEY_BYTES]);

impl DataKey {
    fn generate() -> Self {
        let mut bytes = [0_u8; DATA_KEY_BYTES];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes)
    }

    fn as_bytes(&self) -> &[u8; DATA_KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for DataKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DataKey(<redacted>)")
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct Subkeys {
    leaf_key: [u8; 32],
    mac_key: [u8; 32],
}

impl Subkeys {
    fn derive(dek: &DataKey) -> Result<Self> {
        let hkdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), dek.as_bytes());
        let mut leaf_key = [0_u8; 32];
        let mut mac_key = [0_u8; 32];
        hkdf.expand(LEAF_KEY_INFO, &mut leaf_key).map_err(|_| {
            GitveilError::new(ErrorCategory::Integrity, "HKDF leaf key derivation failed")
        })?;
        hkdf.expand(MAC_KEY_INFO, &mut mac_key).map_err(|_| {
            GitveilError::new(ErrorCategory::Integrity, "HKDF MAC key derivation failed")
        })?;
        Ok(Self { leaf_key, mac_key })
    }
}

/// Encrypts a new source document under a fresh random 256-bit data key and
/// wraps that data key for every post-quantum recipient in `policy`.
pub fn encrypt_new(document: &SourceDocument, policy: &AgeRecipientPolicy) -> Result<Vec<u8>> {
    let dek = DataKey::generate();
    let subkeys = Subkeys::derive(&dek)?;
    let cipher = XChaCha20Poly1305::new((&subkeys.leaf_key).into());

    let data = encrypt_node(
        &cipher,
        document.format(),
        document.root(),
        &NodePath::root(),
        document.raw_scalars(),
        None,
    )?;
    let layout = encrypt_layout(&cipher, document.format(), document.layout())?;
    let mac = compute_mac(&subkeys.mac_key, document.format(), &data, &layout)?;
    let recipients = policy
        .recipients()
        .iter()
        .map(|recipient| wrap_data_key(&dek, recipient))
        .collect::<Result<Vec<_>>>()?;

    let envelope = CiphertextEnvelope::from_parts(document.format(), recipients, data, layout, mac)
        .map_err(|error| GitveilError::new(ErrorCategory::Integrity, error.to_string()))?;
    envelope
        .to_json_bytes()
        .map_err(|error| GitveilError::new(ErrorCategory::Integrity, error.to_string()))
}

/// Decrypts and verifies a Gitveil v2 ciphertext envelope using the provided
/// post-quantum identities.
///
/// The whole-envelope HMAC-SHA256 is verified in constant time before any leaf
/// or layout ciphertext is decrypted.
pub fn decrypt(
    ciphertext: &[u8],
    expected_format: SourceFormat,
    identities: &[age::pq::Identity],
) -> Result<(SourceDocument, DataKey, CiphertextEnvelope)> {
    let envelope = CiphertextEnvelope::parse(ciphertext, expected_format)
        .map_err(|error| GitveilError::new(ErrorCategory::Ciphertext, error.to_string()))?;
    let dek = unwrap_data_key(envelope.recipients(), identities)?;
    let subkeys = Subkeys::derive(&dek)?;
    verify_mac(&subkeys.mac_key, &envelope)?;

    let cipher = XChaCha20Poly1305::new((&subkeys.leaf_key).into());
    let mut raw_scalars = BTreeMap::new();
    let root = decrypt_node(
        &cipher,
        expected_format,
        envelope.data(),
        &NodePath::root(),
        &mut raw_scalars,
    )?;
    let layout = decrypt_layout(&cipher, expected_format, envelope.layout_ciphertext())?;
    let document = SourceDocument::with_raw_scalars(expected_format, root, layout, raw_scalars);
    Ok((document, dek, envelope))
}

/// Convenience wrapper decrypting ciphertext into its `SourceDocument`.
pub(crate) fn decrypt_source(
    identities: &[age::pq::Identity],
    ciphertext: &[u8],
    format: SourceFormat,
) -> Result<SourceDocument> {
    let (document, _, _) = decrypt(ciphertext, format, identities)?;
    Ok(document)
}

/// Incrementally updates an existing ciphertext envelope to match `desired`,
/// reusing the existing data key and preserving every unchanged leaf and layout
/// token byte-for-byte.
pub fn edit_existing(
    baseline: &[u8],
    desired: &SourceDocument,
    identities: &[age::pq::Identity],
) -> Result<Vec<u8>> {
    let (existing_doc, dek, existing_envelope) = decrypt(baseline, desired.format(), identities)?;
    if desired.semantic_eq(&existing_doc) {
        return Ok(baseline.to_vec());
    }
    let subkeys = Subkeys::derive(&dek)?;
    let cipher = XChaCha20Poly1305::new((&subkeys.leaf_key).into());

    let reuse = ExistingState {
        doc: &existing_doc,
        leaves: existing_envelope.leaf_ciphertexts(),
    };
    let data = encrypt_node(
        &cipher,
        desired.format(),
        desired.root(),
        &NodePath::root(),
        desired.raw_scalars(),
        Some(&reuse),
    )?;
    let layout = if desired.layout() == existing_doc.layout() {
        existing_envelope.layout_ciphertext().to_owned()
    } else {
        encrypt_layout(&cipher, desired.format(), desired.layout())?
    };
    let mac = compute_mac(&subkeys.mac_key, desired.format(), &data, &layout)?;
    let envelope = CiphertextEnvelope::from_parts(
        desired.format(),
        existing_envelope.recipients().to_vec(),
        data,
        layout,
        mac,
    )
    .map_err(|error| GitveilError::new(ErrorCategory::Integrity, error.to_string()))?;
    envelope
        .to_json_bytes()
        .map_err(|error| GitveilError::new(ErrorCategory::Integrity, error.to_string()))
}

/// Rewraps an envelope's existing data key to match `target` recipients without
/// touching any encrypted data leaf, layout token, or envelope MAC.
pub fn rewrap(
    baseline: &[u8],
    expected_format: SourceFormat,
    target: &AgeRecipientPolicy,
    identities: &[age::pq::Identity],
) -> Result<Vec<u8>> {
    let (_doc, dek, existing_envelope) = decrypt(baseline, expected_format, identities)?;
    let existing_by_key: HashMap<&str, &WrappedRecipient> = existing_envelope
        .recipients()
        .iter()
        .map(|entry| (entry.recipient().as_str(), entry))
        .collect();
    let mut recipients = Vec::with_capacity(target.recipients().len());
    for recipient in target.recipients() {
        if let Some(existing) = existing_by_key.get(recipient.as_str()) {
            recipients.push((*existing).clone());
        } else {
            recipients.push(wrap_data_key(&dek, recipient)?);
        }
    }
    let envelope = CiphertextEnvelope::from_parts(
        expected_format,
        recipients,
        existing_envelope.data().clone(),
        existing_envelope.layout_ciphertext().to_owned(),
        existing_envelope.mac().to_owned(),
    )
    .map_err(|error| GitveilError::new(ErrorCategory::Integrity, error.to_string()))?;
    envelope
        .to_json_bytes()
        .map_err(|error| GitveilError::new(ErrorCategory::Integrity, error.to_string()))
}

/// Decrypts an existing envelope and re-encrypts its entire content under a
/// fresh random data key for `target` recipients.
pub fn rotate(
    baseline: &[u8],
    expected_format: SourceFormat,
    target: &AgeRecipientPolicy,
    identities: &[age::pq::Identity],
) -> Result<Vec<u8>> {
    let (document, _old_dek, _old_envelope) = decrypt(baseline, expected_format, identities)?;
    encrypt_new(&document, target)
}

struct ExistingState<'a> {
    doc: &'a SourceDocument,
    leaves: &'a IndexMap<String, String>,
}

fn encrypt_node(
    cipher: &XChaCha20Poly1305,
    format: SourceFormat,
    node: &Node,
    path: &NodePath,
    raw_scalars: &BTreeMap<NodePath, RawScalar>,
    existing: Option<&ExistingState<'_>>,
) -> Result<EncryptedNode> {
    match node {
        Node::Mapping(entries) => {
            let mut out = IndexMap::with_capacity(entries.len());
            for (key, value) in entries {
                let child_path = path.child_key(key);
                out.insert(
                    key.clone(),
                    encrypt_node(cipher, format, value, &child_path, raw_scalars, existing)?,
                );
            }
            Ok(EncryptedNode::Mapping(out))
        }
        Node::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                let child_path = path.child_index(index);
                out.push(encrypt_node(
                    cipher,
                    format,
                    item,
                    &child_path,
                    raw_scalars,
                    existing,
                )?);
            }
            Ok(EncryptedNode::Sequence(out))
        }
        Node::Scalar(scalar) => {
            let desired_raw = raw_scalars
                .get(path)
                .and_then(|entry| entry.preserved_raw(scalar));
            if let Some(state) = existing
                && state
                    .doc
                    .root()
                    .at_path(path)
                    .and_then(Node::scalar)
                    .is_some_and(|prev| prev == scalar)
                && state.doc.preserved_raw(path, scalar) == desired_raw
                && let Some(token) = state.leaves.get(&path.canonical_key())
            {
                return Ok(EncryptedNode::Leaf(token.clone()));
            }
            let plaintext = encode_scalar(scalar, desired_raw)
                .map_err(|error| GitveilError::new(ErrorCategory::Integrity, error.to_string()))?;
            let aad = leaf_aad(format, path);
            let token = encrypt_aead(cipher, &plaintext, &aad)?;
            Ok(EncryptedNode::Leaf(token))
        }
        Node::Tagged { value, .. } => {
            encrypt_node(cipher, format, value, path, raw_scalars, existing)
        }
    }
}

fn decrypt_node(
    cipher: &XChaCha20Poly1305,
    format: SourceFormat,
    node: &EncryptedNode,
    path: &NodePath,
    raw_scalars: &mut BTreeMap<NodePath, RawScalar>,
) -> Result<Node> {
    match node {
        EncryptedNode::Mapping(entries) => {
            let mut out = IndexMap::with_capacity(entries.len());
            for (key, value) in entries {
                let child_path = path.child_key(key);
                out.insert(
                    key.clone(),
                    decrypt_node(cipher, format, value, &child_path, raw_scalars)?,
                );
            }
            Ok(Node::Mapping(out))
        }
        EncryptedNode::Sequence(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (index, item) in items.iter().enumerate() {
                let child_path = path.child_index(index);
                out.push(decrypt_node(
                    cipher,
                    format,
                    item,
                    &child_path,
                    raw_scalars,
                )?);
            }
            Ok(Node::Sequence(out))
        }
        EncryptedNode::Leaf(token) => {
            let aad = leaf_aad(format, path);
            let mut plaintext = decrypt_aead(cipher, token, &aad)?;
            let decoded = decode_scalar(&plaintext)
                .map_err(|_| GitveilError::new(ErrorCategory::Integrity, "invalid leaf payload"));
            plaintext.zeroize();
            let (scalar, raw_source) = decoded?;
            if let Some(raw_text) = raw_source {
                raw_scalars.insert(path.clone(), RawScalar::new(raw_text, scalar.clone()));
            }
            Ok(Node::Scalar(scalar))
        }
    }
}

fn encrypt_layout(
    cipher: &XChaCha20Poly1305,
    format: SourceFormat,
    layout: &Layout,
) -> Result<String> {
    let mut plaintext = serde_json::to_vec(layout).map_err(|_| {
        GitveilError::new(
            ErrorCategory::Integrity,
            "could not serialize source layout",
        )
    })?;
    let aad = layout_aad(format);
    let token = encrypt_aead(cipher, &plaintext, &aad);
    plaintext.zeroize();
    token
}

fn decrypt_layout(cipher: &XChaCha20Poly1305, format: SourceFormat, token: &str) -> Result<Layout> {
    let aad = layout_aad(format);
    let mut plaintext = decrypt_aead(cipher, token, &aad)?;
    let layout = serde_json::from_slice::<Layout>(&plaintext)
        .map_err(|_| GitveilError::new(ErrorCategory::Integrity, "invalid decrypted layout"));
    plaintext.zeroize();
    layout
}

fn encrypt_aead(cipher: &XChaCha20Poly1305, plaintext: &[u8], aad: &[u8]) -> Result<String> {
    let mut nonce_bytes = [0_u8; LEAF_NONCE_BYTES];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| GitveilError::new(ErrorCategory::Integrity, "AEAD encryption failed"))?;
    Ok(encode_leaf_token(&nonce_bytes, &ciphertext))
}

fn decrypt_aead(cipher: &XChaCha20Poly1305, token: &str, aad: &[u8]) -> Result<Vec<u8>> {
    let (nonce_bytes, ciphertext) = decode_leaf_token(token)
        .map_err(|error| GitveilError::new(ErrorCategory::Ciphertext, error.to_string()))?;
    let nonce = XNonce::from(nonce_bytes);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            GitveilError::new(
                ErrorCategory::Integrity,
                "ciphertext authentication failed; envelope may be tampered or corrupted",
            )
        })
}

fn compute_mac(
    mac_key: &[u8; 32],
    format: SourceFormat,
    data: &EncryptedNode,
    layout_token: &str,
) -> Result<String> {
    let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(mac_key)
        .map_err(|_| GitveilError::new(ErrorCategory::Integrity, "HMAC initialization failed"))?;
    let transcript = build_mac_input(format, data, layout_token);
    mac.update(&transcript);
    let tag = mac.finalize().into_bytes();
    Ok(hex::encode(tag))
}

fn verify_mac(mac_key: &[u8; 32], envelope: &CiphertextEnvelope) -> Result<()> {
    let expected = hex::decode(envelope.mac()).map_err(|_| {
        GitveilError::new(ErrorCategory::Ciphertext, "invalid envelope MAC encoding")
    })?;
    let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(mac_key)
        .map_err(|_| GitveilError::new(ErrorCategory::Integrity, "HMAC initialization failed"))?;
    mac.update(&envelope.mac_input());
    mac.verify_slice(&expected).map_err(|_| {
        GitveilError::new(
            ErrorCategory::Integrity,
            "envelope MAC mismatch; ciphertext integrity check failed",
        )
    })
}

fn wrap_data_key(dek: &DataKey, recipient: &AgeRecipient) -> Result<WrappedRecipient> {
    let pq_recipient = recipient
        .to_pq()
        .map_err(|error| GitveilError::configuration(error.to_string()))?;
    let mut payload = [0_u8; WRAPPED_PAYLOAD_BYTES];
    #[allow(clippy::cast_possible_truncation)]
    {
        payload[0] = ENVELOPE_VERSION as u8;
    }
    payload[1..=DATA_KEY_BYTES].copy_from_slice(dek.as_bytes());
    payload[1 + DATA_KEY_BYTES..].copy_from_slice(&recipient.sha256());

    let armored = age::encrypt_and_armor(&pq_recipient, &payload).map_err(|_| {
        payload.zeroize();
        GitveilError::new(ErrorCategory::Integrity, "age key wrapping failed")
    })?;
    payload.zeroize();
    WrappedRecipient::new(recipient.clone(), armored)
        .map_err(|error| GitveilError::new(ErrorCategory::Integrity, error.to_string()))
}

fn unwrap_data_key(
    recipients: &[WrappedRecipient],
    identities: &[age::pq::Identity],
) -> Result<DataKey> {
    if identities.is_empty() {
        return Err(GitveilError::new(
            ErrorCategory::IdentityUnavailable,
            "no post-quantum age identity is available; set GITVEIL_IDENTITY_FILE or run `gitveil identity generate`",
        ));
    }
    let mut by_recipient: BTreeMap<String, Vec<&dyn age::Identity>> = BTreeMap::new();
    for identity in identities {
        let public_key = AgeRecipient::from_pq(&identity.to_public());
        by_recipient
            .entry(public_key.as_str().to_owned())
            .or_default()
            .push(identity as &dyn age::Identity);
    }
    let mut saw_corrupt_block = false;
    for entry in recipients {
        let Some(matching_identities) = by_recipient.get(entry.recipient().as_str()) else {
            continue;
        };
        let reader = age::armor::ArmoredReader::new(entry.wrapped_key().as_bytes());
        let Ok(decryptor) = age::Decryptor::new(reader) else {
            saw_corrupt_block = true;
            continue;
        };
        let Ok(decrypted_reader) = decryptor.decrypt(matching_identities.iter().copied()) else {
            saw_corrupt_block = true;
            continue;
        };
        let mut payload = Vec::with_capacity(WRAPPED_PAYLOAD_BYTES + 1);
        if decrypted_reader
            .take((WRAPPED_PAYLOAD_BYTES + 1) as u64)
            .read_to_end(&mut payload)
            .is_err()
        {
            payload.zeroize();
            return Err(GitveilError::new(
                ErrorCategory::Integrity,
                "wrapped data key could not be read",
            ));
        }
        let expected_hash = entry.recipient().sha256();
        let valid = payload.len() == WRAPPED_PAYLOAD_BYTES
            && u32::from(payload[0]) == ENVELOPE_VERSION
            && bool::from(payload[1 + DATA_KEY_BYTES..].ct_eq(&expected_hash));
        if !valid {
            payload.zeroize();
            return Err(GitveilError::new(
                ErrorCategory::Integrity,
                "wrapped data key failed recipient binding verification",
            ));
        }
        let mut dek = [0_u8; DATA_KEY_BYTES];
        dek.copy_from_slice(&payload[1..=DATA_KEY_BYTES]);
        payload.zeroize();
        return Ok(DataKey(dek));
    }
    if saw_corrupt_block {
        Err(GitveilError::new(
            ErrorCategory::Ciphertext,
            "wrapped data key block is corrupt",
        ))
    } else {
        Err(GitveilError::new(
            ErrorCategory::IdentityUnavailable,
            "no available post-quantum age identity matches this ciphertext",
        ))
    }
}

#[cfg(test)]
mod tests {
    use crate::config::SourceFormat;
    use crate::envelope::CiphertextEnvelope;
    use crate::error::ErrorCategory;
    use crate::recipient::{AgeRecipient, AgeRecipientPolicy, PolicyName};
    use crate::source::parse;

    use super::{decrypt, edit_existing, encrypt_new, rewrap, rotate};

    fn keypair() -> (age::pq::Identity, AgeRecipient) {
        let identity = age::pq::Identity::generate();
        let recipient = AgeRecipient::from_pq(&identity.to_public());
        (identity, recipient)
    }

    fn policy(recipients: Vec<AgeRecipient>) -> AgeRecipientPolicy {
        AgeRecipientPolicy::new(PolicyName::new("team").expect("policy"), recipients)
            .expect("policy")
    }

    #[test]
    fn round_trips_all_scalar_types_and_preserves_unchanged_leaves_byte_for_byte() {
        let (id, recipient) = keypair();
        let doc1 = parse(SourceFormat::Dotenv, b"# comment\nA=one\nB=two\n").expect("doc1");
        let ct1 = encrypt_new(&doc1, &policy(vec![recipient])).expect("encrypt");
        let env1 = CiphertextEnvelope::parse(&ct1, SourceFormat::Dotenv).expect("parse env1");

        let (restored1, _, _) =
            decrypt(&ct1, SourceFormat::Dotenv, std::slice::from_ref(&id)).expect("decrypt");
        assert!(restored1.semantic_eq(&doc1));

        // Semantic no-op returns exact same bytes.
        let ct_noop = edit_existing(&ct1, &doc1, std::slice::from_ref(&id)).expect("noop");
        assert_eq!(ct_noop, ct1);

        // Editing only A preserves B and layout ciphertexts byte-for-byte.
        let doc2 = parse(SourceFormat::Dotenv, b"# comment\nA=changed\nB=two\n").expect("doc2");
        let ct2 = edit_existing(&ct1, &doc2, std::slice::from_ref(&id)).expect("edit");
        let env2 = CiphertextEnvelope::parse(&ct2, SourceFormat::Dotenv).expect("parse env2");
        assert_ne!(
            env1.leaf_ciphertexts().get("$/k:A"),
            env2.leaf_ciphertexts().get("$/k:A")
        );
        assert_eq!(
            env1.leaf_ciphertexts().get("$/k:B"),
            env2.leaf_ciphertexts().get("$/k:B")
        );
        assert_eq!(env1.layout_ciphertext(), env2.layout_ciphertext());
        assert_ne!(env1.mac(), env2.mac());

        let (restored2, _, _) = decrypt(&ct2, SourceFormat::Dotenv, &[id]).expect("decrypt2");
        assert!(restored2.semantic_eq(&doc2));
    }

    #[test]
    fn rewrap_preserves_all_leaves_and_mac_while_rotate_excludes_removed_identity() {
        let (id_a, rec_a) = keypair();
        let (id_b, rec_b) = keypair();
        let doc = parse(SourceFormat::Dotenv, b"SECRET=val\n").expect("doc");

        let ct1 = encrypt_new(&doc, &policy(vec![rec_a.clone()])).expect("encrypt");
        let env1 = CiphertextEnvelope::parse(&ct1, SourceFormat::Dotenv).expect("env1");

        let ct_rewrapped = rewrap(
            &ct1,
            SourceFormat::Dotenv,
            &policy(vec![rec_a.clone(), rec_b.clone()]),
            std::slice::from_ref(&id_a),
        )
        .expect("rewrap");
        let env2 = CiphertextEnvelope::parse(&ct_rewrapped, SourceFormat::Dotenv).expect("env2");
        assert_eq!(env1.leaf_ciphertexts(), env2.leaf_ciphertexts());
        assert_eq!(env1.layout_ciphertext(), env2.layout_ciphertext());
        assert_eq!(env1.mac(), env2.mac());

        // Both A and B can decrypt the rewrapped envelope.
        assert!(
            decrypt(
                &ct_rewrapped,
                SourceFormat::Dotenv,
                std::slice::from_ref(&id_b)
            )
            .is_ok()
        );

        // Rotating to [A] produces fresh leaves and locks B out.
        let ct_rotated = rotate(
            &ct_rewrapped,
            SourceFormat::Dotenv,
            &policy(vec![rec_a]),
            std::slice::from_ref(&id_a),
        )
        .expect("rotate");
        let env3 = CiphertextEnvelope::parse(&ct_rotated, SourceFormat::Dotenv).expect("env3");
        assert_ne!(env2.leaf_ciphertexts(), env3.leaf_ciphertexts());
        assert_ne!(env2.layout_ciphertext(), env3.layout_ciphertext());
        assert_eq!(
            decrypt(&ct_rotated, SourceFormat::Dotenv, &[id_b])
                .expect_err("removed identity must fail")
                .category(),
            ErrorCategory::IdentityUnavailable
        );
        let (dec3, _, _) = decrypt(&ct_rotated, SourceFormat::Dotenv, &[id_a]).expect("A decrypts");
        assert!(dec3.semantic_eq(&doc));
    }

    #[test]
    fn tampered_mac_or_swapped_leaves_fail_integrity_verification() {
        let (id, recipient) = keypair();
        let doc = parse(SourceFormat::Dotenv, b"A=one\nB=two\n").expect("doc");
        let ct = encrypt_new(&doc, &policy(vec![recipient])).expect("encrypt");
        let mut json: serde_json::Value = serde_json::from_slice(&ct).expect("json");

        // Swap leaf tokens between A and B.
        let a_tok = json["data"]["A"].clone();
        let b_tok = json["data"]["B"].clone();
        json["data"]["A"] = b_tok;
        json["data"]["B"] = a_tok;
        let tampered = serde_json::to_vec_pretty(&json).expect("serialize");
        let err = decrypt(&tampered, SourceFormat::Dotenv, &[id]).expect_err("must fail MAC");
        assert_eq!(err.category(), ErrorCategory::Integrity);
    }

    #[test]
    fn leaf_bucket_padding_hides_short_scalar_types_and_exact_lengths() {
        let (id, recipient) = keypair();
        let doc = parse(
            SourceFormat::Json,
            b"{\"empty\":\"\",\"flag\":true,\"nothing\":null,\"short\":\"abc\",\"num\":42,\"len27\":\"0123456789abcdef0123456789a\"}\n",
        )
        .expect("doc");
        let ct = encrypt_new(&doc, &policy(vec![recipient])).expect("encrypt");
        let env = CiphertextEnvelope::parse(&ct, SourceFormat::Json).expect("env");
        let lengths: Vec<usize> = env.leaf_ciphertexts().values().map(String::len).collect();
        assert_eq!(lengths.len(), 6);
        assert!(
            lengths.iter().all(|&len| len == lengths[0]),
            "short scalars of different types up to 27 bytes must pad to identical 32-byte bucket lengths: {lengths:?}"
        );

        // Editing a value's length must never alter the layout ciphertext or
        // leak value lengths through the layout blob.
        let edited = parse(
            SourceFormat::Json,
            b"{\"empty\":\"\",\"flag\":true,\"nothing\":null,\"short\":\"0123456789abcdef0123456789abcdef\",\"num\":42,\"len27\":\"0123456789abcdef0123456789a\"}\n",
        )
        .expect("edited doc");
        let ct2 = edit_existing(&ct, &edited, &[id]).expect("edit");
        let env2 = CiphertextEnvelope::parse(&ct2, SourceFormat::Json).expect("env2");
        assert_eq!(
            env.layout_ciphertext(),
            env2.layout_ciphertext(),
            "pure value edit must preserve the encrypted layout token byte-for-byte"
        );
        for key in ["$/k:empty", "$/k:flag", "$/k:nothing", "$/k:num"] {
            assert_eq!(env.leaf_ciphertexts()[key], env2.leaf_ciphertexts()[key]);
        }
    }
}
