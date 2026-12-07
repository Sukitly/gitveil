# Gitveil v2 Envelope Specification

Gitveil v2 stores each managed secret file's ciphertext in a sibling `<path>.gitveil` file using canonical, pretty-printed UTF-8 JSON with a trailing newline.

## Cryptographic Primitives

- **Key Encapsulation / Wrapping**: Standard `age` hybrid post-quantum `mlkem768x25519` (ML-KEM-768 + X25519 via HPKE/X-Wing; public recipients `age1pq1...`, secret identities `AGE-SECRET-KEY-PQ-1...`). Legacy pure-X25519 `age1...` keys are compiled out and unconditionally rejected.
- **Key Derivation**: Per-file random 256-bit data encryption key (`DEK`), expanded via `HKDF-SHA256` with salt `gitveil-v2-hkdf-salt` into two domain-separated 256-bit subkeys:
  - `leaf_key` (`info = "gitveil-v2-leaf-aead"`)
  - `mac_key` (`info = "gitveil-v2-envelope-mac"`)
- **Leaf and Layout AEAD**: `XChaCha20-Poly1305` (256-bit key, 192-bit random nonce per encryption, 128-bit Poly1305 authentication tag).
- **Whole-Envelope MAC**: `HMAC-SHA256` with `mac_key`, verified in constant time before decrypting any leaf or layout blob.

## JSON Schema

```json
{
  "version": 2,
  "format": "dotenv",
  "cipher": "xchacha20poly1305",
  "recipients": [
    {
      "scheme": "age-mlkem768x25519",
      "recipient": "age1pq1...",
      "wrappedKey": "-----BEGIN AGE ENCRYPTED FILE-----\n...\n-----END AGE ENCRYPTED FILE-----\n"
    }
  ],
  "data": {
    "API_TOKEN": "GV2[<base64url_no_pad(nonce24 || ciphertext || tag16)>]"
  },
  "layout": "GV2[<base64url_no_pad(nonce24 || ciphertext || tag16)>]",
  "mac": "<64 lowercase hex characters>"
}
```

## Binary Framing & Associated Data

All variable-length fields use an unsigned 64-bit big-endian byte length prefix (`u64_be(len) || bytes`).

### Wrapped DEK Payload (65 bytes inside each armored `age` block)

```text
version_byte (0x02) || DEK (32 bytes) || SHA-256(canonical_recipient_utf8) (32 bytes)
```

Unwrapping verifies both the version byte and constant-time equality of the recipient digest, preventing wrapped-key re-labeling across recipients.

### Scalar Leaf Plaintext

Each scalar leaf in `data` is encoded as a 1-byte type tag followed by its payload before encryption:

| Tag | Type | Payload |
|---|---|---|
| `0x01` | String | UTF-8 bytes |
| `0x02` | Integer | Canonical decimal UTF-8 bytes |
| `0x03` | Float | Canonical UTF-8 bytes |
| `0x04` | Bool | `0x00` (false) or `0x01` (true) |
| `0x05` | Null | Empty |
| `0x06` | DateTime | RFC 3339 / TOML UTF-8 bytes |

Scalar types are therefore encrypted inside each leaf and never leaked in plaintext metadata.

### Leaf AAD

```text
len("gitveil-v2-leaf") || "gitveil-v2-leaf"
|| u32_be(2)
|| len(format) || format
|| u64_be(segment_count)
|| for each segment:
     Key(k)   => 0x01 || len(k) || k
     Index(i) => 0x02 || u64_be(i)
```

### Layout AAD

```text
len("gitveil-v2-layout") || "gitveil-v2-layout"
|| u32_be(2)
|| len(format) || format
```

### Envelope MAC Transcript

```text
len("gitveil-v2-mac") || "gitveil-v2-mac"
|| u32_be(2)
|| len(format) || format
|| len("xchacha20poly1305") || "xchacha20poly1305"
|| encode_tree(data)
|| 0xF0 || len(layout_token) || layout_token
```

Where `encode_tree` walks the exact ordered JSON structure:
- Mapping: `0x01 || u64_be(entry_count) || (len(key) || key || encode_tree(value))*`
- Sequence: `0x02 || u64_be(item_count) || encode_tree(item)*`
- Leaf: `0x03 || len(token) || token`

## Stability Guarantees

- **Incremental `seal`**: Unchanged scalar leaves and unchanged layouts reuse their exact `GV2[...]` tokens byte-for-byte.
- **Recipient grant (`recipient add`)**: Wraps the existing `DEK` for newly named recipients; `data`, `layout`, and `mac` remain byte-for-byte identical.
- **Revocation / rotation (`recipient remove`, `recipient rotate`)**: Generates a fresh random 256-bit `DEK` and re-encrypts every leaf and layout token.
