# Security policy

## Supported versions

Security fixes target `main` and the latest released version. Published GitHub Releases are immutable and include `SHA256SUMS` manifests plus GitHub artifact attestations.

## Reporting a vulnerability

Do not open a public issue or discussion containing vulnerability details.

Use GitHub Private Vulnerability Reporting:

<https://github.com/Sukitly/gitveil/security/advisories/new>

If the private reporting form is unavailable, open a public issue with no technical details and request a private contact channel. Never include secret values, private identities, decrypted files, repository URLs, or exploit payloads in a public issue.

## Security-sensitive areas

Reports are especially valuable when they involve:

- Plaintext, private identity, data key, or decrypted comment disclosure through output, `Debug`, argv, temporary files, baselines, Git state, or release artifacts.
- Weakening or bypassing the hybrid post-quantum `mlkem768x25519` requirement, `HKDF-SHA256` key separation, `XChaCha20-Poly1305` leaf/layout AEAD, recipient-bound key wrapping, or constant-time `HMAC-SHA256` verification.
- Workspace escape through path handling, symlinks, submodules, case folding, or filesystem TOCTOU races.
- Unauthorized decryption after recipient removal or failure to rotate the data key when a recipient is removed.
- Modification of the Git index, configuration, hooks, attributes, or state outside `.git/gitveil/`.
- Identity generation that overwrites an existing path, leaves partial private material, uses unsafe permissions, or reveals a private identity.
- Ciphertext integrity, MAC, merge, or rollback behavior that can expose or silently replace secret data.

## Non-goals and operational boundaries

- **Author authentication and rollback protection**: Whole-envelope `HMAC-SHA256` authenticates integrity under the file's `DEK`, not the Git committer's identity. A party with repository write access and public recipient keys can seal a fresh valid envelope or revert to an older commit; use signed Git commits and branch protection to enforce authorship and monotonic history.
- **Historical secret revocation**: Removing a recipient rotates the current file `DEK` for new commits only. Historical `.gitveil` blobs remain decryptable by anyone who was authorized when they were committed; always rotate the underlying upstream secrets when revoking access.
- **Metadata visibility**: Key names, tree shape, and 32-byte padded leaf ciphertext length buckets remain visible in `.gitveil` files so Git diffs, merges, and keyless `status` work without private keys.
