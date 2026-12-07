# Gitveil

[![CI](https://github.com/Sukitly/gitveil/actions/workflows/ci.yml/badge.svg)](https://github.com/Sukitly/gitveil/actions/workflows/ci.yml)

Gitveil provides post-quantum, file-level structured secret encryption for dotenv, JSON, YAML, and TOML files in Git repositories. Plaintext files are excluded through `.gitignore`; each adjacent `<name>.gitveil` file is an ordinary tracked canonical JSON envelope encrypted in pure Rust with hybrid post-quantum `age` (`mlkem768x25519`), `XChaCha20-Poly1305`, and `HKDF`/`HMAC-SHA256`. Gitveil has zero runtime sidecar dependencies and does not install Git filters, hooks, or drivers, nor does it write Git configuration or the index.

## Requirements

- macOS or Linux
- Git 2.20+ for configuration, history verification, and merge resolution
- A matching post-quantum age identity (`AGE-SECRET-KEY-PQ-1...`) on machines that need plaintext access

Gitveil is a self-contained pure-Rust binary with no external `sops`, `age`, or `age-keygen` binaries required at runtime.

## Installation

Install the latest immutable release on macOS or Linux:

```bash
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/Sukitly/gitveil/releases/latest/download/gitveil-installer.sh |
  sh
```

The release-specific installer is version-pinned and embeds the SHA-256 values of all four native archives. It downloads only the archive matching the current OS and architecture, validates its checksum and exact member layout before extraction, verifies the `gitveil` executable, and transactionally installs under `$HOME/.local`. It never invokes `sudo`, modifies shell configuration, or creates an identity. Select another absolute prefix with:

```bash
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/Sukitly/gitveil/releases/latest/download/gitveil-installer.sh |
  sh -s -- --prefix "$HOME/.local"
```

For a reproducible installation, replace `latest` with an immutable version:

```bash
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/Sukitly/gitveil/releases/download/v1.0.0/gitveil-installer.sh |
  sh
```

To inspect and verify the installer before execution, download it and verify its GitHub artifact attestation:

```bash
curl --proto '=https' --tlsv1.2 -LO \
  https://github.com/Sukitly/gitveil/releases/download/v1.0.0/gitveil-installer.sh
gh attestation verify gitveil-installer.sh --repo Sukitly/gitveil
sh gitveil-installer.sh
```

Each release also provides `SHA256SUMS` and native archives for Linux and macOS on x86_64 and aarch64:

```text
bin/gitveil
share/licenses/gitveil/LICENSE
share/licenses/gitveil/THIRD-PARTY-NOTICES.txt
```

Place `<prefix>/bin` on `PATH`.

### Install from source

From a source checkout, build and transactionally install with:

```bash
./scripts/install-from-source.py
./scripts/install-from-source.py --prefix ~/.local
```

Or install directly with Cargo (`cargo install --path . --locked`).

## Initial setup

Generate a hybrid post-quantum (`mlkem768x25519`) age identity explicitly after installation. Gitveil selects `GITVEIL_IDENTITY_FILE` when set, then `XDG_CONFIG_HOME/gitveil/identity.txt`, then the platform default (`~/.config/gitveil/identity.txt` on Linux, `~/Library/Application Support/gitveil/identity.txt` on macOS). It creates missing parent directories at mode `0700`, writes the identity at mode `0600`, and refuses to replace any existing path:

```bash
gitveil identity generate
```

Initialize a Git repository directly from the configured local identity (or pass `--recipient age1pq1...` / `--recipient-file <path>`):

```bash
gitveil init --policy team --from-identity
```

From a source checkout, run the isolated end-to-end example to exercise identity generation, `init`, `add`, `seal`, commit, clone, `open`, `status`, and `verify`:

```bash
./examples/quickstart.sh
./examples/quickstart.sh --keep-workspace
```

Register managed paths before creating plaintext so `.gitignore` protection is verified first. Source formats are inferred automatically from `.env`, `.json`, `.yaml`/`.yml`, and `.toml` filenames (and can be overridden with `--format`):

```bash
gitveil add packages/service/.env.dev --profile dev
install -m 600 /dev/null packages/service/.env.dev
$EDITOR packages/service/.env.dev
gitveil verify
gitveil seal packages/service/.env.dev
gitveil status packages/service/.env.dev
```

Remove managed paths from `.gitveilrc.json` and reconcile `.gitignore` without deleting workspace files:

```bash
gitveil remove packages/service/.env.dev
```

The repository-root `.gitveilrc.json` (schema version `2`) is the sole authority for managed paths, formats, profiles, and post-quantum recipient policies. Legacy pure-X25519 `age1...` recipients are unconditionally rejected.

## Policy and identity management

Manage named recipient policies without hand-editing `.gitveilrc.json`:

```bash
gitveil policy list
gitveil policy list --json
gitveil policy add ops --recipient-file ops-recipients.txt
gitveil policy trust ops
gitveil policy remove ops
```

Authorization on encrypted files changes only through explicit `gitveil recipient` commands:

```bash
# Grant decryption (rewraps existing DEK; encrypted leaves stay byte-for-byte identical)
gitveil recipient add age1pq1...
gitveil recipient add --policy team --file new-members.txt

# Revoke decryption by full key or short fingerprint (rotates DEK and re-encrypts all leaves)
gitveil recipient remove fp:0123456789abcdef

# Rotate the DEK for every file under a policy without changing membership
gitveil recipient rotate --policy team
```

Editing `.gitveilrc.json` by hand grants nothing: an unnamed recipient is never wrapped, residual drift keeps `seal` fail-closed until converged explicitly, and sealing a brand-new file requires that this machine approved the policy's exact recipient set (implicitly through `init`, `policy add`, or `recipient add/remove`, or explicitly via `gitveil policy trust <policy>` after inspecting `gitveil policy list`).

## Daily usage

```bash
# Plaintext to adjacent ciphertext (preserves unchanged leaves byte-for-byte;
# refuses to overwrite pulled ciphertext changes until `gitveil open` merges them)
gitveil seal
gitveil seal --profile dev

# Ciphertext to plaintext (key-wise 3-way merge across dotenv, JSON, YAML, TOML)
gitveil open
gitveil open --profile dev

# Redacted key/structure diff between plaintext and ciphertext
gitveil diff
gitveil diff --json

# Keyless data/layout and recipient drift report
gitveil status
gitveil status --profile prod --json

# Read-only repository health and security audit
gitveil doctor
gitveil doctor --json

# Read-only Git history scan for leaked plaintext and corrupt envelopes
gitveil verify
gitveil verify --range origin/main..HEAD --json

# Semantically merge conflicted ciphertext files from Git index stages 1, 2, and 3
gitveil resolve
```

Data commands resolve CLI path arguments relative to the current subdirectory inside a repository.

## Merge conflicts

Git treats `*.gitveil` as ordinary files. After a textual conflict, run:

```bash
gitveil resolve
```

Changes to different keys merge automatically across dotenv, JSON, YAML, and TOML while preserving comments and formatting. Same-key conflicts emit hunk-level conflict markers in plaintext while keeping unchanged lines outside markers. Resolve the plaintext, then run:

```bash
gitveil seal
git add <path>.gitveil
git commit
```

## Security boundaries

See [`docs/envelope-v2.md`](docs/envelope-v2.md) for the complete cryptographic specification and [`SECURITY.md`](SECURITY.md) for vulnerability reporting.

- **Post-quantum only**: Hybrid `mlkem768x25519` (ML-KEM-768 + X25519 via HPKE/X-Wing) protects wrapped 256-bit DEKs against both classical elliptic-curve breaks and future quantum decryption. Legacy pure-X25519 keys are compiled out.
- **Domain-separated AEAD & MAC**: `HKDF-SHA256` derives distinct `leaf_key` and `mac_key` subkeys; every scalar leaf and layout blob uses `XChaCha20-Poly1305` with 192-bit random nonces, length-prefixed path-bound AAD, and constant-time whole-envelope `HMAC-SHA256`.
- **Zero plaintext or comment disclosure**: Secret values, private identities, data keys, and decrypted comments never enter argv, Git metadata, logs, `Debug` output, errors, reports, or baselines.
- **Explicit authorization**: Data commands never extend access; `seal` fails closed on recipient drift and requires local policy approval (`init`, `policy add`, `recipient add/remove`, or `policy trust`) before first-time encryption, while `resolve` narrows to the intersection of `ours` and policy.
- **Plaintext protection**: `open`, `seal`, and `resolve` refuse managed plaintext paths that are tracked by Git or no longer excluded by `.gitignore`. `seal` also refuses to overwrite ciphertext changes pulled from another clone until `open` merges them.
- **Confined filesystem I/O**: Descriptor-relative `NOFOLLOW` traversal prevents symlink and submodule escapes; atomic writes sync both file and parent directory; owner-only `0600`/`0700` permissions protect plaintext, identities, and `.git/gitveil/`.
- **Read-only Git plumbing with deadlines**: Every Git subprocess runs read-only with an explicit timeout and kill/reap enforcement.

## Upgrading from 0.2.0 (v1)

Gitveil 1.0 uses the pure-Rust post-quantum v2 envelope format and manifest version `2`; it intentionally drops SOPS and legacy pure-X25519 (`age1...`) decryption. To upgrade an existing v1 repository:

1. **Before upgrading the `gitveil` binary**, run your existing 0.2.0 `gitveil open` in every repository so all managed plaintext files are materialized locally and up to date.
2. Note the managed paths, formats, profiles, and policies from your old `.gitveilrc.json`.
3. Every team member installs Gitveil 1.0, generates a post-quantum identity (`gitveil identity generate`), and shares their public recipient (`gitveil identity recipients` → `age1pq1...`).
4. Remove the legacy `.gitveilrc.json`, old `*.gitveil` ciphertext files, and `.git/gitveil/` baseline directory while keeping the decrypted plaintext files intact.
5. Re-initialize with all team recipients (`gitveil init --recipient-file <recipients.txt>`, or `gitveil init --from-identity` followed by `gitveil recipient add <age1pq1...>`), re-register files with `gitveil add`, and seal fresh v2 envelopes with `gitveil seal`.
6. Commit and push the new `.gitveilrc.json`, `.gitignore`, and `*.gitveil` files so teammates can pull and run `gitveil open`. `gitveil verify` recognizes historical v1 SOPS ciphertext blobs read-only so history scans continue to pass after upgrade (and you can also scope scans with `gitveil verify --range <migration-commit>..HEAD`).

## Development

See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`docs/getting-started.md`](docs/getting-started.md).

## License

Gitveil source code is available under the [MIT License](LICENSE).
