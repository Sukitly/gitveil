# Contributing to Gitveil

Gitveil handles secret-bearing files and Git history, so changes must preserve its security boundaries as well as its user-visible behavior.

## Development environment

Required tools for source development:

- macOS or Linux
- Git 2.20+
- Rust 1.100.1, selected automatically by `rust-toolchain.toml`
- Python 3.9+

GitHub Actions installs the pinned `cargo-nextest` and `cargo-deny` versions used by the complete merge gates. No external SOPS or age binaries are required for development or tests.

## Making changes

Create a branch from the latest `main`. Keep commits focused and use English for commit messages, pull request titles, descriptions, code comments, tests, and documentation. Branch names starting with `release/` are reserved for `scripts/prepare-release.py`: merging such a branch triggers the automated release tagging described in [`docs/releasing.md`](docs/releasing.md), so never use that prefix for ordinary work.

When changing core behavior, add or update the relevant test first and confirm that it fails for the expected reason before implementing the change. Pure decisions belong in pure modules enforced by `scripts/check-functional-core.py`; filesystem, process, Git, crypto RNG, environment, and clock effects stay at explicit boundaries.

Preserve these invariants:

- Secret values, private identities, data keys, and decrypted comments must not enter argv, logs, `Debug` output, errors, reports, baselines, tracked fixtures, or Git metadata.
- Only hybrid post-quantum `mlkem768x25519` (`age1pq1...`) recipients are accepted; legacy pure-X25519 keys remain compiled out.
- Workspace paths are validated and accessed through descriptor-relative `NOFOLLOW` confinement; symlink and submodule escapes are rejected.
- Git subprocesses are read-only and run with explicit deadlines and kill/reap enforcement.
- Production code does not use `unwrap` or `expect` for external input, filesystem, Git, process, or protocol results.
- Do not use `unsafe`.
- Tests generate unique post-quantum identities and plaintext canaries at runtime instead of storing private keys or secret fixtures in Git.
- Unchanged ciphertext and encrypted leaves are asserted byte-for-byte where stability is part of the contract.

## Tests

Use targeted `cargo test` or `cargo nextest` commands for local Red/Green feedback:

```bash
cargo nextest run --profile ci-core --all-features --locked
cargo nextest run --profile ci-host --all-features --locked
```

Complete validation runs in GitHub Actions across three checks defined by `.config/nextest.toml`:

| Check | Runner | Scope |
|---|---|---|
| `Core` | Ubuntu | Platform-independent unit and `contract_*` tests, formatting, functional-core, doc-link, and third-party license notice checks, Clippy, and `cargo deny check` |
| `Linux` | Ubuntu | Native CLI, Git, crypto, identity, filesystem, runtime, release build, and package validation |
| `macOS` | macOS | The same native host suite on macOS |

## Pull requests

A pull request should:

- Explain the behavior or invariant being changed.
- Include tests for each changed postcondition and relevant failure path.
- Update user documentation when commands, output, configuration, cryptographic boundaries, or release layout change.
- Contain no private identity, plaintext secret, local absolute path, generated build output, or unrelated formatting churn.
- Pass the required `Core`, `Linux`, and `macOS` GitHub Actions checks.

By intentionally submitting a contribution for inclusion in Gitveil, you agree to license that contribution under the MIT License without additional terms or conditions.
