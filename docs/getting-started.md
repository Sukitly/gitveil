# Getting started

This guide starts by generating a hybrid post-quantum age identity through Gitveil, then exercises `init`, `add`, `seal`, commit, clone, `open`, `diff`, `status`, `doctor`, and `verify` in a temporary Git repository.

## Prerequisites

- Install Gitveil as described in [`README.md`](../README.md).
- Install Git 2.20+.

Gitveil is a self-contained pure-Rust binary with no external SOPS or age binaries required.

## Prepare a post-quantum identity once

Generate a local hybrid post-quantum (`mlkem768x25519`) identity at the platform default path (`~/.config/gitveil/identity.txt` on Linux, `~/Library/Application Support/gitveil/identity.txt` on macOS):

```bash
gitveil identity generate
```

Generation creates missing parent directories at mode `0700`, writes the identity (`AGE-SECRET-KEY-PQ-1...`) at mode `0600`, and refuses to replace any existing path. To use a custom path, set `GITVEIL_IDENTITY_FILE`:

```bash
export GITVEIL_IDENTITY_FILE="$HOME/.config/gitveil/identity.txt"
gitveil identity generate
```

Print the public `age1pq1...` recipient whenever you need to share it with teammates:

```bash
gitveil identity recipients
```

Never commit or share the private identity file. Back it up securely outside the repository.

## Complete repository flow

```bash
quickstart_root="$(mktemp -d)"
mkdir "$quickstart_root/source"
cd "$quickstart_root/source"

git init -q
git symbolic-ref HEAD refs/heads/main
git config user.name "Gitveil Quickstart"
git config user.email "gitveil-quickstart@example.invalid"

gitveil init --policy team --from-identity

# Register the path before creating plaintext so .gitignore protection is verified first.
gitveil add .env
umask 077
printf 'API_TOKEN=replace-with-a-demo-value\n' >.env

gitveil seal .env
gitveil doctor
git check-ignore -v .env
git status --short
```

Commit only public configuration and ciphertext:

```bash
git add .gitveilrc.json .gitignore .env.gitveil
git commit -m "Add encrypted environment"

gitveil status .env
gitveil verify && printf '%s\n' 'History verification passed.'
```

Simulate another machine with the same identity:

```bash
cd "$quickstart_root"
git clone source clone
cd clone

gitveil open .env
cmp ../source/.env .env && printf '%s\n' 'Plaintext bytes match.'
ls -l .env
gitveil status .env
gitveil verify && printf '%s\n' 'History verification passed.'
```

## Upgrading from 0.2.0 (v1)

Existing repositories sealed with Gitveil 0.1/0.2 (SOPS + X25519) must be opened with the 0.2.0 binary before upgrading, because Gitveil 1.0 removes SOPS and legacy X25519 decryption completely:

1. Run 0.2.0 `gitveil open` in each repository so every managed plaintext file is present locally.
2. Every team member upgrades to Gitveil 1.0, runs `gitveil identity generate` to create a post-quantum identity (`AGE-SECRET-KEY-PQ-1...`), and shares their `age1pq1...` public recipient (`gitveil identity recipients`).
3. Remove the old `.gitveilrc.json`, old `*.gitveil` files, and `.git/gitveil/` baseline cache (keep the decrypted plaintext files).
4. Initialize with the team's recipients (`gitveil init --recipient-file <recipients.txt>`, or `gitveil init --from-identity` followed by `gitveil recipient add <age1pq1...>`), register paths with `gitveil add`, and run `gitveil seal`.
5. Commit and push `.gitveilrc.json`, `.gitignore`, and the new `*.gitveil` files so teammates can pull and run `gitveil open`. `gitveil verify` automatically ignores historical fully-encrypted v1 SOPS ciphertext blobs without treating them as plaintext leaks.

## Executable quickstart

From a source checkout, run the isolated end-to-end script:

```bash
./examples/quickstart.sh
./examples/quickstart.sh --keep-workspace
```

See [`README.md`](../README.md) for the complete command surface and [`docs/envelope-v2.md`](envelope-v2.md) for the v2 cryptographic specification.
