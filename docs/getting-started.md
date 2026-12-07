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

## Executable quickstart

From a source checkout, run the isolated end-to-end script:

```bash
./examples/quickstart.sh
./examples/quickstart.sh --keep-workspace
```

See [`README.md`](../README.md) for the complete command surface and [`docs/envelope-v2.md`](envelope-v2.md) for the v2 cryptographic specification.
