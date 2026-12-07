//! End-to-end black-box collaboration and security invariant matrix across all
//! four supported formats (`dotenv`, `yaml`, `toml`, `json`).
//!
//! Uses real two-clone Git repositories with a shared bare origin and ephemeral
//! post-quantum identities to verify:
//! - Unified three-way `open` and `resolve` merging (including nested mappings)
//! - Dotenv blank-line header vs key-attached comment rules
//! - Unified synchronization state machine (`status`, `diff`, `seal` sync guard)
//! - Centralized `Workspace` guards (`.gitignore`/index protection, local
//!   recipient policy trust via `gitveil policy trust`)
//! - Wire/encoding invariants (UTF-8 BOM refusal, CRLF & no-trailing-newline)

pub mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use gitveil::config::SourceFormat;
use support::assert_success;
use tempfile::TempDir;

struct TwoCloneRepo {
    root: TempDir,
    origin: PathBuf,
    alice: PathBuf,
    bob: PathBuf,
    home: PathBuf,
    identity_file: PathBuf,
    recipient: String,
    file_name: String,
}

impl TwoCloneRepo {
    fn new(file_name: &str, format: &str, initial_content: &str) -> Self {
        let root = tempfile::tempdir().expect("tempdir");
        let origin = root.path().join("origin.git");
        let alice = root.path().join("alice");
        let bob = root.path().join("bob");
        let home = root.path().join("home");
        fs::create_dir_all(&home).expect("home dir");

        run_git(
            root.path(),
            &home,
            &["init", "--bare", "-b", "main", origin.to_str().unwrap()],
        );
        run_git(
            root.path(),
            &home,
            &["clone", origin.to_str().unwrap(), alice.to_str().unwrap()],
        );
        configure_git_user(&alice, &home, "Alice");

        let identity_file = home.join("team.age");
        let generated = run_gitveil(
            &alice,
            &home,
            None,
            &[
                "identity",
                "generate",
                "--output",
                identity_file.to_str().unwrap(),
            ],
        );
        assert_success(generated, "identity generate");
        let rec_out = assert_success(
            run_gitveil(
                &alice,
                &home,
                Some(&identity_file),
                &["identity", "recipients"],
            ),
            "identity recipients",
        );
        let recipient = String::from_utf8(rec_out.stdout)
            .expect("utf8")
            .trim()
            .to_owned();

        assert_success(
            run_gitveil(
                &alice,
                &home,
                Some(&identity_file),
                &["init", "--policy", "team", "--recipient", &recipient],
            ),
            "gitveil init",
        );
        fs::write(alice.join(file_name), initial_content).expect("write initial plaintext");
        assert_success(
            run_gitveil(
                &alice,
                &home,
                Some(&identity_file),
                &["add", "--format", format, file_name],
            ),
            "gitveil add",
        );
        assert_success(
            run_gitveil(&alice, &home, Some(&identity_file), &["seal"]),
            "initial seal",
        );
        let cipher = format!("{file_name}.gitveil");
        run_git(
            &alice,
            &home,
            &["add", ".gitveilrc.json", ".gitignore", &cipher],
        );
        run_git(&alice, &home, &["commit", "-qm", "initial secrets"]);
        run_git(&alice, &home, &["push", "-q", "-u", "origin", "main"]);

        run_git(
            root.path(),
            &home,
            &["clone", origin.to_str().unwrap(), bob.to_str().unwrap()],
        );
        configure_git_user(&bob, &home, "Bob");
        assert_success(
            run_gitveil(&bob, &home, Some(&identity_file), &["open"]),
            "bob initial open",
        );

        Self {
            root,
            origin,
            alice,
            bob,
            home,
            identity_file,
            recipient,
            file_name: file_name.to_owned(),
        }
    }

    fn cipher_name(&self) -> String {
        format!("{}.gitveil", self.file_name)
    }

    fn gv(&self, dir: &Path, args: &[&str]) -> Output {
        run_gitveil(dir, &self.home, Some(&self.identity_file), args)
    }

    fn git(&self, dir: &Path, args: &[&str]) -> Output {
        run_git_raw(dir, &self.home, args)
    }

    fn write_plain(&self, dir: &Path, body: &str) {
        fs::write(dir.join(&self.file_name), body).expect("write plaintext");
    }

    fn read_plain(&self, dir: &Path) -> String {
        fs::read_to_string(dir.join(&self.file_name)).expect("read plaintext")
    }

    fn seal_commit_push(&self, dir: &Path, body: &str, message: &str) {
        self.write_plain(dir, body);
        assert_success(self.gv(dir, &["seal"]), "seal");
        run_git(dir, &self.home, &["add", &self.cipher_name()]);
        run_git(dir, &self.home, &["commit", "-qm", message]);
        run_git(dir, &self.home, &["push", "-q", "origin", "main"]);
    }

    fn assert_clean_roundtrip_on_fresh_clone(
        &self,
        expected_format: SourceFormat,
        expected_body: &str,
    ) {
        let fresh = self.root.path().join(format!(
            "fresh-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        run_git(
            self.root.path(),
            &self.home,
            &[
                "clone",
                self.origin.to_str().unwrap(),
                fresh.to_str().unwrap(),
            ],
        );
        assert_success(self.gv(&fresh, &["open"]), "fresh clone open");
        assert_success(self.gv(&fresh, &["status"]), "fresh clone status clean");
        assert_success(self.gv(&fresh, &["diff"]), "fresh clone diff clean");
        assert_success(self.gv(&fresh, &["verify"]), "fresh clone verify");

        let opened = fs::read(fresh.join(&self.file_name)).expect("read opened");
        let parsed_actual = gitveil::source::parse(expected_format, &opened).expect("parse actual");
        let parsed_expected = gitveil::source::parse(expected_format, expected_body.as_bytes())
            .expect("parse expected");
        assert!(
            parsed_actual.data_eq(&parsed_expected),
            "fresh clone semantic mismatch:\nactual:\n{}\nexpected:\n{expected_body}",
            String::from_utf8_lossy(&opened)
        );
    }
}

fn configure_git_user(dir: &Path, home: &Path, name: &str) {
    run_git(dir, home, &["config", "user.name", name]);
    run_git(
        dir,
        home,
        &[
            "config",
            "user.email",
            &format!("{}@example.test", name.to_lowercase()),
        ],
    );
    run_git(dir, home, &["config", "merge.conflictstyle", "merge"]);
}

fn run_git_raw(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        .args(args)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    support::command_output(&mut cmd)
}

fn run_git(dir: &Path, home: &Path, args: &[&str]) {
    assert_success(run_git_raw(dir, home, args), &format!("git {args:?}"));
}

fn run_gitveil(dir: &Path, home: &Path, identity: Option<&Path>, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_gitveil"));
    cmd.current_dir(dir)
        .args(args)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GITVEIL_IDENTITY_FILE");
    if let Some(id) = identity {
        cmd.env("GITVEIL_IDENTITY_FILE", id);
    }
    support::command_output(&mut cmd)
}

#[test]
fn all_formats_open_merges_disjoint_edits_blocks_unsynced_seal_and_roundtrips() {
    let cases = [
        (
            "secret.env",
            "dotenv",
            SourceFormat::Dotenv,
            "# header\n\nA=base\nB=base\n",
            "# header\n\nA=remote\nB=base\n",
            "# header\n\nA=base\nB=local\n",
            "# header\n\nA=remote\nB=local\n",
        ),
        (
            "secret.yaml",
            "yaml",
            SourceFormat::Yaml,
            "# header\ndb:\n  host: base\n  port: 5432\n",
            "# header\ndb:\n  host: remote\n  port: 5432\n",
            "# header\ndb:\n  host: base\n  port: 5433\n",
            "# header\ndb:\n  host: remote\n  port: 5433\n",
        ),
        (
            "secret.toml",
            "toml",
            SourceFormat::Toml,
            "# header\n\n[db]\nhost = \"base\"\nport = 5432\n",
            "# header\n\n[db]\nhost = \"remote\"\nport = 5432\n",
            "# header\n\n[db]\nhost = \"base\"\nport = 5433\n",
            "# header\n\n[db]\nhost = \"remote\"\nport = 5433\n",
        ),
        (
            "secret.json",
            "json",
            SourceFormat::Json,
            "{\n  \"db\": {\n    \"host\": \"base\",\n    \"port\": 5432\n  }\n}\n",
            "{\n  \"db\": {\n    \"host\": \"remote\",\n    \"port\": 5432\n  }\n}\n",
            "{\n  \"db\": {\n    \"host\": \"base\",\n    \"port\": 5433\n  }\n}\n",
            "{\n  \"db\": {\n    \"host\": \"remote\",\n    \"port\": 5433\n  }\n}\n",
        ),
    ];

    for (file, fmt, source_fmt, base, alice_next, bob_local, expected) in cases {
        let repo = TwoCloneRepo::new(file, fmt, base);
        repo.seal_commit_push(&repo.alice, alice_next, "alice update");

        // Bob edits locally without pulling first, then pulls Alice's ciphertext.
        repo.write_plain(&repo.bob, bob_local);
        run_git(
            &repo.bob,
            &repo.home,
            &["pull", "-q", "--ff-only", "origin", "main"],
        );

        // Status must report diverged and `seal` must refuse before `open`.
        let st = repo.gv(&repo.bob, &["status"]);
        assert_eq!(
            st.status.code(),
            Some(1),
            "{fmt} status must report diverged"
        );
        assert!(
            String::from_utf8_lossy(&st.stdout).contains("diverged"),
            "{fmt} status: {}",
            String::from_utf8_lossy(&st.stdout)
        );
        let blocked_seal = repo.gv(&repo.bob, &["seal"]);
        assert_eq!(
            blocked_seal.status.code(),
            Some(1),
            "{fmt} seal must refuse before open when remote changed"
        );

        // `open` merges disjoint (including nested!) edits cleanly and anchors baseline to remote.
        assert_success(repo.gv(&repo.bob, &["open"]), &format!("{fmt} open merge"));

        // Bob's local edits are still unsealed -> status reports local edits, NOT clean!
        let post_open = repo.gv(&repo.bob, &["status"]);
        assert_eq!(
            post_open.status.code(),
            Some(1),
            "{fmt} status must show local edits"
        );
        assert!(
            String::from_utf8_lossy(&post_open.stdout).contains("local edits"),
            "{fmt} post-open status: {}",
            String::from_utf8_lossy(&post_open.stdout)
        );

        // Seal, push, verify fresh clone reproduces the exact merged document cleanly.
        assert_success(repo.gv(&repo.bob, &["seal"]), &format!("{fmt} bob seal"));
        assert_success(repo.gv(&repo.bob, &["status"]), &format!("{fmt} bob clean"));
        assert_success(
            repo.gv(&repo.bob, &["diff"]),
            &format!("{fmt} bob diff clean"),
        );
        run_git(&repo.bob, &repo.home, &["add", &repo.cipher_name()]);
        run_git(&repo.bob, &repo.home, &["commit", "-qm", "bob merged"]);
        run_git(&repo.bob, &repo.home, &["push", "-q", "origin", "main"]);

        repo.assert_clean_roundtrip_on_fresh_clone(source_fmt, expected);
    }
}

#[test]
fn all_formats_resolve_clean_and_manual_conflict_including_keeping_ours_verbatim() {
    let cases = [
        (
            "secret.env",
            "dotenv",
            SourceFormat::Dotenv,
            "A=base\nB=base\n",
            "A=alice\nB=base\n",
            "A=base\nB=bob\n",
            "A=alice\nB=bob\n",
            "A=bob-conflict\nB=bob\n",
        ),
        (
            "secret.yaml",
            "yaml",
            SourceFormat::Yaml,
            "# config\ndb:\n  host: base\n  port: 5432\n",
            "# config\ndb:\n  host: alice\n  port: 5432\n",
            "# config\ndb:\n  host: base\n  port: 5433\n",
            "# config\ndb:\n  host: alice\n  port: 5433\n",
            "# config\ndb:\n  host: bob-conflict\n  port: 5433\n",
        ),
        (
            "secret.toml",
            "toml",
            SourceFormat::Toml,
            "# config\n\n[db]\nhost = \"base\"\nport = 5432\n",
            "# config\n\n[db]\nhost = \"alice\"\nport = 5432\n",
            "# config\n\n[db]\nhost = \"base\"\nport = 5433\n",
            "# config\n\n[db]\nhost = \"alice\"\nport = 5433\n",
            "# config\n\n[db]\nhost = \"bob-conflict\"\nport = 5433\n",
        ),
        (
            "secret.json",
            "json",
            SourceFormat::Json,
            "{\n  \"db\": {\n    \"host\": \"base\",\n    \"port\": 5432\n  }\n}\n",
            "{\n  \"db\": {\n    \"host\": \"alice\",\n    \"port\": 5432\n  }\n}\n",
            "{\n  \"db\": {\n    \"host\": \"base\",\n    \"port\": 5433\n  }\n}\n",
            "{\n  \"db\": {\n    \"host\": \"alice\",\n    \"port\": 5433\n  }\n}\n",
            "{\n  \"db\": {\n    \"host\": \"bob-conflict\",\n    \"port\": 5433\n  }\n}\n",
        ),
    ];

    for (file, fmt, source_fmt, base, alice_v, bob_clean_v, expected_clean, bob_conflict_v) in cases
    {
        verify_clean_resolve(
            file,
            fmt,
            source_fmt,
            base,
            alice_v,
            bob_clean_v,
            expected_clean,
        );
        verify_conflict_resolve_keeping_ours(file, fmt, base, alice_v, bob_conflict_v);
    }
}

fn verify_clean_resolve(
    file: &str,
    fmt: &str,
    source_fmt: SourceFormat,
    base: &str,
    alice_v: &str,
    bob_clean_v: &str,
    expected_clean: &str,
) {
    let repo = TwoCloneRepo::new(file, fmt, base);
    repo.seal_commit_push(&repo.alice, alice_v, "alice change");
    repo.write_plain(&repo.bob, bob_clean_v);
    assert_success(repo.gv(&repo.bob, &["seal"]), "bob seal");
    run_git(&repo.bob, &repo.home, &["add", &repo.cipher_name()]);
    run_git(&repo.bob, &repo.home, &["commit", "-qm", "bob change"]);
    run_git(&repo.bob, &repo.home, &["fetch", "-q", "origin"]);
    let merge = repo.git(&repo.bob, &["merge", "--no-edit", "origin/main"]);
    assert!(!merge.status.success(), "{fmt} merge must conflict");

    assert_success(
        repo.gv(&repo.bob, &["resolve"]),
        &format!("{fmt} clean resolve"),
    );
    assert_success(
        repo.gv(&repo.bob, &["diff"]),
        &format!("{fmt} diff clean right after resolve"),
    );
    let st = repo.gv(&repo.bob, &["status"]);
    assert!(
        String::from_utf8_lossy(&st.stdout).contains("git add"),
        "{fmt} status must guide git add: {}",
        String::from_utf8_lossy(&st.stdout)
    );
    run_git(&repo.bob, &repo.home, &["add", &repo.cipher_name()]);
    run_git(&repo.bob, &repo.home, &["commit", "-qm", "merge resolved"]);
    run_git(&repo.bob, &repo.home, &["push", "-q", "origin", "main"]);
    repo.assert_clean_roundtrip_on_fresh_clone(source_fmt, expected_clean);
}

fn verify_conflict_resolve_keeping_ours(
    file: &str,
    fmt: &str,
    base: &str,
    alice_v: &str,
    bob_conflict_v: &str,
) {
    let conflict_repo = TwoCloneRepo::new(file, fmt, base);
    conflict_repo.seal_commit_push(&conflict_repo.alice, alice_v, "alice conflict side");
    conflict_repo.write_plain(&conflict_repo.bob, bob_conflict_v);
    assert_success(
        conflict_repo.gv(&conflict_repo.bob, &["seal"]),
        "bob conflict seal",
    );
    run_git(
        &conflict_repo.bob,
        &conflict_repo.home,
        &["add", &conflict_repo.cipher_name()],
    );
    run_git(
        &conflict_repo.bob,
        &conflict_repo.home,
        &["commit", "-qm", "bob conflict side"],
    );
    run_git(
        &conflict_repo.bob,
        &conflict_repo.home,
        &["fetch", "-q", "origin"],
    );
    let merge = conflict_repo.git(&conflict_repo.bob, &["merge", "--no-edit", "origin/main"]);
    assert!(!merge.status.success(), "{fmt} conflict merge");

    let res = conflict_repo.gv(&conflict_repo.bob, &["resolve"]);
    assert_eq!(res.status.code(), Some(1), "{fmt} conflict resolve exits 1");
    let conflicted_text = conflict_repo.read_plain(&conflict_repo.bob);
    assert!(
        conflicted_text.contains("<<<<<<<"),
        "{fmt} must contain markers"
    );

    let st_markers = conflict_repo.gv(&conflict_repo.bob, &["status"]);
    assert!(
        String::from_utf8_lossy(&st_markers.stdout).contains("conflict markers in plaintext"),
        "{fmt} status: {}",
        String::from_utf8_lossy(&st_markers.stdout)
    );

    // User resolves by keeping `ours` verbatim -> status must say `git add`, not loop back to `resolve`.
    conflict_repo.write_plain(&conflict_repo.bob, bob_conflict_v);
    let st_ours = conflict_repo.gv(&conflict_repo.bob, &["status"]);
    assert!(
        String::from_utf8_lossy(&st_ours.stdout).contains("git add"),
        "{fmt} choosing ours verbatim must guide git add: {}",
        String::from_utf8_lossy(&st_ours.stdout)
    );
    assert_success(
        conflict_repo.gv(&conflict_repo.bob, &["seal"]),
        "seal after keeping ours",
    );
    let st_post_seal = conflict_repo.gv(&conflict_repo.bob, &["status"]);
    assert!(
        String::from_utf8_lossy(&st_post_seal.stdout).contains("git add"),
        "{fmt} status after sealing kept-ours must still guide git add, not loop back to resolve: {}",
        String::from_utf8_lossy(&st_post_seal.stdout)
    );
    run_git(
        &conflict_repo.bob,
        &conflict_repo.home,
        &["add", &conflict_repo.cipher_name()],
    );
    run_git(
        &conflict_repo.bob,
        &conflict_repo.home,
        &["commit", "-qm", "kept ours"],
    );
    assert_success(
        conflict_repo.gv(&conflict_repo.bob, &["status"]),
        "clean after commit",
    );
}

#[test]
fn dotenv_blank_line_header_is_independent_while_attached_comment_belongs_to_first_key() {
    // Blank line separates header from first key -> clean merge!
    let repo = TwoCloneRepo::new("secret.env", "dotenv", "# header\n\nA=1\nB=2\n");
    repo.seal_commit_push(&repo.alice, "# header\n\nA=remote\nB=2\n", "remote edits A");
    repo.write_plain(&repo.bob, "# header edited locally\n\nA=1\nB=2\n");
    run_git(
        &repo.bob,
        &repo.home,
        &["pull", "-q", "--ff-only", "origin", "main"],
    );
    assert_success(
        repo.gv(&repo.bob, &["open"]),
        "header + A should merge cleanly",
    );
    assert_eq!(
        repo.read_plain(&repo.bob),
        "# header edited locally\n\nA=remote\nB=2\n"
    );

    // No blank line -> comment is attached to A -> conflict on A!
    let attached = TwoCloneRepo::new("secret.env", "dotenv", "# for A\nA=1\nB=2\n");
    attached.seal_commit_push(
        &attached.alice,
        "# for A\nA=remote\nB=2\n",
        "remote edits A",
    );
    attached.write_plain(&attached.bob, "# for A local\nA=1\nB=2\n");
    run_git(
        &attached.bob,
        &attached.home,
        &["pull", "-q", "--ff-only", "origin", "main"],
    );
    let opened = attached.gv(&attached.bob, &["open"]);
    assert_eq!(
        opened.status.code(),
        Some(1),
        "attached comment + A value must conflict"
    );
    assert!(
        String::from_utf8_lossy(&opened.stdout).contains("key A"),
        "stdout: {}",
        String::from_utf8_lossy(&opened.stdout)
    );
    assert_eq!(
        attached.read_plain(&attached.bob),
        "# for A local\nA=1\nB=2\n"
    );
}

#[test]
fn workspace_guards_enforce_gitignore_protection_and_local_policy_trust() {
    let repo = TwoCloneRepo::new("secret.env", "dotenv", "A=1\n");

    // 1. Removing .gitignore causes seal AND open to fail closed.
    fs::remove_file(repo.bob.join(".gitignore")).expect("remove .gitignore");
    repo.write_plain(&repo.bob, "A=2\n");
    let seal_unignored = repo.gv(&repo.bob, &["seal"]);
    assert_eq!(seal_unignored.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&seal_unignored.stderr).contains(".gitignore"),
        "stderr: {}",
        String::from_utf8_lossy(&seal_unignored.stderr)
    );
    fs::remove_file(repo.bob.join("secret.env")).expect("remove plaintext");
    let open_unignored = repo.gv(&repo.bob, &["open"]);
    assert_eq!(open_unignored.status.code(), Some(1));
    assert!(
        !repo.bob.join("secret.env").exists(),
        "open must not materialize unignored plaintext"
    );

    // 2. Policy trust: hand-editing a new policy in .gitveilrc.json blocks first seal
    //    until `gitveil policy trust <policy>` is executed.
    let manifest = serde_json::json!({
        "version": 2,
        "recipientPolicies": {
            "team": { "age": [repo.recipient] },
            "hand-edited": { "age": [repo.recipient] }
        },
        "files": [
            { "path": "secret.env", "format": "dotenv", "recipientPolicy": "team" },
            { "path": "extra.env", "format": "dotenv", "recipientPolicy": "hand-edited" }
        ]
    });
    fs::write(
        repo.alice.join(".gitveilrc.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .expect("write manifest");
    fs::write(repo.alice.join(".gitignore"), "/secret.env\n/extra.env\n").expect("gitignore");
    fs::write(repo.alice.join("extra.env"), "K=v\n").expect("extra.env");

    let doctor_untrusted = repo.gv(&repo.alice, &["doctor"]);
    assert_eq!(doctor_untrusted.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&doctor_untrusted.stdout).contains("policy trust"),
        "doctor stdout: {}",
        String::from_utf8_lossy(&doctor_untrusted.stdout)
    );

    let blocked = repo.gv(&repo.alice, &["seal", "extra.env"]);
    assert_eq!(blocked.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&blocked.stderr).contains("policy trust hand-edited"),
        "stderr: {}",
        String::from_utf8_lossy(&blocked.stderr)
    );
    assert!(
        !repo.alice.join("extra.env.gitveil").exists(),
        "untrusted policy must not encrypt"
    );

    assert_success(
        repo.gv(&repo.alice, &["policy", "trust", "hand-edited"]),
        "policy trust",
    );
    assert_success(
        repo.gv(&repo.alice, &["seal", "extra.env"]),
        "seal succeeds after explicit trust",
    );
}

#[test]
fn utf8_bom_is_rejected_while_crlf_and_no_trailing_newline_roundtrip() {
    let repo = TwoCloneRepo::new("secret.env", "dotenv", "A=1\r\nB=2");
    let opened = fs::read(repo.bob.join("secret.env")).expect("read bob");
    assert_eq!(
        opened, b"A=1\r\nB=2",
        "CRLF + no trailing newline preserved"
    );

    // UTF-8 BOM must be rejected explicitly on dotenv, JSON, and TOML.
    fs::write(repo.alice.join("secret.env"), "\u{feff}A=1\n").expect("write bom");
    let bom_seal = repo.gv(&repo.alice, &["seal"]);
    assert_eq!(bom_seal.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bom_seal.stderr).contains("BOM"),
        "stderr: {}",
        String::from_utf8_lossy(&bom_seal.stderr)
    );
}
