pub mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use support::{GitFixture, assert_success, command_output, contains, encrypted_leaf};

const CANARY: &str = "gitveil-v2-lifecycle-secret-canary";

#[test]
fn init_from_identity_format_inference_remove_and_policy_crud_work_end_to_end() {
    let fixture = GitFixture::new();

    // `init --from-identity` derives the local PQ recipient directly.
    assert_success(
        fixture.run_gitveil(&["init", "--policy", "team", "--from-identity"]),
        "init --from-identity",
    );

    // `add` infers format from filenames without requiring `--format`.
    assert_success(
        fixture.run_gitveil(&["add", ".env", "app.json", "settings.yaml", "config.toml"]),
        "add with inferred formats",
    );
    // Unknown extension requires explicit `--format`.
    let unknown = fixture.run_gitveil(&["add", "mystery.txt"]);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&unknown.stderr).contains("--format"),
        "stderr: {}",
        String::from_utf8_lossy(&unknown.stderr)
    );

    // Policy CRUD: add, list (--json), remove unused, reject removing in-use.
    let second = fixture.add_identity();
    let rec_file = fixture.root().join("recipients.tmp");
    fs::write(&rec_file, format!("# comment\n{second}\n")).expect("write recipient file");
    assert_success(
        fixture.run_gitveil(&[
            "policy",
            "add",
            "ops",
            "--recipient-file",
            rec_file.to_str().expect("utf8"),
        ]),
        "policy add ops",
    );
    fs::remove_file(&rec_file).expect("cleanup rec file");

    let listed = assert_success(
        fixture.run_gitveil(&["policy", "list", "--json"]),
        "policy list --json",
    );
    let policies: serde_json::Value =
        serde_json::from_slice(&listed.stdout).expect("policy JSON array");
    assert_eq!(policies.as_array().expect("array").len(), 2);

    // Removing an in-use policy is refused.
    assert_eq!(
        fixture
            .run_gitveil(&["policy", "remove", "team"])
            .status
            .code(),
        Some(1)
    );
    // Removing an unused policy succeeds.
    assert_success(
        fixture.run_gitveil(&["policy", "remove", "ops"]),
        "policy remove unused ops",
    );

    // `remove` unregisters entries and reconciles `.gitignore` without deleting files.
    fs::write(fixture.root().join("app.json"), b"{\"a\":1}\n").expect("write json");
    assert_success(
        fixture.run_gitveil(&["remove", "app.json"]),
        "remove app.json",
    );
    assert!(fixture.root().join("app.json").is_file());
    let gitignore = fs::read_to_string(fixture.root().join(".gitignore")).expect("gitignore");
    assert!(!gitignore.contains("/app.json"));
    assert!(gitignore.contains("/.env"));
}

#[test]
fn diff_rotate_doctor_json_and_subdirectory_paths_work_without_leaking_secrets() {
    let fixture = GitFixture::new();
    assert_success(
        fixture.run_gitveil(&["init", "--policy", "team", "--from-identity"]),
        "init",
    );
    fs::create_dir_all(fixture.root().join("packages/api")).expect("mkdir");
    assert_success(
        fixture.run_gitveil(&["add", "packages/api/.env"]),
        "add nested .env",
    );
    let env_path = fixture.root().join("packages/api/.env");
    fs::write(&env_path, format!("TOKEN={CANARY}\nKEEP=one\n")).expect("write");
    fs::set_permissions(&env_path, fs::Permissions::from_mode(0o600)).expect("chmod");

    // Subdirectory path resolution: `cd packages/api && gitveil seal .env`.
    let mut sub_seal = fixture.gitveil();
    sub_seal
        .current_dir(fixture.root().join("packages/api"))
        .args(["seal", ".env"]);
    assert_success(command_output(&mut sub_seal), "subdirectory seal");

    // `doctor` passes cleanly on a well-configured repo (both text and JSON).
    let doc_json = assert_success(
        fixture.run_gitveil(&["doctor", "--json"]),
        "doctor --json clean",
    );
    let parsed: serde_json::Value = serde_json::from_slice(&doc_json.stdout).expect("doctor json");
    assert!(parsed["checks"].is_array());

    // `diff` reports clean before edits.
    let diff_clean = assert_success(
        fixture.run_gitveil(&["diff", "--json"]),
        "diff --json clean",
    );
    assert!(String::from_utf8_lossy(&diff_clean.stdout).contains("\"clean\""));

    // Modify plaintext and verify `diff` reports redacted keys only (never secret values).
    fs::write(&env_path, format!("TOKEN={CANARY}-updated\nADDED=new\n")).expect("edit");
    let diff_changed = fixture.run_gitveil(&["diff"]);
    assert_eq!(diff_changed.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&diff_changed.stdout);
    assert!(stdout.contains("~ TOKEN"), "stdout: {stdout}");
    assert!(stdout.contains("- KEEP"), "stdout: {stdout}");
    assert!(stdout.contains("+ ADDED"), "stdout: {stdout}");
    assert!(!contains(&diff_changed.stdout, CANARY.as_bytes()));
    assert!(!contains(&diff_changed.stderr, CANARY.as_bytes()));

    // `recipient rotate` re-encrypts leaves under a fresh DEK without changing recipients.
    let before = fs::read(fixture.root().join("packages/api/.env.gitveil")).expect("before");
    let rotated = assert_success(
        fixture.run_gitveil(&["recipient", "rotate"]),
        "recipient rotate",
    );
    assert!(String::from_utf8_lossy(&rotated.stdout).contains("data key rotated"));
    let after = fs::read(fixture.root().join("packages/api/.env.gitveil")).expect("after");
    assert_ne!(
        encrypted_leaf(&before, "TOKEN"),
        encrypted_leaf(&after, "TOKEN")
    );

    // Loose plaintext permissions trigger a `doctor` warning (exit 1).
    fs::set_permissions(&env_path, fs::Permissions::from_mode(0o644)).expect("loosen mode");
    let doc_warn = fixture.run_gitveil(&["doctor"]);
    assert_eq!(doc_warn.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&doc_warn.stdout).contains("permissions"));

    // Loose identity file permissions trigger a `doctor` error mentioning chmod 600.
    fs::set_permissions(&env_path, fs::Permissions::from_mode(0o600)).expect("restore env mode");
    fs::set_permissions(fixture.identity(), fs::Permissions::from_mode(0o644))
        .expect("loosen identity mode");
    let doc_id_err = fixture.run_gitveil(&["doctor"]);
    assert_eq!(doc_id_err.status.code(), Some(1));
    let id_stdout = String::from_utf8_lossy(&doc_id_err.stdout);
    assert!(
        id_stdout.contains("overly permissive mode") && id_stdout.contains("chmod 600"),
        "doctor must report overly permissive identity permissions: {id_stdout}"
    );
}
