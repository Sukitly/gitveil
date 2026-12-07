pub mod support;

use std::fs;

use support::{GitFixture, assert_success};

fn write(fixture: &GitFixture, path: &str, body: &str) {
    fs::write(fixture.root().join(path), body).expect("write fixture file");
}

fn committed_fixture() -> GitFixture {
    let fixture = GitFixture::new();
    fixture.initialize();
    write(&fixture, "secret.env", "A=one\n");
    assert_success(fixture.run_gitveil(&["seal"]), "seal");
    assert_success(
        fixture.run_git(&["add", "secret.env.gitveil"]),
        "git add ciphertext",
    );
    assert_success(
        fixture.run_git(&["commit", "-qm", "seal secret"]),
        "git commit ciphertext",
    );
    fixture
}

#[test]
fn clean_history_verifies_with_zero_output_and_exit_zero() {
    let fixture = committed_fixture();
    let output = assert_success(fixture.run_gitveil(&["verify"]), "gitveil verify");
    assert!(
        output.stdout.is_empty(),
        "clean history must produce zero report lines"
    );
}

#[test]
fn plaintext_committed_to_history_is_reported() {
    let fixture = committed_fixture();
    assert_success(
        fixture.run_git(&["add", "-f", "secret.env"]),
        "force add plaintext",
    );
    assert_success(
        fixture.run_git(&["commit", "-qm", "accidental plaintext"]),
        "commit plaintext",
    );
    let output = fixture.run_gitveil(&["verify"]);
    assert_eq!(output.status.code(), Some(3), "history violation exits 3");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("plaintext secret.env entered this commit"),
        "stdout: {stdout}"
    );
}

#[test]
fn envelope_blobs_at_the_plaintext_path_are_not_leaks() {
    // A repository migrated from the same-path filter architecture has
    // valid envelope blobs at the plaintext path throughout its history;
    // those are ciphertext, not leaks.
    let fixture = committed_fixture();
    let envelope = fs::read(fixture.root().join("secret.env.gitveil")).expect("ciphertext");
    fs::write(fixture.root().join("secret.env"), &envelope).expect("legacy same-path blob");
    assert_success(
        fixture.run_git(&["add", "-f", "secret.env"]),
        "add legacy ciphertext",
    );
    assert_success(
        fixture.run_git(&["commit", "-qm", "legacy same-path ciphertext"]),
        "commit legacy ciphertext",
    );
    // Restore the plaintext working file.
    fs::write(fixture.root().join("secret.env"), "A=one\n").expect("restore plaintext");
    let output = assert_success(fixture.run_gitveil(&["verify"]), "gitveil verify");
    assert!(
        output.stdout.is_empty(),
        "envelope blobs at the plaintext path must not be reported: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn fake_ciphertext_blob_is_reported() {
    let fixture = committed_fixture();
    // A plaintext accidentally saved under the ciphertext name.
    write(&fixture, "secret.env.gitveil", "A=oops-plaintext\n");
    assert_success(
        fixture.run_git(&["add", "secret.env.gitveil"]),
        "add fake ciphertext",
    );
    assert_success(
        fixture.run_git(&["commit", "-qm", "fake ciphertext"]),
        "commit fake ciphertext",
    );
    let output = fixture.run_gitveil(&["verify"]);
    assert_eq!(output.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("secret.env.gitveil is not a valid gitveil envelope"),
        "stdout: {stdout}"
    );
}

#[test]
fn range_restricts_the_scan_and_rejects_flag_injection() {
    let fixture = committed_fixture();
    // Leak plaintext in one commit, then remove it in the next.
    assert_success(
        fixture.run_git(&["add", "-f", "secret.env"]),
        "force add plaintext",
    );
    assert_success(
        fixture.run_git(&["commit", "-qm", "accidental plaintext"]),
        "commit plaintext",
    );
    assert_success(
        fixture.run_git(&["rm", "-q", "--cached", "secret.env"]),
        "unstage plaintext",
    );
    assert_success(
        fixture.run_git(&["commit", "-qm", "remove plaintext"]),
        "commit removal",
    );

    // The removal commit also "touches" the plaintext path, so a range that
    // covers it still reports; a range before the leak is clean.
    let clean = fixture.run_gitveil(&["verify", "--range", "HEAD~2..HEAD~2"]);
    assert_eq!(clean.status.code(), Some(0));

    let invalid = fixture.run_gitveil(&["verify", "--range=--all"]);
    assert_eq!(invalid.status.code(), Some(1), "flags are not ranges");
}

#[test]
fn legacy_v1_sops_ciphertext_in_history_is_not_flagged_after_upgrade() {
    let fixture = GitFixture::new();
    fixture.initialize();
    // Authentic Gitveil 0.1/0.2 v1 SOPS YAML envelope structure
    // (`gitveil_v1_<format>: {data, layout, types}` + `sops:` metadata).
    let legacy_sops_v1 = "\
gitveil_v1_dotenv:
    data:
        API_KEY: ENC[AES256_GCM,data:ZmFrZQ==,iv:MTIzNDU2Nzg5MDEyMzQ1Ng==,tag:YWJjZGVmZ2hpamtsbW5vcA==,type:str]
    layout: ENC[AES256_GCM,data:bGF5b3V0,iv:MTIzNDU2Nzg5MDEyMzQ1Ng==,tag:YWJjZGVmZ2hpamtsbW5vcA==,type:str]
    types: ENC[AES256_GCM,data:dHlwZXM=,iv:MTIzNDU2Nzg5MDEyMzQ1Ng==,tag:YWJjZGVmZ2hpamtsbW5vcA==,type:str]
sops:
    age:
        - recipient: age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
          enc: |
            -----BEGIN AGE ENCRYPTED FILE-----
            YWdlLWVuY3J5cHRpb24ub3JnL3YxCg==
            -----END AGE ENCRYPTED FILE-----
    lastmodified: \"2026-01-01T00:00:00Z\"
    mac: ENC[AES256_GCM,data:bWFj,iv:MTIzNDU2Nzg5MDEyMzQ1Ng==,tag:YWJjZGVmZ2hpamtsbW5vcA==,type:str]
    version: 3.12.2
";
    // Commit legacy v1 SOPS ciphertext in history, then upgrade to v2 ciphertext.
    fs::write(fixture.root().join("secret.env.gitveil"), legacy_sops_v1).expect("legacy");
    assert_success(
        fixture.run_git(&["add", "-f", "secret.env.gitveil"]),
        "stage legacy",
    );
    assert_success(
        fixture.run_git(&["commit", "-qm", "legacy v1 sops ciphertext"]),
        "commit legacy",
    );
    fs::write(fixture.root().join("secret.env"), "API_KEY=v2-secret\n").expect("plaintext");
    fs::remove_file(fixture.root().join("secret.env.gitveil")).expect("remove legacy");
    assert_success(fixture.run_gitveil(&["seal"]), "seal v2");
    assert_success(fixture.run_git(&["add", "secret.env.gitveil"]), "stage v2");
    assert_success(
        fixture.run_git(&["commit", "-qm", "upgrade to v2"]),
        "commit v2",
    );

    let verified = fixture.run_gitveil(&["verify"]);
    assert_eq!(
        verified.status.code(),
        Some(0),
        "verify must accept historical legacy v1 SOPS blobs after upgrade; stderr: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

#[test]
fn legacy_v1_sops_blob_with_unencrypted_plaintext_leaf_is_still_flagged() {
    let fixture = GitFixture::new();
    fixture.initialize();

    // Partially encrypted SOPS YAML blob containing an unencrypted leaf (e.g.
    // from `unencrypted_suffix` or a spoofed wrapper) must fail closed.
    let partial_sops = "\
gitveil_v1_dotenv:
    data:
        SECRET: ENC[AES256_GCM,data:Zm9v,iv:YmFy,tag:YmF6,type:str]
        LEAKED_UNENCRYPTED: plain-secret-value
    layout: ENC[AES256_GCM,data:bGF5b3V0,iv:YmFy,tag:YmF6,type:str]
sops:
    lastmodified: \"2025-01-01T00:00:00Z\"
    mac: ENC[AES256_GCM,data:bWFj,iv:aXY=,tag:dGFn,type:str]
    version: 3.9.4
";
    fs::write(fixture.root().join("secret.env.gitveil"), partial_sops).expect("write partial sops");
    assert_success(
        fixture.run_git(&["add", "-f", "secret.env.gitveil"]),
        "stage partial sops",
    );
    assert_success(
        fixture.run_git(&["commit", "-qm", "partial sops with plaintext"]),
        "commit partial sops",
    );

    let verified = fixture.run_gitveil(&["verify"]);
    assert_eq!(
        verified.status.code(),
        Some(3),
        "partially encrypted SOPS blob with plaintext leaf must fail verify"
    );
}
