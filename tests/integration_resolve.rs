pub mod support;

use std::fs;

use gitveil::config::SourceFormat;
use gitveil::envelope::CiphertextEnvelope;
use gitveil::recipient::AgeRecipient;

use support::{GitFixture, assert_success, command_output, contains, encrypted_leaf};

fn write(fixture: &GitFixture, path: &str, body: &str) {
    fs::write(fixture.root().join(path), body).expect("write fixture file");
}

fn read(fixture: &GitFixture, path: &str) -> Vec<u8> {
    fs::read(fixture.root().join(path)).expect("read fixture file")
}

fn seal_and_commit(fixture: &GitFixture, body: &str, message: &str) {
    write(fixture, "secret.env", body);
    assert_success(fixture.run_gitveil(&["seal"]), "gitveil seal");
    assert_success(
        fixture.run_git(&["add", "secret.env.gitveil"]),
        "git add ciphertext",
    );
    assert_success(fixture.run_git(&["commit", "-qm", message]), "git commit");
}

/// Creates a merge conflict on the ciphertext file: `main` and `feature`
/// both reseal from a common base.
fn conflicted_fixture(main_body: &str, feature_body: &str) -> GitFixture {
    let fixture = GitFixture::new();
    fixture.initialize();
    seal_and_commit(&fixture, "A=base\nB=base\n", "base");
    assert_success(
        fixture.run_git(&["checkout", "-q", "-b", "feature"]),
        "create feature branch",
    );
    seal_and_commit(&fixture, feature_body, "feature change");
    assert_success(
        fixture.run_git(&["checkout", "-q", "main"]),
        "checkout main",
    );
    assert_success(
        fixture.run_gitveil(&["open"]),
        "open after switching to main",
    );
    seal_and_commit(&fixture, main_body, "main change");
    let merge = fixture.run_git(&["merge", "--no-edit", "feature"]);
    assert!(
        !merge.status.success(),
        "resealed envelopes must conflict textually"
    );
    fixture
}

#[test]
fn different_key_conflict_resolves_into_one_merged_pair() {
    let fixture = conflicted_fixture("A=ours\nB=base\n", "A=base\nB=theirs\n");
    let ours_cipher = assert_success(
        fixture.run_git(&["show", ":2:secret.env.gitveil"]),
        "read ours stage",
    )
    .stdout;

    let resolved = assert_success(fixture.run_gitveil(&["resolve"]), "gitveil resolve");
    assert!(
        String::from_utf8_lossy(&resolved.stdout).contains("secret.env: resolved"),
        "resolve must report success"
    );
    assert_eq!(read(&fixture, "secret.env"), b"A=ours\nB=theirs\n");

    let merged_cipher = read(&fixture, "secret.env.gitveil");
    assert!(!contains(&merged_cipher, b"ours"));
    assert!(!contains(&merged_cipher, b"theirs"));
    // Keys taking the ours value keep the ours leaf ciphertext byte for byte.
    assert_eq!(
        encrypted_leaf(&merged_cipher, "A"),
        encrypted_leaf(&ours_cipher, "A")
    );
    let envelope =
        CiphertextEnvelope::parse(&merged_cipher, SourceFormat::Dotenv).expect("resolved envelope");
    assert_eq!(
        envelope.age_recipients(),
        &[AgeRecipient::new(fixture.recipient()).expect("recipient")]
    );

    // Before `git add`, status must tell the user the conflict is resolved and
    // awaits `git add` instead of telling them to run `gitveil resolve` again.
    let post_resolve_status = fixture.run_gitveil(&["status"]);
    let status_out = String::from_utf8_lossy(&post_resolve_status.stdout);
    assert!(
        status_out.contains("resolved; run git add secret.env.gitveil"),
        "post-resolve status must point to git add: {status_out}"
    );
    assert!(
        !status_out.contains("run gitveil resolve"),
        "post-resolve status must not suggest running resolve again: {status_out}"
    );

    // The user finishes the merge with plain git.
    assert_success(
        fixture.run_git(&["add", "secret.env.gitveil"]),
        "git add merged ciphertext",
    );
    assert_success(
        fixture.run_git(&["commit", "-qm", "merge feature"]),
        "commit merge",
    );
}

// Resolve is a data command: the merged envelope keeps the ours-side
// recipient set even when the manifest policy drifted, and the remaining
// drift is reported for the authorization command to converge.
#[test]
fn resolve_preserves_ours_recipients_and_reports_policy_drift() {
    let fixture = conflicted_fixture("A=ours\nB=base\n", "A=base\nB=theirs\n");
    let ours_cipher = assert_success(
        fixture.run_git(&["show", ":2:secret.env.gitveil"]),
        "read ours stage",
    )
    .stdout;

    let second = fixture.add_identity();
    let first = fixture.recipient().to_owned();
    fixture.write_manifest_with_recipients(
        &[("secret.env", "dotenv")],
        &[first.as_str(), second.as_str()],
    );

    let resolved = fixture.run_gitveil(&["resolve"]);
    assert_eq!(
        resolved.status.code(),
        Some(1),
        "remaining drift is an attention outcome"
    );
    let stdout = String::from_utf8_lossy(&resolved.stdout);
    assert!(stdout.contains("resolved"), "stdout: {stdout}");
    assert!(
        stdout.contains("recipient drift remains"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("gitveil recipient"), "stdout: {stdout}");
    assert_eq!(read(&fixture, "secret.env"), b"A=ours\nB=theirs\n");

    // The merge changed data only: the ours-side recipient set is kept and
    // keys taking the ours value keep the ours leaf bytes.
    let merged_cipher = read(&fixture, "secret.env.gitveil");
    let envelope =
        CiphertextEnvelope::parse(&merged_cipher, SourceFormat::Dotenv).expect("merged envelope");
    assert_eq!(
        envelope.age_recipients(),
        &[AgeRecipient::new(&first).expect("recipient")]
    );
    assert_eq!(
        encrypted_leaf(&merged_cipher, "A"),
        encrypted_leaf(&ours_cipher, "A")
    );

    // The authorization command converges the reported drift.
    assert_success(
        fixture.run_gitveil(&["recipient", "add", second.as_str()]),
        "converge drift after resolve",
    );
    let converged = read(&fixture, "secret.env.gitveil");
    let envelope =
        CiphertextEnvelope::parse(&converged, SourceFormat::Dotenv).expect("converged envelope");
    assert_eq!(envelope.age_recipients().len(), 2);
    assert_eq!(
        encrypted_leaf(&converged, "A"),
        encrypted_leaf(&ours_cipher, "A"),
        "an addition-only convergence keeps the merged leaves"
    );
}

/// Builds a ciphertext merge conflict whose stage envelopes carry two
/// recipients, so a policy removal can be exercised against the merge.
/// Returns the fixture, the second recipient, the second-only identity
/// file, and a first-only identity file snapshot for exclusion assertions.
fn conflicted_two_recipient_fixture() -> (GitFixture, String, std::path::PathBuf, std::path::PathBuf)
{
    let fixture = GitFixture::new();
    fixture.initialize();
    seal_and_commit(&fixture, "A=base\nB=base\n", "base");
    // Snapshot the first identity alone before the fixture key file gains
    // the second identity.
    let first_only = fixture.root().join("..").join("first-only-identity.txt");
    fs::copy(fixture.identity(), &first_only).expect("snapshot first identity");
    let (second, second_identity) = fixture.add_identity_with_path();
    assert_success(
        fixture.run_gitveil(&["recipient", "add", second.as_str()]),
        "authorize the second identity",
    );
    assert_success(
        fixture.run_git(&["add", ".gitveilrc.json", "secret.env.gitveil"]),
        "git add converged configuration",
    );
    assert_success(
        fixture.run_git(&["commit", "-qm", "add second recipient"]),
        "commit second recipient",
    );
    assert_success(
        fixture.run_git(&["checkout", "-q", "-b", "feature"]),
        "create feature branch",
    );
    seal_and_commit(&fixture, "A=base\nB=theirs\n", "feature change");
    assert_success(
        fixture.run_git(&["checkout", "-q", "main"]),
        "checkout main",
    );
    assert_success(fixture.run_gitveil(&["open"]), "open after checkout main");
    seal_and_commit(&fixture, "A=ours\nB=base\n", "main change");
    let merge = fixture.run_git(&["merge", "--no-edit", "feature"]);
    assert!(
        !merge.status.success(),
        "resealed envelopes must conflict textually"
    );
    (fixture, second, second_identity, first_only)
}

// A policy that removed a recipient before the merge: resolve encrypts the
// merged content to the intersection of the ours envelope and the policy,
// so the removed identity never gains the merged (theirs-side) values.
#[test]
fn resolve_narrows_to_the_policy_intersection_and_excludes_removed_recipients() {
    let (fixture, second, second_identity, removed_identity) = conflicted_two_recipient_fixture();

    // The manifest drops the first recipient (pulled policy change).
    fixture.write_manifest_with_recipients(&[("secret.env", "dotenv")], &[second.as_str()]);

    let resolved = assert_success(fixture.run_gitveil(&["resolve"]), "gitveil resolve");
    let stdout = String::from_utf8_lossy(&resolved.stdout);
    assert!(
        stdout.contains("data key rotated"),
        "the narrowing must be reported: {stdout}"
    );
    assert!(
        !stdout.contains("recipient drift remains"),
        "a pure removal narrows to the full policy: {stdout}"
    );
    assert_eq!(read(&fixture, "secret.env"), b"A=ours\nB=theirs\n");

    let merged_cipher = read(&fixture, "secret.env.gitveil");
    let envelope =
        CiphertextEnvelope::parse(&merged_cipher, SourceFormat::Dotenv).expect("merged envelope");
    assert_eq!(
        envelope.age_recipients(),
        &[AgeRecipient::new(&second).expect("recipient")],
        "the removed recipient must not be on the merged envelope"
    );

    // The kept identity decrypts the merged result through the product
    // binary; the removed identity cannot: the merged theirs-side value was
    // never encrypted under a key the removed party holds.
    let mut kept = fixture.command_without_identity(fixture.binary());
    kept.env("GITVEIL_IDENTITY_FILE", &second_identity)
        .arg("open");
    assert_success(command_output(&mut kept), "open with the kept identity");
    let mut excluded = fixture.command_without_identity(fixture.binary());
    excluded
        .env("GITVEIL_IDENTITY_FILE", &removed_identity)
        .arg("open");
    assert_eq!(
        command_output(&mut excluded).status.code(),
        Some(1),
        "the removed identity must not decrypt the merged result"
    );
}

// Mixed drift at resolve: the removal direction narrows under a fresh data
// key while the pending addition is reported for gitveil recipient add.
#[test]
fn resolve_narrows_and_reports_the_pending_addition_together() {
    let (fixture, second, second_identity, removed_identity) = conflicted_two_recipient_fixture();

    // The pulled policy removed the first recipient and added a new one the
    // envelopes never carried.
    let pending = fixture.add_identity();
    fixture.write_manifest_with_recipients(
        &[("secret.env", "dotenv")],
        &[second.as_str(), pending.as_str()],
    );

    let resolved = fixture.run_gitveil(&["resolve"]);
    assert_eq!(
        resolved.status.code(),
        Some(1),
        "the pending addition keeps the outcome at attention"
    );
    let stdout = String::from_utf8_lossy(&resolved.stdout);
    assert!(stdout.contains("data key rotated"), "stdout: {stdout}");
    assert!(
        stdout.contains("recipient drift remains"),
        "stdout: {stdout}"
    );
    assert_eq!(read(&fixture, "secret.env"), b"A=ours\nB=theirs\n");
    let envelope =
        CiphertextEnvelope::parse(&read(&fixture, "secret.env.gitveil"), SourceFormat::Dotenv)
            .expect("merged envelope");
    assert_eq!(
        envelope.age_recipients(),
        &[AgeRecipient::new(&second).expect("recipient")],
        "the merged envelope carries exactly the intersection"
    );

    // The removed identity is excluded; the kept identity converges the
    // pending addition afterwards.
    let mut excluded = fixture.command_without_identity(fixture.binary());
    excluded
        .env("GITVEIL_IDENTITY_FILE", &removed_identity)
        .arg("open");
    assert_eq!(command_output(&mut excluded).status.code(), Some(1));
    let mut converge = fixture.command_without_identity(fixture.binary());
    converge
        .env("GITVEIL_IDENTITY_FILE", &second_identity)
        .args(["recipient", "add", pending.as_str()]);
    assert_success(
        command_output(&mut converge),
        "converge the pending addition",
    );
    let envelope =
        CiphertextEnvelope::parse(&read(&fixture, "secret.env.gitveil"), SourceFormat::Dotenv)
            .expect("converged envelope");
    assert_eq!(envelope.age_recipients().len(), 2);
}

// A policy with no recipient in common with the ours envelope cannot accept
// merged content anywhere safely: resolve refuses with zero side effects.
#[test]
fn resolve_refuses_a_disjoint_policy_with_zero_side_effects() {
    let fixture = conflicted_fixture("A=ours\nB=base\n", "A=base\nB=theirs\n");
    let replacement = fixture.add_identity();
    fixture.write_manifest_with_recipients(&[("secret.env", "dotenv")], &[replacement.as_str()]);
    let ciphertext_before = read(&fixture, "secret.env.gitveil");
    let plaintext_before = read(&fixture, "secret.env");
    let index_before = assert_success(
        fixture.run_git(&["ls-files", "-u", "--", "secret.env.gitveil"]),
        "read conflicted index",
    )
    .stdout;

    let output = fixture.run_gitveil(&["resolve"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("gitveil recipient"),
        "the refusal must route to the authorization command"
    );
    assert_eq!(read(&fixture, "secret.env.gitveil"), ciphertext_before);
    assert_eq!(read(&fixture, "secret.env"), plaintext_before);
    let index_after = assert_success(
        fixture.run_git(&["ls-files", "-u", "--", "secret.env.gitveil"]),
        "read conflicted index after refusal",
    )
    .stdout;
    assert_eq!(index_after, index_before);
}

#[test]
fn same_key_conflict_writes_markers_to_plaintext_and_normalizes_ciphertext() {
    let fixture = conflicted_fixture("A=ours-value\nB=base\n", "A=theirs-value\nB=base\n");
    let ours_cipher = assert_success(
        fixture.run_git(&["show", ":2:secret.env.gitveil"]),
        "read ours stage",
    )
    .stdout;

    let resolved = fixture.run_gitveil(&["resolve"]);
    assert_eq!(resolved.status.code(), Some(1), "conflict exits non-zero");
    let stdout = String::from_utf8_lossy(&resolved.stdout);
    assert!(stdout.contains("conflict at A"), "stdout: {stdout}");

    let plaintext = String::from_utf8(read(&fixture, "secret.env")).expect("utf-8");
    assert!(plaintext.contains("<<<<<<< ours"), "plaintext: {plaintext}");
    assert!(plaintext.contains("A=ours-value"));
    assert!(plaintext.contains("A=theirs-value"));
    assert!(plaintext.contains(">>>>>>> theirs"));

    // Status after ConflictWritten must guide the user to edit plaintext and
    // run `gitveil seal`, not `gitveil resolve` again.
    let status = fixture.run_gitveil(&["status"]);
    let status_out = String::from_utf8_lossy(&status.stdout);
    assert!(
        status_out.contains("conflict markers in plaintext") && status_out.contains("gitveil seal"),
        "status after conflict markers should direct to seal: {status_out}"
    );
    assert!(
        !status_out.contains("gitveil resolve"),
        "status after conflict markers must not loop back to resolve: {status_out}"
    );

    // Working ciphertext is normalized to the valid ours side so a later
    // seal has an incremental baseline.
    assert_eq!(read(&fixture, "secret.env.gitveil"), ours_cipher);

    // The user picks a value and seals to finish.
    write(&fixture, "secret.env", "A=picked\nB=base\n");
    assert_success(fixture.run_gitveil(&["seal"]), "seal resolution");
    let sealed = read(&fixture, "secret.env.gitveil");
    assert!(!contains(&sealed, b"picked"));
    assert_success(
        fixture.run_git(&["add", "secret.env.gitveil"]),
        "git add resolution",
    );
    assert_success(
        fixture.run_git(&["commit", "-qm", "resolve conflict"]),
        "commit resolution",
    );
}

#[test]
fn resolve_without_conflicts_reports_nothing_to_do() {
    let fixture = GitFixture::new();
    fixture.initialize();
    seal_and_commit(&fixture, "A=one\n", "seal");
    let resolved = fixture.run_gitveil(&["resolve"]);
    assert_eq!(resolved.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&resolved.stderr).contains("nothing to resolve"),
        "resolve must explain there is no conflict"
    );
}

#[test]
fn open_and_seal_refuse_conflicted_ciphertext_and_point_to_resolve() {
    let fixture = conflicted_fixture("A=ours\nB=base\n", "A=base\nB=theirs\n");
    for command in [["open"], ["seal"]] {
        let output = fixture.run_gitveil(&command);
        assert_eq!(output.status.code(), Some(1), "{command:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("gitveil resolve"),
            "{command:?} must point to resolve"
        );
    }
}

#[test]
fn resolve_refuses_to_overwrite_unsealed_local_plaintext_edits() {
    let fixture = conflicted_fixture("A=ours\nB=base\n", "A=base\nB=theirs\n");
    // Local user adds an unsealed secret line before running resolve.
    let unsealed = "A=ours\nB=base\nLOCAL_UNSEALED=precious-unsealed-secret\n";
    write(&fixture, "secret.env", unsealed);

    let output = fixture.run_gitveil(&["resolve"]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "resolve must refuse to overwrite unsealed local edits"
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("unsealed local edits"),
        "output must explain refusal: {combined}"
    );
    assert!(
        !combined.contains("precious-unsealed-secret"),
        "output must never leak unsealed secret values"
    );
    assert_eq!(
        fs::read_to_string(fixture.root().join("secret.env")).expect("read local"),
        unsealed,
        "unsealed local plaintext must remain untouched"
    );
}

#[test]
fn resolve_preserves_theirs_top_comment_edit_when_ours_adds_a_yaml_key() {
    let fixture = GitFixture::new();
    fixture.write_manifest(&[("config.yaml", "yaml")]);
    assert_success(
        fixture.run_git(&["add", ".gitveilrc.json"]),
        "stage manifest",
    );
    write(&fixture, "config.yaml", "# base header\na: 1\n");
    assert_success(fixture.run_gitveil(&["seal"]), "seal base");
    assert_success(
        fixture.run_git(&["add", "config.yaml.gitveil"]),
        "add base cipher",
    );
    assert_success(fixture.run_git(&["commit", "-qm", "base"]), "commit base");

    // Feature branch updates the top comment and a value.
    assert_success(
        fixture.run_git(&["checkout", "-q", "-b", "feat"]),
        "checkout feat",
    );
    write(&fixture, "config.yaml", "# feat header\na: 1\n");
    assert_success(fixture.run_gitveil(&["seal"]), "seal feat");
    assert_success(
        fixture.run_git(&["add", "config.yaml.gitveil"]),
        "add feat cipher",
    );
    assert_success(fixture.run_git(&["commit", "-qm", "feat"]), "commit feat");

    // Main branch adds a new key `b`.
    assert_success(
        fixture.run_git(&["checkout", "-q", "main"]),
        "checkout main",
    );
    assert_success(fixture.run_gitveil(&["open"]), "sync main plaintext");
    write(&fixture, "config.yaml", "# base header\na: 1\nb: 2\n");
    assert_success(fixture.run_gitveil(&["seal"]), "seal main");
    assert_success(
        fixture.run_git(&["add", "config.yaml.gitveil"]),
        "add main cipher",
    );
    assert_success(fixture.run_git(&["commit", "-qm", "main"]), "commit main");

    let merge = fixture.run_git(&["merge", "--no-edit", "feat"]);
    assert!(!merge.status.success(), "must conflict on ciphertext");

    assert_success(fixture.run_gitveil(&["resolve"]), "resolve yaml conflict");
    let resolved = fs::read_to_string(fixture.root().join("config.yaml")).expect("read yaml");
    assert!(
        resolved.contains("# feat header"),
        "theirs top comment edit must be preserved:\n{resolved}"
    );
    assert!(
        resolved.contains("b: 2"),
        "ours key addition must be preserved:\n{resolved}"
    );
}

#[test]
fn partial_conflict_preserves_auto_merged_keys_outside_markers() {
    let fixture = conflicted_fixture("A=ours\nB=base\nC=ours-only\n", "A=theirs\nB=theirs-only\n");
    let resolved = fixture.run_gitveil(&["resolve"]);
    assert_eq!(resolved.status.code(), Some(1), "conflict exits non-zero");

    let plaintext = String::from_utf8(read(&fixture, "secret.env")).expect("utf-8");
    assert_eq!(
        plaintext,
        "<<<<<<< ours\nA=ours\n=======\nA=theirs\n>>>>>>> theirs\nB=theirs-only\nC=ours-only\n"
    );
}

#[test]
fn layout_conflict_preserves_one_sided_data_changes_outside_markers() {
    let fixture = GitFixture::new();
    fixture.initialize();
    seal_and_commit(&fixture, "# c\nA=1\nB=1\n", "base");
    assert_success(fixture.run_git(&["branch", "feature"]), "create feature");

    seal_and_commit(&fixture, "# ours\nA=1\nB=1\n", "ours comment");
    assert_success(
        fixture.run_git(&["checkout", "-q", "feature"]),
        "checkout feature",
    );
    assert_success(fixture.run_gitveil(&["open"]), "sync feature plaintext");
    seal_and_commit(
        &fixture,
        "# theirs\nA=1\nB=theirs-only\n",
        "theirs comment and B",
    );
    assert_success(
        fixture.run_git(&["checkout", "-q", "main"]),
        "checkout main",
    );
    assert_success(fixture.run_gitveil(&["open"]), "sync main plaintext");
    let merge = fixture.run_git(&["merge", "--no-edit", "feature"]);
    assert!(!merge.status.success(), "must conflict on ciphertext");

    let resolved = fixture.run_gitveil(&["resolve"]);
    assert_eq!(resolved.status.code(), Some(1), "comment conflict exits 1");
    let plaintext = String::from_utf8(read(&fixture, "secret.env")).expect("utf-8");
    assert_eq!(
        plaintext,
        "<<<<<<< ours\n# ours\n=======\n# theirs\n>>>>>>> theirs\nA=1\nB=theirs-only\n"
    );
}
