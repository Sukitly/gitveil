pub mod support;

use std::fs;

use gitveil::config::SourceFormat;
use gitveil::source::parse;
use support::{GitFixture, assert_success, contains};

const CANARY: &str = "gitveil-secret-format-canary";

/// The open path renders through the source generator; comparing against the
/// generator's own round trip keeps this test about seal/open, not about
/// generator normalization choices.
fn normalized(format: SourceFormat, body: &str) -> String {
    String::from_utf8(
        parse(format, body.as_bytes())
            .expect("parse body")
            .generate()
            .expect("generate body"),
    )
    .expect("utf-8")
}

#[test]
fn all_four_formats_round_trip_losslessly_through_seal_and_open() {
    let fixture = GitFixture::new();
    fixture.write_manifest(&[
        ("secret.env", "dotenv"),
        ("secret.json", "json"),
        ("secret.yaml", "yaml"),
        ("secret.toml", "toml"),
    ]);
    let bodies = [
        (
            "secret.env",
            SourceFormat::Dotenv,
            format!("# dotenv comment\nA={CANARY}\nB=stable\n"),
        ),
        (
            "secret.json",
            SourceFormat::Json,
            format!("{{\n  \"a\": \"{CANARY}\",\n  \"nested\": {{ \"n\": 1 }}\n}}\n"),
        ),
        (
            "secret.yaml",
            SourceFormat::Yaml,
            format!("# yaml comment\na: {CANARY}\nnested:\n  n: 1\n"),
        ),
        (
            "secret.toml",
            SourceFormat::Toml,
            format!("# toml comment\na = \"{CANARY}\"\n\n[nested]\nn = 1\n"),
        ),
    ];
    for (path, _, body) in &bodies {
        fs::write(fixture.root().join(path), body).expect("write plaintext");
    }
    assert_success(fixture.run_gitveil(&["seal"]), "seal all formats");
    for (path, _, _) in &bodies {
        let ciphertext =
            fs::read(fixture.root().join(format!("{path}.gitveil"))).expect("ciphertext");
        assert!(
            !contains(&ciphertext, CANARY.as_bytes()),
            "{path}: value must be encrypted"
        );
        fs::remove_file(fixture.root().join(path)).expect("remove plaintext");
    }
    assert_success(fixture.run_gitveil(&["open"]), "open all formats");
    for (path, format, body) in &bodies {
        let restored = fs::read_to_string(fixture.root().join(path)).expect("restored plaintext");
        assert_eq!(
            restored,
            normalized(*format, body),
            "{path} must round trip through the generator"
        );
    }
}

#[test]
fn toml_yaml_and_json_merge_concurrent_key_additions_during_open() {
    let fixture = GitFixture::new();
    fixture.write_manifest(&[
        ("config.toml", "toml"),
        ("config.yaml", "yaml"),
        ("config.json", "json"),
    ]);
    fs::write(
        fixture.root().join("config.toml"),
        "# toml header\na = \"base\"\n",
    )
    .expect("write toml");
    fs::write(
        fixture.root().join("config.yaml"),
        "# yaml header\na: base\n",
    )
    .expect("write yaml");
    fs::write(
        fixture.root().join("config.json"),
        "{\n    \"a\": \"base\"\n}\n",
    )
    .expect("write json");

    assert_success(fixture.run_gitveil(&["seal"]), "initial seal");
    let snap = tempfile::tempdir().expect("state snapshot");
    fixture.snapshot_state(snap.path());

    // Remote adds key `remote_key` on all 3 formats and seals.
    fs::write(
        fixture.root().join("config.toml"),
        "# toml header\na = \"base\"\nremote_key = \"from-remote\"\n",
    )
    .expect("remote toml");
    fs::write(
        fixture.root().join("config.yaml"),
        "# yaml header\na: base\nremote_key: from-remote\n",
    )
    .expect("remote yaml");
    fs::write(
        fixture.root().join("config.json"),
        "{\n    \"a\": \"base\",\n    \"remote_key\": \"from-remote\"\n}\n",
    )
    .expect("remote json");
    assert_success(fixture.run_gitveil(&["seal"]), "remote seal");

    // Restore local baseline state and write local-only `local_key`.
    fixture.restore_state(snap.path());
    fs::write(
        fixture.root().join("config.toml"),
        "# toml header\na = \"base\"\nlocal_key = \"from-local\"\n",
    )
    .expect("local toml");
    fs::write(
        fixture.root().join("config.yaml"),
        "# yaml header\na: base\nlocal_key: from-local\n",
    )
    .expect("local yaml");
    fs::write(
        fixture.root().join("config.json"),
        "{\n    \"a\": \"base\",\n    \"local_key\": \"from-local\"\n}\n",
    )
    .expect("local json");

    let opened = assert_success(fixture.run_gitveil(&["open"]), "merge open");
    let stdout = String::from_utf8_lossy(&opened.stdout);
    assert!(stdout.contains("config.toml: opened"), "stdout: {stdout}");
    assert!(stdout.contains("config.yaml: opened"), "stdout: {stdout}");
    assert!(stdout.contains("config.json: opened"), "stdout: {stdout}");

    let toml_out = fs::read_to_string(fixture.root().join("config.toml")).expect("toml");
    assert!(toml_out.contains("# toml header"));
    assert!(toml_out.contains("local_key = \"from-local\""));
    assert!(toml_out.contains("remote_key = \"from-remote\""));

    let yaml_out = fs::read_to_string(fixture.root().join("config.yaml")).expect("yaml");
    assert!(yaml_out.contains("# yaml header"));
    assert!(yaml_out.contains("local_key: from-local"));
    assert!(yaml_out.contains("remote_key: from-remote"));

    let json_out = fs::read_to_string(fixture.root().join("config.json")).expect("json");
    assert!(json_out.contains("    \"local_key\": \"from-local\""));
    assert!(json_out.contains("    \"remote_key\": \"from-remote\""));
}

#[test]
fn seal_and_open_round_trip_edge_cases_verbatim_across_all_formats() {
    let fixture = GitFixture::new();
    fixture.write_manifest(&[
        ("edge.env", "dotenv"),
        ("edge.yaml", "yaml"),
        ("edge.toml", "toml"),
        ("edge.json", "json"),
    ]);
    let dotenv_body = format!("A={CANARY}\nD=\nE=\"\"\nSINGLE='C:\\temp\\val'\n");
    let yaml_body = format!(
        "# TLS and special scalars\na:\n  b: |\n    line1\n    {CANARY}\n  quoted: \"l1\\nl2\"\n  flow: [1, \"l1\\nl2\"]\nquoted_single: 'single'\nhex: 0x1F\ntilde_null: ~\nsci: 1e3\noctal: 012\n"
    );
    let toml_body = format!(
        "# TOML edge scalars\ncert = \"\"\"\nline1\n{CANARY}\n\"\"\"\nlimit = 1_000\nhex = 0x1f\n"
    );
    let json_body =
        format!("{{\"a\": \"{CANARY}\", \"arr\": [1, 2, 3], \"accent\": \"\\u00e9\"}}\n");

    let cases = [
        ("edge.env", dotenv_body),
        ("edge.yaml", yaml_body),
        ("edge.toml", toml_body),
        ("edge.json", json_body),
    ];
    for (path, body) in &cases {
        fs::write(fixture.root().join(path), body).expect("write edge plaintext");
    }

    assert_success(fixture.run_gitveil(&["seal"]), "seal edge formats");
    for (path, _) in &cases {
        let ciphertext =
            fs::read(fixture.root().join(format!("{path}.gitveil"))).expect("ciphertext");
        assert!(
            !contains(&ciphertext, CANARY.as_bytes()),
            "{path} ciphertext must not leak canary"
        );
        fs::remove_file(fixture.root().join(path)).expect("remove plaintext");
    }

    assert_success(fixture.run_gitveil(&["open"]), "open edge formats");
    for (path, expected) in &cases {
        let restored = fs::read_to_string(fixture.root().join(path)).expect("read restored");
        assert_eq!(
            &restored, expected,
            "{path} must round-trip byte-identically through seal and open"
        );
    }

    let status = assert_success(fixture.run_gitveil(&["status"]), "status clean after open");
    let stdout = String::from_utf8_lossy(&status.stdout);
    for (path, _) in &cases {
        assert!(
            stdout.contains(&format!("{path}: clean")),
            "expected {path}: clean in:\n{stdout}"
        );
    }

    // Pure value edits must not trigger `~ layout` in `gitveil diff` and must
    // preserve the encrypted layout token byte-for-byte.
    let before_yaml_cipher: serde_json::Value = serde_json::from_slice(
        &fs::read(fixture.root().join("edge.yaml.gitveil")).expect("read yaml cipher"),
    )
    .expect("parse yaml cipher");
    let before_layout = before_yaml_cipher["layout"]
        .as_str()
        .expect("layout token")
        .to_owned();
    let updated_yaml = cases[1]
        .1
        .replace("'single'", "'0123456789abcdef0123456789abcdef'");
    fs::write(fixture.root().join("edge.yaml"), &updated_yaml).expect("edit yaml value");

    let diff_out = fixture.run_gitveil(&["diff", "edge.yaml"]);
    assert_eq!(diff_out.status.code(), Some(1), "diff exits 1 on changes");
    let diff_text = String::from_utf8_lossy(&diff_out.stdout);
    assert!(
        diff_text.contains("~ quoted"),
        "expected ~ quoted in diff:\n{diff_text}"
    );
    assert!(
        !diff_text.contains("~ layout"),
        "pure value edit must not report layout drift:\n{diff_text}"
    );

    assert_success(fixture.run_gitveil(&["seal", "edge.yaml"]), "reseal yaml");
    let after_yaml_cipher: serde_json::Value = serde_json::from_slice(
        &fs::read(fixture.root().join("edge.yaml.gitveil")).expect("read resealed yaml cipher"),
    )
    .expect("parse resealed yaml cipher");
    assert_eq!(
        after_yaml_cipher["layout"].as_str(),
        Some(before_layout.as_str()),
        "pure value edit must keep the encrypted layout token byte-for-byte identical"
    );
}

#[test]
fn literal_only_edits_are_consistent_across_status_diff_and_seal() {
    let fixture = GitFixture::new();
    fixture.initialize();
    fs::write(
        fixture.root().join("literal.yaml"),
        "quoted: 'single'\nhex: 0x1F\n",
    )
    .expect("write yaml");
    assert_success(
        fixture.run_gitveil(&["add", "literal.yaml", "--format", "yaml"]),
        "add yaml",
    );
    assert_success(
        fixture.run_gitveil(&["seal", "literal.yaml"]),
        "initial seal",
    );

    // Formatting-only scalar literal changes (e.g. `0x1F` -> `31` or
    // `'single'` -> `"single"`) must be surfaced consistently by `status`,
    // `diff`, and `seal`.
    fs::write(
        fixture.root().join("literal.yaml"),
        "quoted: \"single\"\nhex: 31\n",
    )
    .expect("edit literal forms");

    let status = fixture.run_gitveil(&["status", "literal.yaml"]);
    let status_out = String::from_utf8_lossy(&status.stdout);
    assert!(
        status_out.contains("local edits")
            && status_out.contains("quoted")
            && status_out.contains("hex"),
        "status must report literal-only edits: {status_out}"
    );

    let diff = fixture.run_gitveil(&["diff", "literal.yaml"]);
    assert_eq!(diff.status.code(), Some(1), "diff exits 1 on literal edit");
    let diff_out = String::from_utf8_lossy(&diff.stdout);
    assert!(
        diff_out.contains("~ quoted")
            && diff_out.contains("~ hex")
            && !diff_out.contains("~ layout"),
        "diff must report modified keys without layout drift: {diff_out}"
    );

    assert_success(
        fixture.run_gitveil(&["seal", "literal.yaml"]),
        "seal literal edits",
    );
    let clean_status = assert_success(
        fixture.run_gitveil(&["status", "literal.yaml"]),
        "status clean after literal seal",
    );
    assert!(
        String::from_utf8_lossy(&clean_status.stdout).contains("literal.yaml: clean"),
        "status must return to clean after sealing literal edits"
    );
    let clean_diff = assert_success(
        fixture.run_gitveil(&["diff", "literal.yaml"]),
        "diff clean after literal seal",
    );
    assert!(
        String::from_utf8_lossy(&clean_diff.stdout).contains("clean"),
        "diff must return to clean after sealing literal edits"
    );
}
