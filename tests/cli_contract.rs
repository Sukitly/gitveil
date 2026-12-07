pub mod support;

use std::fs;
use std::process::Command;

use support::{GitFixture, command_output};

fn binary() -> std::path::PathBuf {
    assert_cmd::cargo::cargo_bin!("gitveil").to_path_buf()
}

#[test]
fn help_lists_exactly_the_nine_public_commands() {
    let output = command_output(Command::new(binary()).arg("--help"));
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8(output.stdout).expect("help UTF-8");
    for command in [
        "identity",
        "init",
        "add",
        "recipient",
        "open",
        "seal",
        "status",
        "verify",
        "resolve",
    ] {
        assert!(help.contains(command), "help must list {command}: {help}");
    }
    for removed in [
        "install",
        "uninstall",
        "track",
        "untrack",
        "rekey",
        "filter-process",
        "diff-driver",
        "merge-driver",
        "sops-editor",
        "doctor",
    ] {
        assert!(
            !help
                .lines()
                .any(|line| line.trim_start().starts_with(removed)),
            "help must not list {removed}: {help}"
        );
    }
}

#[test]
fn identity_help_lists_generation_and_recipient_derivation() {
    let output = command_output(Command::new(binary()).args(["identity", "--help"]));
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8(output.stdout).expect("identity help UTF-8");
    assert!(
        help.lines()
            .any(|line| line.trim_start().starts_with("generate"))
    );
    assert!(
        help.lines()
            .any(|line| line.trim_start().starts_with("recipients"))
    );

    let output = command_output(Command::new(binary()).args(["identity", "recipients", "--help"]));
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8(output.stdout).expect("recipient help UTF-8");
    let normalized = help.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(normalized.contains("GITVEIL_IDENTITY_FILE"));
    assert!(normalized.contains("platform default"));
    assert!(!normalized.contains("SOPS_AGE_KEY"));
}

#[test]
fn recipient_help_names_the_explicit_authorization_surface() {
    let output = command_output(Command::new(binary()).args(["recipient", "--help"]));
    assert_eq!(output.status.code(), Some(0));
    let help = String::from_utf8(output.stdout).expect("recipient help UTF-8");
    assert!(
        help.lines()
            .any(|line| line.trim_start().starts_with("add"))
    );
    assert!(
        help.lines()
            .any(|line| line.trim_start().starts_with("remove"))
    );

    for (subcommand, expected_value) in [("add", "AGE_PQ_RECIPIENT"), ("remove", "RECIPIENT_OR_FP")]
    {
        let output =
            command_output(Command::new(binary()).args(["recipient", subcommand, "--help"]));
        assert_eq!(output.status.code(), Some(0));
        let help = String::from_utf8_lossy(&output.stdout);
        assert!(help.contains("--policy"), "{subcommand} help: {help}");
        assert!(help.contains(expected_value), "{subcommand} help: {help}");
        assert!(!help.contains("--recipient"), "{subcommand} help: {help}");
    }

    for subcommand in ["add", "remove"] {
        let output = command_output(Command::new(binary()).args(["recipient", subcommand]));
        assert_eq!(output.status.code(), Some(2), "{subcommand} without value");
    }
}

#[test]
fn profile_is_exposed_only_on_the_scoped_pair_commands() {
    for command in ["open", "seal", "status"] {
        let output = command_output(Command::new(binary()).args([command, "--help"]));
        assert_eq!(output.status.code(), Some(0));
        let help = String::from_utf8_lossy(&output.stdout);
        assert!(help.contains("--profile"), "{command} help: {help}");
    }
    for command in ["resolve", "verify"] {
        let output = command_output(Command::new(binary()).args([command, "--help"]));
        assert_eq!(output.status.code(), Some(0));
        let help = String::from_utf8_lossy(&output.stdout);
        assert!(!help.contains("--profile"), "{command} help: {help}");
    }
}

#[test]
fn invalid_cli_profile_is_a_configuration_error() {
    let fixture = GitFixture::new();
    fixture.initialize();
    let output = fixture.run_gitveil(&["status", "--profile", "Dev"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("profile"), "stderr: {stderr}");
    assert!(stderr.contains("Dev"), "stderr: {stderr}");
}

#[test]
fn usage_errors_exit_two() {
    let unknown = command_output(Command::new(binary()).arg("no-such-command"));
    assert_eq!(unknown.status.code(), Some(2));
    let missing = command_output(&mut Command::new(binary()));
    assert_eq!(missing.status.code(), Some(2));
    let identity_without_operation = command_output(Command::new(binary()).arg("identity"));
    assert_eq!(identity_without_operation.status.code(), Some(2));
    let init_without_recipient = command_output(Command::new(binary()).arg("init"));
    assert_eq!(init_without_recipient.status.code(), Some(2));
    let add_without_format = command_output(Command::new(binary()).args(["add", ".env"]));
    assert_eq!(add_without_format.status.code(), Some(2));
    let add_without_path =
        command_output(Command::new(binary()).args(["add", "--format", "dotenv"]));
    assert_eq!(add_without_path.status.code(), Some(2));
}

#[test]
fn missing_manifest_is_a_configuration_error() {
    let directory = tempfile::tempdir().expect("temp dir");
    let output = command_output(Command::new(binary()).arg("status").current_dir(&directory));
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(".gitveilrc.json"),
        "error must name the manifest file"
    );
}

#[test]
fn invalid_manifest_entries_are_rejected_with_the_offending_field() {
    let fixture = GitFixture::new();
    fs::write(
        fixture.root().join(".gitveilrc.json"),
        format!(
            r#"{{
                "version": 2,
                "recipientPolicies": {{ "team": {{ "age": ["{}"] }} }},
                "files": [ {{ "path": "secret.env", "recipientPolicy": "team" }} ]
            }}"#,
            fixture.recipient()
        ),
    )
    .expect("write manifest");
    let output = fixture.run_gitveil(&["status"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("format"),
        "error must mention the missing format field"
    );
}

#[test]
fn legacy_manifest_reports_a_breaking_migration_error() {
    let fixture = GitFixture::new();
    fs::write(
        fixture.root().join(".gitveilrc.json"),
        r#"{ "files": [ { "path": "secret.env", "format": "dotenv" } ] }"#,
    )
    .expect("write legacy manifest");
    let output = fixture.run_gitveil(&["status"]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("legacy"), "stderr: {stderr}");
    assert!(stderr.contains("recipientPolicies"), "stderr: {stderr}");
}

#[test]
fn standalone_binary_operates_with_empty_path_and_zero_external_crypto_tools() {
    let fixture = GitFixture::new();
    fixture.initialize();
    fs::write(fixture.root().join("secret.env"), b"TOKEN=pure-rust-pq\n").expect("write");
    let mut seal = fixture.gitveil();
    seal.env("PATH", "").arg("seal");
    let sealed = command_output(&mut seal);
    assert!(
        sealed.status.success(),
        "pure-Rust seal must succeed with empty PATH: {}",
        String::from_utf8_lossy(&sealed.stderr)
    );
    fs::remove_file(fixture.root().join("secret.env")).expect("remove");
    let mut open = fixture.gitveil();
    open.env("PATH", "").arg("open");
    let opened = command_output(&mut open);
    assert!(
        opened.status.success(),
        "pure-Rust open must succeed with empty PATH: {}",
        String::from_utf8_lossy(&opened.stderr)
    );
    assert_eq!(
        fs::read(fixture.root().join("secret.env")).expect("read"),
        b"TOKEN=pure-rust-pq\n"
    );
}
