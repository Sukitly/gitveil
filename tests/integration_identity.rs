pub mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use gitveil::recipient::AgeRecipient;
use support::{assert_no_private_identity_output, assert_success, command_output};

struct IdentityFixture {
    home: tempfile::TempDir,
    work: tempfile::TempDir,
    binary: PathBuf,
}

impl IdentityFixture {
    fn new() -> Self {
        Self {
            home: tempfile::tempdir().expect("isolated home"),
            work: tempfile::tempdir().expect("work dir"),
            binary: assert_cmd::cargo::cargo_bin!("gitveil").to_path_buf(),
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .current_dir(self.work.path())
            .env("HOME", self.home.path())
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("GITVEIL_IDENTITY_FILE")
            .env_remove("SOPS_AGE_KEY")
            .env_remove("SOPS_AGE_KEY_FILE")
            .env_remove("SOPS_AGE_KEY_CMD");
        command
    }

    fn default_identity_path(&self) -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            self.home
                .path()
                .join("Library/Application Support/gitveil/identity.txt")
        }
        #[cfg(target_os = "linux")]
        {
            self.home.path().join(".config/gitveil/identity.txt")
        }
    }
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

#[test]
fn generate_creates_owner_only_post_quantum_identity_at_platform_default() {
    let fixture = IdentityFixture::new();
    let output = assert_success(
        command_output(fixture.command().args(["identity", "generate"])),
        "identity generate",
    );
    let path = fixture.default_identity_path();
    assert!(
        path.is_file(),
        "identity file must exist at {}",
        path.display()
    );
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(path.parent().expect("parent")), 0o700);

    let raw = fs::read(&path).expect("read generated identity");
    assert_no_private_identity_output(&output, &raw);
    let text = String::from_utf8(raw).expect("UTF-8");
    assert!(
        text.lines()
            .any(|line| line.starts_with("AGE-SECRET-KEY-PQ-1")),
        "must generate a hybrid post-quantum identity"
    );

    let derived = assert_success(
        command_output(fixture.command().args(["identity", "recipients"])),
        "identity recipients",
    );
    let recipient = String::from_utf8(derived.stdout)
        .expect("UTF-8")
        .trim()
        .to_owned();
    assert!(
        recipient.starts_with("age1pq1"),
        "derived recipient must be post-quantum: {recipient}"
    );
    let parsed = AgeRecipient::new(&recipient).expect("valid pq recipient");
    let stdout = String::from_utf8(output.stdout).expect("stdout UTF-8");
    assert!(stdout.contains(parsed.as_str()));
    assert!(stdout.contains(&parsed.fingerprint()));
}

#[test]
fn explicit_output_and_env_file_selection_work_without_replacing_existing_paths() {
    let fixture = IdentityFixture::new();
    let custom = fixture.work.path().join("custom/nested/keys.txt");
    let generated = assert_success(
        command_output(fixture.command().args([
            "identity",
            "generate",
            "--output",
            custom.to_str().expect("utf8 path"),
        ])),
        "generate at explicit output",
    );
    assert!(custom.is_file());
    assert_eq!(mode(&custom), 0o600);
    assert_eq!(mode(custom.parent().expect("parent")), 0o700);
    let original = fs::read(&custom).expect("read identity");
    assert_no_private_identity_output(&generated, &original);

    // Rerunning refuses to overwrite and keeps original bytes verbatim.
    let second = command_output(fixture.command().args([
        "identity",
        "generate",
        "--output",
        custom.to_str().expect("utf8 path"),
    ]));
    assert_eq!(second.status.code(), Some(1));
    assert_eq!(fs::read(&custom).expect("unchanged"), original);

    // GITVEIL_IDENTITY_FILE selects the custom file for recipients derivation.
    let via_env = assert_success(
        command_output(
            fixture
                .command()
                .env("GITVEIL_IDENTITY_FILE", &custom)
                .args(["identity", "recipients"]),
        ),
        "recipients via env",
    );
    let via_flag = assert_success(
        command_output(fixture.command().args([
            "identity",
            "recipients",
            "--identity",
            custom.to_str().expect("utf8 path"),
        ])),
        "recipients via flag",
    );
    assert_eq!(via_env.stdout, via_flag.stdout);
}

#[test]
fn recipients_rejects_legacy_x25519_identity_files() {
    let fixture = IdentityFixture::new();
    let legacy = fixture.work.path().join("legacy.txt");
    fs::write(
        &legacy,
        b"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n",
    )
    .expect("write legacy");
    fs::set_permissions(&legacy, fs::Permissions::from_mode(0o600)).expect("chmod 600");
    let output = command_output(fixture.command().args([
        "identity",
        "recipients",
        "--identity",
        legacy.to_str().expect("utf8 path"),
    ]));
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("legacy") || stderr.contains("X25519"));
    assert!(!stderr.contains("AGE-SECRET-KEY-1"));
}

#[test]
fn recipients_rejects_overly_permissive_identity_files() {
    let fixture = IdentityFixture::new();
    let generated = fixture.work.path().join("loose.txt");
    assert_success(
        command_output(fixture.command().args([
            "identity",
            "generate",
            "--output",
            generated.to_str().expect("utf8 path"),
        ])),
        "generate identity",
    );
    fs::set_permissions(&generated, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    let output = command_output(fixture.command().args([
        "identity",
        "recipients",
        "--identity",
        generated.to_str().expect("utf8 path"),
    ]));
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("overly permissive mode") && stderr.contains("chmod 600"),
        "stderr: {stderr}"
    );
}

#[test]
fn concurrent_generate_never_overwrites_winner() {
    let fixture = IdentityFixture::new();
    let target = fixture.work.path().join("race/identity.txt");
    let target_str = target.to_str().expect("utf8 path").to_owned();
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let mut cmd = fixture.command();
            cmd.args(["identity", "generate", "--output", &target_str]);
            std::thread::spawn(move || command_output(&mut cmd))
        })
        .collect();
    let outputs: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("join"))
        .collect();
    let successes = outputs
        .iter()
        .filter(|output| output.status.success())
        .count();
    assert_eq!(successes, 1, "exactly one concurrent generator must win");
    assert!(target.is_file());
    assert_eq!(mode(&target), 0o600);
}
