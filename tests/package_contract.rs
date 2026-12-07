pub mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use support::{assert_no_private_identity_output, assert_success, command_output};

fn source_installer_command() -> Command {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut command = Command::new(root.join("scripts/install-from-source.py"));
    command
        .current_dir(root)
        .arg("--skip-build")
        .arg("--binary")
        .arg(assert_cmd::cargo::cargo_bin!("gitveil"));
    command
}

fn assert_installed_layout(prefix: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let files = [
        (PathBuf::from("bin/gitveil"), 0o755),
        (PathBuf::from("share/licenses/gitveil/LICENSE"), 0o644),
        (
            PathBuf::from("share/licenses/gitveil/THIRD-PARTY-NOTICES.txt"),
            0o644,
        ),
    ];
    for (relative, expected_mode) in files {
        let installed = prefix.join(relative);
        let metadata = fs::metadata(&installed).expect("installed release member");
        assert!(metadata.is_file(), "{} must be a file", installed.display());
        assert_eq!(metadata.permissions().mode() & 0o777, expected_mode);
    }

    let installed_license =
        fs::read(prefix.join("share/licenses/gitveil/LICENSE")).expect("installed Gitveil license");
    let tracked_license = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("LICENSE"))
        .expect("tracked Gitveil license");
    assert_eq!(installed_license, tracked_license);

    let installed_notices = fs::read(prefix.join("share/licenses/gitveil/THIRD-PARTY-NOTICES.txt"))
        .expect("installed third-party notices");
    let tracked_notices =
        fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("THIRD-PARTY-NOTICES.txt"))
            .expect("tracked third-party notices");
    assert_eq!(installed_notices, tracked_notices);

    let output = command_output(Command::new(prefix.join("bin/gitveil")).arg("--version"));
    assert_success(output, "installed Gitveil version check");

    let identity = prefix.join("identity-contract.txt");
    let output = assert_success(
        command_output(
            Command::new(prefix.join("bin/gitveil"))
                .args(["identity", "generate", "--output"])
                .arg(&identity),
        ),
        "installed identity generation",
    );
    let private = fs::read(&identity).expect("installed generated identity");
    assert_no_private_identity_output(&output, &private);
    assert_eq!(
        fs::metadata(&identity)
            .expect("installed identity metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    fs::remove_file(identity).expect("remove installed generated identity");
}

#[test]
fn source_installer_defaults_to_cargo_home_and_installs_the_complete_layout() {
    let temporary = tempfile::tempdir().expect("installer fixture");
    let cargo_home = temporary.path().join("cargo-home");
    let output = command_output(
        source_installer_command()
            .env("HOME", temporary.path())
            .env("CARGO_HOME", &cargo_home),
    );
    assert_success(output, "default source install");
    assert_installed_layout(&cargo_home);
}

#[test]
fn source_installer_honors_a_custom_prefix_and_can_replace_an_existing_install() {
    let temporary = tempfile::tempdir().expect("installer fixture");
    let cargo_home = temporary.path().join("unused-cargo-home");
    let prefix = temporary.path().join("custom-prefix");

    for _ in 0..2 {
        let output = command_output(
            source_installer_command()
                .env("HOME", temporary.path())
                .env("CARGO_HOME", &cargo_home)
                .arg("--prefix")
                .arg(&prefix),
        );
        assert_success(output, "custom source install");
    }

    assert_installed_layout(&prefix);
    assert!(
        !cargo_home.exists(),
        "explicit prefix must override CARGO_HOME"
    );
}

#[test]
fn source_installer_rejects_a_directory_destination_without_partial_replacement() {
    let temporary = tempfile::tempdir().expect("installer fixture");
    let prefix = temporary.path().join("prefix");
    let existing_license = prefix.join("share/licenses/gitveil/LICENSE");
    fs::create_dir_all(existing_license.parent().expect("license parent"))
        .expect("create existing license dir");
    fs::write(&existing_license, b"existing-license").expect("write existing license");
    fs::create_dir_all(prefix.join("bin/gitveil")).expect("create conflicting directory");

    let output = command_output(
        source_installer_command()
            .env("HOME", temporary.path())
            .arg("--prefix")
            .arg(&prefix),
    );
    assert!(!output.status.success());
    assert_eq!(
        fs::read(&existing_license).expect("existing license preserved"),
        b"existing-license"
    );
}
