pub mod support;

use std::fs;
use std::thread;
use std::time::{Duration, Instant};

use gitveil::runtime::{PrivateRuntime, acquire_lock};

#[test]
fn operation_lock_times_out_without_side_effects_and_releases_on_drop() {
    let root = tempfile::tempdir().expect("runtime parent");
    let runtime = PrivateRuntime::open(root.path().join("gitveil")).expect("runtime");
    let first = acquire_lock(&runtime, Duration::from_millis(100)).expect("first lock");
    let started = Instant::now();
    assert!(acquire_lock(&runtime, Duration::from_millis(75)).is_err());
    assert!(started.elapsed() >= Duration::from_millis(75));
    drop(first);
    acquire_lock(&runtime, Duration::from_millis(100)).expect("lock after release");
}

#[test]
fn test_process_timeout_kills_and_reaps_without_rendering_environment() {
    use std::process::{Command, Stdio};

    use support::child_output_with_timeout;

    let root = tempfile::tempdir().expect("timeout fixture");
    let marker = root.path().join("orphan-marker");
    let mut child = Command::new(std::env::current_exe().expect("test executable"));
    child
        .args(["--exact", "timeout_process_helper", "--nocapture"])
        .env("GITVEIL_TIMEOUT_HELPER", "timeout-secret-canary")
        .env("GITVEIL_TIMEOUT_MARKER", &marker)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = child.spawn().expect("spawn timeout helper");
    let panic = std::panic::catch_unwind(|| {
        child_output_with_timeout(child, Duration::from_millis(50));
    })
    .expect_err("timeout should panic");
    let message = panic
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
        .expect("panic message");
    assert!(!message.contains("timeout-secret-canary"));
    thread::sleep(Duration::from_millis(100));
    assert!(
        !marker.exists(),
        "timed out child survived to publish output"
    );
}

#[test]
fn timeout_process_helper() {
    if std::env::var_os("GITVEIL_TIMEOUT_HELPER").is_none() {
        return;
    }
    thread::sleep(Duration::from_secs(10));
    fs::write(
        std::env::var_os("GITVEIL_TIMEOUT_MARKER").expect("marker path"),
        b"survived",
    )
    .expect("write orphan marker");
}

#[cfg(unix)]
#[test]
fn closed_runtime_executable_runs_while_cleanup_guard_is_alive() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let root = tempfile::tempdir().expect("runtime parent");
    let runtime = PrivateRuntime::open(root.path().join("gitveil")).expect("runtime");
    let executable = runtime
        .write_closed("executable-", b"#!/bin/sh\nexit 0\n")
        .expect("closed executable");
    fs::set_permissions(executable.path(), fs::Permissions::from_mode(0o700))
        .expect("executable permissions");
    assert!(
        Command::new(executable.path())
            .status()
            .expect("run")
            .success()
    );
    let path = executable.path().to_path_buf();
    drop(executable);
    assert!(!path.exists(), "closed runtime file was not removed");
}

#[cfg(unix)]
#[test]
fn runtime_permissions_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().expect("runtime parent");
    let runtime = PrivateRuntime::open(root.path().join("gitveil")).expect("runtime");
    assert_eq!(
        fs::metadata(runtime.root())
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let file = runtime.create("secret-", true).expect("runtime file");
    assert_eq!(
        fs::metadata(file.path())
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}
