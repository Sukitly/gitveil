//! Native post-quantum age identity generation, loading, and recipient derivation.
//!
//! Gitveil v2 generates and loads only hybrid post-quantum `mlkem768x25519`
//! identities (`AGE-SECRET-KEY-PQ-1...` / `age1pq1...`), completely in-process
//! without spawning external `age-keygen` binaries.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use age::secrecy::ExposeSecret;
use rustix::fs::{Mode, OFlags, RenameFlags, open, renameat_with};
use zeroize::Zeroize;

use crate::error::{ErrorCategory, GitveilError, Result};
use crate::recipient::AgeRecipient;

pub(crate) const IDENTITY_FILE_ENV: &str = "GITVEIL_IDENTITY_FILE";
const MAX_IDENTITY_FILE_BYTES: u64 = 1024 * 1024;

pub(crate) struct GeneratedIdentity {
    path: PathBuf,
    recipient: AgeRecipient,
    durability: PublishDurability,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublishDurability {
    Confirmed,
    Unconfirmed(io::ErrorKind),
}

impl GeneratedIdentity {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn recipient(&self) -> &AgeRecipient {
        &self.recipient
    }

    pub(crate) const fn durability(&self) -> PublishDurability {
        self.durability
    }
}

/// Generates one hybrid post-quantum (`mlkem768x25519`) age identity file at
/// the selected destination with mode `0600` and `0700` newly created parent
/// directories, refusing to replace any existing path.
pub(crate) fn generate(current: &Path, requested: Option<&Path>) -> Result<GeneratedIdentity> {
    let destination = resolve_selected_identity_file(current, requested)?;
    match fs::symlink_metadata(&destination) {
        Ok(_) => {
            return Err(GitveilError::configuration(format!(
                "identity path already exists: {}",
                destination.display()
            )));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(GitveilError::io(
                "inspect identity destination",
                Some(destination.clone()),
                &error,
            ));
        }
    }
    let parent = destination
        .parent()
        .ok_or_else(|| GitveilError::configuration("identity path has no parent directory"))?;
    ensure_parent(parent)?;

    let staging = tempfile::Builder::new()
        .prefix(".gitveil-identity-")
        .tempdir_in(parent)
        .map_err(|error| {
            GitveilError::io(
                "create private identity staging directory",
                Some(parent.to_path_buf()),
                &error,
            )
        })?;
    fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o700)).map_err(|error| {
        GitveilError::io(
            "secure identity staging directory",
            Some(staging.path().to_path_buf()),
            &error,
        )
    })?;

    let identity = age::pq::Identity::generate();
    let recipient = AgeRecipient::from_pq(&identity.to_public());
    let secret = identity.to_string();
    let mut rendered = format!(
        "# public key: {}\n{}\n",
        recipient.as_str(),
        secret.expose_secret()
    );

    let staged_path = staging.path().join("identity");
    let staged_secret = StagedSecret::new(staged_path.clone());
    let write_result = write_private_staged_file(&staged_path, rendered.as_bytes());
    rendered.zeroize();
    write_result?;

    let durability = publish_no_replace(&staged_path, &destination)?;
    drop(staged_secret);
    Ok(GeneratedIdentity {
        path: destination,
        recipient,
        durability,
    })
}

/// Derives the public post-quantum recipients from the selected identity file.
pub(crate) fn recipients(current: &Path, requested: Option<&Path>) -> Result<Vec<AgeRecipient>> {
    let identities = load_identities(current, requested)?;
    Ok(identities
        .iter()
        .map(|identity| AgeRecipient::from_pq(&identity.to_public()))
        .collect())
}

/// Loads all post-quantum identities from the selected identity file.
pub(crate) fn load_identities(
    current: &Path,
    requested: Option<&Path>,
) -> Result<Vec<age::pq::Identity>> {
    let path = resolve_selected_identity_file(current, requested)?;
    let file = open(
        &path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| {
        GitveilError::new(
            ErrorCategory::IdentityUnavailable,
            format!(
                "post-quantum identity file could not be opened at {}",
                path.display()
            ),
        )
    })?;
    let metadata = file
        .metadata()
        .map_err(|error| GitveilError::io("inspect identity file", Some(path.clone()), &error))?;
    if !metadata.is_file() {
        return Err(GitveilError::new(
            ErrorCategory::IdentityUnavailable,
            format!("identity path is not a regular file: {}", path.display()),
        ));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(GitveilError::new(
            ErrorCategory::IdentityUnavailable,
            format!(
                "identity file {} has overly permissive mode {mode:04o}; run `chmod 600 {}`",
                path.display(),
                path.display()
            ),
        ));
    }
    if metadata.len() > MAX_IDENTITY_FILE_BYTES {
        return Err(GitveilError::new(
            ErrorCategory::IdentityUnavailable,
            "identity file exceeds maximum supported size",
        ));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
    let mut reader = file;
    let read_result = reader.read_to_end(&mut bytes);
    if let Err(error) = read_result {
        bytes.zeroize();
        return Err(GitveilError::io("read identity file", Some(path), &error));
    }
    let parsed = parse_identity_bytes(&bytes);
    bytes.zeroize();
    parsed
}

/// Parses non-comment `AGE-SECRET-KEY-PQ-1...` lines from an identity file.
pub(crate) fn parse_identity_bytes(bytes: &[u8]) -> Result<Vec<age::pq::Identity>> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        GitveilError::new(
            ErrorCategory::IdentityUnavailable,
            "selected identity file is not valid UTF-8",
        )
    })?;
    let mut identities = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("AGE-SECRET-KEY-1") {
            return Err(GitveilError::new(
                ErrorCategory::IdentityUnavailable,
                "legacy pure-X25519 age identity is unsupported; generate a post-quantum identity with `gitveil identity generate`",
            ));
        }
        let identity: age::pq::Identity = trimmed.parse().map_err(|_| {
            GitveilError::new(
                ErrorCategory::IdentityUnavailable,
                "selected identity file contains an invalid post-quantum age identity",
            )
        })?;
        identities.push(identity);
    }
    if identities.is_empty() {
        return Err(GitveilError::new(
            ErrorCategory::IdentityUnavailable,
            "no post-quantum age identities found in the selected identity file",
        ));
    }
    Ok(identities)
}

fn write_private_staged_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let fd = open(
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|error| {
        GitveilError::new(
            ErrorCategory::Io,
            format!("create staged identity failed: {error}"),
        )
    })?;
    let mut file = File::from(fd);
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all())
        .map_err(|error| {
            GitveilError::io("write generated identity", Some(path.to_path_buf()), &error)
        })
}

fn resolve_selected_identity_file(current: &Path, requested: Option<&Path>) -> Result<PathBuf> {
    let selected = if let Some(path) = requested {
        path.to_path_buf()
    } else if let Some(path) = nonempty_environment_path(IDENTITY_FILE_ENV)? {
        path
    } else if let Some(config) = nonempty_environment_path("XDG_CONFIG_HOME")? {
        config.join("gitveil/identity.txt")
    } else {
        let home = nonempty_environment_path("HOME")?.ok_or_else(|| {
            GitveilError::configuration("HOME is unavailable; pass an explicit identity path")
        })?;
        #[cfg(target_os = "macos")]
        let path = home.join("Library/Application Support/gitveil/identity.txt");
        #[cfg(target_os = "linux")]
        let path = home.join(".config/gitveil/identity.txt");
        path
    };
    if selected.as_os_str().is_empty() {
        return Err(GitveilError::configuration("identity path cannot be empty"));
    }
    Ok(if selected.is_absolute() {
        selected
    } else {
        current.join(selected)
    })
}

fn nonempty_environment_path(name: &str) -> Result<Option<PathBuf>> {
    let Some(value) = std::env::var_os(name) else {
        return Ok(None);
    };
    if value.is_empty() {
        return Err(GitveilError::configuration(format!(
            "{name} cannot be empty"
        )));
    }
    Ok(Some(PathBuf::from(value)))
}

fn ensure_parent(parent: &Path) -> Result<()> {
    let mut missing = Vec::new();
    let mut cursor = parent;
    loop {
        match fs::symlink_metadata(cursor) {
            Ok(metadata) if metadata.is_dir() => break,
            Ok(_) => {
                return Err(GitveilError::configuration(format!(
                    "identity directory path is not a directory: {}",
                    cursor.display()
                )));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing.push(cursor.to_path_buf());
                cursor = cursor.parent().ok_or_else(|| {
                    GitveilError::configuration("identity directory has no existing ancestor")
                })?;
            }
            Err(error) => {
                return Err(GitveilError::io(
                    "inspect identity directory",
                    Some(cursor.to_path_buf()),
                    &error,
                ));
            }
        }
    }

    for directory in missing.into_iter().rev() {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&directory) {
            Ok(()) => {
                fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).map_err(
                    |error| {
                        GitveilError::io(
                            "secure created identity directory",
                            Some(directory.clone()),
                            &error,
                        )
                    },
                )?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let metadata = fs::symlink_metadata(&directory).map_err(|inspect_error| {
                    GitveilError::io(
                        "inspect concurrently created identity directory",
                        Some(directory.clone()),
                        &inspect_error,
                    )
                })?;
                if !metadata.is_dir() {
                    return Err(GitveilError::configuration(format!(
                        "identity directory path is not a directory: {}",
                        directory.display()
                    )));
                }
            }
            Err(error) => {
                return Err(GitveilError::io(
                    "create private identity directory",
                    Some(directory),
                    &error,
                ));
            }
        }
    }
    Ok(())
}

fn publish_no_replace(staged: &Path, destination: &Path) -> Result<PublishDurability> {
    publish_no_replace_with_sync(staged, destination, File::sync_all)
}

fn publish_no_replace_with_sync(
    staged: &Path,
    destination: &Path,
    sync_destination_directory: impl FnOnce(&File) -> io::Result<()>,
) -> Result<PublishDurability> {
    let staged_parent = staged.parent().ok_or_else(|| {
        GitveilError::configuration("staged identity path has no parent directory")
    })?;
    let staged_name = staged
        .file_name()
        .ok_or_else(|| GitveilError::configuration("staged identity path has no file name"))?;
    let destination_parent = destination
        .parent()
        .ok_or_else(|| GitveilError::configuration("identity path has no destination directory"))?;
    let destination_name = destination
        .file_name()
        .ok_or_else(|| GitveilError::configuration("identity path must name a destination file"))?;
    let staging_directory = File::open(staged_parent).map_err(|error| {
        GitveilError::io(
            "open identity staging directory",
            Some(staged_parent.to_path_buf()),
            &error,
        )
    })?;
    let destination_directory = File::open(destination_parent).map_err(|error| {
        GitveilError::io(
            "open identity destination directory",
            Some(destination_parent.to_path_buf()),
            &error,
        )
    })?;
    renameat_with(
        &staging_directory,
        staged_name,
        &destination_directory,
        destination_name,
        RenameFlags::NOREPLACE,
    )
    .map_err(|error| {
        if error == rustix::io::Errno::EXIST {
            GitveilError::configuration(format!(
                "identity path already exists: {}",
                destination.display()
            ))
        } else {
            GitveilError::new(
                ErrorCategory::Io,
                format!(
                    "publish generated identity at {} failed: {error}",
                    destination.display()
                ),
            )
        }
    })?;
    Ok(match sync_destination_directory(&destination_directory) {
        Ok(()) => PublishDurability::Confirmed,
        Err(error) => PublishDurability::Unconfirmed(error.kind()),
    })
}

struct StagedSecret {
    path: PathBuf,
}

impl StagedSecret {
    const fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for StagedSecret {
    fn drop(&mut self) {
        let Ok(path_metadata) = fs::symlink_metadata(&self.path) else {
            return;
        };
        if !path_metadata.is_file()
            || path_metadata.file_type().is_symlink()
            || path_metadata.nlink() != 1
        {
            return;
        }
        if fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600)).is_err() {
            return;
        }
        let Ok(mut file) = open(
            &self.path,
            OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map(File::from) else {
            return;
        };
        let Ok(metadata) = file.metadata() else {
            return;
        };
        if !metadata.is_file() || metadata.nlink() != 1 {
            return;
        }
        crate::confine::wipe_open_file(&mut file);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::path::Path;

    use crate::error::ErrorCategory;

    use super::{
        PublishDurability, parse_identity_bytes, publish_no_replace_with_sync,
        resolve_selected_identity_file,
    };

    #[test]
    fn explicit_relative_identity_paths_are_resolved_from_the_current_directory() {
        assert_eq!(
            resolve_selected_identity_file(
                Path::new("/work"),
                Some(Path::new("credentials/identity.txt"))
            )
            .expect("identity path"),
            Path::new("/work/credentials/identity.txt")
        );
    }

    #[test]
    fn rejects_legacy_x25519_secret_keys_and_empty_files() {
        let legacy =
            b"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n";
        let Err(err) = parse_identity_bytes(legacy) else {
            panic!("legacy secret key rejected");
        };
        assert_eq!(err.category(), ErrorCategory::IdentityUnavailable);

        let empty = b"# only comments\n\n";
        let Err(err) = parse_identity_bytes(empty) else {
            panic!("empty file rejected");
        };
        assert_eq!(err.category(), ErrorCategory::IdentityUnavailable);
    }

    #[test]
    fn a_directory_sync_failure_is_a_committed_publication_outcome() {
        let root = tempfile::tempdir().expect("publication fixture");
        let staging = root.path().join("staging");
        fs::create_dir(&staging).expect("staging directory");
        let staged = staging.join("generated-identity");
        fs::write(&staged, b"private identity canary").expect("staged identity");
        let destination = root.path().join("published-identity");

        let durability = publish_no_replace_with_sync(&staged, &destination, |_| {
            Err(io::Error::other("injected directory sync failure"))
        })
        .expect("rename commits before directory sync");

        assert_eq!(
            durability,
            PublishDurability::Unconfirmed(io::ErrorKind::Other)
        );
        assert_eq!(
            fs::read(&destination).expect("published identity"),
            b"private identity canary"
        );
        assert!(!staged.exists());
    }
}
