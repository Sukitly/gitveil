//! Platform path confinement: descriptor-relative access that keeps managed
//! paths inside the workspace root without following symlinks, plus shared
//! atomic publication and secret-file wiping primitives.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use crate::error::{GitveilError, Result};
use crate::path::ManagedPath;

/// Validates that every existing component of `path` under `root` is a
/// regular directory or file reached without following symlinks, and that no
/// submodule boundary is crossed. Missing components are allowed so targets
/// can be created afterwards.
#[cfg(unix)]
pub(crate) fn validate_managed_path(root: &Path, path: &ManagedPath) -> Result<()> {
    let _ = open_existing(root, path)?;
    Ok(())
}

/// Opens an existing managed leaf through descriptor-relative traversal.
///
/// Returns `None` when any component is missing. Every opened component uses
/// `NOFOLLOW`; callers can therefore read metadata/content or change mode on
/// the returned descriptor without a validation-to-use symlink race.
#[cfg(unix)]
pub(crate) fn open_existing(root: &Path, path: &ManagedPath) -> Result<Option<File>> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, openat, statat};

    let root_fd = File::open(root).map_err(|error| {
        GitveilError::io("open workspace root", Some(root.to_path_buf()), &error)
    })?;
    let mut current = openat(
        &root_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|error| {
        GitveilError::path(path, &format!("could not open workspace root: {error}"))
    })?;
    let components = path.as_path().components().collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        let Component::Normal(component) = component else {
            return Err(GitveilError::path(path, "path is not normalized"));
        };
        let leaf = index + 1 == components.len();
        let flags = if leaf {
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK
        } else {
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW
        };
        let opened = match openat(&current, *component, flags, Mode::empty()) {
            Ok(opened) => opened,
            Err(error) if error == rustix::io::Errno::NOENT => return Ok(None),
            Err(error) => {
                return Err(GitveilError::path(
                    path,
                    &format!("component cannot be opened without following links: {error}"),
                ));
            }
        };
        let stat = fstat(&opened).map_err(|error| {
            GitveilError::path(path, &format!("component metadata is unavailable: {error}"))
        })?;
        let file_type = FileType::from_raw_mode(stat.st_mode);
        if leaf {
            if !file_type.is_file() {
                return Err(GitveilError::path(
                    path,
                    "managed leaf is not a regular file",
                ));
            }
            return Ok(Some(File::from(opened)));
        }
        if !file_type.is_dir() {
            return Err(GitveilError::path(
                path,
                "managed parent is not a directory",
            ));
        }
        match statat(&opened, ".git", AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => {
                return Err(GitveilError::path(
                    path,
                    "submodule boundary is not allowed",
                ));
            }
            Err(error) if error == rustix::io::Errno::NOENT => {}
            Err(error) => {
                return Err(GitveilError::path(
                    path,
                    &format!("could not inspect submodule boundary: {error}"),
                ));
            }
        }
        current = opened;
    }
    Ok(None)
}

/// Reads an existing managed file directly through its confined descriptor,
/// eliminating any TOCTOU window between path validation and content reading.
#[cfg(unix)]
pub(crate) fn read_existing(
    root: &Path,
    path: &ManagedPath,
    operation: &'static str,
) -> Result<Option<Vec<u8>>> {
    let Some(mut file) = open_existing(root, path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| GitveilError::io(operation, Some(path.join_to(root)), &error))?;
    Ok(Some(bytes))
}

/// Returns the permission bits (`mode & 0o777`) of an existing managed file
/// through its confined descriptor.
#[cfg(unix)]
pub(crate) fn file_mode(root: &Path, path: &ManagedPath) -> Result<Option<u32>> {
    let Some(file) = open_existing(root, path)? else {
        return Ok(None);
    };
    file.metadata()
        .map(|metadata| Some(metadata.permissions().mode() & 0o777))
        .map_err(|error| {
            GitveilError::io(
                "read repository file metadata",
                Some(path.join_to(root)),
                &error,
            )
        })
}

/// Syncs a directory descriptor to make renames and unlinks durable.
pub(crate) fn sync_directory(directory: &Path) -> Result<()> {
    File::open(directory)
        .and_then(|file| file.sync_all())
        .map_err(|error| {
            GitveilError::io(
                "sync repository directory",
                Some(PathBuf::from(directory)),
                &error,
            )
        })
}

/// Atomically writes a managed workspace file with explicit permissions,
/// file sync, and parent directory sync.
#[cfg(unix)]
pub(crate) fn write_atomic(
    root: &Path,
    path: &ManagedPath,
    bytes: &[u8],
    mode: u32,
    replace: bool,
) -> Result<()> {
    write_atomic_with_hooks(root, path, bytes, mode, replace, || Ok(()), || Ok(()))
}

/// Atomically writes a managed workspace file with optional fault-injection
/// hooks before persistence and before parent directory sync.
#[cfg(unix)]
pub(crate) fn write_atomic_with_hooks(
    root: &Path,
    path: &ManagedPath,
    bytes: &[u8],
    mode: u32,
    replace: bool,
    before_persist: impl FnOnce() -> Result<()>,
    before_dir_sync: impl FnOnce() -> Result<()>,
) -> Result<()> {
    validate_managed_path(root, path)?;
    let target = path.join_to(root);
    let parent = target
        .parent()
        .ok_or_else(|| GitveilError::configuration("repository path has no parent"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|error| {
        GitveilError::io(
            "create workspace replacement",
            Some(parent.to_path_buf()),
            &error,
        )
    })?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))
        .and_then(|()| temporary.write_all(bytes))
        .and_then(|()| temporary.as_file_mut().sync_all())
        .map_err(|error| GitveilError::io("write workspace file", Some(target.clone()), &error))?;
    before_persist()?;
    if replace {
        temporary.persist(&target).map_err(|error| {
            GitveilError::io("replace workspace file", Some(target.clone()), &error.error)
        })?;
    } else {
        temporary.persist_noclobber(&target).map_err(|error| {
            if error.error.kind() == std::io::ErrorKind::AlreadyExists {
                GitveilError::configuration(format!(
                    "{path} already exists; init never replaces a manifest"
                ))
            } else {
                GitveilError::io("create workspace file", Some(target.clone()), &error.error)
            }
        })?;
    }
    before_dir_sync()?;
    sync_directory(parent)?;
    Ok(())
}

/// Best-effort in-place zeroing of an open regular file before unlink.
pub(crate) fn wipe_open_file(file: &mut File) {
    let Ok(metadata) = file.metadata() else {
        return;
    };
    let remaining = metadata.len();
    if file.seek(SeekFrom::Start(0)).is_err() {
        return;
    }
    let zeros = [0_u8; 8192];
    let mut written = 0_u64;
    while written < remaining {
        let Ok(count) = usize::try_from((remaining - written).min(zeros.len() as u64)) else {
            break;
        };
        if file.write_all(&zeros[..count]).is_err() {
            break;
        }
        written += count as u64;
    }
    let _ = file.sync_all();
}
