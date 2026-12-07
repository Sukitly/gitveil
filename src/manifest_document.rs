//! Safe read-modify-republish of repository configuration documents.
//!
//! Both configuration-mutation features (`configure` for `init`/`add`,
//! `recipients` for authorization changes) share this boundary: root-only
//! repository discovery, manifest loading that retains the original bytes
//! and mode for freshness checks, canonical serialization, and atomic
//! publication that never overwrites a concurrently changed document.

use std::fs;
use std::path::Path;

use crate::confine;
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::git::{Repository, RepositoryDiscoveryError};
use crate::manifest::{MANIFEST_FILE_NAME, Manifest};
use crate::path::ManagedPath;
use crate::recipient::PolicyName;

pub(crate) const DEFAULT_MODE: u32 = 0o644;

/// Injection point identifiers for publication fault tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublicationPoint {
    BeforePersist,
    BeforeDirectorySync,
}

pub(crate) trait PublicationFault {
    fn check(&self, _path: &ManagedPath, _point: PublicationPoint) -> Result<()> {
        Ok(())
    }
}

pub(crate) struct NoPublicationFault;

impl PublicationFault for NoPublicationFault {}

/// A loaded manifest document: parsed content plus the original bytes and
/// mode needed to republish it without clobbering concurrent writes.
pub(crate) struct ManifestPreparation {
    path: ManagedPath,
    original: Vec<u8>,
    mode: u32,
}

impl ManifestPreparation {
    pub(crate) const fn new(path: ManagedPath, original: Vec<u8>, mode: u32) -> Self {
        Self {
            path,
            original,
            mode,
        }
    }

    pub(crate) fn path(&self) -> &ManagedPath {
        &self.path
    }

    pub(crate) const fn mode(&self) -> u32 {
        self.mode
    }

    /// Whether the document on disk still carries the loaded bytes.
    pub(crate) fn is_fresh(&self, root: &Path) -> Result<bool> {
        Ok(read_optional(root, &self.path)?.as_deref() == Some(self.original.as_slice()))
    }
}

pub(crate) fn load_manifest(root: &Path) -> Result<(ManifestPreparation, Manifest)> {
    let path = ManagedPath::new(MANIFEST_FILE_NAME)
        .map_err(|error| GitveilError::configuration(error.to_string()))?;
    let bytes = read_optional(root, &path)?.ok_or_else(|| {
        GitveilError::configuration(format!(
            "{MANIFEST_FILE_NAME} not found at the repository root; run gitveil init first"
        ))
    })?;
    let manifest =
        Manifest::parse(&bytes).map_err(|error| GitveilError::configuration(error.to_string()))?;
    let mode = file_mode(root, &path)?.unwrap_or(DEFAULT_MODE);
    Ok((ManifestPreparation::new(path, bytes, mode), manifest))
}

pub(crate) fn serialize_manifest(manifest: &Manifest) -> Result<Vec<u8>> {
    manifest.to_json_bytes().map_err(|_| {
        GitveilError::new(
            ErrorCategory::Integrity,
            "Gitveil manifest writer violated its internal reader contract",
        )
    })
}

/// Publishes a manifest candidate atomically, refusing when the document
/// changed since it was loaded.
pub(crate) fn publish_if_fresh(
    root: &Path,
    preparation: &ManifestPreparation,
    candidate: &[u8],
    command: &str,
) -> Result<()> {
    if !preparation.is_fresh(root)? {
        return Err(GitveilError::new(
            ErrorCategory::Concurrency,
            format!("{MANIFEST_FILE_NAME} changed while {command} was running; retry"),
        ));
    }
    write_atomic(root, &preparation.path, candidate, preparation.mode, true)
}

pub(crate) fn select_recipient_policy(
    manifest: &Manifest,
    requested: Option<&str>,
    flag: &str,
) -> Result<PolicyName> {
    if let Some(requested) = requested {
        let requested = PolicyName::new(requested)
            .map_err(|error| GitveilError::configuration(error.to_string()))?;
        if manifest.recipient_policy(&requested).is_none() {
            return Err(GitveilError::configuration(format!(
                "recipient policy {requested} is not declared in {MANIFEST_FILE_NAME}"
            )));
        }
        return Ok(requested);
    }
    if let Some(only) = manifest.only_policy_name() {
        return Ok(only.clone());
    }
    let names = manifest
        .policy_names()
        .into_iter()
        .map(PolicyName::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if names.is_empty() {
        Err(GitveilError::configuration(format!(
            "{MANIFEST_FILE_NAME} has no recipient policy; declare one before adding files"
        )))
    } else {
        Err(GitveilError::configuration(format!(
            "multiple recipient policies are declared ({names}); pass {flag}"
        )))
    }
}

/// Root-only repository discovery for configuration-mutation commands.
pub(crate) fn mutation_repository(current: &Path) -> Result<Repository> {
    let repository = match Repository::discover(current) {
        Ok(repository) => repository,
        Err(RepositoryDiscoveryError::NotRepository) => {
            if fs::symlink_metadata(current.join(".git")).is_ok() {
                return Err(GitveilError::new(
                    ErrorCategory::Process,
                    "Git repository metadata exists but could not be read",
                ));
            }
            return Err(GitveilError::configuration(
                "no Git repository metadata found in the current directory; run this command from a Git repository root",
            ));
        }
        Err(RepositoryDiscoveryError::Failure(error)) => return Err(error),
    };
    let current = current.canonicalize().map_err(|error| {
        GitveilError::io(
            "resolve current directory",
            Some(current.to_path_buf()),
            &error,
        )
    })?;
    let root = repository.root().canonicalize().map_err(|error| {
        GitveilError::io(
            "resolve Git repository root",
            Some(repository.root().to_path_buf()),
            &error,
        )
    })?;
    if current != root {
        return Err(GitveilError::configuration(format!(
            "configuration commands must be run from the Git repository root: {}",
            root.display()
        )));
    }
    let marker = root.join(".git");
    let metadata = fs::symlink_metadata(&marker).map_err(|_| {
        GitveilError::configuration(
            "no Git repository metadata found in the current directory; expected .git",
        )
    })?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() || !(file_type.is_file() || file_type.is_dir()) {
        return Err(GitveilError::configuration(
            "Git repository metadata .git must be a regular file or directory",
        ));
    }
    repository.ensure_supported_version()?;
    Ok(repository)
}

pub(crate) fn read_optional(root: &Path, path: &ManagedPath) -> Result<Option<Vec<u8>>> {
    confine::read_existing(root, path, "read repository configuration")
}

pub(crate) fn file_mode(root: &Path, path: &ManagedPath) -> Result<Option<u32>> {
    confine::file_mode(root, path)
}

pub(crate) fn write_atomic(
    root: &Path,
    path: &ManagedPath,
    bytes: &[u8],
    mode: u32,
    replace: bool,
) -> Result<()> {
    write_atomic_with_fault(root, path, bytes, mode, replace, &NoPublicationFault)
}

pub(crate) fn write_atomic_with_fault<F: PublicationFault>(
    root: &Path,
    path: &ManagedPath,
    bytes: &[u8],
    mode: u32,
    replace: bool,
    fault: &F,
) -> Result<()> {
    confine::write_atomic_with_hooks(
        root,
        path,
        bytes,
        mode,
        replace,
        || fault.check(path, PublicationPoint::BeforePersist),
        || fault.check(path, PublicationPoint::BeforeDirectorySync),
    )
}

pub(crate) fn sync_directory(directory: &Path) -> Result<()> {
    confine::sync_directory(directory)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use crate::error::ErrorCategory;

    use super::{load_manifest, publish_if_fresh};

    const RECIPIENT: &str = "age1pq1x34nzsvr0rxjsgdn8zgyhfe8j7ceq5r9rdelkjuh3y235jzxshfg87pzf5zrqtzdxz95paef6caq5aapdmwjjqpjfdyxnzr2zampc3uxy0dg4z2n2gm9su72p0pc3u0jvev55l694v78snxg3yzvcl7yda0eyytqj6a0ec477lnhcy5hzpz4zq3pxanve4cn62gqj3pjy5lqj9c6kyj4v2z8alktn8zh99970x79gjkv7522hv9kfz35zsnxhsx8wwtmu9cy3ftzjgwcp4sshn3llnylnpdsyz5jm72vefv4x5vfwytrefxg4wq3mv42wcrvkj742479zrxzpvp2p3e9fed9f0739vcu80r7ma28qfhnvlv4gfzel9q654dj3zmuvvz893azhxdvs9fxd0r7jzchzcfcs5mkyyjxhw0n2z6dvp9yn9qfdp29h0azxqyjw6v7fhyuzj7zel0uq6j9rd7wgrpz7mf5dnj43jwsgvrc8qcnhy7tu6dkdujuxzkp9xj43xe8h92ktre2a3u3s8mm5mrp9nr9pwkgtz4mdlq9hgn4fps4k57ff6wddn2fy23t47sm20r8km8sd2pcyyafnet8f0dajsrlyjeah4n3mssr6aseevuuskdvq5lzguyvpgwpta742c6698vgutzqgny8usfg0w2he7kq5vyxjd0f9hqg8xk26y9e4th0gezq92q4cpp5p2y9hf5f2cje5l0c3sa3a2qxmm38pxxvhxh99yzmfz0zk7r2s64nnwjhkfgfr3gf8xnmppcgmaykvh5sh6g7vk9790rf8ws0axmr2t7z8aae5fq2029uvcn2ghgt4fu4wgwdc0k0cz52qkvwmuzj8p8k5jgf3xzk5zmrkavjekjrpeq408xz3zxazwkc6tyfmhayrkfpjhwtz5mp8j8guqe43k2q6m2kte03vrw27y3wmqyu5etmt9dnkwcnnpmu9gz9dekfhdevf42ucshphnrk38ra6hx8w5f8q5ru0xdhrjxmwqf6cused7zc5xvq43r0zscjglpwlptpwydhqw64xz7ptjdyeyzpq2zkxtmzg29gzjpvzva4d3l0cenn9xs297wf4y4ukwrunf57xj6pm7nvrkwvtrt8hwcmgv8x7ajw7258ugf9wvkmk4052ekg87tw5vnx8nq2swyzv77v8yqlwsenvamr0zssknwts8rrhfuwj7ykysnq9jxy0uv3kuyt22djszjdtvpz6d0s0kwh8ryynddzud92emeyvvyqktd0jtj7rvvg5gch25v8smlvny3kvn5gagyz475ze2y6q466xqmz2n3hs77lddeqyta2nch5k2u5yacuk9ywnwfdzvyejnucz724hj77hrrmakm7pr3kxsrxq22ejexlud9fy2kdqmkg5yncz7jm5wv2qjk5w5kvcpqsry2yqffh2la52dxfjkjq5rzhjzeyn6dupn0qwtyv7s4lwg3xdarsdlwe2y3tujy480y7z39q259fzx6jhd2j0f5hagqpcpees7hzc2yrk5cy788uk3s7qvp5cpepx24gvws3m2g433exgwppnkjscec8qu4y9z9r7vccexjcjaen42245lmgmxmuavg9alej92322gvvyy2t6267v09ch64y0m53jff0vjj96s0ypk60hr3jw4myd6m5hpn3xjstx7tl2szhpr5qe8jj08ydjc4wy2rch2fhuy3pdfjax5awe9j99ly5hkntzz9fe5zatgjvzdd0kgtxs25njnajyf6ssekp7gelxquusn4pt25czh3scj68kq79wdn5tgm6yvm9nzavrg043x3msnygf8dweknw5jmqd0uvny6ttsn09508k0c55zfnegrm9efhxpfqdkmhh6gjtqmwze9pyyzk3tlhl53k2ykx3qheyty7saeq0d3fzv49zc0k";

    fn manifest_bytes(policy: &str) -> Vec<u8> {
        format!(
            r#"{{
              "version": 2,
              "recipientPolicies": {{ "{policy}": {{ "age": ["{RECIPIENT}"] }} }},
              "files": []
            }}"#
        )
        .into_bytes()
    }

    #[test]
    fn publication_refuses_a_concurrently_changed_manifest_and_preserves_it() {
        let root = tempfile::tempdir().expect("repository root");
        fs::write(root.path().join(".gitveilrc.json"), manifest_bytes("team"))
            .expect("write manifest");
        let (preparation, _) = load_manifest(root.path()).expect("load manifest");

        // A concurrent writer replaces the document after it was loaded.
        let concurrent = manifest_bytes("other");
        fs::write(root.path().join(".gitveilrc.json"), &concurrent).expect("concurrent write");

        let error = publish_if_fresh(root.path(), &preparation, b"candidate", "gitveil recipient")
            .expect_err("stale publication must be refused");
        assert_eq!(error.category(), ErrorCategory::Concurrency);
        assert_eq!(
            fs::read(root.path().join(".gitveilrc.json")).expect("manifest"),
            concurrent,
            "the concurrent write must be preserved"
        );

        // With a fresh document the same candidate publishes.
        fs::write(root.path().join(".gitveilrc.json"), manifest_bytes("team"))
            .expect("restore manifest");
        let (preparation, _) = load_manifest(root.path()).expect("reload manifest");
        publish_if_fresh(
            root.path(),
            &preparation,
            &manifest_bytes("team"),
            "gitveil recipient",
        )
        .expect("fresh publication succeeds");
    }
}
