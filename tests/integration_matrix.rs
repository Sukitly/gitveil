//! Exhaustive collaboration scenario matrix.
//!
//! Every test drives the real `gitveil` binary across two isolated clones of
//! an ephemeral repository: a remote author commits one change while the
//! local clone holds one unsealed or committed change, and the local clone
//! then runs `open`, `resolve`, or `seal`. Each scenario checks the
//! user-visible invariants instead of implementation details:
//!
//! - no local or remote change is silently lost or reverted;
//! - genuine concurrent edits are reported as conflicts, and only those;
//! - `status` and `diff` agree, and `status` never reports `clean` while the
//!   plaintext differs from the ciphertext;
//! - sealed results reopen byte-for-byte in a fresh clone;
//! - `verify` passes and no plaintext value or comment canary reaches any
//!   Git object, and the plaintext stays ignored by Git.

pub mod support;

use std::cell::Cell;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use indexmap::IndexMap;
use tempfile::TempDir;

use support::{command_output, generate_age_identity};

// ------------------------------------------------------------------ model --

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Dotenv,
    Yaml,
    Toml,
    Json,
}

impl Format {
    const fn file(self) -> &'static str {
        match self {
            Self::Dotenv => ".env",
            Self::Yaml => "settings.yaml",
            Self::Toml => "settings.toml",
            Self::Json => "settings.json",
        }
    }

    const fn has_comments(self) -> bool {
        !matches!(self, Self::Json)
    }

    fn render(self, model: &Model) -> String {
        if self == Self::Json {
            let map = model
                .values
                .iter()
                .map(|(key, value)| (key.clone(), serde_json::Value::String(value.clone())))
                .collect::<serde_json::Map<_, _>>();
            let mut text = serde_json::to_string_pretty(&serde_json::Value::Object(map))
                .expect("render JSON model");
            text.push('\n');
            return text;
        }
        let mut text = String::new();
        if let Some(comment) = &model.comment {
            text.push_str("# ");
            text.push_str(comment);
            // A blank line marks a file-level header comment rather than a
            // comment attached to the first key.
            text.push_str("\n\n");
        }
        for (key, value) in &model.values {
            let line = match self {
                Self::Dotenv => format!("{key}={value}\n"),
                Self::Yaml => format!("{key}: {value}\n"),
                Self::Toml | Self::Json => format!("{key} = \"{value}\"\n"),
            };
            text.push_str(&line);
        }
        text
    }

    fn parse(self, text: &str) -> Result<Parsed, String> {
        let comments = text
            .lines()
            .filter_map(|line| line.strip_prefix('#'))
            .map(|comment| comment.trim().to_owned())
            .collect();
        let values = match self {
            Self::Dotenv => parse_dotenv(text)?,
            Self::Yaml => parse_yaml(text)?,
            Self::Toml => parse_toml(text)?,
            Self::Json => parse_json(text)?,
        };
        Ok(Parsed { values, comments })
    }
}

fn parse_dotenv(text: &str) -> Result<IndexMap<String, String>, String> {
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            line.split_once('=')
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .ok_or_else(|| format!("unparsable dotenv line {line:?}"))
        })
        .collect()
}

fn parse_yaml(text: &str) -> Result<IndexMap<String, String>, String> {
    let value: yaml_serde::Value = yaml_serde::from_str(text).map_err(|error| error.to_string())?;
    match value {
        yaml_serde::Value::Null => Ok(IndexMap::new()),
        yaml_serde::Value::Mapping(mapping) => mapping
            .iter()
            .map(|(key, value)| match (key.as_str(), value.as_str()) {
                (Some(key), Some(value)) => Ok((key.to_owned(), value.to_owned())),
                _ => Err("non-string YAML entry".to_owned()),
            })
            .collect(),
        _ => Err("YAML root is not a mapping".to_owned()),
    }
}

fn parse_toml(text: &str) -> Result<IndexMap<String, String>, String> {
    let document: toml_edit::DocumentMut = text.parse().map_err(|error| format!("{error}"))?;
    document
        .iter()
        .map(|(key, item)| {
            item.as_str()
                .map(|value| (key.to_owned(), value.to_owned()))
                .ok_or_else(|| format!("non-string TOML entry {key}"))
        })
        .collect()
}

fn parse_json(text: &str) -> Result<IndexMap<String, String>, String> {
    let map: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(text).map_err(|error| error.to_string())?;
    map.iter()
        .map(|(key, value)| {
            value
                .as_str()
                .map(|value| (key.clone(), value.to_owned()))
                .ok_or_else(|| format!("non-string JSON entry {key}"))
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Model {
    comment: Option<String>,
    values: IndexMap<String, String>,
}

struct Parsed {
    values: IndexMap<String, String>,
    comments: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edit {
    Keep,
    ValueA,
    ValueC,
    Comment,
    AddKey,
    DeleteA,
    DeleteB,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Local,
    Remote,
}

impl Side {
    const fn label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
        }
    }

    const fn added_key(self) -> &'static str {
        match self {
            Self::Local => "l",
            Self::Remote => "r",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalOp {
    Keep,
    ValueA,
    ValueC,
    Comment,
    AddKey,
    DeleteB,
    DeletePlaintext,
}

impl LocalOp {
    const fn edit(self) -> Edit {
        match self {
            Self::Keep | Self::DeletePlaintext => Edit::Keep,
            Self::ValueA => Edit::ValueA,
            Self::ValueC => Edit::ValueC,
            Self::Comment => Edit::Comment,
            Self::AddKey => Edit::AddKey,
            Self::DeleteB => Edit::DeleteB,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteOp {
    Keep,
    ValueA,
    ValueC,
    Comment,
    AddKey,
    DeleteA,
    GrantRecipient,
    RotateDataKey,
}

const REMOTE_OPS: [RemoteOp; 8] = [
    RemoteOp::Keep,
    RemoteOp::ValueA,
    RemoteOp::ValueC,
    RemoteOp::Comment,
    RemoteOp::AddKey,
    RemoteOp::DeleteA,
    RemoteOp::GrantRecipient,
    RemoteOp::RotateDataKey,
];

impl RemoteOp {
    const fn edit(self) -> Edit {
        match self {
            Self::Keep | Self::GrantRecipient | Self::RotateDataKey => Edit::Keep,
            Self::ValueA => Edit::ValueA,
            Self::ValueC => Edit::ValueC,
            Self::Comment => Edit::Comment,
            Self::AddKey => Edit::AddKey,
            Self::DeleteA => Edit::DeleteA,
        }
    }
}

fn base_model(format: Format, token: &str) -> Model {
    Model {
        comment: format.has_comments().then(|| format!("note-base-{token}")),
        values: ["a", "b", "c"]
            .into_iter()
            .map(|key| (key.to_owned(), format!("base-{key}-{token}")))
            .collect(),
    }
}

/// Applies one edit; `None` means the edit does not apply to the format.
fn apply(model: &Model, edit: Edit, side: Side, token: &str) -> Option<Model> {
    let mut next = model.clone();
    let label = side.label();
    match edit {
        Edit::Keep => {}
        Edit::ValueA => {
            next.values
                .insert("a".to_owned(), format!("{label}-a-{token}"));
        }
        Edit::ValueC => {
            next.values
                .insert("c".to_owned(), format!("{label}-c-{token}"));
        }
        Edit::Comment => {
            next.comment.as_ref()?;
            next.comment = Some(format!("note-{label}-{token}"));
        }
        Edit::AddKey => {
            let key = side.added_key();
            next.values
                .insert(key.to_owned(), format!("{label}-{key}-{token}"));
        }
        Edit::DeleteA => {
            next.values.shift_remove("a");
        }
        Edit::DeleteB => {
            next.values.shift_remove("b");
        }
    }
    Some(next)
}

struct Expectation {
    model: Model,
    conflicts: Vec<String>,
    comment_conflict: bool,
}

impl Expectation {
    fn has_conflict(&self) -> bool {
        !self.conflicts.is_empty() || self.comment_conflict
    }
}

fn merge_field<T: Clone + PartialEq>(base: &T, local: &T, remote: &T) -> (T, bool) {
    if local == remote || remote == base {
        (local.clone(), false)
    } else if local == base {
        (remote.clone(), false)
    } else {
        (local.clone(), true)
    }
}

/// Three-way expectation; conflicting units keep the local side.
fn three_way(base: &Model, local: &Model, remote: &Model) -> Expectation {
    let mut keys = local.values.keys().cloned().collect::<Vec<_>>();
    keys.extend(
        remote
            .values
            .keys()
            .filter(|key| !local.values.contains_key(*key))
            .cloned(),
    );
    let mut values = IndexMap::new();
    let mut conflicts = Vec::new();
    for key in keys {
        let (merged, conflict) = merge_field(
            &base.values.get(&key).cloned(),
            &local.values.get(&key).cloned(),
            &remote.values.get(&key).cloned(),
        );
        if conflict {
            conflicts.push(key.clone());
        }
        if let Some(value) = merged {
            values.insert(key, value);
        }
    }
    let (comment, comment_conflict) = merge_field(&base.comment, &local.comment, &remote.comment);
    Expectation {
        model: Model { comment, values },
        conflicts,
        comment_conflict,
    }
}

/// Compares a rendered document with the expected model, skipping
/// conflicted keys and, when requested, the comment.
fn compare(
    format: Format,
    text: &str,
    expected: &Expectation,
    check_comment: bool,
    stage: &str,
    violations: &mut Vec<String>,
) {
    let parsed = match format.parse(text) {
        Ok(parsed) => parsed,
        Err(error) => {
            violations.push(format!("{stage}: plaintext does not parse: {error}"));
            return;
        }
    };
    let mut keys = parsed.values.keys().cloned().collect::<Vec<_>>();
    keys.extend(
        expected
            .model
            .values
            .keys()
            .filter(|key| !parsed.values.contains_key(*key))
            .cloned(),
    );
    for key in keys {
        if expected.conflicts.contains(&key) {
            continue;
        }
        let actual = parsed.values.get(&key);
        let wanted = expected.model.values.get(&key);
        if actual != wanted {
            violations.push(format!(
                "{stage}: key {key} is {actual:?}, expected {wanted:?}"
            ));
        }
    }
    if check_comment && !expected.comment_conflict {
        let wanted = expected.model.comment.iter().cloned().collect::<Vec<_>>();
        if parsed.comments != wanted {
            violations.push(format!(
                "{stage}: comments are {:?}, expected {wanted:?}",
                parsed.comments
            ));
        }
    }
}

fn strip_conflict_regions(text: &str) -> String {
    let mut kept = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with("<<<<<<<") {
            inside = true;
        } else if line.starts_with(">>>>>>>") {
            inside = false;
        } else if !inside {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept
}

// -------------------------------------------------------------------- lab --

/// One isolated workspace with its own HOME, Git configuration, and two
/// generated post-quantum identities.
struct Lab {
    dir: TempDir,
    home: PathBuf,
    identity: PathBuf,
    recipient: String,
    second_recipient: String,
    binary: PathBuf,
    token: String,
    scenarios: Cell<usize>,
}

struct Pair {
    origin: PathBuf,
    local: PathBuf,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("matrix workspace");
        let home = dir.path().join("home");
        let credentials = dir.path().join("credentials");
        for directory in [&home, &credentials] {
            fs::create_dir(directory).expect("create isolated directory");
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
                .expect("secure isolated directory");
        }
        fs::write(
            home.join("gitconfig"),
            "[gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n[user]\n\tname = Gitveil Test\n\
             \temail = gitveil@example.invalid\n[init]\n\tdefaultBranch = main\n\
             [pull]\n\trebase = false\n[advice]\n\tdetachedHead = false\n",
        )
        .expect("isolated global Git config");
        let identity = credentials.join("identity.txt");
        let recipient = generate_age_identity(&identity);
        let second_recipient = generate_age_identity(&credentials.join("second.txt"));
        Self {
            dir,
            home,
            identity,
            recipient,
            second_recipient,
            binary: assert_cmd::cargo::cargo_bin!("gitveil").to_path_buf(),
            token: format!("gv{:016x}", rand::random::<u64>()),
            scenarios: Cell::new(0),
        }
    }

    fn command(&self, program: impl AsRef<std::ffi::OsStr>, cwd: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(cwd)
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("xdg"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.home.join("gitconfig"))
            .env("GITVEIL_IDENTITY_FILE", &self.identity);
        command
    }

    fn gitveil(&self, cwd: &Path, args: &[&str]) -> Output {
        command_output(self.command(&self.binary, cwd).args(args))
    }

    fn git(&self, cwd: &Path, args: &[&str]) -> Output {
        command_output(self.command("git", cwd).args(args))
    }

    fn git_ok(&self, cwd: &Path, args: &[&str]) {
        let output = self.git(cwd, args);
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn gitveil_ok(&self, cwd: &Path, args: &[&str]) {
        let output = self.gitveil(cwd, args);
        assert!(
            output.status.success(),
            "gitveil {args:?} failed: {}",
            text(&output)
        );
    }

    /// Creates an origin repository holding the sealed base document and a
    /// local clone whose plaintext was opened from it.
    fn pair(&self, format: Format) -> Pair {
        let index = self.scenarios.get();
        self.scenarios.set(index + 1);
        let dir = self.dir.path().join(format!("scenario-{index}"));
        fs::create_dir(&dir).expect("scenario directory");
        let origin = dir.join("origin");
        let local = dir.join("local");
        self.git_ok(&dir, &["init", "-q", "origin"]);
        self.gitveil_ok(
            &origin,
            &["init", "--policy", "team", "--recipient", &self.recipient],
        );
        self.gitveil_ok(&origin, &["add", format.file()]);
        write_plaintext(&origin, format, Some(&base_model(format, &self.token)));
        self.gitveil_ok(&origin, &["seal"]);
        self.git_ok(&origin, &["add", "-A"]);
        self.git_ok(&origin, &["commit", "-qm", "base"]);
        self.git_ok(&dir, &["clone", "-q", "origin", "local"]);
        self.gitveil_ok(&local, &["open"]);
        Pair { origin, local }
    }

    /// Commits one remote change in the origin repository.
    fn apply_remote(&self, origin: &Path, format: Format, op: RemoteOp, model: &Model) {
        match op {
            RemoteOp::Keep => return,
            RemoteOp::GrantRecipient => {
                self.gitveil_ok(origin, &["recipient", "add", &self.second_recipient]);
            }
            RemoteOp::RotateDataKey => {
                self.gitveil_ok(origin, &["recipient", "rotate", "--policy", "team"]);
            }
            _ => {
                write_plaintext(origin, format, Some(model));
                self.gitveil_ok(origin, &["seal"]);
            }
        }
        self.git_ok(origin, &["add", "-A"]);
        self.git_ok(origin, &["commit", "-qm", "remote change"]);
    }

    fn clean(&self, repo: &Path, command: &str) -> bool {
        self.gitveil(repo, &[command]).status.success()
    }

    /// Clones `repo`, opens it, and reports any byte difference from the
    /// plaintext in `repo`.
    fn fresh_clone_differs(&self, repo: &Path, format: Format) -> Option<String> {
        let parent = repo.parent().expect("scenario directory");
        let fresh = parent.join(format!("fresh-{}", self.scenarios.get()));
        self.scenarios.set(self.scenarios.get() + 1);
        self.git_ok(
            parent,
            &[
                "clone",
                "-q",
                repo.to_str().expect("UTF-8 path"),
                fresh.to_str().expect("UTF-8 path"),
            ],
        );
        let open = self.gitveil(&fresh, &["open"]);
        if !open.status.success() {
            return Some(format!("fresh clone open failed: {}", text(&open)));
        }
        let expected = fs::read(repo.join(format.file())).ok();
        let actual = fs::read(fresh.join(format.file())).ok();
        (expected != actual).then(|| {
            format!(
                "fresh clone plaintext differs: local {:?}, fresh {:?}",
                expected.map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
                actual.map(|bytes| String::from_utf8_lossy(&bytes).into_owned()),
            )
        })
    }

    /// Shared end-of-scenario checks: verify, canary leaks, and ignore rules.
    fn repository_invariants(&self, repo: &Path, format: Format, violations: &mut Vec<String>) {
        let verify = self.gitveil(repo, &["verify"]);
        if !verify.status.success() {
            violations.push(format!("verify failed: {}", text(&verify)));
        }
        let objects = self.git(repo, &["cat-file", "--batch-all-objects", "--batch"]);
        if support::contains(&objects.stdout, self.token.as_bytes()) {
            violations.push("a plaintext value or comment canary reached a Git object".to_owned());
        }
        let status = self.git(repo, &["status", "--porcelain", "--untracked-files=all"]);
        if String::from_utf8_lossy(&status.stdout)
            .lines()
            .any(|line| line.get(3..) == Some(format.file()))
        {
            violations.push("plaintext is visible to Git (not ignored)".to_owned());
        }
    }
}

fn write_plaintext(repo: &Path, format: Format, model: Option<&Model>) {
    let path = repo.join(format.file());
    match model {
        None => {
            if path.exists() {
                fs::remove_file(&path).expect("remove plaintext");
            }
        }
        Some(model) => {
            fs::write(&path, format.render(model)).expect("write plaintext");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .expect("secure plaintext");
        }
    }
}

fn read_plaintext(repo: &Path, format: Format) -> Option<String> {
    fs::read_to_string(repo.join(format.file())).ok()
}

fn text(output: &Output) -> String {
    let mut rendered = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.trim().is_empty() {
        rendered.push_str(" | ");
        rendered.push_str(stderr.trim());
    }
    rendered
}

fn reports_conflict(output: &Output) -> bool {
    text(output).contains("conflict")
}

// ------------------------------------------------------------------ flows --

struct Case {
    format: Format,
    local_op: LocalOp,
    remote_op: RemoteOp,
    base: Model,
    local: Model,
    remote: Model,
}

impl Case {
    fn new(lab: &Lab, format: Format, local_op: LocalOp, remote_op: RemoteOp) -> Option<Self> {
        let base = base_model(format, &lab.token);
        let local = apply(&base, local_op.edit(), Side::Local, &lab.token)?;
        let remote = apply(&base, remote_op.edit(), Side::Remote, &lab.token)?;
        Some(Self {
            format,
            local_op,
            remote_op,
            base,
            local,
            remote,
        })
    }

    fn expectation(&self) -> Expectation {
        if self.local_op == LocalOp::DeletePlaintext {
            return Expectation {
                model: self.remote.clone(),
                conflicts: Vec::new(),
                comment_conflict: false,
            };
        }
        three_way(&self.base, &self.local, &self.remote)
    }

    fn local_plaintext(&self) -> Option<&Model> {
        (self.local_op != LocalOp::DeletePlaintext).then_some(&self.local)
    }
}

/// Local clone holds an unsealed change, pulls a remote commit, and opens.
fn open_flow(lab: &Lab, case: &Case) -> Vec<String> {
    let format = case.format;
    let pair = lab.pair(format);
    let mut violations = Vec::new();
    write_plaintext(&pair.local, format, case.local_plaintext());
    lab.apply_remote(&pair.origin, format, case.remote_op, &case.remote);
    lab.git_ok(&pair.local, &["pull", "-q"]);

    let (status_clean, diff_clean) = (
        lab.clean(&pair.local, "status"),
        lab.clean(&pair.local, "diff"),
    );
    if status_clean != diff_clean {
        violations.push(format!(
            "before open: status clean={status_clean} but diff clean={diff_clean}"
        ));
    }

    let open = lab.gitveil(&pair.local, &["open"]);
    let expected = case.expectation();
    if expected.has_conflict() != reports_conflict(&open) {
        violations.push(format!(
            "open conflict report mismatch (expected conflicts {:?}, comment {}): {}",
            expected.conflicts,
            expected.comment_conflict,
            text(&open)
        ));
    }
    if !expected.has_conflict() && !open.status.success() {
        violations.push(format!("open failed: {}", text(&open)));
    }
    let Some(plaintext) = read_plaintext(&pair.local, format) else {
        violations.push("open left no plaintext".to_owned());
        return violations;
    };
    compare(
        format,
        &plaintext,
        &expected,
        true,
        "after open",
        &mut violations,
    );
    check_post_open_status(lab, case, &pair, &plaintext, &expected, &mut violations);

    if !expected.has_conflict() {
        let seal = lab.gitveil(&pair.local, &["seal"]);
        if seal.status.success() {
            if !lab.clean(&pair.local, "status") {
                violations.push("status is not clean right after seal".to_owned());
            }
            lab.git_ok(&pair.local, &["add", "-A"]);
            let _ = lab.git(&pair.local, &["commit", "-qm", "local change"]);
            violations.extend(lab.fresh_clone_differs(&pair.local, format));
        } else {
            violations.push(format!("seal after open failed: {}", text(&seal)));
        }
    }
    lab.repository_invariants(&pair.local, format, &mut violations);
    violations
}

fn check_post_open_status(
    lab: &Lab,
    case: &Case,
    pair: &Pair,
    plaintext: &str,
    expected: &Expectation,
    violations: &mut Vec<String>,
) {
    let (status_clean, diff_clean) = (
        lab.clean(&pair.local, "status"),
        lab.clean(&pair.local, "diff"),
    );
    if status_clean != diff_clean {
        violations.push(format!(
            "after open: status clean={status_clean} but diff clean={diff_clean}"
        ));
    }
    let Ok(parsed) = case.format.parse(plaintext) else {
        return;
    };
    let sealed = &case.remote;
    let differs = parsed.values != sealed.values
        || (case.format.has_comments()
            && parsed.comments != sealed.comment.iter().cloned().collect::<Vec<_>>());
    if differs && status_clean {
        violations.push(
            "after open: status reports clean although the plaintext differs from the ciphertext"
                .to_owned(),
        );
    }
    if !differs && !expected.has_conflict() && !status_clean {
        violations.push(
            "after open: status is not clean although the plaintext equals the ciphertext"
                .to_owned(),
        );
    }
}

/// Local clone commits a sealed change, merges a remote commit, and
/// resolves (or opens after a clean textual merge).
fn resolve_flow(lab: &Lab, case: &Case) -> Vec<String> {
    let format = case.format;
    let pair = lab.pair(format);
    let mut violations = Vec::new();
    write_plaintext(&pair.local, format, Some(&case.local));
    let seal = lab.gitveil(&pair.local, &["seal"]);
    if !seal.status.success() {
        return vec![format!("local seal failed: {}", text(&seal))];
    }
    lab.git_ok(&pair.local, &["add", "-A"]);
    lab.git_ok(&pair.local, &["commit", "-qm", "local change"]);
    lab.apply_remote(&pair.origin, format, case.remote_op, &case.remote);
    let pull = lab.git(&pair.local, &["pull", "-q", "--no-edit"]);
    let unmerged = String::from_utf8_lossy(
        &lab.git(&pair.local, &["diff", "--name-only", "--diff-filter=U"])
            .stdout,
    )
    .lines()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    let expected = case.expectation();
    let (stage, outcome) = if unmerged.is_empty() {
        if !pull.status.success() {
            return vec![format!("git pull failed: {}", text(&pull))];
        }
        (
            "open after clean Git merge",
            lab.gitveil(&pair.local, &["open"]),
        )
    } else {
        if unmerged.iter().any(|path| !path.ends_with(".gitveil")) {
            return vec![format!("non-ciphertext merge conflict: {unmerged:?}")];
        }
        ("resolve", lab.gitveil(&pair.local, &["resolve"]))
    };
    if expected.has_conflict() != reports_conflict(&outcome) {
        violations.push(format!(
            "{stage}: conflict report mismatch (expected conflicts {:?}, comment {}): {}",
            expected.conflicts,
            expected.comment_conflict,
            text(&outcome)
        ));
    }
    if !expected.has_conflict() && !outcome.status.success() {
        violations.push(format!("{stage} failed: {}", text(&outcome)));
    }
    let plaintext = read_plaintext(&pair.local, format).unwrap_or_default();
    if expected.has_conflict() {
        finish_conflict(
            lab,
            case,
            &pair,
            &plaintext,
            &expected,
            stage,
            &mut violations,
        );
    } else {
        compare(format, &plaintext, &expected, true, stage, &mut violations);
    }
    lab.git_ok(&pair.local, &["add", "-A"]);
    let _ = lab.git(&pair.local, &["commit", "-qm", "merge"]);
    if !lab.clean(&pair.local, "status") {
        violations.push(format!(
            "status is not clean after the merge commit: {}",
            text(&lab.gitveil(&pair.local, &["status"]))
        ));
    }
    violations.extend(lab.fresh_clone_differs(&pair.local, format));
    lab.repository_invariants(&pair.local, format, &mut violations);
    violations
}

/// Checks the conflict document, then completes the resolution the way a
/// user would: write the intended document and seal it.
fn finish_conflict(
    lab: &Lab,
    case: &Case,
    pair: &Pair,
    plaintext: &str,
    expected: &Expectation,
    stage: &str,
    violations: &mut Vec<String>,
) {
    let format = case.format;
    if plaintext.contains("<<<<<<<") && format != Format::Json {
        let outside = strip_conflict_regions(plaintext);
        let tolerant = Expectation {
            model: expected.model.clone(),
            conflicts: expected.conflicts.clone(),
            comment_conflict: true,
        };
        compare(
            format,
            &outside,
            &tolerant,
            false,
            &format!("{stage}: outside conflict markers"),
            violations,
        );
    }
    write_plaintext(&pair.local, format, Some(&expected.model));
    let status = lab.gitveil(&pair.local, &["status"]);
    if text(&status).contains("run gitveil resolve") {
        violations.push(format!(
            "status still asks for gitveil resolve after the conflict was edited: {}",
            text(&status)
        ));
    }
    let seal = lab.gitveil(&pair.local, &["seal"]);
    if !seal.status.success() {
        violations.push(format!(
            "seal after manual conflict resolution failed: {}",
            text(&seal)
        ));
    }
}

/// Local clone holds an unsealed change, pulls a remote commit, and seals
/// without opening first. Refusing is always safe; sealing must never revert
/// or overwrite the remote change.
fn seal_flow(lab: &Lab, case: &Case) -> Vec<String> {
    let format = case.format;
    let pair = lab.pair(format);
    let mut violations = Vec::new();
    write_plaintext(&pair.local, format, case.local_plaintext());
    lab.apply_remote(&pair.origin, format, case.remote_op, &case.remote);
    lab.git_ok(&pair.local, &["pull", "-q"]);
    let cipher_path = pair.local.join(format!("{}.gitveil", format.file()));
    let cipher_before = fs::read(&cipher_path).expect("pulled ciphertext");
    let plain_before = read_plaintext(&pair.local, format);

    let seal = lab.gitveil(&pair.local, &["seal"]);
    if !seal.status.success() {
        if fs::read(&cipher_path).ok().as_ref() != Some(&cipher_before) {
            violations.push("refused seal still modified the ciphertext".to_owned());
        }
        if read_plaintext(&pair.local, format) != plain_before {
            violations.push("refused seal modified the plaintext".to_owned());
        }
        if case.remote_op == RemoteOp::Keep && case.local_op != LocalOp::DeletePlaintext {
            violations.push(format!(
                "seal refused an ordinary local edit with nothing pulled: {}",
                text(&seal)
            ));
        }
        return violations;
    }
    let expected = case.expectation();
    if expected.has_conflict() {
        violations.push(
            "seal succeeded although local and remote changed the same unit; \
             the remote change was overwritten"
                .to_owned(),
        );
    }
    lab.git_ok(&pair.local, &["add", "-A"]);
    let _ = lab.git(&pair.local, &["commit", "-qm", "seal without open"]);
    let parent = pair.local.parent().expect("scenario directory");
    let fresh = parent.join("fresh-seal");
    lab.git_ok(
        parent,
        &[
            "clone",
            "-q",
            pair.local.to_str().expect("UTF-8 path"),
            fresh.to_str().expect("UTF-8 path"),
        ],
    );
    let open = lab.gitveil(&fresh, &["open"]);
    match read_plaintext(&fresh, format) {
        Some(sealed) if open.status.success() && !expected.has_conflict() => compare(
            format,
            &sealed,
            &expected,
            true,
            "committed after seal without open",
            &mut violations,
        ),
        Some(_) => {}
        None => violations.push(format!("fresh clone could not open: {}", text(&open))),
    }
    lab.repository_invariants(&pair.local, format, &mut violations);
    violations
}

#[derive(Clone, Copy)]
enum Flow {
    Open,
    Resolve,
    Seal,
}

fn run_group(format: Format, flow: Flow, local_op: LocalOp) {
    let lab = Lab::new();
    let mut report = Vec::new();
    for remote_op in REMOTE_OPS {
        let Some(case) = Case::new(&lab, format, local_op, remote_op) else {
            continue;
        };
        let violations = match flow {
            Flow::Open => open_flow(&lab, &case),
            Flow::Resolve => resolve_flow(&lab, &case),
            Flow::Seal => seal_flow(&lab, &case),
        };
        for violation in violations {
            report.push(format!("remote {remote_op:?}: {violation}"));
        }
    }
    assert!(
        report.is_empty(),
        "{} invariant violation(s) for {format:?} with local {local_op:?}:\n  {}",
        report.len(),
        report.join("\n  ")
    );
}

macro_rules! matrix {
    ($($name:ident => $format:ident, $flow:ident, $local:ident;)*) => {
        $(
            #[test]
            fn $name() {
                run_group(Format::$format, Flow::$flow, LocalOp::$local);
            }
        )*
    };
}

matrix! {
    open_dotenv_keep => Dotenv, Open, Keep;
    open_dotenv_value_a => Dotenv, Open, ValueA;
    open_dotenv_value_c => Dotenv, Open, ValueC;
    open_dotenv_comment => Dotenv, Open, Comment;
    open_dotenv_add_key => Dotenv, Open, AddKey;
    open_dotenv_delete_b => Dotenv, Open, DeleteB;
    open_dotenv_delete_plaintext => Dotenv, Open, DeletePlaintext;
    open_yaml_keep => Yaml, Open, Keep;
    open_yaml_value_a => Yaml, Open, ValueA;
    open_yaml_value_c => Yaml, Open, ValueC;
    open_yaml_comment => Yaml, Open, Comment;
    open_yaml_add_key => Yaml, Open, AddKey;
    open_yaml_delete_b => Yaml, Open, DeleteB;
    open_yaml_delete_plaintext => Yaml, Open, DeletePlaintext;
    open_toml_keep => Toml, Open, Keep;
    open_toml_value_a => Toml, Open, ValueA;
    open_toml_value_c => Toml, Open, ValueC;
    open_toml_comment => Toml, Open, Comment;
    open_toml_add_key => Toml, Open, AddKey;
    open_toml_delete_b => Toml, Open, DeleteB;
    open_toml_delete_plaintext => Toml, Open, DeletePlaintext;
    open_json_keep => Json, Open, Keep;
    open_json_value_a => Json, Open, ValueA;
    open_json_value_c => Json, Open, ValueC;
    open_json_add_key => Json, Open, AddKey;
    open_json_delete_b => Json, Open, DeleteB;
    open_json_delete_plaintext => Json, Open, DeletePlaintext;

    resolve_dotenv_value_a => Dotenv, Resolve, ValueA;
    resolve_dotenv_value_c => Dotenv, Resolve, ValueC;
    resolve_dotenv_comment => Dotenv, Resolve, Comment;
    resolve_dotenv_add_key => Dotenv, Resolve, AddKey;
    resolve_dotenv_delete_b => Dotenv, Resolve, DeleteB;
    resolve_yaml_value_a => Yaml, Resolve, ValueA;
    resolve_yaml_value_c => Yaml, Resolve, ValueC;
    resolve_yaml_comment => Yaml, Resolve, Comment;
    resolve_yaml_add_key => Yaml, Resolve, AddKey;
    resolve_yaml_delete_b => Yaml, Resolve, DeleteB;
    resolve_toml_value_a => Toml, Resolve, ValueA;
    resolve_toml_value_c => Toml, Resolve, ValueC;
    resolve_toml_comment => Toml, Resolve, Comment;
    resolve_toml_add_key => Toml, Resolve, AddKey;
    resolve_toml_delete_b => Toml, Resolve, DeleteB;
    resolve_json_value_a => Json, Resolve, ValueA;
    resolve_json_value_c => Json, Resolve, ValueC;
    resolve_json_add_key => Json, Resolve, AddKey;
    resolve_json_delete_b => Json, Resolve, DeleteB;

    seal_dotenv_keep => Dotenv, Seal, Keep;
    seal_dotenv_value_a => Dotenv, Seal, ValueA;
    seal_dotenv_value_c => Dotenv, Seal, ValueC;
    seal_dotenv_comment => Dotenv, Seal, Comment;
    seal_dotenv_add_key => Dotenv, Seal, AddKey;
    seal_dotenv_delete_b => Dotenv, Seal, DeleteB;
    seal_yaml_keep => Yaml, Seal, Keep;
    seal_yaml_value_a => Yaml, Seal, ValueA;
    seal_yaml_value_c => Yaml, Seal, ValueC;
    seal_yaml_comment => Yaml, Seal, Comment;
    seal_yaml_add_key => Yaml, Seal, AddKey;
    seal_yaml_delete_b => Yaml, Seal, DeleteB;
    seal_toml_keep => Toml, Seal, Keep;
    seal_toml_value_a => Toml, Seal, ValueA;
    seal_toml_value_c => Toml, Seal, ValueC;
    seal_toml_comment => Toml, Seal, Comment;
    seal_toml_add_key => Toml, Seal, AddKey;
    seal_toml_delete_b => Toml, Seal, DeleteB;
    seal_json_keep => Json, Seal, Keep;
    seal_json_value_a => Json, Seal, ValueA;
    seal_json_value_c => Json, Seal, ValueC;
    seal_json_add_key => Json, Seal, AddKey;
    seal_json_delete_b => Json, Seal, DeleteB;
}

// ------------------------------------------------------- targeted checks --

const ALL_FORMATS: [Format; 4] = [Format::Dotenv, Format::Yaml, Format::Toml, Format::Json];

/// Plaintext must never be materialized or consumed at a path that Git
/// would track: dropping the managed `.gitignore` block must make `open`
/// and `seal` fail closed.
#[test]
fn plaintext_commands_fail_closed_without_gitignore_protection() {
    let lab = Lab::new();
    let mut report = Vec::new();
    for format in ALL_FORMATS {
        let pair = lab.pair(format);
        fs::write(pair.local.join(".gitignore"), "").expect("drop ignore rules");
        write_plaintext(&pair.local, format, None);
        let open = lab.gitveil(&pair.local, &["open"]);
        if open.status.success() || pair.local.join(format.file()).exists() {
            report.push(format!(
                "{format:?}: open wrote plaintext to an unignored path: {}",
                text(&open)
            ));
        }
        let mut edited = base_model(format, &lab.token);
        edited
            .values
            .insert("a".to_owned(), format!("local-a-{}", lab.token));
        write_plaintext(&pair.local, format, Some(&edited));
        let seal = lab.gitveil(&pair.local, &["seal"]);
        if seal.status.success() {
            report.push(format!(
                "{format:?}: seal accepted plaintext at an unignored path: {}",
                text(&seal)
            ));
        }
    }
    assert!(report.is_empty(), "{}", report.join("\n"));
}

/// A manifest change that introduces a new policy (for example through a
/// merged pull request) must not make the next `seal` encrypt to a recipient
/// that was never authorized through `gitveil` commands.
#[test]
fn hand_added_policy_does_not_grant_decryption_on_first_seal() {
    let lab = Lab::new();
    let pair = lab.pair(Format::Dotenv);
    let manifest_path = pair.origin.join(".gitveilrc.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest"))
            .expect("manifest JSON");
    manifest["recipientPolicies"]["ops"] =
        serde_json::json!({ "age": [lab.recipient, lab.second_recipient] });
    manifest["files"]
        .as_array_mut()
        .expect("files array")
        .push(serde_json::json!({
            "path": "prod.env",
            "format": "dotenv",
            "recipientPolicy": "ops"
        }));
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    let mut ignore = fs::read_to_string(pair.origin.join(".gitignore")).expect("read ignore");
    ignore.push_str("/prod.env\n");
    fs::write(pair.origin.join(".gitignore"), ignore).expect("write ignore");
    lab.git_ok(&pair.origin, &["commit", "-qam", "add ops policy"]);

    let prod = pair.origin.join("prod.env");
    fs::write(&prod, format!("PROD_SECRET=prod-{}\n", lab.token)).expect("write plaintext");
    fs::set_permissions(&prod, fs::Permissions::from_mode(0o600)).expect("secure plaintext");
    let seal = lab.gitveil(&pair.origin, &["seal", "prod.env"]);
    if !seal.status.success() {
        return;
    }
    let envelope: serde_json::Value = serde_json::from_slice(
        &fs::read(pair.origin.join("prod.env.gitveil")).expect("read ciphertext"),
    )
    .expect("envelope JSON");
    let recipients = envelope["recipients"]
        .as_array()
        .expect("recipients")
        .iter()
        .filter_map(|entry| entry["recipient"].as_str())
        .collect::<Vec<_>>();
    assert!(
        !recipients.contains(&lab.second_recipient.as_str()),
        "the first seal encrypted to a recipient introduced only by a manifest edit"
    );
}

/// Any document that `seal` accepts must reopen byte-for-byte; otherwise
/// `seal` must refuse it.
#[test]
fn accepted_encodings_round_trip_byte_for_byte() {
    let lab = Lab::new();
    let mut report = Vec::new();
    for format in ALL_FORMATS {
        let base = format.render(&base_model(format, &lab.token));
        let variants = [
            ("UTF-8 BOM", format!("\u{feff}{base}")),
            ("CRLF", base.replace('\n', "\r\n")),
            (
                "no trailing newline",
                base.trim_end_matches('\n').to_owned(),
            ),
        ];
        for (label, input) in variants {
            let pair = lab.pair(format);
            let path = pair.local.join(format.file());
            fs::write(&path, &input).expect("write variant");
            let seal = lab.gitveil(&pair.local, &["seal"]);
            if !seal.status.success() {
                if label == "UTF-8 BOM" && !text(&seal).contains("BOM") {
                    report.push(format!(
                        "{format:?} {label}: refusal did not mention BOM: {}",
                        text(&seal)
                    ));
                }
                continue;
            }
            fs::remove_file(&path).expect("remove plaintext");
            let open = lab.gitveil(&pair.local, &["open"]);
            let reopened = fs::read_to_string(&path).unwrap_or_default();
            if !open.status.success() || reopened != input {
                report.push(format!(
                    "{format:?} {label}: sealed input reopened as {reopened:?} ({})",
                    text(&open)
                ));
            }
        }
    }
    assert!(report.is_empty(), "{}", report.join("\n"));
}

/// Explicitly approving a manifest policy with `gitveil policy trust` unlocks
/// first-time sealing for that exact recipient set, and any later manifest
/// edit invalidates the approval until re-approved.
#[test]
fn policy_trust_approves_exact_recipients_and_invalidates_on_edit() {
    let lab = Lab::new();
    let pair = lab.pair(Format::Dotenv);
    let manifest_path = pair.origin.join(".gitveilrc.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest"))
            .expect("manifest JSON");
    manifest["recipientPolicies"]["ops"] = serde_json::json!({ "age": [lab.recipient] });
    manifest["files"]
        .as_array_mut()
        .expect("files array")
        .push(serde_json::json!({
            "path": "prod.env",
            "format": "dotenv",
            "recipientPolicy": "ops"
        }));
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    let mut ignore = fs::read_to_string(pair.origin.join(".gitignore")).expect("read ignore");
    ignore.push_str("/prod.env\n!/prod.env.gitveil\n");
    fs::write(pair.origin.join(".gitignore"), ignore).expect("write ignore");

    let prod = pair.origin.join("prod.env");
    fs::write(&prod, format!("PROD=prod-{}\n", lab.token)).expect("write prod");
    fs::set_permissions(&prod, fs::Permissions::from_mode(0o600)).expect("secure prod");

    let refused = lab.gitveil(&pair.origin, &["seal", "prod.env"]);
    assert!(!refused.status.success(), "unapproved policy must refuse");
    assert!(
        text(&refused).contains("gitveil policy trust ops"),
        "refusal should point to policy trust: {}",
        text(&refused)
    );

    lab.gitveil_ok(&pair.origin, &["policy", "trust", "ops"]);
    lab.gitveil_ok(&pair.origin, &["seal", "prod.env"]);

    // Hand-editing the policy invalidates the approval for another new file.
    manifest["recipientPolicies"]["ops"] =
        serde_json::json!({ "age": [lab.recipient, lab.second_recipient] });
    manifest["files"]
        .as_array_mut()
        .expect("files array")
        .push(serde_json::json!({
            "path": "staging.env",
            "format": "dotenv",
            "recipientPolicy": "ops"
        }));
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest");
    let mut ignore = fs::read_to_string(pair.origin.join(".gitignore")).expect("read ignore");
    ignore.push_str("/staging.env\n!/staging.env.gitveil\n");
    fs::write(pair.origin.join(".gitignore"), ignore).expect("write ignore");
    let staging = pair.origin.join("staging.env");
    fs::write(&staging, format!("STAGE=stage-{}\n", lab.token)).expect("write staging");
    fs::set_permissions(&staging, fs::Permissions::from_mode(0o600)).expect("secure staging");
    // Remove prod.env.gitveil so only the trust record (not sibling drift) is tested.
    fs::remove_file(pair.origin.join("prod.env.gitveil")).expect("remove sibling");
    let refused_again = lab.gitveil(&pair.origin, &["seal", "staging.env"]);
    assert!(
        !refused_again.status.success(),
        "manifest recipient edit must invalidate previous policy trust"
    );
}

/// Dotenv comment ownership follows blank-line separation: a comment followed
/// by a blank line is a file header independent of the first key, whereas a
/// comment directly above the first key belongs to that key.
#[test]
fn dotenv_blank_line_separates_header_comment_from_first_key() {
    let lab = Lab::new();

    // Case 1: blank line separates the header from `a` -> independent.
    let pair = lab.pair(Format::Dotenv);
    let local_header = format!(
        "# header-local-{t}\n\na=base-a-{t}\nb=base-b-{t}\nc=base-c-{t}\n",
        t = lab.token
    );
    let remote_val_a = format!(
        "# note-base-{t}\n\na=remote-a-{t}\nb=base-b-{t}\nc=base-c-{t}\n",
        t = lab.token
    );
    fs::write(pair.local.join(".env"), &local_header).expect("write local header");
    fs::write(pair.origin.join(".env"), &remote_val_a).expect("write remote val_a");
    lab.gitveil_ok(&pair.origin, &["seal"]);
    lab.git_ok(&pair.origin, &["commit", "-qam", "remote a"]);
    lab.git_ok(&pair.local, &["pull", "-q"]);
    let open = lab.gitveil(&pair.local, &["open"]);
    assert!(
        open.status.success(),
        "header comment separated by a blank line must not conflict with key a: {}",
        text(&open)
    );
    let merged = fs::read_to_string(pair.local.join(".env")).expect("read merged");
    assert_eq!(
        merged,
        format!(
            "# header-local-{t}\n\na=remote-a-{t}\nb=base-b-{t}\nc=base-c-{t}\n",
            t = lab.token
        )
    );

    // Case 2: no blank line -> comment is attached to `a` and conflicts with editing `a`.
    let pair = lab.pair(Format::Dotenv);
    let base_attached = format!(
        "# attached-base-{t}\na=base-a-{t}\nb=base-b-{t}\n",
        t = lab.token
    );
    fs::write(pair.origin.join(".env"), &base_attached).expect("write attached base");
    lab.gitveil_ok(&pair.origin, &["seal"]);
    lab.git_ok(&pair.origin, &["commit", "-qam", "attached base"]);
    lab.git_ok(&pair.local, &["pull", "-q"]);
    lab.gitveil_ok(&pair.local, &["open"]);

    let local_comment = format!(
        "# attached-local-{t}\na=base-a-{t}\nb=base-b-{t}\n",
        t = lab.token
    );
    let remote_edit = format!(
        "# attached-base-{t}\na=remote-a-{t}\nb=base-b-{t}\n",
        t = lab.token
    );
    fs::write(pair.local.join(".env"), &local_comment).expect("write local attached comment");
    fs::write(pair.origin.join(".env"), &remote_edit).expect("write remote a edit");
    lab.gitveil_ok(&pair.origin, &["seal"]);
    lab.git_ok(&pair.origin, &["commit", "-qam", "remote a edit"]);
    lab.git_ok(&pair.local, &["pull", "-q"]);
    let open = lab.gitveil(&pair.local, &["open"]);
    assert!(
        reports_conflict(&open),
        "comment directly above key a must conflict when remote edits a: {}",
        text(&open)
    );
}
