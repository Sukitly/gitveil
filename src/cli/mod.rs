mod args;
mod render;

use std::fs;
use std::io::Read;
use std::path::Path;

use clap::Parser;
use serde::Serialize;

pub use args::Cli;

use args::{Command, IdentityCommand, PolicyCommand, RecipientCommand};
use render::{
    Tone, identity_durability_warning, paint, render_recipient_reports, report_error, shell_quote,
    status_tone, stderr_styled, stdout_styled,
};

use crate::configure::{AddOutcomeKind, add, initialize, remove};
use crate::diff::{DiffOutcome, diff};
use crate::doctor::{CheckSeverity, doctor};
use crate::error::{ErrorCategory, GitveilError, Result};
use crate::identity;
use crate::open::{OpenOutcome, open};
use crate::policy;
use crate::recipients::{self, ManifestDisposition, PolicyDelta};
use crate::resolve::{ResolveOutcome, resolve};
use crate::seal::{SealOutcome, seal};
use crate::status::status;
use crate::verify::verify;
use crate::workspace::Workspace;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunOutcome {
    Success,
    Attention,
}

impl RunOutcome {
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Attention => 1,
        }
    }
}

/// Maps an error category to the documented CLI exit code.
///
/// The mapping is part of the public interface: `3` means repository content
/// failed ciphertext or integrity verification, and every other runtime
/// failure exits `1`. Usage errors exit `2` through clap.
pub const fn error_exit_code(category: ErrorCategory) -> u8 {
    match category {
        ErrorCategory::Integrity | ErrorCategory::Ciphertext => 3,
        _ => 1,
    }
}

pub fn parse() -> Cli {
    Cli::parse()
}

pub fn run(cli: Cli) -> Result<RunOutcome> {
    let current = std::env::current_dir()
        .map_err(|error| GitveilError::io("read current directory", None, &error))?;
    match cli.command {
        Command::Identity { command } => run_identity(&current, command),
        Command::Init {
            policy,
            recipient,
            recipient_file,
            from_identity,
        } => run_initialize(
            &current,
            &policy,
            &recipient,
            recipient_file.as_deref(),
            from_identity,
        ),
        Command::Add {
            format,
            profile,
            policy,
            paths,
        } => run_add(
            &current,
            &paths,
            format.as_deref(),
            profile.as_deref(),
            policy.as_deref(),
        ),
        Command::Remove { paths } => run_remove(&current, &paths),
        Command::Policy { command } => run_policy(&current, command),
        Command::Recipient { command } => run_recipient(&current, command),
        Command::Open { profile, paths } => run_open(&current, &paths, profile.as_deref()),
        Command::Seal { profile, paths } => run_seal(&current, &paths, profile.as_deref()),
        Command::Diff {
            profile,
            json,
            paths,
        } => run_diff(&current, &paths, profile.as_deref(), json),
        Command::Status {
            profile,
            json,
            paths,
        } => run_status(&current, &paths, profile.as_deref(), json),
        Command::Doctor { json } => run_doctor(&current, json),
        Command::Verify { range, json } => run_verify(&current, range.as_deref(), json),
        Command::Resolve { paths } => run_resolve(&current, &paths),
    }
}

fn read_recipient_file(path: &Path) -> Result<Vec<String>> {
    let raw = if path == Path::new("-") {
        let mut buffer = String::new();
        std::io::stdin()
            .read_to_string(&mut buffer)
            .map_err(|error| GitveilError::io("read recipients from stdin", None, &error))?;
        buffer
    } else {
        fs::read_to_string(path).map_err(|error| {
            GitveilError::io("read recipient file", Some(path.to_path_buf()), &error)
        })?
    };
    let recipients: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(ToOwned::to_owned)
        .collect();
    if recipients.is_empty() {
        return Err(GitveilError::configuration(
            "recipient file contains no recipients",
        ));
    }
    Ok(recipients)
}

fn collect_recipients(
    current: &Path,
    direct: &[String],
    file: Option<&Path>,
    from_identity: bool,
) -> Result<Vec<String>> {
    let mut collected = direct.to_vec();
    if let Some(path) = file {
        collected.extend(read_recipient_file(path)?);
    }
    if from_identity {
        for recipient in identity::recipients(current, None)? {
            let text = recipient.as_str().to_owned();
            if !collected.contains(&text) {
                collected.push(text);
            }
        }
    }
    if collected.is_empty() {
        return Err(GitveilError::configuration(
            "at least one post-quantum recipient is required; pass --recipient, --recipient-file, or --from-identity",
        ));
    }
    Ok(collected)
}

fn run_identity(current: &Path, command: IdentityCommand) -> Result<RunOutcome> {
    match command {
        IdentityCommand::Generate { output } => {
            let generated = identity::generate(current, output.as_deref())?;
            println!("created age identity at {}", generated.path().display());
            println!("recipient: {}", generated.recipient());
            println!("fingerprint: {}", generated.recipient().fingerprint());
            if let identity::PublishDurability::Unconfirmed(kind) = generated.durability() {
                eprintln!("{}", identity_durability_warning(generated.path(), kind));
            }
        }
        IdentityCommand::Recipients { identity: path } => {
            for recipient in identity::recipients(current, path.as_deref())? {
                println!("{recipient}");
            }
        }
    }
    Ok(RunOutcome::Success)
}

fn run_initialize(
    current: &Path,
    policy_name: &str,
    recipients: &[String],
    recipient_file: Option<&Path>,
    from_identity: bool,
) -> Result<RunOutcome> {
    let recipients = collect_recipients(current, recipients, recipient_file, from_identity)?;
    let outcome = initialize(current, policy_name, &recipients)?;
    println!(
        "initialized .gitveilrc.json with recipient policy {} ({} recipient{})",
        outcome.policy(),
        outcome.recipient_count(),
        if outcome.recipient_count() == 1 {
            ""
        } else {
            "s"
        }
    );
    Ok(RunOutcome::Success)
}

fn run_add(
    current: &Path,
    paths: &[String],
    format: Option<&str>,
    profile: Option<&str>,
    recipient_policy: Option<&str>,
) -> Result<RunOutcome> {
    let outcomes = add(current, paths, format, profile, recipient_policy)?;
    for outcome in &outcomes {
        match outcome.kind() {
            AddOutcomeKind::AddedExisting => {
                println!("{}: added; existing plaintext protected", outcome.path());
            }
            AddOutcomeKind::AddedMissing => {
                println!(
                    "{}: added; create the plaintext before sealing",
                    outcome.path()
                );
            }
            AddOutcomeKind::AlreadyManaged if outcome.plaintext_exists() => {
                println!(
                    "{}: already managed; existing plaintext protected",
                    outcome.path()
                );
            }
            AddOutcomeKind::AlreadyManaged => {
                println!(
                    "{}: already managed; create the plaintext before sealing",
                    outcome.path()
                );
            }
        }
    }
    println!("next: gitveil verify");
    let sealable = outcomes
        .iter()
        .filter(|outcome| outcome.plaintext_exists())
        .map(|outcome| shell_quote(outcome.path().as_str()))
        .collect::<Vec<_>>();
    if !sealable.is_empty() {
        println!("next: gitveil seal -- {}", sealable.join(" "));
    }
    Ok(RunOutcome::Success)
}

fn run_remove(current: &Path, paths: &[String]) -> Result<RunOutcome> {
    let removed = remove(current, paths)?;
    for path in removed {
        println!("{path}: removed from manifest and reconciled .gitignore");
    }
    Ok(RunOutcome::Success)
}

fn run_policy(current: &Path, command: PolicyCommand) -> Result<RunOutcome> {
    match command {
        PolicyCommand::List { json } => {
            let summaries = policy::list(current)?;
            if json {
                print_json(&summaries)?;
            } else if summaries.is_empty() {
                println!("no recipient policies declared");
            } else {
                for item in summaries {
                    let fps: Vec<&str> = item
                        .recipients
                        .iter()
                        .map(|r| r.fingerprint.as_str())
                        .collect();
                    println!(
                        "{}: {} recipient(s) [{}]; {} file(s)",
                        item.name,
                        item.recipients.len(),
                        fps.join(", "),
                        item.file_count
                    );
                }
            }
        }
        PolicyCommand::Add {
            name,
            recipient,
            recipient_file,
        } => {
            let recipients =
                collect_recipients(current, &recipient, recipient_file.as_deref(), false)?;
            let summary = policy::add(current, &name, &recipients)?;
            println!(
                "policy {}: added ({} recipient(s))",
                summary.name,
                summary.recipients.len()
            );
        }
        PolicyCommand::Remove { name } => {
            let removed = policy::remove(current, &name)?;
            println!("policy {removed}: removed");
        }
        PolicyCommand::Trust { name } => {
            let summary = policy::trust(current, &name)?;
            let fps: Vec<&str> = summary
                .recipients
                .iter()
                .map(|r| r.fingerprint.as_str())
                .collect();
            println!(
                "policy {}: approved ({} recipient(s) [{}])",
                summary.name,
                summary.recipients.len(),
                fps.join(", ")
            );
        }
    }
    Ok(RunOutcome::Success)
}

fn run_recipient(current: &Path, command: RecipientCommand) -> Result<RunOutcome> {
    let outcome = match command {
        RecipientCommand::Add {
            policy,
            file,
            recipients,
        } => {
            let all = collect_recipients(current, &recipients, file.as_deref(), false)?;
            recipients::add(current, policy.as_deref(), &all)?
        }
        RecipientCommand::Remove { policy, recipients } => {
            recipients::remove(current, policy.as_deref(), &recipients)?
        }
        RecipientCommand::Rotate { policy } => recipients::rotate(current, policy.as_deref())?,
    };
    let rendered = render_recipient_reports(&outcome.reports);
    let mut run = rendered.run;

    match outcome.manifest {
        ManifestDisposition::Withheld => {
            run = RunOutcome::Attention;
            eprintln!(
                "{}",
                paint(
                    "gitveil: nothing was published; fix the errors above and retry",
                    Tone::Bad,
                    stderr_styled()
                )
            );
        }
        ManifestDisposition::Published | ManifestDisposition::Unchanged => {
            for delta in &outcome.deltas {
                match delta {
                    PolicyDelta::AddedToPolicy(recipient) => {
                        println!("policy {}: added {recipient}", outcome.policy);
                    }
                    PolicyDelta::AlreadyInPolicy(recipient) => {
                        println!("policy {}: {recipient} already in policy", outcome.policy);
                    }
                    PolicyDelta::RemovedFromPolicy(recipient) => {
                        println!("policy {}: removed {recipient}", outcome.policy);
                    }
                    PolicyDelta::RemovedFromCiphertextOnly(recipient) => {
                        println!(
                            "policy {}: removed {recipient} (was present only on ciphertext)",
                            outcome.policy
                        );
                    }
                }
            }
        }
    }

    if !rendered.pending_additions.is_empty() {
        println!(
            "next: gitveil recipient add {}",
            rendered.pending_additions.join(" ")
        );
    }
    if !rendered.pending_removals.is_empty() {
        println!(
            "next: gitveil recipient remove {}",
            rendered.pending_removals.join(" ")
        );
    }
    if rendered.failed && outcome.manifest == ManifestDisposition::Published {
        eprintln!(
            "{}",
            paint(
                "gitveil: authorization is not fully effective; rerun gitveil recipient after fixing the errors above",
                Tone::Attention,
                stderr_styled()
            )
        );
    }
    Ok(run)
}

fn run_open(current: &Path, paths: &[String], profile: Option<&str>) -> Result<RunOutcome> {
    let workspace = Workspace::discover(current)?;
    let styled = stdout_styled();
    let mut outcome = RunOutcome::Success;
    for report in open(&workspace, paths, profile)? {
        match report.result {
            Ok(OpenOutcome::Opened) => {
                println!("{}: {}", report.path, paint("opened", Tone::Good, styled));
            }
            Ok(OpenOutcome::UpToDate) => {
                println!(
                    "{}: {}",
                    report.path,
                    paint("up to date", Tone::Quiet, styled)
                );
            }
            Ok(OpenOutcome::Conflicts(conflicts)) => {
                outcome = RunOutcome::Attention;
                println!(
                    "{}: {}",
                    report.path,
                    paint("conflicts; edit and run gitveil seal", Tone::Bad, styled)
                );
                for conflict in conflicts {
                    println!("  {}", conflict.describe());
                }
            }
            Err(error) => {
                outcome = RunOutcome::Attention;
                report_error(&report.path, &error);
            }
        }
    }
    Ok(outcome)
}

fn run_seal(current: &Path, paths: &[String], profile: Option<&str>) -> Result<RunOutcome> {
    let workspace = Workspace::discover(current)?;
    let styled = stdout_styled();
    let mut outcome = RunOutcome::Success;
    for report in seal(&workspace, paths, profile)? {
        match report.result {
            Ok(SealOutcome::Sealed) => {
                println!("{}: {}", report.path, paint("sealed", Tone::Good, styled));
            }
            Ok(SealOutcome::Unchanged) => {
                println!(
                    "{}: {}",
                    report.path,
                    paint("unchanged", Tone::Quiet, styled)
                );
            }
            Err(error) => {
                outcome = RunOutcome::Attention;
                report_error(&report.path, &error);
            }
        }
    }
    Ok(outcome)
}

#[derive(Serialize)]
struct JsonDiffEntry {
    path: String,
    status: &'static str,
    changes: Vec<String>,
    layout_changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn run_diff(
    current: &Path,
    paths: &[String],
    profile: Option<&str>,
    json: bool,
) -> Result<RunOutcome> {
    let workspace = Workspace::discover(current)?;
    let styled = stdout_styled();
    let mut outcome = RunOutcome::Success;
    let mut json_entries = Vec::new();
    for report in diff(&workspace, paths, profile)? {
        let entry = format_diff_entry(&report, json, styled, &mut outcome);
        if json {
            json_entries.push(entry);
        }
    }
    if json {
        print_json(&json_entries)?;
    }
    Ok(outcome)
}

fn format_diff_entry(
    report: &crate::diff::DiffReport,
    json: bool,
    styled: bool,
    outcome: &mut RunOutcome,
) -> JsonDiffEntry {
    let path = report.path.as_str().to_owned();
    match &report.result {
        Ok(DiffOutcome::Clean) => {
            if !json {
                println!("{}: {}", report.path, paint("clean", Tone::Quiet, styled));
            }
            JsonDiffEntry {
                path,
                status: "clean",
                changes: Vec::new(),
                layout_changed: false,
                error: None,
            }
        }
        Ok(DiffOutcome::Changed {
            changes,
            layout_changed,
        }) => {
            *outcome = RunOutcome::Attention;
            let rendered: Vec<String> = changes.iter().map(ToString::to_string).collect();
            if !json {
                println!(
                    "{}: {}",
                    report.path,
                    paint("changed", Tone::Attention, styled)
                );
                for change in &rendered {
                    println!("  {change}");
                }
                if *layout_changed {
                    println!("  ~ layout");
                }
            }
            JsonDiffEntry {
                path,
                status: "changed",
                changes: rendered,
                layout_changed: *layout_changed,
                error: None,
            }
        }
        Ok(DiffOutcome::PlaintextMissing) => {
            *outcome = RunOutcome::Attention;
            if !json {
                println!(
                    "{}: {}",
                    report.path,
                    paint("plaintext missing", Tone::Attention, styled)
                );
            }
            JsonDiffEntry {
                path,
                status: "plaintext_missing",
                changes: Vec::new(),
                layout_changed: false,
                error: None,
            }
        }
        Ok(DiffOutcome::CiphertextMissing) => {
            *outcome = RunOutcome::Attention;
            if !json {
                println!(
                    "{}: {}",
                    report.path,
                    paint("ciphertext missing", Tone::Attention, styled)
                );
            }
            JsonDiffEntry {
                path,
                status: "ciphertext_missing",
                changes: Vec::new(),
                layout_changed: false,
                error: None,
            }
        }
        Err(error) => {
            *outcome = RunOutcome::Attention;
            if !json {
                report_error(&report.path, error);
            }
            JsonDiffEntry {
                path,
                status: "error",
                changes: Vec::new(),
                layout_changed: false,
                error: Some(error.to_string()),
            }
        }
    }
}

#[derive(Serialize)]
struct JsonStatusEntry {
    path: String,
    clean: bool,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn run_status(
    current: &Path,
    paths: &[String],
    profile: Option<&str>,
    json: bool,
) -> Result<RunOutcome> {
    let workspace = Workspace::discover(current)?;
    let styled = stdout_styled();
    let mut outcome = RunOutcome::Success;
    let mut json_entries = Vec::new();
    for report in status(&workspace, paths, profile)? {
        match report.result {
            Ok(state) => {
                if !state.is_clean() {
                    outcome = RunOutcome::Attention;
                }
                if json {
                    json_entries.push(JsonStatusEntry {
                        path: report.path.as_str().to_owned(),
                        clean: state.is_clean(),
                        detail: state.to_string(),
                        error: None,
                    });
                } else {
                    let tone = status_tone(&state);
                    println!(
                        "{}: {}",
                        report.path,
                        paint(&state.to_string(), tone, styled)
                    );
                }
            }
            Err(error) => {
                outcome = RunOutcome::Attention;
                if json {
                    json_entries.push(JsonStatusEntry {
                        path: report.path.as_str().to_owned(),
                        clean: false,
                        detail: "error".to_owned(),
                        error: Some(error.to_string()),
                    });
                } else {
                    report_error(&report.path, &error);
                }
            }
        }
    }
    if json {
        print_json(&json_entries)?;
    }
    Ok(outcome)
}

fn run_doctor(current: &Path, json: bool) -> Result<RunOutcome> {
    let report = doctor(current)?;
    if json {
        print_json(&report)?;
    } else {
        let styled = stdout_styled();
        for check in &report.checks {
            let (label, tone) = match check.severity {
                CheckSeverity::Ok => ("ok", Tone::Good),
                CheckSeverity::Warning => ("warn", Tone::Attention),
                CheckSeverity::Error => ("error", Tone::Bad),
            };
            println!(
                "{}: [{}] {}",
                check.name,
                paint(label, tone, styled),
                check.detail
            );
        }
    }
    if report.has_issues() {
        Ok(RunOutcome::Attention)
    } else {
        Ok(RunOutcome::Success)
    }
}

#[derive(Serialize)]
struct JsonVerifyReport {
    scanned_blobs: usize,
    violations: Vec<String>,
}

fn run_verify(current: &Path, range: Option<&str>, json: bool) -> Result<RunOutcome> {
    let workspace = Workspace::discover(current)?;
    let styled = stdout_styled();
    let report = verify(&workspace, range)?;
    if json {
        print_json(&JsonVerifyReport {
            scanned_blobs: report.scanned_blobs,
            violations: report.violations.iter().map(ToString::to_string).collect(),
        })?;
    } else {
        for violation in &report.violations {
            println!("{}", paint(&violation.to_string(), Tone::Bad, styled));
        }
    }
    if report.violations.is_empty() {
        Ok(RunOutcome::Success)
    } else {
        Err(GitveilError::new(
            ErrorCategory::Integrity,
            format!("{} history violation(s) found", report.violations.len()),
        ))
    }
}

fn run_resolve(current: &Path, paths: &[String]) -> Result<RunOutcome> {
    let workspace = Workspace::discover(current)?;
    let styled = stdout_styled();
    let mut outcome = RunOutcome::Success;
    for report in resolve(&workspace, paths)? {
        match report.result {
            Ok(ResolveOutcome::Resolved {
                data_key_rotated,
                recipient_drift,
            }) => {
                let label = if data_key_rotated {
                    "resolved; data key rotated; review and git add"
                } else {
                    "resolved; review and git add"
                };
                println!("{}: {}", report.path, paint(label, Tone::Good, styled));
                if recipient_drift {
                    outcome = RunOutcome::Attention;
                    println!(
                        "{}: {}",
                        report.path,
                        paint(
                            "recipient drift remains; run gitveil recipient add or gitveil recipient remove",
                            Tone::Attention,
                            styled
                        )
                    );
                }
            }
            Ok(ResolveOutcome::ConflictWritten(node)) => {
                outcome = RunOutcome::Attention;
                println!(
                    "{}: {}",
                    report.path,
                    paint(
                        &format!("conflict at {node}; edit the plaintext and run gitveil seal"),
                        Tone::Bad,
                        styled
                    )
                );
            }
            Err(error) => {
                outcome = RunOutcome::Attention;
                report_error(&report.path, &error);
            }
        }
    }
    Ok(outcome)
}

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| GitveilError::new(ErrorCategory::Internal, error.to_string()))?;
    println!("{text}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::error_exit_code;
    use super::render::{Tone, identity_durability_warning, paint, shell_quote, status_tone};
    use crate::baseline::BaselineDiff;
    use crate::error::ErrorCategory;
    use crate::status::{PairDataStatus, PairStatus, RecipientStatus};

    #[test]
    fn paint_wraps_text_only_when_styling_is_enabled() {
        assert_eq!(paint("clean", Tone::Good, false), "clean");
        assert_eq!(paint("clean", Tone::Good, true), "\x1b[32mclean\x1b[0m");
        assert_eq!(
            paint("up to date", Tone::Quiet, true),
            "\x1b[2mup to date\x1b[0m"
        );
        assert_eq!(
            paint("local edits", Tone::Attention, true),
            "\x1b[33mlocal edits\x1b[0m"
        );
        assert_eq!(
            paint("conflict", Tone::Bad, true),
            "\x1b[31mconflict\x1b[0m"
        );
    }

    #[test]
    fn status_states_map_to_their_severity_tone() {
        assert_eq!(
            status_tone(&PairStatus::new(
                PairDataStatus::Clean,
                RecipientStatus::Aligned
            )),
            Tone::Good
        );
        for attention in [
            PairDataStatus::LocalEdits(BaselineDiff::default()),
            PairDataStatus::Behind(BaselineDiff::default()),
            PairDataStatus::Diverged {
                local: BaselineDiff::default(),
                remote: BaselineDiff::default(),
            },
            PairDataStatus::Differs { keys: Vec::new() },
            PairDataStatus::Unknown,
            PairDataStatus::PlaintextMissing,
            PairDataStatus::CiphertextMissing,
            PairDataStatus::Missing,
        ] {
            assert_eq!(
                status_tone(&PairStatus::new(attention, RecipientStatus::Aligned)),
                Tone::Attention
            );
        }
        assert_eq!(
            status_tone(&PairStatus::new(
                PairDataStatus::Conflicted,
                RecipientStatus::NotApplicable
            )),
            Tone::Bad
        );
        assert_eq!(
            status_tone(&PairStatus::new(
                PairDataStatus::Corrupt(String::new()),
                RecipientStatus::NotApplicable
            )),
            Tone::Bad
        );
    }

    #[test]
    fn next_action_paths_are_shell_quoted_without_interpolation() {
        assert_eq!(shell_quote("packages/api/.env"), "packages/api/.env");
        assert_eq!(shell_quote("secret $HOME.env"), "'secret $HOME.env'");
        assert_eq!(shell_quote("secret'file.env"), "'secret'\"'\"'file.env'");
    }

    #[test]
    fn post_publish_sync_warning_names_the_committed_identity_and_recovery_command() {
        let warning = identity_durability_warning(
            std::path::Path::new("/home/dev/.config/gitveil/identity.txt"),
            std::io::ErrorKind::Other,
        );
        assert!(
            warning.contains("identity was published at /home/dev/.config/gitveil/identity.txt")
        );
        assert!(warning.contains("directory durability could not be confirmed"));
        assert!(warning.contains(
            "gitveil identity recipients --identity /home/dev/.config/gitveil/identity.txt"
        ));
    }

    #[test]
    fn content_verification_failures_use_exit_three() {
        assert_eq!(error_exit_code(ErrorCategory::Integrity), 3);
        assert_eq!(error_exit_code(ErrorCategory::Ciphertext), 3);
    }

    #[test]
    fn other_runtime_failures_use_exit_one() {
        for category in [
            ErrorCategory::Configuration,
            ErrorCategory::Dependency,
            ErrorCategory::IdentityUnavailable,
            ErrorCategory::Source,
            ErrorCategory::Path,
            ErrorCategory::Concurrency,
            ErrorCategory::Process,
            ErrorCategory::Protocol,
            ErrorCategory::Conflict,
            ErrorCategory::Io,
        ] {
            assert_eq!(error_exit_code(category), 1);
        }
    }
}
