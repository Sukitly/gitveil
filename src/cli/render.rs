use std::path::Path;

use crate::error::GitveilError;
use crate::path::ManagedPath;
use crate::recipients::{RecipientFileOutcome, RecipientFileReport};
use crate::status::PairStatus;

use super::RunOutcome;

/// Severity tone for one report line; rendered as color on a TTY.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tone {
    Good,
    Quiet,
    Attention,
    Bad,
}

pub(super) fn paint(text: &str, tone: Tone, enabled: bool) -> String {
    if !enabled {
        return text.to_owned();
    }
    let code = match tone {
        Tone::Good => "32",
        Tone::Quiet => "2",
        Tone::Attention => "33",
        Tone::Bad => "31",
    };
    format!("\x1b[{code}m{text}\x1b[0m")
}

/// Colors are a TTY affordance only, and the `NO_COLOR` convention wins.
pub(super) fn stdout_styled() -> bool {
    use std::io::IsTerminal;
    std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

pub(super) fn stderr_styled() -> bool {
    use std::io::IsTerminal;
    std::env::var_os("NO_COLOR").is_none() && std::io::stderr().is_terminal()
}

pub(super) fn status_tone(state: &PairStatus) -> Tone {
    if state.is_bad() {
        Tone::Bad
    } else if state.is_clean() {
        Tone::Good
    } else {
        Tone::Attention
    }
}

pub(super) fn report_error(path: &ManagedPath, error: &GitveilError) {
    let line = format!("gitveil: {path}: {error}");
    eprintln!("{}", paint(&line, Tone::Bad, stderr_styled()));
}

pub(super) fn identity_durability_warning(path: &Path, kind: std::io::ErrorKind) -> String {
    format!(
        "gitveil: warning: identity was published at {}, but directory durability could not be confirmed ({kind:?}); preserve the file and run gitveil identity recipients --identity {} if recipient output is lost",
        path.display(),
        path.display()
    )
}

pub(super) fn shell_quote(value: &str) -> String {
    if value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/'))
    {
        return value.to_owned();
    }
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

pub(super) struct RenderedRecipientReports {
    pub(super) run: RunOutcome,
    pub(super) failed: bool,
    pub(super) pending_additions: Vec<String>,
    pub(super) pending_removals: Vec<String>,
}

/// Per-file effects render first: every later policy-level line is a claim
/// about state the reader has already seen committed or failed.
pub(super) fn render_recipient_reports(
    reports: &[RecipientFileReport],
) -> RenderedRecipientReports {
    let styled = stdout_styled();
    let mut rendered = RenderedRecipientReports {
        run: RunOutcome::Success,
        failed: false,
        pending_additions: Vec::new(),
        pending_removals: Vec::new(),
    };
    for report in reports {
        match &report.result {
            Ok(convergence) => {
                let label = match convergence.outcome {
                    RecipientFileOutcome::Rewrapped => "rewrapped",
                    RecipientFileOutcome::DataKeyRotated => "data key rotated",
                    RecipientFileOutcome::NoChangeNeeded => "no change needed",
                };
                let mut drift = Vec::new();
                for recipient in &convergence.pending_additions {
                    drift.push(format!("add {recipient}"));
                    push_unique(&mut rendered.pending_additions, recipient.as_str());
                }
                for recipient in &convergence.pending_removals {
                    drift.push(format!("remove {recipient}"));
                    push_unique(&mut rendered.pending_removals, recipient.as_str());
                }
                let (line, tone) = if drift.is_empty() {
                    (
                        label.to_owned(),
                        if convergence.outcome == RecipientFileOutcome::NoChangeNeeded {
                            Tone::Quiet
                        } else {
                            Tone::Good
                        },
                    )
                } else {
                    rendered.run = RunOutcome::Attention;
                    (
                        format!("{label}; drift remains ({})", drift.join("; ")),
                        Tone::Attention,
                    )
                };
                println!("{}: {}", report.path, paint(&line, tone, styled));
            }
            Err(error) => {
                rendered.run = RunOutcome::Attention;
                rendered.failed = true;
                report_error(&report.path, error);
            }
        }
    }
    rendered
}

fn push_unique(values: &mut Vec<String>, value: &str) {
    if !values.iter().any(|existing| existing == value) {
        values.push(value.to_owned());
    }
}
