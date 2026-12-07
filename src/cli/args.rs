use std::path::PathBuf;

use clap::{Parser, Subcommand};

const AFTER_HELP: &str = "\
Examples:
  gitveil identity generate
  gitveil init --from-identity
  gitveil add .env
  gitveil remove .env
  gitveil policy list
  gitveil recipient add age1pq1...
  gitveil recipient remove --policy team fp:...
  gitveil recipient rotate --policy team
  gitveil open
  gitveil seal --profile dev
  gitveil diff
  gitveil status --profile prod --json
  gitveil doctor
  gitveil verify --range origin/main..HEAD

Exit codes:
  0  success
  1  runtime failure, unresolved conflict, or drift requiring attention
  2  usage error
  3  ciphertext verification or integrity failure

Support: https://github.com/Sukitly/gitveil";

#[derive(Debug, Parser)]
#[command(name = "gitveil", version, about, after_help = AFTER_HELP)]
pub struct Cli {
    #[command(subcommand)]
    pub(super) command: Command,
}

#[derive(Debug, Subcommand)]
pub(super) enum Command {
    /// Generate local post-quantum age identities and derive their public recipients
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// Initialize Gitveil configuration at the Git repository root
    Init {
        /// Name of the initial recipient policy
        #[arg(long, default_value = "default", value_name = "POLICY")]
        policy: String,
        /// Post-quantum age recipient (`age1pq1...`) authorized to decrypt (repeatable)
        #[arg(long, action = clap::ArgAction::Append, value_name = "AGE_PQ_RECIPIENT")]
        recipient: Vec<String>,
        /// Read post-quantum recipients from a file (or `-` for stdin)
        #[arg(long, value_name = "PATH")]
        recipient_file: Option<PathBuf>,
        /// Derive the initial recipient from the configured local post-quantum identity
        #[arg(long)]
        from_identity: bool,
    },
    /// Register plaintext paths and install their Gitignore protection
    Add {
        /// Source format (inferred from filename when omitted)
        #[arg(long, value_name = "FORMAT")]
        format: Option<String>,
        /// Profile assigned to every requested path
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,
        /// Named recipient policy (inferred only when exactly one exists)
        #[arg(long, visible_alias = "recipient-policy", value_name = "POLICY")]
        policy: Option<String>,
        /// Repository-root-relative plaintext paths to register
        #[arg(required = true, value_name = "PATH")]
        paths: Vec<String>,
    },
    /// Unregister managed paths and reconcile the managed Gitignore block
    Remove {
        /// Repository-root-relative plaintext paths to unregister
        #[arg(required = true, value_name = "PATH")]
        paths: Vec<String>,
    },
    /// Inspect, add, or remove named recipient policies
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Change which recipients can decrypt files or rotate data encryption keys
    Recipient {
        #[command(subcommand)]
        command: RecipientCommand,
    },
    /// Decrypt managed files into their plaintext siblings (key-wise merge)
    Open {
        /// Select only managed files in this profile
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,
        /// Manifest paths to open (defaults to every managed file)
        paths: Vec<String>,
    },
    /// Encrypt plaintext changes into the tracked ciphertext siblings
    Seal {
        /// Select only managed files in this profile
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,
        /// Manifest paths to seal (defaults to every managed file)
        paths: Vec<String>,
    },
    /// Show redacted structural diffs between plaintext and ciphertext
    Diff {
        /// Select only managed files in this profile
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
        /// Manifest paths to diff (defaults to every managed file)
        paths: Vec<String>,
    },
    /// Report drift between plaintext and ciphertext for each managed pair
    Status {
        /// Select only managed files in this profile
        #[arg(long, value_name = "PROFILE")]
        profile: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
        /// Manifest paths to report (defaults to every managed file)
        paths: Vec<String>,
    },
    /// Audit manifest, identity, Gitignore rules, permissions, and envelopes
    Doctor {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Scan Git history for leaked plaintext or invalid ciphertext
    Verify {
        /// Restrict the scan to a revision range (defaults to all refs)
        #[arg(long, value_name = "BASE..HEAD")]
        range: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Merge conflicted ciphertext files key-wise from the Git index stages
    Resolve {
        /// Manifest paths to resolve (defaults to every conflicted file)
        paths: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum PolicyCommand {
    /// List declared recipient policies and their fingerprints
    List {
        /// Emit machine-readable JSON output
        #[arg(long)]
        json: bool,
    },
    /// Create a new named recipient policy
    Add {
        /// Policy name (lowercase kebab-case)
        #[arg(value_name = "POLICY")]
        name: String,
        /// Post-quantum age recipients (`age1pq1...`) authorized by this policy
        #[arg(long, action = clap::ArgAction::Append, value_name = "AGE_PQ_RECIPIENT")]
        recipient: Vec<String>,
        /// Read post-quantum recipients from a file (or `-` for stdin)
        #[arg(long, value_name = "PATH")]
        recipient_file: Option<PathBuf>,
    },
    /// Remove an unused recipient policy
    Remove {
        /// Policy name to remove
        #[arg(value_name = "POLICY")]
        name: String,
    },
    /// Approve an existing policy's current recipients on this machine for first-time sealing
    Trust {
        /// Policy name to approve
        #[arg(value_name = "POLICY")]
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum RecipientCommand {
    /// Grant decryption to the named post-quantum age recipients (`age1pq1...`)
    Add {
        /// Named recipient policy (inferred only when exactly one exists)
        #[arg(long, value_name = "POLICY")]
        policy: Option<String>,
        /// Read post-quantum recipients from a file (or `-` for stdin)
        #[arg(long, value_name = "PATH")]
        file: Option<PathBuf>,
        /// Post-quantum age recipients (`age1pq1...`) to authorize
        #[arg(required_unless_present = "file", value_name = "AGE_PQ_RECIPIENT")]
        recipients: Vec<String>,
    },
    /// Revoke the named recipients (`age1pq1...` or `fp:...`) and rotate each file's data key
    Remove {
        /// Named recipient policy (inferred only when exactly one exists)
        #[arg(long, value_name = "POLICY")]
        policy: Option<String>,
        /// Post-quantum age recipients (`age1pq1...`) or fingerprints (`fp:...`) to revoke
        #[arg(required = true, value_name = "RECIPIENT_OR_FP")]
        recipients: Vec<String>,
    },
    /// Rotate data encryption keys for every ciphertext under a policy
    Rotate {
        /// Named recipient policy (inferred only when exactly one exists)
        #[arg(long, value_name = "POLICY")]
        policy: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub(super) enum IdentityCommand {
    /// Generate one post-quantum age identity without replacing an existing file
    Generate {
        /// Identity file to create (defaults to `GITVEIL_IDENTITY_FILE` or the platform default)
        #[arg(long, value_name = "PATH")]
        output: Option<PathBuf>,
    },
    /// Print public recipients derived from one selected post-quantum age identity file
    Recipients {
        /// Identity file to read (defaults to `GITVEIL_IDENTITY_FILE` or the platform default)
        #[arg(long, value_name = "PATH")]
        identity: Option<PathBuf>,
    },
}
