use crate::runtime::RuntimeProfile;
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum VerificationMode {
    #[default]
    Lightweight,
    Strict,
    Critical,
}

impl VerificationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lightweight => "lightweight",
            Self::Strict => "strict",
            Self::Critical => "critical",
        }
    }

    pub fn is_strict_or_higher(self) -> bool {
        matches!(self, Self::Strict | Self::Critical)
    }
}

impl fmt::Display for VerificationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "gateprobes-rust-lean",
    version,
    about = "Pure-Rust Rust -> Lean 4 formal verification plugin for Harness-Gate"
)]
pub struct Cli {
    #[command(flatten)]
    pub toolchain: ToolchainArgs,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Default, Args)]
pub struct ToolchainArgs {
    /// Directory containing cargo-hax, lean (e.g. lean-*/bin/lean), and optional cache/.
    #[arg(long, global = true, env = "RUST_LEAN_TOOLS_DIR")]
    pub tools_dir: Option<PathBuf>,

    /// Directory containing cached hax tools (XDG_CACHE_HOME or the hax cache dir).
    #[arg(long, global = true, env = "HAX_CACHE_DIR")]
    pub hax_cache_dir: Option<PathBuf>,

    /// Directory containing offline frozen Lean runtime packages for `aeneas_core`.
    #[arg(long, global = true, env = "RUST_LEAN_RUNTIME_DIR")]
    pub runtime_bundle: Option<PathBuf>,

    /// Path to a `gateprobes-tool-lock/v1` JSON/TOML file pinning tool versions and SHA-256 digests.
    #[arg(long, global = true, env = "RUST_LEAN_TOOL_LOCK")]
    pub tool_lock: Option<PathBuf>,

    /// Optional directory for controlled offline extraction & Model.olean build cache (G4).
    #[arg(long, global = true, env = "RUST_LEAN_CACHE_DIR")]
    pub cache_dir: Option<PathBuf>,

    /// Explicit path to the cargo-hax executable.
    #[arg(long, global = true)]
    pub cargo_hax: Option<PathBuf>,

    /// Explicit path to the lean executable.
    #[arg(long, global = true)]
    pub lean: Option<PathBuf>,

    /// Explicit path to the lake executable (required in strict/critical modes).
    #[arg(long, global = true)]
    pub lake: Option<PathBuf>,

    /// Explicit path to the bwrap sandbox executable (required in strict/critical modes).
    #[arg(long, global = true)]
    pub bwrap: Option<PathBuf>,

    /// Explicit path to the nanoda_bin external Lean kernel (required in critical mode).
    #[arg(long, global = true)]
    pub nanoda: Option<PathBuf>,

    /// Explicit path to the cargo executable.
    #[arg(long, global = true)]
    pub cargo: Option<PathBuf>,

    /// Explicit path to the rustc executable.
    #[arg(long, global = true)]
    pub rustc: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Extract Rust to Lean 4 via cargo-hax, verify proofs, and enforce kernel axiom allowlist.
    Verify(Box<VerifyArgs>),
    /// Check required formal verification tools for the requested verification mode.
    Doctor(DoctorArgs),
    /// Scaffold starter Lean proof files, lean-formal.toml, and audit rules for a Rust project.
    Scaffold(ScaffoldArgs),
}

#[derive(Debug, Clone, Args)]
pub struct VerifyArgs {
    /// Path to .harness-gate/lean-formal.toml configuration file.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Verification mode (`lightweight`, `strict`, or `critical`).
    #[arg(long, value_enum)]
    pub mode: Option<VerificationMode>,

    /// Lean runtime profile (`minimal_prelude` or `aeneas_core`).
    #[arg(long, value_enum)]
    pub runtime_profile: Option<RuntimeProfile>,

    /// Path to the sorry-free protected formal contract TOML (for strict/critical modes).
    #[arg(long)]
    pub contract: Option<PathBuf>,

    /// Host-pinned trusted baseline contract TOML (e.g. from base SHA) for anti-downgrade checks.
    #[arg(long)]
    pub baseline_contract: Option<PathBuf>,

    /// Fail closed if `--baseline-contract` is not supplied (recommended for CI).
    #[arg(long)]
    pub require_baseline: bool,

    /// Path to the Rust Cargo.toml manifest.
    #[arg(long)]
    pub manifest: Option<PathBuf>,

    /// Optional package or crate name inside a Cargo workspace.
    #[arg(long, alias = "crate")]
    pub package: Option<String>,

    /// Cargo feature(s) to activate for target crate extraction (comma-separated or repeatable).
    #[arg(long = "features", alias = "feature", value_delimiter = ',')]
    pub features: Vec<String>,

    /// Do not activate the target crate's `default` feature during extraction.
    #[arg(long)]
    pub no_default_features: bool,

    /// Explicit Rust `--cfg` flag(s) to pass during extraction (e.g. `my_mode` or `tier="pro"`).
    #[arg(long = "cfg")]
    pub cfgs: Vec<String>,

    /// Fail closed if `Cargo.lock` is missing (otherwise enforced automatically whenever present).
    #[arg(long)]
    pub require_lockfile: bool,

    /// Optional namespace filter passed to `cargo hax into -i <expr> lean`.
    #[arg(short = 'i', long)]
    pub include_namespaces: Option<String>,

    /// Optional extra arguments forwarded via `--charon-args`.
    #[arg(long)]
    pub charon_args: Option<String>,

    /// Optional extra arguments forwarded via `--aeneas-args`.
    #[arg(long)]
    pub aeneas_args: Option<String>,

    /// Optional Lean prelude file prepended before extracted Rust definitions.
    #[arg(long)]
    pub prelude: Option<PathBuf>,

    /// Shared Lean specification helper file(s) included in the trusted model.
    #[arg(long = "helper")]
    pub helpers: Vec<PathBuf>,

    /// Lean specification file(s) containing theorems and proofs.
    #[arg(long = "spec")]
    pub specs: Vec<PathBuf>,

    /// Required theorem name(s). If omitted in lightweight mode, auto-discovered from `#print axioms`.
    #[arg(long = "theorem")]
    pub theorems: Vec<String>,

    /// Allowed Lean kernel axiom(s). Defaults to propext, Classical.choice, Quot.sound.
    #[arg(long = "allow-axiom")]
    pub allow_axioms: Vec<String>,

    /// Keep trait impl declarations emitted by Aeneas instead of filtering CoreModels impls.
    #[arg(long)]
    pub keep_trait_impls: bool,

    /// Optional list of extracted function names to include (in addition to all types).
    #[arg(long = "extract-def")]
    pub extract_defs: Vec<String>,

    /// Timeout in seconds for `cargo hax into lean` extraction.
    #[arg(long)]
    pub hax_timeout_secs: Option<u64>,

    /// Timeout in seconds for `lean` / `lake comparator` verification.
    #[arg(long)]
    pub lean_timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OutputFormat {
    Json,
    Text,
}

#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    /// Output format (`json` or `text`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    pub format: OutputFormat,

    /// Verification mode whose toolchain prerequisites should be checked.
    #[arg(long, value_enum, default_value_t = VerificationMode::Lightweight)]
    pub mode: VerificationMode,

    /// Lean runtime profile whose offline dependencies should be checked.
    #[arg(long, value_enum, default_value_t = RuntimeProfile::MinimalPrelude)]
    pub runtime_profile: RuntimeProfile,

    /// Optional symbol(s) to probe via Lean `#check` under the selected runtime profile.
    #[arg(long = "check-symbol")]
    pub check_symbols: Vec<String>,
}

#[derive(Debug, Clone, Args)]
pub struct ScaffoldArgs {
    /// Target project root directory.
    #[arg(long, default_value = ".")]
    pub project_root: PathBuf,

    /// Rust crate name to reference in scaffolded Lean specs (defaults to Cargo.toml package name).
    #[arg(long)]
    pub crate_name: Option<String>,

    /// Overwrite existing scaffold files if present.
    #[arg(long)]
    pub force: bool,

    /// Skip writing or updating `.harness-gate/audit.toml`.
    #[arg(long)]
    pub skip_audit: bool,
}
