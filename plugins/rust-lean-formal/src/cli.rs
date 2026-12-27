use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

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

    /// Explicit path to the cargo-hax executable.
    #[arg(long, global = true)]
    pub cargo_hax: Option<PathBuf>,

    /// Explicit path to the lean executable.
    #[arg(long, global = true)]
    pub lean: Option<PathBuf>,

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
    /// Check required formal verification tools (cargo, rustc, cargo-hax, lean).
    Doctor(DoctorArgs),
    /// Scaffold starter Lean proof files, lean-formal.toml, and audit rules for a Rust project.
    Scaffold(ScaffoldArgs),
}

#[derive(Debug, Clone, Args)]
pub struct VerifyArgs {
    /// Path to .harness-gate/lean-formal.toml configuration file.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Path to the Rust Cargo.toml manifest.
    #[arg(long)]
    pub manifest: Option<PathBuf>,

    /// Optional package or crate name inside a Cargo workspace.
    #[arg(long, alias = "crate")]
    pub package: Option<String>,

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

    /// Lean specification file(s) containing theorems and `#print axioms` checks.
    #[arg(long = "spec")]
    pub specs: Vec<PathBuf>,

    /// Required theorem name(s). If omitted, auto-discovered from `#print axioms` in specs.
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

    /// Timeout in seconds for `lean` verification.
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
