#![forbid(unsafe_code)]

use clap::Parser;
use gateprobes_rust_lean::cli::{Cli, Command};
use gateprobes_rust_lean::runtime::ResolvedRuntimeConfig;
use gateprobes_rust_lean::scaffold::run_scaffold;
use gateprobes_rust_lean::toolchain::{
    discover_toolchain, format_doctor_report, run_doctor_for_profile,
};
use gateprobes_rust_lean::verify::run_verify;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn dispatch(cli: Cli) -> anyhow::Result<bool> {
    match cli.command {
        Command::Doctor(args) => {
            let toolchain = discover_toolchain(&cli.toolchain);
            let mut runtime_cfg = ResolvedRuntimeConfig::for_profile(args.runtime_profile);
            runtime_cfg.bundle_dir = cli.toolchain.runtime_bundle.clone();
            runtime_cfg.required_symbols = args.check_symbols.clone();
            if let Some(lock_path) = &cli.toolchain.tool_lock {
                let bytes = std::fs::read(lock_path).map_err(|e| {
                    anyhow::anyhow!("failed to read tool_lock {}: {e}", lock_path.display())
                })?;
                runtime_cfg.tool_lock_path = Some(lock_path.clone());
                runtime_cfg.tool_lock_sha256 =
                    Some(gateprobes_rust_lean::runtime::sha256_bytes(&bytes));
            }
            let report = run_doctor_for_profile(&toolchain, args.mode, &runtime_cfg);
            println!("{}", format_doctor_report(&report, &args)?);
            Ok(report.healthy)
        }
        Command::Scaffold(args) => {
            let report = run_scaffold(&args)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(true)
        }
        Command::Verify(args) => {
            let report = run_verify(&args, &cli.toolchain)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(report.passed)
        }
    }
}
