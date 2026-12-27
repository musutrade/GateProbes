#![forbid(unsafe_code)]

use clap::Parser;
use gateprobes_rust_lean::cli::{Cli, Command};
use gateprobes_rust_lean::scaffold::run_scaffold;
use gateprobes_rust_lean::toolchain::{
    discover_toolchain, format_doctor_report, run_doctor_for_mode,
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
            let report = run_doctor_for_mode(&toolchain, args.mode);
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
