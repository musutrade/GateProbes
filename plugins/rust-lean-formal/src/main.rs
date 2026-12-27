#![forbid(unsafe_code)]

use clap::Parser;
use gateprobes_rust_lean::cli::{Cli, Command};
use gateprobes_rust_lean::scaffold::run_scaffold;
use gateprobes_rust_lean::toolchain::{discover_toolchain, format_doctor_report, run_doctor};
use gateprobes_rust_lean::verify::run_verify;
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: Cli) -> anyhow::Result<bool> {
    match cli.command {
        Command::Doctor(args) => {
            let toolchain = discover_toolchain(&cli.toolchain);
            let report = run_doctor(&toolchain);
            let rendered = format_doctor_report(&report, &args)?;
            println!("{rendered}");
            Ok(report.healthy)
        }
        Command::Verify(args) => {
            let report = run_verify(&args, &cli.toolchain)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(report.passed)
        }
        Command::Scaffold(args) => {
            let report = run_scaffold(&args)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(true)
        }
    }
}
