//! Entrypoint for the `limes` CLI binary.

#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

use limes::cli::CliRunner;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let out = CliRunner::run(&args);
    if !out.stdout.is_empty() {
        let _ = io::stdout().write_all(out.stdout.as_bytes());
    }
    if !out.stderr.is_empty() {
        let _ = io::stderr().write_all(out.stderr.as_bytes());
    }
    ExitCode::from(out.exit_code.clamp(0, 255) as u8)
}
