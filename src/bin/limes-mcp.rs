//! Entrypoint for the strictly read-only `limes-mcp` stdio JSON-RPC 2.0 server.

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use limes::mcp::LimesMcpHandler;
use limes::velum::mcp::{serve_stdio, Access};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [] => {}
        [a] if a == "-h" || a == "--help" => {
            println!(
                "limes-mcp {} — Read-only stdio JSON-RPC 2.0 MCP server\n\
                 USAGE:\n  limes-mcp\n  limes-mcp --help | --version",
                env!("CARGO_PKG_VERSION")
            );
            return ExitCode::SUCCESS;
        }
        [a] if a == "-V" || a == "--version" => {
            println!("limes-mcp {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        other => {
            eprintln!(
                "limes-mcp: unknown or unexpected argument(s): {} (run `limes-mcp --help`)",
                other.join(" ")
            );
            return ExitCode::from(2);
        }
    }

    let handler = LimesMcpHandler;
    match serve_stdio(&handler, Access::ReadOnly) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("limes-mcp fatal I/O error: {e}");
            ExitCode::from(2)
        }
    }
}
