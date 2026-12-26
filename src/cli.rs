//! CLI flag parsing, subcommand routing, and compact output shaping for `limes`.
//!
//! Exit code contract:
//! - `0`: clean scan / approved diff / ready / help or version printed.
//! - `1`: fail-closed refusal (`$HOME`/root), empty/incomplete Law G4 denominator,
//!   undocumented `unsafe`, unapproved TCB growth, allowlist drift/invalid sig,
//!   or unknown taint target.
//! - `2`: CLI usage error (unknown flag, forbidden `--allowlist` override, IO error).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::axiom_scan::AxiomScanner;
use crate::dep_audit::DependencyAuditor;
use crate::path_guard::OutputPathGuard;
use crate::ratchet::TcbRatchet;
use crate::ready::{ReadyProbe, DEFAULT_WAIT_MS};
use crate::report::LedgerReporter;
use crate::taint_graph::TaintGraph;
use crate::velum::compact::{shape_json_object, shape_text, CompactConfig};
use crate::velum::json::JsonValue;
use crate::velum::root::discover_git_root;

/// Captured CLI invocation result (`exit_code`, `stdout`, `stderr`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Top-level `limes` CLI command runner.
#[derive(Debug, Clone, Default)]
pub struct CliRunner;

impl CliRunner {
    /// Parses `args` (excluding argv[0]) and executes the requested subcommand.
    pub fn run(args: &[String]) -> CliOutput {
        if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
            return CliOutput {
                exit_code: 0,
                stdout: help_text().to_string(),
                stderr: String::new(),
            };
        }
        if matches!(args[0].as_str(), "-V" | "--version") {
            return CliOutput {
                exit_code: 0,
                stdout: format!("limes {}\n", env!("CARGO_PKG_VERSION")),
                stderr: String::new(),
            };
        }

        let sub = args[0].as_str();
        let rest = &args[1..];
        let opts = match parse_flags(rest) {
            Ok(o) => o,
            Err(msg) => {
                return CliOutput {
                    exit_code: 2,
                    stdout: String::new(),
                    stderr: format!("error: {msg}\n"),
                };
            }
        };

        if opts.help {
            return CliOutput {
                exit_code: 0,
                stdout: help_text().to_string(),
                stderr: String::new(),
            };
        }

        let start = opts
            .project_root
            .clone()
            .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

        match sub {
            "ready" => run_ready(&start, &opts),
            "warm" => run_warm(&start, &opts),
            "scan" => run_scan(&start, &opts),
            "diff" => run_diff(&start, &opts),
            "taint" => run_taint(&start, &opts),
            "audit-deps" => run_audit_deps(&start, &opts),
            other => CliOutput {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: unknown subcommand '{other}' (run 'limes --help')\n"),
            },
        }
    }
}

#[derive(Debug, Default)]
struct ParsedFlags {
    project_root: Option<PathBuf>,
    allow_home_root: bool,
    cache_dir: Option<PathBuf>,
    verbose: bool,
    json: bool,
    markdown: bool,
    expand: bool,
    staged: bool,
    ratchet: bool,
    base: String,
    receipt: Option<PathBuf>,
    symbol: Option<String>,
    axiom: Option<String>,
    wait_ms: u64,
    help: bool,
}

fn parse_flags(args: &[String]) -> Result<ParsedFlags, String> {
    let mut f = ParsedFlags {
        base: "HEAD".to_string(),
        wait_ms: DEFAULT_WAIT_MS,
        ..ParsedFlags::default()
    };
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => f.help = true,
            "--allow-home-root" => f.allow_home_root = true,
            "--verbose" => f.verbose = true,
            "--json" => f.json = true,
            "--markdown" => f.markdown = true,
            "--expand" => f.expand = true,
            "--staged" => f.staged = true,
            "--ratchet" => f.ratchet = true,
            "--project-root" => {
                f.project_root = Some(PathBuf::from(next_val(args, &mut i, "--project-root")?));
            }
            "--cache-dir" => {
                f.cache_dir = Some(PathBuf::from(next_val(args, &mut i, "--cache-dir")?));
            }
            "--base" => {
                f.base = next_val(args, &mut i, "--base")?;
            }
            "--receipt" => {
                f.receipt = Some(PathBuf::from(next_val(args, &mut i, "--receipt")?));
            }
            "--symbol" => {
                f.symbol = Some(next_val(args, &mut i, "--symbol")?);
            }
            "--axiom" => {
                f.axiom = Some(next_val(args, &mut i, "--axiom")?);
            }
            "--wait-ms" => {
                let raw = next_val(args, &mut i, "--wait-ms")?;
                f.wait_ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --wait-ms integer '{raw}'"))?;
            }
            arg if arg == "--allowlist" || arg.starts_with("--allowlist=") => {
                return Err(
                    "--allowlist override is forbidden (Law G2: hardcoded .sigillum/allowlist.json only)"
                        .to_string(),
                );
            }
            unknown => {
                return Err(format!("unknown argument '{unknown}'"));
            }
        }
        i += 1;
    }
    if f.json && f.markdown {
        return Err(
            "conflicting output format flags: cannot pass both --json and --markdown".to_string(),
        );
    }
    Ok(f)
}

fn next_val(args: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn compact_cfg(verbose: bool) -> CompactConfig {
    if verbose {
        CompactConfig::verbose()
    } else {
        CompactConfig::default().with_hint("Pass --verbose (or verbose: true) for full output.")
    }
}

fn emit_json(val: JsonValue, verbose: bool, exit_code: i32) -> CliOutput {
    let shaped = shape_json_object(val, &compact_cfg(verbose));
    let body = if verbose {
        shaped.value.to_json_pretty()
    } else {
        shaped.serialized
    };
    CliOutput {
        exit_code,
        stdout: format!("{body}\n"),
        stderr: String::new(),
    }
}

fn run_ready(start: &Path, opts: &ParsedFlags) -> CliOutput {
    let probe = ReadyProbe::new(opts.allow_home_root, opts.cache_dir.clone());
    match probe.probe(start) {
        Ok((json, healthy)) => emit_json(json, opts.verbose, if healthy { 0 } else { 1 }),
        Err(msg) if opts.json => {
            let err_json = JsonValue::object(vec![
                ("schema_version", JsonValue::Int(1)),
                ("tool", JsonValue::Str("limes".to_string())),
                (
                    "version",
                    JsonValue::Str(env!("CARGO_PKG_VERSION").to_string()),
                ),
                ("ready", JsonValue::Bool(false)),
                ("health", JsonValue::Str("ERROR".to_string())),
                ("state", JsonValue::Str("error".to_string())),
                ("summary", JsonValue::Str(msg.clone())),
                ("error", JsonValue::Str(msg.clone())),
            ]);
            let mut out = emit_json(err_json, opts.verbose, 1);
            out.stderr = format!("error: {msg}\n");
            out
        }
        Err(msg) => CliOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: {msg}\n"),
        },
    }
}

fn run_warm(start: &Path, opts: &ParsedFlags) -> CliOutput {
    let probe = ReadyProbe::new(opts.allow_home_root, opts.cache_dir.clone());
    match probe.warm(start) {
        Ok(json) => emit_json(json, opts.verbose, 0),
        Err(msg) => CliOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: {msg}\n"),
        },
    }
}

fn run_scan(start: &Path, opts: &ParsedFlags) -> CliOutput {
    let repo_root = match discover_git_root(start, opts.allow_home_root) {
        Ok(r) => r,
        Err(e) => {
            return CliOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("error: {e}\n"),
            };
        }
    };

    let expand = opts.expand;
    let allow_home = opts.allow_home_root;
    let expand_ms = opts.wait_ms.saturating_sub(75).max(50);
    let root_owned = repo_root.clone();

    let bounded = ReadyProbe::run_bounded(opts.wait_ms, "limes scan", move || {
        let scan = AxiomScanner::new(expand, allow_home)
            .with_expand_timeout_ms(expand_ms)
            .scan_workspace(&root_owned)?;
        let deps = DependencyAuditor::new(allow_home).audit_for_ledger(&root_owned)?;
        let prov = LedgerReporter::stamp_provenance(&root_owned);
        Ok::<_, String>((scan, deps, prov))
    });

    match bounded {
        Err(msg) => CliOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: {msg}\n"),
        },
        Ok(Err(indexing_json)) => emit_json(indexing_json, opts.verbose, 0),
        Ok(Ok(Err(msg))) => CliOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: {msg}\n"),
        },
        Ok(Ok(Ok((scan, deps, prov)))) => {
            let exit_code = if scan.denominator.is_valid() { 0 } else { 1 };
            let json = LedgerReporter::scan_to_json(&scan, &deps, &prov);
            if scan.denominator.is_valid() {
                let graph = TaintGraph::build(&scan.sources, &scan.axioms);
                ReadyProbe::new(opts.allow_home_root, opts.cache_dir.clone())
                    .persist_external_state(
                        &repo_root,
                        "scan.json",
                        &json,
                        Some((
                            scan.denominator.scanned_file_count,
                            scan.axioms.len(),
                            graph.nodes().len(),
                            &prov.git_commit,
                            &prov.git_tree,
                        )),
                    );
            }
            if opts.markdown && !opts.json {
                let md = LedgerReporter::scan_to_markdown(&scan, &deps, &prov);
                let shaped = shape_text(&md, &compact_cfg(opts.verbose));
                CliOutput {
                    exit_code,
                    stdout: format!("{}\n", shaped.text),
                    stderr: String::new(),
                }
            } else {
                emit_json(json, opts.verbose, exit_code)
            }
        }
    }
}

fn run_diff(start: &Path, opts: &ParsedFlags) -> CliOutput {
    if let Some(ref receipt_path) = opts.receipt {
        if let Err(msg) = OutputPathGuard::validate_file_output(receipt_path, "--receipt") {
            return CliOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("error: {msg}\n"),
            };
        }
    }
    let repo_root = match discover_git_root(start, opts.allow_home_root) {
        Ok(r) => r,
        Err(e) => {
            return CliOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("error: {e}\n"),
            };
        }
    };

    let ratchet = TcbRatchet {
        base_rev: opts.base.clone(),
        staged: opts.staged,
        enforce_ratchet: opts.ratchet,
        expand: opts.expand,
        allow_home_root: opts.allow_home_root,
    };
    let bounded = ReadyProbe::run_bounded(opts.wait_ms, "limes diff", move || {
        let diff = ratchet.evaluate(&repo_root)?;
        let prov = LedgerReporter::stamp_provenance(&diff.repo_root);
        Ok::<_, String>((diff, prov))
    });

    match bounded {
        Err(msg) => CliOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: {msg}\n"),
        },
        Ok(Err(indexing_json)) => emit_json(indexing_json, opts.verbose, 0),
        Ok(Ok(Err(msg))) => CliOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: {msg}\n"),
        },
        Ok(Ok(Ok((diff, prov)))) => {
            let receipt_rel = opts
                .receipt
                .as_deref()
                .and_then(|p| LedgerReporter::repo_relative_receipt(&diff.repo_root, p));
            let json =
                LedgerReporter::diff_to_json_with_receipt(&diff, &prov, receipt_rel.as_deref());
            ReadyProbe::new(opts.allow_home_root, opts.cache_dir.clone()).persist_external_state(
                &diff.repo_root,
                "diff.json",
                &json,
                None,
            );
            if let Some(ref receipt_path) = opts.receipt {
                let safe_dest =
                    match OutputPathGuard::validate_file_output(receipt_path, "--receipt") {
                        Ok(p) => p,
                        Err(msg) => {
                            return CliOutput {
                                exit_code: 1,
                                stdout: String::new(),
                                stderr: format!("error: {msg}\n"),
                            };
                        }
                    };
                if let Err(e) = fs::write(&safe_dest, json.to_json_pretty()) {
                    return CliOutput {
                        exit_code: 2,
                        stdout: String::new(),
                        stderr: format!("error: failed to write receipt: {e}\n"),
                    };
                }
            }
            let exit_code = if diff.ratchet_passed { 0 } else { 1 };
            emit_json(json, opts.verbose, exit_code)
        }
    }
}

fn run_taint(start: &Path, opts: &ParsedFlags) -> CliOutput {
    let query = match (&opts.symbol, &opts.axiom) {
        (Some(sym), None) => (true, sym.clone()),
        (None, Some(ax)) => (false, ax.clone()),
        _ => {
            return CliOutput {
                exit_code: 2,
                stdout: String::new(),
                stderr: "error: specify exactly one of --symbol <fn_or_mod> or --axiom <id_or_file_line>\n"
                    .to_string(),
            };
        }
    };

    let repo_root = match discover_git_root(start, opts.allow_home_root) {
        Ok(r) => r,
        Err(e) => {
            return CliOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("error: {e}\n"),
            };
        }
    };

    let allow_home = opts.allow_home_root;
    let bounded = ReadyProbe::run_bounded(opts.wait_ms, "limes taint", move || {
        let scan = AxiomScanner::new(false, allow_home).scan_workspace(&repo_root)?;
        if let Some(reason) = scan.denominator.fail_closed_reason() {
            return Err(format!("law_g4_denominator_failed:{reason}"));
        }
        let graph = TaintGraph::build(&scan.sources, &scan.axioms);
        let (is_forward, target) = query;
        if is_forward {
            let hits = graph.tcb_axioms(&target)?;
            Ok::<_, String>(LedgerReporter::forward_taint_to_json(&target, &hits))
        } else {
            let callers = graph.voided_if_false(&target)?;
            Ok::<_, String>(LedgerReporter::reverse_taint_to_json(&target, &callers))
        }
    });

    match bounded {
        Err(msg) => CliOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: {msg}\n"),
        },
        Ok(Err(indexing_json)) => emit_json(indexing_json, opts.verbose, 0),
        Ok(Ok(Err(msg))) => CliOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: {msg}\n"),
        },
        Ok(Ok(Ok(json))) => emit_json(json, opts.verbose, 0),
    }
}

fn run_audit_deps(start: &Path, opts: &ParsedFlags) -> CliOutput {
    let repo_root = match discover_git_root(start, opts.allow_home_root) {
        Ok(r) => r,
        Err(e) => {
            return CliOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("error: {e}\n"),
            };
        }
    };
    match DependencyAuditor::new(opts.allow_home_root).audit(&repo_root) {
        Ok(report) => emit_json(LedgerReporter::dep_audit_to_json(&report), opts.verbose, 0),
        Err(msg) => CliOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: {msg}\n"),
        },
    }
}

fn help_text() -> &'static str {
    "limes - Trust-Boundary & TCB Axiom Ledger (pure-std Rust)\n\n\
USAGE:\n  \
  limes ready [--json] [--project-root <DIR>] [--allow-home-root] [--cache-dir <DIR>] [--verbose]\n  \
  limes warm [--json] [--project-root <DIR>] [--allow-home-root] [--cache-dir <DIR>]\n  \
  limes scan [--json|--markdown] [--expand] [--wait-ms <MS>] [--project-root <DIR>] [--allow-home-root] [--verbose]\n  \
  limes diff [--base <REV>] [--staged] [--ratchet] [--expand] [--receipt <PATH>] [--wait-ms <MS>] [--project-root <DIR>] [--allow-home-root] [--verbose] [--json]\n  \
  limes taint (--symbol <FN_OR_MOD> | --axiom <ID_OR_FILE_LINE>) [--wait-ms <MS>] [--project-root <DIR>] [--allow-home-root] [--verbose] [--json]\n  \
  limes audit-deps [--project-root <DIR>] [--allow-home-root] [--verbose] [--json]\n"
}
