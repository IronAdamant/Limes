//! Strictly read-only MCP tool handler (`limes-mcp`).
//!
//! Exposes five read-only tools over `velum::mcp` (`Access::ReadOnly`):
//! - `limes_ready`
//! - `limes_scan`
//! - `limes_diff`
//! - `limes_taint`
//! - `limes_audit_deps`
//!
//! Enforces all four Shared Standalone Conventions: per-call `project_root` with
//! `$HOME`/root refusal unless `allow_home_root: true`, compact `<= 2 KiB`
//! default outputs with `verbose: true` opt-in, 5-state `HealthState` distinct
//! from `ToolLedgerState`, and bounded `wait_ms` non-error indexing replies.

use std::env;
use std::path::PathBuf;

use crate::axiom_scan::AxiomScanner;
use crate::dep_audit::DependencyAuditor;
use crate::ratchet::TcbRatchet;
use crate::ready::{ReadyProbe, DEFAULT_WAIT_MS};
use crate::report::LedgerReporter;
use crate::taint_graph::TaintGraph;
use crate::velum::compact::{shape_json_object, shape_text, CompactConfig};
use crate::velum::json::JsonValue;
use crate::velum::mcp::{
    ErrorClass, McpHandler, McpServerInfo, ToolAnnotations, ToolResult, ToolSpec,
};
use crate::velum::root::{discover_git_root, RootError};

/// Strictly read-only MCP handler for Limes.
#[derive(Debug, Clone, Default)]
pub struct LimesMcpHandler;

impl McpHandler for LimesMcpHandler {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "limes-mcp".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            instructions: "Read-only Trust-Boundary & TCB Axiom Ledger MCP server. \
                Pass project_root per call; responses are compact by default (pass verbose: true for full ledgers)."
                .to_string(),
        }
    }

    fn tools(&self) -> Vec<ToolSpec> {
        vec![
            make_tool(
                "limes_ready",
                "Probe 5-state workspace TCB cache health and 5-state host tool ledger (git, cargo-expand, ssh-keygen).",
                base_props(vec![]),
            ),
            make_tool(
                "limes_scan",
                "Scan Rust workspace over Law G4 file union and emit deterministic TCB Axiom Ledger (JSON or Markdown).",
                base_props(vec![
                    ("expand", prop("boolean", "Invoke optional cargo-expand when installed.")),
                    ("format", prop("string", "Output format: 'json' (default) or 'markdown'.")),
                    ("wait_ms", prop("integer", "Bounded wait ceiling in milliseconds (default 5000).")),
                ]),
            ),
            make_tool(
                "limes_diff",
                "Compare base git revision vs working tree or staged index for added/modified/removed TCB axioms and Sigillum ratchet status.",
                base_props(vec![
                    ("base", prop("string", "Base git revision (default 'HEAD').")),
                    ("staged", prop("boolean", "Diff staged index instead of working tree.")),
                    ("ratchet", prop("boolean", "Fail on any added/modified axiom not approved in signed .sigillum/allowlist.json.")),
                    ("expand", prop("boolean", "Invoke optional cargo-expand when installed.")),
                    ("wait_ms", prop("integer", "Bounded wait ceiling in milliseconds (default 5000).")),
                ]),
            ),
            make_tool(
                "limes_taint",
                "Query transitive TCB taint graph: forward tcb_axioms(symbol) or reverse blast radius voided_if_false(axiom).",
                base_props(vec![
                    ("symbol", prop("string", "Function or module symbol for forward tcb_axioms(F) query.")),
                    ("axiom", prop("string", "Axiom ID (e.g. TCB-001) or file:line for reverse voided_if_false(A) query.")),
                    ("wait_ms", prop("integer", "Bounded wait ceiling in milliseconds (default 5000).")),
                ]),
            ),
            make_tool(
                "limes_audit_deps",
                "Audit Cargo.lock external transitive crates, workspace Cargo.toml manifests, build.rs scripts, and proc-macro crates.",
                base_props(vec![]),
            ),
        ]
    }

    fn call_tool(&self, name: &str, args: &JsonValue) -> ToolResult {
        match name {
            "limes_ready" => handle_ready(args),
            "limes_scan" => handle_scan(args),
            "limes_diff" => handle_diff(args),
            "limes_taint" => handle_taint(args),
            "limes_audit_deps" => handle_audit_deps(args),
            other => ToolResult::err(ErrorClass::NotFound, format!("unknown tool '{other}'")),
        }
    }
}

fn reject_unknown_args(args: &JsonValue, allowed: &[&str]) -> Result<(), ToolResult> {
    let Some(obj) = args.as_object() else {
        return Err(ToolResult::err(
            ErrorClass::InvalidParams,
            "tool arguments must be a JSON object",
        ));
    };
    for (k, _) in obj {
        if !allowed.contains(&k.as_str()) {
            return Err(ToolResult::err(
                ErrorClass::InvalidParams,
                format!("unknown parameter '{k}' (additionalProperties: false)"),
            ));
        }
    }
    Ok(())
}

fn handle_ready(args: &JsonValue) -> ToolResult {
    if let Err(err) = reject_unknown_args(args, &["project_root", "allow_home_root", "verbose"]) {
        return err;
    }
    let allow_home = match arg_bool(args, "allow_home_root", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let verbose = match arg_bool(args, "verbose", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let repo_root = match resolve_root_arg(args, allow_home) {
        Ok(r) => r,
        Err(err) => return err,
    };

    let probe = ReadyProbe::new(allow_home, None);
    match probe.probe(&repo_root) {
        Ok((json, _)) => format_json_result(json, verbose),
        Err(msg) if msg.contains("unsafe ") || msg.contains("refusing ") => {
            ToolResult::err(ErrorClass::PolicyDenied, msg)
        }
        Err(msg) => ToolResult::err(ErrorClass::Internal, msg),
    }
}

fn handle_scan(args: &JsonValue) -> ToolResult {
    if let Err(err) = reject_unknown_args(
        args,
        &[
            "project_root",
            "allow_home_root",
            "verbose",
            "expand",
            "wait_ms",
            "format",
        ],
    ) {
        return err;
    }
    let allow_home = match arg_bool(args, "allow_home_root", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let verbose = match arg_bool(args, "verbose", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let expand = match arg_bool(args, "expand", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let wait_ms = match arg_u64(args, "wait_ms", DEFAULT_WAIT_MS) {
        Ok(n) => n,
        Err(err) => return err,
    };
    let format = match arg_opt_str(args, "format") {
        Ok(Some(f)) => f,
        Ok(None) => "json",
        Err(err) => return err,
    };
    if format != "json" && format != "markdown" {
        return ToolResult::err(
            ErrorClass::InvalidParams,
            "format must be 'json' or 'markdown'",
        );
    }

    let repo_root = match resolve_root_arg(args, allow_home) {
        Ok(r) => r,
        Err(err) => return err,
    };

    let root_owned = repo_root.clone();
    let bounded = ReadyProbe::run_bounded(wait_ms, "limes_scan", move || {
        let scan = AxiomScanner::new(expand, allow_home).scan_workspace(&root_owned)?;
        let deps = DependencyAuditor::new(allow_home).audit_for_ledger(&root_owned)?;
        let prov = LedgerReporter::stamp_provenance(&root_owned);
        Ok::<_, String>((scan, deps, prov))
    });

    match bounded {
        Err(msg) => ToolResult::err(ErrorClass::Internal, msg),
        Ok(Err(indexing_json)) => format_json_result(indexing_json, verbose),
        Ok(Ok(Err(msg))) => ToolResult::err(ErrorClass::Internal, msg),
        Ok(Ok(Ok((scan, deps, prov)))) => {
            if let Some(reason) = scan.denominator.fail_closed_reason() {
                return ToolResult::err(
                    ErrorClass::Internal,
                    format!("law_g4_denominator_failed:{reason}"),
                );
            }
            let scan_json = LedgerReporter::scan_to_json(&scan, &deps, &prov);
            let graph = TaintGraph::build(&scan.sources, &scan.axioms);
            ReadyProbe::new(allow_home, None).persist_external_state(
                &scan.repo_root,
                "scan.json",
                &scan_json,
                Some((
                    scan.denominator.scanned_file_count,
                    scan.axioms.len(),
                    graph.nodes().len(),
                    &prov.git_commit,
                    &prov.git_tree,
                )),
            );
            if format == "markdown" {
                let md = LedgerReporter::scan_to_markdown(&scan, &deps, &prov);
                let shaped = shape_text(&md, &mcp_compact_cfg(verbose));
                ToolResult::ok_fenced(shaped.text)
            } else {
                format_json_result(scan_json, verbose)
            }
        }
    }
}

fn handle_diff(args: &JsonValue) -> ToolResult {
    if let Err(err) = reject_unknown_args(
        args,
        &[
            "project_root",
            "allow_home_root",
            "verbose",
            "base",
            "staged",
            "ratchet",
            "expand",
            "wait_ms",
        ],
    ) {
        return err;
    }
    let allow_home = match arg_bool(args, "allow_home_root", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let verbose = match arg_bool(args, "verbose", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let base = match arg_opt_str(args, "base") {
        Ok(Some(b)) => b.to_string(),
        Ok(None) => "HEAD".to_string(),
        Err(err) => return err,
    };
    let staged = match arg_bool(args, "staged", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let enforce_ratchet = match arg_bool(args, "ratchet", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let expand = match arg_bool(args, "expand", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let wait_ms = match arg_u64(args, "wait_ms", DEFAULT_WAIT_MS) {
        Ok(n) => n,
        Err(err) => return err,
    };

    let repo_root = match resolve_root_arg(args, allow_home) {
        Ok(r) => r,
        Err(err) => return err,
    };

    let ratchet = TcbRatchet {
        base_rev: base,
        staged,
        enforce_ratchet,
        expand,
        allow_home_root: allow_home,
    };
    let bounded = ReadyProbe::run_bounded(wait_ms, "limes_diff", move || {
        let diff = ratchet.evaluate(&repo_root)?;
        let prov = LedgerReporter::stamp_provenance(&diff.repo_root);
        Ok::<_, String>((diff, prov))
    });

    match bounded {
        Err(msg) => ToolResult::err(ErrorClass::Internal, msg),
        Ok(Err(indexing_json)) => format_json_result(indexing_json, verbose),
        Ok(Ok(Err(msg))) => ToolResult::err(ErrorClass::Internal, msg),
        Ok(Ok(Ok((diff, prov)))) => {
            if let Some(reason) = diff.denominator.fail_closed_reason() {
                return ToolResult::err(
                    ErrorClass::Internal,
                    format!("law_g4_denominator_failed:{reason}"),
                );
            }
            let diff_json = LedgerReporter::diff_to_json(&diff, &prov);
            ReadyProbe::new(allow_home, None).persist_external_state(
                &diff.repo_root,
                "diff.json",
                &diff_json,
                Some((
                    diff.denominator.scanned_file_count,
                    diff.total_axioms,
                    0,
                    &prov.git_commit,
                    &prov.git_tree,
                )),
            );
            format_json_result(diff_json, verbose)
        }
    }
}

fn handle_taint(args: &JsonValue) -> ToolResult {
    if let Err(err) = reject_unknown_args(
        args,
        &[
            "project_root",
            "allow_home_root",
            "verbose",
            "wait_ms",
            "symbol",
            "axiom",
        ],
    ) {
        return err;
    }
    let allow_home = match arg_bool(args, "allow_home_root", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let verbose = match arg_bool(args, "verbose", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let wait_ms = match arg_u64(args, "wait_ms", DEFAULT_WAIT_MS) {
        Ok(n) => n,
        Err(err) => return err,
    };
    let sym = match arg_opt_str(args, "symbol") {
        Ok(s) => s.map(str::to_string),
        Err(err) => return err,
    };
    let ax = match arg_opt_str(args, "axiom") {
        Ok(a) => a.map(str::to_string),
        Err(err) => return err,
    };

    let query = match (sym, ax) {
        (Some(s), None) => (true, s),
        (None, Some(a)) => (false, a),
        _ => {
            return ToolResult::err(
                ErrorClass::InvalidParams,
                "provide exactly one non-empty parameter: 'symbol' or 'axiom'",
            );
        }
    };

    let repo_root = match resolve_root_arg(args, allow_home) {
        Ok(r) => r,
        Err(err) => return err,
    };

    let bounded = ReadyProbe::run_bounded(wait_ms, "limes_taint", move || {
        let scan = AxiomScanner::new(false, allow_home)
            .scan_workspace(&repo_root)
            .map_err(|m| (ErrorClass::Internal, m))?;
        if let Some(reason) = scan.denominator.fail_closed_reason() {
            return Err((
                ErrorClass::Internal,
                format!("law_g4_denominator_failed:{reason}"),
            ));
        }
        let graph = TaintGraph::build(&scan.sources, &scan.axioms);
        let (is_forward, target) = query;
        if is_forward {
            let hits = graph
                .tcb_axioms(&target)
                .map_err(|m| (ErrorClass::NotFound, m))?;
            Ok(LedgerReporter::forward_taint_to_json(&target, &hits))
        } else {
            let callers = graph
                .voided_if_false(&target)
                .map_err(|m| (ErrorClass::NotFound, m))?;
            Ok(LedgerReporter::reverse_taint_to_json(&target, &callers))
        }
    });

    match bounded {
        Err(msg) => ToolResult::err(ErrorClass::Internal, msg),
        Ok(Err(indexing_json)) => format_json_result(indexing_json, verbose),
        Ok(Ok(Err((cls, msg)))) => ToolResult::err(cls, msg),
        Ok(Ok(Ok(json))) => format_json_result(json, verbose),
    }
}

fn handle_audit_deps(args: &JsonValue) -> ToolResult {
    if let Err(err) = reject_unknown_args(args, &["project_root", "allow_home_root", "verbose"]) {
        return err;
    }
    let allow_home = match arg_bool(args, "allow_home_root", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let verbose = match arg_bool(args, "verbose", false) {
        Ok(b) => b,
        Err(err) => return err,
    };
    let repo_root = match resolve_root_arg(args, allow_home) {
        Ok(r) => r,
        Err(err) => return err,
    };

    match DependencyAuditor::new(allow_home).audit(&repo_root) {
        Ok(report) => format_json_result(LedgerReporter::dep_audit_to_json(&report), verbose),
        Err(msg) => ToolResult::err(ErrorClass::Internal, msg),
    }
}

fn resolve_root_arg(args: &JsonValue, allow_home: bool) -> Result<PathBuf, ToolResult> {
    let start = match args.get("project_root") {
        None | Some(JsonValue::Null) => env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        Some(JsonValue::Str(p)) if !p.trim().is_empty() => PathBuf::from(p),
        Some(JsonValue::Str(_)) => {
            return Err(ToolResult::err(
                ErrorClass::InvalidParams,
                "project_root must not be empty or whitespace",
            ));
        }
        Some(_) => {
            return Err(ToolResult::err(
                ErrorClass::InvalidParams,
                "project_root must be a string",
            ));
        }
    };
    discover_git_root(&start, allow_home).map_err(|e| match e {
        RootError::HomeDirRefused(_)
        | RootError::FilesystemRootRefused(_)
        | RootError::UnsafePath(_) => ToolResult::err(ErrorClass::PolicyDenied, e.to_string()),
        RootError::InvalidPath(_) => ToolResult::err(ErrorClass::InvalidParams, e.to_string()),
        RootError::NotGitRepo(_) | RootError::NoValidWorkspace { .. } => {
            ToolResult::err(ErrorClass::NotFound, e.to_string())
        }
    })
}

fn mcp_compact_cfg(verbose: bool) -> CompactConfig {
    if verbose {
        CompactConfig::verbose()
    } else {
        CompactConfig::default().with_hint("Pass verbose: true for full output.")
    }
}

fn format_json_result(val: JsonValue, verbose: bool) -> ToolResult {
    let shaped = shape_json_object(val, &mcp_compact_cfg(verbose));
    ToolResult::ok_fenced(shaped.serialized)
}

fn arg_opt_str<'a>(args: &'a JsonValue, key: &str) -> Result<Option<&'a str>, ToolResult> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) if !s.trim().is_empty() => Ok(Some(s.as_str())),
        Some(JsonValue::Str(_)) => Err(ToolResult::err(
            ErrorClass::InvalidParams,
            format!("'{key}' must not be empty or whitespace"),
        )),
        Some(_) => Err(ToolResult::err(
            ErrorClass::InvalidParams,
            format!("'{key}' must be a string"),
        )),
    }
}

fn arg_bool(args: &JsonValue, key: &str, default: bool) -> Result<bool, ToolResult> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(JsonValue::Bool(b)) => Ok(*b),
        Some(_) => Err(ToolResult::err(
            ErrorClass::InvalidParams,
            format!("'{key}' must be a boolean"),
        )),
    }
}

fn arg_u64(args: &JsonValue, key: &str, default: u64) -> Result<u64, ToolResult> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(JsonValue::Int(n)) if *n >= 0 => Ok(*n as u64),
        Some(_) => Err(ToolResult::err(
            ErrorClass::InvalidParams,
            format!("'{key}' must be a non-negative integer"),
        )),
    }
}

fn prop(ty: &str, desc: &str) -> JsonValue {
    JsonValue::object(vec![
        ("type", JsonValue::Str(ty.to_string())),
        ("description", JsonValue::Str(desc.to_string())),
    ])
}

fn base_props(extra: Vec<(&str, JsonValue)>) -> JsonValue {
    let mut props = vec![
        (
            "project_root",
            prop("string", "Optional path inside target git repository."),
        ),
        (
            "allow_home_root",
            prop(
                "boolean",
                "Explicit override to allow $HOME or filesystem root (default false).",
            ),
        ),
        (
            "verbose",
            prop(
                "boolean",
                "Disable compact <= 2 KiB shaping and emit full ledger (default false).",
            ),
        ),
    ];
    props.extend(extra);
    JsonValue::object(vec![
        ("type", JsonValue::Str("object".to_string())),
        ("properties", JsonValue::object(props)),
        ("additionalProperties", JsonValue::Bool(false)),
    ])
}

fn make_tool(name: &str, description: &str, input_schema: JsonValue) -> ToolSpec {
    ToolSpec {
        name: name.to_string(),
        description: description.to_string(),
        input_schema,
        annotations: ToolAnnotations {
            title: name.to_string(),
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        },
    }
}
