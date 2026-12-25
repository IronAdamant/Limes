# Changelog

All notable changes to **Limes** (Trust-Boundary & TCB Axiom Ledger and Transitive Taint-Graph Analyzer — Backend `#16`) are documented in this file.

## [0.1.0] - 2026-12-26

### Added
- **Pure-`std` Zero-Dependency Rust Crate (`#![forbid(unsafe_code)]`, `Cargo.lock` = 1 package):** Two binaries (`limes`, `limes-mcp`) with strictly `<500` executable LOC per module and full `wiki-local/` documentation.
- **Comment/String-Immune TCB Axiom Scanner (`src/rust_strip.rs`, `src/axiom_rules.rs`, `src/axiom_scan.rs`):** Scans Law G4 `velum::git_union` working trees for `unsafe_*`, `ffi_boundary`, `memory_escape`, `formal_axiom`, and `macro_rules!` `unsafe` primitives with `// SAFETY:` binding, `sha256-c1` `line_sha256` hashing, and optional presence-gated `cargo-expand` support.
- **Dependency & Transitive Taint Graph (`src/dep_audit.rs`, `src/call_extract.rs`, `src/taint_graph.rs`):** Audits `Cargo.lock`, workspace `Cargo.toml`s, `build.rs`/`package.build`, and `proc-macro` crates; computes forward `tcb_axioms(F)` and reverse blast radius `voided_if_false(A)`.
- **Monotonic TCB Ratchet & Signed Allowlist (`src/allowlist.rs`, `src/allowlist_sig.rs`, `src/ratchet.rs`):** Enforces monotonic non-expansion in `limes diff` and verifies hardcoded `.sigillum/allowlist.json` + `.sig` (`lineSha256`, `-n sigillum-allowlist`) via trusted OS `ssh-keygen`.
- **Adsertio-Aligned Reporting & Shared Suite Conventions (`src/report.rs`, `src/ready.rs`, `src/cli.rs`, `src/mcp.rs`):** Embedded 21-file **`Velum v0.3.6`** core subset (`stamp=a1897131...`), `summary.added_in_diff` and `limes:<receipt>[#strict]` pointers, 19-dotdir excluded private `git_tree`, strictly read-only MCP server, 5-state `HealthState`, per-call `project_root`, compact-by-default output, and `>4 MiB` MCP `-32600` primitive `id` preservation.

### Security & Adversarial Hardening
- Completed Pass #1 Adversarial QA (`9` fixes), Meta-Review #1 (`MR1-4/6/8/13` + Windows `CREATE_NO_WINDOW`), Pass #2 Adversarial QA (`L-P2-*`), Combined Suites #1 & #2 (`C1-RT-4`, `C2-E2E-1`), and Meta-Review #2 (`MR2-S-6/7`), verified at **86/86** tests passing.
