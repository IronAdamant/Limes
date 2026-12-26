# Limes — Complete Project Documentation

> First-line invariant: **Read this file before any code change.** Limes is a pure-`std`, zero-external-dependency Rust Trust-Boundary & TCB Axiom Ledger and transitive taint-graph analyzer (Backend `#16`). Every Rust source file MUST stay strictly `<500` executable LOC, define at most one primary domain type, contain zero unresolved TODOs, and enforce `#![forbid(unsafe_code)]`.

Updated: 2026-12-26 (`v0.2.11` — Embedded `Velum v0.3.6` Core Sync: `src/velum/git_config.rs` `MR2-S-15`).

## Repository Documentation Policy

- **Root directory:** Strictly `README.md`, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `LLM_Development.md` (no stray `.md` or `.txt` files at root; any future auxiliary notes go under `Text Files/`).
- **Wiki directory (`wiki-local/`):** Markdown only. Update relevant wiki pages, `wiki-local/versions/`, and this file on every file add, rename, or removal.

---

## Documentation & Wiki Files

| Path | Purpose | Deps | Wiki Link |
| :--- | :--- | :--- | :--- |
| `README.md` | Non-technical plain-English overview, everyday usage guide, and quickstart. | None | [index.md](wiki-local/index.md) |
| `AGENTS.md` | Deep technical reference and agent contract (hard invariants, CLI/MCP specs, exit codes, Sigillum allowlist, suite integration). | None | [spec-project.md](wiki-local/spec-project.md) |
| `CHANGELOG.md` | Release changelog summarizing v0.1.0 features, Velum v0.3.6 alignment, and adversarial QA hardening. | None | [v0.2.11.md](wiki-local/versions/v0.2.11.md) |
| `COMPLETE_PROJECT_DOCUMENTATION.md` | Master file inventory and modularity contract (`<500` LOC, 1 primary type per file). | None | [index.md](wiki-local/index.md) |
| `LLM_Development.md` | Append-only chronological development log and phase table. | None | [v0.2.0.md](wiki-local/versions/v0.2.0.md) |
| `wiki-local/spec-project.md` | Engineering specification: 5 axiom categories, taint graph, monotonic ratchet, CLI/MCP contracts, JSON schemas, Velum subset, acceptance criteria. | None | [spec-project.md](wiki-local/spec-project.md) |
| `wiki-local/index.md` | Mermaid `flowchart TD` architecture tree and wiki navigation hub. | None | [index.md](wiki-local/index.md) |
| `wiki-local/glossary.md` | First-principles glossary of TCB, axiom, taint-graph, and suite terms. | None | [glossary.md](wiki-local/glossary.md) |
| `wiki-local/libraries-internal.md` | `<500` LOC internal module breakdown and embedded `Velum v0.3.6` core subset. | None | [libraries-internal.md](wiki-local/libraries-internal.md) |
| `wiki-local/libraries-external.md` | Zero external Rust crate policy + presence-gated out-of-process CLI adapters (`git`, optional `cargo expand`, `ssh-keygen`). | None | [libraries-external.md](wiki-local/libraries-external.md) |
| `wiki-local/funcs-scanner.md` | First-principles API reference for `rust_strip`, `axiom_rules`, `axiom_scan`, and `dep_audit`. | None | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `wiki-local/funcs-taint-ratchet.md` | First-principles API reference for `call_extract`, `taint_graph`, `allowlist`, and `ratchet`. | None | [funcs-taint-ratchet.md](wiki-local/funcs-taint-ratchet.md) |
| `wiki-local/funcs-cli-mcp.md` | First-principles API reference for `report`, `ready`, `cli`, and `mcp`. | None | [funcs-cli-mcp.md](wiki-local/funcs-cli-mcp.md) |
| `wiki-local/todo-wiki.md` | Phased implementation and verification checklist. | None | [todo-wiki.md](wiki-local/todo-wiki.md) |
| `wiki-local/versions/v0.1.0.md` | Phase 0.0 specification log. | None | [v0.1.0.md](wiki-local/versions/v0.1.0.md) |
| `wiki-local/versions/v0.2.0.md` | Phases 1–3 standalone implementation log. | None | [v0.2.0.md](wiki-local/versions/v0.2.0.md) |
| `wiki-local/versions/v0.2.1.md` | Pass #1 Adversarial QA hardening log (all 9 P0/P1/P2 defects closed). | None | [v0.2.1.md](wiki-local/versions/v0.2.1.md) |
| `wiki-local/versions/v0.2.2.md` | Embedded `Velum v0.3.1` core subset sync log (`os_tools.rs`, `root.rs`, `toml_parse.rs`). | None | [v0.2.2.md](wiki-local/versions/v0.2.2.md) |
| `wiki-local/versions/v0.2.3.md` | Meta-Adversarial Review #1 hardening log (`MR1-4`, `MR1-6`, `MR1-8`, `MR1-13`, Windows `CREATE_NO_WINDOW`). | None | [v0.2.3.md](wiki-local/versions/v0.2.3.md) |
| `wiki-local/versions/v0.2.4.md` | Embedded `Velum v0.3.2` core subset sync log (`git_union.rs`, `root.rs`). | None | [v0.2.4.md](wiki-local/versions/v0.2.4.md) |
| `wiki-local/versions/v0.2.5.md` | Pass #2 Adversarial QA hardening log (`L-P2-1`..`L-P2-7`: 4 P0, 3 P1). | None | [v0.2.5.md](wiki-local/versions/v0.2.5.md) |
| `wiki-local/versions/v0.2.6.md` | Embedded `Velum v0.3.3` core subset sync log (`fence.rs`, `git_union.rs`, `root.rs`, `toml.rs`, `toml_parse.rs`). | None | [v0.2.6.md](wiki-local/versions/v0.2.6.md) |
| `wiki-local/versions/v0.2.7.md` | Combined Suite #1 hardening log (`C1-E2E-10` `limes warm` `READY_EMPTY`, `C1-RT-4` trusted OS `git_exec` + `GIT_*` scrub + sandbox `core.excludesFile`). | None | [v0.2.7.md](wiki-local/versions/v0.2.7.md) |
| `wiki-local/versions/v0.2.8.md` | Embedded `Velum v0.3.4` core subset sync log (`compact.rs`, `fence.rs`, `git_union.rs`, `root.rs`). | None | [v0.2.8.md](wiki-local/versions/v0.2.8.md) |
| `wiki-local/versions/v0.2.9.md` | Embedded `Velum v0.3.5` core subset sync (`git_config.rs`, `git_union.rs`, `mcp.rs`, `mcp_dispatch.rs`, `os_tools.rs`, `os_tools_resolve.rs`) + `C2-E2E-1` local-first `core.autocrlf` in `git_exec.rs`. | None | [v0.2.9.md](wiki-local/versions/v0.2.9.md) |
| `wiki-local/versions/v0.2.10.md` | Meta-Adversarial Review #2 hardening log (`MR2-S-6` `summary.added_in_diff: 0` & `limes:<receipt_path>[#strict]` pointer alignment + 19 suite dotdir `git_tree` exclusions). | None | [v0.2.10.md](wiki-local/versions/v0.2.10.md) |
| `wiki-local/versions/v0.2.11.md` | Embedded `Velum v0.3.6` core subset sync log (`git_config.rs` `MR2-S-15`). | None | [v0.2.11.md](wiki-local/versions/v0.2.11.md) |

---

## Workspace Root & Build Files

| Path | Purpose | Deps | Wiki Link |
| :--- | :--- | :--- | :--- |
| `Cargo.toml` | Single-crate package `limes` (`edition = "2021"`, empty dep tables, binaries `limes` and `limes-mcp`). | `std` only | [libraries-external.md](wiki-local/libraries-external.md) |
| `Cargo.lock` | Locked manifest containing strictly `1` package (`limes`). | `Cargo.toml` | [libraries-external.md](wiki-local/libraries-external.md) |
| `rust-toolchain.toml` | Pins Rust `1.83.0` toolchain. | None | [spec-project.md](wiki-local/spec-project.md) |
| `.github/workflows/ci.yml` | 3-OS (`ubuntu-latest`, `macos-latest`, `windows-latest`) GitHub Actions CI running `fmt`, `clippy -D warnings`, `test --locked`, and `build --release --locked` on Rust `1.83.0`. | None | [spec-project.md](wiki-local/spec-project.md) |
| `.gitignore` | Ignores `/target/`, `/.limes/`, and scratch artifacts. | None | [spec-project.md](wiki-local/spec-project.md) |
| `LICENSE` | MIT licence text. | None | [spec-project.md](wiki-local/spec-project.md) |

---

## Rust Source Modules (`src/`, Strictly `<500` Executable LOC & 1 Primary Type Per File)

| Path | Purpose | Deps | Wiki Link |
| :--- | :--- | :--- | :--- |
| `src/lib.rs` | Crate root enforcing `#![forbid(unsafe_code)]` and exporting domain modules. | `std`, internal modules | [libraries-internal.md](wiki-local/libraries-internal.md) |
| `src/main.rs` | Thin entrypoint for the `limes` CLI binary (`#![forbid(unsafe_code)]`). | `std`, `cli` | [funcs-cli-mcp.md](wiki-local/funcs-cli-mcp.md) |
| `src/bin/limes-mcp.rs` | Thin entrypoint for the `limes-mcp` read-only stdio MCP server handling `-h`/`--help`, `-V`/`--version`, and rejecting unknown args (`Access::ReadOnly`, `#![forbid(unsafe_code)]`). | `std`, `mcp`, `velum::mcp` | [funcs-cli-mcp.md](wiki-local/funcs-cli-mcp.md) |
| `src/rust_strip.rs` | `RustTokenStream` — pure-`std` comment-and-string-stripped Rust lexer preserving adjacent & leading-inner `// SAFETY:` comments, nested `/* */`, raw/byte/C strings, lifetimes vs. char literals, raw-ident helpers (`ident_name`/`is_keyword`), and `macro_rules!` spans. | `std` | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `src/use_alias.rs` | `UseAliasMap` — recursive pure-`std` Rust `use` tree parser (`{a as b}`, nested groups, `self`, `r#`, chained local aliases, `pub use` & glob re-exports) plus shared aliased TCB primitive classifier. | `std`, `axiom_attr`, `axiom_rules`, `rust_strip` | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `src/axiom_attr.rs` | `AttrAxiomScanner` — attribute axiom detector (`#[no_mangle]`, `#[export_name]`, `#[link]`, `#[link_section]`, `#[link_name]`, `#[link_ordinal]`, `#[used]`, recursive `#[cfg_attr]` failing closed on `depth > 8`, `#[unsafe(...)]`, `r#` normalization, outer-attribute `fn` lookahead) and canonical `body_sha256` span hasher. | `std`, `axiom_rules`, `rust_strip`, `velum::stamp` | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `src/macro_axiom.rs` | `MacroAxiomScanner` — `macro_rules!` body scanner for `unsafe`, non-`crate` `extern` (incl. `extern $abi:literal`), FFI/formal attributes, escapes, `r#` raw idents, and `use`-aliased primitives. | `std`, `axiom_attr`, `axiom_rules`, `rust_strip`, `use_alias` | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `src/axiom_rules.rs` | `Axiom` — single-file detector for `unsafe_*` (+ `// SAFETY:` binding, `unsafe_loc`, `body_sha256`, `const`-ret/`unsafe fn()` param accuracy), `ffi_boundary`, `memory_escape`, and `formal_axiom` (incl. `use<'a>`, `r#`, and `use` aliases). | `std`, `axiom_attr`, `axiom_scan`, `include_scan`, `macro_axiom`, `rust_strip`, `use_alias` | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `src/include_scan.rs` | `IncludeDirective` — extracts `include!(...)` (incl. `r#include!`, `use core::include as inc`) and `#[path = "..."]` (incl. `#[r#path]`, `#[cfg_attr]`, and `macro_rules!`) directives and computes safe in-repo relative target candidates. | `std`, `axiom_attr`, `axiom_rules`, `path_guard`, `rust_strip`, `use_alias`, `velum::root`, `velum::stamp` | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `src/include_resolve.rs` | `IncludeResolver` — recursively resolves & scans safe in-repo literal include targets across working-tree disk files and git-index/revision blobs while failing closed (`unverified_include`) on dynamic, out-of-repo, symlinked/reparse, cyclic, missing, or unreadable targets. | `std`, `allowlist_sig`, `axiom_rules`, `include_scan`, `path_guard`, `velum::root` | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `src/axiom_scan.rs` | `AxiomScanner` — Law G4 file-union workspace scanner (incl. in-repo symlink detection and non-`.rs` `include!`/`#[path]` traversal), optional presence-gated `cargo-expand` adapter (space-safe `.cmd`), and deterministic `TCB-001`..`TCB-NNN` ID assigner. | `std`, `axiom_rules`, `include_resolve`, `velum::git_union`, `velum::os_tools` | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `src/dep_audit.rs` | `DependencyAuditor` — parses BOM-safe `Cargo.lock` and workspace `Cargo.toml`s (incl. `[target.<cfg>.*dependencies]` and `[workspace.dependencies]` when lockfile absent) via `velum::toml`, enforcing Law G4 symlink checks via `git_exec`, counting external crates, and flagging `build.rs` and `proc-macro = true` crates. | `std`, `axiom_scan`, `git_exec`, `velum::toml` | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `src/git_exec.rs` | `GitExec` — trusted OS `git.exe` resolver (fixed system paths, never `.cmd`/`.bat` from `PATH`), case-insensitive `GIT_*` scrubber, `GIT_CONFIG_NOSYSTEM=1` + `GIT_CONFIG_GLOBAL=NUL`/`/dev/null` + `-c core.fsmonitor=false` + local-first Windows `core.autocrlf` preservation (`windows_system_autocrlf_arg`), bounded version prober, and hardened Law G4 file-union collector. | `std`, `velum::git_union`, `velum::os_tools`, `velum::root` | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `src/call_extract.rs` | `FunctionNode` — extracts function declarations, visibility, formal verification attributes (never marking `external_body`/`admit` verified), `pure_mod_path`, `trait` impls, direct/method calls, and fn-pointer/callback value references while excluding bodiless trait stubs. | `std`, `axiom_attr`, `rust_strip` | [funcs-taint-ratchet.md](wiki-local/funcs-taint-ratchet.md) |
| `src/taint_graph.rs` | `TaintGraph` — resolves workspace call edges (braced `use {a as b}`, multi-hop `pub use` re-exports, fn pointers/callbacks, `&dyn Trait`/UFCS dispatch, `super::`, outer-attribute axioms) and answers forward `tcb_axioms(F)` and reverse `voided_if_false(A)` queries. | `std`, `axiom_scan`, `call_extract`, `rust_strip`, `use_alias` | [funcs-taint-ratchet.md](wiki-local/funcs-taint-ratchet.md) |
| `src/allowlist.rs` | `SigillumAllowlist` — verifies hardcoded working-tree or `--staged` `.sigillum/allowlist.json` + `.sig` enforcing strict schema, per-axiom `ruleId` + `symbol`, live `lineSha256` drift, and zero stale entries. | `std`, `allowlist_sig`, `axiom_scan`, `velum::git_union`, `velum::json`, `velum::root`, `velum::stamp` | [funcs-taint-ratchet.md](wiki-local/funcs-taint-ratchet.md) |
| `src/allowlist_sig.rs` | `AllowlistSigVerifier` — OS absolute `ssh-keygen -Y verify -n sigillum-allowlist` executor and pure-`std` `#![forbid(unsafe_code)]` true OS account home resolver (ignoring `USERPROFILE`/`HOME`) with root-to-leaf symlink/NTFS-reparse refusal (disk & staged blobs). | `std`, `allowlist`, `velum::crypto`, `velum::os_tools`, `velum::root` | [funcs-taint-ratchet.md](wiki-local/funcs-taint-ratchet.md) |
| `src/ratchet.rs` | `TcbRatchet` — diffs `base` vs working tree / `--staged` (including `include!`/`#[path]` blobs), tracks `unsafe_loc_delta` and `undocumented_unsafe`, attaches downstream public callers, and enforces fail-closed monotonic TCB ratchets. | `std`, `allowlist`, `axiom_scan`, `dep_audit`, `include_resolve`, `taint_graph`, `velum::git_union`, `velum::os_tools`, `velum::root` | [funcs-taint-ratchet.md](wiki-local/funcs-taint-ratchet.md) |
| `src/path_guard.rs` | `OutputPathGuard` — validates `--receipt`, `--cache-dir`, `LIMES_CACHE_DIR`, and `.limes` paths against `.git`/`.sigillum` (NTFS-normalized), Windows DOS device names, ADS, device namespaces, and ancestor/leaf symlinks or NTFS reparse points, and converts confined `--receipt` paths to repo-relative POSIX paths (`repo_relative_receipt`). | `std`, `velum::root` | [funcs-cli-mcp.md](wiki-local/funcs-cli-mcp.md) |
| `src/report.rs` | `LedgerReporter` — deterministic JSON Schema v1 (`summary.added_in_diff: 0` in `scan_to_json` and `Adsertio`-aligned `limes:<receipt_path>[#strict]` pointers in `scan_to_json`/`diff_to_json_with_receipt`) & Markdown ledger renderer, `Chisel` `R2` signal, and RAII private temp-index + ephemeral `GIT_OBJECT_DIRECTORY` + 19-dotdir `core.excludesFile` `git_tree` stamper via `git_exec`. | `std`, `axiom_scan`, `dep_audit`, `git_exec`, `path_guard`, `ratchet`, `taint_graph`, `velum::crypto`, `velum::git_union`, `velum::json`, `velum::os_tools`, `velum::root` | [funcs-cli-mcp.md](wiki-local/funcs-cli-mcp.md) |
| `src/ready.rs` | `ReadyProbe` — computes 5-state `HealthState` (`UNINDEXED..ERROR`, warming clean empty/non-Rust repos to `READY_EMPTY` with `files_indexed: 0`) and 5-state `ToolLedgerState` (trusted OS `git` via `git_exec`, optional `cargo-expand`, `ssh-keygen`), validates cache paths via `OutputPathGuard`, builds `--warm` snapshots, and runs bounded `wait_ms` cold scans. | `std`, `allowlist`, `axiom_scan`, `git_exec`, `path_guard`, `report`, `taint_graph`, `velum::crypto`, `velum::health`, `velum::json`, `velum::os_tools`, `velum::root` | [funcs-cli-mcp.md](wiki-local/funcs-cli-mcp.md) |
| `src/cli.rs` | `CliRunner` — parses CLI flags (`--project-root`, `--allow-home-root`, `--verbose`, `--wait-ms`, `--expand`, `--json`, `--markdown`, `--ratchet`, `--staged`, `--receipt`), validates `--receipt` via `OutputPathGuard`, rejects `--allowlist`, and applies compact shaping. | `std`, domain modules, `path_guard`, `velum::compact`, `velum::json`, `velum::root` | [funcs-cli-mcp.md](wiki-local/funcs-cli-mcp.md) |
| `src/mcp.rs` | `LimesMcpHandler` — strictly read-only MCP tool handler exposing `limes_ready`, `limes_scan`, `limes_diff`, `limes_taint`, and `limes_audit_deps` with `<stored-data>` fencing. | `std`, domain modules, `velum::compact`, `velum::json`, `velum::mcp`, `velum::root` | [funcs-cli-mcp.md](wiki-local/funcs-cli-mcp.md) |
| `src/velum/mod.rs` | Valid subset `Velum v0.3.6` manifest (`//` comments, `#![allow(dead_code)]`, `pub mod ...;` only; passes `velum embed-check`). | `std`, `velum/*` | [libraries-internal.md](wiki-local/libraries-internal.md) |
| `src/velum/{compact,crypto,fence,git_config,git_union,health,json,json_parse,mcp,mcp_dispatch,os_tools,os_tools_resolve,root,stamp,toml,toml_parse,toml_scalar,unicode,unicode_nfkc,unicode_tables}.rs` | Verbatim embedded `Velum v0.3.6` core subset (20 leaf files + `mod.rs` = 21 files), verified against `Velum/conformance/core-stamps.txt` (`stamp=a1897131f031838031509be5d078b1682971844f3794446704ac4434a3cca1d3`). | `std`, `super::*` | [libraries-internal.md](wiki-local/libraries-internal.md) |

---

## Integration Test Suites (`tests/`)

| Path | Purpose | Deps | Wiki Link |
| :--- | :--- | :--- | :--- |
| `tests/zero_deps.rs` | Enforces empty dependency tables in `Cargo.toml`, `Cargo.lock` package count == `1`, and `#![forbid(unsafe_code)]`. | `std`, `limes::velum::toml` | [libraries-external.md](wiki-local/libraries-external.md) |
| `tests/velum_copy.rs` | Verifies per-file SHA-256 parity of all 20 embedded `src/velum/` leaf files against `Velum v0.3.6` plus `mod.rs` completeness. | `std`, `limes::velum::crypto` | [libraries-internal.md](wiki-local/libraries-internal.md) |
| `tests/axiom_scanner.rs` | Verifies all source axiom categories, `// SAFETY:` binding, comment/string/raw-string/raw-ident decoy immunity, `macro_rules!` `unsafe`, Law G4 untracked & `tests/**` files, self-scan purity, and deterministic mock `cargo-expand` PASS/FAIL. | `std`, `limes` | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `tests/dep_audit.rs` | Verifies `external_crates: 0` on zero-dep workspaces and accurate `Cargo.lock`, `build.rs`, custom `package.build`, and `proc-macro` detection on multi-dep workspaces. | `std`, `limes` | [funcs-scanner.md](wiki-local/funcs-scanner.md) |
| `tests/taint_and_ratchet.rs` | Verifies transitive `tcb_axioms(F)`, reverse `voided_if_false(A)`, `limes diff` undocumented `unsafe` failure, `.git/index` immutability, `--staged` diff, `--markdown`, `--allowlist` rejection, and live OpenSSH `Sigillum` verification (valid `-n sigillum-allowlist`, wrong-namespace replay, `"approvedBy"` rejection, `line_drifted`, `stale_entry`). | `std`, `limes` | [funcs-taint-ratchet.md](wiki-local/funcs-taint-ratchet.md) |
| `tests/conventions_and_mcp.rs` | Verifies all 4 Shared Standalone Conventions (`$HOME`/root refusal, compact `<= 2 KiB` vs `--verbose`, all 5 `HealthState` states + `tool_ledger`, `--warm` + `wait_ms=0`), and strictly read-only fenced `limes-mcp`. | `std`, `limes` | [funcs-cli-mcp.md](wiki-local/funcs-cli-mcp.md) |
| `tests/p1_qa_regressions.rs` | Pass #1 QA regression suite covering scanner evasions, ratchet expansion/`// SAFETY:` deletion, Law G4 in-repo & staged symlinks, `unsafe fn` const-ret/fnptr params, and `TaintGraph` outer-attr/`super::` edges. | `std`, `limes` | [v0.2.1.md](wiki-local/versions/v0.2.1.md) |
| `tests/p1_qa_surface_regressions.rs` | Pass #1 QA regression suite covering strict `limes-mcp` param typing, allowlist `ruleId`/`symbol`/`--staged`/symlinked `allowed_signers`, `cargo-expand.cmd` spaces, `.limes/` `git_tree`, atomic snapshot, and BOM `Cargo.toml`. | `std`, `limes` | [v0.2.1.md](wiki-local/versions/v0.2.1.md) |
| `tests/mr1_regressions.rs` | Meta-Adversarial Review #1 regression suite (`MR1-4` OS-home spoof + ancestor junctions, `MR1-6` `.git/objects/` immutability on `scan`/`diff`/`limes_scan`, `MR1-8` `limes-mcp` CLI flags, `MR1-13` 9-deep `#[cfg_attr]` fail-closed). | `std`, `limes` | [v0.2.3.md](wiki-local/versions/v0.2.3.md) |
| `tests/p2_qa_scanner_regressions.rs` | Pass #2 QA scanner & ratchet regression suite (`L-P2-1` `link_section`/`link_name`/`used`, `L-P2-2` `r#` raw idents + keyword decoy immunity, `L-P2-3` `use` aliases + `macro_rules!` `extern $abi`, `L-P2-4` `include!()` / `#[path]` in-repo non-`.rs`, out-of-repo, dynamic, symlink, cycle). | `std`, `limes` | [v0.2.5.md](wiki-local/versions/v0.2.5.md) |
| `tests/p2_qa_graph_path_dep_regressions.rs` | Pass #2 QA graph, path-guard & dep-audit regression suite (`L-P2-5` `TaintGraph` braced aliases, multi-hop `pub use`, fn pointers/callbacks, `&dyn Trait`/UFCS, `L-P2-6` `--receipt`/`--cache-dir`/`LIMES_CACHE_DIR` guards, `L-P2-7` lockfile-absent `[target.*.dependencies]` & `[workspace.dependencies]`). | `std`, `limes` | [v0.2.5.md](wiki-local/versions/v0.2.5.md) |
| `tests/c1_regressions.rs` | Combined Suite #1 regression suite (`C1-E2E-10` `limes warm` `READY_EMPTY` on non-Rust/empty repos with Law G4 symlink/scan/diff fail-closed preserved, `C1-RT-4` `GIT_CONFIG_COUNT` `core.fsmonitor` & poisoned `PATH` `git.cmd` immunity, `.limes` + `.git/info/exclude` provenance). | `std`, `limes` | [v0.2.7.md](wiki-local/versions/v0.2.7.md) |
| `tests/mr2_regressions.rs` | Meta-Adversarial Review #2 regression suite (`MR2-S-6` `scan_to_json` `summary.added_in_diff: 0` + `Adsertio` `limes:<receipt_path>[#strict]` CLI/MCP pointer alignment; 19 suite tool-state dotdir `git_tree` exclusions). | `std`, `limes` | [v0.2.10.md](wiki-local/versions/v0.2.10.md) |
