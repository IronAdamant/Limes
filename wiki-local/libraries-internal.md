# Limes — Internal Libraries & Embedded Core

> **Status:** Implemented (`v0.1.0` crate / `v0.2.0` milestone). Every authored Rust module enforces `#![forbid(unsafe_code)]`, strictly `<500` executable LOC, one primary domain type per file, no nesting `>50 LOC`, zero unresolved TODOs, and zero external crates.

---

## 1. Internal Rust Modules (`src/`)

| Module | Primary Domain Type | Internal Deps | Single Responsibility |
| :--- | :--- | :--- | :--- |
| `src/lib.rs` | *(crate root)* | All internal modules | Declares `#![forbid(unsafe_code)]` and public library exports. |
| `src/main.rs` | *(binary entry)* | `cli` | Runs `limes` CLI and maps `ExitCode` (`0`/`1`/`2`). |
| `src/bin/limes-mcp.rs` | *(binary entry)* | `mcp`, `velum::mcp` | Runs strictly read-only `limes-mcp` stdio JSON-RPC 2.0 server (`Access::ReadOnly`). |
| `src/rust_strip.rs` | `RustTokenStream` | `std` | Comment-and-string-stripped pure-`std` Rust lexer handling nested `/* /* */ */`, raw strings (`r#"..."#`, `br#"..."#`, `cr#"..."#`), byte/C strings, lifetimes vs. char literals, raw-ident helpers (`ident_name`/`is_keyword`), adjacent `// SAFETY:` comments, and `macro_rules!` spans. |
| `src/use_alias.rs` | `UseAliasMap` | `axiom_attr`, `axiom_rules`, `rust_strip` | Pure-`std` recursive Rust `use` tree parser (`{a as b}`, nested groups, `self`, `r#`, chained local aliases, `pub use` and glob re-exports) plus shared aliased TCB primitive classifier. |
| `src/axiom_attr.rs` | `AttrAxiomScanner` | `axiom_rules`, `rust_strip`, `velum::stamp` | Attribute axiom detector (`#[no_mangle]`, `#[export_name]`, `#[link]`, `#[link_section]`, `#[link_name]`, `#[link_ordinal]`, `#[used]`, recursive `#[cfg_attr]` failing closed on `depth > 8`, `#[unsafe(...)]`, `r#` normalization, outer-attribute `fn` lookahead) and canonical `body_sha256` span hasher. |
| `src/macro_axiom.rs` | `MacroAxiomScanner` | `axiom_attr`, `axiom_rules`, `rust_strip`, `use_alias` | Scans `macro_rules!` bodies for `unsafe`, `extern` (incl. `extern $abi:literal`), FFI/formal attributes, escapes, `r#` raw idents, and `use`-aliased primitives. |
| `src/axiom_rules.rs` | `Axiom` | `axiom_attr`, `axiom_scan`, `include_scan`, `macro_axiom`, `rust_strip`, `use_alias` | Single-file source axiom detector covering `unsafe_*` (+ `// SAFETY:` binding, `unsafe_loc`, `body_sha256`, `const`-ret & `unsafe fn()` param accuracy), `ffi_boundary`, `memory_escape`, `formal_axiom`, `r#` normalization, and `use` aliases. |
| `src/include_scan.rs` | `IncludeDirective` | `axiom_attr`, `axiom_rules`, `path_guard`, `rust_strip`, `use_alias`, `velum::root`, `velum::stamp` | Extracts `include!(...)` (incl. `r#include!`, `use core::include as inc`) and `#[path = "..."]` (incl. `#[r#path]`, `#[cfg_attr]`, and `macro_rules!`) directives and computes safe in-repo relative candidates. |
| `src/include_resolve.rs` | `IncludeResolver` | `allowlist_sig`, `axiom_rules`, `include_scan`, `path_guard`, `velum::root` | Recursively resolves and scans safe in-repo literal include targets (disk, `--staged`, and `--base` git blobs) while failing closed (`unverified_include`) on dynamic, out-of-repo, symlinked/reparse, cyclic, missing, or unreadable targets. |
| `src/axiom_scan.rs` | `AxiomScanner` | `axiom_rules`, `include_resolve`, `velum::git_union`, `velum::os_tools` | Law G4 file-union workspace scanner (incl. in-repo symlink detection and non-`.rs` `include!`/`#[path]` traversal), optional presence-gated `cargo-expand` runner (space-safe `.cmd`), and deterministic `TCB-001`..`TCB-NNN` ID assigner. |
| `src/dep_audit.rs` | `DependencyAuditor` | `axiom_scan`, `git_exec`, `velum::toml` | Parses `Cargo.lock` and workspace `Cargo.toml`s (incl. `[target.<cfg>.*dependencies]` and `[workspace.dependencies]` when lockfile absent), counts external crates, and flags every `build.rs` / custom `package.build` script and `proc-macro = true` crate. |
| `src/git_exec.rs` | `GitExec` | `velum::git_union`, `velum::os_tools`, `velum::root` | Trusted OS `git.exe` resolver, case-insensitive `GIT_*` scrubber, `-c core.fsmonitor=false`, `GIT_CONFIG_NOSYSTEM=1`/`GIT_CONFIG_GLOBAL=NUL`, local-first Windows `core.autocrlf` preservation (`windows_system_autocrlf_arg`), bounded git version prober, and hardened Law G4 file-union collector. |
| `src/call_extract.rs` | `FunctionNode` | `axiom_attr`, `rust_strip` | Extracts per-file function declarations, visibility, formal verification attributes, `trait` impl maps, direct/method calls, and fn-pointer/callback value references while excluding bodiless trait method stubs. |
| `src/taint_graph.rs` | `TaintGraph` | `axiom_scan`, `call_extract`, `rust_strip`, `use_alias` | Resolves workspace call edges (braced `use {a as b}`, multi-hop `pub use` re-exports, fn pointers/callbacks, `&dyn Trait` / UFCS dispatch, `super::`) and answers forward `tcb_axioms(F)` and reverse `voided_if_false(A)` queries. |
| `src/allowlist.rs` | `SigillumAllowlist` | `allowlist_sig`, `axiom_scan`, `velum::git_union`, `velum::json`, `velum::root`, `velum::stamp` | Hardcoded working-tree & `--staged` `.sigillum/allowlist.json` verifier enforcing strict schema, per-axiom `ruleId` + `symbol`, live `lineSha256` drift rejection, and stale-entry rejection. |
| `src/allowlist_sig.rs` | `AllowlistSigVerifier` | `allowlist`, `velum::crypto`, `velum::os_tools`, `velum::root` | OS absolute `ssh-keygen -Y verify -n sigillum-allowlist` executor and symlink-refusing `<os-home>/.config/sigillum/allowed_signers` trust-anchor resolver. |
| `src/ratchet.rs` | `TcbRatchet` | `allowlist`, `axiom_scan`, `dep_audit`, `include_resolve`, `taint_graph`, `velum::git_union`, `velum::os_tools`, `velum::root` | Diffs `base` (`git show`) vs working tree or `--staged` (including `include!`/`#[path]` blobs), tracks `unsafe_loc_delta` and `undocumented_unsafe`, attaches downstream public callers, and enforces fail-closed monotonic ratchet checks. |
| `src/path_guard.rs` | `OutputPathGuard` | `velum::root` | Strict path validator for `--receipt`, `--cache-dir`, `LIMES_CACHE_DIR`, and `.limes` rejecting `.git`/`.sigillum` (NTFS-normalized), Windows DOS device names, ADS, device namespaces, and ancestor/leaf symlinks or NTFS reparse points, plus `repo_relative_receipt` POSIX path normalizer. |
| `src/report.rs` | `LedgerReporter` | `axiom_scan`, `dep_audit`, `git_exec`, `path_guard`, `ratchet`, `taint_graph`, `velum::crypto`, `velum::git_union`, `velum::json`, `velum::os_tools`, `velum::root` | Renders deterministic JSON Schema v1 envelopes (`summary.added_in_diff: 0` in `scan_to_json`, `Adsertio`-aligned `limes:<receipt_path>[#strict]` pointers), Markdown TCB Axiom Ledgers, `Chisel` `R2` signals, and private temp-index + ephemeral `GIT_OBJECT_DIRECTORY` + 19-dotdir `core.excludesFile` `git_tree` stamper. |
| `src/ready.rs` | `ReadyProbe` | `allowlist`, `axiom_scan`, `git_exec`, `path_guard`, `report`, `taint_graph`, `velum::crypto`, `velum::health`, `velum::json`, `velum::os_tools`, `velum::root` | Emits 5-state `HealthState` (warming clean empty/non-Rust repos to `READY_EMPTY` with `files_indexed: 0`) + 5-state `ToolLedgerState` (trusted OS `git`, optional `cargo-expand`, OS `ssh-keygen`), validates cache paths via `OutputPathGuard`, builds `--warm` snapshots, and runs bounded `wait_ms` cold scans. |
| `src/cli.rs` | `CliRunner` | Domain modules, `path_guard`, `velum::compact`, `velum::json`, `velum::root` | Parses CLI flags (`--project-root`, `--allow-home-root`, `--verbose`, `--wait-ms`, `--expand`, `--json`, `--markdown`, `--ratchet`, `--staged`, `--receipt`), validates `--receipt` via `OutputPathGuard`, rejects `--allowlist`, and applies compact shaping. |
| `src/mcp.rs` | `LimesMcpHandler` | Domain modules, `velum::compact`, `velum::json`, `velum::mcp`, `velum::root` | Registers strictly read-only MCP tools (`limes_ready`, `limes_scan`, `limes_diff`, `limes_taint`, `limes_audit_deps`) with automatic `<stored-data>` fencing and `PolicyDenied` classification on unsafe paths. |

---

## 2. Embedded `Velum v0.3.6` Core Subset (`src/velum/`)

Limes embeds strictly the minimal transitive `super::*`-closed subset of `Velum/src/velum_core/` (**21 files total**, zero edits to copied leaf files):

| Embedded File | Purpose in Limes | Direct `super::*` Sibling Deps |
| :--- | :--- | :--- |
| `src/velum/mod.rs` | Valid subset module declarations (`//` comments, `#![allow(dead_code)]`, `pub mod <name>;` only). | Lists the 20 files below |
| `src/velum/crypto.rs` | FIPS 180-4 SHA-256, hex codec, and `id_hex` backing `stamp.rs`, `report.rs`, `ready.rs`, and `unicode.rs`. | None |
| `src/velum/stamp.rs` | Canonical `sha256-c1` `line_sha256` axiom stamps matching `Sigillum` allowlists. | `crypto.rs` |
| `src/velum/json.rs` | Strict RFC 8259 JSON value model and serializer. | `json_parse.rs` |
| `src/velum/json_parse.rs` | Strict RFC 8259 JSON parser (rejects trailing bytes, `NaN`/`Infinity`). | `json.rs` |
| `src/velum/toml.rs` *(v0.3.3)* | Pure-`std` linear-time TOML 1.0 parser (`MAX_NESTING_DEPTH = 128` capped) for `Cargo.lock` and workspace `Cargo.toml`s. | `toml_parse.rs` |
| `src/velum/toml_parse.rs` *(v0.3.3)* | Depth-capped TOML document/table builder (leading UTF-8 BOM safe). | `toml.rs`, `toml_scalar.rs` |
| `src/velum/toml_scalar.rs` | TOML scalar cursor/lexer. | `toml.rs` |
| `src/velum/unicode.rs` | Invisible-character helpers required by `fence.rs`. | `crypto.rs`, `unicode_nfkc.rs` |
| `src/velum/unicode_nfkc.rs` | Pure-`std` NFKC subset normalization. | `unicode.rs`, `unicode_tables.rs` |
| `src/velum/unicode_tables.rs` | Compact Unicode 15.1.0 tables. | None |
| `src/velum/fence.rs` *(v0.3.4)* | JSON-safe `<stored-data>` (`stored_data`) prompt-injection fencing with automatic prompt-sentinel defanging used by `mcp_dispatch.rs`. | `unicode.rs` |
| `src/velum/mcp.rs` *(v0.3.5)* | MCP types, `Access::ReadOnly` enforcement, and bounded `extract_oversized_id` (`C2-CB-1`). | `json.rs`, `mcp_dispatch.rs` |
| `src/velum/mcp_dispatch.rs` *(v0.3.5)* | Newline-delimited JSON-RPC 2.0 stdio transport (`MAX_LINE_BYTES = 4 MiB`, oversized primitive `"id"` echo, `catch_unwind`). | `fence.rs`, `json.rs`, `mcp.rs` |
| `src/velum/os_tools.rs` *(v0.3.5)* | 5-state `ToolLedgerState`, `probe_binary`, overflow-safe bounded `run_with_deadline` rejecting `.cmd`/`.bat`/`.com` wrappers for `git`/`ssh-keygen`. | `json.rs`, `os_tools_resolve.rs` |
| `src/velum/os_tools_resolve.rs` *(v0.3.5)* | Trusted OS binary resolution (`resolve_trusted_ssh_keygen`, `resolve_trusted_git`, `resolve_trusted_sibling`, `resolve_command`). | None |
| `src/velum/root.rs` *(v0.3.4)* | Nearest `.git` root discovery, exported `is_windows_device_path`, Windows NTFS/verbatim/device-path (`CONIN$`/`CONOUT$`/`CLOCK$`) and system-root/drive-relative refusal, UTF-8-safe prefix matching, canonicalized `$HOME`/root hard-refusal. | None |
| `src/velum/git_config.rs` *(v0.3.6)* | Pure-Rust local-first Windows `core.autocrlf` discovery (`windows_system_autocrlf_arg`, `parse_core_autocrlf`) with `MR2-S-15` hardening: UTF-8 BOM stripping, bare boolean `[core] autocrlf` & `[extensions] worktreeConfig` last-value-wins ignoring subsections, main-worktree `extensions.worktreeConfig` + `.git/config.worktree`, pre-canonicalization component-wise symlink/reparse checks, and `64 KiB` guards. | `root.rs` |
| `src/velum/git_union.rs` *(v0.3.5)* | Law G4 exact working-tree file denominator (`ls-files --cached --others --exclude-standard -z` minus `--deleted -z`) recording ancestor junctions & staged `120000` symlinks in `skipped_entries`, resolving trusted OS `git`, scrubbing `GIT_*` case-insensitively, passing `-c core.fsmonitor=false`, and preserving Windows system `core.autocrlf` via `git_config.rs`. | `git_config.rs`, `json.rs`, `root.rs` |
| `src/velum/health.rs` *(v0.3.0)* | 5-state `HealthState` (`UNINDEXED..ERROR`), `ReadyEnvelope`, `indexing_progress_json`. | `json.rs` |
| `src/velum/compact.rs` *(v0.3.4)* | Recursive proportional compact `<= 2 KiB` response shaper preserving intact metadata and populated nested structures with `truncated_count` & `verbose_hint`. | `json.rs` |

### Cryptographic Verification
- `velum embed-check src/velum` verifies every file's CRLF-normalized SHA-256 against `Velum/conformance/core-stamps.txt` (`v0.3.6`) and verifies subset closure (`stamp=a1897131f031838031509be5d078b1682971844f3794446704ac4434a3cca1d3`).
- `tests/velum_copy.rs` enforces embedded hash parity on every `cargo test --locked`.
