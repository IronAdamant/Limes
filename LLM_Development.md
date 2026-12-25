# Limes — LLM Development Log

Chronological, append-only engineering record for **Limes** (Idea 2.2, Backend `#16`).

---

## Phase Table

| Phase | Status | Scope | Verification Gate |
| :--- | :---: | :--- | :--- |
| **Phase 0.0** | **Complete** | Lock project name (`Limes`), root docs (3 files), and `wiki-local/` specification & scaffolding. | Root-only 3 docs, valid Mermaid, 100% Idea 2.2 + 4 Shared Conventions parity audited by `@verifier`. |
| **Phase 1** | **Complete** | Scaffold pure-`std` Cargo crate, embed `Velum v0.3.0` subset, build `rust_strip`, `axiom_rules`, and `axiom_scan` across Law G4 denominator (`unsafe`, FFI, `memory_escape`, `formal_axiom`, `macro_rules!`, `// SAFETY:` binding, optional `cargo-expand`). | `zero_deps`, `velum embed-check`, `velum_copy`, comment/string decoy immunity, untracked-file coverage, `axiom_scanner` suite. |
| **Phase 2** | **Complete** | Implement `dep_audit` (`Cargo.lock`, `Cargo.toml`, `build.rs`, `proc-macro`), `call_extract` + `taint_graph` (forward `tcb_axioms(F)` + reverse `voided_if_false(A)`), and `allowlist` + `ratchet` (`limes diff` + `Sigillum` signed `lineSha256` baseline). | `taint_and_ratchet` & `dep_audit` tests green; zero-dep vs multi-dep & live OpenSSH `-n sigillum-allowlist` verified. |
| **Phase 3** | **Complete** | Implement `report`, `ready`, `cli`, `mcp` (`limes-mcp`), `funcs-*.md` wiki pages, `v0.2.0.md`, and release build/install. | `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, `velum embed-check`, release build & install green. |
| **Pass #1 QA** | **Complete** | Close all 9 Pass #1 Adversarial QA defects (4 P0, 4 P1, 1 P2), add `src/axiom_attr.rs` & `src/allowlist_sig.rs` + targeted regression suites, rebuild & reinstall release binaries. | All 9 defect regressions, `<500` code LOC across all files, `velum embed-check`, `fmt`, `clippy -D warnings`, `test`, release parity. |
| **Velum 0.3.1 Sync** | **Complete** | Sync 19-file embedded `src/velum/` subset verbatim from `Velum v0.3.1` (`os_tools.rs`, `root.rs`, `toml_parse.rs`), refresh `tests/velum_copy.rs` stamps, rebuild & reinstall release binaries. | `velum embed-check src/velum` (`release=0.3.1`), `fmt`, `clippy -D warnings`, `cargo test --locked`, release SHA-256 parity. |
| **MR1 Hardening** | **Complete** | Close Meta-Adversarial Review #1 defects (`MR1-4`, `MR1-6`, `MR1-8`, `MR1-13`) + Windows `CREATE_NO_WINDOW` audit; add `tests/mr1_regressions.rs`; rebuild & reinstall release binaries. | All MR1 regressions, `<500` exec LOC, 0 TODOs, `velum embed-check`, `fmt`, `clippy -D warnings`, `cargo test --locked`, release SHA-256 parity. |
| **Velum 0.3.2 Sync** | **Complete** | Sync 19-file embedded `src/velum/` subset verbatim from `Velum v0.3.2` (`git_union.rs`, `root.rs`), refresh `tests/velum_copy.rs` stamps, rebuild & reinstall release binaries. | `velum embed-check src/velum` (`release=0.3.2`), `fmt`, `clippy -D warnings`, `cargo test --locked`, release SHA-256 parity, live `CONIN$` refusal. |
| **Pass #2 QA** | **Complete** | Close all 7 Pass #2 Adversarial QA defects (`L-P2-1`..`L-P2-7`: 4 P0, 3 P1), add `use_alias`, `macro_axiom`, `include_scan`, `include_resolve`, `path_guard` + 2 regression suites, verify release build without touching `src/velum/`. | All 7 defect regressions, `<500` exec LOC across all non-velum files, 0 TODOs, `velum embed-check src/velum` (`0.3.2`), `fmt --check`, `clippy -D warnings`, `cargo test --locked`, `cargo build --release --locked`. |
| **Velum 0.3.3 Sync** | **Complete** | Sync 19-file embedded `src/velum/` subset verbatim from `Velum v0.3.3` (`fence.rs`, `git_union.rs`, `root.rs`, `toml.rs`, `toml_parse.rs`), refresh `tests/velum_copy.rs` stamps, rebuild & reinstall release binaries. | `velum embed-check src/velum` (`release=0.3.3`), `fmt`, `clippy -D warnings`, `cargo test --locked` (83/83 PASS), release SHA-256 parity. |
| **Combined Suite #1 Fixes** | **Complete** | Close `C1-E2E-10` [P2] (`limes warm` exits `0` with `READY_EMPTY` + `files_indexed: 0` on clean empty/non-Rust git repos while keeping Law G4 fail-closed on skipped/symlinked files and `scan`/`diff`) and `C1-RT-4` [P0] (`src/git_exec.rs` trusted OS `git.exe`, case-insensitive `GIT_*` scrub, `-c core.fsmonitor=false`, plus sandbox `core.excludesFile` in `report.rs`). | `tests/c1_regressions.rs` (2/2), full `cargo test --locked` (**85/85 PASS**), `<500` exec LOC, `velum embed-check` (`0.3.3` untouched), release SHA-256 parity. |
| **Velum 0.3.4 Sync** | **Complete** | Sync 19-file embedded `src/velum/` subset verbatim from `Velum v0.3.4` (`compact.rs`, `fence.rs`, `git_union.rs`, `root.rs`), refresh `tests/velum_copy.rs` stamps, rebuild & reinstall release binaries. | `velum embed-check src/velum` (`release=0.3.4`), `fmt`, `clippy -D warnings`, `cargo test --locked` (82/82 PASS), release SHA-256 parity. |
| **Velum 0.3.5 Sync & `C2-E2E-1`** | **Complete** | Sync 21-file embedded `src/velum/` subset verbatim from `Velum v0.3.5` (adding `git_config.rs` & `os_tools_resolve.rs`; updating `git_union.rs`, `mcp.rs`, `mcp_dispatch.rs`, `os_tools.rs`) and wire local-first Windows `core.autocrlf` (`windows_system_autocrlf_arg`) in `src/git_exec.rs` (replacing hardcoded `-c core.autocrlf=true`). | `velum embed-check src/velum` (`release=0.3.5`), `fmt`, `clippy -D warnings`, `cargo test --locked` (84/84 PASS), release SHA-256 parity. |
| **MR2 Hardening** | **Complete** | Close `MR2-S-6` [P1] (`src/report.rs`, `src/path_guard.rs`, `src/cli.rs`: emit `"added_in_diff": 0` in `scan_to_json` `summary`, align `adsertio_pointer` / `adsertio_receipt.pointer` to `limes:<receipt_path>[#strict]`, and exclude all 19 shared suite tool-state dotdirs in ephemeral `git_tree`); add `tests/mr2_regressions.rs`. | `tests/mr2_regressions.rs` (2/2), full `cargo test --locked` (**86/86 PASS**), `<500` exec LOC (`max=497`), `0` TODOs, `velum embed-check` (`0.3.5` untouched), release SHA-256 parity. |
| **Velum 0.3.6 Sync** | **Complete** | Sync 21-file embedded `src/velum/` subset verbatim from `Velum v0.3.6` (`git_config.rs` `MR2-S-15`), refresh `tests/velum_copy.rs` stamps, rebuild & reinstall release binaries. | `velum embed-check src/velum` (`release=0.3.6`, `files=21`), `fmt`, `clippy -D warnings`, `cargo test --locked` (**86/86 PASS**), release SHA-256 parity. |

---

## 2026-12-25 — Phase 0.0: Specification & `wiki-local/` Bootstrap (`v0.1.0`)

- Locked project name **`Limes`** (Latin: *"fortified frontier wall"*) as standalone Backend `#16` (`tcb-axiom-ledger`) per user-approved master implementation plan.
- Created strict 3-file root documentation set (`README.md`, `COMPLETE_PROJECT_DOCUMENTATION.md`, `LLM_Development.md`) with zero stray `.md`/`.txt` files.
- Authored complete `wiki-local/` scaffolding (`spec-project.md`, `index.md`, `glossary.md`, `libraries-internal.md`, `libraries-external.md`, `todo-wiki.md`, `versions/v0.1.0.md`).
- Captured every engineering contract from Idea 2.2 and `implementation_plan.md`:
  - Pure-`std`, zero-external-dependency Rust (`Cargo.lock` = 1 package, `#![forbid(unsafe_code)]`, `<500` executable LOC & 1 primary domain type per file).
  - Comment-and-string-stripped Rust scanning over Law G4 `velum::git_union` across all 5 axiom categories (`unsafe_block`/`unsafe_fn`/`unsafe_impl` + `// SAFETY:`, `ffi_boundary`, `memory_escape`, `formal_axiom`, `unverified_dependency` including `build.rs` and `proc-macro`), plus `macro_rules!` body scanning and optional presence-gated `cargo expand`.
  - Forward `tcb_axioms(F)` and reverse blast-radius `voided_if_false(A)` transitive taint graph.
  - Monotonic TCB ratchet (`limes diff`) bound to `Sigillum` signed `line_sha256` baselines, feeding `Chisel` `R2` risk elevation and `Adsertio` `limes:` pointers.
  - All 4 Shared Standalone Conventions (`project_root` with `$HOME`/root refusal, compact `<= 2–4 KB` default responses, 5-state `HealthState` distinct from `ToolLedgerState`, `--warm` + bounded `wait_ms`).
- No `src/` or `Cargo.toml` created yet; ready for Phase 0.0 verification and Phase 1 execution.

---

## 2026-12-25 — Phases 1–3: Standalone Pure-`std` Implementation (`v0.2.0`)

- Authored pure-`std` Rust `1.83.0` crate (`Cargo.toml`, `Cargo.lock` = 1 package `limes`, `rust-toolchain.toml`, `.gitignore`, `LICENSE`) enforcing `#![forbid(unsafe_code)]` across library and binaries (`limes`, `limes-mcp`).
- Embedded the exact 19-file `Velum v0.3.0` core subset verbatim into `src/velum/` with `velum embed-check src/velum` (`"match":true`) and pinned SHA-256 parity in `tests/velum_copy.rs`.
- Implemented all domain modules strictly `<500` executable code LOC with 1 primary type per file and zero unresolved TODOs:
  - `src/rust_strip.rs` (`RustTokenStream`), `src/axiom_rules.rs` (`Axiom`), `src/axiom_scan.rs` (`AxiomScanner`)
  - `src/dep_audit.rs` (`DependencyAuditor`)
  - `src/call_extract.rs` (`FunctionNode`), `src/taint_graph.rs` (`TaintGraph`)
  - `src/allowlist.rs` (`SigillumAllowlist`), `src/ratchet.rs` (`TcbRatchet`)
  - `src/report.rs` (`LedgerReporter`), `src/ready.rs` (`ReadyProbe`), `src/cli.rs` (`CliRunner`), `src/mcp.rs` (`LimesMcpHandler`)
- Caught and fixed three real edge cases during integration verification:
  1. `git add -A` produces empty stdout on success; switched private temp-index staging in `src/report.rs` to check exit status so `git_tree` stamps accurately while keeping `.git/index` byte-for-byte untouched.
  2. Restricted leading-inner `// SAFETY:` scanning in `src/rust_strip.rs` strictly to `open_line < line < close_line` so comments following a single-line `unsafe { ... }` never falsely document it.
  3. Passed minimal OS identity/temp environment variables in `src/allowlist.rs` to Windows OpenSSH `ssh-keygen.exe` under `velum::os_tools::run_with_deadline` so `-Y find-principals` and `-Y verify -n sigillum-allowlist` work cleanly on Windows and Unix.
- Added comprehensive integration test suites (`tests/zero_deps.rs`, `tests/velum_copy.rs`, `tests/axiom_scanner.rs`, `tests/dep_audit.rs`, `tests/taint_and_ratchet.rs`, `tests/conventions_and_mcp.rs`) and wiki API docs (`wiki-local/funcs-*.md`, `wiki-local/versions/v0.2.0.md`).
- Resolved all 6 independent audit findings from `verifier-3`:
  1. Validated `discover_git_root` before `ReadyProbe::run_bounded` in `cli::run_diff` so `--wait-ms 0` never bypasses `$HOME`/root refusal.
  2. Enforced Law G4 denominator fail-closed checks in MCP `limes_scan` (JSON & Markdown), MCP `limes_taint`, and CLI `limes taint`.
  3. Changed `Scope::UnsafeFn` to `Scope::UnsafeFn(String)` in `src/axiom_rules.rs` so axioms inside `unsafe fn` bodies retain accurate `enclosing_fn`.
  4. Parsed strictly leading attribute identifier paths (ignoring `TokenKind::StringLit`) in `src/axiom_rules.rs` and `src/call_extract.rs` so `#[doc = "..."]` never triggers false axioms or `formally_verified`.
  5. Forwarded minimal Cargo/Rustup environment variables in `axiom_scan::invoke_expand_binary` and rejected leading-`-`/empty/NUL git revisions in `ratchet::scan_git_revision`.
  6. Distinguished `RecvTimeoutError::Timeout` vs `Disconnected` in `ReadyProbe::run_bounded` so worker panics fail closed instead of emitting `INDEXING`, and synced `has_inner_safety_comment_between` in `wiki-local/funcs-scanner.md`.

---

## 2026-12-25 — Pass #1 Adversarial QA Hardening (`v0.2.1`)

- Closed all 9 concrete Pass #1 QA defects (4 P0, 4 P1, 1 P2) at root cause without modifying verbatim `src/velum/` (`Velum v0.3.0`):
  1. **[P0] Complete scanner evasion (`src/axiom_rules.rs`, `src/axiom_attr.rs`):** Guard `in_use` against Rust 1.82+ `use<'a>` precise capturing, recursively unwrap `#[cfg_attr(..., ...)]` and `#[unsafe(...)]`, and scan `macro_rules!` bodies for `kani::assume`, `verus::assume`, `debug_assert*!`, and FFI/formal attributes.
  2. **[P0] Ratchet bypass on `// SAFETY:` deletion & `unsafe` block expansion (`src/ratchet.rs`, `src/axiom_attr.rs`, `src/axiom_rules.rs`):** Compute canonical `body_sha256` spans on block/item axioms and require `(file, kind, primitive, enclosing_fn, line_sha256, has_safety_comment, unsafe_loc, body_sha256)` equality in `diff_axioms` Pass 1.
  3. **[P0] Law G4 in-repo & staged symlink bypasses (`src/axiom_scan.rs`, `src/ratchet.rs`, `src/ready.rs`, `src/dep_audit.rs`):** Detect in-repo symlinks from `git ls-files` omitted by `velum::git_union`, inspect `--staged` git modes via `ls-files --cached --stage -z` (failing closed on `120000`), and enforce fail-closed Law G4 checks in `limes warm` (including 0-file repos) and `limes audit-deps`.
  4. **[P0] `limes-mcp` blank/non-string `project_root` fallback (`src/mcp.rs`):** Reject empty/whitespace/non-string `project_root` with `ErrorClass::InvalidParams`.
  5. **[P1] Signed allowlist flaws (`src/allowlist.rs`, `src/allowlist_sig.rs`, `src/ratchet.rs`):** Enforce per-axiom `ruleId` and `symbol` matching, verify `--staged` allowlists & source lines strictly from staged git blobs, and refuse symlinked segments in `allowed_signers` and `.sigillum`.
  6. **[P1] `unsafe fn` const-expr return & `unsafe fn()` param types (`src/axiom_rules.rs`, `src/axiom_attr.rs`, `src/call_extract.rs`):** Track `paren_depth`/`bracket_depth` separately from `pending_expr_unsafe` and ignore anonymous `unsafe fn()` function-pointer types.
  7. **[P1] `TaintGraph` outer-attr axioms & `super::` edges (`src/axiom_attr.rs`, `src/call_extract.rs`, `src/taint_graph.rs`):** Look ahead past outer attributes to bind axioms to the decorated function, force `formally_verified: false` on `external_body`/`admit`, and resolve `super::` paths via `pure_mod_path`.
  8. **[P1] `limes-mcp` param coercion & Windows `cargo-expand.cmd` spaces (`src/mcp.rs`, `src/axiom_scan.rs`):** Strictly type-check all MCP params (`"ratchet": "true"` / `"base": 123` -> `InvalidParams`) and invoke `cargo-expand.cmd` directly via Rust 1.83 `std::process::Command` with `ComSpec` allowlisted.
  9. **[P2] `.limes/` `git_tree` pollution, non-atomic `snapshot.json`, & BOM `Cargo.toml` (`src/report.rs`, `src/ready.rs`, `src/dep_audit.rs`, `src/rust_strip.rs`):** Exclude `.limes` in `compute_private_working_tree`, atomically replace `snapshot.json`, and strip leading `\u{FEFF}` BOM before `velum::toml::parse`.
- Extracted `src/axiom_attr.rs` (`AttrAxiomScanner`) and `src/allowlist_sig.rs` (`AllowlistSigVerifier`) so every file stays strictly `<500` executable code LOC; added `tests/p1_qa_regressions.rs` and `tests/p1_qa_surface_regressions.rs`; updated `wiki-local/` and `wiki-local/versions/v0.2.1.md`.

---

## 2026-12-25 — Embedded `Velum v0.3.1` Core Sync (`v0.2.2`)

- Synced the exact 19-file `src/velum/` subset verbatim from `Velum/src/velum_core/` release `0.3.1` (full release stamp `57a963339905385cf60c309ac8cb78658b7616b7dd707e7688bb6998c0c60884`; subset stamp `de71eb36e291fd2a6a0dec1e871f9919b52bbb950e44a2fcaa400706dfce7a95`):
  - `src/velum/os_tools.rs` (`664c6f39...`): overflow-safe `deadline_after` and generous Windows `taskkill` tree-termination wait budget.
  - `src/velum/root.rs` (`f3c0129d...`): Windows device namespace and reserved DOS device-name refusal (`RootError::UnsafePath`).
  - `src/velum/toml_parse.rs` (`120d6b57...`): leading UTF-8 BOM (`\u{FEFF}`) stripping during TOML parsing.
- Updated `src/velum/mod.rs` header comment and `tests/velum_copy.rs` pinned SHA-256 digests to `v0.3.1`, updated docs/wiki (`wiki-local/versions/v0.2.2.md`), and rebuilt/reinstalled `limes.exe` and `limes-mcp.exe`.

---

## 2026-12-25 — Meta-Adversarial Review #1 Hardening (`v0.2.3`)

- Closed all 4 Limes Meta-Adversarial Review #1 findings (`MR1-4`, `MR1-6`, `MR1-8`, `MR1-13`) plus Windows `CREATE_NO_WINDOW` and `wait_ms` clamping hygiene without touching verbatim `src/velum/`:
  1. **`MR1-4` [P0] (`src/allowlist_sig.rs`):** Replaced `USERPROFILE`/`HOME` env-var lookups with pure-`std` `#![forbid(unsafe_code)]` true OS account profile resolution (trusted `System32\whoami.exe` + `System32\reg.exe` on Windows under `env_clear()` + `CREATE_NO_WINDOW`; `/usr/bin/id` + `/etc/passwd`/`getent` on Unix), pinned `ssh-keygen` and `ProgramData` to trusted system directories, and verified every ancestor segment from root through `home` down to `allowed_signers` rejects symlinks and Windows NTFS reparse points.
  2. **`MR1-6` [P1] (`src/report.rs`):** Replaced `GIT_INDEX_FILE`-only provenance stamping with a RAII `TempGitSandbox` setting `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, and `GIT_ALTERNATE_OBJECT_DIRECTORIES` (pointing read-only at `git-common-dir/objects`) so read-only `limes scan`, `limes diff`, and MCP `limes_scan` never pollute `.git/objects/` or `.git/index`.
  3. **`MR1-8` [P2] (`src/bin/limes-mcp.rs`):** Added clean `-h`/`--help` and `-V`/`--version` handling (exit `0`) and immediate unknown-arg rejection (exit `2`) before entering the stdio MCP loop.
  4. **`MR1-13` [P1] (`src/axiom_attr.rs`, `src/call_extract.rs`):** Changed `#[cfg_attr]` recursion overflow (`depth > 8`) from silent fail-open `return;` to fail-closed axiom emission (`kind = "attr_depth_exceeded"`, `primitive = "cfg_attr_depth_exceeded"`) and `is_assumed = true` in `call_extract` so deep `#[cfg_attr]` nesting fails `limes diff --ratchet` and never marks functions `formally_verified`.
  5. **Windows ConPTY & `wait_ms` hygiene:** Added `CREATE_NO_WINDOW` (`0x0800_0000`) + `Stdio::null()` across direct `git` and OS-tool subprocess spawns (`report.rs`, `axiom_scan.rs`, `ratchet.rs`, `ready.rs`, `allowlist_sig.rs`) and clamped `wait_ms <= MAX_WAIT_MS` in `ready.rs`.
- Added `tests/mr1_regressions.rs`, updated `COMPLETE_PROJECT_DOCUMENTATION.md` and `wiki-local/` (`v0.2.3.md`), verified `<500` exec LOC and 0 TODOs across all files, and rebuilt/reinstalled `limes.exe` and `limes-mcp.exe`.

---

## 2026-12-25 — Embedded `Velum v0.3.2` Core Sync (`v0.2.4`)

- Synced all 18 verbatim leaf modules in `src/velum/` from `Velum/src/velum_core/` release `0.3.2` (full release stamp `f4ba6d6991d5fd3c5dfd03c58eadefc1dbe36ba3501f7331febb59a34f9cc82a`; subset stamp `6602ce391a9df21b8a6e33ea286dbfc462cf2d5a4d4f4502af38ec5c91633c2c`):
  - `src/velum/git_union.rs` (`af87a97e...`): Law G4 in-repo symlinks and Windows directory junctions recorded in `skipped_entries` and counted in `skipped_file_count` (closing `MR1-1` in `dep_audit.rs` directly too).
  - `src/velum/root.rs` (`81e11deb...`): CWD-relative `.`/`..` and junction-to-root resolution in `is_filesystem_root`/`validate_root_path` plus unconditional `CONIN$`/`CONOUT$`/`CLOCK$` device-path refusal (`RootError::UnsafePath`).
- Updated `src/axiom_scan.rs` to deduplicate `"<rel> (in_repo_symlink)"` entries from `git_union` cleanly, refreshed `src/velum/mod.rs` header comment, `tests/velum_copy.rs` pinned hashes, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `wiki-local/` (`libraries-internal.md`, `versions/v0.2.4.md`), and rebuilt/reinstalled `limes.exe` and `limes-mcp.exe`.

---

## 2026-12-25 — Pass #2 Adversarial QA Hardening (`v0.2.5`)

- Closed all 7 Pass #2 Adversarial QA defects (`L-P2-1`..`L-P2-7`: 4 P0, 3 P1) at root cause without touching verbatim `src/velum/` (`Velum v0.3.2`):
  1. **`L-P2-1` [P0] (`src/axiom_attr.rs`):** Added `ffi_boundary` detection for `#[link_section]`, `#[link_name]`, `#[link_ordinal]`, and `#[used]` (Rust 2021, Rust 2024 `#[unsafe(...)]`, inside `#[cfg_attr(...)]`, and inside `macro_rules!`).
  2. **`L-P2-2` [P0] (`src/rust_strip.rs`, `src/axiom_attr.rs`, `src/axiom_rules.rs`, `src/macro_axiom.rs`, `src/call_extract.rs`, `src/use_alias.rs`):** Added `RustToken::ident_name()` / `is_keyword()` and stripped `r#` raw-identifier prefixes across attributes, macros, escapes, formal assumptions, and call-graph symbols while preserving `let r#unsafe = 1;` / `let r#extern = 2;` keyword decoy immunity.
  3. **`L-P2-3` [P0] (`src/use_alias.rs`, `src/axiom_rules.rs`, `src/macro_axiom.rs`):** Added `UseAliasMap` (braced `{a as b}`, nested groups, `self`, `r#`, chained local aliases, non-shadowing sets) and resolved aliases before matching `ASM_MACROS`, `MEMORY_ESCAPE_IDENTS`, `DEBUG_ASSERT_MACROS`, `kani::assume`, `verus::assume`, and `include!`; flagged any non-`crate`/non-`"Rust"` `extern` (incl. `extern $abi:literal`) in `macro_rules!` as `ffi_boundary`.
  4. **`L-P2-4` [P0] (`src/include_scan.rs`, `src/include_resolve.rs`, `src/axiom_scan.rs`, `src/ratchet.rs`):** Extracted `include!(...)` and `#[path = "..."]` (incl. `r#`, `use ... as inc`, `#[cfg_attr]`, `macro_rules!`), recursively scanned safe in-repo literal targets across working trees / `--staged` / `--base` git blobs regardless of extension, and emitted fail-closed `unverified_include` axioms on dynamic, out-of-repo, symlinked, cyclic, missing, or unreadable targets.
  5. **`L-P2-5` [P1] (`src/use_alias.rs`, `src/call_extract.rs`, `src/taint_graph.rs`):** Restored `TaintGraph` edges across braced `use {a as b}`, multi-hop `pub use` and glob re-exports, fn pointers/callbacks (filtering local bindings), `&dyn Trait` `.method()` calls (excluding bodiless trait stubs), and UFCS `Trait::method` calls in both forward `tcb_axioms` and reverse `voided_if_false`.
  6. **`L-P2-6` [P1] (`src/path_guard.rs`, `src/cli.rs`, `src/ready.rs`, `src/mcp.rs`):** Added `OutputPathGuard` rejecting `.git`/`.sigillum` (NTFS trailing-dot/space normalized, case-insensitive, lexical `..` & canonicalized ancestor checked), Windows reserved DOS device names, ADS, device namespaces, and ancestor/leaf symlinks/junctions on `--receipt`, `--cache-dir`, `LIMES_CACHE_DIR`, and `.limes`.
  7. **`L-P2-7` [P1] (`src/dep_audit.rs`):** Extended `collect_manifest_deps` (when `Cargo.lock` is absent) to traverse `[target.<cfg>.*dependencies]`, `[workspace.dependencies]`, and renamed `package = "..."` dependency tables.
- Modularized into cohesive `<500` exec LOC single-type files (`src/use_alias.rs`, `src/macro_axiom.rs`, `src/include_scan.rs`, `src/include_resolve.rs`, `src/path_guard.rs`), added `tests/p2_qa_scanner_regressions.rs` and `tests/p2_qa_graph_path_dep_regressions.rs`, and refreshed `COMPLETE_PROJECT_DOCUMENTATION.md` and `wiki-local/` (`v0.2.5.md`).


---

## 2026-12-25 — Embedded `Velum v0.3.3` Core Sync (`v0.2.6`)

- Synced all 18 verbatim leaf modules in `src/velum/` from `Velum/src/velum_core/` release `0.3.3` (full release stamp `3e027c8e87e9caad14e156edaa6f2f470a9f35d603499c5d41481748ba1df4a7`; subset stamp `c48ae1fbb399a071b81fe4bf7b40dac111521174730edcec95cd775b981cfb9d`):
  - `src/velum/fence.rs` (`94bcb85c...`): JSON-safe `stored_data` neutralization + exported `defang_stored_data`/`defang_prompt_sentinels`.
  - `src/velum/git_union.rs` (`9e844311...`): ancestor NTFS junction/reparse check + staged `120000` symlink refusal into `skipped_entries` + `GIT_COMMON_DIR`/`GIT_OBJECT_DIRECTORY`/`GIT_ALTERNATE_OBJECT_DIRECTORIES` stripping.
  - `src/velum/root.rs` (`efe3c0ed...`): exported `is_windows_device_path`.
  - `src/velum/toml.rs` (`ee0c4355...`) & `src/velum/toml_parse.rs` (`3e99822c...`): `MAX_NESTING_DEPTH = 128` cap on dotted keys, table headers, and inline tables.
- Updated `src/velum/mod.rs`, `tests/velum_copy.rs`, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `wiki-local/` (`libraries-internal.md`, `index.md`, `versions/v0.2.6.md`); verified `velum embed-check src/velum`, `fmt`, `clippy -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**83/83 PASS**), and release install SHA-256 parity (`limes.exe` `A1676C4D...`, `limes-mcp.exe` `CEF2757A...`).

---

## 2026-12-25 — Combined Suite #1 Remediation (`C1-E2E-10`, `C1-RT-4`, `v0.2.7`)

- Closed all Limes Combined Suite #1 defects while leaving embedded `src/velum/` untouched at `Velum v0.3.3`:
  1. **`C1-E2E-10` [P2] (`src/ready.rs`):** Updated `ReadyProbe::warm` to enforce explicit Law G4 checks (`subprocess_exit_code != 0`, `skipped_file_count > 0`, `skipped_rule_count > 0`) while permitting clean empty/non-Rust git repositories (`scanned_file_count == 0`, `skipped_file_count == 0`) to warm cleanly with exit `0`, `health: "READY_EMPTY"`, and `files_indexed: 0` (matching `certum warm`). Preserved Law G4 fail-closed enforcement on `scan`, `diff`, `taint`, and symlink-skipped files during `warm`.
  2. **`C1-RT-4` [P0] (`src/git_exec.rs`, `src/axiom_scan.rs`, `src/dep_audit.rs`, `src/ratchet.rs`, `src/ready.rs`, `src/report.rs`):** Added `GitExec` resolving trusted OS `git.exe` strictly from fixed system paths (never `.cmd`/`.bat` from `PATH`), scrubbing all `GIT_*` env vars case-insensitively, pinning `PATH`, setting `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`, `-c core.fsmonitor=false`, `-c core.quotepath=false`, `-c safe.directory=*`, Windows `-c core.autocrlf=true` & `CREATE_NO_WINDOW`, routing all git calls (including `ready` `git` probe, `commits_behind`, Law G4 `ls-files`, `ratchet` `ls-tree`/`show`, and `report` private sandbox) through `GitExec`, and switching `report.rs` `.limes` exclusion to sandbox `core.excludesFile`.
- Added `tests/c1_regressions.rs` (`336` exec LOC) and updated `tests/p1_qa_regressions.rs` empty-warm expectation to `C1-E2E-10`; verified `<500` exec LOC across all non-velum files (`max=496`), `0` TODOs, `Cargo.lock`=1 pkg, `velum embed-check src/velum` (`0.3.3` untouched), `fmt --check`, `clippy -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**85/85 PASS**), and release install SHA-256 parity (`limes.exe` `C6810604...`, `limes-mcp.exe` `29636D0B...`).

---

## 2026-12-25 — Embedded `Velum v0.3.4` Core Sync (`v0.2.8`)

- Synced all 18 verbatim leaf modules in `src/velum/` from `Velum/src/velum_core/` release `0.3.4` (full release stamp `9d050961c80b5cee0ff9c37189ae74aa6f7b52d2edee09a1914b59099a01a73c`; subset stamp `fb005f123344639d8b7f3d50ac90fd3b62b3c57ef6ce2404259c833d0188332f`):
  - `src/velum/compact.rs` (`f921bdfe...`): recursive proportional compaction (`<= 2048` B) preserving intact metadata and populated nested structures (`C1-E2E-1`).
  - `src/velum/fence.rs` (`9e4c2ab3...`): automatic prompt-sentinel defanging inside `fence_stored_data` (`C1-RT-11`).
  - `src/velum/git_union.rs` (`451a077a...`): case-insensitive `GIT_*` env scrubbing, `GIT_CONFIG_NOSYSTEM=1`/`GIT_CONFIG_GLOBAL=NUL`, `-c core.fsmonitor=false`, and `resolve_trusted_git` refusing `.cmd`/`.bat` and temp/CWD/repo binaries (`C1-RT-4`).
  - `src/velum/root.rs` (`c9138164...`): hardened Windows system-root/drive-relative refusal (`C1-RT-14`/`C1-CB-2`) and UTF-8 char-boundary-safe prefix check (`#406`).
- Updated `src/velum/mod.rs`, `tests/velum_copy.rs`, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `wiki-local/` (`libraries-internal.md`, `index.md`, `versions/v0.2.8.md`); verified `velum embed-check src/velum`, `fmt`, `clippy -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**82/82 PASS**), and release install SHA-256 parity (`limes.exe` `CEFCD620...`, `limes-mcp.exe` `0366B82B...`).

---

## 2026-12-25 — Embedded `Velum v0.3.5` Core Sync & `C2-E2E-1` (`v0.2.9`)

- Synced all 20 verbatim leaf modules in `src/velum/` (21 files incl. `mod.rs`) from verified `Velum v0.3.5` (`Velum/src/velum_core/`, full release stamp `07557f3db76bd8a1350d23b5189cfbb3136a6f2e07a838efa382ddf31ba08db1`; subset stamp `66a0b0bb4837ee380019b0f2833bfeb6d87ac5e83f6fb4928cc25f39fa0534a2`), adding `git_config.rs` and `os_tools_resolve.rs` and updating `git_union.rs`, `mcp.rs`, `mcp_dispatch.rs`, and `os_tools.rs`, with explicit `LastWriteTime` bumps on every copied `.rs` file.
- **`C2-E2E-1` (`src/git_exec.rs`, `tests/c1_regressions.rs`):** Replaced hardcoded Windows `-c core.autocrlf=true` with `crate::velum::git_union::windows_system_autocrlf_arg(&clean_git, &clean_root)` so `GIT_CONFIG_NOSYSTEM=1` preserves `<GitInstallDir>/etc/gitconfig` `core.autocrlf` when local `.git/config` omits it without overriding explicit local `core.autocrlf=false`/`input`.
- Updated `src/velum/mod.rs`, `tests/velum_copy.rs`, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `wiki-local/` (`libraries-internal.md`, `index.md`, `versions/v0.2.9.md`); verified `velum embed-check src/velum`, `fmt --check`, `clippy -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**84/84 PASS**), and release install SHA-256 parity (`limes.exe` `C066F100...`, `limes-mcp.exe` `47162807...`).

---

## 2026-12-25 — Meta-Adversarial Review #2 Remediation (`MR2-S-6`, `v0.2.10`)

- Closed `MR2-S-6` [P1] while leaving embedded `src/velum/` untouched at `Velum v0.3.5` and preserving strictly 3 root `.md` / 0 `.txt`, `#![forbid(unsafe_code)]`, `Cargo.lock`=1 pkg, `0` TODOs, and `<500` exec LOC across all non-velum `.rs` files (`max=497`):
  - **`src/report.rs`, `src/path_guard.rs`, `src/cli.rs`:** Added `"added_in_diff": 0` inside `summary` in `LedgerReporter::scan_to_json()`; aligned `"adsertio_pointer"` (and `adsertio_receipt.pointer`) via `LedgerReporter::format_adsertio_pointer` to `Adsertio`'s exact `limes:<receipt_path>` / `limes:<receipt_path>#strict` contract (`"limes:.limes/scan.json"` on `scan_to_json`, `"limes:<receipt_path>#strict"` on zero-addition diffs, `"limes:<receipt_path>"` when allowlisted additions exist, resolving confined `--receipt` paths via `OutputPathGuard::repo_relative_receipt`); excluded all 19 shared suite tool-state dotdirs in `compute_private_working_tree`.
- Added `tests/mr2_regressions.rs` (**2/2 PASS**) and updated `COMPLETE_PROJECT_DOCUMENTATION.md` + `wiki-local/` (`index.md`, `libraries-internal.md`, `funcs-cli-mcp.md`, `versions/v0.2.10.md`).
- Verified `velum embed-check src/velum` (`OK (release=0.3.5 kind=subset files=21 stamp=66a0b0bb4837ee380019b0f2833bfeb6d87ac5e83f6fb4928cc25f39fa0534a2)`), `cargo fmt --check`, `cargo clippy --locked --all-targets -j 2 -- -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**86/86 PASS**), and release install SHA-256 parity (`limes.exe` `B8F9FA2B045B2F441ACAB385079F0D16741407345F6432FBF7E2306BDB59E79A`, `limes-mcp.exe` `2D080CF1C236F2606B926FA4862ADB13CFC08872588F2769898B1A6D4AD174F1`).

---

## 2026-12-26 — Embedded `Velum v0.3.6` Core Sync (`v0.2.11`)

- Synced the verbatim 21-file embedded subset in `src/velum/` (`mod.rs` + 20 leaf modules) to `Velum v0.3.6` (`Velum/src/velum_core/`, full release stamp `b69971e0c5502ac9048d9025aab92a94e30da5690e5231939d9045734ce78e6d`, subset stamp `a1897131f031838031509be5d078b1682971844f3794446704ac4434a3cca1d3`) with explicit `LastWriteTime` bump on the copied file:
  - `src/velum/git_config.rs` (`d89ff66a293a9e75d1485fb6e32b1f891cdcfdd15b2ac82d3b8eff980af3d832`, only changed leaf in `0.3.6` — `MR2-S-15`): UTF-8 BOM (`\u{FEFF}`) stripping, bare boolean `[core] autocrlf` & `[extensions] worktreeConfig` handling (last-value-wins, ignoring subsections), main-worktree `extensions.worktreeConfig` + `.git/config.worktree` lookup, and pre-canonicalization component-wise symlink/reparse checks (`walk_safe_components`, `verify_dir_no_reparse`), zero UTF-8 slicing risks.
- Updated `src/velum/mod.rs` header comment, `tests/velum_copy.rs` pinned SHA-256 digest (`EXPECTED_VELUM_0_3_6` / `embedded_velum_subset_matches_v0_3_6_hashes_verbatim`), `COMPLETE_PROJECT_DOCUMENTATION.md`, and `wiki-local/` (`libraries-internal.md`, `index.md`, `versions/v0.2.11.md`), preserving strictly 3 root `.md` / 0 `.txt`, `#![forbid(unsafe_code)]`, `Cargo.lock`=1 pkg, `0` TODOs, and `<500` exec LOC across all non-velum `.rs` files (`max=497`).
- Verified `velum embed-check src/velum` (`OK (release=0.3.6 kind=subset files=21 stamp=a1897131f031838031509be5d078b1682971844f3794446704ac4434a3cca1d3)`, `0` byte mismatches vs `Velum/src/velum_core/`), `cargo fmt --check`, `cargo clippy --locked --all-targets -j 2 -- -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**86/86 PASS**), and release install SHA-256 parity (`limes.exe` `DABCCF093B817077754C76ECCB9D5229108709019581ED18FD401CD72457257D`, `limes-mcp.exe` `08B63FC793EBDA4CAC4CD1F35FEE6C4DA6E22CEE63B8FCF619BBF12D96EEF07C`).
