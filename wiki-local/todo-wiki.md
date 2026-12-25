# Limes — Implementation & Wiki Checklist

> **Zero-TODO Policy:** Unresolved `// TODO` markers are forbidden in committed source code. Every code change updates `COMPLETE_PROJECT_DOCUMENTATION.md`, `LLM_Development.md`, relevant `wiki-local/` pages, and `wiki-local/versions/`.

---

## Phase 0.0 — Specification & Wiki Bootstrap
- [x] Lock project name **`Limes`** and Backend `#16` (`tcb-axiom-ledger`).
- [x] Author root 3-file doc set (`README.md`, `COMPLETE_PROJECT_DOCUMENTATION.md`, `LLM_Development.md`).
- [x] Author `wiki-local/spec-project.md`, `index.md`, `glossary.md`, `libraries-internal.md`, `libraries-external.md`, `todo-wiki.md`, and `versions/v0.1.0.md`.
- [x] Pass `@verifier` Phase 0.0 audit cleanly.

## Phase 1 — Pure-`std` Core, Velum v0.3.0 Embed & Axiom Scanner
- [x] Create `Cargo.toml` (`limes`, zero external deps, `edition = "2021"`), `rust-toolchain.toml` (`1.83.0`), `.gitignore`, `LICENSE`, `Cargo.lock` (1 package).
- [x] Embed `Velum v0.3.0` 19-file subset verbatim into `src/velum/`; add `tests/zero_deps.rs` and `tests/velum_copy.rs`; verify `velum embed-check src/velum`.
- [x] Implement `src/rust_strip.rs` (`RustTokenStream`) with comment/string/raw-string/raw-ident immunity and adjacent + leading-inner `// SAFETY:` binding.
- [x] Implement `src/axiom_rules.rs` (`Axiom`) and `src/axiom_scan.rs` (`AxiomScanner`) over Law G4 `velum::git_union` detecting `unsafe_*`, `ffi_boundary`, `memory_escape`, `formal_axiom`, `macro_rules!` `unsafe`, and optional presence-gated `cargo-expand`.
- [x] Add `wiki-local/funcs-scanner.md` and `tests/axiom_scanner.rs`.

## Phase 2 — Dependency Audit, Transitive Taint Graph & Monotonic Ratchet
- [x] Implement `src/dep_audit.rs` (`DependencyAuditor`) parsing `Cargo.lock`, workspace `Cargo.toml`s, `build.rs` / custom `package.build`, and `proc-macro` crates.
- [x] Implement `src/call_extract.rs` (`FunctionNode`) and `src/taint_graph.rs` (`TaintGraph`) for forward `tcb_axioms(F)` and reverse blast radius `voided_if_false(A)`.
- [x] Implement `src/allowlist.rs` (`SigillumAllowlist`) and `src/ratchet.rs` (`TcbRatchet`) for `limes diff` and hardcoded `.sigillum/allowlist.json` + `.sig` (`lineSha256`, `-n sigillum-allowlist`) verification.
- [x] Add `wiki-local/funcs-taint-ratchet.md`, `tests/dep_audit.rs`, and `tests/taint_and_ratchet.rs`.

## Phase 3 — Reporting, CLI/MCP Servers & Verification
- [x] Implement `src/report.rs` (`LedgerReporter` + private temp-index `git_tree`), `src/ready.rs` (`ReadyProbe` + `--warm` + `wait_ms`), `src/cli.rs` (`CliRunner`), `src/mcp.rs` (`LimesMcpHandler`), `src/main.rs`, and `src/bin/limes-mcp.rs`.
- [x] Verify all 4 Shared Standalone Conventions and strictly read-only MCP enforcement (`tests/conventions_and_mcp.rs`).
- [x] Update `COMPLETE_PROJECT_DOCUMENTATION.md`, `LLM_Development.md`, `README.md`, `wiki-local/funcs-*.md`, and `wiki-local/versions/v0.2.0.md`.
- [x] Pass `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`, `velum embed-check src/velum`, release build, and `cargo install --path . --locked --force`.

## Downstream Suite Wiring (External Repos — Tracked Separately)
- [ ] Wire Backend `#16` discovery in `Mem-Harness`, `R2` consumption in `Chisel`, `limes:` verification in `Adsertio`, and `assumed_sites` cross-link in `Certum` (owned by sibling repositories, outside `Limes`).
