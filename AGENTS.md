# Limes — Agent Contract (`AGENTS.md`)

**Limes (`v0.1.0`)** is a standalone, pure-`std`, zero-external-dependency Rust Trust-Boundary & TCB Axiom Ledger, transitive taint-graph analyzer, and monotonic TCB ratchet (**Mem-Harness Backend `#16`**). It ships two binaries: `limes` (CLI) and `limes-mcp` (strictly read-only stdio JSON-RPC 2.0 MCP server).

Read [README.md](README.md) for the plain-English overview, [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) before any code change, and [wiki-local/spec-project.md](wiki-local/spec-project.md) for the full specification.

---

## Hard Invariants

1. **Zero external dependencies (`tests/zero_deps.rs`):** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` stay empty; `Cargo.lock` contains strictly `1` package (`limes`).
2. **Rust toolchain & memory safety:** `rust-toolchain.toml` pins `1.83.0` (`edition = "2021"`). Crate roots and binaries enforce `#![forbid(unsafe_code)]` — Limes adds zero `unsafe` axioms to its own TCB.
3. **Modularity ceiling:** Keep every non-verbatim Rust module in `src/` strictly `<500` executable LOC, single-purpose, one primary domain type per file, and zero unresolved `TODO`s.
4. **Verbatim embedded core (`tests/velum_copy.rs`, never hand-edit):** `src/velum/` embeds 20 leaf files + `mod.rs` (21 files) verbatim from **Velum v0.3.6**, verified by `velum embed-check src/velum`.
5. **Real Rust lexer & Law G4 file union (`src/rust_strip.rs`, `src/axiom_scan.rs`):** Strips comments/strings/raw-strings/char literals while binding adjacent & leading-inner `// SAFETY:` comments, resolves `use` aliases, `r#` raw idents, `macro_rules!`, `include!()`, `#[path]`, and recursive `#[cfg_attr]` (failing closed on `depth > 8`). Scans tracked + untracked − deleted files via `velum::git_union` and fails closed on empty denominators.
6. **Ratchet semantics (`src/ratchet.rs`):**
   - `limes diff` **always** fails (`exit 1`) on newly added/modified **undocumented** `unsafe` (missing `// SAFETY:`), invalid/drifted allowlists, or empty Law G4 denominators.
   - Pass **`--ratchet`** (CLI) or **`ratchet: true`** (MCP) to enforce the strict monotonic TCB ratchet that blocks **any** new/modified axiom (even documented) unless covered by a valid `Sigillum`-signed allowlist entry.
7. **Hardcoded `Sigillum` allowlist (`src/allowlist.rs`, `src/allowlist_sig.rs`):** `--allowlist` path overrides are hard-rejected (Law G2). Always verifies `.sigillum/allowlist.json` + `.sig` (strictly staged blobs on `--staged`) via OS `ssh-keygen -Y verify -n sigillum-allowlist` against true OS account home (kernel `/proc/self/status` on Linux, Win32 `whoami`/`reg` on Windows, `dscacheutil`/`getent` on macOS — ignoring spoofed `HOME`/`USERPROFILE`), checking per-axiom `ruleId`, `symbol`, live `lineSha256` drift, and zero stale entries.
8. **Lock-free, zero-pollution Git (`src/git_exec.rs`, `src/report.rs`):** Resolves trusted OS `git` strictly from fixed system paths, scrubs all `GIT_*` env vars case-insensitively, sets `--no-optional-locks -c core.fsmonitor=false -c core.quotepath=false -c gc.auto=0 -c maintenance.auto=false`, and stamps `git_tree` with a private temp `GIT_INDEX_FILE` + ephemeral `GIT_OBJECT_DIRECTORY` + 19-dotdir `core.excludesFile` (zero `.git/index` or `.git/objects/` mutations).
9. **Four Shared Standalone Conventions:**
   - Per-call `project_root` resolving nearest `.git` root; refuses `$HOME` and filesystem roots unless `--allow-home-root` / `allow_home_root: true`.
   - Compact-by-default JSON (`<= 2 KiB` via `velum::compact`) with `truncated_count` & `verbose_hint`; `--verbose` / `verbose: true` for full ledgers.
   - 5-state `HealthState` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`) strictly distinct from 5-state `ToolLedgerState` (`git`, optional `cargo-expand`, `ssh-keygen`).
   - Non-blocking `limes warm` + bounded synchronous `wait_ms` (default `5000 ms`, capped at `3_600_000 ms`).

---

## CLI Surface (`limes`)

```sh
limes ready [--json] [--project-root <DIR>] [--allow-home-root] [--cache-dir <DIR>] [--verbose]
limes warm [--json] [--project-root <DIR>] [--allow-home-root] [--cache-dir <DIR>]
limes scan [--json|--markdown] [--expand] [--wait-ms <MS>] [--project-root <DIR>] [--allow-home-root] [--verbose]
limes diff [--base <REV>] [--staged] [--ratchet] [--expand] [--receipt <PATH>] [--wait-ms <MS>] [--project-root <DIR>] [--allow-home-root] [--verbose] [--json]
limes taint (--symbol <FN_OR_MOD> | --axiom <ID_OR_FILE_LINE>) [--wait-ms <MS>] [--project-root <DIR>] [--allow-home-root] [--verbose] [--json]
limes audit-deps [--project-root <DIR>] [--allow-home-root] [--verbose] [--json]
```

**Exit codes:** `0` = clean scan / ratchet passed / ready / help; `1` = undocumented `unsafe`, unapproved TCB growth (with `--ratchet`), allowlist drift/invalid sig, empty Law G4 denominator, or `$HOME`/root refusal; `2` = CLI usage, forbidden `--allowlist` flag, UTF-8/TOML/JSON, or I/O error.

---

## MCP Surface (`limes-mcp`)

Strictly `Access::ReadOnly` newline-delimited JSON-RPC 2.0 over stdio (`velum::mcp`, `<stored-data>` fencing, rejects unknown arguments). Supports `--help` / `--version`; exits `2` on unknown CLI args.

| Tool | Read-Only | Purpose |
| :--- | :---: | :--- |
| `limes_ready` | Yes | Reports 5-state `HealthState` and 5-state `tool_ledger` (`git`, `cargo-expand`, `ssh-keygen`). |
| `limes_scan` | Yes | Scans workspace (Law G4 union) and emits deterministic TCB Axiom Ledger (`TCB-001`..`TCB-NNN`). |
| `limes_diff` | Yes | Compares `base` vs working tree or `staged: true`; enforces strict monotonic ratchet when `ratchet: true`. |
| `limes_taint` | Yes | Forward `tcb_axioms(F)` (`symbol`) or reverse blast radius `voided_if_false(A)` (`axiom`). |
| `limes_audit_deps` | Yes | Audits `Cargo.lock`, workspace `Cargo.toml`s, `build.rs` scripts, and `proc-macro` crates. |

---

## Storage & Suite Integration

- **Standalone cache default:** `<repo>/.limes/` (overridden by `--cache-dir` or `LIMES_CACHE_DIR`).
- **Mem-Harness (`default-harness.json`, Backend `#16`):** Launches `limes-mcp`, routes `LIMES_CACHE_DIR` to `<os-cache>/<project-id>/limes`, and fuses TCB blast radius into `harness_code_impact`.
- **Chisel:** Any diff with `added_in_diff > 0` elevates `Chisel` `risk_tier` to `R2`.
- **Adsertio:** Consumes passive `limes:<receipt_path>[#strict]` pointers verifying zero undocumented `unsafe` and zero unapproved TCB growth.
- **Certum (`#15`) & Sigillum:** Cross-links `assumed`/`external_body` formal axioms from `Certum`; verifies `-n sigillum-allowlist` OpenSSH signatures from `Sigillum`.

---

## Acceptance Gates

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```
