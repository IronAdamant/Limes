# Limes

**Standalone, zero-dependency Rust Trust-Boundary & TCB Axiom Ledger and transitive taint-graph analyzer.**

> **Status:** Pure-`std` standalone build complete (`v0.1.0` crate / `v0.2.2` milestone, `#![forbid(unsafe_code)]`, zero external crates, `Velum v0.3.1` embedded subset verified). See [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) and [wiki-local/spec-project.md](wiki-local/spec-project.md).

---

## Why It Matters (Plain English)

Think of **Limes** (*Latin: "fortified frontier wall"*) like an **automated border registry for every place where compiler or mathematical guarantees stop and human trust begins**:

- **Every unproved assumption has a ledger line:** Every `unsafe` block/fn/impl, `extern "C"` FFI boundary, `transmute`, `get_unchecked`, raw pointer deref, inline `asm!`, `kani::assume`, `verus::assume`, `#[verifier::external_body]`, `build.rs` script, proc-macro crate, or external dependency is an **axiom** in your Trusted Computing Base (TCB). One bad axiom silently voids every downstream safety or formal guarantee.
- **Sees the full blast radius, not just the file changed:** Limes builds a transitive TCB taint graph so you can ask *"which axioms does `public_api::decode` trust?"* (`tcb_axioms(F)`) AND *"if this `unsafe` block is wrong, which public APIs and proved functions are voided?"* (`voided_if_false(A)`).
- **Stops silent `unsafe` smuggling in AI diffs:** `limes diff` catches newly added `unsafe` blocks, undocumented sites missing `// SAFETY:` comments, `macro_rules!` bodies containing `unsafe`, and untracked files across the complete Law G4 file union — failing closed unless backed by a `Sigillum`-signed `line_sha256` baseline entry.
- **Not fooled by comments or string decoys:** Uses a pure-`std` comment-and-string-stripped Rust lexer (never brittle line regexes) plus optional presence-gated `cargo expand` probing for macro-generated `unsafe`.

### Everyday Examples

- **Auditing a whole workspace's TCB:** Run `limes scan --json` (or `--markdown`) to generate a deterministic TCB Axiom Ledger across tracked and untracked files.
- **Gating a pull request or agent wave:** Run `limes diff --base HEAD --json` to fail closed if new undocumented `unsafe`, FFI, or `assume` sites appear, and list every downstream public caller affected.
- **Verifying zero-dep purity:** Run `limes audit-deps --json` to prove `external_crates: 0` on pure-`std` repos or enumerate every external crate, `build.rs`, and `proc-macro` compile-time trust boundary on multi-dep workspaces.

---

## Technical Quickstart

### CLI Commands

```sh
# Readiness & optional tool probe (5-state HealthState + 5-state ToolLedgerState)
limes ready --json

# Pre-warm workspace axiom & call-graph cache
limes warm --project-root /path/to/repo --json

# Full workspace TCB Axiom Ledger scan (JSON or Markdown)
limes scan --json
limes scan --markdown

# Diff base vs working tree (or --staged) with monotonic TCB ratchet
limes diff --base HEAD --json
limes diff --staged --json

# Forward taint (tcb_axioms(F)) or reverse blast radius (voided_if_false(A))
limes taint --symbol mh_hooks::protect::is_protected --json
limes taint --axiom TCB-013 --json

# Audit Cargo.lock, workspace Cargo.toml, build.rs, and proc-macro boundaries
limes audit-deps --json
```

### MCP Server (`limes-mcp`)

`limes-mcp` speaks newline-delimited JSON-RPC 2.0 over stdio (`velum::mcp`) and exposes **strictly read-only** tools:

| MCP Tool | Read-Only | Purpose |
| :--- | :---: | :--- |
| `limes_ready` | Yes | Reports 5-state `HealthState` and 5-state `tool_ledger` (`git`, `cargo-expand`, `ssh-keygen`). |
| `limes_scan` | Yes | Scans workspace (Law G4 file union) and emits deterministic TCB Axiom Ledger JSON/Markdown. |
| `limes_diff` | Yes | Compares `base` vs `head`/`staged` for added, modified, or removed axioms and TCB ratchet violations. |
| `limes_taint` | Yes | Computes forward `tcb_axioms(F)` for a symbol/module or reverse blast radius `voided_if_false(A)` for an axiom. |
| `limes_audit_deps` | Yes | Audits `Cargo.lock`, workspace `Cargo.toml`s, `build.rs` scripts, and `proc-macro` crates. |

### Exit Codes

- `0` — Clean scan / no unapproved TCB growth / ready / help displayed.
- `1` — Unapproved or undocumented TCB axiom added, `Sigillum` allowlist drift/invalid sig, empty Law G4 denominator, or fail-closed refusal (`$HOME` root).
- `2` — CLI usage error, invalid UTF-8/TOML/JSON, or I/O error.

---

## Zero-Dependency Guarantee

Limes is a strictly **pure-`std` Rust** binary (`rust-toolchain.toml` pinned to `1.83.0`, `edition = "2021"`):

- `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are all **empty**.
- `Cargo.lock` contains strictly **`1` package** (`limes`), enforced mechanically by `tests/zero_deps.rs`.
- `#![forbid(unsafe_code)]` at crate root — Limes itself adds **zero** `unsafe` axioms to its own TCB.
- Shared primitives are embedded verbatim from **Velum v0.3.1** into `src/velum/` and cryptographically verified via `velum embed-check src/velum` and `tests/velum_copy.rs`.
- Optional `cargo expand` inspection is invoked strictly out-of-process when already installed; Limes **never** auto-installs tools.

---

## Four Shared Standalone Conventions

1. **Per-call `project_root` & `$HOME` Guard:** Every CLI subcommand and MCP tool accepts an optional `project_root`, resolves the nearest `.git` root via `velum::root`, and hard-refuses `$HOME` and filesystem roots unless `allow_home_root: true` is passed.
2. **Compact-by-Default Outputs:** Default outputs stay `<= 2–4 KB` via `velum::compact` with `truncated_count` and `verbose_hint`; pass `--verbose` / `verbose: true` for the complete axiom ledger.
3. **Honest 5-State Health vs. Verification Ledger:** `limes ready --json` separates `HealthState` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`) from `ToolLedgerState` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`).
4. **Warming & Bounded `wait_ms`:** Supports `limes warm` plus bounded synchronous `wait_ms` (default `5000 ms`) on cold workspace taint-graph builds, returning non-error `{"status": "indexing", "health": "INDEXING", ...}` if an initial build exceeds `wait_ms`.

---

## Standalone Usage vs. Mem-Harness Integration

- **100% Standalone:** Run `limes` in local terminals, pre-commit checks, or CI pipelines, or register `limes-mcp` with any MCP client — zero coupling to `Mem-Harness`.
- **Optional Mem-Harness Suite Integration (Backend `#16`):**
  - **Mem-Harness:** Discovers `limes` / `limes-mcp` lazily under capability `tcb-axiom-ledger` and fuses TCB blast radius directly into the `harness_code_impact` composite facade.
  - **Chisel:** Any diff with `added_in_diff > 0` automatically elevates `Chisel` `risk_tier` to `R2`.
  - **Adsertio:** Supports passive read-only `limes:` evidence pointers verifying zero undocumented `unsafe` and zero unapproved TCB growth against `HEAD` or `--staged`.
  - **Certum (Backend `#15`):** Cross-links formally proved functions with underlying `kani::assume` / `verus::assume` / `external_body` axioms.
  - **Sigillum:** Provides out-of-band OpenSSH signature verification (`-n sigillum-allowlist`) binding accepted TCB axioms to their canonical `line_sha256`.

---

## Documentation Map

- [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) — Full file and planned module inventory.
- [LLM_Development.md](LLM_Development.md) — Chronological development log and phase tracker.
- [wiki-local/index.md](wiki-local/index.md) — Architecture diagram and complete wiki navigation.
- [wiki-local/spec-project.md](wiki-local/spec-project.md) — Full Phase 0.0 engineering specification.

---

## Licence

MIT.
