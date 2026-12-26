# Limes

**Track every `unsafe` block, FFI boundary, `build.rs` script, and unproved assumption in a Rust repo—and see exactly which public functions depend on them.**

> **Status (`v0.1.0`):** Complete, pure-`std` Rust (`limes` CLI + `limes-mcp` read-only stdio server), `#![forbid(unsafe_code)]`, zero external crates, verified against `Velum v0.3.6`. See [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) and [wiki-local/spec-project.md](wiki-local/spec-project.md).

---

## What It Does (Plain English)

Think of **Limes** (*Latin: "fortified frontier wall"*) as a **border registry for everywhere Rust's safety guarantees stop and human trust takes over**:

- **Catalogs every trust boundary in one place:** Finds every `unsafe` block/fn/impl, `extern "C"` FFI call, `transmute`, `get_unchecked`, raw pointer dereference, inline `asm!`, solver `assume`/`external_body`, `build.rs` script, proc-macro, and external crate—your **Trusted Computing Base (TCB)**.
- **Maps the blast radius in both directions:** Builds a transitive call graph so you can answer both *"what unsafe/trusted code does `public_api::decode` rely on?"* (`limes taint --symbol`) and *"if this `unsafe` block has a bug, which public APIs are exposed?"* (`limes taint --axiom`).
- **Catches newly smuggled `unsafe` in diffs:** `limes diff` fails closed when a branch adds new `unsafe`, omits `// SAFETY:` comments, hides `unsafe` inside `macro_rules!`, or drops untracked files into the repo—unless backed by a `Sigillum`-signed allowlist entry.
- **Ignores comments and string decoys:** Uses a real pure-`std` Rust lexer instead of fragile regexes, plus optional `cargo expand` support when installed to catch macro-generated `unsafe`.

### Common Workflows

- **Inventory a repo's trust surface:** `limes scan --markdown` (or `--json`) prints a deterministic table of every trust boundary across tracked and untracked files.
- **Gate a PR or AI-generated diff:** `limes diff --base HEAD --json` fails if undocumented or unapproved `unsafe`/FFI/`assume` sites were introduced and lists affected downstream callers.
- **Prove zero-dependency purity:** `limes audit-deps --json` confirms `external_crates: 0` on pure-`std` repos or lists every external crate, `build.rs`, and `proc-macro` compile-time boundary.

### Install from Source

Requires Rust `1.83+` (zero external dependencies):

```sh
git clone https://github.com/IronAdamant/Limes && cd Limes
cargo install --path . --locked   # installs `limes` and `limes-mcp`
limes ready --json
```

> Everything below this line is the **Technical Reference**.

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
- Shared primitives are embedded verbatim from **Velum v0.3.6** into `src/velum/` and cryptographically verified via `velum embed-check src/velum` and `tests/velum_copy.rs`.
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

- [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) — Full file and module inventory.
- [LLM_Development.md](LLM_Development.md) — Chronological development log and phase tracker.
- [wiki-local/index.md](wiki-local/index.md) — Architecture diagram and complete wiki navigation.
- [wiki-local/spec-project.md](wiki-local/spec-project.md) — Full Phase 0.0 engineering specification.

---

## Licence

MIT.
