# Limes — Project Engineering Specification (Phase 0.0)

> **Project Name:** `Limes` (*Latin: "fortified frontier wall"*)  
> **Suite Slot:** Standalone Binary + Optional `Mem-Harness` Backend `#16` (`tcb-axiom-ledger`)  
> **Source Spec:** Idea 2.2 — *Trust-Boundary and TCB Axiom Ledger MCP*  
> **Status:** Phase 0.0 Approved Blueprint (`2026-12-25`) — No code authored yet.

---

## 1. Objective & First-Principles Motivation

High-assurance software engineering rests on one foundational law: **explicitly account for every place where compiler or mathematical guarantees stop and human trust begins.** Every `unsafe` block, `extern "C"` FFI call, `std::mem::transmute`, raw pointer dereference, inline `asm!`, `kani::assume`, `#[verifier::external_body]`, `build.rs` script, procedural-macro crate, or external third-party dependency is an **unproved axiom** inside the Trusted Computing Base (TCB). A single false axiom silently voids every downstream safety or formal verification guarantee.

In AI-assisted coding, agents routinely smuggle `unsafe` shortcuts, `get_unchecked` micro-optimizations, or `assume` escape hatches into low-level helper modules where reviewers lose sight of which public APIs now transitively depend on unverified trust boundaries. **Limes** maintains a deterministic, diffable **TCB Axiom Ledger**, a **transitive TCB taint graph**, and a **monotonic TCB ratchet** across any Rust/systems workspace.

---

## 2. Non-Goals & Why Limes Must Be Standalone

| Existing Tool | Single-Owner Scope | Why TCB Accounting Does NOT Belong There |
| :--- | :--- | :--- |
| `Atlas` | Macro architecture communities, Brandes God Nodes, SQL/Terraform/COBOL | Maps structural communities; does not model Rust `unsafe`/FFI/`assume` axiom ledgers or monotonic TCB ratchets. |
| `Chisel` | Test impact, risk tiers, suppression diffs | Tracks test selection and lint/test skips; does not build transitive TCB taint graphs or audit `Cargo.lock`/`build.rs`/proc-macro trust boundaries. |
| `Stele` | Code search, definitions, references | General symbol lookup index; does not classify trust boundaries or verify `Sigillum` `line_sha256` baselines. |
| `Certum` | Formal verification & opaque proof cache | Orchestrates formal solvers; exports `assumed` / `external_body` sites for Limes to account for in the unified TCB ledger. |
| `Adsertio` | Read-only claim verdict engine | Consumes passive `limes:` receipts; never parses Rust source trees or call graphs directly. |

**Explicit Non-Goals:**
- Limes does **not** prove `unsafe` blocks sound (that requires human safety proofs or `Certum`/`Bilanx` verification); it makes every axiom visible, diffable, hash-bound, and blast-radius-mapped.
- Limes does **not** mutate repository source files, `.git/index`, or `.sigillum/allowlist.json`.
- Limes does **not** auto-install `cargo-expand` or any external toolchain.

---

## 3. Architectural & Modularity Invariants

- **Language & Toolchain:** Pure-`std` Rust `1.83.0` (`edition = "2021"`), `#![forbid(unsafe_code)]` (Limes's own TCB contains zero `unsafe` code).
- **Zero External Dependencies:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` all empty; `Cargo.lock` contains strictly `1` package (`limes`); enforced by `tests/zero_deps.rs`.
- **Extreme Modularity:** Every `.rs` source file stays strictly `<500` executable LOC, defines at most **one primary domain type**, keeps control-flow nesting `<= 50 LOC`, and contains zero unresolved `// TODO` markers.
- **Root Documentation Discipline:** Strictly `README.md`, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `LLM_Development.md` at root; detailed docs live exclusively in `wiki-local/` (Markdown only).

---

## 4. The Four Shared Standalone Conventions

1. **Per-Call `project_root` & `$HOME`/Root Guard (`velum::root`):**
   - Every CLI subcommand (`--project-root <path>`) and MCP tool (`project_root?: string`) resolves the nearest `.git` root (handling linked worktrees and Windows `\\?\`/NTFS sanitization).
   - Hard-refuses `$HOME` (`USERPROFILE`, `HOME`, `C:\Users\*`, `/Users/*`, `/home/*`) and filesystem roots (`C:\`, `/`) unless explicit `allow_home_root: true` (`--allow-home-root`) is passed.
2. **Compact-by-Default Outputs (`velum::compact`):**
   - Default JSON replies stay `<= 2–4 KB` (surfacing summary counters, newly added/undocumented axioms, and top blast-radius callers) with explicit `truncated_count` and `verbose_hint`; pass `--verbose` / `verbose: true` for the complete ledger.
3. **Unambiguous 5-State `HealthState` Distinct from `ToolLedgerState` (`velum::health` + `velum::os_tools`):**
   - `limes ready --json` and `limes_ready` report `HealthState` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`) for the local axiom/taint cache, strictly separate from `ToolLedgerState` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`) for `git`, optional `cargo-expand`, and `ssh-keygen`.
4. **Async `--warm` & Bounded Synchronous `wait_ms`:**
   - `limes warm [--project-root <path>]` pre-builds the incremental axiom & call-graph snapshot (`mtime` + Law G4 file union) in externalized storage (`LIMES_CACHE_DIR` or `<repo>/.limes/`).
   - Query tools accept `wait_ms` (default `5000 ms`); if a cold scan on a massive workspace exceeds `wait_ms`, Limes returns a structured **non-error** `{"status": "indexing", "health": "INDEXING", "job_id": "...", "progress": "..."}` envelope rather than an MCP error.

---

## 5. Axiom Taxonomy & Detection Specification

Limes scans every Rust source file in the **Law G4 working-tree file union** (`velum::git_union`: tracked + untracked minus deleted, preserving regular files, never exempting `tests/**` or `gates/**`, rejecting symlink escapes) using a pure-`std` **comment-and-string-stripped** Rust lexer (`src/rust_strip.rs`):

| Axiom Category | Exact Constructs Detected | Metadata Captured |
| :--- | :--- | :--- |
| **`unsafe_block` / `unsafe_fn` / `unsafe_impl`** | `unsafe { ... }`, `unsafe fn`, `unsafe impl`, `unsafe trait`, `unsafe extern` | `id`, `kind`, `file`, `line`, `enclosing_fn`, `unsafe_loc`, `has_safety_comment` (adjacent preceding `// SAFETY:` invariant), `line_sha256` (`sha256-c1`) |
| **`ffi_boundary`** | `extern "C"`, `extern "system"`, `extern "C-unwind"`, `#[no_mangle]`, `#[export_name]`, `#[link(...)]` | `id`, `kind`, `file`, `line`, `enclosing_fn`, `abi_or_link`, `line_sha256` |
| **`memory_escape`** | `transmute`, `transmute_copy`, `from_raw_parts`, `from_raw_parts_mut`, `get_unchecked`, `get_unchecked_mut`, `unreachable_unchecked`, `assume_init`, raw pointer dereferences inside `unsafe`, `asm!`, `global_asm!` | `id`, `kind`, `primitive`, `file`, `line`, `enclosing_fn`, `line_sha256` |
| **`formal_axiom`** | `kani::assume`, `verus::assume`, `#[verifier::external_body]`, `#[verifier::admit]`, security-sensitive `debug_assert!` placeholders (cross-linked with `Certum` `assumed_sites[]`) | `id`, `kind`, `primitive`, `file`, `line`, `enclosing_fn`, `line_sha256` |
| **`unverified_dependency`** | External transitive crates in `Cargo.lock` (excluding workspace members), `build.rs` build scripts (including custom `package.build`), and `proc-macro = true` crates in workspace/lockfile | `crate_name`, `version`, `source`, `has_build_script`, `is_proc_macro`, `trust_boundary_reason` |

### Macro & Proc-Macro Boundary Rules
1. **Comment/String Immunity:** Tokens inside `//`, `/* /* */ */`, `"..."`, `r#"..."#`, `b"..."`, `c"..."`, or char literals NEVER trigger false positives.
2. **`macro_rules!` Inspection:** Limes lexes `macro_rules!` definition bodies directly and flags any `unsafe`, FFI, or `memory_escape` tokens inside macro expansions (`kind: "macro_unsafe_body"`).
3. **Optional `cargo expand` Adapter:** When `--expand` is passed and `cargo-expand` is already installed on the host, Limes runs `cargo expand` out-of-process with bounded deadlines to detect macro-generated `unsafe`. When absent, `tool_ledger` records `{"tool": "cargo-expand", "status": "NOT_INSTALLED"}` (never auto-installed, never false-green).
4. **Compile-Time Trust Boundaries:** `build.rs` scripts and `proc-macro` crates execute arbitrary code at compile time and are unconditionally surfaced in `limes audit-deps` as unverified compile-time trust boundaries.

---

## 6. Transitive TCB Taint Graph & Monotonic Ratchet

### 6.1 Transitive TCB Taint Graph (`src/taint_graph.rs`)
- Builds a deterministic module-and-function call graph from token-stripped Rust items (tracking `pub`, `pub(crate)`, trait `impl`, and `#[kani::proof]` / `#[requires]` / `#[ensures]` verified markers).
- **Forward Query (`tcb_axioms(F)`):** Given a function or module `F`, performs deterministic BFS/DFS over reachable callees to emit the exact set of axioms `F` transitively trusts (with shortest call-chain witness paths).
- **Reverse Blast Radius (`voided_if_false(A)`):** Given an axiom ID `A` (or `file:line`), computes every downstream `pub` API and formally verified function whose guarantees are voided if axiom `A` is unsound.

### 6.2 Monotonic TCB Ratchet & `Sigillum` Signed Baseline (`src/ratchet.rs`)
- `limes diff --base <rev>` (default `HEAD`) or `limes diff --staged` computes `added[]`, `modified[]`, and `removed[]` axioms plus `unsafe_loc_delta`.
- **Fail-Closed Ratchet Rules:**
  - Any newly added `unsafe_*` axiom with `has_safety_comment == false` -> **FAIL** (`undocumented_unsafe > 0`).
  - Any newly added axiom not covered by a valid entry in hardcoded `.sigillum/allowlist.json` + `.sigillum/allowlist.json.sig` (verified under OpenSSH namespace `-n sigillum-allowlist` against `<os-home>/.config/sigillum/allowed_signers`, with matching `lineSha256` and zero CLI path override) -> **FAIL** (`unapproved_tcb_growth`) when ratchet enforcement is enabled (default on `diff --ratchet` and `Adsertio` gate verification).
  - Any stale/drifted allowlist entry (`lineSha256` mismatch or unmatched entry) -> **FAIL**.

---

## 7. Exact CLI Contract (`limes`)

| Subcommand | Key Flags | Writes Disk? | Exit Codes |
| :--- | :--- | :---: | :--- |
| `limes ready --json` | `--project-root`, `--allow-home-root`, `--verbose` | No | `0` ok, `1` fatal/refused, `2` usage/IO |
| `limes warm --json` | `--project-root`, `--allow-home-root`, `--cache-dir` | External cache only | `0` warmed/indexing, `1` refused, `2` usage/IO |
| `limes scan` | `--project-root`, `--allow-home-root`, `--expand`, `--wait-ms`, `--verbose`, `--json`, `--markdown` | No (read-only) | `0` ok, `1` empty denominator / scan error / refused, `2` usage/IO |
| `limes diff` | `--base <rev>` (default `HEAD`), `--staged`, `--ratchet`, `--expand`, `--project-root`, `--allow-home-root`, `--wait-ms`, `--verbose`, `--json` | No (or optional receipt path) | `0` clean / approved, `1` undocumented/unapproved TCB growth / allowlist drift / refused, `2` usage/IO |
| `limes taint` | `--symbol <fn_or_mod>` OR `--axiom <id_or_file_line>`, `--project-root`, `--allow-home-root`, `--wait-ms`, `--verbose`, `--json` | No | `0` ok, `1` target not found / refused, `2` usage/IO |
| `limes audit-deps` | `--project-root`, `--allow-home-root`, `--verbose`, `--json` | No | `0` ok, `1` parse failure / refused, `2` usage/IO |

---

## 8. Exact MCP Contract (`limes-mcp`)

Transport: newline-delimited JSON-RPC 2.0 over stdio via `velum::mcp` (`Access::ReadOnly` enforced across every tool; automatic `<stored-data>` fencing; `catch_unwind` isolation).

| MCP Tool | Read-Only | Input Parameters | Purpose |
| :--- | :---: | :--- | :--- |
| `limes_ready` | Yes | `project_root?`, `allow_home_root?`, `verbose?` | Probes cache health (5-state `HealthState`) and external tools (`git`, `cargo-expand`, `ssh-keygen`). |
| `limes_scan` | Yes | `project_root?`, `allow_home_root?`, `expand?`, `format?` (`json\|markdown`), `wait_ms?`, `verbose?` | Scans workspace over Law G4 denominator and returns deterministic TCB Axiom Ledger. |
| `limes_diff` | Yes | `base?`, `staged?`, `ratchet?`, `expand?`, `project_root?`, `allow_home_root?`, `wait_ms?`, `verbose?` | Lists newly added, modified, or removed axioms, flags missing `// SAFETY:` comments, checks `Sigillum` baseline, and lists downstream public callers. |
| `limes_taint` | Yes | `symbol?`, `axiom?`, `project_root?`, `allow_home_root?`, `wait_ms?`, `verbose?` | Computes forward `tcb_axioms(F)` or reverse blast radius `voided_if_false(A)`. |
| `limes_audit_deps` | Yes | `project_root?`, `allow_home_root?`, `verbose?` | Audits `Cargo.lock`, workspace `Cargo.toml`s, `build.rs` scripts, and `proc-macro` crates. |

---

## 9. Exact JSON Schemas

### 9.1 Readiness Envelope (`limes ready --json` / `limes_ready`)
```json
{
  "schema_version": 1,
  "tool": "limes",
  "version": "0.1.0",
  "project_root": "/abs/path/to/repo",
  "ready": true,
  "health": "READY_EMPTY",
  "state": "ready_empty",
  "summary": "Workspace ready for TCB scan; optional cargo-expand not installed.",
  "fix": null,
  "tool_ledger": [
    { "tool": "git", "status": "PASS", "evidence": "git 2.47.0" },
    { "tool": "cargo-expand", "status": "NOT_INSTALLED", "evidence": "optional binary not in PATH" },
    { "tool": "ssh-keygen", "status": "PASS", "evidence": "OpenSSH_9.x" }
  ]
}
```

### 9.2 TCB Diff Envelope (`limes diff --json` / `limes_diff`)
```json
{
  "schema_version": 1,
  "tool": "limes",
  "git_commit": "<40-hex-head-sha>",
  "git_tree": "<40-hex-working-tree-sha>",
  "denominator": {
    "source": "git-union-minus-deleted",
    "scanned_file_count": 48,
    "skipped_file_count": 0,
    "subprocess_exit_code": 0
  },
  "summary": {
    "total_axioms": 12,
    "added_in_diff": 1,
    "modified_in_diff": 0,
    "removed_in_diff": 0,
    "undocumented_unsafe": 1,
    "unsafe_loc_delta": 7,
    "external_crates": 0,
    "build_scripts": 0,
    "proc_macro_crates": 0
  },
  "allowlist_status": "zero_entries | verified | sig_invalid | line_drifted | stale_entry",
  "added": [
    {
      "id": "TCB-013",
      "kind": "unsafe_block",
      "file": "crates/mh-sys/src/win_id.rs",
      "line": 58,
      "enclosing_fn": "mh_sys::file_identity",
      "has_safety_comment": false,
      "line_sha256": "sha256-c1:<64-hex>",
      "downstream_public_callers": ["mh_hooks::protect::is_protected"]
    }
  ],
  "removed": [],
  "tool_ledger": [
    { "tool": "cargo-expand", "status": "NOT_RUN", "evidence": "--expand not requested" }
  ],
  "truncated_count": 0,
  "verbose_hint": null
}
```

### 9.3 Taint Query Envelope (`limes taint --json` / `limes_taint`)
```json
{
  "schema_version": 1,
  "query_kind": "forward_symbol | reverse_axiom",
  "target": "TCB-013",
  "tcb_axioms": [],
  "voided_if_false": [
    {
      "symbol": "mh_hooks::protect::is_protected",
      "visibility": "pub",
      "formally_verified": false,
      "call_path": ["mh_hooks::protect::is_protected", "mh_sys::file_identity"]
    }
  ],
  "truncated_count": 0,
  "verbose_hint": null
}
```

### 9.4 Dependency Audit Envelope (`limes audit-deps --json` / `limes_audit_deps`)
```json
{
  "schema_version": 1,
  "workspace_crates": ["limes"],
  "external_crates": 0,
  "build_scripts": [],
  "proc_macro_crates": [],
  "dependencies": []
}
```

---

## 10. Fail-Closed Invariants & Honest Threat Model

1. **Law G4 Zero-Skip Accounting:** `scanned_file_count == 0`, `skipped_file_count > 0`, or `subprocess_exit_code != 0` fails closed unconditionally (`exit 1`). Untracked `.rs` files and `tests/**` are never skipped.
2. **No Self-Asserted Allowlist Overrides:** Hardcoded `.sigillum/allowlist.json` + `.sig` only; zero `--allowlist` CLI path override; rejects unknown fields like `"approvedBy"`; rejects `line_sha256` drift and stale entries.
3. **Zero `.git/index` Mutation:** Working-tree `git_tree` provenance uses an ephemeral private copy of `.git/index` removed in `Drop`.
4. **Honest Threat Model:**
   - **Stops:** Undocumented `unsafe` smuggling in diffs/untracked files, hidden `transmute`/`asm!`/`assume` additions, comment/string decoys, unmonitored `build.rs` or proc-macro additions, and blind spots about which public APIs depend on an axiom.
   - **Does NOT stop:** Unexpanded procedural macros generating `unsafe` unless `--expand` is enabled with `cargo-expand` installed (mitigated by unconditionally flagging every `proc-macro` crate as an unverified compile-time trust boundary in `audit_deps`).

---

## 11. Embedded `Velum v0.3.0` Core Subset (`src/velum/`)

Verbatim copy of **19 files** (18 modules + subset `mod.rs`), closed under `super::*` and verified via `velum embed-check src/velum` + `tests/velum_copy.rs`:
- `crypto.rs`, `stamp.rs` — `sha256-c1` `line_sha256` axiom hashing.
- `json.rs`, `json_parse.rs` — Strict RFC 8259 JSON codecs for ledgers, allowlists, and MCP.
- `toml.rs`, `toml_parse.rs`, `toml_scalar.rs` — Pure-`std` TOML 1.0 parser for `Cargo.lock` and workspace `Cargo.toml` auditing.
- `unicode.rs`, `unicode_nfkc.rs`, `unicode_tables.rs`, `fence.rs` — Required by `mcp_dispatch.rs`.
- `mcp.rs`, `mcp_dispatch.rs` — Strictly `Access::ReadOnly` JSON-RPC 2.0 stdio server.
- `os_tools.rs` — 5-state `ToolLedgerState`, `probe_binary`, bounded `run_with_deadline`.
- `root.rs`, `git_union.rs`, `health.rs`, `compact.rs` (`Velum v0.3.0`) — Root/$HOME guard, Law G4 denominator, 5-state `HealthState`, compact response shaping.

---

## 12. Suite Integration Matrix

| Integration Seam | Direction | Contract |
| :--- | :--- | :--- |
| `Mem-Harness` (Backend `#16`) | Host -> Limes | Lazy discovery (`tcb-axiom-ledger`), wired into `harness_code_impact` composite facade. |
| `Chisel` | Limes -> Chisel | Any diff with `added_in_diff > 0` automatically elevates `Chisel` `risk_tier` to `R2`. |
| `Adsertio` | Limes -> Adsertio | Passive `limes:` evidence pointers verifying zero undocumented `unsafe` / zero unapproved TCB growth against `HEAD` or `--staged`. |
| `Certum` (Backend `#15`) | Bidirectional | Cross-links formally proved functions with their underlying `kani::assume` / `verus::assume` / `external_body` axioms. |
| `Sigillum` | Sigillum -> Limes | Signed `line_sha256` allowlist verification under `-n sigillum-allowlist`. |

---

## 13. Verification & Acceptance Criteria

- [ ] Pure `std`-only Rust (`Cargo.lock` has 1 package, 0 external crates; `tests/zero_deps.rs` passes; `#![forbid(unsafe_code)]`).
- [ ] `velum embed-check src/velum` and `tests/velum_copy.rs` pass against `Velum v0.3.0`.
- [ ] Every `.rs` source file stays `<500` executable LOC with 1 primary domain type and zero unresolved TODOs.
- [ ] Detects `unsafe {}`, `unsafe fn`, `unsafe impl`, `extern "C"`, `transmute`, `get_unchecked`, `asm!`, `kani::assume`, `verus::assume`, `#[verifier::external_body]`, and `macro_rules!` `unsafe` while ignoring identical tokens inside comments and strings.
- [ ] `limes diff` catches a newly added `unsafe` block without `// SAFETY:` (including in untracked files) and lists all downstream public callers.
- [ ] `limes taint` accurately computes forward `tcb_axioms(F)` and reverse blast radius `voided_if_false(A)`.
- [ ] `limes audit-deps` reports `external_crates: 0` on zero-dep IronAdamant repos and accurately lists external crates, `build.rs`, and `proc-macro` crates on multi-dep workspaces.
- [ ] `Sigillum` baseline rejects unsigned, self-asserted `approvedBy`, line-drifted, and stale entries.
- [ ] All 4 Shared Standalone Conventions pass (`$HOME` refusal, compact `<= 2–4 KB`, 5-state `HealthState` + `NOT_INSTALLED` `cargo-expand`, `--warm` + `wait_ms`).
- [ ] `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo test --locked` pass cleanly.
