# Limes — Wiki Index

Local engineering documentation for **Limes** (Trust-Boundary & TCB Axiom Ledger MCP — Backend `#16`).

---

## Architecture Overview

```mermaid
flowchart TD
    user["Developer CLI / MCP Client / Mem-Harness"] --> cli["limes CLI (src/cli.rs)"]
    user --> mcp["limes-mcp Read-Only Server (src/mcp.rs)"]
    cli --> root["Root & Law G4 Union (src/velum/root.rs, git_union.rs)"]
    mcp --> root
    cli --> ready["Ready Probe & Warm Cache (src/ready.rs)"]
    mcp --> ready
    root --> strip["Comment & String Stripped Lexer (src/rust_strip.rs)"]
    strip --> rules["Source Axiom Rules (src/axiom_rules.rs)"]
    rules --> scan["Law G4 Axiom Scanner (src/axiom_scan.rs)"]
    expand["Optional cargo expand CLI (presence-gated)"] --> scan
    root --> deps["Cargo.lock / build.rs / Proc-Macro Auditor (src/dep_audit.rs)"]
    strip --> calls["Function & Call-Site Extractor (src/call_extract.rs)"]
    calls --> taint["Transitive TCB Taint Graph (src/taint_graph.rs)"]
    scan --> taint
    scan --> ratchet["Monotonic TCB Ratchet & Diff (src/ratchet.rs)"]
    taint --> ratchet
    sig["Sigillum Signed line_sha256 Allowlist (src/allowlist.rs)"] --> ratchet
    ratchet --> report["JSON / Markdown Ledger & Temp-Index Stamper (src/report.rs)"]
    deps --> report
    taint --> report
    report --> compact["Compact Response Shaper (src/velum/compact.rs)"]
    report -->|"added_in_diff positive elevates to R2"| chisel["Chisel Risk-Tier Engine"]
    report -->|"limes: receipt pointer"| adsertio["Adsertio Claim Verifier"]
    certum["Certum Formal Verifier (Backend 15)"] -->|"assumed / external_body"| scan
```

---

## Wiki Pages

| Page | Purpose |
| :--- | :--- |
| [spec-project.md](spec-project.md) | Complete engineering specification: 5 axiom categories, taint graph, monotonic ratchet, CLI/MCP contracts, JSON schemas, and acceptance criteria. |
| [glossary.md](glossary.md) | First-principles definitions of TCB, axiom, taint-graph, and suite terms. |
| [libraries-internal.md](libraries-internal.md) | `<500` LOC internal modules (`src/`) and embedded `Velum v0.3.6` core subset (`src/velum/`). |
| [libraries-external.md](libraries-external.md) | Zero external Rust crate policy + presence-gated out-of-process adapters (`git`, optional `cargo expand`, `ssh-keygen`). |
| [funcs-scanner.md](funcs-scanner.md) | API & first-principles reference for `rust_strip`, `use_alias`, `axiom_attr`, `macro_axiom`, `axiom_rules`, `include_scan`, `include_resolve`, `axiom_scan`, and `dep_audit`. |
| [funcs-taint-ratchet.md](funcs-taint-ratchet.md) | API & first-principles reference for `call_extract`, `taint_graph`, `allowlist`, and `ratchet`. |
| [funcs-cli-mcp.md](funcs-cli-mcp.md) | API & first-principles reference for `path_guard`, `report`, `ready`, `cli`, and `mcp`. |
| [todo-wiki.md](todo-wiki.md) | Phased implementation and verification checklist. |
| [versions/v0.1.0.md](versions/v0.1.0.md) | Phase 0.0 specification log (`2026-12-25`). |
| [versions/v0.2.0.md](versions/v0.2.0.md) | Phases 1–3 standalone implementation log (`2026-12-25`). |
| [versions/v0.2.1.md](versions/v0.2.1.md) | Pass #1 Adversarial QA hardening log (`2026-12-25`). |
| [versions/v0.2.2.md](versions/v0.2.2.md) | Embedded `Velum v0.3.1` core subset sync log (`2026-12-25`). |
| [versions/v0.2.3.md](versions/v0.2.3.md) | Meta-Adversarial Review #1 hardening log (`2026-12-25`). |
| [versions/v0.2.4.md](versions/v0.2.4.md) | Embedded `Velum v0.3.2` core subset sync log (`2026-12-25`). |
| [versions/v0.2.5.md](versions/v0.2.5.md) | Pass #2 Adversarial QA hardening log (`L-P2-1`..`L-P2-7`, `2026-12-25`). |
| [versions/v0.2.6.md](versions/v0.2.6.md) | Embedded `Velum v0.3.3` core subset sync log (`2026-12-25`). |
| [versions/v0.2.7.md](versions/v0.2.7.md) | Combined Suite #1 hardening log (`C1-E2E-10`, `C1-RT-4`, `2026-12-25`). |
| [versions/v0.2.8.md](versions/v0.2.8.md) | Embedded `Velum v0.3.4` core subset sync log (`2026-12-25`). |
| [versions/v0.2.9.md](versions/v0.2.9.md) | Embedded `Velum v0.3.5` core subset sync + `C2-E2E-1` log (`2026-12-25`). |
| [versions/v0.2.10.md](versions/v0.2.10.md) | Meta-Adversarial Review #2 hardening log (`MR2-S-6` & 19 suite dotdir exclusions, `2026-12-25`). |
| [versions/v0.2.11.md](versions/v0.2.11.md) | Embedded `Velum v0.3.6` core subset sync log (`git_config.rs` `MR2-S-15`, `2026-12-26`). |

---

## Top-Level Repository Documents

| Document | Purpose |
| :--- | :--- |
| [README.md](../README.md) | Plain-English overview, CLI/MCP quickstart, zero-dep guarantee, standalone vs. Mem-Harness integration. |
| [COMPLETE_PROJECT_DOCUMENTATION.md](../COMPLETE_PROJECT_DOCUMENTATION.md) | Full file table (`path \| purpose \| deps \| wiki link`) and modularity ledger. |
| [LLM_Development.md](../LLM_Development.md) | Append-only chronological development log and phase table. |
