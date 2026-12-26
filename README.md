# Limes

[![CI](https://github.com/IronAdamant/Limes/actions/workflows/ci.yml/badge.svg)](https://github.com/IronAdamant/Limes/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Keep a clear map of every shortcut or "trust me" spot in a Rust project so hidden risks can't sneak in unnoticed.**

> **Want the deep technical details or using this with an AI coding tool?** Jump straight to [AGENTS.md](AGENTS.md) for exact command flags, security guarantees, schemas, and integration specs.

---

## In Plain English

The Rust programming language is famous for catching memory bugs automatically before a program ever runs. However, developers sometimes have to step outside those automatic safety rails—for example, to talk directly to the operating system, call older C code, or run build-time scripts.

**Limes** (*Latin for "fortified border wall"*) keeps a clean, honest list of every single place in a project where automatic safety ends and human trust begins.

Think of Limes as a **safety border logbook for your code**:

- **Finds every "trust me" spot automatically:** Scans your project for `unsafe` code, external C/system calls, low-level memory shortcuts, build scripts (`build.rs`), code-generating macros, and third-party libraries.
- **Shows what depends on what:** Lets you ask two simple questions—*"which risky spots does this feature rely on?"* and *"if this one risky spot has a bug, which features could break?"*
- **Stops new shortcuts from sneaking into updates:** When reviewing new edits, Limes flags any new `unsafe` code that lacks a written `// SAFETY:` explanation—and in strict ratchet mode (`--ratchet`), blocks *any* new unapproved shortcut unless a human signed off on it.
- **Doesn't get fooled by comments or text:** Uses a real Rust code reader instead of simple text search, so words like `unsafe` inside comments or quotes never trigger false alarms.

---

## How to Use It (Plain-English Guide)

Limes works **completely on its own** from your terminal—no AI tools or outside services required. (If you *do* use [Mem-Harness](https://github.com/IronAdamant/Mem-Harness) with AI coding assistants, Limes connects automatically as a read-only checker.)

### 1. Install It

You only need [Rust](https://www.rust-lang.org/tools/install) (version `1.83` or newer). Limes has zero outside dependencies:

```sh
git clone https://github.com/IronAdamant/Limes
cd Limes
cargo install --path . --locked
```

This installs `limes` (for terminal use) and `limes-mcp` (a strictly read-only helper for AI coding assistants).

### 2. Check What Is Ready

Run this inside any Rust project to see whether Limes and optional helpers (like `git` or `cargo-expand`) are ready:

```sh
limes ready --json
```

If an optional tool isn't installed, Limes reports `NOT_INSTALLED` honestly and never tries to download anything on its own.

### 3. Everyday Commands

- **See a readable table of every trust boundary in your project:**
  ```sh
  limes scan --markdown
  ```
- **Check recent edits for missing `// SAFETY:` notes:**
  ```sh
  limes diff --base HEAD --json
  ```
- **Strictly block any new unapproved `unsafe` or trust shortcut** (great for pull-request checks):
  ```sh
  limes diff --base HEAD --ratchet --json
  ```
- **Check only the changes you've staged for your next Git commit:**
  ```sh
  limes diff --staged --ratchet --json
  ```
- **Trace risk in either direction** (from a function to the shortcuts it relies on, or from one numbered item like `TCB-001` from a scan to every public function affected):
  ```sh
  limes taint --symbol my_crate::wire::decode --json
  limes taint --axiom TCB-001 --json
  ```
- **Audit third-party packages and build-time scripts:**
  ```sh
  limes audit-deps --json
  ```

### Built to Stay Safe and Predictable

- **Strictly read-only:** Scanning, diffing, and tracing never change your code or your Git history.
- **Zero `unsafe` code of its own:** Limes itself forbids `unsafe` code completely and uses zero external crates, so auditing your project adds zero new supply-chain risk.
- **Won't scan your whole computer by mistake:** Refuses to run on your home folder or drive root unless you explicitly pass `--allow-home-root`.
- **Tested on Linux, macOS, and Windows:** Verified automatically across all three operating systems.

---

## Curious for More?

- **[AGENTS.md](AGENTS.md)** — Full technical reference for AI coding agents and curious engineers (every CLI flag, MCP tool contract, exit code, Sigillum allowlist signing, and suite integration).
- **[COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md)** — File-by-file inventory of the codebase.
- **[wiki-local/index.md](wiki-local/index.md)** — Architecture overview and detailed internal notes.
- **[wiki-local/spec-project.md](wiki-local/spec-project.md)** — Original engineering specification.
- **[LLM_Development.md](LLM_Development.md)** — Chronological development log.

## License

MIT — see [LICENSE](LICENSE).
