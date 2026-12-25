# Limes — Scanner & Dependency Auditor Reference (`funcs-scanner.md`)

First-principles function and module reference for Limes's lexical stripper, TCB axiom scanner, and Cargo dependency/compile-time trust-boundary auditor.

---

## 1. `src/rust_strip.rs` — `RustTokenStream`

**Why it exists:** Line-oriented regexes cannot distinguish executable Rust code from `unsafe` tokens inside comments, nested `/* /* */ */` block comments, `"..."` strings, raw strings (`r#"..."#`, `br#"..."#`, `cr#"..."#`), byte/C strings, char literals, or raw identifiers (`r#unsafe`). `RustTokenStream` performs a single-pass, pure-`std` lexical strip while separately recording `// SAFETY:` comments and attribute lines.

| Symbol | Signature | Behavior |
| :--- | :--- | :--- |
| `RustTokenStream::parse` | `(&str) -> RustTokenStream` | Tokenizes Rust source outside comments and string bodies, tracks 1-indexed `(line, col)` spans, preserves raw lines for `sha256-c1` hashing, and indexes valid `// SAFETY: <non-empty>` comments. |
| `RustTokenStream::tokens` | `(&self) -> &[RustToken]` | Returns the stripped token slice (emitting `TokenKind::StringLit` only for ABI/attribute inspection, never tokenizing string interiors). |
| `RustTokenStream::line_text` | `(&self, line: usize) -> &str` | Returns exact 1-indexed source line without trailing `\r`/`\n` for canonical `velum::stamp::hash(..., Scheme::C1)`. |
| `RustTokenStream::has_safety_comment_for` | `(&self, target_line: usize) -> bool` | Checks inline `// SAFETY:` on `target_line` or contiguous preceding comment/attribute lines, stopping immediately at blank lines or unrelated executable statements. |
| `RustTokenStream::has_inner_safety_comment_between` | `(&self, open_line: usize, close_line: usize) -> bool` | Recognizes idiomatic Rust `unsafe {\n // SAFETY: ...` comments strictly inside a multi-line `{ ... }` block (`open_line < line < close_line`). |
| `RustTokenStream::matching_delimiter` | `(&self, open_idx: usize) -> Option<usize>` | Balanced brace/paren/bracket matching for computing `unsafe_loc`, attributes, and macro bodies. |
| `RustToken::ident_name` | `(&self) -> &str` | Strips any leading `r#` raw-identifier prefix for attribute, macro, escape, and symbol matching (`#[r#no_mangle]`, `std::mem::r#transmute`, `core::arch::r#global_asm!`). |
| `RustToken::is_keyword` | `(&self, kw: &str) -> bool` | Matches strictly unescaped Rust keywords (`unsafe`, `extern`, `fn`, `use`, `as`) so raw-identifier decoys like `let r#unsafe = 1;` never trigger false positives. |
| `RustTokenStream::macro_rules_spans` | `(&self) -> Vec<(String, usize, usize)>` | Locates every `macro_rules! <name> { ... }` (or `(...)` / `[...]`) token span. |

---

## 2. `src/use_alias.rs`, `src/axiom_attr.rs`, `src/macro_axiom.rs` & `src/axiom_rules.rs`

**Why they exist:** Encapsulate single-file `use` alias extraction (braced `{a as b}`, nested groups, `self`, `r#`, chained local aliases, `pub use` re-exports), attribute-level rules (`#[no_mangle]`, `#[export_name]`, `#[link]`, `#[link_section]`, `#[link_name]`, `#[link_ordinal]`, `#[used]`, `#[unsafe(...)]`, recursive `#[cfg_attr]` failing closed on `depth > 8`), `macro_rules!` body scanning (including `extern $abi:literal`), and canonical `body_sha256` span hashing.

| Symbol | Signature | Behavior |
| :--- | :--- | :--- |
| `UseAliasMap::extract` | `(&str, &str, &RustTokenStream) -> Self` | Parses all `use` trees and `pub use` / glob re-exports across a file (expanding intra-file alias chains up to 8 hops and preserving opposing-`#[cfg]` target sets). |
| `Axiom::scan_source` | `(&str, &str) -> Vec<Axiom>` | Scans one Rust source string across all source categories (`unsafe_*` with `body_sha256`, `ffi_boundary`, `memory_escape`, `formal_axiom`, `macro_unsafe_body`), normalizing `r#` idents, resolving `use` aliases, and failing closed on standalone `include!`/`#[path]` directives. |
| `AttrAxiomScanner::scan_attribute` | `(...) -> Option<usize>` | Unwraps `#[cfg_attr]` (`depth > 8` -> `attr_depth_exceeded`) and `#[unsafe(...)]`, strips `r#`, binds outer attributes via `lookahead_fn_after_attrs`, and emits `ffi_boundary` / `formal_axiom`. |
| `MacroAxiomScanner::scan_macro_rules_bodies` | `(...)` | Scans `macro_rules!` bodies for `unsafe`, any non-`crate`/non-`"Rust"` `extern` (incl. `extern $abi:literal`), FFI/formal attributes, escapes, `r#` raw idents, and `use`-aliased primitives. |

---

## 3. `src/include_scan.rs`, `src/include_resolve.rs` & `src/axiom_scan.rs`

**Why they exist:** Enforce the Law G4 working-tree denominator (`velum::git_union`), close `include!()` and `#[path = "..."]` bypasses (including `r#include!`, `use core::include as inc`, non-`.rs` files, out-of-repo traversals, dynamic expressions, symlinks, and cycles), optionally run presence-gated `cargo-expand`, and assign deterministic `TCB-001`..`TCB-NNN` IDs.

| Symbol | Signature | Behavior |
| :--- | :--- | :--- |
| `IncludeDirective::extract_from_stream` | `(...) -> Vec<IncludeDirective>` | Extracts all `include!(...)` and `#[path = "..."]` directives (incl. `r#`, aliases, `#[cfg_attr]`, and `macro_rules!`). |
| `IncludeResolver::resolve_workspace` / `resolve_git_blobs` | `(...)` | Safely resolves & recursively scans in-repo literal targets regardless of extension (guarding against symlinks/reparse points, containment escape, size/depth limits, and cycles) and emits fail-closed `unverified_include` axioms on dynamic, out-of-repo, symlinked, cyclic, missing, or unreadable targets. |
| `AxiomScanner::new` | `(expand: bool, allow_home_root: bool) -> Self` | Constructs a scanner with optional `--expand` and `$HOME` guard override. |
| `AxiomScanner::scan_workspace` | `(&self, repo_root: &Path) -> Result<ScanReport, String>` | Collects Law G4 union, scans every regular `.rs` file plus safe in-repo `include!`/`#[path]` targets, invokes optional `cargo-expand`, and assigns deterministic IDs. |
| `assign_deterministic_ids` | `(&mut [Axiom])` | Sorts by `(file, line, kind, primitive)` and stamps `TCB-001`..`TCB-NNN`. |
| `module_prefix_from_path` | `(&str) -> String` | Maps repository-relative source paths (`.rs` or included `.inc`) to canonical Rust module paths. |

---

## 4. `src/dep_audit.rs` — `DependencyAuditor`

**Why it exists:** Third-party crates, `build.rs` scripts, and `proc-macro = true` crates expand the TCB and execute arbitrary code at compile time. `DependencyAuditor` parses `Cargo.lock` and workspace `Cargo.toml` manifests purely via `velum::toml`.

| Symbol | Signature | Behavior |
| :--- | :--- | :--- |
| `DependencyAuditor::new` | `(allow_home_root: bool) -> Self` | Constructs a pure-`std` Cargo dependency & compile-time trust-boundary auditor. |
| `DependencyAuditor::audit` | `(&self, repo_root: &Path) -> Result<DepAuditReport, String>` | Enforces Law G4 symlink checks, strips UTF-8 BOM from `Cargo.toml`/`Cargo.lock`, enumerates workspace crates, traverses `[target.<cfg>.*dependencies]` and `[workspace.dependencies]` when `Cargo.lock` is absent (resolving `package = "..."` renames), flags `build.rs` / custom `package.build` and `[lib] proc-macro = true`, and counts external crates. |
