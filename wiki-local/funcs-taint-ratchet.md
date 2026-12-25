# Limes — Taint Graph, Allowlist & Ratchet Reference (`funcs-taint-ratchet.md`)

First-principles function and module reference for call-graph extraction, transitive TCB taint analysis, out-of-band `Sigillum` allowlist verification, and monotonic TCB diff ratcheting.

---

## 1. `src/call_extract.rs` & `src/use_alias.rs` — `FunctionNode` & `UseAliasMap`

**Why they exist:** Separate single-file function symbol extraction, visibility tracking (`pub`, `pub(crate)`, `private`), formal verification attributes (`#[kani::proof]`, `#[requires]`, `#[ensures]`, `#[invariant]`, `#[verifier::...]`), `trait` impl mapping, recursive `use`/`pub use` import alias parsing, and direct/method/value-path call harvesting from graph BFS algorithms.

| Symbol | Signature | Behavior |
| :--- | :--- | :--- |
| `FunctionNode::extract_file` | `(...)` | Extracts every function's qualified symbol (`r#` stripped), line span, visibility, formal verification marker, `trait_impls`, direct calls, `.method()` calls, and fn-pointer/callback value paths while excluding bodiless trait method stubs (`fn run(...);`) so `&dyn Trait` dispatch is never shadowed. |
| `UseAliasMap::extract` | `(&str, &str, &RustTokenStream) -> Self` | Recursively parses `use` trees (braced `{a as b}`, nested groups, `self`, `super::`, `crate::`, `r#`) and records `pub use` and glob `pub use foo::*;` re-export edges. |

---

## 2. `src/taint_graph.rs` — `TaintGraph`

**Why it exists:** Makes transitive trust explicit. Every `pub` API or formally proved function calling an `unsafe` helper—directly, via braced `use` aliases, multi-hop `pub use` re-exports, function pointers/callbacks, or `&dyn Trait` / UFCS dispatch—transitively depends on that helper's axioms.

| Symbol | Signature | Behavior |
| :--- | :--- | :--- |
| `TaintGraph::build` | `(&BTreeMap<String, String>, &[Axiom]) -> Self` | Resolves deterministic bidirectional `callees`/`callers` edges across braced aliases, multi-hop `pub use` re-exports, fn pointers/callbacks, `.method()` & UFCS trait impls, and `super::`, binding each `Axiom` to its owning `FunctionNode`. |
| `TaintGraph::tcb_axioms` | `(&self, target: &str) -> Result<Vec<TaintedAxiomHit>, String>` | Forward BFS from function or module prefix `target` emitting every reachable axiom with its shortest call-chain witness. |
| `TaintGraph::voided_if_false` | `(&self, axiom_target: &str) -> Result<Vec<VoidedCaller>, String>` | Reverse BFS from axiom ID (`TCB-001`) or `file:line` listing every downstream function whose soundness fails if the axiom is false (prioritizing `formally_verified` and `pub` APIs). |
| `TaintGraph::downstream_public_callers` | `(&self, axiom_id: &str) -> Vec<String>` | Sorted list of affected downstream `pub` and formally verified symbols attached to `limes diff` findings. |

---

## 3. `src/allowlist.rs` & `src/allowlist_sig.rs` — `SigillumAllowlist` & `AllowlistSigVerifier`

**Why they exist:** Enforce Law G2 zero-entry / out-of-band signed hash-bound allowlists across both working-tree and `--staged` diffs. Agents cannot pass `--allowlist` overrides, forge `"approvedBy"`, spoof `ruleId`/`symbol`, smuggle unstaged allowlists into `--staged`, symlink `allowed_signers`, replay signatures from other namespaces, edit exempted lines, or leave stale entries behind.

| Symbol | Signature | Behavior |
| :--- | :--- | :--- |
| `SigillumAllowlist::verify` | `(&Path, &[Axiom]) -> AllowlistOutcome` | Verifies hardcoded `.sigillum/allowlist.json` + `.sig` against symlink-free `<os-home>/.config/sigillum/allowed_signers` under `-n sigillum-allowlist`, enforcing per-axiom `ruleId` and `symbol`. |
| `SigillumAllowlist::verify_staged_with_signers_for_test` | `(&StagedAllowlistInput, &[Axiom], Option<&Path>) -> AllowlistOutcome` | Verifies allowlist JSON, detached `.sig`, and target source lines strictly from staged git-index blobs (ignoring unstaged working-tree files). |
| `AllowlistSigVerifier::os_account_home_dir` | `() -> Option<PathBuf>` | Pure-`std` `#![forbid(unsafe_code)]` true OS account profile resolver ignoring `USERPROFILE`/`HOME` (`System32\whoami.exe` + `reg.exe` on Windows; `/usr/bin/id` + `/etc/passwd`/`getent` on Unix). |
| `AllowlistSigVerifier::resolve_allowed_signers_under_home` | `(&Path) -> Result<PathBuf, String>` | Verifies every ancestor segment from root through `home` down to `allowed_signers` is non-symlink and non-NTFS-reparse (`FILE_ATTRIBUTE_REPARSE_POINT`). |
| `AllowlistSigVerifier::os_ssh_keygen_path` | `() -> Option<PathBuf>` | Resolves only trusted OS-standard absolute `ssh-keygen` binary paths (never `PATH` or unvalidated `SystemRoot`). |

---

## 4. `src/ratchet.rs` — `TcbRatchet`

**Why it exists:** Compares `base` git revision (default `HEAD`) against either the Law G4 working tree (including untracked files) or the `--staged` index, failing closed on undocumented `unsafe`, allowlist errors, or unapproved TCB growth under `--ratchet`.

| Symbol | Signature | Behavior |
| :--- | :--- | :--- |
| `TcbRatchet::evaluate` | `(&self, start_path: &Path) -> Result<DiffReport, String>` | Computes `added`, `modified`, `removed`, `unsafe_loc_delta`, `undocumented_unsafe`, `downstream_public_callers`, `dep_audit`, `allowlist`, and fail-closed `ratchet_passed` verdict. |
