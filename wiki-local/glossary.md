# Limes — Glossary

First-principles definitions for **Limes** (Idea 2.2, Backend `#16`).

---

- **Axiom (TCB Axiom):** Any code site, FFI declaration, formal assumption, build script, procedural macro, or external dependency where compiler or mathematical verification ends and human trust is required. If an axiom is false, all guarantees depending on it are void.
- **Compile-Time Trust Boundary:** Code executed automatically during `cargo build` — specifically `build.rs` build scripts and `proc-macro = true` crates — which can emit arbitrary tokens or perform host I/O outside normal runtime checks.
- **FFI Boundary (`ffi_boundary`):** Foreign Function Interface declarations (`extern "C"`, `extern "system"`, `#[no_mangle]`, `#[export_name]`, `#[link(...)]`) crossing out of Rust's type and memory-safety model.
- **Formal Axiom (`formal_axiom`):** Unproved assumption injected into formal or runtime checks (`kani::assume`, `verus::assume`, `#[verifier::external_body]`, `#[verifier::admit]`, or `debug_assert!` placeholders), cross-linked with `Certum` (Backend `#15`).
- **`HealthState` (5-State):** Store/index readiness enum from `Velum v0.3.0` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`), strictly separated from `ToolLedgerState`.
- **Law G4 File-Union Denominator (`velum::git_union`):** Exact tracked + untracked minus deleted regular-file working-tree set (`-z` NUL-safe, `/` normalized, zero exemptions for `tests/**` or `gates/**`).
- **`line_sha256` (`sha256-c1`):** Canonical UTF-8 content stamp of an axiom's source line computed via `velum::stamp`. Used to bind `Sigillum` allowlist approvals so even a 1-character drift invalidates approval.
- **Memory Escape (`memory_escape`):** Low-level Rust operations bypassing bounds, aliasing, or type invariants (`transmute`, `from_raw_parts`, `get_unchecked`, `unreachable_unchecked`, raw pointer dereferences, `asm!`).
- **Monotonic TCB Ratchet:** Fail-closed diff invariant preventing total TCB axiom count or undocumented `unsafe` LOC from silently growing across commits without explicit out-of-band human sign-off.
- **`// SAFETY:` Binding:** Required invariant comment immediately preceding an `unsafe` block, `unsafe fn`, or `unsafe impl` explaining why the caller/implementation satisfies Rust's soundness preconditions.
- **TCB (Trusted Computing Base):** The minimal set of code, assumptions, dependencies, and build-time hooks whose soundness must be trusted for overall system correctness and security.
- **TCB Blast Radius (`voided_if_false(A)`):** Reverse transitive query over the call graph identifying every downstream `pub` API and formally verified function invalidated if axiom `A` fails.
- **Transitive TCB Taint (`tcb_axioms(F)`):** Forward transitive query listing every axiom reachable from function or module `F`.
- **`ToolLedgerState` (5-State):** Verification/probe status enum from `Velum` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`).
