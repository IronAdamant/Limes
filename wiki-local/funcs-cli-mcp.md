# Limes — Reporting, Readiness, CLI & MCP Reference (`funcs-cli-mcp.md`)

First-principles function and module reference for private temp-index provenance stamping, JSON/Markdown ledger rendering, 5-state operational readiness + warming, CLI dispatch, and the strictly read-only MCP server.

---

## 1. `src/report.rs` — `LedgerReporter`

**Why it exists:** Emits deterministic JSON Schema v1 envelopes, Markdown TCB ledgers, `Chisel` `R2` risk-elevation signals, and `Adsertio` `limes:` receipts stamped with exact working-tree `git_tree` hashes without mutating `.git/index`.

| Symbol | Signature | Behavior |
| :--- | :--- | :--- |
| `LedgerReporter::stamp_provenance` | `(&Path) -> GitProvenance` | Reads `HEAD` (`git_commit`) and creates a RAII `TempGitSandbox` copying `.git/index` and setting `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY` (ephemeral temp `objects/`), `GIT_ALTERNATE_OBJECT_DIRECTORIES` (`git-common-dir/objects`), and a 19-dotdir ephemeral `core.excludesFile` to compute exact working-tree `git_tree` without ever touching `.git/index` or `.git/objects/`. |
| `LedgerReporter::format_adsertio_pointer` | `(&str, bool) -> String` | Formats `Adsertio`-compatible `limes:<receipt_path>` (or `limes:<receipt_path>#strict`) evidence pointers with POSIX separators and zero invalid `#<tree>` selectors. |
| `LedgerReporter::scan_to_json` | `(&ScanReport, &DepAuditReport, &GitProvenance) -> JsonValue` | Renders deterministic `limes scan` JSON Schema v1 envelope including `summary.added_in_diff: 0` and `"adsertio_pointer": "limes:.limes/scan.json"` for passive `Adsertio` verification. |
| `LedgerReporter::scan_to_markdown` | `(&ScanReport, &DepAuditReport, &GitProvenance) -> String` | Renders Markdown TCB Axiom Ledger table and summary. |
| `LedgerReporter::diff_to_json` / `diff_to_json_with_receipt` | `(&DiffReport, &GitProvenance[, Option<&str>]) -> JsonValue` | Renders `limes diff` JSON Schema v1 including `chisel_risk_tier` (`R2` on growth, `R0` otherwise), top-level `adsertio_pointer`, and `adsertio_receipt.pointer` aligned to `limes:<receipt_path>#strict` (when `added_in_diff == 0`) or `limes:<receipt_path>` (when allowlisted additions exist). |
| `LedgerReporter::forward_taint_to_json` | `(&str, &[TaintedAxiomHit]) -> JsonValue` | Renders forward `tcb_axioms(F)` response envelope. |
| `LedgerReporter::reverse_taint_to_json` | `(&str, &[VoidedCaller]) -> JsonValue` | Renders reverse `voided_if_false(A)` blast-radius envelope. |
| `LedgerReporter::dep_audit_to_json` | `(&DepAuditReport) -> JsonValue` | Renders `limes audit-deps` JSON Schema v1 envelope. |

---

## 2. `src/path_guard.rs` & `src/ready.rs` — `OutputPathGuard` & `ReadyProbe`

**Why they exist:** Protect write destinations (`--receipt`, `--cache-dir`, `LIMES_CACHE_DIR`, `.limes`) from clobbering `.git`/`.sigillum`, Windows reserved DOS devices, ADS, or symlink/junction targets, and implement Conventions 3 & 4 (`HealthState` strictly separated from `ToolLedgerState`, externalized `--warm` cache snapshots, and bounded `wait_ms` cold scans).

| Symbol | Signature | Behavior |
| :--- | :--- | :--- |
| `OutputPathGuard::validate_file_output` / `validate_dir_output` / `repo_relative_receipt` | `(&Path, &str) -> Result<PathBuf, String>` / `(&Path, &Path) -> Option<String>` | Rejects `.git`/`.sigillum` segments (case-insensitive, NTFS trailing-dot/space normalized, lexical `..` and canonicalized ancestor checked), Windows DOS devices (`CON`, `CONIN$`, `CONOUT$`, `CLOCK$`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`), ADS, device namespaces, and ancestor/leaf symlinks or NTFS reparse points; converts confined `--receipt` paths inside `repo_root` to repo-relative POSIX paths for `adsertio_pointer`. |
| `ReadyProbe::resolve_cache_dir` | `(&self, repo_root: &Path) -> Result<PathBuf, String>` | Resolves and validates `--cache-dir` -> `LIMES_CACHE_DIR` -> `<repo>/.limes` through `OutputPathGuard::validate_dir_output`. |
| `ReadyProbe::probe` | `(&self, start_path: &Path) -> Result<(JsonValue, bool), String>` | Strictly read-only readiness probe returning `ReadyEnvelope` + `tool_ledger` JSON and health boolean. |
| `ReadyProbe::warm` | `(&self, start_path: &Path) -> Result<JsonValue, String>` | Builds externalized validated cache `snapshot.json` guarded by RAII `warming.lock`. |
| `ReadyProbe::run_bounded` | `(wait_ms: u64, task_label: &str, work: F) -> Result<T, JsonValue>` | Clamps `wait_ms <= MAX_WAIT_MS` and runs cold scan with `recv_timeout`, returning structured non-error `{"status":"indexing","health":"INDEXING",...}` JSON if exceeded. |

---

## 3. `src/cli.rs` — `CliRunner` & `src/main.rs`

| Symbol | Signature | Behavior |
| :--- | :--- | :--- |
| `CliRunner::run` | `(&[String]) -> CliOutput` | Parses `ready`, `warm`, `scan`, `diff`, `taint`, `audit-deps`; rejects forbidden `--allowlist` flags (exit 2); enforces `$HOME`/root refusal (exit 1); applies `velum::compact` `<= 2 KiB` default shaping unless `--verbose`. |

---

## 4. `src/mcp.rs` — `LimesMcpHandler` & `src/bin/limes-mcp.rs`

`limes-mcp` handles `-h`/`--help` and `-V`/`--version` (exit `0`) and rejects unknown CLI arguments (exit `2`) before entering the `Access::ReadOnly` stdio JSON-RPC 2.0 loop.

| Tool Name | Read-Only | Parameters | Behavior |
| :--- | :---: | :--- | :--- |
| `limes_ready` | Yes | `project_root?`, `allow_home_root?`, `verbose?` | Emits 5-state `HealthState` + 5-state `tool_ledger`. |
| `limes_scan` | Yes | `project_root?`, `allow_home_root?`, `expand?`, `format?`, `wait_ms?`, `verbose?` | Law G4 workspace TCB axiom scan (JSON or Markdown), `<stored-data>` fenced. |
| `limes_diff` | Yes | `base?`, `staged?`, `ratchet?`, `expand?`, `project_root?`, `allow_home_root?`, `wait_ms?`, `verbose?` | Diff & `Sigillum` ratchet status with downstream public callers, `<stored-data>` fenced. |
| `limes_taint` | Yes | `symbol?`, `axiom?`, `project_root?`, `allow_home_root?`, `wait_ms?`, `verbose?` | Forward `tcb_axioms(F)` or reverse `voided_if_false(A)`, `<stored-data>` fenced. |
| `limes_audit_deps` | Yes | `project_root?`, `allow_home_root?`, `verbose?` | `Cargo.lock`, workspace `Cargo.toml`, `build.rs`, and `proc-macro` audit, `<stored-data>` fenced. |
