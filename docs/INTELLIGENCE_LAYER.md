# TaintFlow Persistent Incremental Semantic Intelligence Layer

TaintFlow includes an additive, deterministic, offline **Persistent Incremental Semantic Intelligence Layer** targeting Java and Python. It preserves classic TaintFlow execution untouched when `--intel=off`, never suppresses classic findings in union mode (`--intel=on`), and stores content-addressed incremental summaries in a deletable local `.taintflow/cache.redb` database.

---

## 1. Architecture (`crates/tf-*`)

| Crate | Single Responsibility |
|---|---|
| `tf-arena` | Compact `u32` indexed IDs, strict `k = 2` runtime access-path trie (separating static package/class qualifiers cleanly), `TaintMask(u32)` 1-to-1 with `taint::CWE`, deterministic `BLAKE3` hashing. |
| `tf-summary` | Closed-form IDE bitmask edge transformer algebra (`keep_mask`, `gen_mask`), `TrustLevel` lattice (`Heuristic < Inferred < Proven < Curated`) with May-Propagate / Must-Kill asymmetry, iterative Tarjan SCC fixpoint with bounded widening, read-only AST construct recovery, pure-Rust constant-branch pruning, Tier-2 sanitizer bypass witnessing, and Scope G (`v4`) offline stdlib summaries. |
| `tf-memory` | Persistent local `SummaryStore` backed by `redb` + `postcard` + per-record BLAKE3 checksums (`.taintflow/cache.redb`), file-level BLAKE3 parse short-circuiting, Merkle keys incorporating sorted `RecordedEnvQuery` digests, early-cutoff dirty-cone invalidation, and `--cache-audit` runtime verification. |
| `tf-gaps` | Ranked Knowledge-Gap Ledger tracking `UnresolvedCall`, `UnhandledAstNode`, `UnhandledIrNode`, `DynamicDispatchOverApprox`, `AccessPathKLimitTruncated`, `SccWideningCapHit`, and `BudgetExceeded`. |
| `tf-intel` | Read-only integration facade bridging `UnifiedParser` + `Normalizer` + `GlobalSymbolTable` + `ActiveModelRegistry` into `Off`, `Shadow`, and `On` modes with fail-open classic fallback and `FlowWitness` verification. |
| `tf-oracle` | *(dev/test only)* Automated verification harnesses: Inlining Oracle, Metamorphic Refactor-Invariance Suite, Guard Bypass Oracle, `incremental == cold` Replay + Rayon Determinism Harness, and 1,000-function `--release` benchmark. |

---

## 2. CLI Usage & Rollback

### Commands & Flags
- `taintflow-cli scan <path> [--intel off|shadow|on] [--mutation-mode receiver|aliased] [--cache-dir <path>] [--no-cache] [--cache-audit <0.0..1.0>] [--stats]`
  - Default `--intel`: `off` (executes the exact legacy code path with byte-identical output and preserves `--extract` parity).
  - `shadow`: Runs classic engine authoritatively while emitting `shadow-diff` and telemetry to stderr.
  - `on`: Union-merges verified multi-hop / wrapper / field-sensitive findings (`provenance: "intel"`, `trust_level`, `witness`) while preserving 100% of classic findings.
- `taintflow-cli gaps <path> [--limit <n>] [--cache-dir <path>] [--no-cache] [--scan-tests]` — prints ranked unmodeled APIs and unhandled dataflow constructs.
- `taintflow-cli cache compact [--cache-dir <path>]` — compacts the persistent `redb` cache.
- `taintflow-cli daemon --workspace <path> [--intel shadow|on] [--mutation-mode receiver|aliased] [--cache-dir <path>]` — local stdio NDJSON worker supporting `scan_workspace`, `did_save`, `gaps`, and `shutdown`.

### Instant Rollback
Pass `--intel=off` (or set VS Code `taintflow.intel.mode` to `"off"`) and delete `<workspace>/.taintflow/` to restore 100% original behavior.

---

## 3. VS Code Integration

Configured in [`vscode/package.json`](../vscode/package.json) and [`vscode/client/src/extension.ts`](../vscode/client/src/extension.ts):
- `taintflow.intel.mode` (default: `"on"`): Controls `--intel` passed to CLI scans and daemon sessions.
- `taintflow.intel.mutationMode` (default: `"aliased"`): Enables both `this`/`self` receiver-field tracking and Tier-1 backward aliased cross-argument slicing (or set `"receiver"` for receiver fields only).
- `taintflow.intel.usePersistentDaemon` (default: `true`): Keeps `taintflow-cli daemon` warm in the background for sub-100ms incremental updates on save, with automatic fallback to CLI spawn if the daemon exits.
- Command `TaintFlow: Show Knowledge Gaps` (`taintflow.showKnowledgeGaps`): Displays the ranked `tf-gaps` ledger in a dedicated OutputChannel.

---

## 4. Measured Benchmark & Incremental Summary

- **1,000-Function Multi-File `--release` Benchmark (`tf-oracle`, 1,250 analysis units / 1,000 named functions):**
  - Cold scan: ~`684–735 ms`
  - Warm 0-edit CLI scan: ~`26–29 ms` (`100%` hit rate, `0` write transactions)
  - Warm 0-edit resident daemon: `17 ms` (`0` write transactions)
  - Warm 1-function early-cutoff edit: ~`61–72 ms` CLI / `42–49 ms` resident daemon (`100%` byte-identical to `--no-cache` cold scan)
- **OWASP Java (200 stratified files, Exact CWE):**
  - `--intel=off`: Precision `69.23%`, Recall `32.43%`, F1 `44.17%`, Youden `14.45%`
  - `--intel=on`: Precision `75.76%` (`+6.53 pp`), Recall `45.05%` (`+12.62 pp`), F1 `56.50%` (`+12.33 pp`), Youden `27.07%` (`+12.62 pp`)
- **OWASP Python (409 files, Exact CWE):**
  - `--intel=off`: Precision `75.52%`, Recall `62.79%`, F1 `68.57%`, Youden `48.02%`
  - `--intel=on`: Precision `75.80%` (`+0.28 pp`), Recall `69.19%` (`+6.40 pp`), F1 `72.34%` (`+3.77 pp`), Youden `53.16%` (`+5.14 pp`)
- **Real Spring Boot App (`spring-petclinic`, 116 functions):**
  - `0` classic findings, `0` intel findings (`0` false positives), `100.0%` warm cache hits (`write_tx = 0`, `26 ms` warm CLI).
- **Known Static Limits & Holdout Caveats:**
  - Single-snippet evaluation cannot capture authentication decorators swapped in outer routing layers (e.g., `@login_required` → `@pga_login_required`), and benchmark harnesses where `before` and `after` contain identical dual `bad()`/`good()` files (as observed in Juliet Java entries) cannot distinguish patched vs. unpatched state at whole-file granularity.
  - Under `--intel=off` classic mode, third-party framework wrappers not yet modeled in `ScopeG` or external JSON packs appear in `taintflow gaps` rather than being silently dropped.
