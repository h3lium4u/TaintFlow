# Changelog

All notable changes to the TaintFlow project will be documented in this file.

---

## [1.2.0] - 2026-12-13

### Added
- **Persistent Incremental Semantic Intelligence Layer (`crates/tf-*`)**: Added `tf-arena`, `tf-summary`, `tf-memory`, `tf-gaps`, `tf-intel`, and `tf-oracle` for interprocedural summary inference, receiver-field & aliased cross-argument Tier-1 backward slicing, Tier-2 guard bypass witnesses, and persistent `.taintflow/cache.redb` caching.
- **Persistent Daemon & Knowledge Gaps CLI**: Added `taintflow-cli daemon` (NDJSON stdio worker supporting `scan_workspace`, `did_save`, `gaps`, `shutdown`), `taintflow-cli gaps`, `taintflow-cli cache compact`, and `--intel off|shadow|on` / `--mutation-mode receiver|aliased` flags.
- **VS Code Extension v1.2.0 (`win32-x64`)**: Enabled all analysis engines by default (`taintflow.intel.mode = "on"`, `taintflow.intel.mutationMode = "aliased"`, `taintflow.intel.usePersistentDaemon = true`), added `TaintFlow: Show Knowledge Gaps` (`taintflow.showKnowledgeGaps`), and bundled the updated `taintflow-cli.exe` binary.

### Docs
- Added [`docs/INTELLIGENCE_LAYER.md`](docs/INTELLIGENCE_LAYER.md) and updated root & extension READMEs.

## [1.1.3] - 2026-07-16

### Added
- **3-Stage Calm Review Request System**: Added non-intrusive Open VSX review prompts (`ReviewManager`) with `TaintFlow+: Rate Extension` command and `taintflow.enableReviewPrompt` setting.

## [1.1.2] - 2026-07-15

### Changed
- **Branding Update**: Updated VS Code Marketplace README sub-logo description text for improved consistency.

## [1.1.1] - 2026-07-15

### Changed
- **Branding Update**: Updated VS Code Marketplace short description to improve branding.
- **Asset Cache-Busting**: Transitioned extension hero banner to branch-based raw GitHub URL referencing new `hero-v2.png` file to bypass Marketplace CDN caching.

## [1.0.0] - 2026-07-13

### Added
- **Python Match-Case Lowering**: Full CFG and SSA compilation support for Python 3.10+ `match-case` blocks, literals, OR patterns, wildcards, and capture variables.
- **Dependency Exclusions**: Added `--scan-tests` CLI flag allowing dynamic exclusion of test files (`src/test/`, `tests/`) from scans.
- **Java Spring MVC & DI Modeling**: Context-sensitive tracking of Java Web MVC endpoints, annotations, autowired fields, and repository persistence method chains.

### Fixed
- **CWE-327 Keyword Boundary Hardening**: Fixed a critical false positive where variable or method names ending in similar subsegments (e.g. `.size()` or `nodes()`) were matched as weak encryption algorithms.
- **Classpath Resource Stream Filtering**: Ignored loader configurations (`ClassLoader.getResource`) to eliminate false positives on package internal resource lookups.

### Changed
- **SARIF Report Enhancements**: Standardized SARIF v2.1.0 JSON format to embed precise source regions, sink regions, and full thread-flow propagation paths.
