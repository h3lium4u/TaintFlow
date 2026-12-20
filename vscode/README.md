<p align="center">
  <img src="https://github.com/h3lium4u/TaintFlow/raw/HEAD/assets/logo/logo.png" width="150" alt="TaintFlow Logo"/>
</p>

<h1 align="center">TaintFlow SAST</h1>

<p align="center">
  <strong>Fast, Offline Static Application Security Testing (SAST) powered by Context-Sensitive Taint Analysis</strong>
</p>

<p align="center">
  <a href="https://github.com/h3lium4u/TaintFlow"><img src="https://img.shields.io/github/v/release/h3lium4u/TaintFlow?color=blue&logo=github" alt="Release"/></a>
  <img src="https://img.shields.io/badge/license-MIT-green" alt="License"/>
  <img src="https://img.shields.io/badge/platform-windows%20%7C%20linux%20%7C%20macos-lightgrey" alt="Platforms"/>
</p>

---

![TaintFlow Banner](https://raw.githubusercontent.com/h3lium4u/TaintFlow/release/v1.0.0/assets/readme/hero-v2.png)

## Overview

**TaintFlow SAST** is a highly optimized, offline static application security testing (SAST) extension designed to identify high-risk data-flow vulnerabilities (injection flaws, path traversals, and unsafe deserialization) in real-time as you write code.

By combining a lightning-fast Rust-compiled taint propagation engine with advanced interprocedural analysis, TaintFlow SAST delivers the precision of enterprise-grade security tools directly into the editor—with **zero configuration** and **100% offline privacy**.

---

## Key Features

- **⚡ Zero Configuration:** Work immediately after installation. No compiler setups, external Python/Rust runtimes, or execution scripts required.
- **🧠 Unified Always-On Semantic Intelligence (`v1.3.0`):** Removed `--intel=off` — combines interprocedural summary inference, receiver-field & aliased cross-argument Tier-1 slicing, `GuardCollector` bypass witnesses, `FlowWitness` traces, and a local `redb` summary cache (`.taintflow/cache.redb`) **enabled by default** (`taintflow.intel.mode = "on"`, `mutationMode = "aliased"`; legacy `"off"` coerces to `"on"`).
- **🧩 Algebraic & Hyper-Speed Engine (`v1.3.0`):** Combines a `128`-bit `RuleMask`, **128-bit `CharSetMask` ASCII abstract domain & regex compiler**, **demand-driven backward sparse refiner** (`confidence_tier`, `residual_danger_chars`, `refiner_status` proof certificates), YAML/JSON model packs (`.taintflow/models/*.{yaml,yml,json}` or `--models <path>`) with masked-text v2 `ast_rules`, **grammar-aware `tf-infer v2`** with **object hardening typestate** & **fluent builder propagation** (`--no-infer` / `--export-inferred <out.yaml>`), **`HostAllowlist` SSRF guard**, **`XMLInputFactory.newFactory` XXE checks**, **classic dedupe + `intel_owned_cwes`**, **import-scoped `tf-deps v3`** with **JVM bytecode operand-stack SSA** & **Global Dependency Atlas (`atlas.redb`)**, unified single-pass `redb` caching (`classic_findings_v2` + lazy `classic_summary_bundles_v2` + `fn_index` + `summaries`; `~1.55 s` cold / `~119 ms` warm wall, `79 ms` internal, `100%` cache hit rate, `0` write tx on 10k-line multi-file), `SymId(u32)`/`VarState` compact IR, function-level early cutoff, sound byte pre-filtering, lock-free `rayon` parallel parsing, and **`taintflow.draftModels`**.
- **🚦 Enterprise CI/CD Interoperability:** Spec-compliant **SARIF 2.1.0** (`--format sarif` with `codeFlows` & `partialFingerprints`), line-shift-resilient **baseline diffing** (`--write-baseline` / `--baseline`), **inline suppressions** (`# taintflow: ignore[CWE-89]` / `// taintflow: ignore[CWE-89]`), **`.taintflowignore`** glob/prefix rules, **CI gating** (`--fail-on <critical|high|medium|low|none>`), and per-file BLAKE3 classic caching.
- **✨ Flagship Editor UX:** Labeled clickable `DiagnosticRelatedInformation` taint traces (`Source:` / `Propagates via:` / `Sink:`), Quick-Fix actions to insert inline suppressions or open MITRE CWE guidance, and automated 4-target multi-OS release packaging (`.github/workflows/release.yml`).
- **🚀 Resident Background Daemon:** Keeps `taintflow-cli daemon` warm in the background for sub-50ms incremental updates on save, with automatic CLI fallback.
- **🔎 Knowledge-Gap Transparency:** Run `TaintFlow: Show Knowledge Gaps` (`taintflow.showKnowledgeGaps`) to inspect ranked unresolved API calls and AST constructs in a dedicated output channel.
- **🔍 Real-Time Live Diagnostics:** Automatically scans files in the background on open, edit, save, and switch. Results appear instantly in the Problems panel with `[Intel · ...]` provenance badges and multi-hop trace details.
- **🎨 Rich Inline UX:** Highlights vulnerable statement flows, displays severity-colored virtual text decorations, and shows CodeLenses for High/Critical issues.
- **🛡 TaintFlow Explorer & Dashboard:** A dedicated sidebar tree view, Workspace Security Dashboard, and standardized SARIF 2.1 export (`TaintFlow SAST: Export SARIF Report`).
- **⚡ Performance-Optimized:** Asynchronous analysis debounced to 600ms. Stale scan processes are automatically cancelled on typing to keep the UI perfectly fluid.
- **🔒 100% Local & Private:** Code never leaves your machine. The analysis runs completely locally inside sandboxed executables.

---

## Supported Languages

- **Java** (`.java`)
- **Python** (`.py`)

---

## Detection Capabilities (CWEs)

TaintFlow SAST detects high-precision control-flow and data-flow violations including:

| CWE | Vulnerability Title | Severity | Description |
| :--- | :--- | :--- | :--- |
| **CWE-22** | Path Traversal / File Disclosure | **High** | Unsanitized input controls file system paths. |
| **CWE-78** | OS Command Injection | **Critical** | Untrusted data executes raw shell commands. |
| **CWE-79** | Reflected / Stored Cross-Site Scripting (XSS) | **High** | Injection of raw HTML/scripts into web responses. |
| **CWE-89** | SQL Injection | **Critical** | Manipulation of raw database queries. |
| **CWE-113** | HTTP Response Splitting / CR-LF Injection | **Medium** | Injection of carriage return/line feed into headers. |
| **CWE-327** | Use of a Broken or Risky Cryptographic Algorithm | **Medium** | Use of MD5, SHA-1, or RC4 in security contexts. |
| **CWE-502** | Deserialization of Untrusted Data | **Critical** | Unsafe deserialization of objects leading to RCE. |
| **CWE-798** | Use of Hardcoded Credentials | **High** | Hardcoded API keys, passwords, and tokens. |
| **CWE-918** | Server-Side Request Forgery (SSRF) | **High** | Untrusted input forms outbound HTTP connections. |

Additional supported classes include `CWE-90` (LDAP), `CWE-94` (Code/Expression Injection), `CWE-117` (Log Forging), `CWE-208` (Timing-Unsafe Comparison), `CWE-329`, `CWE-330` (Weak PRNG), `CWE-347` (JWT Verification), `CWE-362` (TOCTOU/Concurrency), `CWE-400` (ReDoS), `CWE-532` (Sensitive Logging), `CWE-601` (Open Redirect), `CWE-611` (XXE), `CWE-614` (Insecure Cookie), `CWE-643` (XPath), `CWE-755` (Fail-Open Exceptions), and `CWE-943` (NoSQL Injection).

### Verified Benchmarks (`v1.3.0`)

- **Held-out 100-pattern suite (zero custom `--models`):** **`75/100 TP` (`74` exact CWE), `1/100 FP` (`98.7%` precision / `85.2%` F1), `10/10 tf-deps`** *(note: suite was re-run across iterations)*.
- **120-scenario suite (`test_120_scenarios.js`):** **`99/100 TP (99.0%), 0/20 FP`** *(frozen binary misses `S012`: Python `try`/`except` `CWE-89` reassignment)*.
- **10k-line multi-file (`stress_10k_v2`):** **`~1.55 s` cold / `~119 ms` warm wall (`79 ms` internal, `100%` cache hit rate, `0` write tx)**.
- **OWASP BenchmarkJava 1.2** (`2,740` files, `10,071` functions): **85.09% TPR**, **78.80% F1**, **52.11% Youden**, `4.0 s` warm rescan (`100%` cache hit).
- **Clean Production Repo (`fastapi/full-stack-fastapi-template`)**: **0 false positives**, `1` informational finding, `91 ms` cold / `4 ms` warm.

---

## Architecture

```
                       ┌───────────────────────────────────────┐
                       │           VS Code Extension           │
                       │          (TypeScript Client)          │
                       └──────────────────┬────────────────────┘
                                          │  1. Scan / did_save / gaps
                                          ▼
                       ┌───────────────────────────────────────┐
                       │    TaintFlow Persistent Daemon / CLI  │
                       │  (Classic + tf-intel + .redb Cache)   │
                       └──────────────────┬────────────────────┘
                                          │  2. Union Findings + Witnesses
                                          ▼
                       ┌───────────────────────────────────────┐
                       │     Problems Panel, Inline UX,        │
                       │  TaintFlow Explorer & Knowledge Gaps  │
                       └───────────────────────────────────────┘
```

---

## Quick Start

1. **Install:** Install TaintFlow SAST from Open VSX or the VS Code Marketplace.
2. **Open:** Open any Java or Python project.
3. **Type & Save:** Begin writing or editing code. All engines (Classic + Semantic Intelligence + Persistent Daemon + Tier-1 Aliased Slicing) are **enabled by default**.
4. **Inspect:** Inline decorations appear next to findings. Click **View Taint Trace** in the CodeLens, explore findings in the **TaintFlow Explorer** sidebar, or run **`TaintFlow: Show Knowledge Gaps`** to inspect unresolved calls.

### Default Intelligence Settings (`v1.3.0`)

| Setting | Default | Description |
| :--- | :--- | :--- |
| `taintflow.intel.mode` | `"on"` | Always-on semantic intelligence: union-merges summary-backed multi-hop findings & bypass witnesses (`"on"`, `"shadow"`; legacy `"off"` coerces to `"on"`). |
| `taintflow.intel.mutationMode` | `"aliased"` | Tracks both `this`/`self` receiver mutations and cross-argument Tier-1 slicing (`"aliased"`, `"receiver"`). |
| `taintflow.intel.usePersistentDaemon` | `true` | Keeps `taintflow-cli daemon` warm in the background for sub-50ms `did_save` incremental updates. |

---

## Example Scan Output

Here is how findings are structured in JSON when run via the bundled CLI:

```json
{
  "scan_version": "1.0.0",
  "scanned_files": 1,
  "total_findings": 1,
  "findings": [
    {
      "cwe": "CWE-89",
      "title": "SQL Injection Vulnerability",
      "description": "Unsanitized parameter flows into query execution.",
      "file_path": "d:\\project\\src\\Main.java",
      "line_number": 42,
      "severity": "CRITICAL",
      "code_flow_path": [
        {
          "file_path": "d:\\project\\src\\Main.java",
          "line_number": 12,
          "message": "Source: Taint input entrypoint"
        },
        {
          "file_path": "d:\\project\\src\\Main.java",
          "line_number": 42,
          "message": "Sink: Tainted value reaches sql query execution"
        }
      ]
    }
  ]
}
```

---

## Privacy & Performance

- **Privacy:** TaintFlow SAST does not track you, does not collect telemetry, and does not upload your source code. Analysis is performed 100% locally.
- **Performance:** Scans execute asynchronously inside separate lightweight processes. If you continue typing, current scan operations are aborted immediately to ensure that typing latency is never affected.

---

## Roadmap

- [ ] Support for C# (`.cs`) and JavaScript/TypeScript (`.js`/`.ts`).
- [ ] Visual data flow graphing in webview.
- [ ] Custom validation rule sets via YAML.

---

## Support TaintFlow+

If TaintFlow+ helps you find security issues in your code, please consider leaving a review on Open VSX — your feedback genuinely matters to us and helps other developers discover the extension.

**[Leave a review on Open VSX](https://open-vsx.org/extension/F1ZZ4N/taintflow-sast)**

You can also open the review page at any time from VS Code:

1. Open the **Command Palette** (`Ctrl+Shift+P` / `Cmd+Shift+P`)
2. Run **`TaintFlow+: Rate Extension`**

> **Privacy:** TaintFlow+ never sends telemetry or tracks your usage. Review prompts are evaluated entirely from local state stored in your VS Code profile. Disable permanently via **Settings → `taintflow.enableReviewPrompt` → `false`**.

---

## License

This extension is licensed under the [MIT License](https://github.com/h3lium4u/TaintFlow/blob/HEAD/LICENSE.txt).
