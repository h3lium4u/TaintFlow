<div align="center">

# 🛡️ TaintFlow

![TaintFlow Banner](assets/readme/hero-v2.png)

### Context-Sensitive Static Application Security Testing (SAST) Engine

**Version: v1.2.0**

[![License: MIT](https://img.shields.io/badge/License-MIT-6366f1.svg?style=for-the-badge)](LICENSE)
[![Rust](https://img.shields.io/badge/Engine-Rust-f97316.svg?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
[![Python](https://img.shields.io/badge/ML-Python-3b82f6.svg?style=for-the-badge&logo=python)](https://python.org)
[![LightGBM](https://img.shields.io/badge/Model-LightGBM-10b981.svg?style=for-the-badge)](https://lightgbm.readthedocs.io/)
[![ONNX](https://img.shields.io/badge/Deployment-ONNX-eab308.svg?style=for-the-badge)](https://onnx.ai)

---

**ROC-AUC 0.84** on Python holdout · **92.5% recall** on real-world CVE fixes · **0 data leakage** verified

</div>



---

## 📖 Overview

TaintFlow is a production-grade security scanner that combines:

- **Rust taint analysis engine** — tree-sitter parsing, CFG construction, interprocedural taint propagation
- **Persistent Incremental Semantic Intelligence (`tf-intel`)** — summary-backed multi-hop analysis, receiver-field & aliased cross-argument Tier-1 slicing, guard bypass witnesses, ranked knowledge-gap reporting (`tf-gaps`), and local `.taintflow/cache.redb` caching
- **Security-semantic delta features** — 12 directional features measuring how patches change the attack surface
- **LightGBM classifier** — trained on 9,130 before/after patch pairs, validated on external CVE holdouts
- **ONNX export** — runtime-agnostic model deployment

TaintFlow detects **7 CWE categories** in Python and Java source code:

| CWE | Vulnerability Type |
| :-- | :-- |
| CWE-89  | SQL Injection |
| CWE-78  | OS Command Injection |
| CWE-22  | Path Traversal |
| CWE-918 | Server-Side Request Forgery (SSRF) |
| CWE-502 | Unsafe Deserialization |
| CWE-798 | Hardcoded Credentials |
| CWE-327 | Weak Cryptographic Algorithm |

---

## 🏗️ Architecture

```
Source Code (.py / .java)
         │
         ▼
┌──────────────────────────┐
│     Rust Engine          │
│  ┌────────────────────┐  │
│  │ tree-sitter Parser │  │
│  └────────┬───────────┘  │
│           ▼              │
│  ┌────────────────────┐  │
│  │   Normalizer IR    │  │   ← Language-agnostic AST
│  └────────┬───────────┘  │
│           ▼              │
│  ┌────────────────────┐  │
│  │   Symbol Table     │  │   ← Type inference & scope
│  └────────┬───────────┘  │
│           ▼              │
│  ┌────────────────────┐  │
│  │    CFG Builder     │  │   ← Control flow graph
│  └────────┬───────────┘  │
│           ▼              │
│  ┌────────────────────┐  │
│  │   Taint Engine     │  │   ← Source → Sink propagation
│  └────────┬───────────┘  │
│           ▼              │
│  ┌────────────────────┐  │
│  │   Rule Engine      │  │   ← CWE pattern matching
│  └────────┬───────────┘  │
│           ▼              │
│  ┌────────────────────┐  │
│  │ Feature Extractor  │  │   ← 50-dim absolute vector
│  └────────────────────┘  │
└──────────┬───────────────┘
           │
           ▼
┌──────────────────────────┐
│   Delta Encoder (Python) │   ← (after - before) + 12 RC2 security deltas
└──────────┬───────────────┘
           │
           ▼
┌──────────────────────────┐
│  LightGBM / ONNX Model   │   ← model_rc2.pkl / model_rc2.onnx
└──────────────────────────┘
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for the complete technical breakdown.

---

## ⚡ Installation

### Local Installation

#### Prerequisites
- Python 3.9+
- Rust toolchain (`cargo`, `rustc`)

#### 1. Clone and build the Rust engine
```bash
git clone https://github.com/h3lium4u/TaintFlow.git
cd TaintFlow/rust-engine
cargo build --release -p taintflow-cli
```

#### 2. Install Python dependencies
```bash
pip install lightgbm scikit-learn onnxruntime numpy pandas
```

#### 3. Verify installation
```bash
echo "x = input(); eval(x)" | rust-engine/target/release/taintflow-cli.exe --extract
```

---

### Docker Installation

TaintFlow SAST is distributed as a lightweight, production-grade container image.

#### Docker Hub

Pull the image from Docker Hub:

```bash
docker pull h3lium4u/taintflow:latest
docker pull h3lium4u/taintflow:1.1.2
```

#### GitHub Container Registry (GHCR)

TaintFlow SAST is also distributed through GitHub Container Registry (GHCR).

##### Pull the latest release

```bash
docker pull ghcr.io/h3lium4u/taintflow:latest
```

##### Pull a specific version

```bash
docker pull ghcr.io/h3lium4u/taintflow:1.1.2
```

##### Verify the installation

```bash
docker run --rm ghcr.io/h3lium4u/taintflow:latest --help
```

##### Scan a project

Linux/macOS

```bash
docker run --rm \
  -v "$(pwd):/workspace" \
  ghcr.io/h3lium4u/taintflow:latest \
  scan /workspace
```

Windows PowerShell

```powershell
docker run --rm `
  -v ${PWD}:/workspace `
  ghcr.io/h3lium4u/taintflow:latest `
  scan /workspace
```


---

## 🔍 Usage

### Scan a single file
```bash
py taintflow.py scan app.py
py taintflow.py scan Main.java
```

### Scan a directory
```bash
py taintflow.py scan src/
```

### JSON output
```bash
py taintflow.py scan app.py --json
```

### Generate HTML report
```bash
py taintflow.py scan src/ --html security-report.html
```

---

## 📋 CLI Examples

**Python — SQL Injection detected:**
```
TaintFlow Scan Report - Found 2 issues:

================================================================================
[1] HIGH - CWE-89 (Confidence: 0.92)
File: app.py:12
Description: Unsanitized tainted variable 'query' flows to sink method 'cursor.execute' at parameter index 0.
Recommendation: Use parameterized queries, prepared statements, or ORM frameworks instead of raw SQL concatenation.
--------------------------------------------------------------------------------
[2] CRITICAL - CWE-798 (Confidence: 0.88)
File: app.py:17
Description: Potential hard-coded secret/password found in assignment to variable 'api_token'.
Recommendation: Remove hardcoded credentials. Load secrets securely from environment variables or vault services.
--------------------------------------------------------------------------------
```

**Java — SQL Injection + Credentials detected:**
```
TaintFlow Scan Report - Found 2 issues:

================================================================================
[1] HIGH - CWE-89 (Confidence: 0.92)
File: Main.java:14
Description: Unsanitized tainted variable 'query' flows to sink method 'stmt.execute' at parameter index 0.
Recommendation: Use parameterized queries, prepared statements, or ORM frameworks instead of raw SQL concatenation.
--------------------------------------------------------------------------------
[2] CRITICAL - CWE-798 (Confidence: 0.88)
File: Main.java:19
Description: Potential hard-coded secret/password found in assignment to variable 'adminToken'.
Recommendation: Remove hardcoded credentials. Load secrets securely from environment variables or vault services.
--------------------------------------------------------------------------------
```

**JSON output:**
```json
[
  {
    "cwe": "CWE-89",
    "severity": "HIGH",
    "confidence": 0.92,
    "file": "app.py",
    "line": 12,
    "description": "Unsanitized tainted variable 'query' flows to sink method 'cursor.execute'...",
    "recommendation": "Use parameterized queries..."
  }
]
```

---

## 🧠 Persistent Incremental Semantic Intelligence (`v1.2.0`)

TaintFlow `v1.2.0` introduces an additive, deterministic, offline **Semantic Intelligence Layer** (`crates/tf-*`) that union-merges summary-backed multi-hop findings, receiver-field & cross-argument aliased Tier-1 slicing, and guard bypass witnesses alongside classic analysis:

```bash
# Scan with Semantic Intelligence & aliased Tier-1 slicing
taintflow-cli scan src/ --format json --intel on --mutation-mode aliased

# Inspect ranked unresolved APIs & unhandled AST constructs
taintflow-cli gaps src/

# Start persistent NDJSON daemon for sub-50ms incremental did_save updates
taintflow-cli daemon --workspace src/ --intel on --mutation-mode aliased
```

See [docs/INTELLIGENCE_LAYER.md](docs/INTELLIGENCE_LAYER.md) for architecture, benchmarks, and cache management details.

---

## 🧩 VS Code Extension

The TaintFlow VS Code extension (`v1.2.0`) integrates both Classic TaintFlow and the Semantic Intelligence daemon directly into the editor, with **all engines enabled by default**.

**Features:**
- 🧠 **Semantic Intelligence ON by default** (`taintflow.intel.mode = "on"`, `mutationMode = "aliased"`, `usePersistentDaemon = true`)
- 🔴 Inline severity decorations, CodeLens jump traces, and `[Intel · ...]` provenance badges
- 🔗 Clickable CWE codes linking to MITRE definitions
- 📋 Remediation guidance, TaintFlow Explorer, Workspace Dashboard, and SARIF 2.1 export
- 🔎 Knowledge-Gap Ledger (`TaintFlow: Show Knowledge Gaps`) for unresolved calls and AST constructs
- ⚡ Sub-50ms incremental `did_save` re-analysis via resident `taintflow-cli daemon`

**Commands:**
| Command | Description |
| :--- | :--- |
| `TaintFlow SAST: Scan Current File` | Scan the open editor |
| `TaintFlow SAST: Scan Workspace` | Scan all `.py` / `.java` files |
| `TaintFlow SAST: Open Report` | Open the generated HTML report |
| `TaintFlow SAST: Export SARIF Report` | Export findings as SARIF 2.1 JSON |
| `TaintFlow SAST: Open Dashboard` | Open the Workspace Security Dashboard |
| `TaintFlow: Show Knowledge Gaps` | Inspect ranked unresolved symbols & AST gaps |
| `TaintFlow+: Rate Extension` | Open the Open VSX review page |

See [vscode/](vscode/) for the extension source.

---

## 📊 Benchmarks

### Internal Cross-Validation (5-Fold GroupKFold)

| Model | MCC | ROC-AUC |
| :--- | :--- | :--- |
| **TaintFlow (LightGBM)** | **0.6020** | **0.8878** |
| XGBoost | 0.5810 | 0.8741 |
| Random Forest | 0.5291 | 0.8403 |

### External Holdout Validation (Unseen CVEs)

| Subset | MCC | ROC-AUC | Recall |
| :--- | :--- | :--- | :--- |
| Python | **0.6122** | **0.8362** | 94.7% |
| Combined | 0.3500 | 0.7281 | **92.5%** |

> **92.5% recall** means TaintFlow catches 9 out of 10 real-world vulnerability fixes.

### Dataset Evolution

| Version | Key Improvement | MCC |
| :--- | :--- | :--- |
| V5 | Rust extraction pipeline | -0.12 |
| V6 | Delta encoding | +0.65 |
| V7 / RC2 | Security-semantic delta features | **+0.65 CV / +0.61 Python** |

---

## 🧠 Model Performance

- **Training Data**: 9,130 before/after patch pairs
- **Dataset**: CVEFixes + OSV + GHSA (Python + Java)
- **Validation**: 5-fold GroupKFold (no pair leakage, verified)
- **Model**: LightGBM, Optuna-optimized (100 trials)
- **Export**: ONNX for runtime-agnostic deployment
- **Leakage Audit**: PASSED — no pair, metadata, or label leakage

---

## 🗺️ Future Roadmap

| Priority | Feature |
| :--- | :--- |
| 🔴 High | C / C++ language support via tree-sitter-c |
| 🔴 High | GitHub Actions / GitLab CI integration |
| 🟡 Medium | Interprocedural analysis (cross-function taint) |
| 🟡 Medium | JavaScript / TypeScript support |
| 🟢 Low | Web dashboard for scan results |
| 🟢 Low | SARIF output format (GitHub Advanced Security compatible) |

---

## 📁 Project Structure

```
taintflow/
├── rust-engine/              # Rust engine (cargo workspace)
│   ├── crates/parser/        # tree-sitter CST → AstNode
│   ├── crates/normalizer/    # AstNode → NormalizedNode IR
│   ├── crates/symbols/       # Symbol table & type inference
│   ├── crates/cfg/           # Control flow graph builder
│   ├── crates/taint/         # Taint propagation engine
│   ├── crates/rules/         # CWE rule engine
│   ├── crates/features/      # Feature extraction
│   ├── crates/tf-arena/      # Compact IDs, k=2 access-path trie, BLAKE3
│   ├── crates/tf-summary/    # IDE bitmask summaries, SCC fixpoint, ScopeG
│   ├── crates/tf-memory/     # Persistent redb + postcard summary cache
│   ├── crates/tf-gaps/       # Ranked Knowledge-Gap Ledger
│   ├── crates/tf-intel/      # Union intel facade, Tier-1/2 slicing & daemon
│   ├── crates/tf-oracle/     # Metamorphic, inlining & scale oracles
│   └── crates/cli/           # taintflow-cli binary (scan, gaps, daemon)
├── docs/
│   └── INTELLIGENCE_LAYER.md # Semantic Intelligence Layer documentation
├── vscode/                   # VS Code extension
│   └── client/src/           # extension.ts
├── scripts/                  # Dataset generation & training scripts
├── RELEASE_RC2/              # Frozen RC2 release artifacts
├── taintflow.py              # CLI scanner entry point
├── model_rc2.pkl             # Trained LightGBM model
├── model_rc2.onnx            # ONNX export
├── ARCHITECTURE.md           # Technical architecture
├── PERFORMANCE_REPORT.md     # All benchmark results
└── README.md                 # This file
```

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">

Built with 🦀 Rust · 🐍 Python · 🌲 tree-sitter · 📊 LightGBM

</div>
