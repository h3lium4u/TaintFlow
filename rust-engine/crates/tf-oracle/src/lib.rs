//! `tf-oracle`: Automated correctness, generalization, and determinism verification harness.

use normalizer::{NormalizedKind, NormalizedNode, Normalizer};
use parser::UnifiedParser;
use rules::Finding;
use std::collections::{BTreeMap, BTreeSet};
use tf_arena::TaintMask;
use tf_intel::{run_intelligence_pass, IntelConfig, IntelMode, IntelRunResult, IntelSourceFile};
use tf_summary::{summarize_function, FunctionSummary, PortKind, SummarizerContext};

/// Extracts all `(name, params, body)` functions from source code via `UnifiedParser -> Normalizer`.
pub fn parse_functions(
    code: &str,
    lang: &str,
) -> Vec<(String, Vec<String>, Vec<NormalizedNode>)> {
    let ast = UnifiedParser::parse(code, lang).expect("parse should succeed");
    let mut norm = Normalizer::new();
    let root = norm.normalize(&ast, lang);
    let mut out = Vec::new();
    fn walk(
        n: &NormalizedNode,
        out: &mut Vec<(String, Vec<String>, Vec<NormalizedNode>)>,
    ) {
        match &n.kind {
            NormalizedKind::FunctionDefinition { name, params, body } => {
                out.push((name.clone(), params.clone(), body.clone()));
            }
            NormalizedKind::Block(stmts) => {
                for s in stmts {
                    walk(s, out);
                }
            }
            _ => {}
        }
    }
    walk(&root, &mut out);
    out
}

/// Computes the union of CWE masks reaching sinks inside a `FunctionSummary`.
pub fn sink_cwe_mask(summary: &FunctionSummary) -> TaintMask {
    let mut mask = TaintMask::EMPTY;
    for edge in &summary.edges {
        if let PortKind::Sink { cwe_mask, .. } = edge.to {
            let eff = edge.transformer.apply(TaintMask::ALL).intersect(cwe_mask);
            mask = mask.union(eff);
        }
    }
    mask
}

/// Summarizes an acyclic multi-function program bottom-up and returns the entry function's summary.
pub fn summarize_compositional(
    entry_name: &str,
    code: &str,
    lang: &str,
    file_path: &str,
) -> FunctionSummary {
    let fns = parse_functions(code, lang);
    let mut table: BTreeMap<String, FunctionSummary> = BTreeMap::new();
    // Summarize helpers first (all functions other than entry), then entry (2 passes cover acyclic chains)
    for _ in 0..fns.len().max(1) {
        for (name, params, body) in &fns {
            let ctx = SummarizerContext::empty(lang, file_path, &table);
            let sum = summarize_function(name, None, params, body, &ctx);
            table.insert(name.to_ascii_lowercase(), sum);
        }
    }
    table
        .remove(&entry_name.to_ascii_lowercase())
        .expect("entry function summary must exist")
}

/// Runs `tf-intel` (in `IntelMode::On`) over virtual source files and returns normalized JSON + result.
pub fn run_intel_snapshot(
    files: &[IntelSourceFile],
    cfg: &IntelConfig,
) -> (IntelRunResult, String) {
    let res = run_intelligence_pass(files, &[], None, cfg);
    let mut sorted_findings: Vec<Finding> = res.findings.clone();
    sorted_findings.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line_number.cmp(&b.line_number))
            .then_with(|| a.cwe.cmp(&b.cwe))
    });
    let json = serde_json::to_string_pretty(&sorted_findings).expect("serialize findings");
    (res, json)
}

/// Extracts unique CWE IDs from `IntelRunResult`.
pub fn detected_cwes(res: &IntelRunResult) -> BTreeSet<String> {
    res.findings
        .iter()
        .map(|f| f.cwe.to_uppercase().replace('-', ""))
        .collect()
}

pub fn default_on_config(cache_dir: Option<std::path::PathBuf>, no_cache: bool) -> IntelConfig {
    IntelConfig {
        mode: IntelMode::On,
        cache_dir,
        no_cache,
        ..IntelConfig::default()
    }
}
