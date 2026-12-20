//! Phase 4: Gap-Driven Model Discovery (`--draft-models <out.yaml>`).
//!
//! Clusters remaining opaque `UnresolvedCall` gaps (after YAML packs and `tf-deps`)
//! by `(lang, normalized_callee)`, ranks taint-touched calls first and then by frequency,
//! attaches up to 2 sample `file:line` references per cluster, and emits a syntactically
//! valid `ModelPack` YAML file containing commented candidate templates.

use std::collections::BTreeMap;
use tf_gaps::{GapKind, GapLedger};

#[derive(Debug, Clone)]
pub struct GapCluster {
    pub lang: String,
    pub callee: String,
    pub total_count: usize,
    pub tainted_count: usize,
    pub sink_reachable_count: usize,
    pub samples: Vec<String>,
}

fn infer_lang_from_path(path: &str) -> &'static str {
    let low = path.to_ascii_lowercase();
    if low.ends_with(".py") || low.ends_with(".pyi") {
        "python"
    } else if low.ends_with(".java") {
        "java"
    } else {
        "unknown"
    }
}

pub fn cluster_unresolved_gaps(ledger: &GapLedger) -> Vec<GapCluster> {
    let mut map: BTreeMap<(String, String), GapCluster> = BTreeMap::new();
    for rec in ledger.records() {
        if rec.kind != GapKind::UnresolvedCall {
            continue;
        }
        let lang = infer_lang_from_path(&rec.file_path).to_string();
        let callee = rec.symbol.trim().to_string();
        if callee.is_empty() {
            continue;
        }
        let key = (lang.clone(), callee.clone());
        let entry = map.entry(key).or_insert_with(|| GapCluster {
            lang,
            callee,
            total_count: 0,
            tainted_count: 0,
            sink_reachable_count: 0,
            samples: Vec::new(),
        });
        entry.total_count += 1;
        if rec.tainted {
            entry.tainted_count += 1;
        }
        if rec.sink_reachable {
            entry.sink_reachable_count += 1;
        }
        if entry.samples.len() < 2 {
            let sample = format!("{}:{}", rec.file_path, rec.line);
            if !entry.samples.contains(&sample) {
                entry.samples.push(sample);
            }
        }
    }

    let mut out: Vec<GapCluster> = map.into_values().collect();
    out.sort_by(|a, b| {
        b.sink_reachable_count
            .cmp(&a.sink_reachable_count)
            .then_with(|| b.tainted_count.cmp(&a.tainted_count))
            .then_with(|| b.total_count.cmp(&a.total_count))
            .then_with(|| a.callee.cmp(&b.callee))
    });
    out
}

/// Renders a syntactically valid candidate `ModelPack` YAML document from remaining gaps.
/// Guaranteed to parse cleanly via `tf_summary::ModelPackStore::parse_yaml` even before editing.
pub fn build_draft_model_pack_yaml(ledger: &GapLedger, pack_name: &str) -> String {
    let clusters = cluster_unresolved_gaps(ledger);
    let total_calls: usize = clusters.iter().map(|c| c.total_count).sum();
    let mut out = String::new();

    out.push_str("# TaintFlow Auto-Generated Model Draft\n");
    out.push_str(&format!(
        "# Unresolved calls: {} | Unique clustered symbols: {}\n",
        total_calls,
        clusters.len()
    ));
    out.push_str("# Review candidates below, uncomment & move relevant entries into the active lists,\n");
    out.push_str("# and save under `.taintflow/models/<name>.yaml` (or pass `--models <file>`).\n\n");

    out.push_str(&format!("pack: {pack_name}\n"));
    out.push_str("version: 1\n\n");
    out.push_str("sources: []\n");
    out.push_str("sinks: []\n");
    out.push_str("propagators: []\n");
    out.push_str("sanitizers: []\n");
    out.push_str("clean_calls: []\n");
    out.push_str("ast_rules: []\n\n");

    if !clusters.is_empty() {
        out.push_str("# ─── Ranked Candidate Templates (top 40) ─────────────────────────────────────\n");
        for (i, c) in clusters.iter().take(40).enumerate() {
            let safe_callee = c.callee.replace('"', "\\\"");
            let samples_str = c.samples.join(", ");
            out.push_str(&format!(
                "# #{:02} [{}] {} (total={}, tainted={}, sink_reachable={}) — {}\n",
                i + 1,
                c.lang,
                c.callee,
                c.total_count,
                c.tainted_count,
                c.sink_reachable_count,
                samples_str
            ));
            out.push_str(&format!("#   - lang: {}\n", c.lang));
            out.push_str(&format!("#     callee: \"{safe_callee}\"\n"));
            if c.tainted_count > 0 || c.sink_reachable_count > 0 {
                out.push_str("#     # Option A (sink):       cwe: \"CWE-89\", args: [0]\n");
                out.push_str("#     # Option B (propagator): args: [0], propagate_receiver: true\n");
                out.push_str("#     # Option C (sanitizer):  clears: [\"CWE-89\"]\n");
            } else {
                out.push_str("#     # Option A (clean_call): move under `clean_calls:`\n");
                out.push_str("#     # Option B (propagator): propagate_receiver: true\n");
            }
        }
    }

    out
}
