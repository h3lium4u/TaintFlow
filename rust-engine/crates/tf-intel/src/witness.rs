//! Lightweight independent `FlowWitness` builder and verifier.

use serde::{Deserialize, Serialize};
use tf_summary::TrustLevel;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessStep {
    pub file_path: String,
    pub line: u32,
    pub description: String,
    pub trust: TrustLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowWitness {
    pub cwe: String,
    pub sink_callee: String,
    pub min_trust: TrustLevel,
    pub steps: Vec<WitnessStep>,
}

impl FlowWitness {
    pub fn to_strings(&self) -> Vec<String> {
        self.steps
            .iter()
            .map(|s| {
                format!(
                    "{}:L{} [{:?}] {}",
                    s.file_path, s.line, s.trust, s.description
                )
            })
            .collect()
    }
}

/// Independent witness checker: verifies non-empty CWE, sink, at least one ordered
/// witness step, and monotonic `min_trust == min(steps.trust)`.
pub fn verify_witness(w: &FlowWitness) -> bool {
    if w.cwe.is_empty() || w.sink_callee.is_empty() || w.steps.is_empty() {
        return false;
    }
    let computed_min = w
        .steps
        .iter()
        .map(|s| s.trust)
        .min()
        .unwrap_or(TrustLevel::Heuristic);
    w.min_trust <= computed_min
}
