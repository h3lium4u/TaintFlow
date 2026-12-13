//! `tf-intel`: Thin integration facade bridging TaintFlow's existing parser/normalizer/symbols/rules
//! with `tf-summary`, `tf-memory`, and `tf-gaps`.

pub mod pipeline;
pub mod slicer;
pub mod witness;

pub use pipeline::{
    compact_cache, run_intelligence_pass, run_intelligence_pass_with_store, FindingKey,
    IntelConfig, IntelMode, IntelRunResult, IntelSourceFile, IntelStatsReport, ShadowDiffReport,
};
pub use tf_gaps::GapLedger;
pub use tf_memory::{RedbSummaryStore, SummaryStore};
pub use witness::{verify_witness, FlowWitness, WitnessStep};
