//! `tf-intel`: Thin integration facade bridging TaintFlow's existing parser/normalizer/symbols/rules
//! with `tf-summary`, `tf-memory`, and `tf-gaps`.

pub mod atlas;
pub mod backward_refiner;
pub mod dep_summarizer;
pub mod draft_models;
pub mod jar_reader;
pub mod pipeline;
pub mod slicer;
pub mod witness;

pub use atlas::{atlas_entry_key, resolve_atlas_path, GlobalDependencyAtlas, ATLAS_IR_VERSION};
pub use backward_refiner::{refine_candidate_finding, RefinerVerdict};

pub use dep_summarizer::{
    resolve_external_dependencies, DepSummaryResult, DEFAULT_MAX_DEP_FILES, DEFAULT_MAX_DEP_SYMBOLS,
};
pub use draft_models::{build_draft_model_pack_yaml, cluster_unresolved_gaps, GapCluster};
pub use pipeline::{
    compact_cache, file_needs_ast_parse, run_intelligence_pass, run_intelligence_pass_with_store,
    run_intelligence_pass_with_store_and_parsed, FindingKey, IntelConfig, IntelMode,
    IntelRunResult, IntelSourceFile, IntelStatsReport, ProofCertificate, ShadowDiffReport,
};
pub use tf_gaps::GapLedger;
pub use tf_memory::{RedbSummaryStore, SummaryStore};
pub use witness::{verify_witness, FlowWitness, WitnessStep};
