//! Orchestration pipeline: `NormalizedNode` -> `tf-summary` -> `tf-memory` -> `tf-gaps`
//! with transient per-function residency, shadow diff, and union merge.

use ir::Program;
use normalizer::{NormalizedKind, NormalizedNode, Normalizer};
use parser::{AstNode, NodeKind, UnifiedParser};
use rules::{Finding, PathEntry};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Instant;
use symbols::GlobalSymbolTable;
use taint::models::ActiveModelRegistry;
use taint::{clean_parameter_name, ChaTable, CWE};
use tf_arena::{DeterministicHasher, FnId, HashDigest, TaintMask};
use tf_gaps::{GapKind, GapLedger, GapRecord, RankedGapEntry};
use tf_memory::{
    run_incremental_with_files, AnalysisEpoch, CachedFileMeta, CachedFnParseMeta, CachedGapEvent,
    CachedSinkVerdict, EnvQueryKind, IncrementalFnInput, IncrementalStats, InMemorySummaryStore,
    ModelDigest, ProjectIndexSnapshot, RecordedEnvQuery, RedbSummaryStore, SummaryStore,
};
use tf_summary::{
    evaluate_ast_pattern_rules, extract_const_literal_maps_from_ast, extract_import_hints,
    hash_alpha_normalized_function, mask_to_cwes, summarize_function, CanonicalIrHash,
    GuardCollector, GuardVerdict, InferredApiDecision, ModelPackStore, MutationMode, PortKind,
    ScopeGCatalog, SummarizerContext, TrustLevel,
};

use crate::backward_refiner::{refine_candidate_finding, RefinerVerdict};
use crate::dep_summarizer::{
    resolve_external_dependencies, DEFAULT_MAX_DEP_FILES, DEFAULT_MAX_DEP_SYMBOLS,
};

use crate::slicer::{run_backward_field_slice, SliceOutcome};
use crate::witness::{verify_witness, FlowWitness, WitnessStep};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum IntelMode {
    Shadow,
    #[default]
    On,
    /// Diagnostic-only: return only `tf-intel` + YAML `ast_rules` findings.
    IntelOnly,
    /// Diagnostic-only: return only legacy `classic` findings.
    ClassicOnly,
}

impl IntelMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "shadow" => Some(Self::Shadow),
            "on" => Some(Self::On),
            "intel-only" | "intelonly" => Some(Self::IntelOnly),
            "classic-only" | "classiconly" => Some(Self::ClassicOnly),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::On => "on",
            Self::IntelOnly => "intel-only",
            Self::ClassicOnly => "classic-only",
        }
    }
}

#[derive(Debug, Clone)]
pub struct IntelConfig {
    pub mode: IntelMode,
    pub cache_dir: Option<PathBuf>,
    pub no_cache: bool,
    pub cache_audit_rate: f64,
    pub mutation_mode: MutationMode,
    pub emit_stats: bool,
    pub allowlisted_models: bool,
    pub tier1_budget: usize,
    /// Optional workspace root for auto-discovering `.taintflow/models/*.{yaml,yml,json}` and `.venv`.
    pub workspace_root: Option<PathBuf>,
    /// Extra CLI `--models <path>` files or directories (highest precedence).
    pub model_pack_paths: Vec<PathBuf>,
    /// Extra CLI `--dep-path <dir>` roots for offline dependency summarization.
    pub dep_paths: Vec<PathBuf>,
    /// Enable on-demand offline dependency summarization (`tf-deps`; default `true`).
    pub enable_dep_summary: bool,
    /// Enable pure-Rust zero-LLM semantic API inference (`tf-infer`; default `true`).
    pub enable_semantic_infer: bool,
    /// Enable machine-wide content-addressed Global Dependency Atlas (`atlas.redb`; default `true`).
    pub enable_global_atlas: bool,
    /// Optional explicit override path for `atlas.redb` (overrides `TAINTFLOW_ATLAS_PATH`).
    pub atlas_path: Option<PathBuf>,
    /// CWEs where `tf-intel` is authoritative during union merge (classic findings for
    /// these CWEs are dropped on files intel analyzed successfully unless intel agrees
    /// on the same `(file_path, line_number, cwe)`).
    pub intel_owned_cwes: Vec<String>,
}

impl Default for IntelConfig {
    fn default() -> Self {
        Self {
            mode: IntelMode::On,
            cache_dir: None,
            no_cache: false,
            cache_audit_rate: 0.0,
            mutation_mode: MutationMode::Receiver,
            emit_stats: false,
            allowlisted_models: false,
            tier1_budget: 2000,
            workspace_root: None,
            model_pack_paths: Vec::new(),
            dep_paths: Vec::new(),
            enable_dep_summary: true,
            enable_semantic_infer: true,
            enable_global_atlas: true,
            atlas_path: None,
            // Owned CWEs where `tf-intel` has proven 100% recall parity against `classic`
            // across all 18 verification suites (drops stale classic-only FPs with 0 TPs lost).
            // Note: `CWE-502` (misses `enableDefaultTyping` / `XStream.fromXML`) and `CWE-918`
            // (misses private-method `fetchRemote` in `NovelJavaVulns.java:20`) remain unowned
            // until intel parity is proven.
            intel_owned_cwes: vec![
                "CWE-79".to_string(),
                "CWE-89".to_string(),
                "CWE-90".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone)]
pub struct IntelSourceFile {
    pub file_path: String,
    pub code: String,
    pub language: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FindingKey {
    pub file_path: String,
    pub line_number: usize,
    pub cwe: String,
}

impl FindingKey {
    pub fn from_finding(f: &Finding) -> Self {
        Self {
            file_path: f.file_path.replace('\\', "/"),
            line_number: f.line_number,
            cwe: f.cwe.to_uppercase().replace('-', ""),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ShadowDiffReport {
    pub classic_count: usize,
    pub intel_count: usize,
    pub only_classic: Vec<FindingKey>,
    pub only_intel: Vec<FindingKey>,
    pub both: Vec<FindingKey>,
    pub parse_lower_ms: u64,
    pub summary_solve_ms: u64,
    pub total_intel_ms: u64,
    pub cache_hit_rate: f64,
    pub early_cutoff_rate: f64,
    pub dirty_cone_size: usize,
    pub scc_widened_count: usize,
    pub top_gaps: Vec<RankedGapEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IntelStatsReport {
    pub intel_mode: String,
    pub total_ms: u64,
    pub parse_lower_ms: u64,
    pub summary_solve_ms: u64,
    pub findings_ms: u64,
    pub functions_analyzed: usize,
    pub functions_reused: usize,
    #[serde(default)]
    pub functions_reanalyzed: usize,
    #[serde(default)]
    pub early_cutoff_triggered: bool,
    pub cache_hit_rate: f64,
    pub early_cutoff_rate: f64,
    pub dirty_cone_size: usize,
    pub write_tx_count: usize,
    pub logical_bytes: u64,
    pub store_bytes: u64,
    pub widened_sccs: usize,
    pub audit_checked: usize,
    pub audit_mismatches: usize,
    pub gap_counts_by_kind: BTreeMap<String, usize>,
    pub dep_files_resolved: usize,
    pub dep_symbols_resolved: usize,
    pub inferred_decisions_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProofCertificate {
    pub confidence_tier: String,
    pub residual_danger_chars: String,
    pub refiner_status: String,
}

#[derive(Debug, Clone)]
pub struct IntelRunResult {
    pub findings: Vec<Finding>,
    pub shadow_diff: Option<ShadowDiffReport>,
    pub stats: IntelStatsReport,
    pub gap_ledger: GapLedger,
    pub incremental_stats: IncrementalStats,
    pub inferred_decisions: Vec<InferredApiDecision>,
    /// Algebraic proof certificates keyed by `(file_path, line_number, cwe)`.
    pub proof_certificates: BTreeMap<FindingKey, ProofCertificate>,
}

fn cwe_canonical_str(cwe: CWE) -> &'static str {
    match cwe {
        CWE::CWE22 => "CWE22",
        CWE::CWE78 => "CWE78",
        CWE::CWE79 => "CWE79",
        CWE::CWE89 => "CWE89",
        CWE::CWE90 => "CWE90",
        CWE::CWE94 => "CWE94",
        CWE::CWE113 => "CWE113",
        CWE::CWE117 => "CWE117",
        CWE::CWE208 => "CWE208",
        CWE::CWE209 => "CWE209",
        CWE::CWE295 => "CWE295",
        CWE::CWE327 => "CWE327",
        CWE::CWE328 => "CWE328",
        CWE::CWE329 => "CWE329",
        CWE::CWE330 => "CWE330",
        CWE::CWE338 => "CWE338",
        CWE::CWE347 => "CWE347",
        CWE::CWE362 => "CWE362",
        CWE::CWE377 => "CWE377",
        CWE::CWE400 => "CWE400",
        CWE::CWE470 => "CWE470",
        CWE::CWE501 => "CWE501",
        CWE::CWE502 => "CWE502",
        CWE::CWE532 => "CWE532",
        CWE::CWE601 => "CWE601",
        CWE::CWE611 => "CWE611",
        CWE::CWE614 => "CWE614",
        CWE::CWE643 => "CWE643",
        CWE::CWE755 => "CWE755",
        CWE::CWE798 => "CWE798",
        CWE::CWE915 => "CWE915",
        CWE::CWE918 => "CWE918",
        CWE::CWE943 => "CWE943",
    }
}

fn is_public_boundary_fn(fn_name: &str, language: &str) -> bool {
    let n = fn_name.trim();
    if n.is_empty()
        || n == "<module>"
        || n == "<init>"
        || n == "__init__"
        || n == "main"
        || n.starts_with('_')
        || n.starts_with("test_")
        || n.to_ascii_lowercase().starts_with("test")
    {
        return false;
    }
    let _ = language;
    true
}

fn is_untrusted_boundary_param(
    raw_param: &str,
    language: &str,
    model_packs: &ModelPackStore,
) -> bool {
    let clean = clean_parameter_name(raw_param);
    if clean.is_empty() || clean == "self" || clean == "cls" || clean == "this" {
        return false;
    }
    let p_low = raw_param.trim().to_ascii_lowercase();
    if language == "java" {
        let type_part = p_low
            .rsplit_once(' ')
            .map(|(t, _)| t.trim())
            .unwrap_or("");
        if type_part.is_empty() {
            return false;
        }
        let non_untrusted_java_types = [
            "int",
            "long",
            "short",
            "byte",
            "double",
            "float",
            "boolean",
            "char",
            "integer",
            "bigdecimal",
            "biginteger",
            "uuid",
            "connection",
            "preparedstatement",
            "statement",
            "resultset",
            "datasource",
            "httpservletrequest",
            "httpservletresponse",
            "httpsession",
            "servletrequest",
            "servletresponse",
            "model",
            "bindingresult",
            "errors",
            "logger",
            "context",
        ];
        let short_ty = type_part.rsplit('.').next().unwrap_or(type_part);
        if model_packs.is_output_param_type(language, short_ty)
            || non_untrusted_java_types
                .iter()
                .any(|&t| short_ty == t || short_ty.ends_with("context") || short_ty.ends_with("connection") || short_ty.ends_with("statement") || short_ty.ends_with("session"))
        {
            return false;
        }
        return true;
    }
    // Python: skip typed primitive/connection/cursor/context handles; allow untyped or str/bytes/dict/Any/Path
    if let Some((_, ann_raw)) = p_low.split_once(':') {
        let ann = ann_raw.split('=').next().unwrap_or(ann_raw).trim();
        let short = ann.rsplit('.').next().unwrap_or(ann);
        if model_packs.is_output_param_type(language, short)
            || matches!(
                short,
                "int" | "float" | "bool" | "connection" | "cursor" | "session" | "logger"
            )
            || short.ends_with("context")
        {
            return false;
        }
    }
    true
}

fn collect_call_sites_from_body(
    nodes: &[NormalizedNode],
    out: &mut Vec<(String, Vec<String>, u32)>,
) {
    fn visit(n: &NormalizedNode, out: &mut Vec<(String, Vec<String>, u32)>) {
        match &n.kind {
            NormalizedKind::Call { callee, arguments, .. } => {
                let args: Vec<String> = arguments.iter().map(|a| a.raw.trim().to_string()).collect();
                out.push((callee.clone(), args, n.span.start_line as u32));
                for a in arguments {
                    visit(a, out);
                }
            }
            NormalizedKind::Assignment { lhs, rhs } => {
                visit(lhs, out);
                visit(rhs, out);
            }
            NormalizedKind::Block(c)
            | NormalizedKind::Concat { parts: c }
            | NormalizedKind::FunctionDefinition { body: c, .. } => {
                for x in c {
                    visit(x, out);
                }
            }
            NormalizedKind::If { condition, consequent, alternate } => {
                visit(condition, out);
                visit(consequent, out);
                if let Some(a) = alternate {
                    visit(a, out);
                }
            }
            NormalizedKind::For { init, condition, update, body } => {
                if let Some(i) = init {
                    visit(i, out);
                }
                if let Some(c) = condition {
                    visit(c, out);
                }
                if let Some(u) = update {
                    visit(u, out);
                }
                visit(body, out);
            }
            NormalizedKind::While { condition, body }
            | NormalizedKind::DoWhile { body, condition } => {
                visit(condition, out);
                visit(body, out);
            }
            NormalizedKind::Try { body, catch_clauses, finally_clause } => {
                visit(body, out);
                for cc in catch_clauses {
                    visit(cc, out);
                }
                if let Some(f) = finally_clause {
                    visit(f, out);
                }
            }
            NormalizedKind::Catch { body, .. } | NormalizedKind::Return(body) => {
                visit(body, out);
            }
            _ => {}
        }
    }
    for s in nodes {
        visit(s, out);
    }
}

fn is_dataflow_relevant_ast_unknown(tag: &str) -> bool {
    // Only emit `UnhandledAstNode` for constructs NOT explicitly recovered by `ast_recovery.rs`.
    matches!(
        tag,
        "try_with_resources_statement"
            | "await"
            | "yield"
            | "match_statement"
            | "case_clause"
            | "list_splat_pattern"
            | "dictionary_splat_pattern"
            | "switch_expression"
            | "synchronized_statement"
    )
}

fn collect_ast_unknown_gaps(
    node: &AstNode,
    file_path: &str,
    out: &mut Vec<GapRecord>,
    seen: &mut BTreeSet<(String, u32)>,
) {
    if let NodeKind::Unknown(tag) = &node.kind {
        if is_dataflow_relevant_ast_unknown(tag.as_str())
            && seen.insert((tag.clone(), node.span.start_line as u32))
        {
            out.push(GapRecord {
                kind: GapKind::UnhandledAstNode,
                symbol: tag.clone(),
                file_path: file_path.to_string(),
                line: node.span.start_line as u32,
                assumption: format!(
                    "Dataflow-relevant AST construct '{}' flattened before Normalizer",
                    tag
                ),
                sink_reachable: false,
                tainted: true,
            });
        }
    }
    for child in &node.children {
        collect_ast_unknown_gaps(child, file_path, out, seen);
    }
}

fn collect_callees_from_nodes(nodes: &[NormalizedNode], out: &mut BTreeSet<String>) {
    for n in nodes {
        collect_callees_from_node(n, out);
    }
}

fn collect_callees_from_node(node: &NormalizedNode, out: &mut BTreeSet<String>) {
    match &node.kind {
        NormalizedKind::Call {
            callee, arguments, ..
        } => {
            if !callee.is_empty() {
                out.insert(callee.to_ascii_lowercase());
                if let Some(m) = callee.rsplit('.').next() {
                    out.insert(m.to_ascii_lowercase());
                }
            }
            for a in arguments {
                // Record function identifiers passed as callback arguments (higher-order calls)
                if let NormalizedKind::Identifier(ident) = &a.kind {
                    if !ident.is_empty() {
                        out.insert(ident.to_ascii_lowercase());
                    }
                }
                collect_callees_from_node(a, out);
            }
        }
        NormalizedKind::Assignment { lhs, rhs } => {
            collect_callees_from_node(lhs, out);
            collect_callees_from_node(rhs, out);
        }
        NormalizedKind::Concat { parts } | NormalizedKind::Block(parts) => {
            for p in parts {
                collect_callees_from_node(p, out);
            }
        }
        NormalizedKind::If {
            condition,
            consequent,
            alternate,
        } => {
            collect_callees_from_node(condition, out);
            collect_callees_from_node(consequent, out);
            if let Some(a) = alternate {
                collect_callees_from_node(a, out);
            }
        }
        NormalizedKind::For {
            init,
            condition,
            update,
            body,
        } => {
            for x in [init, condition, update].into_iter().flatten() {
                collect_callees_from_node(x, out);
            }
            collect_callees_from_node(body, out);
        }
        NormalizedKind::While { condition, body }
        | NormalizedKind::DoWhile { body, condition } => {
            collect_callees_from_node(condition, out);
            collect_callees_from_node(body, out);
        }
        NormalizedKind::Try {
            body,
            catch_clauses,
            finally_clause,
        } => {
            collect_callees_from_node(body, out);
            for cc in catch_clauses {
                collect_callees_from_node(cc, out);
            }
            if let Some(f) = finally_clause {
                collect_callees_from_node(f, out);
            }
        }
        NormalizedKind::Catch { body, .. } | NormalizedKind::Return(body) => {
            collect_callees_from_node(body, out);
        }
        NormalizedKind::FunctionDefinition { body, .. } => {
            collect_callees_from_nodes(body, out);
        }
        NormalizedKind::Identifier(_)
        | NormalizedKind::Literal(_)
        | NormalizedKind::Import { .. }
        | NormalizedKind::TypeDeclaration { .. }
        | NormalizedKind::Unknown(_) => {}
    }
}

struct ExtractedFn {
    name: String,
    enclosing_type: Option<String>,
    params: Vec<String>,
    body: Vec<NormalizedNode>,
}

fn extract_functions_from_normalized(
    node: &NormalizedNode,
    file_path: &str,
    language: &str,
    out_fns: &mut Vec<ExtractedFn>,
    top_level_stmts: &mut Vec<NormalizedNode>,
) {
    extract_functions_rec(node, None, file_path, language, out_fns, top_level_stmts);
}

fn extract_functions_rec(
    node: &NormalizedNode,
    scope: Option<&str>,
    file_path: &str,
    language: &str,
    out_fns: &mut Vec<ExtractedFn>,
    top_level_stmts: &mut Vec<NormalizedNode>,
) {
    let _ = (file_path, language);
    match &node.kind {
        NormalizedKind::FunctionDefinition { name, params, body } => {
            out_fns.push(ExtractedFn {
                name: name.clone(),
                enclosing_type: scope.map(ToString::to_string),
                params: params.clone(),
                body: body.clone(),
            });
            let nested_scope = match scope {
                Some(parent) => format!("{parent}.{name}"),
                None => name.clone(),
            };
            for stmt in body {
                extract_nested_functions_only(stmt, &nested_scope, out_fns);
            }
        }
        NormalizedKind::Block(stmts) => {
            for s in stmts {
                match &s.kind {
                    NormalizedKind::FunctionDefinition { .. }
                    | NormalizedKind::Block(_)
                    | NormalizedKind::TypeDeclaration { .. }
                    | NormalizedKind::If { .. }
                    | NormalizedKind::For { .. }
                    | NormalizedKind::While { .. }
                    | NormalizedKind::DoWhile { .. }
                    | NormalizedKind::Try { .. }
                    | NormalizedKind::Catch { .. } => {
                        extract_functions_rec(
                            s,
                            scope,
                            file_path,
                            language,
                            out_fns,
                            top_level_stmts,
                        );
                    }
                    _ if scope.is_none() => top_level_stmts.push(s.clone()),
                    _ => {}
                }
            }
        }
        NormalizedKind::TypeDeclaration { .. } => {
            if scope.is_none() {
                top_level_stmts.push(node.clone());
            }
        }
        NormalizedKind::If {
            consequent,
            alternate,
            ..
        } => {
            extract_functions_rec(consequent, scope, file_path, language, out_fns, top_level_stmts);
            if let Some(alt) = alternate {
                extract_functions_rec(alt, scope, file_path, language, out_fns, top_level_stmts);
            }
            if scope.is_none() {
                top_level_stmts.push(node.clone());
            }
        }
        NormalizedKind::Try {
            body,
            catch_clauses,
            finally_clause,
        } => {
            extract_functions_rec(body, scope, file_path, language, out_fns, top_level_stmts);
            for cc in catch_clauses {
                extract_functions_rec(cc, scope, file_path, language, out_fns, top_level_stmts);
            }
            if let Some(fin) = finally_clause {
                extract_functions_rec(fin, scope, file_path, language, out_fns, top_level_stmts);
            }
            if scope.is_none() {
                top_level_stmts.push(node.clone());
            }
        }
        NormalizedKind::Catch { body, .. }
        | NormalizedKind::For { body, .. }
        | NormalizedKind::While { body, .. }
        | NormalizedKind::DoWhile { body, .. } => {
            extract_functions_rec(body, scope, file_path, language, out_fns, top_level_stmts);
            if scope.is_none() {
                top_level_stmts.push(node.clone());
            }
        }
        _ => {
            if scope.is_none() {
                top_level_stmts.push(node.clone());
            }
        }
    }
}

fn extract_nested_functions_only(
    node: &NormalizedNode,
    scope: &str,
    out_fns: &mut Vec<ExtractedFn>,
) {
    match &node.kind {
        NormalizedKind::FunctionDefinition { name, params, body } => {
            out_fns.push(ExtractedFn {
                name: name.clone(),
                enclosing_type: Some(scope.to_string()),
                params: params.clone(),
                body: body.clone(),
            });
            let nested_scope = format!("{scope}.{name}");
            for stmt in body {
                extract_nested_functions_only(stmt, &nested_scope, out_fns);
            }
        }
        NormalizedKind::Block(stmts) => {
            for s in stmts {
                extract_nested_functions_only(s, scope, out_fns);
            }
        }
        NormalizedKind::TypeDeclaration { .. } => {}
        NormalizedKind::If {
            consequent,
            alternate,
            ..
        } => {
            extract_nested_functions_only(consequent, scope, out_fns);
            if let Some(alt) = alternate {
                extract_nested_functions_only(alt, scope, out_fns);
            }
        }
        NormalizedKind::Try {
            body,
            catch_clauses,
            finally_clause,
        } => {
            extract_nested_functions_only(body, scope, out_fns);
            for cc in catch_clauses {
                extract_nested_functions_only(cc, scope, out_fns);
            }
            if let Some(fin) = finally_clause {
                extract_nested_functions_only(fin, scope, out_fns);
            }
        }
        NormalizedKind::Catch { body, .. }
        | NormalizedKind::For { body, .. }
        | NormalizedKind::While { body, .. }
        | NormalizedKind::DoWhile { body, .. } => {
            extract_nested_functions_only(body, scope, out_fns);
        }
        _ => {}
    }
}

fn build_epoch_hash(
    registry: Option<&ActiveModelRegistry>,
    model_packs: &ModelPackStore,
    cfg: &IntelConfig,
) -> HashDigest {
    let mut rh = DeterministicHasher::new("tf-intel.rulepack.v3");
    rh.update_digest(&ScopeGCatalog::version_digest());
    rh.update_digest(&model_packs.digest());
    rh.update_u64(cfg.tier1_budget as u64);
    rh.update_u8(u8::from(cfg.enable_dep_summary));
    rh.update_u8(u8::from(cfg.enable_semantic_infer));
    if let Some(reg) = registry {
        for d in reg.sorted_entry_digests() {
            rh.update_str(&d);
        }
    }
    AnalysisEpoch {
        engine_version: env!("CARGO_PKG_VERSION").to_string(),
        ir_version: 16,
        rulepack_hash: rh.finish(),
        k_limit: tf_arena::ACCESS_PATH_K_LIMIT as u32,
        mutation_mode: cfg.mutation_mode,
    }
    .digest()
}

fn build_model_digests(registry: Option<&ActiveModelRegistry>) -> Vec<ModelDigest> {
    let Some(reg) = registry else {
        return Vec::new();
    };
    let mut h = DeterministicHasher::new("tf-intel.active-models.v1");
    for d in reg.sorted_entry_digests() {
        h.update_str(&d);
    }
    vec![ModelDigest {
        model_id: "active_model_registry".to_string(),
        model_hash: h.finish(),
    }]
}

fn hash_file_source(language: &str, code: &str) -> HashDigest {
    let mut h = DeterministicHasher::new("tf-intel.file-source.v1");
    h.update_str(language);
    h.update_bytes(code.as_bytes());
    h.finish()
}

/// Pure, deterministic cross-file environment table constructed from per-file `CachedFileMeta`
/// so warm scans with unchanged files execute zero `gst.load_file` / Tree-sitter parses.
struct MergedEnvFacts {
    imports_by_file: BTreeMap<String, Vec<(String, String)>>,
    subtypes_closure: BTreeMap<String, Vec<String>>,
    di_by_iface: BTreeMap<String, Vec<String>>,
    parents_by_class: BTreeMap<String, Vec<String>>,
}

impl MergedEnvFacts {
    fn from_file_metas(files: &BTreeMap<String, CachedFileMeta>) -> Self {
        let mut imports_by_file = BTreeMap::new();
        let mut direct_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut parents_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut di_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for (path, meta) in files {
            imports_by_file.insert(path.clone(), meta.imports.clone());
            for (parent, child) in &meta.direct_subtypes {
                let p_low = parent.to_ascii_lowercase();
                let c_low = child.to_ascii_lowercase();
                direct_edges.entry(p_low.clone()).or_default().insert(child.clone());
                parents_map.entry(c_low).or_default().insert(parent.clone());
            }
            for (iface, impl_cls) in &meta.di_bindings {
                di_map
                    .entry(iface.to_ascii_lowercase())
                    .or_default()
                    .insert(impl_cls.clone());
            }
        }

        // Compute deterministic transitive subtype closure (BFS over lowercase keys)
        let mut subtypes_closure: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for parent in direct_edges.keys() {
            let mut acc = BTreeSet::new();
            let mut queue = vec![parent.clone()];
            let mut visited = BTreeSet::new();
            while let Some(cur) = queue.pop() {
                if !visited.insert(cur.clone()) {
                    continue;
                }
                if let Some(children) = direct_edges.get(&cur) {
                    for ch in children {
                        acc.insert(ch.clone());
                        queue.push(ch.to_ascii_lowercase());
                    }
                }
            }
            subtypes_closure.insert(parent.clone(), acc.into_iter().collect());
        }

        let di_by_iface = di_map
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        let parents_by_class = parents_map
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();

        Self {
            imports_by_file,
            subtypes_closure,
            di_by_iface,
            parents_by_class,
        }
    }

    fn eval_query(&self, q: &RecordedEnvQuery) -> HashDigest {
        match q.kind {
            EnvQueryKind::SubtypesOf => {
                let vals = self
                    .subtypes_closure
                    .get(&q.subject.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_default();
                RecordedEnvQuery::hash_string_list(q.kind, &q.subject, &vals)
            }
            EnvQueryKind::ResolveDiBean => {
                let vals = self
                    .di_by_iface
                    .get(&q.subject.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_default();
                RecordedEnvQuery::hash_string_list(q.kind, &q.subject, &vals)
            }
            EnvQueryKind::ResolveImport => {
                let pairs = self
                    .imports_by_file
                    .get(&q.subject)
                    .cloned()
                    .unwrap_or_default();
                let vals: Vec<String> = pairs.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
                RecordedEnvQuery::hash_string_list(q.kind, &q.subject, &vals)
            }
            EnvQueryKind::ClassMro => {
                let vals = self
                    .parents_by_class
                    .get(&q.subject.to_ascii_lowercase())
                    .cloned()
                    .unwrap_or_default();
                RecordedEnvQuery::hash_string_list(q.kind, &q.subject, &vals)
            }
        }
    }
}

fn find_enclosing_python_class(node: &AstNode, line: u32) -> Option<String> {
    let mut best: Option<String> = None;
    let is_class = matches!(&node.kind, NodeKind::Unknown(t) if t == "class_definition")
        || node.raw.trim_start().starts_with("class ");
    if is_class && line >= node.span.start_line as u32 && line <= node.span.end_line as u32 {
        let header = node.raw.lines().next().unwrap_or("").trim();
        if let Some(rest) = header.strip_prefix("class ") {
            let name = rest
                .trim_start()
                .split(['(', ':'])
                .next()
                .unwrap_or("")
                .trim();
            if !name.is_empty() {
                best = Some(name.to_string());
            }
        }
    }
    for ch in &node.children {
        if let Some(inner) = find_enclosing_python_class(ch, line) {
            return Some(inner);
        }
    }
    best
}

fn find_enclosing_java_class(node: &AstNode, line: u32) -> Option<String> {
    let mut best: Option<String> = None;
    let is_type = matches!(
        &node.kind,
        NodeKind::Unknown(t)
            if matches!(
                t.as_str(),
                "class_declaration"
                    | "interface_declaration"
                    | "record_declaration"
                    | "enum_declaration"
            )
    );
    if is_type && line >= node.span.start_line as u32 && line <= node.span.end_line as u32 {
        // Extract the type identifier child directly if available (robust against annotations/comments).
        let child_ident = node.children.iter().find_map(|ch| {
            if matches!(ch.kind, NodeKind::Identifier) {
                let s = ch.raw.trim();
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
            None
        });
        best = child_ident.or_else(|| {
            for raw_line in node.raw.lines().take(12) {
                let t = raw_line.trim();
                if t.starts_with('@') || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') {
                    continue;
                }
                for kw in ["class ", "interface ", "record ", "enum "] {
                    if let Some(pos) = t.find(kw) {
                        let before_ok = pos == 0
                            || !t.as_bytes()[pos - 1].is_ascii_alphanumeric()
                                && t.as_bytes()[pos - 1] != b'_';
                        if before_ok {
                            let name = t[pos + kw.len()..]
                                .trim_start()
                                .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
                                .next()
                                .unwrap_or("");
                            if !name.is_empty() {
                                return Some(name.to_string());
                            }
                        }
                    }
                }
            }
            None
        });
    }
    for ch in &node.children {
        if let Some(inner) = find_enclosing_java_class(ch, line) {
            return Some(inner);
        }
    }
    best
}

fn collect_python_exc_init_fields(
    node: &AstNode,
    out: &mut BTreeMap<String, Vec<(usize, String)>>,
) {
    let header = node.raw.lines().next().unwrap_or("").trim();
    if let Some(rest) = header.strip_prefix("class ") {
        let rest = rest.trim_start();
        if let Some(open) = rest.find('(') {
            if let Some(close) = rest[open + 1..].find(')') {
                let cls_name = rest[..open].trim();
                let bases = rest[open + 1..open + 1 + close].to_ascii_lowercase();
                if !cls_name.is_empty()
                    && (bases.contains("exception")
                        || bases.contains("error")
                        || bases.contains("warning"))
                {
                    if let Some(mappings) = find_python_init_field_mappings(node) {
                        if !mappings.is_empty() {
                            out.insert(cls_name.to_ascii_lowercase(), mappings);
                        }
                    }
                }
            }
        }
    }
    for ch in &node.children {
        collect_python_exc_init_fields(ch, out);
    }
}

fn find_python_init_field_mappings(class_node: &AstNode) -> Option<Vec<(usize, String)>> {
    for ch in &class_node.children {
        let line0 = ch.raw.lines().next().unwrap_or("").trim();
        if let Some(after_def) = line0.strip_prefix("def ") {
            let fn_name = after_def
                .split('(')
                .next()
                .unwrap_or("")
                .trim();
            if fn_name == "__init__" {
                let open = after_def.find('(')?;
                let close = after_def[open + 1..].find(')')?;
                let params_raw = &after_def[open + 1..open + 1 + close];
                let clean_params: Vec<String> = params_raw
                    .split(',')
                    .map(|p| clean_parameter_name(p.trim()))
                    .filter(|s| !s.is_empty())
                    .collect();
                let param_start =
                    usize::from(clean_params.first().is_some_and(|p| p == "self"));
                let mut mappings = Vec::new();
                for stmt_line in ch.raw.lines().skip(1) {
                    let s = stmt_line.trim();
                    if let Some((lhs, rhs)) = s.split_once('=') {
                        if rhs.starts_with('=') || lhs.ends_with(['!', '<', '>']) {
                            continue;
                        }
                        if let Some(attr) = lhs.trim().strip_prefix("self.") {
                            let attr = attr.split(':').next().unwrap_or(attr).trim();
                            let rhs_var = rhs.trim();
                            if !attr.is_empty() && !attr.contains('.') {
                                if let Some(pos) = clean_params[param_start..]
                                    .iter()
                                    .position(|p| p == rhs_var)
                                {
                                    mappings.push((pos, attr.to_string()));
                                }
                            }
                        }
                    }
                }
                return Some(mappings);
            }
        }
        if let Some(found) = find_python_init_field_mappings(ch) {
            return Some(found);
        }
    }
    None
}

fn extract_direct_subtypes_from_ast(
    ast: &AstNode,
    language: &str,
    cha: &ChaTable,
    out: &mut BTreeSet<(String, String)>,
) {
    // Include everything from fast string-based Java CHA (class Foo extends Bar implements Baz)
    if language == "java" {
        for iface_line in ast.raw.lines() {
            let l = iface_line.trim();
            if l.contains("class ") || l.contains("interface ") || l.contains("record ") {
                if let Some(after_class) = l
                    .split("class ")
                    .nth(1)
                    .or_else(|| l.split("interface ").nth(1))
                {
                    let cls_name = after_class
                        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
                        .find(|s| !s.is_empty())
                        .unwrap_or("");
                    if !cls_name.is_empty() {
                        for p in cha.sorted_parents(cls_name) {
                            out.insert((p, cls_name.to_string()));
                        }
                    }
                }
            }
        }
    } else if language == "python" {
        extract_py_subtypes_rec(ast, out);
    }
}

fn extract_py_subtypes_rec(node: &AstNode, out: &mut BTreeSet<(String, String)>) {
    if matches!(&node.kind, NodeKind::Unknown(t) if t == "class_definition") {
        let mut cls_name = String::new();
        for ch in &node.children {
            if matches!(ch.kind, NodeKind::Identifier) && cls_name.is_empty() {
                cls_name = ch.raw.trim().to_string();
            } else if matches!(&ch.kind, NodeKind::Unknown(t) if t == "argument_list")
                && !cls_name.is_empty()
            {
                for base in &ch.children {
                    let b = base.raw.trim();
                    if !b.is_empty() && b != "object" && b != "ABC" {
                        out.insert((b.to_string(), cls_name.clone()));
                    }
                }
            }
        }
    }
    for ch in &node.children {
        extract_py_subtypes_rec(ch, out);
    }
}

struct ParsedFnBody {
    params: Vec<String>,
    body: Vec<NormalizedNode>,
}

type FnAstPathIndex = BTreeMap<String, Vec<(usize, Vec<usize>)>>;

struct ParsedFileData {
    ast: AstNode,
    fn_ast_paths: FnAstPathIndex,
    exc_init_fields: BTreeMap<String, Vec<(usize, String)>>,
    const_maps: BTreeSet<String>,
    field_types: BTreeMap<String, String>,
    import_hints: Vec<String>,
    bodies: BTreeMap<String, ParsedFnBody>,
}

fn index_fn_ast_paths(root: &AstNode) -> FnAstPathIndex {
    fn rec(
        node: &AstNode,
        cur_path: &mut Vec<usize>,
        out: &mut FnAstPathIndex,
    ) {
        if matches!(
            &node.kind,
            NodeKind::Unknown(t)
                if matches!(
                    t.as_str(),
                    "function_definition" | "method_declaration" | "constructor_declaration"
                )
        ) {
            for ch in &node.children {
                if matches!(ch.kind, NodeKind::Identifier) {
                    let name = ch.raw.trim();
                    if !name.is_empty() {
                        out.entry(name.to_string())
                            .or_default()
                            .push((node.span.start_line, cur_path.clone()));
                        break;
                    }
                }
            }
        }
        for (i, child) in node.children.iter().enumerate() {
            cur_path.push(i);
            rec(child, cur_path, out);
            cur_path.pop();
        }
    }
    let mut out = BTreeMap::new();
    let mut path = Vec::with_capacity(8);
    rec(root, &mut path, &mut out);
    out
}

fn lookup_fn_ast<'a>(
    root: &'a AstNode,
    index: &FnAstPathIndex,
    fn_name: &str,
    target_line: u32,
) -> Option<&'a AstNode> {
    let entries = index.get(fn_name)?;
    let target = target_line as usize;
    let (_, best_path) = entries
        .iter()
        .min_by_key(|(line, _)| line.abs_diff(target))?;
    let mut cur = root;
    for &idx in best_path {
        cur = cur.children.get(idx)?;
    }
    Some(cur)
}

fn extract_java_field_types(code: &str, language: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if language != "java" {
        return out;
    }
    for raw_line in code.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if !line.ends_with(';') || (line.contains('(') && !line.contains("= new ") && !line.contains("=new ")) {
            continue;
        }
        let is_field = line.starts_with("private ")
            || line.starts_with("protected ")
            || line.starts_with("public ")
            || line.starts_with("final ")
            || line.starts_with("static ");
        if !is_field {
            continue;
        }
        let lhs = line.split('=').next().unwrap_or(line).trim_end_matches(';').trim();
        let toks: Vec<&str> = lhs
            .split_whitespace()
            .filter(|t| {
                !matches!(
                    *t,
                    "private" | "protected" | "public" | "static" | "final" | "volatile" | "transient"
                )
            })
            .collect();
        if toks.len() == 2 {
            let raw_ty = toks[0].split('<').next().unwrap_or(toks[0]);
            let ty_short = raw_ty.rsplit('.').next().unwrap_or(raw_ty).trim();
            let field_name = toks[1].trim();
            if !ty_short.is_empty()
                && ty_short.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && !field_name.is_empty()
                && field_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                out.insert(field_name.to_string(), ty_short.to_ascii_lowercase());
            }
        }
    }
    out
}

/// Sound fast byte pre-filter: returns `false` only for empty, whitespace-only,
/// or comment-only files that cannot declare imports, classes, functions, assignments, or calls.
/// Never skips any file containing code tokens so zero findings can ever be missed.
pub fn file_needs_ast_parse(code: &str, language: &str) -> bool {
    let is_py = language.eq_ignore_ascii_case("python");
    let mut in_block_comment = false;
    for raw_line in code.lines() {
        let t = raw_line.trim();
        if t.is_empty() {
            continue;
        }
        if is_py {
            if t.starts_with('#') {
                continue;
            }
            if t.starts_with("\"\"\"") || t.starts_with("'''") {
                // Single-line standalone docstring literal
                let q = &t[..3];
                if t.len() >= 6 && t.ends_with(q) {
                    continue;
                }
                return true;
            }
            return true;
        } else {
            if in_block_comment {
                if let Some(end) = t.find("*/") {
                    in_block_comment = false;
                    if !t[end + 2..].trim().is_empty() {
                        return true;
                    }
                }
                continue;
            }
            if t.starts_with("//") {
                continue;
            }
            if let Some(after) = t.strip_prefix("/*") {
                if let Some(end) = after.find("*/") {
                    if !after[end + 2..].trim().is_empty() {
                        return true;
                    }
                } else {
                    in_block_comment = true;
                }
                continue;
            }
            return true;
        }
    }
    false
}

fn parse_single_file_data(
    f: &IntelSourceFile,
    cfg: &IntelConfig,
    pre_parsed: Option<&(AstNode, NormalizedNode)>,
) -> Option<(CachedFileMeta, ParsedFileData)> {
    let owned_ast: AstNode;
    let owned_norm: NormalizedNode;
    let (ast, normalized): (&AstNode, &NormalizedNode) = if let Some((pa, pn)) = pre_parsed {
        (pa, pn)
    } else {
        owned_ast = UnifiedParser::parse(&f.code, &f.language).ok()?;
        let mut norm = Normalizer::new();
        owned_norm = norm.normalize(&owned_ast, &f.language);
        (&owned_ast, &owned_norm)
    };
    let const_maps = extract_const_literal_maps_from_ast(ast);
    let field_types = extract_java_field_types(&f.code, &f.language);
    let mut ast_gaps = Vec::new();
    let mut seen_ast = BTreeSet::new();
    collect_ast_unknown_gaps(ast, &f.file_path, &mut ast_gaps, &mut seen_ast);

    let cached_gaps: Vec<CachedGapEvent> = ast_gaps
        .into_iter()
        .map(|g| CachedGapEvent {
            symbol: g.symbol,
            file_path: g.file_path,
            line: g.line,
            assumption: g.assumption,
            sink_reachable: g.sink_reachable,
            tainted: g.tainted,
        })
        .collect();

    let mut file_fns = Vec::new();
    let mut top_stmts = Vec::new();
    extract_functions_from_normalized(
        normalized,
        &f.file_path,
        &f.language,
        &mut file_fns,
        &mut top_stmts,
    );

    struct PreUnit {
        fn_name: String,
        enclosing_type: Option<String>,
        fn_start_line: u32,
        params: Vec<String>,
        body: Vec<NormalizedNode>,
    }

    let mut pre_units: Vec<PreUnit> = file_fns
        .into_iter()
        .map(|ef| {
            let fn_start_line = ef.body.first().map(|n| n.span.start_line as u32).unwrap_or(0);
            let enclosing_type = ef.enclosing_type.or_else(|| {
                if fn_start_line > 0 {
                    match f.language.as_str() {
                        "python" => find_enclosing_python_class(ast, fn_start_line),
                        "java" => find_enclosing_java_class(ast, fn_start_line),
                        _ => None,
                    }
                } else {
                    None
                }
            });
            PreUnit {
                fn_name: ef.name,
                enclosing_type,
                fn_start_line,
                params: ef.params,
                body: ef.body,
            }
        })
        .collect();
    if !top_stmts.is_empty() {
        let fn_start_line = top_stmts.first().map(|n| n.span.start_line as u32).unwrap_or(0);
        pre_units.push(PreUnit {
            fn_name: "<module>".to_string(),
            enclosing_type: None,
            fn_start_line,
            params: Vec::new(),
            body: top_stmts,
        });
    }

    pre_units.sort_by(|a, b| {
        a.enclosing_type
            .cmp(&b.enclosing_type)
            .then_with(|| a.fn_name.cmp(&b.fn_name))
            .then_with(|| a.params.cmp(&b.params))
    });

    let mut fn_key_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut fn_metas: Vec<CachedFnParseMeta> = Vec::with_capacity(pre_units.len());
    let mut bodies: BTreeMap<String, ParsedFnBody> = BTreeMap::new();

    for pu in pre_units {
        let enc_prefix = pu
            .enclosing_type
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| format!("{s}."))
            .unwrap_or_default();
        let base_fn_key = format!(
            "{}::{}{}",
            f.file_path.replace('\\', "/"),
            enc_prefix,
            pu.fn_name
        );
        let occ = fn_key_counts.entry(base_fn_key.clone()).or_insert(0);
        let fn_key = if *occ == 0 {
            base_fn_key
        } else {
            format!("{base_fn_key}#{}", *occ)
        };
        *occ += 1;

        let alpha_ir_hash = hash_alpha_normalized_function(
            &pu.fn_name,
            &pu.params,
            &pu.body,
            &f.language,
            cfg.mutation_mode,
        );
        let mut callee_set = BTreeSet::new();
        collect_callees_from_nodes(&pu.body, &mut callee_set);
        let callee_names: Vec<String> = callee_set.into_iter().collect();

        let mut env_subjects = BTreeSet::new();
        env_subjects.insert((EnvQueryKind::ResolveImport, f.file_path.clone()));
        if f.language == "java" {
            for cname in &callee_names {
                if let Some((recv, _)) = cname.split_once('.') {
                    env_subjects.insert((EnvQueryKind::SubtypesOf, recv.to_string()));
                }
            }
        }

        fn_metas.push(CachedFnParseMeta {
            fn_key: fn_key.clone(),
            fn_name: pu.fn_name,
            enclosing_type: pu.enclosing_type,
            fn_start_line: pu.fn_start_line,
            params: pu.params.clone(),
            alpha_ir_hash,
            callee_names,
            env_query_subjects: env_subjects.into_iter().collect(),
        });
        bodies.insert(
            fn_key,
            ParsedFnBody {
                params: pu.params,
                body: pu.body,
            },
        );
    }

    // Per-file single-pass symbol/hierarchy extraction (only executes on cache miss / modified files!)
    let mut prog = Program::new();
    let mut gst = GlobalSymbolTable::new();
    let mut cha = ChaTable::new();
    if f.language == "java" {
        cha.build_from_code(&f.code);
    }
    let _ = gst.load_file(&mut prog, &f.code, &f.file_path, &f.language);
    let imports = gst.sorted_import_targets(&f.file_path);
    let mut direct_subtypes = BTreeSet::new();
    extract_direct_subtypes_from_ast(ast, &f.language, &cha, &mut direct_subtypes);
    drop(prog);

    let meta = CachedFileMeta {
        file_blake3: hash_file_source(&f.language, &f.code),
        language: f.language.clone(),
        functions: fn_metas,
        ast_gaps: cached_gaps,
        imports,
        direct_subtypes: direct_subtypes.into_iter().collect(),
        di_bindings: Vec::new(),
    };

    let import_hints = extract_import_hints(&f.code, &f.language);
    let fn_ast_paths = index_fn_ast_paths(ast);
    let mut exc_init_fields = BTreeMap::new();
    if f.language == "python" {
        collect_python_exc_init_fields(ast, &mut exc_init_fields);
    }
    Some((
        meta,
        ParsedFileData {
            ast: ast.clone(),
            fn_ast_paths,
            exc_init_fields,
            const_maps,
            field_types,
            import_hints,
            bodies,
        },
    ))
}

/// Fail-open entrypoint: executes `tf-intel` alongside classic findings.
/// Never suppresses classic findings and never panics on store/parse errors.
pub fn run_intelligence_pass(
    files: &[IntelSourceFile],
    classic_findings: &[Finding],
    registry: Option<&ActiveModelRegistry>,
    cfg: &IntelConfig,
) -> IntelRunResult {
    run_intelligence_pass_with_store(files, classic_findings, registry, cfg, None)
}

/// Same as `run_intelligence_pass`, reusing a caller-provided persistent `SummaryStore`
/// (e.g. `RedbSummaryStore` kept resident by `taintflow-cli daemon`).
pub fn run_intelligence_pass_with_store(
    files: &[IntelSourceFile],
    classic_findings: &[Finding],
    registry: Option<&ActiveModelRegistry>,
    cfg: &IntelConfig,
    preopened_store: Option<&dyn SummaryStore>,
) -> IntelRunResult {
    run_intelligence_pass_with_store_and_parsed(
        files,
        classic_findings,
        registry,
        cfg,
        preopened_store,
        None,
    )
}

/// Same as `run_intelligence_pass_with_store`, additionally reusing already-parsed
/// `(AstNode, NormalizedNode)` trees from the caller's single-pass parse stage.
pub fn run_intelligence_pass_with_store_and_parsed(
    files: &[IntelSourceFile],
    classic_findings: &[Finding],
    registry: Option<&ActiveModelRegistry>,
    cfg: &IntelConfig,
    preopened_store: Option<&dyn SummaryStore>,
    pre_parsed: Option<&BTreeMap<String, (AstNode, NormalizedNode)>>,
) -> IntelRunResult {
    let total_start = Instant::now();

    let effective_ws_root = cfg.workspace_root.clone().or_else(|| {
        cfg.cache_dir
            .as_deref()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .map(PathBuf::from)
    });
    let model_packs = ModelPackStore::load_layered(
        effective_ws_root.as_deref(),
        &cfg.model_pack_paths,
    );
    let epoch_hash = build_epoch_hash(registry, &model_packs, cfg);
    let redb_owned: Option<RedbSummaryStore> = if cfg.no_cache || preopened_store.is_some() {
        None
    } else {
        let default_path = PathBuf::from(".taintflow").join("cache.redb");
        let path = cfg.cache_dir.as_deref().unwrap_or(&default_path);
        match RedbSummaryStore::open_or_recover(path) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "[taintflow-intel] warning: unable to open cache {:?}: {}; falling back to ephemeral mode",
                    path, err
                );
                None
            }
        }
    };
    let mem_fallback = InMemorySummaryStore::new();
    let store_ref: &dyn SummaryStore = match preopened_store {
        Some(ext) => ext,
        None => match &redb_owned {
            Some(r) => r,
            None => &mem_fallback,
        },
    };

    let preloaded_index: Option<ProjectIndexSnapshot> = if cfg.no_cache {
        None
    } else {
        store_ref.load_index(epoch_hash).ok().flatten()
    };

    // Step 1: Hash source files with BLAKE3; skip Tree-sitter parsing, Normalizer, gst, and cha
    // completely for every unchanged file matching `preloaded_index.files`.
    let parse_start = Instant::now();
    let mut sorted_files: Vec<&IntelSourceFile> = files.iter().collect();
    sorted_files.sort_by(|a, b| a.file_path.cmp(&b.file_path));

    let source_by_path: BTreeMap<String, &IntelSourceFile> = sorted_files
        .iter()
        .map(|f| (f.file_path.clone(), *f))
        .collect();

    let mut next_files: BTreeMap<String, CachedFileMeta> = BTreeMap::new();
    let parsed_files_ephemeral: RefCell<BTreeMap<String, ParsedFileData>> =
        RefCell::new(BTreeMap::new());
    let inferred_collector: RefCell<Vec<InferredApiDecision>> = RefCell::new(Vec::new());
    let mut ledger = GapLedger::new();

    let mut miss_files: Vec<&IntelSourceFile> = Vec::new();
    for f in &sorted_files {
        let file_hash = hash_file_source(&f.language, &f.code);
        let cache_hit_file = preloaded_index
            .as_ref()
            .and_then(|idx| idx.files.get(&f.file_path))
            .filter(|meta| meta.file_blake3 == file_hash && meta.language == f.language)
            .cloned();

        if let Some(meta) = cache_hit_file {
            for g in &meta.ast_gaps {
                ledger.extend([GapRecord {
                    kind: GapKind::UnhandledAstNode,
                    symbol: g.symbol.clone(),
                    file_path: g.file_path.clone(),
                    line: g.line,
                    assumption: g.assumption.clone(),
                    sink_reachable: g.sink_reachable,
                    tainted: g.tainted,
                }]);
            }
            next_files.insert(f.file_path.clone(), meta);
        } else if !file_needs_ast_parse(&f.code, &f.language) {
            // Fast byte pre-filter: cache empty/comment-only stub as clean without running tree-sitter.
            next_files.insert(
                f.file_path.clone(),
                CachedFileMeta {
                    file_blake3: file_hash,
                    language: f.language.clone(),
                    functions: Vec::new(),
                    ast_gaps: Vec::new(),
                    imports: Vec::new(),
                    direct_subtypes: Vec::new(),
                    di_bindings: Vec::new(),
                },
            );
        } else {
            miss_files.push(*f);
        }
    }

    // Lock-free parallel parsing via rayon + thread-local tree-sitter parsers; deterministic merge.
    let mut intel_failed_files: BTreeSet<String> = BTreeSet::new();
    if !miss_files.is_empty() {
        let parsed_miss: Vec<(String, Option<(CachedFileMeta, ParsedFileData)>)> = {
            use rayon::prelude::*;
            miss_files
                .par_iter()
                .map(|f| {
                    let res =
                        parse_single_file_data(f, cfg, pre_parsed.and_then(|m| m.get(&f.file_path)));
                    (f.file_path.clone(), res)
                })
                .collect()
        };
        for (path, res) in parsed_miss {
            if let Some((meta, pdata)) = res {
                for g in &meta.ast_gaps {
                    ledger.extend([GapRecord {
                        kind: GapKind::UnhandledAstNode,
                        symbol: g.symbol.clone(),
                        file_path: g.file_path.clone(),
                        line: g.line,
                        assumption: g.assumption.clone(),
                        sink_reachable: g.sink_reachable,
                        tainted: g.tainted,
                    }]);
                }
                parsed_files_ephemeral.borrow_mut().insert(path.clone(), pdata);
                next_files.insert(path, meta);
            } else {
                intel_failed_files.insert(path);
            }
        }
    }

    let merged_env = MergedEnvFacts::from_file_metas(&next_files);
    let intel_ok_files: BTreeSet<String> = next_files.keys().cloned().collect();

    // Flatten deterministic function descriptors across sorted files
    struct FnUnitDescriptor {
        fn_id: FnId,
        fn_key: String,
        fn_name: String,
        enclosing_type: Option<String>,
        file_path: String,
        fn_start_line: u32,
        language: String,
        params: Vec<String>,
        alpha_ir_hash: CanonicalIrHash,
        callee_names: Vec<String>,
        env_queries: Vec<RecordedEnvQuery>,
    }

    let mut units: Vec<FnUnitDescriptor> = Vec::new();
    let mut name_to_fn_ids: BTreeMap<String, Vec<FnId>> = BTreeMap::new();

    for (path, meta) in &next_files {
        for fm in &meta.functions {
            let fn_id = FnId(units.len() as u32);
            let mut env_queries: Vec<RecordedEnvQuery> = fm
                .env_query_subjects
                .iter()
                .map(|(kind, subj)| {
                    let placeholder = RecordedEnvQuery::from_strings(*kind, subj, &[]);
                    let digest = merged_env.eval_query(&placeholder);
                    RecordedEnvQuery {
                        kind: *kind,
                        subject: subj.clone(),
                        result_hash: digest,
                    }
                })
                .collect();
            env_queries.sort();
            env_queries.dedup();

            name_to_fn_ids
                .entry(fm.fn_name.to_ascii_lowercase())
                .or_default()
                .push(fn_id);

            units.push(FnUnitDescriptor {
                fn_id,
                fn_key: fm.fn_key.clone(),
                fn_name: fm.fn_name.clone(),
                enclosing_type: fm.enclosing_type.clone(),
                file_path: path.clone(),
                fn_start_line: fm.fn_start_line,
                language: meta.language.clone(),
                params: fm.params.clone(),
                alpha_ir_hash: fm.alpha_ir_hash,
                callee_names: fm.callee_names.clone(),
                env_queries,
            });
        }
    }

    let model_digests = build_model_digests(registry);
    let mut fn_inputs: Vec<IncrementalFnInput> = Vec::with_capacity(units.len());
    let mut unit_by_id: BTreeMap<FnId, &FnUnitDescriptor> = BTreeMap::new();

    for u in &units {
        unit_by_id.insert(u.fn_id, u);
        let mut callees = BTreeSet::new();
        for cname in &u.callee_names {
            if let Some(ids) = name_to_fn_ids.get(cname) {
                for &cid in ids {
                    callees.insert(cid);
                }
            }
        }
        fn_inputs.push(IncrementalFnInput {
            fn_id: u.fn_id,
            fn_key: u.fn_key.clone(),
            alpha_ir_hash: u.alpha_ir_hash,
            callees: callees.into_iter().collect(),
            env_queries: u.env_queries.clone(),
            model_hashes: model_digests.clone(),
        });
    }
    let parse_lower_ms = parse_start.elapsed().as_millis() as u64;

    // Identify functions called within the scanned workspace vs uncalled public boundary entrypoints
    let mut called_fn_ids: BTreeSet<FnId> = BTreeSet::new();
    for inp in &fn_inputs {
        for &cid in &inp.callees {
            if cid != inp.fn_id {
                called_fn_ids.insert(cid);
            }
        }
    }
    let mut boundary_params_by_fn: BTreeMap<FnId, BTreeSet<u16>> = BTreeMap::new();
    for u in &units {
        if !called_fn_ids.contains(&u.fn_id) && is_public_boundary_fn(&u.fn_name, &u.language) {
            let allowed: BTreeSet<u16> = u
                .params
                .iter()
                .enumerate()
                .filter_map(|(idx, raw_p)| {
                    if is_untrusted_boundary_param(raw_p, &u.language, &model_packs) {
                        Some(idx as u16)
                    } else {
                        None
                    }
                })
                .collect();
            if !allowed.is_empty() {
                boundary_params_by_fn.insert(u.fn_id, allowed);
            }
        }
    }

    // Step 2: Run SCC incremental driver + lazy on-demand parse ONLY for dirty/missing files
    let solve_start = Instant::now();
    let ensure_file_parsed = |file_path: &str| {
        if parsed_files_ephemeral.borrow().contains_key(file_path) {
            return;
        }
        if let Some(src_file) = source_by_path.get(file_path) {
            if let Some((_, pdata)) = parse_single_file_data(
                src_file,
                cfg,
                pre_parsed.and_then(|m| m.get(&src_file.file_path)),
            ) {
                parsed_files_ephemeral
                    .borrow_mut()
                    .insert(file_path.to_string(), pdata);
            }
        }
    };

    let inc_out = run_incremental_with_files(
        if cfg.no_cache { None } else { Some(store_ref) },
        epoch_hash,
        preloaded_index,
        next_files,
        &fn_inputs,
        cfg.cache_audit_rate,
        |q| merged_env.eval_query(q),
        |fn_id, existing_summaries| {
            let unit = unit_by_id[&fn_id];
            ensure_file_parsed(&unit.file_path);
            let mut callee_map: BTreeMap<String, tf_summary::FunctionSummary> = BTreeMap::new();
            let mut callee_scores: BTreeMap<String, (u8, bool)> = BTreeMap::new();
            let rank_summary = |s: &tf_summary::FunctionSummary| -> (u8, bool) {
                let same_file = s.file_path == unit.file_path;
                let same_class = same_file
                    && unit.enclosing_type.is_some()
                    && s.enclosing_type == unit.enclosing_type;
                let scope_rank = if same_class {
                    3
                } else if same_file {
                    2
                } else {
                    1
                };
                (scope_rank, !s.edges.is_empty())
            };
            // O(callees) summary map construction via `name_to_fn_ids` (avoids O(N^2) workspace scan!)
            let mut candidate_ids: BTreeSet<FnId> = BTreeSet::new();
            for cname in &unit.callee_names {
                let tail = cname.rsplit('.').next().unwrap_or(cname.as_str());
                if let Some(ids) = name_to_fn_ids.get(tail) {
                    for &cid in ids {
                        candidate_ids.insert(cid);
                    }
                }
                if tail != cname.as_str() {
                    if let Some(ids) = name_to_fn_ids.get(cname) {
                        for &cid in ids {
                            candidate_ids.insert(cid);
                        }
                    }
                }
            }
            for cid in candidate_ids {
                let Some(s) = existing_summaries.get(&cid) else {
                    continue;
                };
                let m_lower = s.fn_name.to_ascii_lowercase();
                let cand_rank = rank_summary(s);
                let should_insert_bare = match callee_scores.get(&m_lower) {
                    None => true,
                    Some(&prev_rank) => cand_rank > prev_rank,
                };
                if should_insert_bare {
                    callee_scores.insert(m_lower.clone(), cand_rank);
                    callee_map.insert(m_lower.clone(), s.clone());
                }
                if let Some(ty) = &s.enclosing_type {
                    let ty_low = ty.to_ascii_lowercase();
                    let full_key = format!("{ty_low}.{m_lower}");
                    let should_insert_full = match callee_scores.get(&full_key) {
                        None => true,
                        Some(&prev_rank) => cand_rank > prev_rank,
                    };
                    if should_insert_full {
                        callee_scores.insert(full_key.clone(), cand_rank);
                        callee_map.insert(full_key, s.clone());
                    }
                    if let Some(short_ty) = ty_low.rsplit('.').next() {
                        if short_ty != ty_low {
                            let short_key = format!("{short_ty}.{m_lower}");
                            let should_insert_short = match callee_scores.get(&short_key) {
                                None => true,
                                Some(&prev_rank) => cand_rank > prev_rank,
                            };
                            if should_insert_short {
                                callee_scores.insert(short_key.clone(), cand_rank);
                                callee_map.insert(short_key, s.clone());
                            }
                        }
                    }
                }
            }
            let pf_guard = parsed_files_ephemeral.borrow();
            let pf = pf_guard.get(&unit.file_path);
            let fn_ast = pf.and_then(|d| {
                lookup_fn_ast(&d.ast, &d.fn_ast_paths, &unit.fn_name, unit.fn_start_line)
            });
            let (params_slice, body_slice): (&[String], &[NormalizedNode]) = pf
                .and_then(|d| d.bodies.get(&unit.fn_key))
                .map(|b| (b.params.as_slice(), b.body.as_slice()))
                .unwrap_or((&unit.params, &[]));
            let exc_init_ref = pf
                .map(|d| &d.exc_init_fields)
                .filter(|m| !m.is_empty());
            let ctx = SummarizerContext {
                language: &unit.language,
                file_path: &unit.file_path,
                mutation_mode: cfg.mutation_mode,
                model_registry: registry,
                callee_summaries: &callee_map,
                external_models_allowlisted: cfg.allowlisted_models,
                fn_ast,
                file_const_maps: pf.map(|d| &d.const_maps),
                exc_init_fields: exc_init_ref,
                model_packs: Some(&model_packs),
                class_field_types: pf.map(|d| &d.field_types),
                enable_semantic_infer: cfg.enable_semantic_infer,
                import_hints: pf.map(|d| d.import_hints.as_slice()),
                inferred_collector: Some(&inferred_collector),
            };
            summarize_function(
                &unit.fn_name,
                unit.enclosing_type.clone(),
                params_slice,
                body_slice,
                &ctx,
            )
        },
        |fn_id, sum, existing_summaries| {
            let has_sink = sum
                .edges
                .iter()
                .any(|e| matches!(e.to, PortKind::Sink { .. }));
            if !has_sink {
                return Vec::new();
            }
            let unit = unit_by_id[&fn_id];
            ensure_file_parsed(&unit.file_path);
            let pf_guard = parsed_files_ephemeral.borrow();
            let Some(pf) = pf_guard.get(&unit.file_path) else {
                return Vec::new();
            };
            let Some(fbody) = pf.bodies.get(&unit.fn_key) else {
                return Vec::new();
            };
            let fn_ast = lookup_fn_ast(&pf.ast, &pf.fn_ast_paths, &unit.fn_name, unit.fn_start_line);
            let mut pre_normalized_vars = std::collections::BTreeSet::new();
            if unit.language == "java" {
                fn body_returns_normalized(stmts: &[NormalizedNode]) -> bool {
                    for s in stmts {
                        match &s.kind {
                            NormalizedKind::Return(inner) => {
                                let il = inner.raw.to_ascii_lowercase();
                                let sl = s.raw.to_ascii_lowercase();
                                if il.contains(".normalize(")
                                    || il.contains(".torealpath(")
                                    || il.contains(".getcanonicalpath(")
                                    || sl.contains(".normalize(")
                                    || sl.contains(".torealpath(")
                                    || sl.contains(".getcanonicalpath(")
                                {
                                    return true;
                                }
                            }
                            NormalizedKind::Block(c) => {
                                if body_returns_normalized(c) {
                                    return true;
                                }
                            }
                            _ => {
                                let sl = s.raw.to_ascii_lowercase();
                                if sl.contains("return ")
                                    && (sl.contains(".normalize(")
                                        || sl.contains(".torealpath(")
                                        || sl.contains(".getcanonicalpath("))
                                {
                                    return true;
                                }
                            }
                        }
                    }
                    false
                }
                let mut norm_return_methods = std::collections::BTreeSet::new();
                for (h_key, h_body) in &pf.bodies {
                    let h_fn_short = h_key
                        .split("::")
                        .nth(1)
                        .unwrap_or("")
                        .split('#')
                        .next()
                        .unwrap_or("")
                        .rsplit('.')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if body_returns_normalized(&h_body.body) && !h_fn_short.is_empty() {
                        norm_return_methods.insert(h_fn_short);
                    }
                }
                if !norm_return_methods.is_empty() {
                    fn collect_norm_assigns(
                        stmts: &[NormalizedNode],
                        norm_methods: &std::collections::BTreeSet<String>,
                        out: &mut std::collections::BTreeSet<String>,
                    ) {
                        for s in stmts {
                            match &s.kind {
                                NormalizedKind::Assignment { lhs, rhs } => {
                                    let method_opt = match &rhs.kind {
                                        NormalizedKind::Call { callee, .. } => Some(
                                            callee
                                                .rsplit('.')
                                                .next()
                                                .unwrap_or(callee)
                                                .trim()
                                                .to_ascii_lowercase(),
                                        ),
                                        _ => rhs
                                            .raw
                                            .split('(')
                                            .next()
                                            .map(|before| {
                                                before
                                                    .rsplit('.')
                                                    .next()
                                                    .unwrap_or(before)
                                                    .trim()
                                                    .to_ascii_lowercase()
                                            }),
                                    };
                                    if method_opt
                                        .as_deref()
                                        .is_some_and(|m| norm_methods.contains(m))
                                    {
                                        let lv = match &lhs.kind {
                                            NormalizedKind::Identifier(id) => id.trim(),
                                            _ => lhs
                                                .raw
                                                .split_whitespace()
                                                .last()
                                                .unwrap_or("")
                                                .trim(),
                                        };
                                        if !lv.is_empty() {
                                            out.insert(lv.to_string());
                                        }
                                    }
                                }
                                NormalizedKind::Block(c) => {
                                    collect_norm_assigns(c, norm_methods, out);
                                }
                                NormalizedKind::If {
                                    consequent,
                                    alternate,
                                    ..
                                } => {
                                    collect_norm_assigns(
                                        std::slice::from_ref(consequent.as_ref()),
                                        norm_methods,
                                        out,
                                    );
                                    if let Some(a) = alternate {
                                        collect_norm_assigns(
                                            std::slice::from_ref(a.as_ref()),
                                            norm_methods,
                                            out,
                                        );
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    collect_norm_assigns(&fbody.body, &norm_return_methods, &mut pre_normalized_vars);
                }
            }
            let mut guard_collector = GuardCollector::analyze_body_with_context(
                &unit.language,
                &fbody.body,
                fn_ast,
                &pre_normalized_vars,
                Some(&pf.ast),
            );

            // Merge 1-hop same-file helper guards (e.g. `_strip_traversal_tokens`, `_looks_safe_arg`, `hasBasicSqlMetaChars`)
            let mut call_sites = Vec::new();
            collect_call_sites_from_body(&fbody.body, &mut call_sites);
            for (h_callee, h_args, h_line) in call_sites {
                let method_name = h_callee.rsplit('.').next().unwrap_or(&h_callee).trim();
                for (h_key, h_body) in &pf.bodies {
                    if h_key == &unit.fn_key {
                        continue;
                    }
                    let h_fn_short = h_key
                        .split("::")
                        .nth(1)
                        .unwrap_or("")
                        .rsplit('.')
                        .next()
                        .unwrap_or("");
                    if h_fn_short.eq_ignore_ascii_case(method_name) {
                        let h_start = h_body
                            .body
                            .first()
                            .map(|n| n.span.start_line as u32)
                            .unwrap_or(0);
                        let h_ast = lookup_fn_ast(&pf.ast, &pf.fn_ast_paths, h_fn_short, h_start);
                        let helper_gc =
                            GuardCollector::analyze_body(&unit.language, &h_body.body, h_ast);
                        let cleaned_params: Vec<String> = h_body
                            .params
                            .iter()
                            .map(|p| clean_parameter_name(p))
                            .filter(|p| !p.is_empty() && p != "self" && p != "cls" && p != "this")
                            .collect();
                        guard_collector.merge_helper_guards(
                            &helper_gc,
                            &cleaned_params,
                            &h_args,
                            h_line,
                        );
                        break;
                    }
                }
            }

            let mut summary_by_name = BTreeMap::new();
            for s in existing_summaries.values() {
                let m_lower = s.fn_name.to_ascii_lowercase();
                summary_by_name.insert(m_lower.clone(), s.clone());
                if let Some(ty) = &s.enclosing_type {
                    summary_by_name.insert(format!("{}.{}", ty.to_ascii_lowercase(), m_lower), s.clone());
                }
            }
            let base_line = unit.fn_start_line;
            let mut verdicts_out = Vec::new();

            for edge in &sum.edges {
                let is_source_or_param = match &edge.from {
                    PortKind::Source { .. } => true,
                    PortKind::Param { idx, .. } => unit
                        .params
                        .get(usize::from(*idx))
                        .is_some_and(|raw_p| {
                            is_untrusted_boundary_param(raw_p, &unit.language, &model_packs)
                        }),
                    _ => false,
                };
                if !is_source_or_param {
                    continue;
                }
                if let PortKind::Sink {
                    cwe_mask,
                    line: rel_sink_line,
                    callee,
                } = &edge.to
                {
                    let abs_sink_line = base_line.saturating_add(*rel_sink_line);
                    let effective_mask = edge.transformer.apply(TaintMask::ALL).intersect(*cwe_mask);
                    for cwe in mask_to_cwes(effective_mask) {
                        let cwe_code = cwe_canonical_str(cwe).to_string();
                        let mut extra_steps = Vec::new();
                        let mut suppress_intel_finding = false;
                        let mut budget_exceeded = None;

                        match run_backward_field_slice(
                            &fbody.body,
                            &fbody.params,
                            abs_sink_line,
                            callee,
                            cwe,
                            &unit.language,
                            &unit.file_path,
                            cfg.mutation_mode,
                            &summary_by_name,
                            cfg.tier1_budget,
                        ) {
                            SliceOutcome::ProvenCleanField { .. } => {
                                suppress_intel_finding = true;
                            }
                            SliceOutcome::BudgetExceeded { edges_visited } => {
                                budget_exceeded = Some(edges_visited);
                            }
                            SliceOutcome::Confirmed { steps } => {
                                extra_steps.extend(steps);
                            }
                            SliceOutcome::NotApplicable => {}
                        }

                        if !suppress_intel_finding {
                            let args_only =
                                find_sink_call_args_raw(&fbody.body, abs_sink_line, callee)
                                    .unwrap_or_else(|| callee.clone());
                            let sink_args_raw = if let Some((recv, meth)) = callee.rsplit_once('.') {
                                let ml = meth.to_ascii_lowercase();
                                if matches!(
                                    ml.as_str(),
                                    "read_text"
                                        | "write_text"
                                        | "read_bytes"
                                        | "write_bytes"
                                        | "openconnection"
                                        | "openstream"
                                        | "readobject"
                                        | "readunshared"
                                        | "exists"
                                        | "isfile"
                                        | "isdirectory"
                                        | "delete"
                                        | "mkdir"
                                        | "mkdirs"
                                        | "createnewfile"
                                ) {
                                    format!("{recv} {args_only}")
                                } else {
                                    args_only
                                }
                            } else {
                                args_only
                            };
                            let verdicts =
                                guard_collector.evaluate_for_sink(&sink_args_raw, abs_sink_line, cwe);
                            let mut has_bypass = false;
                            let mut proven_safe_guard = false;
                            for v in verdicts {
                                match v {
                                    GuardVerdict::BypassPossible {
                                        line: gline,
                                        reason,
                                        bypass_payload,
                                        ..
                                    } => {
                                        has_bypass = true;
                                        let msg = format!(
                                            "Guard bypass witness: {reason} (payload: {bypass_payload})"
                                        );
                                        if !extra_steps.iter().any(|(_, m, _)| m == &msg) {
                                            extra_steps.push((gline, msg, TrustLevel::Proven));
                                        }
                                    }
                                    GuardVerdict::ProvenSafe {
                                        line: gline,
                                        reason,
                                        ..
                                    } => {
                                        proven_safe_guard = true;
                                        extra_steps.push((
                                            gline,
                                            format!("Proven guard: {reason}"),
                                            TrustLevel::Proven,
                                        ));
                                    }
                                }
                            }
                            if proven_safe_guard && !has_bypass {
                                suppress_intel_finding = true;
                            }
                        }

                        if suppress_intel_finding
                            || !extra_steps.is_empty()
                            || budget_exceeded.is_some()
                        {
                            verdicts_out.push(CachedSinkVerdict {
                                rel_sink_line: *rel_sink_line,
                                cwe_code,
                                sink_callee: callee.clone(),
                                suppress_intel_finding,
                                extra_steps,
                                budget_exceeded,
                            });
                        }
                    }
                }
            }
            verdicts_out
        },
    );
    let summary_solve_ms = solve_start.elapsed().as_millis() as u64;

    let fn_start_by_id: BTreeMap<FnId, u32> = units
        .iter()
        .map(|u| (u.fn_id, u.fn_start_line))
        .collect();

    // Step 3: Collect GapLedger events + emit verified FlowWitness findings purely from
    // cached/converged `inc_out.summaries` & `inc_out.sink_verdicts` (ZERO parsing needed!).
    let findings_start = Instant::now();
    let mut intel_findings: Vec<Finding> = Vec::new();
    let mut seen_intel_keys: BTreeSet<FindingKey> = BTreeSet::new();

    for (&fn_id, sum) in &inc_out.summaries {
        let base_line = fn_start_by_id.get(&fn_id).copied().unwrap_or(sum.fn_start_line);
        let has_sink = sum
            .edges
            .iter()
            .any(|e| matches!(e.to, PortKind::Sink { .. }));

        for ev in &sum.opacity_events {
            ledger.record_summary_event(&sum.file_path, has_sink, ev);
        }

        if !has_sink {
            continue;
        }

        let fn_verdicts = inc_out.sink_verdicts.get(&fn_id);

        for edge in &sum.edges {
            if let PortKind::Sink {
                cwe_mask,
                line,
                callee,
            } = &edge.to
            {
                let abs_sink_line = base_line.saturating_add(*line);
                let boundary_src_line: Option<(u32, String)> = match &edge.from {
                    PortKind::Source { line: src_line, .. } => Some((
                        base_line.saturating_add(*src_line),
                        format!("Source enters '{}'", sum.fn_name),
                    )),
                    PortKind::Param { idx, .. } => {
                        if boundary_params_by_fn
                            .get(&fn_id)
                            .is_some_and(|ps| ps.contains(idx))
                        {
                            let p_name = sum
                                .param_names
                                .get(usize::from(*idx))
                                .map(String::as_str)
                                .unwrap_or("param");
                            Some((
                                base_line.max(1),
                                format!(
                                    "Public boundary parameter '{}' enters '{}'",
                                    p_name, sum.fn_name
                                ),
                            ))
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some((abs_src_line, src_desc)) = boundary_src_line {
                    let effective_mask = edge.transformer.apply(TaintMask::ALL).intersect(*cwe_mask);
                    for cwe in mask_to_cwes(effective_mask) {
                        let mut cwe_str = cwe_canonical_str(cwe).to_string();
                        if cwe == CWE::CWE532 && taint::is_python_logging_callee(callee) {
                            if let PortKind::Param { idx, .. } = &edge.from {
                                let p_name = sum
                                    .param_names
                                    .get(usize::from(*idx))
                                    .map(String::as_str)
                                    .unwrap_or("");
                                if !taint::is_sensitive_credential_name(p_name) {
                                    let fn_crlf_sanitized = files
                                        .iter()
                                        .find(|f| f.file_path == sum.file_path)
                                        .is_some_and(|sf| {
                                            let start = base_line.saturating_sub(1) as usize;
                                            let end = (abs_sink_line as usize).saturating_add(1);
                                            let slice = sf
                                                .code
                                                .lines()
                                                .skip(start)
                                                .take(end.saturating_sub(start))
                                                .collect::<Vec<_>>()
                                                .join("\n");
                                            taint::is_crlf_sanitized_expr(&slice)
                                        });
                                    if fn_crlf_sanitized {
                                        continue;
                                    }
                                    cwe_str = "CWE117".to_string();
                                }
                            }
                        }

                        let matching_v = fn_verdicts.and_then(|vs| {
                            vs.iter().find(|v| {
                                v.rel_sink_line == *line
                                    && v.cwe_code == cwe_str
                                    && v.sink_callee == *callee
                            })
                        });

                        if let Some(v) = matching_v {
                            if let Some(edges_visited) = v.budget_exceeded {
                                ledger.extend([GapRecord {
                                    kind: GapKind::BudgetExceeded,
                                    symbol: callee.clone(),
                                    file_path: sum.file_path.clone(),
                                    line: abs_sink_line,
                                    assumption: format!(
                                        "Tier1 backward slice exceeded budget ({edges_visited} edges)"
                                    ),
                                    sink_reachable: true,
                                    tainted: true,
                                }]);
                            }
                            if v.suppress_intel_finding {
                                continue;
                            }
                        }

                        let mut steps = vec![WitnessStep {
                            file_path: sum.file_path.clone(),
                            line: abs_src_line,
                            description: src_desc.clone(),
                            trust: edge.trust,
                        }];
                        if let Some(v) = matching_v {
                            for (sline, desc, tr) in &v.extra_steps {
                                steps.push(WitnessStep {
                                    file_path: sum.file_path.clone(),
                                    line: *sline,
                                    description: desc.clone(),
                                    trust: *tr,
                                });
                            }
                        }
                        steps.push(WitnessStep {
                            file_path: sum.file_path.clone(),
                            line: abs_sink_line,
                            description: format!("Reaches sink '{}'", callee),
                            trust: edge.trust,
                        });

                        let min_trust = steps
                            .iter()
                            .map(|s| s.trust)
                            .min()
                            .unwrap_or(edge.trust);
                        let witness = FlowWitness {
                            cwe: cwe_str.clone(),
                            sink_callee: callee.clone(),
                            min_trust,
                            steps,
                        };
                        if verify_witness(&witness) {
                            let f = Finding {
                                cwe: cwe_str.clone(),
                                title: format!("Data Flow Vulnerability ({})", cwe_str),
                                description: format!(
                                    "Intel summary verified tainted flow in '{}' reaching sink '{}'.",
                                    sum.fn_name, callee
                                ),
                                file_path: sum.file_path.clone(),
                                line_number: abs_sink_line as usize,
                                severity: "HIGH".to_string(),
                                suppression: None,
                                code_flow_path: Some(vec![
                                    PathEntry {
                                        file_path: sum.file_path.clone(),
                                        line_number: abs_src_line as usize,
                                        message: src_desc.clone(),
                                    },
                                    PathEntry {
                                        file_path: sum.file_path.clone(),
                                        line_number: abs_sink_line as usize,
                                        message: format!("Sink '{}'", callee),
                                    },
                                ]),
                                provenance: Some("intel".to_string()),
                                trust_level: Some(format!("{:?}", edge.trust)),
                                witness: Some(witness.to_strings()),
                            };
                            let key = FindingKey::from_finding(&f);
                            if seen_intel_keys.insert(key) {
                                intel_findings.push(f);
                            }
                        }
                    }
                }
            }
        }
    }

    // Step 3.5: Phase 3 On-Demand Offline Dependency Summarizer (`tf-deps`).
    // Resolves ONLY imported unresolved calls from local `.venv` / `venv` / `$VIRTUAL_ENV`
    // / `src/main/java` / `--dep-path` trees (bounded budget, `TrustLevel::Inferred`, zero
    // override of Curated YAML or Rust ScopeG models).
    let mut dep_files_resolved = 0usize;
    let mut dep_symbols_resolved = 0usize;
    if cfg.enable_dep_summary && (!ledger.records().is_empty() || !cfg.dep_paths.is_empty()) {
        let mut unresolved_pairs: Vec<(String, String)> = Vec::new();
        let mut seen_pairs: BTreeSet<(String, String)> = BTreeSet::new();
        for rec in ledger.records() {
            if rec.kind != GapKind::UnresolvedCall {
                continue;
            }
            let lang = if rec.file_path.to_ascii_lowercase().ends_with(".py")
                || rec.file_path.to_ascii_lowercase().ends_with(".pyi")
            {
                "python"
            } else if rec.file_path.to_ascii_lowercase().ends_with(".java") {
                "java"
            } else {
                continue;
            };
            let pair = (lang.to_string(), rec.symbol.clone());
            if seen_pairs.insert(pair.clone()) {
                unresolved_pairs.push(pair);
            }
        }
        if !unresolved_pairs.is_empty() {
            let dep_res = resolve_external_dependencies(
                effective_ws_root.as_deref(),
                &cfg.dep_paths,
                files,
                &unresolved_pairs,
                &model_packs,
                DEFAULT_MAX_DEP_FILES,
                DEFAULT_MAX_DEP_SYMBOLS,
            );
            dep_files_resolved = dep_res.resolved_files;
            dep_symbols_resolved = dep_res.resolved_symbols;
            if !dep_res.per_file_summaries.is_empty() {
                // P0 Collision Fix: Re-summarize ONLY workspace functions in files that
                // ACTUALLY imported the resolved dependency, binding ONLY that file's
                // import-scoped dependency summaries!
                let mut base_callees: BTreeMap<String, tf_summary::FunctionSummary> =
                    BTreeMap::new();
                for s in inc_out.summaries.values() {
                    let m_lower = s.fn_name.to_ascii_lowercase();
                    base_callees.insert(m_lower.clone(), s.clone());
                    if let Some(ref enc) = s.enclosing_type {
                        let enc_l = enc.to_ascii_lowercase();
                        base_callees.insert(format!("{enc_l}.{m_lower}"), s.clone());
                        if let Some(short) = enc_l.rsplit('.').next() {
                            base_callees.insert(format!("{short}.{m_lower}"), s.clone());
                        }
                    }
                }
                for u in &units {
                    let Some(file_dep_sums) = dep_res.per_file_summaries.get(&u.file_path) else {
                        continue;
                    };
                    let hits_dep = u.callee_names.iter().any(|cn| {
                        let cl = cn.to_ascii_lowercase();
                        file_dep_sums.contains_key(&cl)
                            || file_dep_sums.keys().any(|k| {
                                k.rsplit('.')
                                    .next()
                                    .is_some_and(|kt| cl == kt || cl.ends_with(&format!(".{kt}")))
                            })
                    });
                    if !hits_dep {
                        continue;
                    }
                    let mut augmented_callees = base_callees.clone();
                    // Import-scoped dependency summaries ALWAYS override unrelated bare workspace names!
                    for (k, v) in file_dep_sums {
                        augmented_callees.insert(k.clone(), v.clone());
                    }
                    ensure_file_parsed(&u.file_path);
                    let pf_guard = parsed_files_ephemeral.borrow();
                    let Some(pf) = pf_guard.get(&u.file_path) else {
                        continue;
                    };
                    let Some(fbody) = pf.bodies.get(&u.fn_key) else {
                        continue;
                    };
                    let fn_ast = lookup_fn_ast(&pf.ast, &pf.fn_ast_paths, &u.fn_name, u.fn_start_line);
                    let ctx = SummarizerContext {
                        language: &u.language,
                        file_path: &u.file_path,
                        mutation_mode: cfg.mutation_mode,
                        model_registry: registry,
                        callee_summaries: &augmented_callees,
                        external_models_allowlisted: cfg.allowlisted_models,
                        fn_ast,
                        file_const_maps: Some(&pf.const_maps),
                        exc_init_fields: None,
                        model_packs: Some(&model_packs),
                        class_field_types: Some(&pf.field_types),
                        enable_semantic_infer: cfg.enable_semantic_infer,
                        import_hints: Some(&pf.import_hints),
                        inferred_collector: Some(&inferred_collector),
                    };
                    let re_sum = summarize_function(
                        &u.fn_name,
                        u.enclosing_type.clone(),
                        &fbody.params,
                        &fbody.body,
                        &ctx,
                    );
                    let allowed_boundary = boundary_params_by_fn.get(&u.fn_id);
                    for edge in &re_sum.edges {
                        if let PortKind::Sink {
                            cwe_mask,
                            line: rel_line,
                            callee,
                        } = &edge.to
                        {
                            let from_ok = match &edge.from {
                                PortKind::Source { .. } => true,
                                PortKind::Param { idx, .. } => allowed_boundary
                                    .is_some_and(|set| set.contains(idx)),
                                _ => false,
                            };
                            if !from_ok {
                                continue;
                            }
                            let eff = edge.transformer.apply(TaintMask::ALL).intersect(*cwe_mask);
                            let sink_line = re_sum.fn_start_line.saturating_add(*rel_line) as usize;
                            for cwe in mask_to_cwes(eff) {
                                let cwe_str = cwe_canonical_str(cwe).to_string();
                                let f = Finding {
                                    cwe: cwe_str.clone(),
                                    title: format!("Data Flow Vulnerability ({cwe_str})"),
                                    description: format!(
                                        "Transitive flow in '{}' reaches dependency sink '{}'.",
                                        u.fn_name, callee
                                    ),
                                    file_path: u.file_path.clone(),
                                    line_number: sink_line,
                                    severity: "HIGH".to_string(),
                                    suppression: None,
                                    code_flow_path: Some(vec![
                                        PathEntry {
                                            file_path: u.file_path.clone(),
                                            line_number: u.fn_start_line as usize,
                                            message: format!("Entrypoint '{}'", u.fn_name),
                                        },
                                        PathEntry {
                                            file_path: u.file_path.clone(),
                                            line_number: sink_line,
                                            message: format!("External dependency sink '{callee}'"),
                                        },
                                    ]),
                                    provenance: Some("tf-deps".to_string()),
                                    trust_level: Some("Inferred".to_string()),
                                    witness: Some(vec![format!(
                                        "{}:L{} [Inferred] Transitive flow through local dependency into '{callee}'",
                                        u.file_path, sink_line
                                    )]),
                                };
                                let key = FindingKey::from_finding(&f);
                                if seen_intel_keys.insert(key) {
                                    intel_findings.push(f);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Drop heavy AST/NormalizedNode arenas after summary solve + optional `tf-deps` pass
    drop(unit_by_id);
    drop(units);
    drop(parsed_files_ephemeral);

    // Step 3.6: Evaluate stateless YAML/JSON `ast_rules` from loaded ModelPacks.
    if !model_packs.ast_rules().is_empty() {
        for f in files {
            for hit in evaluate_ast_pattern_rules(model_packs.ast_rules(), &f.language, &f.code) {
                let finding = Finding {
                    cwe: hit.cwe.clone(),
                    title: format!("{} ({})", hit.message, hit.rule_id),
                    description: hit.message,
                    file_path: f.file_path.clone(),
                    line_number: hit.line_number,
                    severity: hit.severity,
                    suppression: None,
                    code_flow_path: None,
                    provenance: Some("yaml-ast-rule".to_string()),
                    trust_level: Some("Curated".to_string()),
                    witness: None,
                };
                let key = FindingKey::from_finding(&finding);
                if seen_intel_keys.insert(key) {
                    intel_findings.push(finding);
                }
            }
        }
    }

    // Step 4: Shadow diff or Union Merge (classic findings ALWAYS preserved!)
    let classic_keys: BTreeSet<FindingKey> =
        classic_findings.iter().map(FindingKey::from_finding).collect();
    let intel_keys: BTreeSet<FindingKey> =
        intel_findings.iter().map(FindingKey::from_finding).collect();

    let only_classic: Vec<FindingKey> = classic_keys.difference(&intel_keys).cloned().collect();
    let only_intel: Vec<FindingKey> = intel_keys.difference(&classic_keys).cloned().collect();
    let both: Vec<FindingKey> = classic_keys.intersection(&intel_keys).cloned().collect();

    let findings_ms = findings_start.elapsed().as_millis() as u64;
    let total_ms = total_start.elapsed().as_millis() as u64;

    let shadow_diff = if cfg.mode == IntelMode::Shadow {
        Some(ShadowDiffReport {
            classic_count: classic_findings.len(),
            intel_count: intel_findings.len(),
            only_classic,
            only_intel,
            both,
            parse_lower_ms,
            summary_solve_ms,
            total_intel_ms: total_ms,
            cache_hit_rate: inc_out.stats.cache_hit_rate(),
            early_cutoff_rate: inc_out.stats.early_cutoff_rate(),
            dirty_cone_size: inc_out.stats.dirty_cone_size,
            scc_widened_count: inc_out.stats.widened_sccs,
            top_gaps: ledger.ranked().into_iter().take(15).collect(),
        })
    } else {
        None
    };

    let mut proof_certificates: BTreeMap<FindingKey, ProofCertificate> = BTreeMap::new();
    let final_findings = match cfg.mode {
        IntelMode::Shadow | IntelMode::ClassicOnly => classic_findings.to_vec(),
        IntelMode::IntelOnly => intel_findings.clone(),
        IntelMode::On => {
            // Union merge: preserve classic findings (attaching Tier 1/2 bypass witnesses),
            // append intel-only findings, then run the demand-driven backward sparse refiner
            // uniformly across BOTH classic and intel candidate findings!
            let owned_cwes: BTreeSet<String> = cfg
                .intel_owned_cwes
                .iter()
                .map(|c| c.trim().to_ascii_uppercase().replace('-', ""))
                .collect();
            let mut intel_by_key: BTreeMap<FindingKey, Finding> = BTreeMap::new();
            for inf in &intel_findings {
                intel_by_key.insert(FindingKey::from_finding(inf), inf.clone());
            }
            // 1. Dedupe classic findings on (file, line, cwe), preferring the non-"[Heuristic Candidate]" copy.
            let mut classic_by_key: BTreeMap<FindingKey, &Finding> = BTreeMap::new();
            for cf in classic_findings {
                let k = FindingKey::from_finding(cf);
                classic_by_key
                    .entry(k)
                    .and_modify(|cur| {
                        if cur.title.contains("Heuristic Candidate")
                            && !cf.title.contains("Heuristic Candidate")
                        {
                            *cur = cf;
                        }
                    })
                    .or_insert(cf);
            }
            // 2. Drop classic-only findings for intel-owned CWEs strictly on files intel analyzed successfully.
            let mut classic_dropped_owned = 0usize;
            let classic_kept: Vec<&Finding> = classic_by_key
                .into_iter()
                .filter_map(|(k, cf)| {
                    let cwe_norm = cf.cwe.trim().to_ascii_uppercase().replace('-', "");
                    let file_analyzed = intel_ok_files.contains(cf.file_path.as_str());
                    let drop_it = owned_cwes.contains(&cwe_norm)
                        && file_analyzed
                        && !intel_failed_files.contains(cf.file_path.as_str())
                        && !intel_by_key.contains_key(&k);
                    if drop_it {
                        classic_dropped_owned += 1;
                        None
                    } else {
                        Some(cf)
                    }
                })
                .collect();
            if cfg.emit_stats && classic_dropped_owned > 0 {
                eprintln!(
                    "[taintflow-intel] dropped {classic_dropped_owned} classic finding(s) for intel-owned CWEs: {:?}",
                    cfg.intel_owned_cwes
                );
            }
            let mut merged: Vec<Finding> = classic_kept
                .iter()
                .map(|cf| {
                    let mut out = (*cf).clone();
                    let k = FindingKey::from_finding(cf);
                    if let Some(inf) = intel_by_key.get(&k) {
                        if let Some(w) = &inf.witness {
                            let has_tier1_or_2 = w.iter().any(|s| {
                                s.contains("Guard bypass witness")
                                    || s.contains("Tier1")
                                    || s.contains("Proven guard")
                            });
                            if has_tier1_or_2 && out.witness.is_none() {
                                out.witness = Some(w.clone());
                                out.trust_level = inf.trust_level.clone();
                            }
                        }
                    }
                    out
                })
                .collect();
            let kept_keys: BTreeSet<FindingKey> = merged
                .iter()
                .map(FindingKey::from_finding)
                .collect();
            for inf in intel_findings {
                let k = FindingKey::from_finding(&inf);
                if !kept_keys.contains(&k) {
                    merged.push(inf);
                }
            }
            let mut verified = Vec::with_capacity(merged.len());
            for f in merged {
                if let Some(src) = source_by_path.get(&f.file_path) {
                    match refine_candidate_finding(
                        &src.code,
                        &src.language,
                        &f.cwe,
                        f.line_number,
                        f.trust_level.as_deref(),
                        f.provenance.as_deref(),
                    ) {
                        RefinerVerdict::Refuted { .. } => {
                            continue;
                        }
                        RefinerVerdict::Verified {
                            confidence_tier,
                            residual_danger_chars,
                        } => {
                            proof_certificates.insert(
                                FindingKey::from_finding(&f),
                                ProofCertificate {
                                    confidence_tier: confidence_tier.to_string(),
                                    residual_danger_chars,
                                    refiner_status: "Verified".to_string(),
                                },
                            );
                        }
                    }
                }
                verified.push(f);
            }
            verified
        }
    };

    let inferred_decisions = inferred_collector.into_inner();
    let inferred_decisions_count = inferred_decisions.len();
    let stats = IntelStatsReport {
        intel_mode: cfg.mode.as_str().to_string(),
        total_ms,
        parse_lower_ms,
        summary_solve_ms,
        findings_ms,
        functions_analyzed: inc_out.stats.cache_misses,
        functions_reused: inc_out.stats.cache_hits,
        functions_reanalyzed: inc_out.stats.cache_misses,
        early_cutoff_triggered: inc_out.stats.early_cutoffs > 0,
        cache_hit_rate: inc_out.stats.cache_hit_rate(),
        early_cutoff_rate: inc_out.stats.early_cutoff_rate(),
        dirty_cone_size: inc_out.stats.dirty_cone_size,
        write_tx_count: inc_out.stats.write_tx_count,
        logical_bytes: inc_out.stats.logical_bytes,
        store_bytes: inc_out.stats.store_bytes,
        widened_sccs: inc_out.stats.widened_sccs,
        audit_checked: inc_out.stats.audit_checked,
        audit_mismatches: inc_out.stats.audit_mismatches,
        gap_counts_by_kind: ledger.counts_by_kind(),
        dep_files_resolved,
        dep_symbols_resolved,
        inferred_decisions_count,
    };

    IntelRunResult {
        findings: final_findings,
        shadow_diff,
        stats,
        gap_ledger: ledger,
        incremental_stats: inc_out.stats,
        inferred_decisions,
        proof_certificates,
    }
}

fn find_sink_call_args_raw(
    nodes: &[NormalizedNode],
    sink_line: u32,
    sink_callee: &str,
) -> Option<String> {
    for n in nodes {
        match &n.kind {
            NormalizedKind::Call {
                callee, arguments, ..
            } if n.span.start_line as u32 == sink_line
                && (callee == sink_callee || callee.contains(sink_callee)) =>
            {
                let joined: Vec<&str> = arguments.iter().map(|a| a.raw.as_str()).collect();
                if callee == sink_callee {
                    return Some(joined.join(", "));
                }
                return Some(n.raw.clone());
            }
            NormalizedKind::Call { arguments, .. } => {
                if let Some(r) = find_sink_call_args_raw(arguments, sink_line, sink_callee) {
                    return Some(r);
                }
            }
            NormalizedKind::Block(children) | NormalizedKind::Concat { parts: children } => {
                if let Some(r) = find_sink_call_args_raw(children, sink_line, sink_callee) {
                    return Some(r);
                }
            }
            NormalizedKind::Assignment { rhs, .. } | NormalizedKind::Return(rhs) => {
                if let Some(r) =
                    find_sink_call_args_raw(std::slice::from_ref(rhs), sink_line, sink_callee)
                {
                    return Some(r);
                }
            }
            NormalizedKind::If {
                consequent,
                alternate,
                ..
            } => {
                if let Some(r) =
                    find_sink_call_args_raw(std::slice::from_ref(consequent), sink_line, sink_callee)
                {
                    return Some(r);
                }
                if let Some(alt) = alternate {
                    if let Some(r) =
                        find_sink_call_args_raw(std::slice::from_ref(alt), sink_line, sink_callee)
                    {
                        return Some(r);
                    }
                }
            }
            NormalizedKind::For { body, .. }
            | NormalizedKind::While { body, .. }
            | NormalizedKind::DoWhile { body, .. }
            | NormalizedKind::Catch { body, .. } => {
                if let Some(r) =
                    find_sink_call_args_raw(std::slice::from_ref(body), sink_line, sink_callee)
                {
                    return Some(r);
                }
            }
            NormalizedKind::Try {
                body,
                catch_clauses,
                finally_clause,
            } => {
                if let Some(r) =
                    find_sink_call_args_raw(std::slice::from_ref(body), sink_line, sink_callee)
                {
                    return Some(r);
                }
                if let Some(r) = find_sink_call_args_raw(catch_clauses, sink_line, sink_callee) {
                    return Some(r);
                }
                if let Some(fin) = finally_clause {
                    if let Some(r) =
                        find_sink_call_args_raw(std::slice::from_ref(fin), sink_line, sink_callee)
                    {
                        return Some(r);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Explicitly compacts a persisted `redb` intelligence cache file, returning `(before_bytes, after_bytes, compacted)`.
pub fn compact_cache(path: &std::path::Path) -> Result<(u64, u64, bool), String> {
    if !path.exists() {
        return Ok((0, 0, false));
    }
    let store = RedbSummaryStore::open_or_recover(path).map_err(|e| e.to_string())?;
    let before = store.store_bytes();
    let compacted = store.compact().map_err(|e| e.to_string())?;
    let after = store.store_bytes();
    Ok((before, after, compacted))
}
