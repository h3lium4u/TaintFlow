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
use taint::{ChaTable, CWE};
use tf_arena::{DeterministicHasher, FnId, HashDigest, TaintMask};
use tf_gaps::{GapKind, GapLedger, GapRecord, RankedGapEntry};
use tf_memory::{
    run_incremental_with_files, AnalysisEpoch, CachedFileMeta, CachedFnParseMeta, CachedGapEvent,
    CachedSinkVerdict, EnvQueryKind, IncrementalFnInput, IncrementalStats, InMemorySummaryStore,
    ModelDigest, ProjectIndexSnapshot, RecordedEnvQuery, RedbSummaryStore, SummaryStore,
};
use tf_summary::{
    find_function_ast, hash_alpha_normalized_function, mask_to_cwes, summarize_function,
    CanonicalIrHash, GuardCollector, GuardVerdict, MutationMode, PortKind, ScopeGCatalog,
    SummarizerContext, TrustLevel,
};

use crate::slicer::{run_backward_field_slice, SliceOutcome};
use crate::witness::{verify_witness, FlowWitness, WitnessStep};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum IntelMode {
    #[default]
    Off,
    Shadow,
    On,
}

impl IntelMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some(Self::Off),
            "shadow" => Some(Self::Shadow),
            "on" => Some(Self::On),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Shadow => "shadow",
            Self::On => "on",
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
}

impl Default for IntelConfig {
    fn default() -> Self {
        Self {
            mode: IntelMode::Off,
            cache_dir: None,
            no_cache: false,
            cache_audit_rate: 0.0,
            mutation_mode: MutationMode::Receiver,
            emit_stats: false,
            allowlisted_models: false,
            tier1_budget: 2000,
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
}

#[derive(Debug, Clone)]
pub struct IntelRunResult {
    pub findings: Vec<Finding>,
    pub shadow_diff: Option<ShadowDiffReport>,
    pub stats: IntelStatsReport,
    pub gap_ledger: GapLedger,
    pub incremental_stats: IncrementalStats,
}

fn cwe_canonical_str(cwe: CWE) -> &'static str {
    match cwe {
        CWE::CWE22 => "CWE22",
        CWE::CWE78 => "CWE78",
        CWE::CWE79 => "CWE79",
        CWE::CWE89 => "CWE89",
        CWE::CWE90 => "CWE90",
        CWE::CWE113 => "CWE113",
        CWE::CWE327 => "CWE327",
        CWE::CWE328 => "CWE328",
        CWE::CWE330 => "CWE330",
        CWE::CWE338 => "CWE338",
        CWE::CWE400 => "CWE400",
        CWE::CWE501 => "CWE501",
        CWE::CWE502 => "CWE502",
        CWE::CWE601 => "CWE601",
        CWE::CWE614 => "CWE614",
        CWE::CWE643 => "CWE643",
        CWE::CWE798 => "CWE798",
        CWE::CWE918 => "CWE918",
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

fn build_epoch_hash(registry: Option<&ActiveModelRegistry>, cfg: &IntelConfig) -> HashDigest {
    let mut rh = DeterministicHasher::new("tf-intel.rulepack.v1");
    rh.update_digest(&ScopeGCatalog::version_digest());
    rh.update_u64(cfg.tier1_budget as u64);
    if let Some(reg) = registry {
        for d in reg.sorted_entry_digests() {
            rh.update_str(&d);
        }
    }
    AnalysisEpoch {
        engine_version: env!("CARGO_PKG_VERSION").to_string(),
        ir_version: 1,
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

struct ParsedFileData {
    ast: AstNode,
    bodies: BTreeMap<String, ParsedFnBody>,
}

fn parse_single_file_data(
    f: &IntelSourceFile,
    cfg: &IntelConfig,
) -> Option<(CachedFileMeta, ParsedFileData)> {
    let ast = UnifiedParser::parse(&f.code, &f.language).ok()?;
    let mut ast_gaps = Vec::new();
    let mut seen_ast = BTreeSet::new();
    collect_ast_unknown_gaps(&ast, &f.file_path, &mut ast_gaps, &mut seen_ast);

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

    let mut norm = Normalizer::new();
    let normalized = norm.normalize(&ast, &f.language);

    let mut file_fns = Vec::new();
    let mut top_stmts = Vec::new();
    extract_functions_from_normalized(
        &normalized,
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
            PreUnit {
                fn_name: ef.name,
                enclosing_type: ef.enclosing_type,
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
    extract_direct_subtypes_from_ast(&ast, &f.language, &cha, &mut direct_subtypes);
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

    Some((meta, ParsedFileData { ast, bodies }))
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
    let total_start = Instant::now();

    if cfg.mode == IntelMode::Off {
        return IntelRunResult {
            findings: classic_findings.to_vec(),
            shadow_diff: None,
            stats: IntelStatsReport {
                intel_mode: "off".to_string(),
                ..IntelStatsReport::default()
            },
            gap_ledger: GapLedger::new(),
            incremental_stats: IncrementalStats::default(),
        };
    }

    let epoch_hash = build_epoch_hash(registry, cfg);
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
    let mut ledger = GapLedger::new();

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
        } else if let Some((meta, pdata)) = parse_single_file_data(f, cfg) {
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
            parsed_files_ephemeral
                .borrow_mut()
                .insert(f.file_path.clone(), pdata);
            next_files.insert(f.file_path.clone(), meta);
        }
    }

    let merged_env = MergedEnvFacts::from_file_metas(&next_files);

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

    // Step 2: Run SCC incremental driver + lazy on-demand parse ONLY for dirty/missing files
    let solve_start = Instant::now();
    let ensure_file_parsed = |file_path: &str| {
        if parsed_files_ephemeral.borrow().contains_key(file_path) {
            return;
        }
        if let Some(src_file) = source_by_path.get(file_path) {
            if let Some((_, pdata)) = parse_single_file_data(src_file, cfg) {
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
            let mut callee_map = BTreeMap::new();
            for s in existing_summaries.values() {
                let m_lower = s.fn_name.to_ascii_lowercase();
                callee_map.insert(m_lower.clone(), s.clone());
                if let Some(ty) = &s.enclosing_type {
                    callee_map.insert(format!("{}.{}", ty.to_ascii_lowercase(), m_lower), s.clone());
                }
            }
            let pf_guard = parsed_files_ephemeral.borrow();
            let pf = pf_guard.get(&unit.file_path);
            let fn_ast = pf.and_then(|d| {
                find_function_ast(&d.ast, &unit.fn_name, unit.fn_start_line)
            });
            let (params_slice, body_slice): (&[String], &[NormalizedNode]) = pf
                .and_then(|d| d.bodies.get(&unit.fn_key))
                .map(|b| (b.params.as_slice(), b.body.as_slice()))
                .unwrap_or((&unit.params, &[]));
            let ctx = SummarizerContext {
                language: &unit.language,
                file_path: &unit.file_path,
                mutation_mode: cfg.mutation_mode,
                model_registry: registry,
                callee_summaries: &callee_map,
                external_models_allowlisted: cfg.allowlisted_models,
                fn_ast,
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
            let fn_ast = find_function_ast(&pf.ast, &unit.fn_name, unit.fn_start_line);
            let guard_collector = GuardCollector::analyze_body(&unit.language, &fbody.body, fn_ast);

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
                if let (
                    PortKind::Source { .. },
                    PortKind::Sink {
                        cwe_mask,
                        line: rel_sink_line,
                        callee,
                    },
                ) = (&edge.from, &edge.to)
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
                            let sink_args_raw =
                                find_sink_call_args_raw(&fbody.body, abs_sink_line, callee)
                                    .unwrap_or_else(|| callee.clone());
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
                                        extra_steps.push((
                                            gline,
                                            format!(
                                                "Guard bypass witness: {reason} (payload: {bypass_payload})"
                                            ),
                                            TrustLevel::Proven,
                                        ));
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

    // Drop heavy AST/NormalizedNode arenas right after summary solve (transient residency guarantee)
    drop(unit_by_id);
    drop(units);
    drop(parsed_files_ephemeral);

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
                if let PortKind::Source { line: src_line, .. } = &edge.from {
                    let abs_src_line = base_line.saturating_add(*src_line);
                    let effective_mask = edge.transformer.apply(TaintMask::ALL).intersect(*cwe_mask);
                    for cwe in mask_to_cwes(effective_mask) {
                        let cwe_str = cwe_canonical_str(cwe).to_string();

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
                            description: format!("Source enters '{}'", sum.fn_name),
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
                                        message: format!("Source enters '{}'", sum.fn_name),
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

    let final_findings = match cfg.mode {
        IntelMode::Off | IntelMode::Shadow => classic_findings.to_vec(),
        IntelMode::On => {
            // Union merge: preserve 100% of classic findings (and attach Tier 1/2 bypass
            // witnesses to matching classic findings without altering classic detections),
            // then append intel-only findings.
            let mut intel_by_key: BTreeMap<FindingKey, Finding> = BTreeMap::new();
            for inf in &intel_findings {
                intel_by_key.insert(FindingKey::from_finding(inf), inf.clone());
            }
            let mut merged: Vec<Finding> = classic_findings
                .iter()
                .map(|cf| {
                    let mut out = cf.clone();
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
            for inf in intel_findings {
                let k = FindingKey::from_finding(&inf);
                if !classic_keys.contains(&k) {
                    merged.push(inf);
                }
            }
            merged
        }
    };

    let stats = IntelStatsReport {
        intel_mode: cfg.mode.as_str().to_string(),
        total_ms,
        parse_lower_ms,
        summary_solve_ms,
        findings_ms,
        functions_analyzed: inc_out.stats.cache_misses,
        functions_reused: inc_out.stats.cache_hits,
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
    };

    IntelRunResult {
        findings: final_findings,
        shadow_diff,
        stats,
        gap_ledger: ledger,
        incremental_stats: inc_out.stats,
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
            } if n.span.start_line as u32 == sink_line && callee == sink_callee => {
                let joined: Vec<&str> = arguments.iter().map(|a| a.raw.as_str()).collect();
                return Some(joined.join(", "));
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
