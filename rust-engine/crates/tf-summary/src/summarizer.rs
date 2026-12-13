//! `NormalizedNode`-direct IDE bitmask summarizer with Default-Deny unhandled IR
//! propagation, branch-join algebraic sanitization, and deterministic summary hashing.

use normalizer::{NormalizedKind, NormalizedNode};
use parser::{AstNode, NodeKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use taint::models::ActiveModelRegistry;
use taint::{
    clean_parameter_name, contains_source_expression, get_sanitized_cwes_for_callee,
    get_word_tokens, map_sink_to_cwe_heuristic, CWE,
};
use tf_arena::{AccessPathTrie, DeterministicHasher, HashDigest, TaintMask};

use crate::algebra::{EdgeTransformer, MutationMode, ParamCall, PortKind, SummaryEdge};
use crate::ast_recovery::{eval_ast_expr, extract_var_types_from_ast, AstSpanIndex};
use crate::const_eval::{collect_assigned_vars, eval_const_expr, eval_const_normalized, ConstVal};
use crate::scope_g::{ScopeGCatalog, ScopeGKind};
use crate::trust::{apply_sanitizer, combine_trust, SanitizerOutcome, TrustLevel};

// ─── 1-to-1 CWE <-> TaintMask Mapping (18 variants) ───────────────────────────

/// All 18 built-in `taint::CWE` variants in fixed bit-index order (0..17).
pub const ALL_CWES: [CWE; 18] = [
    CWE::CWE22,
    CWE::CWE78,
    CWE::CWE79,
    CWE::CWE89,
    CWE::CWE90,
    CWE::CWE113,
    CWE::CWE327,
    CWE::CWE328,
    CWE::CWE330,
    CWE::CWE338,
    CWE::CWE400,
    CWE::CWE501,
    CWE::CWE502,
    CWE::CWE601,
    CWE::CWE614,
    CWE::CWE643,
    CWE::CWE798,
    CWE::CWE918,
];

#[inline]
pub const fn cwe_bit_index(cwe: CWE) -> u32 {
    match cwe {
        CWE::CWE22 => 0,
        CWE::CWE78 => 1,
        CWE::CWE79 => 2,
        CWE::CWE89 => 3,
        CWE::CWE90 => 4,
        CWE::CWE113 => 5,
        CWE::CWE327 => 6,
        CWE::CWE328 => 7,
        CWE::CWE330 => 8,
        CWE::CWE338 => 9,
        CWE::CWE400 => 10,
        CWE::CWE501 => 11,
        CWE::CWE502 => 12,
        CWE::CWE601 => 13,
        CWE::CWE614 => 14,
        CWE::CWE643 => 15,
        CWE::CWE798 => 16,
        CWE::CWE918 => 17,
    }
}

#[inline]
pub const fn cwe_to_mask(cwe: CWE) -> TaintMask {
    TaintMask::from_bit(cwe_bit_index(cwe))
}

pub fn mask_to_cwes(mask: TaintMask) -> Vec<CWE> {
    ALL_CWES
        .iter()
        .copied()
        .filter(|&c| mask.contains_any(cwe_to_mask(c)))
        .collect()
}

// ─── Opacity Events (fed to tf-gaps in Phase 1B/1C) ──────────────────────────

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum SummaryOpacityEvent {
    UnhandledIrNode {
        tag: String,
        line: u32,
        raw_snippet: String,
    },
    AccessPathKLimitTruncated {
        raw_path: String,
        collapsed_to: String,
        line: u32,
    },
    UnresolvedCall {
        callee: String,
        line: u32,
        on_tainted_input: bool,
    },
    SccWideningCapHit {
        fn_name: String,
    },
}

// ─── Canonical Function Summary ───────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionSummary {
    pub fn_name: String,
    pub enclosing_type: Option<String>,
    pub file_path: String,
    pub fn_start_line: u32,
    pub param_count: u16,
    pub param_names: Vec<String>,
    /// Deterministically sorted summary edges.
    pub edges: Vec<SummaryEdge>,
    /// Deterministically sorted parametric/higher-order call sites.
    pub param_calls: Vec<ParamCall>,
    /// Minimum trust across all contributing edges/callees.
    pub trust: TrustLevel,
    /// Opacity events encountered while summarizing this function.
    pub opacity_events: Vec<SummaryOpacityEvent>,
    /// True when the function was widened due to SCC iteration cap.
    pub is_widened: bool,
    /// Canonical BLAKE3 hash of the normalized summary semantics (for early cutoff).
    pub summary_hash: HashDigest,
}

impl FunctionSummary {
    /// Computes canonical BLAKE3 `summary_hash` over sorted edges, param_calls, trust, and widening state.
    ///
    /// Deliberately excludes `file_path`, `fn_name`, `param_names`, and source line numbers inside
    /// `summary_hash`? No: line numbers in `Sink` / `SummaryEdge` could shift on blank-line/comment
    /// edits in a body. For true **early cutoff** when body line numbers or local variable names
    /// change without changing summary semantics, `summary_hash` hashes the *semantic port-to-port
    /// transformers and trust* (and sink CWE/callee without line numbers)!
    pub fn compute_semantic_hash(
        param_count: u16,
        edges: &[SummaryEdge],
        param_calls: &[ParamCall],
        trust: TrustLevel,
        is_widened: bool,
    ) -> HashDigest {
        let mut sorted_edges: Vec<&SummaryEdge> = edges.iter().collect();
        sorted_edges.sort();
        sorted_edges.dedup();

        let mut sorted_calls: Vec<&ParamCall> = param_calls.iter().collect();
        sorted_calls.sort();
        sorted_calls.dedup();

        let mut h = DeterministicHasher::new("tf-summary.semantic-summary.v1");
        h.update_u32(u32::from(param_count));
        h.update_u8(trust as u8);
        h.update_u8(u8::from(is_widened));

        h.update_u32(sorted_edges.len() as u32);
        for e in sorted_edges {
            hash_port(&e.from, &mut h);
            hash_port(&e.to, &mut h);
            h.update_u32(e.transformer.keep_mask.bits());
            h.update_u32(e.transformer.gen_mask.bits());
            h.update_u8(e.trust as u8);
        }

        h.update_u32(sorted_calls.len() as u32);
        for pc in sorted_calls {
            hash_port(&pc.callee_port, &mut h);
            h.update_u32(pc.arg_ports.len() as u32);
            for ap in &pc.arg_ports {
                hash_port(ap, &mut h);
            }
            match &pc.ret_port {
                Some(rp) => {
                    h.update_u8(1);
                    hash_port(rp, &mut h);
                }
                None => h.update_u8(0),
            }
        }

        h.finish()
    }

    pub fn refresh_hash(&mut self) {
        self.edges.sort();
        self.edges.dedup();
        self.param_calls.sort();
        self.param_calls.dedup();
        self.opacity_events.sort();
        self.opacity_events.dedup();
        self.summary_hash = Self::compute_semantic_hash(
            self.param_count,
            &self.edges,
            &self.param_calls,
            self.trust,
            self.is_widened,
        );
    }

    /// Produces a sound conservative widened summary (`TrustLevel::Heuristic`) when an SCC
    /// hits the Kleene iteration cap.
    pub fn widen_conservative(&mut self) {
        self.is_widened = true;
        self.trust = TrustLevel::Heuristic;
        for idx in 0..self.param_count {
            self.edges.push(SummaryEdge {
                from: PortKind::param(idx),
                to: PortKind::Return,
                transformer: EdgeTransformer::identity(),
                trust: TrustLevel::Heuristic,
                line: 0,
            });
            self.edges.push(SummaryEdge {
                from: PortKind::param(idx),
                to: PortKind::Receiver,
                transformer: EdgeTransformer::identity(),
                trust: TrustLevel::Heuristic,
                line: 0,
            });
        }
        // Remove any sanitizer kills from existing edges on widening
        for e in &mut self.edges {
            e.transformer.keep_mask = TaintMask::ALL;
            e.trust = TrustLevel::Heuristic;
        }
        self.opacity_events
            .push(SummaryOpacityEvent::SccWideningCapHit {
                fn_name: self.fn_name.clone(),
            });
        self.refresh_hash();
    }
}

fn hash_port(port: &PortKind, h: &mut DeterministicHasher) {
    match port {
        PortKind::Source { cwe_mask, .. } => {
            h.update_u8(1);
            h.update_u32(cwe_mask.bits());
        }
        PortKind::Param {
            idx,
            segments,
            wildcard,
        } => {
            h.update_u8(2);
            h.update_u32(u32::from(*idx));
            h.update_u32(segments.len() as u32);
            for s in segments {
                h.update_str(s);
            }
            h.update_u8(u8::from(*wildcard));
        }
        PortKind::ReceiverField { field } => {
            h.update_u8(3);
            h.update_str(field);
        }
        PortKind::Receiver => {
            h.update_u8(4);
        }
        PortKind::Return => {
            h.update_u8(5);
        }
        PortKind::Sink {
            cwe_mask, callee, ..
        } => {
            h.update_u8(6);
            h.update_u32(cwe_mask.bits());
            h.update_str(callee);
        }
    }
}

// ─── Abstract Flow State During Per-Function Summarization ────────────────────

/// Per-port dependency mapping for a variable/expression: maps originating `PortKind`
/// (usually `Param` or `Source`) -> `EdgeTransformer` + `TrustLevel`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FlowBundle {
    pub(crate) flows: BTreeMap<PortKind, (EdgeTransformer, TrustLevel)>,
}

impl FlowBundle {
    pub(crate) fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub(crate) fn insert(&mut self, port: PortKind, transformer: EdgeTransformer, trust: TrustLevel) {
        self.flows
            .entry(port)
            .and_modify(|(existing_tr, existing_trust)| {
                *existing_tr = EdgeTransformer::join(*existing_tr, transformer);
                *existing_trust = std::cmp::min(*existing_trust, trust);
            })
            .or_insert((transformer, trust));
    }

    pub(crate) fn merge_from(&mut self, other: &FlowBundle) {
        for (port, &(tr, trust)) in &other.flows {
            self.insert(port.clone(), tr, trust);
        }
    }

    pub(crate) fn join(a: &FlowBundle, b: &FlowBundle) -> FlowBundle {
        let mut out = FlowBundle::default();
        // Ports in both `a` and `b` use algebraic `EdgeTransformer::join`.
        // Ports only in `a` or only in `b` are NOT killed in the other branch:
        // Wait — if a variable is sanitized on branch A (transformer with keep=0 on A)
        // and untouched on branch B (identity on B), both branches have the port in `flows`
        // (B has identity, A has keep=0), so `join(A, B)` gives `0 | ALL = ALL` (NOT sanitized!).
        for (port, &(tr_a, trust_a)) in &a.flows {
            if let Some(&(tr_b, trust_b)) = b.flows.get(port) {
                out.flows.insert(
                    port.clone(),
                    (
                        EdgeTransformer::join(tr_a, tr_b),
                        std::cmp::min(trust_a, trust_b),
                    ),
                );
            } else {
                out.flows.insert(port.clone(), (tr_a, trust_a));
            }
        }
        for (port, &(tr_b, trust_b)) in &b.flows {
            if !a.flows.contains_key(port) {
                out.flows.insert(port.clone(), (tr_b, trust_b));
            }
        }
        out
    }

    fn apply_sanitizer_all_branches(
        &mut self,
        sanitize_mask: TaintMask,
        sanitizer_trust: TrustLevel,
    ) -> SanitizerOutcome {
        let mut outcome = SanitizerOutcome::AnnotatedOnly;
        for (tr, edge_trust) in self.flows.values_mut() {
            // Must-Kill asymmetry gates on the SANITIZER's own Curated/Proven trust (not whether
            // upstream hops were Heuristic), while preserving the edge's min-rule propagation trust.
            let (updated, res) =
                apply_sanitizer(*tr, sanitize_mask, sanitizer_trust, true);
            *tr = updated;
            *edge_trust = std::cmp::min(*edge_trust, sanitizer_trust);
            if matches!(res, SanitizerOutcome::KilledBits(_)) {
                outcome = res;
            }
        }
        outcome
    }
}

/// Read-only context passed into `summarize_function`.
pub struct SummarizerContext<'a> {
    pub language: &'a str,
    pub file_path: &'a str,
    pub mutation_mode: MutationMode,
    pub model_registry: Option<&'a ActiveModelRegistry>,
    /// Optional already-computed callee summaries (by exact or unqualified name).
    pub callee_summaries: &'a BTreeMap<String, FunctionSummary>,
    /// Whether any external model match came from an allowlisted pack (false -> capped at Inferred).
    pub external_models_allowlisted: bool,
    /// Optional read-only `&AstNode` for recovering constructs flattened by `Normalizer`.
    pub fn_ast: Option<&'a AstNode>,
}

impl<'a> SummarizerContext<'a> {
    pub fn empty(language: &'a str, file_path: &'a str, empty_map: &'a BTreeMap<String, FunctionSummary>) -> Self {
        Self {
            language,
            file_path,
            mutation_mode: MutationMode::Receiver,
            model_registry: None,
            callee_summaries: empty_map,
            external_models_allowlisted: false,
            fn_ast: None,
        }
    }
}

pub(crate) struct LocalAnalyzer<'a, 'b> {
    pub(crate) ctx: &'b SummarizerContext<'a>,
    pub(crate) param_names: Vec<String>,
    pub(crate) param_indices: BTreeMap<String, u16>,
    pub(crate) env: BTreeMap<String, FlowBundle>,
    pub(crate) const_env: BTreeMap<String, ConstVal>,
    pub(crate) map_key_envs: BTreeMap<String, BTreeMap<String, FlowBundle>>,
    pub(crate) map_unknown_keys: BTreeSet<String>,
    pub(crate) list_elems: BTreeMap<String, Option<Vec<FlowBundle>>>,
    pub(crate) isolated_field_receivers: BTreeSet<String>,
    pub(crate) var_types: BTreeMap<String, String>,
    pub(crate) edges: Vec<SummaryEdge>,
    pub(crate) param_calls: Vec<ParamCall>,
    pub(crate) opacity_events: Vec<SummaryOpacityEvent>,
    pub(crate) trie: AccessPathTrie,
    pub(crate) ast_index: AstSpanIndex<'a>,
}

impl<'a, 'b> LocalAnalyzer<'a, 'b> {
    fn new(params: &[String], ctx: &'b SummarizerContext<'a>) -> Self {
        let clean_params: Vec<String> = params.iter().map(|p| clean_parameter_name(p)).collect();
        let mut param_indices = BTreeMap::new();
        let mut env = BTreeMap::new();
        for (idx, p) in clean_params.iter().enumerate() {
            if !p.is_empty() {
                let idx_u16 = idx as u16;
                param_indices.insert(p.clone(), idx_u16);
                let mut fb = FlowBundle::default();
                fb.insert(
                    PortKind::param(idx_u16),
                    EdgeTransformer::identity(),
                    TrustLevel::Inferred,
                );
                env.insert(p.clone(), fb);
            }
        }

        Self {
            ctx,
            param_names: clean_params,
            param_indices,
            env,
            const_env: BTreeMap::new(),
            map_key_envs: BTreeMap::new(),
            map_unknown_keys: BTreeSet::new(),
            list_elems: BTreeMap::new(),
            isolated_field_receivers: BTreeSet::new(),
            var_types: extract_var_types_from_ast(ctx.fn_ast),
            edges: Vec::new(),
            param_calls: Vec::new(),
            opacity_events: Vec::new(),
            trie: AccessPathTrie::new(),
            ast_index: AstSpanIndex::build(ctx.fn_ast),
        }
    }

    pub(crate) fn has_explicit_isolated_field(&self, base: &str, field: &str) -> bool {
        if base.is_empty() || field.is_empty() {
            return false;
        }
        let key = format!("{base}.{field}");
        !self.env.contains_key(&key)
            && !self.env.contains_key(base)
            && self.isolated_field_receivers.contains(base)
    }

    pub(crate) fn lookup_token_env_only(&self, sym: &str) -> FlowBundle {
        self.env.get(sym).cloned().unwrap_or_default()
    }

    pub(crate) fn lookup_symbol_flow(&mut self, sym: &str, line: u32) -> FlowBundle {
        let mut out = FlowBundle::default();
        let name = sym.trim();
        if name.is_empty() {
            return out;
        }
        if name.contains('.') {
            self.intern_and_record_k_limit(name, line);
        }
        if let Some(fb) = self.env.get(name) {
            out.merge_from(fb);
            return out;
        }
        if let Some((base, rest)) = name.split_once('.') {
            if base == "this" || base == "self" {
                out.insert(
                    PortKind::ReceiverField {
                        field: rest.to_string(),
                    },
                    EdgeTransformer::identity(),
                    TrustLevel::Inferred,
                );
            } else if let Some(&p_idx) = self.param_indices.get(base) {
                let segs: Vec<String> = rest.split('.').map(ToString::to_string).collect();
                let truncated = segs.len() > tf_arena::ACCESS_PATH_K_LIMIT;
                let kept = if truncated {
                    vec![segs[0].clone()]
                } else {
                    segs
                };
                out.insert(
                    PortKind::Param {
                        idx: p_idx,
                        segments: kept,
                        wildcard: truncated,
                    },
                    EdgeTransformer::identity(),
                    TrustLevel::Inferred,
                );
            } else if !self.has_explicit_isolated_field(base, rest) {
                if let Some(fb) = self.env.get(base) {
                    out.merge_from(fb);
                }
            }
        }
        out
    }

    pub(crate) fn push_temp_bindings(
        &mut self,
        names: &[String],
        flow: &FlowBundle,
    ) -> Vec<(String, Option<FlowBundle>)> {
        let mut saved = Vec::with_capacity(names.len());
        for name in names {
            if name.is_empty() {
                continue;
            }
            let prev = self.env.insert(name.clone(), flow.clone());
            saved.push((name.clone(), prev));
        }
        saved
    }

    pub(crate) fn pop_temp_bindings(&mut self, saved: Vec<(String, Option<FlowBundle>)>) {
        for (name, prev) in saved.into_iter().rev() {
            match prev {
                Some(fb) => {
                    self.env.insert(name, fb);
                }
                None => {
                    self.env.remove(&name);
                }
            }
        }
    }

    fn intern_and_record_k_limit(&mut self, raw_path: &str, line: u32) {
        if raw_path.chars().any(|c| c.is_whitespace() || c == '(' || c == ')') {
            return;
        }
        let interned = self.trie.intern_dotted(raw_path);
        if interned.truncated {
            self.opacity_events
                .push(SummaryOpacityEvent::AccessPathKLimitTruncated {
                    raw_path: raw_path.to_string(),
                    collapsed_to: self.trie.format_path(interned.id),
                    line,
                });
        }
    }

    fn eval_expr(&mut self, node: &NormalizedNode) -> FlowBundle {
        let line = node.span.start_line as u32;
        let mut out = FlowBundle::default();

        // Source expression check (built-in sources have Curated trust).
        if contains_source_expression(&node.raw, Some(self.ctx.file_path)) {
            out.insert(
                PortKind::Source {
                    cwe_mask: TaintMask::ALL,
                    line,
                },
                EdgeTransformer::source(TaintMask::ALL),
                TrustLevel::Curated,
            );
        }

        match &node.kind {
            NormalizedKind::Identifier(name) => {
                if name.contains('.') {
                    self.intern_and_record_k_limit(name, line);
                }
                if let Some(fb) = self.env.get(name) {
                    out.merge_from(fb);
                } else {
                    // Dotted field read like `param.field` or `this.field`
                    if let Some((base, rest)) = name.split_once('.') {
                        if base == "this" || base == "self" {
                            if let Some(fb) = self.env.get(name) {
                                out.merge_from(fb);
                            }
                            out.insert(
                                PortKind::ReceiverField {
                                    field: rest.to_string(),
                                },
                                EdgeTransformer::identity(),
                                TrustLevel::Inferred,
                            );
                        } else if let Some(&p_idx) = self.param_indices.get(base) {
                            let segs: Vec<String> = rest.split('.').map(ToString::to_string).collect();
                            let truncated = segs.len() > tf_arena::ACCESS_PATH_K_LIMIT;
                            let kept = if truncated {
                                vec![segs[0].clone()]
                            } else {
                                segs
                            };
                            out.insert(
                                PortKind::Param {
                                    idx: p_idx,
                                    segments: kept,
                                    wildcard: truncated,
                                },
                                EdgeTransformer::identity(),
                                TrustLevel::Inferred,
                            );
                        } else if let Some(fb) = self.env.get(base) {
                            out.merge_from(fb);
                        }
                    }
                    // Fallback token match for expressions packed into raw identifier strings
                    for tok in get_word_tokens(&node.raw) {
                        if let Some(fb) = self.env.get(&tok) {
                            out.merge_from(fb);
                        }
                    }
                }
            }
            NormalizedKind::Literal(_) => {}
            NormalizedKind::Concat { parts } => {
                for p in parts {
                    let sub = self.eval_expr(p);
                    out.merge_from(&sub);
                }
            }
            NormalizedKind::Call {
                callee,
                arguments,
                star_args,
                kw_args,
            } => {
                // Recover collapsed fluent chains (`java.util.List.of(id).stream().map(x -> x)...`)
                // or higher-order lambda/method-reference calls directly from read-only `&AstNode`.
                let span_key = (
                    node.span.start_line,
                    node.span.start_column,
                    node.span.end_line,
                    node.span.end_column,
                );
                let needs_ast = callee.contains('(')
                    || node.raw.contains("->")
                    || node.raw.contains("::");
                if needs_ast {
                    if let Some(call_ast) = self.ast_index.find_matching(span_key, |n| {
                        matches!(n.kind, NodeKind::CallExpression)
                            || matches!(&n.kind, NodeKind::Unknown(t) if t == "method_invocation" || t == "call")
                    }) {
                        return eval_ast_expr(self, call_ast);
                    }
                }
                out.merge_from(&self.handle_call(callee, arguments, star_args.as_deref(), kw_args.as_deref(), line, &node.raw));
            }
            NormalizedKind::Unknown(tag) => {
                let span_key = (
                    node.span.start_line,
                    node.span.start_column,
                    node.span.end_line,
                    node.span.end_column,
                );
                if let Some(ast_node) = self.ast_index.find_matching(span_key, |n| {
                    is_recoverable_ast_node(&n.kind)
                }) {
                    return eval_ast_expr(self, ast_node);
                }
                // Default-Deny on Unhandled IR Node:
                // Conservatively propagate taint from any referenced symbols/tokens AND log opacity event.
                self.opacity_events
                    .push(SummaryOpacityEvent::UnhandledIrNode {
                        tag: tag.clone(),
                        line,
                        raw_snippet: node.raw.chars().take(120).collect(),
                    });
                for tok in get_word_tokens(&node.raw) {
                    if let Some(fb) = self.env.get(&tok) {
                        for (port, &(tr, _)) in &fb.flows {
                            out.insert(port.clone(), tr, TrustLevel::Heuristic);
                        }
                    }
                }
            }
            NormalizedKind::Block(stmts) => {
                let span_key = (
                    node.span.start_line,
                    node.span.start_column,
                    node.span.end_line,
                    node.span.end_column,
                );
                if let Some(ast_node) = self.ast_index.find_matching(span_key, |n| {
                    is_recoverable_ast_node(&n.kind)
                }) {
                    return eval_ast_expr(self, ast_node);
                }
                // In Python/Java, tree-sitter attribute/subscript/parenthesized expressions
                // are wrapped in `NormalizedKind::Block` by `Normalizer`.
                if node.raw.contains('.') && !node.raw.contains('\n') {
                    let sym = node.raw.trim();
                    if sym.starts_with("self.") || sym.starts_with("this.") {
                        let rest = sym.split_once('.').map(|(_, r)| r.trim()).unwrap_or("");
                        if let Some(fb) = self.env.get(sym) {
                            out.merge_from(fb);
                        }
                        if !rest.is_empty() {
                            out.insert(
                                PortKind::ReceiverField {
                                    field: rest.to_string(),
                                },
                                EdgeTransformer::identity(),
                                TrustLevel::Inferred,
                            );
                        }
                    } else if let Some((base, field)) = sym.split_once('.') {
                        if let Some(fb) = self.env.get(sym) {
                            out.merge_from(fb);
                        } else if !self.has_explicit_isolated_field(base, field) {
                            if let Some(fb) = self.env.get(base) {
                                out.merge_from(fb);
                            }
                        }
                    }
                }
                for s in stmts {
                    let sub = self.eval_expr(s);
                    out.merge_from(&sub);
                }
            }
            NormalizedKind::Assignment { .. }
            | NormalizedKind::If { .. }
            | NormalizedKind::For { .. }
            | NormalizedKind::While { .. }
            | NormalizedKind::DoWhile { .. }
            | NormalizedKind::Try { .. }
            | NormalizedKind::Catch { .. }
            | NormalizedKind::Return(_)
            | NormalizedKind::FunctionDefinition { .. }
            | NormalizedKind::Import { .. }
            | NormalizedKind::TypeDeclaration { .. } => {
                self.visit_stmt(node);
            }
        }

        out
    }

    fn handle_call(
        &mut self,
        callee: &str,
        arguments: &[NormalizedNode],
        star_args: Option<&str>,
        kw_args: Option<&str>,
        line: u32,
        raw: &str,
    ) -> FlowBundle {
        let mut arg_bundles: Vec<FlowBundle> =
            arguments.iter().map(|a| self.eval_expr(a)).collect();

        if let Some(sa) = star_args {
            if let Some(fb) = self.env.get(sa) {
                arg_bundles.push(fb.clone());
            }
        }
        if let Some(ka) = kw_args {
            if let Some(fb) = self.env.get(ka) {
                arg_bundles.push(fb.clone());
            }
        }

        // 1. Check higher-order / callback call through a parameter port (e.g. `fn(x)` or `cb.apply(x)`).
        let callee_base = callee.split('.').next().unwrap_or(callee);
        if let Some(&callee_param_idx) = self.param_indices.get(callee_base) {
            let mut arg_ports = Vec::new();
            for ab in &arg_bundles {
                for port in ab.flows.keys() {
                    arg_ports.push(port.clone());
                }
            }
            arg_ports.sort();
            arg_ports.dedup();
            self.param_calls.push(ParamCall {
                callee_port: PortKind::param(callee_param_idx),
                arg_ports,
                ret_port: Some(PortKind::Return),
                line,
            });
        }

        let mut ret_flow = FlowBundle::default();

        // 2. Check receiver-field taint propagation (`receiver.method(...)`)
        let mut receiver_flow = FlowBundle::default();
        if let Some((recv, _)) = callee.split_once('.') {
            if let Some(fb) = self.env.get(recv) {
                receiver_flow.merge_from(fb);
            }
        }

        let recv_opt = callee.split_once('.').map(|(r, _)| (r, receiver_flow));
        self.invoke_callee_with_normalized_args(
            callee,
            recv_opt,
            arguments,
            &[],
            &mut arg_bundles,
            line,
            raw,
            &mut ret_flow,
        )
    }

    pub(crate) fn invoke_callee_with_flows(
        &mut self,
        callee: &str,
        recv: Option<(&str, FlowBundle)>,
        arg_flows: &[FlowBundle],
        line: u32,
        raw: &str,
    ) -> FlowBundle {
        let mut arg_bundles = arg_flows.to_vec();
        let mut ret_flow = FlowBundle::default();
        self.invoke_callee_with_normalized_args(
            callee,
            recv,
            &[],
            &[],
            &mut arg_bundles,
            line,
            raw,
            &mut ret_flow,
        )
    }

    pub(crate) fn invoke_callee_with_ast_args(
        &mut self,
        callee: &str,
        recv: Option<(&str, FlowBundle)>,
        ast_args: &[AstNode],
        arg_flows: &[FlowBundle],
        line: u32,
        raw: &str,
    ) -> FlowBundle {
        let mut arg_bundles = arg_flows.to_vec();
        let mut ret_flow = FlowBundle::default();
        // If higher-order Scope G entry (e.g. `Stream.map`, `Optional.map`) receives a
        // lambda/method_reference AST arg, `arg_flows` has already evaluated it against `recv`.
        self.invoke_callee_with_normalized_args(
            callee,
            recv,
            &[],
            ast_args,
            &mut arg_bundles,
            line,
            raw,
            &mut ret_flow,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn invoke_callee_with_normalized_args(
        &mut self,
        callee: &str,
        recv: Option<(&str, FlowBundle)>,
        arguments: &[NormalizedNode],
        ast_args: &[AstNode],
        arg_bundles: &mut [FlowBundle],
        line: u32,
        raw: &str,
        ret_flow: &mut FlowBundle,
    ) -> FlowBundle {
        let (recv_name_opt, receiver_flow) = match recv {
            Some((n, f)) => (Some(n.to_string()), f),
            None => (None, FlowBundle::default()),
        };

        // 3. Built-in sink check (Curated trust)
        if let Some(sink_cwe) = map_sink_to_cwe_heuristic(callee, Some(self.ctx.file_path)) {
            let callee_low = callee.trim().to_ascii_lowercase();
            let recv_is_file_writer = recv_name_opt
                .as_deref()
                .and_then(|r| self.var_types.get(r))
                .is_some_and(|ty| {
                    matches!(
                        ty.as_str(),
                        "filewriter"
                            | "fileoutputstream"
                            | "bufferedwriter"
                            | "outputstreamwriter"
                            | "randomaccessfile"
                            | "filechannel"
                    )
                });
            let skip_file_write_xss = sink_cwe == CWE::CWE79
                && recv_is_file_writer
                && (callee_low.ends_with(".write")
                    || callee_low.ends_with(".writeline")
                    || callee_low.ends_with(".append"));

            if !skip_file_write_xss {
                // Parameterized DB execution (`cur.execute(sql, params)` / `executemany`):
                // only `arg[0]` (the SQL query string) can cause SQLi (`CWE89`), not bound params!
                let is_param_sql_exec = sink_cwe == CWE::CWE89
                    && arg_bundles.len() >= 2
                    && (callee_low == "execute"
                        || callee_low == "executemany"
                        || callee_low.ends_with(".execute")
                        || callee_low.ends_with(".executemany"));
                let sink_arg_slice: &[FlowBundle] = if is_param_sql_exec {
                    &arg_bundles[..1]
                } else {
                    &*arg_bundles
                };
                let sink_mask = cwe_to_mask(sink_cwe);
                for ab in sink_arg_slice.iter() {
                    for (port, &(tr, edge_trust)) in &ab.flows {
                        if tr.apply(TaintMask::ALL).contains_any(sink_mask) {
                            self.edges.push(SummaryEdge {
                                from: port.clone(),
                                to: PortKind::Sink {
                                    cwe_mask: sink_mask,
                                    line,
                                    callee: callee.to_string(),
                                },
                                transformer: tr,
                                trust: combine_trust(TrustLevel::Curated, &[edge_trust]),
                                line,
                            });
                        }
                    }
                }
            }
        }

        // 4. Explicit receiver-mutating Cookie.setSecure(true) check (`CWE614` only)
        let callee_lower_pre = callee.trim().to_ascii_lowercase();
        if callee_lower_pre == "setsecure" || callee_lower_pre.ends_with(".setsecure") {
            let is_secure_true = if let Some(arg0) = arguments.first() {
                matches!(
                    eval_const_normalized(arg0, &self.const_env),
                    Some(ConstVal::Bool(true))
                )
            } else {
                let compact: String = raw
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>()
                    .to_ascii_lowercase();
                compact.contains(".setsecure(true)") || compact.starts_with("setsecure(true)")
            };
            if is_secure_true {
                let cwe614_mask = cwe_to_mask(CWE::CWE614);
                if let Some(recv_name) = recv_name_opt.as_deref() {
                    if let Some(fb) = self.env.get_mut(recv_name) {
                        let _ = fb.apply_sanitizer_all_branches(cwe614_mask, TrustLevel::Curated);
                    }
                }
                return ret_flow.clone();
            }
        }

        // 5. External Model Registry check (capped at Inferred unless explicitly allowlisted)
        if let Some(reg) = self.ctx.model_registry {
            let lang = self.ctx.language;
            if let Some(sink_entry) = reg.match_sink(callee, lang) {
                let sink_mask = cwe_to_mask(sink_entry.cwe);
                let model_trust = crate::trust::cap_repo_model_trust(
                    TrustLevel::Curated,
                    self.ctx.external_models_allowlisted,
                );
                for (idx, ab) in arg_bundles.iter().enumerate() {
                    if sink_entry.arg_indices.is_empty() || sink_entry.arg_indices.contains(&idx) {
                        for (port, &(tr, edge_trust)) in &ab.flows {
                            if tr.apply(TaintMask::ALL).contains_any(sink_mask) {
                                self.edges.push(SummaryEdge {
                                    from: port.clone(),
                                    to: PortKind::Sink {
                                        cwe_mask: sink_mask,
                                        line,
                                        callee: callee.to_string(),
                                    },
                                    transformer: tr,
                                    trust: combine_trust(model_trust, &[edge_trust]),
                                    line,
                                });
                            }
                        }
                    }
                }
            }
            if let Some(san_entry) = reg.match_sanitizer(callee, lang) {
                // Untrusted repo models cap at Inferred -> apply_sanitizer will NOT clear keep_mask!
                let san_trust = crate::trust::cap_repo_model_trust(
                    TrustLevel::Curated,
                    self.ctx.external_models_allowlisted,
                );
                let mut san_mask = TaintMask::EMPTY;
                for &cwe in &san_entry.cwes {
                    san_mask = san_mask.union(cwe_to_mask(cwe));
                }
                for ab in arg_bundles.iter_mut() {
                    let _ = ab.apply_sanitizer_all_branches(san_mask, san_trust);
                    ret_flow.merge_from(ab);
                }
                return ret_flow.clone();
            }
        }

        // 6. Callee summary instantiation (intra-project multi-hop & field-sensitive DTOs)
        let callee_lower = callee.to_lowercase();
        let method_only = callee_lower
            .rsplit('.')
            .next()
            .unwrap_or(&callee_lower)
            .to_string();
        let typed_key = recv_name_opt
            .as_deref()
            .and_then(|r| self.var_types.get(r))
            .map(|ty| format!("{ty}.{method_only}"));
        if let Some(callee_sum) = typed_key
            .as_ref()
            .and_then(|tk| self.ctx.callee_summaries.get(tk))
            .or_else(|| self.ctx.callee_summaries.get(&callee_lower))
            .or_else(|| self.ctx.callee_summaries.get(&method_only))
        {
            let has_explicit_receiver_param = callee.contains('.')
                && callee_sum
                    .param_names
                    .first()
                    .is_some_and(|p| p == "self" || p == "this");

            for edge in &callee_sum.edges {
                let mut field_read_bundle: Option<FlowBundle> = None;
                let source_fb: Option<&FlowBundle> = match &edge.from {
                    PortKind::Param { idx, .. } => {
                        let p_idx = usize::from(*idx);
                        if has_explicit_receiver_param {
                            if p_idx == 0 {
                                if !receiver_flow.is_empty() {
                                    Some(&receiver_flow)
                                } else {
                                    None
                                }
                            } else {
                                arg_bundles.get(p_idx - 1)
                            }
                        } else {
                            arg_bundles.get(p_idx)
                        }
                    }
                    PortKind::ReceiverField { field } => {
                        if let Some(recv) = recv_name_opt.as_deref() {
                            let fkey = format!("{recv}.{field}");
                            if let Some(fb) = self.env.get(&fkey) {
                                field_read_bundle = Some(fb.clone());
                            } else if !self.has_explicit_isolated_field(recv, field)
                                && !receiver_flow.is_empty()
                            {
                                field_read_bundle = Some(receiver_flow.clone());
                            }
                        }
                        field_read_bundle.as_ref()
                    }
                    PortKind::Receiver => {
                        if !receiver_flow.is_empty() {
                            Some(&receiver_flow)
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(arg_fb) = source_fb {
                    for (caller_port, &(arg_tr, arg_trust)) in &arg_fb.flows {
                        let composed = EdgeTransformer::compose(arg_tr, edge.transformer);
                        let combined_trust =
                            combine_trust(callee_sum.trust, &[arg_trust, edge.trust]);
                        match &edge.to {
                            PortKind::Return => {
                                ret_flow.insert(caller_port.clone(), composed, combined_trust);
                            }
                            PortKind::Sink {
                                cwe_mask,
                                callee: sink_callee,
                                ..
                            } => {
                                if composed.apply(TaintMask::ALL).contains_any(*cwe_mask) {
                                    self.edges.push(SummaryEdge {
                                        from: caller_port.clone(),
                                        to: PortKind::Sink {
                                            cwe_mask: *cwe_mask,
                                            line,
                                            callee: sink_callee.clone(),
                                        },
                                        transformer: composed,
                                        trust: combined_trust,
                                        line,
                                    });
                                }
                            }
                            PortKind::ReceiverField { field } => {
                                if let Some(recv) = recv_name_opt.as_deref() {
                                    self.isolated_field_receivers.insert(recv.to_string());
                                    let fkey = format!("{recv}.{field}");
                                    let entry = self.env.entry(fkey).or_default();
                                    entry.insert(caller_port.clone(), composed, combined_trust);
                                }
                            }
                            PortKind::Receiver => {
                                if let Some(recv) = recv_name_opt.as_deref() {
                                    self.env
                                        .entry(recv.to_string())
                                        .or_default()
                                        .insert(caller_port.clone(), composed, combined_trust);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }

            // Instantiate higher-order/decorator/callback ParamCalls when caller supplies a known function name
            for pc in &callee_sum.param_calls {
                if let PortKind::Param { idx: cb_idx, .. } = pc.callee_port {
                    if let Some(cb_arg_node) = arguments.get(usize::from(cb_idx)) {
                        let cb_name = cb_arg_node.raw.trim().to_ascii_lowercase();
                        let cb_short = cb_name.rsplit('.').next().unwrap_or(&cb_name);
                        if let Some(cb_sum) = self
                            .ctx
                            .callee_summaries
                            .get(&cb_name)
                            .or_else(|| self.ctx.callee_summaries.get(cb_short))
                        {
                            for cb_edge in &cb_sum.edges {
                                if let PortKind::Param { idx: inner_idx, .. } = cb_edge.from {
                                    if let Some(PortKind::Param {
                                        idx: caller_arg_idx, ..
                                    }) = pc.arg_ports.get(usize::from(inner_idx))
                                    {
                                        if let Some(arg_fb) =
                                            arg_bundles.get(usize::from(*caller_arg_idx))
                                        {
                                            for (caller_port, &(arg_tr, arg_trust)) in
                                                &arg_fb.flows
                                            {
                                                let composed = EdgeTransformer::compose(
                                                    arg_tr,
                                                    cb_edge.transformer,
                                                );
                                                let combined_trust = combine_trust(
                                                    callee_sum.trust,
                                                    &[cb_sum.trust, arg_trust, cb_edge.trust],
                                                );
                                                match &cb_edge.to {
                                                    PortKind::Return => {
                                                        ret_flow.insert(
                                                            caller_port.clone(),
                                                            composed,
                                                            combined_trust,
                                                        );
                                                    }
                                                    PortKind::Sink {
                                                        cwe_mask,
                                                        callee: sink_callee,
                                                        ..
                                                    } if composed
                                                        .apply(TaintMask::ALL)
                                                        .contains_any(*cwe_mask) =>
                                                    {
                                                        self.edges.push(SummaryEdge {
                                                            from: caller_port.clone(),
                                                            to: PortKind::Sink {
                                                                cwe_mask: *cwe_mask,
                                                                line,
                                                                callee: sink_callee.clone(),
                                                            },
                                                            transformer: composed,
                                                            trust: combined_trust,
                                                            line,
                                                        });
                                                    }
                                                    _ => {}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            return ret_flow.clone();
        }

        // 6.25 Exact constant-key Map & constant-index List container precision
        if let Some(recv) = recv_name_opt.as_deref() {
            match method_only.as_str() {
                "put" if arg_bundles.len() >= 2 && self.map_key_envs.contains_key(recv) => {
                    if let Some(ConstVal::Str(k)) =
                        self.eval_const_call_arg(arguments, ast_args, 0)
                    {
                        self.map_key_envs
                            .entry(recv.to_string())
                            .or_default()
                            .insert(k, arg_bundles[1].clone());
                    } else {
                        self.map_unknown_keys.insert(recv.to_string());
                    }
                    self.env
                        .entry(recv.to_string())
                        .or_default()
                        .merge_from(&arg_bundles[1]);
                    return FlowBundle::default();
                }
                "get" if !arg_bundles.is_empty() && self.map_key_envs.contains_key(recv) => {
                    if !self.map_unknown_keys.contains(recv) {
                        if let Some(ConstVal::Str(k)) =
                            self.eval_const_call_arg(arguments, ast_args, 0)
                        {
                            return self
                                .map_key_envs
                                .get(recv)
                                .and_then(|m| m.get(&k))
                                .cloned()
                                .unwrap_or_default();
                        }
                    }
                    return receiver_flow;
                }
                "append" | "add" if !arg_bundles.is_empty() && self.list_elems.contains_key(recv) => {
                    if let Some(Some(vec)) = self.list_elems.get_mut(recv) {
                        vec.push(arg_bundles[0].clone());
                    }
                    self.env
                        .entry(recv.to_string())
                        .or_default()
                        .merge_from(&arg_bundles[0]);
                    return FlowBundle::default();
                }
                "pop" if self.list_elems.contains_key(recv) => {
                    let pop_const_idx = if arguments.is_empty() && ast_args.is_empty() {
                        None
                    } else {
                        Some(self.eval_const_call_arg(arguments, ast_args, 0))
                    };
                    let mut out_pop = None;
                    if let Some(Some(vec)) = self.list_elems.get_mut(recv) {
                        match pop_const_idx {
                            None => {
                                out_pop = vec.pop();
                            }
                            Some(Some(ConstVal::Int(raw_i))) => {
                                let idx_opt = if raw_i < 0 {
                                    (vec.len() as i64).checked_add(raw_i)
                                } else {
                                    Some(raw_i)
                                };
                                if let Some(pos) =
                                    idx_opt.filter(|&i| i >= 0 && (i as usize) < vec.len())
                                {
                                    out_pop = Some(vec.remove(pos as usize));
                                }
                            }
                            Some(_) => {}
                        }
                    }
                    if let Some(popped) = out_pop {
                        return popped;
                    }
                    self.list_elems.insert(recv.to_string(), None);
                    return receiver_flow;
                }
                _ => {}
            }
        }

        // 6.5 Scope G Curated Offline Stdlib / Framework Catalog (`TrustLevel::Curated`)
        if let Some(entry) = ScopeGCatalog::lookup(self.ctx.language, callee)
            .or_else(|| typed_key.as_deref().and_then(|tk| ScopeGCatalog::lookup(self.ctx.language, tk)))
        {
            match entry.kind {
                ScopeGKind::Sanitizer { kill_mask, .. } => {
                    for ab in arg_bundles.iter_mut() {
                        let _ = ab.apply_sanitizer_all_branches(kill_mask, entry.trust);
                        ret_flow.merge_from(ab);
                    }
                    return ret_flow.clone();
                }
                ScopeGKind::Propagator {
                    propagate_receiver,
                    propagate_args,
                    mutates_receiver,
                    higher_order_arg_idx,
                } => {
                    if let Some(ho_idx) = higher_order_arg_idx {
                        // Stream.map / flatMap / Optional.map / Optional.orElseGet:
                        // If lambda/method_ref was already evaluated into arg_bundles[ho_idx],
                        // its output represents the transformed receiver value!
                        if let Some(ho_flow) = arg_bundles.get(ho_idx) {
                            for (port, &(tr, edge_trust)) in &ho_flow.flows {
                                ret_flow.insert(
                                    port.clone(),
                                    tr,
                                    combine_trust(entry.trust, &[edge_trust]),
                                );
                            }
                            return ret_flow.clone();
                        }
                    }
                    if propagate_receiver {
                        for (port, &(tr, edge_trust)) in &receiver_flow.flows {
                            ret_flow.insert(
                                port.clone(),
                                tr,
                                combine_trust(entry.trust, &[edge_trust]),
                            );
                        }
                    }
                    if propagate_args {
                        for ab in arg_bundles.iter() {
                            for (port, &(tr, edge_trust)) in &ab.flows {
                                ret_flow.insert(
                                    port.clone(),
                                    tr,
                                    combine_trust(entry.trust, &[edge_trust]),
                                );
                            }
                        }
                    }
                    if mutates_receiver {
                        if let Some(recv) = recv_name_opt.as_deref() {
                            self.env
                                .entry(recv.to_string())
                                .or_default()
                                .merge_from(ret_flow);
                        }
                    }
                    return ret_flow.clone();
                }
                ScopeGKind::Sink { sink_mask, .. } => {
                    for ab in arg_bundles.iter() {
                        for (port, &(tr, edge_trust)) in &ab.flows {
                            if tr.apply(TaintMask::ALL).contains_any(sink_mask) {
                                self.edges.push(SummaryEdge {
                                    from: port.clone(),
                                    to: PortKind::Sink {
                                        cwe_mask: sink_mask,
                                        line,
                                        callee: callee.to_string(),
                                    },
                                    transformer: tr,
                                    trust: combine_trust(entry.trust, &[edge_trust]),
                                    line,
                                });
                            }
                        }
                    }
                    return ret_flow.clone();
                }
            }
        }

        // 6.75 Built-in sanitizer pattern fallback (checked AFTER local callee_summaries and Scope G
        // so user-defined helpers like `maybe_clean` are analyzed via their real body rather than name!)
        let sanitized_cwes = get_sanitized_cwes_for_callee(callee);
        if !sanitized_cwes.is_empty() {
            let mut san_mask = TaintMask::EMPTY;
            for cwe in sanitized_cwes {
                san_mask = san_mask.union(cwe_to_mask(cwe));
            }
            for ab in arg_bundles.iter_mut() {
                let _ = ab.apply_sanitizer_all_branches(san_mask, TrustLevel::Curated);
                ret_flow.merge_from(ab);
            }
            return ret_flow.clone();
        }

        // 7. Conservative unresolved-call propagation (May-Propagate / Heuristic + Gap log)
        let any_tainted_arg = arg_bundles.iter().any(|b| !b.is_empty()) || !receiver_flow.is_empty();
        let is_known_builtin = contains_source_expression(raw, Some(self.ctx.file_path))
            || contains_source_expression(callee, Some(self.ctx.file_path))
            || map_sink_to_cwe_heuristic(callee, Some(self.ctx.file_path)).is_some()
            || !get_sanitized_cwes_for_callee(callee).is_empty()
            || ScopeGCatalog::lookup(self.ctx.language, callee).is_some()
            || self.ctx.model_registry.is_some_and(|reg| {
                reg.match_sink(callee, self.ctx.language).is_some()
                    || reg.match_sanitizer(callee, self.ctx.language).is_some()
                    || reg.match_propagator(callee, self.ctx.language).is_some()
            });
        if !callee.is_empty() && callee != "unknown" && !is_known_builtin {
            self.opacity_events.push(SummaryOpacityEvent::UnresolvedCall {
                callee: callee.to_string(),
                line,
                on_tainted_input: any_tainted_arg,
            });
        }
        // Propagate receiver + argument flows conservatively to return value at Heuristic trust
        for (port, &(tr, _)) in &receiver_flow.flows {
            ret_flow.insert(port.clone(), tr, TrustLevel::Heuristic);
        }
        for ab in arg_bundles.iter() {
            for (port, &(tr, _)) in &ab.flows {
                ret_flow.insert(port.clone(), tr, TrustLevel::Heuristic);
            }
        }
        // Mutation discipline: under Aliased mode, propagate tainted args into other identifier args
        if self.ctx.mutation_mode == MutationMode::Aliased && arg_bundles.len() >= 2 {
            let mut combined_args = FlowBundle::default();
            for ab in arg_bundles.iter() {
                combined_args.merge_from(ab);
            }
            for arg_node in arguments {
                if let NormalizedKind::Identifier(arg_name) = &arg_node.kind {
                    if !arg_name.is_empty() {
                        let entry = self.env.entry(arg_name.clone()).or_default();
                        for (port, &(tr, _)) in &combined_args.flows {
                            entry.insert(port.clone(), tr, TrustLevel::Heuristic);
                        }
                    }
                }
            }
        }

        // Source expression fallback on call raw string
        if contains_source_expression(raw, Some(self.ctx.file_path)) {
            ret_flow.insert(
                PortKind::Source {
                    cwe_mask: TaintMask::ALL,
                    line,
                },
                EdgeTransformer::source(TaintMask::ALL),
                TrustLevel::Curated,
            );
        }

        ret_flow.clone()
    }

    fn eval_const_call_arg(
        &self,
        arguments: &[NormalizedNode],
        ast_args: &[AstNode],
        idx: usize,
    ) -> Option<ConstVal> {
        if let Some(arg_node) = arguments.get(idx) {
            return eval_const_normalized(arg_node, &self.const_env);
        }
        if let Some(ast_node) = ast_args.get(idx) {
            return eval_const_expr(&ast_node.raw, &self.const_env);
        }
        None
    }

    fn visit_stmt(&mut self, node: &NormalizedNode) {
        let line = node.span.start_line as u32;
        match &node.kind {
            NormalizedKind::Block(stmts) => {
                let span_key = (
                    node.span.start_line,
                    node.span.start_column,
                    node.span.end_line,
                    node.span.end_column,
                );
                if let Some(switch_ast) = self.ast_index.find_matching(span_key, |n| {
                    matches!(&n.kind, NodeKind::Unknown(t) if t == "switch_expression" || t == "switch_statement")
                }) {
                    if self.try_visit_const_switch(node, switch_ast) {
                        return;
                    }
                }
                for s in stmts {
                    self.visit_stmt(s);
                }
            }
            NormalizedKind::Assignment { lhs, rhs } => {
                let rhs_flow = self.eval_expr(rhs);
                let rhs_const = if rhs_flow.is_empty() {
                    eval_const_normalized(rhs, &self.const_env)
                } else {
                    None
                };
                let rhs_trim = rhs.raw.trim();
                let is_empty_list_init = rhs_trim == "[]"
                    || (rhs_trim.starts_with("new ") && rhs_trim.contains("ArrayList"))
                    || rhs_trim == "list()";
                let is_empty_map_init = rhs_trim == "{}"
                    || (rhs_trim.starts_with("new ")
                        && (rhs_trim.contains("HashMap")
                            || rhs_trim.contains("LinkedHashMap")
                            || rhs_trim.contains("TreeMap")))
                    || rhs_trim == "dict()";

                // Python subscript assignment `dict_var["k"] = rhs`
                let lhs_trim = lhs.raw.trim();
                if let Some((base_raw, idx_bracket)) = lhs_trim.split_once('[') {
                    if let Some(idx_inner) = idx_bracket.strip_suffix(']') {
                        let base_name = base_raw.trim();
                        if self.map_key_envs.contains_key(base_name) {
                            if let Some(ConstVal::Str(k)) =
                                eval_const_expr(idx_inner, &self.const_env)
                            {
                                self.map_key_envs
                                    .entry(base_name.to_string())
                                    .or_default()
                                    .insert(k, rhs_flow.clone());
                            } else {
                                self.map_unknown_keys.insert(base_name.to_string());
                            }
                            self.env
                                .entry(base_name.to_string())
                                .or_default()
                                .merge_from(&rhs_flow);
                            return;
                        }
                        if self.list_elems.contains_key(base_name) {
                            self.list_elems.insert(base_name.to_string(), None);
                            self.env
                                .entry(base_name.to_string())
                                .or_default()
                                .merge_from(&rhs_flow);
                            return;
                        }
                    }
                }

                let lhs_name_owned: Option<String> = match &lhs.kind {
                    NormalizedKind::Identifier(name) => Some(name.clone()),
                    NormalizedKind::Block(_) if !lhs.raw.contains('\n') && !lhs.raw.trim().is_empty() => {
                        Some(lhs.raw.trim().to_string())
                    }
                    _ => None,
                };
                if let Some(lhs_name) = lhs_name_owned {
                    if lhs_name.contains('.') {
                        self.intern_and_record_k_limit(&lhs_name, line);
                    } else {
                        if let Some(cval) = rhs_const {
                            self.const_env.insert(lhs_name.clone(), cval);
                        } else {
                            self.const_env.remove(&lhs_name);
                        }
                        if is_empty_list_init {
                            self.list_elems.insert(lhs_name.clone(), Some(Vec::new()));
                            self.map_key_envs.remove(&lhs_name);
                            self.map_unknown_keys.remove(&lhs_name);
                        } else if is_empty_map_init {
                            self.map_key_envs.insert(lhs_name.clone(), BTreeMap::new());
                            self.map_unknown_keys.remove(&lhs_name);
                            self.list_elems.remove(&lhs_name);
                        } else {
                            self.list_elems.remove(&lhs_name);
                            self.map_key_envs.remove(&lhs_name);
                            self.map_unknown_keys.remove(&lhs_name);
                        }
                    }
                    // Direct receiver field mutation: `self.f = param` / `this.f = param`
                    if let Some((recv, field)) = lhs_name.split_once('.') {
                        if recv == "this" || recv == "self" {
                            for (port, &(tr, trust)) in &rhs_flow.flows {
                                self.edges.push(SummaryEdge {
                                    from: port.clone(),
                                    to: PortKind::ReceiverField {
                                        field: field.to_string(),
                                    },
                                    transformer: tr,
                                    trust,
                                    line,
                                });
                            }
                            self.env.insert(lhs_name, rhs_flow);
                            return;
                        }
                        self.isolated_field_receivers.insert(recv.to_string());
                        if self.ctx.mutation_mode == MutationMode::Aliased {
                            self.env
                                .entry(recv.to_string())
                                .or_default()
                                .merge_from(&rhs_flow);
                        }
                    }
                    if !lhs_name.contains('.') {
                        let is_file_open_rhs = matches!(
                            &rhs.kind,
                            NormalizedKind::Call { callee, .. }
                                if matches!(
                                    callee.trim().to_ascii_lowercase().as_str(),
                                    "open" | "io.open" | "codecs.open"
                                ) || callee.trim().to_ascii_lowercase().ends_with(".open")
                        );
                        if is_file_open_rhs {
                            self.var_types
                                .insert(lhs_name.clone(), "filewriter".to_string());
                        }
                    }
                    self.env.insert(lhs_name, rhs_flow);
                }
            }
            NormalizedKind::Call {
                callee,
                arguments,
                star_args,
                kw_args,
            } => {
                let span_key = (
                    node.span.start_line,
                    node.span.start_column,
                    node.span.end_line,
                    node.span.end_column,
                );
                let needs_ast = callee.contains('(')
                    || node.raw.contains("->")
                    || node.raw.contains("::");
                if needs_ast {
                    if let Some(call_ast) = self.ast_index.find_matching(span_key, |n| {
                        matches!(n.kind, NodeKind::CallExpression)
                            || matches!(&n.kind, NodeKind::Unknown(t) if t == "method_invocation" || t == "call")
                    }) {
                        let _ = eval_ast_expr(self, call_ast);
                        return;
                    }
                }
                let _ = self.handle_call(
                    callee,
                    arguments,
                    star_args.as_deref(),
                    kw_args.as_deref(),
                    line,
                    &node.raw,
                );
            }
            NormalizedKind::Return(expr) => {
                let ret_flow = self.eval_expr(expr);
                for (port, &(tr, trust)) in &ret_flow.flows {
                    self.edges.push(SummaryEdge {
                        from: port.clone(),
                        to: PortKind::Return,
                        transformer: tr,
                        trust,
                        line,
                    });
                }
            }
            NormalizedKind::If {
                condition,
                consequent,
                alternate,
            } => {
                let _ = self.eval_expr(condition);
                if let Some(const_branch) = eval_const_normalized(condition, &self.const_env)
                    .and_then(|v| v.as_truthy())
                {
                    if const_branch {
                        self.visit_stmt(consequent);
                    } else if let Some(alt) = alternate {
                        self.visit_stmt(alt);
                    }
                    return;
                }

                let saved_env = self.env.clone();
                let saved_const = self.const_env.clone();
                let saved_map_keys = self.map_key_envs.clone();
                let saved_map_unk = self.map_unknown_keys.clone();
                let saved_lists = self.list_elems.clone();

                // Then branch
                self.visit_stmt(consequent);
                let then_env = self.env.clone();
                let then_const = self.const_env.clone();
                let then_map_keys = self.map_key_envs.clone();
                let then_map_unk = self.map_unknown_keys.clone();
                let then_lists = self.list_elems.clone();

                // Else branch (starts from pre-branch `saved_env`)
                self.env = saved_env;
                self.const_env = saved_const;
                self.map_key_envs = saved_map_keys;
                self.map_unknown_keys = saved_map_unk;
                self.list_elems = saved_lists;
                if let Some(alt) = alternate {
                    self.visit_stmt(alt);
                }
                let else_env = self.env.clone();
                let else_const = self.const_env.clone();
                let else_map_keys = self.map_key_envs.clone();
                let else_map_unk = self.map_unknown_keys.clone();
                let else_lists = self.list_elems.clone();

                // Join environments across all variables deterministically
                self.env = join_env_maps(&then_env, &else_env);
                self.const_env = intersect_const_envs(&then_const, &else_const);
                self.map_key_envs = join_nested_map_envs(&then_map_keys, &else_map_keys);
                self.map_unknown_keys = then_map_unk.union(&else_map_unk).cloned().collect();
                self.list_elems = join_list_elems(&then_lists, &else_lists);
            }
            NormalizedKind::For {
                init,
                condition,
                update,
                body,
            } => {
                if let Some(i) = init {
                    self.visit_stmt(i);
                }
                let mut mutated = BTreeSet::new();
                collect_assigned_vars(body, &mut mutated);
                if let Some(u) = update {
                    collect_assigned_vars(u, &mut mutated);
                }
                for v in &mutated {
                    self.const_env.remove(v);
                }
                if let Some(c) = condition {
                    let _ = self.eval_expr(c);
                }
                self.visit_stmt(body);
                if let Some(u) = update {
                    self.visit_stmt(u);
                }
                for v in &mutated {
                    self.const_env.remove(v);
                }
            }
            NormalizedKind::While { condition, body }
            | NormalizedKind::DoWhile { body, condition } => {
                let mut mutated = BTreeSet::new();
                collect_assigned_vars(body, &mut mutated);
                for v in &mutated {
                    self.const_env.remove(v);
                }
                let _ = self.eval_expr(condition);
                self.visit_stmt(body);
                for v in &mutated {
                    self.const_env.remove(v);
                }
            }
            NormalizedKind::Try {
                body,
                catch_clauses,
                finally_clause,
            } => {
                let pre_try_env = self.env.clone();
                let pre_try_const = self.const_env.clone();
                self.visit_stmt(body);
                let mut joined_env = self.env.clone();
                let after_try_const = self.const_env.clone();

                let mut try_mutated = BTreeSet::new();
                collect_assigned_vars(body, &mut try_mutated);

                let mut catch_consts = vec![after_try_const];
                for cc in catch_clauses {
                    let mut catch_start_env = join_env_maps(&pre_try_env, &joined_env);
                    let mut catch_const = pre_try_const.clone();
                    for v in &try_mutated {
                        catch_const.remove(v);
                    }
                    self.env = std::mem::take(&mut catch_start_env);
                    self.const_env = catch_const;
                    self.visit_stmt(cc);
                    joined_env = join_env_maps(&joined_env, &self.env);
                    catch_consts.push(self.const_env.clone());
                }
                self.env = joined_env;
                let mut merged_const = catch_consts.remove(0);
                for cc in &catch_consts {
                    merged_const = intersect_const_envs(&merged_const, cc);
                }
                self.const_env = merged_const;
                if let Some(fin) = finally_clause {
                    self.visit_stmt(fin);
                }
            }
            NormalizedKind::Catch { parameter, body } => {
                let catch_var = parameter
                    .as_deref()
                    .map(clean_parameter_name)
                    .filter(|s| !s.is_empty());
                let prev_env = catch_var.as_ref().and_then(|v| self.env.remove(v));
                let prev_const = catch_var.as_ref().and_then(|v| self.const_env.remove(v));
                self.visit_stmt(body);
                if let Some(v) = catch_var {
                    match prev_env {
                        Some(fb) => {
                            self.env.insert(v.clone(), fb);
                        }
                        None => {
                            self.env.remove(&v);
                        }
                    }
                    match prev_const {
                        Some(cv) => {
                            self.const_env.insert(v, cv);
                        }
                        None => {
                            self.const_env.remove(&v);
                        }
                    }
                }
            }
            NormalizedKind::Unknown(tag) => {
                self.opacity_events
                    .push(SummaryOpacityEvent::UnhandledIrNode {
                        tag: tag.clone(),
                        line,
                        raw_snippet: node.raw.chars().take(120).collect(),
                    });
            }
            NormalizedKind::TypeDeclaration {
                name,
                declared_type,
            } => {
                let base = declared_type.split('<').next().unwrap_or(declared_type).trim();
                let short = base
                    .rsplit('.')
                    .next()
                    .unwrap_or(base)
                    .trim()
                    .to_ascii_lowercase();
                let clean_name = name.trim();
                if !clean_name.is_empty() && !short.is_empty() {
                    self.var_types.insert(clean_name.to_string(), short);
                }
            }
            NormalizedKind::FunctionDefinition { .. }
            | NormalizedKind::Identifier(_)
            | NormalizedKind::Literal(_)
            | NormalizedKind::Concat { .. }
            | NormalizedKind::Import { .. } => {}
        }
    }

    fn try_visit_const_switch(&mut self, block_node: &NormalizedNode, switch_ast: &AstNode) -> bool {
        let mut selector_ast: Option<&AstNode> = None;
        let mut switch_block_ast: Option<&AstNode> = None;
        for ch in &switch_ast.children {
            match &ch.kind {
                NodeKind::Unknown(t) if t == "parenthesized_expression" => {
                    selector_ast = Some(ch);
                }
                NodeKind::Unknown(t) if t == "switch_block" => {
                    switch_block_ast = Some(ch);
                }
                _ => {}
            }
        }
        let (Some(sel_ast), Some(sb_ast)) = (selector_ast, switch_block_ast) else {
            return false;
        };

        let _ = eval_ast_expr(self, sel_ast);
        let Some(sel_val) = eval_const_expr(&sel_ast.raw, &self.const_env) else {
            return false;
        };

        let mut arms: Vec<(Vec<Option<ConstVal>>, &AstNode, bool)> = Vec::new();
        for ch in &sb_ast.children {
            let is_group = matches!(&ch.kind, NodeKind::Unknown(t) if t == "switch_block_statement_group");
            let is_rule = matches!(&ch.kind, NodeKind::Unknown(t) if t == "switch_rule");
            if !is_group && !is_rule {
                continue;
            }
            let mut labels: Vec<Option<ConstVal>> = Vec::new();
            let mut stops_fallthrough = is_rule;
            for sub in &ch.children {
                match &sub.kind {
                    NodeKind::Unknown(t) if t == "switch_label" => {
                        let raw_trim = sub.raw.trim();
                        if raw_trim.starts_with("default") {
                            labels.push(None);
                        } else {
                            let mut parsed = None;
                            for lc in &sub.children {
                                let lr = lc.raw.trim();
                                if lr != "case" && lr != ":" && lr != "->" && !lr.is_empty() {
                                    if let Some(v) = eval_const_expr(lr, &self.const_env) {
                                        parsed = Some(v);
                                        break;
                                    }
                                }
                            }
                            let Some(val) = parsed else {
                                return false;
                            };
                            labels.push(Some(val));
                        }
                    }
                    NodeKind::ReturnStatement => {
                        stops_fallthrough = true;
                    }
                    NodeKind::Unknown(t) if t == "break_statement" || t == "throw_statement" => {
                        stops_fallthrough = true;
                    }
                    _ => {}
                }
            }
            arms.push((labels, ch, stops_fallthrough));
        }
        if arms.is_empty() {
            return false;
        }

        let mut matched_idx = None;
        let mut default_idx = None;
        for (idx, (labels, _, _)) in arms.iter().enumerate() {
            for lbl in labels {
                match lbl {
                    Some(v) if ConstVal::values_equal(&sel_val, v) == Some(true) => {
                        if matched_idx.is_none() {
                            matched_idx = Some(idx);
                        }
                    }
                    None if default_idx.is_none() => {
                        default_idx = Some(idx);
                    }
                    _ => {}
                }
            }
        }

        let start_idx = matched_idx.or(default_idx);
        let Some(start) = start_idx else {
            return true;
        };

        let mut norm_by_span: BTreeMap<(usize, usize, usize, usize), &NormalizedNode> =
            BTreeMap::new();
        collect_norm_by_span(block_node, &mut norm_by_span);

        for (_, arm_ast, stops) in &arms[start..] {
            let key = (
                arm_ast.span.start_line,
                arm_ast.span.start_column,
                arm_ast.span.end_line,
                arm_ast.span.end_column,
            );
            if let Some(&arm_norm) = norm_by_span.get(&key) {
                self.visit_stmt(arm_norm);
            }
            if *stops {
                break;
            }
        }
        true
    }
}

fn collect_norm_by_span<'a>(
    node: &'a NormalizedNode,
    out: &mut BTreeMap<(usize, usize, usize, usize), &'a NormalizedNode>,
) {
    out.entry((
        node.span.start_line,
        node.span.start_column,
        node.span.end_line,
        node.span.end_column,
    ))
    .or_insert(node);
    if let NormalizedKind::Block(stmts) = &node.kind {
        for s in stmts {
            collect_norm_by_span(s, out);
        }
    }
}

fn join_env_maps(
    then_env: &BTreeMap<String, FlowBundle>,
    else_env: &BTreeMap<String, FlowBundle>,
) -> BTreeMap<String, FlowBundle> {
    let mut all_vars: BTreeSet<String> = BTreeSet::new();
    all_vars.extend(then_env.keys().cloned());
    all_vars.extend(else_env.keys().cloned());

    let mut joined_env = BTreeMap::new();
    for var in all_vars {
        match (then_env.get(&var), else_env.get(&var)) {
            (Some(a), Some(b)) => {
                joined_env.insert(var, FlowBundle::join(a, b));
            }
            (Some(a), None) | (None, Some(a)) => {
                joined_env.insert(var, a.clone());
            }
            (None, None) => {}
        }
    }
    joined_env
}

fn intersect_const_envs(
    a: &BTreeMap<String, ConstVal>,
    b: &BTreeMap<String, ConstVal>,
) -> BTreeMap<String, ConstVal> {
    let mut out = BTreeMap::new();
    for (k, v) in a {
        if b.get(k) == Some(v) {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

fn join_nested_map_envs(
    a: &BTreeMap<String, BTreeMap<String, FlowBundle>>,
    b: &BTreeMap<String, BTreeMap<String, FlowBundle>>,
) -> BTreeMap<String, BTreeMap<String, FlowBundle>> {
    let mut vars: BTreeSet<String> = BTreeSet::new();
    vars.extend(a.keys().cloned());
    vars.extend(b.keys().cloned());
    let mut out = BTreeMap::new();
    for v in vars {
        match (a.get(&v), b.get(&v)) {
            (Some(ma), Some(mb)) => {
                out.insert(v, join_env_maps(ma, mb));
            }
            (Some(m), None) | (None, Some(m)) => {
                out.insert(v, m.clone());
            }
            (None, None) => {}
        }
    }
    out
}

fn join_list_elems(
    a: &BTreeMap<String, Option<Vec<FlowBundle>>>,
    b: &BTreeMap<String, Option<Vec<FlowBundle>>>,
) -> BTreeMap<String, Option<Vec<FlowBundle>>> {
    let mut vars: BTreeSet<String> = BTreeSet::new();
    vars.extend(a.keys().cloned());
    vars.extend(b.keys().cloned());
    let mut out = BTreeMap::new();
    for v in vars {
        match (a.get(&v), b.get(&v)) {
            (Some(Some(va)), Some(Some(vb))) if va.len() == vb.len() => {
                let joined = va
                    .iter()
                    .zip(vb.iter())
                    .map(|(x, y)| FlowBundle::join(x, y))
                    .collect();
                out.insert(v, Some(joined));
            }
            (Some(Some(va)), None) | (None, Some(Some(va))) => {
                out.insert(v, Some(va.clone()));
            }
            _ => {
                out.insert(v, None);
            }
        }
    }
    out
}

fn is_recoverable_ast_node(kind: &NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::Unknown(t)
            if matches!(
                t.as_str(),
                "list_comprehension"
                    | "dict_comprehension"
                    | "set_comprehension"
                    | "generator_expression"
                    | "conditional_expression"
                    | "ternary_expression"
                    | "lambda_expression"
                    | "method_reference"
                    | "lambda"
                    | "subscript"
                    | "array_access"
                    | "field_access"
                    | "attribute"
                    | "await"
                    | "method_invocation"
                    | "object_creation_expression"
                    | "string"
                    | "interpolation"
                    | "f_string"
                    | "formatted_string"
            )
    )
}

/// Summarizes a single function directly from TaintFlow's `NormalizedNode` body.
pub fn summarize_function(
    fn_name: &str,
    enclosing_type: Option<String>,
    params: &[String],
    body: &[NormalizedNode],
    ctx: &SummarizerContext<'_>,
) -> FunctionSummary {
    let mut analyzer = LocalAnalyzer::new(params, ctx);
    for stmt in body {
        analyzer.visit_stmt(stmt);
    }

    let edge_trusts: Vec<TrustLevel> = analyzer.edges.iter().map(|e| e.trust).collect();
    let overall_trust = if edge_trusts.is_empty() {
        TrustLevel::Inferred
    } else {
        combine_trust(TrustLevel::Curated, &edge_trusts)
    };

    let fn_start_line = body
        .first()
        .map(|n| n.span.start_line as u32)
        .unwrap_or(0);

    // Convert edge & port line numbers to relative offsets from `fn_start_line`
    // so comment/whitespace shifts above a function preserve cache hits AND yield exact lines.
    for edge in &mut analyzer.edges {
        edge.line = edge.line.saturating_sub(fn_start_line);
        if let PortKind::Source { line, .. } | PortKind::Sink { line, .. } = &mut edge.from {
            *line = line.saturating_sub(fn_start_line);
        }
        if let PortKind::Source { line, .. } | PortKind::Sink { line, .. } = &mut edge.to {
            *line = line.saturating_sub(fn_start_line);
        }
    }

    let mut summary = FunctionSummary {
        fn_name: fn_name.to_string(),
        enclosing_type,
        file_path: ctx.file_path.to_string(),
        fn_start_line,
        param_count: analyzer.param_names.len() as u16,
        param_names: analyzer.param_names,
        edges: analyzer.edges,
        param_calls: analyzer.param_calls,
        trust: overall_trust,
        opacity_events: analyzer.opacity_events,
        is_widened: false,
        summary_hash: HashDigest::ZERO,
    };
    summary.refresh_hash();
    summary
}
