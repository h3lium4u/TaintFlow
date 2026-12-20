//! `NormalizedNode`-direct IDE bitmask summarizer with Default-Deny unhandled IR
//! propagation, branch-join algebraic sanitization, and deterministic summary hashing.

use normalizer::{NormalizedKind, NormalizedNode};
use parser::{AstNode, NodeKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use taint::models::ActiveModelRegistry;
use taint::{
    clean_parameter_name, contains_source_expression, get_sanitized_cwes_for_callee,
    get_word_tokens, is_annotated_web_param, is_python_html_response_callee,
    is_python_logging_callee, is_redacted_or_hashed_expr, is_sensitive_credential_name,
    is_yaml_safe_loader_call, map_sink_to_cwe_heuristic, CWE,
};
use tf_arena::{AccessPathTrie, DeterministicHasher, HashDigest, SymId, SymInterner, TaintMask};

use crate::charset::CharSetMask;

use crate::algebra::{EdgeTransformer, MutationMode, ParamCall, PortKind, SummaryEdge};
use crate::ast_recovery::{
    eval_ast_expr, extract_const_literal_maps_from_ast, extract_var_types_from_ast, AstSpanIndex,
};
use crate::const_eval::{collect_assigned_vars, eval_const_expr, eval_const_normalized, ConstVal};
use crate::grammar::{analyze_string_grammar, is_proven_parameterized_call, GrammarMask};
use crate::model_pack::{ModelPackStore, ResolvedPackEntry};
use crate::scope_g::{ScopeGCatalog, ScopeGKind};
use crate::sink_args::sink_arg_relevant;
use crate::semantic_infer::{
    infer_unresolved_call_sink_v2, looks_parameterized_literal_first_arg, InferredApiDecision,
};
use crate::trust::{apply_sanitizer, combine_trust, SanitizerOutcome, TrustLevel};
use crate::typestate::{infer_hardened_cwes_from_call, is_fluent_builder_method};

// ─── 1-to-1 CWE <-> TaintMask Mapping (24 variants) ───────────────────────────

/// All 32 built-in `taint::CWE` variants in fixed bit-index order (0..31).
pub const ALL_CWES: [CWE; 33] = [
    CWE::CWE22,
    CWE::CWE78,
    CWE::CWE79,
    CWE::CWE89,
    CWE::CWE90,
    CWE::CWE94,
    CWE::CWE113,
    CWE::CWE117,
    CWE::CWE208,
    CWE::CWE209,
    CWE::CWE295,
    CWE::CWE327,
    CWE::CWE328,
    CWE::CWE329,
    CWE::CWE330,
    CWE::CWE338,
    CWE::CWE347,
    CWE::CWE362,
    CWE::CWE377,
    CWE::CWE400,
    CWE::CWE470,
    CWE::CWE501,
    CWE::CWE502,
    CWE::CWE532,
    CWE::CWE601,
    CWE::CWE611,
    CWE::CWE614,
    CWE::CWE643,
    CWE::CWE755,
    CWE::CWE798,
    CWE::CWE915,
    CWE::CWE918,
    CWE::CWE943,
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
        CWE::CWE532 => 18,
        CWE::CWE94 => 19,
        CWE::CWE755 => 20,
        CWE::CWE329 => 21,
        CWE::CWE347 => 22,
        CWE::CWE362 => 23,
        CWE::CWE943 => 24,
        CWE::CWE611 => 25,
        CWE::CWE208 => 26,
        CWE::CWE117 => 27,
        CWE::CWE470 => 28,
        CWE::CWE295 => 29,
        CWE::CWE377 => 30,
        CWE::CWE915 => 31,
        CWE::CWE209 => 32,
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
            h.update_u128(e.transformer.keep_mask.bits());
            h.update_u128(e.transformer.gen_mask.bits());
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
            h.update_u128(cwe_mask.bits());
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
            h.update_u128(cwe_mask.bits());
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
    /// Optional file/class-scope constant-literal map/dict identifiers (`Map.of`, `{k: "lit"}`).
    pub file_const_maps: Option<&'a BTreeSet<String>>,
    /// Optional Python exception class `__init__` mapping: lowercase class name -> `(arg_idx, attr_name)`.
    pub exc_init_fields: Option<&'a BTreeMap<String, Vec<(usize, String)>>>,
    /// Optional layered declarative YAML/JSON model packs (highest precedence over Scope G & heuristics).
    pub model_packs: Option<&'a ModelPackStore>,
    /// Optional enclosing class field types (`field_name -> lowercase_type`) for receiver devirtualization.
    pub class_field_types: Option<&'a BTreeMap<String, String>>,
    /// Enable pure-Rust zero-LLM semantic API inference (`tf-infer`) on unresolved calls.
    pub enable_semantic_infer: bool,
    /// Optional per-file import hints used by `tf-infer` Signal A (ecosystem stems).
    pub import_hints: Option<&'a [String]>,
    /// Optional collector receiving every `InferredApiDecision` fired during summarization.
    pub inferred_collector: Option<&'a std::cell::RefCell<Vec<InferredApiDecision>>>,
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
            file_const_maps: None,
            exc_init_fields: None,
            model_packs: None,
            class_field_types: None,
            enable_semantic_infer: false,
            import_hints: None,
            inferred_collector: None,
        }
    }
}

/// Compact cache-friendly per-variable abstract state indexed by `SymId(u32)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarState {
    pub taint: TaintMask,
    pub charset: CharSetMask,
    pub grammar: GrammarMask,
    pub hardened_cwes: TaintMask,
    pub is_const: bool,
}

impl Default for VarState {
    fn default() -> Self {
        Self {
            taint: TaintMask::EMPTY,
            charset: CharSetMask::TOP,
            grammar: GrammarMask(0),
            hardened_cwes: TaintMask::EMPTY,
            is_const: false,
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
    pub(crate) safe_yaml_vars: BTreeSet<String>,
    pub(crate) list_elems: BTreeMap<String, Option<Vec<FlowBundle>>>,
    pub(crate) isolated_field_receivers: BTreeSet<String>,
    pub(crate) const_literal_maps: BTreeSet<String>,
    pub(crate) unsafe_jackson_mappers: BTreeSet<String>,
    pub(crate) has_unsafe_jackson_typing: bool,
    pub(crate) var_types: BTreeMap<String, String>,
    pub(crate) sym_interner: SymInterner,
    pub(crate) var_states: Vec<VarState>,
    pub(crate) has_any_grammar: bool,
    pub(crate) thrown_field_flows: BTreeMap<(String, String), FlowBundle>,
    pub(crate) exc_msg_vars: BTreeSet<String>,
    pub(crate) thread_local_flows: BTreeMap<String, FlowBundle>,
    pub(crate) partial_bindings: BTreeMap<String, (String, Vec<FlowBundle>)>,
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
        let src_line = ctx
            .fn_ast
            .map(|n| n.span.start_line as u32)
            .unwrap_or(0);
        for (idx, p) in clean_params.iter().enumerate() {
            if !p.is_empty() {
                let idx_u16 = idx as u16;
                param_indices.insert(p.clone(), idx_u16);
                let mut fb = FlowBundle::default();
                let raw_param = params.get(idx).map(String::as_str).unwrap_or("");
                if is_annotated_web_param(raw_param) {
                    fb.insert(
                        PortKind::Source {
                            cwe_mask: TaintMask::ALL,
                            line: src_line,
                        },
                        EdgeTransformer::source(TaintMask::ALL),
                        TrustLevel::Curated,
                    );
                } else {
                    fb.insert(
                        PortKind::param(idx_u16),
                        EdgeTransformer::identity(),
                        TrustLevel::Inferred,
                    );
                }
                env.insert(p.clone(), fb);
            }
        }

        let mut const_literal_maps = BTreeSet::new();
        if let Some(fcm) = ctx.file_const_maps {
            const_literal_maps.extend(fcm.iter().cloned());
        }
        if let Some(fast) = ctx.fn_ast {
            const_literal_maps.extend(extract_const_literal_maps_from_ast(fast));
        }

        Self {
            ctx,
            param_names: clean_params,
            param_indices,
            env,
            const_env: BTreeMap::new(),
            map_key_envs: BTreeMap::new(),
            map_unknown_keys: BTreeSet::new(),
            safe_yaml_vars: BTreeSet::new(),
            list_elems: BTreeMap::new(),
            isolated_field_receivers: BTreeSet::new(),
            const_literal_maps,
            unsafe_jackson_mappers: BTreeSet::new(),
            has_unsafe_jackson_typing: false,
            var_types: {
                let mut vt = ctx
                    .class_field_types
                    .cloned()
                    .unwrap_or_default();
                for (k, v) in extract_var_types_from_ast(ctx.fn_ast, ctx.model_packs) {
                    vt.insert(k, v);
                }
                vt
            },
            thrown_field_flows: BTreeMap::new(),
            exc_msg_vars: BTreeSet::new(),
            sym_interner: SymInterner::with_capacity(32),
            var_states: Vec::with_capacity(32),
            has_any_grammar: false,
            thread_local_flows: BTreeMap::new(),
            partial_bindings: BTreeMap::new(),
            edges: Vec::new(),
            param_calls: Vec::new(),
            opacity_events: Vec::new(),
            trie: AccessPathTrie::new(),
            ast_index: AstSpanIndex::build(ctx.fn_ast),
        }
    }

    #[inline]
    pub(crate) fn var_state_id(&mut self, name: &str) -> SymId {
        let id = self.sym_interner.intern(name);
        let idx = id.0 as usize;
        if idx >= self.var_states.len() {
            self.var_states.resize(idx + 1, VarState::default());
        }
        id
    }

    #[inline]
    pub(crate) fn var_state(&self, name: &str) -> Option<&VarState> {
        self.sym_interner
            .get(name)
            .and_then(|id| self.var_states.get(id.0 as usize))
    }

    #[inline]
    pub(crate) fn mark_hardened(&mut self, name: &str, mask: TaintMask) {
        if mask.is_empty() {
            return;
        }
        let id = self.var_state_id(name);
        let st = &mut self.var_states[id.0 as usize];
        st.hardened_cwes = st.hardened_cwes.union(mask);
    }

    #[inline]
    pub(crate) fn hardened_for(&self, name: &str) -> TaintMask {
        self.var_state(name)
            .map(|s| s.hardened_cwes)
            .unwrap_or(TaintMask::EMPTY)
    }

    #[inline]
    pub(crate) fn set_grammar(&mut self, name: &str, gm: GrammarMask) {
        if gm.is_empty() {
            if let Some(id) = self.sym_interner.get(name) {
                if let Some(st) = self.var_states.get_mut(id.0 as usize) {
                    st.grammar = GrammarMask(0);
                }
            }
        } else {
            let id = self.var_state_id(name);
            self.var_states[id.0 as usize].grammar = gm;
            self.has_any_grammar = true;
        }
    }

    #[inline]
    pub(crate) fn grammar_for(&self, name: &str) -> GrammarMask {
        if !self.has_any_grammar {
            return GrammarMask(0);
        }
        self.var_state(name)
            .map(|s| s.grammar)
            .unwrap_or(GrammarMask(0))
    }

    pub(crate) fn is_const_literal_map(&self, name: &str) -> bool {
        let trimmed = name.trim();
        !trimmed.is_empty() && self.const_literal_maps.contains(trimmed)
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
        } else if self.ctx.language == "java"
            && !self.param_indices.contains_key(name)
            && self
                .ctx
                .class_field_types
                .is_some_and(|ft| ft.contains_key(name))
        {
            // Unqualified Java field access (e.g. `return keyword;` in a getter) -> ReceiverField port
            out.insert(
                PortKind::ReceiverField {
                    field: name.to_string(),
                },
                EdgeTransformer::identity(),
                TrustLevel::Inferred,
            );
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

        // Source expression check for non-Call/non-Concat nodes (Call delegates to `handle_call`
        // so sanitizers like `html.escape(request.args.get(...))` are not bypassed by outer `raw`!).
        if !matches!(
            node.kind,
            NormalizedKind::Call { .. } | NormalizedKind::Concat { .. }
        ) && contains_source_expression(&node.raw, Some(self.ctx.file_path))
        {
            let src_mask = if self.ctx.language == "python"
                && !is_sensitive_credential_name(&node.raw)
            {
                TaintMask::ALL.difference(cwe_to_mask(CWE::CWE532))
            } else {
                TaintMask::ALL
            };
            out.insert(
                PortKind::Source {
                    cwe_mask: src_mask,
                    line,
                },
                EdgeTransformer {
                    keep_mask: src_mask,
                    gen_mask: src_mask,
                },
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
                } else if let Some((mbase, mkey)) = name
                    .split_once('[')
                    .and_then(|(b, rest)| rest.strip_suffix(']').map(|k| (b.trim(), k.trim())))
                    .and_then(|(b, k)| {
                        let k_unq = if (k.starts_with('\'') && k.ends_with('\''))
                            || (k.starts_with('"') && k.ends_with('"'))
                        {
                            Some(&k[1..k.len() - 1])
                        } else {
                            None
                        };
                        k_unq.map(|ku| (b, ku))
                    })
                    .filter(|(b, _)| {
                        (self.map_key_envs.contains_key(*b) && !self.map_unknown_keys.contains(*b))
                            || self.env.contains_key(*b)
                    })
                {
                    let nested_key = format!("{mbase}.{mkey}");
                    if let Some(k_fb) = self.map_key_envs.get(mbase).and_then(|m| m.get(mkey)) {
                        out.merge_from(k_fb);
                    } else if let Some(fb) = self.env.get(&nested_key) {
                        out.merge_from(fb);
                    } else if !self.map_key_envs.contains_key(mbase) {
                        if let Some(fb) = self.env.get(mbase) {
                            out.merge_from(fb);
                        }
                    }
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
                    } else if self.ctx.language == "java" {
                        let clean_field = name.trim().trim_end_matches(';');
                        if !clean_field.is_empty()
                            && !self.param_indices.contains_key(clean_field)
                            && self
                                .ctx
                                .class_field_types
                                .is_some_and(|ft| ft.contains_key(clean_field))
                        {
                            out.insert(
                                PortKind::ReceiverField {
                                    field: clean_field.to_string(),
                                },
                                EdgeTransformer::identity(),
                                TrustLevel::Inferred,
                            );
                        }
                    }
                    // Fallback token match for expressions packed into raw identifier strings.
                    // For Python f-strings (`f"<div>{escape(msg)}</div>"`), honor inline sanitizer
                    // calls inside `{...}` interpolation holes instead of leaking raw inner tokens!
                    let trimmed_raw = node.raw.trim();
                    let is_fstring = self.ctx.language == "python"
                        && ((trimmed_raw.starts_with("f\"") && trimmed_raw.ends_with('"'))
                            || (trimmed_raw.starts_with("f'") && trimmed_raw.ends_with('\''))
                            || (trimmed_raw.starts_with("rf\"") && trimmed_raw.ends_with('"'))
                            || (trimmed_raw.starts_with("rf'") && trimmed_raw.ends_with('\'')));
                    if is_fstring && trimmed_raw.contains('{') && trimmed_raw.contains('}') {
                        let mut rest = trimmed_raw;
                        while let Some(ob) = rest.find('{') {
                            let after_ob = &rest[ob + 1..];
                            let Some(cb) = after_ob.find('}') else {
                                break;
                            };
                            let hole = after_ob[..cb].trim();
                            rest = &after_ob[cb + 1..];
                            let hole_san_mask = if let Some((hcallee, _)) = hole.split_once('(') {
                                let san_cwes = get_sanitized_cwes_for_callee(hcallee.trim());
                                let mut m = TaintMask::EMPTY;
                                for cwe in san_cwes {
                                    m = m.union(cwe_to_mask(cwe));
                                }
                                m
                            } else {
                                TaintMask::EMPTY
                            };
                            let hole_expr = hole
                                .split(':')
                                .next()
                                .unwrap_or(hole)
                                .trim();
                            let mut resolved_hole = FlowBundle::default();
                            if let Some(fb) = self.env.get(hole_expr) {
                                resolved_hole.merge_from(fb);
                            } else if let Some((mbase, mkey)) = hole_expr
                                .split_once('[')
                                .and_then(|(b, r)| r.strip_suffix(']').map(|k| (b.trim(), k.trim())))
                                .and_then(|(b, k)| {
                                    let k_unq = if (k.starts_with('\'') && k.ends_with('\''))
                                        || (k.starts_with('"') && k.ends_with('"'))
                                    {
                                        Some(&k[1..k.len() - 1])
                                    } else {
                                        None
                                    };
                                    k_unq.map(|ku| (b, ku))
                                })
                            {
                                if let Some(k_fb) =
                                    self.map_key_envs.get(mbase).and_then(|m| m.get(mkey))
                                {
                                    resolved_hole.merge_from(k_fb);
                                } else if let Some(fb) =
                                    self.env.get(&format!("{mbase}.{mkey}"))
                                {
                                    resolved_hole.merge_from(fb);
                                } else if self.map_unknown_keys.contains(mbase) {
                                    if let Some(fb) = self.env.get(mbase) {
                                        resolved_hole.merge_from(fb);
                                    }
                                }
                            } else if let Some((base, _)) = hole_expr.split_once('.') {
                                if let Some(fb) = self.env.get(base) {
                                    resolved_hole.merge_from(fb);
                                }
                            }
                            if !resolved_hole.is_empty() {
                                if !hole_san_mask.is_empty() {
                                    let _ = resolved_hole.apply_sanitizer_all_branches(
                                        hole_san_mask,
                                        TrustLevel::Curated,
                                    );
                                }
                                out.merge_from(&resolved_hole);
                            }
                            for tok in get_word_tokens(hole) {
                                if let Some(fb) = self.env.get(&tok) {
                                    let mut cloned = fb.clone();
                                    if !hole_san_mask.is_empty() {
                                        let _ = cloned.apply_sanitizer_all_branches(
                                            hole_san_mask,
                                            TrustLevel::Curated,
                                        );
                                    }
                                    out.merge_from(&cloned);
                                }
                            }
                        }
                    } else {
                        for tok in get_word_tokens(&node.raw) {
                            if let Some(fb) = self.env.get(&tok) {
                                out.merge_from(fb);
                            }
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

    fn emit_sink_edges(
        &mut self,
        bundle: &FlowBundle,
        mask: TaintMask,
        line: u32,
        callee: &str,
        trust: TrustLevel,
    ) {
        for (port, &(tr, edge_trust)) in &bundle.flows {
            if tr.apply(TaintMask::ALL).contains_any(mask) {
                self.edges.push(SummaryEdge {
                    from: port.clone(),
                    to: PortKind::Sink {
                        cwe_mask: mask,
                        line,
                        callee: callee.to_string(),
                    },
                    transformer: tr,
                    trust: combine_trust(trust, &[edge_trust]),
                    line,
                });
            }
        }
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
        let recv_pair = {
            let cl = callee.trim_start().to_ascii_lowercase();
            let is_fstr_recv = cl.starts_with("f\"")
                || cl.starts_with("f'")
                || cl.starts_with("rf\"")
                || cl.starts_with("rf'")
                || cl.starts_with("fr\"")
                || cl.starts_with("fr'");
            if is_fstr_recv {
                callee.rsplit_once('.')
            } else {
                callee.split_once('.')
            }
        };
        if let Some((recv, _)) = recv_pair {
            if let Some(fb) = self.env.get(recv) {
                receiver_flow.merge_from(fb);
            } else if let Some((base_raw, idx_rest)) = recv.split_once('[') {
                // Recover nested dict receiver flow: `bag["filters"].get(...)`
                let base_name = base_raw.trim();
                let key_opt = idx_rest
                    .strip_suffix(']')
                    .and_then(|inner| eval_const_expr(inner, &self.const_env))
                    .and_then(|cv| match cv {
                        ConstVal::Str(s) => Some(s),
                        _ => None,
                    });
                if let Some(k) = key_opt {
                    let dot_key = format!("{base_name}.{k}");
                    if let Some(fb) = self.env.get(&dot_key) {
                        receiver_flow.merge_from(fb);
                    } else if let Some(fb) =
                        self.map_key_envs.get(base_name).and_then(|m| m.get(&k))
                    {
                        receiver_flow.merge_from(fb);
                    } else if self.map_unknown_keys.contains(base_name) {
                        if let Some(fb) = self.env.get(base_name) {
                            receiver_flow.merge_from(fb);
                        }
                    }
                } else if let Some(fb) = self.env.get(base_name) {
                    receiver_flow.merge_from(fb);
                }
            } else {
                let rl = recv.trim_start().to_ascii_lowercase();
                if rl.starts_with("f\"")
                    || rl.starts_with("f'")
                    || rl.starts_with("rf\"")
                    || rl.starts_with("rf'")
                    || rl.starts_with("fr\"")
                    || rl.starts_with("fr'")
                {
                    let mut rest = recv;
                    while let Some(o) = rest.find('{') {
                        let after = &rest[o + 1..];
                        if let Some(c) = after.find('}') {
                            for tok in get_word_tokens(&after[..c]) {
                                if let Some(fb) = self.env.get(&tok) {
                                    receiver_flow.merge_from(fb);
                                }
                            }
                            rest = &after[c + 1..];
                        } else {
                            break;
                        }
                    }
                }
            }
        }

        let recv_opt = recv_pair.map(|(r, _)| (r, receiver_flow));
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
        let (recv_name_opt, mut receiver_flow) = match recv {
            Some((n, f)) => (Some(n.to_string()), f),
            None => (None, FlowBundle::default()),
        };

        // 2.5 Built-in source callees (checked before ScopeG Propagators like `dict.get`
        // so `request.args.get(...)` / `request.form.get(...)` are recognized as sources,
        // while outer sanitizer wrappers like `html.escape(request.args.get(...))` and
        // chained sanitizers like `Paths.get(req.getParameter(...)).getFileName()` are NOT
        // misclassified as raw sources on their outer method step).
        let source_callee_tail = callee.rsplit(')').next().unwrap_or(callee);
        if contains_source_expression(source_callee_tail, Some(self.ctx.file_path))
            || (self.ctx.language == "python" && callee.eq_ignore_ascii_case("input"))
        {
            let src_mask = if self.ctx.language == "python" && !is_sensitive_credential_name(raw) {
                TaintMask::ALL.difference(cwe_to_mask(CWE::CWE532))
            } else {
                TaintMask::ALL
            };
            ret_flow.insert(
                PortKind::Source {
                    cwe_mask: src_mask,
                    line,
                },
                EdgeTransformer {
                    keep_mask: src_mask,
                    gen_mask: src_mask,
                },
                TrustLevel::Curated,
            );
            return ret_flow.clone();
        }

        // 2.6 Immutable constant-map lookup (`CONST_MAP.get(k)` / `CONST_MAP.getOrDefault(k, def)`)
        // Only valid if the map has NEVER been mutated after literal init!
        let callee_low_early = callee.trim().to_ascii_lowercase();
        let method_early = callee_low_early.rsplit('.').next().unwrap_or("");
        if matches!(method_early, "put" | "update" | "setdefault" | "pop" | "clear") {
            if let Some(recv) = recv_name_opt.as_deref() {
                self.const_literal_maps.remove(recv);
            }
        }

        // 2.6b Java ThreadLocal.set(val) -> ThreadLocal.get() & reflective getMethod(tainted)
        // 2.6c Generic Object Hardening Typestate (`DEFAULT -> HARDENED`)
        if let Some(recv) = recv_name_opt.as_deref() {
            let hardened = infer_hardened_cwes_from_call(callee, raw);
            if !hardened.is_empty() {
                self.mark_hardened(recv, hardened);
            }
            // Strip CR/LF via chained `.replace("\r", "").replace("\n", "")` -> kills CWE-113 on result
            if callee_low_early.contains(".replace(") {
                let compact_r: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
                let strips_cr = compact_r.contains(r#"replace("\r","")"#)
                    || compact_r.contains(r#"replace('\r','')"#)
                    || compact_r.contains(r#"replace("\\r","")"#)
                    || compact_r.contains(r#"replace('\\r','')"#);
                let strips_lf = compact_r.contains(r#"replace("\n","")"#)
                    || compact_r.contains(r#"replace('\n','')"#)
                    || compact_r.contains(r#"replace("\\n","")"#)
                    || compact_r.contains(r#"replace('\\n','')"#);
                if strips_cr && strips_lf {
                    let cwe113 = cwe_to_mask(CWE::CWE113);
                    let _ = receiver_flow.apply_sanitizer_all_branches(cwe113, TrustLevel::Curated);
                    ret_flow.merge_from(&receiver_flow);
                    return ret_flow.clone();
                }
            }
        }
        if self.ctx.language == "java" {
            if method_early == "set" && !arg_bundles.is_empty() {
                if let Some(recv) = recv_name_opt.as_deref() {
                    if self
                        .var_types
                        .get(recv)
                        .is_some_and(|t| t == "threadlocal")
                        || recv.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                    {
                        self.thread_local_flows
                            .insert(recv.to_string(), arg_bundles[0].clone());
                    }
                }
            } else if method_early == "get" && arg_bundles.is_empty() {
                if let Some(recv) = recv_name_opt.as_deref() {
                    if let Some(tl_fb) = self.thread_local_flows.get(recv) {
                        return tl_fb.clone();
                    }
                }
            }
            if matches!(method_early, "getmethod" | "getdeclaredmethod") && !arg_bundles.is_empty() {
                let refl_mask = cwe_to_mask(CWE::CWE470);
                for (port, &(tr, edge_trust)) in &arg_bundles[0].flows {
                    if tr.apply(TaintMask::ALL).contains_any(refl_mask) {
                        self.edges.push(SummaryEdge {
                            from: port.clone(),
                            to: PortKind::Sink {
                                cwe_mask: refl_mask,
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

        // 2.6b Universal Python stringification propagators (`str(x)`, `repr(x)`).
        if self.ctx.language == "python"
            && matches!(callee_low_early.as_str(), "str" | "repr")
            && !arg_bundles.is_empty()
        {
            return arg_bundles[0].clone();
        }
        // 2.6c Python functools.partial / attrgetter-bound callable invocation forwarding pre-bound taint + call args
        if self.ctx.language == "python" {
            if let Some((target_fn, bound_args)) = self.partial_bindings.get(callee).cloned() {
                if bound_args.is_empty() && !target_fn.is_empty() {
                    return self.handle_call(
                        &target_fn,
                        arguments,
                        None,
                        None,
                        line,
                        raw,
                    );
                }
                let mut combined_args = bound_args;
                combined_args.extend(arg_bundles.iter().cloned());
                let target_low = target_fn.to_ascii_lowercase();
                let target_tail = target_low.rsplit('.').next().unwrap_or(&target_low);
                if let Some(csum) = self
                    .ctx
                    .callee_summaries
                    .get(&target_low)
                    .or_else(|| self.ctx.callee_summaries.get(target_tail))
                {
                    let mut out = FlowBundle::default();
                    for edge in &csum.edges {
                        match (&edge.from, &edge.to) {
                            (PortKind::Param { idx, .. }, PortKind::Sink { cwe_mask, callee: sc, .. }) => {
                                if let Some(ab) = combined_args.get(usize::from(*idx)) {
                                    for (port, &(tr, et)) in &ab.flows {
                                        let comp = EdgeTransformer::compose(tr, edge.transformer);
                                        if comp.apply(TaintMask::ALL).contains_any(*cwe_mask) {
                                            self.edges.push(SummaryEdge {
                                                from: port.clone(),
                                                to: PortKind::Sink {
                                                    cwe_mask: *cwe_mask,
                                                    line,
                                                    callee: sc.clone(),
                                                },
                                                transformer: comp,
                                                trust: combine_trust(edge.trust, &[et]),
                                                line,
                                            });
                                        }
                                    }
                                }
                            }
                            (PortKind::Param { idx, .. }, PortKind::Return) => {
                                if let Some(ab) = combined_args.get(usize::from(*idx)) {
                                    for (port, &(tr, et)) in &ab.flows {
                                        out.insert(port.clone(), EdgeTransformer::compose(tr, edge.transformer), combine_trust(edge.trust, &[et]));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    return out;
                }
            }
            if matches!(method_early, "attrgetter" | "methodcaller") && !arg_bundles.is_empty() {
                let refl_mask = cwe_to_mask(CWE::CWE470);
                for (port, &(tr, et)) in &arg_bundles[0].flows {
                    if tr.apply(TaintMask::ALL).contains_any(refl_mask) {
                        self.edges.push(SummaryEdge {
                            from: port.clone(),
                            to: PortKind::Sink {
                                cwe_mask: refl_mask,
                                line,
                                callee: callee.to_string(),
                            },
                            transformer: tr,
                            trust: combine_trust(TrustLevel::Curated, &[et]),
                            line,
                        });
                    }
                }
            }
        }
        if matches!(method_early, "get" | "getordefault") {
            if let Some(recv) = recv_name_opt.as_deref() {
                if self.is_const_literal_map(recv)
                    && !self.map_unknown_keys.contains(recv)
                    && !self.map_key_envs.contains_key(recv)
                {
                    if method_early == "getordefault" {
                        if let Some(def_fb) = arg_bundles.get(1) {
                            return def_fb.clone();
                        }
                    }
                    return FlowBundle::default();
                }
                if self.map_key_envs.contains_key(recv) && !self.map_unknown_keys.contains(recv) {
                    if let Some(ConstVal::Str(k)) =
                        self.eval_const_call_arg(arguments, ast_args, 0)
                    {
                        if let Some(k_fb) =
                            self.map_key_envs.get(recv).and_then(|m| m.get(&k))
                        {
                            return k_fb.clone();
                        }
                        if !arg_bundles.is_empty() && method_early == "getordefault" {
                            return arg_bundles.get(1).cloned().unwrap_or_default();
                        }
                    }
                    return receiver_flow.clone();
                }
            }
        }

        // 2.7 Context-aware YAML SafeLoader / Jackson polymorphic typing tracking
        if self.ctx.language == "python" && is_yaml_safe_loader_call(callee, raw) {
            return FlowBundle::default();
        }
        if callee_low_early.ends_with(".activatedefaulttyping")
            || callee_low_early == "activatedefaulttyping"
            || callee_low_early.ends_with(".enabledefaulttyping")
            || callee_low_early == "enabledefaulttyping"
        {
            let raw_low = raw.to_ascii_lowercase();
            let has_safe_validator = raw_low.contains("basicpolymorphictypevalidator")
                && !raw_low.contains("laissezfairesubtypevalidator");
            if !has_safe_validator
                && (raw_low.contains("laissezfairesubtypevalidator")
                    || callee_low_early.ends_with("enabledefaulttyping"))
            {
                self.has_unsafe_jackson_typing = true;
                if let Some(recv) = recv_name_opt.as_deref() {
                    self.unsafe_jackson_mappers.insert(recv.to_string());
                }
            }
            return FlowBundle::default();
        }
        if (callee_low_early.ends_with(".readvalue") || callee_low_early == "readvalue")
            && self.ctx.language == "java"
        {
            let is_unsafe_mapper = self.has_unsafe_jackson_typing
                || recv_name_opt
                    .as_deref()
                    .is_some_and(|r| self.unsafe_jackson_mappers.contains(r));
            if is_unsafe_mapper {
                let sink_mask = cwe_to_mask(CWE::CWE502);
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
                                trust: combine_trust(TrustLevel::Curated, &[edge_trust]),
                                line,
                            });
                        }
                    }
                }
            }
            // Safe DTO deserialization unless unsafe typing is active
            if let Some(ab0) = arg_bundles.first() {
                ret_flow.merge_from(ab0);
            }
            return ret_flow.clone();
        }

        // 2.8 Context-aware Spring SpEL Expression.getValue (`CWE94`)
        let recv_is_expr = recv_name_opt
            .as_deref()
            .and_then(|r| self.var_types.get(r))
            .is_some_and(|ty| ty == "expression" || ty == "spelexpression");
        if callee_low_early == "expression.getvalue"
            || callee_low_early == "spelexpression.getvalue"
            || callee_low_early == "expr.getvalue"
            || (method_early == "getvalue"
                && (recv_is_expr || raw.to_ascii_lowercase().contains("parseexpression")))
        {
            let uses_simple_ctx = raw.to_ascii_lowercase().contains("simpleevaluationcontext")
                || arguments.iter().any(|a| {
                    let var = a.raw.trim();
                    self.var_types
                        .get(var)
                        .is_some_and(|ty| ty.contains("simpleevaluationcontext"))
                })
                || ast_args.iter().any(|a| {
                    let var = a.raw.trim();
                    self.var_types
                        .get(var)
                        .is_some_and(|ty| ty.contains("simpleevaluationcontext"))
                });
            if !uses_simple_ctx {
                // Only the parsed expression (`receiver_flow`) drives SpEL code injection (CWE-94).
                // The argument to `getValue(rootObject)` supplies data to an already-parsed expression.
                let sink_mask = cwe_to_mask(CWE::CWE94);
                self.emit_sink_edges(&receiver_flow, sink_mask, line, callee, TrustLevel::Curated);
            }
            return ret_flow.clone();
        }

        let callee_lower = callee.to_lowercase();
        let method_only = callee_lower
            .rsplit('.')
            .next()
            .unwrap_or(&callee_lower)
            .to_string();
        let typed_key = recv_name_opt
            .as_deref()
            .and_then(|r| {
                self.var_types
                    .get(r)
                    .cloned()
                    .or_else(|| extract_new_ctor_type(r))
            })
            .map(|ty| format!("{ty}.{method_only}"));

        // 2.8 Declarative YAML/JSON ModelPack lookup (highest precedence:
        // CLI `--models` > workspace `.taintflow/models` > built-in YAML > Rust `ScopeGCatalog`).
        if let Some(packs) = self.ctx.model_packs {
            if let Some(entry) = packs
                .lookup(self.ctx.language, callee)
                .or_else(|| typed_key.as_deref().and_then(|tk| packs.lookup(self.ctx.language, tk)))
            {
                match entry {
                    ResolvedPackEntry::Source { mask, trust } => {
                        ret_flow.insert(
                            PortKind::Source {
                                cwe_mask: *mask,
                                line,
                            },
                            EdgeTransformer {
                                keep_mask: *mask,
                                gen_mask: *mask,
                            },
                            *trust,
                        );
                        return ret_flow.clone();
                    }
                    ResolvedPackEntry::Sink {
                        mask,
                        args,
                        kwargs,
                        receiver,
                        any_arg,
                        trust,
                    } => {
                        let pos_sel = ResolvedPackEntry::sink_pos_sel(args, *receiver, *any_arg);
                        let is_py = self.ctx.language == "python";
                        let mut pos_idx = 0usize;
                        for (arg_idx, ab) in arg_bundles.iter().enumerate() {
                            let raw_arg = arguments
                                .get(arg_idx)
                                .map(|a| a.raw.as_str())
                                .or_else(|| ast_args.get(arg_idx).map(|a| a.raw.as_str()));
                            if !sink_arg_relevant(pos_sel, kwargs, raw_arg, is_py, &mut pos_idx) {
                                continue;
                            }
                            self.emit_sink_edges(ab, *mask, line, callee, *trust);
                        }
                        if *receiver {
                            self.emit_sink_edges(&receiver_flow, *mask, line, callee, *trust);
                        }
                        return ret_flow.clone();
                    }
                    ResolvedPackEntry::Propagator {
                        args,
                        propagate_receiver,
                        mutates_receiver,
                        trust,
                    } => {
                        if *propagate_receiver {
                            for (port, &(tr, edge_trust)) in &receiver_flow.flows {
                                ret_flow.insert(
                                    port.clone(),
                                    tr,
                                    combine_trust(*trust, &[edge_trust]),
                                );
                            }
                        }
                        for (arg_idx, ab) in arg_bundles.iter().enumerate() {
                            if let Some(allowed) = args {
                                if !allowed.contains(&arg_idx) {
                                    continue;
                                }
                            }
                            for (port, &(tr, edge_trust)) in &ab.flows {
                                ret_flow.insert(
                                    port.clone(),
                                    tr,
                                    combine_trust(*trust, &[edge_trust]),
                                );
                            }
                        }
                        if *mutates_receiver {
                            if let Some(recv) = recv_name_opt.as_deref() {
                                self.env
                                    .entry(recv.to_string())
                                    .or_default()
                                    .merge_from(ret_flow);
                                if let Some(root) = recv
                                    .split(['.', '('])
                                    .next()
                                    .map(str::trim)
                                    .filter(|r| !r.is_empty() && *r != recv)
                                {
                                    self.env
                                        .entry(root.to_string())
                                        .or_default()
                                        .merge_from(ret_flow);
                                }
                            }
                        }
                        return ret_flow.clone();
                    }
                    ResolvedPackEntry::Sanitizer { kill_mask, trust } => {
                        if !receiver_flow.is_empty() {
                            let _ = receiver_flow.apply_sanitizer_all_branches(*kill_mask, *trust);
                            ret_flow.merge_from(&receiver_flow);
                        }
                        for ab in arg_bundles.iter_mut() {
                            let _ = ab.apply_sanitizer_all_branches(*kill_mask, *trust);
                            ret_flow.merge_from(ab);
                        }
                        return ret_flow.clone();
                    }
                    ResolvedPackEntry::CleanCall => {
                        return FlowBundle::default();
                    }
                }
            }
        }

        // 2.9 ORM / DB Session `.exec(...)` precision gate:
        // Never treat `session.exec(...)` as OS command injection (CWE-78).
        // Only emit SQL injection (CWE-89) when given raw SQL (e.g. `text(...)` or string concat/f-string),
        // never parameterized ORM builders (`select(...)`, `delete(...)`, `update(...)`, `insert(...)`).
        if method_only == "exec" {
            let is_orm_session_exec = taint::is_non_command_exec_receiver(callee)
                || typed_key
                    .as_deref()
                    .is_some_and(taint::is_non_command_exec_receiver)
                || recv_name_opt
                    .as_deref()
                    .and_then(|r| self.var_types.get(r))
                    .is_some_and(|ty| {
                        ty.contains("session")
                            || ty.contains("sqlmodel")
                            || ty.contains("sqlalchemy")
                            || ty.contains("connection")
                            || ty.contains("engine")
                    });
            if is_orm_session_exec {
                let first_arg_raw = arguments
                    .first()
                    .map(|a| a.raw.as_str())
                    .or_else(|| ast_args.first().map(|a| a.raw.as_str()))
                    .unwrap_or("");
                let is_orm_builder = taint::is_orm_builder_sql_arg(first_arg_raw);
                let is_raw_sql_arg = !is_orm_builder
                    && (first_arg_raw.to_ascii_lowercase().contains("text(")
                        || first_arg_raw.to_ascii_lowercase().contains("rawsql(")
                        || first_arg_raw.contains('+')
                        || first_arg_raw.trim_start().starts_with("f\"")
                        || first_arg_raw.trim_start().starts_with("f'"));
                if is_raw_sql_arg {
                    let sqli_mask = cwe_to_mask(CWE::CWE89);
                    if let Some(ab0) = arg_bundles.first() {
                        for (port, &(tr, edge_trust)) in &ab0.flows {
                            if tr.apply(TaintMask::ALL).contains_any(sqli_mask) {
                                self.edges.push(SummaryEdge {
                                    from: port.clone(),
                                    to: PortKind::Sink {
                                        cwe_mask: sqli_mask,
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
                return ret_flow.clone();
            }
        }

        // 3. Built-in sink check (Curated trust), skipping typed-key ScopeG Sanitizers/Propagators
        // such as `PreparedStatement.setString` while still letting exact sink callees like `requests.get` match.
        let typed_scope_g_non_sink = typed_key
            .as_deref()
            .and_then(|tk| ScopeGCatalog::lookup(self.ctx.language, tk))
            .is_some_and(|e| !matches!(e.kind, ScopeGKind::Sink { .. }));
        let detected_sink_cwe = if typed_scope_g_non_sink
            || method_only == "setparameter"
            || method_only == "getresultlist"
            || method_only == "getsingleresult"
        {
            None
        } else if self.ctx.language == "python"
            && (callee_lower.ends_with("tarfile.open")
                || callee_lower == "tarfile.open"
                || callee_lower.ends_with("zipfile.zipfile"))
            && {
                let raw_low = raw.to_ascii_lowercase();
                (raw_low.contains("fileobj=")
                    || arguments
                        .iter()
                        .any(|a| a.raw.trim_start().to_ascii_lowercase().starts_with("fileobj=")))
                    && !raw_low.contains("name=")
            }
        {
            // Opening an in-memory archive stream via `fileobj=` is NOT a filesystem path traversal sink.
            None
        } else {
            map_sink_to_cwe_heuristic(callee, Some(self.ctx.file_path))
                .or_else(|| {
                    typed_key
                        .as_deref()
                        .and_then(|tk| map_sink_to_cwe_heuristic(tk, Some(self.ctx.file_path)))
                })
                .or_else(|| {
                    let raw_low = raw.to_ascii_lowercase();
                    if method_only == "search"
                        && arg_bundles.len() >= 2
                        && (raw_low.contains("searchcontrols") || callee_lower.contains("ldap"))
                    {
                        Some(CWE::CWE90)
                    } else if self.ctx.language == "python"
                        && matches!(
                            method_only.as_str(),
                            "find"
                                | "find_one"
                                | "find_one_and_delete"
                                | "find_one_and_update"
                                | "delete_one"
                                | "delete_many"
                                | "update_one"
                                | "update_many"
                        )
                        && !callee_lower.starts_with("str.")
                        && !callee_lower.contains("beautifulsoup")
                        && !callee_lower.contains("soup.")
                        && arguments.first().is_some_and(|a0| {
                            let t = a0.raw.trim();
                            let tl = t.to_ascii_lowercase();
                            let is_str_lit = t.starts_with('"')
                                || t.starts_with('\'')
                                || t.starts_with("r\"")
                                || t.starts_with("r'");
                            let is_safe_eq_dict = !tl.contains("$where")
                                && !tl.contains("$function")
                                && (tl.contains("\"$eq\"") || tl.contains("'$eq'"));
                            !is_str_lit && !is_safe_eq_dict
                        })
                    {
                        // Python MongoDB/NoSQL filter query (guard `.isalnum()` suppresses safe dict literal values).
                        Some(CWE::CWE943)
                    } else {
                        None
                    }
                })
        };
        if let Some(sink_cwe) = detected_sink_cwe {
            let callee_low = callee.trim().to_ascii_lowercase();
            let raw_low = raw.to_ascii_lowercase();
            let is_non_html_py_response = self.ctx.language == "python"
                && sink_cwe == CWE::CWE79
                && is_python_html_response_callee(callee)
                && ((raw_low.contains("mimetype") || raw_low.contains("content_type"))
                    && (raw_low.contains("application/json")
                        || raw_low.contains("text/plain")
                        || raw_low.contains("text/csv")
                        || raw_low.contains("application/octet-stream")
                        || raw_low.contains("application/pdf")
                        || raw_low.contains("application/xml")
                        || raw_low.contains("text/xml")
                        || raw_low.contains("image/png")
                        || raw_low.contains("image/jpeg")));
            let recv_is_file_writer = recv_name_opt
                .as_deref()
                .and_then(|r| self.var_types.get(r))
                .is_some_and(|ty| {
                    ty == "filewriter"
                        || self
                            .ctx
                            .model_packs
                            .is_some_and(|p| p.is_safe_receiver_type(self.ctx.language, ty))
                });
            let skip_file_write_xss = sink_cwe == CWE::CWE79
                && recv_is_file_writer
                && (callee_low.ends_with(".write")
                    || callee_low.ends_with(".writeline")
                    || callee_low.ends_with(".append"));

            let is_subprocess_safe_list = sink_cwe == CWE::CWE78
                && ((callee_low.starts_with("subprocess.")
                    || callee_low.contains(".subprocess."))
                    && !raw_low.contains("shell=true")
                    && !raw_low.contains("shell = true")
                    && arguments.first().is_some_and(|a0| {
                        let a0t = a0.raw.trim_start();
                        a0t.starts_with('[') || self.list_elems.contains_key(a0t)
                    })
                    || (callee_low.contains("processbuilder")
                        && taint::is_safe_process_builder_argv(raw)));

            if callee_low.ends_with(".load")
                && callee
                    .split('.')
                    .next()
                    .is_some_and(|r| self.safe_yaml_vars.contains(r.trim()))
            {
                return FlowBundle::default();
            }
            let is_safe_parameterized_query = matches!(
                sink_cwe,
                CWE::CWE89 | CWE::CWE90 | CWE::CWE94 | CWE::CWE943
            ) && (looks_parameterized_literal_first_arg(raw)
                || is_proven_parameterized_call(raw));
            let recv_hardened_for_cwe = recv_name_opt
                .as_deref()
                .is_some_and(|r| self.hardened_for(r).contains_any(cwe_to_mask(sink_cwe)))
                || infer_hardened_cwes_from_call(callee, raw)
                    .contains_any(cwe_to_mask(sink_cwe));
            let compact_raw: String = raw_low.chars().filter(|c| !c.is_whitespace()).collect();
            let is_safe_deser_flag = sink_cwe == CWE::CWE502
                && (compact_raw.contains("weights_only=true")
                    || compact_raw.contains("allow_pickle=false")
                    || (compact_raw.contains("safeloader") && !compact_raw.contains("unsafeloader"))
                    || compact_raw.contains("safeconstructor")
                    || compact_raw.contains("setregistrationrequired(true)"));
            let is_safe_xxe_flag = sink_cwe == CWE::CWE611
                && (callee_low.contains("defusedxml")
                    || compact_raw.contains("resolve_entities=false")
                    || compact_raw.contains("load_dtd=false")
                    || compact_raw.contains("no_network=true")
                    || compact_raw.contains("disallow-doctype-decl")
                    || compact_raw.contains("access_external_dtd\",\"\""));
            let is_safe_path_helper = sink_cwe == CWE::CWE22
                && (callee_low == "send_from_directory"
                    || callee_low.ends_with(".send_from_directory"));

            if !skip_file_write_xss
                && !is_non_html_py_response
                && !is_subprocess_safe_list
                && !is_safe_parameterized_query
                && !is_safe_deser_flag
                && !is_safe_xxe_flag
                && !is_safe_path_helper
                && !recv_hardened_for_cwe
            {
                // Parameterized DB execution (`cur.execute(sql, params)` / `executemany`) or `re.compile(pat, flags)`:
                // only `arg[0]` can inject SQL/regex, not bound params or regex flags!
                let is_first_arg_only = (sink_cwe == CWE::CWE89
                    && arg_bundles.len() >= 2
                    && (callee_low == "execute"
                        || callee_low == "executemany"
                        || callee_low.ends_with(".execute")
                        || callee_low.ends_with(".executemany")))
                    || (sink_cwe == CWE::CWE400 && arg_bundles.len() >= 2)
                    || (sink_cwe == CWE::CWE643
                        && arg_bundles.len() >= 2
                        && (callee_low == "xpath"
                            || callee_low.ends_with(".xpath")
                            || callee_low.contains("xpath.evaluate")
                            || callee_low.contains("xpath.compile")
                            || typed_key
                                .as_deref()
                                .is_some_and(|tk| tk == "xpath.evaluate" || tk == "xpath.compile")))
                    || (sink_cwe == CWE::CWE89
                        && arg_bundles.len() >= 2
                        && (callee_low.ends_with(".createquery")
                            || callee_low == "createquery"
                            || callee_low.ends_with(".createnativequery")
                            || callee_low == "createnativequery"))
                    || (sink_cwe == CWE::CWE918
                        && !arg_bundles.is_empty()
                        && (callee_low.contains("requests.")
                            || callee_low.contains("httpx.")
                            || callee_low.contains("urllib.request.")
                            || callee_low.ends_with(".request")
                            || callee_low == "urlopen"
                            || callee_low.ends_with(".urlopen")
                            || callee_low.contains("resttemplate.")))
                    || (sink_cwe == CWE::CWE94
                        && self.ctx.language == "java"
                        && (callee_low.ends_with(".getvalue") || callee_low == "getvalue")
                        && arg_bundles.len() >= 2)
                    || (sink_cwe == CWE::CWE94
                        && self.ctx.language == "python"
                        && (callee_low.ends_with("template")
                            || callee_low.ends_with("render_template_string"))
                        && arg_bundles.len() >= 2)
                    || (sink_cwe == CWE::CWE79
                        && self.ctx.language == "python"
                        && callee_low.ends_with("render_template_string")
                        && arg_bundles.len() >= 2);
                // For Python `urllib.request.Request(url, data=..., headers=...)`,
                // only the URL argument (`arg[0]`) determines the request destination;
                // never propagate `data=`/`headers=`/`context=` body taint into the Request object!
                if self.ctx.language == "python"
                    && (callee_low == "urllib.request.request"
                        || callee_low.ends_with(".request") && callee_low.contains("urllib"))
                {
                    if let Some(ab0) = arg_bundles.first() {
                        ret_flow.merge_from(ab0);
                    }
                    return ret_flow.clone();
                }
                let is_second_arg_only = sink_cwe == CWE::CWE94
                    && self.ctx.language == "java"
                    && callee_low.ends_with("template")
                    && arg_bundles.len() >= 2;
                let curated_sink_args = ScopeGCatalog::lookup(self.ctx.language, callee)
                    .or_else(|| {
                        typed_key
                            .as_deref()
                            .and_then(|tk| ScopeGCatalog::lookup(self.ctx.language, tk))
                    })
                    .and_then(|e| match e.kind {
                        ScopeGKind::Sink { args, .. } => Some(args),
                        _ => None,
                    });
                let sink_mask = cwe_to_mask(sink_cwe);
                if let Some(args) = curated_sink_args {
                    let is_py = self.ctx.language == "python";
                    let mut pos_idx = 0usize;
                    for (arg_idx, ab) in arg_bundles.iter().enumerate() {
                        let raw_arg = arguments
                            .get(arg_idx)
                            .map(|a| a.raw.as_str())
                            .or_else(|| ast_args.get(arg_idx).map(|a| a.raw.as_str()));
                        if !sink_arg_relevant(args.pos, args.kw, raw_arg, is_py, &mut pos_idx) {
                            continue;
                        }
                        self.emit_sink_edges(ab, sink_mask, line, callee, TrustLevel::Curated);
                    }
                    if args.receiver {
                        self.emit_sink_edges(
                            &receiver_flow,
                            sink_mask,
                            line,
                            callee,
                            TrustLevel::Curated,
                        );
                    }
                } else {
                    let sink_arg_slice: &[FlowBundle] = if is_first_arg_only {
                        &arg_bundles[..1]
                    } else if is_second_arg_only {
                        &arg_bundles[1..2]
                    } else {
                        &*arg_bundles
                    };
                    for ab in sink_arg_slice.iter() {
                        self.emit_sink_edges(ab, sink_mask, line, callee, TrustLevel::Curated);
                    }
                }
                let is_java_file_recv_sink = sink_cwe == CWE::CWE22
                    && self.ctx.language == "java"
                    && matches!(
                        method_only.as_str(),
                        "exists"
                            | "isfile"
                            | "isdirectory"
                            | "delete"
                            | "mkdir"
                            | "mkdirs"
                            | "createnewfile"
                    )
                    && (recv_name_opt
                        .as_deref()
                        .and_then(|r| self.var_types.get(r))
                        .is_some_and(|ty| ty == "file")
                        || callee_low.starts_with("new file(")
                        || callee_low.starts_with("new java.io.file("));
                let checks_receiver_sink = (sink_cwe == CWE::CWE918
                    && (callee_low.ends_with(".openconnection")
                        || callee_low.ends_with(".openstream")))
                    || (sink_cwe == CWE::CWE502
                        && (callee_low.ends_with(".readobject")
                            || callee_low.ends_with(".readunshared"))
                        && arg_bundles.is_empty())
                    || (sink_cwe == CWE::CWE22
                        && self.ctx.language == "python"
                        && (callee_low.ends_with(".write_text")
                            || callee_low.ends_with(".write_bytes")
                            || callee_low.ends_with(".read_text")
                            || callee_low.ends_with(".read_bytes")))
                    || is_java_file_recv_sink;
                if checks_receiver_sink {
                    // Recover receiver taint when receiver is a parenthesized expression like `(BASE / rel).read_text(...)`
                    if receiver_flow.is_empty() && callee.trim_start().starts_with('(') {
                        if let Some((paren_recv, _)) = callee.rsplit_once('.') {
                            for tok in get_word_tokens(paren_recv) {
                                if let Some(fb) = self.env.get(&tok) {
                                    receiver_flow.merge_from(fb);
                                }
                            }
                        }
                    }
                    for (port, &(tr, edge_trust)) in &receiver_flow.flows {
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
        // Only use bare `method_only` fallback when it doesn't shadow a curated Scope G stdlib
        // model (e.g., an empty interface declaration `PathStrategy.resolve()` must NOT shadow `Path.resolve()`).
        let exact_or_typed_sum = typed_key
            .as_ref()
            .and_then(|tk| self.ctx.callee_summaries.get(tk))
            .or_else(|| self.ctx.callee_summaries.get(&callee_lower));
        let bare_candidate = if exact_or_typed_sum.is_none()
            && self
                .ctx
                .model_packs
                .is_none_or(|p| !p.covers(self.ctx.language, callee))
            && ScopeGCatalog::lookup(self.ctx.language, callee).is_none()
        {
            self.ctx.callee_summaries.get(&method_only)
        } else {
            None
        };
        let bare_sum = bare_candidate.filter(|cs| {
            let Some(r) = recv_name_opt.as_deref() else {
                return true;
            };
            let rl = r.to_ascii_lowercase();
            if rl == "self" || rl == "this" {
                return true;
            }
            let recv_ty_l = self.var_types.get(r).map(|t| t.to_ascii_lowercase());
            let is_imported = self.ctx.import_hints.is_some_and(|hints| {
                hints.iter().any(|h| {
                    let hl = h.to_ascii_lowercase();
                    let tail = hl.rsplit('.').next();
                    hl == rl
                        || tail == Some(rl.as_str())
                        || recv_ty_l
                            .as_deref()
                            .is_some_and(|ty| hl == ty || tail == Some(ty))
                })
            });
            if !is_imported {
                return true;
            }
            // If receiver/type is imported, allow bare match ONLY when the summary's
            // enclosing type actually matches the receiver or its declared type!
            cs.enclosing_type.as_deref().is_some_and(|enc| {
                let enc_short = enc.to_ascii_lowercase();
                let enc_tail = enc_short.rsplit('.').next().unwrap_or(&enc_short);
                enc_tail == rl || recv_ty_l.as_deref() == Some(enc_tail)
            })
        });
        if let Some(callee_sum) = exact_or_typed_sum.or(bare_sum) {
            // Higher-order constant-body lambda specialization:
            // When calling a sink-free wrapper `f(lambda _: "const", arg)`, the wrapper's
            // return value comes from the constant lambda body rather than `arg`.
            if self.ctx.language == "python"
                && arguments.len() == 2
                && !callee_sum
                    .edges
                    .iter()
                    .any(|e| matches!(e.to, PortKind::Sink { .. }))
            {
                let a0 = arguments[0].raw.trim();
                if let Some(after_lam) = a0.strip_prefix("lambda ") {
                    if let Some((_, body)) = after_lam.split_once(':') {
                        let b = body.trim();
                        let is_const_lit = (b.starts_with('"')
                            && b.ends_with('"')
                            && b.len() >= 2
                            && !b.contains('{')
                            && !b.contains('+'))
                            || (b.starts_with('\'')
                                && b.ends_with('\'')
                                && b.len() >= 2
                                && !b.contains('{')
                                && !b.contains('+'))
                            || b.parse::<f64>().is_ok()
                            || matches!(b, "True" | "False" | "None");
                        if is_const_lit {
                            return FlowBundle::default();
                        }
                    }
                }
            }
            let has_explicit_receiver_param = callee.contains('.')
                && callee_sum
                    .param_names
                    .first()
                    .is_some_and(|p| p == "self" || p == "this");

            let is_ctor_no_recv = recv_name_opt.is_none()
                && !callee.contains('.')
                && callee
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_uppercase());

            for edge in &callee_sum.edges {
                let mut field_read_bundle: Option<FlowBundle> = None;
                let source_fb: Option<&FlowBundle> = match &edge.from {
                    PortKind::Param { idx, segments, .. } => {
                        let p_idx = usize::from(*idx);
                        let adj_opt = if has_explicit_receiver_param {
                            if p_idx == 0 {
                                None
                            } else {
                                Some(p_idx - 1)
                            }
                        } else {
                            Some(p_idx)
                        };
                        if has_explicit_receiver_param && p_idx == 0 {
                            if !receiver_flow.is_empty() {
                                Some(&receiver_flow)
                            } else {
                                None
                            }
                        } else if !segments.is_empty() {
                            if let Some(adj_i) = adj_opt {
                                let arg_raw_opt = arguments
                                    .get(adj_i)
                                    .map(|a| a.raw.trim())
                                    .or_else(|| ast_args.get(adj_i).map(|a| a.raw.trim()));
                                if let Some(arg_raw) = arg_raw_opt {
                                    let fkey = format!("{arg_raw}.{}", segments.join("."));
                                    if let Some(fb) = self.env.get(&fkey) {
                                        field_read_bundle = Some(fb.clone());
                                    } else if let Some(fb) = self.env.get(arg_raw) {
                                        if !self.has_explicit_isolated_field(arg_raw, &segments[0]) {
                                            field_read_bundle = Some(fb.clone());
                                        }
                                    }
                                }
                            }
                            field_read_bundle
                                .as_ref()
                                .or_else(|| adj_opt.and_then(|ai| arg_bundles.get(ai)))
                        } else {
                            adj_opt.and_then(|ai| arg_bundles.get(ai))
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
                                if let Some(rest) = field.strip_prefix("@exc:") {
                                    if let Some((exc_low, attr)) = rest.split_once(':') {
                                        self.thrown_field_flows
                                            .entry((exc_low.to_string(), attr.to_string()))
                                            .or_default()
                                            .insert(caller_port.clone(), composed, combined_trust);
                                    }
                                } else if let Some(recv) = recv_name_opt.as_deref() {
                                    self.isolated_field_receivers.insert(recv.to_string());
                                    let fkey = format!("{recv}.{field}");
                                    let entry = self.env.entry(fkey).or_default();
                                    entry.insert(caller_port.clone(), composed, combined_trust);
                                } else if is_ctor_no_recv {
                                    // Constructor `new Foo(arg)` initializing `this.<field>` propagates to returned object.
                                    ret_flow.insert(caller_port.clone(), composed, combined_trust);
                                }
                            }
                            PortKind::Receiver => {
                                if let Some(recv) = recv_name_opt.as_deref() {
                                    self.env
                                        .entry(recv.to_string())
                                        .or_default()
                                        .insert(caller_port.clone(), composed, combined_trust);
                                } else if is_ctor_no_recv {
                                    ret_flow.insert(caller_port.clone(), composed, combined_trust);
                                }
                            }
                            PortKind::Param {
                                idx: target_idx,
                                segments,
                                wildcard,
                            } if !segments.is_empty() || *wildcard => {
                                let adj_idx = if has_explicit_receiver_param {
                                    usize::from(*target_idx).checked_sub(1)
                                } else {
                                    Some(usize::from(*target_idx))
                                };
                                let target_arg_raw = adj_idx.and_then(|ai| {
                                    arguments
                                        .get(ai)
                                        .map(|a| a.raw.trim())
                                        .or_else(|| ast_args.get(ai).map(|a| a.raw.trim()))
                                });
                                if let Some(arg_var) = target_arg_raw {
                                    let clean_var = arg_var.trim();
                                    if !clean_var.is_empty()
                                        && clean_var
                                            .chars()
                                            .all(|c| c.is_alphanumeric() || c == '_')
                                    {
                                        self.const_literal_maps.remove(clean_var);
                                        if *wildcard || segments.is_empty() {
                                            self.map_unknown_keys.insert(clean_var.to_string());
                                            self.env
                                                .entry(clean_var.to_string())
                                                .or_default()
                                                .insert(
                                                    caller_port.clone(),
                                                    composed,
                                                    combined_trust,
                                                );
                                        }
                                        if !segments.is_empty() {
                                            self.isolated_field_receivers
                                                .insert(clean_var.to_string());
                                            let fkey =
                                                format!("{}.{}", clean_var, segments.join("."));
                                            self.env
                                                .entry(fkey)
                                                .or_default()
                                                .insert(
                                                    caller_port.clone(),
                                                    composed,
                                                    combined_trust,
                                                );
                                            self.map_key_envs
                                                .entry(clean_var.to_string())
                                                .or_default()
                                                .entry(segments[0].clone())
                                                .or_default()
                                                .insert(
                                                    caller_port.clone(),
                                                    composed,
                                                    combined_trust,
                                                );
                                            if segments.len() >= 2 {
                                                let parent_key =
                                                    format!("{}.{}", clean_var, segments[0]);
                                                self.map_key_envs
                                                    .entry(parent_key.clone())
                                                    .or_default()
                                                    .entry(segments[1].clone())
                                                    .or_default()
                                                    .insert(
                                                        caller_port.clone(),
                                                        composed,
                                                        combined_trust,
                                                    );
                                                self.env
                                                    .entry(parent_key.clone())
                                                    .or_default()
                                                    .insert(
                                                        caller_port.clone(),
                                                        composed,
                                                        combined_trust,
                                                    );
                                                self.map_key_envs
                                                    .entry(parent_key)
                                                    .or_default()
                                                    .entry(segments[1].clone())
                                                    .or_default()
                                                    .insert(
                                                        caller_port.clone(),
                                                        composed,
                                                        combined_trust,
                                                    );
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }

            // Instantiate higher-order/decorator/callback ParamCalls when caller supplies a known function name or inline lambda
            for pc in &callee_sum.param_calls {
                if let PortKind::Param { idx: cb_idx, .. } = pc.callee_port {
                    let cb_adj = if has_explicit_receiver_param {
                        usize::from(cb_idx).checked_sub(1)
                    } else {
                        Some(usize::from(cb_idx))
                    };
                    let Some(cb_arg_raw) = cb_adj.and_then(|ci| {
                        arguments
                            .get(ci)
                            .map(|a| a.raw.trim())
                            .or_else(|| ast_args.get(ci).map(|a| a.raw.trim()))
                    }) else {
                        continue;
                    };
                    let cb_name = cb_arg_raw.to_ascii_lowercase();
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
                                    let arg_adj = if has_explicit_receiver_param {
                                        usize::from(*caller_arg_idx).checked_sub(1)
                                    } else {
                                        Some(usize::from(*caller_arg_idx))
                                    };
                                    if let Some(arg_fb) = arg_adj.and_then(|ai| arg_bundles.get(ai)) {
                                        for (caller_port, &(arg_tr, arg_trust)) in &arg_fb.flows {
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
                    } else if self.ctx.language == "python" {
                        // Inline Python lambda passed to a higher-order helper parameter (e.g. `helper(val, lambda s: s.strip())`)
                        if let Some(after_lam) = cb_arg_raw.strip_prefix("lambda ") {
                            if let Some((param_part, body_part)) = after_lam.split_once(':') {
                                let lam_param = param_part.trim();
                                let lam_body = body_part.trim();
                                let is_const_body = (lam_body.starts_with('"')
                                    && lam_body.ends_with('"')
                                    && lam_body.len() >= 2
                                    && !lam_body.contains('{')
                                    && !lam_body.contains('+'))
                                    || (lam_body.starts_with('\'')
                                        && lam_body.ends_with('\'')
                                        && lam_body.len() >= 2
                                        && !lam_body.contains('{')
                                        && !lam_body.contains('+'))
                                    || lam_body.parse::<f64>().is_ok()
                                    || matches!(lam_body, "True" | "False" | "None");
                                if !is_const_body
                                    && !lam_param.is_empty()
                                    && get_word_tokens(lam_body)
                                        .iter()
                                        .any(|tok| tok == lam_param)
                                {
                                    for arg_port in &pc.arg_ports {
                                        if let PortKind::Param {
                                            idx: caller_arg_idx, ..
                                        } = arg_port
                                        {
                                            let arg_adj = if has_explicit_receiver_param {
                                                usize::from(*caller_arg_idx).checked_sub(1)
                                            } else {
                                                Some(usize::from(*caller_arg_idx))
                                            };
                                            if let Some(arg_fb) =
                                                arg_adj.and_then(|ai| arg_bundles.get(ai))
                                            {
                                                for (caller_port, &(arg_tr, arg_trust)) in
                                                    &arg_fb.flows
                                                {
                                                    let combined_trust = combine_trust(
                                                        callee_sum.trust,
                                                        &[arg_trust],
                                                    );
                                                    ret_flow.insert(
                                                        caller_port.clone(),
                                                        arg_tr,
                                                        combined_trust,
                                                    );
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
        let chained_root_key = recv_name_opt
            .as_deref()
            .and_then(|r| {
                let r_trim = r.trim();
                let r_low = r_trim.to_ascii_lowercase();
                if r_low.starts_with("uricomponentsbuilder.") {
                    Some(format!("UriComponentsBuilder.{method_only}"))
                } else {
                    None
                }
            });
        if let Some(entry) = ScopeGCatalog::lookup(self.ctx.language, callee)
            .or_else(|| typed_key.as_deref().and_then(|tk| ScopeGCatalog::lookup(self.ctx.language, tk)))
            .or_else(|| chained_root_key.as_deref().and_then(|ck| ScopeGCatalog::lookup(self.ctx.language, ck)))
        {
            match entry.kind {
                ScopeGKind::Sanitizer { kill_mask, .. } => {
                    if !receiver_flow.is_empty() {
                        let _ = receiver_flow.apply_sanitizer_all_branches(kill_mask, entry.trust);
                        ret_flow.merge_from(&receiver_flow);
                    }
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
                            // For chained fluent mutators like `sb.append("'").append(x)`,
                            // also update the root receiver identifier (`sb`).
                            if let Some(root) = recv
                                .split(['.', '('])
                                .next()
                                .map(str::trim)
                                .filter(|r| !r.is_empty() && *r != recv)
                            {
                                self.env
                                    .entry(root.to_string())
                                    .or_default()
                                    .merge_from(ret_flow);
                            }
                        }
                    }
                    return ret_flow.clone();
                }
                ScopeGKind::Sink {
                    sink_mask, args, ..
                } => {
                    let is_py = self.ctx.language == "python";
                    // Context gate 1: Python Response/make_response/HttpResponse with explicit non-HTML mimetype is NOT XSS.
                    if is_py && is_python_html_response_callee(callee) {
                        let raw_lower = raw.to_ascii_lowercase();
                        let has_non_html_media = |s: &str| {
                            s.contains("application/json")
                                || s.contains("text/plain")
                                || s.contains("text/csv")
                                || s.contains("application/octet-stream")
                                || s.contains("application/pdf")
                                || s.contains("application/xml")
                                || s.contains("text/xml")
                                || s.contains("image/png")
                                || s.contains("image/jpeg")
                        };
                        let non_html = ((raw_lower.contains("mimetype")
                            || raw_lower.contains("content_type"))
                            && has_non_html_media(&raw_lower))
                            || arguments.iter().any(|a| {
                                let al = a.raw.to_ascii_lowercase();
                                has_non_html_media(&al)
                            });
                        if non_html {
                            return ret_flow.clone();
                        }
                    }

                    let cwe532_mask = cwe_to_mask(CWE::CWE532);
                    let is_py_log_sink =
                        is_py && sink_mask == cwe532_mask && is_python_logging_callee(callee);
                    let fmt_has_sensitive_label = is_py_log_sink
                        && arguments.iter().any(|a| {
                            matches!(a.kind, NormalizedKind::Literal(_))
                                && is_sensitive_credential_name(&a.raw)
                        });

                    let mut pos_idx = 0usize;
                    for (arg_idx, ab) in arg_bundles.iter().enumerate() {
                        let raw_arg = arguments
                            .get(arg_idx)
                            .map(|a| a.raw.as_str())
                            .or_else(|| ast_args.get(arg_idx).map(|a| a.raw.as_str()));
                        if !sink_arg_relevant(args.pos, args.kw, raw_arg, is_py, &mut pos_idx) {
                            continue;
                        }
                        let arg_raw = raw_arg.unwrap_or("");
                        if is_py_log_sink && is_redacted_or_hashed_expr(arg_raw) {
                            continue;
                        }
                        let arg_has_sensitive_name =
                            is_py_log_sink && is_sensitive_credential_name(arg_raw);
                        if is_py_log_sink {
                            for (port, &(tr, edge_trust)) in &ab.flows {
                                let port_allows_532 = match port {
                                    PortKind::Source { cwe_mask, .. } => {
                                        cwe_mask.contains_any(cwe532_mask)
                                    }
                                    PortKind::Param { .. } => true,
                                    _ => true,
                                };
                                if !arg_has_sensitive_name
                                    && !fmt_has_sensitive_label
                                    && !port_allows_532
                                {
                                    continue;
                                }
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
                        } else {
                            self.emit_sink_edges(ab, sink_mask, line, callee, entry.trust);
                        }
                    }
                    if args.receiver {
                        self.emit_sink_edges(&receiver_flow, sink_mask, line, callee, entry.trust);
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
        // 7.5 Python exception constructor field-sensitive channel edges.
        // Handles `raise CustomError(arg0, arg1)` when the normalizer lowers the raise
        // expression to a constructor `Call` node.
        if self.ctx.language == "python" {
            let short_callee = callee.rsplit('.').next().unwrap_or(callee).trim();
            let exc_low = short_callee.to_ascii_lowercase();
            let exc_fields = self
                .ctx
                .exc_init_fields
                .and_then(|m| m.get(&exc_low).cloned());
            if let Some(mappings) = exc_fields {
                for (pos, attr_name) in mappings {
                    let is_const_lit = matches!(
                        self.eval_const_call_arg(arguments, ast_args, pos),
                        Some(ConstVal::Str(_)) | Some(ConstVal::Int(_)) | Some(ConstVal::Bool(_))
                    );
                    if !is_const_lit {
                        if let Some(fb) = arg_bundles.get(pos) {
                            for (port, &(tr, edge_trust)) in &fb.flows {
                                self.edges.push(SummaryEdge {
                                    from: port.clone(),
                                    to: PortKind::ReceiverField {
                                        field: format!("@exc:{exc_low}:{attr_name}"),
                                    },
                                    transformer: tr,
                                    trust: edge_trust,
                                    line,
                                });
                            }
                        }
                    }
                }
                return ret_flow.clone();
            }
        }

        let any_tainted_arg = arg_bundles.iter().any(|b| !b.is_empty()) || !receiver_flow.is_empty();
        let is_known_builtin = contains_source_expression(raw, Some(self.ctx.file_path))
            || contains_source_expression(callee, Some(self.ctx.file_path))
            || map_sink_to_cwe_heuristic(callee, Some(self.ctx.file_path)).is_some()
            || !get_sanitized_cwes_for_callee(callee).is_empty()
            || self
                .ctx
                .model_packs
                .is_some_and(|p| p.covers(self.ctx.language, callee))
            || ScopeGCatalog::lookup(self.ctx.language, callee).is_some()
            || self.ctx.model_registry.is_some_and(|reg| {
                reg.match_sink(callee, self.ctx.language).is_some()
                    || reg.match_sanitizer(callee, self.ctx.language).is_some()
                    || reg.match_propagator(callee, self.ctx.language).is_some()
            });
        if !callee.is_empty() && callee != "unknown" && !is_known_builtin {
            if self.ctx.enable_semantic_infer && any_tainted_arg {
                let recv_ty = recv_name_opt
                    .as_deref()
                    .and_then(|r| self.var_types.get(r).map(String::as_str));
                let recv_hardened = recv_name_opt
                    .as_deref()
                    .map(|r| self.hardened_for(r))
                    .unwrap_or(TaintMask::EMPTY)
                    .union(infer_hardened_cwes_from_call(callee, raw));
                let mut arg_grammar = analyze_string_grammar(raw);
                for a in arguments {
                    let at = a.raw.trim();
                    let gm = self.grammar_for(at);
                    if !gm.is_empty() {
                        arg_grammar = arg_grammar.union(gm);
                    }
                    arg_grammar = arg_grammar.union(analyze_string_grammar(at));
                }
                let hints = self.ctx.import_hints.unwrap_or(&[]);
                if let Some(decision) = infer_unresolved_call_sink_v2(
                    self.ctx.language,
                    callee,
                    recv_ty,
                    hints,
                    raw,
                    arg_grammar,
                    recv_hardened,
                ) {
                    let sink_mask = cwe_to_mask(decision.cwe);
                    let mut emitted = false;
                    for &arg_idx in &decision.target_arg_indices {
                        if let Some(ab) = arg_bundles.get(arg_idx) {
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
                                        trust: combine_trust(TrustLevel::Inferred, &[edge_trust]),
                                        line,
                                    });
                                    emitted = true;
                                }
                            }
                        }
                    }
                    // Also check receiver taint for outbound HTTP/XML/SQL-builder sinks when args are empty or constant
                    if !emitted && arg_bundles.is_empty() && !receiver_flow.is_empty() {
                        for (port, &(tr, edge_trust)) in &receiver_flow.flows {
                            if tr.apply(TaintMask::ALL).contains_any(sink_mask) {
                                self.edges.push(SummaryEdge {
                                    from: port.clone(),
                                    to: PortKind::Sink {
                                        cwe_mask: sink_mask,
                                        line,
                                        callee: callee.to_string(),
                                    },
                                    transformer: tr,
                                    trust: combine_trust(TrustLevel::Inferred, &[edge_trust]),
                                    line,
                                });
                                emitted = true;
                            }
                        }
                    }
                    if emitted {
                        if let Some(collector) = self.ctx.inferred_collector {
                            collector.borrow_mut().push(decision);
                        }
                    }
                }
            }
            self.opacity_events.push(SummaryOpacityEvent::UnresolvedCall {
                callee: callee.to_string(),
                line,
                on_tainted_input: any_tainted_arg,
            });
        }
        // Non-destination HTTP request builder metadata (headers/body/cookie/timeout)
        // cannot redirect the outbound URL/host, so clear CWE-918 (SSRF) while keeping CWE-113.
        let is_non_dest_http_builder = matches!(
            method_only.as_str(),
            "header" | "headers" | "setheader" | "addheader" | "cookie" | "timeout" | "body"
        ) && (callee_lower.contains("request")
            || callee_lower.contains("builder")
            || callee_lower.contains("http")
            || recv_name_opt.as_deref().is_some_and(|r| {
                self.var_types
                    .get(r)
                    .is_some_and(|t| t.contains("request") || t.contains("builder"))
            }));
        let ssrf_clear_mask = TaintMask::ALL.difference(cwe_to_mask(CWE::CWE918));
        // Propagate receiver + argument flows conservatively to return value at Heuristic trust
        for (port, &(tr, _)) in &receiver_flow.flows {
            ret_flow.insert(port.clone(), tr, TrustLevel::Heuristic);
        }
        for ab in arg_bundles.iter() {
            for (port, &(tr, _)) in &ab.flows {
                let adj_tr = if is_non_dest_http_builder {
                    EdgeTransformer {
                        keep_mask: tr.keep_mask.intersect(ssrf_clear_mask),
                        gen_mask: tr.gen_mask.intersect(ssrf_clear_mask),
                    }
                } else {
                    tr
                };
                ret_flow.insert(port.clone(), adj_tr, TrustLevel::Heuristic);
            }
        }
        // Universal fluent builder receiver mutation (`b.url(tainted); req = b.build();`)
        if is_fluent_builder_method(&method_only) {
            if let Some(recv) = recv_name_opt.as_deref() {
                if !recv.is_empty() && !recv.contains('(') && any_tainted_arg {
                    let entry = self.env.entry(recv.to_string()).or_default();
                    for ab in arg_bundles.iter() {
                        for (port, &(tr, trust)) in &ab.flows {
                            let adj_tr = if is_non_dest_http_builder {
                                EdgeTransformer {
                                    keep_mask: tr.keep_mask.intersect(ssrf_clear_mask),
                                    gen_mask: tr.gen_mask.intersect(ssrf_clear_mask),
                                }
                            } else {
                                tr
                            };
                            entry.insert(port.clone(), adj_tr, trust.min(TrustLevel::Inferred));
                        }
                    }
                }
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
            let src_mask = if self.ctx.language == "python"
                && !is_sensitive_credential_name(raw)
            {
                TaintMask::ALL.difference(cwe_to_mask(CWE::CWE532))
            } else {
                TaintMask::ALL
            };
            ret_flow.insert(
                PortKind::Source {
                    cwe_mask: src_mask,
                    line,
                },
                EdgeTransformer {
                    keep_mask: src_mask,
                    gen_mask: src_mask,
                },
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
                if self.ctx.language == "python"
                    && stmts.len() == 1
                    && node.raw.trim_start().starts_with("raise ")
                {
                    if let Some((exc_name, args)) = parse_python_raise_call(&node.raw) {
                        let exc_low = exc_name.trim().to_ascii_lowercase();
                        let has_custom_fields = self
                            .ctx
                            .exc_init_fields
                            .is_some_and(|m| m.contains_key(&exc_low));
                        if !has_custom_fields {
                            let mut msg_flow = FlowBundle::default();
                            for raw_arg in &args {
                                let trimmed = raw_arg.trim();
                                let is_const_lit = matches!(
                                    eval_const_expr(trimmed, &self.const_env),
                                    Some(ConstVal::Str(_))
                                        | Some(ConstVal::Int(_))
                                        | Some(ConstVal::Bool(_))
                                );
                                if is_const_lit {
                                    continue;
                                }
                                let direct = self.lookup_symbol_flow(trimmed, line);
                                if !direct.is_empty() {
                                    msg_flow.merge_from(&direct);
                                } else {
                                    for tok in extract_ident_tokens_simple(trimmed) {
                                        msg_flow.merge_from(&self.lookup_symbol_flow(tok, line));
                                    }
                                }
                            }
                            if !msg_flow.is_empty() {
                                self.thrown_field_flows
                                    .entry((exc_low.clone(), "__msg__".to_string()))
                                    .or_default()
                                    .merge_from(&msg_flow);
                                for (port, &(tr, edge_trust)) in &msg_flow.flows {
                                    self.edges.push(SummaryEdge {
                                        from: port.clone(),
                                        to: PortKind::ReceiverField {
                                            field: format!("@exc:{exc_low}:__msg__"),
                                        },
                                        transformer: tr,
                                        trust: edge_trust,
                                        line,
                                    });
                                }
                            }
                        }
                    }
                }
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

                // Python subscript assignment `dict_var["k"] = rhs` and nested mutations
                // (`param.setdefault("k1", {})[k2] = rhs` or `param["k1"][k2] = rhs`).
                let lhs_trim = lhs.raw.trim();
                if let Some((base_raw, idx_bracket)) = lhs_trim.split_once('[') {
                    // Detect 2-level nested subscript `root[k1][k2] = rhs` BEFORE single-level check
                    if let Some((k1_raw, rest2)) = idx_bracket.split_once("][") {
                        if let Some(k2_raw) = rest2.strip_suffix(']') {
                            let root_var = base_raw.trim();
                            let k1_opt = match eval_const_expr(k1_raw, &self.const_env) {
                                Some(ConstVal::Str(s)) => Some(s),
                                _ => None,
                            };
                            let k2_is_const = matches!(
                                eval_const_expr(k2_raw, &self.const_env),
                                Some(ConstVal::Str(_))
                            );
                            if !root_var.is_empty() {
                                self.const_literal_maps.remove(root_var);
                                self.map_unknown_keys.insert(root_var.to_string());
                                self.env
                                    .entry(root_var.to_string())
                                    .or_default()
                                    .merge_from(&rhs_flow);
                                if let Some(ref k1) = k1_opt {
                                    self.map_key_envs
                                        .entry(root_var.to_string())
                                        .or_default()
                                        .entry(k1.clone())
                                        .or_default()
                                        .merge_from(&rhs_flow);
                                    self.env
                                        .entry(format!("{root_var}.{k1}"))
                                        .or_default()
                                        .merge_from(&rhs_flow);
                                }
                                if let Some(&param_idx) = self.param_indices.get(root_var) {
                                    let segs = k1_opt.into_iter().collect::<Vec<_>>();
                                    for (port, &(tr, trust)) in &rhs_flow.flows {
                                        self.edges.push(SummaryEdge {
                                            from: port.clone(),
                                            to: PortKind::Param {
                                                idx: param_idx,
                                                segments: segs.clone(),
                                                wildcard: !k2_is_const || segs.is_empty(),
                                            },
                                            transformer: tr,
                                            trust,
                                            line,
                                        });
                                    }
                                }
                            }
                            return;
                        }
                    }
                    if let Some(idx_inner) = idx_bracket.strip_suffix(']') {
                        let base_name = base_raw.trim();
                        // Detect nested `root.setdefault(k1, {})[k2] = rhs`
                        if let Some((root_raw, sd_rest)) = base_name.split_once(".setdefault(") {
                            let root_var = root_raw.trim();
                            let k1_expr = sd_rest.split(',').next().unwrap_or("").trim();
                            let k1_opt = match eval_const_expr(k1_expr, &self.const_env) {
                                Some(ConstVal::Str(s)) => Some(s),
                                _ => None,
                            };
                            let k2_is_const = matches!(
                                eval_const_expr(idx_inner, &self.const_env),
                                Some(ConstVal::Str(_))
                            );
                            if !root_var.is_empty() {
                                self.const_literal_maps.remove(root_var);
                                self.map_unknown_keys.insert(root_var.to_string());
                                self.env
                                    .entry(root_var.to_string())
                                    .or_default()
                                    .merge_from(&rhs_flow);
                                if let Some(ref k1) = k1_opt {
                                    self.map_key_envs
                                        .entry(root_var.to_string())
                                        .or_default()
                                        .entry(k1.clone())
                                        .or_default()
                                        .merge_from(&rhs_flow);
                                    self.env
                                        .entry(format!("{root_var}.{k1}"))
                                        .or_default()
                                        .merge_from(&rhs_flow);
                                }
                                if let Some(&param_idx) = self.param_indices.get(root_var) {
                                    let segs = k1_opt.into_iter().collect::<Vec<_>>();
                                    for (port, &(tr, trust)) in &rhs_flow.flows {
                                        self.edges.push(SummaryEdge {
                                            from: port.clone(),
                                            to: PortKind::Param {
                                                idx: param_idx,
                                                segments: segs.clone(),
                                                wildcard: !k2_is_const || segs.is_empty(),
                                            },
                                            transformer: tr,
                                            trust,
                                            line,
                                        });
                                    }
                                }
                            }
                            return;
                        }
                        if !base_name.is_empty() {
                            self.const_literal_maps.remove(base_name);
                        }
                        if self.list_elems.contains_key(base_name) {
                            self.list_elems.insert(base_name.to_string(), None);
                            self.env
                                .entry(base_name.to_string())
                                .or_default()
                                .merge_from(&rhs_flow);
                            return;
                        }
                        if let Some(ConstVal::Str(k)) =
                            eval_const_expr(idx_inner, &self.const_env)
                        {
                            self.map_key_envs
                                .entry(base_name.to_string())
                                .or_default()
                                .insert(k.clone(), rhs_flow.clone());
                            // Nested field-dict mutation on a parameter: `param.meta["k"] = rhs`
                            if let Some((root_var, field_part)) = base_name.split_once('.') {
                                if let Some(&param_idx) = self.param_indices.get(root_var) {
                                    let mut segs: Vec<String> =
                                        field_part.split('.').map(ToString::to_string).collect();
                                    let wildcard = segs.len() >= tf_arena::ACCESS_PATH_K_LIMIT;
                                    if !wildcard {
                                        segs.push(k.clone());
                                    }
                                    for (port, &(tr, trust)) in &rhs_flow.flows {
                                        self.edges.push(SummaryEdge {
                                            from: port.clone(),
                                            to: PortKind::Param {
                                                idx: param_idx,
                                                segments: segs.clone(),
                                                wildcard,
                                            },
                                            transformer: tr,
                                            trust,
                                            line,
                                        });
                                    }
                                }
                                self.env
                                    .entry(format!("{base_name}.{k}"))
                                    .or_default()
                                    .merge_from(&rhs_flow);
                            }
                        } else {
                            self.map_unknown_keys.insert(base_name.to_string());
                            if let Some((root_var, field_part)) = base_name.split_once('.') {
                                if let Some(&param_idx) = self.param_indices.get(root_var) {
                                    let segs: Vec<String> =
                                        field_part.split('.').map(ToString::to_string).collect();
                                    for (port, &(tr, trust)) in &rhs_flow.flows {
                                        self.edges.push(SummaryEdge {
                                            from: port.clone(),
                                            to: PortKind::Param {
                                                idx: param_idx,
                                                segments: segs.clone(),
                                                wildcard: true,
                                            },
                                            transformer: tr,
                                            trust,
                                            line,
                                        });
                                    }
                                }
                            }
                        }
                        self.env
                            .entry(base_name.to_string())
                            .or_default()
                            .merge_from(&rhs_flow);
                        return;
                    }
                }

                // Multi-target tuple/list destructuring (`a, _b = (u, "const")` or `a, b = pair()`)
                if let NormalizedKind::Block(targets) = &lhs.kind {
                    if targets.len() >= 2
                        && lhs_trim.contains(',')
                        && !lhs_trim.contains('[')
                        && !lhs_trim.contains('.')
                    {
                        if let NormalizedKind::Block(vals) = &rhs.kind {
                            if vals.len() == targets.len() {
                                for (t_node, v_node) in targets.iter().zip(vals.iter()) {
                                    if let NormalizedKind::Identifier(t_name) = &t_node.kind {
                                        let v_flow = self.eval_expr(v_node);
                                        self.const_env.remove(t_name);
                                        self.env.insert(t_name.clone(), v_flow);
                                    }
                                }
                                return;
                            }
                        }
                        for t_node in targets {
                            if let NormalizedKind::Identifier(t_name) = &t_node.kind {
                                self.const_env.remove(t_name);
                                self.env.insert(t_name.clone(), rhs_flow.clone());
                            }
                        }
                        return;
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
                            let id = self.var_state_id(&lhs_name);
                            self.var_states[id.0 as usize].is_const = true;
                        } else {
                            self.const_env.remove(&lhs_name);
                            if let Some(id) = self.sym_interner.get(&lhs_name) {
                                if let Some(st) = self.var_states.get_mut(id.0 as usize) {
                                    st.is_const = false;
                                }
                            }
                        }
                        let mut gm = analyze_string_grammar(&rhs.raw);
                        if self.has_any_grammar {
                            for tok in get_word_tokens(&rhs.raw) {
                                let prev = self.grammar_for(&tok);
                                if !prev.is_empty() {
                                    gm = gm.union(prev);
                                }
                            }
                        }
                        self.set_grammar(&lhs_name, gm);
                        if is_empty_list_init {
                            self.list_elems.insert(lhs_name.clone(), Some(Vec::new()));
                            self.map_key_envs.remove(&lhs_name);
                            self.map_unknown_keys.remove(&lhs_name);
                        } else if is_empty_map_init {
                            self.map_key_envs.insert(lhs_name.clone(), BTreeMap::new());
                            self.map_unknown_keys.remove(&lhs_name);
                            self.list_elems.remove(&lhs_name);
                        } else if self.ctx.language == "python"
                            && rhs.raw.trim().starts_with('{')
                            && rhs.raw.trim().ends_with('}')
                        {
                            let inner = &rhs.raw.trim()[1..rhs.raw.trim().len() - 1];
                            let mut map_entries: BTreeMap<String, FlowBundle> = BTreeMap::new();
                            let mut all_const_keys = true;
                            for item in inner.split(',') {
                                let it = item.trim();
                                if it.is_empty() {
                                    continue;
                                }
                                let Some((k_raw, v_raw)) = it.split_once(':') else {
                                    all_const_keys = false;
                                    break;
                                };
                                let kt = k_raw.trim();
                                let vt = v_raw.trim();
                                let k_lit = if kt.len() >= 2
                                    && ((kt.starts_with('\'') && kt.ends_with('\''))
                                        || (kt.starts_with('"') && kt.ends_with('"')))
                                {
                                    Some(&kt[1..kt.len() - 1])
                                } else {
                                    None
                                };
                                let Some(key_str) = k_lit else {
                                    all_const_keys = false;
                                    break;
                                };
                                let v_is_lit = (vt.starts_with('\'') && vt.ends_with('\''))
                                    || (vt.starts_with('"') && vt.ends_with('"'))
                                    || vt.parse::<f64>().is_ok()
                                    || matches!(vt, "True" | "False" | "None");
                                let mut v_fb = FlowBundle::default();
                                if !v_is_lit {
                                    for tok in get_word_tokens(vt) {
                                        if let Some(fb) = self.env.get(&tok) {
                                            v_fb.merge_from(fb);
                                        }
                                    }
                                }
                                map_entries.insert(key_str.to_string(), v_fb);
                            }
                            if all_const_keys && !map_entries.is_empty() {
                                self.map_key_envs.insert(lhs_name.clone(), map_entries);
                                self.map_unknown_keys.remove(&lhs_name);
                            } else {
                                self.map_key_envs.remove(&lhs_name);
                                self.map_unknown_keys.remove(&lhs_name);
                            }
                            self.list_elems.remove(&lhs_name);
                        } else {
                            self.list_elems.remove(&lhs_name);
                            self.map_key_envs.remove(&lhs_name);
                            self.map_unknown_keys.remove(&lhs_name);
                        }
                        let rhs_low_yaml = rhs.raw.to_ascii_lowercase();
                        if rhs_low_yaml.contains("new yaml(")
                            && rhs_low_yaml.contains("safeconstructor")
                        {
                            self.safe_yaml_vars.insert(lhs_name.clone());
                        } else if rhs_low_yaml.contains("new yaml(") {
                            self.safe_yaml_vars.remove(&lhs_name);
                        }
                        // Infer receiver type from RHS constructor/factory calls for typed Scope G lookups
                        if let NormalizedKind::Call { callee: rhs_callee, arguments: rhs_args, .. } = &rhs.kind {
                            let rc_low = rhs_callee.trim().to_ascii_lowercase();
                            if self.ctx.language == "python"
                                && (rc_low == "functools.partial" || rc_low == "partial")
                                && !rhs_args.is_empty()
                            {
                                let target_name = rhs_args[0].raw.trim().to_string();
                                let bound_flows: Vec<FlowBundle> = rhs_args[1..]
                                    .iter()
                                    .map(|a| self.eval_expr(a))
                                    .collect();
                                if !target_name.is_empty() {
                                    self.partial_bindings
                                        .insert(lhs_name.clone(), (target_name, bound_flows));
                                }
                            } else if self.ctx.language == "python"
                                && (rc_low.contains("attrgetter(")
                                    || rc_low.ends_with(".attrgetter"))
                                && !rhs_args.is_empty()
                            {
                                // Handle `fn = operator.attrgetter("method")(target)` -> bind `fn` to `target.method`
                                let attr_lit_opt = rhs_callee
                                    .split_once("attrgetter(")
                                    .and_then(|(_, rest)| rest.split(')').next())
                                    .map(|s| s.trim().trim_matches(|c| c == '"' || c == '\''));
                                let target_obj = rhs_args[0].raw.trim();
                                if let (Some(attr_name), true) = (attr_lit_opt, !target_obj.is_empty()) {
                                    if !attr_name.is_empty()
                                        && attr_name
                                            .chars()
                                            .all(|c| c.is_alphanumeric() || c == '_')
                                    {
                                        self.partial_bindings.insert(
                                            lhs_name.clone(),
                                            (format!("{target_obj}.{attr_name}"), Vec::new()),
                                        );
                                    }
                                }
                            } else if self.ctx.language == "python"
                                && rc_low == "getattr"
                                && rhs_args.len() >= 2
                            {
                                let target_obj = rhs_args[0].raw.trim();
                                let attr_name = rhs_args[1]
                                    .raw
                                    .trim()
                                    .trim_matches(|c| c == '"' || c == '\'');
                                if !target_obj.is_empty()
                                    && !attr_name.is_empty()
                                    && attr_name
                                        .chars()
                                        .all(|c| c.is_alphanumeric() || c == '_')
                                {
                                    self.partial_bindings.insert(
                                        lhs_name.clone(),
                                        (format!("{target_obj}.{attr_name}"), Vec::new()),
                                    );
                                }
                            }
                            if rc_low == "emails.message.message" || rc_low == "message" && rhs_low_yaml.contains("emails.") {
                                self.var_types
                                    .insert(lhs_name.clone(), "emails.message.message".to_string());
                            } else if rc_low == "emails.message" {
                                self.var_types
                                    .insert(lhs_name.clone(), "emails.message".to_string());
                            } else if rc_low == "smtplib.smtp" {
                                self.var_types
                                    .insert(lhs_name.clone(), "smtplib.smtp".to_string());
                            } else if rc_low == "smtplib.smtp_ssl" {
                                self.var_types
                                    .insert(lhs_name.clone(), "smtplib.smtp_ssl".to_string());
                            } else if self.ctx.language == "java"
                                && (rc_low == "file"
                                    || rc_low == "java.io.file"
                                    || rc_low == "new file"
                                    || rc_low == "new java.io.file")
                            {
                                self.var_types.insert(lhs_name.clone(), "file".to_string());
                            } else if self.ctx.language == "java"
                                && (rc_low == "runtime.getruntime"
                                    || rc_low == "java.lang.runtime.getruntime")
                            {
                                self.var_types.insert(lhs_name.clone(), "runtime".to_string());
                            } else if self.ctx.language == "python" {
                                // Track Python constructor binding: `client = SomeClient(...)`
                                let tail = rhs_callee.rsplit('.').next().unwrap_or(rhs_callee).trim();
                                let looks_like_class = tail
                                    .chars()
                                    .next()
                                    .is_some_and(|c| c.is_ascii_uppercase())
                                    && tail.chars().any(|c| c.is_ascii_lowercase())
                                    && !tail.chars().all(|c| c.is_ascii_uppercase() || c == '_');
                                if looks_like_class && !lhs_name.is_empty() {
                                    self.var_types
                                        .insert(lhs_name.clone(), tail.to_ascii_lowercase());
                                }
                            } else if self.ctx.language == "java"
                                && rhs.raw.trim_start().starts_with("new ")
                            {
                                // Devirtualize local allocation: `InterfaceType x = new ConcreteImpl();`
                                let simple = rc_low
                                    .split('<')
                                    .next()
                                    .unwrap_or(&rc_low)
                                    .rsplit('.')
                                    .next()
                                    .unwrap_or(&rc_low)
                                    .trim();
                                if !simple.is_empty()
                                    && !matches!(
                                        simple,
                                        "arraylist"
                                            | "linkedlist"
                                            | "hashmap"
                                            | "linkedhashmap"
                                            | "treemap"
                                            | "hashset"
                                            | "treeset"
                                            | "stringbuilder"
                                            | "stringbuffer"
                                            | "object"
                                    )
                                {
                                    self.var_types
                                        .insert(lhs_name.clone(), simple.to_string());
                                }
                            }
                        } else if self.ctx.language == "java"
                            && (rhs_low_yaml.starts_with("new file(")
                                || rhs_low_yaml.starts_with("new java.io.file("))
                        {
                            self.var_types.insert(lhs_name.clone(), "file".to_string());
                        }
                    }
                    // Direct receiver or parameter field mutation: `self.f = param` / `this.f = param` / `box_obj.f = param`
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
                        if let Some(&param_idx) = self.param_indices.get(recv) {
                            for (port, &(tr, trust)) in &rhs_flow.flows {
                                self.edges.push(SummaryEdge {
                                    from: port.clone(),
                                    to: PortKind::Param {
                                        idx: param_idx,
                                        segments: vec![field.to_string()],
                                        wildcard: false,
                                    },
                                    transformer: tr,
                                    trust,
                                    line,
                                });
                            }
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
                        let rhs_low = rhs.raw.trim().to_ascii_lowercase();
                        let rhs_head = rhs_low.split('(').next().unwrap_or("").trim();
                        let is_file_open_rhs = matches!(
                            &rhs.kind,
                            NormalizedKind::Call { callee, .. }
                                if {
                                    let cl = callee.trim().to_ascii_lowercase();
                                    cl.ends_with(".open")
                                        || self
                                            .ctx
                                            .model_packs
                                            .is_some_and(|p| p.is_safe_receiver_factory("python", &cl))
                                }
                        ) || rhs_head.ends_with(".open")
                            || self
                                .ctx
                                .model_packs
                                .is_some_and(|p| p.is_safe_receiver_factory("python", rhs_head));
                        if is_file_open_rhs {
                            self.var_types
                                .insert(lhs_name.clone(), "filewriter".to_string());
                        }
                    }
                    let is_augmented_assign = node
                        .raw
                        .trim_start()
                        .strip_prefix(lhs_trim)
                        .map(|rest| rest.trim_start())
                        .is_some_and(|rest| {
                            rest.starts_with("+=")
                                || rest.starts_with("|=")
                                || rest.starts_with("&=")
                                || rest.starts_with("^=")
                        });
                    if is_augmented_assign {
                        self.const_env.remove(&lhs_name);
                        self.env
                            .entry(lhs_name)
                            .or_default()
                            .merge_from(&rhs_flow);
                    } else {
                        self.env.insert(lhs_name, rhs_flow);
                    }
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
                let mut ret_flow = self.eval_expr(expr);
                if ret_flow.is_empty() {
                    if let NormalizedKind::Block(items) = &expr.kind {
                        for item in items {
                            let sub = self.eval_expr(item);
                            ret_flow.merge_from(&sub);
                        }
                    }
                }
                if let NormalizedKind::Identifier(var_name) = &expr.kind {
                    let clean_var = var_name.trim().trim_end_matches(';');
                    if !clean_var.is_empty()
                        && !clean_var.contains('.')
                        && !clean_var.contains('[')
                        && clean_var != "this"
                        && clean_var != "self"
                    {
                        let prefix = format!("{clean_var}.");
                        let field_flows: Vec<FlowBundle> = self
                            .env
                            .iter()
                            .filter(|(k, fb)| k.starts_with(&prefix) && !fb.is_empty())
                            .map(|(_, fb)| fb.clone())
                            .collect();
                        for fb in field_flows {
                            ret_flow.merge_from(&fb);
                        }
                    }
                }
                for (port, &(tr, trust)) in &ret_flow.flows {
                    self.edges.push(SummaryEdge {
                        from: port.clone(),
                        to: PortKind::Return,
                        transformer: tr,
                        trust,
                        line,
                    });
                }
                // Universal CWE-209: tainted exception message returned in an HTTP error response.
                if self.ctx.language == "python"
                    && !self.exc_msg_vars.is_empty()
                    && !ret_flow.is_empty()
                {
                    let raw_low = node.raw.to_ascii_lowercase();
                    let mentions_exc_var = get_word_tokens(&node.raw)
                        .into_iter()
                        .any(|t| self.exc_msg_vars.contains(&t));
                    let looks_like_http_err_return = raw_low.contains(", 500")
                        || raw_low.contains(",500")
                        || raw_low.contains(", 5")
                        || raw_low.contains(", 4")
                        || raw_low.contains("response(")
                        || raw_low.contains("jsonify(")
                        || raw_low.contains("status=")
                        || raw_low.contains("status_code=");
                    if mentions_exc_var && looks_like_http_err_return {
                        let cwe209_mask = cwe_to_mask(CWE::CWE209);
                        for (port, &(tr, trust)) in &ret_flow.flows {
                            if tr.apply(TaintMask::ALL).contains_any(cwe209_mask) {
                                self.edges.push(SummaryEdge {
                                    from: port.clone(),
                                    to: PortKind::Sink {
                                        cwe_mask: cwe209_mask,
                                        line,
                                        callee: "exception_response".to_string(),
                                    },
                                    transformer: tr,
                                    trust: combine_trust(TrustLevel::Inferred, &[trust]),
                                    line,
                                });
                            }
                        }
                    }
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
                    let cond_flow = self.eval_expr(c);
                    let is_iter_loop = update.is_none()
                        && !c.raw.contains('<')
                        && !c.raw.contains('>')
                        && !c.raw.contains("==");
                    if is_iter_loop && !cond_flow.is_empty() {
                        if let Some(i) = init {
                            match &i.kind {
                                NormalizedKind::Identifier(loop_var) => {
                                    self.const_env.remove(loop_var);
                                    self.env
                                        .entry(loop_var.clone())
                                        .or_default()
                                        .merge_from(&cond_flow);
                                }
                                NormalizedKind::Block(targets) => {
                                    for t in targets {
                                        if let NormalizedKind::Identifier(loop_var) = &t.kind {
                                            self.const_env.remove(loop_var);
                                            self.env
                                                .entry(loop_var.clone())
                                                .or_default()
                                                .merge_from(&cond_flow);
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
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
                let prev_thrown = std::mem::take(&mut self.thrown_field_flows);
                self.visit_stmt(body);
                let try_thrown = std::mem::take(&mut self.thrown_field_flows);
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
                    self.thrown_field_flows = try_thrown.clone();
                    self.visit_stmt(cc);
                    joined_env = join_env_maps(&joined_env, &self.env);
                    catch_consts.push(self.const_env.clone());
                }
                self.thrown_field_flows = prev_thrown;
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
                let header = if self.ctx.language == "python" {
                    node.raw.lines().next().unwrap_or("")
                } else {
                    ""
                };
                let (exc_types, py_as_var) = if self.ctx.language == "python" {
                    parse_python_except_header(header)
                } else {
                    (Vec::new(), None)
                };
                let catch_var = py_as_var.or_else(|| {
                    parameter
                        .as_deref()
                        .map(clean_parameter_name)
                        .filter(|s| !s.is_empty())
                });
                let prev_env = catch_var.as_ref().and_then(|v| self.env.remove(v));
                let prev_const = catch_var.as_ref().and_then(|v| self.const_env.remove(v));
                let mut saved_exc_attrs: Vec<(String, Option<FlowBundle>)> = Vec::new();
                let mut added_isolated = false;
                let mut added_exc_msg_var = false;
                if self.ctx.language == "python" {
                    if let Some(v) = catch_var.as_deref() {
                        let mut matched_attrs: Vec<(String, FlowBundle)> = Vec::new();
                        let mut matched_msg = FlowBundle::default();
                        for ((exc_low, attr), fb) in &self.thrown_field_flows {
                            if exc_types.is_empty()
                                || exc_types.iter().any(|t| t == exc_low || t == "exception" || t == "baseexception")
                            {
                                if attr == "__msg__" {
                                    matched_msg.merge_from(fb);
                                } else {
                                    matched_attrs.push((attr.clone(), fb.clone()));
                                }
                            }
                        }
                        if !matched_msg.is_empty() {
                            self.env
                                .entry(v.to_string())
                                .or_default()
                                .merge_from(&matched_msg);
                            added_exc_msg_var = self.exc_msg_vars.insert(v.to_string());
                        }
                        if !matched_attrs.is_empty() {
                            if self.isolated_field_receivers.insert(v.to_string()) {
                                added_isolated = true;
                            }
                            for (attr, fb) in matched_attrs {
                                let key = format!("{v}.{attr}");
                                let prev = self.env.get(&key).cloned();
                                saved_exc_attrs.push((key.clone(), prev));
                                self.env.entry(key).or_default().merge_from(&fb);
                            }
                        }
                    }
                }
                self.visit_stmt(body);
                if added_exc_msg_var {
                    if let Some(v) = catch_var.as_deref() {
                        self.exc_msg_vars.remove(v);
                    }
                }
                if added_isolated {
                    if let Some(v) = catch_var.as_deref() {
                        self.isolated_field_receivers.remove(v);
                    }
                }
                for (key, prev) in saved_exc_attrs {
                    match prev {
                        Some(fb) => {
                            self.env.insert(key, fb);
                        }
                        None => {
                            self.env.remove(&key);
                        }
                    }
                }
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
                if self.ctx.language == "python" {
                    if let Some((exc_name, args)) = parse_python_raise_call(&node.raw) {
                        let exc_low = exc_name.trim().to_ascii_lowercase();
                        let exc_fields = self
                            .ctx
                            .exc_init_fields
                            .and_then(|m| m.get(&exc_low).cloned());
                        if let Some(mappings) = exc_fields {
                            let arg_flows: Vec<FlowBundle> = args
                                .iter()
                                .map(|a| {
                                    let trimmed = a.trim();
                                    let direct = self.lookup_symbol_flow(trimmed, line);
                                    if !direct.is_empty() {
                                        return direct;
                                    }
                                    let mut merged = FlowBundle::default();
                                    for tok in extract_ident_tokens_simple(trimmed) {
                                        merged.merge_from(&self.lookup_symbol_flow(tok, line));
                                    }
                                    merged
                                })
                                .collect();
                            for (pos, attr_name) in mappings {
                                if let Some(raw_arg) = args.get(pos) {
                                    let is_const_lit = matches!(
                                        eval_const_expr(raw_arg, &self.const_env),
                                        Some(ConstVal::Str(_)) | Some(ConstVal::Int(_)) | Some(ConstVal::Bool(_))
                                    );
                                    if !is_const_lit {
                                        if let Some(fb) = arg_flows.get(pos) {
                                            for (port, &(tr, edge_trust)) in &fb.flows {
                                                self.edges.push(SummaryEdge {
                                                    from: port.clone(),
                                                    to: PortKind::ReceiverField {
                                                        field: format!("@exc:{exc_low}:{attr_name}"),
                                                    },
                                                    transformer: tr,
                                                    trust: edge_trust,
                                                    line,
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                            return;
                        }
                        // Universal exception-message channel for any built-in or external exception class
                        // (e.g. `raise ValueError("bad: " + secret)` -> `except Exception as e: return str(e), 500`).
                        let mut msg_flow = FlowBundle::default();
                        for raw_arg in &args {
                            let trimmed = raw_arg.trim();
                            let is_const_lit = matches!(
                                eval_const_expr(trimmed, &self.const_env),
                                Some(ConstVal::Str(_)) | Some(ConstVal::Int(_)) | Some(ConstVal::Bool(_))
                            );
                            if is_const_lit {
                                continue;
                            }
                            let direct = self.lookup_symbol_flow(trimmed, line);
                            if !direct.is_empty() {
                                msg_flow.merge_from(&direct);
                            } else {
                                for tok in extract_ident_tokens_simple(trimmed) {
                                    msg_flow.merge_from(&self.lookup_symbol_flow(tok, line));
                                }
                            }
                        }
                        if !msg_flow.is_empty() {
                            self.thrown_field_flows
                                .entry((exc_low.clone(), "__msg__".to_string()))
                                .or_default()
                                .merge_from(&msg_flow);
                            for (port, &(tr, edge_trust)) in &msg_flow.flows {
                                self.edges.push(SummaryEdge {
                                    from: port.clone(),
                                    to: PortKind::ReceiverField {
                                        field: format!("@exc:{exc_low}:__msg__"),
                                    },
                                    transformer: tr,
                                    trust: edge_trust,
                                    line,
                                });
                            }
                        }
                        return;
                    }
                }
                if self.ctx.language == "python" {
                    let trimmed = node.raw.trim_start();
                    if let Some(after_yield) = trimmed
                        .strip_prefix("yield from ")
                        .or_else(|| trimmed.strip_prefix("yield "))
                    {
                        for tok in get_word_tokens(after_yield) {
                            let base = tok.split('.').next().unwrap_or(&tok);
                            if let Some(fb) = self.env.get(&tok).or_else(|| self.env.get(base)) {
                                for (port, &(tr, trust)) in &fb.flows {
                                    self.edges.push(SummaryEdge {
                                        from: port.clone(),
                                        to: PortKind::Return,
                                        transformer: tr,
                                        trust,
                                        line,
                                    });
                                }
                            }
                        }
                        return;
                    }
                }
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
            NormalizedKind::FunctionDefinition {
                params: inner_params,
                body: inner_body,
                ..
            } => {
                // Analyze nested closure/helper definitions in the enclosing lexical scope so
                // captured outer parameters/variables flowing to sinks propagate cleanly.
                let saved_env = self.env.clone();
                let saved_const = self.const_env.clone();
                let saved_param_idx = std::mem::take(&mut self.param_indices);
                let mut shadow_names = Vec::new();
                for ip in inner_params {
                    let clean = clean_parameter_name(ip);
                    if !clean.is_empty() {
                        self.env.insert(clean.clone(), FlowBundle::default());
                        self.const_env.remove(&clean);
                        shadow_names.push(clean);
                    }
                }
                for (k, v) in &saved_param_idx {
                    if !shadow_names.contains(k) {
                        self.param_indices.insert(k.clone(), *v);
                    }
                }
                for stmt in inner_body {
                    self.visit_stmt(stmt);
                }
                self.param_indices = saved_param_idx;
                self.env = saved_env;
                self.const_env = saved_const;
            }
            NormalizedKind::Identifier(_)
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
fn extract_new_ctor_type(recv: &str) -> Option<String> {
    let trimmed = recv.trim();
    let rest = trimmed.strip_prefix("new ")?.trim_start();
    let ty_raw = rest.split('(').next()?.split('<').next()?.trim();
    let short = ty_raw.rsplit('.').next()?.trim();
    if short.is_empty() {
        None
    } else {
        Some(short.to_ascii_lowercase())
    }
}

fn parse_python_except_header(header: &str) -> (Vec<String>, Option<String>) {
    let trimmed = header.trim();
    let Some(rest) = trimmed.strip_prefix("except") else {
        return (Vec::new(), None);
    };
    let rest = rest.trim_start();
    if rest.is_empty() || rest.starts_with(':') {
        return (Vec::new(), None);
    }
    let before_colon = rest.split(':').next().unwrap_or(rest).trim();
    let (types_part, as_var) = if let Some((lhs, rhs)) = before_colon.split_once(" as ") {
        let v = rhs.trim();
        let v_opt = if v.is_empty() { None } else { Some(v.to_string()) };
        (lhs.trim(), v_opt)
    } else {
        (before_colon, None)
    };
    let cleaned = types_part.trim_start_matches('(').trim_end_matches(')');
    let types = cleaned
        .split(',')
        .map(|part| {
            let p = part.trim();
            p.rsplit('.').next().unwrap_or(p).trim().to_ascii_lowercase()
        })
        .filter(|s| !s.is_empty())
        .collect();
    (types, as_var)
}

fn parse_python_raise_call(raw: &str) -> Option<(String, Vec<String>)> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("raise")?.trim_start();
    let rest = rest.split(" from ").next().unwrap_or(rest).trim();
    let open = rest.find('(')?;
    let close = rest.rfind(')')?;
    if close <= open {
        return None;
    }
    let cls_raw = rest[..open].trim();
    if cls_raw.is_empty() {
        return None;
    }
    let cls_name = cls_raw.rsplit('.').next().unwrap_or(cls_raw).trim();
    let inner = &rest[open + 1..close];
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for ch in inner.chars() {
        if let Some(q) = in_quote {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => {
                in_quote = Some(ch);
                cur.push(ch);
            }
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let piece = cur.trim().to_string();
                if !piece.is_empty() {
                    args.push(piece);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let tail = cur.trim().to_string();
    if !tail.is_empty() {
        args.push(tail);
    }
    Some((cls_name.to_string(), args))
}

fn extract_ident_tokens_simple(expr: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' || b == b'"' {
            let q = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            out.push(&expr[start..i]);
        } else {
            i += 1;
        }
    }
    out
}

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
