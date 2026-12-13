//! Tier 1: Budgeted Demand-Driven Backward Field-Sensitive Slicing.
//!
//! Runs transiently per function (only when Tier 0 hits field, subscript,
//! receiver-field, or aliased-mutation ambiguity at a sink) and drops its
//! statement index immediately after returning a `SliceOutcome`.

use normalizer::{NormalizedKind, NormalizedNode};
use std::collections::{BTreeMap, BTreeSet};
use taint::{contains_source_expression, get_word_tokens, CWE};
use tf_summary::{FunctionSummary, MutationMode, PortKind, ScopeGCatalog, TrustLevel};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SliceTarget {
    Whole(String),
    Field(String, String),
}

impl SliceTarget {
    fn from_expr_text(s: &str) -> Option<Self> {
        let t = s.trim();
        if t.is_empty() {
            return None;
        }
        if let Some((base, field)) = t.split_once('.') {
            let b = base.trim();
            let f = field.trim();
            if !b.is_empty() && !f.is_empty() && !f.contains('(') {
                return Some(Self::Field(b.to_string(), f.to_string()));
            }
        }
        let tok = t
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .find(|w| !w.is_empty())?;
        Some(Self::Whole(tok.to_string()))
    }
}

#[derive(Debug, Clone)]
pub enum SliceOutcome {
    /// Confirmed source/param flow to the sink target (with extra field/alias witness steps).
    Confirmed { steps: Vec<(u32, String, TrustLevel)> },
    /// Field-sensitive slice proved the sink field ONLY receives safe constants/clean values
    /// while sibling fields on the same object may be tainted.
    ProvenCleanField { reason: String },
    /// Backward edge budget exceeded -> conservative fallback (must NOT suppress).
    BudgetExceeded { edges_visited: usize },
    /// Inconclusive -> keep Tier 0 decision untouched.
    NotApplicable,
}

#[derive(Debug, Clone)]
struct FlatStmt<'a> {
    line: u32,
    kind: &'a NormalizedKind,
    raw: &'a str,
}

fn flatten_stmts_until<'a>(node: &'a NormalizedNode, max_line: u32, out: &mut Vec<FlatStmt<'a>>) {
    let line = node.span.start_line as u32;
    if line > max_line {
        return;
    }
    match &node.kind {
        NormalizedKind::Block(stmts) => {
            for s in stmts {
                flatten_stmts_until(s, max_line, out);
            }
        }
        NormalizedKind::If {
            consequent,
            alternate,
            ..
        } => {
            flatten_stmts_until(consequent, max_line, out);
            if let Some(alt) = alternate {
                flatten_stmts_until(alt, max_line, out);
            }
        }
        NormalizedKind::For { body, .. }
        | NormalizedKind::While { body, .. }
        | NormalizedKind::DoWhile { body, .. }
        | NormalizedKind::Catch { body, .. } => {
            flatten_stmts_until(body, max_line, out);
        }
        NormalizedKind::Try {
            body,
            catch_clauses,
            finally_clause,
        } => {
            flatten_stmts_until(body, max_line, out);
            for cc in catch_clauses {
                flatten_stmts_until(cc, max_line, out);
            }
            if let Some(fin) = finally_clause {
                flatten_stmts_until(fin, max_line, out);
            }
        }
        other => {
            out.push(FlatStmt {
                line,
                kind: other,
                raw: &node.raw,
            });
        }
    }
}

/// Runs a bounded backward field-sensitive def-use slice for a candidate sink site.
#[allow(clippy::too_many_arguments)]
pub fn run_backward_field_slice(
    body: &[NormalizedNode],
    params: &[String],
    sink_line: u32,
    sink_callee: &str,
    _sink_cwe: CWE,
    language: &str,
    file_path: &str,
    mutation_mode: MutationMode,
    callee_summaries: &BTreeMap<String, FunctionSummary>,
    edge_budget: usize,
) -> SliceOutcome {
    if edge_budget == 0 {
        return SliceOutcome::BudgetExceeded { edges_visited: 0 };
    }

    let mut flat = Vec::new();
    for s in body {
        flatten_stmts_until(s, sink_line, &mut flat);
    }

    // Locate the sink call arguments to initialize the backward frontier
    let mut frontier: BTreeSet<SliceTarget> = BTreeSet::new();
    let mut initial_had_field_or_getter = false;

    for stmt in flat.iter().rev() {
        if stmt.line == sink_line {
            if let NormalizedKind::Call {
                callee, arguments, ..
            } = stmt.kind
            {
                if callee == sink_callee || stmt.raw.contains(sink_callee) {
                    for arg in arguments {
                        seed_targets_from_node(
                            arg,
                            callee_summaries,
                            &mut frontier,
                            &mut initial_had_field_or_getter,
                        );
                    }
                    break;
                }
            }
        }
    }

    // Also inspect sibling field patterns directly if no call AST matched line exactly
    if frontier.is_empty() {
        return SliceOutcome::NotApplicable;
    }
    if !initial_had_field_or_getter && mutation_mode == MutationMode::Receiver {
        // Still run cleanly if budget permits? Wait: Tier 1 only needs to fire on
        // field/getter/alias uncertainty.
        let has_field_target = frontier.iter().any(|t| matches!(t, SliceTarget::Field(_, _)));
        if !has_field_target {
            return SliceOutcome::NotApplicable;
        }
    }

    let param_set: BTreeSet<String> = params
        .iter()
        .map(|p| taint::clean_parameter_name(p))
        .filter(|p| !p.is_empty())
        .collect();

    let mut edges_visited = 0usize;
    let mut confirmed_steps: Vec<(u32, String, TrustLevel)> = Vec::new();
    let mut saw_clean_literal_write = false;
    let mut saw_source = false;

    for stmt in flat.iter().rev() {
        if stmt.line > sink_line {
            continue;
        }
        if edges_visited >= edge_budget {
            return SliceOutcome::BudgetExceeded { edges_visited };
        }
        if frontier.is_empty() {
            break;
        }

        match stmt.kind {
            NormalizedKind::Assignment { lhs, rhs } => {
                let lhs_target = match &lhs.kind {
                    NormalizedKind::Identifier(n) => SliceTarget::from_expr_text(n),
                    _ => SliceTarget::from_expr_text(&lhs.raw),
                };
                if let Some(target) = lhs_target {
                    let matched_exact = frontier.contains(&target);
                    let matched_whole_field = match &target {
                        SliceTarget::Field(base, _) => {
                            frontier.contains(&SliceTarget::Whole(base.clone()))
                        }
                        SliceTarget::Whole(_) => false,
                    };
                    if matched_exact || matched_whole_field {
                        edges_visited += 1;
                        frontier.remove(&target);
                        if contains_source_expression(&rhs.raw, Some(file_path)) {
                            saw_source = true;
                            confirmed_steps.push((
                                stmt.line,
                                format!("Tier1 backward slice hit source in `{}`", stmt.raw.trim()),
                                TrustLevel::Curated,
                            ));
                        } else if matches!(rhs.kind, NormalizedKind::Literal(_)) {
                            saw_clean_literal_write = true;
                        } else {
                            let mut dummy = false;
                            seed_targets_from_node(
                                rhs,
                                callee_summaries,
                                &mut frontier,
                                &mut dummy,
                            );
                            confirmed_steps.push((
                                stmt.line,
                                format!("Tier1 slice through `{}`", stmt.raw.trim()),
                                TrustLevel::Inferred,
                            ));
                        }
                    }
                }
            }
            NormalizedKind::Call {
                callee, arguments, ..
            } => {
                // Check DTO setter call `recv.setField(val)` writing `Field(recv, field)`
                if let Some((recv, meth)) = callee.rsplit_once('.') {
                    let meth_lower = meth.to_ascii_lowercase();
                    if let Some(csum) = callee_summaries
                        .get(&callee.to_ascii_lowercase())
                        .or_else(|| callee_summaries.get(&meth_lower))
                    {
                        for edge in &csum.edges {
                            if let PortKind::ReceiverField { field } = &edge.to {
                                let tgt = SliceTarget::Field(recv.trim().to_string(), field.clone());
                                if frontier.contains(&tgt) {
                                    edges_visited += 1;
                                    frontier.remove(&tgt);
                                    if let Some(arg0) = arguments.first() {
                                        if matches!(arg0.kind, NormalizedKind::Literal(_)) {
                                            saw_clean_literal_write = true;
                                        } else if contains_source_expression(
                                            &arg0.raw,
                                            Some(file_path),
                                        ) {
                                            saw_source = true;
                                            confirmed_steps.push((
                                                stmt.line,
                                                format!("Tier1 setter `{callee}` receives source"),
                                                TrustLevel::Curated,
                                            ));
                                        } else {
                                            let mut dummy = false;
                                            seed_targets_from_node(
                                                arg0,
                                                callee_summaries,
                                                &mut frontier,
                                                &mut dummy,
                                            );
                                            confirmed_steps.push((
                                                stmt.line,
                                                format!("Tier1 setter `{callee}` writes field `{field}`"),
                                                TrustLevel::Inferred,
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Aliased cross-argument mutation mode: `mutate(box_obj, tainted)`
                if mutation_mode == MutationMode::Aliased && arguments.len() >= 2 {
                    let arg_vars: Vec<Option<String>> = arguments
                        .iter()
                        .map(|a| {
                            let w = a.raw.trim();
                            if w.chars().all(|c| c.is_alphanumeric() || c == '_') && !w.is_empty() {
                                Some(w.to_string())
                            } else {
                                None
                            }
                        })
                        .collect();

                    let mut hit_idx = None;
                    for (idx, maybe_v) in arg_vars.iter().enumerate() {
                        if let Some(v) = maybe_v {
                            let matches_v = frontier.iter().any(|t| match t {
                                SliceTarget::Whole(w) => w == v,
                                SliceTarget::Field(b, _) => b == v,
                            });
                            if matches_v {
                                hit_idx = Some(idx);
                                break;
                            }
                        }
                    }

                    if let Some(hidx) = hit_idx {
                        // Only follow unknown/mutator helpers (not known pure ScopeG sanitizers or sinks)
                        if ScopeGCatalog::lookup(language, callee).is_none() {
                            edges_visited += 1;
                            for (idx, arg) in arguments.iter().enumerate() {
                                if idx == hidx {
                                    continue;
                                }
                                if contains_source_expression(&arg.raw, Some(file_path)) {
                                    saw_source = true;
                                } else {
                                    let mut dummy = false;
                                    seed_targets_from_node(
                                        arg,
                                        callee_summaries,
                                        &mut frontier,
                                        &mut dummy,
                                    );
                                }
                            }
                            confirmed_steps.push((
                                stmt.line,
                                format!("Tier1 aliased cross-arg flow via `{callee}`"),
                                TrustLevel::Heuristic,
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if saw_source {
        confirmed_steps.reverse();
        return SliceOutcome::Confirmed {
            steps: confirmed_steps,
        };
    }

    let touches_param = frontier.iter().any(|t| match t {
        SliceTarget::Whole(v) | SliceTarget::Field(v, _) => param_set.contains(v),
    });

    if frontier.is_empty() && saw_clean_literal_write && !touches_param {
        return SliceOutcome::ProvenCleanField {
            reason: "Tier1 field-sensitive backward slice proved target field only receives constant literals".to_string(),
        };
    }

    if !confirmed_steps.is_empty() && touches_param {
        confirmed_steps.reverse();
        return SliceOutcome::Confirmed {
            steps: confirmed_steps,
        };
    }

    SliceOutcome::NotApplicable
}

fn seed_targets_from_node(
    node: &NormalizedNode,
    callee_summaries: &BTreeMap<String, FunctionSummary>,
    frontier: &mut BTreeSet<SliceTarget>,
    had_field_or_getter: &mut bool,
) {
    match &node.kind {
        NormalizedKind::Identifier(name) => {
            if name.contains('.') {
                *had_field_or_getter = true;
            }
            if let Some(t) = SliceTarget::from_expr_text(name) {
                frontier.insert(t);
            }
        }
        NormalizedKind::Literal(_) => {}
        NormalizedKind::Call {
            callee, arguments, ..
        } => {
            if let Some((recv, meth)) = callee.rsplit_once('.') {
                let meth_lower = meth.to_ascii_lowercase();
                if let Some(csum) = callee_summaries
                    .get(&callee.to_ascii_lowercase())
                    .or_else(|| callee_summaries.get(&meth_lower))
                {
                    for edge in &csum.edges {
                        if let PortKind::ReceiverField { field } = &edge.from {
                            if matches!(edge.to, PortKind::Return) {
                                *had_field_or_getter = true;
                                frontier.insert(SliceTarget::Field(
                                    recv.trim().to_string(),
                                    field.clone(),
                                ));
                                return;
                            }
                        }
                    }
                }
            }
            for a in arguments {
                seed_targets_from_node(a, callee_summaries, frontier, had_field_or_getter);
            }
        }
        NormalizedKind::Concat { parts } | NormalizedKind::Block(parts) => {
            if parts.is_empty() {
                if node.raw.contains('.') {
                    *had_field_or_getter = true;
                }
                if let Some(t) = SliceTarget::from_expr_text(&node.raw) {
                    frontier.insert(t);
                }
            } else {
                for p in parts {
                    seed_targets_from_node(p, callee_summaries, frontier, had_field_or_getter);
                }
            }
        }
        _ => {
            for tok in get_word_tokens(&node.raw) {
                if !tok.is_empty() {
                    frontier.insert(SliceTarget::Whole(tok));
                }
            }
        }
    }
}
