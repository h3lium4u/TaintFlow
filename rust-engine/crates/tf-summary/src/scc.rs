//! Iterative Tarjan Strongly Connected Components (SCC) & bounded Kleene fixpoint driver.
//!
//! Uses an explicit heap stack (no Rust call-stack recursion) over deterministic `BTreeMap`/`BTreeSet`
//! adjacency lists so SCC ordering is 100% reproducible across runs and platforms.

use std::collections::{BTreeMap, BTreeSet};
use tf_arena::FnId;

/// Default maximum Kleene fixpoint iterations inside a recursive SCC before widening.
pub const DEFAULT_MAX_SCC_ITERS: usize = 16;

/// Result of running iterative Tarjan's SCC algorithm.
///
/// Tarjan naturally discovers SCCs in **reverse topological order** (callees / sink components
/// before callers), which is the exact order needed for bottom-up summary propagation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SccPlan {
    /// SCCs in bottom-up (callee-first) order. Nodes within each SCC are sorted ascending.
    pub sccs: Vec<Vec<FnId>>,
}

/// Computes strongly connected components in bottom-up (callee-first) order using iterative Tarjan.
pub fn compute_sccs_bottom_up(adj: &BTreeMap<FnId, BTreeSet<FnId>>) -> SccPlan {
    // Collect all nodes deterministically (both callers and callees).
    let mut all_nodes = BTreeSet::new();
    for (&u, nbrs) in adj {
        all_nodes.insert(u);
        for &v in nbrs {
            all_nodes.insert(v);
        }
    }

    let mut index_counter: u32 = 0;
    let mut indices: BTreeMap<FnId, u32> = BTreeMap::new();
    let mut lowlink: BTreeMap<FnId, u32> = BTreeMap::new();
    let mut on_stack: BTreeSet<FnId> = BTreeSet::new();
    let mut tarjan_stack: Vec<FnId> = Vec::new();
    let mut sccs: Vec<Vec<FnId>> = Vec::new();

    struct Frame {
        node: FnId,
        neighbors: Vec<FnId>,
        next_idx: usize,
    }

    for start in all_nodes {
        if indices.contains_key(&start) {
            continue;
        }

        let mut call_stack: Vec<Frame> = Vec::new();
        let start_neighbors: Vec<FnId> = adj
            .get(&start)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();

        indices.insert(start, index_counter);
        lowlink.insert(start, index_counter);
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack.insert(start);
        call_stack.push(Frame {
            node: start,
            neighbors: start_neighbors,
            next_idx: 0,
        });

        while let Some(frame) = call_stack.last_mut() {
            let v = frame.node;
            if frame.next_idx < frame.neighbors.len() {
                let w = frame.neighbors[frame.next_idx];
                frame.next_idx += 1;

                if let std::collections::btree_map::Entry::Vacant(e) = indices.entry(w) {
                    let w_neighbors: Vec<FnId> = adj
                        .get(&w)
                        .map(|s| s.iter().copied().collect())
                        .unwrap_or_default();
                    e.insert(index_counter);
                    lowlink.insert(w, index_counter);
                    index_counter += 1;
                    tarjan_stack.push(w);
                    on_stack.insert(w);
                    call_stack.push(Frame {
                        node: w,
                        neighbors: w_neighbors,
                        next_idx: 0,
                    });
                } else if on_stack.contains(&w) {
                    let w_idx = indices[&w];
                    let v_low = lowlink.get_mut(&v).expect("v must have lowlink");
                    if w_idx < *v_low {
                        *v_low = w_idx;
                    }
                }
            } else {
                // Finished all outgoing neighbors of `v`.
                let popped = call_stack.pop().expect("frame present");
                let v = popped.node;
                let v_low = lowlink[&v];
                let v_idx = indices[&v];

                if let Some(parent) = call_stack.last() {
                    let p_low = lowlink.get_mut(&parent.node).expect("parent has lowlink");
                    if v_low < *p_low {
                        *p_low = v_low;
                    }
                }

                if v_low == v_idx {
                    let mut component = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack.remove(&w);
                        component.push(w);
                        if w == v {
                            break;
                        }
                    }
                    component.sort();
                    sccs.push(component);
                }
            }
        }
    }

    SccPlan { sccs }
}

/// Telemetry returned by the bounded Kleene SCC fixpoint driver.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FixpointStats {
    pub sccs_total: usize,
    pub recursive_sccs: usize,
    pub total_iterations: usize,
    pub widened_sccs: Vec<Vec<FnId>>,
}

/// Executes a bounded Kleene fixpoint over each SCC in bottom-up order.
///
/// - For non-recursive singletons, runs a single pass (`evaluate_fn` once).
/// - For recursive SCCs (size > 1 or self-loop), iterates up to `max_iters` until
///   `evaluate_fn` returns `changed == false` for every member of the SCC.
/// - If `max_iters` is exhausted without convergence, calls `widen_fn` on every member
///   of the SCC (producing a conservative `TrustLevel::Heuristic` widened summary).
pub fn run_scc_fixpoint<EvalFn, WidenFn>(
    adj: &BTreeMap<FnId, BTreeSet<FnId>>,
    max_iters: usize,
    mut evaluate_fn: EvalFn,
    mut widen_fn: WidenFn,
) -> FixpointStats
where
    EvalFn: FnMut(FnId) -> bool,
    WidenFn: FnMut(FnId),
{
    let plan = compute_sccs_bottom_up(adj);
    let mut stats = FixpointStats {
        sccs_total: plan.sccs.len(),
        ..FixpointStats::default()
    };

    for scc in plan.sccs {
        let is_self_loop = scc.len() == 1
            && adj
                .get(&scc[0])
                .is_some_and(|nbrs| nbrs.contains(&scc[0]));
        let is_recursive = scc.len() > 1 || is_self_loop;

        if !is_recursive {
            stats.total_iterations += 1;
            let _ = evaluate_fn(scc[0]);
            continue;
        }

        stats.recursive_sccs += 1;
        let cap = max_iters.max(1);
        let mut converged = false;

        for _iter in 0..cap {
            stats.total_iterations += 1;
            let mut any_changed = false;
            for &fn_id in &scc {
                if evaluate_fn(fn_id) {
                    any_changed = true;
                }
            }
            if !any_changed {
                converged = true;
                break;
            }
        }

        if !converged {
            for &fn_id in &scc {
                widen_fn(fn_id);
            }
            stats.widened_sccs.push(scc);
        }
    }

    stats
}
