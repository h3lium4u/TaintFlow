//! Early-cutoff dirty-cone incremental driver over iterative Tarjan SCC order.

use std::collections::{BTreeMap, BTreeSet};
use tf_arena::{FnId, HashDigest};
use tf_summary::{compute_sccs_bottom_up, CanonicalIrHash, FunctionSummary, DEFAULT_MAX_SCC_ITERS};

use crate::merkle::{compute_scoped_merkle_key, ModelDigest, RecordedEnvQuery};
use crate::store::{
    CachedFileMeta, CachedSinkVerdict, CachedSummaryRecord, FnIndexEntry, ProjectIndexSnapshot,
    SummaryStore,
};

/// Input descriptor for a function participating in incremental summarization.
#[derive(Debug, Clone)]
pub struct IncrementalFnInput {
    pub fn_id: FnId,
    pub fn_key: String,
    pub alpha_ir_hash: CanonicalIrHash,
    pub callees: Vec<FnId>,
    pub env_queries: Vec<RecordedEnvQuery>,
    pub model_hashes: Vec<ModelDigest>,
}

/// Telemetry emitted by `IncrementalDriver::run`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IncrementalStats {
    pub functions_total: usize,
    pub dirty_cone_size: usize,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub early_cutoffs: usize,
    pub env_invalidations: usize,
    pub widened_sccs: usize,
    pub audit_checked: usize,
    pub audit_mismatches: usize,
    pub cache_disabled_due_to_audit: bool,
    pub write_tx_count: usize,
    pub logical_bytes: u64,
    pub store_bytes: u64,
}

impl IncrementalStats {
    pub fn cache_hit_rate(&self) -> f64 {
        let total = self.cache_hits + self.cache_misses;
        if total == 0 {
            0.0
        } else {
            self.cache_hits as f64 / total as f64
        }
    }

    pub fn early_cutoff_rate(&self) -> f64 {
        if self.cache_misses == 0 {
            0.0
        } else {
            self.early_cutoffs as f64 / self.cache_misses as f64
        }
    }
}

/// Outcome returned by `IncrementalDriver::run`.
#[derive(Debug, Clone)]
pub struct IncrementalRunOutput {
    pub summaries: BTreeMap<FnId, FunctionSummary>,
    pub sink_verdicts: BTreeMap<FnId, Vec<CachedSinkVerdict>>,
    pub stats: IncrementalStats,
}

/// Determines deterministically whether a cache hit is audited under `--cache-audit <rate>`.
pub fn should_audit_hit(merkle_key: &HashDigest, audit_rate: f64) -> bool {
    if audit_rate <= 0.0 {
        return false;
    }
    if audit_rate >= 1.0 {
        return true;
    }
    let prefix = u16::from_le_bytes([merkle_key.0[0], merkle_key.0[1]]) as u32;
    let bucket = prefix % 10_000;
    let threshold = (audit_rate * 10_000.0).round() as u32;
    bucket < threshold
}

/// Runs incremental bottom-up SCC summary computation with Merkle keying, Recorded
/// Environment Queries, Early Cutoff, and optional `--cache-audit` verification.
pub fn run_incremental<S, EvalEnvFn, SummarizeFn>(
    store: Option<&S>,
    epoch_hash: HashDigest,
    inputs: &[IncrementalFnInput],
    audit_rate: f64,
    eval_env_query: EvalEnvFn,
    summarize_fn: SummarizeFn,
) -> IncrementalRunOutput
where
    S: SummaryStore + ?Sized,
    EvalEnvFn: FnMut(&RecordedEnvQuery) -> HashDigest,
    SummarizeFn: FnMut(FnId, &BTreeMap<FnId, FunctionSummary>) -> FunctionSummary,
{
    run_incremental_with_files(
        store,
        epoch_hash,
        None,
        BTreeMap::new(),
        inputs,
        audit_rate,
        eval_env_query,
        summarize_fn,
        |_fid, _sum, _all| Vec::new(),
    )
}

/// Full incremental driver supporting preloaded `ProjectIndexSnapshot`, persisted per-file
/// BLAKE3 parse metadata (`files`), and post-convergence cached Tier 1/2 `CachedSinkVerdict`s.
#[allow(clippy::too_many_arguments)]
pub fn run_incremental_with_files<S, EvalEnvFn, SummarizeFn, VerdictFn>(
    store: Option<&S>,
    epoch_hash: HashDigest,
    preloaded_index: Option<ProjectIndexSnapshot>,
    next_files: BTreeMap<String, CachedFileMeta>,
    inputs: &[IncrementalFnInput],
    audit_rate: f64,
    mut eval_env_query: EvalEnvFn,
    mut summarize_fn: SummarizeFn,
    mut eval_verdicts: VerdictFn,
) -> IncrementalRunOutput
where
    S: SummaryStore + ?Sized,
    EvalEnvFn: FnMut(&RecordedEnvQuery) -> HashDigest,
    SummarizeFn: FnMut(FnId, &BTreeMap<FnId, FunctionSummary>) -> FunctionSummary,
    VerdictFn: FnMut(FnId, &FunctionSummary, &BTreeMap<FnId, FunctionSummary>) -> Vec<CachedSinkVerdict>,
{
    let mut by_id: BTreeMap<FnId, &IncrementalFnInput> = BTreeMap::new();
    let mut adj: BTreeMap<FnId, BTreeSet<FnId>> = BTreeMap::new();
    for inp in inputs {
        by_id.insert(inp.fn_id, inp);
        let mut set = BTreeSet::new();
        for &c in &inp.callees {
            set.insert(c);
        }
        adj.insert(inp.fn_id, set);
    }

    let prev_index = preloaded_index
        .or_else(|| store.and_then(|s| s.load_index(epoch_hash).ok().flatten()))
        .unwrap_or_default();

    // Step 1: Identify functions whose recorded environment queries changed since last run.
    let mut env_dirty: BTreeSet<FnId> = BTreeSet::new();
    let mut stats = IncrementalStats {
        functions_total: inputs.len(),
        ..IncrementalStats::default()
    };

    for inp in inputs {
        if let Some(prev) = prev_index.entries.get(&inp.fn_key) {
            let any_env_changed = prev.env_queries.iter().any(|old_q| {
                let fresh_hash = eval_env_query(old_q);
                fresh_hash != old_q.result_hash
            });
            if any_env_changed {
                env_dirty.insert(inp.fn_id);
                stats.env_invalidations += 1;
            }
        }
    }

    let mut summaries: BTreeMap<FnId, FunctionSummary> = BTreeMap::new();
    let mut sink_verdicts: BTreeMap<FnId, Vec<CachedSinkVerdict>> = BTreeMap::new();
    let mut merkle_keys: BTreeMap<FnId, HashDigest> = BTreeMap::new();
    let mut dirty_seen: BTreeSet<FnId> = BTreeSet::new();
    let mut pending_records: BTreeMap<HashDigest, CachedSummaryRecord> = BTreeMap::new();
    let mut cache_disabled = store.is_none();

    let plan = compute_sccs_bottom_up(&adj);

    // Step 2: Bottom-up SCC traversal with early cutoff.
    for scc in plan.sccs {
        let is_self_loop = scc.len() == 1
            && adj
                .get(&scc[0])
                .is_some_and(|nbrs| nbrs.contains(&scc[0]));
        let is_recursive = scc.len() > 1 || is_self_loop;
        let cap = if is_recursive {
            DEFAULT_MAX_SCC_ITERS
        } else {
            1
        };

        // Fast whole-SCC cache probe for converged recursive SCCs using `prev_index`
        // (avoids stale Iter-0 uninitialized `callee_hashes` mismatch between cold & warm runs).
        if is_recursive && !cache_disabled && scc.iter().all(|id| !env_dirty.contains(id)) {
            if let Some(st) = store {
                let scc_set: BTreeSet<FnId> = scc.iter().copied().collect();
                let mut scc_cached: Vec<(FnId, HashDigest, CachedSummaryRecord)> = Vec::new();
                let mut all_hit = true;
                for &fn_id in &scc {
                    let Some(inp) = by_id.get(&fn_id) else {
                        all_hit = false;
                        break;
                    };
                    let callee_hashes: Vec<HashDigest> = inp
                        .callees
                        .iter()
                        .filter_map(|cid| {
                            if scc_set.contains(cid) {
                                by_id
                                    .get(cid)
                                    .and_then(|ci| prev_index.entries.get(&ci.fn_key))
                                    .map(|e| e.summary_hash)
                            } else {
                                summaries.get(cid).map(|s| s.summary_hash)
                            }
                        })
                        .collect();
                    let key = compute_scoped_merkle_key(
                        &inp.fn_key,
                        inp.alpha_ir_hash,
                        &callee_hashes,
                        &inp.env_queries,
                        &inp.model_hashes,
                        epoch_hash,
                    );
                    if let Ok(Some(mut cached)) = st.get(&key, epoch_hash) {
                        cached.enforce_no_trust_promotion();
                        scc_cached.push((fn_id, key, cached));
                    } else {
                        all_hit = false;
                        break;
                    }
                }
                if all_hit && scc_cached.len() == scc.len() {
                    // Populate summaries first so `--cache-audit` sees full SCC context
                    for (fn_id, key, cached) in &scc_cached {
                        merkle_keys.insert(*fn_id, *key);
                        summaries.insert(*fn_id, cached.summary.clone());
                    }
                    let mut audit_failed = false;
                    for (fn_id, key, cached) in &scc_cached {
                        if should_audit_hit(key, audit_rate) {
                            stats.audit_checked += 1;
                            let recomputed = summarize_fn(*fn_id, &summaries);
                            if recomputed.summary_hash != cached.summary.summary_hash {
                                let fk = by_id.get(fn_id).map(|i| i.fn_key.as_str()).unwrap_or("");
                                eprintln!(
                                    "[taintflow-memory] CACHE AUDIT MISMATCH on '{}': cached={} vs recomputed={}. Disabling cache for session.",
                                    fk, cached.summary.summary_hash, recomputed.summary_hash
                                );
                                stats.audit_mismatches += 1;
                                stats.cache_disabled_due_to_audit = true;
                                cache_disabled = true;
                                audit_failed = true;
                                break;
                            }
                        }
                    }
                    if !audit_failed {
                        stats.cache_hits += scc_cached.len();
                        for (fn_id, _, cached) in scc_cached {
                            if !cached.sink_verdicts.is_empty() {
                                sink_verdicts.insert(fn_id, cached.sink_verdicts);
                            }
                        }
                        continue;
                    }
                    for &fn_id in &scc {
                        summaries.remove(&fn_id);
                    }
                }
            }
        }

        let mut converged = false;
        let mut scc_final_entries: BTreeMap<FnId, (HashDigest, FunctionSummary)> = BTreeMap::new();
        for _iter in 0..cap {
            let mut any_changed = false;
            for &fn_id in &scc {
                let Some(inp) = by_id.get(&fn_id) else {
                    continue;
                };

                let callee_hashes: Vec<HashDigest> = inp
                    .callees
                    .iter()
                    .filter_map(|cid| summaries.get(cid).map(|s| s.summary_hash))
                    .collect();

                let key = compute_scoped_merkle_key(
                    &inp.fn_key,
                    inp.alpha_ir_hash,
                    &callee_hashes,
                    &inp.env_queries,
                    &inp.model_hashes,
                    epoch_hash,
                );
                merkle_keys.insert(fn_id, key);

                let mut hit_record: Option<CachedSummaryRecord> = None;
                if !is_recursive && !cache_disabled && !env_dirty.contains(&fn_id) {
                    if let Some(st) = store {
                        if let Ok(Some(mut cached)) = st.get(&key, epoch_hash) {
                            cached.enforce_no_trust_promotion();
                            if should_audit_hit(&key, audit_rate) {
                                stats.audit_checked += 1;
                                let recomputed = summarize_fn(fn_id, &summaries);
                                if recomputed.summary_hash != cached.summary.summary_hash {
                                    eprintln!(
                                        "[taintflow-memory] CACHE AUDIT MISMATCH on '{}': cached={} vs recomputed={}. Disabling cache for session.",
                                        inp.fn_key, cached.summary.summary_hash, recomputed.summary_hash
                                    );
                                    stats.audit_mismatches += 1;
                                    stats.cache_disabled_due_to_audit = true;
                                    cache_disabled = true;
                                    stats.cache_misses += 1;
                                    dirty_seen.insert(fn_id);
                                    let changed = summaries
                                        .get(&fn_id)
                                        .is_none_or(|old| old.summary_hash != recomputed.summary_hash);
                                    if changed {
                                        any_changed = true;
                                    }
                                    let sv = eval_verdicts(fn_id, &recomputed, &summaries);
                                    if !sv.is_empty() {
                                        sink_verdicts.insert(fn_id, sv);
                                    }
                                    summaries.insert(fn_id, recomputed);
                                    continue;
                                }
                            }
                            hit_record = Some(cached);
                        }
                    }
                }

                if let Some(cached_rec) = hit_record {
                    stats.cache_hits += 1;
                    let changed = summaries
                        .get(&fn_id)
                        .is_some_and(|old| old.summary_hash != cached_rec.summary.summary_hash);
                    if changed {
                        any_changed = true;
                    }
                    if !cached_rec.sink_verdicts.is_empty() {
                        sink_verdicts.insert(fn_id, cached_rec.sink_verdicts);
                    }
                    summaries.insert(fn_id, cached_rec.summary);
                    continue;
                }

                // Cache miss or dirty -> recompute summary
                if !dirty_seen.contains(&fn_id) {
                    stats.cache_misses += 1;
                    dirty_seen.insert(fn_id);
                }
                let fresh = summarize_fn(fn_id, &summaries);

                let changed = summaries
                    .get(&fn_id)
                    .is_none_or(|old| old.summary_hash != fresh.summary_hash);
                if changed {
                    any_changed = true;
                }
                scc_final_entries.insert(fn_id, (key, fresh.clone()));
                summaries.insert(fn_id, fresh);
            }

            if !is_recursive || !any_changed {
                converged = true;
                break;
            }
        }

        if is_recursive && !converged {
            stats.widened_sccs += 1;
            for &fn_id in &scc {
                if let Some(sum) = summaries.get_mut(&fn_id) {
                    sum.widen_conservative();
                    if let (Some(inp), Some(&key)) = (by_id.get(&fn_id), merkle_keys.get(&fn_id)) {
                        scc_final_entries.insert(fn_id, (key, sum.clone()));
                        let _ = inp;
                    }
                }
            }
        }

        // Record converged SCC results once + count early cutoffs once per recomputed function
        for (fn_id, (key, fresh)) in scc_final_entries {
            if let Some(inp) = by_id.get(&fn_id) {
                let sv = eval_verdicts(fn_id, &fresh, &summaries);
                if !sv.is_empty() {
                    sink_verdicts.insert(fn_id, sv.clone());
                }
                let prev_hash = prev_index.entries.get(&inp.fn_key).map(|e| e.summary_hash);
                if prev_hash == Some(fresh.summary_hash) {
                    stats.early_cutoffs += 1;
                }
                if !cache_disabled {
                    pending_records.insert(
                        key,
                        CachedSummaryRecord::with_verdicts(
                            epoch_hash,
                            key,
                            fresh,
                            inp.env_queries.clone(),
                            sv,
                        ),
                    );
                }
            }
        }
    }

    stats.dirty_cone_size = dirty_seen.len();

    // Step 3: Batch-persist dirty records + index in AT MOST ONE write transaction
    // (ZERO write transactions when dirty_count == 0 and index is unchanged).
    if !cache_disabled {
        if let Some(st) = store {
            let index_matches_prev = prev_index.epoch_hash == epoch_hash
                && prev_index.files == next_files
                && prev_index.entries.len() == inputs.len()
                && inputs.iter().all(|inp| {
                    prev_index.entries.get(&inp.fn_key).is_some_and(|e| {
                        merkle_keys.get(&inp.fn_id) == Some(&e.merkle_key)
                            && summaries
                                .get(&inp.fn_id)
                                .is_some_and(|s| s.summary_hash == e.summary_hash)
                    })
                });

            if !pending_records.is_empty() || !index_matches_prev {
                let mut entries = BTreeMap::new();
                for inp in inputs {
                    if let (Some(sum), Some(&key)) =
                        (summaries.get(&inp.fn_id), merkle_keys.get(&inp.fn_id))
                    {
                        entries.insert(
                            inp.fn_key.clone(),
                            FnIndexEntry {
                                fn_key: inp.fn_key.clone(),
                                merkle_key: key,
                                summary_hash: sum.summary_hash,
                                env_queries: inp.env_queries.clone(),
                            },
                        );
                    }
                }
                let batch: Vec<CachedSummaryRecord> = pending_records.into_values().collect();
                let snapshot = ProjectIndexSnapshot {
                    epoch_hash,
                    entries,
                    files: next_files,
                };
                if st.put_batch_and_index(&batch, &snapshot).is_ok() {
                    stats.write_tx_count = 1;
                }
            }
            stats.logical_bytes = st.logical_bytes();
            stats.store_bytes = st.store_bytes();
        }
    }

    IncrementalRunOutput {
        summaries,
        sink_verdicts,
        stats,
    }
}
