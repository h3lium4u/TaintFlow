//! `tf-memory`: Persistent content-addressed Merkle summary store (`redb` + `postcard`
//! + BLAKE3 checksums) and early-cutoff dirty-cone driver.

pub mod driver;
pub mod merkle;
pub mod store;

pub use driver::{
    run_incremental, run_incremental_with_files, should_audit_hit, IncrementalFnInput,
    IncrementalRunOutput, IncrementalStats,
};
pub use merkle::{
    compute_merkle_key, compute_scoped_merkle_key, AnalysisEpoch, EnvQueryKind, ModelDigest,
    RecordedEnvQuery, SUMMARY_SCHEMA_VERSION,
};
pub use store::{
    checksum_seal_bytes, checksum_unseal_bytes, CachedFileMeta, CachedFnParseMeta, CachedGapEvent,
    CachedSinkVerdict, CachedSummaryRecord, FnIndexEntry, InMemorySummaryStore,
    ProjectIndexSnapshot, RedbSummaryStore, StoreError, StoreResult, SummaryStore,
};

#[cfg(test)]
mod tests {
    use super::*;
    use normalizer::{NormalizedKind, NormalizedNode, Normalizer};
    use parser::UnifiedParser;
    use std::collections::BTreeMap;
    use tempfile::tempdir;
    use tf_arena::{FnId, HashDigest};
    use tf_summary::{
        hash_alpha_normalized_function, summarize_function, MutationMode, PortKind,
        SummarizerContext, TrustLevel,
    };

    fn test_epoch(ver: &str) -> HashDigest {
        AnalysisEpoch {
            engine_version: ver.to_string(),
            ir_version: 1,
            rulepack_hash: HashDigest([7u8; 32]),
            k_limit: 2,
            mutation_mode: MutationMode::Receiver,
        }
        .digest()
    }

    fn parse_fn(code: &str, lang: &str) -> (String, Vec<String>, Vec<NormalizedNode>) {
        let ast = UnifiedParser::parse(code, lang).expect("parse ok");
        let mut norm = Normalizer::new();
        let root = norm.normalize(&ast, lang);

        fn find_fn(n: &NormalizedNode) -> Option<(String, Vec<String>, Vec<NormalizedNode>)> {
            match &n.kind {
                NormalizedKind::FunctionDefinition { name, params, body } => {
                    Some((name.clone(), params.clone(), body.clone()))
                }
                NormalizedKind::Block(stmts) => stmts.iter().find_map(find_fn),
                _ => None,
            }
        }
        find_fn(&root).expect("fn def")
    }

    #[test]
    fn early_cutoff_stops_caller_invalidation_when_callee_summary_unchanged() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("cache.redb");
        let store = RedbSummaryStore::open_or_recover(&db_path).expect("open");
        let epoch = test_epoch("1.0.0");

        let callee_v1 = r#"
def leaf(x):
    return x
"#;
        let caller_src = r#"
def top(u, cursor):
    v = leaf(u)
    cursor.execute(v)
"#;
        let (ln1, lp1, lb1) = parse_fn(callee_v1, "python");
        let (cn, cp, cb) = parse_fn(caller_src, "python");

        let build_inputs = |callee_name: &str,
                            callee_params: &[String],
                            callee_body: &[NormalizedNode]| {
            vec![
                IncrementalFnInput {
                    fn_id: FnId(1),
                    fn_key: "app.py::leaf".to_string(),
                    alpha_ir_hash: hash_alpha_normalized_function(
                        callee_name,
                        callee_params,
                        callee_body,
                        "python",
                        MutationMode::Receiver,
                    ),
                    callees: vec![],
                    env_queries: vec![],
                    model_hashes: vec![],
                },
                IncrementalFnInput {
                    fn_id: FnId(2),
                    fn_key: "app.py::top".to_string(),
                    alpha_ir_hash: hash_alpha_normalized_function(
                        &cn,
                        &cp,
                        &cb,
                        "python",
                        MutationMode::Receiver,
                    ),
                    callees: vec![FnId(1)],
                    env_queries: vec![],
                    model_hashes: vec![],
                },
            ]
        };

        // Cold run
        let inputs1 = build_inputs(&ln1, &lp1, &lb1);
        let run1 = run_incremental(
            Some(&store),
            epoch,
            &inputs1,
            0.0,
            |q| q.result_hash,
            |fid, existing| {
                let mut cmap = BTreeMap::new();
                if let Some(ls) = existing.get(&FnId(1)) {
                    cmap.insert("leaf".to_string(), ls.clone());
                }
                let ctx = SummarizerContext::empty("python", "app.py", &cmap);
                if fid == FnId(1) {
                    summarize_function(&ln1, None, &lp1, &lb1, &ctx)
                } else {
                    summarize_function(&cn, None, &cp, &cb, &ctx)
                }
            },
        );
        assert_eq!(run1.stats.cache_misses, 2);
        assert_eq!(run1.stats.cache_hits, 0);
        assert_eq!(run1.stats.write_tx_count, 1, "cold run batches all writes into 1 tx");

        // Warm 0-edit run must perform ZERO write transactions
        let run_warm = run_incremental(
            Some(&store),
            epoch,
            &inputs1,
            0.0,
            |q| q.result_hash,
            |_fid, _existing| panic!("0-edit warm run must not recompute"),
        );
        assert_eq!(run_warm.stats.cache_hits, 2);
        assert_eq!(run_warm.stats.write_tx_count, 0, "0-edit warm run must do 0 write tx");

        // Edit `leaf` body semantically identically (extra dead assignment) -> alpha IR changes,
        // but canonical `summary_hash` stays identical -> early cutoff MUST preserve `top` cache hit!
        let callee_v2 = r#"
def leaf(x):
    unused_var = "constant_tag"
    return x
"#;
        let (ln2, lp2, lb2) = parse_fn(callee_v2, "python");
        let inputs2 = build_inputs(&ln2, &lp2, &lb2);
        let run2 = run_incremental(
            Some(&store),
            epoch,
            &inputs2,
            0.0,
            |q| q.result_hash,
            |fid, existing| {
                let mut cmap = BTreeMap::new();
                if let Some(ls) = existing.get(&FnId(1)) {
                    cmap.insert("leaf".to_string(), ls.clone());
                }
                let ctx = SummarizerContext::empty("python", "app.py", &cmap);
                if fid == FnId(1) {
                    summarize_function(&ln2, None, &lp2, &lb2, &ctx)
                } else {
                    panic!("caller `top` must hit cache via early cutoff!");
                }
            },
        );
        assert_eq!(run2.stats.cache_misses, 1, "only leaf recomputed");
        assert_eq!(run2.stats.early_cutoffs, 1, "leaf summary hash unchanged");
        assert_eq!(run2.stats.cache_hits, 1, "top reused via early cutoff");
    }

    #[test]
    fn hidden_dependency_env_query_change_invalidates_caller() {
        let store = InMemorySummaryStore::new();
        let epoch = test_epoch("1.0.0");

        let query_v1 = RecordedEnvQuery::from_strings(
            EnvQueryKind::SubtypesOf,
            "UserRepo",
            &["SafeUserRepo".to_string()],
        );
        let input = IncrementalFnInput {
            fn_id: FnId(1),
            fn_key: "Service.java::handle".to_string(),
            alpha_ir_hash: tf_summary::CanonicalIrHash(HashDigest([1u8; 32])),
            callees: vec![],
            env_queries: vec![query_v1.clone()],
            model_hashes: vec![],
        };

        // Run 1: populates cache with query_v1
        let r1 = run_incremental(
            Some(&store),
            epoch,
            std::slice::from_ref(&input),
            0.0,
            |_| query_v1.result_hash,
            |_, _| {
                let empty = BTreeMap::new();
                let ctx = SummarizerContext::empty("java", "Service.java", &empty);
                summarize_function("handle", None, &[], &[], &ctx)
            },
        );
        assert_eq!(r1.stats.cache_misses, 1);

        // Run 2: new Java subclass `SqlUserRepo` added -> env_eval returns different hash!
        let query_v2 = RecordedEnvQuery::from_strings(
            EnvQueryKind::SubtypesOf,
            "UserRepo",
            &["SafeUserRepo".to_string(), "SqlUserRepo".to_string()],
        );
        let input_v2 = IncrementalFnInput {
            env_queries: vec![query_v2.clone()],
            ..input
        };
        let r2 = run_incremental(
            Some(&store),
            epoch,
            &[input_v2],
            0.0,
            |_| query_v2.result_hash,
            |_, _| {
                let empty = BTreeMap::new();
                let ctx = SummarizerContext::empty("java", "Service.java", &empty);
                summarize_function("handle", None, &[], &[], &ctx)
            },
        );
        assert_eq!(r2.stats.env_invalidations, 1);
        assert_eq!(r2.stats.cache_misses, 1, "env query change must force recompute");
    }

    #[test]
    fn corrupt_bytes_epoch_bump_and_no_trust_promotion() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("cache.redb");
        let store = RedbSummaryStore::open_or_recover(&db_path).expect("open");
        let epoch1 = test_epoch("1.0.0");
        let epoch2 = test_epoch("1.0.1");

        let empty = BTreeMap::new();
        let ctx = SummarizerContext::empty("python", "x.py", &empty);
        let mut sum = summarize_function("f", None, &["a".to_string()], &[], &ctx);
        sum.trust = TrustLevel::Heuristic;
        sum.edges.push(tf_summary::SummaryEdge {
            from: PortKind::param(0),
            to: PortKind::Return,
            transformer: tf_summary::EdgeTransformer::identity(),
            trust: TrustLevel::Heuristic,
            line: 1,
        });
        sum.refresh_hash();

        let key = HashDigest([9u8; 32]);
        let mut rec = CachedSummaryRecord::new(epoch1, key, sum.clone(), vec![]);
        // Attempted spoofed promotion should be blocked by enforce_no_trust_promotion
        rec.recorded_trust_cap = TrustLevel::Heuristic;
        rec.summary.trust = TrustLevel::Curated;
        store.put(&rec).expect("put ok");

        // Epoch 1 read: never upgrades Heuristic -> Curated
        let loaded = store
            .get(&key, epoch1)
            .expect("get ok")
            .expect("present");
        assert_eq!(loaded.summary.trust, TrustLevel::Heuristic);

        // Epoch 2 bump: cleanly returns None (cache miss)
        assert!(store.get(&key, epoch2).expect("get ok").is_none());

        // Corrupt raw bytes under key: returns None without panic
        store
            .write_raw_for_test(&key, b"corrupted_garbage_bytes")
            .expect("corrupt write");
        assert!(store.get(&key, epoch1).expect("get ok").is_none());
    }

    #[test]
    fn cache_audit_detects_mismatch_and_disables_cache() {
        let store = InMemorySummaryStore::new();
        let epoch = test_epoch("1.0.0");

        let inp = IncrementalFnInput {
            fn_id: FnId(1),
            fn_key: "a.py::f".to_string(),
            alpha_ir_hash: tf_summary::CanonicalIrHash(HashDigest([3u8; 32])),
            callees: vec![],
            env_queries: vec![],
            model_hashes: vec![],
        };
        let key = compute_scoped_merkle_key(&inp.fn_key, inp.alpha_ir_hash, &[], &[], &[], epoch);

        // Seed poisoned summary with a different summary_hash
        let empty = BTreeMap::new();
        let ctx = SummarizerContext::empty("python", "a.py", &empty);
        let mut poisoned = summarize_function("f", None, &["x".to_string()], &[], &ctx);
        poisoned.summary_hash = HashDigest([0xAAu8; 32]);
        store
            .put(&CachedSummaryRecord::new(epoch, key, poisoned, vec![]))
            .expect("seed poisoned");

        // Run with audit_rate = 1.0 (100% audit)
        let out = run_incremental(
            Some(&store),
            epoch,
            &[inp],
            1.0,
            |q| q.result_hash,
            |_, _| summarize_function("f", None, &["x".to_string()], &[], &ctx),
        );
        assert_eq!(out.stats.audit_checked, 1);
        assert_eq!(out.stats.audit_mismatches, 1);
        assert!(out.stats.cache_disabled_due_to_audit);
        assert_ne!(out.summaries[&FnId(1)].summary_hash, HashDigest([0xAAu8; 32]));
    }

    #[test]
    fn identical_setter_bodies_and_self_loops_reach_100pct_zero_edit_hit_and_0_write_tx() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("cache.redb");
        let store = RedbSummaryStore::open_or_recover(&db_path).expect("open");
        let epoch = test_epoch("1.0.0");

        let setter1 = "class Pet { void setBirthDate(String v) { this.birthDate = v; } }";
        let setter2 = "class Pet { void setType(String v) { this.type = v; } }";
        let loop1 = "class Owner { String getPet(String a) { return getPet(a); } }";
        let loop2 = "class Owner { String getPet(Integer b) { return getPet(b.toString()); } }";

        fn parse_java_fn(src: &str) -> (String, Vec<String>, Vec<NormalizedNode>) {
            let ast = UnifiedParser::parse(src, "java").expect("parse ok");
            let mut norm = Normalizer::new();
            let root = norm.normalize(&ast, "java");
            fn find_fn(n: &NormalizedNode) -> Option<(String, Vec<String>, Vec<NormalizedNode>)> {
                match &n.kind {
                    NormalizedKind::FunctionDefinition { name, params, body } => {
                        Some((name.clone(), params.clone(), body.clone()))
                    }
                    NormalizedKind::Block(stmts) => stmts.iter().find_map(find_fn),
                    _ => None,
                }
            }
            find_fn(&root).expect("fn def")
        }

        let fns = [
            ("Pet.java::Pet.setBirthDate", parse_java_fn(setter1), vec![]),
            ("Pet.java::Pet.setType", parse_java_fn(setter2), vec![]),
            ("Owner.java::Owner.getPet", parse_java_fn(loop1), vec![FnId(3), FnId(4)]),
            ("Owner.java::Owner.getPet#1", parse_java_fn(loop2), vec![FnId(3), FnId(4)]),
        ];

        // Also ensure caller calling those setters/overloads gets 100% cache hit
        let caller = "class Ctrl { void upd() { setBirthDate(\"a\"); getPet(\"x\"); } }";
        let caller_fn = parse_java_fn(caller);

        let mut inputs: Vec<IncrementalFnInput> = fns
            .iter()
            .enumerate()
            .map(|(i, (k, (n, p, b), c))| IncrementalFnInput {
                fn_id: FnId((i + 1) as u32),
                fn_key: (*k).to_string(),
                alpha_ir_hash: hash_alpha_normalized_function(n, p, b, "java", MutationMode::Receiver),
                callees: c.clone(),
                env_queries: vec![],
                model_hashes: vec![],
            })
            .collect();
        inputs.push(IncrementalFnInput {
            fn_id: FnId(5),
            fn_key: "Ctrl.java::Ctrl.upd".to_string(),
            alpha_ir_hash: hash_alpha_normalized_function(
                &caller_fn.0,
                &caller_fn.1,
                &caller_fn.2,
                "java",
                MutationMode::Receiver,
            ),
            callees: vec![FnId(1), FnId(2), FnId(3), FnId(4)],
            env_queries: vec![],
            model_hashes: vec![],
        });

        let r1 = run_incremental(
            Some(&store),
            epoch,
            &inputs,
            0.0,
            |q| q.result_hash,
            |fid, existing| {
                let mut cmap = BTreeMap::new();
                for s in existing.values() {
                    cmap.insert(s.fn_name.to_ascii_lowercase(), s.clone());
                }
                let ctx = SummarizerContext::empty("java", "App.java", &cmap);
                if fid.0 <= 4 {
                    let (n, p, b) = &fns[(fid.0 - 1) as usize].1;
                    summarize_function(n, None, p, b, &ctx)
                } else {
                    summarize_function(&caller_fn.0, None, &caller_fn.1, &caller_fn.2, &ctx)
                }
            },
        );
        assert_eq!(r1.stats.cache_misses, 5);
        assert_eq!(r1.stats.write_tx_count, 1);

        let r2 = run_incremental(
            Some(&store),
            epoch,
            &inputs,
            0.0,
            |q| q.result_hash,
            |_fid, _existing| panic!("warm 0-edit run must hit 5/5 (100%) cache!"),
        );
        assert_eq!(r2.stats.cache_hits, 5);
        assert_eq!(r2.stats.cache_misses, 0);
        assert_eq!(r2.stats.cache_hit_rate(), 1.0);
        assert_eq!(r2.stats.write_tx_count, 0);
    }

    #[test]
    fn classic_findings_reads_never_touch_summary_bundles_table() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("cache.redb");
        let store = RedbSummaryStore::open_or_recover(&db_path).expect("open");

        let k1 = [1u8; 32];
        let k2 = [2u8; 32];
        let k_stale = [9u8; 32];

        store
            .put_classic_split_batch(
                &[
                    (k1, b"findings_one".to_vec()),
                    (k2, b"findings_two".to_vec()),
                    (k_stale, b"stale_findings".to_vec()),
                ],
                &[
                    (k1, b"bundle_one".to_vec()),
                    (k2, b"bundle_two".to_vec()),
                    (k_stale, b"stale_bundle".to_vec()),
                ],
                &[k1, k2, k_stale],
            )
            .expect("initial split write");

        assert_eq!(store.classic_findings_count().expect("count"), 3);
        assert_eq!(store.classic_summary_bundle_count().expect("count"), 3);

        // Corrupt `classic_summary_bundles_v2` completely: findings-only batch read MUST still succeed!
        store
            .write_raw_classic_bundle_for_test(&k1, b"corrupt_bundle_garbage")
            .expect("corrupt k1 bundle");
        store
            .write_raw_classic_bundle_for_test(&k2, b"corrupt_bundle_garbage")
            .expect("corrupt k2 bundle");

        let f_only = store
            .get_classic_findings_batch(&[k1, k2])
            .expect("findings-only read must succeed");
        assert_eq!(f_only[0].as_deref(), Some(b"findings_one".as_slice()));
        assert_eq!(f_only[1].as_deref(), Some(b"findings_two".as_slice()));

        // Reading bundles sees the corruption cleanly as None (never panics).
        let b_only = store
            .get_classic_summary_bundles_batch(&[k1, k2])
            .expect("bundle read");
        assert!(b_only[0].is_none());
        assert!(b_only[1].is_none());

        // Atomic prune removes stale key from BOTH tables; unchanged check performs no prune.
        assert!(store
            .prune_classic_stale_if_needed(&[k1, k2])
            .expect("prune stale"));
        assert_eq!(store.classic_findings_count().expect("count"), 2);
        assert_eq!(store.classic_summary_bundle_count().expect("count"), 2);
        assert!(!store
            .prune_classic_stale_if_needed(&[k1, k2])
            .expect("no-op prune"));
    }
}
