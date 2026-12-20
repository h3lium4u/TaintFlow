//! `tf-summary`: Canonical IDE bitmask summaries, trust lattice, alpha-normalized IR hashing,
//! iterative Tarjan SCC fixpoint solver, and default-deny IR handlers over `NormalizedNode`.

pub mod algebra;
pub mod ast_recovery;
pub mod ast_scan;
pub mod canonical;
pub mod charset;
pub mod const_eval;
pub mod grammar;
pub mod guard;
pub mod model_pack;
pub mod scc;
pub mod scope_g;
pub mod semantic_infer;
pub mod sink_args;
pub mod summarizer;
pub mod trust;
pub mod typestate;

pub use algebra::{EdgeTransformer, MutationMode, ParamCall, PortKind, SummaryEdge};
pub use ast_scan::{decode_source, SOURCE_NORMALIZE_VERSION};
pub use ast_recovery::{extract_const_literal_maps_from_ast, find_function_ast};
pub use canonical::{hash_alpha_normalized_function, CanonicalIrHash};
pub use charset::{
    charset_proves_safe_for_cwe, compile_anchored_regex_charset, compile_negated_strip_class,
    cwe_danger_bits, encoder_output_charset, CharSetMask,
};
pub use grammar::{analyze_string_grammar, is_proven_parameterized_call, GrammarMask};
pub use typestate::{infer_hardened_cwes_from_call, is_fluent_builder_method};
pub use guard::{required_metachars_for_cwe, GuardCollector, GuardVerdict};
pub use model_pack::{
    evaluate_ast_pattern_rules, parse_cwe_name, AstPatternRule, AstRuleMatch, CleanCallModel,
    ModelPack, ModelPackStore, PropagatorModel, ResolvedPackEntry, RuleKind, SanitizerModel,
    SinkModel, SourceModel, UnlessClause, UnlessScope, BUILTIN_JAVA_CONFIG_YAML,
    BUILTIN_JAVA_YAML, BUILTIN_PYTHON_CONFIG_YAML, BUILTIN_PYTHON_YAML,
};
pub use scc::{compute_sccs_bottom_up, run_scc_fixpoint, FixpointStats, SccPlan, DEFAULT_MAX_SCC_ITERS};
pub use scope_g::{ScopeGCatalog, ScopeGEntry, ScopeGKind, SCOPE_G_CATALOG_VERSION};
pub use sink_args::{kw_name, sink_arg_relevant, PosSel, SinkArgs};
pub use semantic_infer::{
    export_inferred_decisions_yaml, extract_import_hints, infer_unresolved_call_sink,
    infer_unresolved_call_sink_v2, looks_parameterized_literal_first_arg, tokenize_stems,
    InferredApiDecision, INFER_CONFIDENCE_THRESHOLD,
};
pub use summarizer::{
    cwe_bit_index, cwe_to_mask, mask_to_cwes, summarize_function, FunctionSummary,
    SummarizerContext, SummaryOpacityEvent, ALL_CWES,
};
pub use trust::{
    apply_sanitizer, cap_repo_model_trust, combine_trust, rehydrate_trust, SanitizerOutcome,
    TrustLevel,
};

#[cfg(test)]
mod tests {
    use super::*;
    use normalizer::{NormalizedKind, NormalizedNode, Normalizer};
    use parser::{Span, UnifiedParser};
    use proptest::prelude::*;
    use std::collections::{BTreeMap, BTreeSet};
    use taint::CWE;
    use tf_arena::{FnId, TaintMask};

    fn extract_first_function(code: &str, lang: &str) -> (String, Vec<String>, Vec<NormalizedNode>) {
        let ast = UnifiedParser::parse(code, lang).expect("parse ok");
        let mut norm = Normalizer::new();
        let root = norm.normalize(&ast, lang);

        fn find_fn(node: &NormalizedNode) -> Option<(String, Vec<String>, Vec<NormalizedNode>)> {
            match &node.kind {
                NormalizedKind::FunctionDefinition { name, params, body } => {
                    Some((name.clone(), params.clone(), body.clone()))
                }
                NormalizedKind::Block(stmts) => stmts.iter().find_map(find_fn),
                _ => None,
            }
        }
        find_fn(&root).expect("function definition expected")
    }

    // ── Exit Gate 1: EdgeTransformer algebra & proptest associativity ──────────

    proptest! {
        #[test]
        fn edge_composition_is_associative(
            k1 in any::<u128>(), g1 in any::<u128>(),
            k2 in any::<u128>(), g2 in any::<u128>(),
            k3 in any::<u128>(), g3 in any::<u128>(),
            x  in any::<u128>(),
        ) {
            let e1 = EdgeTransformer { keep_mask: TaintMask(k1), gen_mask: TaintMask(g1) };
            let e2 = EdgeTransformer { keep_mask: TaintMask(k2), gen_mask: TaintMask(g2) };
            let e3 = EdgeTransformer { keep_mask: TaintMask(k3), gen_mask: TaintMask(g3) };

            let left = EdgeTransformer::compose(EdgeTransformer::compose(e1, e2), e3);
            let right = EdgeTransformer::compose(e1, EdgeTransformer::compose(e2, e3));
            prop_assert_eq!(left, right);

            let input = TaintMask(x);
            let applied_composed = left.apply(input);
            let applied_stepwise = e3.apply(e2.apply(e1.apply(input)));
            prop_assert_eq!(applied_composed, applied_stepwise);
        }

        #[test]
        fn branch_join_clears_bit_iff_both_branches_clear(
            k_a in any::<u128>(), g_a in any::<u128>(),
            k_b in any::<u128>(), g_b in any::<u128>(),
        ) {
            let ea = EdgeTransformer { keep_mask: TaintMask(k_a), gen_mask: TaintMask(g_a) };
            let eb = EdgeTransformer { keep_mask: TaintMask(k_b), gen_mask: TaintMask(g_b) };
            let joined = EdgeTransformer::join(ea, eb);

            for bit in 0..128u32 {
                let m = TaintMask::from_bit(bit);
                let cleared_in_a = !ea.keep_mask.contains_any(m);
                let cleared_in_b = !eb.keep_mask.contains_any(m);
                let cleared_in_join = !joined.keep_mask.contains_any(m);
                prop_assert_eq!(cleared_in_join, cleared_in_a && cleared_in_b);
            }
        }
    }

    // ── Exit Gate 2: Must-kill branch merge & TrustLevel anti-suppression ──────

    #[test]
    fn trust_firewall_blocks_heuristic_and_inferred_sanitizers() {
        let sqli = cwe_to_mask(CWE::CWE89);
        let id = EdgeTransformer::identity();

        for low_trust in [TrustLevel::Heuristic, TrustLevel::Inferred] {
            let (out, status) = apply_sanitizer(id, sqli, low_trust, true);
            assert_eq!(status, SanitizerOutcome::AnnotatedOnly);
            assert_eq!(out, id, "low-trust sanitizer must never clear keep_mask");
        }

        // Partial branch (all_branches_sanitized = false) even with Curated must NOT kill
        let (partial, p_status) = apply_sanitizer(id, sqli, TrustLevel::Curated, false);
        assert_eq!(p_status, SanitizerOutcome::AnnotatedOnly);
        assert_eq!(partial, id);

        // Only Proven/Curated + all_branches_sanitized clears keep_mask
        let (killed, k_status) = apply_sanitizer(id, sqli, TrustLevel::Curated, true);
        assert_eq!(k_status, SanitizerOutcome::KilledBits(sqli));
        assert!(!killed.keep_mask.contains_any(sqli));
    }

    #[test]
    fn trust_min_rule_and_no_cache_promotion_and_repo_cap() {
        assert_eq!(
            combine_trust(TrustLevel::Curated, &[TrustLevel::Proven, TrustLevel::Inferred]),
            TrustLevel::Inferred
        );
        assert_eq!(rehydrate_trust(TrustLevel::Curated, TrustLevel::Inferred), TrustLevel::Inferred);
        assert_eq!(cap_repo_model_trust(TrustLevel::Curated, false), TrustLevel::Inferred);
        assert_eq!(cap_repo_model_trust(TrustLevel::Curated, true), TrustLevel::Curated);
    }

    #[test]
    fn conditional_branch_sanitization_preserves_taint_in_python_summary() {
        let code = r#"
def process(user_input, flag, cursor):
    if flag:
        user_input = html_escape(user_input)
    cursor.execute(user_input)
"#;
        let (name, params, body) = extract_first_function(code, "python");
        let empty = BTreeMap::new();
        let ctx = SummarizerContext::empty("python", "app.py", &empty);
        let sum = summarize_function(&name, None, &params, &body, &ctx);
        assert!(
            sum.edges.iter().any(|e| matches!(e.to, PortKind::Sink { .. })),
            "partial-branch sanitization must not kill SQLi flow to sink"
        );
    }

    // ── Exit Gate 3: Iterative Tarjan SCC termination & widening ───────────────

    #[test]
    fn tarjan_scc_mutual_recursion_and_widening_terminates() {
        // Call graph: f0 -> f1 -> f2 -> f1 (cycle {f1, f2}), f2 -> f3 (leaf)
        let mut adj: BTreeMap<FnId, BTreeSet<FnId>> = BTreeMap::new();
        adj.insert(FnId(0), [FnId(1)].into_iter().collect());
        adj.insert(FnId(1), [FnId(2)].into_iter().collect());
        adj.insert(FnId(2), [FnId(1), FnId(3)].into_iter().collect());
        adj.insert(FnId(3), BTreeSet::new());

        let plan = compute_sccs_bottom_up(&adj);
        assert_eq!(
            plan.sccs,
            vec![vec![FnId(3)], vec![FnId(1), FnId(2)], vec![FnId(0)]]
        );

        let mut widened = Vec::new();
        let stats = run_scc_fixpoint(
            &adj,
            4,
            |fid| fid == FnId(1), // force non-convergence on {1,2}
            |fid| widened.push(fid),
        );
        assert_eq!(stats.recursive_sccs, 1);
        assert_eq!(stats.widened_sccs, vec![vec![FnId(1), FnId(2)]]);
        assert_eq!(widened, vec![FnId(1), FnId(2)]);
    }

    // ── Exit Gate 4: Deterministic canonical hashing (alpha-renaming invariant)

    #[test]
    fn canonical_ir_hash_invariant_to_alpha_renaming_and_uuids() {
        let py_a = r#"
def helper_one(user_id):
    temp = user_id
    return temp
"#;
        let py_b = r#"
def completely_different_name(input_param):
    renamed_local = input_param
    return renamed_local
"#;
        let (na, pa, ba) = extract_first_function(py_a, "python");
        let (nb, pb, bb) = extract_first_function(py_b, "python");

        let ha = hash_alpha_normalized_function(&na, &pa, &ba, "python", MutationMode::Receiver);
        let hb = hash_alpha_normalized_function(&nb, &pb, &bb, "python", MutationMode::Receiver);
        assert_eq!(ha, hb, "alpha-renaming function/param/local names must preserve CanonicalIrHash");

        // Different semantics (different literal or callee) MUST change hash
        let py_c = r#"
def helper_one(user_id):
    temp = sanitize(user_id)
    return temp
"#;
        let (nc, pc, bc) = extract_first_function(py_c, "python");
        let hc = hash_alpha_normalized_function(&nc, &pc, &bc, "python", MutationMode::Receiver);
        assert_ne!(ha, hc);
    }

    // ── Exit Gate 5: Default-Deny on NormalizedKind::Unknown & MutationMode ───

    #[test]
    fn default_deny_unknown_ir_node_propagates_and_logs_opacity() {
        let unknown_expr = NormalizedNode {
            id: "00000000-0000-0000-0000-000000000001".to_string(),
            kind: NormalizedKind::Unknown("custom_comprehension".to_string()),
            span: Span {
                start_line: 3,
                start_column: 0,
                end_line: 3,
                end_column: 20,
            },
            raw: "[x for x in user_input]".to_string(),
        };
        let assign = NormalizedNode {
            id: "00000000-0000-0000-0000-000000000002".to_string(),
            kind: NormalizedKind::Assignment {
                lhs: Box::new(NormalizedNode {
                    id: "3".to_string(),
                    kind: NormalizedKind::Identifier("out".to_string()),
                    span: Span {
                        start_line: 3,
                        start_column: 0,
                        end_line: 3,
                        end_column: 3,
                    },
                    raw: "out".to_string(),
                }),
                rhs: Box::new(unknown_expr),
            },
            span: Span {
                start_line: 3,
                start_column: 0,
                end_line: 3,
                end_column: 25,
            },
            raw: "out = [x for x in user_input]".to_string(),
        };
        let ret = NormalizedNode {
            id: "4".to_string(),
            kind: NormalizedKind::Return(Box::new(NormalizedNode {
                id: "5".to_string(),
                kind: NormalizedKind::Identifier("out".to_string()),
                span: Span {
                    start_line: 4,
                    start_column: 0,
                    end_line: 4,
                    end_column: 10,
                },
                raw: "out".to_string(),
            })),
            span: Span {
                start_line: 4,
                start_column: 0,
                end_line: 4,
                end_column: 10,
            },
            raw: "return out".to_string(),
        };

        let empty = BTreeMap::new();
        let ctx = SummarizerContext::empty("python", "comp.py", &empty);
        let sum = summarize_function(
            "f",
            None,
            &["user_input".to_string()],
            &[assign, ret],
            &ctx,
        );

        assert!(
            sum.edges
                .iter()
                .any(|e| matches!(e.from, PortKind::Param { idx: 0, .. }) && e.to == PortKind::Return),
            "unknown IR node must conservatively propagate param taint to return"
        );
        assert_eq!(sum.trust, TrustLevel::Heuristic);
        assert!(
            sum.opacity_events
                .iter()
                .any(|ev| matches!(ev, SummaryOpacityEvent::UnhandledIrNode { tag, .. } if tag == "custom_comprehension")),
            "unknown IR node must emit UnhandledIrNode opacity event"
        );
    }

    #[test]
    fn cwe_bitmask_roundtrip_all_19_variants() {
        assert_eq!(mask_to_cwes(TaintMask::ALL).len(), ALL_CWES.len());
        for &cwe in &ALL_CWES {
            let mask = cwe_to_mask(cwe);
            assert_eq!(mask_to_cwes(mask), vec![cwe]);
        }
    }

    fn summarize_java_fn(code: &str) -> FunctionSummary {
        let ast = UnifiedParser::parse(code, "java").expect("java parse ok");
        let mut norm = Normalizer::new();
        let root = norm.normalize(&ast, "java");
        let (name, params, body) = match root.kind {
            NormalizedKind::Block(ref stmts) => {
                fn find_java_fn(n: &NormalizedNode) -> Option<(String, Vec<String>, Vec<NormalizedNode>)> {
                    match &n.kind {
                        NormalizedKind::FunctionDefinition { name, params, body } => {
                            Some((name.clone(), params.clone(), body.clone()))
                        }
                        NormalizedKind::Block(xs) => xs.iter().find_map(find_java_fn),
                        _ => None,
                    }
                }
                stmts.iter().find_map(find_java_fn).expect("method found")
            }
            _ => panic!("expected block"),
        };
        let fn_start_line = body.first().map(|n| n.span.start_line as u32).unwrap_or(0);
        let fn_ast = find_function_ast(&ast, &name, fn_start_line);
        let empty = BTreeMap::new();
        let builtin = ModelPackStore::builtin_only();
        let mut ctx = SummarizerContext::empty("java", "Test.java", &empty);
        ctx.fn_ast = fn_ast;
        ctx.model_packs = Some(&builtin);
        summarize_function(&name, None, &params, &body, &ctx)
    }

    #[test]
    fn constant_branch_pruning_eliminates_dead_if_ternary_and_switch_fps() {
        // 1. Dead ternary branch (BenchmarkTest00430-style)
        let ternary_safe = summarize_java_fn(
            r#"
class Test {
    void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String param = req.getParameter("id");
        int num = 106;
        String bar = (7 * 18) + num > 200 ? "This_should_always_happen" : param;
        resp.getWriter().println(bar);
    }
}
"#,
        );
        assert!(
            !ternary_safe.edges.iter().any(|e| matches!(e.to, PortKind::Sink { .. })),
            "constant true ternary must prune tainted dead else branch: {:?}",
            ternary_safe.edges
        );

        // 2. Live ternary branch still detects taint
        let ternary_vuln = summarize_java_fn(
            r#"
class Test {
    void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String param = req.getParameter("id");
        int num = 106;
        String bar = (7 * 18) + num < 200 ? "const" : param;
        resp.getWriter().println(bar);
    }
}
"#,
        );
        assert!(
            ternary_vuln.edges.iter().any(|e| matches!(e.to, PortKind::Sink { .. })),
            "live tainted ternary branch must still emit sink edge"
        );

        // 3. Dead switch branch with charAt constant selector
        let switch_safe = summarize_java_fn(
            r#"
class Test {
    void doPost(HttpServletRequest req, Statement stmt) throws Exception {
        String param = req.getParameter("id");
        String guess = "ABC";
        char target = guess.charAt(1);
        String bar = "";
        switch (target) {
            case 'A':
                bar = param;
                break;
            case 'B':
                bar = "safe";
                break;
            default:
                bar = param;
                break;
        }
        stmt.executeQuery(bar);
    }
}
"#,
        );
        assert!(
            !switch_safe.edges.iter().any(|e| matches!(e.to, PortKind::Sink { .. })),
            "constant switch selector 'B' must prune tainted 'A' and default arms: {:?}",
            switch_safe.edges
        );

        // 4. Dead if branch (7*42 - 106 = 188 > 200 is FALSE -> takes safe else) vs live tainted if
        let if_safe = summarize_java_fn(
            r#"
class Test {
    void doPost(HttpServletRequest req, Statement stmt) throws Exception {
        String param = req.getParameter("id");
        int num = 106;
        String bar;
        if ((7 * 42) - num > 200) {
            bar = param;
        } else {
            bar = "dead";
        }
        stmt.executeQuery(bar);
    }
}
"#,
        );
        assert!(
            !if_safe.edges.iter().any(|e| matches!(e.to, PortKind::Sink { .. })),
            "constant false (188 > 200) if condition must prune dead tainted then branch: {:?}",
            if_safe.edges
        );

        let if_vuln = summarize_java_fn(
            r#"
class Test {
    void doPost(HttpServletRequest req, Statement stmt) throws Exception {
        String param = req.getParameter("id");
        int num = 106;
        String bar;
        if ((7 * 42) - num < 200) {
            bar = param;
        } else {
            bar = "dead";
        }
        stmt.executeQuery(bar);
    }
}
"#,
        );
        assert!(
            if_vuln.edges.iter().any(|e| matches!(e.to, PortKind::Sink { .. })),
            "constant true (188 < 200) if condition must preserve live tainted branch"
        );
    }

    #[test]
    fn esapi_encoder_and_cookie_set_secure_enforce_cwe_scoped_sanitization() {
        // ESAPI.encodeForHTML kills CWE79 (XSS) without emitting AccessPathKLimitTruncated
        let esapi_xss_safe = summarize_java_fn(
            r#"
class Test {
    void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String input = req.getParameter("id");
        String bar = org.owasp.esapi.ESAPI.encoder().encodeForHTML(new String(input));
        resp.getWriter().println(bar);
    }
}
"#,
        );
        assert!(
            !esapi_xss_safe.edges.iter().any(|e| matches!(e.to, PortKind::Sink { cwe_mask, .. } if cwe_mask.contains_any(cwe_to_mask(CWE::CWE79)))),
            "ESAPI.encodeForHTML must clear CWE79 XSS: {:?}",
            esapi_xss_safe.edges
        );
        assert!(
            !esapi_xss_safe
                .opacity_events
                .iter()
                .any(|ev| matches!(ev, SummaryOpacityEvent::AccessPathKLimitTruncated { .. })),
            "static ESAPI qualifier chain must not emit k-limit truncation: {:?}",
            esapi_xss_safe.opacity_events
        );

        // Cookie.setSecure(true) clears CWE614; setSecure(false) preserves CWE614
        let cookie_safe = summarize_java_fn(
            r#"
class Test {
    void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String param = req.getParameter("id");
        javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("SomeCookie", param);
        c.setSecure(true);
        resp.addCookie(c);
    }
}
"#,
        );
        assert!(
            !cookie_safe.edges.iter().any(|e| matches!(e.to, PortKind::Sink { cwe_mask, .. } if cwe_mask.contains_any(cwe_to_mask(CWE::CWE614)))),
            "Cookie.setSecure(true) must clear CWE614: {:?}",
            cookie_safe.edges
        );

        let cookie_vuln = summarize_java_fn(
            r#"
class Test {
    void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String param = req.getParameter("id");
        javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("SomeCookie", param);
        c.setSecure(false);
        resp.addCookie(c);
    }
}
"#,
        );
        assert!(
            cookie_vuln.edges.iter().any(|e| matches!(e.to, PortKind::Sink { cwe_mask, .. } if cwe_mask.contains_any(cwe_to_mask(CWE::CWE614)))),
            "Cookie.setSecure(false) must NOT clear CWE614"
        );
    }

    #[test]
    fn phase36_stdlib_precision_fixes_eliminate_fps_while_preserving_real_taint() {
        // 1. Java FileWriter.write does NOT emit CWE79 XSS, while HttpServletResponse.getWriter().println still does
        let fw_safe = summarize_java_fn(
            r#"
class Test {
    void doPost(HttpServletRequest req) throws Exception {
        String param = req.getParameter("id");
        java.io.FileWriter fw = new java.io.FileWriter("out.txt", true);
        fw.write("val=" + param);
        fw.close();
    }
}
"#,
        );
        assert!(
            !fw_safe
                .edges
                .iter()
                .any(|e| matches!(e.to, PortKind::Sink { cwe_mask, .. } if cwe_mask.contains_any(cwe_to_mask(CWE::CWE79)))),
            "FileWriter.write must not be flagged as HTTP XSS (CWE79): {:?}",
            fw_safe.edges
        );

        // 1b. Java ByteArrayOutputStream / StringWriter inside try-with-resources must NOT emit CWE79
        let baos_safe = summarize_java_fn(
            r#"
class Test {
    byte[] bufferData(byte[] raw) throws Exception {
        try (java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream()) {
            buf.write(raw, 0, raw.length);
            return buf.toByteArray();
        }
    }
}
"#,
        );
        assert!(
            !baos_safe
                .edges
                .iter()
                .any(|e| matches!(e.to, PortKind::Sink { cwe_mask, .. } if cwe_mask.contains_any(cwe_to_mask(CWE::CWE79)))),
            "ByteArrayOutputStream.write must not be flagged as HTTP XSS (CWE79): {:?}",
            baos_safe.edges
        );

        // 2. Java HashMap constant-key precision: safe key read clears taint, tainted key read preserves taint
        let map_safe = summarize_java_fn(
            r#"
class Test {
    void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String param = req.getParameter("id");
        java.util.HashMap<String, Object> m = new java.util.HashMap<String, Object>();
        m.put("safeKey", "const");
        m.put("badKey", param);
        String bar = (String) m.get("badKey");
        bar = (String) m.get("safeKey");
        resp.getWriter().println(bar);
    }
}
"#,
        );
        assert!(
            !map_safe.edges.iter().any(|e| matches!(e.to, PortKind::Sink { .. })),
            "HashMap.get(\"safeKey\") after overwrite must be clean: {:?}",
            map_safe.edges
        );

        let map_vuln = summarize_java_fn(
            r#"
class Test {
    void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String param = req.getParameter("id");
        java.util.HashMap<String, Object> m = new java.util.HashMap<String, Object>();
        m.put("safeKey", "const");
        m.put("badKey", param);
        String bar = (String) m.get("badKey");
        resp.getWriter().println(bar);
    }
}
"#,
        );
        assert!(
            map_vuln.edges.iter().any(|e| matches!(e.to, PortKind::Sink { .. })),
            "HashMap.get(\"badKey\") must still preserve taint"
        );

        // 3. Python parameterized SQL cur.execute(sql, (bar,)) is safe; f-string query in arg 0 is flagged
        let summarize_py = |code: &str| {
            let ast = UnifiedParser::parse(code, "python").expect("py parse ok");
            let mut norm = Normalizer::new();
            let root = norm.normalize(&ast, "python");
            let (name, params, body) = match root.kind {
                NormalizedKind::Block(ref stmts) => match &stmts[0].kind {
                    NormalizedKind::FunctionDefinition { name, params, body } => {
                        (name.clone(), params.clone(), body.clone())
                    }
                    _ => panic!("expected fn"),
                },
                _ => panic!("expected block"),
            };
            let fn_start_line = body.first().map(|n| n.span.start_line as u32).unwrap_or(0);
            let fn_ast = find_function_ast(&ast, &name, fn_start_line);
            let empty = BTreeMap::new();
            let builtin = ModelPackStore::builtin_only();
            let mut ctx = SummarizerContext::empty("python", "test.py", &empty);
            ctx.fn_ast = fn_ast;
            ctx.model_packs = Some(&builtin);
            summarize_function(&name, None, &params, &body, &ctx)
        };

        let param_sql_safe = summarize_py(
            r#"
def handler(request, cur):
    param = request.args["id"]
    sql = "SELECT * FROM users WHERE id = ?"
    cur.execute(sql, (param,))
"#,
        );
        assert!(
            !param_sql_safe.edges.iter().any(|e| matches!(e.to, PortKind::Sink { .. })),
            "parameterized cur.execute(sql, (param,)) must not emit CWE89: {:?}",
            param_sql_safe.edges
        );

        let fstring_sql_vuln = summarize_py(
            r#"
def handler(request, cur):
    param = request.args["id"]
    sql = f"SELECT * FROM users WHERE id = '{param}'"
    cur.execute(sql)
"#,
        );
        assert!(
            fstring_sql_vuln.edges.iter().any(|e| matches!(e.to, PortKind::Sink { .. })),
            "f-string cur.execute(sql) must still detect CWE89"
        );

        // 4. Python constant-index list tracking: append/pop(0)/lst[1] safe vs lst[0] tainted
        let list_safe = summarize_py(
            r#"
def handler(request):
    param = request.args["p"]
    lst = []
    lst.append("safe")
    lst.append(param)
    lst.append("moresafe")
    lst.pop(0)
    bar = lst[1]
    open(bar, "rb")
"#,
        );
        assert!(
            !list_safe.edges.iter().any(|e| matches!(e.to, PortKind::Sink { .. })),
            "lst[1] after pop(0) is 'moresafe' and must be clean: {:?}",
            list_safe.edges
        );

        let list_vuln = summarize_py(
            r#"
def handler(request):
    param = request.args["p"]
    lst = []
    lst.append("safe")
    lst.append(param)
    lst.append("moresafe")
    lst.pop(0)
    bar = lst[0]
    open(bar, "rb")
"#,
        );
        assert!(
            list_vuln.edges.iter().any(|e| matches!(e.to, PortKind::Sink { .. })),
            "lst[0] after pop(0) is tainted param and must still detect CWE22"
        );

        // 5. Python `f = open(...); f.write(tainted)` is a file write, NOT HTTP XSS (CWE79)
        let py_file_write_safe = summarize_py(
            r#"
def handler(request):
    param = request.args["p"]
    f = open("passwordFile.txt", "a")
    f.write(param)
    f.close()
"#,
        );
        assert!(
            !py_file_write_safe
                .edges
                .iter()
                .any(|e| matches!(e.to, PortKind::Sink { cwe_mask, .. } if cwe_mask.contains_any(cwe_to_mask(CWE::CWE79)))),
            "Python file.write after open() must not be flagged as HTTP XSS (CWE79): {:?}",
            py_file_write_safe.edges
        );
    }
}
