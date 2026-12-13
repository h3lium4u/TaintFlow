//! Phase 1D Oracle Verification Suites:
//! 1. Inlining Oracle (`summary == inlined`)
//! 2. Metamorphic Refactor-Invariance Suite
//! 3. Incremental == Cold Replay Harness (with single-thread & rayon multi-thread determinism)

use rayon::prelude::*;
use std::time::Instant;
use tempfile::tempdir;
use tf_intel::IntelSourceFile;
use tf_oracle::{
    default_on_config, detected_cwes, run_intel_snapshot, sink_cwe_mask, summarize_compositional,
};

// ─── 1. Inlining Oracle ───────────────────────────────────────────────────────

#[test]
fn oracle_inlining_equivalence_acyclic_python_and_java() {
    struct InliningCase {
        name: &'static str,
        lang: &'static str,
        file: &'static str,
        entry: &'static str,
        compositional_code: &'static str,
        inlined_code: &'static str,
    }

    let cases = [
        InliningCase {
            name: "python_sqli_helper",
            lang: "python",
            file: "case1.py",
            entry: "entry",
            compositional_code: r#"
def db_helper(c, q):
    c.execute(q)

def pass_through(v):
    return v

def entry(request, cursor):
    u = request.args["id"]
    t = pass_through(u)
    db_helper(cursor, t)
"#,
            inlined_code: r#"
def entry(request, cursor):
    u = request.args["id"]
    t = u
    cursor.execute(t)
"#,
        },
        InliningCase {
            name: "python_cmdi_sanitized_safe",
            lang: "python",
            file: "case2.py",
            entry: "entry",
            compositional_code: r#"
def clean_html(v):
    return html_escape(v)

def entry(request, response):
    u = request.args["name"]
    safe = clean_html(u)
    response.write(safe)
"#,
            inlined_code: r#"
def entry(request, response):
    u = request.args["name"]
    safe = html_escape(u)
    response.write(safe)
"#,
        },
        InliningCase {
            name: "java_sqli_helper",
            lang: "java",
            file: "Case3.java",
            entry: "entry",
            compositional_code: r#"
class Case3 {
    String idHelper(String x) {
        return x;
    }
    void runSink(Statement stmt, String q) {
        stmt.executeQuery(q);
    }
    void entry(HttpServletRequest request, Statement stmt) {
        String id = request.getParameter("id");
        String q = idHelper(id);
        runSink(stmt, q);
    }
}
"#,
            inlined_code: r#"
class Case3 {
    void entry(HttpServletRequest request, Statement stmt) {
        String id = request.getParameter("id");
        String q = id;
        stmt.executeQuery(q);
    }
}
"#,
        },
        InliningCase {
            name: "python_conditional_sanitizer_unsound_preserved",
            lang: "python",
            file: "case4.py",
            entry: "entry",
            compositional_code: r#"
def maybe_clean(v, flag):
    if flag:
        v = html_escape(v)
    return v

def entry(request, response, flag):
    u = request.args["q"]
    out = maybe_clean(u, flag)
    response.write(out)
"#,
            inlined_code: r#"
def entry(request, response, flag):
    u = request.args["q"]
    out = u
    if flag:
        out = html_escape(out)
    response.write(out)
"#,
        },
    ];

    for c in &cases {
        let comp_sum = summarize_compositional(c.entry, c.compositional_code, c.lang, c.file);
        let inl_sum = summarize_compositional(c.entry, c.inlined_code, c.lang, c.file);
        assert_eq!(
            sink_cwe_mask(&comp_sum),
            sink_cwe_mask(&inl_sum),
            "inlining oracle mismatch on case '{}': comp={:?} vs inlined={:?}",
            c.name,
            comp_sum.edges,
            inl_sum.edges
        );
    }
}

// ─── 2. Metamorphic Refactor-Invariance Suite ─────────────────────────────────

#[test]
fn oracle_metamorphic_refactor_invariance_vulnerable_and_safe() {
    let no_cache_cfg = default_on_config(None, true);

    // Vulnerable Python seed (CWE89) across 6 semantics-preserving transforms
    let vuln_variants: &[(&str, Vec<IntelSourceFile>)] = &[
        (
            "seed_direct",
            vec![IntelSourceFile {
                file_path: "app.py".to_string(),
                language: "python".to_string(),
                code: r#"
def handle(request, cursor):
    uid = request.args["id"]
    cursor.execute(uid)
"#
                .to_string(),
            }],
        ),
        (
            "alpha_renamed",
            vec![IntelSourceFile {
                file_path: "app.py".to_string(),
                language: "python".to_string(),
                code: r#"
def renamed_entrypoint(request, db_handle):
    raw_identifier = request.args["id"]
    db_handle.execute(raw_identifier)
"#
                .to_string(),
            }],
        ),
        (
            "extract_helper_chain",
            vec![IntelSourceFile {
                file_path: "app.py".to_string(),
                language: "python".to_string(),
                code: r#"
def step1(a):
    return a
def step2(b):
    return step1(b)
def exec_dao(c, q):
    c.execute(q)
def handle(request, cursor):
    uid = request.args["id"]
    exec_dao(cursor, step2(uid))
"#
                .to_string(),
            }],
        ),
        (
            "higher_order_wrapper",
            vec![IntelSourceFile {
                file_path: "app.py".to_string(),
                language: "python".to_string(),
                code: r#"
def sink_fn(c, q):
    c.execute(q)
def with_callback(cb, c, x):
    return cb(c, x)
def handle(request, cursor):
    uid = request.args["id"]
    with_callback(sink_fn, cursor, uid)
"#
                .to_string(),
            }],
        ),
        (
            "dto_field_boxing",
            vec![IntelSourceFile {
                file_path: "app.py".to_string(),
                language: "python".to_string(),
                code: r#"
def set_val(self, v):
    self.payload = v
def get_val(self):
    return self.payload
def handle(request, cursor, dto):
    uid = request.args["id"]
    dto.set_val(uid)
    cursor.execute(dto.get_val())
"#
                .to_string(),
            }],
        ),
        (
            "cross_file_split_and_dead_branch_wrong_sanitizer",
            vec![
                IntelSourceFile {
                    file_path: "dao.py".to_string(),
                    language: "python".to_string(),
                    code: r#"
def run_sql(cursor, sql_text):
    cursor.execute(sql_text)
"#
                    .to_string(),
                },
                IntelSourceFile {
                    file_path: "routes.py".to_string(),
                    language: "python".to_string(),
                    code: r#"
def handle(request, cursor, cond):
    uid = request.args["id"]
    if cond:
        uid = html_escape(uid)
    run_sql(cursor, uid)
"#
                    .to_string(),
                },
            ],
        ),
    ];

    for (label, files) in vuln_variants {
        let (res, _) = run_intel_snapshot(files, &no_cache_cfg);
        let cwes = detected_cwes(&res);
        assert!(
            cwes.contains("CWE89"),
            "metamorphic invariant broken on vulnerable variant '{}': got {:?}",
            label,
            cwes
        );
    }

    // Safe Python seed (CWE79 properly sanitized on all branches) across transforms
    let safe_variants: &[(&str, Vec<IntelSourceFile>)] = &[
        (
            "safe_seed",
            vec![IntelSourceFile {
                file_path: "safe.py".to_string(),
                language: "python".to_string(),
                code: r#"
def handle(request, response):
    uid = request.args["id"]
    clean = html_escape(uid)
    response.write(clean)
"#
                .to_string(),
            }],
        ),
        (
            "safe_alpha_and_helper",
            vec![IntelSourceFile {
                file_path: "safe.py".to_string(),
                language: "python".to_string(),
                code: r#"
def escape_it(x):
    return html_escape(x)
def handle_req(req, resp):
    raw_val = req.args["id"]
    sanitized = escape_it(raw_val)
    resp.write(sanitized)
"#
                .to_string(),
            }],
        ),
    ];

    for (label, files) in safe_variants {
        let (res, _) = run_intel_snapshot(files, &no_cache_cfg);
        let cwes = detected_cwes(&res);
        assert!(
            !cwes.contains("CWE79"),
            "metamorphic invariant broken on safe variant '{}': unexpected CWE79 in {:?}",
            label,
            cwes
        );
    }
}

// ─── 3. Incremental == Cold Replay + Rayon Determinism Harness ────────────────

#[test]
fn oracle_incremental_equals_cold_replay_and_rayon_determinism() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("cache.redb");
    let warm_cfg = default_on_config(Some(db_path), false);
    let cold_cfg = default_on_config(None, true);

    // Scripted multi-commit edit sequence over Java + Python project
    let commits: Vec<(&str, Vec<IntelSourceFile>)> = vec![
        (
            "commit_1_initial",
            vec![
                IntelSourceFile {
                    file_path: "Service.java".to_string(),
                    language: "java".to_string(),
                    code: r#"
interface UserRepo { String find(String q); }
class SafeRepo implements UserRepo { public String find(String q) { return "safe"; } }
class Service {
    void handle(HttpServletRequest request, Statement stmt) {
        String id = request.getParameter("id");
        stmt.executeQuery(id);
    }
}
"#
                    .to_string(),
                },
                IntelSourceFile {
                    file_path: "dao.py".to_string(),
                    language: "python".to_string(),
                    code: r#"
def exec_q(cursor, val):
    cursor.execute(val)
"#
                    .to_string(),
                },
                IntelSourceFile {
                    file_path: "api.py".to_string(),
                    language: "python".to_string(),
                    code: r#"
from dao import exec_q
def route(request, cursor):
    u = request.args["q"]
    exec_q(cursor, u)
"#
                    .to_string(),
                },
            ],
        ),
        (
            "commit_2_whitespace_comment_edit",
            vec![
                IntelSourceFile {
                    file_path: "Service.java".to_string(),
                    language: "java".to_string(),
                    code: r#"
interface UserRepo { String find(String q); }
class SafeRepo implements UserRepo { public String find(String q) { return "safe"; } }
class Service {
    void handle(HttpServletRequest request, Statement stmt) {
        // whitespace + comment edit only
        String id = request.getParameter("id");
        stmt.executeQuery(id);
    }
}
"#
                    .to_string(),
                },
                IntelSourceFile {
                    file_path: "dao.py".to_string(),
                    language: "python".to_string(),
                    code: r#"
def exec_q(cursor, val):
    cursor.execute(val)
"#
                    .to_string(),
                },
                IntelSourceFile {
                    file_path: "api.py".to_string(),
                    language: "python".to_string(),
                    code: r#"
from dao import exec_q
def route(request, cursor):
    u = request.args["q"]
    exec_q(cursor, u)
"#
                    .to_string(),
                },
            ],
        ),
        (
            "commit_3_early_cutoff_body_local_edit",
            vec![
                IntelSourceFile {
                    file_path: "Service.java".to_string(),
                    language: "java".to_string(),
                    code: r#"
interface UserRepo { String find(String q); }
class SafeRepo implements UserRepo { public String find(String q) { return "safe"; } }
class Service {
    void handle(HttpServletRequest request, Statement stmt) {
        String id = request.getParameter("id");
        stmt.executeQuery(id);
    }
}
"#
                    .to_string(),
                },
                IntelSourceFile {
                    file_path: "dao.py".to_string(),
                    language: "python".to_string(),
                    code: r#"
def exec_q(cursor, val):
    unused_tag = "constant_debug_marker"
    cursor.execute(val)
"#
                    .to_string(),
                },
                IntelSourceFile {
                    file_path: "api.py".to_string(),
                    language: "python".to_string(),
                    code: r#"
from dao import exec_q
def route(request, cursor):
    u = request.args["q"]
    exec_q(cursor, u)
"#
                    .to_string(),
                },
            ],
        ),
        (
            "commit_4_summary_changing_edit",
            vec![
                IntelSourceFile {
                    file_path: "Service.java".to_string(),
                    language: "java".to_string(),
                    code: r#"
interface UserRepo { String find(String q); }
class SafeRepo implements UserRepo { public String find(String q) { return "safe"; } }
class Service {
    void handle(HttpServletRequest request, Statement stmt) {
        String id = request.getParameter("id");
        stmt.executeQuery(id);
    }
}
"#
                    .to_string(),
                },
                IntelSourceFile {
                    file_path: "dao.py".to_string(),
                    language: "python".to_string(),
                    code: r#"
def exec_q(cursor, val):
    os.system(val)
"#
                    .to_string(),
                },
                IntelSourceFile {
                    file_path: "api.py".to_string(),
                    language: "python".to_string(),
                    code: r#"
from dao import exec_q
def route(request, cursor):
    u = request.args["q"]
    exec_q(cursor, u)
"#
                    .to_string(),
                },
            ],
        ),
        (
            "commit_5_hidden_dependency_subclass_and_import",
            vec![
                IntelSourceFile {
                    file_path: "Service.java".to_string(),
                    language: "java".to_string(),
                    code: r#"
interface UserRepo { String find(String q); }
class SafeRepo implements UserRepo { public String find(String q) { return "safe"; } }
class UnsafeRepo implements UserRepo { public String find(String q) { return q; } }
class Service {
    void handle(HttpServletRequest request, Statement stmt) {
        String id = request.getParameter("id");
        stmt.executeQuery(id);
    }
}
"#
                    .to_string(),
                },
                IntelSourceFile {
                    file_path: "dao.py".to_string(),
                    language: "python".to_string(),
                    code: r#"
def exec_q(cursor, val):
    os.system(val)
"#
                    .to_string(),
                },
                IntelSourceFile {
                    file_path: "api.py".to_string(),
                    language: "python".to_string(),
                    code: r#"
from dao_v2 import exec_q
def route(request, cursor):
    u = request.args["q"]
    exec_q(cursor, u)
"#
                    .to_string(),
                },
            ],
        ),
    ];

    let mut total_hits = 0usize;
    let mut total_misses = 0usize;
    let mut total_cutoffs = 0usize;
    let mut commit_matches = 0usize;

    for (label, files) in &commits {
        let t_warm = Instant::now();
        let (warm_res, warm_json) = run_intel_snapshot(files, &warm_cfg);
        let warm_ms = t_warm.elapsed().as_millis();

        let t_cold = Instant::now();
        let (_cold_res, cold_json) = run_intel_snapshot(files, &cold_cfg);
        let cold_ms = t_cold.elapsed().as_millis();

        assert_eq!(
            warm_json, cold_json,
            "incremental == cold mismatch at '{}'",
            label
        );
        commit_matches += 1;
        total_hits += warm_res.incremental_stats.cache_hits;
        total_misses += warm_res.incremental_stats.cache_misses;
        total_cutoffs += warm_res.incremental_stats.early_cutoffs;

        println!(
            "oracle_replay | {} | warm_ms={} cold_ms={} hits={} misses={} cutoffs={} env_inv={}",
            label,
            warm_ms,
            cold_ms,
            warm_res.incremental_stats.cache_hits,
            warm_res.incremental_stats.cache_misses,
            warm_res.incremental_stats.early_cutoffs,
            warm_res.incremental_stats.env_invalidations
        );
    }

    assert_eq!(commit_matches, commits.len());
    assert!(total_hits > 0, "expected cache hits across incremental edits");
    assert!(
        total_cutoffs > 0,
        "expected early cutoff on commit_3_early_cutoff_body_local_edit (misses={})",
        total_misses
    );

    // Multi-threaded (rayon) determinism check: 8 parallel cold runs must emit byte-identical JSON
    let target_files = &commits[0].1;
    let (_, baseline_json) = run_intel_snapshot(target_files, &cold_cfg);
    let parallel_jsons: Vec<String> = (0..8)
        .into_par_iter()
        .map(|_| {
            let (_, j) = run_intel_snapshot(target_files, &cold_cfg);
            j
        })
        .collect();
    for (i, pj) in parallel_jsons.iter().enumerate() {
        assert_eq!(
            pj, &baseline_json,
            "rayon parallel run {} diverged from single-thread baseline",
            i
        );
    }
}

// ─── 4. Phase 2A: Construct Recovery, Scope G, DTO Field Isolation & Safe Lookalikes ───

#[test]
fn oracle_phase2a_construct_recovery_and_safe_lookalikes() {
    let cold_cfg = default_on_config(None, true);

    // 4a. Java Stream with lambda identity -> MUST detect CWE89 with witness
    let java_stream = vec![IntelSourceFile {
        file_path: "StreamVuln.java".to_string(),
        language: "java".to_string(),
        code: r#"
class StreamVuln {
    void run(HttpServletRequest request, Statement stmt) throws Exception {
        String id = request.getParameter("id");
        String out = java.util.List.of(id).stream().map(x -> x).findFirst().orElse("");
        stmt.executeQuery(out);
    }
}
"#
        .to_string(),
    }];
    let (res, _) = run_intel_snapshot(&java_stream, &cold_cfg);
    assert!(
        res.findings
            .iter()
            .any(|f| f.cwe == "CWE89" && f.witness.as_ref().is_some_and(|w| !w.is_empty())),
        "expected java_stream CWE89 with witness: {:?}",
        res.findings
    );

    // 4b. Java Optional -> MUST detect CWE89
    let java_optional = vec![IntelSourceFile {
        file_path: "OptVuln.java".to_string(),
        language: "java".to_string(),
        code: r#"
class OptVuln {
    void run(HttpServletRequest request, Statement stmt) throws Exception {
        String id = request.getParameter("id");
        String v = Optional.ofNullable(id).map(x -> x).orElse("default");
        stmt.executeQuery(v);
    }
}
"#
        .to_string(),
    }];
    let (res, _) = run_intel_snapshot(&java_optional, &cold_cfg);
    assert!(
        res.findings.iter().any(|f| f.cwe == "CWE89"),
        "expected java_optional CWE89: {:?}",
        res.findings
    );

    // 4c. Cross-file DTO getter/setter with SAFE sibling field isolation
    let java_dto_sibling = vec![
        IntelSourceFile {
            file_path: "UserDto.java".to_string(),
            language: "java".to_string(),
            code: r#"
class UserDto {
    private String name;
    private String role;
    void setName(String n) { this.name = n; }
    void setRole(String r) { this.role = r; }
    String getName() { return this.name; }
    String getRole() { return this.role; }
}
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "DtoCtrl.java".to_string(),
            language: "java".to_string(),
            code: r#"
class DtoCtrl {
    void run(HttpServletRequest request, Statement stmt) throws Exception {
        String id = request.getParameter("id");
        UserDto dto = new UserDto();
        dto.setName(id);
        dto.setRole("guest");
        stmt.executeQuery(dto.getRole());
        stmt.executeQuery(dto.getName());
    }
}
"#
            .to_string(),
        },
    ];
    let (res, _) = run_intel_snapshot(&java_dto_sibling, &cold_cfg);
    assert!(
        res.findings
            .iter()
            .any(|f| f.file_path == "DtoCtrl.java" && f.line_number == 9 && f.cwe == "CWE89"),
        "expected tainted dto.getName() on line 9: {:?}",
        res.findings
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.file_path == "DtoCtrl.java" && f.line_number == 8),
        "unexpected FP on clean sibling dto.getRole() line 8: {:?}",
        res.findings
    );

    // 4d. Python comprehension -> MUST detect CWE89
    let py_comp = vec![IntelSourceFile {
        file_path: "comp_vuln.py".to_string(),
        language: "python".to_string(),
        code: r#"
def handle(request, cursor):
    uid = request.args["id"]
    items = [x for x in [uid]]
    cursor.execute(items[0])
"#
        .to_string(),
    }];
    let (res, _) = run_intel_snapshot(&py_comp, &cold_cfg);
    assert!(
        res.findings.iter().any(|f| f.cwe == "CWE89"),
        "expected py_comp CWE89: {:?}",
        res.findings
    );

    // 4e. Safe lookalikes -> ZERO false positives
    let safe_cases: Vec<(&str, Vec<IntelSourceFile>)> = vec![
        (
            "safe_stream_const_lambda",
            vec![IntelSourceFile {
                file_path: "SafeStream.java".to_string(),
                language: "java".to_string(),
                code: r#"
class SafeStream {
    void run(HttpServletRequest request, Statement stmt) throws Exception {
        String id = request.getParameter("id");
        String out = java.util.List.of(id).stream().map(x -> "const").findFirst().orElse("safe");
        stmt.executeQuery(out);
    }
}
"#
                .to_string(),
            }],
        ),
        (
            "safe_optional_const",
            vec![IntelSourceFile {
                file_path: "SafeOpt.java".to_string(),
                language: "java".to_string(),
                code: r#"
class SafeOpt {
    void run(HttpServletRequest request, Statement stmt) throws Exception {
        String out = Optional.of("const").map(x -> x).orElse("safe");
        stmt.executeQuery(out);
    }
}
"#
                .to_string(),
            }],
        ),
        (
            "safe_comp_const",
            vec![IntelSourceFile {
                file_path: "safe_comp.py".to_string(),
                language: "python".to_string(),
                code: r#"
def handle(request, cursor):
    uid = request.args["id"]
    items = ["const" for x in [uid]]
    cursor.execute(items[0])
"#
                .to_string(),
            }],
        ),
        (
            "safe_tier1_sibling_field",
            vec![IntelSourceFile {
                file_path: "SafeField.java".to_string(),
                language: "java".to_string(),
                code: r#"
class SafeField {
    void run(HttpServletRequest request, Statement stmt) throws Exception {
        String id = request.getParameter("id");
        Box obj = new Box();
        obj.tainted = id;
        obj.safe = "constant_literal";
        stmt.executeQuery(obj.safe);
    }
}
"#
                .to_string(),
            }],
        ),
    ];

    for (label, files) in safe_cases {
        let (res, _) = run_intel_snapshot(&files, &cold_cfg);
        assert!(
            res.findings.is_empty(),
            "safe lookalike '{}' produced unexpected FP: {:?}",
            label,
            res.findings
        );
    }

    // 4f. Aliased mutation mode + Tier1 budget exceeded gap check
    let aliased_case = vec![IntelSourceFile {
        file_path: "aliased.py".to_string(),
        language: "python".to_string(),
        code: r#"
def handle(request, cursor):
    uid = request.args["id"]
    box = {}
    mutate_box(box, uid)
    cursor.execute(box)
"#
        .to_string(),
    }];
    let mut aliased_cfg = default_on_config(None, true);
    aliased_cfg.mutation_mode = tf_summary::MutationMode::Aliased;
    let (res_aliased, _) = run_intel_snapshot(&aliased_case, &aliased_cfg);
    assert!(
        res_aliased.findings.iter().any(|f| f.cwe == "CWE89"),
        "expected CWE89 under --mutation-mode=aliased: {:?}",
        res_aliased.findings
    );

    let mut zero_budget_cfg = default_on_config(None, true);
    zero_budget_cfg.tier1_budget = 0;
    let (res_budget, _) = run_intel_snapshot(&java_dto_sibling, &zero_budget_cfg);
    assert!(
        res_budget
            .gap_ledger
            .records()
            .iter()
            .any(|r| r.kind == tf_gaps::GapKind::BudgetExceeded),
        "expected BudgetExceeded gap when tier1_budget=0"
    );
}

// ─── 5. Phase 2B: Tier 2 Sanitizer Bypass Witnessing & Proven Must-Kill Gate ───

#[test]
fn oracle_phase2b_sanitizer_bypass_and_proven_must_kill() {
    let cold_cfg = default_on_config(None, true);

    // (a) Unanchored regex bypass (`re.match(r"[a-z0-9]+", uid)` allows trailing SQL payload)
    let unanchored_regex = vec![IntelSourceFile {
        file_path: "unanchored.py".to_string(),
        language: "python".to_string(),
        code: r#"
def route(request, cursor):
    uid = request.args["id"]
    if re.match(r"[a-z0-9]+", uid):
        cursor.execute(uid)
"#
        .to_string(),
    }];
    let (res_a, _) = run_intel_snapshot(&unanchored_regex, &cold_cfg);
    assert!(
        res_a.findings.iter().any(|f| {
            f.cwe == "CWE89"
                && f.witness
                    .as_ref()
                    .is_some_and(|w| w.iter().any(|s| s.contains("unanchored")))
        }),
        "expected CWE89 with unanchored regex bypass witness: {:?}",
        res_a.findings
    );

    // (b) Incomplete / non-recursive `.replace(...)` bypass (`'....//' -> '../'` and missing `"`)
    let replace_sqli = vec![IntelSourceFile {
        file_path: "replace_sqli.py".to_string(),
        language: "python".to_string(),
        code: r#"
def route(request, cursor):
    uid = request.args["id"]
    clean = uid.replace("'", "")
    cursor.execute(clean)
"#
        .to_string(),
    }];
    let (res_b1, _) = run_intel_snapshot(&replace_sqli, &cold_cfg);
    assert!(
        res_b1.findings.iter().any(|f| {
            f.cwe == "CWE89"
                && f.witness
                    .as_ref()
                    .is_some_and(|w| w.iter().any(|s| s.contains("Incomplete sanitization")))
        }),
        "expected CWE89 with incomplete replace bypass witness: {:?}",
        res_b1.findings
    );

    let replace_path = vec![IntelSourceFile {
        file_path: "replace_path.py".to_string(),
        language: "python".to_string(),
        code: r#"
def load_file(request):
    p = request.args["file"]
    clean = p.replace("../", "")
    return open(clean)
"#
        .to_string(),
    }];
    let (res_b2, _) = run_intel_snapshot(&replace_path, &cold_cfg);
    assert!(
        res_b2.findings.iter().any(|f| {
            f.cwe == "CWE22"
                && f.witness
                    .as_ref()
                    .is_some_and(|w| w.iter().any(|s| s.contains("non-recursive")))
        }),
        "expected CWE22 with non-recursive '../' bypass witness: {:?}",
        res_b2.findings
    );

    // (c) Wrong-context sanitizer (`html.escape` before SQLi -> only clears CWE79, CWE89 active)
    let wrong_ctx = vec![IntelSourceFile {
        file_path: "wrong_ctx.py".to_string(),
        language: "python".to_string(),
        code: r#"
def route(request, cursor, response):
    uid = request.args["id"]
    safe_html = html.escape(uid)
    response.write(safe_html)
    cursor.execute(safe_html)
"#
        .to_string(),
    }];
    let (res_c, _) = run_intel_snapshot(&wrong_ctx, &cold_cfg);
    assert!(
        !res_c.findings.iter().any(|f| f.cwe == "CWE79"),
        "html.escape must clear CWE79 XSS: {:?}",
        res_c.findings
    );
    assert!(
        res_c.findings.iter().any(|f| {
            f.cwe == "CWE89"
                && f.witness
                    .as_ref()
                    .is_some_and(|w| w.iter().any(|s| s.contains("CWE79")))
        }),
        "expected CWE89 with wrong-context witness citing CWE79: {:?}",
        res_c.findings
    );

    // (d) Genuinely safe numeric cast + strictly anchored fullmatch regex + constant allowlist
    let safe_guards = vec![
        (
            "safe_int_cast",
            vec![IntelSourceFile {
                file_path: "safe_int.py".to_string(),
                language: "python".to_string(),
                code: r#"
def route(request, cursor):
    uid = int(request.args["id"])
    cursor.execute(uid)
"#
                .to_string(),
            }],
        ),
        (
            "safe_fullmatch_regex",
            vec![IntelSourceFile {
                file_path: "safe_regex.py".to_string(),
                language: "python".to_string(),
                code: r#"
def route(request, cursor):
    uid = request.args["id"]
    if re.fullmatch(r"^[a-zA-Z0-9_-]+$", uid):
        cursor.execute(uid)
"#
                .to_string(),
            }],
        ),
        (
            "safe_constant_allowlist",
            vec![IntelSourceFile {
                file_path: "safe_allowlist.py".to_string(),
                language: "python".to_string(),
                code: r#"
def route(request, cursor):
    sort_dir = request.args["dir"]
    if sort_dir in ("asc", "desc"):
        cursor.execute(sort_dir)
"#
                .to_string(),
            }],
        ),
    ];

    for (label, files) in safe_guards {
        let (res, _) = run_intel_snapshot(&files, &cold_cfg);
        assert!(
            res.findings.is_empty(),
            "Proven guard '{}' should yield 0 findings, got {:?}",
            label,
            res.findings
        );
    }
}

// ─── 6. Synthetic Multi-File Scale Generator & Incremental Parity Benchmarks ──

fn generate_synthetic_repo(total_functions: usize, mutate_body_idx: Option<usize>, mutate_summary_idx: Option<usize>) -> Vec<IntelSourceFile> {
    // 2 functions per file (1 helper + 1 endpoint/handler), split cleanly 50/50 Java & Python
    let num_modules = total_functions / 2;
    let mut files = Vec::with_capacity(num_modules);
    for m in 0..num_modules {
        if m % 2 == 0 {
            let helper_body = if mutate_summary_idx == Some(m) {
                "os.system(v)"
            } else if mutate_body_idx == Some(m) {
                "unused_marker = \"noop\"\n    cursor.execute(v)"
            } else {
                "cursor.execute(v)"
            };
            let sink_block = if m % 10 == 0 {
                format!(
                    r#"def helper_{m}(cursor, v):
    {helper_body}
def route_{m}(request, cursor):
    uid = request.args["id"]
    helper_{m}(cursor, uid)
"#
                )
            } else {
                format!(
                    r#"def helper_{m}(v):
    {body}
def route_{m}(v):
    return helper_{m}(v)
"#,
                    body = if mutate_body_idx == Some(m) {
                        "unused_marker = \"noop\"\n    return v"
                    } else if mutate_summary_idx == Some(m) {
                        "return \"constant_safe\""
                    } else {
                        "return v"
                    }
                )
            };
            files.push(IntelSourceFile {
                file_path: format!("py_mod_{:04}.py", m),
                language: "python".to_string(),
                code: sink_block,
            });
        } else {
            let java_code = if m % 10 == 1 {
                format!(
                    r#"class JavaSvc{m} {{
    String pass{m}(String v) {{ {pass_body} }}
    void handle{m}(HttpServletRequest request, Statement stmt) {{
        String id = request.getParameter("id");
        stmt.executeQuery(pass{m}(id));
    }}
}}"#,
                    pass_body = if mutate_body_idx == Some(m) {
                        "String noop = \"dbg\"; return v;"
                    } else if mutate_summary_idx == Some(m) {
                        "return \"const\";"
                    } else {
                        "return v;"
                    }
                )
            } else {
                format!(
                    r#"class JavaUtil{m} {{
    String id{m}(String x) {{ {body} }}
    String wrap{m}(String y) {{ return id{m}(y); }}
}}"#,
                    body = if mutate_body_idx == Some(m) {
                        "String noop = \"dbg\"; return x;"
                    } else if mutate_summary_idx == Some(m) {
                        "return \"const\";"
                    } else {
                        "return x;"
                    }
                )
            };
            files.push(IntelSourceFile {
                file_path: format!("JavaSvc{:04}.java", m),
                language: "java".to_string(),
                code: java_code,
            });
        }
    }
    files
}

fn run_scale_suite(total_functions: usize, label: &str) {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("cache.redb");
    let warm_cfg = default_on_config(Some(db_path), false);
    let cold_cfg = default_on_config(None, true);

    // 1. Cold scan
    let repo_v1 = generate_synthetic_repo(total_functions, None, None);
    let t_cold = Instant::now();
    let (cold_res, cold_json) = run_intel_snapshot(&repo_v1, &warm_cfg);
    let cold_ms = t_cold.elapsed().as_millis();
    let total_units = cold_res.stats.functions_analyzed;
    assert!(total_units >= total_functions);
    assert_eq!(cold_res.stats.write_tx_count, 1);

    // 2. Warm 0-edit scan (must do 0 write tx, 100% cache hit)
    let t_warm0 = Instant::now();
    let (warm0_res, warm0_json) = run_intel_snapshot(&repo_v1, &warm_cfg);
    let warm0_ms = t_warm0.elapsed().as_millis();
    assert_eq!(warm0_res.stats.cache_hit_rate, 1.0);
    assert_eq!(warm0_res.stats.functions_analyzed, 0);
    assert_eq!(warm0_res.stats.functions_reused, total_units);
    assert_eq!(warm0_res.stats.write_tx_count, 0);
    assert_eq!(warm0_json, cold_json);

    // 3. Warm 1-function early-cutoff body edit (module 2: helper_2)
    let repo_cutoff = generate_synthetic_repo(total_functions, Some(2), None);
    let t_cutoff = Instant::now();
    let (cutoff_res, cutoff_warm_json) = run_intel_snapshot(&repo_cutoff, &warm_cfg);
    let cutoff_ms = t_cutoff.elapsed().as_millis();
    assert!(
        cutoff_res.incremental_stats.early_cutoffs >= 1,
        "expected >=1 early cutoff on body-local edit"
    );
    let (_, cutoff_cold_json) = run_intel_snapshot(&repo_cutoff, &cold_cfg);
    assert_eq!(cutoff_warm_json, cutoff_cold_json);

    // 4. Warm 1-function summary-changing edit (module 0: helper_0 sink change)
    let repo_sumchg = generate_synthetic_repo(total_functions, None, Some(0));
    let t_sum = Instant::now();
    let (sum_res, sum_warm_json) = run_intel_snapshot(&repo_sumchg, &warm_cfg);
    let sum_ms = t_sum.elapsed().as_millis();
    let (_, sum_cold_json) = run_intel_snapshot(&repo_sumchg, &cold_cfg);
    assert_eq!(
        sum_warm_json, sum_cold_json,
        "incremental != cold after summary-changing edit on {label}"
    );

    println!(
        "scale_benchmark | {} (units={}, named_fns={}) | cold_ms={} warm0_ms={} (hit=100%, write_tx={}) cutoff_ms={} (dirty={}, cutoffs={}) sum_chg_ms={} (dirty={}) logical_bytes={} store_bytes={} incremental==cold: 100%",
        label,
        total_units,
        total_functions,
        cold_ms,
        warm0_ms,
        warm0_res.stats.write_tx_count,
        cutoff_ms,
        cutoff_res.stats.dirty_cone_size,
        cutoff_res.incremental_stats.early_cutoffs,
        sum_ms,
        sum_res.stats.dirty_cone_size,
        sum_res.stats.logical_bytes,
        sum_res.stats.store_bytes,
    );
}

#[test]
fn oracle_scale_250_functions_fast_gate() {
    run_scale_suite(250, "fast_250");
}

#[test]
#[ignore]
fn oracle_scale_1000_functions_release_benchmark() {
    run_scale_suite(1000, "release_1000");

    // Also measure persistent-store hot in-memory session latency (same path used by `taintflow-cli daemon`)
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("daemon_bench.redb");
    let store = tf_intel::RedbSummaryStore::open_or_recover(&db_path).expect("open store");
    let cfg = default_on_config(Some(db_path), false);
    let repo_v1 = generate_synthetic_repo(1000, None, None);

    let t_init = Instant::now();
    let r_init = tf_intel::run_intelligence_pass_with_store(&repo_v1, &[], None, &cfg, Some(&store));
    let init_ms = t_init.elapsed().as_millis();

    let t_hot0 = Instant::now();
    let r_hot0 = tf_intel::run_intelligence_pass_with_store(&repo_v1, &[], None, &cfg, Some(&store));
    let hot0_ms = t_hot0.elapsed().as_millis();
    assert_eq!(r_hot0.stats.cache_hit_rate, 1.0);
    assert_eq!(r_hot0.stats.write_tx_count, 0);

    let repo_cutoff = generate_synthetic_repo(1000, Some(2), None);
    let t_cut = Instant::now();
    let r_cut =
        tf_intel::run_intelligence_pass_with_store(&repo_cutoff, &[], None, &cfg, Some(&store));
    let hot_cut_ms = t_cut.elapsed().as_millis();
    assert!(r_cut.incremental_stats.early_cutoffs >= 1);

    println!(
        "daemon_resident_benchmark | release_1000 | cold_ms={} (fns={}) hot_0edit_ms={} (write_tx={}) hot_early_cutoff_ms={}",
        init_ms, r_init.stats.functions_analyzed, hot0_ms, r_hot0.stats.write_tx_count, hot_cut_ms
    );
}
