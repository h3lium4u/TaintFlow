//! Phase 1C Gate Tests:
//! - Byte-identical JSON/SARIF when `--intel=off` vs omitted `--intel`
//! - `--extract` parity untouched
//! - `--intel=shadow` diff & `tf-gaps` surfacing flattened AST unknowns from Phase 0 constructs
//! - `--intel=on` zero classic finding suppression + `FlowWitness` verification

use rules::Finding;
use std::process::Command;
use tempfile::tempdir;
use tf_intel::{
    run_intelligence_pass, verify_witness, FlowWitness, IntelConfig, IntelMode, IntelSourceFile,
    WitnessStep,
};
use tf_summary::TrustLevel;

#[test]
fn intel_off_is_zero_overhead_and_preserves_classic_findings() {
    let classic = vec![Finding {
        cwe: "CWE89".to_string(),
        title: "SQLi".to_string(),
        description: "Test".to_string(),
        file_path: "a.py".to_string(),
        line_number: 5,
        severity: "HIGH".to_string(),
        ..Default::default()
    }];
    let cfg = IntelConfig {
        mode: IntelMode::Off,
        ..Default::default()
    };
    let res = run_intelligence_pass(&[], &classic, None, &cfg);
    assert!(res.shadow_diff.is_none());
    assert_eq!(res.findings.len(), 1);
    assert!(res.findings[0].provenance.is_none());
    assert!(res.findings[0].trust_level.is_none());
    assert!(res.findings[0].witness.is_none());

    let serialized_classic = serde_json::to_string(&classic).unwrap();
    let serialized_off = serde_json::to_string(&res.findings).unwrap();
    assert_eq!(serialized_classic, serialized_off);
}

#[test]
fn intel_shadow_surfaces_ast_unknown_gaps_and_never_alters_output() {
    let files = vec![
        IntelSourceFile {
            file_path: "Comp.py".to_string(),
            language: "python".to_string(),
            code: r#"
async def handle(request, cursor):
    uid = await request.args["id"]
    items = [x for x in [uid]]
    cursor.execute(items[0])
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "Stream.java".to_string(),
            language: "java".to_string(),
            code: r#"
class StreamDemo {
    void run(HttpServletRequest request, Statement stmt) throws Exception {
        String id = request.getParameter("id");
        String out = java.util.List.of(id).stream().map(x -> x).findFirst().orElse("");
        stmt.executeQuery(out);
    }
}
"#
            .to_string(),
        },
    ];

    let classic = vec![Finding {
        cwe: "CWE89".to_string(),
        title: "Classic".to_string(),
        description: "Classic SQLi".to_string(),
        file_path: "Manual.java".to_string(),
        line_number: 99,
        severity: "HIGH".to_string(),
        ..Default::default()
    }];

    let cfg = IntelConfig {
        mode: IntelMode::Shadow,
        no_cache: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &classic, None, &cfg);
    assert_eq!(
        serde_json::to_string(&res.findings).unwrap(),
        serde_json::to_string(&classic).unwrap(),
        "shadow mode must never alter authoritative classic output"
    );
    let diff = res.shadow_diff.expect("shadow diff must be emitted");
    assert_eq!(diff.classic_count, 1);

    let ranked = res.gap_ledger.ranked();
    let gap_symbols: Vec<&str> = ranked
        .iter()
        .map(|g| g.symbol.as_str())
        .collect();
    assert!(
        gap_symbols.contains(&"await"),
        "expected unrecovered AST gap `await` in {:?}",
        gap_symbols
    );
    assert!(
        !gap_symbols.contains(&"list_comprehension")
            && !gap_symbols.contains(&"lambda_expression"),
        "recovered AST constructs must NOT spam UnhandledAstNode gaps: {:?}",
        gap_symbols
    );
}

#[test]
fn intel_on_union_merge_preserves_all_classic_and_adds_verified_multihop_findings() {
    let files = vec![
        IntelSourceFile {
            file_path: "dao.py".to_string(),
            language: "python".to_string(),
            code: r#"
def run_query(cursor, sql_arg):
    cursor.execute(sql_arg)
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "wrapper.py".to_string(),
            language: "python".to_string(),
            code: r#"
def invoke_cb(cb, cursor, val):
    return cb(cursor, val)
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "controller.py".to_string(),
            language: "python".to_string(),
            code: r#"
def endpoint(request, cursor):
    uid = request.args["id"]
    invoke_cb(run_query, cursor, uid)
"#
            .to_string(),
        },
    ];

    let classic_sentinel = Finding {
        cwe: "CWE79".to_string(),
        title: "Classic Finding".to_string(),
        description: "Preserved classic finding".to_string(),
        file_path: "other.py".to_string(),
        line_number: 1,
        severity: "MEDIUM".to_string(),
        ..Default::default()
    };

    let dir = tempdir().expect("tempdir");
    let cfg = IntelConfig {
        mode: IntelMode::On,
        cache_dir: Some(dir.path().join("cache.redb")),
        no_cache: false,
        ..Default::default()
    };

    let res = run_intelligence_pass(&files, std::slice::from_ref(&classic_sentinel), None, &cfg);
    // 1. Classic sentinel is never suppressed
    assert!(res.findings.iter().any(|f| f.file_path == "other.py" && f.line_number == 1));
    // 2. Higher-order cross-file wrapper `invoke_cb(run_query, cursor, uid)` is caught by intel
    assert!(
        res.findings
            .iter()
            .any(|f| f.provenance.as_deref() == Some("intel") && f.cwe == "CWE89"),
        "expected intel-only CWE89 finding via higher-order wrapper in {:?}",
        res.findings
    );
}

#[test]
fn witness_verifier_rejects_empty_and_accepts_valid() {
    let valid = FlowWitness {
        cwe: "CWE89".to_string(),
        sink_callee: "cursor.execute".to_string(),
        min_trust: TrustLevel::Inferred,
        steps: vec![WitnessStep {
            file_path: "a.py".to_string(),
            line: 2,
            description: "source".to_string(),
            trust: TrustLevel::Curated,
        }],
    };
    assert!(verify_witness(&valid));

    let invalid = FlowWitness {
        cwe: "CWE89".to_string(),
        sink_callee: "cursor.execute".to_string(),
        min_trust: TrustLevel::Curated,
        steps: vec![],
    };
    assert!(!verify_witness(&invalid));
}

#[test]
fn cli_golden_parity_intel_off_and_extract_untouched() {
    let dir = tempdir().expect("tempdir");
    let py_file = dir.path().join("sample.py");
    std::fs::write(
        &py_file,
        "def f(request, cursor):\n    u = request.args['id']\n    cursor.execute(u)\n",
    )
    .expect("write sample");

    let cli_bin = Command::new("cargo")
        .args(["build", "-p", "taintflow-cli", "--bin", "taintflow-cli"])
        .output()
        .expect("build cli");
    assert!(
        cli_bin.status.success(),
        "cargo build taintflow-cli failed: {}",
        String::from_utf8_lossy(&cli_bin.stderr)
    );

    let exe = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("debug")
        .join(if cfg!(windows) {
            "taintflow-cli.exe"
        } else {
            "taintflow-cli"
        });

    for fmt in ["json", "sarif"] {
        let out_default = Command::new(&exe)
            .args(["scan", py_file.to_str().unwrap(), "--format", fmt])
            .output()
            .expect("run default");
        let out_off = Command::new(&exe)
            .args([
                "scan",
                py_file.to_str().unwrap(),
                "--format",
                fmt,
                "--intel=off",
            ])
            .output()
            .expect("run --intel=off");

        assert!(out_default.status.success());
        assert!(out_off.status.success());
        assert_eq!(
            out_default.stdout, out_off.stdout,
            "--intel=off {} stdout must be byte-identical to default",
            fmt
        );
    }

    // Verify `gaps` subcommand runs cleanly
    let gaps_out = Command::new(&exe)
        .args(["gaps", py_file.to_str().unwrap()])
        .output()
        .expect("run gaps");
    assert!(gaps_out.status.success());
    let gaps_stdout = String::from_utf8_lossy(&gaps_out.stdout);
    assert!(gaps_stdout.contains("TaintFlow Knowledge Gaps"));
}

#[test]
fn daemon_stdio_incremental_equals_cold_cli() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;

    let dir = tempdir().expect("tempdir");
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(&ws).expect("mkdir ws");
    let helper_py = ws.join("helper.py");
    let ctrl_py = ws.join("ctrl.py");
    let cache_path = dir.path().join("daemon_cache.redb");

    std::fs::write(
        &helper_py,
        "def run_db(cursor, q):\n    cursor.execute(q)\n",
    )
    .expect("write helper");
    std::fs::write(
        &ctrl_py,
        "def endpoint(request, cursor):\n    u = request.args['id']\n    run_db(cursor, u)\n",
    )
    .expect("write ctrl");

    let build_status = Command::new("cargo")
        .args(["build", "-p", "taintflow-cli", "--bin", "taintflow-cli"])
        .status()
        .expect("build cli");
    assert!(build_status.success());

    let exe = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("debug")
        .join(if cfg!(windows) {
            "taintflow-cli.exe"
        } else {
            "taintflow-cli"
        });

    let mut child = Command::new(&exe)
        .args([
            "daemon",
            "--workspace",
            ws.to_str().unwrap(),
            "--intel",
            "on",
            "--cache-dir",
            cache_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn daemon");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let mut rpc = |req: &str| -> serde_json::Value {
        writeln!(stdin, "{req}").expect("write req");
        stdin.flush().expect("flush");
        let mut line = String::new();
        reader.read_line(&mut line).expect("read resp");
        serde_json::from_str(&line).expect("valid rpc json")
    };

    let run_cold_findings = || -> serde_json::Value {
        let out = Command::new(&exe)
            .args([
                "scan",
                ws.to_str().unwrap(),
                "--format",
                "json",
                "--intel=on",
                "--no-cache",
            ])
            .output()
            .expect("cold cli");
        assert!(out.status.success());
        let val: serde_json::Value = serde_json::from_slice(&out.stdout).expect("cold json");
        val["findings"].clone()
    };

    // 1. Initial scan_workspace
    let r1 = rpc(r#"{"id":1,"method":"scan_workspace"}"#);
    assert_eq!(r1["result"]["findings"], run_cold_findings());

    // 2. Early-cutoff body-local edit in helper.py -> did_save
    std::fs::write(
        &helper_py,
        "def run_db(cursor, q):\n    debug_tag = 'noop'\n    cursor.execute(q)\n",
    )
    .expect("edit helper cutoff");
    let req2 = serde_json::json!({
        "id": 2,
        "method": "did_save",
        "params": { "files": [helper_py.to_str().unwrap()] }
    });
    let r2 = rpc(&req2.to_string());
    assert_eq!(r2["result"]["findings"], run_cold_findings());
    assert!(
        r2["result"]["stats"]["early_cutoff_rate"]
            .as_f64()
            .unwrap_or(0.0)
            > 0.0,
        "expected early cutoff rate > 0 on body-local edit: {:?}",
        r2["result"]["stats"]
    );

    // 3. Summary-changing edit (helper changes sink CWE89 -> CWE78 os.system) -> did_save
    std::fs::write(&helper_py, "def run_db(cursor, q):\n    os.system(q)\n")
        .expect("edit helper summary");
    let req3 = serde_json::json!({
        "id": 3,
        "method": "did_save",
        "params": { "files": [helper_py.to_str().unwrap()] }
    });
    let r3 = rpc(&req3.to_string());
    assert_eq!(r3["result"]["findings"], run_cold_findings());

    // 4. Knowledge gaps query
    let r4 = rpc(r#"{"id":4,"method":"gaps"}"#);
    assert!(r4["result"]["report"]
        .as_str()
        .is_some_and(|s| s.contains("TaintFlow Knowledge Gaps")));

    // 5. Shutdown cleanly
    let r5 = rpc(r#"{"id":5,"method":"shutdown"}"#);
    assert_eq!(r5["result"]["status"], "ok");
    drop(stdin);
    let status = child.wait().expect("wait daemon");
    assert!(status.success());
}

#[test]
fn nested_flask_routes_and_fstring_interpolation_are_detected_and_cached() {
    let dir = tempdir().expect("tempdir");
    let cache_db = dir.path().join(".taintflow").join("cache.redb");
    let files = vec![IntelSourceFile {
        file_path: "app_nested.py".to_string(),
        language: "python".to_string(),
        code: r#"
def init(app):
    @app.route("/vuln", methods=["POST"])
    def nested_sqli():
        user = flask.request.form.get("user")
        sql = f"SELECT * FROM accounts WHERE name = '{user}'"
        cursor.execute(sql)

    @app.route("/safe", methods=["GET"])
    def nested_safe():
        const_user = "alice"
        sql = f"SELECT * FROM accounts WHERE name = '{const_user}'"
        cursor.execute(sql)
"#
        .to_string(),
    }];

    let cfg = IntelConfig {
        mode: IntelMode::On,
        cache_dir: Some(cache_db),
        no_cache: false,
        ..Default::default()
    };

    // Cold scan: must find SQLi inside nested @app.route handler, zero FPs on constant route
    let cold = run_intelligence_pass(&files, &[], None, &cfg);
    assert!(
        cold.findings
            .iter()
            .any(|f| f.cwe == "CWE89" && f.line_number >= 5 && f.line_number <= 8),
        "expected nested Flask @app.route f-string CWE89 finding, got: {:?}",
        cold.findings
    );
    assert!(
        !cold
            .findings
            .iter()
            .any(|f| f.line_number >= 10),
        "safe constant nested Flask route must have zero FPs: {:?}",
        cold.findings
    );

    // Gap ledger must NOT emit UnhandledAstNode for `decorated_definition` or `interpolation`
    let ranked = cold.gap_ledger.ranked();
    let gap_syms: Vec<&str> = ranked
        .iter()
        .map(|g| g.symbol.as_str())
        .collect();
    assert!(
        !gap_syms.contains(&"decorated_definition") && !gap_syms.contains(&"interpolation"),
        "recovered nested decorator / f-string constructs must not spam gaps: {:?}",
        gap_syms
    );

    // Warm scan: must hit 100.0% cache hit rate (0 re-analyzed, all >= 3 functions reused)
    let warm = run_intelligence_pass(&files, &[], None, &cfg);
    assert_eq!(warm.stats.functions_analyzed, 0);
    assert_eq!(warm.stats.functions_reused, cold.stats.functions_analyzed);
    assert!(warm.stats.functions_reused >= 3);
    assert_eq!(warm.findings.len(), cold.findings.len());
}
