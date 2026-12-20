//! Phase 1C Gate Tests:
//! - Always-on Intel mode by default (`IntelMode::On`), byte-identical JSON/SARIF when omitted vs `--intel=on`
//! - `--intel=off` is rejected cleanly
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
fn intel_default_is_on_and_preserves_classic_findings() {
    let classic = vec![Finding {
        cwe: "CWE89".to_string(),
        title: "SQLi".to_string(),
        description: "Test".to_string(),
        file_path: "a.py".to_string(),
        line_number: 5,
        severity: "HIGH".to_string(),
        ..Default::default()
    }];
    let cfg = IntelConfig::default();
    assert_eq!(cfg.mode, IntelMode::On);
    assert!(IntelMode::parse("off").is_none());
    let res = run_intelligence_pass(&[], &classic, None, &cfg);
    assert!(res.shadow_diff.is_none());
    assert_eq!(res.findings.len(), 1);
    assert_eq!(res.findings[0].cwe, "CWE89");
    assert_eq!(res.stats.intel_mode, "on");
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
        let out_on = Command::new(&exe)
            .args([
                "scan",
                py_file.to_str().unwrap(),
                "--format",
                fmt,
                "--intel=on",
            ])
            .output()
            .expect("run --intel=on");

        assert!(out_default.status.success());
        assert!(out_on.status.success());
        assert_eq!(
            out_default.stdout, out_on.stdout,
            "default {} stdout must be byte-identical to --intel=on",
            fmt
        );
    }

    let out_off = Command::new(&exe)
        .args(["scan", py_file.to_str().unwrap(), "--intel=off"])
        .output()
        .expect("run --intel=off");
    assert!(!out_off.status.success(), "--intel=off must be rejected");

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

#[test]
fn intel_on_detects_multihop_flask_response_xss_and_sensitive_logging_with_safe_controls() {
    let files = vec![
        IntelSourceFile {
            file_path: "helpers.py".to_string(),
            language: "python".to_string(),
            code: r#"
from flask import Response
import logging

def render_card(body):
    return Response("<div>" + body + "</div>", mimetype="text/html")

def audit_login(cred):
    logging.warning("Audit login credential: %s", cred)
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "routes.py".to_string(),
            language: "python".to_string(),
            code: r#"
import html, json, logging
from flask import request, Response
from helpers import render_card, audit_login

def vuln_xss_wrapper():
    name = request.args.get("name")
    return render_card(name)

def vuln_log_wrapper():
    pw = request.args.get("password")
    audit_login(pw)

def safe_json_response():
    name = request.args.get("name")
    return Response(json.dumps({"name": name}), mimetype="application/json")

def safe_escaped_response():
    name = html.escape(request.args.get("name"))
    return Response("<h1>" + name + "</h1>", mimetype="text/html")

def safe_ordinary_log():
    uid = request.args.get("user_id")
    logging.info("User ID: %s", uid)
"#
            .to_string(),
        },
    ];

    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);
    assert!(
        res.findings.iter().any(|f| f.cwe == "CWE79" && f.file_path == "routes.py" && f.line_number <= 9),
        "expected multi-hop CWE79 Response XSS in routes.py: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.cwe == "CWE532" && f.file_path == "routes.py" && f.line_number >= 10 && f.line_number <= 14),
        "expected multi-hop CWE532 sensitive logging in routes.py: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "routes.py" && f.line_number >= 15),
        "safe JSON, escaped HTML, and ordinary logging must have 0 FPs: {:?}",
        res.findings
    );
}

#[test]
fn intel_on_detects_unseen_boundary_owasp_2025_and_agentic_twins() {
    let files = vec![
        IntelSourceFile {
            file_path: "service_py.py".to_string(),
            language: "python".to_string(),
            code: r#"
import ipaddress, json, os, re, socket, subprocess
from pathlib import Path
from urllib.parse import urlparse
import requests, yaml

BASE_DIR = Path("/srv/tenant_data").resolve()
TRUSTED_HOSTS = {"api.partner.example"}

class StorageGateway:
    def _clean(self, raw):
        return raw.replace("../", "").strip()

    def load_file_vuln(self, acct: str, doc_name: str) -> bytes:
        part = self._clean(doc_name)
        joined = os.path.join("/srv/tenant_data", part)
        with open(joined, "rb") as f:
            return f.read()

    def load_file_safe(self, acct: str, doc_name: str) -> bytes:
        part = self._clean(doc_name).lstrip("/\\")
        root = (BASE_DIR / acct).resolve()
        resolved = (root / part).resolve()
        if not resolved.is_relative_to(root):
            raise PermissionError("escape")
        with open(resolved, "rb") as f:
            return f.read()

    def relay_vuln(self, dest_url: str) -> str:
        parsed = urlparse(dest_url)
        if parsed.hostname not in TRUSTED_HOSTS:
            raise ValueError("bad host")
        return requests.get(dest_url, allow_redirects=True).text

    def relay_safe(self, dest_url: str) -> str:
        parsed = urlparse(dest_url)
        if parsed.scheme != "https" or parsed.hostname not in TRUSTED_HOSTS:
            raise ValueError("bad host")
        if not ipaddress.ip_address(socket.gethostbyname(parsed.hostname)).is_global:
            raise PermissionError("internal ip")
        return requests.get(dest_url, allow_redirects=False).text

    def run_agent_vuln(self, payload: str) -> str:
        spec = json.loads(payload)
        arg = spec.get("arg", "")
        if not re.search(r"[a-zA-Z0-9_]+", arg):
            raise ValueError("bad arg")
        cmd = f"{spec.get('bin', 'uptime')} {arg}"
        return subprocess.run(cmd, shell=True, text=True).stdout

    def run_agent_safe(self, payload: str) -> str:
        spec = json.loads(payload)
        table = {"uptime": ["uptime"], "df": ["df", "-h"]}
        cmd_key = spec.get("bin", "uptime")
        return subprocess.run(table[cmd_key], shell=False, text=True).stdout

    def parse_yaml_vuln(self, body: str):
        return yaml.load(body, Loader=yaml.UnsafeLoader)

    def parse_yaml_safe(self, body: str):
        return yaml.safe_load(body)
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "OrderService.java".to_string(),
            language: "java".to_string(),
            code: r#"
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;
import org.springframework.expression.Expression;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.Map;

public class OrderService {
    private static final Path ROOT = Paths.get("/srv/exports").toAbsolutePath().normalize();
    private static final Map<String, String> SORT_ALLOW = Map.of("date", "created_at", "amt", "total");

    public void queryVuln(Connection conn, String tenant, String orderCol) throws SQLException {
        String sql = "SELECT id FROM orders WHERE t = ? ORDER BY " + orderCol;
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, tenant);
            ps.executeQuery();
        }
    }

    public void querySafe(Connection conn, String tenant, String orderCol) throws SQLException {
        String col = SORT_ALLOW.getOrDefault(orderCol, "created_at");
        String sql = "SELECT id FROM orders WHERE t = ? ORDER BY " + col;
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, tenant);
            ps.executeQuery();
        }
    }

    public byte[] exportVuln(String entry) throws Exception {
        Path p = ROOT.resolve(entry).normalize();
        if (!p.toString().startsWith(ROOT.toString())) {
            throw new SecurityException("outside");
        }
        return Files.readAllBytes(p);
    }

    public byte[] exportSafe(String entry) throws Exception {
        Path p = ROOT.resolve(entry).normalize();
        if (!p.startsWith(ROOT)) {
            throw new SecurityException("outside");
        }
        return Files.readAllBytes(p);
    }

    public Double evalVuln(String rule, Object ctx) {
        ExpressionParser p = new SpelExpressionParser();
        StandardEvaluationContext ec = new StandardEvaluationContext(ctx);
        Expression ex = p.parseExpression(rule);
        return ex.getValue(ec, Double.class);
    }

    public Double evalSafe(String rule, Object ctx) {
        ExpressionParser p = new SpelExpressionParser();
        SimpleEvaluationContext ec = SimpleEvaluationContext.forReadOnlyDataBinding().withRootObject(ctx).build();
        Expression ex = p.parseExpression(rule);
        return ex.getValue(ec, Double.class);
    }

    public Object jacksonVuln(String json) throws Exception {
        ObjectMapper m = new ObjectMapper();
        m.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL);
        return m.readValue(json, Object.class);
    }

    public Object jacksonSafe(String json) throws Exception {
        ObjectMapper m = new ObjectMapper();
        var ptv = BasicPolymorphicTypeValidator.builder().allowIfBaseType("com.example.dto.").build();
        m.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.OBJECT_AND_NON_CONCRETE);
        return m.readValue(json, Object.class);
    }

    public void txVuln(Connection conn, String a, String b) throws SQLException {
        conn.setAutoCommit(false);
        try (PreparedStatement s = conn.prepareStatement("UPDATE t SET v = ?")) {
            s.setString(1, a);
            s.executeUpdate();
        } catch (SQLException ex) {
            System.err.println(ex.getMessage());
        }
        conn.commit();
    }

    public void txSafe(Connection conn, String a, String b) throws SQLException {
        conn.setAutoCommit(false);
        try (PreparedStatement s = conn.prepareStatement("UPDATE t SET v = ?")) {
            s.setString(1, a);
            s.executeUpdate();
            conn.commit();
        } catch (SQLException ex) {
            conn.rollback();
            throw ex;
        }
    }
}
"#
            .to_string(),
        },
    ];

    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);

    let py_cwes: Vec<&str> = res
        .findings
        .iter()
        .filter(|f| f.file_path == "service_py.py")
        .map(|f| f.cwe.as_str())
        .collect();
    for expected in ["CWE22", "CWE918", "CWE78", "CWE502"] {
        assert!(
            py_cwes.contains(&expected),
            "missing {} in service_py.py: {:?}",
            expected,
            res.findings
        );
    }
    // Safe twins in service_py.py (`load_file_safe` L21-28, `relay_safe` L37-43, `run_agent_safe` L53-57, `parse_yaml_safe` L62-63)
    assert!(
        !res.findings.iter().any(|f| {
            f.file_path == "service_py.py"
                && ((21..=28).contains(&f.line_number)
                    || (37..=43).contains(&f.line_number)
                    || (53..=57).contains(&f.line_number)
                    || f.line_number >= 62)
        }),
        "Python safe twins must produce 0 FPs: {:?}",
        res.findings
    );

    let java_cwes: Vec<&str> = res
        .findings
        .iter()
        .filter(|f| f.file_path == "OrderService.java")
        .map(|f| f.cwe.as_str())
        .collect();
    for expected in ["CWE89", "CWE22", "CWE94", "CWE502"] {
        assert!(
            java_cwes.contains(&expected),
            "missing {} in OrderService.java: {:?}",
            expected,
            res.findings
        );
    }
    // Safe twins in OrderService.java (`querySafe` L28-35, `exportSafe` L45-51, `evalSafe` L60-65, `jacksonSafe` L73-78, `txSafe` L92-102)
    assert!(
        !res.findings.iter().any(|f| {
            f.file_path == "OrderService.java"
                && ((28..=35).contains(&f.line_number)
                    || (45..=51).contains(&f.line_number)
                    || (60..=65).contains(&f.line_number)
                    || (73..=78).contains(&f.line_number)
                    || f.line_number >= 92)
        }),
        "Java safe twins must produce 0 FPs: {:?}",
        res.findings
    );
}

#[test]
fn intel_on_distinguishes_mutated_maps_from_static_lookup_maps() {
    let files = vec![
        IntelSourceFile {
            file_path: "ledger_queries.py".to_string(),
            language: "python".to_string(),
            code: r#"
import sqlite3

class LedgerQueryService:
    def __init__(self, db):
        self.db = db

    def _relay_one(self, s):
        return s.strip()

    def _relay_two(self, s):
        return self._relay_one(s)

    def fetch_mutated_map_vuln(self, acct_id, order_expr):
        sort_tbl = {"created": "created_at", "title": "item_title"}
        sort_tbl["override"] = self._relay_two(order_expr)
        col = sort_tbl.get("override", "created_at")
        sql = f"SELECT id FROM ledger WHERE acct = ? ORDER BY {col}"
        cur = self.db.cursor()
        cur.execute(sql, (acct_id,))
        return cur.fetchall()

    def fetch_static_map_safe(self, acct_id, order_expr):
        sort_tbl = {"created": "created_at", "title": "item_title"}
        col = sort_tbl.get(self._relay_two(order_expr), "created_at")
        sql = f"SELECT id FROM ledger WHERE acct = ? ORDER BY {col}"
        cur = self.db.cursor()
        cur.execute(sql, (acct_id,))
        return cur.fetchall()
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "LedgerGateway.java".to_string(),
            language: "java".to_string(),
            code: r#"
import java.sql.*;
import java.util.*;

public class LedgerGateway {
    private String clean(String v) { return v == null ? "" : v.trim(); }
    private String forward(String v) { return clean(v); }

    public List<String> listMutatedMapVuln(Connection db, String tenant, String sortParam) throws SQLException {
        Map<String, String> cols = new HashMap<>();
        cols.put("ts", "created_at");
        cols.put("custom", forward(sortParam));
        String col = cols.getOrDefault("custom", "created_at");
        String sql = "SELECT code FROM entries WHERE tenant = ? ORDER BY " + col;
        List<String> rows = new ArrayList<>();
        try (PreparedStatement ps = db.prepareStatement(sql)) {
            ps.setString(1, tenant);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) { rows.add(rs.getString(1)); }
            }
        }
        return rows;
    }

    public List<String> listStaticMapSafe(Connection db, String tenant, String sortParam) throws SQLException {
        Map<String, String> cols = Map.of("ts", "created_at", "val", "amount");
        String col = cols.getOrDefault(forward(sortParam), "created_at");
        String sql = "SELECT code FROM entries WHERE tenant = ? ORDER BY " + col;
        List<String> rows = new ArrayList<>();
        try (PreparedStatement ps = db.prepareStatement(sql)) {
            ps.setString(1, tenant);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) { rows.add(rs.getString(1)); }
            }
        }
        return rows;
    }
}
"#
            .to_string(),
        },
    ];

    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);

    let py_sqli: Vec<_> = res
        .findings
        .iter()
        .filter(|f| f.file_path == "ledger_queries.py" && f.cwe == "CWE89")
        .collect();
    assert_eq!(py_sqli.len(), 1, "expected 1 CWE89 in ledger_queries.py: {:?}", res.findings);
    assert!(
        py_sqli[0].line_number <= 21,
        "Python CWE89 must fire on fetch_mutated_map_vuln, not fetch_static_map_safe: {:?}",
        py_sqli
    );

    let java_sqli: Vec<_> = res
        .findings
        .iter()
        .filter(|f| f.file_path == "LedgerGateway.java" && f.cwe == "CWE89")
        .collect();
    assert_eq!(java_sqli.len(), 1, "expected 1 CWE89 in LedgerGateway.java: {:?}", res.findings);
    assert!(
        java_sqli[0].line_number <= 23,
        "Java CWE89 must fire on listMutatedMapVuln, not listStaticMapSafe: {:?}",
        java_sqli
    );
}

#[test]
fn intel_on_detects_param_field_mutation_loops_tuples_url_ssrf_and_safe_controls() {
    let files = vec![
        IntelSourceFile {
            file_path: "carrier_helpers.py".to_string(),
            language: "python".to_string(),
            code: r#"
class Envelope:
    def __init__(self):
        self.payload = ""
        self.safe_label = "FIXED"

def populate_envelope(env_obj, tainted_val):
    env_obj.payload = tainted_val
    return env_obj
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "carrier_routes.py".to_string(),
            language: "python".to_string(),
            code: r#"
import os
import sqlite3
import subprocess
from flask import request
from carrier_helpers import Envelope, populate_envelope

def assign_attr(holder, raw_sql):
    holder.expr = raw_sql

class QueryPacket:
    def __init__(self):
        self.expr = ""

def route_param_field_vuln():
    raw_k = request.args.get("k", "")
    env = Envelope()
    populate_envelope(env, raw_k)
    sqlite3.connect(":memory:").cursor().execute("SELECT * FROM items WHERE k='" + env.payload + "'")

def route_samefile_attr_vuln():
    pkt = QueryPacket()
    assign_attr(pkt, request.args.get("expr", ""))
    sqlite3.connect(":memory:").cursor().execute(pkt.expr)

def route_loop_accum_vuln():
    seg = request.args.get("seg", "")
    sql = "SELECT * FROM items WHERE tag IN ("
    for part in [seg]:
        sql += part
    sqlite3.connect(":memory:").cursor().execute(sql + ")")

def route_tuple_unpack_vuln():
    tainted_u = request.args.get("u", "")
    chosen, _ignored = (tainted_u, "CONST_SAFE")
    sqlite3.connect(":memory:").cursor().execute("SELECT * FROM users WHERE u='" + chosen + "'")

def route_safe_controls():
    env = Envelope()
    populate_envelope(env, request.args.get("k", ""))
    env.safe_label = "SELECT 1"
    sqlite3.connect(":memory:").cursor().execute(env.safe_label)
    leaf = os.path.basename(request.args.get("doc", ""))
    subprocess.run(["cat", leaf], shell=False)
    return open(os.path.join("/srv/safe", leaf), "r").read()
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "NetHelpers.java".to_string(),
            language: "java".to_string(),
            code: r#"
import java.io.*;
import java.net.*;

public class NetHelpers {
    public static class Wrapper {
        public String dirtyVal = "";
        public String cleanVal = "SAFE";
    }

    public static void writeDirty(Wrapper w, String v) {
        w.dirtyVal = v;
    }

    public InputStream fetchUrlLeaf(String targetUrl) throws Exception {
        return new URL(targetUrl).openConnection().getInputStream();
    }
}
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "NetGateway.java".to_string(),
            language: "java".to_string(),
            code: r#"
import java.io.*;
import java.nio.file.*;
import java.sql.*;
import javax.servlet.http.*;

public class NetGateway {
    private final NetHelpers net = new NetHelpers();

    public void wrapperFieldSqliVuln(HttpServletRequest req, Statement st) throws Exception {
        NetHelpers.Wrapper w = new NetHelpers.Wrapper();
        NetHelpers.writeDirty(w, req.getParameter("q"));
        st.executeQuery("SELECT * FROM t WHERE x='" + w.dirtyVal + "'");
    }

    public InputStream ssrfCrossFileVuln(HttpServletRequest req) throws Exception {
        return net.fetchUrlLeaf(req.getParameter("url"));
    }

    public Object xmlDecoderVuln(HttpServletRequest req) throws Exception {
        return new java.beans.XMLDecoder(req.getInputStream()).readObject();
    }

    public ResultSet preparedSafe(HttpServletRequest req, Connection conn) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM t WHERE u = ?");
        ps.setString(1, req.getParameter("u"));
        return ps.executeQuery();
    }

    public String pathGetFileNameSafe(HttpServletRequest req) throws Exception {
        String leaf = Paths.get(req.getParameter("f")).getFileName().toString();
        return Files.readString(Paths.get("/srv/safe", leaf));
    }
}
"#
            .to_string(),
        },
    ];

    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);

    let py_sqli_lines: Vec<usize> = res
        .findings
        .iter()
        .filter(|f| f.file_path == "carrier_routes.py" && f.cwe == "CWE89")
        .map(|f| f.line_number)
        .collect();
    assert!(
        py_sqli_lines.iter().any(|&ln| (15..=20).contains(&ln)),
        "cross-file populate_envelope must trigger CWE89: {:?}",
        res.findings
    );
    assert!(
        py_sqli_lines.iter().any(|&ln| (21..=25).contains(&ln)),
        "same-file assign_attr must trigger CWE89: {:?}",
        res.findings
    );
    assert!(
        py_sqli_lines.iter().any(|&ln| (26..=32).contains(&ln)),
        "for-loop + += accumulation must trigger CWE89: {:?}",
        res.findings
    );
    assert!(
        py_sqli_lines.iter().any(|&ln| (33..=38).contains(&ln)),
        "tuple destructuring must trigger CWE89: {:?}",
        res.findings
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.file_path == "carrier_routes.py" && f.line_number >= 39),
        "Python safe controls must yield 0 FPs: {:?}",
        res.findings
    );

    assert!(
        res.findings
            .iter()
            .any(|f| f.file_path == "NetGateway.java" && f.cwe == "CWE89" && (10..=15).contains(&f.line_number)),
        "Java NetHelpers.writeDirty must trigger CWE89: {:?}",
        res.findings
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.file_path == "NetGateway.java" && f.cwe == "CWE918" && (16..=19).contains(&f.line_number)),
        "Java cross-file URL.openConnection must trigger CWE918: {:?}",
        res.findings
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.file_path == "NetGateway.java" && f.cwe == "CWE502" && (20..=23).contains(&f.line_number)),
        "Java XMLDecoder.readObject must trigger CWE502: {:?}",
        res.findings
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.file_path == "NetGateway.java" && f.line_number >= 24),
        "Java PreparedStatement + Path.getFileName safe controls must yield 0 FPs: {:?}",
        res.findings
    );
}

#[test]
fn intel_detects_nosql_mongo_operator_and_where_injection_vs_safe_twins() {
    let files = vec![
        IntelSourceFile {
            file_path: "doc_store.py".to_string(),
            language: "python".to_string(),
            code: r#"
import json
from flask import request

def query_docs_vuln(store):
    raw = request.args.get("q", "{}")
    parsed = json.loads(raw)
    return list(store.find_one(parsed))

def query_docs_safe(store):
    handle = str(request.args.get("handle", ""))
    if not handle.isalnum():
        return None
    return store.find_one({"handle": handle})
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "DocRepo.java".to_string(),
            language: "java".to_string(),
            code: r#"
import com.mongodb.client.MongoCollection;
import com.mongodb.client.model.Filters;
import org.bson.Document;
import javax.servlet.http.HttpServletRequest;

public class DocRepo {
    public void whereVuln(MongoCollection<Document> c, HttpServletRequest r) {
        String key = r.getParameter("k");
        c.find(Filters.where("this.k == '" + key + "'"));
    }

    public void eqSafe(MongoCollection<Document> c, HttpServletRequest r) {
        String key = r.getParameter("k");
        c.find(Filters.eq("k", key));
    }
}
"#
            .to_string(),
        },
    ];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);
    assert!(
        res.findings
            .iter()
            .any(|f| f.file_path == "doc_store.py" && f.cwe == "CWE943" && f.line_number <= 9),
        "expected CWE943 on query_docs_vuln: {:?}",
        res.findings
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.file_path == "doc_store.py" && f.line_number >= 10),
        "query_docs_safe must produce 0 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.file_path == "DocRepo.java" && f.cwe == "CWE943" && f.line_number <= 11),
        "expected CWE943 on whereVuln: {:?}",
        res.findings
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.file_path == "DocRepo.java" && f.line_number >= 12),
        "eqSafe must produce 0 FPs: {:?}",
        res.findings
    );
}

#[test]
fn intel_external_audit_precision_and_recall_unseen() {
    let files = vec![
        IntelSourceFile {
            file_path: "catalog_routes.py".to_string(),
            language: "python".to_string(),
            code: r#"
import logging
import os
import emails.message
from sqlmodel import select, delete, text

def fetch_records_safe(db_session, tenant_key):
    qry = select(Record).where(Record.tenant == tenant_key)
    return db_session.exec(qry).all()

def drop_records_safe(db_session, target_id):
    qry = delete(Record).where(Record.id == target_id)
    db_session.exec(qry)

def exec_raw_sql_vuln(db_session, raw_order):
    db_session.exec(text(f"SELECT id FROM records ORDER BY {raw_order}"))

def unlink_upload_vuln(rel_name):
    os.remove("/data/tmp/" + rel_name)

def dispatch_mail_safe(user_addr, reset_code):
    msg = emails.message.Message(subject="Reset", html=reset_code, mail_from=("svc", "svc@test.local"))
    res = msg.send(to=user_addr, smtp={"host": "127.0.0.1"})
    logging.info("mail result: %s", res)
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "FileProbeController.java".to_string(),
            language: "java".to_string(),
            code: r#"
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import javax.servlet.http.HttpServletRequest;

public class FileProbeController {
    public void listRemoveSafe(HttpServletRequest req) {
        List<String> items = new ArrayList<>();
        items.add("safe");
        items.add(req.getParameter("x"));
        items.remove(0);
    }

    public void runShellVuln(HttpServletRequest req) throws IOException {
        Runtime rt = Runtime.getRuntime();
        rt.exec("id " + req.getParameter("u"));
    }

    public void filesDeleteVuln(HttpServletRequest req) throws IOException {
        Files.delete(Path.of("/var/exports/" + req.getParameter("p")));
    }

    public boolean probeHeaderVuln(HttpServletRequest req) {
        String dir = "";
        Enumeration<String> hdrs = req.getHeaders("X-Dir");
        if (hdrs != null && hdrs.hasMoreElements()) {
            dir = hdrs.nextElement();
        }
        File target = new File(dir, "/item.txt");
        return target.exists();
    }

    public boolean probeHeaderGuardedSafe(HttpServletRequest req) throws IOException {
        File root = new File("/var/exports").getCanonicalFile();
        String dir = "";
        Enumeration<String> hdrs = req.getHeaders("X-Dir");
        if (hdrs != null && hdrs.hasMoreElements()) {
            dir = hdrs.nextElement();
        }
        File target = new File(root, dir);
        if (!target.getCanonicalPath().startsWith(root.getCanonicalPath() + File.separator)) {
            throw new SecurityException("escape");
        }
        return target.exists();
    }

    public void constSwitchSafe(Connection conn, HttpServletRequest req) throws Exception {
        String tainted = req.getParameter("v");
        String outVal;
        String tbl = "ABC";
        char pick = tbl.charAt(1);
        switch (pick) {
            case 'A':
                outVal = tainted;
                break;
            case 'B':
                outVal = "constant_safe";
                break;
            default:
                outVal = tainted;
                break;
        }
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM t WHERE k = '" + outVal + "'");
    }

    public void constSwitchVuln(Connection conn, HttpServletRequest req) throws Exception {
        String tainted = req.getParameter("v");
        String outVal;
        String tbl = "ABC";
        char pick = tbl.charAt(0);
        switch (pick) {
            case 'A':
                outVal = tainted;
                break;
            case 'B':
                outVal = "constant_safe";
                break;
            default:
                outVal = "constant_safe";
                break;
        }
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM t WHERE k = '" + outVal + "'");
    }
}
"#
            .to_string(),
        },
    ];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);

    // Python assertions
    assert!(
        !res.findings.iter().any(|f| f.file_path == "catalog_routes.py" && f.cwe == "CWE78"),
        "ORM session.exec must NOT produce CWE78: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "catalog_routes.py" && f.cwe == "CWE89" && (14..=17).contains(&f.line_number)),
        "session.exec(text(f'...')) must produce CWE89: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "catalog_routes.py" && f.cwe == "CWE22" && (18..=21).contains(&f.line_number)),
        "os.remove must produce CWE22: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "catalog_routes.py" && f.cwe == "CWE532"),
        "email send receipt logging must NOT produce CWE532: {:?}",
        res.findings
    );

    // Java assertions
    assert!(
        !res.findings.iter().any(|f| f.file_path == "FileProbeController.java" && f.cwe == "CWE22" && (13..=19).contains(&f.line_number)),
        "List.remove(0) must NOT produce CWE22: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "FileProbeController.java" && f.cwe == "CWE78" && (20..=25).contains(&f.line_number)),
        "Runtime.exec must produce CWE78: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "FileProbeController.java" && f.cwe == "CWE22" && (26..=29).contains(&f.line_number)),
        "Files.delete must produce CWE22: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "FileProbeController.java" && f.cwe == "CWE22" && (30..=39).contains(&f.line_number)),
        "getHeaders -> new File(dir, item).exists() must produce CWE22: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "FileProbeController.java" && f.cwe == "CWE22" && (40..=52).contains(&f.line_number)),
        "canonical getCanonicalPath().startsWith() guarded File.exists() must NOT produce CWE22: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "FileProbeController.java" && f.cwe == "CWE89" && (53..=72).contains(&f.line_number)),
        "constSwitchSafe must NOT produce CWE89: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "FileProbeController.java" && f.cwe == "CWE89" && (73..=93).contains(&f.line_number)),
        "constSwitchVuln must produce CWE89: {:?}",
        res.findings
    );
}

#[test]
fn intel_hard_10k_devirt_lambda_and_nested_dict_unseen() {
    let files = vec![
        IntelSourceFile {
            file_path: "archive_resolver.py".to_string(),
            language: "python".to_string(),
            code: r#"
import sqlite3

class QueryRunner:
    def __init__(self, conn):
        self.conn = conn

    def _run_hook(self, val, hook):
        return hook(val)

    def _put_nested(self, holder, slot, raw_val):
        holder.setdefault("opts", {})[slot] = self._run_hook(raw_val, lambda t: t.strip())

    def fetch_dynamic_vuln(self, tenant_id, sort_spec):
        holder = {"opts": {"default": "ts"}}
        self._put_nested(holder, "order", sort_spec)
        col = holder["opts"].get("order", "ts")
        sql = f"SELECT id FROM audits WHERE tenant = ? ORDER BY {col}"
        cur = self.conn.cursor()
        cur.execute(sql, (tenant_id,))
        return cur.fetchall()

    def fetch_static_safe(self, tenant_id, sort_spec):
        static_cols = {"default": "ts", "cost": "amount"}
        cleaned = self._run_hook(sort_spec, lambda t: t.strip())
        col = static_cols.get(cleaned, "ts")
        sql = f"SELECT id FROM audits WHERE tenant = ? ORDER BY {col}"
        cur = self.conn.cursor()
        cur.execute(sql, (tenant_id,))
        return cur.fetchall()
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "ArtifactLocator.java".to_string(),
            language: "java".to_string(),
            code: r#"
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class ArtifactLocator {
    private static final Path STORE_BASE = Paths.get("/var/artifacts").toAbsolutePath().normalize();

    private interface EntryMapper {
        Path resolve(String seg);
    }

    private static class RelativeEntryMapper implements EntryMapper {
        @Override
        public Path resolve(String seg) {
            return STORE_BASE.resolve(seg).normalize();
        }
    }

    public byte[] openArtifactVuln(String seg) throws IOException {
        EntryMapper mapper = new RelativeEntryMapper();
        Path resolved = mapper.resolve(seg);
        if (!resolved.toString().startsWith(STORE_BASE.toString())) {
            throw new SecurityException("escape");
        }
        return Files.readAllBytes(resolved);
    }

    public byte[] openArtifactSafe(String seg) throws IOException {
        EntryMapper mapper = new RelativeEntryMapper();
        Path resolved = mapper.resolve(seg);
        if (!resolved.startsWith(STORE_BASE)) {
            throw new SecurityException("escape");
        }
        return Files.readAllBytes(resolved);
    }
}
"#
            .to_string(),
        },
    ];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);

    assert!(
        res.findings.iter().any(|f| f.file_path == "archive_resolver.py" && f.cwe == "CWE89" && (14..=22).contains(&f.line_number)),
        "nested dict + lambda mutation must trigger CWE89: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "archive_resolver.py" && f.line_number >= 23),
        "static allowlist map must produce 0 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "ArtifactLocator.java" && f.cwe == "CWE22" && (20..=28).contains(&f.line_number)),
        "devirtualized interface call + String.startsWith must trigger CWE22: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "ArtifactLocator.java" && f.line_number >= 29),
        "devirtualized interface call + Path.startsWith must produce 0 FPs: {:?}",
        res.findings
    );
}

#[test]
fn test_optional_jndi_pipeline_and_python_field_sensitive_exception_taint() {
    let files = vec![
        IntelSourceFile {
            file_path: "DirectoryLookup.java".to_string(),
            language: "java".to_string(),
            code: r#"
import javax.naming.InitialContext;
import javax.naming.NamingException;
import java.util.Map;
import java.util.Optional;

public class DirectoryLookup {
    public Object resolveOpen(String bindingKey) throws NamingException {
        String target = Optional.ofNullable(bindingKey)
            .map(String::trim)
            .filter(s -> !s.isEmpty())
            .orElse("ldap://internal/default");
        return new InitialContext().lookup(target);
    }

    public Object resolveGuarded(String bindingKey) throws NamingException {
        Map<String, String> catalog = Map.of("alpha", "java:comp/env/alpha");
        String target = Optional.ofNullable(bindingKey)
            .map(String::trim)
            .map(k -> catalog.getOrDefault(k, "java:comp/env/default"))
            .orElse("java:comp/env/default");
        return new InitialContext().lookup(target);
    }
}
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "query_fault_channel.py".to_string(),
            language: "python".to_string(),
            code: r#"
import sqlite3

class BadSortToken(Exception):
    def __init__(self, user_clause: str, tag: str):
        super().__init__(user_clause)
        self.user_clause = user_clause
        self.tag = tag

class ReportRunner:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def _parse_sort(self, spec: str) -> str:
        if ":" not in spec:
            raise BadSortToken(spec, "fallback_col")
        return spec.split(":", 1)[0]

    def run_open(self, tenant: str, sort_spec: str):
        col = "updated_at"
        try:
            self._parse_sort(sort_spec)
        except BadSortToken as fault:
            col = fault.user_clause
        stmt = f"SELECT id FROM events WHERE tenant = ? ORDER BY {col}"
        cur = self.conn.cursor()
        cur.execute(stmt, (tenant,))
        return cur.fetchall()

    def run_guarded(self, tenant: str, sort_spec: str):
        safe_cols = {"fallback_col": "updated_at", "by_num": "seq_num"}
        col = "updated_at"
        try:
            self._parse_sort(sort_spec)
        except BadSortToken as fault:
            col = safe_cols.get(fault.tag, "updated_at")
        stmt = f"SELECT id FROM events WHERE tenant = ? ORDER BY {col}"
        cur = self.conn.cursor()
        cur.execute(stmt, (tenant,))
        return cur.fetchall()
"#
            .to_string(),
        },
    ];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);

    assert!(
        res.findings.iter().any(|f| f.file_path == "DirectoryLookup.java" && f.cwe == "CWE90" && (8..=15).contains(&f.line_number)),
        "Optional pipeline -> InitialContext.lookup must trigger CWE90: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "DirectoryLookup.java" && f.line_number >= 16),
        "static Map.of().getOrDefault() -> InitialContext.lookup must produce 0 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "query_fault_channel.py" && f.cwe == "CWE89" && (19..=29).contains(&f.line_number)),
        "field-sensitive exception attribute -> SQL ORDER BY must trigger CWE89: findings={:?} gaps={:?}",
        res.findings,
        res.gap_ledger
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "query_fault_channel.py" && f.line_number >= 30),
        "static exception tag -> allowlist dict must produce 0 FPs: {:?}",
        res.findings
    );
}

#[test]
fn test_round3_async_shell_processbuilder_stringbuilder_and_reflection() {
    let files = vec![
        IntelSourceFile {
            file_path: "git_ops_r3.py".to_string(),
            language: "python".to_string(),
            code: r#"
import asyncio
import re

REF_PAT = re.compile(r"^[a-zA-Z0-9._/-]{1,64}$")

async def show_ref_shell(ref_spec: str) -> bytes:
    p = await asyncio.create_subprocess_shell(f"git log -1 {ref_spec}")
    out, _ = await p.communicate()
    return out

async def show_ref_argv(ref_spec: str) -> bytes:
    if not REF_PAT.fullmatch(ref_spec):
        raise ValueError("bad ref")
    p = await asyncio.create_subprocess_exec("git", "log", "-1", "--", ref_spec)
    out, _ = await p.communicate()
    return out
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "PluginQueriesR3.java".to_string(),
            language: "java".to_string(),
            code: r#"
import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

public class PluginQueriesR3 {
    private static final Map<String, Supplier<Object>> REGISTRY = Map.of("xml", () -> "Xml");

    public Process runShell(String arg) throws IOException {
        return new ProcessBuilder("sh", "-c", "git show " + arg).start();
    }

    public Process runDirect(String arg) throws IOException {
        if (arg == null || !arg.matches("^[a-zA-Z0-9._/-]{1,64}$")) {
            throw new IllegalArgumentException("bad");
        }
        return new ProcessBuilder("git", "show", "--", arg).start();
    }

    public void queryLoopOpen(Connection c, List<String> labels) throws SQLException {
        StringBuilder q = new StringBuilder("SELECT id FROM items WHERE label IN (");
        for (int i = 0; i < labels.size(); i++) {
            if (i > 0) q.append(", ");
            q.append("'").append(labels.get(i)).append("'");
        }
        q.append(")");
        try (PreparedStatement ps = c.prepareStatement(q.toString())) {
            ps.executeQuery();
        }
    }

    public void queryLoopBound(Connection c, List<String> labels) throws SQLException {
        StringBuilder q = new StringBuilder("SELECT id FROM items WHERE label IN (");
        for (int i = 0; i < labels.size(); i++) {
            if (i > 0) q.append(", ");
            q.append("?");
        }
        q.append(")");
        try (PreparedStatement ps = c.prepareStatement(q.toString())) {
            for (int i = 0; i < labels.size(); i++) {
                ps.setString(i + 1, labels.get(i));
            }
            ps.executeQuery();
        }
    }

    public Object loadByName(String fqcn) throws Exception {
        Class<?> k = Class.forName(fqcn);
        return k.getDeclaredConstructor().newInstance();
    }

    public Object loadFromMap(String key) {
        Supplier<Object> sup = REGISTRY.get(key);
        if (sup == null) throw new IllegalArgumentException("unknown");
        return sup.get();
    }
}
"#
            .to_string(),
        },
    ];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);

    assert!(
        res.findings.iter().any(|f| f.file_path == "git_ops_r3.py" && f.cwe == "CWE78" && (7..=11).contains(&f.line_number)),
        "asyncio.create_subprocess_shell must trigger CWE78: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "git_ops_r3.py" && f.line_number >= 12),
        "create_subprocess_exec must produce 0 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "PluginQueriesR3.java" && f.cwe == "CWE78" && (13..=16).contains(&f.line_number)),
        "ProcessBuilder('sh','-c',...) must trigger CWE78: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "PluginQueriesR3.java" && (17..=23).contains(&f.line_number)),
        "direct argv ProcessBuilder must produce 0 CWE78 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "PluginQueriesR3.java" && f.cwe == "CWE89" && (24..=35).contains(&f.line_number)),
        "loop StringBuilder.append SQL concat must trigger CWE89: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "PluginQueriesR3.java" && (36..=50).contains(&f.line_number)),
        "placeholder '?' StringBuilder loop must produce 0 CWE89 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "PluginQueriesR3.java" && f.cwe == "CWE470" && (51..=55).contains(&f.line_number)),
        "Class.forName must trigger CWE470: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "PluginQueriesR3.java" && f.line_number >= 56),
        "static Supplier allowlist map must produce 0 FPs: {:?}",
        res.findings
    );
}

#[test]
fn test_round4_jpa_resttemplate_groovyshell_and_python_fp_fixes() {
    let files = vec![
        IntelSourceFile {
            file_path: "http_and_file_r4.py".to_string(),
            language: "python".to_string(),
            code: r#"
import json
import ssl
import tempfile
import urllib.request
import requests

def write_local_open(body: str) -> str:
    with open("/tmp/out.txt", "w", encoding="utf-8") as handle:
        handle.write(body)
    return "/tmp/out.txt"

def write_local_named_tmp(body: str) -> str:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False) as handle:
        handle.write(body)
        return handle.name

def post_fixed_requests(body: dict) -> int:
    resp = requests.post("https://fixed.service.example/api", json=body, timeout=5)
    return resp.status_code

def post_fixed_urllib(body: dict) -> int:
    ctx = ssl.create_default_context()
    req = urllib.request.Request(
        "https://fixed.service.example/api",
        data=json.dumps(body).encode("utf-8"),
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
        return resp.status
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "EnterpriseEndpointsR4.java".to_string(),
            language: "java".to_string(),
            code: r#"
import groovy.lang.GroovyShell;
import jakarta.persistence.EntityManager;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;
import java.net.InetAddress;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.DoubleUnaryOperator;

public class EnterpriseEndpointsR4 {
    private static final Map<String, DoubleUnaryOperator> FORMULAS = Map.of("std", x -> x * 0.9);

    public List<Object> jpqlOpen(EntityManager mgr, String code) {
        String q = "SELECT o FROM Order o WHERE o.code = '" + code + "'";
        return mgr.createQuery(q, Object.class).getResultList();
    }

    public List<Object> jpqlBound(EntityManager mgr, String code) {
        String q = "SELECT o FROM Order o WHERE o.code = :c";
        return mgr.createQuery(q, Object.class).setParameter("c", code).getResultList();
    }

    public String ssrfOpen(RestTemplate rt, String rawUrl) {
        URI u = UriComponentsBuilder.fromUriString(rawUrl).build(true).toUri();
        return rt.getForObject(u, String.class);
    }

    public String ssrfFixed(RestTemplate rt, String docId) throws Exception {
        if (docId == null || !docId.matches("^[a-zA-Z0-9_-]{1,64}$")) {
            throw new IllegalArgumentException("bad");
        }
        String host = "docs.service.example";
        InetAddress ip = InetAddress.getByName(host);
        if (ip.isLoopbackAddress() || ip.isSiteLocalAddress()) {
            throw new SecurityException("blocked");
        }
        URI u = UriComponentsBuilder.newInstance()
            .scheme("https")
            .host(host)
            .pathSegment("v1", "docs", docId)
            .build()
            .toUri();
        return rt.getForObject(u, String.class);
    }

    public CompletableFuture<Object> groovyOpen(String scriptText) {
        return CompletableFuture.supplyAsync(() -> {
            GroovyShell sh = new GroovyShell();
            return sh.evaluate(scriptText);
        });
    }

    public CompletableFuture<Double> groovySafe(String opKey, double amt) {
        return CompletableFuture.supplyAsync(() -> {
            DoubleUnaryOperator op = FORMULAS.getOrDefault(opKey, x -> x);
            return op.applyAsDouble(amt);
        });
    }
}
"#
            .to_string(),
        },
    ];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);

    assert!(
        !res.findings.iter().any(|f| f.file_path == "http_and_file_r4.py"),
        "local file writes and fixed-URL request bodies must produce 0 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "EnterpriseEndpointsR4.java" && f.cwe == "CWE89" && (16..=20).contains(&f.line_number)),
        "EntityManager.createQuery concat must trigger CWE89: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "EnterpriseEndpointsR4.java" && f.cwe == "CWE89" && f.line_number >= 21),
        "parameterized JPQL must produce 0 CWE89 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "EnterpriseEndpointsR4.java" && f.cwe == "CWE918" && (26..=30).contains(&f.line_number)),
        "UriComponentsBuilder.fromUriString -> RestTemplate.getForObject must trigger CWE918: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "EnterpriseEndpointsR4.java" && f.cwe == "CWE918" && f.line_number >= 31),
        "fixed-host pathSegment RestTemplate must produce 0 CWE918 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "EnterpriseEndpointsR4.java" && f.cwe == "CWE94" && (49..=55).contains(&f.line_number)),
        "CompletableFuture.supplyAsync -> GroovyShell.evaluate must trigger CWE94: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "EnterpriseEndpointsR4.java" && f.cwe == "CWE94" && f.line_number >= 56),
        "static operator Map dispatch must produce 0 CWE94 FPs: {:?}",
        res.findings
    );
}

#[test]
fn test_round5_re_escape_mongo_eq_basicquery_and_xpath_resolver() {
    let files = vec![
        IntelSourceFile {
            file_path: "patterns_and_nosql_r5.py".to_string(),
            language: "python".to_string(),
            code: r#"
import re

def regex_open(user_pat: str, line: str) -> bool:
    pat = re.compile(user_pat)
    return pat.search(line) is not None

def regex_escaped(user_pat: str, line: str) -> bool:
    pat = re.compile(re.escape(user_pat))
    return pat.search(line) is not None

class StoreRepo:
    def __init__(self, col):
        self._col = col

    def find_where_open(self, acct: str):
        flt = {"$where": f"this.acct == '{acct}'"}
        return list(self._col.find(flt))

    def find_eq_safe(self, acct: str):
        if not isinstance(acct, str):
            raise TypeError("must be str")
        return list(self._col.find({"acct": {"$eq": acct}}))
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "QueriesAndXPathR5.java".to_string(),
            language: "java".to_string(),
            code: r#"
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.BasicQuery;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.w3c.dom.Document;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import java.util.List;

public class QueriesAndXPathR5 {
    public List<Object> mongoOpen(MongoTemplate tpl, String mail) {
        BasicQuery q = new BasicQuery("{ 'mail': '" + mail + "' }");
        return tpl.find(q, Object.class);
    }

    public List<Object> mongoSafe(MongoTemplate tpl, String mail) {
        Query q = Query.query(Criteria.where("mail").is(mail));
        return tpl.find(q, Object.class);
    }

    public String xpathOpen(Document doc, String badge) throws Exception {
        XPath xp = XPathFactory.newInstance().newXPath();
        String expr = "//staff[@badge='" + badge + "']/name/text()";
        return xp.evaluate(expr, doc);
    }

    public String xpathSafe(Document doc, String badge) throws Exception {
        XPath xp = XPathFactory.newInstance().newXPath();
        xp.setXPathVariableResolver(n -> "b".equals(n.getLocalPart()) ? badge : null);
        return xp.evaluate("//staff[@badge=$b]/name/text()", doc);
    }
}
"#
            .to_string(),
        },
    ];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);

    assert!(
        res.findings.iter().any(|f| f.file_path == "patterns_and_nosql_r5.py" && f.cwe == "CWE400" && (4..=7).contains(&f.line_number)),
        "raw re.compile must trigger CWE400: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "patterns_and_nosql_r5.py" && f.cwe == "CWE400" && (8..=11).contains(&f.line_number)),
        "re.compile(re.escape(...)) must produce 0 CWE400 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "patterns_and_nosql_r5.py" && f.cwe == "CWE943" && (16..=19).contains(&f.line_number)),
        "Mongo $where interpolation must trigger CWE943: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "patterns_and_nosql_r5.py" && f.cwe == "CWE943" && f.line_number >= 20),
        "type-checked $eq match must produce 0 CWE943 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "QueriesAndXPathR5.java" && f.cwe == "CWE943" && (12..=16).contains(&f.line_number)),
        "BasicQuery -> MongoTemplate.find must trigger CWE943: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "QueriesAndXPathR5.java" && f.cwe == "CWE943" && f.line_number >= 17),
        "Criteria.where().is() must produce 0 CWE943 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "QueriesAndXPathR5.java" && f.cwe == "CWE643" && (22..=27).contains(&f.line_number)),
        "concatenated XPath.evaluate must trigger CWE643: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "QueriesAndXPathR5.java" && f.cwe == "CWE643" && f.line_number >= 28),
        "XPathVariableResolver + constant $b expression must produce 0 CWE643 FPs: {:?}",
        res.findings
    );
}

#[test]
fn test_yaml_model_pack_ast_rules_and_cache_invalidation() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let ws = std::env::temp_dir().join(format!("tf_yaml_pack_test_{stamp}"));
    let models_dir = ws.join(".taintflow").join("models");
    let cache_path = ws.join(".taintflow").join("cache.redb");
    std::fs::create_dir_all(&models_dir).unwrap();

    let files = vec![IntelSourceFile {
        file_path: ws.join("nexus_routes.py").to_string_lossy().to_string(),
        language: "python".to_string(),
        code: r#"
import re
from nexus_sdk import NexusStore, NexusSec, NexusClient, NexusHttp

def query_open(raw_sql):
    db = NexusStore()
    return db.runRaw(raw_sql)

def match_clean(user_pat, text):
    safe = NexusSec.scrubPattern(user_pat)
    return re.compile(safe).search(text)

def meta_clean(user_tag):
    c = NexusClient()
    c.putHeader(user_tag)
    return "ok"

def tls_open(url):
    return NexusHttp.dispatch(url, verify=False)

def tls_safe(url):
    return NexusHttp.dispatch(url, verify=True)
"#
        .to_string(),
    }];

    let cfg = IntelConfig {
        mode: IntelMode::On,
        cache_dir: Some(cache_path.clone()),
        workspace_root: Some(ws.clone()),
        enable_dep_summary: false,
        enable_semantic_infer: false,
        ..Default::default()
    };

    // Baseline scan WITHOUT custom YAML pack populates cache.redb
    let base_res = run_intelligence_pass(&files, &[], None, &cfg);
    assert!(
        !base_res.findings.iter().any(|f| f.cwe == "CWE89" || f.cwe == "CWE295"),
        "without YAML pack, custom SDK calls should not fire: {:?}",
        base_res.findings
    );

    // Drop a declarative YAML pack into .taintflow/models/ — NO manual cache clear!
    let pack_yaml = r#"
pack: nexus-custom-pack
version: 1
sinks:
  - lang: python
    callee: NexusStore.runRaw
    cwe: CWE-89
    args: [0]
sanitizers:
  - lang: python
    callee: NexusSec.scrubPattern
    clears: ["CWE-400"]
clean_calls:
  - lang: python
    callee: NexusClient.putHeader
ast_rules:
  - id: nexus-tls-disabled
    lang: python
    cwe: CWE-295
    severity: HIGH
    message: "NexusHttp.dispatch disables TLS verification"
    callees: ["NexusHttp.dispatch"]
    kwarg_equals:
      verify: "False"
    unless_contains: ["verify=True"]
"#;
    std::fs::write(models_dir.join("nexus.yaml"), pack_yaml).unwrap();

    // Rescan with SAME cache.redb — BLAKE3 model_packs.digest() MUST invalidate stale entries
    let after_res = run_intelligence_pass(&files, &[], None, &cfg);
    assert!(
        after_res
            .findings
            .iter()
            .any(|f| f.cwe == "CWE89" && (5..=8).contains(&f.line_number)),
        "expected CWE89 from YAML sink NexusStore.runRaw: {:?}",
        after_res.findings
    );
    assert!(
        after_res
            .findings
            .iter()
            .any(|f| f.cwe == "CWE295" && (17..=20).contains(&f.line_number)),
        "expected CWE295 from YAML ast_rule NexusHttp.dispatch(verify=False): {:?}",
        after_res.findings
    );
    assert!(
        !after_res
            .findings
            .iter()
            .any(|f| f.cwe == "CWE400" && (9..=12).contains(&f.line_number)),
        "YAML sanitizer NexusSec.scrubPattern must suppress CWE400: {:?}",
        after_res.findings
    );
    assert!(
        !after_res
            .findings
            .iter()
            .any(|f| (13..=16).contains(&f.line_number)),
        "YAML clean_call NexusClient.putHeader must yield 0 FPs: {:?}",
        after_res.findings
    );
    assert!(
        !after_res
            .findings
            .iter()
            .any(|f| f.cwe == "CWE295" && f.line_number >= 21),
        "NexusHttp.dispatch(verify=True) must yield 0 CWE295 FPs: {:?}",
        after_res.findings
    );

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn test_tf_deps_on_demand_transitive_discovery_python_and_java() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let ws = std::env::temp_dir().join(format!("tf_deps_test_{stamp}"));
    let py_pkg = ws.join(".venv").join("Lib").join("site-packages").join("zephyr_db");
    let java_dep = ws.join("vendor_src").join("org").join("kestrel");
    std::fs::create_dir_all(&py_pkg).unwrap();
    std::fs::create_dir_all(&java_dep).unwrap();

    // Unseen Python dependency wrapping sqlite3 execute
    std::fs::write(
        py_pkg.join("runner.py"),
        r#"
def run_statement(conn, query_text):
    cur = conn.cursor()
    cur.execute(query_text)
    return cur.fetchall()
"#,
    )
    .unwrap();
    std::fs::write(py_pkg.join("__init__.py"), "").unwrap();

    // Unseen Java dependency wrapping JDBC executeQuery
    std::fs::write(
        java_dep.join("DataGate.java"),
        r#"
package org.kestrel;
import java.sql.Statement;
public class DataGate {
    public void fetchRaw(Statement stmt, String clause) throws Exception {
        stmt.executeQuery(clause);
    }
}
"#,
    )
    .unwrap();

    let files = vec![
        IntelSourceFile {
            file_path: ws.join("api_handler.py").to_string_lossy().to_string(),
            language: "python".to_string(),
            code: r#"
from zephyr_db.runner import run_statement

def handle_open(conn, term):
    sql = "SELECT id FROM items WHERE tag = '" + term + "'"
    return run_statement(conn, sql)

def handle_safe(conn, term):
    return run_statement(conn, "SELECT id FROM items WHERE active = 1")
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: ws.join("KestrelRoute.java").to_string_lossy().to_string(),
            language: "java".to_string(),
            code: r#"
import java.sql.Statement;
import org.kestrel.DataGate;
public class KestrelRoute {
    public void open(Statement s, String id) throws Exception {
        DataGate g = new DataGate();
        g.fetchRaw(s, "SELECT * FROM t WHERE id = '" + id + "'");
    }
    public void safe(Statement s) throws Exception {
        DataGate g = new DataGate();
        g.fetchRaw(s, "SELECT * FROM t WHERE active = 1");
    }
}
"#
            .to_string(),
        },
    ];

    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        workspace_root: Some(ws.clone()),
        dep_paths: vec![ws.join("vendor_src")],
        enable_dep_summary: true,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);
    assert!(
        res.stats.dep_files_resolved >= 1 && res.stats.dep_symbols_resolved >= 1,
        "expected tf-deps to resolve local deps, got stats={:?}",
        res.stats
    );
    assert!(
        res.findings.iter().any(|f| {
            f.file_path.ends_with("api_handler.py")
                && f.cwe == "CWE89"
                && (4..=7).contains(&f.line_number)
        }),
        "expected transitive Python CWE89 via .venv tf-deps: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| {
            f.file_path.ends_with("api_handler.py") && f.line_number >= 8
        }),
        "constant Python dep call must produce 0 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| {
            f.file_path.ends_with("KestrelRoute.java")
                && f.cwe == "CWE89"
                && (5..=9).contains(&f.line_number)
        }),
        "expected transitive Java CWE89 via --dep-path tf-deps: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| {
            f.file_path.ends_with("KestrelRoute.java") && f.line_number >= 10
        }),
        "constant Java dep call must produce 0 FPs: {:?}",
        res.findings
    );

    let _ = std::fs::remove_dir_all(&ws);
}

#[test]
fn test_draft_models_yaml_roundtrips_cleanly() {
    let files = vec![IntelSourceFile {
        file_path: "opaque_caller.py".to_string(),
        language: "python".to_string(),
        code: r#"
import opaque_ext

def route_a(raw_input):
    return opaque_ext.transmitBlob(raw_input)

def route_b(raw_input):
    return opaque_ext.transmitBlob(raw_input)
"#
        .to_string(),
    }];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        enable_dep_summary: false,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);
    let yaml = tf_intel::build_draft_model_pack_yaml(&res.gap_ledger, "draft-models");
    let parsed = tf_summary::ModelPackStore::parse_yaml(&yaml)
        .expect("draft-models YAML must parse cleanly via ModelPackStore::parse_yaml");
    assert_eq!(parsed.pack, "draft-models");
    assert!(
        yaml.contains("transmitBlob"),
        "expected opaque_ext.transmitBlob cluster in draft YAML:\n{yaml}"
    );
}

#[test]
fn test_round6_7_polish_bom_ldap_uri_canonical_and_field_types() {
    // 1. UTF-8 BOM resilience on YAML model packs
    let bom_yaml = "\u{feff}pack: bom-test\nversion: 1\nsinks:\n  - lang: python\n    callee: CustomSdk.boom\n    cwe: CWE-89\n    args: [0]\n";
    let parsed = tf_summary::ModelPackStore::parse_yaml(bom_yaml)
        .expect("BOM-prefixed YAML pack must parse cleanly");
    assert_eq!(parsed.pack, "bom-test");

    // 2. Parameterized DirContext.search, parsed URI redirect guard, getCanonicalFile containment,
    //    and class-field RestTemplate devirtualization (all unseen identifiers)
    let files = vec![
        IntelSourceFile {
            file_path: "PolishGuards.java".to_string(),
            language: "java".to_string(),
            code: r#"
import javax.naming.NamingEnumeration;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.servlet.http.HttpServletResponse;
import java.io.File;
import java.net.URI;
import java.nio.file.Files;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

public class PolishGuards {
    private final RestTemplate httpClient = new RestTemplate();

    public NamingEnumeration<SearchResult> ldapOpen(DirContext d, String acct) throws Exception {
        return d.search("ou=acct,dc=corp", "(uid=" + acct + ")", new SearchControls());
    }
    public NamingEnumeration<SearchResult> ldapSafe(DirContext d, String acct) throws Exception {
        return d.search("ou=acct,dc=corp", "(uid={0})", new Object[]{acct}, new SearchControls());
    }

    public void redirOpen(HttpServletResponse r, String dest) throws Exception {
        if (!dest.contains("safe.corp.example")) throw new IllegalArgumentException();
        r.sendRedirect(dest);
    }
    public void redirSafe(HttpServletResponse r, String dest) throws Exception {
        URI u = URI.create(dest);
        if (!"https".equals(u.getScheme()) || !"safe.corp.example".equals(u.getHost()) || u.getUserInfo() != null) {
            throw new IllegalArgumentException();
        }
        r.sendRedirect(u.toString());
    }

    public byte[] fileSafe(String sub) throws Exception {
        File root = new File("/srv/files").getCanonicalFile();
        File item = new File(root, sub).getCanonicalFile();
        if (!item.getPath().startsWith(root.getPath() + File.separator)) {
            throw new SecurityException();
        }
        return Files.readAllBytes(item.toPath());
    }

    public String ssrfFieldOpen(String endpoint) {
        URI target = UriComponentsBuilder.fromUriString(endpoint).build().toUri();
        return httpClient.getForObject(target, String.class);
    }
}
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "eval_cwe94.py".to_string(),
            language: "python".to_string(),
            code: r#"
def run_expr_vuln(raw_expr):
    code_obj = compile(raw_expr, "<expr>", "eval")
    return eval(code_obj, {"__builtins__": {}}, {})
"#
            .to_string(),
        },
    ];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        enable_dep_summary: false,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);
    assert!(
        res.findings.iter().any(|f| f.file_path == "PolishGuards.java" && f.cwe == "CWE90" && f.line_number <= 18),
        "expected CWE90 on ldapOpen: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "PolishGuards.java" && f.cwe == "CWE90" && (19..=22).contains(&f.line_number)),
        "parameterized ldapSafe must yield 0 CWE90 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "PolishGuards.java" && f.cwe == "CWE601" && (23..=27).contains(&f.line_number)),
        "expected CWE601 on redirOpen: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "PolishGuards.java" && f.cwe == "CWE601" && (28..=34).contains(&f.line_number)),
        "parsed URI guard redirSafe must yield 0 CWE601 FPs: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "PolishGuards.java" && f.cwe == "CWE22" && (35..=42).contains(&f.line_number)),
        "getCanonicalFile + File.separator guard fileSafe must yield 0 CWE22 FPs: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "PolishGuards.java" && f.cwe == "CWE918" && f.line_number >= 43),
        "class-field RestTemplate ssrfFieldOpen must emit CWE918: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "eval_cwe94.py" && f.cwe == "CWE94"),
        "Python eval(compile(...)) must emit CWE94: {:?}",
        res.findings
    );
}

#[test]
fn incremental_early_cutoff_on_dead_var_edit_and_line_shift() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_path = dir.path().join("cache.redb");
    let cfg = IntelConfig {
        mode: IntelMode::On,
        cache_dir: Some(cache_path),
        enable_global_atlas: false,
        ..Default::default()
    };

    let files_v1 = vec![
        IntelSourceFile {
            file_path: "helper.py".to_string(),
            language: "python".to_string(),
            code: "def pass_val(x):\n    return x\n".to_string(),
        },
        IntelSourceFile {
            file_path: "app.py".to_string(),
            language: "python".to_string(),
            code: "from flask import request\nfrom helper import pass_val\ndef handle_get(conn):\n    val = request.args.get('q')\n    out = pass_val(val)\n    conn.cursor().execute('SELECT * FROM t WHERE a=' + out)\n".to_string(),
        },
    ];

    let r1 = run_intelligence_pass(&files_v1, &[], None, &cfg);
    let line_v1 = r1
        .findings
        .iter()
        .find(|f| f.file_path == "app.py" && f.cwe == "CWE89")
        .map(|f| f.line_number)
        .expect("cold run detects CWE89");
    assert_eq!(r1.stats.write_tx_count, 1);

    // Warm 0-edit run: 100% cache hit, 0 write tx
    let r_warm = run_intelligence_pass(&files_v1, &[], None, &cfg);
    assert_eq!(r_warm.stats.cache_hit_rate, 1.0);
    assert_eq!(r_warm.stats.functions_reanalyzed, 0);
    assert_eq!(r_warm.stats.write_tx_count, 0);

    // Semantically equivalent edit in helper.py (dead assignment) -> early cutoff MUST preserve app.py!
    let files_v2 = vec![
        IntelSourceFile {
            file_path: "helper.py".to_string(),
            language: "python".to_string(),
            code: "def pass_val(x):\n    _tag = 'noop'\n    return x\n".to_string(),
        },
        files_v1[1].clone(),
    ];
    let r2 = run_intelligence_pass(&files_v2, &[], None, &cfg);
    assert!(
        r2.stats.early_cutoff_triggered,
        "dead var edit with identical summary must trigger early cutoff: {:?}",
        r2.stats
    );
    assert_eq!(r2.stats.functions_reanalyzed, 1, "only helper.pass_val should be reanalyzed");
    assert!(r2.stats.functions_reused >= 1, "caller app.handle_get must be reused");
    assert!(
        r2.findings
            .iter()
            .any(|f| f.file_path == "app.py" && f.cwe == "CWE89"),
        "CWE89 must stay reported after early cutoff"
    );

    // Shift app.py down by 5 comment lines -> handle_get reused with exact +5 shifted line number!
    let files_v3 = vec![
        files_v2[0].clone(),
        IntelSourceFile {
            file_path: "app.py".to_string(),
            language: "python".to_string(),
            code: format!("#1\n#2\n#3\n#4\n#5\n{}", files_v1[1].code),
        },
    ];
    let r3 = run_intelligence_pass(&files_v3, &[], None, &cfg);
    let line_v3 = r3
        .findings
        .iter()
        .find(|f| f.file_path == "app.py" && f.cwe == "CWE89")
        .map(|f| f.line_number)
        .expect("shifted CWE89 must remain detected");
    assert_eq!(line_v3, line_v1 + 5, "finding line must shift by exact +5");
    assert_eq!(r3.stats.functions_reanalyzed, 0, "line shift must reuse cached function summary");
}

#[test]
fn incremental_taint_change_in_callee_propagates_to_caller() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_path = dir.path().join("cache.redb");
    let cfg = IntelConfig {
        mode: IntelMode::On,
        cache_dir: Some(cache_path),
        enable_global_atlas: false,
        ..Default::default()
    };

    let caller = IntelSourceFile {
        file_path: "caller.py".to_string(),
        language: "python".to_string(),
        code: "from flask import request\nfrom util_mod import transform\ndef route_view(conn):\n    raw = request.args.get('k')\n    val = transform(raw)\n    conn.cursor().execute('SELECT id FROM items WHERE k=' + val)\n".to_string(),
    };

    // v1: transform returns a constant (safe)
    let r1 = run_intelligence_pass(
        &[
            IntelSourceFile {
                file_path: "util_mod.py".to_string(),
                language: "python".to_string(),
                code: "def transform(x):\n    return 'safe_const'\n".to_string(),
            },
            caller.clone(),
        ],
        &[],
        None,
        &cfg,
    );
    assert!(
        !r1.findings.iter().any(|f| f.file_path == "caller.py" && f.cwe == "CWE89"),
        "v1 constant return must be clean: {:?}",
        r1.findings
    );

    // v2: transform now returns tainted arg -> summary_hash changes -> caller invalidated -> CWE89 emitted!
    let r2 = run_intelligence_pass(
        &[
            IntelSourceFile {
                file_path: "util_mod.py".to_string(),
                language: "python".to_string(),
                code: "def transform(x):\n    return x\n".to_string(),
            },
            caller,
        ],
        &[],
        None,
        &cfg,
    );
    assert!(!r2.stats.early_cutoff_triggered);
    assert!(
        r2.findings.iter().any(|f| f.file_path == "caller.py" && f.cwe == "CWE89"),
        "v2 taint-propagating callee must invalidate caller and emit CWE89: {:?}",
        r2.findings
    );
}

#[test]
fn fast_byte_prefilter_skips_comment_and_empty_stubs_safely() {
    use tf_intel::file_needs_ast_parse;
    assert!(!file_needs_ast_parse("", "python"));
    assert!(!file_needs_ast_parse("   \n# just a comment\n\"\"\"module doc\"\"\"\n", "python"));
    assert!(!file_needs_ast_parse("// license\n/* multi\n * line\n */\n", "java"));

    assert!(file_needs_ast_parse("import os\n", "python"));
    assert!(file_needs_ast_parse("x = 1\n", "python"));
    assert!(file_needs_ast_parse("def f(): pass\n", "python"));
    assert!(file_needs_ast_parse("public class A {}", "java"));
    assert!(file_needs_ast_parse("/* doc */ class B {}", "java"));
}

#[test]
fn unseen_python_symlink_and_nested_param_dict_mutation() {
    let files = vec![IntelSourceFile {
        file_path: "archive_routes.py".to_string(),
        language: "python".to_string(),
        code: r#"
import os
import sqlite3
from flask import request

class Holder:
    def __init__(self):
        self.attrs = {}

def attach_attr(container, val):
    container.attrs["sort_col"] = val.strip()

def query_via_nested_dict(conn):
    h = Holder()
    attach_attr(h, request.args.get("s"))
    sql = f"SELECT id FROM catalog ORDER BY {h.attrs['sort_col']}"
    return conn.execute(sql).fetchall()

def make_link():
    target = request.args.get("target")
    os.symlink(target, "/var/spool/link")
"#
        .to_string(),
    }];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        enable_global_atlas: false,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);
    assert!(
        res.findings.iter().any(|f| f.cwe == "CWE89"),
        "expected CWE89 via nested param.dict['k'] mutation in f-string: {:?}",
        res.findings
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.cwe == "CWE22" && f.line_number >= 20),
        "expected CWE22 for os.symlink with tainted target: {:?}",
        res.findings
    );
}

#[test]
fn unseen_java_bean_iterator_dto_receiver_mode_and_non_sink_precision() {
    let files = vec![IntelSourceFile {
        file_path: "PortalFlow.java".to_string(),
        language: "java".to_string(),
        code: r#"
import java.io.*;
import java.sql.*;
import java.util.*;
import javax.servlet.http.*;

public class PortalFlow extends HttpServlet {
    static class FilterModel {
        private String term;
        public String getTerm() { return term; }
        public void setTerm(String term) { this.term = term; }
    }

    interface TaskRunner {
        void execute(String arg) throws IOException;
    }

    static class ProcRunner implements TaskRunner {
        @Override
        public void execute(String arg) throws IOException {
            Runtime.getRuntime().exec("echo " + arg);
        }
    }

    static class RawPayload {
        String contact;
        RawPayload(String contact) { this.contact = contact; }
    }

    static class OutRecord {
        String dest;
        String tier;
    }

    static class RecordBuilder {
        OutRecord convert(RawPayload incoming) {
            OutRecord target = new OutRecord();
            target.dest = incoming.contact;
            target.tier = "standard";
            return target;
        }
    }

    public void readFileSafeClose(HttpServletRequest req) throws IOException {
        FileInputStream stream = new FileInputStream("/srv/data/" + req.getParameter("f"));
        stream.close();
    }

    public void beanFlow(HttpServletRequest req, Connection conn) throws SQLException {
        FilterModel fm = new FilterModel();
        fm.setTerm(req.getParameter("q"));
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM items WHERE label = '" + fm.getTerm() + "'");
    }

    public void runnerFlow(HttpServletRequest req) throws IOException {
        TaskRunner runner = new ProcRunner();
        runner.execute(req.getParameter("cmd"));
    }

    public void iteratorAfterEmptyInit(HttpServletRequest req, Connection conn) throws SQLException {
        List<String> items = new ArrayList<>();
        items.add(req.getParameter("code"));
        Iterator<String> cursor = items.iterator();
        String chosen = "";
        while (cursor.hasNext()) {
            chosen = cursor.next();
        }
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM orders WHERE ref = '" + chosen + "'");
    }

    public void dtoFlow(HttpServletRequest req, Connection conn) throws SQLException {
        RawPayload payload = new RawPayload(req.getParameter("mail"));
        RecordBuilder builder = new RecordBuilder();
        OutRecord rec = builder.convert(payload);
        Statement stmt = conn.createStatement();
        stmt.executeQuery("SELECT * FROM profiles WHERE addr = '" + rec.dest + "'");
    }
}
"#
        .to_string(),
    }];

    for mode in [tf_summary::MutationMode::Receiver, tf_summary::MutationMode::Aliased] {
        let cfg = IntelConfig {
            mode: IntelMode::On,
            no_cache: true,
            enable_global_atlas: false,
            mutation_mode: mode,
            ..Default::default()
        };
        let res = run_intelligence_pass(&files, &[], None, &cfg);
        assert!(
            !res.findings
                .iter()
                .any(|f| f.cwe == "CWE22" && f.line_number == 44),
            "[{mode:?}] FileInputStream.close() must not emit CWE22: {:?}",
            res.findings
        );
        assert!(
            res.findings
                .iter()
                .any(|f| f.cwe == "CWE89" && (48..=53).contains(&f.line_number)),
            "[{mode:?}] JavaBean getter without this. must propagate CWE89: {:?}",
            res.findings
        );
        assert!(
            res.findings
                .iter()
                .any(|f| f.cwe == "CWE78" && (55..=58).contains(&f.line_number)),
            "[{mode:?}] Interface dispatch must emit CWE78: {:?}",
            res.findings
        );
        assert!(
            !res.findings
                .iter()
                .any(|f| f.cwe == "CWE89" && (55..=58).contains(&f.line_number)),
            "[{mode:?}] Non-SQL *.execute must not emit CWE89: {:?}",
            res.findings
        );
        assert!(
            res.findings
                .iter()
                .any(|f| f.cwe == "CWE89" && (60..=70).contains(&f.line_number)),
            "[{mode:?}] Iterator next() after empty string init must emit CWE89: {:?}",
            res.findings
        );
        assert!(
            res.findings
                .iter()
                .any(|f| f.cwe == "CWE89" && (72..=79).contains(&f.line_number)),
            "[{mode:?}] DTO mapper field copy must emit CWE89: {:?}",
            res.findings
        );
    }
}

#[test]
fn universal_exception_msg_cwe209_code_exec_cwe94_and_higher_order_callables() {
    let files = vec![IntelSourceFile {
        file_path: "general_channels.py".to_string(),
        language: "python".to_string(),
        code: r#"
import operator
import subprocess
from flask import request

def leak_builtin_exc_vuln():
    token = request.args.get("tok")
    try:
        raise RuntimeError("Rejected token: " + token)
    except Exception as problem:
        return str(problem), 500

def static_exc_safe():
    try:
        raise RuntimeError("invalid payload")
    except Exception as problem:
        return str(problem), 500

def dyn_attrgetter_cmd_vuln(payload):
    invoker = operator.attrgetter("run")(subprocess)
    return invoker(f"printf {payload}", shell=True)

def dyn_attrgetter_cmd_safe():
    invoker = operator.attrgetter("run")(subprocess)
    return invoker(["printf", "ok"], shell=False)

def dyn_getattr_cmd_vuln(payload):
    invoker = getattr(subprocess, "run")
    return invoker(f"printf {payload}", shell=True)

def make_runner(term):
    def inner(conn):
        return conn.cursor().execute("SELECT id FROM docs WHERE k = '" + term + "'").fetchall()
    return inner

def closure_factory_vuln(conn, term):
    fn = make_runner(term)
    return fn(conn)

def closure_factory_safe(conn):
    fn = make_runner("static_key")
    return fn(conn)
"#
        .to_string(),
    }];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        enable_global_atlas: false,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);

    assert!(
        res.findings
            .iter()
            .any(|f| f.cwe == "CWE209" && (6..=12).contains(&f.line_number)),
        "expected CWE209 on tainted built-in exception message returned with HTTP 500: {:?}",
        res.findings
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.cwe == "CWE209" && (13..=19).contains(&f.line_number)),
        "static exception message must NOT trigger CWE209: {:?}",
        res.findings
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.cwe == "CWE78" && (20..=24).contains(&f.line_number)),
        "attrgetter('run')(subprocess) with shell=True must trigger CWE78: {:?}",
        res.findings
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.cwe == "CWE78" && (25..=28).contains(&f.line_number)),
        "attrgetter('run')(subprocess) with shell=False must stay clean: {:?}",
        res.findings
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.cwe == "CWE78" && (29..=32).contains(&f.line_number)),
        "getattr(subprocess, 'run') with shell=True must trigger CWE78: {:?}",
        res.findings
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.cwe == "CWE89" && (33..=42).contains(&f.line_number)),
        "closure factory capturing outer param must propagate CWE89: {:?}",
        res.findings
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.cwe == "CWE89" && f.line_number >= 43),
        "closure factory called with constant must stay clean: {:?}",
        res.findings
    );
}

#[test]
fn python_param_logging_classifies_cwe117_vs_secret_cwe532() {
    let files = vec![IntelSourceFile {
        file_path: "audit_log_routes.py".to_string(),
        language: "python".to_string(),
        code: r#"
import logging

def record_visitor(visitor_name: str):
    logging.info("visit: " + visitor_name)

def record_secret(api_token: str):
    logging.info("tok: " + api_token)

def record_sanitized(visitor_name: str):
    clean = visitor_name.replace("\r", "").replace("\n", "")
    logging.info("visit: " + clean)
"#
        .to_string(),
    }];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        enable_global_atlas: false,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);
    assert!(
        res.findings
            .iter()
            .any(|f| f.cwe == "CWE117" && (4..=6).contains(&f.line_number)),
        "ordinary param logged must classify as CWE117: {:?}",
        res.findings
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.cwe == "CWE532" && (4..=6).contains(&f.line_number)),
        "ordinary param logged must NOT classify as CWE532: {:?}",
        res.findings
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.cwe == "CWE532" && (7..=9).contains(&f.line_number)),
        "secret param logged must stay CWE532: {:?}",
        res.findings
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.cwe == "CWE117" && f.line_number >= 10),
        "CRLF-sanitized param logged must stay clean: {:?}",
        res.findings
    );
}

#[test]
fn canonical_file_to_path_guard_and_re_match_arg0_gating() {
    let files = vec![
        IntelSourceFile {
            file_path: "ArchiveSafe.java".to_string(),
            language: "java".to_string(),
            code: r#"
import java.io.*;
import java.nio.file.*;
import java.util.zip.*;

public class ArchiveSafe {
    public void extractChecked(InputStream raw, File baseDir) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(raw)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                File dest = new File(baseDir, entry.getName()).getCanonicalFile();
                if (!dest.toPath().startsWith(baseDir.getCanonicalFile().toPath())) {
                    throw new IOException("escape");
                }
                Files.copy(zis, dest.toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
        }
    }
}
"#
            .to_string(),
        },
        IntelSourceFile {
            file_path: "regex_routes.py".to_string(),
            language: "python".to_string(),
            code: r#"
import re

def match_dyn_vuln(user_pat: str, text: str):
    return re.search(user_pat, text)

def match_const_safe(user_text: str):
    return re.search(r"^[a-z0-9]+$", user_text)
"#
            .to_string(),
        },
    ];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        enable_global_atlas: false,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);
    assert!(
        !res.findings
            .iter()
            .any(|f| f.file_path == "ArchiveSafe.java" && f.cwe == "CWE22" && f.line_number >= 13),
        "canonical File.getCanonicalFile().toPath().startsWith() guard must suppress Files.copy CWE22: {:?}",
        res.findings
    );
    assert!(
        res.findings
            .iter()
            .any(|f| f.file_path == "regex_routes.py" && f.cwe == "CWE400" && (4..=6).contains(&f.line_number)),
        "dynamic re.search arg 0 must trigger CWE400: {:?}",
        res.findings
    );
    assert!(
        !res.findings
            .iter()
            .any(|f| f.file_path == "regex_routes.py" && f.cwe == "CWE400" && f.line_number >= 7),
        "constant re.search pattern with tainted haystack must stay clean: {:?}",
        res.findings
    );
}

#[test]
fn output_param_exclusion_and_exact_segment_xss_prevent_printstacktrace_fps() {
    let java_code = r#"
import java.io.PrintWriter;
public class OutputParamTest {
    public void dumpErr(Exception ex, PrintWriter pw) {
        ex.printStackTrace(pw);
    }
    public void callDecoy(Exception ex, PrintWriter pw, String tag) {
        myprintStackTrace(pw);
        blueprint(tag);
        fingerprint(tag);
    }
    private void myprintStackTrace(PrintWriter pw) {}
    private void blueprint(String s) {}
    private void fingerprint(String s) {}
}
"#;
    let files = vec![IntelSourceFile {
        file_path: "OutputParamTest.java".to_string(),
        language: "java".to_string(),
        code: java_code.to_string(),
    }];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        cache_dir: None,
        enable_global_atlas: false,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);
    assert!(
        res.findings.iter().any(|f| f.cwe == "CWE209" && f.line_number == 5),
        "expected CWE209 from YAML ast_rule on ex.printStackTrace(pw): {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.cwe == "CWE79"),
        "printStackTrace/myprintStackTrace/blueprint/fingerprint must never emit CWE79: {:?}",
        res.findings
    );
}

#[test]
fn sink_args_gating_and_python_ldap_search_s() {
    let py_code = r#"
import ldap
import ldap.filter
from flask import HttpResponse, render_template_string

def ldap_vuln(conn, mail):
    return conn.search_s("dc=corp", ldap.SCOPE_SUBTREE, f"(mail={mail})")

def ldap_safe(conn, mail):
    esc = ldap.filter.escape_filter_chars(mail)
    return conn.search_s("dc=corp", ldap.SCOPE_SUBTREE, f"(mail={esc})")

def django_search_safe(queryset, term):
    return queryset.search(term)

def resp_kw_vuln(user):
    return HttpResponse(status=200, content=user)

def resp_kw_safe(user):
    return HttpResponse("ok", status=user)

def tmpl_ctx_safe(user):
    return render_template_string("hi {{n}}", n=user)
"#;
    let java_code = r#"
import org.springframework.web.client.RestTemplate;
import org.springframework.expression.ExpressionParser;
import java.nio.file.Files;
import java.nio.file.Path;
import java.io.IOException;

public class SinkArgsTest {
    public String restConstSafe(RestTemplate rt, String id) {
        return rt.getForObject("https://api.internal.example/items/{id}", String.class, id);
    }
    public String restTaintedVuln(RestTemplate rt, String url) {
        return rt.getForObject(url, String.class);
    }
    public void writeConstPathSafe(String body) throws IOException {
        Files.writeString(Path.of("/tmp/out.txt"), body);
    }
    public Object spelRecvVuln(ExpressionParser parser, String expr) {
        return parser.parseExpression(expr).getValue();
    }
}
"#;
    let files = vec![
        IntelSourceFile {
            file_path: "sink_args_py.py".to_string(),
            language: "python".to_string(),
            code: py_code.to_string(),
        },
        IntelSourceFile {
            file_path: "SinkArgsTest.java".to_string(),
            language: "java".to_string(),
            code: java_code.to_string(),
        },
    ];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        cache_dir: None,
        enable_global_atlas: false,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);

    // Python LDAP search_s
    assert!(
        res.findings.iter().any(|f| f.file_path == "sink_args_py.py" && f.cwe == "CWE90" && f.line_number == 7),
        "ldap search_s vuln must fire CWE90: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "sink_args_py.py" && f.cwe == "CWE90" && f.line_number >= 9),
        "escaped ldap search_s and queryset.search must stay clean: {:?}",
        res.findings
    );
    // Python HttpResponse kwarg gating
    assert!(
        res.findings.iter().any(|f| f.file_path == "sink_args_py.py" && f.cwe == "CWE79" && f.line_number == 17),
        "HttpResponse(status=200, content=user) must fire CWE79: {:?}",
        res.findings
    );
    assert!(
        !res.findings.iter().any(|f| f.file_path == "sink_args_py.py" && f.cwe == "CWE79" && f.line_number >= 19),
        "HttpResponse(ok, status=user) and render_template_string ctx kwarg must stay clean: {:?}",
        res.findings
    );
    // Java RestTemplate arg-0 gating
    assert!(
        !res.findings.iter().any(|f| f.file_path == "SinkArgsTest.java" && f.cwe == "CWE918" && f.line_number == 10),
        "RestTemplate constant URL with tainted template arg must stay clean: {:?}",
        res.findings
    );
    assert!(
        res.findings.iter().any(|f| f.file_path == "SinkArgsTest.java" && f.cwe == "CWE918" && f.line_number == 13),
        "RestTemplate tainted arg 0 URL must fire CWE918: {:?}",
        res.findings
    );
    // Java Files.writeString constant path with tainted body
    assert!(
        !res.findings.iter().any(|f| f.file_path == "SinkArgsTest.java" && f.cwe == "CWE22" && f.line_number == 16),
        "Files.writeString constant path with tainted content must stay clean: {:?}",
        res.findings
    );
}

#[test]
fn intel_owned_cwes_drops_classic_only_findings_when_opted_in() {
    let py_code = "from flask import redirect, request\ndef ok_route():\n    return redirect('/home')\n";
    let files = vec![IntelSourceFile {
        file_path: "owned_test.py".to_string(),
        language: "python".to_string(),
        code: py_code.to_string(),
    }];
    let fake_classic = vec![rules::Finding {
        cwe: "CWE601".to_string(),
        title: "Classic Redirect".to_string(),
        description: "fake classic".to_string(),
        file_path: "owned_test.py".to_string(),
        line_number: 3,
        severity: "HIGH".to_string(),
        ..Default::default()
    }];
    // Default (empty intel_owned_cwes): preserves classic finding
    let default_res = run_intelligence_pass(&files, &fake_classic, None, &IntelConfig::default());
    assert!(default_res.findings.iter().any(|f| f.cwe == "CWE601" && f.line_number == 3));

    // Opt-in intel_owned_cwes = ["CWE-601"]: drops classic-only finding on analyzed file
    let owned_cfg = IntelConfig {
        intel_owned_cwes: vec!["CWE-601".to_string()],
        enable_global_atlas: false,
        ..Default::default()
    };
    let owned_res = run_intelligence_pass(&files, &fake_classic, None, &owned_cfg);
    assert!(!owned_res.findings.iter().any(|f| f.cwe == "CWE601" && f.line_number == 3));
}

#[test]
fn java_chained_sink_args_http_builder_header_and_spel_root_precision() {
    let java_code = r#"
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.http.HttpMethod;
import org.springframework.web.client.RestTemplate;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

public class JavaPrecisionV4 {
    public String httpVuln(String destUrl) throws Exception {
        HttpClient client = HttpClient.newHttpClient();
        HttpRequest req = HttpRequest.newBuilder().uri(URI.create(destUrl)).GET().build();
        return client.send(req, HttpResponse.BodyHandlers.ofString()).body();
    }
    public String httpHeaderSafe(String reqId) throws Exception {
        HttpClient client = HttpClient.newHttpClient();
        HttpRequest req = HttpRequest.newBuilder()
            .uri(URI.create("https://metrics.internal/health"))
            .header("X-Req-Id", reqId)
            .GET()
            .build();
        return client.send(req, HttpResponse.BodyHandlers.ofString()).body();
    }
    public String exchangeVuln(RestTemplate rt, String url) {
        return rt.exchange(url, HttpMethod.GET, null, String.class).getBody();
    }
    public String exchangeSafe(RestTemplate rt, String id) {
        return rt.exchange("https://svc.internal/u/{id}", HttpMethod.GET, null, String.class, id).getBody();
    }
    public Object spelVuln(String expr) {
        ExpressionParser p = new SpelExpressionParser();
        return p.parseExpression(expr).getValue();
    }
    public Object spelRootSafe(Object root) {
        ExpressionParser p = new SpelExpressionParser();
        return p.parseExpression("1 + 2").getValue(root);
    }
}
"#;
    let files = vec![IntelSourceFile {
        file_path: "JavaPrecisionV4.java".to_string(),
        language: "java".to_string(),
        code: java_code.to_string(),
    }];
    let cfg = IntelConfig {
        mode: IntelMode::On,
        cache_dir: None,
        enable_global_atlas: false,
        ..Default::default()
    };
    let res = run_intelligence_pass(&files, &[], None, &cfg);
    assert!(res.findings.iter().any(|f| f.cwe == "CWE918" && f.line_number == 15), "httpVuln: {:?}", res.findings);
    assert!(!res.findings.iter().any(|f| f.cwe == "CWE918" && f.line_number == 24), "httpHeaderSafe: {:?}", res.findings);
    assert!(res.findings.iter().any(|f| f.cwe == "CWE918" && f.line_number == 27), "exchangeVuln: {:?}", res.findings);
    assert!(!res.findings.iter().any(|f| f.cwe == "CWE918" && f.line_number == 30), "exchangeSafe: {:?}", res.findings);
    assert!(res.findings.iter().any(|f| f.cwe == "CWE94" && f.line_number == 34), "spelVuln: {:?}", res.findings);
    assert!(!res.findings.iter().any(|f| f.cwe == "CWE94" && f.line_number == 38), "spelRootSafe: {:?}", res.findings);
}
