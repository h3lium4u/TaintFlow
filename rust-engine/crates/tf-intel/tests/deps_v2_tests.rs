//! Regression tests for `tf-deps v2`:
//! - P0 cross-file import-scoped summary isolation (no bare-name collisions across files)
//! - Deep internal chaining inside external dependencies (`MAX_INTERNAL_DEPTH = 3`)
//! - Pure-Rust `.jar` / `.class` bytecode call-graph reader integration

use std::fs;
use std::path::PathBuf;
use tf_intel::{run_intelligence_pass, IntelConfig, IntelMode, IntelSourceFile};
use tf_summary::MutationMode;

fn temp_dir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("tf_deps_v2_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

#[test]
fn import_scoped_deps_prevent_cross_file_bare_method_collisions() {
    let dir = temp_dir("isolation");
    let dep_dir = dir.join("ext_pkg");
    fs::create_dir_all(&dep_dir).unwrap();
    // External dependency exposes a dangerous `load(data)` that reaches `eval`
    fs::write(
        dep_dir.join("danger_mod.py"),
        r#"
def _inner_a(x):
    return _inner_b(x)

def _inner_b(x):
    return eval(x)

def load(payload):
    return _inner_a(payload)
"#,
    )
    .unwrap();

    // Caller A imports `danger_mod` and calls `danger_mod.load(user_expr)` -> MUST flag CWE-94 via 3-hop chain!
    let caller_vuln = IntelSourceFile {
        file_path: dir.join("caller_vuln.py").to_string_lossy().to_string(),
        language: "python".to_string(),
        code: r#"
import danger_mod

def handle_rule(user_expr):
    return danger_mod.load(user_expr)
"#
        .to_string(),
    };

    // Caller B does NOT import `danger_mod` and calls an unrelated safe `cfg.load(user_key)` -> MUST stay clean!
    let caller_safe = IntelSourceFile {
        file_path: dir.join("caller_safe.py").to_string_lossy().to_string(),
        language: "python".to_string(),
        code: r#"
class LocalConfig:
    def load(self, key):
        return {"k": key}

def read_setting(user_key):
    cfg = LocalConfig()
    return cfg.load(user_key)
"#
        .to_string(),
    };

    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        mutation_mode: MutationMode::Receiver,
        dep_paths: vec![dir.clone(), dep_dir.clone()],
        enable_dep_summary: true,
        enable_semantic_infer: false,
        ..IntelConfig::default()
    };

    let res = run_intelligence_pass(&[caller_vuln.clone(), caller_safe.clone()], &[], None, &cfg);
    let vuln_hits: Vec<_> = res
        .findings
        .iter()
        .filter(|f| f.file_path.ends_with("caller_vuln.py") && f.cwe.contains("94"))
        .collect();
    let safe_hits: Vec<_> = res
        .findings
        .iter()
        .filter(|f| f.file_path.ends_with("caller_safe.py"))
        .collect();

    assert!(
        !vuln_hits.is_empty(),
        "expected 3-hop transitive CWE-94 finding in caller_vuln.py; stats={:?}; gaps={:?}; got={:?}",
        res.stats,
        res.gap_ledger.records(),
        res.findings
    );
    assert!(
        safe_hits.is_empty(),
        "unrelated caller_safe.py must NOT suffer cross-file 'load' collision FP: {:?}",
        safe_hits
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pure_rust_jar_reader_extracts_invokes_from_stored_jar() {
    // Minimal synthetic Java class file (version 55.0) invoking `java/lang/Runtime.exec`
    let mut cls = Vec::new();
    cls.extend_from_slice(&0xCAFEBABEu32.to_be_bytes());
    cls.extend_from_slice(&0u16.to_be_bytes());
    cls.extend_from_slice(&55u16.to_be_bytes());
    // constant_pool_count = 10 (indices 1..=9)
    cls.extend_from_slice(&10u16.to_be_bytes());
    let push_utf8 = |buf: &mut Vec<u8>, s: &str| {
        buf.push(1);
        buf.extend_from_slice(&(s.len() as u16).to_be_bytes());
        buf.extend_from_slice(s.as_bytes());
    };
    push_utf8(&mut cls, "com/ext/Runner"); // 1
    cls.push(7);
    cls.extend_from_slice(&1u16.to_be_bytes()); // 2 Class Runner
    push_utf8(&mut cls, "java/lang/Runtime"); // 3
    cls.push(7);
    cls.extend_from_slice(&3u16.to_be_bytes()); // 4 Class Runtime
    push_utf8(&mut cls, "exec"); // 5
    push_utf8(&mut cls, "(Ljava/lang/String;)V"); // 6
    cls.push(12);
    cls.extend_from_slice(&5u16.to_be_bytes());
    cls.extend_from_slice(&6u16.to_be_bytes()); // 7 NameAndType
    cls.push(10);
    cls.extend_from_slice(&4u16.to_be_bytes());
    cls.extend_from_slice(&7u16.to_be_bytes()); // 8 Methodref Runtime.exec
    push_utf8(&mut cls, "Code"); // 9
    // access_flags, this_class=2, super_class=4, interfaces=0, fields=0
    cls.extend_from_slice(&0x0021u16.to_be_bytes());
    cls.extend_from_slice(&2u16.to_be_bytes());
    cls.extend_from_slice(&4u16.to_be_bytes());
    cls.extend_from_slice(&0u16.to_be_bytes());
    cls.extend_from_slice(&0u16.to_be_bytes());
    // 1 method: exec(String)V -> invokevirtual #8; return
    cls.extend_from_slice(&1u16.to_be_bytes());
    cls.extend_from_slice(&0x0001u16.to_be_bytes());
    cls.extend_from_slice(&5u16.to_be_bytes());
    cls.extend_from_slice(&6u16.to_be_bytes());
    cls.extend_from_slice(&1u16.to_be_bytes()); // 1 attr: Code
    let code = [0xB6u8, 0x00, 0x08, 0xB1];
    let code_attr_len = 2 + 2 + 4 + code.len() + 2 + 2;
    cls.extend_from_slice(&9u16.to_be_bytes());
    cls.extend_from_slice(&(code_attr_len as u32).to_be_bytes());
    cls.extend_from_slice(&2u16.to_be_bytes()); // max_stack
    cls.extend_from_slice(&2u16.to_be_bytes()); // max_locals
    cls.extend_from_slice(&(code.len() as u32).to_be_bytes());
    cls.extend_from_slice(&code);
    cls.extend_from_slice(&0u16.to_be_bytes()); // exc table
    cls.extend_from_slice(&0u16.to_be_bytes()); // attrs
    cls.extend_from_slice(&0u16.to_be_bytes()); // class attrs

    let parsed = tf_intel::jar_reader::parse_class_bytes(&cls).expect("valid class");
    assert_eq!(parsed.internal_name, "com/ext/Runner");
    assert_eq!(parsed.methods.len(), 1);
    assert_eq!(parsed.methods[0].name, "exec");
    assert!(parsed.methods[0]
        .outgoing_calls
        .iter()
        .any(|(c, m)| c == "java/lang/Runtime" && m == "exec"));
}

#[test]
fn imported_workspace_class_still_resolves_its_own_enclosing_summary() {
    let dir = temp_dir("same_ws_import");
    let callee_file = IntelSourceFile {
        file_path: dir.join("OpsBridge.java").to_string_lossy().to_string(),
        language: "java".to_string(),
        code: r#"
package com.example.ops;
import java.io.IOException;
public class OpsBridge {
    private Process spawn(String cmd) throws IOException {
        return Runtime.getRuntime().exec(cmd);
    }
    public Process probeHost(String hostArg) throws IOException {
        return spawn("ping -c 1 " + hostArg);
    }
}
"#
        .to_string(),
    };
    let caller_file = IntelSourceFile {
        file_path: dir.join("ProbeCtrl.java").to_string_lossy().to_string(),
        language: "java".to_string(),
        code: r#"
package com.example.app;
import com.example.ops.OpsBridge;
import java.io.IOException;
public class ProbeCtrl {
    public Process checkVuln(String userHost) throws IOException {
        OpsBridge bridge = new OpsBridge();
        return bridge.probeHost(userHost);
    }
    public Process checkSafe() throws IOException {
        OpsBridge bridge = new OpsBridge();
        return bridge.probeHost("127.0.0.1");
    }
}
"#
        .to_string(),
    };
    let cfg = IntelConfig {
        mode: IntelMode::On,
        no_cache: true,
        enable_dep_summary: false,
        ..IntelConfig::default()
    };
    let res = run_intelligence_pass(&[callee_file, caller_file], &[], None, &cfg);
    let vuln_hits: Vec<_> = res
        .findings
        .iter()
        .filter(|f| f.file_path.ends_with("ProbeCtrl.java") && f.cwe == "CWE78" && f.line_number <= 9)
        .collect();
    let safe_hits: Vec<_> = res
        .findings
        .iter()
        .filter(|f| f.file_path.ends_with("ProbeCtrl.java") && f.line_number >= 10)
        .collect();
    assert!(
        !vuln_hits.is_empty(),
        "expected CWE78 in ProbeCtrl.checkVuln; stats={:?}; gaps={:?}; got={:?}",
        res.stats,
        res.gap_ledger.records(),
        res.findings
    );
    assert!(safe_hits.is_empty(), "expected 0 safe hits in ProbeCtrl.checkSafe, got: {:?}", safe_hits);
    let _ = fs::remove_dir_all(&dir);
}
