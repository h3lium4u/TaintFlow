use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use tf_summary::{
    decode_source, evaluate_ast_pattern_rules, AstPatternRule, ModelPackStore, ScopeGCatalog,
    ScopeGKind,
};

fn lang_from_ext(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "py" => "python",
        "java" => "java",
        other => panic!("unsupported fixture extension: {other}"),
    }
}

fn check_fixture(path: &Path, rules: &[AstPatternRule]) {
    let src = std::fs::read_to_string(path).unwrap();
    let lang = lang_from_ext(path);
    let mut expect: BTreeSet<(String, usize)> = BTreeSet::new();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    let mut oks = 0usize;

    for (i, line) in src.lines().enumerate() {
        let t = line
            .trim_start()
            .trim_start_matches(['#', '/'])
            .trim();
        let (is_rule, list) = if let Some(r) = t.strip_prefix("ruleid:") {
            (true, r)
        } else if let Some(r) = t.strip_prefix("ok:") {
            oks += 1;
            (false, r)
        } else {
            continue;
        };
        for id in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            ids.insert(id.to_string());
            if is_rule {
                expect.insert((id.to_string(), i + 2));
            }
        }
    }

    let got: BTreeSet<(String, usize)> = evaluate_ast_pattern_rules(rules, lang, &src)
        .into_iter()
        .filter(|h| ids.contains(&h.rule_id))
        .map(|h| (h.rule_id, h.line_number))
        .collect();

    assert!(oks > 0, "{}: needs at least one `ok:` case", path.display());
    assert_eq!(got, expect, "fixture mismatch in {}", path.display());
}

fn collect_fixtures(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_fixtures(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}

#[test]
fn all_yaml_config_rule_fixtures_pass() {
    let store = ModelPackStore::builtin_only();
    let rules = store.ast_rules();
    assert!(
        rules.len() >= 15,
        "expected built-in config AST rules loaded, got {}: {:?}",
        rules.len(),
        rules.iter().map(|r| &r.id).collect::<Vec<_>>()
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("rule_fixtures");
    let mut files = Vec::new();
    collect_fixtures(&root, &mut files);
    files.sort();
    assert!(!files.is_empty(), "no fixtures found in {}", root.display());

    for f in files {
        check_fixture(&f, rules);
        let src = std::fs::read_to_string(&f).unwrap();
        let lang = lang_from_ext(&f);
        let baseline: BTreeSet<(String, usize)> = evaluate_ast_pattern_rules(rules, lang, &src)
            .into_iter()
            .map(|h| (h.rule_id, h.line_number))
            .collect();
        for (label, raw) in encoding_variants(&src) {
            let decoded = decode_source(&raw);
            let got: BTreeSet<(String, usize)> =
                evaluate_ast_pattern_rules(rules, lang, &decoded)
                    .into_iter()
                    .map(|h| (h.rule_id, h.line_number))
                    .collect();
            assert_eq!(
                got, baseline,
                "metamorphic encoding variant '{label}' diverged on {}",
                f.display()
            );
        }
    }
}

fn encoding_variants(src: &str) -> Vec<(&'static str, Vec<u8>)> {
    let mut bom_utf8 = vec![0xEF, 0xBB, 0xBF];
    bom_utf8.extend_from_slice(src.as_bytes());

    let crlf = src.replace("\r\n", "\n").replace('\n', "\r\n").into_bytes();

    let mut bom_utf16le = vec![0xFF, 0xFE];
    for u in src.encode_utf16() {
        bom_utf16le.extend_from_slice(&u.to_le_bytes());
    }

    let mut bom_utf16be = vec![0xFE, 0xFF];
    for u in src.encode_utf16() {
        bom_utf16be.extend_from_slice(&u.to_be_bytes());
    }

    let mut trailing_nl = src.as_bytes().to_vec();
    trailing_nl.push(b'\n');

    vec![
        ("utf8-bom", bom_utf8),
        ("crlf", crlf),
        ("utf16le-bom", bom_utf16le),
        ("utf16be-bom", bom_utf16be),
        ("trailing-nl", trailing_nl),
    ]
}

#[test]
fn line_one_bom_decorator_matches_after_decode_source() {
    let store = ModelPackStore::builtin_only();
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(b"@csrf_exempt\ndef view(req):\n    return None\n");
    let decoded = decode_source(&bytes);
    let hits = evaluate_ast_pattern_rules(store.ast_rules(), "python", &decoded);
    assert!(
        hits.iter()
            .any(|h| h.rule_id == "py-csrf-exempt" && h.line_number == 1),
        "expected line-1 @csrf_exempt after BOM decode, got {hits:?}"
    );
}

#[test]
fn no_rust_sink_shadowed_by_builtin_yaml() {
    let store = ModelPackStore::builtin_only();
    for entry in ScopeGCatalog::all_entries() {
        if matches!(entry.kind, ScopeGKind::Sink { .. }) {
            assert!(
                !store.builtin_covers(entry.language, entry.canonical_symbol),
                "dead Rust ScopeGKind::Sink entry '{}' ({}) is shadowed by built-in YAML",
                entry.canonical_symbol,
                entry.language
            );
        }
    }
}

#[test]
fn v2_yaml_sink_requires_explicit_gating_and_known_cwe() {
    let missing_gate = r#"
pack: bad-sink-gate
version: 2
sinks:
  - lang: java
    callees: ["Foo.bar"]
    cwe: "CWE-918"
"#;
    let pack = ModelPackStore::parse_yaml(missing_gate).expect("yaml parses");
    assert!(pack.sinks[0].validate(pack.version, "test").is_err());

    let bad_cwe = r#"
pack: bad-sink-cwe
version: 2
sinks:
  - lang: java
    callees: ["Foo.bar"]
    cwe: "CWE-99999"
    args: [0]
"#;
    let pack2 = ModelPackStore::parse_yaml(bad_cwe).expect("yaml parses");
    assert!(pack2.sinks[0].validate(pack2.version, "test").is_err());
}

#[test]
fn invalid_regex_fails_rule_validation() {
    let bad_yaml = r#"
pack: bad-regex
version: 2
ast_rules:
  - id: bad-rx
    lang: python
    kind: assert
    cwe: "CWE-617"
    message: "bad"
    arg_regex_any:
      - "(unclosed["
"#;
    let pack = ModelPackStore::parse_yaml(bad_yaml).expect("yaml parses");
    assert!(pack.ast_rules[0].validate().is_err());
}
