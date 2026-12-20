//! Enterprise CI/CD Interoperability:
//! - Spec-compliant SARIF 2.1.0 serializer (`codeFlows`, `relatedLocations`, `partialFingerprints`)
//! - Line-shift-resilient baseline fingerprinting (`--write-baseline`, `--baseline`)
//! - Inline suppressions (`# taintflow: ignore[CWE-89]` / `// taintflow: ignore[CWE-89]`)
//! - Workspace `.taintflowignore` / `.taintignore` glob & prefix matcher
//! - CI severity gating (`--fail-on <critical|high|medium|low|none>`)

use rules::Finding;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use tf_arena::DeterministicHasher;

pub const SARIF_SCHEMA_210: &str =
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";
pub const TAINTFLOW_INFO_URI: &str = "https://github.com/h3lium4u/TaintFlow";

/// Normalizes `"CWE89"` / `"cwe-89"` / `"CWE-89"` -> `"CWE-89"`.
pub fn normalize_cwe_id(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_uppercase();
    if let Some(rest) = trimmed.strip_prefix("CWE-") {
        format!("CWE-{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("CWE") {
        format!("CWE-{rest}")
    } else {
        trimmed
    }
}

/// Converts a file path into a forward-slash relative URI relative to `base`.
pub fn to_relative_uri(file_path: &str, base: &Path) -> String {
    let p = Path::new(file_path);
    let canon_base = base.canonicalize().unwrap_or_else(|_| base.to_path_buf());
    let rel = p
        .canonicalize()
        .ok()
        .and_then(|cp| cp.strip_prefix(&canon_base).ok().map(|r| r.to_path_buf()))
        .or_else(|| p.strip_prefix(base).ok().map(|r| r.to_path_buf()))
        .unwrap_or_else(|| p.to_path_buf());
    rel.to_string_lossy().replace('\\', "/")
}

fn cwe_digits(cwe_id: &str) -> Option<&str> {
    cwe_id
        .strip_prefix("CWE-")
        .filter(|d| !d.is_empty() && d.chars().all(|c| c.is_ascii_digit()))
}

fn severity_to_sarif_level(severity: &str) -> &'static str {
    match severity.to_ascii_uppercase().as_str() {
        "CRITICAL" | "HIGH" => "error",
        "MEDIUM" => "warning",
        _ => "note",
    }
}

fn line_text(source: Option<&str>, line_number: usize) -> &str {
    if line_number == 0 {
        return "";
    }
    source
        .and_then(|s| s.lines().nth(line_number.saturating_sub(1)))
        .map(str::trim)
        .unwrap_or("")
}

/// Finds the enclosing Python/Java function name for line-shift-resilient fingerprinting.
fn enclosing_symbol(source: Option<&str>, line_number: usize) -> String {
    let Some(src) = source else {
        return String::new();
    };
    let lines: Vec<&str> = src.lines().collect();
    let start = line_number.saturating_sub(1).min(lines.len().saturating_sub(1));
    for i in (0..=start).rev() {
        let t = lines[i].trim();
        let rest = t
            .strip_prefix("async def ")
            .or_else(|| t.strip_prefix("def "));
        if let Some(r) = rest {
            let name: String = r
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                return name;
            }
        }
        if (t.starts_with("public ")
            || t.starts_with("private ")
            || t.starts_with("protected "))
            && t.contains('(')
            && !t.contains(" class ")
        {
            let before_paren = t.split('(').next().unwrap_or("").trim();
            if let Some(name) = before_paren.split_whitespace().last() {
                let clean: String = name
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !clean.is_empty() {
                    return clean;
                }
            }
        }
    }
    String::new()
}

/// Deterministic partial fingerprint for SARIF `primaryLocationLineHash`.
pub fn primary_location_line_hash(
    rel_uri: &str,
    cwe_id: &str,
    source: Option<&str>,
    line_number: usize,
) -> String {
    let norm_line = line_text(source, line_number);
    let mut h = DeterministicHasher::new("taintflow.sarif.line-hash.v1");
    h.update_str(rel_uri);
    h.update_str(cwe_id);
    h.update_str(norm_line);
    h.finish().to_hex()
}

/// Line-shift-resilient baseline fingerprint: `BLAKE3(rel_uri | cwe_id | enclosing_symbol | norm_line)`.
pub fn compute_finding_fingerprint(f: &Finding, base: &Path, source: Option<&str>) -> String {
    let rel = to_relative_uri(&f.file_path, base);
    let cwe = normalize_cwe_id(&f.cwe);
    let sym = enclosing_symbol(source, f.line_number);
    let norm_line = line_text(source, f.line_number);
    let mut h = DeterministicHasher::new("taintflow.baseline.fp.v1");
    h.update_str(&rel);
    h.update_str(&cwe);
    h.update_str(&sym);
    h.update_str(norm_line);
    h.finish().to_hex()
}

pub fn write_baseline(path: &Path, fingerprints: &[String]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let sorted: BTreeSet<&String> = fingerprints.iter().collect();
    let payload = json!({
        "schema": "taintflow.baseline.v1",
        "version": env!("CARGO_PKG_VERSION"),
        "count": sorted.len(),
        "fingerprints": sorted,
    });
    let text = serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?;
    fs::write(path, text).map_err(|e| e.to_string())
}

pub fn load_baseline(path: &Path) -> Result<BTreeSet<String>, String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let val: Value = serde_json::from_str(text.strip_prefix('\u{feff}').unwrap_or(&text))
        .map_err(|e| e.to_string())?;
    let arr = val
        .get("fingerprints")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "baseline JSON missing 'fingerprints' array".to_string())?;
    Ok(arr
        .iter()
        .filter_map(|v| v.as_str().map(ToString::to_string))
        .collect())
}

/// Checks inline suppressions on the finding line or the immediately preceding line:
/// - Python: `# taintflow: ignore`, `# taintflow: ignore[CWE-89]`, `# taintflow: ignore[CWE-89, CWE-79] -- reason`
/// - Java:   `// taintflow: ignore`, `// taintflow: ignore[CWE-89]`, `// taintflow: ignore[CWE-89, CWE-79] -- reason`
#[inline]
fn contains_taintflow_marker(s: &str) -> bool {
    let bytes = s.as_bytes();
    const NEEDLE: &[u8] = b"taintflow:";
    if bytes.len() < NEEDLE.len() {
        return false;
    }
    bytes
        .windows(NEEDLE.len())
        .any(|w| w.iter().zip(NEEDLE).all(|(&a, &b)| a.to_ascii_lowercase() == b))
}

pub fn is_inline_suppressed(source: &str, line_number: usize, cwe: &str) -> bool {
    if line_number == 0 || !contains_taintflow_marker(source) {
        return false;
    }
    let target_cwe = normalize_cwe_id(cwe);
    let start_idx = line_number.saturating_sub(2);
    let take_count = if line_number >= 2 { 2 } else { 1 };
    for line in source.lines().skip(start_idx).take(take_count) {
        if line_matches_suppression(line, &target_cwe) {
            return true;
        }
    }
    false
}

fn line_matches_suppression(line: &str, target_cwe: &str) -> bool {
    let comment_body = if let Some((_, after)) = line.split_once("//") {
        after
    } else if let Some((_, after)) = line.split_once('#') {
        after
    } else {
        return false;
    };
    let low = comment_body.to_ascii_lowercase();
    let Some(pos) = low.find("taintflow:") else {
        return false;
    };
    let after_prefix = comment_body[pos + "taintflow:".len()..].trim_start();
    let after_low = after_prefix.to_ascii_lowercase();
    let Some(rest) = after_low.strip_prefix("ignore") else {
        return false;
    };
    let rest_trim = rest.trim_start();
    if let Some(bracketed) = rest_trim.strip_prefix('[') {
        let Some((list_part, _)) = bracketed.split_once(']') else {
            return false;
        };
        return list_part
            .split(',')
            .map(normalize_cwe_id)
            .any(|c| c == target_cwe);
    }
    // Bare `taintflow: ignore` (optionally followed by `-- reason`, whitespace, or EOL)
    rest_trim.is_empty()
        || rest_trim.starts_with("--")
        || rest_trim.starts_with('-')
        || rest_trim.starts_with('(')
}

/// Loads ignore patterns from `.taintflowignore` and `.taintignore` under `base`.
pub fn load_ignore_patterns(base: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for fname in [".taintflowignore", ".taintignore"] {
        let p = base.join(fname);
        if let Ok(content) = fs::read_to_string(p) {
            for raw in content.lines() {
                let line = raw.strip_prefix('\u{feff}').unwrap_or(raw).trim();
                if !line.is_empty() && !line.starts_with('#') {
                    out.push(line.replace('\\', "/"));
                }
            }
        }
    }
    out
}

/// Matches a relative forward-slash path against `.taintflowignore` glob/prefix/dir rules.
pub fn is_path_ignored(file_path: &Path, base: &Path, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let rel = to_relative_uri(&file_path.to_string_lossy(), base);
    let segments: Vec<&str> = rel.split('/').collect();
    for pat in patterns {
        let p = pat.trim_start_matches("./").trim_end_matches('/');
        if p.is_empty() {
            continue;
        }
        // Plain directory or file name match (no slash, no wildcard)
        if !p.contains('/') && !p.contains('*') && !p.contains('?') {
            if segments.iter().any(|s| s.eq_ignore_ascii_case(p)) {
                return true;
            }
            continue;
        }
        // Directory / path prefix match
        if !p.contains('*') && !p.contains('?') {
            if rel.eq_ignore_ascii_case(p)
                || rel
                    .to_ascii_lowercase()
                    .starts_with(&format!("{}/", p.to_ascii_lowercase()))
            {
                return true;
            }
            continue;
        }
        if simple_glob_match(&p.to_ascii_lowercase(), &rel.to_ascii_lowercase()) {
            return true;
        }
        // Also match `*.ext` or `*_test.py` against filename alone
        if !p.contains('/') {
            if let Some(fname) = segments.last() {
                if simple_glob_match(&p.to_ascii_lowercase(), &fname.to_ascii_lowercase()) {
                    return true;
                }
            }
        }
    }
    false
}

/// Lightweight glob matcher supporting `**`, `*`, and `?` without external dependencies.
fn simple_glob_match(pattern: &str, text: &str) -> bool {
    fn rec(p: &[char], t: &[char], pi: usize, ti: usize) -> bool {
        if pi == p.len() {
            return ti == t.len();
        }
        if pi + 1 < p.len() && p[pi] == '*' && p[pi + 1] == '*' {
            // Skip consecutive stars and optional following slash
            let mut next_pi = pi + 2;
            while next_pi < p.len() && p[next_pi] == '*' {
                next_pi += 1;
            }
            if next_pi < p.len() && p[next_pi] == '/' {
                next_pi += 1;
            }
            // Match zero or more characters (including '/')
            for next_ti in ti..=t.len() {
                if rec(p, t, next_pi, next_ti) {
                    return true;
                }
            }
            return false;
        }
        if p[pi] == '*' {
            // Match zero or more non-'/' characters
            let mut next_ti = ti;
            loop {
                if rec(p, t, pi + 1, next_ti) {
                    return true;
                }
                if next_ti >= t.len() || t[next_ti] == '/' {
                    break;
                }
                next_ti += 1;
            }
            return false;
        }
        if ti < t.len() && (p[pi] == '?' && t[ti] != '/' || p[pi] == t[ti]) {
            return rec(p, t, pi + 1, ti + 1);
        }
        false
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    rec(&p, &t, 0, 0)
}

/// Returns true if any active finding meets or exceeds `--fail-on <threshold>`.
pub fn should_fail_ci(findings: &[Finding], threshold: &str) -> bool {
    let min_level = match threshold.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        "none" | "" => return false,
        _ => 3,
    };
    findings.iter().any(|f| {
        if f.suppression.is_some() {
            return false;
        }
        let lvl = match f.severity.to_ascii_uppercase().as_str() {
            "CRITICAL" => 4,
            "HIGH" => 3,
            "MEDIUM" => 2,
            "LOW" => 1,
            _ => 0,
        };
        lvl >= min_level
    })
}

/// Builds a spec-compliant SARIF 2.1.0 JSON report with `rules`, `codeFlows`,
/// `relatedLocations`, and deterministic `partialFingerprints`.
pub fn build_sarif_v210(
    findings: &[Finding],
    base: &Path,
    file_sources: &HashMap<String, String>,
) -> Value {
    let mut rules_by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::with_capacity(findings.len());

    for f in findings {
        if f.suppression.is_some() {
            continue;
        }
        let rule_id = normalize_cwe_id(&f.cwe);
        let level = severity_to_sarif_level(&f.severity);
        let rel_uri = to_relative_uri(&f.file_path, base);
        let src = file_sources.get(&f.file_path).map(String::as_str);
        let line_hash = primary_location_line_hash(&rel_uri, &rule_id, src, f.line_number);

        rules_by_id.entry(rule_id.clone()).or_insert_with(|| {
            let mut tags = vec!["security".to_string(), "taintflow".to_string()];
            let help_uri = cwe_digits(&rule_id).map(|digits| {
                tags.push(format!("external/cwe/cwe-{digits}"));
                format!("https://cwe.mitre.org/data/definitions/{digits}.html")
            });
            let mut rule_obj = json!({
                "id": rule_id,
                "name": rule_id,
                "shortDescription": { "text": f.title },
                "defaultConfiguration": { "level": level },
                "properties": { "tags": tags },
            });
            if let Some(uri) = help_uri {
                rule_obj["helpUri"] = json!(uri);
            }
            rule_obj
        });

        let mut related_locations: Vec<Value> = Vec::new();
        let mut thread_flow_locations: Vec<Value> = Vec::new();

        if let Some(ref cfp) = f.code_flow_path {
            for (idx, step) in cfp.iter().enumerate() {
                let step_uri = to_relative_uri(&step.file_path, base);
                let step_line = step.line_number.max(1);
                let loc_id = idx + 1;
                related_locations.push(json!({
                    "id": loc_id,
                    "physicalLocation": {
                        "artifactLocation": { "uri": step_uri },
                        "region": { "startLine": step_line, "startColumn": 1 }
                    },
                    "message": { "text": step.message }
                }));
                thread_flow_locations.push(json!({
                    "location": {
                        "id": loc_id,
                        "physicalLocation": {
                            "artifactLocation": { "uri": step_uri },
                            "region": { "startLine": step_line, "startColumn": 1 }
                        },
                        "message": { "text": step.message }
                    }
                }));
            }
        } else if let Some(ref witnesses) = f.witness {
            for (idx, w) in witnesses.iter().enumerate() {
                let loc_id = idx + 1;
                related_locations.push(json!({
                    "id": loc_id,
                    "physicalLocation": {
                        "artifactLocation": { "uri": rel_uri },
                        "region": { "startLine": f.line_number.max(1), "startColumn": 1 }
                    },
                    "message": { "text": w }
                }));
                thread_flow_locations.push(json!({
                    "location": {
                        "id": loc_id,
                        "physicalLocation": {
                            "artifactLocation": { "uri": rel_uri },
                            "region": { "startLine": f.line_number.max(1), "startColumn": 1 }
                        },
                        "message": { "text": w }
                    }
                }));
            }
        }

        let mut res_obj = json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": f.description },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": rel_uri },
                    "region": {
                        "startLine": f.line_number.max(1),
                        "startColumn": 1
                    }
                }
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": line_hash
            }
        });
        if !related_locations.is_empty() {
            res_obj["relatedLocations"] = Value::Array(related_locations);
        }
        if !thread_flow_locations.is_empty() {
            res_obj["codeFlows"] = json!([{
                "threadFlows": [{
                    "locations": thread_flow_locations
                }]
            }]);
        }
        if let Some(ref prov) = f.provenance {
            res_obj["properties"] = json!({
                "provenance": prov,
                "trustLevel": f.trust_level,
            });
        }
        results.push(res_obj);
    }

    let rules: Vec<Value> = rules_by_id.into_values().collect();
    json!({
        "$schema": SARIF_SCHEMA_210,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "TaintFlow SAST",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": TAINTFLOW_INFO_URI,
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rules::PathEntry;

    fn sample_finding(file_path: &str, line: usize, cwe: &str, severity: &str) -> Finding {
        Finding {
            cwe: cwe.to_string(),
            title: format!("Test {cwe}"),
            description: format!("Tainted flow for {cwe}"),
            file_path: file_path.to_string(),
            line_number: line,
            severity: severity.to_string(),
            suppression: None,
            code_flow_path: Some(vec![
                PathEntry {
                    file_path: file_path.to_string(),
                    line_number: line.saturating_sub(2).max(1),
                    message: "Source parameter enters".to_string(),
                },
                PathEntry {
                    file_path: file_path.to_string(),
                    line_number: line,
                    message: "Reaches SQL sink".to_string(),
                },
            ]),
            provenance: Some("intel".to_string()),
            trust_level: Some("Inferred".to_string()),
            witness: Some(vec!["source -> sink".to_string()]),
        }
    }

    #[test]
    fn sarif_v210_emits_rules_codeflows_and_fingerprints() {
        let base = Path::new("/repo");
        let fp = "/repo/src/handler.py";
        let mut sources = HashMap::new();
        sources.insert(
            fp.to_string(),
            "def run(q):\n    sql = 'SELECT ' + q\n    cur.execute(sql)\n".to_string(),
        );
        let findings = vec![sample_finding(fp, 3, "CWE89", "HIGH")];
        let sarif = build_sarif_v210(&findings, base, &sources);

        assert_eq!(sarif["version"], "2.1.0");
        assert!(sarif["$schema"].as_str().unwrap().contains("sarif-schema-2.1.0"));
        let run = &sarif["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], "TaintFlow SAST");
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0]["id"], "CWE-89");
        assert!(rules[0]["helpUri"].as_str().unwrap().ends_with("/89.html"));
        let tags = rules[0]["properties"]["tags"].as_array().unwrap();
        assert!(tags.iter().any(|t| t == "external/cwe/cwe-89"));

        let res = &run["results"][0];
        assert_eq!(res["ruleId"], "CWE-89");
        assert_eq!(res["level"], "error");
        assert_eq!(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "src/handler.py");
        assert!(res["partialFingerprints"]["primaryLocationLineHash"].as_str().unwrap().len() >= 16);
        assert_eq!(res["codeFlows"][0]["threadFlows"][0]["locations"].as_array().unwrap().len(), 2);
        assert_eq!(res["relatedLocations"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn baseline_fingerprint_is_resilient_to_line_shifts() {
        let base = Path::new("/repo");
        let f1 = sample_finding("/repo/app.py", 3, "CWE89", "HIGH");
        let f2 = sample_finding("/repo/app.py", 5, "CWE89", "HIGH");
        let s1 = "def query(x):\n    s = x\n    cur.execute(s)\n";
        let s2 = "# comment 1\n# comment 2\ndef query(x):\n    s = x\n    cur.execute(s)\n";
        assert_eq!(
            compute_finding_fingerprint(&f1, base, Some(s1)),
            compute_finding_fingerprint(&f2, base, Some(s2))
        );
    }

    #[test]
    fn inline_suppressions_python_and_java() {
        let py = "def f(x):\n    # taintflow: ignore[CWE-89] -- verified allowlist\n    cur.execute(x)\n    os.system(x) # taintflow: ignore[CWE-78]\n    eval(x) # taintflow: ignore[CWE-89]\n    exec(x) # taintflow: ignore -- legacy\n";
        assert!(is_inline_suppressed(py, 3, "CWE89"));
        assert!(!is_inline_suppressed(py, 3, "CWE78"));
        assert!(is_inline_suppressed(py, 4, "CWE-78"));
        assert!(!is_inline_suppressed(py, 5, "CWE94"));
        assert!(is_inline_suppressed(py, 6, "CWE94"));

        let java = "void f(String s) {\n    // taintflow: ignore[CWE-90, CWE-89] -- bound\n    ctx.search(s);\n}\n";
        assert!(is_inline_suppressed(java, 3, "CWE90"));
        assert!(is_inline_suppressed(java, 3, "CWE89"));
        assert!(!is_inline_suppressed(java, 3, "CWE78"));
    }

    #[test]
    fn taintflowignore_glob_and_prefix_matching() {
        let base = Path::new("/repo");
        let patterns = vec![
            "vendor".to_string(),
            "generated/proto".to_string(),
            "**/*_mock.py".to_string(),
        ];
        assert!(is_path_ignored(Path::new("/repo/vendor/lib.py"), base, &patterns));
        assert!(is_path_ignored(Path::new("/repo/generated/proto/Msg.java"), base, &patterns));
        assert!(is_path_ignored(Path::new("/repo/src/api/db_mock.py"), base, &patterns));
        assert!(!is_path_ignored(Path::new("/repo/src/api/real.py"), base, &patterns));
    }

    #[test]
    fn fail_on_severity_threshold() {
        let findings = vec![sample_finding("a.py", 1, "CWE89", "MEDIUM")];
        assert!(should_fail_ci(&findings, "low"));
        assert!(should_fail_ci(&findings, "medium"));
        assert!(!should_fail_ci(&findings, "high"));
        assert!(!should_fail_ci(&findings, "critical"));
        assert!(!should_fail_ci(&findings, "none"));
    }
}
