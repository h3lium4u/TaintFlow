//! Pure-Rust, Zero-LLM Semantic API Inference Engine (`tf-infer`).
//!
//! Dynamically classifies unresolved external calls using 3 orthogonal signals:
//!   - Signal A: Ecosystem/domain morphological stems (from import path & receiver)
//!   - Signal B: Action verb stems (from method/constructor name)
//!   - Signal C: Call-site AST shape, dangerous arg position, & safe-mode dampening
//!
//! Dual-Signal Confidence Gate:
//!   Requires BOTH a domain stem match AND a matching sink verb/constructor shape
//!   exceeding `INFER_CONFIDENCE_THRESHOLD` (`0.75`). Generic verbs on ordinary
//!   business-logic receivers (e.g. `CacheStore.load`, `OrderRepo.get`, `Logger.info`)
//!   are hard-vetoed and score `0.0`.
//!
//! Contains NO benchmark library names and requires NO LLM, Ollama, or ML runtime.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use taint::CWE;
use tf_arena::TaintMask;

use crate::grammar::{is_proven_parameterized_call, GrammarMask};
use crate::summarizer::cwe_to_mask;

pub const INFER_CONFIDENCE_THRESHOLD: f32 = 0.75;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InferredApiDecision {
    pub language: String,
    pub callee: String,
    pub cwe: CWE,
    pub cwe_code: String,
    pub confidence: f32,
    pub target_arg_indices: Vec<usize>,
    pub rationale: String,
}

/// Splits an identifier or qualified call (`fooBar.raw_query_v2`) into lowercase morphological stems.
pub fn tokenize_stems(input: &str) -> Vec<String> {
    let mut stems = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = input.chars().collect();
    for i in 0..chars.len() {
        let ch = chars[i];
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                stems.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            continue;
        }
        // Split camelCase boundary: `rawQuery` -> `raw`, `query`; `HTMLResponse` -> `html`, `response`
        let prev_is_lower = i > 0 && chars[i - 1].is_ascii_lowercase();
        let next_is_lower = i + 1 < chars.len() && chars[i + 1].is_ascii_lowercase();
        if ch.is_ascii_uppercase() && !cur.is_empty() && (prev_is_lower || next_is_lower) {
            stems.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        stems.push(cur.to_ascii_lowercase());
    }
    stems
}

fn has_any(stems: &[String], candidates: &[&str]) -> bool {
    stems.iter().any(|s| candidates.contains(&s.as_str()))
}

fn is_hard_vetoed_verb(verb: &str) -> bool {
    matches!(
        verb,
        "add"
            | "append"
            | "extend"
            | "pop"
            | "push"
            | "items"
            | "keys"
            | "values"
            | "size"
            | "len"
            | "length"
            | "count"
            | "equals"
            | "hashcode"
            | "tostring"
            | "todict"
            | "tojson"
            | "info"
            | "debug"
            | "warn"
            | "warning"
            | "error"
            | "trace"
            | "log"
            | "update"
            | "clear"
            | "contains"
            | "startswith"
            | "endswith"
            | "strip"
            | "trim"
            | "lower"
            | "upper"
            | "split"
            | "join"
            | "replace"
            | "slice"
            | "sort"
            | "reverse"
            | "min"
            | "max"
            | "sum"
            | "copyfile"
            | "close"
            | "flush"
            | "isvalid"
            | "issafe"
    )
}

fn is_sanitizer_or_safe_call(full_low: &str, method_stems: &[String]) -> bool {
    let full_stems = tokenize_stems(full_low);
    let has_unsafe = has_any(&full_stems, &["unsafe", "insecure", "untrusted", "disable"]);
    if full_low.contains("defused")
        || full_low.contains("literal_eval")
        || full_low.contains("safe_substitute")
        || full_low.contains("send_from_directory")
        || full_low.contains("url_has_allowed_host")
        || (!has_unsafe
            && (has_any(&full_stems, &["safeconstructor", "safeloader"])
                || (has_any(&full_stems, &["safe"]) && has_any(&full_stems, &["loader", "constructor"]))))
    {
        return true;
    }
    has_any(
        method_stems,
        &[
            "escape",
            "sanitize",
            "quote",
            "clean",
            "encode",
            "parameterize",
            "bind",
            "verify",
            "allow",
            "whitelist",
            "allowlist",
        ],
    )
}

fn has_safe_config_literal(raw_low: &str) -> bool {
    let compact: String = raw_low.chars().filter(|c| !c.is_whitespace()).collect();
    let raw_stems = tokenize_stems(raw_low);
    let has_unsafe = has_any(&raw_stems, &["unsafe", "insecure", "untrusted"]);
    compact.contains("weights_only=true")
        || compact.contains("allow_pickle=false")
        || (!has_unsafe
            && (compact.contains("safeloader") && !compact.contains("unsafeloader")
                || compact.contains("safeconstructor")))
        || compact.contains("shell=false")
        || compact.contains("verify=true")
        || compact.contains("resolve_entities=false")
        || compact.contains("load_dtd=false")
        || compact.contains("no_network=true")
        || compact.contains("setregistrationrequired(true)")
        || compact.contains("disallow-doctype-decl")
        || compact.contains("access_external_dtd\",\"\"")
        || compact.contains("access_external_schema\",\"\"")
}

fn cwe_code_str(cwe: CWE) -> &'static str {
    match cwe {
        CWE::CWE22 => "CWE-22",
        CWE::CWE78 => "CWE-78",
        CWE::CWE79 => "CWE-79",
        CWE::CWE89 => "CWE-89",
        CWE::CWE90 => "CWE-90",
        CWE::CWE94 => "CWE-94",
        CWE::CWE113 => "CWE-113",
        CWE::CWE470 => "CWE-470",
        CWE::CWE502 => "CWE-502",
        CWE::CWE601 => "CWE-601",
        CWE::CWE611 => "CWE-611",
        CWE::CWE918 => "CWE-918",
        _ => "CWE-94",
    }
}

/// Checks if a call appears to be safely parameterized: arg 0 is a plain literal string
/// containing zero concatenation/interpolation (`+`, `f"`, `%`, `.format`).
pub fn looks_parameterized_literal_first_arg(raw_call: &str) -> bool {
    let Some(open) = raw_call.find('(') else {
        return false;
    };
    let inner = raw_call[open + 1..].trim();
    if inner.is_empty() {
        return false;
    }
    // Check if first arg starts with a plain quote (NOT f" / b")
    let starts_quote = inner.starts_with('"') || inner.starts_with('\'');
    if !starts_quote {
        return false;
    }
    let quote_ch = inner.as_bytes()[0] as char;
    let rest = &inner[1..];
    let Some(end_q) = rest.find(quote_ch) else {
        return false;
    };
    let after_q = rest[end_q + 1..].trim_start();
    // Safe only if literal is NOT concatenated or formatted with `%` / `.format(` / `+`
    if after_q.starts_with('+')
        || after_q.starts_with('%')
        || after_q.starts_with(".format(")
    {
        return false;
    }
    let lit_body = &rest[..end_q];
    // Presence of a bind placeholder or pure static literal with second arg
    after_q.starts_with(',')
        && (lit_body.contains('?')
            || lit_body.contains("%s")
            || lit_body.contains("$1")
            || lit_body.contains(':')
            || lit_body.contains("{0}"))
}

/// Infers whether an unresolved external call is a likely security sink using
/// pure-Rust multi-signal morphological + structural scoring (backward-compatible wrapper).
pub fn infer_unresolved_call_sink(
    language: &str,
    callee: &str,
    recv_type: Option<&str>,
    import_hints: &[String],
    raw_call: &str,
) -> Option<InferredApiDecision> {
    infer_unresolved_call_sink_v2(
        language,
        callee,
        recv_type,
        import_hints,
        raw_call,
        GrammarMask::NONE,
        TaintMask::EMPTY,
    )
}

/// Upgraded `tf-infer v2` 4-signal calibrated evidence combiner:
/// `S_domain + S_verb + S_grammar + S_shape - S_dampeners` with mandatory FP circuit breaker.
pub fn infer_unresolved_call_sink_v2(
    language: &str,
    callee: &str,
    recv_type: Option<&str>,
    import_hints: &[String],
    raw_call: &str,
    arg_grammar: GrammarMask,
    recv_hardened_cwes: TaintMask,
) -> Option<InferredApiDecision> {
    let callee_trim = callee.trim();
    if callee_trim.is_empty() || callee_trim == "unknown" {
        return None;
    }
    let full_low = callee_trim.to_ascii_lowercase();
    let raw_low = raw_call.to_ascii_lowercase();

    // Signal C: hard-veto explicit safe-mode configurations and proven parameterized calls
    if has_safe_config_literal(&raw_low) || is_proven_parameterized_call(raw_call) {
        return None;
    }

    // Split receiver vs method tail
    let (recv_part, method_part) = match callee_trim.rsplit_once('.') {
        Some((r, m)) => (r, m),
        None => ("", callee_trim),
    };
    let method_stems = tokenize_stems(method_part);
    if method_stems.is_empty() {
        return None;
    }
    let method_low = method_part.to_ascii_lowercase();

    // Hard-veto ordinary collection/data/logging/string helpers
    if is_hard_vetoed_verb(&method_low) {
        return None;
    }
    // Hard-veto known sanitizer/safe helpers
    if is_sanitizer_or_safe_call(&full_low, &method_stems) {
        return None;
    }

    // Build Signal A domain stems from receiver name, inferred receiver type, and ONLY matching import hints
    let mut domain_stems = tokenize_stems(recv_part);
    if let Some(ty) = recv_type {
        domain_stems.extend(tokenize_stems(ty));
    }
    // Include import hints whose tail matches receiver OR for bare-imported constructors (`Template(...)`, `RedirectResponse(...)`)
    let recv_low = recv_part.to_ascii_lowercase();
    let is_ctor_call = method_part
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_uppercase());
    for imp in import_hints {
        let imp_low = imp.to_ascii_lowercase();
        let imp_tail = imp_low.rsplit('.').next().unwrap_or(&imp_low);
        if (!recv_low.is_empty()
            && (imp_low == recv_low
                || imp_tail == recv_low
                || recv_low.contains(imp_tail)
                || imp_low.starts_with(&format!("{recv_low}."))))
            || (is_ctor_call && imp_tail == method_low)
        {
            domain_stems.extend(tokenize_stems(imp));
        }
        // Also collect broad import domain if the import path explicitly names a security-sensitive ecosystem
        if is_ctor_call
            && has_any(
                &tokenize_stems(&imp_low),
                &[
                    "http", "sql", "db", "template", "tmpl", "xml", "sax", "dom", "ldap",
                    "shell", "ssh", "script", "expr", "pickle", "yaml", "marshal", "redirect",
                ],
            )
            && (imp_low.ends_with(&format!(".{method_low}")) || imp_tail == method_low)
        {
            domain_stems.extend(tokenize_stems(&imp_low));
        }
    }

    // Hard-veto generic non-security DTO/business receivers without ecosystem stems
    let has_any_concat_shape = raw_low.contains('+')
        || raw_low.contains("f\"")
        || raw_low.contains("f'")
        || raw_low.contains(".format(")
        || raw_low.contains(" % ");

    // Score each CWE family via (Domain Stem + Verb Stem + Grammar + AST Shape)
    // FP circuit breaker: reject any CWE for which receiver is already HARDENED.
    let mut best: Option<(CWE, f32, Vec<usize>, &'static str)> = None;
    let mut consider = |cwe: CWE, score: f32, args: Vec<usize>, why: &'static str| {
        if recv_hardened_cwes.contains_any(cwe_to_mask(cwe)) {
            return;
        }
        if score >= INFER_CONFIDENCE_THRESHOLD
            && best.as_ref().is_none_or(|b| score > b.1)
        {
            best = Some((cwe, score, args, why));
        }
    };

    let concat_bonus = if has_any_concat_shape { 0.15 } else { 0.0 };
    let is_getter_method = method_low.starts_with("get")
        && method_low.len() > 3
        && method_part.as_bytes().get(3).is_some_and(|b| b.is_ascii_uppercase() || *b == b'_');
    let is_opaque_external_verb = has_any(
        &method_stems,
        &[
            "dispatch", "submit", "process", "invoke", "apply", "handle", "send", "request",
            "exec", "execute", "run", "query", "search", "eval", "evaluate", "render", "fetch",
            "open",
        ],
    );

    // 1. SQL Injection (CWE-89): domain stem + query/exec verb
    let sql_domain = has_any(
        &domain_stems,
        &[
            "sql", "db", "database", "jdbc", "pg", "postgres", "mysql", "sqlite", "cursor",
            "orm", "query", "rawsql",
        ],
    );
    let sql_verb = has_any(
        &method_stems,
        &["execute", "exec", "query", "raw", "extra", "fetch", "select"],
    );
    if sql_domain && sql_verb && !looks_parameterized_literal_first_arg(raw_call) {
        consider(CWE::CWE89, 0.78 + concat_bonus, vec![0], "SQL domain + execution/query verb");
    }

    // 2. SSRF (CWE-918): HTTP/URL/client domain + whole-method outbound verb
    // (NEVER match `getScheme`/`getHost`/`getUserInfo`/`getPath`/`getPort` getters!)
    let http_domain = has_any(
        &domain_stems,
        &["http", "https", "url", "uri", "curl", "webclient", "httpclient", "asyncclient", "transport"],
    );
    let http_verb = !is_getter_method
        && (matches!(
            method_low.as_str(),
            "get" | "post" | "put" | "patch" | "delete" | "head" | "request" | "fetch" | "open" | "send" | "setopt" | "execute" | "uri" | "url" | "httpget" | "httppost"
        ) || (is_ctor_call && matches!(method_low.as_str(), "httpget" | "httppost" | "httpput" | "httpdelete")));
    if http_domain && http_verb {
        consider(CWE::CWE918, 0.78 + concat_bonus, vec![0], "HTTP/network domain + outbound verb");
    }

    // 3. OS Command Injection (CWE-78): shell/ssh/process domain + exec/spawn verb
    let cmd_domain = has_any(
        &domain_stems,
        &["shell", "cmd", "command", "ssh", "pty", "proc", "process", "subprocess", "terminal", "exec"],
    );
    let cmd_verb = has_any(
        &method_stems,
        &["exec", "execute", "run", "spawn", "popen", "system", "command"],
    );
    if cmd_domain && cmd_verb {
        consider(CWE::CWE78, 0.80 + concat_bonus, vec![0], "Shell/SSH/process domain + execution verb");
    }

    // 4. SSTI / Expression / Code Injection (CWE-94): template/script/expr domain + render/eval verb
    let code_domain = has_any(
        &domain_stems,
        &[
            "template", "tmpl", "script", "engine", "expr", "expression", "eval", "lua",
            "redis", "jexl", "el",
        ],
    );
    let code_verb = has_any(
        &method_stems,
        &["template", "render", "generate", "eval", "evaluate", "compile", "process", "expression", "literal"],
    );
    let is_static_template_ctor = (method_low == "render" || method_low == "generate")
        && (recv_part.contains("Template(\"")
            || recv_part.contains("Template('")
            || recv_part.contains("template(\"")
            || recv_part.contains("template('"))
        && !recv_part.contains('+')
        && !recv_part.contains("f\"")
        && !recv_part.contains("f'")
        && !recv_part.contains(".format(");
    if code_domain && code_verb && !full_low.contains("re.compile") && !is_static_template_ctor {
        consider(CWE::CWE94, 0.80 + concat_bonus, vec![0], "Template/script/expression domain + eval/render verb");
    }

    // 5. XXE (CWE-611): XML/SAX/DOM/Schema domain + parse/validate verb
    let xml_domain = has_any(
        &domain_stems,
        &["xml", "sax", "dom", "minidom", "etree", "elementtree", "schema", "validator", "dtd", "xsl", "xslt", "soap"],
    );
    let xml_verb = has_any(
        &method_stems,
        &["parse", "fromstring", "from_string", "read", "validate", "schema", "transform"],
    );
    if xml_domain && xml_verb && !has_any(&domain_stems, &["json", "toml", "csv", "yaml"]) {
        consider(CWE::CWE611, 0.82 + concat_bonus, vec![0], "XML/schema domain + parser/validator verb");
    }

    // 6. Insecure Deserialization (CWE-502): ser/pickle/marshal/yaml/checkpoint domain + load/decode verb
    let deser_domain = has_any(
        &domain_stems,
        &["pickle", "marshal", "yaml", "shelve", "ser", "deser", "checkpoint", "unmarshal", "codec"],
    );
    let deser_verb = has_any(
        &method_stems,
        &["load", "loads", "decode", "open", "read", "fromxml", "object", "deserialize", "unpickle"],
    );
    if deser_domain && deser_verb {
        consider(CWE::CWE502, 0.80 + concat_bonus, vec![0], "Serialization domain + load/decode verb");
    }

    // 7. Path Traversal / Archive Slip (CWE-22): fs/file/archive/path domain + destructive/archive verb
    let fs_domain = has_any(
        &domain_stems,
        &["file", "fs", "fileutils", "archive", "shutil", "tar", "zip"],
    );
    let fs_verb = has_any(
        &method_stems,
        &["unpack", "extract", "read", "write", "move", "delete", "remove", "symlink", "open", "send"],
    );
    if fs_domain && fs_verb && method_low != "send_from_directory" && !full_low.contains("os.path") {
        // Only treat fileutils/archive/unpack/symlink or explicit write/move/send as sinks
        if has_any(&method_stems, &["unpack", "extract", "symlink", "move", "send"])
            || has_any(&domain_stems, &["fileutils", "archive"])
        {
            consider(CWE::CWE22, 0.78 + concat_bonus, vec![0], "Filesystem/archive domain + traversal verb");
        }
    }

    // 8. LDAP Injection (CWE-90): ldap/dir domain + search/lookup verb
    let ldap_domain = has_any(&domain_stems, &["ldap", "dircontext", "ldapcontext"]);
    let ldap_verb = has_any(&method_stems, &["search", "lookup", "filter", "bind"]);
    if ldap_domain && ldap_verb && !looks_parameterized_literal_first_arg(raw_call) {
        consider(CWE::CWE90, 0.82 + concat_bonus, vec![0, 1], "LDAP domain + search/lookup verb");
    }

    // 9. Open Redirect (CWE-601): redirect constructor/method
    if has_any(&method_stems, &["redirect", "redirectview", "redirectresponse", "httpresponseredirect"])
        && !raw_low.contains("url_has_allowed_host")
    {
        consider(CWE::CWE601, 0.80, vec![0], "Redirect constructor/method");
    }

    // 10. XSS (CWE-79): HTML response / mark_safe constructor/method
    if ((has_any(&method_stems, &["html"]) && has_any(&method_stems, &["response"]))
        || (has_any(&method_stems, &["mark"]) && has_any(&method_stems, &["safe"]))
        || (has_any(&method_stems, &["make"]) && has_any(&method_stems, &["response"]))
        || has_any(&method_stems, &["htmlresponse", "makeresponse"]))
        && !raw_low.contains("escape(")
    {
        consider(CWE::CWE79, 0.80, vec![0], "HTML response / mark-safe sink");
    }

    // 11. HTTP Header / CRLF Injection (CWE-113): ResponseEntity/header with tainted value
    if has_any(&domain_stems, &["responseentity", "httpresponse", "response"])
        && has_any(&method_stems, &["header", "addheader", "setheader"])
        && !raw_low.contains("replace(\"\\r\"")
        && !raw_low.contains("replace('\\r'")
    {
        consider(CWE::CWE113, 0.78, vec![0, 1], "HTTP response domain + header mutation verb");
    }

    // 12. Grammar-backed inference for opaque/cryptic external APIs (Phase 1 + Phase 4):
    // Even if receiver/method names give weak lexical clues (e.g. `acme.dispatch(sql)`),
    // high-confidence target grammar paired with an external action verb provides strong evidence.
    if !is_getter_method && is_opaque_external_verb && !arg_grammar.is_empty() {
        if arg_grammar.contains(GrammarMask::SQL) {
            consider(CWE::CWE89, 0.79, vec![0], "SQL grammar in tainted arg + external action verb");
        } else if arg_grammar.contains(GrammarMask::LDAP) {
            consider(CWE::CWE90, 0.79, vec![0, 1], "LDAP filter grammar in tainted arg + external action verb");
        } else if arg_grammar.contains(GrammarMask::TEMPLATE) {
            consider(CWE::CWE94, 0.77, vec![0], "Template/expression grammar in tainted arg + external action verb");
        } else if arg_grammar.contains(GrammarMask::SHELL) {
            consider(CWE::CWE78, 0.78, vec![0], "Shell command grammar in tainted arg + external action verb");
        } else if arg_grammar.contains(GrammarMask::URL) && has_any(&method_stems, &["fetch", "send", "open", "get", "post", "dispatch", "request"]) {
            consider(CWE::CWE918, 0.76, vec![0], "URL grammar in tainted arg + outbound action verb");
        }
    }

    let (cwe, confidence, target_arg_indices, rationale) = best?;
    Some(InferredApiDecision {
        language: language.to_ascii_lowercase(),
        callee: callee_trim.to_string(),
        cwe,
        cwe_code: cwe_code_str(cwe).to_string(),
        confidence,
        target_arg_indices,
        rationale: rationale.to_string(),
    })
}

/// Formats inferred API decisions into a reviewable, syntactically valid `ModelPack` YAML file.
pub fn export_inferred_decisions_yaml(decisions: &[InferredApiDecision], pack_name: &str) -> String {
    let mut out = String::new();
    out.push_str("# TaintFlow Zero-LLM Inferred Model Pack (`--export-inferred`)\n");
    out.push_str("# Review entries below before promoting to `.taintflow/models/`.\n\n");
    out.push_str(&format!("pack: {pack_name}\nversion: 1\n\nsources: []\nsinks:\n"));
    let mut seen = BTreeSet::new();
    for d in decisions {
        let key = (&d.language, &d.callee, &d.cwe_code);
        if !seen.insert(key) {
            continue;
        }
        out.push_str(&format!(
            "  - lang: {}\n    callee: \"{}\"\n    cwe: \"{}\"\n    args: {:?}\n    trust: \"Inferred\"\n    # confidence={:.2} ({})\n",
            d.language,
            d.callee.replace('"', "\\\""),
            d.cwe_code,
            d.target_arg_indices,
            d.confidence,
            d.rationale
        ));
    }
    if seen.is_empty() {
        out.push_str("  []\n");
    }
    out.push_str("propagators: []\nsanitizers: []\nclean_calls: []\nast_rules: []\n");
    out
}

/// Extracts simple imported module/class hints from a Python or Java source file.
pub fn extract_import_hints(code: &str, language: &str) -> Vec<String> {
    let mut hints = BTreeSet::new();
    if language == "python" {
        for raw in code.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if let Some(rest) = line.strip_prefix("from ") {
                if let Some((mod_part, items)) = rest.split_once(" import ") {
                    let m = mod_part.trim().trim_start_matches('.');
                    if !m.is_empty() {
                        hints.insert(m.to_string());
                    }
                    for it in items.split(',') {
                        let sym = it.split(" as ").next().unwrap_or("").trim().trim_matches(['(', ')']);
                        if !sym.is_empty() && sym != "*" {
                            hints.insert(format!("{m}.{sym}"));
                        }
                    }
                }
            } else if let Some(rest) = line.strip_prefix("import ") {
                for it in rest.split(',') {
                    let sym = it.split(" as ").next().unwrap_or("").trim();
                    if !sym.is_empty() {
                        hints.insert(sym.to_string());
                    }
                }
            }
        }
    } else if language == "java" {
        for raw in code.lines() {
            let line = raw.split("//").next().unwrap_or("").trim();
            if let Some(rest) = line.strip_prefix("import ") {
                let fq = rest
                    .trim()
                    .strip_prefix("static ")
                    .unwrap_or(rest)
                    .trim()
                    .trim_end_matches(';')
                    .trim();
                if !fq.is_empty() {
                    hints.insert(fq.to_string());
                }
            }
        }
    }
    hints.into_iter().collect()
}
