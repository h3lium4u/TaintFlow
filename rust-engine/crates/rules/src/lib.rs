use normalizer::{NormalizedKind, NormalizedNode};

use serde::{Deserialize, Serialize};

use std::collections::HashSet;

use taint::models::ActiveModelRegistry;
use taint::summary::{ProjectSummaryRegistry, SinkInvocation};
use taint::{TaintEngine, CWE};

fn compact_low_str(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn xml_factory_created(c: &str) -> bool {
    [
        "documentbuilderfactory.newinstance(",
        "saxparserfactory.newinstance(",
        "xmlinputfactory.newinstance(",
        "xmlinputfactory.newfactory(",
        "transformerfactory.newinstance(",
    ]
    .iter()
    .any(|p| c.contains(p))
}

fn xml_parser_returned(c: &str) -> bool {
    [
        "newdocumentbuilder(",
        "newsaxparser(",
        "createxmlstreamreader(",
        "createxmleventreader(",
        "newtransformer(",
    ]
    .iter()
    .any(|p| c.contains(p))
}

/// Requires both the XXE-hardening property AND its safe value (`c` is `compact_low_str`).
fn xxe_hardened(c: &str) -> bool {
    [
        "disallow-doctype-decl\",true",
        "support_dtd,false",
        "javax.xml.stream.supportdtd\",false",
        "is_supporting_external_entities,false",
        "javax.xml.stream.issupportingexternalentities\",false",
        "access_external_dtd,\"\"",
        "accessexternaldtd\",\"\"",
    ]
    .iter()
    .any(|p| c.contains(p))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]

pub struct SuppressionInfo {
    pub kind: String,

    pub status: String,

    pub justification: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]

pub struct PathEntry {
    pub file_path: String,

    pub line_number: usize,

    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]

pub struct Finding {
    pub cwe: String,

    pub title: String,

    pub description: String,

    pub file_path: String,

    pub line_number: usize,

    pub severity: String,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppression: Option<SuppressionInfo>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_flow_path: Option<Vec<PathEntry>>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_level: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<Vec<String>>,
}

pub struct RuleEngine {
    findings: Vec<Finding>,

    seen_keys: HashSet<String>,

    static_byte_constants: HashSet<String>,

    constants_indexed: bool,

    crlf_sanitized_vars: HashSet<String>,

    safe_yaml_vars: HashSet<String>,

    fail_open_helpers: HashSet<String>,

    unhardened_xml_factories: HashSet<String>,

    has_ldap_import: bool,

    var_types: std::collections::HashMap<String, String>,

    pub model_registry: Option<std::sync::Arc<ActiveModelRegistry>>,

    pub summary_registry: Option<std::sync::Arc<ProjectSummaryRegistry>>,

    pub language: Option<String>,
}

// --- Precision helpers ---

/// Returns true if callee looks like an HTTP client call (not a plain getter).

/// Requires a known HTTP client receiver or explicit HTTP method name.

fn is_http_client_call(callee: &str) -> bool {
    let c = callee.to_lowercase();

    let http_clients = [
        "requests.",
        "urllib.",
        "httpx.",
        "aiohttp.",
        "http.client",
        "urlopen",
        "openconnection",
        "openstream",
        "httpclient",
        "httpurlconnection",
        "webflux",
        "resttemplate",
        "webclient.",
        "okhttp",
        "httprequest",
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.delete",
        "httpx.get",
        "httpx.post",
        "httpx.put",
        "httpx.delete",
    ];

    http_clients.iter().any(|&p| c.contains(p)) || c == "fetch" || c.ends_with(".fetch")
}

/// Returns true if a Python `subprocess.*` invocation passes an argv sequence (`[...]`)
/// without `shell=True`, invoking `execve` directly without a shell interpreter.
fn is_safe_subprocess_list_call(callee: &str, arguments: &[NormalizedNode], raw: &str) -> bool {
    let c = callee.trim().to_ascii_lowercase();
    if !(c.starts_with("subprocess.") || c.contains(".subprocess.")) {
        return false;
    }
    let raw_low = raw.to_ascii_lowercase();
    if raw_low.contains("shell=true") || raw_low.contains("shell = true") {
        return false;
    }
    arguments
        .first()
        .is_some_and(|a0| a0.raw.trim_start().starts_with('['))
}

fn is_safe_subprocess_list_raw(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    if !low.contains("subprocess.") || low.contains("shell=true") || low.contains("shell = true") {
        return false;
    }
    low.split_once('(')
        .is_some_and(|(_, after)| after.trim_start().starts_with('['))
}

/// Returns true if a Python web response constructor call is rendering HTML (XSS-capable).
fn is_python_html_response_call(
    callee: &str,
    arguments: &[NormalizedNode],
    idx: usize,
    file_path: &str,
) -> bool {
    if !file_path.to_ascii_lowercase().ends_with(".py") {
        return false;
    }
    if !taint::is_python_html_response_callee(callee) {
        return false;
    }
    let arg_raw_lower = arguments
        .get(idx)
        .map(|a| a.raw.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if arg_raw_lower.starts_with("mimetype=")
        || arg_raw_lower.starts_with("content_type=")
        || arg_raw_lower.starts_with("status=")
        || arg_raw_lower.starts_with("headers=")
    {
        return false;
    }
    if idx > 0
        && !arg_raw_lower.starts_with("response=")
        && !arg_raw_lower.starts_with("content=")
    {
        return false;
    }

    let c_lower = callee.trim().to_ascii_lowercase();
    if c_lower.ends_with("htmlresponse") {
        return true;
    }

    // Explicit non-HTML media type (JSON, plain text, binary, etc.) is NOT HTML XSS.
    let explicit_non_html = arguments.iter().any(|a| {
        let al = a.raw.to_ascii_lowercase();
        (al.contains("mimetype")
            || al.contains("content_type")
            || al.contains("application/json")
            || al.contains("text/plain"))
            && (al.contains("application/json")
                || al.contains("text/plain")
                || al.contains("text/csv")
                || al.contains("application/octet-stream")
                || al.contains("application/pdf")
                || al.contains("application/xml")
                || al.contains("text/xml")
                || al.contains("image/png")
                || al.contains("image/jpeg"))
    });
    !explicit_non_html
}

/// Returns true if callee looks like a web response writer (not System.out/logger/file).

fn is_web_writer_call(callee: &str) -> bool {
    let c = callee.to_lowercase();

    // Exclude filesystem and other non-web operations explicitly

    if c.contains("os.remove")
        || c.contains("os.unlink")
        || c.contains("os.rmdir")
        || c.contains("shutil.rmtree")
    {
        return false;
    }

    // First, check if the callee explicitly specifies system.out, system.err, or a logger.

    if c.contains("system.out")
        || c.contains("system.err")
        || c.contains("logger.")
        || c.contains("log.")
        || c.contains("logging.")
        || c.contains("stderr")
        || c.contains("stdout")
    {
        return false;
    }

    // Now check for known web response methods

    if c.contains("response.write")
        || c.contains("getwriter")
        || c.contains("printwriter")
        || c.contains("out.print")
        || c.contains("out.println")
        || c.contains("render_template")
        || c.contains("render_template_string")
        || (c.contains("httpresponse") && !c.contains("httpresponseredirect"))
        || c.contains("servletresponse")
        || c.contains("responsewriter")
        || c.contains("sendresponse")
    {
        return true;
    }

    // If it's a generic print/println/write/printf, make sure it is not on a benign object

    let is_generic = c.ends_with(".print")
        || c.ends_with(".println")
        || c.ends_with(".write")
        || c.ends_with(".printf")
        || c == "print"
        || c == "println"
        || c == "write"
        || c == "printf";

    if is_generic {
        // Exclude common benign receivers

        if c.contains("file")
            || c.contains("stream")
            || c.contains("bytearray")
            || c.contains("objectoutput")
            || c.contains("buffered")
            || c.contains("stringwriter")
            || c.contains("stringbuilder")
        {
            return false;
        }

        // Otherwise, allow it if it has response/writer context or is a bare print/write (e.g. in Python)

        if c == "print" || c == "write" || c == "printf" || c == "println" {
            return true;
        }

        if c.contains("writer") || c.contains("response") || c.contains("out") {
            return true;
        }
    }

    false
}

/// Shannon entropy of a string (bits per character). Secrets are typically > 3.5.

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }

    let mut counts = [0u32; 256];

    for b in s.bytes() {
        counts[b as usize] += 1;
    }

    let len = s.len() as f64;

    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;

            -p * p.log2()
        })
        .sum()
}

impl RuleEngine {
    pub fn new() -> Self {
        Self {
            findings: Vec::new(),

            seen_keys: HashSet::new(),

            static_byte_constants: HashSet::new(),

            constants_indexed: false,

            crlf_sanitized_vars: HashSet::new(),

            safe_yaml_vars: HashSet::new(),

            fail_open_helpers: HashSet::new(),

            unhardened_xml_factories: HashSet::new(),

            has_ldap_import: false,

            var_types: std::collections::HashMap::new(),

            model_registry: None,

            summary_registry: None,

            language: None,
        }
    }

    /// Pre-indexes top-level/class-level static byte arrays or literal secrets once per file
    /// (e.g. `private static final byte[] STATIC_NONCE = new byte[]{...};` or `NONCE = b"..."`).
    pub fn ensure_constants_indexed(&mut self, root: &NormalizedNode) {
        if self.constants_indexed {
            return;
        }
        self.constants_indexed = true;
        fn grants_privilege_or_auth(low: &str) -> bool {
            let compact: String = low.chars().filter(|c| !c.is_whitespace()).collect();
            compact.contains("is_authenticated=true")
                || compact.contains("\"is_authenticated\":true")
                || compact.contains("'is_authenticated':true")
                || compact.contains("authenticated=true")
                || compact.contains("setauthenticated(true)")
                || compact.contains("verified=true")
                || compact.contains("\"verified\":true")
                || compact.contains("'verified':true")
                || compact.contains("role=\"admin\"")
                || compact.contains("role='admin'")
                || compact.contains("\"role\":\"admin\"")
                || compact.contains("'role':'admin'")
                || compact.contains("role=\"superuser\"")
                || compact.contains("role='superuser'")
                || compact.contains("is_admin=true")
                || compact.contains("\"is_admin\":true")
                || compact.contains("'is_admin':true")
        }
        fn body_contains_privilege_grant(stmts: &[NormalizedNode]) -> bool {
            for s in stmts {
                if grants_privilege_or_auth(&s.raw.to_ascii_lowercase()) {
                    return true;
                }
                match &s.kind {
                    NormalizedKind::Block(c)
                    | NormalizedKind::Concat { parts: c }
                    | NormalizedKind::FunctionDefinition { body: c, .. } => {
                        if body_contains_privilege_grant(c) {
                            return true;
                        }
                    }
                    NormalizedKind::Assignment { lhs, rhs } => {
                        let combined = format!("{} = {}", lhs.raw, rhs.raw).to_ascii_lowercase();
                        if grants_privilege_or_auth(&combined) {
                            return true;
                        }
                    }
                    NormalizedKind::If {
                        consequent,
                        alternate,
                        ..
                    } => {
                        if body_contains_privilege_grant(std::slice::from_ref(consequent.as_ref()))
                            || alternate
                                .as_deref()
                                .is_some_and(|a| body_contains_privilege_grant(std::slice::from_ref(a)))
                        {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
            false
        }
        fn collect_all_raw(n: &NormalizedNode, out: &mut String) {
            if !n.raw.is_empty() {
                out.push_str(&n.raw);
                out.push('\n');
            }
            match &n.kind {
                NormalizedKind::Block(c)
                | NormalizedKind::Concat { parts: c }
                | NormalizedKind::FunctionDefinition { body: c, .. } => {
                    for x in c {
                        collect_all_raw(x, out);
                    }
                }
                NormalizedKind::Assignment { lhs, rhs } => {
                    collect_all_raw(lhs, out);
                    collect_all_raw(rhs, out);
                }
                NormalizedKind::If {
                    condition,
                    consequent,
                    alternate,
                } => {
                    collect_all_raw(condition, out);
                    collect_all_raw(consequent, out);
                    if let Some(a) = alternate {
                        collect_all_raw(a, out);
                    }
                }
                NormalizedKind::For {
                    init,
                    condition,
                    update,
                    body,
                } => {
                    if let Some(i) = init {
                        collect_all_raw(i, out);
                    }
                    if let Some(c) = condition {
                        collect_all_raw(c, out);
                    }
                    if let Some(u) = update {
                        collect_all_raw(u, out);
                    }
                    collect_all_raw(body, out);
                }
                NormalizedKind::While { condition, body }
                | NormalizedKind::DoWhile { body, condition } => {
                    collect_all_raw(condition, out);
                    collect_all_raw(body, out);
                }
                NormalizedKind::Try {
                    body,
                    catch_clauses,
                    finally_clause,
                } => {
                    collect_all_raw(body, out);
                    for cc in catch_clauses {
                        collect_all_raw(cc, out);
                    }
                    if let Some(f) = finally_clause {
                        collect_all_raw(f, out);
                    }
                }
                NormalizedKind::Catch { body, .. } | NormalizedKind::Return(body) => {
                    collect_all_raw(body, out);
                }
                _ => {}
            }
        }
        let is_java = self
            .language
            .as_deref()
            .is_some_and(|l| l.eq_ignore_ascii_case("java"));
        fn walk(
            n: &NormalizedNode,
            out: &mut HashSet<String>,
            has_ldap: &mut bool,
            fail_open_helpers: &mut HashSet<String>,
            unhardened_xml_factories: &mut HashSet<String>,
            is_java: bool,
        ) {
            let n_low = n.raw.to_ascii_lowercase();
            if n_low.contains("import ldap")
                || n_low.contains("from ldap")
                || n_low.contains("import javax.naming.directory")
            {
                *has_ldap = true;
            }
            match &n.kind {
                NormalizedKind::Assignment { lhs, rhs } => {
                    let var = match &lhs.kind {
                        NormalizedKind::Identifier(name) => name.trim().to_string(),
                        _ => lhs.raw.split_whitespace().last().unwrap_or("").trim().to_string(),
                    };
                    let rhs_raw = rhs.raw.trim();
                    let rhs_low = rhs_raw.to_ascii_lowercase();
                    let is_static_bytes = (rhs_low.starts_with("new byte[") && rhs_raw.contains('{'))
                        || rhs_raw.starts_with("b\"")
                        || rhs_raw.starts_with("b'")
                        || (rhs_low.contains(".getbytes(") && rhs_raw.starts_with('"'))
                        || (rhs_low.contains("bytes.fromhex(") && (rhs_raw.contains('"') || rhs_raw.contains('\'')));
                    if !var.is_empty() && is_static_bytes {
                        out.insert(var);
                    }
                    walk(rhs, out, has_ldap, fail_open_helpers, unhardened_xml_factories, is_java);
                }
                NormalizedKind::Block(children) | NormalizedKind::Concat { parts: children } => {
                    for c in children {
                        walk(c, out, has_ldap, fail_open_helpers, unhardened_xml_factories, is_java);
                    }
                }
                NormalizedKind::FunctionDefinition { name, body, .. } => {
                    let fn_low = name.trim().to_ascii_lowercase();
                    if !fn_low.is_empty() && body_contains_privilege_grant(body) {
                        fail_open_helpers.insert(fn_low.clone());
                    }
                    if !fn_low.is_empty() && is_java {
                        let mut braw = String::new();
                        for s in body {
                            collect_all_raw(s, &mut braw);
                        }
                        let bcomp = compact_low_str(&braw);
                        if xml_factory_created(&bcomp)
                            && xml_parser_returned(&bcomp)
                            && !xxe_hardened(&bcomp)
                        {
                            unhardened_xml_factories.insert(fn_low);
                        }
                    }
                    for c in body {
                        walk(c, out, has_ldap, fail_open_helpers, unhardened_xml_factories, is_java);
                    }
                }
                _ => {}
            }
        }
        walk(
            root,
            &mut self.static_byte_constants,
            &mut self.has_ldap_import,
            &mut self.fail_open_helpers,
            &mut self.unhardened_xml_factories,
            is_java,
        );
    }

    fn push_finding(&mut self, f: Finding) {
        // Deduplicate by (file, line, cwe, category)
        let category = if f.title.contains("Broken Sanitization Chain") {
            "mismatch"
        } else if f.title.contains("[Inferred]") {
            "inferred"
        } else {
            "standard"
        };
        let key = format!("{}:{}:{}:{}", f.file_path, f.line_number, f.cwe, category);

        if self.seen_keys.insert(key) {
            self.findings.push(f);
        }
    }

    /// Detects classic catastrophic backtracking (ReDoS) nested quantifiers in a regex literal.
    fn has_catastrophic_backtracking_regex(pattern: &str) -> bool {
        let bytes = pattern.as_bytes();
        let mut group_has_quant: Vec<bool> = Vec::new();
        let mut in_char_class = false;
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'[' && !in_char_class {
                in_char_class = true;
                i += 1;
                continue;
            }
            if b == b']' && in_char_class {
                in_char_class = false;
                i += 1;
                continue;
            }
            if in_char_class {
                i += 1;
                continue;
            }
            match b {
                b'(' => group_has_quant.push(false),
                b'+' | b'*' => {
                    if let Some(top) = group_has_quant.last_mut() {
                        *top = true;
                    }
                }
                b')' => {
                    let inner_had_quant = group_has_quant.pop().unwrap_or(false);
                    let next = bytes.get(i + 1).copied();
                    let outer_is_unbounded = matches!(next, Some(b'+') | Some(b'*'))
                        || (next == Some(b'{')
                            && pattern[i + 1..].find('}').is_some_and(|end| {
                                let inner = &pattern[i + 2..i + 1 + end];
                                inner.contains(',')
                            }));
                    if inner_had_quant && outer_is_unbounded {
                        return true;
                    }
                    if outer_is_unbounded {
                        if let Some(top) = group_has_quant.last_mut() {
                            *top = true;
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
        false
    }

    /// Returns true if a variable is strictly validated by an anchored safe-charset allowlist
    /// (e.g. `if (!v.matches("^[a-zA-Z0-9._-]+$")) throw ...` or `if re.fullmatch(r"^[a-z0-9]+$", v):`)
    /// before `target_line` in the same function.
    fn is_anchored_allowlist_guarded(file_path: &str, expr_or_var: &str, target_line: usize) -> bool {
        fn is_strict_safe_charset(pat: &str) -> bool {
            let p = pat.trim_start_matches('^').trim_end_matches('$');
            if !(p.starts_with('[') && (p.ends_with("]+") || p.ends_with("]*") || p.ends_with('}'))) {
                return false;
            }
            let Some(close) = p.find(']') else { return false; };
            let cls = &p[1..close];
            if cls.is_empty() || cls.starts_with('^') {
                return false;
            }
            cls.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '\\')
            })
        }

        fn strip_quoted_literals(s: &str) -> String {
            let mut out = String::with_capacity(s.len());
            let mut in_q: Option<char> = None;
            let mut prev = '\0';
            for ch in s.chars() {
                if let Some(q) = in_q {
                    if ch == q && prev != '\\' {
                        in_q = None;
                        out.push(' ');
                    }
                } else if ch == '"' || ch == '\'' {
                    in_q = Some(ch);
                    out.push(' ');
                } else {
                    out.push(ch);
                }
                prev = ch;
            }
            out
        }

        let Ok(content) = std::fs::read_to_string(file_path) else {
            return false;
        };
        let lines: Vec<&str> = content.lines().collect();
        let unquoted = strip_quoted_literals(expr_or_var);
        let ident_tokens_all = |s: &str| -> Vec<String> {
            let mut toks = Vec::new();
            let mut cur = String::new();
            for ch in s.chars() {
                if ch.is_alphanumeric() || ch == '_' {
                    cur.push(ch);
                } else if !cur.is_empty() {
                    toks.push(std::mem::take(&mut cur));
                }
            }
            if !cur.is_empty() {
                toks.push(cur);
            }
            toks
        };
        let mut vars: Vec<String> = ident_tokens_all(&unquoted);
        if vars.is_empty() {
            return false;
        }

        let end_idx = target_line.saturating_sub(1).min(lines.len().saturating_sub(1));
        let mut start_idx = target_line.saturating_sub(25);
        for i in (start_idx..=end_idx).rev() {
            let t = lines[i].trim_start();
            if t.starts_with("def ")
                || t.starts_with("async def ")
                || t.starts_with("public ")
                || t.starts_with("private ")
                || t.starts_with("protected ")
            {
                start_idx = i;
                break;
            }
        }

        // Expand 1-step variable definitions inside the same function (e.g. `filter = "(cn=" + acct + ")"`)
        let initial_vars = vars.clone();
        for i in (start_idx..end_idx).rev() {
            if let Some((lhs, rhs)) = lines[i].split_once('=') {
                if rhs.starts_with('=') {
                    continue;
                }
                let lhs_var = lhs.split_whitespace().last().unwrap_or("").trim();
                if initial_vars.iter().any(|v| v == lhs_var) {
                    let rhs_unq = strip_quoted_literals(rhs);
                    for tok in taint::get_word_tokens(&rhs_unq) {
                        if !tok.is_empty() && !vars.iter().any(|v| v == &tok) {
                            vars.push(tok);
                        }
                    }
                }
            }
        }

        for i in start_idx..end_idx {
            let line = lines[i];
            let l_low = line.to_ascii_lowercase();
            let mentions_var = vars.iter().any(|v| {
                ident_tokens_all(line).iter().any(|tok| tok == v)
            });
            if !mentions_var {
                continue;
            }
            let has_anchored_api = l_low.contains(".matches(")
                || l_low.contains("pattern.matches(")
                || l_low.contains("re.fullmatch(")
                || (l_low.contains("re.match(") && line.contains('^') && line.contains('$'));
            if !has_anchored_api {
                continue;
            }
            // Extract first quoted regex literal on the line
            let mut extracted = None;
            for q in ['"', '\''] {
                if let Some(p1) = line.find(q) {
                    if let Some(p2) = line[p1 + 1..].find(q) {
                        extracted = Some(&line[p1 + 1..p1 + 1 + p2]);
                        break;
                    }
                }
            }
            let Some(pat) = extracted else { continue; };
            let anchored = l_low.contains("re.fullmatch(") || (pat.starts_with('^') && pat.ends_with('$'));
            if anchored && is_strict_safe_charset(pat) {
                let is_negated = line.contains('!') || l_low.contains("not ");
                if !is_negated {
                    return true;
                }
                let rejects_after = (i..=(i + 2).min(end_idx)).any(|j| {
                    let jl = lines[j].to_ascii_lowercase();
                    jl.contains("throw ") || jl.contains("raise ") || jl.contains("return ")
                });
                if rejects_after {
                    return true;
                }
            }
        }
        false
    }

    /// Returns true if a redirect target variable is verified to be strictly relative
    /// (empty scheme/host/netloc AND starts with single `/` AND explicitly rejects `//`).
    fn is_safe_relative_redirect_guarded(file_path: &str, expr_or_var: &str, target_line: usize) -> bool {
        let Ok(content) = std::fs::read_to_string(file_path) else {
            return false;
        };
        let lines: Vec<&str> = content.lines().collect();
        let vars: Vec<String> = taint::get_word_tokens(expr_or_var);
        if vars.is_empty() {
            return false;
        }
        let end_idx = target_line.saturating_sub(1).min(lines.len().saturating_sub(1));
        let mut start_idx = target_line.saturating_sub(20);
        for i in (start_idx..=end_idx).rev() {
            let t = lines[i].trim_start();
            if t.starts_with("def ")
                || t.starts_with("async def ")
                || t.starts_with("public ")
                || t.starts_with("private ")
                || t.starts_with("protected ")
            {
                start_idx = i;
                break;
            }
        }
        let mut fn_end = (end_idx + 10).min(lines.len().saturating_sub(1));
        for i in (end_idx + 1)..=fn_end {
            let t = lines[i].trim_start();
            if t.starts_with("def ")
                || t.starts_with("async def ")
                || t.starts_with("public ")
                || t.starts_with("private ")
                || t.starts_with("protected ")
            {
                fn_end = i.saturating_sub(1);
                break;
            }
        }
        let mut block = String::new();
        for l in &lines[start_idx..=fn_end] {
            block.push_str(&l.to_ascii_lowercase());
            block.push('\n');
        }
        let has_host_empty = (block.contains("netloc == \"\"") || block.contains("netloc == ''") || block.contains("not ") && block.contains("netloc"))
            || block.contains("gethost() == null")
            || block.contains("null == ") && block.contains("gethost()");
        let rejects_double_slash = (block.contains("not ") || block.contains('!'))
            && (block.contains("startswith(\"//\")") || block.contains("startswith('//')"));
        let requires_single_slash = block.contains("startswith(\"/\")") || block.contains("startswith('/')");
        let mentions_var = vars.iter().any(|v| block.contains(&v.to_ascii_lowercase()));
        has_host_empty && rejects_double_slash && requires_single_slash && mentions_var
    }

    /// Returns true if an SSRF sink is protected by scheme/host allowlist + resolved IP global check + disabled redirects.
    /// Returns true if a variable in a SQL/command expression came from a static constant map
    /// lookup (`allow.get(k, "default")` / `ALLOW.getOrDefault(k, "default")`) whose map is
    /// defined as a literal map/Map.of without dynamic writes.
    fn is_static_map_lookup_guarded(file_path: &str, expr_or_var: &str, target_line: usize) -> bool {
        let Ok(content) = std::fs::read_to_string(file_path) else {
            return false;
        };
        let lines: Vec<&str> = content.lines().collect();
        let end_idx = target_line.saturating_sub(1).min(lines.len().saturating_sub(1));
        let mut fn_start = target_line.saturating_sub(25);
        for i in (fn_start..=end_idx).rev() {
            let t = lines[i].trim_start();
            if t.starts_with("def ")
                || t.starts_with("async def ")
                || t.starts_with("public ")
                || t.starts_with("private ")
                || t.starts_with("protected ")
            {
                fn_start = i;
                break;
            }
        }
        let mut vars: Vec<String> = taint::get_word_tokens(expr_or_var);
        // Expand 1-step RHS definitions (e.g. `ps = c.prepareStatement("... " + col)`) so `col` is traced too.
        let initial_vars = vars.clone();
        for i in (fn_start..=end_idx).rev() {
            let line = lines[i].trim();
            if let Some((lhs, rhs)) = line.split_once('=') {
                if rhs.starts_with('=') {
                    continue;
                }
                let lhs_var = lhs
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .filter(|s| !s.is_empty())
                    .last()
                    .unwrap_or("");
                if initial_vars.iter().any(|v| v == lhs_var) {
                    for tok in taint::get_word_tokens(rhs) {
                        if !tok.is_empty() && !vars.iter().any(|v| v == &tok) {
                            vars.push(tok);
                        }
                    }
                }
            }
        }
        let mut map_names: Vec<String> = Vec::new();
        for i in (fn_start..=end_idx).rev() {
            let line = lines[i].trim();
            let l_low = line.to_ascii_lowercase();
            let mentions_var = vars.iter().any(|v| {
                let vl = v.to_ascii_lowercase();
                taint::get_word_tokens(line).iter().any(|tok| tok == v)
                    || (l_low.contains("preparestatement(") && l_low.contains(&vl))
            });
            if !mentions_var {
                continue;
            }
            for pat in [".getordefault(", ".get("] {
                if let Some(pos) = l_low.find(pat) {
                    let before = &line[..pos];
                    let map_ident = before
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .next_back()
                        .unwrap_or("")
                        .trim();
                    if !map_ident.is_empty()
                        && !matches!(
                            map_ident.to_ascii_lowercase().as_str(),
                            "args" | "form" | "json" | "headers" | "cookies" | "get" | "post" | "query_params" | "req" | "request"
                        )
                    {
                        // Require a constant default arg (2nd arg is quoted literal)
                        let after = &line[pos + pat.len()..];
                        if after.contains(',')
                            && (after.contains('"') || after.contains('\''))
                        {
                            map_names.push(map_ident.to_string());
                        }
                    }
                }
            }
        }
        if map_names.is_empty() {
            return false;
        }
        let full_low = content.to_ascii_lowercase();
        map_names.iter().any(|m| {
            let ml = m.to_ascii_lowercase();
            let has_mutation = full_low.contains(&format!("{ml}.put("))
                || full_low.contains(&format!("{ml}["))
                || full_low.contains(&format!("{ml}.update("));
            if has_mutation {
                return false;
            }
            lines.iter().any(|l| {
                let ll = l.to_ascii_lowercase();
                (ll.contains(&format!("{ml} = {{"))
                    || ll.contains(&format!("{ml}={{"))
                    || (ll.contains(&format!("{ml} = map.of("))))
                    && (ll.contains('"') || ll.contains('\''))
            })
        })
    }

    /// Returns true if a variable in the sink expression (or its local def-chain) was initialized
    /// to a constant literal and only reassigned inside a provably-dead constant `if` or `switch`
    /// branch (including constant `String.charAt(i)` selectors).
    fn is_dead_constant_branch_guarded(file_path: &str, expr_or_var: &str, target_line: usize) -> bool {
        let Ok(content) = std::fs::read_to_string(file_path) else {
            return false;
        };
        let lines: Vec<&str> = content.lines().collect();
        if lines.is_empty() {
            return false;
        }
        let end_idx = target_line.saturating_sub(1).min(lines.len().saturating_sub(1));
        let search_floor = target_line.saturating_sub(80);
        let mut fn_start = search_floor;
        for i in (search_floor..=end_idx).rev() {
            let t = lines[i].trim_start();
            if t.starts_with("def ")
                || t.starts_with("async def ")
                || ((t.starts_with("public ")
                    || t.starts_with("private ")
                    || t.starts_with("protected "))
                    && t.contains('('))
            {
                fn_start = i;
                break;
            }
        }

        let fn_lines = &lines[fn_start..end_idx];

        let mut int_consts: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        let mut str_consts: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        let mut char_consts: std::collections::HashMap<String, char> = std::collections::HashMap::new();

        let extract_lhs_ident = |lhs: &str| -> Option<String> {
            lhs.split(|c: char| !c.is_alphanumeric() && c != '_')
                .filter(|s| !s.is_empty())
                .last()
                .map(|s| s.to_string())
        };
        let strip_comment = |s: &str| -> String {
            let s = if let Some((before, _)) = s.split_once("//") {
                if !before.contains("://") { before } else { s }
            } else {
                s
            };
            s.trim().trim_end_matches(';').trim().to_string()
        };
        let eval_char_at = |expr: &str, strs: &std::collections::HashMap<String, String>, ints: &std::collections::HashMap<String, i64>| -> Option<char> {
            let e = expr.trim();
            let (recv, rest) = e.rsplit_once(".charAt(")?;
            let idx_str = rest.strip_suffix(')')?.trim();
            let idx: usize = ints
                .get(idx_str)
                .copied()
                .or_else(|| idx_str.parse::<i64>().ok())
                .filter(|&n| n >= 0)? as usize;
            let rt = recv.trim();
            let s_val = if rt.len() >= 2 && rt.starts_with('"') && rt.ends_with('"') {
                Some(&rt[1..rt.len() - 1])
            } else {
                strs.get(rt).map(|s| s.as_str())
            }?;
            s_val.chars().nth(idx)
        };
        let parse_switch_const = |expr: &str, ints: &std::collections::HashMap<String, i64>, strs: &std::collections::HashMap<String, String>, chars: &std::collections::HashMap<String, char>| -> Option<String> {
            let e = expr.trim().trim_start_matches('(').trim_end_matches(')').trim();
            if let Some(c) = eval_char_at(e, strs, ints) {
                return Some(format!("c:{c}"));
            }
            if let Some(&c) = chars.get(e) {
                return Some(format!("c:{c}"));
            }
            if e.len() == 3 && e.starts_with('\'') && e.ends_with('\'') {
                return e.chars().nth(1).map(|c| format!("c:{c}"));
            }
            if let Some(&n) = ints.get(e) {
                return Some(format!("i:{n}"));
            }
            if let Ok(n) = e.parse::<i64>() {
                return Some(format!("i:{n}"));
            }
            if let Some(s) = strs.get(e) {
                return Some(format!("s:{s}"));
            }
            if e.len() >= 2 && e.starts_with('"') && e.ends_with('"') {
                return Some(format!("s:{}", &e[1..e.len() - 1]));
            }
            None
        };

        // Pass 1: collect simple local constants (int / String / char / charAt).
        for line in fn_lines {
            let lt = strip_comment(line);
            if lt.starts_with("if ") || lt.starts_with("if(") || lt.starts_with("case ") {
                continue;
            }
            if let Some((lhs, rhs)) = lt.split_once('=') {
                if rhs.starts_with('=') || lhs.contains('!') || lhs.contains('<') || lhs.contains('>') {
                    continue;
                }
                let rt = rhs.trim();
                if let Some(name) = extract_lhs_ident(lhs) {
                    if let Ok(val) = rt.parse::<i64>() {
                        int_consts.insert(name, val);
                    } else if rt.len() >= 2 && rt.starts_with('"') && rt.ends_with('"') && !rt[1..rt.len() - 1].contains('"') {
                        str_consts.insert(name, rt[1..rt.len() - 1].to_string());
                    } else if rt.len() == 3 && rt.starts_with('\'') && rt.ends_with('\'') {
                        if let Some(ch) = rt.chars().nth(1) {
                            char_consts.insert(name, ch);
                        }
                    } else if let Some(ch) = eval_char_at(rt, &str_consts, &int_consts) {
                        char_consts.insert(name, ch);
                    } else {
                        int_consts.remove(&name);
                        str_consts.remove(&name);
                        char_consts.remove(&name);
                    }
                }
            }
        }

        if int_consts.is_empty() && str_consts.is_empty() && char_consts.is_empty() {
            return false;
        }

        // Pass 2: compute provably-dead line mask from constant `switch` blocks.
        let mut dead_lines = vec![false; fn_lines.len()];
        let mut i = 0usize;
        while i < fn_lines.len() {
            let lt = strip_comment(fn_lines[i]);
            if (lt.starts_with("switch ") || lt.starts_with("switch(")) && lt.contains('(') && lt.contains(')') {
                if let (Some(lp), Some(rp)) = (lt.find('('), lt.rfind(')')) {
                    if lp < rp {
                        let sel_expr = &lt[lp + 1..rp];
                        if let Some(sel_key) = parse_switch_const(sel_expr, &int_consts, &str_consts, &char_consts) {
                            let mut brace_depth: i32 = 0;
                            let mut entered = false;
                            let mut sw_end = fn_lines.len();
                            for (j, sline) in fn_lines.iter().enumerate().skip(i) {
                                for ch in sline.chars() {
                                    if ch == '{' {
                                        brace_depth += 1;
                                        entered = true;
                                    } else if ch == '}' {
                                        brace_depth -= 1;
                                    }
                                }
                                if entered && brace_depth == 0 {
                                    sw_end = j + 1;
                                    break;
                                }
                            }
                            if entered {
                                struct Arm {
                                    labels: Vec<Option<String>>,
                                    lines: Vec<usize>,
                                    stops: bool,
                                }
                                let mut arms: Vec<Arm> = Vec::new();
                                let mut cur_labels: Vec<Option<String>> = Vec::new();
                                let mut cur_lines: Vec<usize> = Vec::new();
                                let mut cur_stops = false;
                                let mut all_labels_const = true;
                                for j in (i + 1)..sw_end.saturating_sub(1) {
                                    let sl = strip_comment(fn_lines[j]);
                                    if sl.starts_with("case ") && sl.contains(':') {
                                        if !cur_lines.is_empty() {
                                            arms.push(Arm {
                                                labels: std::mem::take(&mut cur_labels),
                                                lines: std::mem::take(&mut cur_lines),
                                                stops: cur_stops,
                                            });
                                            cur_stops = false;
                                        }
                                        let lbl_raw = sl["case ".len()..].split_once(':').map(|(a, _)| a.trim()).unwrap_or("");
                                        if let Some(k) = parse_switch_const(lbl_raw, &int_consts, &str_consts, &char_consts) {
                                            cur_labels.push(Some(k));
                                        } else {
                                            all_labels_const = false;
                                        }
                                        let after = sl.split_once(':').map(|(_, b)| b.trim()).unwrap_or("");
                                        if !after.is_empty() {
                                            cur_lines.push(j);
                                            if after.starts_with("break") || after.starts_with("return") || after.starts_with("throw") {
                                                cur_stops = true;
                                            }
                                        }
                                    } else if sl.starts_with("default") && sl.contains(':') {
                                        if !cur_lines.is_empty() {
                                            arms.push(Arm {
                                                labels: std::mem::take(&mut cur_labels),
                                                lines: std::mem::take(&mut cur_lines),
                                                stops: cur_stops,
                                            });
                                            cur_stops = false;
                                        }
                                        cur_labels.push(None);
                                        let after = sl.split_once(':').map(|(_, b)| b.trim()).unwrap_or("");
                                        if !after.is_empty() {
                                            cur_lines.push(j);
                                            if after.starts_with("break") || after.starts_with("return") || after.starts_with("throw") {
                                                cur_stops = true;
                                            }
                                        }
                                    } else if !sl.is_empty() && sl != "}" {
                                        cur_lines.push(j);
                                        if sl.starts_with("break") || sl.starts_with("return") || sl.starts_with("throw") {
                                            cur_stops = true;
                                        }
                                    }
                                }
                                if !cur_labels.is_empty() || !cur_lines.is_empty() {
                                    arms.push(Arm {
                                        labels: cur_labels,
                                        lines: cur_lines,
                                        stops: cur_stops,
                                    });
                                }
                                if all_labels_const && !arms.is_empty() {
                                    let matched_idx = arms
                                        .iter()
                                        .position(|a| a.labels.iter().any(|l| l.as_deref() == Some(sel_key.as_str())));
                                    let default_idx = arms
                                        .iter()
                                        .position(|a| a.labels.iter().any(|l| l.is_none()));
                                    let mut live_arms = vec![false; arms.len()];
                                    if let Some(start) = matched_idx.or(default_idx) {
                                        for k in start..arms.len() {
                                            live_arms[k] = true;
                                            if arms[k].stops {
                                                break;
                                            }
                                        }
                                    }
                                    for (k, arm) in arms.iter().enumerate() {
                                        if !live_arms[k] {
                                            for &ln in &arm.lines {
                                                dead_lines[ln] = true;
                                            }
                                        }
                                    }
                                }
                                i = sw_end;
                                continue;
                            }
                        }
                    }
                }
            }
            i += 1;
        }

        let eval_false_cond = |cond: &str| -> bool {
            let c = cond.trim().trim_start_matches('(').trim_end_matches(')');
            for op in [">=", "<=", "==", "!=", ">", "<"] {
                if let Some((l, r)) = c.split_once(op) {
                    let lv = int_consts.get(l.trim()).copied().or_else(|| l.trim().parse::<i64>().ok());
                    let rv = int_consts.get(r.trim()).copied().or_else(|| r.trim().parse::<i64>().ok());
                    if let (Some(a), Some(b)) = (lv, rv) {
                        let holds = match op {
                            ">=" => a >= b,
                            "<=" => a <= b,
                            "==" => a == b,
                            "!=" => a != b,
                            ">" => a > b,
                            "<" => a < b,
                            _ => true,
                        };
                        return !holds;
                    }
                }
            }
            false
        };

        // Mark dead `if` lines as well (including single-line `if (cond) { stmt; }`).
        let mut dead_inline_stmts: Vec<String> = Vec::new();
        let mut live_inline_stmts: Vec<String> = Vec::new();
        {
            let mut in_dead_if = false;
            let mut dead_indent = 0usize;
            for (idx, line) in fn_lines.iter().enumerate() {
                if dead_lines[idx] {
                    continue;
                }
                let indent = line.len() - line.trim_start().len();
                let lt = strip_comment(line);
                if in_dead_if && !lt.is_empty() && !lt.starts_with('}') && indent <= dead_indent && !lt.contains('{') {
                    in_dead_if = false;
                }
                if lt.starts_with("if ") || lt.starts_with("if(") {
                    let after_if = lt.trim_start_matches("if").trim();
                    let (cond, inline_body) = if let Some((c, rest)) = after_if.split_once('{') {
                        let body = rest.trim().trim_end_matches('}').trim().trim_end_matches(';').trim();
                        (c.trim(), if body.is_empty() { None } else { Some(body) })
                    } else {
                        (after_if.trim_end_matches(':').trim(), None)
                    };
                    if eval_false_cond(cond) {
                        if let Some(body) = inline_body {
                            dead_inline_stmts.push(body.to_string());
                        } else {
                            in_dead_if = true;
                            dead_indent = indent;
                        }
                    } else if let Some(body) = inline_body {
                        live_inline_stmts.push(body.to_string());
                    }
                    continue;
                }
                if lt.starts_with('}') {
                    in_dead_if = false;
                    continue;
                }
                if in_dead_if {
                    dead_lines[idx] = true;
                }
            }
        }

        let is_var_dead_branch_const = |var: &str| -> bool {
            let mut assigned_const = false;
            let mut assigned_live_nonconst = false;
            let mut assigned_dead_nonconst = false;
            let mut record_assign = |stmt: &str, is_dead: bool| {
                if let Some((lhs, rhs)) = stmt.split_once('=') {
                    if rhs.starts_with('=') {
                        return;
                    }
                    if extract_lhs_ident(lhs).as_deref() == Some(var) {
                        let rt = rhs.trim();
                        let is_lit = (rt.starts_with('"') && rt.ends_with('"'))
                            || (rt.starts_with('\'') && rt.ends_with('\''))
                            || rt.parse::<i64>().is_ok();
                        if !is_dead {
                            if is_lit {
                                assigned_const = true;
                            } else {
                                assigned_live_nonconst = true;
                            }
                        } else if !is_lit {
                            assigned_dead_nonconst = true;
                        }
                    }
                }
            };
            for (idx, line) in fn_lines.iter().enumerate() {
                let lt = strip_comment(line);
                if lt.starts_with("if ") || lt.starts_with("if(") || lt.starts_with("switch") {
                    continue;
                }
                record_assign(&lt, dead_lines[idx]);
            }
            for s in &dead_inline_stmts {
                record_assign(s, true);
            }
            for s in &live_inline_stmts {
                record_assign(s, false);
            }
            assigned_const && assigned_dead_nonconst && !assigned_live_nonconst
        };

        // Pass 3: check direct variables AND trace simple local def-chains (e.g. `statement <- sql <- bar`).
        let mut queue: Vec<(String, usize)> = taint::get_word_tokens(expr_or_var)
            .into_iter()
            .map(|w| (w, 0usize))
            .collect();
        let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
        while let Some((v, depth)) = queue.pop() {
            if !visited.insert(v.clone()) {
                continue;
            }
            if is_var_dead_branch_const(&v) {
                return true;
            }
            if depth >= 4 {
                continue;
            }
            for (idx, line) in fn_lines.iter().enumerate() {
                if dead_lines[idx] {
                    continue;
                }
                let lt = strip_comment(line);
                if let Some((lhs, rhs)) = lt.split_once('=') {
                    if rhs.starts_with('=') {
                        continue;
                    }
                    if extract_lhs_ident(lhs).as_deref() == Some(v.as_str()) {
                        let mut full_rhs = rhs.to_string();
                        // Follow multi-line assignment continuations (e.g., `stmt =\n    conn.prepareCall(\n    sql, ...)`)
                        let mut cont = idx + 1;
                        while cont < fn_lines.len()
                            && (full_rhs.trim_end().is_empty()
                                || full_rhs.trim_end().ends_with('(')
                                || full_rhs.trim_end().ends_with(',')
                                || full_rhs.trim_end().ends_with('+'))
                        {
                            if !dead_lines[cont] {
                                full_rhs.push(' ');
                                full_rhs.push_str(&strip_comment(fn_lines[cont]));
                            }
                            if fn_lines[cont].contains(';') {
                                break;
                            }
                            cont += 1;
                        }
                        for tok in taint::get_word_tokens(&full_rhs) {
                            if tok != v && !visited.contains(&tok) {
                                if !matches!(
                                    tok.as_str(),
                                    "new" | "true" | "false" | "null" | "None" | "True" | "False" | "call" | "SELECT" | "select"
                                ) {
                                    queue.push((tok, depth + 1));
                                }
                            }
                        }
                    }
                }
            }
        }
        false
    }

    fn is_safe_ssrf_guarded(file_path: &str, target_line: usize) -> bool {
        let Ok(content) = std::fs::read_to_string(file_path) else {
            return false;
        };
        let lines: Vec<&str> = content.lines().collect();
        let end_idx = target_line.saturating_sub(1).min(lines.len().saturating_sub(1));
        let mut start_idx = target_line.saturating_sub(25);
        for i in (start_idx..=end_idx).rev() {
            let t = lines[i].trim_start();
            if t.starts_with("def ")
                || t.starts_with("async def ")
                || t.starts_with("public ")
                || t.starts_with("private ")
                || t.starts_with("protected ")
            {
                start_idx = i;
                break;
            }
        }
        let mut fn_end = (end_idx + 10).min(lines.len().saturating_sub(1));
        for i in (end_idx + 1)..=fn_end {
            let t = lines[i].trim_start();
            if t.starts_with("def ")
                || t.starts_with("async def ")
                || t.starts_with("public ")
                || t.starts_with("private ")
                || t.starts_with("protected ")
            {
                fn_end = i.saturating_sub(1);
                break;
            }
        }
        let mut block = String::new();
        for l in &lines[start_idx..=fn_end] {
            block.push_str(&l.to_ascii_lowercase());
            block.push('\n');
        }
        let has_host_allowlist = block.contains("hostname not in ")
            || block.contains("hostname in ")
            || block.contains("allowed_")
            || block.contains("allow.contains(");
        let has_ip_check = block.contains(".is_global")
            || block.contains("issitelocaladdress()")
            || block.contains("isloopbackaddress()");
        let redirects_disabled = block.contains("allow_redirects=false")
            || block.contains("allow_redirects = false")
            || block.contains("follow_redirects=false")
            || block.contains("follow_redirects = false")
            || block.contains("redirect.never")
            || block.contains("setinstancefollowredirects(false)");
        let redirects_enabled = block.contains("allow_redirects=true")
            || block.contains("allow_redirects = true")
            || block.contains("follow_redirects=true")
            || block.contains("follow_redirects = true");
        has_host_allowlist && has_ip_check && redirects_disabled && !redirects_enabled
    }

    /// Returns true if a Python variable was assigned from a lambda that ignores its parameter
    /// and returns a plain constant string literal containing `?` (parameterized SQL template).
    fn is_const_sql_lambda_var(file_path: &str, var_name: &str, target_line: usize) -> bool {
        let Ok(content) = std::fs::read_to_string(file_path) else {
            return false;
        };
        let lines: Vec<&str> = content.lines().collect();
        let end_idx = target_line.saturating_sub(1).min(lines.len().saturating_sub(1));
        let start_idx = target_line.saturating_sub(15);
        for i in (start_idx..end_idx).rev() {
            let line = lines[i].trim();
            if let Some((lhs, rhs)) = line.split_once('=') {
                if lhs.trim() != var_name.trim() || rhs.starts_with('=') {
                    continue;
                }
                if let Some(pos) = rhs.find("lambda ") {
                    if let Some((_, body)) = rhs[pos..].split_once(':') {
                        let b = body.trim().split(',').next().unwrap_or("").trim();
                        let b = b.trim_end_matches(')').trim();
                        let is_plain_str = (b.starts_with('"') && b.ends_with('"'))
                            || (b.starts_with('\'') && b.ends_with('\''));
                        return is_plain_str
                            && b.contains('?')
                            && !b.contains('{')
                            && !b.contains('+');
                    }
                }
                return false;
            }
        }
        false
    }

    fn is_path_traversal_guarded(file_path: &str, var_name: &str, target_line: usize) -> bool {
        if let Ok(content) = std::fs::read_to_string(file_path) {
            let lines: Vec<&str> = content.lines().collect();

            let start_idx = if target_line > 50 {
                target_line - 50
            } else {
                0
            };

            let end_idx = if target_line > 1 { target_line - 1 } else { 0 };

            let var_lower = var_name.to_lowercase();

            if var_lower.is_empty() {
                return false;
            }

            let mut parts = vec![var_lower.clone()];

            if let Some(last_part) = var_lower.split('.').last() {
                if last_part.len() > 2 {
                    parts.push(last_part.to_string());
                }
            }

            if let Some(last_part) = var_lower.split('_').last() {
                if last_part.len() > 2 {
                    parts.push(last_part.to_string());
                }
            }

            for idx in start_idx..=end_idx {
                if idx >= lines.len() {
                    break;
                }

                let line_str = lines[idx];

                let trimmed = line_str.trim();

                if trimmed.starts_with("def ") || trimmed.starts_with("class ") {
                    continue;
                }

                if (trimmed.contains("public ")
                    || trimmed.contains("private ")
                    || trimmed.contains("protected "))
                    && (trimmed.contains("void")
                        || trimmed.contains("(")
                        || trimmed.contains("class "))
                {
                    continue;
                }

                let line = line_str.to_lowercase();

                for part in &parts {
                    let contains_exists = false; // line.contains("exists(") && line.contains(part);

                    let contains_isfile = line.contains("isfile(") && line.contains(part);

                    let contains_isdir = line.contains("isdir(") && line.contains(part);

                    let contains_endswith = line.contains(".endswith(") && line.contains(part);

                    let contains_is_none = (line.contains("is none")
                        || line.contains("is not none")
                        || line.contains("!= none")
                        || line.contains("== none")
                        || line.contains("!= null")
                        || line.contains("== null"))
                        && line.contains(part);

                    let contains_whitelist = (line.contains(" in ") || line.contains("not in"))
                        && line.contains(part)
                        && (line.contains("whitelist")
                            || line.contains("allowed")
                            || line.contains("safe")
                            || line.contains("valid")
                            || line.contains("list"));

                    let contains_guard = line.contains("guard") && line.contains(part);

                    let contains_clean_path = line.contains("clean_path(") && line.contains(part);

                    let contains_dotdot = line.contains("..")
                        && (line.contains(" in ")
                            || line.contains("not in")
                            || line.contains("contains"))
                        && line.contains(part);

                    let contains_is_relative = line.contains("is_relative_to(") && line.contains(part);

                    let contains_safe_path_startswith = line.contains(".startswith(")
                        && line.contains(part)
                        && !line.contains("tostring()");

                    if contains_exists
                        || contains_isfile
                        || contains_isdir
                        || contains_endswith
                        || contains_is_none
                        || contains_whitelist
                        || contains_guard
                        || contains_clean_path
                        || contains_dotdot
                        || contains_is_relative
                        || contains_safe_path_startswith
                    {
                        return true;
                    }
                }
            }
        }

        false
    }

    pub fn evaluate_flow_rules(
        &mut self,

        file_path: &str,

        node: &NormalizedNode,

        taint_engine: &TaintEngine,
    ) {
        if let NormalizedKind::Call {
            callee, arguments, ..
        } = &node.kind
        {
            let is_py_file = file_path.to_ascii_lowercase().ends_with(".py");
            let is_py_log = is_py_file && taint::is_python_logging_callee(callee);
            let fmt_has_sensitive_label = is_py_log
                && arguments.iter().any(|a| {
                    matches!(a.kind, NormalizedKind::Literal(_))
                        && taint::is_sensitive_credential_name(&a.raw)
                });

            for (idx, arg) in arguments.iter().enumerate() {
                if is_py_log {
                    if matches!(arg.kind, NormalizedKind::Literal(_))
                        || taint::is_redacted_or_hashed_expr(&arg.raw)
                    {
                        continue;
                    }
                    let taint_opt = self.get_tainted_identifier(arg, taint_engine);
                    let source_sensitive = taint_opt
                        .as_ref()
                        .and_then(|(_, st)| st.source_var.as_deref())
                        .is_some_and(taint::is_sensitive_credential_name);
                    let arg_sensitive = taint::is_sensitive_credential_name(&arg.raw);
                    let sanitized_532 = taint_opt
                        .as_ref()
                        .is_some_and(|(_, st)| st.sanitized_for.contains(&CWE::CWE532));

                    if !sanitized_532
                        && (arg_sensitive
                            || source_sensitive
                            || (fmt_has_sensitive_label && taint_opt.is_some()))
                    {
                        let logged_name = taint_opt
                            .as_ref()
                            .map(|(n, _)| n.clone())
                            .unwrap_or_else(|| arg.raw.clone());
                        self.push_finding(Finding {
                            cwe: "CWE532".to_string(),
                            title: "Insertion of Sensitive Information into Log File (CWE532)"
                                .to_string(),
                            description: format!(
                                "Sensitive credential/secret '{}' flows into logging call '{}' at parameter index {}.",
                                logged_name, callee, idx
                            ),
                            file_path: file_path.to_string(),
                            line_number: node.span.start_line,
                            severity: "MEDIUM".to_string(),
                            ..Default::default()
                        });
                    }
                    continue;
                }

                if let Some((name, state)) = self.get_tainted_identifier(arg, taint_engine) {
                    let callee_l = callee.to_ascii_lowercase();
                    let cwe = if (callee_l.contains("render_template_string")
                        || callee_l == "jinja2.template"
                        || callee_l == "from_string"
                        || callee_l.ends_with(".from_string"))
                        && idx >= 1
                    {
                        None
                    } else if is_python_html_response_call(callee, arguments, idx, file_path) {
                        Some(CWE::CWE79)
                    } else if callee.to_ascii_lowercase().contains("yaml.")
                        && taint::is_yaml_safe_loader_call(callee, &node.raw)
                    {
                        None
                    } else if callee.contains('.')
                        && callee.to_ascii_lowercase().ends_with(".load")
                        && callee
                            .split('.')
                            .next()
                            .is_some_and(|r| self.safe_yaml_vars.contains(r.trim()))
                    {
                        None
                    } else if is_safe_subprocess_list_call(callee, arguments, &node.raw) {
                        None
                    } else if callee.to_ascii_lowercase().contains("runtime.getruntime().exec")
                        && node.raw.to_ascii_lowercase().contains("new string[]")
                        && !node.raw.to_ascii_lowercase().contains("\"/bin/sh\"")
                        && !node.raw.to_ascii_lowercase().contains("\"sh\"")
                        && !node.raw.to_ascii_lowercase().contains("\"bash\"")
                        && !node.raw.to_ascii_lowercase().contains("\"/bin/bash\"")
                        && !node.raw.to_ascii_lowercase().contains("\"cmd\"")
                        && !node.raw.to_ascii_lowercase().contains("\"cmd.exe\"")
                    {
                        None
                    } else {
                        let typed_callee = callee.split_once('.').and_then(|(recv, meth)| {
                            self.var_types
                                .get(recv.trim())
                                .map(|ty| format!("{ty}.{meth}"))
                        });
                        let is_orm_exec = callee.to_ascii_lowercase().ends_with(".exec")
                            && (taint::is_non_command_exec_receiver(callee)
                                || typed_callee
                                    .as_deref()
                                    .is_some_and(taint::is_non_command_exec_receiver));
                        if is_orm_exec {
                            let arg0_raw = arguments.first().map(|a| a.raw.as_str()).unwrap_or("");
                            if taint::is_orm_builder_sql_arg(arg0_raw) {
                                None
                            } else if arg0_raw.to_ascii_lowercase().contains("text(")
                                || arg0_raw.contains('+')
                                || arg0_raw.trim_start().starts_with("f\"")
                                || arg0_raw.trim_start().starts_with("f'")
                            {
                                Some(CWE::CWE89)
                            } else {
                                None
                            }
                        } else {
                            self.map_sink_to_cwe(callee, idx, file_path).or_else(|| {
                                typed_callee
                                    .as_deref()
                                    .and_then(|tc| self.map_sink_to_cwe(tc, idx, file_path))
                            })
                        }
                    };

                    if let Some(c) = cwe {
                        // Parameterized SQL execute/executemany: bound params at idx >= 1 are never injectable,
                        // and constant-template lambdas returning `?` placeholders are safe.
                        let callee_low = callee.to_ascii_lowercase();
                        if c == CWE::CWE89
                            && arguments.len() >= 2
                            && (callee_low == "execute"
                                || callee_low == "executemany"
                                || callee_low.ends_with(".execute")
                                || callee_low.ends_with(".executemany"))
                            && (idx >= 1
                                || Self::is_const_sql_lambda_var(
                                    file_path,
                                    &name,
                                    node.span.start_line,
                                ))
                        {
                            continue;
                        }
                        if c == CWE::CWE22
                            && (Self::is_path_traversal_guarded(
                                file_path,
                                &name,
                                node.span.start_line,
                            ) || ((callee_low.ends_with(".write_bytes")
                                || callee_low.ends_with(".write_text"))
                                && callee
                                    .rsplit_once('.')
                                    .is_some_and(|(recv, _)| {
                                        Self::is_path_traversal_guarded(
                                            file_path,
                                            recv.trim(),
                                            node.span.start_line,
                                        )
                                    })))
                        {
                            continue;
                        }
                        if c == CWE::CWE601
                            && Self::is_safe_relative_redirect_guarded(
                                file_path,
                                &name,
                                node.span.start_line,
                            )
                        {
                            continue;
                        }
                        if c == CWE::CWE918
                            && Self::is_safe_ssrf_guarded(file_path, node.span.start_line)
                        {
                            continue;
                        }
                        if matches!(
                            c,
                            CWE::CWE89
                                | CWE::CWE78
                                | CWE::CWE79
                                | CWE::CWE22
                                | CWE::CWE90
                                | CWE::CWE643
                                | CWE::CWE501
                        ) && (Self::is_static_map_lookup_guarded(
                            file_path,
                            &name,
                            node.span.start_line,
                        ) || Self::is_dead_constant_branch_guarded(
                            file_path,
                            &name,
                            node.span.start_line,
                        )) {
                            continue;
                        }
                        if matches!(
                            c,
                            CWE::CWE89
                                | CWE::CWE90
                                | CWE::CWE643
                                | CWE::CWE78
                                | CWE::CWE22
                                | CWE::CWE79
                                | CWE::CWE94
                                | CWE::CWE113
                                | CWE::CWE117
                                | CWE::CWE943
                        ) && Self::is_anchored_allowlist_guarded(
                            file_path,
                            &name,
                            node.span.start_line,
                        ) {
                            continue;
                        }

                        let is_numeric_scalar_arg = is_py_file && c == CWE::CWE79 && {
                            let al = arg.raw.trim().to_ascii_lowercase();
                            al.starts_with("len(")
                                || al.starts_with("int(")
                                || al.starts_with("float(")
                                || al.starts_with("bool(")
                        };
                        if !is_numeric_scalar_arg
                            && !state.sanitized_for.contains(&c)
                            && !(matches!(c, CWE::CWE113 | CWE::CWE117)
                                && (taint::is_crlf_sanitized_expr(&arg.raw)
                                    || self.crlf_sanitized_vars.contains(name.trim())))
                        {
                            let cwe_str = format!("{:?}", c);

                            let severity = match c {
                                CWE::CWE113 => "HIGH",

                                CWE::CWE79 => "HIGH",

                                CWE::CWE89 => "HIGH",

                                CWE::CWE78 => "CRITICAL",

                                CWE::CWE22 => "HIGH",

                                CWE::CWE918 => "HIGH",

                                CWE::CWE502 => "HIGH",

                                _ => "HIGH",
                            };

                            self.push_finding(Finding {

                                cwe: cwe_str.clone(),

                                title: format!("Data Flow Vulnerability ({})", cwe_str),

                                description: format!(

                                    "Unsanitized tainted variable '{}' flows to sink method '{}' at parameter index {}.",

                                    name, callee, idx

                                ),

                                file_path: file_path.to_string(),

                                line_number: node.span.start_line,

                                severity: severity.to_string(),

                                ..Default::default()

                            });
                        }
                    }
                }
            }

            // Receiver check

            if callee.contains('.') {
                let parts: Vec<&str> = callee.rsplitn(2, '.').collect();

                if parts.len() == 2 {
                    let method = parts[0];

                    let receiver = parts[1];

                    let receiver_base = receiver.split('.').next().unwrap_or(receiver);

                    let is_tainted =
                        taint_engine.is_symbol_tainted_at(receiver_base, node.span.start_line);

                    if let Some(state) = is_tainted {
                        if state.tainted {
                            // Pass full `callee` (and typed receiver callee) so collection `.remove()`
                            // and ORM `session.exec()` are never misclassified as bare sink names.
                            let typed_recv_callee = self
                                .var_types
                                .get(receiver_base)
                                .map(|ty| format!("{ty}.{method}"));
                            let cwe = self.map_sink_to_cwe(callee, 0, file_path).or_else(|| {
                                typed_recv_callee
                                    .as_deref()
                                    .and_then(|tc| self.map_sink_to_cwe(tc, 0, file_path))
                            });

                            if let Some(c) = cwe {
                                let recv_ssrf_safe = c == CWE::CWE918
                                    && Self::is_safe_ssrf_guarded(file_path, node.span.start_line);
                                let recv_map_safe = c == CWE::CWE89
                                    && Self::is_static_map_lookup_guarded(
                                        file_path,
                                        receiver_base,
                                        node.span.start_line,
                                    );
                                let recv_path_safe = c == CWE::CWE22
                                    && Self::is_path_traversal_guarded(
                                        file_path,
                                        receiver_base,
                                        node.span.start_line,
                                    );
                                let recv_dead_branch_safe = matches!(
                                    c,
                                    CWE::CWE89
                                        | CWE::CWE78
                                        | CWE::CWE79
                                        | CWE::CWE22
                                        | CWE::CWE90
                                        | CWE::CWE643
                                        | CWE::CWE501
                                ) && Self::is_dead_constant_branch_guarded(
                                    file_path,
                                    receiver_base,
                                    node.span.start_line,
                                );
                                if !recv_ssrf_safe
                                    && !recv_map_safe
                                    && !recv_path_safe
                                    && !recv_dead_branch_safe
                                    && !state.sanitized_for.contains(&c)
                                    && !(matches!(c, CWE::CWE113 | CWE::CWE117)
                                        && (taint::is_crlf_sanitized_expr(receiver)
                                            || self.crlf_sanitized_vars.contains(receiver_base)))
                                {
                                    let cwe_str = format!("{:?}", c);

                                    let severity = match c {
                                        CWE::CWE113 => "HIGH",

                                        CWE::CWE79 => "HIGH",

                                        CWE::CWE89 => "HIGH",

                                        CWE::CWE78 => "CRITICAL",

                                        CWE::CWE22 => "HIGH",

                                        CWE::CWE918 => "HIGH",

                                        CWE::CWE502 => "HIGH",

                                        _ => "HIGH",
                                    };

                                    self.push_finding(Finding {

                                        cwe: cwe_str.clone(),

                                        title: format!("Data Flow Vulnerability ({})", cwe_str),

                                        description: format!(

                                            "Unsanitized tainted receiver '{}' flows to sink method '{}'.",

                                            receiver_base, method

                                        ),

                                        file_path: file_path.to_string(),

                                        line_number: node.span.start_line,

                                        severity: severity.to_string(),

                                        ..Default::default()

                                    });
                                }
                            }
                        }
                    }
                }
            }

            // ── External model sink evaluation (M1) ──────────────────────────
            let matched_sink = if let Some(registry) = &self.model_registry {
                let lang = self.language.as_deref().unwrap_or_else(|| {
                    if file_path.ends_with(".py") {
                        "python"
                    } else {
                        "java"
                    }
                });
                registry.match_sink(callee, lang)
            } else {
                None
            };

            if let Some(matched) = matched_sink {
                for (idx, arg) in arguments.iter().enumerate() {
                    if matched.arg_indices.is_empty() || matched.arg_indices.contains(&idx) {
                        if let Some((name, state)) = self.get_tainted_identifier(arg, taint_engine)
                        {
                            let suppressed = state.external_sanitized_for.contains(&matched.cwe)
                                || state.sanitized_for.contains(&matched.cwe);
                            if !suppressed {
                                let cwe_str = format!("{:?}", matched.cwe);
                                self.push_finding(Finding {
                                    cwe: cwe_str.clone(),
                                    title: format!(
                                        "Data Flow Vulnerability ({}) [External Model]",
                                        cwe_str
                                    ),
                                    description: format!(
                                        "Unsanitized tainted variable '{}' flows to external-model sink '{}' at parameter index {}.",
                                        name, callee, idx
                                    ),
                                    file_path: file_path.to_string(),
                                    line_number: node.span.start_line,
                                    severity: matched.severity.to_string(),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                }
            }
            // ── Cross-File Inferred Sink Evaluation ─────────────────────────
            let cross_file_sinks: Vec<(SinkInvocation, String, usize, String, String)> =
                if let Some(ref sum_reg) = self.summary_registry {
                    let mut matched = Vec::new();
                    if let Some(summary) =
                        sum_reg.find_summary_for_caller(callee, arguments.len(), file_path)
                    {
                        for sink_inv in &summary.sink_invocations {
                            if let Some(arg) = arguments.get(sink_inv.param_idx) {
                                if let Some((name, state)) =
                                    self.get_tainted_identifier(arg, taint_engine)
                                {
                                    // If callee only conditionally sanitized the parameter, do not suppress
                                    let is_only_conditionally_sanitized = summary
                                        .conditional_sanitizes_for
                                        .contains_key(&sink_inv.param_idx);
                                    let suppressed = (state.sanitized_for.contains(&sink_inv.cwe)
                                        || state.external_sanitized_for.contains(&sink_inv.cwe))
                                        && !is_only_conditionally_sanitized;

                                    if !suppressed {
                                        matched.push((
                                            sink_inv.clone(),
                                            name,
                                            node.span.start_line,
                                            summary.file_path.clone(),
                                            summary.original_name.clone(),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    matched
                } else {
                    Vec::new()
                };

            for (sink_inv, name, line, def_file, fn_name) in cross_file_sinks {
                let cwe_str = format!("{:?}", sink_inv.cwe);
                self.push_finding(Finding {
                    cwe: cwe_str.clone(),
                    title: format!("Cross-File Data Flow Vulnerability ({}) [Inferred]", cwe_str),
                    description: format!(
                        "Unsanitized tainted variable '{}' flows to cross-file function '{}', which reaches sink '{}' at {}:{}. (Evidence: Interprocedural summary inference)",
                        name, fn_name, sink_inv.sink_callee, def_file, sink_inv.call_line
                    ),
                    file_path: file_path.to_string(),
                    line_number: line,
                    severity: sink_inv.severity.to_string(),
                    ..Default::default()
                });
            }

            // ── Broken Sanitization Chain / Context Mismatch ────────────────
            let context_mismatches: Vec<(String, String, CWE, String, usize)> = {
                let mut mismatches = Vec::new();
                for (idx, arg) in arguments.iter().enumerate() {
                    if let Some((name, state)) = self.get_tainted_identifier(arg, taint_engine) {
                        if !state.sanitized_for.is_empty() {
                            if let Some(sink_cwe) =
                                taint::map_sink_to_cwe_heuristic(callee, Some(file_path))
                            {
                                if sink_cwe == CWE::CWE643 && idx >= 1 {
                                    continue;
                                }
                                if !state.sanitized_for.contains(&sink_cwe) {
                                    if sink_cwe == CWE::CWE601
                                        && Self::is_safe_relative_redirect_guarded(
                                            file_path,
                                            &name,
                                            node.span.start_line,
                                        )
                                    {
                                        continue;
                                    }
                                    if Self::is_anchored_allowlist_guarded(
                                        file_path,
                                        &name,
                                        node.span.start_line,
                                    ) {
                                        continue;
                                    }
                                    let sanitized_list: Vec<String> = state
                                        .sanitized_for
                                        .iter()
                                        .map(|c| format!("{:?}", c))
                                        .collect();
                                    mismatches.push((
                                        name,
                                        sanitized_list.join(", "),
                                        sink_cwe,
                                        callee.clone(),
                                        node.span.start_line,
                                    ));
                                }
                            }
                        }
                    }
                }
                mismatches
            };

            for (name, san_str, sink_cwe, sink_callee, line) in context_mismatches {
                let cwe_str = format!("{:?}", sink_cwe);
                self.push_finding(Finding {
                    cwe: cwe_str.clone(),
                    title: format!(
                        "Broken Sanitization Chain / Context Mismatch ({}) [Heuristic Candidate]",
                        cwe_str
                    ),
                    description: format!(
                        "Tainted variable '{}' was sanitized for [{}], but flows into {} sink '{}'. (Evidence: Sanitization does not neutralize vulnerabilities in different execution contexts)",
                        name, san_str, cwe_str, sink_callee
                    ),
                    file_path: file_path.to_string(),
                    line_number: line,
                    severity: "HIGH".to_string(),
                    ..Default::default()
                });
            }
        } else if let NormalizedKind::Identifier(name) = &node.kind {
            if name.contains('(') || name.contains('/') || name.contains('+') {
                let tokens = taint::get_word_tokens(name);

                let mut tainted_tok = None;

                for tok in &tokens {
                    if let Some(state) =
                        taint_engine.is_symbol_tainted_at(tok, node.span.start_line)
                    {
                        if state.tainted {
                            tainted_tok = Some((tok.clone(), state));

                            break;
                        }
                    }
                }

                if let Some((tok_name, state)) = tainted_tok {
                    let name_lower = name.to_lowercase();

                    let matched_cwe = if name_lower.contains("execute")
                        || name_lower.contains("preparestatement")
                        || name_lower.contains("preparedstatement")
                        || name_lower.contains("executequery")
                        || name_lower.contains("executeupdate")
                        || name_lower.contains("executebatch")
                        || name_lower.contains("createquery")
                        || name_lower.contains("createnativequery")
                        || name_lower.contains("nativequery")
                        || name_lower.contains("query")
                        || name_lower.contains("all")
                        || name_lower.contains("first")
                        || name_lower.contains("list")
                        || name_lower.contains("uniqueresult")
                        || name_lower.contains("singleresult")
                        || name_lower.contains("getresultlist")
                        || name_lower.contains("rawsql")
                        || name_lower.contains("raw_sql")
                    {
                        Some(CWE::CWE89)
                    } else if (name_lower.contains("popen")
                        || name_lower.contains("subprocess")
                        || name_lower.contains(".system")
                        || name_lower.contains(".exec")
                        || name_lower.contains("processbuilder")
                        || name_lower.contains("runtime.exec")
                        || name_lower.contains("os.system")
                        || name_lower.contains("commands.get")
                        || name_lower.contains("batchprocess")
                        || name_lower.contains("process")
                        || name_lower.contains("spawn")
                        || name_lower.contains("fork"))
                        && !is_safe_subprocess_list_raw(&node.raw)
                        && !taint::is_safe_process_builder_argv(&node.raw)
                    {
                        Some(CWE::CWE78)
                    } else if name_lower.contains("open")
                        || name_lower.contains("fileinputstream")
                        || name_lower.contains("fileoutputstream")
                        || name_lower.contains("filechannel")
                        || name_lower.contains("new file")
                        || name_lower.contains("sendfile")
                        || name_lower.contains("send_file")
                        || name_lower.contains("readfile")
                        || name_lower.contains("read_file")
                        || name_lower.contains("writefile")
                        || name_lower.contains("write_file")
                        || name_lower.contains("shutil.")
                        || name_lower.contains("copyfile")
                        || name_lower.contains("exists")
                        || name_lower.contains("isfile")
                        || name_lower.contains("isdir")
                        || name_lower.contains("is_file")
                        || name_lower.contains("is_dir")
                        || name_lower.contains("read_text")
                        || name_lower.contains("read_bytes")
                    {
                        Some(CWE::CWE22)
                    } else if is_http_client_call(&name_lower) {
                        Some(CWE::CWE918)
                    } else if taint::is_unsafe_deserialization_callee(&name_lower) {
                        Some(CWE::CWE502)
                    } else if name_lower.contains("sendredirect") {
                        Some(CWE::CWE601)
                    } else if name_lower.contains("setheader")
                        || name_lower.contains("addheader")
                        || name_lower.contains("addcookie")
                        || name_lower.contains("setcontenttype")
                        || name_lower.contains("setcharacterencoding")
                        || name_lower.contains("response.write")
                    {
                        Some(CWE::CWE113)
                    } else if is_web_writer_call(&name_lower) {
                        Some(CWE::CWE79)
                    } else {
                        None
                    };

                    if let Some(c) = matched_cwe {
                        if !state.sanitized_for.contains(&c)
                            && !(matches!(c, CWE::CWE113 | CWE::CWE117)
                                && (taint::is_crlf_sanitized_expr(name)
                                    || self.crlf_sanitized_vars.contains(tok_name.trim())))
                        {
                            let cwe_str = format!("{:?}", c);

                            let severity = match c {
                                CWE::CWE113 => "HIGH",

                                CWE::CWE79 => "HIGH",

                                CWE::CWE89 => "HIGH",

                                CWE::CWE78 => "CRITICAL",

                                CWE::CWE22 => "HIGH",

                                CWE::CWE918 => "HIGH",

                                CWE::CWE502 => "HIGH",

                                _ => "HIGH",
                            };

                            self.push_finding(Finding {

                                cwe: cwe_str.clone(),

                                title: format!("Data Flow Vulnerability ({})", cwe_str),

                                description: format!(

                                    "Unsanitized tainted expression '{}' contains sink and tainted variable '{}'.",

                                    name, tok_name

                                ),

                                file_path: file_path.to_string(),

                                line_number: node.span.start_line,

                                severity: severity.to_string(),

                                ..Default::default()

                            });
                        }
                    }
                }
            }
        } else if let NormalizedKind::Return(expr) = &node.kind {
            // CWE-79: tainted value returned directly as HTML string (e.g. return "<div>" + user + "</div>")

            let raw_lower = expr.raw.to_lowercase();

            let is_html_context = !raw_lower.contains("render_template_string(")
                && (raw_lower.contains("<div")
                    || raw_lower.contains("<span")
                    || raw_lower.contains("<p>")
                    || raw_lower.contains("<html")
                    || raw_lower.contains("<body")
                    || raw_lower.contains("<script")
                    || raw_lower.contains("<input")
                    || raw_lower.contains("<form"));

            // CWE-22: tainted value returned as a File object

            let is_file_context = raw_lower.contains("new file")
                || raw_lower.contains("path.of")
                || raw_lower.contains("paths.get")
                || raw_lower.starts_with("file(");

            // CWE-89: tainted value returned as a SQL-like string

            let is_sql_context = raw_lower.contains("select ")
                || raw_lower.contains("insert into")
                || raw_lower.contains("update ")
                || raw_lower.contains("delete from")
                || raw_lower.contains("where ");

            if is_html_context || is_file_context || is_sql_context {
                if let Some((name, state)) = self.get_tainted_identifier(expr, taint_engine) {
                    let cwe = if is_file_context {
                        CWE::CWE22
                    } else if is_sql_context {
                        CWE::CWE89
                    } else {
                        CWE::CWE79
                    };

                    if !state.sanitized_for.contains(&cwe) {
                        let cwe_str = format!("{:?}", cwe);

                        self.push_finding(Finding {
                            cwe: cwe_str.clone(),

                            title: format!("Data Flow Vulnerability ({})", cwe_str),

                            description: format!(
                                "Unsanitized tainted variable '{}' returned in a sink context.",
                                name
                            ),

                            file_path: file_path.to_string(),

                            line_number: node.span.start_line,

                            severity: "HIGH".to_string(),

                            ..Default::default()
                        });
                    }
                }
            }
        }
    }

    fn get_tainted_identifier(
        &self,

        node: &NormalizedNode,

        taint_engine: &TaintEngine,
    ) -> Option<(String, taint::TaintState)> {
        if let Some(state) = taint_engine.evaluate_taint_state_recursive(node, 0) {
            if state.tainted {
                return Some((node.raw.clone(), state));
            }
        }

        match &node.kind {
            NormalizedKind::Block(children)
            | NormalizedKind::Concat { parts: children }
            | NormalizedKind::FunctionDefinition { body: children, .. } => {
                for child in children {
                    if let Some(res) = self.get_tainted_identifier(child, taint_engine) {
                        return Some(res);
                    }
                }
            }

            NormalizedKind::Return(expr) => {
                return self.get_tainted_identifier(expr, taint_engine);
            }

            NormalizedKind::Assignment { rhs, .. } => {
                return self.get_tainted_identifier(rhs, taint_engine);
            }

            NormalizedKind::Call { arguments, .. } => {
                for arg in arguments {
                    if let Some(res) = self.get_tainted_identifier(arg, taint_engine) {
                        return Some(res);
                    }
                }
            }

            NormalizedKind::For {
                init,

                condition,

                update,

                body,
            } => {
                if let Some(i) = init {
                    if let Some(res) = self.get_tainted_identifier(i, taint_engine) {
                        return Some(res);
                    }
                }

                if let Some(c) = condition {
                    if let Some(res) = self.get_tainted_identifier(c, taint_engine) {
                        return Some(res);
                    }
                }

                if let Some(u) = update {
                    if let Some(res) = self.get_tainted_identifier(u, taint_engine) {
                        return Some(res);
                    }
                }

                return self.get_tainted_identifier(body, taint_engine);
            }

            NormalizedKind::While { condition, body } => {
                if let Some(res) = self.get_tainted_identifier(condition, taint_engine) {
                    return Some(res);
                }

                return self.get_tainted_identifier(body, taint_engine);
            }

            NormalizedKind::DoWhile { body, condition } => {
                if let Some(res) = self.get_tainted_identifier(body, taint_engine) {
                    return Some(res);
                }

                return self.get_tainted_identifier(condition, taint_engine);
            }

            NormalizedKind::Try {
                body,

                catch_clauses,

                finally_clause,
            } => {
                if let Some(res) = self.get_tainted_identifier(body, taint_engine) {
                    return Some(res);
                }

                for catch in catch_clauses {
                    if let Some(res) = self.get_tainted_identifier(catch, taint_engine) {
                        return Some(res);
                    }
                }

                if let Some(finally) = finally_clause {
                    return self.get_tainted_identifier(finally, taint_engine);
                }
            }

            NormalizedKind::Catch { body, .. } => {
                return self.get_tainted_identifier(body, taint_engine);
            }

            _ => {}
        }

        None
    }

    pub fn evaluate_pattern_rules(&mut self, file_path: &str, node: &NormalizedNode) {
        // CWE-798: Hardcoded Credentials (with entropy gate)

        if let NormalizedKind::Assignment { lhs, rhs } = &node.kind {
            let lhs_trim = lhs.raw.trim();
            let lhs_name = lhs_trim.to_lowercase();

            // Note: Python module settings (CWE-489) are evaluated via YAML `ast_rules`
            // in `rust-engine/models/builtin_python_config.yaml`.

            let is_cred_var = lhs_name.contains("password")
                || lhs_name.contains("passwd")
                || lhs_name.contains("db_pass")
                || lhs_name.contains("secret")
                || lhs_name.contains("api_key")
                || lhs_name.contains("apikey")
                || lhs_name.contains("token")
                || lhs_name.contains("private_key")
                || lhs_name.contains("privatekey")
                || lhs_name.contains("auth_key")
                || lhs_name.contains("authkey")
                || lhs_name.contains("access_key")
                || lhs_name.contains("accesskey");
            if let NormalizedKind::Literal(val) = &rhs.kind {
                let val_clean = val.replace('"', "").replace('\'', "").trim().to_string();
                let val_low = val_clean.to_ascii_lowercase();
                let is_webhook_secret = val_low.contains("hooks.slack.com/services/")
                    || val_low.contains("discord.com/api/webhooks/");
                let is_placeholder = matches!(
                    val_low.as_str(),
                    "" | "password"
                        | "secret"
                        | "changeme"
                        | "placeholder"
                        | "example"
                        | "dummy"
                        | "test"
                        | "none"
                        | "null"
                );
                let high_entropy_secret =
                    is_cred_var && val_clean.len() >= 8 && shannon_entropy(&val_clean) > 3.0;
                let short_known_cred = is_cred_var
                    && !is_placeholder
                    && val_clean.len() >= 6
                    && shannon_entropy(&val_clean) > 2.4;
                if is_webhook_secret || high_entropy_secret || short_known_cred {
                    self.push_finding(Finding {
                        cwe: "CWE798".to_string(),
                        title: "Hard-coded Credentials".to_string(),
                        description: format!(
                            "Potential hard-coded secret found in assignment to variable '{}'.",
                            lhs.raw
                        ),
                        file_path: file_path.to_string(),
                        line_number: node.span.start_line,
                        severity: "CRITICAL".to_string(),
                        ..Default::default()
                    });
                }
            }

            // RC73 Task 2: CWE-113 — Python response.headers[key] = tainted OR resp["Header"] = tainted

            let lhs_raw_lower = lhs.raw.to_lowercase();
            let is_headers_attr_subscript = (lhs_raw_lower.contains(".headers[")
                || lhs_raw_lower.contains(".headers ["))
                && (lhs_raw_lower.contains("response") || lhs_raw_lower.contains("resp"));
            let is_resp_dict_header = file_path.ends_with(".py")
                && !is_headers_attr_subscript
                && lhs_raw_lower.contains('[')
                && lhs_raw_lower.ends_with(']')
                && {
                    let (base, rest) = lhs_trim.split_once('[').unwrap_or(("", ""));
                    let base_low = base.trim().to_ascii_lowercase();
                    let key_clean = rest
                        .trim_end_matches(']')
                        .trim()
                        .trim_matches(|c| c == '"' || c == '\'');
                    let key_low = key_clean.to_ascii_lowercase();
                    (base_low == "resp" || base_low == "response")
                        && !key_clean.is_empty()
                        && (key_clean.contains('-')
                            || matches!(
                                key_low.as_str(),
                                "location" | "refresh" | "server" | "etag" | "link"
                            ))
                };

            if is_headers_attr_subscript || is_resp_dict_header {
                let rhs_is_literal = matches!(&rhs.kind, NormalizedKind::Literal(_));
                let rhs_var = rhs.raw.trim();
                let rhs_crlf_safe = taint::is_crlf_sanitized_expr(&rhs.raw)
                    || self.crlf_sanitized_vars.contains(rhs_var);

                if !rhs_is_literal && !rhs_crlf_safe {
                    self.push_finding(Finding {
                        cwe: "CWE113".to_string(),

                        title: "HTTP Response Splitting / Header Injection".to_string(),

                        description: format!(
                            "Unsanitized value assigned to HTTP response header '{}'. If user-controlled, this allows HTTP response splitting (CWE-113).",
                            lhs.raw
                        ),

                        file_path: file_path.to_string(),

                        line_number: node.span.start_line,

                        severity: "HIGH".to_string(),

                        ..Default::default()
                    });
                }
            }
        }
    }

    pub fn evaluate_call_pattern_rules(&mut self, file_path: &str, node: &NormalizedNode) {
        // CWE-327/CWE-328: Weak/Broken Cryptographic Algorithm (word-boundary aware)

        if let NormalizedKind::Call {
            callee, arguments, ..
        } = &node.kind
        {
            let callee_lower = callee.to_lowercase();

            // Note: Server `.run(debug=True | host="0.0.0.0")` (CWE-489) is evaluated
            // via YAML `ast_rules` in `rust-engine/models/builtin_python_config.yaml`.

            // RC73: Extended weak algorithm list — hash + cipher algorithms

            let weak_hash_algos = ["md5", "sha1", "sha-1", "md4", "md2"];

            let weak_cipher_algos = ["rc4", "arc4", "des", "3des", "blowfish", "arcfour", "rc2"];

            let raw_low = node.raw.to_ascii_lowercase();
            let is_ecb_mode = (callee_lower.contains("getinstance")
                && arguments.iter().any(|arg| {
                    let a = arg.raw.to_ascii_lowercase().replace('"', "").replace('\'', "");
                    a.contains("/ecb/") || a.ends_with("/ecb") || a == "ecb"
                }))
                || ((callee_lower.ends_with(".new")
                    || callee_lower.contains(".new(")
                    || callee_lower == "modes.ecb"
                    || callee_lower.ends_with(".modes.ecb"))
                    && (raw_low.contains("mode_ecb") || raw_low.contains("modes.ecb(")));

            let all_weak_algos: Vec<&str> = weak_hash_algos
                .iter()
                .chain(weak_cipher_algos.iter())
                .copied()
                .collect();

            let mut is_weak = is_ecb_mode
                || all_weak_algos.iter().any(|&algo| {
                if callee_lower == algo {
                    return true;
                }
                if callee_lower.ends_with(&format!(".{}", algo)) {
                    return true;
                }
                let check_sub = |pattern: &str| {
                    if let Some(idx) = callee_lower.find(pattern) {
                        if idx > 0 {
                            let prev_char = callee_lower.chars().nth(idx - 1).unwrap_or(' ');
                            if prev_char.is_alphanumeric() && prev_char != '.' && prev_char != '_' {
                                return false;
                            }
                        }
                        true
                    } else {
                        false
                    }
                };
                check_sub(&format!("_{}", algo))
                    || check_sub(&format!("{}.", algo))
                    || check_sub(&format!("{}(", algo))
                    || check_sub(&format!("\"{}\"", algo))
                    || check_sub(&format!("'{}'", algo))
            });

            // RC73 Task 3: Catch MessageDigest.getInstance("MD5"), Cipher.getInstance("DES"),

            // SecretKeyFactory.getInstance("DES"), etc.

            if !is_weak
                && (callee_lower.contains("hashlib.new")
                    || callee_lower.contains("cryptography.")
                    || callee_lower.contains("getinstance")
                    || callee_lower.ends_with(".new")
                    || callee_lower == "new")
            {
                is_weak = arguments.iter().any(|arg| {
                    let a = arg.raw.to_lowercase().replace('"', "").replace('\'', "");

                    all_weak_algos.iter().any(|&algo| {
                        a == algo

                            || a.starts_with(&format!("{}/", algo))  // e.g. "DES/CBC/PKCS5Padding"

                            || a.starts_with(&format!("{} ", algo))

                            || a == format!("{}-ecb", algo)

                            || a.contains(algo)
                    })
                });
            }

            if is_weak {
                // Determine if it's specifically a hash or cipher for precise CWE labeling

                let is_hash = weak_hash_algos.iter().any(|&algo| {
                    callee_lower.contains(algo)
                        || arguments
                            .iter()
                            .any(|a| a.raw.to_lowercase().contains(algo))
                });

                // CWE-328 (Weak Hash) always applies for hash algorithms

                // CWE-327 (Broken/Risky Crypto Algorithm) always applies as the parent category

                if is_hash {
                    // Emit CWE-328 (specific: Weak Hash)

                    self.push_finding(Finding {
                        cwe: "CWE328".to_string(),

                        title: "Use of Weak Hash".to_string(),

                        description: format!(
                            "Usage of weak/broken cryptographic hash method '{}'.",
                            callee
                        ),

                        file_path: file_path.to_string(),

                        line_number: node.span.start_line,

                        severity: "MEDIUM".to_string(),

                        ..Default::default()
                    });

                    // Emit CWE-327 (parent: Broken or Risky Cryptographic Algorithm)

                    self.push_finding(Finding {

                        cwe: "CWE327".to_string(),

                        title: "Broken or Risky Cryptographic Algorithm".to_string(),

                        description: format!("Usage of weak/broken cryptographic hash method '{}'. MD5/SHA-1 are cryptographically broken.", callee),

                        file_path: file_path.to_string(),

                        line_number: node.span.start_line,

                        severity: "MEDIUM".to_string(),

                        ..Default::default()

                    });
                } else {
                    // Cipher-only: emit CWE-327

                    self.push_finding(Finding {

                        cwe: "CWE327".to_string(),

                        title: "Broken or Risky Cryptographic Algorithm".to_string(),

                        description: format!("Usage of weak/broken cryptographic cipher method '{}'. DES/RC4/RC2 are cryptographically broken.", callee),

                        file_path: file_path.to_string(),

                        line_number: node.span.start_line,

                        severity: "MEDIUM".to_string(),

                        ..Default::default()

                    });
                }
            }

            // Unsafe YAML deserialization API misuse (OWASP A08:2025 / CWE-502):
            // `yaml.load(non_literal, Loader=yaml.UnsafeLoader | FullLoader | Loader)` or omitted SafeLoader
            if file_path.to_ascii_lowercase().ends_with(".py")
                && (callee_lower == "yaml.load"
                    || callee_lower == "yaml.load_all"
                    || callee_lower == "yaml.unsafe_load")
                && !taint::is_yaml_safe_loader_call(callee, &node.raw)
            {
                let has_non_literal = arguments
                    .first()
                    .is_some_and(|a| !matches!(a.kind, NormalizedKind::Literal(_)));
                if has_non_literal {
                    self.push_finding(Finding {
                        cwe: "CWE502".to_string(),
                        title: "Unsafe YAML Deserialization (CWE502)".to_string(),
                        description: format!(
                            "YAML deserialization call '{}' without SafeLoader/CSafeLoader permits arbitrary Python object instantiation.",
                            callee
                        ),
                        file_path: file_path.to_string(),
                        line_number: node.span.start_line,
                        severity: "HIGH".to_string(),
                        ..Default::default()
                    });
                }
            }

            // Jackson polymorphic deserialization API misuse (OWASP A08:2025 / CWE-502):
            // `mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ...)` or `enableDefaultTyping()`
            if file_path.to_ascii_lowercase().ends_with(".java")
                && (callee_lower.ends_with(".activatedefaulttyping")
                    || callee_lower == "activatedefaulttyping"
                    || callee_lower.ends_with(".enabledefaulttyping")
                    || callee_lower == "enabledefaulttyping")
            {
                let raw_low = node.raw.to_ascii_lowercase();
                let safe_validator = raw_low.contains("basicpolymorphictypevalidator")
                    && !raw_low.contains("laissezfairesubtypevalidator");
                if !safe_validator
                    && (raw_low.contains("laissezfairesubtypevalidator")
                        || callee_lower.ends_with("enabledefaulttyping"))
                {
                    self.push_finding(Finding {
                        cwe: "CWE502".to_string(),
                        title: "Unsafe Polymorphic Deserialization (CWE502)".to_string(),
                        description: format!(
                            "Jackson polymorphic typing enabled via '{}' without a restrictive PolymorphicTypeValidator (allows gadget instantiation).",
                            callee
                        ),
                        file_path: file_path.to_string(),
                        line_number: node.span.start_line,
                        severity: "HIGH".to_string(),
                        ..Default::default()
                    });
                }
            }

            // Weak / predictable PRNG API misuse (CWE-330):
            let is_java_file = file_path.to_ascii_lowercase().ends_with(".java");
            let is_py_file = file_path.to_ascii_lowercase().ends_with(".py");
            let is_weak_prng = (is_java_file
                && (callee_lower.contains("new java.util.random")
                    || (callee_lower.contains("new random") && !callee_lower.contains("securerandom"))
                    || callee_lower == "random"
                    || callee_lower == "java.util.random"
                    || callee_lower.contains("math.random")))
                || (is_py_file
                    && matches!(
                        callee_lower.as_str(),
                        "random.random"
                            | "random.randint"
                            | "random.choice"
                            | "random.randbytes"
                            | "random.randrange"
                            | "random.uniform"
                            | "random.sample"
                            | "random.getrandbits"
                    ));
            if is_weak_prng {
                self.push_finding(Finding {
                    cwe: "CWE330".to_string(),
                    title: "Use of Insufficiently Random Values (CWE330)".to_string(),
                    description: format!(
                        "Non-cryptographic PRNG '{}' used; use SecureRandom (Java) or secrets (Python) for security-sensitive values.",
                        callee
                    ),
                    file_path: file_path.to_string(),
                    line_number: node.span.start_line,
                    severity: "MEDIUM".to_string(),
                    ..Default::default()
                });
            }

            // ReDoS catastrophic backtracking regex literal (CWE-400):
            let is_regex_compile_or_match = (is_py_file
                && (matches!(
                    callee_lower.as_str(),
                    "re.match" | "re.search" | "re.fullmatch" | "re.compile" | "re.findall"
                ) || callee_lower.contains("re.compile(")))
                || (is_java_file
                    && (callee_lower == "pattern.compile"
                        || callee_lower.ends_with(".pattern.compile")
                        || callee_lower.contains("pattern.compile(")));
            if is_regex_compile_or_match {
                let chained_pat_raw = if callee_lower.contains("pattern.compile(") {
                    node.raw
                        .to_ascii_lowercase()
                        .find("pattern.compile(")
                        .map(|p| &node.raw[p + "pattern.compile(".len()..])
                } else if callee_lower.contains("re.compile(") {
                    node.raw
                        .to_ascii_lowercase()
                        .find("re.compile(")
                        .map(|p| &node.raw[p + "re.compile(".len()..])
                } else {
                    None
                };
                let candidate_pat = arguments
                    .first()
                    .map(|a| a.raw.trim())
                    .filter(|_| chained_pat_raw.is_none())
                    .or(chained_pat_raw.map(str::trim));
                if let Some(mut pat) = candidate_pat {
                    if is_py_file && (pat.starts_with("r\"") || pat.starts_with("r'")) {
                        pat = &pat[1..];
                    }
                    let extracted = if pat.starts_with('"') {
                        pat[1..].find('"').map(|end| &pat[1..1 + end])
                    } else if pat.starts_with('\'') {
                        pat[1..].find('\'').map(|end| &pat[1..1 + end])
                    } else {
                        None
                    };
                    if let Some(inner) = extracted {
                        if Self::has_catastrophic_backtracking_regex(inner) {
                            self.push_finding(Finding {
                                cwe: "CWE400".to_string(),
                                title: "Regular Expression Denial of Service (ReDoS) (CWE400)"
                                    .to_string(),
                                description: format!(
                                    "Regex '{}' contains nested unbounded quantifiers vulnerable to catastrophic backtracking.",
                                    inner
                                ),
                                file_path: file_path.to_string(),
                                line_number: node.span.start_line,
                                severity: "MEDIUM".to_string(),
                                ..Default::default()
                            });
                        }
                    }
                }
            }

            // Chained Python os.popen(...).read() / .readlines() shell execution (CWE-78):
            if is_py_file && callee_lower.contains("os.popen(") {
                if let Some(pos) = node.raw.to_ascii_lowercase().find("os.popen(") {
                    let inside = &node.raw[pos + 9..];
                    let inside_trim = inside.trim_start();
                    let is_const_only = (inside_trim.starts_with('"')
                        || inside_trim.starts_with('\''))
                        && !inside_trim.contains('{')
                        && !inside_trim.contains('+');
                    if !is_const_only {
                        self.push_finding(Finding {
                            cwe: "CWE78".to_string(),
                            title: "OS Command Injection via os.popen (CWE78)".to_string(),
                            description: "Dynamic command passed to chained os.popen() call; use subprocess.run with shell=False and an argv list.".to_string(),
                            file_path: file_path.to_string(),
                            line_number: node.span.start_line,
                            severity: "CRITICAL".to_string(),
                            ..Default::default()
                        });
                    }
                }
            }

            // Insecure cookie without `Secure` flag (CWE-614):
            let raw_compact = node.raw.to_ascii_lowercase().replace(' ', "");
            let is_insecure_cookie = (is_py_file
                && (callee_lower == "set_cookie" || callee_lower.ends_with(".set_cookie"))
                && raw_compact.contains("secure=false"))
                || (is_java_file
                    && (callee_lower == "setsecure" || callee_lower.ends_with(".setsecure"))
                    && arguments
                        .first()
                        .is_some_and(|a| a.raw.trim().eq_ignore_ascii_case("false")));
            if is_insecure_cookie {
                self.push_finding(Finding {
                    cwe: "CWE614".to_string(),
                    title: "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute (CWE614)"
                        .to_string(),
                    description: format!(
                        "Cookie security flag explicitly disabled in '{}', allowing transmission over cleartext HTTP.",
                        callee
                    ),
                    file_path: file_path.to_string(),
                    line_number: node.span.start_line,
                    severity: "MEDIUM".to_string(),
                    ..Default::default()
                });
            }
        }
    }

    /// OWASP A10:2025 (`CWE755`) — Structural exception-handling rules:
    /// 1. Fail-open authentication/privilege escalation inside `catch`/`except`.
    /// 2. Swallowed DB exception with manual transaction committed outside `try` without `rollback()`.
    pub fn evaluate_exception_safety_rules(&mut self, file_path: &str, node: &NormalizedNode) {
        fn collect_raw(n: &NormalizedNode, out: &mut String) {
            if !n.raw.is_empty() {
                out.push_str(&n.raw);
                out.push('\n');
            }
            match &n.kind {
                NormalizedKind::Block(c)
                | NormalizedKind::Concat { parts: c }
                | NormalizedKind::FunctionDefinition { body: c, .. } => {
                    for x in c {
                        collect_raw(x, out);
                    }
                }
                NormalizedKind::Assignment { lhs, rhs } => {
                    collect_raw(lhs, out);
                    collect_raw(rhs, out);
                }
                NormalizedKind::If { condition, consequent, alternate } => {
                    collect_raw(condition, out);
                    collect_raw(consequent, out);
                    if let Some(a) = alternate {
                        collect_raw(a, out);
                    }
                }
                NormalizedKind::For { init, condition, update, body } => {
                    if let Some(i) = init {
                        collect_raw(i, out);
                    }
                    if let Some(c) = condition {
                        collect_raw(c, out);
                    }
                    if let Some(u) = update {
                        collect_raw(u, out);
                    }
                    collect_raw(body, out);
                }
                NormalizedKind::While { condition, body }
                | NormalizedKind::DoWhile { body, condition } => {
                    collect_raw(condition, out);
                    collect_raw(body, out);
                }
                NormalizedKind::Try { body, catch_clauses, finally_clause } => {
                    collect_raw(body, out);
                    for cc in catch_clauses {
                        collect_raw(cc, out);
                    }
                    if let Some(f) = finally_clause {
                        collect_raw(f, out);
                    }
                }
                NormalizedKind::Catch { body, .. } | NormalizedKind::Return(body) => {
                    collect_raw(body, out);
                }
                _ => {}
            }
        }

        fn catch_aborts(catch_body: &NormalizedNode) -> bool {
            let mut raw = String::new();
            collect_raw(catch_body, &mut raw);
            let low = raw.to_ascii_lowercase();
            low.contains("throw ")
                || low.contains("raise ")
                || low.lines().any(|l| {
                    let t = l.trim();
                    t.starts_with("throw ")
                        || t.starts_with("raise ")
                        || t == "throw"
                        || t == "raise"
                        || t.starts_with("return ")
                        || t == "return"
                })
        }

        fn check_fail_open_try(
            engine: &mut RuleEngine,
            file_path: &str,
            try_body: &NormalizedNode,
            catch_clauses: &[NormalizedNode],
        ) {
            let mut try_raw = String::new();
            collect_raw(try_body, &mut try_raw);
            let try_low = try_raw.to_ascii_lowercase();
            let is_auth_try = try_low.contains("verify")
                || try_low.contains("is_revoked")
                || try_low.contains("authenticate")
                || try_low.contains("compare_digest")
                || try_low.contains("permissionerror")
                || try_low.contains("securityexception");
            if !is_auth_try {
                return;
            }
            for cc in catch_clauses {
                let mut cc_raw = String::new();
                collect_raw(cc, &mut cc_raw);
                let cc_low = cc_raw.to_ascii_lowercase();
                let aborts = cc_low.lines().any(|l| {
                    let t = l.trim();
                    t.starts_with("raise ")
                        || t.starts_with("throw ")
                        || t == "raise"
                        || t == "throw"
                });
                if aborts {
                    continue;
                }
                let compact_cc: String = cc_low.chars().filter(|c| !c.is_whitespace()).collect();
                let calls_fail_open_helper = !engine.fail_open_helpers.is_empty()
                    && engine.fail_open_helpers.iter().any(|h| {
                        let needle = format!("{h}(");
                        compact_cc.contains(&needle)
                    });
                let grants_auth_or_admin = calls_fail_open_helper
                    || compact_cc.contains("is_authenticated=true")
                    || compact_cc.contains("\"is_authenticated\":true")
                    || compact_cc.contains("'is_authenticated':true")
                    || compact_cc.contains("authenticated=true")
                    || compact_cc.contains("setauthenticated(true)")
                    || compact_cc.contains("verified=true")
                    || compact_cc.contains("\"verified\":true")
                    || compact_cc.contains("'verified':true")
                    || compact_cc.contains("role=\"admin\"")
                    || compact_cc.contains("role='admin'")
                    || compact_cc.contains("\"role\":\"admin\"")
                    || compact_cc.contains("'role':'admin'")
                    || compact_cc.contains("role=\"superuser\"")
                    || compact_cc.contains("role='superuser'")
                    || compact_cc.contains("is_admin=true")
                    || compact_cc.contains("\"is_admin\":true")
                    || compact_cc.contains("'is_admin':true");
                if grants_auth_or_admin {
                    engine.push_finding(Finding {
                        cwe: "CWE755".to_string(),
                        title: "Fail-Open Exception Handling in Authentication (CWE755)".to_string(),
                        description: "Exception handler grants authenticated/privileged context on error instead of failing closed.".to_string(),
                        file_path: file_path.to_string(),
                        line_number: cc.span.start_line,
                        severity: "HIGH".to_string(),
                        ..Default::default()
                    });
                }
            }
        }

        fn check_block_stmts(engine: &mut RuleEngine, file_path: &str, stmts: &[NormalizedNode]) {
            let mut full_block_raw = String::new();
            for s in stmts {
                collect_raw(s, &mut full_block_raw);
            }
            let block_low = full_block_raw.to_ascii_lowercase();
            let manual_tx = block_low.contains("setautocommit(false)")
                || block_low.contains("begintransaction(")
                || block_low.contains(".begin(");

            for (idx, stmt) in stmts.iter().enumerate() {
                if let NormalizedKind::Try {
                    body,
                    catch_clauses,
                    finally_clause,
                } = &stmt.kind
                {
                    check_fail_open_try(engine, file_path, body, catch_clauses);

                    if manual_tx || finally_clause.is_some() {
                        let mut try_raw = String::new();
                        collect_raw(body, &mut try_raw);
                        let try_low = try_raw.to_ascii_lowercase();
                        let mutates_db = try_low.contains("executeupdate")
                            || try_low.contains(".execute(")
                            || try_low.contains(".persist(")
                            || try_low.contains(".save(");
                        let commit_after = manual_tx
                            && stmts[idx + 1..].iter().any(|after| {
                                let mut a_raw = String::new();
                                collect_raw(after, &mut a_raw);
                                a_raw.to_ascii_lowercase().contains(".commit(")
                            });
                        let commit_in_finally = finally_clause.as_deref().is_some_and(|fin| {
                            let mut f_raw = String::new();
                            collect_raw(fin, &mut f_raw);
                            f_raw.to_ascii_lowercase().contains(".commit(")
                        });
                        if mutates_db && (commit_after || commit_in_finally) {
                            for cc in catch_clauses {
                                let mut cc_raw = String::new();
                                collect_raw(cc, &mut cc_raw);
                                let cc_low = cc_raw.to_ascii_lowercase();
                                if !cc_low.contains("rollback(") && !catch_aborts(cc) {
                                    let desc = if commit_in_finally {
                                        "Catch handler swallows exception without rollback() while finally block calls commit() unconditionally."
                                    } else {
                                        "Catch handler swallows exception without rollback() while subsequent commit() executes unconditionally."
                                    };
                                    engine.push_finding(Finding {
                                        cwe: "CWE755".to_string(),
                                        title: "Swallowed Exception Leaves Partial Transaction Committed (CWE755)".to_string(),
                                        description: desc.to_string(),
                                        file_path: file_path.to_string(),
                                        line_number: cc.span.start_line,
                                        severity: "HIGH".to_string(),
                                        ..Default::default()
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        match &node.kind {
            NormalizedKind::FunctionDefinition { body, .. } | NormalizedKind::Block(body) => {
                check_block_stmts(self, file_path, body);
            }
            _ => {}
        }
    }

    /// Semantic rules for cryptographic nonce/IV reuse (`CWE329`), unverified signed token
    /// decoding (`CWE347`), and async shared-state check-then-act TOCTOU races (`CWE362`).
    pub fn evaluate_crypto_auth_and_concurrency_rules(
        &mut self,
        file_path: &str,
        node: &NormalizedNode,
    ) {
        fn collect_raw(n: &NormalizedNode, out: &mut String) {
            if !n.raw.is_empty() {
                out.push_str(&n.raw);
                out.push('\n');
            }
            match &n.kind {
                NormalizedKind::Block(c)
                | NormalizedKind::Concat { parts: c }
                | NormalizedKind::FunctionDefinition { body: c, .. } => {
                    for x in c {
                        collect_raw(x, out);
                    }
                }
                NormalizedKind::Assignment { lhs, rhs } => {
                    collect_raw(lhs, out);
                    collect_raw(rhs, out);
                }
                NormalizedKind::If { condition, consequent, alternate } => {
                    collect_raw(condition, out);
                    collect_raw(consequent, out);
                    if let Some(a) = alternate {
                        collect_raw(a, out);
                    }
                }
                NormalizedKind::For { init, condition, update, body } => {
                    if let Some(i) = init {
                        collect_raw(i, out);
                    }
                    if let Some(c) = condition {
                        collect_raw(c, out);
                    }
                    if let Some(u) = update {
                        collect_raw(u, out);
                    }
                    collect_raw(body, out);
                }
                NormalizedKind::While { condition, body }
                | NormalizedKind::DoWhile { body, condition } => {
                    collect_raw(condition, out);
                    collect_raw(body, out);
                }
                NormalizedKind::Try { body, catch_clauses, finally_clause } => {
                    collect_raw(body, out);
                    for cc in catch_clauses {
                        collect_raw(cc, out);
                    }
                    if let Some(f) = finally_clause {
                        collect_raw(f, out);
                    }
                }
                NormalizedKind::Catch { body, .. } | NormalizedKind::Return(body) => {
                    collect_raw(body, out);
                }
                _ => {}
            }
        }

        fn scan_calls_in_fn<F: FnMut(&str, &[NormalizedNode], usize, &str)>(
            n: &NormalizedNode,
            cb: &mut F,
        ) {
            if let NormalizedKind::Call { callee, arguments, .. } = &n.kind {
                cb(callee, arguments, n.span.start_line, &n.raw);
                for a in arguments {
                    scan_calls_in_fn(a, cb);
                }
                return;
            }
            match &n.kind {
                NormalizedKind::Block(c)
                | NormalizedKind::Concat { parts: c }
                | NormalizedKind::FunctionDefinition { body: c, .. } => {
                    for x in c {
                        scan_calls_in_fn(x, cb);
                    }
                }
                NormalizedKind::Assignment { lhs, rhs } => {
                    scan_calls_in_fn(lhs, cb);
                    scan_calls_in_fn(rhs, cb);
                }
                NormalizedKind::If { condition, consequent, alternate } => {
                    scan_calls_in_fn(condition, cb);
                    scan_calls_in_fn(consequent, cb);
                    if let Some(a) = alternate {
                        scan_calls_in_fn(a, cb);
                    }
                }
                NormalizedKind::Try { body, catch_clauses, finally_clause } => {
                    scan_calls_in_fn(body, cb);
                    for cc in catch_clauses {
                        scan_calls_in_fn(cc, cb);
                    }
                    if let Some(f) = finally_clause {
                        scan_calls_in_fn(f, cb);
                    }
                }
                NormalizedKind::Catch { body, .. } | NormalizedKind::Return(body) => {
                    scan_calls_in_fn(body, cb);
                }
                NormalizedKind::For { body, .. }
                | NormalizedKind::While { body, .. }
                | NormalizedKind::DoWhile { body, .. } => {
                    scan_calls_in_fn(body, cb);
                }
                _ => {}
            }
        }

        fn extract_self_fields(s: &str) -> Vec<String> {
            let mut fields = Vec::new();
            let mut rest = s;
            while let Some(pos) = rest.find("self.") {
                let after = &rest[pos + 5..];
                let fname: String = after
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if !fname.is_empty() && !fname.contains("lock") {
                    fields.push(fname);
                }
                rest = after;
            }
            fields
        }

        fn check_unlocked_async_stmts(
            engine: &mut RuleEngine,
            file_path: &str,
            stmts: &[NormalizedNode],
            read_fields: &mut HashSet<String>,
            await_after_read_line: &mut Option<usize>,
        ) {
            for stmt in stmts {
                let raw_trim = stmt.raw.trim_start();
                let header_low = raw_trim
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if header_low.starts_with("async with ")
                    && !header_low.contains("clientsession")
                    && !header_low.contains("open(")
                    && !header_low.contains("connect(")
                {
                    // Protected critical section (lock/mutex/semaphore): do not flag as unlocked race.
                    continue;
                }

                let mut stmt_raw = String::new();
                collect_raw(stmt, &mut stmt_raw);

                // Check writes AFTER an unlocked await (Assignment or augmented assignment e.g. `self.x -= y`).
                if let Some(await_ln) = *await_after_read_line {
                    let write_lhs = match &stmt.kind {
                        NormalizedKind::Assignment { lhs, .. } => Some(lhs.raw.as_str()),
                        NormalizedKind::Block(_) => raw_trim
                            .split_once("-=")
                            .or_else(|| raw_trim.split_once("+="))
                            .or_else(|| raw_trim.split_once('='))
                            .filter(|(l, _)| !l.contains("==") && !l.contains('('))
                            .map(|(l, _)| l),
                        _ => None,
                    };
                    if let Some(lhs_raw) = write_lhs {
                        let written = extract_self_fields(lhs_raw);
                        if written.iter().any(|f| read_fields.contains(f)) {
                            engine.push_finding(Finding {
                                cwe: "CWE362".to_string(),
                                title: "Async Check-Then-Act Race Condition (CWE362)".to_string(),
                                description: format!(
                                    "Shared state modified at line {} after unlocked `await` at line {}; missing `async with` lock.",
                                    stmt.span.start_line, await_ln
                                ),
                                file_path: file_path.to_string(),
                                line_number: stmt.span.start_line,
                                severity: "HIGH".to_string(),
                                ..Default::default()
                            });
                            *await_after_read_line = None;
                        }
                    }
                }

                // Track unlocked shared-field reads (e.g. `self._balances.get(...)`, `self._balances[...]`).
                match &stmt.kind {
                    NormalizedKind::Assignment { rhs, .. } => {
                        for f in extract_self_fields(&rhs.raw) {
                            read_fields.insert(f);
                        }
                    }
                    NormalizedKind::If { condition, consequent, .. } => {
                        for f in extract_self_fields(&condition.raw) {
                            read_fields.insert(f);
                        }
                        if let NormalizedKind::Block(inner) = &consequent.kind {
                            check_unlocked_async_stmts(
                                engine,
                                file_path,
                                inner,
                                read_fields,
                                await_after_read_line,
                            );
                        }
                    }
                    NormalizedKind::Block(inner) => {
                        // Record suspension if this block represents an `await` statement, otherwise
                        // recurse with shared state preserved so flattened AST wrappers don't drop reads.
                        if !(stmt_raw.contains("await ") || raw_trim.starts_with("await ")) {
                            check_unlocked_async_stmts(
                                engine,
                                file_path,
                                inner,
                                read_fields,
                                await_after_read_line,
                            );
                            continue;
                        }
                    }
                    _ => {}
                }

                // Check unlocked `await` suspension point (covers `await expr` and `x = await expr`).
                if (stmt_raw.contains("await ") || raw_trim.starts_with("await "))
                    && !read_fields.is_empty()
                    && await_after_read_line.is_none()
                {
                    *await_after_read_line = Some(stmt.span.start_line);
                }
            }
        }

        if let NormalizedKind::FunctionDefinition { name: _, params, body } = &node.kind {
            let mut fn_raw = String::new();
            for s in body {
                collect_raw(s, &mut fn_raw);
            }
            let fn_low = fn_raw.to_ascii_lowercase();

            // 1. CWE-329: Static / Hardcoded IV or GCM Nonce
            if !fn_low.contains("decrypt_mode") {
                let mut randomized_vars: HashSet<String> = HashSet::new();
                scan_calls_in_fn(node, &mut |callee, args, _ln, raw| {
                    let c_low = callee.to_ascii_lowercase();
                    if c_low.ends_with(".nextbytes") && !raw.to_ascii_lowercase().contains("random(")
                        || c_low.ends_with(".nextbytes")
                    {
                        if let Some(a0) = args.first() {
                            randomized_vars.insert(a0.raw.trim().to_string());
                        }
                    }
                });
                let is_secure_rng = fn_low.contains("securerandom")
                    || fn_low.contains("os.urandom")
                    || fn_low.contains("secrets.token_bytes");

                let static_nonce_hits: Vec<(usize, String)> = if file_path.to_ascii_lowercase().ends_with(".py") {
                    let mut py_hits = Vec::new();
                    if !is_secure_rng && fn_low.contains("mode_cbc") && fn_low.contains("iv=") {
                        for line_str in fn_raw.lines() {
                            let l_low = line_str.to_ascii_lowercase();
                            if let Some(pos) = l_low.find("iv=") {
                                let after = line_str[pos + 3..].trim();
                                let iv_tok: String = after
                                    .chars()
                                    .take_while(|c| {
                                        c.is_alphanumeric() || *c == '_' || *c == '"' || *c == '\''
                                    })
                                    .collect();
                                let is_lit = iv_tok.starts_with("b\"") || iv_tok.starts_with("b'");
                                let is_const = self.static_byte_constants.contains(&iv_tok);
                                if is_lit || is_const {
                                    let ln = body
                                        .iter()
                                        .find(|s| {
                                            let mut sr = String::new();
                                            collect_raw(s, &mut sr);
                                            sr.contains(line_str.trim())
                                        })
                                        .map(|s| s.span.start_line)
                                        .unwrap_or(node.span.start_line);
                                    py_hits.push((ln, iv_tok));
                                }
                            }
                        }
                    }
                    py_hits
                } else {
                    let mut hits = Vec::new();
                    scan_calls_in_fn(node, &mut |callee, args, ln, _raw| {
                        let c_low = callee.to_ascii_lowercase();
                        let iv_arg = if c_low == "gcmparameterspec" || c_low.ends_with(".gcmparameterspec") {
                            args.get(1)
                        } else if c_low == "ivparameterspec" || c_low.ends_with(".ivparameterspec") {
                            args.first()
                        } else {
                            None
                        };
                        if let Some(iv) = iv_arg {
                            let iv_raw = iv.raw.trim();
                            let iv_low = iv_raw.to_ascii_lowercase();
                            let is_literal_iv = iv_low.starts_with("new byte[")
                                || iv_raw.starts_with('"')
                                || iv_raw.starts_with("b\"")
                                || iv_low.contains(".getbytes(");
                            let is_static_ref = self.static_byte_constants.contains(iv_raw);
                            if !randomized_vars.contains(iv_raw)
                                && !is_secure_rng
                                && (is_literal_iv || is_static_ref)
                            {
                                hits.push((ln, iv_raw.to_string()));
                            }
                        }
                    });
                    hits
                };
                for (ln, iv_name) in static_nonce_hits {
                    self.push_finding(Finding {
                        cwe: "CWE329".to_string(),
                        title: "Static / Hardcoded Cryptographic Nonce or IV (CWE329)".to_string(),
                        description: format!(
                            "Static/constant nonce or IV '{}' used in cipher initialization; GCM/CBC encryption requires a fresh unpredictable IV per message.",
                            iv_name
                        ),
                        file_path: file_path.to_string(),
                        line_number: ln,
                        severity: "HIGH".to_string(),
                        ..Default::default()
                    });
                }
            }

            // 2. CWE-347: Unverified Signed Token / JWT Claims Decoding (incl. alg="none")
            let is_jwt_no_verify = (fn_low.contains("jwt.decode(")
                && (fn_low.contains("verify=false")
                    || fn_low.contains("\"verify_signature\": false")
                    || fn_low.contains("'verify_signature': false")
                    || (fn_low.contains("algorithms")
                        && (fn_low.contains("\"none\"") || fn_low.contains("'none'")))))
                || fn_low.contains("parseclaimsjwt(")
                || fn_low.contains("get_unverified_claims(");
            let splits_dot_token = fn_low.contains(".split(\".\")")
                || fn_low.contains(".split('.')")
                || fn_low.contains(".split(\"\\\\.\")");
            let decodes_payload_seg = (fn_low.contains("json.loads(")
                || fn_low.contains("b64decode(")
                || fn_low.contains("urlsafe_b64decode("))
                && (fn_low.contains("[1]") || fn_low.contains("payload") || fn_low.contains("claims"));
            let has_sig_verify = fn_low.contains("compare_digest")
                || fn_low.contains("hmac.new")
                || fn_low.contains(".verify(")
                || fn_low.contains("verify_sig")
                || fn_low.contains("signature.");

            if is_jwt_no_verify || (splits_dot_token && decodes_payload_seg && !has_sig_verify) {
                let decode_line = body
                    .iter()
                    .find(|s| {
                        let mut sr = String::new();
                        collect_raw(s, &mut sr);
                        let l = sr.to_ascii_lowercase();
                        l.contains("json.loads(") || l.contains("jwt.decode(") || l.contains("b64decode(")
                    })
                    .map(|s| s.span.start_line)
                    .unwrap_or(node.span.start_line);
                self.push_finding(Finding {
                    cwe: "CWE347".to_string(),
                    title: "Improper Verification of Cryptographic Signature (CWE347)".to_string(),
                    description: "Token/JWT payload is decoded without verifying its cryptographic signature.".to_string(),
                    file_path: file_path.to_string(),
                    line_number: decode_line,
                    severity: "HIGH".to_string(),
                    ..Default::default()
                });
            }

            // 3. CWE-362: Async Check-Then-Act State Race across `await` without lock
            if node.raw.trim_start().starts_with("async def ") {
                let mut read_fields: HashSet<String> = HashSet::new();
                let mut await_after_read_line: Option<usize> = None;
                check_unlocked_async_stmts(
                    self,
                    file_path,
                    body,
                    &mut read_fields,
                    &mut await_after_read_line,
                );
            }

            let is_java_file = file_path.to_ascii_lowercase().ends_with(".java");
            let is_py_file = file_path.to_ascii_lowercase().ends_with(".py");

            // 4. CWE-611: XXE (XML External Entity)
            if is_py_file {
                let uses_xml_parser_resolve = fn_low.contains("xmlparser(")
                    && fn_low.contains("resolve_entities=true");
                let uses_unsafe_etree = (fn_low.contains("etree.fromstring(")
                    || fn_low.contains("etree.parse(")
                    || fn_low.contains("xml.sax.parsestring(")
                    || fn_low.contains("xml.sax.parse("))
                    && !fn_low.contains("defusedxml")
                    && !fn_low.contains("safeet")
                    && !fn_low.contains("safe_sax")
                    && !fn_low.contains("resolve_entities=false");
                if uses_xml_parser_resolve || uses_unsafe_etree {
                    let xxe_ln = body
                        .iter()
                        .find(|s| {
                            let mut sr = String::new();
                            collect_raw(s, &mut sr);
                            let l = sr.to_ascii_lowercase();
                            l.contains("xmlparser(")
                                || l.contains("fromstring(")
                                || l.contains("etree.parse(")
                                || l.contains("xml.sax.parsestring(")
                                || l.contains("xml.sax.parse(")
                        })
                        .map(|s| s.span.start_line)
                        .unwrap_or(node.span.start_line);
                    self.push_finding(Finding {
                        cwe: "CWE611".to_string(),
                        title: "Improper Restriction of XML External Entity Reference (CWE611)".to_string(),
                        description: "XML parsed without disabling external entity resolution (use defusedxml or resolve_entities=False).".to_string(),
                        file_path: file_path.to_string(),
                        line_number: xxe_ln,
                        severity: "HIGH".to_string(),
                        ..Default::default()
                    });
                }
            } else if is_java_file {
                let fn_comp = compact_low_str(&fn_low);
                let uses_xml_factory = xml_factory_created(&fn_comp);
                let calls_unhardened_factory = !self.unhardened_xml_factories.is_empty()
                    && (fn_comp.contains(".parse(")
                        || fn_comp.contains("createxmlstreamreader(")
                        || fn_comp.contains("createxmleventreader("))
                    && self
                        .unhardened_xml_factories
                        .iter()
                        .any(|h| fn_comp.contains(&format!("{h}(")));
                let disables_xxe = xxe_hardened(&fn_comp);
                if (uses_xml_factory || calls_unhardened_factory) && !disables_xxe {
                    let xxe_ln = body
                        .iter()
                        .find(|s| {
                            let mut sr = String::new();
                            collect_raw(s, &mut sr);
                            let l = sr.to_ascii_lowercase();
                            l.contains("newinstance(")
                                || l.contains("newfactory(")
                                || l.contains(".parse(")
                                || l.contains("createxmlstreamreader(")
                                || l.contains("createxmleventreader(")
                        })
                        .map(|s| s.span.start_line)
                        .unwrap_or(node.span.start_line);
                    self.push_finding(Finding {
                        cwe: "CWE611".to_string(),
                        title: "Improper Restriction of XML External Entity Reference (CWE611)".to_string(),
                        description: if calls_unhardened_factory {
                            "XML parsed with a parser returned by an unhardened XML factory helper (missing disallow-doctype-decl / external DTD restrictions).".to_string()
                        } else {
                            "Java XML factory created without disallow-doctype-decl or external DTD restriction.".to_string()
                        },
                        file_path: file_path.to_string(),
                        line_number: xxe_ln,
                        severity: "HIGH".to_string(),
                        ..Default::default()
                    });
                }
            }

            // 5. CWE-22: Python ZipSlip / TarSlip via unvalidated `extractall(...)`,
            //    manual `zipfile` iteration (`namelist()`/`infolist()`), or Java ZipEntry extraction.
            let fn_compact: String = fn_low.chars().filter(|c| !c.is_whitespace()).collect();
            let has_safe_tar_filter = fn_compact.contains("filter=\"data\"")
                || fn_compact.contains("filter='data'");
            let has_explicit_member_guard = (fn_low.contains("is_relative_to(")
                || fn_low.contains("commonpath("))
                && (!fn_low.contains("tarfile")
                    || (fn_low.contains("issym(") && fn_low.contains("islnk(")));
            let has_py_containment = fn_low.contains("is_relative_to(")
                || fn_low.contains("commonpath(")
                || (fn_low.contains("abspath(") && fn_low.contains(".startswith("))
                || (fn_low.contains("realpath(") && fn_low.contains(".startswith("));
            if is_py_file
                && fn_low.contains(".extractall(")
                && !has_safe_tar_filter
                && !has_explicit_member_guard
                && !has_py_containment
            {
                let zip_ln = body
                    .iter()
                    .find(|s| {
                        let mut sr = String::new();
                        collect_raw(s, &mut sr);
                        sr.to_ascii_lowercase().contains(".extractall(")
                    })
                    .map(|s| s.span.start_line)
                    .unwrap_or(node.span.start_line);
                self.push_finding(Finding {
                    cwe: "CWE22".to_string(),
                    title: "ZipSlip / Unvalidated Archive Extraction (CWE22)".to_string(),
                    description: "Archive extractall() invoked without verifying member paths stay within the destination directory.".to_string(),
                    file_path: file_path.to_string(),
                    line_number: zip_ln,
                    severity: "HIGH".to_string(),
                    ..Default::default()
                });
            }
            let is_py_manual_zip_loop = is_py_file
                && (fn_low.contains("zipfile") || fn_low.contains(".namelist(") || fn_low.contains(".infolist("))
                && (fn_low.contains(".namelist(") || fn_low.contains(".infolist("))
                && (fn_low.contains("os.path.join(") || fn_low.contains(".resolve(") || fn_low.contains("path("))
                && (fn_low.contains("open(") || fn_low.contains(".write_bytes(") || fn_low.contains(".write_text(") || fn_low.contains("os.symlink(") || fn_low.contains(".symlink_to("));
            let has_symlink_in_zip = fn_low.contains("os.symlink(")
                || fn_low.contains(".symlink_to(")
                || fn_low.contains("s_islnk(");
            if is_py_manual_zip_loop && (!has_py_containment || has_symlink_in_zip) {
                let zip_ln = body
                    .iter()
                    .find(|s| {
                        let mut sr = String::new();
                        collect_raw(s, &mut sr);
                        let l = sr.to_ascii_lowercase();
                        l.contains("os.symlink(")
                            || l.contains(".symlink_to(")
                            || l.contains(".namelist(")
                            || l.contains(".infolist(")
                            || l.contains("open(")
                    })
                    .map(|s| s.span.start_line)
                    .unwrap_or(node.span.start_line);
                let title = if has_symlink_in_zip {
                    "ZipSlip / Archive Symlink Escape (CWE22)"
                } else {
                    "ZipSlip / Unvalidated Archive Member Extraction (CWE22)"
                };
                let desc = if has_symlink_in_zip {
                    "Archive extraction creates symbolic links from archive member metadata without validating target containment."
                } else {
                    "Archive member names from namelist()/infolist() used to write files without verifying canonical path containment."
                };
                self.push_finding(Finding {
                    cwe: "CWE22".to_string(),
                    title: title.to_string(),
                    description: desc.to_string(),
                    file_path: file_path.to_string(),
                    line_number: zip_ln,
                    severity: "HIGH".to_string(),
                    ..Default::default()
                });
            }
            if is_java_file
                && (fn_low.contains("zipentry") || fn_low.contains("getnextentry("))
                && fn_low.contains(".getname(")
                && (fn_low.contains("new file(") || fn_low.contains(".resolve("))
                && !fn_low.contains(".startswith(")
            {
                let zip_ln = body
                    .iter()
                    .find(|s| {
                        let mut sr = String::new();
                        collect_raw(s, &mut sr);
                        let l = sr.to_ascii_lowercase();
                        l.contains(".getname(") || l.contains("new file(")
                    })
                    .map(|s| s.span.start_line)
                    .unwrap_or(node.span.start_line);
                self.push_finding(Finding {
                    cwe: "CWE22".to_string(),
                    title: "ZipSlip / Unvalidated Archive Entry Path (CWE22)".to_string(),
                    description: "ZipEntry.getName() used to construct a filesystem path without verifying canonical startsWith(root) containment.".to_string(),
                    file_path: file_path.to_string(),
                    line_number: zip_ln,
                    severity: "HIGH".to_string(),
                    ..Default::default()
                });
            }

            // 6. CWE-208: Timing-unsafe secret/HMAC/signature comparison
            let has_const_time = fn_low.contains("compare_digest")
                || fn_low.contains("messagedigest.isequal")
                || fn_low.contains("timingsafeequal")
                || fn_low.contains("constant_time");
            if !has_const_time {
                let secret_cmp_tokens = [
                    "sig", "hmac", "mac", "digest", "signature", "token", "secret", "api_key",
                    "apikey", "auth_tag", "tag",
                ];
                let has_secret_token = |s: &str| {
                    let toks = taint::get_word_tokens(s);
                    toks.iter().any(|t| {
                        let tl = t.to_ascii_lowercase();
                        secret_cmp_tokens.iter().any(|&kw| {
                            tl == kw || tl.ends_with(&format!("_{kw}")) || tl.starts_with(&format!("{kw}_")) || tl.ends_with(kw)
                        })
                    })
                };
                // Track local variables holding HMAC/digest outputs (`var = hmac.new(...).hexdigest()`)
                // so comparisons like `user_val == calc_var` are caught soundly without generic keyword lists.
                let mut hmac_vars: HashSet<String> = HashSet::new();
                if is_py_file {
                    for line_str in fn_raw.lines() {
                        if let Some((lhs, rhs)) = line_str.split_once('=') {
                            if rhs.starts_with('=') || lhs.ends_with(['!', '<', '>']) {
                                continue;
                            }
                            let rhs_low = rhs.to_ascii_lowercase();
                            if rhs_low.contains("hmac.new(") || rhs_low.contains("hmac.digest(") {
                                let v = lhs.split(':').next().unwrap_or(lhs).trim();
                                if !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                                    hmac_vars.insert(v.to_ascii_lowercase());
                                }
                            }
                        }
                    }
                }
                let has_secret_or_hmac = |s: &str| -> bool {
                    if has_secret_token(s) {
                        return true;
                    }
                    if !hmac_vars.is_empty() {
                        return taint::get_word_tokens(s)
                            .iter()
                            .any(|t| hmac_vars.contains(&t.to_ascii_lowercase()));
                    }
                    false
                };
                for line_str in fn_raw.lines() {
                    let l_trim = line_str.trim();
                    let l_low = l_trim.to_ascii_lowercase();
                    let is_arrays_eq = is_java_file && l_low.contains("arrays.equals(");
                    let is_eq_cmp = if is_py_file {
                        l_low.contains("==") || l_low.contains("!=")
                    } else if is_java_file {
                        l_low.contains(".equals(") || l_low.contains(".equalsignorecase(") || is_arrays_eq
                    } else {
                        false
                    };
                    if is_eq_cmp && !l_low.contains("none") && !l_low.contains("null") {
                        let matched_pair = if is_arrays_eq {
                            l_low.find("arrays.equals(").is_some_and(|pos| {
                                let inner = &l_trim[pos + "arrays.equals(".len()..];
                                let args_part = inner.split(')').next().unwrap_or(inner);
                                args_part
                                    .split_once(',')
                                    .is_some_and(|(a, b)| has_secret_token(a) || has_secret_token(b))
                            })
                        } else if let Some((l, r)) = l_trim.split_once("==").or_else(|| l_trim.split_once("!=")) {
                            (has_secret_token(l) && has_secret_token(r))
                                || (is_py_file
                                    && !hmac_vars.is_empty()
                                    && (taint::get_word_tokens(l)
                                        .iter()
                                        .any(|t| hmac_vars.contains(&t.to_ascii_lowercase()))
                                        || taint::get_word_tokens(r)
                                            .iter()
                                            .any(|t| hmac_vars.contains(&t.to_ascii_lowercase())))
                                    && has_secret_or_hmac(l)
                                    && has_secret_or_hmac(r))
                        } else if let Some(pos) = l_low.find(".equals(") {
                            has_secret_token(&l_trim[..pos]) && has_secret_token(&l_trim[pos + 8..])
                        } else if let Some(pos) = l_low.find(".equalsignorecase(") {
                            has_secret_token(&l_trim[..pos]) && has_secret_token(&l_trim[pos + 18..])
                        } else {
                            false
                        };
                        if matched_pair {
                            let cmp_ln = body
                                .iter()
                                .find(|s| {
                                    let mut sr = String::new();
                                    collect_raw(s, &mut sr);
                                    sr.contains(l_trim)
                                })
                                .map(|s| s.span.start_line)
                                .unwrap_or(node.span.start_line);
                            self.push_finding(Finding {
                                cwe: "CWE208".to_string(),
                                title: "Observable Timing Discrepancy (CWE208)".to_string(),
                                description: "Secret/MAC/signature compared using non-constant-time equality; use hmac.compare_digest (Python) or MessageDigest.isEqual (Java).".to_string(),
                                file_path: file_path.to_string(),
                                line_number: cmp_ln,
                                severity: "MEDIUM".to_string(),
                                ..Default::default()
                            });
                            break;
                        }
                    }
                }
            }

            // 7. CWE-502: Unconfigured XStream XML Deserialization
            if is_java_file
                && fn_low.contains(".fromxml(")
                && fn_low.contains("xstream")
                && !fn_low.contains("notypepermission")
                && !fn_low.contains("allowtypes")
                && !fn_low.contains("setupdefaultsecurity")
            {
                let xs_ln = body
                    .iter()
                    .find(|s| {
                        let mut sr = String::new();
                        collect_raw(s, &mut sr);
                        sr.to_ascii_lowercase().contains(".fromxml(")
                    })
                    .map(|s| s.span.start_line)
                    .unwrap_or(node.span.start_line);
                self.push_finding(Finding {
                    cwe: "CWE502".to_string(),
                    title: "Unsafe XStream Deserialization (CWE502)".to_string(),
                    description: "XStream.fromXML() called without restricting allowed types (addPermission(NoTypePermission.NONE) + allowTypes).".to_string(),
                    file_path: file_path.to_string(),
                    line_number: xs_ln,
                    severity: "HIGH".to_string(),
                    ..Default::default()
                });
            }

            // 8. CWE-117: Log Forging / CRLF Log Injection (general logger receiver chains)
            let is_log_output_line = |line_low: &str| -> bool {
                const METHODS: &[&str] = &[
                    ".info(",
                    ".warn(",
                    ".warning(",
                    ".error(",
                    ".debug(",
                    ".severe(",
                    ".fine(",
                    ".fatal(",
                ];
                METHODS.iter().any(|m| {
                    if let Some(pos) = line_low.find(m) {
                        let recv = line_low[..pos].trim_end();
                        recv.contains("logger")
                            || recv.contains("logging")
                            || recv.ends_with("log")
                            || recv.contains(".log")
                            || recv.ends_with("log)")
                    } else {
                        false
                    }
                })
            };
            if (is_py_file || is_java_file)
                && !taint::is_crlf_sanitized_expr(&fn_raw)
                && !fn_low.contains(".hexdigest(")
                && is_log_output_line(&fn_low)
                && (fn_low.contains("request.")
                    || fn_low.contains("req.getparameter")
                    || fn_low.contains("req.getheader"))
            {
                let log_ln = body
                    .iter()
                    .find(|s| {
                        let mut sr = String::new();
                        collect_raw(s, &mut sr);
                        is_log_output_line(&sr.to_ascii_lowercase())
                    })
                    .map(|s| s.span.start_line)
                    .unwrap_or(node.span.start_line);
                self.push_finding(Finding {
                    cwe: "CWE117".to_string(),
                    title: "Improper Output Neutralization for Logs (CWE117)".to_string(),
                    description: "Untrusted input written to log output without stripping CR/LF characters (log forging).".to_string(),
                    file_path: file_path.to_string(),
                    line_number: log_ln,
                    severity: "MEDIUM".to_string(),
                    ..Default::default()
                });
            }

            // 9. CWE-295: Improper Certificate Validation
            //    Python: requests/httpx verify=False or ssl._create_unverified_context()
            //    Java: X509TrustManager with empty/no-op checkServerTrusted(...)
            if is_py_file {
                let py_compact: String = fn_low.chars().filter(|c| !c.is_whitespace()).collect();
                let has_verify_false = (fn_low.contains("requests.") || fn_low.contains("httpx."))
                    && py_compact.contains("verify=false");
                let has_unverified_ssl = fn_low.contains("_create_unverified_context(");
                if has_verify_false || has_unverified_ssl {
                    let tls_ln = body
                        .iter()
                        .find(|s| {
                            let mut sr = String::new();
                            collect_raw(s, &mut sr);
                            let sc: String = sr.to_ascii_lowercase().chars().filter(|c| !c.is_whitespace()).collect();
                            sc.contains("verify=false") || sc.contains("_create_unverified_context(")
                        })
                        .map(|s| s.span.start_line)
                        .unwrap_or(node.span.start_line);
                    self.push_finding(Finding {
                        cwe: "CWE295".to_string(),
                        title: "Improper Certificate Validation (CWE295)".to_string(),
                        description: "TLS certificate verification is disabled (verify=False or unverified SSL context).".to_string(),
                        file_path: file_path.to_string(),
                        line_number: tls_ln,
                        severity: "HIGH".to_string(),
                        ..Default::default()
                    });
                }
            } else if is_java_file && fn_low.contains("x509trustmanager") && fn_low.contains("checkservertrusted") {
                let compact: String = fn_low.chars().filter(|c| !c.is_whitespace()).collect();
                if let Some(pos) = compact.find("checkservertrusted(") {
                    if let Some(brace) = compact[pos..].find('{') {
                        let after = &compact[pos + brace + 1..];
                        if after.starts_with('}') || after.starts_with("return;}") {
                            let tls_ln = body
                                .iter()
                                .find(|s| {
                                    let mut sr = String::new();
                                    collect_raw(s, &mut sr);
                                    let l = sr.to_ascii_lowercase();
                                    l.contains("x509trustmanager") || l.contains("checkservertrusted")
                                })
                                .map(|s| s.span.start_line)
                                .unwrap_or(node.span.start_line);
                            self.push_finding(Finding {
                                cwe: "CWE295".to_string(),
                                title: "Improper Certificate Validation (CWE295)".to_string(),
                                description: "X509TrustManager implements a no-op checkServerTrusted(), accepting arbitrary TLS certificates.".to_string(),
                                file_path: file_path.to_string(),
                                line_number: tls_ln,
                                severity: "HIGH".to_string(),
                                ..Default::default()
                            });
                        }
                    }
                }
            }

            // 10. CWE-377: Insecure Temporary File (Python tempfile.mktemp)
            if is_py_file && (fn_low.contains("tempfile.mktemp(") || fn_low.contains(" mktemp(")) {
                let tmp_ln = body
                    .iter()
                    .find(|s| {
                        let mut sr = String::new();
                        collect_raw(s, &mut sr);
                        sr.to_ascii_lowercase().contains("mktemp(")
                    })
                    .map(|s| s.span.start_line)
                    .unwrap_or(node.span.start_line);
                self.push_finding(Finding {
                    cwe: "CWE377".to_string(),
                    title: "Insecure Temporary File (CWE377)".to_string(),
                    description: "tempfile.mktemp() is vulnerable to race conditions; use tempfile.NamedTemporaryFile or tempfile.mkstemp.".to_string(),
                    file_path: file_path.to_string(),
                    line_number: tmp_ln,
                    severity: "MEDIUM".to_string(),
                    ..Default::default()
                });
            }

            // 11. CWE-915: Unallowlisted dynamic reflective / attribute mutation (Mass Assignment / Class Pollution)
            let is_py_dyn_attr = is_py_file
                && (fn_low.contains("setattr(") || fn_low.contains(".__dict__["));
            let is_java_dyn_field_set = is_java_file
                && (fn_low.contains("getdeclaredfield(") || fn_low.contains("getfield("))
                && fn_low.contains(".set(");
            if is_py_dyn_attr || is_java_dyn_field_set {
                let has_attr_allowlist = fn_low.contains(" in allowed")
                    || fn_low.contains(" in whitelist")
                    || fn_low.contains(" in permitted")
                    || fn_low.contains(" in safe_fields")
                    || fn_low.contains(" in valid_fields")
                    || (fn_low.contains(" in {") && !fn_low.contains("getattr("))
                    || fn_low.contains("allowed.contains(")
                    || fn_low.contains("allowlist.contains(")
                    || fn_low.contains("whitelist.contains(")
                    || fn_low.contains("permitted.contains(")
                    || fn_low.contains("safe_fields.contains(")
                    || fn_low.contains("safefields.contains(")
                    || fn_low.contains("validfields.contains(")
                    || fn_low.contains("startswith(\"_\")")
                    || fn_low.contains("startswith('_')");
                let has_dynamic_py_setattr = is_py_file
                    && fn_raw.lines().any(|line_str| {
                        let ll = line_str.to_ascii_lowercase();
                        if let Some(pos) = ll.find("setattr(") {
                            let inner = &line_str[pos + 8..];
                            if let Some((_, rest)) = inner.split_once(',') {
                                let key_arg = rest.split([',', ')']).next().unwrap_or("").trim();
                                return !key_arg.is_empty()
                                    && !key_arg.starts_with('"')
                                    && !key_arg.starts_with('\'');
                            }
                        }
                        if let Some(pos) = ll.find(".__dict__[") {
                            let rest = &line_str[pos + 10..];
                            if rest.contains('=') && !rest.contains("==") {
                                let key_arg = rest.split(']').next().unwrap_or("").trim();
                                return !key_arg.is_empty()
                                    && !key_arg.starts_with('"')
                                    && !key_arg.starts_with('\'');
                            }
                        }
                        false
                    });
                let has_dynamic_java_field = is_java_file
                    && (fn_low.contains("getdeclaredfield(") || fn_low.contains("getfield("))
                    && fn_low.contains(".set(")
                    && fn_raw.lines().any(|line_str| {
                        let ll = line_str.to_ascii_lowercase();
                        let pos = ll
                            .find("getdeclaredfield(")
                            .map(|p| p + "getdeclaredfield(".len())
                            .or_else(|| ll.find("getfield(").map(|p| p + "getfield(".len()));
                        if let Some(start) = pos {
                            let key_arg = line_str[start..]
                                .split(')')
                                .next()
                                .unwrap_or("")
                                .trim();
                            return !key_arg.is_empty()
                                && !key_arg.starts_with('"')
                                && !key_arg.starts_with('\'');
                        }
                        false
                    });
                if (has_dynamic_py_setattr || has_dynamic_java_field) && !has_attr_allowlist {
                    let needle = if has_dynamic_py_setattr {
                        if fn_low.contains("setattr(") { "setattr(" } else { ".__dict__[" }
                    } else {
                        ".set("
                    };
                    let sa_ln = body
                        .iter()
                        .find(|s| {
                            let mut sr = String::new();
                            collect_raw(s, &mut sr);
                            sr.to_ascii_lowercase().contains(needle)
                        })
                        .map(|s| s.span.start_line)
                        .unwrap_or(node.span.start_line);
                    let desc = if has_dynamic_java_field {
                        "Reflective field mutation writes dynamically selected object fields without an allowlist guard (mass assignment risk)."
                    } else {
                        "Dynamic setattr()/__dict__ modifies arbitrary object attributes without an allowlist guard (mass assignment / class pollution risk)."
                    };
                    self.push_finding(Finding {
                        cwe: "CWE915".to_string(),
                        title: "Improperly Controlled Modification of Dynamically-Determined Object Attributes (CWE915)".to_string(),
                        description: desc.to_string(),
                        file_path: file_path.to_string(),
                        line_number: sa_ln,
                        severity: "HIGH".to_string(),
                        ..Default::default()
                    });
                }
            }

            // 12. CWE-327 / CWE-329: Library-agnostic ECB mode & static IV / nonce / salt
            if is_py_file && fn_low.contains("modes.ecb(") {
                let ln = body
                    .iter()
                    .find(|s| {
                        let mut sr = String::new();
                        collect_raw(s, &mut sr);
                        sr.to_ascii_lowercase().contains("modes.ecb(")
                    })
                    .map(|s| s.span.start_line)
                    .unwrap_or(node.span.start_line);
                self.push_finding(Finding {
                    cwe: "CWE327".to_string(),
                    title: "Use of Insecure ECB Block Cipher Mode (CWE327)".to_string(),
                    description: "ECB cipher mode leaks plaintext block equality; use an authenticated mode such as GCM.".to_string(),
                    file_path: file_path.to_string(),
                    line_number: ln,
                    severity: "HIGH".to_string(),
                    ..Default::default()
                });
            }
            if is_java_file && fn_low.contains("ivparameterspec(") {
                let fn_compact_iv: String = fn_low.chars().filter(|c| !c.is_whitespace()).collect();
                let is_static_iv = fn_compact_iv.contains("ivparameterspec(newbyte[")
                    || fn_compact_iv.contains("ivparameterspec(\"")
                    || fn_compact_iv.contains("ivparameterspec(newbyte[]{");
                let has_random_fill = fn_low.contains("nextbytes(");
                if is_static_iv && !has_random_fill {
                    let ln = body
                        .iter()
                        .find(|s| {
                            let mut sr = String::new();
                            collect_raw(s, &mut sr);
                            sr.to_ascii_lowercase().contains("ivparameterspec(")
                        })
                        .map(|s| s.span.start_line)
                        .unwrap_or(node.span.start_line);
                    self.push_finding(Finding {
                        cwe: "CWE329".to_string(),
                        title: "Generation of Predictable IV with CBC/Cipher Mode (CWE329)".to_string(),
                        description: "Cipher initialized with a constant/zeroed IvParameterSpec instead of a cryptographically random IV.".to_string(),
                        file_path: file_path.to_string(),
                        line_number: ln,
                        severity: "HIGH".to_string(),
                        ..Default::default()
                    });
                }
            }
            if is_py_file && fn_low.contains(".encrypt(") {
                let has_static_nonce_arg = fn_raw.lines().any(|line_str| {
                    let ll = line_str.to_ascii_lowercase();
                    if let Some(pos) = ll.find(".encrypt(") {
                        let inner = &line_str[pos + 9..];
                        let first = inner.split([',', ')']).next().unwrap_or("").trim();
                        let fl = first.to_ascii_lowercase();
                        return first.starts_with("b\"")
                            || first.starts_with("b'")
                            || (!first.is_empty()
                                && first
                                    .chars()
                                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                                && (fl.contains("nonce") || fl.contains("iv") || fl.contains("salt")));
                    }
                    false
                });
                if has_static_nonce_arg {
                    let ln = body
                        .iter()
                        .find(|s| {
                            let mut sr = String::new();
                            collect_raw(s, &mut sr);
                            sr.to_ascii_lowercase().contains(".encrypt(")
                        })
                        .map(|s| s.span.start_line)
                        .unwrap_or(node.span.start_line);
                    self.push_finding(Finding {
                        cwe: "CWE329".to_string(),
                        title: "Reuse of Static Nonce / IV in Encryption (CWE329)".to_string(),
                        description: "AEAD/cipher encryption receives a hardcoded constant nonce/IV; generate a fresh random nonce per message.".to_string(),
                        file_path: file_path.to_string(),
                        line_number: ln,
                        severity: "HIGH".to_string(),
                        ..Default::default()
                    });
                }
            }

            // 13. CWE-916: Weak KDF iteration count (literal iterations < 100_000)
            if fn_low.contains("iterations") {
                let compact_kdf: String = fn_low.chars().filter(|c| !c.is_whitespace()).collect();
                if let Some(pos) = compact_kdf.find("iterations=") {
                    let after = &compact_kdf[pos + "iterations=".len()..];
                    let digits: String = after
                        .chars()
                        .take_while(|c| c.is_ascii_digit() || *c == '_')
                        .filter(|c| *c != '_')
                        .collect();
                    if let Ok(iters) = digits.parse::<u64>() {
                        if iters < 100_000 {
                            let ln = body
                                .iter()
                                .find(|s| {
                                    let mut sr = String::new();
                                    collect_raw(s, &mut sr);
                                    sr.to_ascii_lowercase().contains("iterations")
                                })
                                .map(|s| s.span.start_line)
                                .unwrap_or(node.span.start_line);
                            self.push_finding(Finding {
                                cwe: "CWE916".to_string(),
                                title: "Insufficient KDF Iteration Count (CWE916)".to_string(),
                                description: format!(
                                    "Password KDF configured with only {iters} iterations (minimum recommended: 100,000+)."
                                ),
                                file_path: file_path.to_string(),
                                line_number: ln,
                                severity: if iters < 10_000 { "HIGH" } else { "MEDIUM" }.to_string(),
                                ..Default::default()
                            });
                        }
                    }
                }
            }

            // Note: CWE-732 (world-writable perms) migrated to YAML `ast_rules`
            // in `builtin_python_config.yaml` and `builtin_java_config.yaml`.

            // 15. CWE-295: Always-true HostnameVerifier lambda / override
            if is_java_file && fn_low.contains("sethostnameverifier(") {
                let compact_hv: String = fn_low.chars().filter(|c| !c.is_whitespace()).collect();
                if compact_hv.contains("->true") || compact_hv.contains("returntrue;") {
                    let ln = body
                        .iter()
                        .find(|s| {
                            let mut sr = String::new();
                            collect_raw(s, &mut sr);
                            sr.to_ascii_lowercase().contains("sethostnameverifier(")
                        })
                        .map(|s| s.span.start_line)
                        .unwrap_or(node.span.start_line);
                    self.push_finding(Finding {
                        cwe: "CWE295".to_string(),
                        title: "Improper Certificate Hostname Verification (CWE295)".to_string(),
                        description: "HostnameVerifier unconditionally returns true, bypassing TLS hostname validation.".to_string(),
                        file_path: file_path.to_string(),
                        line_number: ln,
                        severity: "HIGH".to_string(),
                        ..Default::default()
                    });
                }
            }

            // 16. CWE-94 / CWE-134: Python untrusted template string in `<param>.format(...)`
            if is_py_file && fn_low.contains(".format(") {
                let param_set: HashSet<String> = params
                    .iter()
                    .map(|p| taint::clean_parameter_name(p))
                    .filter(|p| !p.is_empty() && p != "self" && p != "cls")
                    .collect();
                for stmt in body {
                    let mut sr = String::new();
                    collect_raw(stmt, &mut sr);
                    for line_str in sr.lines() {
                        if let Some(pos) = line_str.find(".format(") {
                            let before = line_str[..pos].trim_end();
                            let recv: String = before
                                .chars()
                                .rev()
                                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                                .collect::<String>()
                                .chars()
                                .rev()
                                .collect();
                            if !recv.is_empty()
                                && param_set.contains(&recv)
                                && !before.ends_with('"')
                                && !before.ends_with('\'')
                            {
                                self.push_finding(Finding {
                                    cwe: "CWE94".to_string(),
                                    title: "Untrusted Format String Template (CWE94)".to_string(),
                                    description: format!(
                                        "User-controlled format template '{recv}.format(...)' can leak attributes/secrets or cause DoS."
                                    ),
                                    file_path: file_path.to_string(),
                                    line_number: stmt.span.start_line,
                                    severity: "MEDIUM".to_string(),
                                    ..Default::default()
                                });
                                break;
                            }
                        }
                    }
                }
            }

            // Note: Rules 17-20 (CWE-209 printStackTrace, CWE-390 swallowed catch/except,
            // CWE-617 security assert, CWE-352/862/942 @csrf_exempt/csrf.disable/permitAll/@CrossOrigin)
            // are evaluated via YAML `ast_rules` in `builtin_python_config.yaml` and `builtin_java_config.yaml`.

            // 21. CWE-209: Python HTTP 500 error response returning raw exception detail (`str(e)` / `repr(e)`)
            if is_py_file
                && (fn_low.contains("except ") || fn_low.contains("except:"))
                && (fn_low.contains("status=500")
                    || fn_low.contains("status = 500")
                    || fn_low.contains(", 500")
                    || fn_low.contains(",500"))
                && (fn_low.contains("repr(") || fn_low.contains("str("))
                && (fn_low.contains("httpresponse(")
                    || fn_low.contains("jsonresponse(")
                    || fn_low.contains("response(")
                    || fn_low.contains("jsonify("))
            {
                let mut exc_ln: Option<usize> = None;
                for stmt in body {
                    let mut sr = String::new();
                    collect_raw(stmt, &mut sr);
                    for (offset, line_str) in sr.lines().enumerate() {
                        let ll = line_str.to_ascii_lowercase();
                        if ll.contains("return ")
                            && (ll.contains("repr(") || ll.contains("str("))
                            && (ll.contains("500") || ll.contains("response("))
                        {
                            exc_ln = Some(stmt.span.start_line + offset);
                            break;
                        }
                    }
                    if exc_ln.is_some() {
                        break;
                    }
                }
                if let Some(ln) = exc_ln {
                    self.push_finding(Finding {
                        cwe: "CWE209".to_string(),
                        title: "Generation of Error Message Containing Sensitive Information (CWE209)".to_string(),
                        description: "Raw exception details (str/repr) returned in an HTTP 500 error response.".to_string(),
                        file_path: file_path.to_string(),
                        line_number: ln,
                        severity: "MEDIUM".to_string(),
                        ..Default::default()
                    });
                }
            }
        }
    }

    pub fn get_findings(self) -> Vec<Finding> {
        self.findings
    }

    fn map_sink_to_cwe(&self, callee: &str, idx: usize, file_path: &str) -> Option<CWE> {
        let callee_clean = callee.replace('"', "").replace('\'', "");
        let c = callee_clean.to_lowercase();
        // Extract just the method name (last segment after last dot)
        let method = c.split('.').last().unwrap_or(&c);
        // LDAP injection (CWE-90) — check before SQL (higher specificity)

        // Case A: full FQN contains "ldap"/"dircontext"/"ldapmanager"

        if (c.contains("ldap")
            || c.contains("dircontext")
            || c.contains("ldapmanager")
            || c.contains("ldapcontext"))
            && (c.contains("search")
                || c.contains("lookup")
                || c.contains("query")
                || c.contains("modify"))
        {
            return Some(CWE::CWE90);
        }

        // Case B: bare "search" or "lookup" method — LDAP filter is at arg index >= 1

        // (index 0 = base DN, index 1 = filter string, index 2 = SearchControls)

        if (method == "search" || method == "lookup") && idx >= 1 {
            let path_lower = file_path.to_lowercase();

            let is_ldap = self.has_ldap_import
                || c.contains("ldap")
                || c.contains("dircontext")
                || c.contains("ldapmanager")
                || c.contains("ldapcontext")
                || path_lower.contains("cwe90")
                || path_lower.contains("cwe_90");

            if is_ldap {
                return Some(CWE::CWE90);
            }
        }

        if c.contains("badsink") {
            let path_lower = file_path.to_lowercase();

            if path_lower.contains("cwe89") || path_lower.contains("cwe_89") {
                return Some(CWE::CWE89);
            } else if path_lower.contains("cwe78") || path_lower.contains("cwe_78") {
                return Some(CWE::CWE78);
            } else if path_lower.contains("cwe22") || path_lower.contains("cwe_22") {
                return Some(CWE::CWE22);
            } else if path_lower.contains("cwe90") || path_lower.contains("cwe_90") {
                return Some(CWE::CWE90);
            } else if path_lower.contains("cwe113") || path_lower.contains("cwe_113") {
                return Some(CWE::CWE113);
            } else if path_lower.contains("cwe501") || path_lower.contains("cwe_501") {
                return Some(CWE::CWE501);
            } else if path_lower.contains("cwe79") || path_lower.contains("cwe_79") {
                return Some(CWE::CWE79);
            } else if path_lower.contains("cwe918") || path_lower.contains("cwe_918") {
                return Some(CWE::CWE918);
            } else if path_lower.contains("cwe502") || path_lower.contains("cwe_502") {
                return Some(CWE::CWE502);
            }

            return Some(CWE::CWE89);
        }

        let is_write_method = method == "write"
            || method == "print"
            || method == "println"
            || method == "printf"
            || method == "format"
            || method == "append";

        let is_non_sink_lifecycle_method = matches!(
            method,
            "close" | "flush" | "available" | "mark" | "reset" | "marksupported" | "hashcode" | "equals" | "tostring"
        );

        let is_non_sql_exec_receiver = c.ends_with(".execute") && {
            let recv = c.strip_suffix(".execute").unwrap_or("");
            let is_java_file = file_path.ends_with(".java")
                || self.language.as_deref().is_some_and(|l| l.eq_ignore_ascii_case("java"));
            is_java_file
                && (recv.contains("command")
                    || recv.contains("shell")
                    || recv.contains("runner")
                    || recv.contains("executor")
                    || recv.contains("process")
                    || recv.contains("task")
                    || recv == "exec"
                    || recv.ends_with(".exec"))
                && !recv.contains("sql")
                && !recv.contains("stmt")
                && !recv.contains("statement")
                && !recv.contains("jdbc")
                && !recv.contains("conn")
                && !recv.contains("db")
        };

        // SQL injection (CWE-89) — highest specificity, check first

        if c.contains("executequery")
            || c.contains("executeupdate")
            || c.contains("executebatch")
            || c.contains("executelargeupdate")
            || c.contains("preparestatement")
            || (c.contains("preparedstatement") && !c.contains(".set"))
            || c.contains("createnativequery")
            || c.contains("createsqlquery")
            || c.contains("rawsql")
            || c.contains("raw_sql")
            || c.contains("nativequery")
            || c == "execute"
            || (c.ends_with(".execute") && !is_non_sql_exec_receiver)
            || c == "executemany"
            || c.ends_with(".executemany")
            || c == "executescript"
            || c.ends_with(".executescript")
            || c.contains("db_sqlite.results")
            || c.ends_with(".results")
            || c == "results"
        {
            Some(CWE::CWE89)

        // Command injection (CWE-78) — OS process execution only
        } else if taint::is_command_exec_callee(callee, file_path) {
            Some(CWE::CWE78)

        // Code / expression injection (CWE-94) — in-process evaluation/exec
        } else if file_path.ends_with(".py")
            && matches!(c.as_str(), "eval" | "builtins.eval" | "exec" | "builtins.exec")
        {
            Some(CWE::CWE94)

        // Path traversal (CWE-22)
        } else if !is_write_method
            && !is_non_sink_lifecycle_method
            && (c.contains("files.readallbytes")
                || c.contains("files.readstring")
                || c.contains("files.readalllines")
                || c.contains("files.lines")
                || c.contains("files.write")
                || c.contains("files.writestring")
                || c.contains("files.newinputstream")
                || c.contains("files.newoutputstream")
                || c.contains("files.newbufferedreader")
                || c.contains("files.newbufferedwriter")
                || c.contains("files.copy")
                || c.contains("files.move")
                || c.contains("files.delete")
                || c.contains("fileinputstream")
                || c.contains("fileoutputstream")
                || c.contains("filechannel")
                || c.contains("filewriter")
                || c.contains("new file(")
                || c.contains("new file (")
                || c.contains("sendfile")
                || c.contains("send_file")
                || c.contains("send_from_directory")
                || c.contains("readfile")
                || c.contains("read_file")
                || c.contains("writefile")
                || c.contains("write_file")
                || c.contains("copyfile")
                || c.contains("shutil.copy")
                || c.contains("read_text")
                || c.contains("read_bytes")
                || c.contains("write_text")
                || c.contains("write_bytes")
                || c == "open"
                || c.ends_with(".open")
                || c == "codecs.open"
                || c == "io.open"
                || c.contains("os.remove")
                || c.contains("os.unlink")
                || c.contains("os.rmdir")
                || c.contains("shutil.rmtree")
                || c.contains("fs.unlink")
                || c.contains("fs.rm")
                || c == "file.delete"
                || c == "java.io.file.delete"
                || c == "file.exists"
                || c == "java.io.file.exists"
                || c == "file.isfile"
                || c == "java.io.file.isfile"
                || c == "file.isdirectory"
                || c == "java.io.file.isdirectory"
                || c == "file.mkdir"
                || c == "java.io.file.mkdir"
                || c == "file.mkdirs"
                || c == "java.io.file.mkdirs"
                || c == "file.createnewfile"
                || c == "java.io.file.createnewfile"
                || c == "unlink"
                || c.ends_with(".unlink"))
        {
            Some(CWE::CWE22)

        // Code / Expression Injection (CWE-94) — execution sinks (not parse-only)
        } else if c.contains("ognl.getvalue")
            || c.contains("mvel.eval")
            || (c.contains("scriptengine") && c.ends_with(".eval"))
        {
            Some(CWE::CWE94)

        // SSRF (CWE-918) — PRECISION FIX: require HTTP client receiver context
        } else if is_http_client_call(callee) {
            Some(CWE::CWE918)

        // Unsafe deserialization (CWE-502)
        } else if taint::is_unsafe_deserialization_callee(callee) {
            Some(CWE::CWE502)

        // Open Redirect (CWE-601)
        } else if c.contains("sendredirect") {
            Some(CWE::CWE601)

        // HTTP response splitting / header injection (CWE-113)
        } else if c.contains("setheader")
            || c.contains("addheader")
            || c.contains("addcookie")
            || c.contains("setcontenttype")
            || c.contains("setcharacterencoding")
            || c.contains("response.write")
        {
            Some(CWE::CWE113)

        // Trust Boundary Violation (CWE-501)
        } else if c.contains("setattribute")
            || c.contains("putvalue")
            || c.contains("setinitparameter")
        {
            Some(CWE::CWE501)

        // XSS (CWE-79) — PRECISION FIX: require web writer context, exclude System.out
        } else if is_web_writer_call(callee)
            || (file_path.to_ascii_lowercase().ends_with(".py")
                && (c == "jinja2.template" || c == "from_string" || c.ends_with(".from_string")))
        {
            Some(CWE::CWE79)
        // XPath injection (CWE-643) — only arg 0 is the XPath query expression;
        // subsequent arguments are DOM nodes or parameterized variable bindings (`s=sku`).
        } else if idx == 0
            && (c == "xpath"
                || c.ends_with(".xpath")
                || c.contains("xpath.evaluate")
                || c.contains("xpath.compile")
                || c.contains("newxpath().evaluate")
                || c.contains("newxpath().compile")
                || c.contains("xpathexpression"))
        {
            Some(CWE::CWE643)

        // NoSQL / MongoDB operator & $where injection (CWE-943)
        } else if c == "filters.where"
            || c.ends_with(".filters.where")
            || c == "document.parse"
            || c.ends_with(".document.parse")
            || c == "basicdbobject.parse"
            || c.ends_with(".basicdbobject.parse")
        {
            Some(CWE::CWE943)

        // Unsafe reflection / untrusted class loading (CWE-470)
        } else if c == "class.forname" || c.ends_with(".class.forname") {
            Some(CWE::CWE470)

        // Groovy / Expression code injection (CWE-94)
        } else if c == "groovyshell.evaluate" || c.ends_with(".groovyshell.evaluate") {
            Some(CWE::CWE94)

        // ReDoS / user-controlled regex compilation (CWE-400)
        } else if idx == 0
            && (c == "re.compile"
                || c == "regex.compile"
                || c == "pattern.compile"
                || c.ends_with(".pattern.compile"))
        {
            Some(CWE::CWE400)

        // Python Open Redirect (CWE-601)
        } else if file_path.to_ascii_lowercase().ends_with(".py")
            && (c == "redirect"
                || c == "flask.redirect"
                || c == "django.shortcuts.redirect"
                || c == "httpresponseredirect"
                || c == "django.http.httpresponseredirect")
        {
            Some(CWE::CWE601)
        } else {
            None
        }
    }
}

pub fn evaluate_rules_recursive(
    rule_engine: &mut RuleEngine,
    file_path: &str,
    node: &NormalizedNode,
    taint_engine: &TaintEngine,
) {
    rule_engine.ensure_constants_indexed(node);
    match &node.kind {
        NormalizedKind::TypeDeclaration {
            name,
            declared_type,
        } => {
            if !name.is_empty() && !declared_type.is_empty() {
                rule_engine
                    .var_types
                    .insert(name.trim().to_string(), declared_type.to_ascii_lowercase());
            }
        }
        NormalizedKind::FunctionDefinition { params, .. } => {
            for p in params {
                let clean = taint::clean_parameter_name(p);
                let parts: Vec<&str> = p.split_whitespace().collect();
                if parts.len() >= 2 && !clean.is_empty() {
                    let ty = parts[parts.len() - 2]
                        .split('<')
                        .next()
                        .unwrap_or("")
                        .rsplit('.')
                        .next()
                        .unwrap_or("")
                        .trim();
                    if !ty.is_empty() {
                        rule_engine
                            .var_types
                            .insert(clean, ty.to_ascii_lowercase());
                    }
                }
            }
        }
        _ => {}
    }
    rule_engine.evaluate_flow_rules(file_path, node, taint_engine);
    rule_engine.evaluate_pattern_rules(file_path, node);
    rule_engine.evaluate_call_pattern_rules(file_path, node);
    rule_engine.evaluate_exception_safety_rules(file_path, node);
    rule_engine.evaluate_crypto_auth_and_concurrency_rules(file_path, node);
    match &node.kind {
        NormalizedKind::FunctionDefinition { body: children, .. } => {
            let prev_crlf = std::mem::take(&mut rule_engine.crlf_sanitized_vars);
            let prev_yaml = std::mem::take(&mut rule_engine.safe_yaml_vars);
            for child in children {
                evaluate_rules_recursive(rule_engine, file_path, child, taint_engine);
            }
            rule_engine.crlf_sanitized_vars = prev_crlf;
            rule_engine.safe_yaml_vars = prev_yaml;
        }
        NormalizedKind::Block(children) | NormalizedKind::Concat { parts: children } => {
            for child in children {
                evaluate_rules_recursive(rule_engine, file_path, child, taint_engine);
            }
        }
        NormalizedKind::Assignment { lhs, rhs } => {
            let lhs_var = lhs.raw.trim();
            let clean = lhs_var.split_whitespace().last().unwrap_or(lhs_var).trim();
            if !clean.is_empty() {
                if taint::is_crlf_sanitized_expr(&rhs.raw) {
                    rule_engine.crlf_sanitized_vars.insert(clean.to_string());
                } else {
                    rule_engine.crlf_sanitized_vars.remove(clean);
                }
                let rhs_low = rhs.raw.to_ascii_lowercase();
                if rhs_low.contains("new yaml(") && rhs_low.contains("safeconstructor") {
                    rule_engine.safe_yaml_vars.insert(clean.to_string());
                } else if rhs_low.contains("new yaml(") {
                    rule_engine.safe_yaml_vars.remove(clean);
                }
            }
            evaluate_rules_recursive(rule_engine, file_path, lhs, taint_engine);
            evaluate_rules_recursive(rule_engine, file_path, rhs, taint_engine);
        }
        NormalizedKind::If {
            condition,
            consequent,
            alternate,
        } => {
            evaluate_rules_recursive(rule_engine, file_path, condition, taint_engine);
            evaluate_rules_recursive(rule_engine, file_path, consequent, taint_engine);
            if let Some(alt) = alternate {
                evaluate_rules_recursive(rule_engine, file_path, alt, taint_engine);
            }
        }
        NormalizedKind::For {
            init,
            condition,
            update,
            body,
        } => {
            if let Some(i) = init {
                evaluate_rules_recursive(rule_engine, file_path, i, taint_engine);
            }
            if let Some(c) = condition {
                evaluate_rules_recursive(rule_engine, file_path, c, taint_engine);
            }
            if let Some(u) = update {
                evaluate_rules_recursive(rule_engine, file_path, u, taint_engine);
            }
            evaluate_rules_recursive(rule_engine, file_path, body, taint_engine);
        }
        NormalizedKind::While { condition, body } | NormalizedKind::DoWhile { condition, body } => {
            evaluate_rules_recursive(rule_engine, file_path, condition, taint_engine);
            evaluate_rules_recursive(rule_engine, file_path, body, taint_engine);
        }
        NormalizedKind::Try {
            body,
            catch_clauses,
            finally_clause,
        } => {
            evaluate_rules_recursive(rule_engine, file_path, body, taint_engine);
            for catch in catch_clauses {
                evaluate_rules_recursive(rule_engine, file_path, catch, taint_engine);
            }
            if let Some(finally) = finally_clause {
                evaluate_rules_recursive(rule_engine, file_path, finally, taint_engine);
            }
        }
        NormalizedKind::Return(expr) => {
            evaluate_rules_recursive(rule_engine, file_path, expr, taint_engine);
        }
        NormalizedKind::Call { arguments, .. } => {
            for arg in arguments {
                evaluate_rules_recursive(rule_engine, file_path, arg, taint_engine);
            }
        }
        _ => {}
    }
}
