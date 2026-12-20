//! Tier 2: Pure-Rust Guard Feasibility & Sanitizer Bypass Witnessing (NO Z3).
//!
//! Evaluates regex allowlists, custom `.replace(...)` chains, constant-set
//! allowlist checks, numeric casts, and wrong-context sanitizers along candidate
//! source-to-sink paths inside a function.

use normalizer::{NormalizedKind, NormalizedNode};
use parser::{AstNode, NodeKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use taint::{get_word_tokens, CWE};
use tf_arena::TaintMask;

use crate::scope_g::{ScopeGCatalog, ScopeGKind};
use crate::summarizer::{cwe_to_mask, mask_to_cwes};

/// Per-CWE required metacharacter classes used by custom-sanitizer bypass analysis.
pub fn required_metachars_for_cwe(cwe: CWE) -> &'static [&'static str] {
    match cwe {
        CWE::CWE89 => &["'", "\"", "\\", ";"],
        CWE::CWE79 => &["<", ">", "\"", "'"],
        CWE::CWE22 => &["../", "/", "\\"],
        CWE::CWE78 => &[";", "|", "&", "$", "`"],
        CWE::CWE113 => &["\r", "\n"],
        CWE::CWE90 => &["*", "(", ")", "\\"],
        CWE::CWE643 => &["'", "\"", "[", "]", "/"],
        CWE::CWE94 => &["T(", "getRuntime", "new "],
        _ => &[],
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardVerdict {
    /// Provably safe must-kill check (`TrustLevel::Proven`) dominating the sink.
    ProvenSafe {
        var: String,
        line: u32,
        reason: String,
    },
    /// Concrete bypass witness explaining why the custom guard/sanitizer fails
    /// against `sink_cwe`.
    BypassPossible {
        var: String,
        sink_cwe: String,
        line: u32,
        reason: String,
        bypass_payload: String,
    },
}

#[derive(Debug, Clone)]
enum ObservedGuard {
    Regex {
        line: u32,
        fn_name: String,
        pattern: String,
        var: String,
        full_string_fn: bool,
    },
    Replace {
        line: u32,
        var: String,
        target_var: String,
        stripped: String,
        replacement: String,
    },
    ConstantAllowlist {
        line: u32,
        var: String,
        literals: Vec<String>,
        scope_end_line: u32,
    },
    WrongContextSanitizer {
        line: u32,
        var: String,
        label: String,
        kill_mask: TaintMask,
    },
    NumericCast {
        line: u32,
        var: String,
        label: String,
    },
    PathContainment {
        line: u32,
        var: String,
        is_safe: bool,
        reason: String,
        bypass_payload: String,
    },
    HostAllowlist {
        line: u32,
        /// Source URL variable (e.g. `url` from `parsed = urlparse(url)`).
        url_var: String,
        literals: Vec<String>,
        has_scheme_check: bool,
    },
    SpelContext {
        line: u32,
        var: String,
        is_safe: bool,
    },
    PartialDenylist {
        line: u32,
        var: String,
        tokens: Vec<String>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct GuardCollector {
    guards: Vec<ObservedGuard>,
    aliases: BTreeMap<String, String>,
    constant_sets: BTreeMap<String, Vec<String>>,
    normalized_paths: BTreeSet<String>,
    lstrip_slash_vars: BTreeSet<String>,
    has_ip_global_check: bool,
    has_host_allowlist: bool,
    redirects_disabled: bool,
    redirects_enabled: bool,
    has_rel_redirect_host_empty: bool,
    has_rel_redirect_no_double_slash: bool,
    has_rel_redirect_single_slash: bool,
    has_uri_scheme_check: bool,
    has_uri_exact_host_check: bool,
    has_uri_no_userinfo_check: bool,
    has_safe_url_redirect_guard: bool,
    has_xxe_hardening: bool,
    has_object_input_filter: bool,
    hashed_vars: BTreeSet<String>,
    canonical_files: BTreeSet<String>,
}

impl GuardCollector {
    /// Inspects a function's `NormalizedNode` body + optional read-only `&AstNode`
    /// to collect regex checks, `.replace` calls, constant-set allowlists,
    /// wrong-context sanitizers, and numeric casts.
    pub fn analyze_body(
        language: &str,
        body: &[NormalizedNode],
        fn_ast: Option<&AstNode>,
    ) -> Self {
        Self::analyze_body_with_normalized_paths(language, body, fn_ast, &BTreeSet::new())
    }

    /// Same as `analyze_body`, pre-seeding variables known via interprocedural summary
    /// inspection to hold normalized `Path` values returned by callee methods.
    pub fn analyze_body_with_normalized_paths(
        language: &str,
        body: &[NormalizedNode],
        fn_ast: Option<&AstNode>,
        pre_normalized_vars: &BTreeSet<String>,
    ) -> Self {
        Self::analyze_body_with_context(language, body, fn_ast, pre_normalized_vars, None)
    }

    /// Same as `analyze_body_with_normalized_paths`, also seeding module-level constant
    /// literal sets (e.g. Python `ALLOWED_HOSTS = {"api.example.com"}`).
    pub fn analyze_body_with_context(
        language: &str,
        body: &[NormalizedNode],
        fn_ast: Option<&AstNode>,
        pre_normalized_vars: &BTreeSet<String>,
        file_ast: Option<&AstNode>,
    ) -> Self {
        let mut c = Self::default();
        c.normalized_paths.extend(pre_normalized_vars.iter().cloned());
        if let Some(mod_ast) = file_ast {
            c.collect_module_constant_sets_ast(mod_ast);
        }
        if let Some(ast) = fn_ast {
            c.collect_constant_sets_ast(ast);
        }
        for stmt in body {
            c.collect_norm(language, stmt);
        }
        if let Some(ast) = fn_ast {
            c.collect_ast_guards_deep(ast);
            c.collect_ast_ifs(ast);
        }
        c
    }

    /// Collects only top-level (module-scope) constant literal sets so function locals
    /// in unrelated functions cannot bleed across function boundaries.
    fn collect_module_constant_sets_ast(&mut self, node: &AstNode) {
        for ch in &node.children {
            if let NodeKind::Unknown(tag) = &ch.kind {
                let tl = tag.to_ascii_lowercase();
                if tl.contains("function") || tl.contains("method") || tl.contains("constructor") {
                    continue;
                }
                if tl.contains("class") {
                    self.collect_module_constant_sets_ast(ch);
                    continue;
                }
            }
            if matches!(ch.kind, NodeKind::AssignmentExpression | NodeKind::Unknown(_)) {
                let raw = ch.raw.trim();
                if let Some((lhs, rhs)) = raw.split_once('=') {
                    if !rhs.starts_with('=') {
                        let var = lhs.split_whitespace().last().unwrap_or("").trim();
                        let lits = extract_string_literals_from_expr(rhs);
                        if !var.is_empty()
                            && !lits.is_empty()
                            && (rhs.contains('{') || rhs.contains('[') || rhs.contains('('))
                        {
                            self.constant_sets.insert(var.to_string(), lits);
                        }
                    }
                }
            } else if matches!(ch.kind, NodeKind::Block) {
                self.collect_module_constant_sets_ast(ch);
            }
        }
    }

    /// Collects domain-specific guard patterns (Path containment, SSRF IP/redirect checks,
    /// SpEL evaluation context, SQL denylists, os.path.join reset) directly from AST nodes.
    fn collect_ast_guards_deep(&mut self, node: &AstNode) {
        let line = node.span.start_line as u32;
        let raw = node.raw.trim();
        let low = raw.to_ascii_lowercase();

        // Track .resolve() / .normalize() / .toRealPath() path normalization and .lstrip("/\\")
        if let Some((lhs, rhs)) = raw.split_once('=') {
            if !rhs.starts_with('=') {
                let lhs_var = lhs.split_whitespace().last().unwrap_or("").trim();
                let rhs_low = rhs.to_ascii_lowercase();
                if !lhs_var.is_empty() {
                    if rhs_low.contains(".resolve(")
                        || rhs_low.contains(".normalize(")
                        || rhs_low.contains(".torealpath(")
                    {
                        self.normalized_paths.insert(lhs_var.to_string());
                    }
                    if rhs_low.contains(".lstrip(") && (rhs.contains('/') || rhs.contains('\\')) {
                        self.lstrip_slash_vars.insert(lhs_var.to_string());
                    }
                    if rhs_low.contains("os.path.basename(")
                        || rhs_low.contains("posixpath.basename(")
                        || rhs_low.contains("ntpath.basename(")
                        || rhs_low.contains("secure_filename(")
                        || rhs_low.contains(".getfilename(")
                    {
                        self.lstrip_slash_vars.insert(lhs_var.to_string());
                    }
                    if taint::is_crlf_sanitized_expr(rhs) {
                        self.guards.push(ObservedGuard::Regex {
                            line,
                            fn_name: "crlf_strip".to_string(),
                            pattern: "^[a-zA-Z0-9_-]+$".to_string(),
                            var: lhs_var.to_string(),
                            full_string_fn: true,
                        });
                    }
                    if rhs_low.contains(".hexdigest(") {
                        self.hashed_vars.insert(lhs_var.to_string());
                    }
                    if rhs_low.contains(".getcanonicalfile(") {
                        self.canonical_files.insert(lhs_var.to_string());
                    }
                    if rhs_low.contains("simpleevaluationcontext") {
                        self.guards.push(ObservedGuard::SpelContext {
                            line,
                            var: lhs_var.to_string(),
                            is_safe: true,
                        });
                    } else if rhs_low.contains("standardevaluationcontext") {
                        self.guards.push(ObservedGuard::SpelContext {
                            line,
                            var: lhs_var.to_string(),
                            is_safe: false,
                        });
                    }
                    if rhs_low.starts_with("os.path.join(") {
                        for tok in get_word_tokens(rhs) {
                            if tok != "os" && tok != "path" && tok != "join" && !self.lstrip_slash_vars.contains(&tok) {
                                self.guards.push(ObservedGuard::PathContainment {
                                    line,
                                    var: lhs_var.to_string(),
                                    is_safe: false,
                                    reason: "os.path.join discards base prefix if path argument begins with '/' (absolute-path reset)".to_string(),
                                    bypass_payload: "/etc/passwd".to_string(),
                                });
                                break;
                            }
                        }
                    }
                    // Record general call-arg dataflow alias for `var = obj.method(arg)`
                    for tok in get_word_tokens(rhs) {
                        if tok != lhs_var && tok != "self" && tok != "this" {
                            let is_kw = matches!(tok.as_str(), "os" | "path" | "join" | "re" | "str" | "int");
                            if !is_kw {
                                self.aliases.entry(lhs_var.to_string()).or_insert(tok);
                                break;
                            }
                        }
                    }
                }
            }
        }

        // SSRF indicators
        if low.contains(".is_global")
            || low.contains("is_private")
            || low.contains("is_loopback")
            || low.contains("issitelocaladdress")
            || low.contains("isloopbackaddress")
            || low.contains("isanylocaladdress")
        {
            self.has_ip_global_check = true;
        }
        if low.contains("hostname")
            || low.contains("allowed_")
            || low.contains("allow.")
            || low.contains("allow.contains")
            || low.contains("urlparse(")
            || low.contains("u.gethost()")
        {
            self.has_host_allowlist = true;
        }
        if low.contains("allow_redirects=false")
            || low.contains("allow_redirects = false")
            || low.contains("follow_redirects=false")
            || low.contains("setinstancefollowredirects(false)")
            || low.contains("followredirects(httpclient.redirect.never)")
            || low.contains("redirect.never")
        {
            self.redirects_disabled = true;
        }
        if low.contains("allow_redirects=true")
            || low.contains("allow_redirects = true")
            || low.contains("follow_redirects=true")
        {
            self.redirects_enabled = true;
        }
        // Safe relative redirect indicators (CWE-601)
        if low.contains("netloc == \"\"")
            || low.contains("netloc == ''")
            || (low.contains("not ") && low.contains("netloc"))
            || low.contains("gethost() == null")
            || (low.contains("null ==") && low.contains("gethost()"))
        {
            self.has_rel_redirect_host_empty = true;
        }
        if (low.contains("not ") || low.contains('!'))
            && (low.contains("startswith(\"//\")") || low.contains("startswith('//')"))
        {
            self.has_rel_redirect_no_double_slash = true;
        }
        if low.contains("startswith(\"/\")") || low.contains("startswith('/')") {
            self.has_rel_redirect_single_slash = true;
        }
        // Parsed URI exact-host redirect validation indicators (CWE-601)
        if (low.contains("getscheme()") || low.contains(".scheme"))
            && (low.contains("\"https\"")
                || low.contains("'https'")
                || low.contains("\"http\"")
                || low.contains("'http'"))
            && (low.contains(".equals(")
                || low.contains("equalsignorecase(")
                || low.contains("==")
                || low.contains("!="))
        {
            self.has_uri_scheme_check = true;
        }
        if low.contains(".gethost()")
            && (low.contains(".equals(") || low.contains("equalsignorecase("))
            && !low.contains(".contains(")
        {
            self.has_uri_exact_host_check = true;
        }
        if (low.contains("getuserinfo()") && (low.contains("!= null") || low.contains("== null")))
            || (low.contains("null !=") && low.contains("getuserinfo()"))
            || (low.contains("null ==") && low.contains("getuserinfo()"))
        {
            self.has_uri_no_userinfo_check = true;
        }
        if low.contains("setobjectinputfilter(") {
            self.has_object_input_filter = true;
        }
        if low.contains("url_has_allowed_host_and_scheme(")
            || low.contains("is_safe_url(")
            || low.contains("is_safe_redirect(")
        {
            self.has_safe_url_redirect_guard = true;
        }
        let compact: String = low.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("defusedxml")
            || compact.contains("resolve_entities=false")
            || compact.contains("load_dtd=false")
            || compact.contains("no_network=true")
            || compact.contains("disallow-doctype-decl")
            || compact.contains("access_external_dtd\",\"\"")
        {
            self.has_xxe_hardening = true;
        }

        // Python `os.path.join(base, user_var)` absolute-path reset risk
        if (matches!(&node.kind, NodeKind::CallExpression)
            || matches!(&node.kind, NodeKind::Unknown(t) if t == "call"))
            && low.starts_with("os.path.join(")
        {
            for tok in get_word_tokens(raw) {
                if tok != "os" && tok != "path" && tok != "join" && !self.lstrip_slash_vars.contains(&tok) {
                    self.guards.push(ObservedGuard::PathContainment {
                        line,
                        var: tok,
                        is_safe: false,
                        reason: "os.path.join discards base prefix if path argument begins with '/' (absolute-path reset)".to_string(),
                        bypass_payload: "/etc/passwd".to_string(),
                    });
                }
            }
        }

        for ch in &node.children {
            self.collect_ast_guards_deep(ch);
        }
    }

    /// Merges guards observed in a called 1-hop helper function, binding the helper's
    /// formal parameter name(s) to the caller's argument expression variable(s).
    pub fn merge_helper_guards(&mut self, helper: &GuardCollector, helper_params: &[String], call_args: &[String], call_line: u32) {
        for (p, a) in helper_params.iter().zip(call_args.iter()) {
            let clean_p = p.trim();
            let clean_a = a.trim();
            if !clean_p.is_empty() && !clean_a.is_empty() {
                self.record_alias(clean_a, clean_p);
            }
        }
        for (k, v) in &helper.aliases {
            self.aliases.entry(k.clone()).or_insert_with(|| v.clone());
        }
        for g in &helper.guards {
            let mut cloned = g.clone();
            match &mut cloned {
                ObservedGuard::Regex { line, .. }
                | ObservedGuard::Replace { line, .. }
                | ObservedGuard::WrongContextSanitizer { line, .. }
                | ObservedGuard::NumericCast { line, .. }
                | ObservedGuard::PathContainment { line, .. }
                | ObservedGuard::PartialDenylist { line, .. } => {
                    *line = call_line;
                }
                _ => {}
            }
            self.guards.push(cloned);
        }
        if helper.has_host_allowlist {
            self.has_host_allowlist = true;
        }
        if helper.has_ip_global_check {
            self.has_ip_global_check = true;
        }
        if helper.redirects_disabled {
            self.redirects_disabled = true;
        }
        if helper.has_safe_url_redirect_guard {
            self.has_safe_url_redirect_guard = true;
        }
        if helper.has_xxe_hardening {
            self.has_xxe_hardening = true;
        }
    }

    fn record_alias(&mut self, dst: &str, src: &str) {
        let d = dst.trim();
        let s = src.trim();
        if !d.is_empty() && !s.is_empty() && d != s {
            self.aliases.insert(d.to_string(), s.to_string());
        }
    }

    fn same_var_chain(&self, a: &str, b: &str) -> bool {
        if a == b {
            return true;
        }
        let mut cur = a;
        for _ in 0..8 {
            if cur == b {
                return true;
            }
            match self.aliases.get(cur) {
                Some(prev) => cur = prev.as_str(),
                None => break,
            }
        }
        let mut cur_b = b;
        for _ in 0..8 {
            if cur_b == a {
                return true;
            }
            match self.aliases.get(cur_b) {
                Some(prev) => cur_b = prev.as_str(),
                None => break,
            }
        }
        false
    }

    fn collect_constant_sets_ast(&mut self, node: &AstNode) {
        if matches!(&node.kind, NodeKind::AssignmentExpression | NodeKind::Unknown(_)) {
            let raw = node.raw.trim();
            if let Some((lhs, rhs)) = raw.split_once('=') {
                if !rhs.starts_with('=') {
                    let var = lhs.split_whitespace().last().unwrap_or("").trim();
                    let lits = extract_string_literals_from_expr(rhs);
                    if !var.is_empty() && !lits.is_empty() {
                        self.constant_sets.insert(var.to_string(), lits);
                    }
                }
            }
        }
        for ch in &node.children {
            self.collect_constant_sets_ast(ch);
        }
    }

    fn collect_ast_ifs(&mut self, node: &AstNode) {
        if matches!(node.kind, NodeKind::IfStatement) {
            let start_line = node.span.start_line as u32;
            let end_line = node.span.end_line as u32;
            // Inspect condition child(ren) for `var in ("a", "b")`, `ALLOWED.contains(var)`,
            // or `Set.of("a", "b").contains(var)` or regex match in `if`.
            for ch in &node.children {
                if !matches!(ch.kind, NodeKind::Block) {
                    self.inspect_condition_text(&ch.raw, start_line, end_line);
                }
            }
        }
        for ch in &node.children {
            self.collect_ast_ifs(ch);
        }
    }

    fn inspect_condition_text(&mut self, cond: &str, line: u32, scope_end_line: u32) {
        let trimmed = cond.trim();

        // Check Python `target.is_relative_to(base)` or `os.path.commonpath`
        let lower = trimmed.to_ascii_lowercase();
        if let Some(pos) = lower.find(".is_relative_to(") {
            let recv = trimmed[..pos]
                .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
                .next_back()
                .unwrap_or("")
                .trim();
            let has_abort = lower.contains("raise") || trimmed.starts_with("not ") || lower.contains("not ");
            if !recv.is_empty() && has_abort {
                self.guards.push(ObservedGuard::PathContainment {
                    line,
                    var: recv.to_string(),
                    is_safe: true,
                    reason: "Canonical Path.resolve().is_relative_to() containment check dominates sink".to_string(),
                    bypass_payload: String::new(),
                });
            }
        }

        // Check Java `Path.startsWith(BASE)` / `File.getCanonicalPath().startsWith(root + File.separator)`
        // vs `path.toString().startsWith(...)`
        if let Some(pos) = lower.find(".startswith(") {
            let recv_expr = trimmed[..pos].trim();
            let recv_low = recv_expr.to_ascii_lowercase();
            // Extract the variable immediately preceding `.getCanonicalPath()`, `.toString()`,
            // `.toPath()`, `.toRealPath()`, or `.startsWith(` (skipping leading `if (!`).
            let before_chain = recv_expr
                .split(".getCanonicalPath")
                .next()
                .unwrap_or(recv_expr)
                .split(".getPath")
                .next()
                .unwrap_or(recv_expr)
                .split(".toString")
                .next()
                .unwrap_or(recv_expr)
                .split(".toPath")
                .next()
                .unwrap_or(recv_expr)
                .split(".toRealPath")
                .next()
                .unwrap_or(recv_expr);
            let recv_base = before_chain
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .rfind(|s| !s.is_empty())
                .unwrap_or("")
                .trim();
            if !recv_base.is_empty() {
                // Collect balanced argument expression inside `.startsWith(...)`
                let after_open = &trimmed[pos + ".startswith(".len()..];
                let mut depth = 1i32;
                let mut arg_end = after_open.len();
                for (bi, ch) in after_open.char_indices() {
                    if ch == '(' {
                        depth += 1;
                    } else if ch == ')' {
                        depth -= 1;
                        if depth == 0 {
                            arg_end = bi;
                            break;
                        }
                    }
                }
                let arg = after_open[..arg_end].trim();
                let arg_low = arg.to_ascii_lowercase();
                let has_sep = arg_low.contains("separator")
                    || arg_low.contains("'/'")
                    || arg_low.contains("\"/\"")
                    || arg_low.contains("'\\\\'")
                    || arg_low.contains("\"\\\\\"");
                if recv_low.contains(".getcanonicalpath()")
                    || (recv_low.contains(".getpath()")
                        && self.canonical_files.contains(recv_base))
                {
                    if has_sep {
                        self.guards.push(ObservedGuard::PathContainment {
                            line,
                            var: recv_base.to_string(),
                            is_safe: true,
                            reason: "Canonical File.getCanonicalPath().startsWith(root + File.separator) containment check dominates sink".to_string(),
                            bypass_payload: String::new(),
                        });
                    } else {
                        self.guards.push(ObservedGuard::PathContainment {
                            line,
                            var: recv_base.to_string(),
                            is_safe: false,
                            reason: "getCanonicalPath().startsWith() lacks trailing path separator; sibling-directory prefix bypass possible".to_string(),
                            bypass_payload: "../exports_private/key".to_string(),
                        });
                    }
                } else if recv_low.contains(".tostring()") {
                    if !has_sep {
                        self.guards.push(ObservedGuard::PathContainment {
                            line,
                            var: recv_base.to_string(),
                            is_safe: false,
                            reason: "String.startsWith() lacks trailing path separator; sibling-directory prefix bypass possible".to_string(),
                            bypass_payload: "../exports_private/key".to_string(),
                        });
                    }
                } else if self.normalized_paths.contains(recv_base)
                    || (self.canonical_files.contains(recv_base) && recv_low.contains(".topath()"))
                    || (recv_low.contains(".topath()") && recv_low.contains(".normalize()"))
                    || recv_low.contains(".torealpath(")
                {
                    self.guards.push(ObservedGuard::PathContainment {
                        line,
                        var: recv_base.to_string(),
                        is_safe: true,
                        reason: "Normalized Path.startsWith(Path) segment containment check dominates sink".to_string(),
                        bypass_payload: String::new(),
                    });
                }
            }
        }

        // Check incomplete SQL denylist: `.contains(";")` / `.contains("--")`
        if (lower.contains(".contains(\";\")") || lower.contains(".contains(\"--\")"))
            && !lower.contains("allowed")
        {
            if let Some(cpos) = lower.find(".contains(") {
                let recv = trimmed[..cpos]
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .next_back()
                    .unwrap_or("")
                    .trim();
                if !recv.is_empty() {
                    self.guards.push(ObservedGuard::PartialDenylist {
                        line,
                        var: recv.to_string(),
                        tokens: vec![";".to_string(), "--".to_string()],
                    });
                }
            }
        }

        // Check regex inside `if` condition: `re.match(...)`, `re.search(...)`, `re.fullmatch(...)`, `Pattern.matches(...)`
        for fn_pat in [
            ("re.fullmatch(", true),
            ("re.match(", false),
            ("re.search(", false),
            ("Pattern.matches(", true),
        ] {
            if let Some(pos) = trimmed.find(fn_pat.0) {
                let after = &trimmed[pos + fn_pat.0.len()..];
                if let Some((pat, arg_var)) = parse_two_call_args(after) {
                    self.guards.push(ObservedGuard::Regex {
                        line,
                        fn_name: fn_pat.0.trim_end_matches('(').to_string(),
                        pattern: pat,
                        var: arg_var,
                        full_string_fn: fn_pat.1,
                    });
                }
            }
        }
        // Java `var.matches("^...$")` full-string regex guard
        if let Some(pos) = trimmed.find(".matches(") {
            let recv = trimmed[..pos]
                .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
                .next_back()
                .unwrap_or("")
                .trim();
            let after = &trimmed[pos + ".matches(".len()..];
            let pat = after.trim_start();
            let extracted = pat
                .strip_prefix('"')
                .and_then(|rest| rest.find('"').map(|end| rest[..end].to_string()));
            if !recv.is_empty() {
                if let Some(pattern) = extracted {
                    self.guards.push(ObservedGuard::Regex {
                        line,
                        fn_name: "String.matches".to_string(),
                        pattern,
                        var: recv.to_string(),
                        full_string_fn: true,
                    });
                }
            }
        }

        // Check Python `.isalnum()`, `.isalpha()`, `.isdigit()` anchored allowlist guards
        for (meth, pat) in [
            (".isalnum()", "^[a-zA-Z0-9]+$"),
            (".isalpha()", "^[a-zA-Z]+$"),
            (".isdigit()", "^[0-9]+$"),
        ] {
            if let Some(pos) = lower.find(meth) {
                let recv = trimmed[..pos]
                    .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
                    .next_back()
                    .unwrap_or("")
                    .trim();
                if !recv.is_empty() {
                    self.guards.push(ObservedGuard::Regex {
                        line,
                        fn_name: meth.trim_start_matches('.').to_string(),
                        pattern: pat.to_string(),
                        var: recv.to_string(),
                        full_string_fn: true,
                    });
                }
            }
        }

        // Check `if <parsed>.scheme != "https" or <parsed>.hostname not in ALLOWED_HOSTS: return/raise`
        if let Some(pos) = lower.find(" not in ") {
            let before = trimmed[..pos].trim();
            let after = trimmed[pos + " not in ".len()..].trim();
            // Extract `<parsed>.hostname` or `<parsed>.netloc` token right before `not in`
            let host_tok = before
                .rsplit(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
                .next()
                .unwrap_or("")
                .trim();
            if let Some((parsed_var, attr)) = host_tok.rsplit_once('.') {
                let attr_low = attr.to_ascii_lowercase();
                if matches!(attr_low.as_str(), "hostname" | "netloc") {
                    let set_name = after
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .next()
                        .unwrap_or("");
                    let lits = extract_string_literals_from_expr(after);
                    let lits = if lits.is_empty() {
                        self.constant_sets.get(set_name).cloned().unwrap_or_default()
                    } else {
                        lits
                    };
                    if !lits.is_empty() && lits.iter().all(|l| is_exact_host_literal(l)) {
                        let url_var = self
                            .aliases
                            .get(parsed_var)
                            .cloned()
                            .unwrap_or_default();
                        if !url_var.is_empty() {
                            let scheme_ok = self.has_uri_scheme_check
                                || (lower.contains(".scheme")
                                    && (lower.contains("\"https\"")
                                        || lower.contains("'https'")
                                        || lower.contains("\"http\"")
                                        || lower.contains("'http'")));
                            self.guards.push(ObservedGuard::HostAllowlist {
                                line,
                                url_var,
                                literals: lits,
                                has_scheme_check: scheme_ok,
                            });
                        }
                    }
                }
            }
        }

        // Check `x in ("a", "b")` or `x in ["a", "b"]` or `x in {"a", "b"}`
        if let Some((left, right)) = trimmed.split_once(" in ") {
            let var = left
                .trim()
                .trim_start_matches("if ")
                .trim_start_matches('(')
                .trim();
            let lits = extract_string_literals_from_expr(right);
            let lits = if lits.is_empty() {
                let set_name = right.split(|c: char| !c.is_alphanumeric() && c != '_').next().unwrap_or("");
                self.constant_sets.get(set_name).cloned().unwrap_or_default()
            } else {
                lits
            };
            if !var.is_empty() && !lits.is_empty() && !trimmed.contains(" not in ") {
                self.guards.push(ObservedGuard::ConstantAllowlist {
                    line,
                    var: var.to_string(),
                    literals: lits,
                    scope_end_line,
                });
            }
        }

        // Check `ALLOWED.contains(x)` or `List.of("a", "b").contains(x)` / `Set.of("a", "b").contains(x)`
        if let Some(cpos) = trimmed.find(".contains(") {
            let prefix = &trimmed[..cpos];
            let after = &trimmed[cpos + ".contains(".len()..];
            let arg = after.split(')').next().unwrap_or("").trim();
            let lits = extract_string_literals_from_expr(prefix);
            let lits = if lits.is_empty() {
                let set_name = prefix
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .next_back()
                    .unwrap_or("");
                self.constant_sets.get(set_name).cloned().unwrap_or_default()
            } else {
                lits
            };
            if !arg.is_empty() && !lits.is_empty() && !trimmed.starts_with('!') {
                self.guards.push(ObservedGuard::ConstantAllowlist {
                    line,
                    var: arg.to_string(),
                    literals: lits,
                    scope_end_line,
                });
            }
        }
    }

    fn collect_norm(&mut self, language: &str, node: &NormalizedNode) {
        let line = node.span.start_line as u32;
        match &node.kind {
            NormalizedKind::Block(stmts) => {
                for s in stmts {
                    self.collect_norm(language, s);
                }
            }
            NormalizedKind::Assignment { lhs, rhs } => {
                let dst = match &lhs.kind {
                    NormalizedKind::Identifier(n) => n.clone(),
                    _ => lhs.raw.trim().to_string(),
                };
                self.collect_norm_expr(language, &dst, rhs, line);
            }
            NormalizedKind::Call {
                callee,
                arguments,
                ..
            } => {
                self.inspect_call(language, "", callee, arguments, line, &node.raw);
            }
            NormalizedKind::If {
                condition,
                consequent,
                alternate,
            } => {
                let end_line = consequent.span.end_line as u32;
                self.inspect_condition_text(&condition.raw, line, end_line);
                self.collect_norm(language, consequent);
                if let Some(alt) = alternate {
                    self.collect_norm(language, alt);
                }
            }
            NormalizedKind::For { body, .. }
            | NormalizedKind::While { body, .. }
            | NormalizedKind::DoWhile { body, .. }
            | NormalizedKind::Catch { body, .. } => {
                self.collect_norm(language, body);
            }
            NormalizedKind::Try {
                body,
                catch_clauses,
                finally_clause,
            } => {
                self.collect_norm(language, body);
                for cc in catch_clauses {
                    self.collect_norm(language, cc);
                }
                if let Some(f) = finally_clause {
                    self.collect_norm(language, f);
                }
            }
            _ => {}
        }
    }

    fn collect_norm_expr(
        &mut self,
        language: &str,
        dst_var: &str,
        expr: &NormalizedNode,
        line: u32,
    ) {
        match &expr.kind {
            NormalizedKind::Identifier(src) => {
                self.record_alias(dst_var, src);
            }
            NormalizedKind::Call {
                callee,
                arguments,
                ..
            } => {
                self.inspect_call(language, dst_var, callee, arguments, line, &expr.raw);
            }
            NormalizedKind::Concat { parts } => {
                for p in parts {
                    self.collect_norm_expr(language, dst_var, p, line);
                }
            }
            NormalizedKind::Block(children) => {
                for ch in children {
                    self.collect_norm_expr(language, dst_var, ch, line);
                }
            }
            _ => {}
        }
    }

    fn inspect_call(
        &mut self,
        language: &str,
        dst_var: &str,
        callee: &str,
        arguments: &[NormalizedNode],
        line: u32,
        raw: &str,
    ) {
        let callee_low = callee.trim().to_ascii_lowercase();
        if !dst_var.is_empty()
            && (callee_low == "urlparse"
                || callee_low.ends_with(".urlparse")
                || callee_low == "urlsplit"
                || callee_low.ends_with(".urlsplit"))
        {
            if let Some(arg0) = arguments.first() {
                if let Some(src_var) = guard_ident_tokens(&arg0.raw).into_iter().next() {
                    self.record_alias(dst_var, &src_var);
                }
            }
        }
        // 1. Regex matcher calls as statements or assigned predicates
        let lower = callee.to_ascii_lowercase();
        if lower == "re.match"
            || lower == "re.fullmatch"
            || lower == "re.search"
            || lower == "pattern.matches"
            || lower.ends_with(".matches")
        {
            if arguments.len() >= 2 {
                let pat = unquote_literal(&arguments[0].raw);
                let var = arguments[1].raw.trim().to_string();
                let full_fn = lower == "re.fullmatch"
                    || lower == "pattern.matches"
                    || lower.ends_with(".matches");
                self.guards.push(ObservedGuard::Regex {
                    line,
                    fn_name: callee.to_string(),
                    pattern: pat,
                    var,
                    full_string_fn: full_fn,
                });
            } else if arguments.len() == 1 && callee.contains('.') {
                let recv = callee.split('.').next().unwrap_or("").trim().to_string();
                let pat = unquote_literal(&arguments[0].raw);
                self.guards.push(ObservedGuard::Regex {
                    line,
                    fn_name: callee.to_string(),
                    pattern: pat,
                    var: recv,
                    full_string_fn: true,
                });
            }
        }

        // 2. `.replace(...)` / `.replaceAll(...)` chains (including chained `.replace(...).replace(...)`)
        if callee.contains(".replace") || raw.contains(".replace(") || raw.contains(".replaceAll(")
        {
            let target_var = callee.split('.').next().unwrap_or("").trim();
            if !dst_var.is_empty() && !target_var.is_empty() {
                self.record_alias(dst_var, target_var);
            }
            // Extract all `.replace(...)` / `.replaceAll(...)` occurrences on `raw` in chain order
            let mut rest = raw;
            while let Some(pos) = rest.find(".replace(").or_else(|| rest.find(".replaceAll(")) {
                let call_len = if rest[pos..].starts_with(".replaceAll(") {
                    ".replaceAll(".len()
                } else {
                    ".replace(".len()
                };
                let after = &rest[pos + call_len..];
                if let Some((old_lit, new_lit)) = parse_two_call_args(after) {
                    let eff_var = if dst_var.is_empty() {
                        target_var.to_string()
                    } else {
                        dst_var.to_string()
                    };
                    self.guards.push(ObservedGuard::Replace {
                        line,
                        var: eff_var,
                        target_var: target_var.to_string(),
                        stripped: old_lit,
                        replacement: new_lit,
                    });
                }
                rest = after;
            }
        }

        // 3. Scope G sanitizers / wrong-context & numeric casts
        if let Some(entry) = ScopeGCatalog::lookup(language, callee) {
            if let ScopeGKind::Sanitizer { kill_mask, label } = entry.kind {
                for a in arguments {
                    for tok in get_word_tokens(&a.raw) {
                        if !dst_var.is_empty() {
                            self.record_alias(dst_var, &tok);
                        }
                        let eff_var = if dst_var.is_empty() { &tok } else { dst_var };
                        if label.contains("cast") || label.contains("parse") || label.contains("valueOf") {
                            self.guards.push(ObservedGuard::NumericCast {
                                line,
                                var: eff_var.to_string(),
                                label: label.to_string(),
                            });
                        } else {
                            self.guards.push(ObservedGuard::WrongContextSanitizer {
                                line,
                                var: eff_var.to_string(),
                                label: label.to_string(),
                                kill_mask,
                            });
                        }
                    }
                }
            }
        }
    }

    /// Evaluates all collected guards/sanitizers for a sink expression `sink_args_raw`
    /// at `(sink_line, sink_cwe)`.
    pub fn evaluate_for_sink(
        &self,
        sink_args_raw: &str,
        sink_line: u32,
        sink_cwe: CWE,
    ) -> Vec<GuardVerdict> {
        let mut verdicts = Vec::new();
        let sink_tokens: BTreeSet<String> = guard_ident_tokens(sink_args_raw).into_iter().collect();
        let sink_mask = cwe_to_mask(sink_cwe);

        let matches_sink_var = |guard_var: &str| -> bool {
            let gv = guard_var.trim();
            if gv.is_empty() {
                return false;
            }
            if sink_tokens.contains(gv) {
                return true;
            }
            sink_tokens
                .iter()
                .any(|tok| self.same_var_chain(tok, gv))
        };

        // Check regex guards
        for g in &self.guards {
            match g {
                ObservedGuard::Regex {
                    line,
                    fn_name,
                    pattern,
                    var,
                    full_string_fn,
                } if *line <= sink_line && matches_sink_var(var) => {
                    if let Some(verdict) =
                        check_regex_guard(*line, fn_name, pattern, var, *full_string_fn, sink_cwe)
                    {
                        verdicts.push(verdict);
                    }
                }
                ObservedGuard::ConstantAllowlist {
                    line,
                    var,
                    literals,
                    scope_end_line,
                } if *line <= sink_line && sink_line <= *scope_end_line && matches_sink_var(var) =>
                {
                    if literals.iter().all(|lit| is_safe_alphanumeric(lit)) {
                        verdicts.push(GuardVerdict::ProvenSafe {
                            var: var.clone(),
                            line: *line,
                            reason: format!(
                                "Explicit constant-set allowlist ({} safe literals) dominates sink",
                                literals.len()
                            ),
                        });
                    }
                }
                ObservedGuard::NumericCast { line, var, label }
                    if *line <= sink_line && matches_sink_var(var) =>
                {
                    verdicts.push(GuardVerdict::ProvenSafe {
                        var: var.clone(),
                        line: *line,
                        reason: format!("Strict numeric conversion ({label}) dominates sink"),
                    });
                }
                ObservedGuard::HostAllowlist {
                    line,
                    url_var,
                    literals,
                    has_scheme_check,
                } if sink_cwe == CWE::CWE918
                    && *line <= sink_line
                    && *has_scheme_check
                    && matches_sink_var(url_var) =>
                {
                    verdicts.push(GuardVerdict::ProvenSafe {
                        var: url_var.clone(),
                        line: *line,
                        reason: format!(
                            "URL scheme and exact hostname allowlist ({} host(s)) dominate sink",
                            literals.len()
                        ),
                    });
                }
                ObservedGuard::WrongContextSanitizer {
                    line,
                    var,
                    label,
                    kill_mask,
                } if *line <= sink_line
                    && matches_sink_var(var)
                    && !kill_mask.contains_any(sink_mask) =>
                {
                    let neutralized: Vec<String> = mask_to_cwes(*kill_mask)
                        .into_iter()
                        .map(|c| format!("{c:?}"))
                        .collect();
                    let sink_cwe_name = format!("{sink_cwe:?}");
                    verdicts.push(GuardVerdict::BypassPossible {
                        var: var.clone(),
                        sink_cwe: sink_cwe_name.clone(),
                        line: *line,
                        reason: format!(
                            "Sanitizer only neutralizes {}; {} bits remain active (applied '{}')",
                            neutralized.join(","),
                            sink_cwe_name,
                            label
                        ),
                        bypass_payload: default_payload_for_cwe(sink_cwe).to_string(),
                    });
                }
                _ => {}
            }
        }

            let mut has_crlf_safe = false;
            if matches!(sink_cwe, CWE::CWE113 | CWE::CWE117) {
                for g in &self.guards {
                    if let ObservedGuard::Regex {
                        line,
                        fn_name,
                        var,
                        ..
                    } = g
                    {
                        if fn_name == "crlf_strip" && *line <= sink_line && matches_sink_var(var) {
                            has_crlf_safe = true;
                            break;
                        }
                    }
                }
            }

            let mut has_explicit_path_safe = false;
            for g in &self.guards {
                if let ObservedGuard::PathContainment { is_safe: true, line, var, .. } = g {
                    if *line <= sink_line && matches_sink_var(var) {
                        has_explicit_path_safe = true;
                        break;
                    }
                }
            }

            // Aggregate `.replace(...)` chains per variable
            // Wait: if `is_relative_to` / `Path.startsWith` is ProvenSafe and no unsafe `os.path.join` exists on that final var,
            // don't override ProvenSafe with helper `.replace("../", "")`!
            let _ = has_explicit_path_safe;
        let mut replaced_by_var: BTreeMap<String, (u32, Vec<(String, String)>)> = BTreeMap::new();
        for g in &self.guards {
            if let ObservedGuard::Replace {
                line,
                var,
                target_var,
                stripped,
                replacement,
            } = g
            {
                if *line <= sink_line && (matches_sink_var(var) || matches_sink_var(target_var)) {
                    let entry = replaced_by_var
                        .entry(var.clone())
                        .or_insert((*line, Vec::new()));
                    entry.0 = entry.0.min(*line);
                    entry.1.push((stripped.clone(), replacement.clone()));
                }
            }
        }

        for (var, (line, ops)) in replaced_by_var {
            let required = required_metachars_for_cwe(sink_cwe);
            if required.is_empty() {
                continue;
            }
            if sink_cwe == CWE::CWE22 && has_explicit_path_safe {
                continue;
            }
            if matches!(sink_cwe, CWE::CWE113 | CWE::CWE117) && has_crlf_safe {
                continue;
            }
            let stripped_set: BTreeSet<&str> = ops.iter().map(|(s, _)| s.as_str()).collect();
            let missing: Vec<&str> = required
                .iter()
                .copied()
                .filter(|req| !stripped_set.contains(req))
                .collect();

            if stripped_set.contains("../") || stripped_set.contains("..\\") {
                verdicts.push(GuardVerdict::BypassPossible {
                    var,
                    sink_cwe: format!("{sink_cwe:?}"),
                    line,
                    reason: "Incomplete sanitization; bypass payload class survives (non-recursive '../' replacement allows '....//')".to_string(),
                    bypass_payload: "....//etc/passwd".to_string(),
                });
            } else if !missing.is_empty() || !ops.is_empty() {
                verdicts.push(GuardVerdict::BypassPossible {
                    var,
                    sink_cwe: format!("{sink_cwe:?}"),
                    line,
                    reason: format!(
                        "Incomplete sanitization; bypass payload class survives (unescaped metacharacters: {})",
                        if missing.is_empty() {
                            default_payload_for_cwe(sink_cwe).to_string()
                        } else {
                            missing.join(" ")
                        }
                    ),
                    bypass_payload: missing
                        .first()
                        .copied()
                        .unwrap_or(default_payload_for_cwe(sink_cwe))
                        .to_string(),
                });
            }
        }

        // Also inspect SpEL / PathContainment / PartialDenylist / SSRF verdicts
        for g in &self.guards {
            match g {
                ObservedGuard::PathContainment {
                    line,
                    var,
                    is_safe,
                    reason,
                    bypass_payload,
                } if *line <= sink_line && sink_cwe == CWE::CWE22 && matches_sink_var(var) => {
                    if *is_safe {
                        verdicts.push(GuardVerdict::ProvenSafe {
                            var: var.clone(),
                            line: *line,
                            reason: reason.clone(),
                        });
                    } else {
                        verdicts.push(GuardVerdict::BypassPossible {
                            var: var.clone(),
                            sink_cwe: "CWE22".to_string(),
                            line: *line,
                            reason: reason.clone(),
                            bypass_payload: bypass_payload.clone(),
                        });
                    }
                }
                ObservedGuard::SpelContext {
                    line,
                    var,
                    is_safe,
                } if *line <= sink_line && sink_cwe == CWE::CWE94 && matches_sink_var(var) => {
                    if *is_safe {
                        verdicts.push(GuardVerdict::ProvenSafe {
                            var: var.clone(),
                            line: *line,
                            reason: "SimpleEvaluationContext restricts SpEL expression evaluation to read-only binding".to_string(),
                        });
                    } else {
                        verdicts.push(GuardVerdict::BypassPossible {
                            var: var.clone(),
                            sink_cwe: "CWE94".to_string(),
                            line: *line,
                            reason: "StandardEvaluationContext allows arbitrary Java class/method invocation".to_string(),
                            bypass_payload: "T(java.lang.Runtime).getRuntime().exec('id')".to_string(),
                        });
                    }
                }
                ObservedGuard::PartialDenylist { line, var, tokens }
                    if *line <= sink_line
                        && matches!(sink_cwe, CWE::CWE89 | CWE::CWE78)
                        && matches_sink_var(var) =>
                {
                    verdicts.push(GuardVerdict::BypassPossible {
                        var: var.clone(),
                        sink_cwe: format!("{sink_cwe:?}"),
                        line: *line,
                        reason: format!(
                            "Incomplete denylist only filters {:?}; unquoted SQL/expression metacharacters remain injectable",
                            tokens
                        ),
                        bypass_payload: "(CASE WHEN (1=1) THEN id ELSE total END)".to_string(),
                    });
                }
                _ => {}
            }
        }

        if sink_cwe == CWE::CWE502 && self.has_object_input_filter {
            verdicts.push(GuardVerdict::ProvenSafe {
                var: sink_args_raw.to_string(),
                line: sink_line,
                reason: "ObjectInputFilter restricts allowed deserialization classes".to_string(),
            });
        }

        if matches!(sink_cwe, CWE::CWE532 | CWE::CWE117)
            && self.hashed_vars.iter().any(|hv| matches_sink_var(hv))
        {
            verdicts.push(GuardVerdict::ProvenSafe {
                var: sink_args_raw.to_string(),
                line: sink_line,
                reason: "One-way hex digest hides plaintext secret and cannot contain CR/LF".to_string(),
            });
        }

        if sink_cwe == CWE::CWE601 && self.has_safe_url_redirect_guard {
            verdicts.push(GuardVerdict::ProvenSafe {
                var: sink_args_raw.to_string(),
                line: sink_line,
                reason: "URL allowlist redirect guard (url_has_allowed_host_and_scheme / is_safe_url) validates target".to_string(),
            });
        }
        if sink_cwe == CWE::CWE611 && self.has_xxe_hardening {
            verdicts.push(GuardVerdict::ProvenSafe {
                var: sink_args_raw.to_string(),
                line: sink_line,
                reason: "XML parser explicitly disables DTDs / external entity resolution".to_string(),
            });
        }
        if sink_cwe == CWE::CWE601
            && self.has_rel_redirect_host_empty
            && self.has_rel_redirect_no_double_slash
            && self.has_rel_redirect_single_slash
        {
            verdicts.push(GuardVerdict::ProvenSafe {
                var: sink_args_raw.to_string(),
                line: sink_line,
                reason: "Relative redirect guard verifies empty host/netloc, leading '/', and rejects '//'".to_string(),
            });
        }
        if sink_cwe == CWE::CWE601
            && self.has_uri_scheme_check
            && self.has_uri_exact_host_check
            && self.has_uri_no_userinfo_check
        {
            verdicts.push(GuardVerdict::ProvenSafe {
                var: sink_args_raw.to_string(),
                line: sink_line,
                reason: "Parsed URI redirect guard enforces allowed scheme, exact host equality, and absent userinfo".to_string(),
            });
        }

        if sink_cwe == CWE::CWE918 {
            if self.guards.iter().any(|g| {
                matches!(
                    g,
                    ObservedGuard::HostAllowlist {
                        line,
                        has_scheme_check: true,
                        ..
                    } if *line <= sink_line
                )
            }) {
                // Already emitted exact HostAllowlist ProvenSafe above; do not emit BypassPossible.
            } else if self.has_host_allowlist && self.has_ip_global_check && self.redirects_disabled {
                verdicts.push(GuardVerdict::ProvenSafe {
                    var: sink_args_raw.to_string(),
                    line: sink_line,
                    reason: "SSRF guard validates scheme/host allowlist, checks resolved IP is global, and disables HTTP redirects".to_string(),
                });
            } else if self.has_host_allowlist && (self.redirects_enabled || !self.redirects_disabled || !self.has_ip_global_check) {
                verdicts.push(GuardVerdict::BypassPossible {
                    var: sink_args_raw.to_string(),
                    sink_cwe: "CWE918".to_string(),
                    line: sink_line,
                    reason: "Hostname allowlist allows HTTP redirects or skips resolved IP global-routability check (redirect/DNS-rebinding SSRF bypass)".to_string(),
                    bypass_payload: "https://trusted-partner/redirect?to=http://169.254.169.254/latest/meta-data/".to_string(),
                });
            }
        }

        verdicts
    }
}

fn is_exact_host_literal(l: &str) -> bool {
    let l = l.trim();
    !l.is_empty()
        && l.len() <= 253
        && !l.starts_with('.')
        && !l.ends_with('.')
        && !l.contains("..")
        && l.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !l.eq_ignore_ascii_case("localhost")
        && !l.chars().all(|c| c.is_ascii_digit() || c == '.')
}

fn check_regex_guard(
    line: u32,
    fn_name: &str,
    pattern: &str,
    var: &str,
    full_string_fn: bool,
    sink_cwe: CWE,
) -> Option<GuardVerdict> {
    if pattern.is_empty() {
        return None;
    }
    if fn_name == "crlf_strip" {
        return if matches!(sink_cwe, CWE::CWE113 | CWE::CWE117) {
            Some(GuardVerdict::ProvenSafe {
                var: var.to_string(),
                line,
                reason: "CR/LF newline stripping neutralizes header/log injection".to_string(),
            })
        } else {
            None
        };
    }

    let is_search = fn_name.eq_ignore_ascii_case("re.search");
    let has_start = pattern.starts_with('^') || pattern.starts_with("\\A");
    let has_strict_end = pattern.ends_with("\\Z") || pattern.ends_with("\\z");
    let has_dollar_end = pattern.ends_with('$');

    let body = strip_regex_anchors(pattern);
    let safe_char_class = regex_body_is_strict_alnum(body, sink_cwe != CWE::CWE22);

    let full_anchored = if full_string_fn {
        // `re.fullmatch` / Java `Pattern.matches` matches the entire input string
        safe_char_class
    } else if is_search {
        has_start && has_strict_end && safe_char_class
    } else {
        // `re.match`: implicitly anchored at start, NOT at end unless `\Z` (or `$` for non-CRLF sinks)
        has_strict_end || (has_dollar_end && sink_cwe != CWE::CWE113)
    };

    if full_anchored && safe_char_class {
        Some(GuardVerdict::ProvenSafe {
            var: var.to_string(),
            line,
            reason: format!("Anchored full-match alphanumeric allowlist regex `{pattern}` dominates sink"),
        })
    } else {
        Some(GuardVerdict::BypassPossible {
            var: var.to_string(),
            sink_cwe: format!("{sink_cwe:?}"),
            line,
            reason: format!(
                "Guard regex `{pattern}` in `{fn_name}` is unanchored or permits trailing/embedded metacharacters; metacharacters remain reachable"
            ),
            bypass_payload: format!("abc{}", default_payload_for_cwe(sink_cwe)),
        })
    }
}

fn strip_regex_anchors(p: &str) -> &str {
    let p = p.strip_prefix('^').or_else(|| p.strip_prefix("\\A")).unwrap_or(p);
    p.strip_suffix("\\Z")
        .or_else(|| p.strip_suffix("\\z"))
        .or_else(|| p.strip_suffix('$'))
        .unwrap_or(p)
}

fn regex_body_is_strict_alnum(body: &str, allow_literal_dot: bool) -> bool {
    let mut b = body.trim();
    if b.is_empty() {
        return false;
    }
    // Strip trailing quantifier (`+`, `*`, `{n,m}`)
    if let Some(stripped) = b.strip_suffix('+') {
        b = stripped;
    } else if let Some(stripped) = b.strip_suffix('*') {
        b = stripped;
    } else if b.ends_with('}') {
        if let Some(open) = b.rfind('{') {
            b = &b[..open];
        }
    }
    // Strip enclosing (...)
    if b.starts_with('(') && b.ends_with(')') {
        b = &b[1..b.len() - 1];
    }
    if !(b.starts_with('[') && b.ends_with(']')) {
        return b == "\\w" || b == "\\d";
    }
    let inner = &b[1..b.len() - 1];
    if inner.starts_with('^') || inner.is_empty() {
        return false;
    }
    // Only allow safe ranges (`a-z`, `A-Z`, `0-9`) and safe literals (`_`, `-`)
    let mut rest = inner;
    while !rest.is_empty() {
        if rest.starts_with("a-z") || rest.starts_with("A-Z") || rest.starts_with("0-9") {
            rest = &rest[3..];
        } else if let Some(ch) = rest.chars().next() {
            if ch.is_ascii_alphanumeric()
                || ch == '_'
                || ch == '-'
                || (allow_literal_dot && ch == '.')
            {
                rest = &rest[ch.len_utf8()..];
            } else {
                return false;
            }
        }
    }
    true
}

fn is_safe_alphanumeric(lit: &str) -> bool {
    !lit.is_empty()
        && lit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn guard_ident_tokens(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else {
            if !cur.is_empty() && cur.chars().any(|c| c.is_alphabetic() || c == '_') {
                tokens.push(cur.clone());
            }
            cur.clear();
        }
    }
    if !cur.is_empty() && cur.chars().any(|c| c.is_alphabetic() || c == '_') {
        tokens.push(cur);
    }
    tokens
}

fn default_payload_for_cwe(cwe: CWE) -> &'static str {
    match cwe {
        CWE::CWE89 => "' OR '1'='1",
        CWE::CWE79 => "<script>alert(1)</script>",
        CWE::CWE22 => "....//etc/passwd",
        CWE::CWE78 => ";id",
        CWE::CWE113 => "\\r\\nInjected: 1",
        _ => "metachar_payload",
    }
}

fn unquote_literal(s: &str) -> String {
    let mut t = s.trim();
    if let Some(rest) = t.strip_prefix('r') {
        if rest.starts_with('"') || rest.starts_with('\'') {
            t = rest;
        }
    }
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_two_call_args(after_paren: &str) -> Option<(String, String)> {
    let mut depth = 1i32;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut comma_idx = None;
    let mut end_idx = after_paren.len();

    for (idx, ch) in after_paren.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if let Some(q) = in_quote {
            if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    end_idx = idx;
                    break;
                }
            }
            ',' if depth == 1 && comma_idx.is_none() => {
                comma_idx = Some(idx);
            }
            _ => {}
        }
    }

    let cidx = comma_idx?;
    let a0 = unquote_literal(&after_paren[..cidx]);
    let a1 = unquote_literal(&after_paren[cidx + 1..end_idx]);
    Some((a0, a1))
}

fn extract_string_literals_from_expr(expr: &str) -> Vec<String> {
    let mut lits = Vec::new();
    let mut chars = expr.char_indices().peekable();
    while let Some((_, ch)) = chars.next() {
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let mut val = String::new();
            let mut esc = false;
            for (_, inner) in chars.by_ref() {
                if esc {
                    val.push(inner);
                    esc = false;
                } else if inner == '\\' {
                    esc = true;
                } else if inner == quote {
                    break;
                } else {
                    val.push(inner);
                }
            }
            lits.push(val);
        }
    }
    lits
}
