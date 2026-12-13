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
}

#[derive(Debug, Clone, Default)]
pub struct GuardCollector {
    guards: Vec<ObservedGuard>,
    aliases: BTreeMap<String, String>,
    constant_sets: BTreeMap<String, Vec<String>>,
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
        let mut c = Self::default();
        if let Some(ast) = fn_ast {
            c.collect_constant_sets_ast(ast);
        }
        for stmt in body {
            c.collect_norm(language, stmt);
        }
        if let Some(ast) = fn_ast {
            c.collect_ast_ifs(ast);
        }
        c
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
        let sink_tokens: BTreeSet<String> = get_word_tokens(sink_args_raw).into_iter().collect();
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

        // Aggregate `.replace(...)` chains per variable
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

        verdicts
    }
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

    let is_search = fn_name.eq_ignore_ascii_case("re.search");
    let has_start = pattern.starts_with('^') || pattern.starts_with("\\A");
    let has_strict_end = pattern.ends_with("\\Z") || pattern.ends_with("\\z");
    let has_dollar_end = pattern.ends_with('$');

    let body = strip_regex_anchors(pattern);
    let safe_char_class = regex_body_is_strict_alnum(body);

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

fn regex_body_is_strict_alnum(body: &str) -> bool {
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
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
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
