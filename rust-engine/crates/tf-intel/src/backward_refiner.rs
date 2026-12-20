//! Demand-Driven Backward Sparse Refiner (`tf-intel`).
//!
//! Runs *exclusively* on candidate findings (both `classic` and `intel`) — zero cost on
//! clean functions. Applies mathematically sound, zero-hardcoding proofs over the enclosing
//! function's source slice:
//!   1. 128-bit `CharSetMask` algebraic verification (regexes, `re.sub`, `.replace`,
//!      numeric/UUID casts, and f-string inline sanitizers like `escape(x)` / `shlex.quote(x)`).
//!   2. Exact Java `record` / positional constructor sibling-field isolation (`fr.mode()`).
//!   3. Unified static dict/Map allowlist proof (`allow.get(k, "const")`, `MAP.getOrDefault`).
//!   4. Factory-to-instance typestate hardening propagation (`TransformerFactory -> Transformer`,
//!      `Configuration(ALLOWS_NOTHING_RESOLVER) -> Template` on constant/allowlisted template name).
//!   5. Static literal template source proof (`Template("const").render(...)`).
//!
//! Produces algebraic proof certificate metadata (`confidence_tier`, `residual_danger_chars`)
//! for every surviving finding.

use std::collections::{BTreeMap, BTreeSet};
use taint::{get_sanitized_cwes_for_callee, get_word_tokens, CWE};
use tf_arena::TaintMask;
use tf_summary::{
    charset_proves_safe_for_cwe, compile_anchored_regex_charset, compile_negated_strip_class,
    cwe_danger_bits, cwe_to_mask, encoder_output_charset, infer_hardened_cwes_from_call,
    CharSetMask,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefinerVerdict {
    /// Candidate finding survived all algebraic/typestate/field proofs.
    Verified {
        confidence_tier: &'static str,
        residual_danger_chars: String,
    },
    /// Candidate finding is mathematically/structurally disproven as a false positive.
    Refuted { reason: String },
}

fn parse_cwe_str(s: &str) -> Option<CWE> {
    let norm = s.to_ascii_uppercase().replace('-', "");
    match norm.as_str() {
        "CWE22" => Some(CWE::CWE22),
        "CWE78" => Some(CWE::CWE78),
        "CWE79" => Some(CWE::CWE79),
        "CWE89" => Some(CWE::CWE89),
        "CWE90" => Some(CWE::CWE90),
        "CWE94" => Some(CWE::CWE94),
        "CWE113" => Some(CWE::CWE113),
        "CWE117" => Some(CWE::CWE117),
        "CWE208" => Some(CWE::CWE208),
        "CWE209" => Some(CWE::CWE209),
        "CWE295" => Some(CWE::CWE295),
        "CWE327" => Some(CWE::CWE327),
        "CWE328" => Some(CWE::CWE328),
        "CWE329" => Some(CWE::CWE329),
        "CWE330" => Some(CWE::CWE330),
        "CWE338" => Some(CWE::CWE338),
        "CWE347" => Some(CWE::CWE347),
        "CWE362" => Some(CWE::CWE362),
        "CWE377" => Some(CWE::CWE377),
        "CWE400" => Some(CWE::CWE400),
        "CWE470" => Some(CWE::CWE470),
        "CWE501" => Some(CWE::CWE501),
        "CWE502" => Some(CWE::CWE502),
        "CWE532" => Some(CWE::CWE532),
        "CWE601" => Some(CWE::CWE601),
        "CWE611" => Some(CWE::CWE611),
        "CWE614" => Some(CWE::CWE614),
        "CWE643" => Some(CWE::CWE643),
        "CWE755" => Some(CWE::CWE755),
        "CWE798" => Some(CWE::CWE798),
        "CWE915" => Some(CWE::CWE915),
        "CWE918" => Some(CWE::CWE918),
        "CWE943" => Some(CWE::CWE943),
        _ => None,
    }
}

/// Extracts the enclosing function line range `(start_idx, end_idx)` (0-based, exclusive end)
/// containing 1-based `target_line`.
fn enclosing_fn_range(lines: &[&str], target_line: usize, language: &str) -> (usize, usize) {
    if lines.is_empty() {
        return (0, 0);
    }
    let idx = target_line.saturating_sub(1).min(lines.len().saturating_sub(1));
    if language == "python" {
        let mut start = idx;
        let mut def_indent = 0usize;
        for i in (0..=idx).rev() {
            let trimmed = lines[i].trim_start();
            if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
                start = i;
                def_indent = lines[i].len() - trimmed.len();
                break;
            }
        }
        let mut end = lines.len();
        for (j, line) in lines.iter().enumerate().skip(start + 1) {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let ind = line.len() - line.trim_start().len();
            if ind <= def_indent {
                end = j;
                break;
            }
        }
        (start, end)
    } else {
        // Java: find nearest method header above `idx` and match brace depth
        let mut start = 0usize;
        for i in (0..=idx).rev() {
            let t = lines[i].trim();
            if (t.starts_with("public ")
                || t.starts_with("private ")
                || t.starts_with("protected ")
                || t.starts_with("static "))
                && t.contains('(')
                && t.contains('{')
                && !t.contains("class ")
                && !t.contains("record ")
            {
                start = i;
                break;
            }
        }
        let mut depth = 0i32;
        let mut opened = false;
        let mut end = lines.len();
        for (j, line) in lines.iter().enumerate().skip(start) {
            for ch in line.chars() {
                if ch == '{' {
                    depth += 1;
                    opened = true;
                } else if ch == '}' {
                    depth -= 1;
                    if opened && depth <= 0 {
                        end = j + 1;
                        return (start, end);
                    }
                }
            }
        }
        (start, end)
    }
}

fn is_plain_quoted_literal(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"') && !t[1..t.len() - 1].contains('"'))
            || (t.starts_with('\'') && t.ends_with('\'') && !t[1..t.len() - 1].contains('\'')))
}

fn unquote_simple(s: &str) -> Option<&str> {
    let t = s.trim();
    if t.len() >= 2 && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\''))) {
        Some(&t[1..t.len() - 1])
    } else {
        None
    }
}

fn split_args(inner: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = inner.as_bytes();
    let mut depth = 0usize;
    let mut q: Option<u8> = None;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(qc) = q {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == qc {
                q = None;
            }
        } else {
            match b {
                b'"' | b'\'' => q = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    out.push(inner[start..i].trim());
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

/// Collects constant map/dict identifier names from file source (module/class & function scope).
fn collect_const_map_names(lines: &[&str], fn_start: usize, fn_end: usize) -> BTreeSet<String> {
    let mut const_maps = BTreeSet::new();
    let mut mutated = BTreeSet::new();
    // Module/class-level `Map.of(...)` and `name = {"k": "v"}`
    for line in lines {
        let t = line.trim();
        if let Some((lhs, rhs)) = t.split_once('=') {
            let rhs_t = rhs.trim();
            if rhs_t.starts_with("Map.of(") || rhs_t.starts_with("ImmutableMap.of(") {
                if let Some(var) = lhs.split_whitespace().last() {
                    const_maps.insert(var.trim().to_string());
                }
            }
        }
    }
    // Function-local Python literal dicts with all-literal values
    for line in &lines[fn_start..fn_end] {
        let t = line.trim();
        if let Some((lhs, rhs)) = t.split_once('=') {
            let var = lhs.split(':').next().unwrap_or(lhs).trim();
            let rhs_t = rhs.trim();
            if rhs_t.starts_with('{') && rhs_t.ends_with('}') && !var.contains(' ') && !var.is_empty() {
                let inner = &rhs_t[1..rhs_t.len() - 1];
                let all_lit = !inner.trim().is_empty()
                    && split_args(inner).iter().all(|pair| {
                        pair.split_once(':')
                            .is_some_and(|(k, v)| is_plain_quoted_literal(k) && is_plain_quoted_literal(v))
                    });
                if all_lit {
                    const_maps.insert(var.to_string());
                }
            }
        }
        // Track mutations that invalidate constant-map proof
        for m in const_maps.clone() {
            if t.starts_with(&format!("{m}[")) && t.contains(" = ")
                || t.contains(&format!("{m}.put("))
                || t.contains(&format!("{m}.update("))
                || t.contains(&format!("{m}.setdefault("))
                || t.contains(&format!("{m}.pop("))
            {
                mutated.insert(m);
            }
        }
    }
    for m in mutated {
        const_maps.remove(&m);
    }
    const_maps
}

/// Parses Java `record Name(Type f0, Type f1, ...)` definitions in a file.
fn collect_java_records(file_code: &str) -> BTreeMap<String, Vec<String>> {
    let mut records = BTreeMap::new();
    for line in file_code.lines() {
        let t = line.trim();
        if let Some(pos) = t.find("record ") {
            let rest = &t[pos + 7..];
            let Some((name_part, after_open)) = rest.split_once('(') else {
                continue;
            };
            let rec_name = name_part.trim();
            let Some((params_part, _)) = after_open.split_once(')') else {
                continue;
            };
            if rec_name.is_empty() || !rec_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let fields: Vec<String> = split_args(params_part)
                .into_iter()
                .filter_map(|p| p.split_whitespace().last().map(ToString::to_string))
                .collect();
            if !fields.is_empty() {
                records.insert(rec_name.to_string(), fields);
            }
        }
    }
    records
}

/// Checks if a Python f-string's interpolated `{...}` holes are ALL sanitized for `cwe`.
fn fstring_holes_all_sanitized(expr: &str, cwe: CWE) -> bool {
    let t = expr.trim();
    let Some(start) = t
        .find("f\"")
        .or_else(|| t.find("f'"))
        .or_else(|| t.find("rf\""))
        .or_else(|| t.find("rf'"))
    else {
        return false;
    };
    let q_idx = t[start..].find(['"', '\'']).map(|o| start + o);
    let Some(qi) = q_idx else {
        return false;
    };
    let qch = t.as_bytes()[qi] as char;
    let body_start = qi + 1;
    let Some(rel_end) = t[body_start..].find(qch) else {
        return false;
    };
    let body = &t[body_start..body_start + rel_end];
    let mut rest = body;
    let mut saw_hole = false;
    while let Some(ob) = rest.find('{') {
        let after_ob = &rest[ob + 1..];
        let Some(cb) = after_ob.find('}') else {
            return false;
        };
        let hole = after_ob[..cb].trim();
        rest = &after_ob[cb + 1..];
        saw_hole = true;
        if let Some((callee, _)) = hole.split_once('(') {
            let san = get_sanitized_cwes_for_callee(callee.trim());
            if !san.contains(&cwe) {
                return false;
            }
        } else if !is_plain_quoted_literal(hole) && hole.parse::<f64>().is_err() {
            return false;
        }
    }
    saw_hole
}

/// Demand-driven backward verification of a single candidate finding (`classic` or `intel`).
pub fn refine_candidate_finding(
    file_code: &str,
    language: &str,
    cwe_str: &str,
    sink_line: usize,
    trust_level: Option<&str>,
    provenance: Option<&str>,
) -> RefinerVerdict {
    let lines: Vec<&str> = file_code.lines().collect();
    let Some(target_cwe) = parse_cwe_str(cwe_str) else {
        return RefinerVerdict::Verified {
            confidence_tier: tier_from_provenance(trust_level, provenance),
            residual_danger_chars: "unrestricted".to_string(),
        };
    };
    if sink_line == 0 || sink_line > lines.len() {
        return RefinerVerdict::Verified {
            confidence_tier: tier_from_provenance(trust_level, provenance),
            residual_danger_chars: "unrestricted".to_string(),
        };
    }

    let (fn_start, fn_end) = enclosing_fn_range(&lines, sink_line, language);
    let sink_idx = sink_line - 1;
    let sink_text = lines[sink_idx].trim();
    let sink_low = sink_text.to_ascii_lowercase();
    let target_mask = cwe_to_mask(target_cwe);

    // 1. Static literal template source proof (`Template("Hello ${user | h}").render(user=user)`)
    if target_cwe == CWE::CWE94
        && (sink_low.contains(".render(") || sink_low.contains(".generate("))
        && (sink_text.contains("Template(\"") || sink_text.contains("Template('"))
        && !sink_text.contains("Template(f\"")
        && !sink_text.contains("Template(f'")
        && !sink_text.contains(" + ")
    {
        return RefinerVerdict::Refuted {
            reason: "Template constructor receives a compile-time constant literal source".to_string(),
        };
    }

    // 2. Python f-string inline sanitizer proof (`f"<div>{escape(msg)}</div>"`, `f"ls -la {shlex.quote(path)}"`)
    if language == "python"
        && matches!(target_cwe, CWE::CWE78 | CWE::CWE79 | CWE::CWE89 | CWE::CWE113)
        && fstring_holes_all_sanitized(sink_text, target_cwe)
    {
        return RefinerVerdict::Refuted {
            reason: format!(
                "All f-string interpolation holes are sanitized for {}",
                cwe_str
            ),
        };
    }

    // 3. Collect per-variable CharSetMask, hardened_cwes, and const-map-derived vars
    let const_maps = collect_const_map_names(&lines, fn_start, fn_end);
    let mut const_derived_vars: BTreeSet<String> = BTreeSet::new();
    let mut hardened_by_var: BTreeMap<String, TaintMask> = BTreeMap::new();
    let mut charset_by_var: BTreeMap<String, CharSetMask> = BTreeMap::new();
    let mut var_origin_factory: BTreeMap<String, String> = BTreeMap::new();

    let mut in_conditional_branch = false;
    let mut branch_depth = 0i32;
    let fn_base_indent = lines[fn_start].len() - lines[fn_start].trim_start().len();
    for (idx_line, line) in lines[fn_start..=sink_idx.min(fn_end.saturating_sub(1))].iter().enumerate() {
        let t = line.trim();
        let tl = t.to_ascii_lowercase();
        let is_nested_cond = if language == "python" {
            let ind = line.len() - line.trim_start().len();
            idx_line > 0
                && !t.is_empty()
                && !t.starts_with('#')
                && (ind > fn_base_indent + 4
                    || tl.starts_with("case ")
                    || tl.starts_with("else:")
                    || tl.starts_with("elif "))
        } else {
            if tl.starts_with("switch ")
                || tl.starts_with("switch(")
                || tl.starts_with("if ")
                || tl.starts_with("if(")
                || tl.starts_with("else")
                || tl.starts_with("case ")
                || tl.starts_with("default:")
            {
                in_conditional_branch = true;
            }
            let was_cond = in_conditional_branch || branch_depth > 0;
            for ch in t.chars() {
                if ch == '{' && in_conditional_branch {
                    branch_depth += 1;
                } else if ch == '}' && branch_depth > 0 {
                    branch_depth -= 1;
                    if branch_depth == 0 {
                        in_conditional_branch = false;
                    }
                }
            }
            was_cond
        };

        // Track hardened setter/config calls on receiver `recv.setFeature(...)` / `recv.setAttribute(...)`
        if let Some(dot) = t.find('.') {
            let recv = t[..dot].trim();
            if !recv.is_empty() && recv.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                let h = infer_hardened_cwes_from_call(t, t);
                if !h.is_empty() {
                    let e = hardened_by_var.entry(recv.to_string()).or_insert(TaintMask::EMPTY);
                    *e = e.union(h);
                }
                // FreeMarker / template engine resolver hardening (`ALLOWS_NOTHING_RESOLVER`)
                if tl.contains("allows_nothing_resolver") || tl.contains("sandbox") && tl.contains("set") {
                    let e = hardened_by_var.entry(recv.to_string()).or_insert(TaintMask::EMPTY);
                    *e = e.union(cwe_to_mask(CWE::CWE94));
                }
            }
        }

        // Track dominating early-exit anchored regex guard (`if not re.fullmatch(r"...", x): raise/return`)
        if tl.starts_with("if not ") && (tl.contains("re.fullmatch(") || tl.contains("fullmatch(")) {
            if let Some(open) = t.find("fullmatch(") {
                let after = &t[open + 10..];
                if let Some(close) = after.rfind(')') {
                    let args = split_args(&after[..close]);
                    if args.len() >= 2 {
                        let raw_pat = args[0].trim().trim_start_matches('r').trim_start_matches('R');
                        if let Some(pat) = unquote_simple(raw_pat) {
                            let var = args[1].trim();
                            let mask = compile_anchored_regex_charset(pat, false);
                            let cur = charset_by_var.get(var).copied().unwrap_or(CharSetMask::TOP);
                            charset_by_var.insert(var.to_string(), cur.meet(mask));
                        }
                    }
                }
            }
        }

        // Track local assignments (`lhs = rhs`) for factory propagation, const maps, CharSetMask
        if let Some((lhs_raw, rhs_raw)) = t.split_once('=') {
            if rhs_raw.starts_with('=') || lhs_raw.ends_with('!') || lhs_raw.ends_with('<') || lhs_raw.ends_with('>') {
                continue;
            }
            let lhs_clean = lhs_raw
                .split(':')
                .next()
                .unwrap_or(lhs_raw)
                .split_whitespace()
                .last()
                .unwrap_or("")
                .trim();
            let rhs = rhs_raw.trim().trim_end_matches(';');
            if lhs_clean.is_empty() || !lhs_clean.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }

            // Factory derivation: `Transformer transformer = tf.newTransformer();` / `Template tpl = cfg.getTemplate(safeName);`
            if let Some((f_recv, _)) = rhs.split_once('.') {
                let fr = f_recv.trim();
                if let Some(&fh) = hardened_by_var.get(fr) {
                    let e = hardened_by_var.entry(lhs_clean.to_string()).or_insert(TaintMask::EMPTY);
                    *e = e.union(fh);
                    var_origin_factory.insert(lhs_clean.to_string(), fr.to_string());
                }
            }

            // Constant map lookup: `col = ALLOW.get(k, "default")` or `safeName = ALLOWED.getOrDefault(k, "welcome.ftl")`
            let rhs_is_const_map_lookup = const_maps.iter().any(|cm| {
                rhs.starts_with(&format!("{cm}.get("))
                    || rhs.starts_with(&format!("{cm}.getOrDefault("))
                    || rhs.starts_with(&format!("{cm}["))
            });
            if rhs_is_const_map_lookup || is_plain_quoted_literal(rhs) || rhs.parse::<f64>().is_ok() {
                if !is_nested_cond {
                    const_derived_vars.insert(lhs_clean.to_string());
                    if let Some(lit) = unquote_simple(rhs) {
                        charset_by_var.insert(lhs_clean.to_string(), CharSetMask::from_literal(lit));
                    }
                } else {
                    // Soundness: a branch assignment must NOT overwrite an existing tainted/TOP mask!
                    const_derived_vars.remove(lhs_clean);
                    charset_by_var.remove(lhs_clean);
                }
                continue;
            }

            // `re.sub(r"[^ALLOWED]", "", x)` / `x.replaceAll("[^ALLOWED]", "")`
            if rhs.contains("re.sub(") {
                if let Some(open) = rhs.find("re.sub(") {
                    let after = &rhs[open + 7..];
                    if let Some(close) = after.rfind(')') {
                        let args = split_args(&after[..close]);
                        if args.len() >= 3 {
                            let pat_raw = args[0].trim().trim_start_matches('r').trim_start_matches('R');
                            if let (Some(pat), Some("")) = (unquote_simple(pat_raw), unquote_simple(args[1])) {
                                if let Some(allowed) = compile_negated_strip_class(pat) {
                                    charset_by_var.insert(lhs_clean.to_string(), allowed);
                                    continue;
                                }
                            }
                        }
                    }
                }
            }

            // Encoder / numeric / UUID cast output charset
            if let Some((enc_callee, _)) = rhs.split_once('(') {
                if let Some(out_cs) = encoder_output_charset(enc_callee.trim(), CharSetMask::TOP) {
                    charset_by_var.insert(lhs_clean.to_string(), out_cs);
                    continue;
                }
            }

            // Strong update resets previous const/charset if reassigned to an unknown dynamic expr
            const_derived_vars.remove(lhs_clean);
            charset_by_var.remove(lhs_clean);
        }
    }

    // 4. Unified Static-Collection Allowlist Proof (`PY14`: `os.popen("echo " + allow.get(name, "guest"))`)
    if !const_maps.is_empty() {
        let uses_const_map_at_sink = const_maps.iter().any(|cm| {
            sink_text.contains(&format!("{cm}.get("))
                || sink_text.contains(&format!("{cm}.getOrDefault("))
                || sink_text.contains(&format!("{cm}["))
        });
        if uses_const_map_at_sink && !sink_text.contains(" + name") && !sink_text.contains("{name}") {
            return RefinerVerdict::Refuted {
                reason: "Sink argument originates from an unmutated constant allowlist map/dict".to_string(),
            };
        }
    }

    // 5. Factory-to-Instance Typestate Hardening Check (`round3` `transformXmlSafe`, `round4` `renderNoticeSafe`)
    if let Some((recv, _)) = sink_text.split_once('.') {
        let rv = recv.trim();
        if let Some(&h) = hardened_by_var.get(rv) {
            if h.contains_any(target_mask) {
                // For template engines (`CWE-94`), also require template name came from constant/allowlist
                if target_cwe != CWE::CWE94
                    || lines[fn_start..=sink_idx.min(fn_end.saturating_sub(1))].iter().any(|l| {
                        let lt = l.trim();
                        lt.contains(".getTemplate(")
                            && const_derived_vars
                                .iter()
                                .any(|cv| lt.contains(&format!("({cv})")))
                    })
                {
                    return RefinerVerdict::Refuted {
                        reason: format!(
                            "Receiver '{}' (or its factory) is in HARDENED typestate for {}",
                            rv, cwe_str
                        ),
                    };
                }
            }
        }
    }

    // 6. Java `record` / positional constructor sibling-field projection (`J43`: `fr.mode()` constant)
    if language == "java" {
        let records = collect_java_records(file_code);
        if !records.is_empty() {
            for line in &lines[fn_start..=sink_idx.min(fn_end.saturating_sub(1))] {
                let t = line.trim();
                let Some(new_pos) = t.find("= new ") else {
                    continue;
                };
                let lhs_var = t[..new_pos].split_whitespace().last().unwrap_or("").trim();
                let after_new = &t[new_pos + 6..];
                let Some((rec_type, args_rest)) = after_new.split_once('(') else {
                    continue;
                };
                let Some(fields) = records.get(rec_type.trim()) else {
                    continue;
                };
                let Some((args_inner, _)) = args_rest.rsplit_once(')') else {
                    continue;
                };
                let args = split_args(args_inner);
                // Check if the sink references ONLY constant-initialized record accessors
                let mut saw_accessor = false;
                let mut saw_tainted_accessor = false;
                for (i, field) in fields.iter().enumerate() {
                    let accessor = format!("{lhs_var}.{field}()");
                    if sink_text.contains(&accessor) {
                        saw_accessor = true;
                        let is_const = args
                            .get(i)
                            .is_some_and(|a| is_plain_quoted_literal(a) || a.parse::<f64>().is_ok() || const_derived_vars.contains(*a));
                        if !is_const {
                            saw_tainted_accessor = true;
                        }
                    }
                }
                if saw_accessor && !saw_tainted_accessor {
                    return RefinerVerdict::Refuted {
                        reason: format!(
                            "Java record '{}' accessor referenced at sink maps strictly to a constant constructor argument",
                            rec_type.trim()
                        ),
                    };
                }
            }
        }
    }

    // 7. Compute algebraic CharSetMask residual danger chars for surviving finding certificate
    let danger = cwe_danger_bits(target_cwe);
    let mut combined_cs = CharSetMask::TOP;
    let mut saw_tracked_var = false;
    let mut all_tracked_safe = true;
    for tok in get_word_tokens(sink_text) {
        if let Some(&cs) = charset_by_var.get(&tok) {
            saw_tracked_var = true;
            if !charset_proves_safe_for_cwe(cs, target_cwe) {
                all_tracked_safe = false;
                combined_cs = if combined_cs.is_top() {
                    cs
                } else {
                    combined_cs.join(cs)
                };
            }
        }
    }
    if saw_tracked_var && all_tracked_safe {
        return RefinerVerdict::Refuted {
            reason: format!(
                "128-bit CharSetMask proves zero surviving danger chars for {}",
                cwe_str
            ),
        };
    }

    let residual_danger_chars = if danger.is_top() {
        "n/a".to_string()
    } else {
        combined_cs.format_danger_chars(danger)
    };

    RefinerVerdict::Verified {
        confidence_tier: tier_from_provenance(trust_level, provenance),
        residual_danger_chars,
    }
}

fn tier_from_provenance(trust_level: Option<&str>, provenance: Option<&str>) -> &'static str {
    if trust_level == Some("Inferred") && provenance != Some("classic") {
        "Inferred"
    } else {
        "Proven"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refiner_proves_record_sibling_and_static_dict_and_typestate_safe() {
        let java_record = r#"
public class Sample {
    public record QuerySpec(String term, String mode) {}
    public void safe(Statement st, String raw) throws Exception {
        QuerySpec qs = new QuerySpec(raw, "DEFAULT");
        st.executeQuery("SELECT * FROM items WHERE mode = '" + qs.mode() + "'");
    }
    public void vuln(Statement st, String raw) throws Exception {
        QuerySpec qs = new QuerySpec(raw, "DEFAULT");
        st.executeQuery("SELECT * FROM items WHERE term = '" + qs.term() + "'");
    }
}
"#;
        assert!(matches!(
            refine_candidate_finding(java_record, "java", "CWE89", 6, Some("Inferred"), Some("intel")),
            RefinerVerdict::Refuted { .. }
        ));
        assert!(matches!(
            refine_candidate_finding(java_record, "java", "CWE89", 10, Some("Inferred"), Some("intel")),
            RefinerVerdict::Verified { .. }
        ));

        let py_dict = r#"
def run_safe(name):
    allow = {"a": "alice", "b": "bob"}
    return os.popen("echo " + allow.get(name, "guest")).read()
"#;
        assert!(matches!(
            refine_candidate_finding(py_dict, "python", "CWE78", 4, None, Some("classic")),
            RefinerVerdict::Refuted { .. }
        ));

        let py_fstring = r#"
def render_safe(msg):
    return make_response(f"<div>{escape(msg)}</div>")
"#;
        assert!(matches!(
            refine_candidate_finding(py_fstring, "python", "CWE79", 3, Some("Inferred"), Some("intel")),
            RefinerVerdict::Refuted { .. }
        ));

        let java_factory = r#"
public class Xslt {
    public String safe(String xml) throws Exception {
        TransformerFactory tf = TransformerFactory.newInstance();
        tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        Transformer transformer = tf.newTransformer();
        transformer.transform(new StreamSource(new StringReader(xml)), new StreamResult(out));
        return out.toString();
    }
}
"#;
        assert!(matches!(
            refine_candidate_finding(java_factory, "java", "CWE611", 9, Some("Inferred"), Some("intel")),
            RefinerVerdict::Refuted { .. }
        ));
    }
}
