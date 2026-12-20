mod sarif;

use cfg::CfgBuilder;
use features::FeatureExtractor;
use normalizer::{NormalizedKind, NormalizedNode, Normalizer};
use parser::UnifiedParser;
use rules::{evaluate_rules_recursive, Finding, PathEntry, RuleEngine, SuppressionInfo};
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use symbols::SymbolTable;
use taint::TaintEngine;

// ─── Output format enum ────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

// ─── Legacy extract mode output ───────────────────────────────────────────────

#[derive(Serialize)]
struct ExtractOutput {
    features: Vec<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    findings: Option<Vec<Finding>>,
}

// ─── Scanner output structs ────────────────────────────────────────────────────

#[derive(Serialize)]
struct ScanReport {
    scan_version: &'static str,
    scanned_files: usize,
    total_findings: usize,
    supported_cwes: Vec<&'static str>,
    findings: Vec<Finding>,
}

// ─── Core analysis ─────────────────────────────────────────────────────────────

fn detect_language(code: &str, ext: &str) -> &'static str {
    if ext == "java" {
        return "java";
    }
    if ext == "py" {
        return "python";
    }
    // Fallback to content heuristics
    if code.contains("public class ")
        || code.contains("import java.")
        || code.contains("package ")
        || (code.contains(";\n") || code.contains(";\r\n"))
    {
        "java"
    } else {
        "python"
    }
}

fn check_suppression(lines: &[&str], line_num: usize, cwe: &str) -> Option<String> {
    if line_num == 0 || line_num > lines.len() {
        return None;
    }

    let normalized_cwe = cwe.to_uppercase().replace(['-', ' '], "");

    // Check same line and preceding line (line_num is 1-indexed)
    let lines_to_check = if line_num > 1 {
        vec![
            (line_num, lines[line_num - 1]),
            (line_num - 1, lines[line_num - 2]),
        ]
    } else {
        vec![(line_num, lines[line_num - 1])]
    };

    for (_, line) in lines_to_check {
        let trimmed = line.trim();
        if let Some(comment_idx) = trimmed.find("//").or_else(|| trimmed.find('#')) {
            let comment_text = &trimmed[comment_idx..];
            if comment_text.contains("taintflow-ignore") {
                let comment_upper = comment_text
                    .to_uppercase()
                    .replace(['-', ' '], "");
                // If comment doesn't contain "CWE" at all, ignore globally
                if !comment_upper.contains("CWE") {
                    return Some(comment_text.trim().to_string());
                }
                // Check if comment contains specific normalized CWE
                if comment_upper.contains(&normalized_cwe) {
                    return Some(comment_text.trim().to_string());
                }
            }
        }
    }
    None
}

fn is_source_expression(node: &NormalizedNode) -> bool {
    let raw_lower = node.raw.to_lowercase();
    let sources = [
        "getparameter",
        "getheader",
        "getcookies",
        "getquerystring",
        "getinputstream",
        "getreader",
        "readline",
        "nextline",
        "request.args",
        "request.form",
        "request.json",
        "request.cookies",
        "request.headers",
        "request.files",
        "request.data",
        "request.values",
        "input(",
    ];
    sources.iter().any(|&s| raw_lower.contains(s))
}

fn collect_identifiers(node: &NormalizedNode, vars: &mut Vec<String>) {
    match &node.kind {
        NormalizedKind::Identifier(name) => {
            if !vars.contains(name) {
                vars.push(name.clone());
            }
        }
        NormalizedKind::Block(children)
        | NormalizedKind::Concat { parts: children }
        | NormalizedKind::FunctionDefinition { body: children, .. } => {
            for child in children {
                collect_identifiers(child, vars);
            }
        }
        NormalizedKind::Assignment { lhs, rhs } => {
            collect_identifiers(lhs, vars);
            collect_identifiers(rhs, vars);
        }
        NormalizedKind::Call {
            callee, arguments, ..
        } => {
            if let Some(base) = callee.split('.').next() {
                if !vars.contains(&base.to_string()) {
                    vars.push(base.to_string());
                }
            }
            for arg in arguments {
                collect_identifiers(arg, vars);
            }
        }
        NormalizedKind::If {
            condition,
            consequent,
            alternate,
        } => {
            collect_identifiers(condition, vars);
            collect_identifiers(consequent, vars);
            if let Some(alt) = alternate {
                collect_identifiers(alt, vars);
            }
        }
        NormalizedKind::Return(expr) => {
            collect_identifiers(expr, vars);
        }
        NormalizedKind::For {
            init,
            condition,
            update,
            body,
        } => {
            if let Some(i) = init {
                collect_identifiers(i, vars);
            }
            if let Some(c) = condition {
                collect_identifiers(c, vars);
            }
            if let Some(u) = update {
                collect_identifiers(u, vars);
            }
            collect_identifiers(body, vars);
        }
        NormalizedKind::While { condition, body } => {
            collect_identifiers(condition, vars);
            collect_identifiers(body, vars);
        }
        NormalizedKind::DoWhile { body, condition } => {
            collect_identifiers(body, vars);
            collect_identifiers(condition, vars);
        }
        NormalizedKind::Try {
            body,
            catch_clauses,
            finally_clause,
        } => {
            collect_identifiers(body, vars);
            for catch in catch_clauses {
                collect_identifiers(catch, vars);
            }
            if let Some(finally) = finally_clause {
                collect_identifiers(finally, vars);
            }
        }
        _ => {}
    }
}

fn collect_assignments_before<'a>(
    node: &'a NormalizedNode,
    target_var: &str,
    before_line: usize,
    assignments: &mut Vec<&'a NormalizedNode>,
) {
    if node.span.start_line >= before_line {
        return;
    }

    match &node.kind {
        NormalizedKind::Assignment { lhs, .. } => {
            let lhs_name = match &lhs.kind {
                NormalizedKind::Identifier(name) => name.clone(),
                _ => lhs.raw.clone(),
            };
            if lhs_name == target_var || lhs_name.contains(target_var) {
                assignments.push(node);
            }
        }
        NormalizedKind::Block(children)
        | NormalizedKind::Concat { parts: children }
        | NormalizedKind::FunctionDefinition { body: children, .. } => {
            for child in children {
                collect_assignments_before(child, target_var, before_line, assignments);
            }
        }
        NormalizedKind::If {
            condition,
            consequent,
            alternate,
        } => {
            collect_assignments_before(condition, target_var, before_line, assignments);
            collect_assignments_before(consequent, target_var, before_line, assignments);
            if let Some(alt) = alternate {
                collect_assignments_before(alt, target_var, before_line, assignments);
            }
        }
        NormalizedKind::For {
            init,
            condition,
            update,
            body,
        } => {
            if let Some(i) = init {
                collect_assignments_before(i, target_var, before_line, assignments);
            }
            if let Some(c) = condition {
                collect_assignments_before(c, target_var, before_line, assignments);
            }
            if let Some(u) = update {
                collect_assignments_before(u, target_var, before_line, assignments);
            }
            collect_assignments_before(body, target_var, before_line, assignments);
        }
        NormalizedKind::While { condition, body } => {
            collect_assignments_before(condition, target_var, before_line, assignments);
            collect_assignments_before(body, target_var, before_line, assignments);
        }
        NormalizedKind::DoWhile { body, condition } => {
            collect_assignments_before(body, target_var, before_line, assignments);
            collect_assignments_before(condition, target_var, before_line, assignments);
        }
        NormalizedKind::Try {
            body,
            catch_clauses,
            finally_clause,
        } => {
            collect_assignments_before(body, target_var, before_line, assignments);
            for catch in catch_clauses {
                collect_assignments_before(catch, target_var, before_line, assignments);
            }
            if let Some(finally) = finally_clause {
                collect_assignments_before(finally, target_var, before_line, assignments);
            }
        }
        _ => {}
    }
}

fn collect_function_params<'a>(
    node: &'a NormalizedNode,
    target_var: &str,
    before_line: usize,
    params: &mut Vec<&'a NormalizedNode>,
) {
    if node.span.start_line >= before_line {
        return;
    }
    match &node.kind {
        NormalizedKind::FunctionDefinition {
            params: param_names,
            ..
        } => {
            if param_names
                .iter()
                .any(|p| p == target_var || p.to_lowercase().contains(target_var))
            {
                params.push(node);
            }
        }
        NormalizedKind::Block(children) | NormalizedKind::Concat { parts: children } => {
            for child in children {
                collect_function_params(child, target_var, before_line, params);
            }
        }
        _ => {}
    }
}

fn trace_backwards(
    node: &NormalizedNode,
    target_var: &str,
    before_line: usize,
    visited: &mut HashSet<String>,
    path: &mut Vec<(String, usize, String)>,
    file_path: &str,
) -> bool {
    if visited.contains(target_var) {
        return false;
    }
    visited.insert(target_var.to_string());

    let mut assignments = Vec::new();
    collect_assignments_before(node, target_var, before_line, &mut assignments);
    assignments.sort_by_key(|a| std::cmp::Reverse(a.span.start_line));

    if let Some(assign) = assignments.first() {
        if let NormalizedKind::Assignment { lhs, rhs } = &assign.kind {
            let line = assign.span.start_line;
            if is_source_expression(rhs) {
                path.push((
                    file_path.to_string(),
                    line,
                    format!("Source: Taint enters via '{}'", rhs.raw),
                ));
                return true;
            }

            let mut rhs_vars = Vec::new();
            collect_identifiers(rhs, &mut rhs_vars);

            for var in rhs_vars {
                let mut sub_path = Vec::new();
                if trace_backwards(node, &var, line, visited, &mut sub_path, file_path) {
                    path.extend(sub_path);
                    path.push((
                        file_path.to_string(),
                        line,
                        format!("Propagated taint from '{}' to '{}'", rhs.raw, lhs.raw),
                    ));
                    return true;
                }
            }
        }
    }

    let mut params = Vec::new();
    collect_function_params(node, target_var, before_line, &mut params);
    if let Some(param_node) = params.first() {
        path.push((
            file_path.to_string(),
            param_node.span.start_line,
            format!(
                "Source: Taint enters via function parameter '{}'",
                target_var
            ),
        ));
        return true;
    }

    false
}

fn analyse_code_with_registry(
    code: &str,
    file_path: &str,
    language: &str,
    registry: Option<std::sync::Arc<taint::models::ActiveModelRegistry>>,
    summary_registry: Option<std::sync::Arc<taint::summary::ProjectSummaryRegistry>>,
) -> Vec<Finding> {
    match UnifiedParser::parse(code, language) {
        Ok(ast) => {
            let mut norm = Normalizer::new();
            let normalized = norm.normalize(&ast, language);
            analyse_code_with_parsed(
                code,
                file_path,
                language,
                &normalized,
                registry,
                summary_registry,
            )
        }
        Err(_) => Vec::new(),
    }
}

fn analyse_code_with_parsed(
    code: &str,
    file_path: &str,
    language: &str,
    normalized: &NormalizedNode,
    registry: Option<std::sync::Arc<taint::models::ActiveModelRegistry>>,
    summary_registry: Option<std::sync::Arc<taint::summary::ProjectSummaryRegistry>>,
) -> Vec<Finding> {
    {
        {
            // 1. Taint analysis
            let mut taint_engine = TaintEngine::new(10, 5, 200);
            taint_engine.file_path = Some(file_path.to_string());
            taint_engine.language = Some(language.to_string());
            if let Some(ref reg) = registry {
                taint_engine.model_registry = Some(reg.clone());
            }
            if let Some(ref sreg) = summary_registry {
                taint_engine.summary_registry = Some(sreg.clone());
            }
            // Build CHA table from source text before propagation
            taint_engine.build_cha_from_code(code);
            taint_engine.propagate_node(normalized);

            // 2. Rule evaluation
            let mut rule_engine = RuleEngine::new();
            rule_engine.language = Some(language.to_string());
            if let Some(ref reg) = registry {
                rule_engine.model_registry = Some(reg.clone());
            }
            if let Some(ref sreg) = summary_registry {
                rule_engine.summary_registry = Some(sreg.clone());
            }
            evaluate_rules_recursive(&mut rule_engine, file_path, normalized, &taint_engine);
            let mut findings = rule_engine.get_findings();

            // 3. Post-process to resolve propagation paths and check suppressions
            let lines: Vec<&str> = code.lines().collect();
            for f in &mut findings {
                // Try to parse out the tainted variable/expression name from the finding description
                let mut target_var = String::new();
                if let Some(start_quote) = f.description.find('\'') {
                    if let Some(end_quote) = f.description[start_quote + 1..].find('\'') {
                        target_var =
                            f.description[start_quote + 1..start_quote + 1 + end_quote].to_string();
                    }
                }

                let mut path = Vec::new();
                let mut visited = HashSet::new();
                if !target_var.is_empty()
                    && trace_backwards(
                        normalized,
                        &target_var,
                        f.line_number,
                        &mut visited,
                        &mut path,
                        file_path,
                    )
                {
                    path.push((
                        file_path.to_string(),
                        f.line_number,
                        format!("Sink: Tainted value reaches sink: {}", f.description),
                    ));
                    f.code_flow_path = Some(
                        path.into_iter()
                            .map(|(fp, ln, msg)| PathEntry {
                                file_path: fp,
                                line_number: ln,
                                message: msg,
                            })
                            .collect(),
                    );
                } else {
                    // Fallback: scan backwards from the sink line for the nearest actual source expression
                    // inside the enclosing function (avoiding route decorators or method signatures).
                    let mut src_line = 1;
                    let mut found_specific = false;
                    let sink_idx = f.line_number.saturating_sub(1).min(lines.len().saturating_sub(1));
                    for idx in (0..=sink_idx).rev() {
                        let l_low = lines[idx].to_ascii_lowercase();
                        let t = l_low.trim_start();
                        if t.starts_with('@') || t.starts_with("//") || t.starts_with('#') {
                            continue;
                        }
                        if l_low.contains("getparameter(")
                            || l_low.contains("getheader(")
                            || l_low.contains("getheaders(")
                            || l_low.contains("getcookies(")
                            || l_low.contains("getquerystring(")
                            || l_low.contains("request.args")
                            || l_low.contains("request.form")
                            || l_low.contains("request.values")
                            || l_low.contains("request.json")
                            || l_low.contains("request.get_json")
                            || l_low.contains("request.get_data")
                            || l_low.contains("request.files")
                            || l_low.contains("request.headers")
                            || l_low.contains("request.cookies")
                            || l_low.contains("input(")
                        {
                            src_line = idx + 1;
                            found_specific = true;
                            break;
                        }
                        // Stop at enclosing function header so we don't jump into an unrelated handler above.
                        if idx < sink_idx
                            && (t.starts_with("def ")
                                || t.starts_with("async def ")
                                || t.starts_with("public ")
                                || t.starts_with("private ")
                                || t.starts_with("protected "))
                            && t.contains('(')
                        {
                            src_line = idx + 1;
                            break;
                        }
                    }
                    if !found_specific && src_line == 1 {
                        for (idx, line) in lines.iter().enumerate() {
                            let l_low = line.to_ascii_lowercase();
                            if l_low.contains("getparameter(")
                                || l_low.contains("request.")
                                || l_low.contains("input(")
                            {
                                src_line = idx + 1;
                                break;
                            }
                        }
                    }
                    f.code_flow_path = Some(vec![
                        PathEntry {
                            file_path: file_path.to_string(),
                            line_number: src_line,
                            message: "Source: Taint input entrypoint".to_string(),
                        },
                        PathEntry {
                            file_path: file_path.to_string(),
                            line_number: f.line_number,
                            message: format!("Sink: Tainted value reaches sink: {}", f.description),
                        },
                    ]);
                }

                // Check for inline suppression on this finding
                if let Some(justification) = check_suppression(&lines, f.line_number, &f.cwe) {
                    f.suppression = Some(SuppressionInfo {
                        kind: "inSource".to_string(),
                        status: "accepted".to_string(),
                        justification,
                    });
                }
            }

            findings
        }
    }
}

fn populate_symbols(table: &mut SymbolTable, node: &NormalizedNode) {
    match &node.kind {
        NormalizedKind::Assignment { lhs, rhs } => {
            let name = &lhs.raw;
            let kind = if name.contains("self.") || name.contains("this.") {
                symbols::SymbolKind::Field
            } else {
                symbols::SymbolKind::Variable
            };
            table.insert(name, kind, None);
            populate_symbols(table, rhs);
        }
        NormalizedKind::TypeDeclaration {
            name,
            declared_type,
        } => {
            table.insert(
                name,
                symbols::SymbolKind::Variable,
                Some(declared_type.clone()),
            );
        }
        NormalizedKind::Import {
            class_name,
            full_path,
        } => {
            table.insert_import(class_name, full_path);
        }
        NormalizedKind::Call { arguments, .. } => {
            for arg in arguments {
                populate_symbols(table, arg);
            }
        }
        NormalizedKind::If {
            condition,
            consequent,
            alternate,
        } => {
            populate_symbols(table, condition);
            populate_symbols(table, consequent);
            if let Some(alt) = alternate {
                populate_symbols(table, alt);
            }
        }
        NormalizedKind::Concat { parts } => {
            for part in parts {
                populate_symbols(table, part);
            }
        }
        NormalizedKind::Block(children) => {
            table.enter_scope(symbols::ScopeKind::Block);
            for child in children {
                populate_symbols(table, child);
            }
            let _ = table.exit_scope();
        }
        NormalizedKind::FunctionDefinition { body, .. } => {
            table.enter_scope(symbols::ScopeKind::Block);
            for child in body {
                populate_symbols(table, child);
            }
            let _ = table.exit_scope();
        }
        NormalizedKind::Return(expr) => {
            populate_symbols(table, expr);
        }
        NormalizedKind::For {
            init,
            condition,
            update,
            body,
        } => {
            table.enter_scope(symbols::ScopeKind::Block);
            if let Some(i) = init {
                populate_symbols(table, i);
            }
            if let Some(c) = condition {
                populate_symbols(table, c);
            }
            if let Some(u) = update {
                populate_symbols(table, u);
            }
            populate_symbols(table, body);
            let _ = table.exit_scope();
        }
        NormalizedKind::While { condition, body } => {
            table.enter_scope(symbols::ScopeKind::Block);
            populate_symbols(table, condition);
            populate_symbols(table, body);
            let _ = table.exit_scope();
        }
        NormalizedKind::DoWhile { body, condition } => {
            table.enter_scope(symbols::ScopeKind::Block);
            populate_symbols(table, body);
            populate_symbols(table, condition);
            let _ = table.exit_scope();
        }
        NormalizedKind::Try {
            body,
            catch_clauses,
            finally_clause,
        } => {
            table.enter_scope(symbols::ScopeKind::Block);
            populate_symbols(table, body);
            let _ = table.exit_scope();
            for catch in catch_clauses {
                populate_symbols(table, catch);
            }
            if let Some(finally) = finally_clause {
                table.enter_scope(symbols::ScopeKind::Block);
                populate_symbols(table, finally);
                let _ = table.exit_scope();
            }
        }
        NormalizedKind::Catch { parameter, body } => {
            table.enter_scope(symbols::ScopeKind::Block);
            if let Some(p) = parameter {
                table.insert(p, symbols::SymbolKind::Variable, None);
            }
            populate_symbols(table, body);
            let _ = table.exit_scope();
        }
        _ => {}
    }
}

// ─── File walker ──────────────────────────────────────────────────────────────

fn collect_files(path: &Path, ignore_dirs: &HashSet<String>, scan_tests: bool) -> Vec<PathBuf> {
    let mut result = Vec::new();
    if path.is_file() {
        if is_supported_file(path) {
            result.push(path.to_path_buf());
        }
        return result;
    }
    if path.is_dir() {
        let dir_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        if ignore_dirs.contains(&dir_name) || dir_name.starts_with('.') {
            return result;
        }
        let dir_name_lower = dir_name.to_lowercase();
        if !scan_tests && (dir_name_lower == "test" || dir_name_lower == "tests") {
            return result;
        }
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let child = entry.path();
                let mut sub = collect_files(&child, ignore_dirs, scan_tests);
                result.append(&mut sub);
            }
        }
    }
    result
}

fn is_supported_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("py") | Some("java")
    )
}

fn check_taintignore(base: &Path) -> HashSet<String> {
    let mut ignored = HashSet::new();
    // Default ignore dirs
    for d in &[
        "target",
        "node_modules",
        ".git",
        "__pycache__",
        "venv",
        ".venv",
        "dist",
        "build",
    ] {
        ignored.insert(d.to_string());
    }
    let ignore_file = base.join(".taintignore");
    if let Ok(content) = fs::read_to_string(&ignore_file) {
        for line in content.lines() {
            let l = line.trim();
            if !l.is_empty() && !l.starts_with('#') {
                ignored.insert(l.to_string());
            }
        }
    }
    ignored
}

// ─── Severity filter ──────────────────────────────────────────────────────────

fn severity_level(s: &str) -> u8 {
    match s.to_uppercase().as_str() {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

// ─── Reporting ────────────────────────────────────────────────────────────────

fn print_text_report(findings: &[Finding], scanned: usize) {
    println!("╔═══════════════════════════════════════════════════════╗");
    println!("║              TaintFlow V1.0 Scan Report               ║");
    println!("╚═══════════════════════════════════════════════════════╝");
    println!();

    let active_findings: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.suppression.is_none())
        .collect();
    let suppressed_count = findings.len() - active_findings.len();

    println!("  Files scanned : {}", scanned);
    println!("  Active findings: {}", active_findings.len());
    if suppressed_count > 0 {
        println!("  Suppressed findings (ignored): {}", suppressed_count);
    }
    println!();

    if active_findings.is_empty() {
        println!("  ✅  No active findings detected.");
        return;
    }
    for (i, f) in active_findings.iter().enumerate() {
        let sev_icon = match f.severity.as_str() {
            "CRITICAL" => "🔴",
            "HIGH" => "🟠",
            "MEDIUM" => "🟡",
            _ => "🔵",
        };
        println!(
            "  [{:>3}] {} [{:<8}] {} - {}:{}",
            i + 1,
            sev_icon,
            f.cwe,
            f.title,
            f.file_path,
            f.line_number
        );
        println!("         {}", f.description);

        // Print the code flow path if present
        if let Some(path) = &f.code_flow_path {
            println!("         Trace Path:");
            for (step, entry) in path.iter().enumerate() {
                println!(
                    "           {:>2}. {}:{} - {}",
                    step + 1,
                    entry.file_path,
                    entry.line_number,
                    entry.message
                );
            }
        }
        println!();
    }
}

// ─── Main ──────────────────────────────────────────────────────────────────────

fn main() {
    let args: Vec<String> = std::env::args().collect();

    // Legacy extract mode (stdin → JSON features) — keeps existing Python integration working
    if args.len() >= 2 && args[1] == "--extract" {
        run_extract_mode();
        return;
    }

    // Cache management subcommand: taintflow-cli cache compact [--cache-dir <path>]
    if args.len() >= 2 && args[1] == "cache" {
        if args.len() == 2 || args[2..].iter().any(|a| a == "--help" || a == "-h") {
            print_cache_usage();
            return;
        }
        if args[2] == "compact" {
            run_cache_compact_mode(&args[3..]);
            return;
        }
    }

    // Persistent incremental JSON-RPC/NDJSON daemon over stdin/stdout
    if args.len() >= 2 && args[1] == "daemon" {
        if args[2..].iter().any(|a| a == "--help" || a == "-h") {
            print_daemon_usage();
            return;
        }
        run_daemon_mode(&args[2..]);
        return;
    }

    // Knowledge-gap ledger subcommand: taintflow-cli gaps <path>
    if args.len() >= 2 && args[1] == "gaps" {
        if args.len() == 2 || args[2..].iter().any(|a| a == "--help" || a == "-h") {
            print_gaps_usage();
            return;
        }
        run_gaps_mode(&args[2..]);
        return;
    }

    // Scanner mode: taintflow-cli scan <path> [--format text|json|sarif] [--severity HIGH] [--output file]
    if args.len() >= 3 && args[1] == "scan" {
        let scan_path = PathBuf::from(&args[2]);
        let mut format = OutputFormat::Text;
        let mut min_severity: u8 = 0;
        let mut output_file: Option<String> = None;
        let mut scan_tests = false;
        let mut models_dir: Option<PathBuf> = None;
        let mut draft_models_out: Option<PathBuf> = None;
        let mut export_inferred_out: Option<PathBuf> = None;
        let mut proof_certs: std::collections::BTreeMap<
            tf_intel::FindingKey,
            tf_intel::ProofCertificate,
        > = std::collections::BTreeMap::new();
        let mut baseline_in: Option<PathBuf> = None;
        let mut baseline_out: Option<PathBuf> = None;
        let mut fail_on: Option<String> = None;
        let mut intel_cfg = tf_intel::IntelConfig::default();

        let mut i = 3;
        while i < args.len() {
            let arg = args[i].as_str();
            match arg {
                "--format" => {
                    if let Some(f) = args.get(i + 1) {
                        format = match f.as_str() {
                            "json" => OutputFormat::Json,
                            "sarif" => OutputFormat::Sarif,
                            _ => OutputFormat::Text,
                        };
                        i += 1;
                    }
                }
                "--severity" => {
                    if let Some(s) = args.get(i + 1) {
                        min_severity = severity_level(s);
                        i += 1;
                    }
                }
                "--output" => {
                    output_file = args.get(i + 1).cloned();
                    i += 1;
                }
                "--models-dir" => {
                    if let Some(m) = args.get(i + 1) {
                        models_dir = Some(PathBuf::from(m));
                        i += 1;
                    }
                }
                "--models" => {
                    if let Some(m) = args.get(i + 1) {
                        intel_cfg.model_pack_paths.push(PathBuf::from(m));
                        i += 1;
                    }
                }
                "--dep-path" => {
                    if let Some(d) = args.get(i + 1) {
                        intel_cfg.dep_paths.push(PathBuf::from(d));
                        i += 1;
                    }
                }
                "--no-dep-summary" => {
                    intel_cfg.enable_dep_summary = false;
                }
                "--no-infer" => {
                    intel_cfg.enable_semantic_infer = false;
                }
                "--no-global-atlas" => {
                    intel_cfg.enable_global_atlas = false;
                }
                "--atlas-path" => {
                    if let Some(p) = args.get(i + 1) {
                        intel_cfg.atlas_path = Some(PathBuf::from(p));
                        i += 1;
                    }
                }
                "--export-inferred" => {
                    if let Some(out) = args.get(i + 1) {
                        export_inferred_out = Some(PathBuf::from(out));
                        i += 1;
                    }
                }
                "--draft-models" => {
                    if let Some(out) = args.get(i + 1) {
                        draft_models_out = Some(PathBuf::from(out));
                        i += 1;
                    }
                }
                "--baseline" => {
                    if let Some(p) = args.get(i + 1) {
                        baseline_in = Some(PathBuf::from(p));
                        i += 1;
                    }
                }
                "--write-baseline" => {
                    if let Some(p) = args.get(i + 1) {
                        baseline_out = Some(PathBuf::from(p));
                        i += 1;
                    }
                }
                "--fail-on" => {
                    if let Some(s) = args.get(i + 1) {
                        fail_on = Some(s.clone());
                        i += 1;
                    }
                }
                "--scan-tests" => {
                    scan_tests = true;
                }
                "--intel" => {
                    if let Some(m) = args.get(i + 1) {
                        if let Some(mode) = tf_intel::IntelMode::parse(m) {
                            intel_cfg.mode = mode;
                        } else {
                            eprintln!(
                                "Invalid --intel value '{}'. Supported values: on, shadow (--intel=off has been removed; Intel is always-on by default).",
                                m
                            );
                            std::process::exit(1);
                        }
                        i += 1;
                    }
                }
                "--cache-dir" => {
                    if let Some(d) = args.get(i + 1) {
                        intel_cfg.cache_dir = Some(PathBuf::from(d));
                        i += 1;
                    }
                }
                "--no-cache" => {
                    intel_cfg.no_cache = true;
                }
                "--cache-audit" => {
                    if let Some(r) = args.get(i + 1) {
                        if let Ok(rate) = r.parse::<f64>() {
                            intel_cfg.cache_audit_rate = rate.clamp(0.0, 1.0);
                        }
                        i += 1;
                    }
                }
                "--mutation-mode" => {
                    if let Some(mm) = args.get(i + 1) {
                        intel_cfg.mutation_mode = match mm.to_ascii_lowercase().as_str() {
                            "aliased" => tf_summary::MutationMode::Aliased,
                            _ => tf_summary::MutationMode::Receiver,
                        };
                        i += 1;
                    }
                }
                "--tier1-budget" => {
                    if let Some(b) = args.get(i + 1) {
                        if let Ok(budget) = b.parse::<usize>() {
                            intel_cfg.tier1_budget = budget;
                        }
                        i += 1;
                    }
                }
                "--stats" => {
                    intel_cfg.emit_stats = true;
                }
                _ => {
                    if let Some(val) = arg.strip_prefix("--intel=") {
                        if let Some(mode) = tf_intel::IntelMode::parse(val) {
                            intel_cfg.mode = mode;
                        } else {
                            eprintln!(
                                "Invalid --intel value '{}'. Supported values: on, shadow (--intel=off has been removed; Intel is always-on by default).",
                                val
                            );
                            std::process::exit(1);
                        }
                    } else if let Some(val) = arg.strip_prefix("--engine=") {
                        intel_cfg.mode = match val.trim().to_ascii_lowercase().as_str() {
                            "intel-only" => tf_intel::IntelMode::IntelOnly,
                            "classic-only" => tf_intel::IntelMode::ClassicOnly,
                            "merged" => tf_intel::IntelMode::On,
                            other => {
                                eprintln!(
                                    "Invalid --engine value '{}'. Supported values: intel-only, classic-only, merged.",
                                    other
                                );
                                std::process::exit(1);
                            }
                        };
                    } else if let Some(val) = arg.strip_prefix("--cache-dir=") {
                        intel_cfg.cache_dir = Some(PathBuf::from(val));
                    } else if let Some(val) = arg.strip_prefix("--cache-audit=") {
                        if let Ok(rate) = val.parse::<f64>() {
                            intel_cfg.cache_audit_rate = rate.clamp(0.0, 1.0);
                        }
                    } else if let Some(val) = arg.strip_prefix("--mutation-mode=") {
                        intel_cfg.mutation_mode = match val.to_ascii_lowercase().as_str() {
                            "aliased" => tf_summary::MutationMode::Aliased,
                            _ => tf_summary::MutationMode::Receiver,
                        };
                    } else if let Some(val) = arg.strip_prefix("--tier1-budget=") {
                        if let Ok(budget) = val.parse::<usize>() {
                            intel_cfg.tier1_budget = budget;
                        }
                    } else if let Some(val) = arg.strip_prefix("--models=") {
                        intel_cfg.model_pack_paths.push(PathBuf::from(val));
                    } else if let Some(val) = arg.strip_prefix("--dep-path=") {
                        intel_cfg.dep_paths.push(PathBuf::from(val));
                    } else if let Some(val) = arg.strip_prefix("--draft-models=") {
                        draft_models_out = Some(PathBuf::from(val));
                    } else if let Some(val) = arg.strip_prefix("--export-inferred=") {
                        export_inferred_out = Some(PathBuf::from(val));
                    } else if let Some(val) = arg.strip_prefix("--atlas-path=") {
                        intel_cfg.atlas_path = Some(PathBuf::from(val));
                    } else if let Some(val) = arg.strip_prefix("--baseline=") {
                        baseline_in = Some(PathBuf::from(val));
                    } else if let Some(val) = arg.strip_prefix("--write-baseline=") {
                        baseline_out = Some(PathBuf::from(val));
                    } else if let Some(val) = arg.strip_prefix("--fail-on=") {
                        fail_on = Some(val.to_string());
                    }
                }
            }
            i += 1;
        }

        // Load external model registry if --models-dir was provided
        let registry = models_dir.as_ref().and_then(|dir| {
            if dir.is_dir() {
                let reg = taint::models::ActiveModelRegistry::load_from_dir(dir);
                if reg.is_empty() {
                    None
                } else {
                    Some(std::sync::Arc::new(reg))
                }
            } else {
                eprintln!(
                    "[taintflow models] --models-dir {:?} is not a directory",
                    dir
                );
                None
            }
        });

        // Collect files
        let base = if scan_path.is_dir() {
            scan_path.clone()
        } else {
            scan_path
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("."))
        };
        intel_cfg.workspace_root = Some(base.clone());
        let ignore_dirs = check_taintignore(&base);
        let ignore_patterns = sarif::load_ignore_patterns(&base);
        let files: Vec<PathBuf> = collect_files(&scan_path, &ignore_dirs, scan_tests)
            .into_iter()
            .filter(|p| !sarif::is_path_ignored(p, &base, &ignore_patterns))
            .collect();
        let scanned = files.len();

        // Read every file ONCE from disk (parallelized via rayon) and compute BLAKE3 hashes.
        let mut header_hasher =
            tf_arena::DeterministicHasher::new("taintflow-cli.classic-per-file.v4");
        header_hasher.update_str(env!("CARGO_PKG_VERSION"));
        header_hasher.update_u32(tf_intel::ATLAS_IR_VERSION);
        header_hasher.update_bytes(&tf_summary::ScopeGCatalog::version_digest().0);
        let model_pack_digest =
            tf_summary::ModelPackStore::load_layered(Some(&base), &intel_cfg.model_pack_paths)
                .digest();
        header_hasher.update_bytes(&model_pack_digest.0);
        header_hasher.update_u8(u8::from(scan_tests));
        header_hasher.update_str(if registry.is_some() {
            "custom-models"
        } else {
            "builtin-models"
        });
        if let Some(ref reg) = registry {
            for md in reg.sorted_entry_digests() {
                header_hasher.update_str(&md);
            }
        }
        let header_digest = header_hasher.finish().0;

        struct LoadedFileRow {
            path_str: String,
            lang: &'static str,
            code: String,
            key_hash: [u8; 32],
            file_hash: [u8; 32],
        }
        let loaded_rows: Vec<LoadedFileRow> = {
            use rayon::prelude::*;
            files
                .par_iter()
                .filter_map(|file| {
                    let ext = file
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("");
                    let raw_bytes = fs::read(file).ok()?;
                    let code = tf_summary::decode_source(&raw_bytes);
                    let lang = detect_language(&code, ext);
                    let path_str = file.to_string_lossy().to_string();
                    let rel_key = file
                        .strip_prefix(&base)
                        .unwrap_or(file.as_path())
                        .to_string_lossy()
                        .replace('\\', "/");
                    let mut kh = tf_arena::DeterministicHasher::new("tf-memory.classic-key.v2");
                    kh.update_str(&rel_key);
                    let key_hash = kh.finish().0;
                    let mut fh =
                        tf_arena::DeterministicHasher::new("taintflow-cli.file-content.v2");
                    fh.update_u32(tf_summary::SOURCE_NORMALIZE_VERSION);
                    fh.update_str(lang);
                    fh.update_bytes(&raw_bytes);
                    let file_hash = fh.finish().0;
                    Some(LoadedFileRow {
                        path_str,
                        lang,
                        code,
                        key_hash,
                        file_hash,
                    })
                })
                .collect()
        };

        let mut loaded_files: Vec<(String, &'static str, String)> =
            Vec::with_capacity(loaded_rows.len());
        let mut keep_keys: Vec<[u8; 32]> = Vec::with_capacity(loaded_rows.len());
        let mut file_hashes: Vec<[u8; 32]> = Vec::with_capacity(loaded_rows.len());
        for row in loaded_rows {
            loaded_files.push((row.path_str, row.lang, row.code));
            keep_keys.push(row.key_hash);
            file_hashes.push(row.file_hash);
        }

        if intel_cfg.cache_dir.is_none() {
            intel_cfg.cache_dir = Some(base.join(".taintflow").join("cache.redb"));
        }

        // Open consolidated `cache.redb` ONCE and share it across classic + intel layers!
        let shared_store: Option<tf_intel::RedbSummaryStore> = if intel_cfg.no_cache {
            None
        } else {
            let default_path = PathBuf::from(".taintflow").join("cache.redb");
            let path = intel_cfg.cache_dir.as_deref().unwrap_or(&default_path);
            tf_intel::RedbSummaryStore::open_or_recover(path).ok()
        };

        #[derive(serde::Serialize, serde::Deserialize)]
        struct ClassicFindingsEntryV4 {
            header: [u8; 32],
            file_hash: [u8; 32],
            /// JSON-encoded `Vec<Finding>` (avoids `postcard` incompatibility with
            /// `skip_serializing_if = "Option::is_none"` on `rules::Finding`).
            findings_json: Vec<u8>,
        }
        #[derive(serde::Serialize, serde::Deserialize)]
        struct ClassicSummaryBundleEntryV1 {
            header: [u8; 32],
            file_hash: [u8; 32],
            summary_bundle: taint::summary::FileSummaryBundle,
        }

        let prev_findings_blobs: Vec<Option<Vec<u8>>> = if let Some(ref store) = shared_store {
            use tf_memory::SummaryStore;
            store
                .get_classic_findings_batch(&keep_keys)
                .unwrap_or_else(|_| vec![None; keep_keys.len()])
        } else {
            vec![None; keep_keys.len()]
        };

        let mut clean_indices: Vec<usize> = Vec::with_capacity(loaded_files.len());
        let mut clean_findings_by_idx: Vec<Option<Vec<Finding>>> = vec![None; loaded_files.len()];
        let mut dirty_indices: Vec<usize> = Vec::new();
        let mut unfiltered_findings: Vec<Finding> = Vec::new();

        for (idx, blob_opt) in prev_findings_blobs.into_iter().enumerate() {
            let hit = blob_opt
                .and_then(|raw| postcard::from_bytes::<ClassicFindingsEntryV4>(&raw).ok())
                .filter(|e| e.header == header_digest && e.file_hash == file_hashes[idx])
                .and_then(|e| serde_json::from_slice::<Vec<Finding>>(&e.findings_json).ok());
            if let Some(findings) = hit {
                clean_indices.push(idx);
                clean_findings_by_idx[idx] = Some(findings);
            } else {
                dirty_indices.push(idx);
            }
        }

        // Single-pass parse + normalize ONLY for dirty files, shared across classic rules & tf-intel!
        let mut pre_parsed: std::collections::BTreeMap<
            String,
            (parser::AstNode, NormalizedNode),
        > = std::collections::BTreeMap::new();

        if dirty_indices.is_empty() {
            // Warm path: ZERO `classic_summary_bundles_v2` reads or deserialization, ZERO write tx!
            for findings in clean_findings_by_idx.into_iter().flatten() {
                unfiltered_findings.extend(findings);
            }
            if let Some(ref store) = shared_store {
                use tf_memory::SummaryStore;
                let _ = store.prune_classic_stale_if_needed(&keep_keys);
            }
        } else {
            // Lazy load `classic_summary_bundles_v2` ONLY for unchanged files.
            let mut clean_bundles: Vec<Option<taint::summary::FileSummaryBundle>> =
                vec![None; loaded_files.len()];
            if !clean_indices.is_empty() {
                let clean_keys: Vec<[u8; 32]> =
                    clean_indices.iter().map(|&idx| keep_keys[idx]).collect();
                let bundle_blobs: Vec<Option<Vec<u8>>> = if let Some(ref store) = shared_store {
                    use tf_memory::SummaryStore;
                    store
                        .get_classic_summary_bundles_batch(&clean_keys)
                        .unwrap_or_else(|_| vec![None; clean_keys.len()])
                } else {
                    vec![None; clean_keys.len()]
                };
                for (&idx, blob_opt) in clean_indices.iter().zip(bundle_blobs) {
                    let hit = blob_opt
                        .and_then(|raw| {
                            postcard::from_bytes::<ClassicSummaryBundleEntryV1>(&raw).ok()
                        })
                        .filter(|e| e.header == header_digest && e.file_hash == file_hashes[idx]);
                    if let Some(entry) = hit {
                        clean_bundles[idx] = Some(entry.summary_bundle);
                    } else {
                        // Self-heal missing/corrupt bundle by marking this file dirty.
                        clean_findings_by_idx[idx] = None;
                        dirty_indices.push(idx);
                    }
                }
                dirty_indices.sort_unstable();
                dirty_indices.dedup();
            }

            // Collect findings from files that remained completely clean (findings + bundle hits).
            for findings in clean_findings_by_idx.into_iter().flatten() {
                unfiltered_findings.extend(findings);
            }

            // Parallel parse + normalize with thread-local tree-sitter parsers (zero mutex contention!)
            let parsed_dirty: Vec<(usize, Option<(parser::AstNode, NormalizedNode)>)> = {
                use rayon::prelude::*;
                dirty_indices
                    .par_iter()
                    .map(|&idx| {
                        let (_, lang, code) = &loaded_files[idx];
                        let res = UnifiedParser::parse(code, lang).ok().map(|ast| {
                            let mut norm = Normalizer::new();
                            let normalized = norm.normalize(&ast, lang);
                            (ast, normalized)
                        });
                        (idx, res)
                    })
                    .collect()
            };
            for (idx, pair_opt) in parsed_dirty {
                if let Some(pair) = pair_opt {
                    pre_parsed.insert(loaded_files[idx].0.clone(), pair);
                }
            }

            // Build ProjectSummaryRegistry from lazy-loaded clean bundles + pre-parsed dirty files!
            let mut project_summaries = taint::summary::ProjectSummaryRegistry::new();
            for (idx, (path_str, lang, code)) in loaded_files.iter().enumerate() {
                if let Some(bundle) = clean_bundles[idx].take() {
                    project_summaries.import_file_bundle(path_str, bundle);
                } else if let Some((_, normalized)) = pre_parsed.get(path_str) {
                    project_summaries.index_normalized(
                        path_str,
                        code,
                        normalized,
                        lang,
                        registry.as_ref().map(|r| r.as_ref()),
                    );
                }
            }
            project_summaries.resolve_inter_summary_dependencies();

            let summary_registry = if project_summaries.is_empty() {
                None
            } else {
                Some(std::sync::Arc::new(project_summaries))
            };

            let dirty_results: Vec<(usize, Vec<Finding>)> = {
                use rayon::prelude::*;
                dirty_indices
                    .par_iter()
                    .map(|&idx| {
                        let (path_str, lang, code) = &loaded_files[idx];
                        let file_findings = if let Some((_, normalized)) = pre_parsed.get(path_str)
                        {
                            analyse_code_with_parsed(
                                code,
                                path_str,
                                lang,
                                normalized,
                                registry.clone(),
                                summary_registry.clone(),
                            )
                        } else {
                            Vec::new()
                        };
                        (idx, file_findings)
                    })
                    .collect()
            };

            let mut findings_writes: Vec<([u8; 32], Vec<u8>)> =
                Vec::with_capacity(dirty_results.len());
            let mut bundle_writes: Vec<([u8; 32], Vec<u8>)> =
                Vec::with_capacity(dirty_results.len());
            for (idx, file_findings) in dirty_results {
                let path_str = &loaded_files[idx].0;
                unfiltered_findings.extend(file_findings.iter().cloned());
                let bundle = summary_registry
                    .as_ref()
                    .map(|sr| sr.export_file_bundle(path_str))
                    .unwrap_or_default();
                let findings_json = serde_json::to_vec(&file_findings).unwrap_or_default();
                let f_entry = ClassicFindingsEntryV4 {
                    header: header_digest,
                    file_hash: file_hashes[idx],
                    findings_json,
                };
                if let Ok(bytes) = postcard::to_allocvec(&f_entry) {
                    findings_writes.push((keep_keys[idx], bytes));
                }
                let b_entry = ClassicSummaryBundleEntryV1 {
                    header: header_digest,
                    file_hash: file_hashes[idx],
                    summary_bundle: bundle,
                };
                if let Ok(bytes) = postcard::to_allocvec(&b_entry) {
                    bundle_writes.push((keep_keys[idx], bytes));
                }
            }

            if let Some(ref store) = shared_store {
                use tf_memory::SummaryStore;
                let _ = store.put_classic_split_batch(&findings_writes, &bundle_writes, &keep_keys);
            }
        }

        let mut all_findings: Vec<Finding> = unfiltered_findings
            .into_iter()
            .filter(|f| severity_level(&f.severity) >= min_severity)
            .collect();

        let intel_files: Vec<tf_intel::IntelSourceFile> = loaded_files
            .into_iter()
            .map(|(file_path, lang, code)| tf_intel::IntelSourceFile {
                file_path,
                code,
                language: lang.to_string(),
            })
            .collect();

        // Always-on Persistent Incremental Semantic Intelligence Layer (default: --intel=on)
        {
            let reg_ref = registry.as_ref().map(|r| r.as_ref());
            let store_ref = shared_store.as_ref().map(|s| s as &dyn tf_intel::SummaryStore);
            let parsed_ref = if pre_parsed.is_empty() {
                None
            } else {
                Some(&pre_parsed)
            };
            let intel_attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                tf_intel::run_intelligence_pass_with_store_and_parsed(
                    &intel_files,
                    &all_findings,
                    reg_ref,
                    &intel_cfg,
                    store_ref,
                    parsed_ref,
                )
            }));
            match intel_attempt {
                Ok(mut intel_res) => {
                    intel_res
                        .findings
                        .retain(|f| severity_level(&f.severity) >= min_severity);
                    all_findings = intel_res.findings;
                    proof_certs = intel_res.proof_certificates;
                    if let Some(diff) = &intel_res.shadow_diff {
                        if let Ok(diff_json) = serde_json::to_string_pretty(diff) {
                            eprintln!("[taintflow-intel shadow-diff]\n{}", diff_json);
                        }
                    }
                    if intel_cfg.emit_stats {
                        if let Ok(stats_json) = serde_json::to_string_pretty(&intel_res.stats) {
                            eprintln!("[taintflow-stats]\n{}", stats_json);
                        }
                    }
                    if let Some(ref out_path) = export_inferred_out {
                        let yaml = tf_summary::export_inferred_decisions_yaml(
                            &intel_res.inferred_decisions,
                            "inferred-models",
                        );
                        if let Some(parent) = out_path.parent() {
                            if !parent.as_os_str().is_empty() {
                                let _ = fs::create_dir_all(parent);
                            }
                        }
                        if let Err(e) = fs::write(out_path, yaml) {
                            eprintln!(
                                "[taintflow export-inferred] failed to write {:?}: {}",
                                out_path, e
                            );
                        } else {
                            eprintln!(
                                "[taintflow export-inferred] wrote {} inferred API decision(s) to {:?}",
                                intel_res.inferred_decisions.len(),
                                out_path
                            );
                        }
                    }
                    if let Some(ref out_path) = draft_models_out {
                        let yaml = tf_intel::build_draft_model_pack_yaml(
                            &intel_res.gap_ledger,
                            "draft-models",
                        );
                        if let Some(parent) = out_path.parent() {
                            if !parent.as_os_str().is_empty() {
                                let _ = fs::create_dir_all(parent);
                            }
                        }
                        if let Err(e) = fs::write(out_path, yaml) {
                            eprintln!(
                                "[taintflow draft-models] failed to write {:?}: {}",
                                out_path, e
                            );
                        } else {
                            eprintln!(
                                "[taintflow draft-models] wrote candidate model pack to {:?}",
                                out_path
                            );
                        }
                    }
                }
                Err(_) => {
                    eprintln!(
                        "[taintflow-intel] warning: intelligence pass failed; failing open to classic results."
                    );
                }
            }
        }

        // Filter inline suppressions (`# taintflow: ignore[CWE-89]` / `// taintflow: ignore[CWE-89]`)
        // Check once per file whether any `taintflow:` marker exists to avoid scanning huge files per finding.
        let src_by_path: std::collections::HashMap<&str, &str> = intel_files
            .iter()
            .map(|f| (f.file_path.as_str(), f.code.as_str()))
            .collect();
        let files_with_ignore_marker: std::collections::HashSet<&str> = src_by_path
            .iter()
            .filter_map(|(&path, &src)| {
                let bytes = src.as_bytes();
                const NEEDLE: &[u8] = b"taintflow:";
                if bytes.len() >= NEEDLE.len()
                    && bytes
                        .windows(NEEDLE.len())
                        .any(|w| w.iter().zip(NEEDLE).all(|(&a, &b)| a.to_ascii_lowercase() == b))
                {
                    Some(path)
                } else {
                    None
                }
            })
            .collect();
        let before_inline = all_findings.len();
        if !files_with_ignore_marker.is_empty() {
            all_findings.retain(|f| {
                if !files_with_ignore_marker.contains(f.file_path.as_str()) {
                    return true;
                }
                src_by_path
                    .get(f.file_path.as_str())
                    .is_none_or(|src| !sarif::is_inline_suppressed(src, f.line_number, &f.cwe))
            });
        }
        let suppressed_count = before_inline.saturating_sub(all_findings.len());
        if suppressed_count > 0 {
            eprintln!("[taintflow] suppressed_count={suppressed_count} (inline ignore comments)");
        }

        // Only materialize owned `file_sources` map when baseline or SARIF output needs it.
        let needs_file_sources =
            baseline_out.is_some() || baseline_in.is_some() || format == OutputFormat::Sarif;
        let file_sources: std::collections::HashMap<String, String> = if needs_file_sources {
            intel_files
                .iter()
                .map(|f| (f.file_path.clone(), f.code.clone()))
                .collect()
        } else {
            std::collections::HashMap::new()
        };

        // Baseline write / diff mode (line-shift-resilient BLAKE3 fingerprints)
        if let Some(ref b_out) = baseline_out {
            let fps: Vec<String> = all_findings
                .iter()
                .map(|f| {
                    sarif::compute_finding_fingerprint(
                        f,
                        &base,
                        file_sources.get(&f.file_path).map(String::as_str),
                    )
                })
                .collect();
            if let Err(e) = sarif::write_baseline(b_out, &fps) {
                eprintln!("[taintflow baseline] failed to write {:?}: {}", b_out, e);
            } else {
                eprintln!(
                    "[taintflow baseline] wrote {} fingerprints to {:?}",
                    fps.len(),
                    b_out
                );
            }
        }
        if let Some(ref b_in) = baseline_in {
            match sarif::load_baseline(b_in) {
                Ok(known) => {
                    let before_base = all_findings.len();
                    all_findings.retain(|f| {
                        let fp = sarif::compute_finding_fingerprint(
                            f,
                            &base,
                            file_sources.get(&f.file_path).map(String::as_str),
                        );
                        !known.contains(&fp)
                    });
                    let base_suppressed = before_base.saturating_sub(all_findings.len());
                    eprintln!(
                        "[taintflow baseline] suppressed {base_suppressed} existing baseline findings ({} new)",
                        all_findings.len()
                    );
                }
                Err(e) => {
                    eprintln!("[taintflow baseline] warning: could not load {:?}: {}", b_in, e);
                }
            }
        }

        let should_fail = fail_on
            .as_deref()
            .is_some_and(|thr| sarif::should_fail_ci(&all_findings, thr));

        // Render output
        let output_str = match format {
            OutputFormat::Text => {
                print_text_report(&all_findings, scanned);
                if should_fail {
                    std::process::exit(1);
                }
                return;
            }
            OutputFormat::Json => {
                let report = ScanReport {
                    scan_version: "1.0.0",
                    scanned_files: scanned,
                    total_findings: all_findings.len(),
                    supported_cwes: vec![
                        "CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-90", "CWE-94", "CWE-113",
                        "CWE-117", "CWE-208", "CWE-209", "CWE-295", "CWE-327", "CWE-329", "CWE-330", "CWE-347", "CWE-352",
                        "CWE-362", "CWE-377", "CWE-390", "CWE-400", "CWE-470", "CWE-489", "CWE-502", "CWE-532", "CWE-601", "CWE-611",
                        "CWE-614", "CWE-617", "CWE-643", "CWE-755", "CWE-798", "CWE-862", "CWE-915", "CWE-918", "CWE-942", "CWE-943",
                    ],
                    findings: all_findings,
                };
                if let Ok(mut val) = serde_json::to_value(&report) {
                    if let Some(arr) = val.get_mut("findings").and_then(|v| v.as_array_mut()) {
                        for (idx, item) in arr.iter_mut().enumerate() {
                            if let Some(f) = report.findings.get(idx) {
                                let k = tf_intel::FindingKey::from_finding(f);
                                if let Some(cert) = proof_certs.get(&k) {
                                    if let Some(obj) = item.as_object_mut() {
                                        obj.insert(
                                            "confidence_tier".to_string(),
                                            serde_json::json!(cert.confidence_tier),
                                        );
                                        obj.insert(
                                            "residual_danger_chars".to_string(),
                                            serde_json::json!(cert.residual_danger_chars),
                                        );
                                        obj.insert(
                                            "refiner_status".to_string(),
                                            serde_json::json!(cert.refiner_status),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    serde_json::to_string_pretty(&val).unwrap_or_default()
                } else {
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                }
            }
            OutputFormat::Sarif => {
                let mut sarif = sarif::build_sarif_v210(&all_findings, &base, &file_sources);
                if let Some(results) = sarif
                    .get_mut("runs")
                    .and_then(|r| r.get_mut(0))
                    .and_then(|r0| r0.get_mut("results"))
                    .and_then(|rs| rs.as_array_mut())
                {
                    for (idx, res_obj) in results.iter_mut().enumerate() {
                        if let Some(f) = all_findings.get(idx) {
                            let k = tf_intel::FindingKey::from_finding(f);
                            if let Some(cert) = proof_certs.get(&k) {
                                let props = res_obj
                                    .as_object_mut()
                                    .map(|m| {
                                        m.entry("properties".to_string())
                                            .or_insert_with(|| serde_json::json!({}))
                                    });
                                if let Some(serde_json::Value::Object(pm)) = props {
                                    pm.insert(
                                        "confidenceTier".to_string(),
                                        serde_json::json!(cert.confidence_tier),
                                    );
                                    pm.insert(
                                        "residualDangerChars".to_string(),
                                        serde_json::json!(cert.residual_danger_chars),
                                    );
                                    pm.insert(
                                        "refinerStatus".to_string(),
                                        serde_json::json!(cert.refiner_status),
                                    );
                                }
                            }
                        }
                    }
                }
                serde_json::to_string_pretty(&sarif).unwrap_or_default()
            }
        };

        match output_file {
            Some(path) => {
                fs::write(&path, &output_str).expect("Failed to write output file");
                eprintln!("Report written to: {}", path);
            }
            None => println!("{}", output_str),
        }
        if should_fail {
            std::process::exit(1);
        }
        return;
    }

    eprintln!("TaintFlow V1.0 Scanner");
    eprintln!();
    eprintln!("Usage:");
    eprintln!("  taintflow-cli scan <path>                         # scan file or directory (text output)");
    eprintln!("  taintflow-cli scan <path> --format json           # JSON report");
    eprintln!("  taintflow-cli scan <path> --format sarif          # SARIF 2.1 report");
    eprintln!("  taintflow-cli scan <path> --severity HIGH         # filter by minimum severity");
    eprintln!("  taintflow-cli scan <path> --output report.json --format json");
    eprintln!(
        "  taintflow-cli scan <path> --models-dir <dir>      # load external JSON model packs"
    );
    eprintln!(
        "  taintflow-cli scan <path> --models <file|dir>     # load declarative YAML/JSON model packs (repeatable)"
    );
    eprintln!(
        "  taintflow-cli scan <path> --dep-path <dir>        # extra offline dependency source root (repeatable)"
    );
    eprintln!(
        "  taintflow-cli scan <path> --no-dep-summary        # disable on-demand local dependency summarization"
    );
    eprintln!(
        "  taintflow-cli scan <path> --no-infer              # disable pure-Rust zero-LLM semantic API inference"
    );
    eprintln!(
        "  taintflow-cli scan <path> --export-inferred <out> # export inferred API decisions as reviewable YAML"
    );
    eprintln!(
        "  taintflow-cli scan <path> --atlas-path <file>     # override global dependency atlas path"
    );
    eprintln!(
        "  taintflow-cli scan <path> --no-global-atlas       # disable global dependency atlas cache"
    );
    eprintln!(
        "  taintflow-cli scan <path> --draft-models <out>    # emit candidate YAML pack from unresolved gaps"
    );
    eprintln!(
        "  taintflow-cli scan <path> --baseline <file>       # suppress previously baselined findings"
    );
    eprintln!(
        "  taintflow-cli scan <path> --write-baseline <file> # record current finding fingerprints"
    );
    eprintln!(
        "  taintflow-cli scan <path> --fail-on <sev>         # exit 1 if >= critical|high|medium|low (or none)"
    );
    eprintln!(
        "  taintflow-cli scan <path> [--intel <on|shadow>] [--cache-dir <p>] [--no-cache] [--cache-audit <r>] [--mutation-mode <receiver|aliased>] [--stats]"
    );
    eprintln!(
        "  taintflow-cli gaps <path>                         # ranked knowledge-gap report"
    );
    eprintln!(
        "  taintflow-cli cache compact [--cache-dir <path>]  # compact persistent summary cache"
    );
    eprintln!(
        "  taintflow-cli daemon --workspace <path> [--intel <on|shadow>] [--mutation-mode <receiver|aliased>] [--cache-dir <path>]"
    );
    eprintln!(
        "  taintflow-cli --extract [--models-dir <dir>]      # feature extraction mode (stdin)"
    );
    std::process::exit(1);
}

fn print_daemon_usage() {
    println!("TaintFlow Persistent Incremental Daemon (NDJSON over stdin/stdout)");
    println!();
    println!("Usage:");
    println!(
        "  taintflow-cli daemon --workspace <path> [--intel <on|shadow>] [--mutation-mode <receiver|aliased>] [--cache-dir <path>] [--models-dir <dir>] [--models <file|dir>] [--dep-path <dir>] [--no-dep-summary] [--scan-tests]"
    );
    println!();
    println!("Supported JSON-RPC/NDJSON Methods:");
    println!("  {{\"id\": 1, \"method\": \"scan_workspace\"}}");
    println!("  {{\"id\": 2, \"method\": \"did_save\", \"params\": {{\"files\": [\"<path>\"]}}}}");
    println!("  {{\"id\": 3, \"method\": \"gaps\"}}");
    println!("  {{\"id\": 4, \"method\": \"shutdown\"}}");
}

fn print_gaps_usage() {
    println!("TaintFlow Knowledge-Gap Ledger");
    println!();
    println!("Usage:");
    println!(
        "  taintflow-cli gaps <path> [--limit <n>] [--cache-dir <path>] [--no-cache] [--scan-tests]"
    );
}

fn print_cache_usage() {
    println!("TaintFlow Persistent Summary Cache");
    println!();
    println!("Usage:");
    println!("  taintflow-cli cache compact [--cache-dir <path>]");
}

fn run_daemon_mode(args: &[String]) {
    use std::collections::BTreeMap;
    use std::io::{BufRead, Write};
    use std::time::Instant;

    let mut workspace = PathBuf::from(".");
    let mut models_dir: Option<PathBuf> = None;
    let mut scan_tests = false;
    let mut intel_cfg = tf_intel::IntelConfig {
        mode: tf_intel::IntelMode::On,
        emit_stats: true,
        ..tf_intel::IntelConfig::default()
    };

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--workspace" => {
                if let Some(p) = args.get(i + 1) {
                    workspace = PathBuf::from(p);
                    i += 1;
                }
            }
            "--intel" => {
                if let Some(m) = args.get(i + 1) {
                    if let Some(mode) = tf_intel::IntelMode::parse(m) {
                        intel_cfg.mode = mode;
                    } else {
                        eprintln!(
                            "Invalid --intel value '{}'. Supported values: on, shadow (--intel=off has been removed).",
                            m
                        );
                        std::process::exit(1);
                    }
                    i += 1;
                }
            }
            "--mutation-mode" => {
                if let Some(mm) = args.get(i + 1) {
                    intel_cfg.mutation_mode = match mm.to_ascii_lowercase().as_str() {
                        "aliased" => tf_summary::MutationMode::Aliased,
                        _ => tf_summary::MutationMode::Receiver,
                    };
                    i += 1;
                }
            }
            "--cache-dir" => {
                if let Some(d) = args.get(i + 1) {
                    intel_cfg.cache_dir = Some(PathBuf::from(d));
                    i += 1;
                }
            }
            "--no-cache" => intel_cfg.no_cache = true,
            "--scan-tests" => scan_tests = true,
            "--models-dir" => {
                if let Some(m) = args.get(i + 1) {
                    models_dir = Some(PathBuf::from(m));
                    i += 1;
                }
            }
            "--models" => {
                if let Some(m) = args.get(i + 1) {
                    intel_cfg.model_pack_paths.push(PathBuf::from(m));
                    i += 1;
                }
            }
            "--dep-path" => {
                if let Some(d) = args.get(i + 1) {
                    intel_cfg.dep_paths.push(PathBuf::from(d));
                    i += 1;
                }
            }
            "--no-dep-summary" => {
                intel_cfg.enable_dep_summary = false;
            }
            "--no-infer" => {
                intel_cfg.enable_semantic_infer = false;
            }
            "--no-global-atlas" => {
                intel_cfg.enable_global_atlas = false;
            }
            "--atlas-path" => {
                if let Some(p) = args.get(i + 1) {
                    intel_cfg.atlas_path = Some(PathBuf::from(p));
                    i += 1;
                }
            }
            "--tier1-budget" => {
                if let Some(b) = args.get(i + 1) {
                    if let Ok(budget) = b.parse::<usize>() {
                        intel_cfg.tier1_budget = budget;
                    }
                    i += 1;
                }
            }
            _ => {
                if let Some(v) = a.strip_prefix("--workspace=") {
                    workspace = PathBuf::from(v);
                } else if let Some(v) = a.strip_prefix("--intel=") {
                    if let Some(mode) = tf_intel::IntelMode::parse(v) {
                        intel_cfg.mode = mode;
                    } else {
                        eprintln!(
                            "Invalid --intel value '{}'. Supported values: on, shadow (--intel=off has been removed).",
                            v
                        );
                        std::process::exit(1);
                    }
                } else if let Some(v) = a.strip_prefix("--mutation-mode=") {
                    intel_cfg.mutation_mode = match v.to_ascii_lowercase().as_str() {
                        "aliased" => tf_summary::MutationMode::Aliased,
                        _ => tf_summary::MutationMode::Receiver,
                    };
                } else if let Some(v) = a.strip_prefix("--cache-dir=") {
                    intel_cfg.cache_dir = Some(PathBuf::from(v));
                } else if let Some(v) = a.strip_prefix("--models=") {
                    intel_cfg.model_pack_paths.push(PathBuf::from(v));
                } else if let Some(v) = a.strip_prefix("--dep-path=") {
                    intel_cfg.dep_paths.push(PathBuf::from(v));
                }
            }
        }
        i += 1;
    }

    let base = if workspace.is_dir() {
        workspace.clone()
    } else {
        workspace
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    };
    if intel_cfg.cache_dir.is_none() {
        intel_cfg.cache_dir = Some(base.join(".taintflow").join("cache.redb"));
    }
    intel_cfg.workspace_root = Some(base.clone());

    let registry = models_dir.as_ref().and_then(|dir| {
        if dir.is_dir() {
            let reg = taint::models::ActiveModelRegistry::load_from_dir(dir);
            if reg.is_empty() {
                None
            } else {
                Some(std::sync::Arc::new(reg))
            }
        } else {
            None
        }
    });

    // Keep persistent RedbSummaryStore + compact file source map + GapLedger resident in memory.
    let store: Option<tf_intel::RedbSummaryStore> = if intel_cfg.no_cache {
        None
    } else {
        let p = intel_cfg.cache_dir.as_deref().unwrap();
        tf_intel::RedbSummaryStore::open_or_recover(p).ok()
    };

    let mut resident_files: BTreeMap<String, tf_intel::IntelSourceFile> = BTreeMap::new();
    let mut last_gaps = tf_intel::GapLedger::new();

    let execute_scan = |files_map: &BTreeMap<String, tf_intel::IntelSourceFile>,
                        store_opt: Option<&tf_intel::RedbSummaryStore>,
                        cfg: &tf_intel::IntelConfig|
     -> (serde_json::Value, tf_intel::GapLedger) {
        let t0 = Instant::now();
        let reg_ref = registry.as_ref().map(|r| r.as_ref());
        let mut project_summaries = taint::summary::ProjectSummaryRegistry::new();
        for f in files_map.values() {
            project_summaries.index_code(&f.file_path, &f.code, &f.language, reg_ref);
        }
        project_summaries.resolve_inter_summary_dependencies();
        let summary_registry = if project_summaries.is_empty() {
            None
        } else {
            Some(std::sync::Arc::new(project_summaries))
        };

        let mut classic_findings: Vec<Finding> = Vec::new();
        let mut intel_input: Vec<tf_intel::IntelSourceFile> = Vec::with_capacity(files_map.len());
        for f in files_map.values() {
            let mut fnds = analyse_code_with_registry(
                &f.code,
                &f.file_path,
                &f.language,
                registry.clone(),
                summary_registry.clone(),
            );
            classic_findings.append(&mut fnds);
            intel_input.push(f.clone());
        }

        let store_ref: Option<&dyn tf_intel::SummaryStore> =
            store_opt.map(|s| s as &dyn tf_intel::SummaryStore);
        let mut res = tf_intel::run_intelligence_pass_with_store(
            &intel_input,
            &classic_findings,
            reg_ref,
            cfg,
            store_ref,
        );
        // Apply inline suppressions consistently in resident daemon mode
        res.findings.retain(|f| {
            files_map
                .get(&f.file_path)
                .is_none_or(|sf| !sarif::is_inline_suppressed(&sf.code, f.line_number, &f.cwe))
        });
        let elapsed_ms = t0.elapsed().as_millis() as u64;

        let report = ScanReport {
            scan_version: "1.0.0",
            scanned_files: files_map.len(),
            total_findings: res.findings.len(),
            supported_cwes: vec![
                "CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-90", "CWE-94", "CWE-113",
                "CWE-117", "CWE-208", "CWE-209", "CWE-295", "CWE-327", "CWE-329", "CWE-330", "CWE-347", "CWE-352",
                "CWE-362", "CWE-377", "CWE-390", "CWE-400", "CWE-470", "CWE-489", "CWE-502", "CWE-532", "CWE-601", "CWE-611",
                "CWE-614", "CWE-617", "CWE-643", "CWE-755", "CWE-798", "CWE-862", "CWE-915", "CWE-918", "CWE-942", "CWE-943",
            ],
            findings: res.findings,
        };
        let mut val = serde_json::to_value(&report).unwrap_or_default();
        if let Some(arr) = val.get_mut("findings").and_then(|v| v.as_array_mut()) {
            for (idx, item) in arr.iter_mut().enumerate() {
                if let Some(f) = report.findings.get(idx) {
                    let k = tf_intel::FindingKey::from_finding(f);
                    if let Some(cert) = res.proof_certificates.get(&k) {
                        if let Some(obj) = item.as_object_mut() {
                            obj.insert(
                                "confidence_tier".to_string(),
                                serde_json::json!(cert.confidence_tier),
                            );
                            obj.insert(
                                "residual_danger_chars".to_string(),
                                serde_json::json!(cert.residual_danger_chars),
                            );
                            obj.insert(
                                "refiner_status".to_string(),
                                serde_json::json!(cert.refiner_status),
                            );
                        }
                    }
                }
            }
        }
        if let Some(obj) = val.as_object_mut() {
            obj.insert("elapsed_ms".to_string(), serde_json::json!(elapsed_ms));
            obj.insert("stats".to_string(), serde_json::to_value(&res.stats).unwrap_or_default());
        }
        (val, res.gap_ledger)
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out_lock = stdout.lock();

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: serde_json::Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let _ = writeln!(
                    out_lock,
                    "{}",
                    serde_json::json!({ "id": null, "error": { "code": -32700, "message": err.to_string() } })
                );
                let _ = out_lock.flush();
                continue;
            }
        };
        let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

        match method {
            "scan_workspace" => {
                resident_files.clear();
                let ignore_dirs = check_taintignore(&base);
                let ignore_patterns = sarif::load_ignore_patterns(&base);
                let files: Vec<PathBuf> = collect_files(&workspace, &ignore_dirs, scan_tests)
                    .into_iter()
                    .filter(|p| !sarif::is_path_ignored(p, &base, &ignore_patterns))
                    .collect();
                for file in &files {
                    let ext = file
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_string();
                    if let Ok(raw_bytes) = fs::read(file) {
                        let code = tf_summary::decode_source(&raw_bytes);
                        let lang = detect_language(&code, &ext);
                        let path_str = file.to_string_lossy().to_string();
                        resident_files.insert(
                            path_str.clone(),
                            tf_intel::IntelSourceFile {
                                file_path: path_str,
                                code,
                                language: lang.to_string(),
                            },
                        );
                    }
                }
                let (result, gaps) = execute_scan(&resident_files, store.as_ref(), &intel_cfg);
                last_gaps = gaps;
                let _ = writeln!(out_lock, "{}", serde_json::json!({ "id": id, "result": result }));
                let _ = out_lock.flush();
            }
            "did_save" => {
                let paths: Vec<String> = req
                    .get("params")
                    .and_then(|p| p.get("files"))
                    .and_then(|f| f.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(ToString::to_string))
                            .collect()
                    })
                    .unwrap_or_default();

                for p_str in &paths {
                    let p = PathBuf::from(p_str);
                    // Normalize key if it already exists with different slashes or canonical path
                    let matched_key = resident_files
                        .keys()
                        .find(|k| {
                            Path::new(k.as_str()) == p.as_path()
                                || k.replace('\\', "/") == p_str.replace('\\', "/")
                        })
                        .cloned();
                    let key = matched_key.unwrap_or_else(|| p_str.clone());

                    if p.exists() {
                        let ext = p
                            .extension()
                            .and_then(|e| e.to_str())
                            .unwrap_or("")
                            .to_string();
                        if let Ok(raw_bytes) = fs::read(&p) {
                            let code = tf_summary::decode_source(&raw_bytes);
                            let lang = detect_language(&code, &ext);
                            resident_files.insert(
                                key.clone(),
                                tf_intel::IntelSourceFile {
                                    file_path: key,
                                    code,
                                    language: lang.to_string(),
                                },
                            );
                        }
                    } else {
                        resident_files.remove(&key);
                    }
                }
                let (result, gaps) = execute_scan(&resident_files, store.as_ref(), &intel_cfg);
                last_gaps = gaps;
                let _ = writeln!(out_lock, "{}", serde_json::json!({ "id": id, "result": result }));
                let _ = out_lock.flush();
            }
            "gaps" => {
                let ranked = last_gaps.ranked();
                let report = last_gaps.format_report(50);
                let _ = writeln!(
                    out_lock,
                    "{}",
                    serde_json::json!({
                        "id": id,
                        "result": {
                            "gaps": ranked,
                            "report": report,
                        }
                    })
                );
                let _ = out_lock.flush();
            }
            "shutdown" => {
                drop(store);
                let _ = writeln!(
                    out_lock,
                    "{}",
                    serde_json::json!({ "id": id, "result": { "status": "ok" } })
                );
                let _ = out_lock.flush();
                return;
            }
            _ => {
                let _ = writeln!(
                    out_lock,
                    "{}",
                    serde_json::json!({ "id": id, "error": { "code": -32601, "message": format!("Method not found: {method}") } })
                );
                let _ = out_lock.flush();
            }
        }
    }
}

fn run_cache_compact_mode(args: &[String]) {
    let mut cache_dir = PathBuf::from(".taintflow").join("cache.redb");
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--cache-dir" {
            if let Some(d) = args.get(i + 1) {
                cache_dir = PathBuf::from(d);
                i += 1;
            }
        } else if let Some(val) = args[i].strip_prefix("--cache-dir=") {
            cache_dir = PathBuf::from(val);
        }
        i += 1;
    }
    match tf_intel::compact_cache(&cache_dir) {
        Ok((before, after, compacted)) => {
            println!(
                "Cache compact ({:?}): compacted={} before={} bytes after={} bytes",
                cache_dir, compacted, before, after
            );
        }
        Err(e) => {
            eprintln!("Cache compact error ({:?}): {}", cache_dir, e);
            std::process::exit(1);
        }
    }
}

fn run_gaps_mode(args: &[String]) {
    let target = PathBuf::from(&args[0]);
    let mut cfg = tf_intel::IntelConfig {
        mode: tf_intel::IntelMode::Shadow,
        no_cache: true,
        ..tf_intel::IntelConfig::default()
    };
    let mut scan_tests = false;
    let mut limit: usize = 50;
    let mut i = 1;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--scan-tests" => scan_tests = true,
            "--no-cache" => cfg.no_cache = true,
            "--cache-dir" => {
                if let Some(d) = args.get(i + 1) {
                    cfg.cache_dir = Some(PathBuf::from(d));
                    cfg.no_cache = false;
                    i += 1;
                }
            }
            "--limit" => {
                if let Some(l) = args.get(i + 1) {
                    if let Ok(v) = l.parse::<usize>() {
                        limit = v;
                    }
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    let base = if target.is_dir() {
        target.clone()
    } else {
        target
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let ignore_dirs = check_taintignore(&base);
    let files = collect_files(&target, &ignore_dirs, scan_tests);
    let mut intel_files = Vec::new();
    for file in &files {
        let ext = file
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_string();
        if let Ok(raw_bytes) = fs::read(file) {
            let code = tf_summary::decode_source(&raw_bytes);
            let lang = detect_language(&code, &ext);
            intel_files.push(tf_intel::IntelSourceFile {
                file_path: file.to_string_lossy().to_string(),
                code,
                language: lang.to_string(),
            });
        }
    }
    let res = tf_intel::run_intelligence_pass(&intel_files, &[], None, &cfg);
    println!("{}", res.gap_ledger.format_report(limit));
}

// ─── Legacy extract mode ───────────────────────────────────────────────────────

fn run_extract_mode() {
    // Parse optional --models-dir argument from extract-mode CLI args.
    let args: Vec<String> = std::env::args().collect();
    let models_dir: Option<std::path::PathBuf> = {
        let mut found = None;
        let mut i = 0;
        while i < args.len() {
            if args[i] == "--models-dir" {
                if let Some(p) = args.get(i + 1) {
                    found = Some(std::path::PathBuf::from(p));
                    i += 1;
                }
            }
            i += 1;
        }
        found
    };

    let mut code = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut code) {
        let err_out = ExtractOutput {
            features: vec![0.0; 55],
            error: Some(format!("Failed to read stdin: {}", e)),
            findings: None,
        };
        println!("{}", serde_json::to_string(&err_out).unwrap());
        return;
    }

    let language = detect_language(&code, "");

    let parsed = UnifiedParser::parse(&code, language).map(|ast| (ast, language));

    match parsed {
        Ok((ast, lang)) => {
            let mut norm = Normalizer::new();
            let normalized = norm.normalize(&ast, lang);

            // Load external model registry if --models-dir was provided
            let registry = models_dir.as_ref().and_then(|dir| {
                if dir.is_dir() {
                    let reg = taint::models::ActiveModelRegistry::load_from_dir(dir);
                    if reg.is_empty() {
                        None
                    } else {
                        Some(std::sync::Arc::new(reg))
                    }
                } else {
                    eprintln!(
                        "[taintflow models] --models-dir {:?} is not a directory",
                        dir
                    );
                    None
                }
            });

            // Inferred summaries for code snippet
            let mut summary_reg = taint::summary::ProjectSummaryRegistry::new();
            summary_reg.index_node(
                "sample.code",
                &normalized,
                lang,
                registry.as_ref().map(|r| r.as_ref()),
            );
            let summary_registry = if summary_reg.is_empty() {
                None
            } else {
                Some(std::sync::Arc::new(summary_reg))
            };

            let mut taint_engine = TaintEngine::new(10, 5, 200);
            taint_engine.language = Some(lang.to_string());
            if let Some(ref reg) = registry {
                taint_engine.model_registry = Some(reg.clone());
            }
            if let Some(ref sreg) = summary_registry {
                taint_engine.summary_registry = Some(sreg.clone());
            }
            taint_engine.build_cha_from_code(&code);
            taint_engine.propagate_node(&normalized);

            let mut rule_engine = RuleEngine::new();
            rule_engine.language = Some(lang.to_string());
            if let Some(ref reg) = registry {
                rule_engine.model_registry = Some(reg.clone());
            }
            if let Some(ref sreg) = summary_registry {
                rule_engine.summary_registry = Some(sreg.clone());
            }
            evaluate_rules_recursive(&mut rule_engine, "sample.code", &normalized, &taint_engine);
            let findings = rule_engine.get_findings();

            let mut cfg_builder = CfgBuilder::new(1000);
            let cfg = cfg_builder.build(&normalized);

            let mut symbols = SymbolTable::new();
            populate_symbols(&mut symbols, &normalized);

            let feat_vec =
                FeatureExtractor::extract(&code, &findings, &cfg, &symbols, &taint_engine);

            let out = ExtractOutput {
                features: feat_vec.0.to_vec(),
                error: None,
                findings: Some(findings),
            };
            println!("{}", serde_json::to_string(&out).unwrap());
        }
        Err(e) => {
            let err_out = ExtractOutput {
                features: vec![0.0; 55],
                error: Some(format!("Parse failed: {:?}", e)),
                findings: None,
            };
            println!("{}", serde_json::to_string(&err_out).unwrap());
            std::process::exit(1);
        }
    }
}
