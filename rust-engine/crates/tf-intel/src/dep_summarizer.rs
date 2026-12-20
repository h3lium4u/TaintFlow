//! Phase 3: Bounded, zero-AI, 100% offline On-Demand Dependency Summarizer (`tf-deps`).
//!
//! Resolves *only* referenced `UnresolvedCall` symbols imported from local Python
//! packages / virtualenvs (`.venv`, `venv`, `$VIRTUAL_ENV`, `--dep-path`) or local Java
//! source trees (`src/main/java`, `--dep-path`), summarizes them with `tf-summary` up to
//! depth 2 within a strict scan budget, and tags results `TrustLevel::Inferred` so they
//! can never override `Curated` YAML or Rust `ScopeGCatalog` models.

use normalizer::{NormalizedKind, NormalizedNode, Normalizer};
use parser::UnifiedParser;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use tf_arena::{DeterministicHasher, HashDigest};
use tf_summary::{
    extract_import_hints, find_function_ast, summarize_function, FunctionSummary, ModelPackStore,
    ScopeGCatalog, SummarizerContext, TrustLevel,
};

use crate::jar_reader;
use crate::pipeline::IntelSourceFile;

pub const DEFAULT_MAX_DEP_FILES: usize = 64;
pub const DEFAULT_MAX_DEP_SYMBOLS: usize = 128;
pub const MAX_INTERNAL_DEPTH: usize = 3;

#[derive(Debug, Clone, Default)]
pub struct DepSummaryResult {
    /// Import-scoped summaries keyed by `<qualified_key>` (never bare unqualified names!).
    pub summaries: BTreeMap<String, FunctionSummary>,
    /// Per-calling-file import-scoped summaries: `caller_file_path -> (local_callee_key -> summary)`.
    /// Prevents cross-file name collisions (e.g. `torch.load` / `Yaml.load` colliding with `pkg.load`).
    pub per_file_summaries: BTreeMap<String, BTreeMap<String, FunctionSummary>>,
    /// Deterministic BLAKE3 digests of resolved external source/jar files (for cache invalidation).
    pub external_file_digests: Vec<(String, HashDigest)>,
    pub resolved_files: usize,
    pub resolved_symbols: usize,
}

#[derive(Debug, Clone)]
struct ExtractedImport {
    /// `"python"` or `"java"`.
    language: String,
    /// Full imported module/package path (e.g. `"acme_db.runner"` or `"com.acme.DbHelper"`).
    module_path: String,
    /// Optional imported symbol name (e.g. `"run_query"` or `"DbHelper"`).
    symbol: Option<String>,
    /// Optional alias (`import x as y` / `from m import f as g`).
    alias: Option<String>,
}

/// Collects candidate Python `site-packages` and local source roots relative to `workspace_root`.
fn python_search_roots(workspace_root: Option<&Path>, dep_paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if p.is_dir() && !roots.contains(&p) {
            roots.push(p);
        }
    };

    for dp in dep_paths {
        push_unique(dp.clone());
    }

    if let Some(ws) = workspace_root {
        push_unique(ws.to_path_buf());
        push_unique(ws.join("src"));
        for venv_name in [".venv", "venv"] {
            let venv = ws.join(venv_name);
            if venv.is_dir() {
                push_unique(venv.join("Lib").join("site-packages"));
                if let Ok(rd) = fs::read_dir(venv.join("lib")) {
                    for e in rd.flatten() {
                        let name = e.file_name().to_string_lossy().to_string();
                        if name.starts_with("python") {
                            push_unique(e.path().join("site-packages"));
                        }
                    }
                }
            }
        }
    }

    if let Ok(ve) = std::env::var("VIRTUAL_ENV") {
        let venv = PathBuf::from(ve);
        if venv.is_dir() {
            push_unique(venv.join("Lib").join("site-packages"));
            if let Ok(rd) = fs::read_dir(venv.join("lib")) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if name.starts_with("python") {
                        push_unique(e.path().join("site-packages"));
                    }
                }
            }
        }
    }

    roots
}

/// Collects candidate Java source roots relative to `workspace_root`.
fn java_search_roots(workspace_root: Option<&Path>, dep_paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if p.is_dir() && !roots.contains(&p) {
            roots.push(p);
        }
    };

    for dp in dep_paths {
        push_unique(dp.clone());
        let mj = dp.join("src").join("main").join("java");
        if mj.is_dir() {
            push_unique(mj);
        }
    }

    if let Some(ws) = workspace_root {
        let mj = ws.join("src").join("main").join("java");
        if mj.is_dir() {
            push_unique(mj);
        }
    }

    roots
}

fn parse_imports_from_source(file: &IntelSourceFile) -> Vec<ExtractedImport> {
    let mut out = Vec::new();
    if file.language == "python" {
        for raw in file.code.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if let Some(rest) = line.strip_prefix("from ") {
                if let Some((mod_part, items_part)) = rest.split_once(" import ") {
                    let module_path = mod_part.trim().trim_start_matches('.');
                    if module_path.is_empty() {
                        continue;
                    }
                    for item in items_part.split(',') {
                        let it = item.trim().trim_matches(['(', ')']).trim();
                        if it.is_empty() || it == "*" {
                            continue;
                        }
                        if let Some((sym, al)) = it.split_once(" as ") {
                            out.push(ExtractedImport {
                                language: "python".to_string(),
                                module_path: module_path.to_string(),
                                symbol: Some(sym.trim().to_string()),
                                alias: Some(al.trim().to_string()),
                            });
                        } else {
                            out.push(ExtractedImport {
                                language: "python".to_string(),
                                module_path: module_path.to_string(),
                                symbol: Some(it.to_string()),
                                alias: None,
                            });
                        }
                    }
                }
            } else if let Some(rest) = line.strip_prefix("import ") {
                for item in rest.split(',') {
                    let it = item.trim();
                    if it.is_empty() {
                        continue;
                    }
                    if let Some((mp, al)) = it.split_once(" as ") {
                        out.push(ExtractedImport {
                            language: "python".to_string(),
                            module_path: mp.trim().to_string(),
                            symbol: None,
                            alias: Some(al.trim().to_string()),
                        });
                    } else {
                        out.push(ExtractedImport {
                            language: "python".to_string(),
                            module_path: it.to_string(),
                            symbol: None,
                            alias: None,
                        });
                    }
                }
            }
        }
    } else if file.language == "java" {
        for raw in file.code.lines() {
            let line = raw.split("//").next().unwrap_or("").trim();
            if let Some(rest) = line.strip_prefix("import ") {
                let rest = rest.trim().strip_prefix("static ").unwrap_or(rest).trim();
                let fq = rest.trim_end_matches(';').trim();
                if fq.is_empty() || fq.ends_with(".*") {
                    continue;
                }
                let sym = fq.rsplit('.').next().map(ToString::to_string);
                out.push(ExtractedImport {
                    language: "java".to_string(),
                    module_path: fq.to_string(),
                    symbol: sym,
                    alias: None,
                });
            }
        }
    }
    out
}

fn resolve_python_module_file(roots: &[PathBuf], module_path: &str) -> Option<PathBuf> {
    let parts: Vec<&str> = module_path.split('.').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    for root in roots {
        let mut p = root.clone();
        for seg in &parts {
            p.push(seg);
        }
        let py_file = p.with_extension("py");
        if py_file.is_file() {
            return Some(py_file);
        }
        let init_file = p.join("__init__.py");
        if init_file.is_file() {
            return Some(init_file);
        }
        let pyi_file = p.with_extension("pyi");
        if pyi_file.is_file() {
            return Some(pyi_file);
        }
    }
    None
}

fn resolve_java_class_file(roots: &[PathBuf], fq_class: &str) -> Option<PathBuf> {
    let parts: Vec<&str> = fq_class.split('.').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    for root in roots {
        let mut p = root.clone();
        for seg in &parts {
            p.push(seg);
        }
        let java_file = p.with_extension("java");
        if java_file.is_file() {
            return Some(java_file);
        }
    }
    None
}

type ExtractedFn = (String, Option<String>, Vec<String>, Vec<NormalizedNode>);

struct ExternalSummarizeCtx<'a> {
    language: &'a str,
    requested_symbols: &'a BTreeSet<String>,
    model_packs: &'a ModelPackStore,
    module_tail: Option<&'a str>,
}

fn collect_all_fns(
    node: &NormalizedNode,
    enclosing: Option<&str>,
    out: &mut Vec<ExtractedFn>,
) {
    match &node.kind {
        NormalizedKind::FunctionDefinition { name, params, body } => {
            out.push((
                name.clone(),
                enclosing.map(ToString::to_string),
                params.clone(),
                body.clone(),
            ));
            for stmt in body {
                collect_all_fns(stmt, Some(name), out);
            }
        }
        NormalizedKind::Block(stmts) => {
            for s in stmts {
                collect_all_fns(s, enclosing, out);
            }
        }
        NormalizedKind::If {
            consequent,
            alternate,
            ..
        } => {
            collect_all_fns(consequent, enclosing, out);
            if let Some(a) = alternate {
                collect_all_fns(a, enclosing, out);
            }
        }
        NormalizedKind::Try {
            body,
            catch_clauses,
            finally_clause,
        } => {
            collect_all_fns(body, enclosing, out);
            for cc in catch_clauses {
                collect_all_fns(cc, enclosing, out);
            }
            if let Some(f) = finally_clause {
                collect_all_fns(f, enclosing, out);
            }
        }
        NormalizedKind::Catch { body, .. }
        | NormalizedKind::For { body, .. }
        | NormalizedKind::While { body, .. }
        | NormalizedKind::DoWhile { body, .. } => collect_all_fns(body, enclosing, out),
        _ => {}
    }
}

fn collect_callees_in_nodes(nodes: &[NormalizedNode], out: &mut BTreeSet<String>) {
    fn walk(n: &NormalizedNode, out: &mut BTreeSet<String>) {
        match &n.kind {
            NormalizedKind::Call { callee, arguments, .. } => {
                let tail = callee
                    .rsplit('.')
                    .next()
                    .unwrap_or(callee)
                    .trim()
                    .to_ascii_lowercase();
                if !tail.is_empty() {
                    out.insert(tail);
                }
                for a in arguments {
                    walk(a, out);
                }
            }
            NormalizedKind::Block(c) | NormalizedKind::Concat { parts: c } => {
                for x in c {
                    walk(x, out);
                }
            }
            NormalizedKind::Assignment { lhs, rhs } => {
                walk(lhs, out);
                walk(rhs, out);
            }
            NormalizedKind::If {
                condition,
                consequent,
                alternate,
            } => {
                walk(condition, out);
                walk(consequent, out);
                if let Some(a) = alternate {
                    walk(a, out);
                }
            }
            NormalizedKind::Return(e) => walk(e, out),
            NormalizedKind::For {
                init,
                condition,
                update,
                body,
            } => {
                if let Some(i) = init {
                    walk(i, out);
                }
                if let Some(c) = condition {
                    walk(c, out);
                }
                if let Some(u) = update {
                    walk(u, out);
                }
                walk(body, out);
            }
            NormalizedKind::While { condition, body }
            | NormalizedKind::DoWhile { body, condition } => {
                walk(condition, out);
                walk(body, out);
            }
            NormalizedKind::Try {
                body,
                catch_clauses,
                finally_clause,
            } => {
                walk(body, out);
                for cc in catch_clauses {
                    walk(cc, out);
                }
                if let Some(f) = finally_clause {
                    walk(f, out);
                }
            }
            NormalizedKind::Catch { body, .. } => walk(body, out),
            _ => {}
        }
    }
    for n in nodes {
        walk(n, out);
    }
}

fn summarize_external_file(
    ext_path: &Path,
    ctx_info: &ExternalSummarizeCtx<'_>,
    remaining_symbols: &mut usize,
    out_summaries: &mut BTreeMap<String, FunctionSummary>,
    out_digests: &mut Vec<(String, HashDigest)>,
) {
    let language = ctx_info.language;
    let requested_symbols = ctx_info.requested_symbols;
    let model_packs = ctx_info.model_packs;
    let module_tail = ctx_info.module_tail;
    let Ok(code) = fs::read_to_string(ext_path) else {
        return;
    };
    let path_str = ext_path.to_string_lossy().to_string();
    let mut hasher = DeterministicHasher::new("tf-deps.external-file.v1");
    hasher.update_str(language);
    hasher.update_str(&path_str);
    hasher.update_str(&code);
    out_digests.push((path_str.clone(), hasher.finish()));

    let Ok(ast) = UnifiedParser::parse(&code, language) else {
        return;
    };
    let mut norm = Normalizer::new();
    let root = norm.normalize(&ast, language);

    let mut all_fns = Vec::new();
    collect_all_fns(&root, None, &mut all_fns);
    if all_fns.is_empty() {
        return;
    }

    // Build lookup by lowercase fn_name
    let mut fn_by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, (name, _, _, _)) in all_fns.iter().enumerate() {
        fn_by_name
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(idx);
    }

    // Expand target indices up to MAX_INTERNAL_DEPTH within this same dependency file
    let mut selected: Vec<usize> = Vec::new();
    let mut seen: BTreeSet<usize> = BTreeSet::new();
    let mut frontier: Vec<usize> = Vec::new();

    for req in requested_symbols {
        let req_low = req.to_ascii_lowercase();
        let req_tail = req_low.rsplit('.').next().unwrap_or(&req_low);
        if let Some(indices) = fn_by_name.get(req_tail) {
            for &i in indices {
                if seen.insert(i) {
                    frontier.push(i);
                }
            }
        }
    }
    if frontier.is_empty() {
        return;
    }

    let mut depth = 0;
    while !frontier.is_empty() && depth <= MAX_INTERNAL_DEPTH {
        let mut next_frontier = Vec::new();
        for idx in frontier {
            selected.push(idx);
            if depth < MAX_INTERNAL_DEPTH {
                let mut callees = BTreeSet::new();
                collect_callees_in_nodes(&all_fns[idx].3, &mut callees);
                for cname in callees {
                    if let Some(c_idxs) = fn_by_name.get(&cname) {
                        for &ci in c_idxs {
                            if seen.insert(ci) {
                                next_frontier.push(ci);
                            }
                        }
                    }
                }
            }
        }
        frontier = next_frontier;
        depth += 1;
    }

    // Bottom-up summarize (helpers first, then requested entrypoints)
    // Pass `fn_ast` + `import_hints` + `enable_semantic_infer` so chained calls
    // inside external deps (`urlopen(u).read()`, `cursor().execute(s).fetchall()`,
    // `Runtime.getRuntime().exec(c)`, `new GroovyShell().evaluate(s)`) recover cleanly!
    let ext_import_hints = extract_import_hints(&code, language);
    selected.reverse();
    let mut local_summaries: BTreeMap<String, FunctionSummary> = BTreeMap::new();
    for idx in selected {
        if *remaining_symbols == 0 {
            break;
        }
        let (fn_name, enc, params, body) = &all_fns[idx];
        let fn_low = fn_name.to_ascii_lowercase();
        let fn_start_line = body.first().map(|n| n.span.start_line as u32).unwrap_or(0);
        let fn_ast = find_function_ast(&ast, fn_name, fn_start_line);
        // Never override an explicitly Curated YAML or Rust ScopeG model
        if model_packs.covers(language, fn_name) || ScopeGCatalog::lookup(language, fn_name).is_some()
        {
            continue;
        }
        let ctx = SummarizerContext {
            language,
            file_path: &path_str,
            mutation_mode: tf_summary::MutationMode::Receiver,
            model_registry: None,
            callee_summaries: &local_summaries,
            external_models_allowlisted: false,
            fn_ast,
            file_const_maps: None,
            exc_init_fields: None,
            model_packs: Some(model_packs),
            class_field_types: None,
            enable_semantic_infer: true,
            import_hints: Some(&ext_import_hints),
            inferred_collector: None,
        };
        let mut sum = summarize_function(fn_name, enc.clone(), params, body, &ctx);
        // Trust firewall: external inferred summaries cap at TrustLevel::Inferred
        sum.trust = sum.trust.min(TrustLevel::Inferred);
        for edge in &mut sum.edges {
            edge.trust = edge.trust.min(TrustLevel::Inferred);
        }
        sum.refresh_hash();

        let has_semantics = !sum.edges.is_empty();
        local_summaries.insert(fn_low.clone(), sum.clone());
        if has_semantics {
            // P0 Collision Fix: NEVER insert bare unqualified method names (`load`, `raw`, `get`)
            // into the global `out_summaries` map! Always qualify by module/class identity.
            let mut qualified_any = false;
            if let Some(mt) = module_tail {
                out_summaries.insert(format!("{}.{}", mt.to_ascii_lowercase(), fn_low), sum.clone());
                qualified_any = true;
            }
            if let Some(cls) = enc.as_deref() {
                out_summaries.insert(format!("{}.{}", cls.to_ascii_lowercase(), fn_low), sum.clone());
                qualified_any = true;
            }
            if !qualified_any {
                out_summaries.insert(format!("__ext__{fn_low}"), sum);
            }
            *remaining_symbols = remaining_symbols.saturating_sub(1);
        }
    }
}

/// Resolves and summarizes referenced external Python/Java dependencies on demand.
/// Strictly bounded (`DEFAULT_MAX_DEP_FILES`, `DEFAULT_MAX_DEP_SYMBOLS`) and fast-no-op
/// when no matching local external files exist.
pub fn resolve_external_dependencies(
    workspace_root: Option<&Path>,
    dep_paths: &[PathBuf],
    files: &[IntelSourceFile],
    unresolved_calls: &[(String, String)], // (language, callee)
    model_packs: &ModelPackStore,
    max_files: usize,
    max_symbols: usize,
) -> DepSummaryResult {
    let mut result = DepSummaryResult::default();
    if unresolved_calls.is_empty() || max_files == 0 || max_symbols == 0 {
        return result;
    }

    let workspace_basenames: BTreeSet<String> = files
        .iter()
        .map(|f| {
            Path::new(&f.file_path)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(&f.file_path))
                .to_string_lossy()
                .to_ascii_lowercase()
        })
        .collect();

    let py_roots = python_search_roots(workspace_root, dep_paths);
    let java_roots = java_search_roots(workspace_root, dep_paths);
    if py_roots.is_empty() && java_roots.is_empty() {
        return result;
    }

    // Filter out calls already covered by higher-precedence YAML / ScopeG
    let mut unresolved_py: BTreeSet<String> = BTreeSet::new();
    let mut unresolved_java: BTreeSet<String> = BTreeSet::new();
    for (lang, callee) in unresolved_calls {
        if model_packs.covers(lang, callee) || ScopeGCatalog::lookup(lang, callee).is_some() {
            continue;
        }
        let low = callee.trim().to_ascii_lowercase();
        if low.is_empty() {
            continue;
        }
        if lang == "python" {
            unresolved_py.insert(low);
        } else if lang == "java" {
            unresolved_java.insert(low);
        }
    }
    if unresolved_py.is_empty() && unresolved_java.is_empty() {
        return result;
    }

    // Collect imports from workspace files and map:
    //   target_file -> (lang, mod_tail, requested_syms, Vec<(caller_file_path, caller_alias_or_cls, requested_sym_low)>)
    type TargetEntry = (
        String,
        Option<String>,
        BTreeSet<String>,
        Vec<(String, String, String)>,
    );
    let mut target_files: BTreeMap<PathBuf, TargetEntry> = BTreeMap::new();
    let jar_files = jar_reader::collect_jar_files(dep_paths, 16);
    type JarTargetEntry = (BTreeSet<String>, Vec<(String, String)>);
    let mut jar_targets: BTreeMap<String, JarTargetEntry> = BTreeMap::new();

    for f in files {
        for imp in parse_imports_from_source(f) {
            if imp.language == "python" && !unresolved_py.is_empty() {
                if let Some(sym) = imp.symbol.as_deref() {
                    let call_name = imp.alias.as_deref().unwrap_or(sym).to_ascii_lowercase();
                    let matched: Vec<String> = unresolved_py
                        .iter()
                        .filter(|u| *u == &call_name || u.starts_with(&format!("{call_name}.")))
                        .cloned()
                        .collect();
                    if !matched.is_empty() {
                        if let Some(path) = resolve_python_module_file(&py_roots, &imp.module_path) {
                            let canon = path
                                .canonicalize()
                                .unwrap_or_else(|_| path.clone())
                                .to_string_lossy()
                                .to_ascii_lowercase();
                            if !workspace_basenames.contains(&canon) {
                                let entry = target_files.entry(path).or_insert_with(|| {
                                    (
                                        "python".to_string(),
                                        imp.module_path.rsplit('.').next().map(ToString::to_string),
                                        BTreeSet::new(),
                                        Vec::new(),
                                    )
                                });
                                entry.2.insert(sym.to_string());
                                entry.3.push((
                                    f.file_path.clone(),
                                    call_name.clone(),
                                    sym.to_ascii_lowercase(),
                                ));
                                for m in matched {
                                    if let Some((_, meth)) = m.split_once('.') {
                                        entry.2.insert(meth.to_string());
                                        entry.3.push((
                                            f.file_path.clone(),
                                            format!("{call_name}.{meth}"),
                                            meth.to_ascii_lowercase(),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                } else {
                    let prefix = imp
                        .alias
                        .as_deref()
                        .unwrap_or(&imp.module_path)
                        .to_ascii_lowercase();
                    let mod_tail = imp
                        .module_path
                        .rsplit('.')
                        .next()
                        .unwrap_or(&imp.module_path)
                        .to_ascii_lowercase();
                    let matched_methods: Vec<String> = unresolved_py
                        .iter()
                        .filter_map(|u| {
                            u.strip_prefix(&format!("{prefix}."))
                                .or_else(|| u.strip_prefix(&format!("{mod_tail}.")))
                                .map(ToString::to_string)
                        })
                        .collect();
                    if !matched_methods.is_empty() {
                        if let Some(path) = resolve_python_module_file(&py_roots, &imp.module_path) {
                            let canon = path
                                .canonicalize()
                                .unwrap_or_else(|_| path.clone())
                                .to_string_lossy()
                                .to_ascii_lowercase();
                            if !workspace_basenames.contains(&canon) {
                                let entry = target_files.entry(path).or_insert_with(|| {
                                    (
                                        "python".to_string(),
                                        Some(mod_tail.clone()),
                                        BTreeSet::new(),
                                        Vec::new(),
                                    )
                                });
                                for meth in matched_methods {
                                    let m_low = meth.to_ascii_lowercase();
                                    entry.2.insert(meth);
                                    entry.3.push((
                                        f.file_path.clone(),
                                        format!("{prefix}.{m_low}"),
                                        m_low.clone(),
                                    ));
                                    entry.3.push((
                                        f.file_path.clone(),
                                        format!("{mod_tail}.{m_low}"),
                                        m_low,
                                    ));
                                }
                            }
                        }
                    }
                }
            } else if imp.language == "java" && !unresolved_java.is_empty() {
                if let Some(cls) = imp.symbol.as_deref() {
                    let cls_low = cls.to_ascii_lowercase();
                    let mut receivers: BTreeSet<String> = BTreeSet::new();
                    receivers.insert(cls_low.clone());
                    receivers.insert(format!("new {cls_low}()"));
                    for raw_line in f.code.lines() {
                        let line = raw_line.split("//").next().unwrap_or("").trim();
                        if !line.contains(cls) {
                            continue;
                        }
                        let toks: Vec<&str> = line
                            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                            .filter(|t| !t.is_empty())
                            .collect();
                        for w in toks.windows(2) {
                            if w[0] == cls
                                && !matches!(
                                    w[1],
                                    "class" | "extends" | "implements" | "new" | "return"
                                )
                            {
                                receivers.insert(w[1].to_ascii_lowercase());
                            }
                        }
                    }
                    let matched_methods: Vec<String> = unresolved_java
                        .iter()
                        .filter_map(|u| {
                            receivers.iter().find_map(|recv| {
                                u.strip_prefix(&format!("{recv}.")).map(ToString::to_string)
                            })
                        })
                        .collect();
                    if !matched_methods.is_empty() {
                        if let Some(path) = resolve_java_class_file(&java_roots, &imp.module_path) {
                            let canon = path
                                .canonicalize()
                                .unwrap_or_else(|_| path.clone())
                                .to_string_lossy()
                                .to_ascii_lowercase();
                            if !workspace_basenames.contains(&canon) {
                                let entry = target_files.entry(path).or_insert_with(|| {
                                    (
                                        "java".to_string(),
                                        Some(cls.to_string()),
                                        BTreeSet::new(),
                                        Vec::new(),
                                    )
                                });
                                for meth in matched_methods {
                                    let m_low = meth.to_ascii_lowercase();
                                    entry.2.insert(meth);
                                    entry.3.push((
                                        f.file_path.clone(),
                                        format!("{cls_low}.{m_low}"),
                                        m_low,
                                    ));
                                }
                            }
                        } else if !jar_files.is_empty() {
                            let je = jar_targets
                                .entry(imp.module_path.clone())
                                .or_insert_with(|| (BTreeSet::new(), Vec::new()));
                            for meth in matched_methods {
                                let m_low = meth.to_ascii_lowercase();
                                je.0.insert(m_low.clone());
                                je.1.push((f.file_path.clone(), format!("{cls_low}.{m_low}")));
                            }
                        }
                    }
                }
            }
        }
    }

    let mut remaining_symbols = max_symbols;
    for (path, (lang, mod_tail, syms, bindings)) in target_files.into_iter().take(max_files) {
        if remaining_symbols == 0 {
            break;
        }
        let mut file_sums = BTreeMap::new();
        let ext_ctx = ExternalSummarizeCtx {
            language: &lang,
            requested_symbols: &syms,
            model_packs,
            module_tail: mod_tail.as_deref(),
        };
        summarize_external_file(
            &path,
            &ext_ctx,
            &mut remaining_symbols,
            &mut file_sums,
            &mut result.external_file_digests,
        );
        result.resolved_files += 1;
        result.resolved_symbols += file_sums.len();

        // Bind resolved summaries strictly into the files that actually imported them
        let mod_low = mod_tail.as_deref().map(|m| m.to_ascii_lowercase());
        for (caller_fp, local_key, sym_low) in bindings {
            let found = mod_low
                .as_deref()
                .and_then(|ml| file_sums.get(&format!("{ml}.{sym_low}")))
                .or_else(|| {
                    file_sums
                        .iter()
                        .find(|(k, _)| k.ends_with(&format!(".{sym_low}")))
                        .map(|(_, v)| v)
                });
            if let Some(sum) = found {
                result
                    .per_file_summaries
                    .entry(caller_fp)
                    .or_default()
                    .insert(local_key, sum.clone());
            }
        }
        result.summaries.extend(file_sums);
    }

    // Pure-Rust .jar bytecode fallback for Java imports not found in .java source trees
    if !jar_files.is_empty() && !jar_targets.is_empty() && remaining_symbols > 0 {
        for (fq_cls, (req_meths, bindings)) in jar_targets.into_iter().take(max_files) {
            if let Some((jar_label, digest, jar_sums)) =
                jar_reader::resolve_class_from_jars(&jar_files, &fq_cls, &req_meths)
            {
                result.external_file_digests.push((jar_label, digest));
                result.resolved_files += 1;
                result.resolved_symbols += jar_sums.len();
                for (caller_fp, local_key) in bindings {
                    if let Some(sum) = jar_sums.get(&local_key) {
                        result
                            .per_file_summaries
                            .entry(caller_fp)
                            .or_default()
                            .insert(local_key, sum.clone());
                    }
                }
                result.summaries.extend(jar_sums);
            }
        }
    }

    result
}
