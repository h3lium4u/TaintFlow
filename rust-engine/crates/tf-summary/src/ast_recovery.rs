//! Read-only AST-assisted construct recovery for expressions flattened by `Normalizer`.
//!
//! Recovers Python comprehensions (`list_comprehension`, `dict_comprehension`,
//! `set_comprehension`, `generator_expression`), conditional expressions,
//! Java fluent `Stream`/`Optional` chains, `lambda_expression`, `method_reference`,
//! `field_access`, `subscript`, `await`, and `try_with_resources_statement`
//! directly from `&AstNode` without modifying `parser` or `normalizer`.

use parser::{AstNode, NodeKind};
use std::collections::BTreeMap;
use taint::{clean_parameter_name, contains_source_expression, get_word_tokens};
use tf_arena::TaintMask;

use crate::algebra::{EdgeTransformer, PortKind};
use crate::summarizer::{FlowBundle, LocalAnalyzer};
use crate::trust::TrustLevel;

type SpanKey = (usize, usize, usize, usize);

/// Deterministic span index over a function's read-only `&AstNode` subtree.
pub(crate) struct AstSpanIndex<'a> {
    by_span: BTreeMap<SpanKey, Vec<&'a AstNode>>,
}

impl<'a> AstSpanIndex<'a> {
    pub(crate) fn build(root: Option<&'a AstNode>) -> Self {
        let mut by_span: BTreeMap<SpanKey, Vec<&'a AstNode>> = BTreeMap::new();
        if let Some(node) = root {
            Self::insert_rec(node, &mut by_span);
        }
        Self { by_span }
    }

    fn insert_rec(node: &'a AstNode, out: &mut BTreeMap<SpanKey, Vec<&'a AstNode>>) {
        let key = (
            node.span.start_line,
            node.span.start_column,
            node.span.end_line,
            node.span.end_column,
        );
        out.entry(key).or_default().push(node);
        for child in &node.children {
            Self::insert_rec(child, out);
        }
    }

    pub(crate) fn find_matching(
        &self,
        span: (usize, usize, usize, usize),
        pred: impl Fn(&AstNode) -> bool,
    ) -> Option<&'a AstNode> {
        if let Some(nodes) = self.by_span.get(&span) {
            if let Some(&n) = nodes.iter().find(|&&n| pred(n)) {
                return Some(n);
            }
        }
        None
    }
}

/// Finds the `&AstNode` subtree corresponding to a function definition by span/name.
pub fn find_function_ast<'a>(
    file_ast: &'a AstNode,
    fn_name: &str,
    fn_start_line: u32,
) -> Option<&'a AstNode> {
    let mut best: Option<&'a AstNode> = None;
    let mut best_dist = usize::MAX;
    find_fn_ast_rec(file_ast, fn_name, fn_start_line as usize, &mut best, &mut best_dist);
    best
}

fn find_fn_ast_rec<'a>(
    node: &'a AstNode,
    fn_name: &str,
    target_line: usize,
    best: &mut Option<&'a AstNode>,
    best_dist: &mut usize,
) {
    if matches!(
        &node.kind,
        NodeKind::Unknown(t)
            if matches!(
                t.as_str(),
                "function_definition" | "method_declaration" | "constructor_declaration"
            )
    ) {
        let name_matches = node
            .children
            .iter()
            .any(|c| matches!(c.kind, NodeKind::Identifier) && c.raw.trim() == fn_name);
        if name_matches {
            let dist = node.span.start_line.abs_diff(target_line);
            if dist < *best_dist {
                *best_dist = dist;
                *best = Some(node);
            }
        }
    }
    for child in &node.children {
        find_fn_ast_rec(child, fn_name, target_line, best, best_dist);
    }
}

/// Evaluates an `AstNode` expression directly inside `LocalAnalyzer` with temporary lexical scopes
/// for lambdas and comprehension target bindings.
pub(crate) fn eval_ast_expr<'a, 'b>(
    analyzer: &mut LocalAnalyzer<'a, 'b>,
    ast: &AstNode,
) -> FlowBundle {
    let line = ast.span.start_line as u32;
    let mut out = FlowBundle::default();

    let is_composite_or_call = matches!(ast.kind, NodeKind::CallExpression)
        || matches!(
            &ast.kind,
            NodeKind::Unknown(t)
                if matches!(
                    t.as_str(),
                    "method_invocation"
                        | "call"
                        | "object_creation_expression"
                        | "binary_expression"
                        | "binary_operator"
                        | "concatenation"
                        | "await"
                        | "parenthesized_expression"
                        | "cast_expression"
                        | "expression_statement"
                )
        );
    if contains_source_expression(&ast.raw, Some(analyzer.ctx.file_path))
        && !is_container_ast(ast)
        && (!is_composite_or_call || ast.children.is_empty())
    {
        out.insert(
            PortKind::Source {
                cwe_mask: TaintMask::ALL,
                line,
            },
            EdgeTransformer::source(TaintMask::ALL),
            TrustLevel::Curated,
        );
    }

    match &ast.kind {
        NodeKind::Literal => {
            // Python f-strings (`f"...{expr}..."`) may be parsed as `NodeKind::Literal` with
            // interpolation children (or raw `{...}` expressions).
            let r = ast.raw.trim_start();
            let rl = r.to_ascii_lowercase();
            if rl.starts_with("f\"")
                || rl.starts_with("f'")
                || rl.starts_with("rf\"")
                || rl.starts_with("rf'")
                || rl.starts_with("fr\"")
                || rl.starts_with("fr'")
            {
                if !ast.children.is_empty() {
                    for ch in &ast.children {
                        out.merge_from(&eval_ast_expr(analyzer, ch));
                    }
                } else {
                    let mut rest = r;
                    while let Some(o) = rest.find('{') {
                        let after = &rest[o + 1..];
                        if let Some(c) = after.find('}') {
                            for tok in get_word_tokens(&after[..c]) {
                                out.merge_from(&analyzer.lookup_token_env_only(&tok));
                            }
                            rest = &after[c + 1..];
                        } else {
                            break;
                        }
                    }
                }
            }
        }
        NodeKind::Identifier => {
            let sym = ast.raw.trim();
            out.merge_from(&analyzer.lookup_symbol_flow(sym, line));
        }
        NodeKind::CallExpression => {
            out.merge_from(&eval_ast_call(analyzer, ast, line));
        }
        NodeKind::Unknown(tag) => match tag.as_str() {
            "method_invocation" | "call" => {
                out.merge_from(&eval_ast_call(analyzer, ast, line));
            }
            "object_creation_expression" => {
                // Evaluate constructor arguments; also look up constructor summary if defined
                let args = extract_call_arg_asts(ast);
                let arg_flows: Vec<FlowBundle> =
                    args.iter().map(|a| eval_ast_expr(analyzer, a)).collect();
                let mut ctor_name = String::new();
                for ch in &ast.children {
                    if matches!(&ch.kind, NodeKind::Unknown(t) if t == "type_identifier" || t == "scoped_type_identifier")
                    {
                        ctor_name = ch.raw.trim().to_string();
                        break;
                    }
                }
                out.merge_from(&analyzer.invoke_callee_with_flows(&ctor_name, None, &arg_flows, line, &ast.raw));
            }
            "list_comprehension" | "set_comprehension" | "generator_expression" => {
                out.merge_from(&eval_python_comprehension(analyzer, ast, false));
            }
            "dict_comprehension" => {
                out.merge_from(&eval_python_comprehension(analyzer, ast, true));
            }
            "lambda_expression" => {
                // Standalone lambda value (not immediately invoked): propagate body over captured vars
                if let Some(body) = ast.children.last() {
                    out.merge_from(&eval_ast_expr(analyzer, body));
                }
            }
            "conditional_expression" | "ternary_expression" => {
                // Python: `[then, cond, else]`; Java ternary: `[cond, then, else]`
                if ast.children.len() >= 3 {
                    let (cond_node, then_node, else_node) = if tag == "conditional_expression" {
                        (&ast.children[1], &ast.children[0], &ast.children[2])
                    } else {
                        (&ast.children[0], &ast.children[1], &ast.children[2])
                    };
                    if let Some(const_branch) =
                        crate::const_eval::eval_const_expr(&cond_node.raw, &analyzer.const_env)
                            .and_then(|v| v.as_truthy())
                    {
                        let chosen = if const_branch { then_node } else { else_node };
                        out.merge_from(&eval_ast_expr(analyzer, chosen));
                    } else {
                        let fa = eval_ast_expr(analyzer, then_node);
                        let fb = eval_ast_expr(analyzer, else_node);
                        out.merge_from(&FlowBundle::join(&fa, &fb));
                    }
                } else {
                    for ch in &ast.children {
                        out.merge_from(&eval_ast_expr(analyzer, ch));
                    }
                }
            }
            "subscript" | "array_access" => {
                if ast.children.len() >= 2 {
                    let base = &ast.children[0];
                    let idx_node = &ast.children[1];
                    let base_name = base.raw.trim();
                    if let Some(Some(elems)) = analyzer.list_elems.get(base_name) {
                        if let Some(crate::const_eval::ConstVal::Int(raw_i)) =
                            crate::const_eval::eval_const_expr(&idx_node.raw, &analyzer.const_env)
                        {
                            let idx_opt = if raw_i < 0 {
                                (elems.len() as i64).checked_add(raw_i)
                            } else {
                                Some(raw_i)
                            };
                            if let Some(pos) = idx_opt.filter(|&i| i >= 0 && (i as usize) < elems.len()) {
                                out.merge_from(&elems[pos as usize]);
                                return out;
                            }
                        }
                    }
                    if analyzer.is_const_literal_map(base_name) {
                        return out;
                    }
                    if let Some(kmap) = analyzer.map_key_envs.get(base_name) {
                        if !analyzer.map_unknown_keys.contains(base_name) {
                            if let Some(crate::const_eval::ConstVal::Str(k)) =
                                crate::const_eval::eval_const_expr(&idx_node.raw, &analyzer.const_env)
                            {
                                if let Some(fb) = kmap.get(&k) {
                                    out.merge_from(fb);
                                }
                                return out;
                            }
                        }
                    }
                }
                if let Some(base) = ast.children.first() {
                    out.merge_from(&eval_ast_expr(analyzer, base));
                }
            }
            "field_access" | "attribute" => {
                let dotted = ast.raw.trim();
                let sym_flow = analyzer.lookup_symbol_flow(dotted, line);
                if !sym_flow.is_empty() {
                    out.merge_from(&sym_flow);
                } else if let Some(recv) = ast.children.first() {
                    // Only propagate receiver flow if this specific field is not explicitly isolated as safe
                    let field_name = ast
                        .children
                        .last()
                        .map(|n| n.raw.trim())
                        .unwrap_or("");
                    let base_name = recv.raw.trim();
                    if !analyzer.has_explicit_isolated_field(base_name, field_name) {
                        out.merge_from(&eval_ast_expr(analyzer, recv));
                    }
                }
            }
            "await" | "parenthesized_expression" | "cast_expression" | "expression_statement" => {
                if let Some(inner) = ast.children.last() {
                    out.merge_from(&eval_ast_expr(analyzer, inner));
                }
            }
            "list" | "tuple" | "set" | "dictionary" | "array_initializer" => {
                for ch in &ast.children {
                    out.merge_from(&eval_ast_expr(analyzer, ch));
                }
            }
            "pair" => {
                // dict key: value — propagate both (primarily value at child[1])
                for ch in &ast.children {
                    out.merge_from(&eval_ast_expr(analyzer, ch));
                }
            }
            "binary_expression" | "binary_operator" | "concatenation" | "string"
            | "interpolation" | "f_string" | "formatted_string" => {
                for ch in &ast.children {
                    out.merge_from(&eval_ast_expr(analyzer, ch));
                }
                if ast.children.is_empty() {
                    for tok in get_word_tokens(&ast.raw) {
                        out.merge_from(&analyzer.lookup_token_env_only(&tok));
                    }
                }
            }
            _ => {
                // Default-deny preserve child flows
                for ch in &ast.children {
                    out.merge_from(&eval_ast_expr(analyzer, ch));
                }
                if ast.children.is_empty() {
                    for tok in get_word_tokens(&ast.raw) {
                        out.merge_from(&analyzer.lookup_token_env_only(&tok));
                    }
                }
            }
        },
        NodeKind::Block => {
            for ch in &ast.children {
                out.merge_from(&eval_ast_expr(analyzer, ch));
            }
        }
        _ => {
            for ch in &ast.children {
                out.merge_from(&eval_ast_expr(analyzer, ch));
            }
        }
    }

    out
}

fn is_container_ast(ast: &AstNode) -> bool {
    match &ast.kind {
        NodeKind::Block => true,
        NodeKind::Unknown(t) => matches!(
            t.as_str(),
            "list_comprehension"
                | "dict_comprehension"
                | "set_comprehension"
                | "generator_expression"
                | "conditional_expression"
                | "ternary_expression"
                | "lambda_expression"
                | "lambda"
                | "list"
                | "tuple"
                | "set"
                | "dictionary"
                | "array_initializer"
                | "pair"
        ),
        _ => false,
    }
}

fn extract_call_arg_asts(ast: &AstNode) -> Vec<AstNode> {
    for ch in ast.children.iter().rev() {
        if matches!(&ch.kind, NodeKind::Unknown(t) if t == "argument_list") {
            return ch.children.clone();
        }
    }
    Vec::new()
}

/// Decomposes both Python (`obj.method(args)` / `fn(args)`) and Java (`obj.method(args)` /
/// `java.util.List.of(id).stream().map(x -> x)...`) call AST nodes recursively.
fn eval_ast_call<'a, 'b>(
    analyzer: &mut LocalAnalyzer<'a, 'b>,
    ast: &AstNode,
    line: u32,
) -> FlowBundle {
    let mut arg_list_idx = None;
    for (idx, ch) in ast.children.iter().enumerate().rev() {
        if matches!(&ch.kind, NodeKind::Unknown(t) if t == "argument_list") {
            arg_list_idx = Some(idx);
            break;
        }
    }

    let Some(arg_idx) = arg_list_idx else {
        let mut out = FlowBundle::default();
        for ch in &ast.children {
            out.merge_from(&eval_ast_expr(analyzer, ch));
        }
        return out;
    };

    let arg_nodes = &ast.children[arg_idx].children;
    let prefix = &ast.children[..arg_idx];

    match prefix.len() {
        0 => FlowBundle::default(),
        1 => {
            let fn_node = &prefix[0];
            // Python `obj.meth(args)` puts an `attribute` node at prefix[0]
            if matches!(&fn_node.kind, NodeKind::Unknown(t) if t == "attribute")
                && fn_node.children.len() >= 2
            {
                let recv_node = &fn_node.children[0];
                let meth_node = fn_node.children.last().unwrap();
                let recv_flow = eval_ast_expr(analyzer, recv_node);
                let qualified_callee = format!("{}.{}", recv_node.raw.trim(), meth_node.raw.trim());
                let arg_flows: Vec<FlowBundle> =
                    arg_nodes.iter().map(|a| eval_ast_expr(analyzer, a)).collect();
                return analyzer.invoke_callee_with_ast_args(
                    &qualified_callee,
                    Some((recv_node.raw.trim(), recv_flow)),
                    arg_nodes,
                    &arg_flows,
                    line,
                    &ast.raw,
                );
            }

            let callee_name = fn_node.raw.trim();
            let arg_flows: Vec<FlowBundle> =
                arg_nodes.iter().map(|a| eval_ast_expr(analyzer, a)).collect();
            analyzer.invoke_callee_with_ast_args(
                callee_name,
                None,
                arg_nodes,
                &arg_flows,
                line,
                &ast.raw,
            )
        }
        _ => {
            // Java `object . [type_arguments] . method_name (args)`
            let recv_node = &prefix[0];
            let meth_node = prefix.last().unwrap();
            let meth_name = meth_node.raw.trim();
            let recv_raw = recv_node.raw.trim();
            let qualified_callee = if recv_raw.is_empty() {
                meth_name.to_string()
            } else {
                format!("{recv_raw}.{meth_name}")
            };

            // Evaluate receiver AST recursively (even if receiver is a Call / Stream / Optional!)
            let recv_flow = eval_ast_expr(analyzer, recv_node);

            // Evaluate arguments EXCEPT defer lambda/method_reference if handled as higher-order arg
            let mut arg_flows: Vec<FlowBundle> = Vec::with_capacity(arg_nodes.len());
            for a in arg_nodes {
                if is_higher_order_arg_ast(a) {
                    // Lambda/method_reference evaluated with incoming `recv_flow`
                    arg_flows.push(eval_higher_order_ast(analyzer, a, &recv_flow, line));
                } else {
                    arg_flows.push(eval_ast_expr(analyzer, a));
                }
            }

            analyzer.invoke_callee_with_ast_args(
                &qualified_callee,
                Some((recv_raw, recv_flow)),
                arg_nodes,
                &arg_flows,
                line,
                &ast.raw,
            )
        }
    }
}

pub(crate) fn is_higher_order_arg_ast(ast: &AstNode) -> bool {
    matches!(
        &ast.kind,
        NodeKind::Unknown(t) if t == "lambda_expression" || t == "method_reference" || t == "lambda"
    )
}

pub(crate) fn eval_higher_order_ast<'a, 'b>(
    analyzer: &mut LocalAnalyzer<'a, 'b>,
    fn_ast: &AstNode,
    input_flow: &FlowBundle,
    line: u32,
) -> FlowBundle {
    match &fn_ast.kind {
        NodeKind::Unknown(tag) if tag == "lambda_expression" || tag == "lambda" => {
            let params = extract_lambda_params(fn_ast);
            let Some(body) = fn_ast.children.last() else {
                return input_flow.clone();
            };
            let saved = analyzer.push_temp_bindings(&params, input_flow);
            let res = eval_lambda_body(analyzer, body);
            analyzer.pop_temp_bindings(saved);
            res
        }
        NodeKind::Unknown(tag) if tag == "method_reference" => {
            let raw_ref = fn_ast.raw.trim();
            let (recv_name, target) = if let Some((lhs, rhs)) = raw_ref.split_once("::") {
                (Some(lhs.trim()), format!("{}.{}", lhs.trim(), rhs.trim()))
            } else {
                (None, raw_ref.replace("::", "."))
            };
            let fake_args = [input_flow.clone()];
            // Supply `input_flow` both as arg[0] (static refs like `Cls::wrap`) and as
            // receiver (unbound instance refs like `String::trim`), while keeping `recv_name`
            // intact for constant-map lookups like `ALLOWLIST::get`.
            let recv_pair = recv_name.map(|r| (r, input_flow.clone()));
            analyzer.invoke_callee_with_flows(&target, recv_pair, &fake_args, line, &fn_ast.raw)
        }
        _ => eval_ast_expr(analyzer, fn_ast),
    }
}

fn eval_lambda_body<'a, 'b>(analyzer: &mut LocalAnalyzer<'a, 'b>, body: &AstNode) -> FlowBundle {
    if matches!(body.kind, NodeKind::Block) {
        let mut ret = FlowBundle::default();
        for stmt in &body.children {
            if matches!(stmt.kind, NodeKind::ReturnStatement) {
                for ch in &stmt.children {
                    ret.merge_from(&eval_ast_expr(analyzer, ch));
                }
            } else {
                ret.merge_from(&eval_ast_expr(analyzer, stmt));
            }
        }
        ret
    } else {
        eval_ast_expr(analyzer, body)
    }
}

fn extract_lambda_params(ast: &AstNode) -> Vec<String> {
    let mut params = Vec::new();
    for ch in ast.children.iter().take(ast.children.len().saturating_sub(1)) {
        collect_param_identifiers(ch, &mut params);
    }
    params
}

fn collect_param_identifiers(ast: &AstNode, out: &mut Vec<String>) {
    match &ast.kind {
        NodeKind::Identifier => {
            let c = clean_parameter_name(&ast.raw);
            if !c.is_empty() {
                out.push(c);
            }
        }
        _ => {
            for ch in &ast.children {
                collect_param_identifiers(ch, out);
            }
        }
    }
}

fn eval_python_comprehension<'a, 'b>(
    analyzer: &mut LocalAnalyzer<'a, 'b>,
    ast: &AstNode,
    is_dict: bool,
) -> FlowBundle {
    if ast.children.is_empty() {
        return FlowBundle::default();
    }

    let mut saved_bindings = Vec::new();
    for clause in &ast.children[1..] {
        if matches!(&clause.kind, NodeKind::Unknown(t) if t == "for_in_clause") {
            // `for_in_clause` named children: [left (target), right (iterable)] (skip "async" if present)
            let named: Vec<&AstNode> = clause
                .children
                .iter()
                .filter(|c| c.raw.trim() != "async")
                .collect();
            if named.len() >= 2 {
                let target_ast = named[0];
                let iter_ast = named[1];
                let iter_flow = eval_ast_expr(analyzer, iter_ast);
                let mut targets = Vec::new();
                collect_param_identifiers(target_ast, &mut targets);
                saved_bindings.push(analyzer.push_temp_bindings(&targets, &iter_flow));
            }
        }
    }

    let out_node = &ast.children[0];
    let result = if is_dict && matches!(&out_node.kind, NodeKind::Unknown(t) if t == "pair") {
        let mut combined = FlowBundle::default();
        for ch in &out_node.children {
            combined.merge_from(&eval_ast_expr(analyzer, ch));
        }
        combined
    } else {
        eval_ast_expr(analyzer, out_node)
    };

    for saved in saved_bindings.into_iter().rev() {
        analyzer.pop_temp_bindings(saved);
    }
    result
}

/// Checks if a Java `AstNode` local declaration / assignment reveals a variable's concrete class type
/// (e.g. `UserDto dto = new UserDto()` -> `("dto", "UserDto")`).
pub(crate) fn extract_var_types_from_ast(
    ast: Option<&AstNode>,
    model_packs: Option<&crate::model_pack::ModelPackStore>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(root) = ast {
        extract_var_types_rec(root, model_packs, &mut out);
    }
    out
}

fn extract_var_types_rec(
    node: &AstNode,
    model_packs: Option<&crate::model_pack::ModelPackStore>,
    out: &mut BTreeMap<String, String>,
) {
    // Python `with <factory>(...) as fh:` — bind `fh -> "filewriter"` using declarative
    // YAML `safe_receivers.factories` so local/in-memory writes never trigger HTTP XSS (CWE-79).
    if matches!(&node.kind, NodeKind::Unknown(t) if t == "as_pattern" || t == "with_item") {
        let raw_low = node.raw.trim().to_ascii_lowercase();
        let head = raw_low.split('(').next().unwrap_or("").trim();
        let is_file_ctor = head.ends_with(".open")
            || model_packs.is_some_and(|p| p.is_safe_receiver_factory("python", head))
            || (model_packs.is_none()
                && matches!(
                    head,
                    "open"
                        | "io.open"
                        | "codecs.open"
                        | "tempfile.namedtemporaryfile"
                        | "tempfile.temporaryfile"
                        | "namedtemporaryfile"
                        | "temporaryfile"
                        | "io.stringio"
                        | "io.bytesio"
                        | "stringio"
                        | "bytesio"
                ));
        if is_file_ctor {
            if let Some((_, rhs)) = node.raw.rsplit_once(" as ") {
                let target = rhs.trim().trim_end_matches(':').trim();
                if !target.is_empty()
                    && target.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    out.insert(target.to_string(), "filewriter".to_string());
                }
            }
        }
    }
    if matches!(
        &node.kind,
        NodeKind::Unknown(t)
            if t == "local_variable_declaration" || t == "resource" || t == "formal_parameter"
    ) {
        let mut type_name: Option<String> = None;
        for ch in &node.children {
            match &ch.kind {
                NodeKind::Unknown(t)
                    if t == "type_identifier"
                        || t == "generic_type"
                        || t == "scoped_type_identifier" =>
                {
                    let base = ch.raw.split('<').next().unwrap_or(&ch.raw).trim();
                    let short = base.rsplit('.').next().unwrap_or(base).trim();
                    if !short.is_empty() {
                        type_name = Some(short.to_string());
                    }
                }
                NodeKind::VariableDeclarator | NodeKind::Unknown(_)
                    if matches!(&ch.kind, NodeKind::VariableDeclarator)
                        || matches!(&ch.kind, NodeKind::Unknown(u) if u == "variable_declarator") =>
                {
                    if let (Some(ty), Some(id_node)) = (&type_name, ch.children.first()) {
                        let var = id_node.raw.trim();
                        if !var.is_empty() {
                            out.insert(var.to_string(), ty.to_ascii_lowercase());
                        }
                    }
                }
                NodeKind::Identifier => {
                    // Tree-sitter `resource` puts variable Identifier directly alongside type
                    if let Some(ty) = &type_name {
                        let var = ch.raw.trim();
                        if !var.is_empty() {
                            out.entry(var.to_string())
                                .or_insert_with(|| ty.to_ascii_lowercase());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    for ch in &node.children {
        extract_var_types_rec(ch, model_packs, out);
    }
}

/// Extracts identifiers of immutable/constant-literal maps or dicts from an AST
/// (`Map.of(...)`, `ImmutableMap.of(...)`, or Python `{k: "lit" | ["lit"]}`).
pub fn extract_const_literal_maps_from_ast(ast: &AstNode) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    collect_const_maps_rec(ast, &mut out);
    out
}

fn is_const_literal_or_lit_list(node: &AstNode) -> bool {
    match &node.kind {
        NodeKind::Literal => true,
        NodeKind::Unknown(t) if t == "list" || t == "tuple" || t == "array_initializer" => {
            node.children.iter().all(is_const_literal_or_lit_list)
        }
        _ => false,
    }
}

fn rhs_is_const_literal_map(rhs: &AstNode) -> bool {
    let raw_trimmed = rhs.raw.trim();
    if matches!(&rhs.kind, NodeKind::Unknown(t) if t == "dictionary") {
        let mut saw_pair = false;
        for ch in &rhs.children {
            if matches!(&ch.kind, NodeKind::Unknown(t) if t == "pair") {
                saw_pair = true;
                if ch.children.len() < 2 || !is_const_literal_or_lit_list(&ch.children[1]) {
                    return false;
                }
            }
        }
        return saw_pair;
    }
    if matches!(&rhs.kind, NodeKind::Unknown(t) if t == "method_invocation")
        || matches!(rhs.kind, NodeKind::CallExpression)
    {
        let call_head = raw_trimmed.split('(').next().unwrap_or("").trim();
        if call_head == "Map.of" || call_head == "ImmutableMap.of" {
            let args = extract_call_arg_asts(rhs);
            return !args.is_empty()
                && args
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| i % 2 == 1)
                    .all(|(_, a)| matches!(a.kind, NodeKind::Literal));
        }
    }
    false
}

fn collect_const_maps_rec(node: &AstNode, out: &mut std::collections::BTreeSet<String>) {
    match &node.kind {
        NodeKind::AssignmentExpression => {
            if node.children.len() >= 2 {
                let lhs_var = node.children[0].raw.trim();
                let rhs = node.children.last().unwrap();
                if !lhs_var.is_empty() && !lhs_var.contains('.') && rhs_is_const_literal_map(rhs) {
                    out.insert(lhs_var.to_string());
                }
            }
        }
        NodeKind::VariableDeclarator | NodeKind::Unknown(_)
            if (matches!(node.kind, NodeKind::VariableDeclarator)
                || matches!(&node.kind, NodeKind::Unknown(t) if t == "variable_declarator"))
                && node.children.len() >= 2 =>
        {
            let lhs_var = node.children[0].raw.trim();
            let rhs = node.children.last().unwrap();
            if !lhs_var.is_empty() && rhs_is_const_literal_map(rhs) {
                out.insert(lhs_var.to_string());
            }
        }
        _ => {}
    }
    for ch in &node.children {
        collect_const_maps_rec(ch, out);
    }
}
