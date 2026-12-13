//! Alpha-normalizing canonicalizer over `NormalizedNode` in deterministic AST/span order.
//!
//! Guarantees:
//! - Strips `NormalizedNode.id` (which contains random UUIDv4s from `Normalizer`).
//! - Alpha-renames formal parameters (`@p0`, `@p1`, ...), local variables (`@v0`, `@v1`, ...),
//!   and the enclosing function's own name (`@self_fn`) for recursive self-calls.
//! - Preserves external callee names, field names, literals, control-flow structure, and `MutationMode`.

use normalizer::{NormalizedKind, NormalizedNode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tf_arena::{DeterministicHasher, HashDigest};

use crate::algebra::MutationMode;

/// Deterministic alpha-normalized BLAKE3 digest of a function's IR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CanonicalIrHash(pub HashDigest);

struct AlphaEnv {
    own_fn_name: String,
    params: BTreeMap<String, String>,
    locals: BTreeMap<String, String>,
    next_local: usize,
}

impl AlphaEnv {
    fn new(own_fn_name: &str, param_names: &[String]) -> Self {
        let mut params = BTreeMap::new();
        for (idx, p) in param_names.iter().enumerate() {
            let clean = taint::clean_parameter_name(p);
            if !clean.is_empty() {
                params.insert(clean, format!("@p{idx}"));
            }
        }
        Self {
            own_fn_name: own_fn_name.to_string(),
            params,
            locals: BTreeMap::new(),
            next_local: 0,
        }
    }

    fn bind_local(&mut self, name: &str) -> String {
        if let Some(p) = self.params.get(name) {
            return p.clone();
        }
        if let Some(v) = self.locals.get(name) {
            return v.clone();
        }
        let assigned = format!("@v{}", self.next_local);
        self.next_local += 1;
        self.locals.insert(name.to_string(), assigned.clone());
        assigned
    }

    fn resolve_ident(&self, ident: &str) -> String {
        // Handle dotted member access like `localVar.field` or `param.field`
        if let Some(dot) = ident.find('.') {
            let base = &ident[..dot];
            let tail = &ident[dot..];
            if base == "this" || base == "self" {
                return format!("@this{tail}");
            }
            if let Some(p) = self.params.get(base) {
                return format!("{p}{tail}");
            }
            if let Some(v) = self.locals.get(base) {
                return format!("{v}{tail}");
            }
            return ident.to_string();
        }

        if ident == "this" || ident == "self" {
            return "@this".to_string();
        }
        if let Some(p) = self.params.get(ident) {
            return p.clone();
        }
        if let Some(v) = self.locals.get(ident) {
            return v.clone();
        }
        ident.to_string()
    }

    fn normalize_callee(&self, callee: &str) -> String {
        if callee == self.own_fn_name {
            return "@self_fn".to_string();
        }
        if let Some(dot) = callee.find('.') {
            let recv = &callee[..dot];
            let method = &callee[dot..];
            if recv == "this" || recv == "self" {
                if callee[dot + 1..] == *self.own_fn_name {
                    return "@this.@self_fn".to_string();
                }
                return format!("@this{method}");
            }
            if let Some(p) = self.params.get(recv) {
                return format!("{p}{method}");
            }
            if let Some(v) = self.locals.get(recv) {
                return format!("{v}{method}");
            }
        }
        callee.to_string()
    }
}

/// Computes an alpha-normalized BLAKE3 digest for a function definition's body.
///
/// Two functions differing only in function name, parameter names, or local variable
/// names produce the exact same `CanonicalIrHash`.
pub fn hash_alpha_normalized_function(
    fn_name: &str,
    params: &[String],
    body: &[NormalizedNode],
    language: &str,
    mutation_mode: MutationMode,
) -> CanonicalIrHash {
    let fn_start_line = body
        .first()
        .map(|n| n.span.start_line)
        .unwrap_or(0);
    let mut env = AlphaEnv::new(fn_name, params);
    let mut h = DeterministicHasher::new("tf-summary.canonical-ir.v1");
    h.update_str(language);
    h.update_u8(match mutation_mode {
        MutationMode::Receiver => 0,
        MutationMode::Aliased => 1,
    });
    h.update_u32(params.len() as u32);
    h.update_u32(body.len() as u32);
    for stmt in body {
        hash_node(stmt, fn_start_line, &mut env, &mut h);
    }
    CanonicalIrHash(h.finish())
}

fn hash_node(
    node: &NormalizedNode,
    fn_start_line: usize,
    env: &mut AlphaEnv,
    h: &mut DeterministicHasher,
) {
    // Deliberately ignore `node.id` (UUIDv4). Hash relative line offset from function start
    // so edits above a function preserve cache hits while internal line shifts update witness spans.
    h.update_u32(node.span.start_line.saturating_sub(fn_start_line) as u32);
    match &node.kind {
        NormalizedKind::Call {
            callee,
            arguments,
            star_args,
            kw_args,
        } => {
            h.update_u8(1);
            h.update_str(&env.normalize_callee(callee));
            h.update_u32(arguments.len() as u32);
            for arg in arguments {
                hash_node(arg, fn_start_line, env, h);
            }
            match star_args {
                Some(sa) => {
                    h.update_u8(1);
                    h.update_str(&env.resolve_ident(sa));
                }
                None => h.update_u8(0),
            }
            match kw_args {
                Some(ka) => {
                    h.update_u8(1);
                    h.update_str(&env.resolve_ident(ka));
                }
                None => h.update_u8(0),
            }
        }
        NormalizedKind::Assignment { lhs, rhs } => {
            h.update_u8(2);
            // Hash RHS first if it reads variables before binding a fresh LHS local
            hash_node(rhs, fn_start_line, env, h);
            if let NormalizedKind::Identifier(name) = &lhs.kind {
                if !name.contains('.') && name != "this" && name != "self" {
                    let bound = env.bind_local(name);
                    h.update_u8(4);
                    h.update_str(&bound);
                } else {
                    hash_node(lhs, fn_start_line, env, h);
                }
            } else {
                hash_node(lhs, fn_start_line, env, h);
            }
        }
        NormalizedKind::Concat { parts } => {
            h.update_u8(3);
            h.update_u32(parts.len() as u32);
            for p in parts {
                hash_node(p, fn_start_line, env, h);
            }
        }
        NormalizedKind::Identifier(name) => {
            h.update_u8(4);
            h.update_str(&env.resolve_ident(name));
        }
        NormalizedKind::Literal(val) => {
            h.update_u8(5);
            h.update_str(val);
        }
        NormalizedKind::Block(stmts) => {
            h.update_u8(6);
            h.update_u32(stmts.len() as u32);
            if stmts.is_empty() && !node.raw.trim().is_empty() {
                h.update_u8(1);
                h.update_str(&env.resolve_ident(node.raw.trim()));
            } else {
                h.update_u8(0);
            }
            for s in stmts {
                hash_node(s, fn_start_line, env, h);
            }
        }
        NormalizedKind::Import {
            class_name,
            full_path,
        } => {
            h.update_u8(7);
            h.update_str(class_name);
            h.update_str(full_path);
        }
        NormalizedKind::TypeDeclaration {
            name,
            declared_type,
        } => {
            h.update_u8(8);
            let bound = env.bind_local(name);
            h.update_str(&bound);
            h.update_str(declared_type);
        }
        NormalizedKind::If {
            condition,
            consequent,
            alternate,
        } => {
            h.update_u8(9);
            hash_node(condition, fn_start_line, env, h);
            hash_node(consequent, fn_start_line, env, h);
            match alternate {
                Some(alt) => {
                    h.update_u8(1);
                    hash_node(alt, fn_start_line, env, h);
                }
                None => h.update_u8(0),
            }
        }
        NormalizedKind::Unknown(tag) => {
            h.update_u8(10);
            h.update_str(tag);
            // Strip local variable names heuristically in unknown raw tokens? No, tag + raw length-prefixed
            // keeps unknown constructs distinguishable when semantics differ.
            h.update_str(&node.raw);
        }
        NormalizedKind::FunctionDefinition { name, params, body } => {
            h.update_u8(11);
            // Nested function definition gets its own local alpha scope
            let mut nested = AlphaEnv::new(name, params);
            h.update_u32(params.len() as u32);
            h.update_u32(body.len() as u32);
            for s in body {
                hash_node(s, fn_start_line, &mut nested, h);
            }
        }
        NormalizedKind::Return(expr) => {
            h.update_u8(12);
            hash_node(expr, fn_start_line, env, h);
        }
        NormalizedKind::For {
            init,
            condition,
            update,
            body,
        } => {
            h.update_u8(13);
            for opt in [init, condition, update] {
                match opt {
                    Some(n) => {
                        h.update_u8(1);
                        hash_node(n, fn_start_line, env, h);
                    }
                    None => h.update_u8(0),
                }
            }
            hash_node(body, fn_start_line, env, h);
        }
        NormalizedKind::While { condition, body } => {
            h.update_u8(14);
            hash_node(condition, fn_start_line, env, h);
            hash_node(body, fn_start_line, env, h);
        }
        NormalizedKind::DoWhile { body, condition } => {
            h.update_u8(15);
            hash_node(body, fn_start_line, env, h);
            hash_node(condition, fn_start_line, env, h);
        }
        NormalizedKind::Try {
            body,
            catch_clauses,
            finally_clause,
        } => {
            h.update_u8(16);
            hash_node(body, fn_start_line, env, h);
            h.update_u32(catch_clauses.len() as u32);
            for c in catch_clauses {
                hash_node(c, fn_start_line, env, h);
            }
            match finally_clause {
                Some(fin) => {
                    h.update_u8(1);
                    hash_node(fin, fn_start_line, env, h);
                }
                None => h.update_u8(0),
            }
        }
        NormalizedKind::Catch { parameter, body } => {
            h.update_u8(17);
            match parameter {
                Some(p) => {
                    h.update_u8(1);
                    let bound = env.bind_local(p);
                    h.update_str(&bound);
                }
                None => h.update_u8(0),
            }
            hash_node(body, fn_start_line, env, h);
        }
    }
}
