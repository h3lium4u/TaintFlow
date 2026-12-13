//! Pure-Rust deterministic intraprocedural constant propagation & dead-branch evaluator.
//!
//! Evaluates simple compile-time integer, boolean, char, and string constant expressions
//! (`int num = 106; (7 * 42) - num > 200`, `"ABC".charAt(1)`, `guess == 'B'`) with strict
//! fail-safe semantics: if any operand is missing, non-constant, or uncertain, returns `None`
//! so callers conservatively analyze ALL branches.

use normalizer::{NormalizedKind, NormalizedNode};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstVal {
    Bool(bool),
    Int(i64),
    Char(char),
    Str(String),
}

impl ConstVal {
    pub fn as_truthy(&self) -> Option<bool> {
        match self {
            ConstVal::Bool(b) => Some(*b),
            ConstVal::Int(n) => Some(*n != 0),
            _ => None,
        }
    }

    pub fn values_equal(lhs: &ConstVal, rhs: &ConstVal) -> Option<bool> {
        match (lhs, rhs) {
            (ConstVal::Bool(a), ConstVal::Bool(b)) => Some(a == b),
            (ConstVal::Int(a), ConstVal::Int(b)) => Some(a == b),
            (ConstVal::Char(a), ConstVal::Char(b)) => Some(a == b),
            (ConstVal::Str(a), ConstVal::Str(b)) => Some(a == b),
            (ConstVal::Char(c), ConstVal::Str(s)) | (ConstVal::Str(s), ConstVal::Char(c)) => {
                let mut chars = s.chars();
                Some(chars.next() == Some(*c) && chars.next().is_none())
            }
            _ => None,
        }
    }
}

/// Evaluates a `NormalizedNode` to a compile-time constant if deterministically known.
pub fn eval_const_normalized(
    node: &NormalizedNode,
    env: &BTreeMap<String, ConstVal>,
) -> Option<ConstVal> {
    match &node.kind {
        NormalizedKind::Literal(lit) => eval_const_expr(lit, env).or_else(|| {
            if let Some(unq) = unquote_string_literal(lit.trim()) {
                Some(unq)
            } else {
                eval_const_expr(&node.raw, env)
            }
        }),
        NormalizedKind::Identifier(id) => env
            .get(id.trim())
            .cloned()
            .or_else(|| eval_const_expr(id, env))
            .or_else(|| eval_const_expr(&node.raw, env)),
        NormalizedKind::Concat { parts } => {
            let mut acc = String::new();
            for p in parts {
                match eval_const_normalized(p, env)? {
                    ConstVal::Str(s) => acc.push_str(&s),
                    ConstVal::Char(c) => acc.push(c),
                    ConstVal::Int(i) => acc.push_str(&i.to_string()),
                    ConstVal::Bool(b) => acc.push_str(&b.to_string()),
                }
            }
            Some(ConstVal::Str(acc))
        }
        _ => eval_const_expr(&node.raw, env),
    }
}

/// Collects LHS variable names assigned inside a statement subtree so loops/try blocks
/// conservatively clear any variables that might be mutated.
pub fn collect_assigned_vars(node: &NormalizedNode, out: &mut BTreeSet<String>) {
    match &node.kind {
        NormalizedKind::Assignment { lhs, .. } => {
            let name = match &lhs.kind {
                NormalizedKind::Identifier(s) => Some(s.trim()),
                _ if !lhs.raw.trim().is_empty() && !lhs.raw.contains('\n') => Some(lhs.raw.trim()),
                _ => None,
            };
            if let Some(v) = name {
                out.insert(v.to_string());
                if let Some((base, _)) = v.split_once('.') {
                    out.insert(base.to_string());
                }
            }
        }
        NormalizedKind::Block(stmts) => {
            for s in stmts {
                collect_assigned_vars(s, out);
            }
        }
        NormalizedKind::If {
            consequent,
            alternate,
            ..
        } => {
            collect_assigned_vars(consequent, out);
            if let Some(alt) = alternate {
                collect_assigned_vars(alt, out);
            }
        }
        NormalizedKind::For {
            init, update, body, ..
        } => {
            if let Some(i) = init {
                collect_assigned_vars(i, out);
            }
            collect_assigned_vars(body, out);
            if let Some(u) = update {
                collect_assigned_vars(u, out);
            }
        }
        NormalizedKind::While { body, .. } | NormalizedKind::DoWhile { body, .. } => {
            collect_assigned_vars(body, out);
        }
        NormalizedKind::Try {
            body,
            catch_clauses,
            finally_clause,
        } => {
            collect_assigned_vars(body, out);
            for cc in catch_clauses {
                collect_assigned_vars(cc, out);
            }
            if let Some(fin) = finally_clause {
                collect_assigned_vars(fin, out);
            }
        }
        NormalizedKind::Catch { body, .. } => collect_assigned_vars(body, out),
        _ => {}
    }
}

fn unquote_string_literal(raw: &str) -> Option<ConstVal> {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        return Some(ConstVal::Str(unescape_simple(&raw[1..raw.len() - 1])));
    }
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        let inner = unescape_simple(&raw[1..raw.len() - 1]);
        let mut chs = inner.chars();
        if let (Some(c), None) = (chs.next(), chs.next()) {
            return Some(ConstVal::Char(c));
        }
        return Some(ConstVal::Str(inner));
    }
    None
}

fn unescape_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('\'') => out.push('\''),
                Some('"') => out.push('"'),
                Some(other) => out.push(other),
                None => break,
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    Dot,
    Bang,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Lt,
    Le,
    Gt,
    Ge,
    EqEq,
    NotEq,
    AndAnd,
    OrOr,
    Int(i64),
    Char(char),
    Str(String),
    Bool(bool),
    Ident(String),
}

fn tokenize(input: &str) -> Option<Vec<Tok>> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut toks = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            b'.' => {
                toks.push(Tok::Dot);
                i += 1;
            }
            b'+' => {
                toks.push(Tok::Plus);
                i += 1;
            }
            b'-' => {
                toks.push(Tok::Minus);
                i += 1;
            }
            b'*' => {
                toks.push(Tok::Star);
                i += 1;
            }
            b'/' => {
                toks.push(Tok::Slash);
                i += 1;
            }
            b'%' => {
                toks.push(Tok::Percent);
                i += 1;
            }
            b'!' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    toks.push(Tok::NotEq);
                    i += 2;
                } else {
                    toks.push(Tok::Bang);
                    i += 1;
                }
            }
            b'=' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    toks.push(Tok::EqEq);
                    i += 2;
                } else {
                    return None;
                }
            }
            b'<' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    toks.push(Tok::Le);
                    i += 2;
                } else {
                    toks.push(Tok::Lt);
                    i += 1;
                }
            }
            b'>' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    toks.push(Tok::Ge);
                    i += 2;
                } else {
                    toks.push(Tok::Gt);
                    i += 1;
                }
            }
            b'&' if i + 1 < bytes.len() && bytes[i + 1] == b'&' => {
                toks.push(Tok::AndAnd);
                i += 2;
            }
            b'|' if i + 1 < bytes.len() && bytes[i + 1] == b'|' => {
                toks.push(Tok::OrOr);
                i += 2;
            }
            b'"' | b'\'' => {
                let quote = b;
                let start = i;
                i += 1;
                let mut escaped = false;
                while i < bytes.len() {
                    if escaped {
                        escaped = false;
                        i += 1;
                    } else if bytes[i] == b'\\' {
                        escaped = true;
                        i += 1;
                    } else if bytes[i] == quote {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if i > bytes.len() || bytes.get(i - 1) != Some(&quote) {
                    return None;
                }
                let lit_slice = &input[start..i];
                match unquote_string_literal(lit_slice)? {
                    ConstVal::Char(c) => toks.push(Tok::Char(c)),
                    ConstVal::Str(s) => toks.push(Tok::Str(s)),
                    _ => return None,
                }
            }
            b'0'..=b'9' => {
                let start = i;
                if b == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
                {
                    i += 2;
                    let hex_start = i;
                    while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                    let val = i64::from_str_radix(&input[hex_start..i], 16).ok()?;
                    if i < bytes.len() && (bytes[i] == b'L' || bytes[i] == b'l') {
                        i += 1;
                    }
                    toks.push(Tok::Int(val));
                } else {
                    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                        i += 1;
                    }
                    let clean: String = input[start..i].chars().filter(|&c| c != '_').collect();
                    let val = clean.parse::<i64>().ok()?;
                    if i < bytes.len() && (bytes[i] == b'L' || bytes[i] == b'l') {
                        i += 1;
                    }
                    toks.push(Tok::Int(val));
                }
            }
            _ if b.is_ascii_alphabetic() || b == b'_' || b == b'$' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
                {
                    i += 1;
                }
                let ident = &input[start..i];
                match ident {
                    "true" | "True" => toks.push(Tok::Bool(true)),
                    "false" | "False" => toks.push(Tok::Bool(false)),
                    "and" => toks.push(Tok::AndAnd),
                    "or" => toks.push(Tok::OrOr),
                    "not" => toks.push(Tok::Bang),
                    _ => toks.push(Tok::Ident(ident.to_string())),
                }
            }
            _ => return None,
        }
    }
    Some(toks)
}

/// Evaluates an expression string strictly against `env`. Returns `None` on any unknown identifier,
/// unmodeled call, division by zero, or syntax not cleanly representable.
pub fn eval_const_expr(input: &str, env: &BTreeMap<String, ConstVal>) -> Option<ConstVal> {
    let trimmed = input.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return None;
    }
    let toks = tokenize(trimmed)?;
    if toks.is_empty() {
        return None;
    }
    let mut parser = ExprParser {
        toks: &toks,
        pos: 0,
        env,
    };
    let val = parser.parse_or()?;
    if parser.pos == toks.len() {
        Some(val)
    } else {
        None
    }
}

struct ExprParser<'a> {
    toks: &'a [Tok],
    pos: usize,
    env: &'a BTreeMap<String, ConstVal>,
}

impl<'a> ExprParser<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<&Tok> {
        let t = self.toks.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn parse_or(&mut self) -> Option<ConstVal> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(Tok::OrOr)) {
            self.next();
            let rhs = self.parse_and()?;
            let a = lhs.as_truthy()?;
            let b = rhs.as_truthy()?;
            lhs = ConstVal::Bool(a || b);
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<ConstVal> {
        let mut lhs = self.parse_eq()?;
        while matches!(self.peek(), Some(Tok::AndAnd)) {
            self.next();
            let rhs = self.parse_eq()?;
            let a = lhs.as_truthy()?;
            let b = rhs.as_truthy()?;
            lhs = ConstVal::Bool(a && b);
        }
        Some(lhs)
    }

    fn parse_eq(&mut self) -> Option<ConstVal> {
        let mut lhs = self.parse_rel()?;
        while let Some(op @ (Tok::EqEq | Tok::NotEq)) = self.peek().cloned() {
            self.next();
            let rhs = self.parse_rel()?;
            let eq = ConstVal::values_equal(&lhs, &rhs)?;
            lhs = ConstVal::Bool(if op == Tok::EqEq { eq } else { !eq });
        }
        Some(lhs)
    }

    fn parse_rel(&mut self) -> Option<ConstVal> {
        let mut lhs = self.parse_add()?;
        while let Some(op @ (Tok::Lt | Tok::Le | Tok::Gt | Tok::Ge)) = self.peek().cloned() {
            self.next();
            let rhs = self.parse_add()?;
            let b = match (&lhs, &rhs) {
                (ConstVal::Int(a), ConstVal::Int(b)) => match op {
                    Tok::Lt => a < b,
                    Tok::Le => a <= b,
                    Tok::Gt => a > b,
                    Tok::Ge => a >= b,
                    _ => return None,
                },
                (ConstVal::Char(a), ConstVal::Char(b)) => match op {
                    Tok::Lt => a < b,
                    Tok::Le => a <= b,
                    Tok::Gt => a > b,
                    Tok::Ge => a >= b,
                    _ => return None,
                },
                _ => return None,
            };
            lhs = ConstVal::Bool(b);
        }
        Some(lhs)
    }

    fn parse_add(&mut self) -> Option<ConstVal> {
        let mut lhs = self.parse_mul()?;
        while let Some(op @ (Tok::Plus | Tok::Minus)) = self.peek().cloned() {
            self.next();
            let rhs = self.parse_mul()?;
            lhs = match (op, lhs, rhs) {
                (Tok::Plus, ConstVal::Int(a), ConstVal::Int(b)) => ConstVal::Int(a.checked_add(b)?),
                (Tok::Minus, ConstVal::Int(a), ConstVal::Int(b)) => ConstVal::Int(a.checked_sub(b)?),
                (Tok::Plus, ConstVal::Str(mut a), ConstVal::Str(b)) => {
                    a.push_str(&b);
                    ConstVal::Str(a)
                }
                (Tok::Plus, ConstVal::Str(mut a), ConstVal::Int(b)) => {
                    a.push_str(&b.to_string());
                    ConstVal::Str(a)
                }
                _ => return None,
            };
        }
        Some(lhs)
    }

    fn parse_mul(&mut self) -> Option<ConstVal> {
        let mut lhs = self.parse_unary()?;
        while let Some(op @ (Tok::Star | Tok::Slash | Tok::Percent)) = self.peek().cloned() {
            self.next();
            let rhs = self.parse_unary()?;
            lhs = match (op, lhs, rhs) {
                (Tok::Star, ConstVal::Int(a), ConstVal::Int(b)) => ConstVal::Int(a.checked_mul(b)?),
                (Tok::Slash, ConstVal::Int(a), ConstVal::Int(b)) if b != 0 => {
                    ConstVal::Int(a.checked_div(b)?)
                }
                (Tok::Percent, ConstVal::Int(a), ConstVal::Int(b)) if b != 0 => {
                    ConstVal::Int(a.checked_rem(b)?)
                }
                _ => return None,
            };
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<ConstVal> {
        match self.peek().cloned() {
            Some(Tok::Bang) => {
                self.next();
                let v = self.parse_unary()?;
                Some(ConstVal::Bool(!v.as_truthy()?))
            }
            Some(Tok::Minus) => {
                self.next();
                match self.parse_unary()? {
                    ConstVal::Int(n) => Some(ConstVal::Int(n.checked_neg()?)),
                    _ => None,
                }
            }
            Some(Tok::Plus) => {
                self.next();
                match self.parse_unary()? {
                    ConstVal::Int(n) => Some(ConstVal::Int(n)),
                    _ => None,
                }
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Option<ConstVal> {
        let mut val = self.parse_atom()?;
        while matches!(self.peek(), Some(Tok::Dot)) {
            self.next();
            let method = match self.next().cloned() {
                Some(Tok::Ident(m)) => m,
                _ => return None,
            };
            if !matches!(self.next(), Some(Tok::LParen)) {
                return None;
            }
            let mut args = Vec::new();
            if !matches!(self.peek(), Some(Tok::RParen)) {
                args.push(self.parse_or()?);
            }
            if !matches!(self.next(), Some(Tok::RParen)) {
                return None;
            }
            val = match (method.as_str(), &val, args.as_slice()) {
                ("charAt", ConstVal::Str(s), [ConstVal::Int(idx)]) if *idx >= 0 => {
                    ConstVal::Char(s.chars().nth(*idx as usize)?)
                }
                ("length" | "len", ConstVal::Str(s), []) => {
                    ConstVal::Int(s.chars().count() as i64)
                }
                ("equals", _, [other]) => ConstVal::Bool(ConstVal::values_equal(&val, other)?),
                ("equalsIgnoreCase", ConstVal::Str(a), [ConstVal::Str(b)]) => {
                    ConstVal::Bool(a.eq_ignore_ascii_case(b))
                }
                _ => return None,
            };
        }
        Some(val)
    }

    fn parse_atom(&mut self) -> Option<ConstVal> {
        match self.next().cloned()? {
            Tok::LParen => {
                let inner = self.parse_or()?;
                if !matches!(self.next(), Some(Tok::RParen)) {
                    return None;
                }
                Some(inner)
            }
            Tok::Int(n) => Some(ConstVal::Int(n)),
            Tok::Char(c) => Some(ConstVal::Char(c)),
            Tok::Str(s) => Some(ConstVal::Str(s)),
            Tok::Bool(b) => Some(ConstVal::Bool(b)),
            Tok::Ident(name) => self.env.get(&name).cloned(),
            _ => None,
        }
    }
}
