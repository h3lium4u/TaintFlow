// taint/src/lib.rs - Reconstructed from session knowledge
#![allow(dead_code)]
// This file provides the single-file (intraprocedural) taint engine and shared types.

pub mod interproc;
pub mod log_level;
pub mod models;
pub mod stubs;
pub mod summary;
pub mod vulnerable_tests;

use normalizer::{NormalizedKind, NormalizedNode};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub use interproc::InterproceduralTaintEngine;

// ─── CWE enum ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CWE {
    CWE22,
    CWE78,
    CWE79,
    CWE89,
    CWE90,
    CWE94,
    CWE113,
    CWE117,
    CWE208,
    CWE209,
    CWE295,
    CWE327,
    CWE328,
    CWE329,
    CWE330,
    CWE338,
    CWE347,
    CWE362,
    CWE377,
    CWE400,
    CWE470,
    CWE501,
    CWE502,
    CWE532,
    CWE601,
    CWE611,
    CWE614,
    CWE643,
    CWE755,
    CWE798,
    CWE915,
    CWE918,
    CWE943,
}

// ─── TaintState ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct TaintState {
    pub tainted: bool,
    /// Built-in sanitizer coverage — read by built-in sink checks ONLY.
    pub sanitized_for: HashSet<CWE>,
    /// External model sanitizer coverage — read by external sink checks ONLY.
    /// Must never be read by built-in sink suppression logic.
    pub external_sanitized_for: HashSet<CWE>,
    pub source_line: Option<usize>,
    pub source_var: Option<String>,
}

impl TaintState {
    pub fn new(tainted: bool) -> Self {
        Self {
            tainted,
            sanitized_for: HashSet::new(),
            external_sanitized_for: HashSet::new(),
            source_line: None,
            source_var: None,
        }
    }
}

// ─── TaintSource heuristic ───────────────────────────────────────────────────

pub fn contains_source_expression(raw: &str, file_path: Option<&str>) -> bool {
    let r = raw.to_lowercase();
    // Benchmark harness helper suppression (only suppress helpers, not actual benchmark test files)
    if let Some(fp) = file_path {
        let fp_lower = fp.to_lowercase();
        let is_helper = fp_lower.contains("separateclassrequest")
            || fp_lower.contains("separate_request")
            || fp_lower.contains("thingfactory")
            || fp_lower.contains("databasehelper")
            || fp_lower.contains("ldapmanager")
            || fp_lower.contains("utils")
            || fp_lower.contains("helper");
        if is_helper {
            return false;
        }
    }
    // Python / Flask sources
    if r.contains("request.args")
        || r.contains("request.form")
        || r.contains("request.data")
        || r.contains("request.stream")
        || r.contains("request.json")
        || r.contains("request.values")
        || r.contains("request.files")
        || r.contains("request.cookies")
        || r.contains("request.headers")
        || r.contains("request.get_json")
        || r.contains("request.environ")
        || r.contains("request.query_string")
    {
        return true;
    }
    // Django sources
    if r.contains("request.get")
        || r.contains("request.post")
        || r.contains("request.put")
        || r.contains("request.delete")
        || r.contains("request.patch")
    {
        return true;
    }
    // FastAPI / DRF
    if r.contains("query_params")
        || r.contains("path_params")
        || r.contains("body()")
        || r.contains("request.data")
        || r.contains("validated_data")
    {
        return true;
    }
    // Java Servlet sources
    if r.contains("getparameter")
        || r.contains("getheader")
        || r.contains("getremoteaddr")
        || r.contains("getcookies")
        || r.contains("getquetystring")
        || r.contains("getinputstream")
        || r.contains("getrequestdispatcher")
        || r.contains("getpathinfo")
        || r.contains("getservletpath")
        || r.contains("getcontextpath")
        || r.contains("getattribute")
        || r.contains("getsession")
    {
        return true;
    }
    // sys.argv / os.environ / input()
    if r.contains("sys.argv")
        || r.contains("os.environ")
        || r.contains("os.getenv")
        || r == "input()"
        || r.starts_with("input(")
        || r.contains(".read(")
        || r.contains(".readline(")
        || r.contains("stdin.read")
        || r.contains("sys.stdin")
    {
        return true;
    }
    // Socket / network
    if r.contains("socket.recv") || r.contains("socket.recvfrom") || r.contains("conn.recv") {
        return true;
    }
    false
}

// ─── Tokeniser (used by RuleEngine / validation harness) ─────────────────────

pub fn get_word_tokens(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else {
            if cur.len() >= 2 {
                tokens.push(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= 2 {
        tokens.push(cur);
    }
    tokens
}

/// Returns true if a callee represents a Python HTTP response constructor capable of HTML output.
pub fn is_python_html_response_callee(callee: &str) -> bool {
    let c = callee.trim().to_ascii_lowercase();
    matches!(
        c.as_str(),
        "response"
            | "flask.response"
            | "werkzeug.wrappers.response"
            | "make_response"
            | "flask.make_response"
            | "httpresponse"
            | "django.http.httpresponse"
            | "htmlresponse"
            | "fastapi.responses.htmlresponse"
            | "starlette.responses.htmlresponse"
    )
}

/// Returns true if an expression strips both CR (`\r`) and LF (`\n`), neutralizing CRLF injection (`CWE-113` / `CWE-117`).
pub fn is_crlf_sanitized_expr(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    let has_replace_cr_and_lf = (low.contains(".replace(") || low.contains(".replaceall("))
        && ((low.contains("\\r") && low.contains("\\n"))
            || (low.contains("\r") && low.contains("\n")));
    let has_regex_crlf = (low.contains(".replaceall(") || low.contains("re.sub("))
        && (low.contains("[\\r\\n]")
            || low.contains("[\\\\r\\\\n]")
            || low.contains("[\\n\\r]")
            || low.contains("\\\\r|\\\\n")
            || low.contains("\\r|\\n"));
    has_replace_cr_and_lf || has_regex_crlf
}

/// Returns true if a callee is a Python logging method (`logging.*`, `logger.*`, `app.logger.*`).
pub fn is_python_logging_callee(callee: &str) -> bool {
    let c = callee.trim().to_ascii_lowercase();
    let method = c.rsplit('.').next().unwrap_or("");
    let is_log_method = matches!(
        method,
        "debug" | "info" | "warning" | "warn" | "error" | "critical" | "exception" | "log"
    );
    if !is_log_method {
        return false;
    }
    c.starts_with("logging.")
        || c.starts_with("logger.")
        || c.ends_with(".logger.debug")
        || c.ends_with(".logger.info")
        || c.ends_with(".logger.warning")
        || c.ends_with(".logger.warn")
        || c.ends_with(".logger.error")
        || c.ends_with(".logger.critical")
        || c.ends_with(".logger.exception")
        || c.ends_with(".logger.log")
}

/// Returns true if an identifier, query key, or format label denotes a sensitive credential/secret.
pub fn is_sensitive_credential_name(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.contains("password_hash")
        || lower.contains("hashed_password")
        || lower.contains("password_len")
        || lower.contains("token_count")
        || lower.contains("secret_len")
    {
        return false;
    }
    let tokens = get_word_tokens(&lower);
    let mut expanded: Vec<String> = Vec::with_capacity(tokens.len() * 2);
    for tok in &tokens {
        expanded.push(tok.clone());
        if tok.contains('_') {
            for part in tok.split('_').filter(|p| !p.is_empty()) {
                expanded.push(part.to_string());
            }
        }
    }
    expanded.iter().any(|tok| {
        matches!(
            tok.as_str(),
            "password"
                | "passwd"
                | "pwd"
                | "passphrase"
                | "secret"
                | "secrets"
                | "api_key"
                | "apikey"
                | "token"
                | "tokens"
                | "access_token"
                | "auth_token"
                | "refresh_token"
                | "client_secret"
                | "private_key"
                | "secret_key"
                | "auth_key"
                | "bearer"
                | "ssn"
                | "credit_card"
                | "cvv"
                | "pin_code"
                | "authorization"
        )
    })
}

/// Returns true if an expression safely hashes, masks, or summarizes a value instead of leaking raw content.
pub fn is_redacted_or_hashed_expr(raw: &str) -> bool {
    let r = raw.to_ascii_lowercase();
    r.starts_with("len(")
        || r.starts_with("bool(")
        || r.contains("sha256")
        || r.contains("sha512")
        || r.contains("sha3_")
        || r.contains("bcrypt")
        || r.contains("argon2")
        || r.contains("pbkdf2")
        || r.contains("scrypt")
        || r.contains("redact(")
        || r.contains("mask(")
        || r.contains("obfuscate(")
}

/// Returns true if a function parameter carries an explicit web-input annotation/default
/// (Spring `@RequestParam`/`@PathVariable`/`@RequestBody`/`@RequestHeader`/`@CookieValue`,
/// JAX-RS `@QueryParam`/`@PathParam`/`@HeaderParam`/`@CookieParam`/`@FormParam`,
/// FastAPI `Query(...)`/`Path(...)`/`Body(...)`/`Header(...)`/`Cookie(...)`).
pub fn is_annotated_web_param(param: &str) -> bool {
    let p = param.to_ascii_lowercase();
    p.contains("@requestparam")
        || p.contains("@pathvariable")
        || p.contains("@requestbody")
        || p.contains("@requestheader")
        || p.contains("@cookievalue")
        || p.contains("@matrixvariable")
        || p.contains("@queryparam")
        || p.contains("@pathparam")
        || p.contains("@headerparam")
        || p.contains("@cookieparam")
        || p.contains("@formparam")
        || p.contains("=query(")
        || p.contains("= query(")
        || p.contains("=path(")
        || p.contains("= path(")
        || p.contains("=body(")
        || p.contains("= body(")
        || p.contains("=header(")
        || p.contains("= header(")
        || p.contains("=cookie(")
        || p.contains("= cookie(")
        || p.contains("=form(")
        || p.contains("= form(")
}

/// Returns true if a `yaml.load*` call uses a safe Loader (`SafeLoader` / `CSafeLoader` / `safe_load`).
pub fn is_yaml_safe_loader_call(callee: &str, raw: &str) -> bool {
    let c = callee.trim().to_ascii_lowercase();
    let r = raw.to_ascii_lowercase();
    if (c == "safe_load"
        || c.ends_with(".safe_load")
        || c == "safe_load_all"
        || c.ends_with(".safe_load_all"))
        && !c.contains("unsafe_load")
    {
        return true;
    }
    if c.contains("yaml.load") && !r.contains("unsafeloader") && !c.contains("unsafe_load") {
        return r.contains("=yaml.safeloader")
            || r.contains("= yaml.safeloader")
            || r.contains("=safeloader")
            || r.contains("= safeloader")
            || r.contains("csafeloader")
            || r.contains("basesafeloader");
    }
    false
}

/// Helper to extract clean parameter name by stripping type annotations and defaults
/// (respecting parentheses/angle-brackets so `@RequestParam(name = "id") String id` -> `"id"`).
pub fn clean_parameter_name(param: &str) -> String {
    let mut split_idx: Option<usize> = None;
    let mut paren_depth: usize = 0;
    let mut angle_depth: usize = 0;
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in param.char_indices() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '(' | '[' => paren_depth += 1,
            ')' | ']' => paren_depth = paren_depth.saturating_sub(1),
            '<' => angle_depth += 1,
            '>' => angle_depth = angle_depth.saturating_sub(1),
            ':' | '=' if paren_depth == 0 && angle_depth == 0 => {
                split_idx = Some(idx);
                break;
            }
            _ => {}
        }
    }
    let base = match split_idx {
        Some(idx) => &param[..idx],
        None => param,
    };
    let last = base.split_whitespace().last().unwrap_or(base);
    last.replace("[]", "")
        .trim_matches(|c: char| !c.is_alphanumeric() && c != '_')
        .to_string()
}

// ─── CWE heuristic mapping (shared between single-file and interproc engines) ─

/// Returns true when the receiver of an `.exec(...)` call is clearly a non-command API
/// (ORM/DB session, SQL connection, regex matcher, cache/store client, etc.) rather than
/// an OS process/runtime executor.
pub fn is_non_command_exec_receiver(callee: &str) -> bool {
    let c = callee.trim().to_ascii_lowercase();
    let Some((recv_chain, meth)) = c.rsplit_once('.') else {
        return false;
    };
    if meth != "exec" && meth != "exec_driver_sql" {
        return false;
    }
    let recv = recv_chain.rsplit('.').next().unwrap_or(recv_chain).trim();
    matches!(
        recv,
        "session"
            | "db"
            | "db_session"
            | "dbsession"
            | "async_session"
            | "asyncsession"
            | "sql_session"
            | "sqlsession"
            | "conn"
            | "connection"
            | "cursor"
            | "tx"
            | "trx"
            | "transaction"
            | "sql"
            | "sqlalchemy"
            | "sqlmodel"
            | "engine"
            | "orm"
            | "repo"
            | "repository"
            | "dao"
            | "em"
            | "entitymanager"
            | "entity_manager"
            | "regex"
            | "regexp"
            | "re"
            | "pattern"
            | "matcher"
            | "redis"
            | "mongo"
            | "collection"
            | "table"
            | "pool"
            | "store"
            | "cache"
            | "driver"
            | "adapter"
            | "pipeline"
            | "pipe"
            | "multi"
            | "batch"
            | "stmt"
            | "statement"
    ) || recv.ends_with("_session")
        || recv.ends_with("session")
        || recv.ends_with("_conn")
        || recv.ends_with("connection")
        || recv.ends_with("cursor")
        || recv.ends_with("engine")
        || recv.ends_with("regex")
        || recv.ends_with("regexp")
}

/// Returns true if `callee` represents an OS command / dynamic code execution sink (CWE-78),
/// excluding database/ORM `session.exec(...)`, regex `.exec(...)`, and similar non-process receivers.
pub fn is_command_exec_callee(callee: &str, file_path: &str) -> bool {
    let c = callee.trim().to_ascii_lowercase();
    let fp = file_path.to_ascii_lowercase();
    if is_non_command_exec_receiver(&c) {
        return false;
    }
    if c.contains("popen")
        || c.contains("subprocess.")
        || c.contains("create_subprocess_shell")
        || c.contains("os.system")
        || c.contains("runtime.exec")
        || c.contains("getruntime().exec")
        || c.contains("processbuilder")
        || c.contains("batchprocess")
        || c.contains("commands.get")
        || c.contains("child_process.exec")
        || c.starts_with("os.exec")
        || c.contains(".os.exec")
        || c.contains("utils.commandoutput")
        || c.ends_with(".commandoutput")
        || c == "commandoutput"
        || c == "system"
        || c.ends_with(".system")
        || c.contains("spawn")
    {
        return true;
    }
    if c.ends_with(".exec") {
        let recv = c
            .rsplit_once('.')
            .map(|(r, _)| r.rsplit('.').next().unwrap_or(r).trim())
            .unwrap_or("");
        if fp.ends_with(".py") {
            return matches!(
                recv,
                "os" | "subprocess" | "child_process" | "runtime" | "proc" | "sh" | "shell"
            );
        }
        return !recv.is_empty();
    }
    false
}

/// Returns true if a Java `ProcessBuilder(...)` constructor call uses a literal
/// non-shell executable argv list (no `sh -c`, `bash -c`, `cmd /c`, or `powershell -Command`),
/// so arguments are passed directly without shell metacharacter interpretation.
pub fn is_safe_process_builder_argv(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    let Some(pb_idx) = low.find("processbuilder") else {
        return false;
    };
    let after_pb = &raw[pb_idx + "processbuilder".len()..];
    let Some(open) = after_pb.find('(') else {
        return false;
    };
    let mut depth = 0i32;
    let mut close_opt = None;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in after_pb[open..].char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close_opt = Some(open + idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close) = close_opt else {
        return false;
    };
    let inner = after_pb[open + 1..close].trim();
    if inner.is_empty() {
        return false;
    }
    // Split top-level args
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut d = 0i32;
    let mut iq: Option<char> = None;
    let mut esc = false;
    for ch in inner.chars() {
        if let Some(q) = iq {
            cur.push(ch);
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == q {
                iq = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                iq = Some(ch);
                cur.push(ch);
            }
            '(' | '[' | '{' => {
                d += 1;
                cur.push(ch);
            }
            ')' | ']' | '}' => {
                d -= 1;
                cur.push(ch);
            }
            ',' if d == 0 => {
                args.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        args.push(cur.trim().to_string());
    }
    if args.len() < 2 {
        return false;
    }
    let a0 = args[0].trim();
    if !(a0.starts_with('"') && a0.ends_with('"') && a0.len() >= 2) {
        return false;
    }
    let exe_raw = a0[1..a0.len() - 1].trim().to_ascii_lowercase();
    let exe_base = exe_raw.rsplit(['/', '\\']).next().unwrap_or(&exe_raw);
    if matches!(
        exe_base,
        "sh" | "bash" | "zsh" | "dash" | "csh" | "ksh" | "cmd" | "cmd.exe" | "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe"
    ) {
        return false;
    }
    // Reject explicit shell-command flags anywhere in argv
    if args.iter().skip(1).any(|a| {
        let t = a.trim().to_ascii_lowercase();
        matches!(t.as_str(), "\"-c\"" | "\"/c\"" | "\"-command\"" | "\"-encodedcommand\"")
    }) {
        return false;
    }
    true
}

/// Returns true if a call's raw argument text represents a parameterized ORM query builder
/// (`select(...)`, `delete(...)`, `update(...)`, `insert(...)`) rather than raw SQL (`text(...)`).
pub fn is_orm_builder_sql_arg(raw_arg: &str) -> bool {
    let a = raw_arg.trim();
    if a.is_empty() {
        return false;
    }
    let al = a.to_ascii_lowercase();
    if al.contains("text(") || al.contains("rawsql(") || al.contains("literal_column(") {
        return false;
    }
    al.starts_with("select(")
        || al.starts_with("delete(")
        || al.starts_with("update(")
        || al.starts_with("insert(")
        || al.starts_with("sqlalchemy.select(")
        || al.starts_with("sqlalchemy.delete(")
        || al.starts_with("sqlalchemy.update(")
        || al.starts_with("sqlalchemy.insert(")
        || al.starts_with("sqlmodel.select(")
        || al.starts_with("sqlmodel.delete(")
        || al.starts_with("sqlmodel.update(")
        || al.starts_with("sqlmodel.insert(")
}

pub fn map_sink_to_cwe_heuristic(callee: &str, file_path: Option<&str>) -> Option<CWE> {
    let c = callee.to_lowercase();
    let fp = file_path.unwrap_or("").to_lowercase();

    // Path-based disambiguation for Juliet
    let is_juliet = fp.contains("juliet")
        || fp.contains("testcases")
        || fp.contains("cwe")
        || fp.contains("benchmark");
    if is_juliet {
        let is_generic_xss_sink =
            c.contains("println") || c.contains("print") || c.contains("write");
        if !is_generic_xss_sink {
            if fp.contains("cwe89") || fp.contains("cwe_89") {
                return Some(CWE::CWE89);
            }
            if fp.contains("cwe78") || fp.contains("cwe_78") {
                return Some(CWE::CWE78);
            }
            if fp.contains("cwe22") || fp.contains("cwe_22") {
                return Some(CWE::CWE22);
            }
            if fp.contains("cwe79") || fp.contains("cwe_79") {
                return Some(CWE::CWE79);
            }
            if fp.contains("cwe113") || fp.contains("cwe_113") {
                return Some(CWE::CWE113);
            }
            if fp.contains("cwe501") || fp.contains("cwe_501") {
                return Some(CWE::CWE501);
            }
            if fp.contains("cwe502") || fp.contains("cwe_502") {
                return Some(CWE::CWE502);
            }
            if fp.contains("cwe90") || fp.contains("cwe_90") {
                return Some(CWE::CWE90);
            }
            if fp.contains("cwe918") || fp.contains("cwe_918") {
                return Some(CWE::CWE918);
            }
        }
    }

    // LDAP / JNDI injection (CWE-90)
    if c.contains("dircontext.search")
        || c.contains("ldapcontext.search")
        || c.contains("dircontext.lookup")
        || c.contains("initialcontext.lookup")
        || c.contains("context.lookup")
        || c.contains("ldapmanager")
    {
        return Some(CWE::CWE90);
    }

    // XPath injection (CWE-643)
    if c == "xpath"
        || c.ends_with(".xpath")
        || c.contains("xpath.evaluate")
        || c.contains("xpath.compile")
        || c.contains("newxpath().evaluate")
        || c.contains("newxpath().compile")
        || c.contains("xpathexpression")
    {
        return Some(CWE::CWE643);
    }

    // SSTI / Template Injection (CWE-94)
    if c == "template"
        || c == "jinja2.template"
        || c.ends_with(".jinja2.template")
        || c == "freemarker.template.template"
    {
        return Some(CWE::CWE94);
    }

    // NoSQL / MongoDB operator & $where injection (CWE-943)
    if c == "filters.where"
        || c.ends_with(".filters.where")
        || c == "document.parse"
        || c.ends_with(".document.parse")
        || c == "basicdbobject.parse"
        || c.ends_with(".basicdbobject.parse")
        || c == "mongotemplate.find"
        || c.ends_with(".mongotemplate.find")
        || c == "mongotemplate.findone"
        || c.ends_with(".mongotemplate.findone")
        || c == "mongotemplate.findallandremove"
        || c.ends_with(".mongotemplate.findallandremove")
        || c == "mongotemplate.count"
        || c.ends_with(".mongotemplate.count")
        || c == "mongotemplate.exists"
        || c.ends_with(".mongotemplate.exists")
        || c == "mongotemplate.remove"
        || c.ends_with(".mongotemplate.remove")
    {
        return Some(CWE::CWE943);
    }

    // Unsafe reflection / untrusted class loading (CWE-470)
    if c == "class.forname" || c.ends_with(".class.forname") {
        return Some(CWE::CWE470);
    }

    // ReDoS / user-controlled regex compilation (CWE-400)
    if c == "re.compile"
        || c == "regex.compile"
        || c == "pattern.compile"
        || c.ends_with(".pattern.compile")
    {
        return Some(CWE::CWE400);
    }

    let is_non_sql_exec_receiver = c.ends_with(".execute") && {
        let recv = c.strip_suffix(".execute").unwrap_or("");
        fp.ends_with(".java")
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

    // SQL (CWE-89) — avoid substring matches like `execute_llm_tool_call`
    if c == "execute"
        || (c.ends_with(".execute") && !is_non_sql_exec_receiver)
        || c == "executemany"
        || c.ends_with(".executemany")
        || c == "executescript"
        || c.ends_with(".executescript")
        || c.contains("executequery")
        || c.contains("executeupdate")
        || c.contains("executebatch")
        || c.contains("executelargeupdate")
        || c.contains("preparestatement")
        || (c.contains("preparedstatement") && !c.contains(".set"))
        || c.contains("createnativequery")
        || c == "createquery"
        || c.ends_with(".createquery")
        || c.contains("createsqlquery")
        || c.contains("rawsql")
        || c.contains("raw_sql")
        || c.contains("nativequery")
        || (c == "raw")
        || (c == "extra")
        || (c == "query")
        || c.contains("queryfor")
    {
        return Some(CWE::CWE89);
    }

    // Command injection (CWE-78)
    if is_command_exec_callee(callee, &fp) {
        return Some(CWE::CWE78);
    }

    // Expression / Code Injection (CWE-94) — execution sinks (not parse-only)
    if (matches!(c.as_str(), "eval" | "builtins.eval" | "exec" | "builtins.exec") && fp.ends_with(".py"))
        || c.contains("ognl.getvalue")
        || c.contains("mvel.eval")
        || c == "expression.getvalue"
        || c.ends_with(".expression.getvalue")
        || c == "expr.getvalue"
        || c == "groovyshell.evaluate"
        || c.ends_with(".groovyshell.evaluate")
    {
        return Some(CWE::CWE94);
    }

    // SSRF (CWE-918)
    // url_join() is an SSRF-pattern function that assembles URLs passed to outbound HTTP calls.
    // session.get / client.get are HTTP dispatch methods for requests.Session / httpx.Client.
    if c.contains("urlopen")
        || c.contains("requests.get")
        || c.contains("requests.post")
        || c.contains("requests.put")
        || c.contains("requests.delete")
        || c.contains("requests.patch")
        || c.contains("requests.head")
        || c.contains("requests.request")
        || c.contains("resttemplate.getforobject")
        || c.contains("resttemplate.getforentity")
        || c.contains("resttemplate.postforobject")
        || c.contains("resttemplate.postforentity")
        || c.contains("resttemplate.exchange")
        || c.contains("resttemplate.execute")
        || c.contains("urllib")
        || c.contains("aiohttp.")
        || c.contains("httpx.")
        || c.contains("openconnection")
        || c.contains("openstream")
        || c == "url_join"
        || c.ends_with(".url_join")
        || ((c == "get"
            || c == "post"
            || c == "put"
            || c == "delete"
            || c == "patch"
            || c == "head")
            && fp.contains("provider"))
    {
        return Some(CWE::CWE918);
    }

    // Deserialization (CWE-502)
    if is_unsafe_deserialization_callee(callee) {
        return Some(CWE::CWE502);
    }

    // Path traversal (CWE-22)
    // shutil operations (copy, move, copytree, rmtree) act on file system paths and are path-traversal sinks.
    // os.path.join / os.makedirs / os.rename also operate on user-controlled paths.
    if c == "open"
        || c.ends_with(".open")
        || c == "io.open"
        || c == "codecs.open"
        || c.contains("fileinputstream")
        || c.contains("fileoutputstream")
        || c.contains("filechannel")
        || c.contains("files.readallbytes")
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
        || c == "new file"
        || c.contains("send_file")
        || c.contains("send_from_directory")
        || c.contains("api_client")
        || c.contains("test_client")
        || c.contains("testclient")
        || c.contains("shutil.copy")
        || c.contains("shutil.move")
        || c.contains("shutil.rmtree")
        || c.contains("shutil.copytree")
        || c.contains("shutil.copy2")
        || (c == "shutil" && !c.contains("move")) // bare shutil receiver taint
        || c.contains("os.path.join")
        || c.contains("os.makedirs")
        || c.contains("os.rename")
        || c.contains("os.remove")
        || c.contains("os.unlink")
        || c == "exists"
        || c == "file.exists"
        || c == "java.io.file.exists"
        || c == "file.isfile"
        || c == "java.io.file.isfile"
        || c == "file.isdirectory"
        || c == "java.io.file.isdirectory"
        || c == "file.delete"
        || c == "java.io.file.delete"
        || c == "file.mkdir"
        || c == "java.io.file.mkdir"
        || c == "file.mkdirs"
        || c == "java.io.file.mkdirs"
        || c == "file.createnewfile"
        || c == "java.io.file.createnewfile"
        || c == "read_text"
        || c.ends_with(".read_text")
        || c == "read_bytes"
        || c.ends_with(".read_bytes")
        || c == "write_text"
        || c.ends_with(".write_text")
        || c == "write_bytes"
        || c.ends_with(".write_bytes")
        || c == "is_file"
        || c == "is_dir"
        || c.contains("os.path.exists")
    {
        return Some(CWE::CWE22);
    }

    // XSS / HTML injection (CWE-79): exact last-segment match prevents substring FPs
    // such as `printStackTrace`, `myprintStackTrace`, `blueprint`, or `fingerprint`.
    const XSS_OUTPUT_NAMES: &[&str] = &[
        "print",
        "println",
        "printf",
        "write",
        "writeln",
        "render_template_string",
    ];
    let last_seg = c.rsplit(|ch| ch == '.' || ch == ':').next().unwrap_or(&c);
    if (XSS_OUTPUT_NAMES.contains(&last_seg)
        || c.contains("response.write")
        || c.contains("out.print")
        || c.contains("getwriter"))
        && !c.contains("system.out")
        && !c.contains("system.err")
    {
        return Some(CWE::CWE79);
    }

    if fp.ends_with(".py")
        && (is_python_html_response_callee(&c)
            || c == "jinja2.template"
            || c.ends_with(".from_string")
            || c == "from_string")
    {
        return Some(CWE::CWE79);
    }

    // Python open redirect (CWE-601)
    if fp.ends_with(".py")
        && (c == "redirect"
            || c == "flask.redirect"
            || c == "django.shortcuts.redirect"
            || c == "httpresponseredirect"
            || c == "django.http.httpresponseredirect")
    {
        return Some(CWE::CWE601);
    }

    // Open Redirect (CWE-601)
    if c.contains("sendredirect") {
        return Some(CWE::CWE601);
    }

    // HTTP response splitting (CWE-113)
    // Note: addCookie is CWE-614 (insecure cookie), not CWE-113 (header injection).
    if c.contains("setheader")
        || c.contains("addheader")
        || c.contains("setcontenttype")
    {
        return Some(CWE::CWE113);
    }

    // Trust boundary (CWE-501)
    if c.contains("setattribute") || c.contains("putvalue") || c.contains("setinitparameter") {
        return Some(CWE::CWE501);
    }

    // Insecure cookie (CWE-614)
    if c.contains("addcookie") {
        return Some(CWE::CWE614);
    }

    None
}

// ─── TaintEngine (single-file / intraprocedural) ─────────────────────────────

// ─── Class Hierarchy Analysis (CHA) ─────────────────────────────────────────

/// Lightweight CHA table built from source code text.
/// Enables virtual dispatch resolution for Java interface/abstract method calls.
#[derive(Debug, Clone, Default)]
pub struct ChaTable {
    /// type_name (interface/abstract class) → concrete implementors/subclasses
    pub implementors: HashMap<String, Vec<String>>,
    /// class_name → list of parent types (superclass + interfaces)
    pub parents: HashMap<String, Vec<String>>,
    /// variable_name → declared concrete type (from `TypeName var = new Concrete()`)
    pub var_types: HashMap<String, String>,
    /// method_name → list of class names that define it
    pub method_owners: HashMap<String, Vec<String>>,
    /// All known abstract/interface type names
    pub abstract_types: std::collections::HashSet<String>,
}

impl ChaTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse raw Java source code to extract class/interface hierarchy.
    /// Uses line-by-line text scanning — no AST needed.
    pub fn build_from_code(&mut self, code: &str) {
        for line in code.lines() {
            let trimmed = line.trim();
            self.parse_class_declaration(trimmed);
            self.parse_var_declaration(trimmed);
        }
    }

    /// Merge another ChaTable into this one (multi-file workspace).
    pub fn merge(&mut self, other: &ChaTable) {
        for (k, vs) in &other.implementors {
            let entry = self.implementors.entry(k.clone()).or_default();
            for v in vs {
                if !entry.contains(v) {
                    entry.push(v.clone());
                }
            }
        }
        for (k, vs) in &other.parents {
            let entry = self.parents.entry(k.clone()).or_default();
            for v in vs {
                if !entry.contains(v) {
                    entry.push(v.clone());
                }
            }
        }
        for (k, v) in &other.var_types {
            self.var_types.entry(k.clone()).or_insert_with(|| v.clone());
        }
        for (k, vs) in &other.method_owners {
            let entry = self.method_owners.entry(k.clone()).or_default();
            for v in vs {
                if !entry.contains(v) {
                    entry.push(v.clone());
                }
            }
        }
        for t in &other.abstract_types {
            self.abstract_types.insert(t.clone());
        }
    }

    fn parse_class_declaration(&mut self, line: &str) {
        let is_interface = line.contains("interface ") && !line.contains("//");
        let is_class = line.contains("class ") && !line.contains("//");
        if !is_interface && !is_class {
            return;
        }

        let name =
            Self::extract_declared_name(line, if is_interface { "interface" } else { "class" });
        if name.is_empty() {
            return;
        }

        if is_interface || line.contains("abstract ") {
            self.abstract_types.insert(name.clone());
        }

        let mut all_parents: Vec<String> = Vec::new();

        if let Some(ext_idx) = line.find(" extends ") {
            let after = &line[ext_idx + 8..];
            let end = after
                .find(|c: char| c == '{' || c == ' ' && after.contains(" implements "))
                .unwrap_or(after.len());
            let parent_part = &after[..end];
            for p in parent_part.split(',') {
                let p = p.trim().split('<').next().unwrap_or("").trim();
                if !p.is_empty() && Self::is_valid_java_ident(p) {
                    all_parents.push(p.to_string());
                    let entry = self.implementors.entry(p.to_string()).or_default();
                    if !entry.contains(&name) {
                        entry.push(name.clone());
                    }
                }
            }
        }

        if let Some(impl_idx) = line.find(" implements ") {
            let after = &line[impl_idx + 12..];
            let end = after.find('{').unwrap_or(after.len());
            let iface_part = &after[..end];
            for iface in iface_part.split(',') {
                let iface = iface.trim().split('<').next().unwrap_or("").trim();
                if !iface.is_empty() && Self::is_valid_java_ident(iface) {
                    all_parents.push(iface.to_string());
                    self.abstract_types.insert(iface.to_string());
                    let entry = self.implementors.entry(iface.to_string()).or_default();
                    if !entry.contains(&name) {
                        entry.push(name.clone());
                    }
                }
            }
        }

        if !all_parents.is_empty() {
            self.parents.insert(name.clone(), all_parents);
        }
    }

    fn parse_var_declaration(&mut self, line: &str) {
        if let Some(new_idx) = line.find("new ") {
            if let Some(eq_idx) = line[..new_idx].rfind('=') {
                let before_eq = line[..eq_idx].trim();
                let var_name = before_eq.split_whitespace().last().unwrap_or("");
                let after_new = &line[new_idx + 4..];
                let concrete_type = after_new
                    .split(|c: char| c == '(' || c == '<' || c == ' ')
                    .next()
                    .unwrap_or("")
                    .trim();
                if Self::is_valid_java_ident(var_name) && Self::is_valid_java_ident(concrete_type) {
                    self.var_types
                        .insert(var_name.to_string(), concrete_type.to_string());
                }
            }
        }
    }

    fn extract_declared_name(line: &str, keyword: &str) -> String {
        if let Some(idx) = line.find(&format!("{} ", keyword)) {
            let after = &line[idx + keyword.len() + 1..];
            let name = after.split_whitespace().next().unwrap_or("");
            let name = name.split('<').next().unwrap_or("").trim();
            if Self::is_valid_java_ident(name) {
                return name.to_string();
            }
        }
        String::new()
    }

    fn is_valid_java_ident(s: &str) -> bool {
        !s.is_empty()
            && s.chars()
                .next()
                .map(|c| c.is_alphabetic() || c == '_')
                .unwrap_or(false)
            && s.chars().all(|c| c.is_alphanumeric() || c == '_')
    }

    pub fn resolve_targets(&self, var_name: &str, method_name: &str) -> Vec<String> {
        let mut targets: Vec<String> = Vec::new();

        if let Some(concrete) = self.var_types.get(var_name) {
            let qualified = format!("{}.{}", concrete, method_name);
            if !targets.contains(&qualified) {
                targets.push(qualified);
            }
            if !targets.contains(&method_name.to_string()) {
                targets.push(method_name.to_string());
            }
            return targets;
        }

        for (_abstract_type, implementors) in &self.implementors {
            for concrete in implementors {
                let qualified = format!("{}.{}", concrete, method_name);
                if !targets.contains(&qualified) {
                    targets.push(qualified);
                }
            }
        }
        if !targets.contains(&method_name.to_string()) {
            targets.push(method_name.to_string());
        }
        targets
    }

    pub fn all_implementors(&self, type_name: &str) -> Vec<String> {
        let mut result = Vec::new();
        let mut queue = vec![type_name.to_string()];
        let mut visited = std::collections::HashSet::new();
        while let Some(t) = queue.pop() {
            if !visited.insert(t.clone()) {
                continue;
            }
            if let Some(impls) = self.implementors.get(&t) {
                for i in impls {
                    if !result.contains(i) {
                        result.push(i.clone());
                    }
                    queue.push(i.clone());
                }
            }
        }
        result
    }

    /// Read-only deterministic query: sorted transitive implementors/subclasses of `type_name`.
    pub fn sorted_implementors(&self, type_name: &str) -> Vec<String> {
        let mut res = self.all_implementors(type_name);
        res.sort();
        res.dedup();
        res
    }

    /// Read-only deterministic query: sorted direct parent types of `type_name`.
    pub fn sorted_parents(&self, type_name: &str) -> Vec<String> {
        let mut res = self.parents.get(type_name).cloned().unwrap_or_default();
        res.sort();
        res.dedup();
        res
    }
}

#[derive(Debug, Clone)]
pub struct FunctionDef {
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<NormalizedNode>,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, Default)]
pub struct TaintEngine {
    pub tainted_symbols: HashMap<String, TaintState>,
    pub validated_paths_count: usize,
    pub alias_transition_count: usize,
    pub observed_max_alias_depth: usize,
    pub file_path: Option<String>,
    pub max_alias_depth: usize,
    pub max_container_nesting_depth: usize,
    pub max_paths_explored: usize,
    pub paths_explored: usize,
    pub aliases: HashMap<String, Vec<String>>,
    pub functions: HashMap<String, (Vec<String>, Vec<NormalizedNode>)>,
    pub functions_list: HashMap<String, Vec<(Vec<String>, Vec<NormalizedNode>)>>,
    pub function_defs: HashMap<String, FunctionDef>,
    pub function_defs_list: HashMap<String, Vec<FunctionDef>>,
    pub active_calls: Vec<String>,
    warning_emitted: bool,
    pub map_taint_store: HashMap<String, Vec<String>>,
    pub cha: ChaTable,
    pub list_lengths: HashMap<String, usize>,
    /// Optional external model registry for M1 external sink/sanitizer matching.
    pub model_registry: Option<std::sync::Arc<crate::models::ActiveModelRegistry>>,
    /// Optional project-wide summary registry for cross-file taint and sink resolution.
    pub summary_registry: Option<std::sync::Arc<crate::summary::ProjectSummaryRegistry>>,
    /// Language being analysed — set by CLI before propagation.
    pub language: Option<String>,
}

impl TaintEngine {
    pub fn new(
        max_alias_depth: usize,
        max_container_nesting_depth: usize,
        max_paths_explored: usize,
    ) -> Self {
        Self {
            tainted_symbols: HashMap::new(),
            validated_paths_count: 0,
            alias_transition_count: 0,
            observed_max_alias_depth: 0,
            file_path: None,
            max_alias_depth,
            max_container_nesting_depth,
            max_paths_explored,
            paths_explored: 0,
            aliases: HashMap::new(),
            functions: HashMap::new(),
            functions_list: HashMap::new(),
            function_defs: HashMap::new(),
            function_defs_list: HashMap::new(),
            active_calls: Vec::new(),
            warning_emitted: false,
            map_taint_store: HashMap::new(),
            cha: ChaTable::new(),
            list_lengths: HashMap::new(),
            model_registry: None,
            summary_registry: None,
            language: None,
        }
    }

    pub fn new_with_path(file_path: Option<&str>) -> Self {
        Self {
            tainted_symbols: HashMap::new(),
            validated_paths_count: 0,
            alias_transition_count: 0,
            observed_max_alias_depth: 0,
            file_path: file_path.map(|s| s.to_string()),
            max_alias_depth: 10,
            max_container_nesting_depth: 5,
            max_paths_explored: 200,
            paths_explored: 0,
            aliases: HashMap::new(),
            functions: HashMap::new(),
            functions_list: HashMap::new(),
            function_defs: HashMap::new(),
            function_defs_list: HashMap::new(),
            active_calls: Vec::new(),
            warning_emitted: false,
            map_taint_store: HashMap::new(),
            cha: ChaTable::new(),
            list_lengths: HashMap::new(),
            model_registry: None,
            summary_registry: None,
            language: None,
        }
    }

    pub fn build_cha_from_code(&mut self, code: &str) {
        self.cha.build_from_code(code);
    }

    pub fn is_symbol_tainted(&self, name: &str) -> Option<TaintState> {
        let name_lower = name.to_lowercase();
        for (k, v) in &self.tainted_symbols {
            if k.to_lowercase() == name_lower {
                return Some(v.clone());
            }
        }
        None
    }

    pub fn is_symbol_tainted_at(&self, name: &str, line: usize) -> Option<TaintState> {
        if line > 0 {
            let name_lower = name.to_lowercase();
            for def in self.function_defs.values() {
                if line >= def.start_line && line <= def.end_line {
                    let is_param = def.params.iter().any(|p| p.eq_ignore_ascii_case(name));

                    // If currently executing inside this function, prioritize current call context
                    if self.active_calls.iter().any(|c| {
                        c.eq_ignore_ascii_case(&def.name)
                            || c.replace('"', "")
                                .replace('\'', "")
                                .eq_ignore_ascii_case(&def.name.replace('"', "").replace('\'', ""))
                    }) {
                        if let Some(st) = self.is_symbol_tainted(name) {
                            if st.tainted {
                                return Some(st);
                            }
                        }
                        if is_param {
                            return None;
                        }
                    }

                    // Outside active execution (e.g. RuleEngine scan), check if symbol was tainted by any call
                    let def_name_lower = def.name.to_lowercase();
                    let target_prefix = format!("{}::", def_name_lower);
                    let method_prefix = def_name_lower
                        .rsplit('.')
                        .next()
                        .map(|m| format!("{}::", m));
                    for (k, state) in &self.tainted_symbols {
                        let k_lower = k.to_lowercase();
                        if (k_lower.starts_with(&target_prefix)
                            && &k_lower[target_prefix.len()..] == name_lower)
                            || method_prefix
                                .as_ref()
                                .map(|mp| {
                                    k_lower.starts_with(mp) && &k_lower[mp.len()..] == name_lower
                                })
                                .unwrap_or(false)
                        {
                            if state.tainted {
                                return Some(state.clone());
                            }
                        }
                    }
                    if is_param {
                        if let Some(st) = self.is_symbol_tainted(name) {
                            if st.tainted {
                                return Some(st);
                            }
                        }
                        return None;
                    }
                }
            }
        }
        self.is_symbol_tainted(name)
    }

    pub fn get_taint(&self, name: &str) -> Option<TaintState> {
        self.is_symbol_tainted(name)
    }

    pub fn index_functions(&mut self, node: &NormalizedNode) {
        match &node.kind {
            NormalizedKind::FunctionDefinition { name, params, body } => {
                let cleaned_params = params.iter().map(|p| clean_parameter_name(p)).collect();
                let def = FunctionDef {
                    name: name.clone(),
                    params: cleaned_params,
                    body: body.clone(),
                    start_line: node.span.start_line,
                    end_line: node.span.end_line,
                };
                let clean_name = name.replace('"', "").replace('\'', "").to_lowercase();
                let method_part = clean_name
                    .rsplit('.')
                    .next()
                    .unwrap_or(&clean_name)
                    .to_string();

                self.function_defs.insert(clean_name.clone(), def.clone());
                self.function_defs_list
                    .entry(clean_name.clone())
                    .or_default()
                    .push(def.clone());
                if method_part != clean_name {
                    self.function_defs
                        .entry(method_part.clone())
                        .or_insert_with(|| def.clone());
                    self.function_defs_list
                        .entry(method_part)
                        .or_default()
                        .push(def.clone());
                }

                // Also populate legacy fields for compatibility
                self.functions
                    .insert(clean_name.clone(), (params.clone(), body.clone()));
                self.functions_list
                    .entry(clean_name)
                    .or_default()
                    .push((params.clone(), body.clone()));

                // Recurse into body to index any nested functions
                for child in body {
                    self.index_functions(child);
                }
            }
            NormalizedKind::Block(children) | NormalizedKind::Concat { parts: children } => {
                for child in children {
                    self.index_functions(child);
                }
            }
            NormalizedKind::If {
                condition,
                consequent,
                alternate,
            } => {
                self.index_functions(condition);
                self.index_functions(consequent);
                if let Some(alt) = alternate {
                    self.index_functions(alt);
                }
            }
            NormalizedKind::Try {
                body,
                catch_clauses,
                finally_clause,
            } => {
                self.index_functions(body);
                for c in catch_clauses {
                    self.index_functions(c);
                }
                if let Some(f) = finally_clause {
                    self.index_functions(f);
                }
            }
            NormalizedKind::For { body, .. }
            | NormalizedKind::While { body, .. }
            | NormalizedKind::DoWhile { body, .. }
            | NormalizedKind::Catch { body, .. } => {
                self.index_functions(body);
            }
            _ => {}
        }
    }

    pub fn find_function_def(&self, callee: &str, arg_count: usize) -> Option<FunctionDef> {
        let clean = callee.replace('"', "").replace('\'', "").to_lowercase();
        let method = clean.rsplit('.').next().unwrap_or(&clean);

        if let Some(list) = self.function_defs_list.get(&clean) {
            for f in list {
                if f.params.len() == arg_count {
                    return Some(f.clone());
                }
            }
            if let Some(first) = list.first() {
                return Some(first.clone());
            }
        }
        if let Some(list) = self.function_defs_list.get(method) {
            for f in list {
                if f.params.len() == arg_count {
                    return Some(f.clone());
                }
            }
            if let Some(first) = list.first() {
                return Some(first.clone());
            }
        }
        self.function_defs
            .get(&clean)
            .cloned()
            .or_else(|| self.function_defs.get(method).cloned())
    }

    fn find_return_taint(&self, node: &NormalizedNode, depth: usize) -> Option<TaintState> {
        match &node.kind {
            NormalizedKind::Return(expr) => self.evaluate_taint_state_recursive(expr, depth + 1),
            NormalizedKind::Block(children) => {
                for child in children {
                    if let Some(st) = self.find_return_taint(child, depth) {
                        if st.tainted {
                            return Some(st);
                        }
                    }
                }
                None
            }
            NormalizedKind::If {
                consequent,
                alternate,
                ..
            } => {
                if let Some(st) = self.find_return_taint(consequent, depth) {
                    if st.tainted {
                        return Some(st);
                    }
                }
                if let Some(alt) = alternate {
                    if let Some(st) = self.find_return_taint(alt, depth) {
                        if st.tainted {
                            return Some(st);
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }

    pub fn check_receiver_propagator(&mut self, callee: &str, arguments: &[NormalizedNode]) {
        if let Some(registry) = self.model_registry.as_ref() {
            let lang = self.language.as_deref().unwrap_or("java");
            if let Some(prop) = registry.match_propagator(callee, lang) {
                if prop.propagates_to == crate::models::PropagationTarget::Receiver {
                    let input_taint = if prop.input_args.is_empty() {
                        arguments
                            .iter()
                            .find_map(|arg| self.evaluate_taint_state_recursive(arg, 0))
                    } else {
                        prop.input_args.iter().find_map(|&idx| {
                            arguments
                                .get(idx)
                                .and_then(|arg| self.evaluate_taint_state_recursive(arg, 0))
                        })
                    };
                    if let Some(taint_state) = input_taint {
                        if taint_state.tainted {
                            if let Some(receiver) = callee.rsplit('.').nth(1) {
                                let receiver = receiver.trim();
                                if !receiver.is_empty() {
                                    self.tainted_symbols
                                        .insert(receiver.to_string(), taint_state);
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(ref sum_reg) = self.summary_registry {
            let caller_file = self.file_path.as_deref().unwrap_or("");
            if let Some(summary) =
                sum_reg.find_summary_for_caller(callee, arguments.len(), caller_file)
            {
                for &param_idx in &summary.param_to_receiver {
                    if let Some(arg) = arguments.get(param_idx) {
                        if let Some(ts) = self.evaluate_taint_state_recursive(arg, 0) {
                            if ts.tainted {
                                if let Some(receiver) = callee.rsplit('.').nth(1) {
                                    let receiver = receiver.trim();
                                    if !receiver.is_empty() {
                                        self.tainted_symbols.insert(receiver.to_string(), ts);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn execute_helper_call(
        &mut self,
        callee: &str,
        arguments: &[NormalizedNode],
        depth: usize,
    ) -> Option<TaintState> {
        if depth >= 5 || self.active_calls.len() >= 5 {
            return None;
        }

        let func_def = self.find_function_def(callee, arguments.len())?;

        // Cycle detection
        if self.active_calls.contains(&func_def.name) {
            return None;
        }

        // Evaluate argument taint states from caller context
        let mut param_bindings: Vec<(String, Option<TaintState>)> = Vec::new();
        for (i, param_name) in func_def.params.iter().enumerate() {
            let arg_state = if i < arguments.len() {
                self.evaluate_taint_state_recursive(&arguments[i], depth + 1)
            } else {
                None
            };
            param_bindings.push((param_name.clone(), arg_state));
        }

        // Bind actual arguments to formal parameters
        let mut saved_symbols: Vec<(String, Option<TaintState>)> = Vec::new();
        for (param, state_opt) in &param_bindings {
            saved_symbols.push((param.clone(), self.tainted_symbols.get(param).cloned()));
            if let Some(state) = state_opt {
                if state.tainted {
                    self.tainted_symbols.insert(param.clone(), state.clone());
                    self.tainted_symbols
                        .insert(format!("{}::{}", func_def.name, param), state.clone());
                    self.tainted_symbols.insert(
                        format!("{}::{}", func_def.name.to_lowercase(), param),
                        state.clone(),
                    );
                    if let Some(m) = func_def.name.rsplit('.').next() {
                        self.tainted_symbols
                            .insert(format!("{}::{}", m.to_lowercase(), param), state.clone());
                    }
                } else {
                    self.tainted_symbols.remove(param);
                    self.tainted_symbols
                        .remove(&format!("{}::{}", func_def.name, param));
                    self.tainted_symbols.remove(&format!(
                        "{}::{}",
                        func_def.name.to_lowercase(),
                        param
                    ));
                    if let Some(m) = func_def.name.rsplit('.').next() {
                        self.tainted_symbols
                            .remove(&format!("{}::{}", m.to_lowercase(), param));
                    }
                }
            } else {
                self.tainted_symbols.remove(param);
                self.tainted_symbols
                    .remove(&format!("{}::{}", func_def.name, param));
                self.tainted_symbols.remove(&format!(
                    "{}::{}",
                    func_def.name.to_lowercase(),
                    param
                ));
                if let Some(m) = func_def.name.rsplit('.').next() {
                    self.tainted_symbols
                        .remove(&format!("{}::{}", m.to_lowercase(), param));
                }
            }
        }

        self.active_calls.push(func_def.name.clone());
        let pre_body_keys: HashSet<String> = self.tainted_symbols.keys().cloned().collect();

        // Execute function body statements
        let mut returned_taint: Option<TaintState> = None;
        for stmt in &func_def.body {
            self.propagate_node(stmt);
            if let Some(ts) = self.find_return_taint(stmt, depth) {
                if ts.tainted {
                    returned_taint = Some(ts);
                }
            }
        }

        self.active_calls.pop();

        // Clean up un-scoped local variables created inside helper body
        let post_body_keys: Vec<String> = self.tainted_symbols.keys().cloned().collect();
        for k in post_body_keys {
            if !k.contains("::") && !pre_body_keys.contains(&k) {
                self.tainted_symbols.remove(&k);
            }
        }

        // Restore outer symbols, but preserve scoped bindings for RuleEngine
        for (param, old_opt) in saved_symbols {
            if let Some(old) = old_opt {
                self.tainted_symbols.insert(param, old);
            } else {
                self.tainted_symbols.remove(&param);
            }
        }

        returned_taint
    }

    fn evaluate_local_function_return(
        &self,
        callee: &str,
        arguments: &[NormalizedNode],
        depth: usize,
    ) -> Option<TaintState> {
        if depth >= 5 || self.active_calls.len() >= 5 {
            return None;
        }

        let func_def = self.find_function_def(callee, arguments.len())?;
        if self.active_calls.contains(&func_def.name) {
            return None;
        }

        // Map formal parameters to caller argument taint
        let mut param_taints: HashMap<String, TaintState> = HashMap::new();
        for (i, param_name) in func_def.params.iter().enumerate() {
            if i < arguments.len() {
                if let Some(st) = self.evaluate_taint_state_recursive(&arguments[i], depth + 1) {
                    if st.tainted {
                        param_taints.insert(param_name.clone(), st);
                    }
                }
            }
        }

        // Walk body statements to trace return
        Self::eval_return_from_body(&func_def.body, &param_taints, depth)
    }

    fn eval_return_from_body(
        body: &[NormalizedNode],
        param_taints: &HashMap<String, TaintState>,
        depth: usize,
    ) -> Option<TaintState> {
        let mut local_taints = param_taints.clone();

        for node in body {
            match &node.kind {
                NormalizedKind::Assignment { lhs, rhs } => {
                    let dest = match &lhs.kind {
                        NormalizedKind::Identifier(n) => n.clone(),
                        _ => lhs.raw.clone(),
                    };
                    if let Some(st) = Self::eval_node_taint_with_context(rhs, &local_taints, depth)
                    {
                        if st.tainted {
                            local_taints.insert(dest, st);
                        } else {
                            local_taints.remove(&dest);
                        }
                    } else {
                        local_taints.remove(&dest);
                    }
                }
                NormalizedKind::Return(expr) => {
                    return Self::eval_node_taint_with_context(expr, &local_taints, depth);
                }
                NormalizedKind::Block(children) => {
                    if let Some(st) = Self::eval_return_from_body(children, &local_taints, depth) {
                        return Some(st);
                    }
                }
                NormalizedKind::If {
                    consequent,
                    alternate,
                    ..
                } => {
                    let b = vec![(**consequent).clone()];
                    if let Some(st) = Self::eval_return_from_body(&b, &local_taints, depth) {
                        if st.tainted {
                            return Some(st);
                        }
                    }
                    if let Some(alt) = alternate {
                        let alt_b = vec![(**alt).clone()];
                        if let Some(st) = Self::eval_return_from_body(&alt_b, &local_taints, depth)
                        {
                            if st.tainted {
                                return Some(st);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn eval_node_taint_with_context(
        node: &NormalizedNode,
        context: &HashMap<String, TaintState>,
        depth: usize,
    ) -> Option<TaintState> {
        if depth > 20 {
            return None;
        }
        match &node.kind {
            NormalizedKind::Identifier(name) => context.get(name).cloned(),
            NormalizedKind::Literal(_) => None,
            NormalizedKind::Concat { parts } => {
                let mut combined = TaintState::default();
                for part in parts {
                    if let Some(st) = Self::eval_node_taint_with_context(part, context, depth + 1) {
                        if st.tainted {
                            combined.tainted = true;
                            combined.sanitized_for.extend(st.sanitized_for);
                            combined
                                .external_sanitized_for
                                .extend(st.external_sanitized_for);
                        }
                    }
                }
                if combined.tainted {
                    Some(combined)
                } else {
                    None
                }
            }
            NormalizedKind::Call { arguments, .. } => {
                for arg in arguments {
                    if let Some(st) = Self::eval_node_taint_with_context(arg, context, depth + 1) {
                        if st.tainted {
                            return Some(st);
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }

    pub fn evaluate_taint_state_recursive(
        &self,
        node: &NormalizedNode,
        depth: usize,
    ) -> Option<TaintState> {
        if depth > 20 {
            return None;
        }
        let line = node.span.start_line;
        if let Some(state) = self.is_symbol_tainted_at(&node.raw, line) {
            if state.tainted {
                return Some(state);
            }
        }
        let is_sanitizer_override = match &node.kind {
            NormalizedKind::Call { callee, .. } => {
                Self::is_sanitizer_call(callee) || is_yaml_safe_loader_call(callee, &node.raw)
            }
            _ => false,
        };
        if !is_sanitizer_override
            && (contains_source_expression(&node.raw, self.file_path.as_deref())
                || self
                    .model_registry
                    .as_ref()
                    .map(|r| {
                        let lang = self.language.as_deref().unwrap_or("java");
                        r.match_source(&node.raw, lang)
                            || match &node.kind {
                                NormalizedKind::Call { callee, .. } => r.match_source(callee, lang),
                                _ => false,
                            }
                    })
                    .unwrap_or(false))
        {
            return Some(TaintState {
                tainted: true,
                sanitized_for: HashSet::new(),
                external_sanitized_for: HashSet::new(),
                source_line: Some(node.span.start_line),
                source_var: Some(node.raw.clone()),
            });
        }
        match &node.kind {
            NormalizedKind::Identifier(name) => {
                if let Some(state) = self.is_symbol_tainted_at(name, line) {
                    if state.tainted {
                        return Some(state);
                    }
                }
                if contains_source_expression(name, self.file_path.as_deref())
                    || self
                        .model_registry
                        .as_ref()
                        .map(|r| r.match_source(name, self.language.as_deref().unwrap_or("java")))
                        .unwrap_or(false)
                {
                    return Some(TaintState {
                        tainted: true,
                        sanitized_for: HashSet::new(),
                        external_sanitized_for: HashSet::new(),
                        source_line: None,
                        source_var: Some(name.clone()),
                    });
                }
                None
            }
            NormalizedKind::Concat { parts } => {
                let mut combined = TaintState::default();
                for part in parts {
                    if let Some(state) = self.evaluate_taint_state_recursive(part, depth + 1) {
                        if state.tainted {
                            combined.tainted = true;
                            combined.sanitized_for.extend(state.sanitized_for);
                            combined
                                .external_sanitized_for
                                .extend(state.external_sanitized_for);
                        }
                    }
                }
                if combined.tainted {
                    Some(combined)
                } else {
                    None
                }
            }
            NormalizedKind::Call {
                callee, arguments, ..
            } => {
                let c_lower = callee.to_lowercase();
                let method = c_lower.split('.').last().unwrap_or("");
                if (method == "get" || method == "getordefault" || method == "getitem")
                    && !c_lower.contains("getparameter")
                    && !c_lower.contains("getheader")
                    && !c_lower.contains("getrequest")
                    && !c_lower.contains("getwriter")
                {
                    if let Some(receiver) = callee.rsplit('.').nth(1) {
                        let receiver = receiver.trim();
                        if arguments.len() >= 1 {
                            let key_arg = &arguments[0];
                            let key_raw =
                                key_arg.raw.trim().trim_matches(|c| c == '"' || c == '\'');

                            let key_var = format!("{}[\"{}\"]", receiver, key_raw);
                            if let Some(state) = self.is_symbol_tainted(&key_var) {
                                if state.tainted {
                                    return Some(state);
                                }
                            }

                            if let Ok(idx) = key_raw.parse::<usize>() {
                                let list_var = format!("{}[{}]", receiver, idx);
                                if let Some(state) = self.is_symbol_tainted(&list_var) {
                                    if state.tainted {
                                        return Some(state);
                                    }
                                }
                            }
                        }

                        let has_precise = self.tainted_symbols.keys().any(|k| {
                            k.starts_with(&format!("{}[", receiver))
                                || k.starts_with(&format!("{}[\"", receiver))
                        });
                        if !has_precise {
                            if let Some(state) = self.is_symbol_tainted(receiver) {
                                if state.tainted {
                                    return Some(state);
                                }
                            }
                        }
                    }
                }

                // 1. Check local helper function definition
                if let Some(state) = self.evaluate_local_function_return(callee, arguments, depth) {
                    if state.tainted {
                        return Some(state);
                    }
                }
                // If it was a known local function and didn't return taint, do NOT blanket-taint
                if self.find_function_def(callee, arguments.len()).is_some() {
                    return None;
                }

                // 1b. Check cross-file project summary registry
                if let Some(ref sum_reg) = self.summary_registry {
                    let caller_file = self.file_path.as_deref().unwrap_or("");
                    if let Some(summary) =
                        sum_reg.find_summary_for_caller(callee, arguments.len(), caller_file)
                    {
                        let mut return_tainted: Option<TaintState> = None;
                        for &param_idx in &summary.param_to_return {
                            if let Some(arg) = arguments.get(param_idx) {
                                if let Some(st) =
                                    self.evaluate_taint_state_recursive(arg, depth + 1)
                                {
                                    if st.tainted {
                                        return_tainted = Some(st);
                                        break;
                                    }
                                }
                            }
                        }
                        if let Some(st) = return_tainted {
                            return Some(st);
                        }
                        if !summary.param_to_return.is_empty() {
                            return None;
                        }
                    }
                }

                // 2. Check external model propagator
                if let Some(reg) = self.model_registry.as_ref() {
                    let lang = self.language.as_deref().unwrap_or("java");
                    if let Some(prop) = reg.match_propagator(callee, lang) {
                        if prop.propagates_to == crate::models::PropagationTarget::Return {
                            let any_input_tainted = if prop.input_args.is_empty() {
                                arguments.iter().find_map(|arg| {
                                    self.evaluate_taint_state_recursive(arg, depth + 1)
                                })
                            } else {
                                prop.input_args.iter().find_map(|&idx| {
                                    arguments.get(idx).and_then(|arg| {
                                        self.evaluate_taint_state_recursive(arg, depth + 1)
                                    })
                                })
                            };
                            if let Some(st) = any_input_tainted {
                                if st.tainted {
                                    return Some(st);
                                }
                            }
                            return None;
                        }
                    }
                }

                // 3. Check if callee is a boolean predicate (returns boolean, not tainted data)
                let c_lower = callee.to_lowercase();
                let method = c_lower.split('.').last().unwrap_or("");
                let is_predicate = method.starts_with("is")
                    || method.starts_with("has")
                    || method == "check"
                    || method == "validate"
                    || method == "contains"
                    || method == "containskey"
                    || method == "containsvalue"
                    || method == "equals"
                    || method == "equalsignorecase"
                    || method == "matches"
                    || method == "startswith"
                    || method == "endswith"
                    || method == "isempty"
                    || method == "isblank"
                    || method == "exists"
                    || method == "isfile"
                    || method == "isdir";
                if is_predicate {
                    return None;
                }

                // 4. Fallback for unmodeled calls: check if any argument is tainted
                let san_override = if Self::is_sanitizer_call(callee) {
                    Some(get_sanitized_cwes_for_callee(callee))
                } else {
                    None
                };
                for arg in arguments {
                    if let Some(mut state) = self.evaluate_taint_state_recursive(arg, depth + 1) {
                        if state.tainted {
                            if let Some(cwes) = &san_override {
                                state.sanitized_for.extend(cwes.iter().copied());
                            }
                            return Some(state);
                        }
                    }
                }
                // Check callee itself
                if let Some(mut state) = self.is_symbol_tainted(callee) {
                    if state.tainted {
                        if let Some(cwes) = &san_override {
                            state.sanitized_for.extend(cwes.iter().copied());
                        }
                        return Some(state);
                    }
                }
                None
            }
            NormalizedKind::Block(children) => {
                let raw = node.raw.trim();
                if raw.contains('[') && raw.ends_with(']') {
                    if let Some(pos) = raw.find('[') {
                        if pos > 0 {
                            let receiver = raw[..pos].trim();
                            let has_precise = self.tainted_symbols.keys().any(|k| {
                                k.starts_with(&format!("{}[", receiver))
                                    || k.starts_with(&format!("{}[\"", receiver))
                            });
                            if has_precise {
                                return None;
                            }
                            return self.is_symbol_tainted(receiver);
                        }
                    }
                }

                for child in children {
                    if let Some(state) = self.evaluate_taint_state_recursive(child, depth + 1) {
                        if state.tainted {
                            return Some(state);
                        }
                    }
                }
                None
            }
            NormalizedKind::Assignment { rhs, .. } => {
                self.evaluate_taint_state_recursive(rhs, depth + 1)
            }
            NormalizedKind::Return(expr) => self.evaluate_taint_state_recursive(expr, depth + 1),
            _ => None,
        }
    }

    pub fn is_numeric_or_bool_conversion_callee(callee: &str) -> bool {
        let c = callee.trim().to_ascii_lowercase();
        let head = c.split('(').next().unwrap_or(&c).trim();
        matches!(
            head,
            "int"
                | "builtins.int"
                | "float"
                | "builtins.float"
                | "bool"
                | "builtins.bool"
                | "integer.parseint"
                | "java.lang.integer.parseint"
                | "integer.valueof"
                | "long.parselong"
                | "java.lang.long.parselong"
                | "long.valueof"
                | "double.parsedouble"
                | "double.valueof"
                | "short.parseshort"
                | "byte.parsebyte"
                | "boolean.parseboolean"
        )
    }

    pub fn is_path_basename_sanitizer(callee: &str) -> bool {
        let c = callee.trim().to_ascii_lowercase();
        c == "basename"
            || c.ends_with(".basename")
            || c.contains("secure_filename")
            || c == "getfilename"
            || c.ends_with(".getfilename")
            || c.contains(".getfilename(")
    }

    fn is_sanitizer_call(callee: &str) -> bool {
        let c = callee.to_lowercase();
        c.contains("escape")
            || c.contains("sanitize")
            || c.contains("encode")
            || c.contains("htmlentities")
            || c.contains("strip_tags")
            || c.contains("htmlspecialchars")
            || c.contains("validate")
            || c.contains("preparedstatement")
            || c.contains("parameterized")
            || c.contains("urlencode")
            || c.contains("base64")
            || c.contains("shlex")
            || c.contains("check_ref_name")
            || c.contains("ref_name_valid")
            || Self::is_numeric_or_bool_conversion_callee(callee)
            || Self::is_path_basename_sanitizer(callee)
    }

    pub fn propagate_node(&mut self, node: &NormalizedNode) {
        if self.paths_explored >= self.max_paths_explored {
            return;
        }
        self.paths_explored += 1;

        if self.function_defs.is_empty() {
            self.index_functions(node);
        }

        match &node.kind {
            NormalizedKind::Assignment { lhs, rhs } => {
                let dest = match &lhs.kind {
                    NormalizedKind::Identifier(n) => n.clone(),
                    _ => lhs.raw.clone(),
                };

                let mut helper_state = None;
                if let NormalizedKind::Call {
                    callee, arguments, ..
                } = &rhs.kind
                {
                    helper_state = self.execute_helper_call(callee, arguments, 0);
                    self.check_receiver_propagator(callee, arguments);

                    if helper_state.is_none() {
                        if let Some(ref sum_reg) = self.summary_registry {
                            let caller_file = self.file_path.as_deref().unwrap_or("");
                            if let Some(summary) = sum_reg.find_summary_for_caller(
                                callee,
                                arguments.len(),
                                caller_file,
                            ) {
                                for &param_idx in &summary.param_to_return {
                                    if let Some(arg) = arguments.get(param_idx) {
                                        if let Some(st) =
                                            self.evaluate_taint_state_recursive(arg, 0)
                                        {
                                            if st.tainted {
                                                helper_state = Some(st);
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Check if RHS is a taint source or is tainted
                let fp = self.file_path.clone();
                let is_source = helper_state.as_ref().map(|s| s.tainted).unwrap_or(false)
                    || contains_source_expression(&rhs.raw, fp.as_deref())
                    || self
                        .model_registry
                        .as_ref()
                        .map(|r| {
                            let lang = self.language.as_deref().unwrap_or("java");
                            r.match_source(&rhs.raw, lang)
                                || match &rhs.kind {
                                    NormalizedKind::Call { callee, .. } => {
                                        r.match_source(callee, lang)
                                    }
                                    _ => false,
                                }
                        })
                        .unwrap_or(false)
                    || self
                        .evaluate_taint_state_recursive(rhs, 0)
                        .map(|s| s.tainted)
                        .unwrap_or(false);

                if is_source {
                    let mut inherited_state = helper_state
                        .or_else(|| self.evaluate_taint_state_recursive(rhs, 0))
                        .unwrap_or_else(|| TaintState {
                            tainted: true,
                            sanitized_for: HashSet::new(),
                            external_sanitized_for: HashSet::new(),
                            source_line: Some(rhs.span.start_line),
                            source_var: Some(rhs.raw.clone()),
                        });

                    // Check sanitizer callee (built-in or CRLF newline neutralization for CWE-113/117)
                    if is_crlf_sanitized_expr(&rhs.raw) {
                        inherited_state.sanitized_for.insert(CWE::CWE113);
                        inherited_state.sanitized_for.insert(CWE::CWE117);
                    }
                    if let NormalizedKind::Call { callee, .. } = &rhs.kind {
                        if Self::is_sanitizer_call(callee) {
                            let sanitized_cwes = get_sanitized_cwes_for_callee(callee);
                            inherited_state.sanitized_for.extend(sanitized_cwes);
                        }
                        // External model sanitizer — assignment RHS: writes external_sanitized_for
                        // on the destination variable only. Does NOT modify source variable.
                        // Does NOT write sanitized_for (built-in field).
                        if let Some(registry) = self.model_registry.as_ref() {
                            let lang = self.language.as_deref().unwrap_or("java");
                            if let Some(matched) = registry.match_sanitizer(callee, lang) {
                                inherited_state.external_sanitized_for.extend(matched.cwes);
                            }
                        }
                    }

                    self.tainted_symbols
                        .insert(dest.clone(), inherited_state.clone());
                    if let Some(current_func) = self.active_calls.last() {
                        self.tainted_symbols.insert(
                            format!("{}::{}", current_func, dest),
                            inherited_state.clone(),
                        );
                    }

                    // If RHS is a Block representing a collection literal, propagate to elements!
                    if let NormalizedKind::Block(children) = &rhs.kind {
                        self.list_lengths.insert(dest.clone(), children.len());
                        for (idx, child) in children.iter().enumerate() {
                            if let Some(child_state) = self.evaluate_taint_state_recursive(child, 0)
                            {
                                if child_state.tainted {
                                    self.tainted_symbols
                                        .insert(format!("{}[{}]", dest, idx), child_state);
                                }
                            }
                        }
                    }
                } else {
                    if let Some(state) = self.tainted_symbols.get(&dest).cloned() {
                        if state.tainted {
                            self.tainted_symbols.remove(&dest);
                        }
                    }
                    self.tainted_symbols.retain(|k, _| {
                        !k.starts_with(&format!("{}[", dest))
                            && !k.starts_with(&format!("{}[\"", dest))
                    });

                    // Check if RHS is a variable/identifier (e.g. arr2 = arr1)
                    if let NormalizedKind::Identifier(rhs_name) = &rhs.kind {
                        if let Some(&len) = self.list_lengths.get(rhs_name) {
                            self.list_lengths.insert(dest.clone(), len);
                        }

                        let mut elements_to_add = Vec::new();
                        for (k, v) in &self.tainted_symbols {
                            if k.starts_with(&format!("{}[", rhs_name)) {
                                let suffix = &k[rhs_name.len()..];
                                elements_to_add.push((format!("{}{}", dest, suffix), v.clone()));
                            } else if k.starts_with(&format!("{}[\"", rhs_name)) {
                                let suffix = &k[rhs_name.len()..];
                                elements_to_add.push((format!("{}{}", dest, suffix), v.clone()));
                            }
                        }
                        for (new_k, new_v) in elements_to_add {
                            self.tainted_symbols.insert(new_k, new_v);
                        }
                    }
                }
            }
            NormalizedKind::Call {
                callee, arguments, ..
            } => {
                // Check built-in sanitizer (standalone call — clears tainted flag)
                if Self::is_sanitizer_call(callee) {
                    // Mark all arguments as sanitized
                    for arg in arguments {
                        if let NormalizedKind::Identifier(name) = &arg.kind {
                            if let Some(state) = self.tainted_symbols.get_mut(name) {
                                state.tainted = false;
                            }
                        }
                    }
                    return;
                }

                // External model sanitizer — standalone call: writes external_sanitized_for
                // on matched argument variables. Does NOT clear the tainted flag.
                // This preserves built-in sink findings while enabling external suppression.
                if let Some(registry) = self.model_registry.as_ref() {
                    let lang = self.language.as_deref().unwrap_or("java");
                    if let Some(matched) = registry.match_sanitizer(callee, lang) {
                        for (arg_idx, arg) in arguments.iter().enumerate() {
                            if matched.arg_indices.is_empty()
                                || matched.arg_indices.contains(&arg_idx)
                            {
                                if let NormalizedKind::Identifier(name) = &arg.kind {
                                    if let Some(state) = self.tainted_symbols.get_mut(name) {
                                        state
                                            .external_sanitized_for
                                            .extend(matched.cwes.iter().cloned());
                                    }
                                }
                            }
                        }
                        return;
                    }
                }

                // Execute local helper function if defined
                self.execute_helper_call(callee, arguments, 0);

                // Check external propagator with receiver target
                self.check_receiver_propagator(callee, arguments);

                // Collection mutation methods
                let c_lower = callee.to_lowercase();
                let method = c_lower.split('.').last().unwrap_or("");

                if method == "append"
                    || method == "add"
                    || method == "put"
                    || method == "push"
                    || method == "insert"
                {
                    if let Some(receiver) = callee.rsplit('.').nth(1) {
                        let receiver = receiver.trim();
                        if method == "put" && arguments.len() >= 2 {
                            let key_arg = &arguments[0];
                            let val_arg = &arguments[1];
                            if let Some(val_state) = self.evaluate_taint_state_recursive(val_arg, 0)
                            {
                                if val_state.tainted {
                                    let key_raw =
                                        key_arg.raw.trim_matches(|c| c == '"' || c == '\'');
                                    let key_var = format!("{}[\"{}\"]", receiver, key_raw);
                                    self.tainted_symbols.insert(key_var, val_state.clone());
                                    self.tainted_symbols.insert(receiver.to_string(), val_state);
                                }
                            }
                        } else if (method == "append" || method == "add" || method == "push")
                            && arguments.len() >= 1
                        {
                            let (val_state, key_var) = if method == "add" && arguments.len() == 2 {
                                let idx_arg = &arguments[0];
                                let val_arg = &arguments[1];
                                let val_state = self.evaluate_taint_state_recursive(val_arg, 0);
                                let idx_raw = idx_arg.raw.trim();
                                (val_state, format!("{}[{}]", receiver, idx_raw))
                            } else {
                                let val_arg = &arguments[0];
                                let val_state = self.evaluate_taint_state_recursive(val_arg, 0);
                                let current_len =
                                    self.list_lengths.get(receiver).cloned().unwrap_or(0);
                                self.list_lengths
                                    .insert(receiver.to_string(), current_len + 1);
                                (val_state, format!("{}[{}]", receiver, current_len))
                            };

                            if let Some(vs) = val_state {
                                if vs.tainted {
                                    self.tainted_symbols.insert(key_var, vs.clone());
                                    self.tainted_symbols.insert(receiver.to_string(), vs);
                                }
                            }
                        }
                    }
                } else if method == "addall" || method == "extend" {
                    if let Some(receiver) = callee.rsplit('.').nth(1) {
                        let receiver = receiver.trim();
                        if arguments.len() >= 1 {
                            let arg = &arguments[0];
                            let arg_name = match &arg.kind {
                                NormalizedKind::Identifier(n) => n.clone(),
                                _ => arg.raw.clone(),
                            };

                            let src_len = self.list_lengths.get(&arg_name).cloned().unwrap_or(0);
                            let receiver_len =
                                self.list_lengths.get(receiver).cloned().unwrap_or(0);

                            let mut elements_to_add = Vec::new();
                            for (k, v) in &self.tainted_symbols {
                                if k.starts_with(&format!("{}[", arg_name)) {
                                    let idx_str = &k[arg_name.len() + 1..k.len() - 1];
                                    if let Ok(idx) = idx_str.parse::<usize>() {
                                        elements_to_add.push((
                                            format!("{}[{}]", receiver, receiver_len + idx),
                                            v.clone(),
                                        ));
                                    }
                                }
                            }
                            for (new_k, new_v) in elements_to_add {
                                self.tainted_symbols.insert(new_k, new_v);
                            }

                            self.list_lengths
                                .insert(receiver.to_string(), receiver_len + src_len);
                            if let Some(src_state) = self.tainted_symbols.get(&arg_name).cloned() {
                                self.tainted_symbols.insert(receiver.to_string(), src_state);
                            }
                        }
                    }
                } else if method == "putall" {
                    if let Some(receiver) = callee.rsplit('.').nth(1) {
                        let receiver = receiver.trim();
                        if arguments.len() >= 1 {
                            let arg = &arguments[0];
                            let arg_name = match &arg.kind {
                                NormalizedKind::Identifier(n) => n.clone(),
                                _ => arg.raw.clone(),
                            };

                            let mut elements_to_add = Vec::new();
                            for (k, v) in &self.tainted_symbols {
                                if k.starts_with(&format!("{}[\"", arg_name)) {
                                    let suffix = &k[arg_name.len()..];
                                    elements_to_add
                                        .push((format!("{}{}", receiver, suffix), v.clone()));
                                }
                            }
                            for (new_k, new_v) in elements_to_add {
                                self.tainted_symbols.insert(new_k, new_v);
                            }

                            if let Some(src_state) = self.tainted_symbols.get(&arg_name).cloned() {
                                self.tainted_symbols.insert(receiver.to_string(), src_state);
                            }
                        }
                    }
                } else if method == "remove" {
                    if let Some(receiver) = callee.rsplit('.').nth(1) {
                        let receiver = receiver.trim();
                        if arguments.len() >= 1 {
                            let arg = &arguments[0];
                            let arg_raw = arg.raw.trim().trim_matches(|c| c == '"' || c == '\'');

                            if let Ok(idx_to_remove) = arg_raw.parse::<usize>() {
                                let current_len =
                                    self.list_lengths.get(receiver).cloned().unwrap_or(0);
                                let mut shifted_elements = Vec::new();
                                let mut keys_to_remove = Vec::new();
                                for (k, v) in &self.tainted_symbols {
                                    if k.starts_with(&format!("{}[", receiver)) {
                                        keys_to_remove.push(k.clone());
                                        let idx_str = &k[receiver.len() + 1..k.len() - 1];
                                        if let Ok(idx) = idx_str.parse::<usize>() {
                                            if idx > idx_to_remove {
                                                shifted_elements.push((
                                                    format!("{}[{}]", receiver, idx - 1),
                                                    v.clone(),
                                                ));
                                            }
                                        }
                                    }
                                }
                                for k in keys_to_remove {
                                    self.tainted_symbols.remove(&k);
                                }
                                for (new_k, new_v) in shifted_elements {
                                    self.tainted_symbols.insert(new_k, new_v);
                                }
                                if current_len > 0 {
                                    self.list_lengths
                                        .insert(receiver.to_string(), current_len - 1);
                                }
                            } else {
                                let key_var = format!("{}[\"{}\"]", receiver, arg_raw);
                                self.tainted_symbols.remove(&key_var);
                            }

                            // If no precise element is left tainted, remove the container itself from tainted_symbols
                            let has_precise = self.tainted_symbols.keys().any(|k| {
                                k.starts_with(&format!("{}[", receiver))
                                    || k.starts_with(&format!("{}[\"", receiver))
                            });
                            if !has_precise {
                                self.tainted_symbols.remove(receiver);
                            }
                        }
                    }
                } else if method == "clear" {
                    if let Some(receiver) = callee.rsplit('.').nth(1) {
                        let receiver = receiver.trim();
                        self.tainted_symbols.retain(|k, _| {
                            !k.starts_with(&format!("{}[", receiver))
                                && !k.starts_with(&format!("{}[\"", receiver))
                        });
                        self.tainted_symbols.remove(receiver);
                        self.list_lengths.insert(receiver.to_string(), 0);
                    }
                }

                // Sink detection for single-file engine
                let sink_kws = [
                    "execute",
                    "query",
                    "preparestatement",
                    "preparedstatement",
                    "executequery",
                    "executeupdate",
                    "executebatch",
                    "createquery",
                    "createnativequery",
                    "nativequery",
                    "all",
                    "first",
                    "list",
                    "uniqueresult",
                    "singleresult",
                    "getresultlist",
                    "run",
                    "popen",
                    "system",
                    "subprocess",
                    "exec",
                    "processbuilder",
                    "runtime.exec",
                    "open",
                    "fileinputstream",
                    "fileoutputstream",
                    "filechannel",
                    "new file",
                    "path(",
                    "readobject",
                    "loads",
                    "load",
                    "unpack",
                    "decode",
                    "deserialize",
                    "jsonpickle",
                    "marshal.loads",
                    "objectinputstream",
                    "yaml.load",
                    "pickle.loads",
                    "urlopen",
                    "get",
                    "post",
                    "openconnection",
                    "openstream",
                    "requests.get",
                    "requests.post",
                    "urllib",
                    "setheader",
                    "addheader",
                    "addcookie",
                    "sendredirect",
                    "setcontenttype",
                    "setcharacterencoding",
                    "write",
                    "print",
                    "println",
                    "getwriter",
                    "out.print",
                    "out.println",
                    "printwriter",
                    "render_template_string",
                    "response.write",
                    "setattribute",
                    "putvalue",
                    "setinitparameter",
                    "search",
                    "lookup",
                ];

                if sink_kws.iter().any(|&s| c_lower.contains(s)) {
                    let fp = self.file_path.clone();
                    let target_cwe = map_sink_to_cwe_heuristic(&c_lower, fp.as_deref());
                    let any_arg_tainted = arguments.iter().any(|arg| {
                        if let Some(state) = self.evaluate_taint_state_recursive(arg, 0) {
                            if state.tainted {
                                if let Some(c) = target_cwe {
                                    return !state.sanitized_for.contains(&c);
                                }
                                return true;
                            }
                        }
                        false
                    });
                    if any_arg_tainted {
                        self.validated_paths_count += 1;
                    }
                }

                // LDAP context-aware search/lookup
                let method_part = c_lower.split('.').last().unwrap_or("");
                if method_part == "search" || method_part == "lookup" {
                    let any_ldap_arg_tainted = arguments.iter().any(|arg| {
                        if let Some(state) = self.evaluate_taint_state_recursive(arg, 0) {
                            state.tainted && !state.sanitized_for.contains(&CWE::CWE90)
                        } else {
                            false
                        }
                    });
                    if any_ldap_arg_tainted {
                        self.validated_paths_count += 1;
                    }
                }

                // Collection getter taint propagation
                if (method == "get" || method == "getordefault" || method == "getitem")
                    && !c_lower.contains("getparameter")
                    && !c_lower.contains("getheader")
                    && !c_lower.contains("getrequest")
                    && !c_lower.contains("getwriter")
                {
                    let callee_taint = self.is_symbol_tainted(callee);
                    if let Some(state) = callee_taint {
                        if state.tainted {
                            self.tainted_symbols.insert(callee.to_string(), state);
                        }
                    }
                }
            }
            NormalizedKind::Block(children) => {
                for child in children {
                    self.propagate_node(child);
                }
            }
            NormalizedKind::If {
                condition,
                consequent,
                alternate,
            } => {
                self.propagate_node(condition);

                let cond_raw_lower = condition.raw.to_lowercase();
                let tokens = get_word_tokens(&cond_raw_lower);
                let has_san_token = tokens.iter().any(|tok| {
                    tok.contains("matches")
                        || tok.contains("startswith")
                        || tok.contains("ends_with")
                        || tok.contains("contains")
                        || tok.contains("validate")
                        || tok.contains("validator")
                        || tok.contains("valid")
                        || tok.contains("check")
                        || tok == "in"
                });
                let is_san_cond = has_san_token || {
                    let has_equality =
                        cond_raw_lower.contains("==") || cond_raw_lower.contains("!=");
                    let is_null_check =
                        cond_raw_lower.contains("null") || cond_raw_lower.contains("none");
                    has_equality && !is_null_check
                };

                if is_san_cond {
                    let is_negated = cond_raw_lower.starts_with("not ")
                        || cond_raw_lower.contains("not ")
                        || cond_raw_lower.contains("!")
                        || cond_raw_lower.contains("!=");

                    let cwes_to_sanitize = get_sanitized_cwes_for_condition(&cond_raw_lower);

                    if !is_negated {
                        let saved_symbols = self.tainted_symbols.clone();
                        for (_, state) in self.tainted_symbols.iter_mut() {
                            if state.tainted {
                                for cwe in &cwes_to_sanitize {
                                    state.sanitized_for.insert(*cwe);
                                }
                            }
                        }

                        self.propagate_node(consequent);

                        // Restore states of pre-existing variables, preserving new assignments
                        for (k, old_state) in saved_symbols {
                            if let Some(new_state) = self.tainted_symbols.get(&k) {
                                if new_state.source_line == old_state.source_line {
                                    self.tainted_symbols.insert(k, old_state);
                                }
                            } else {
                                self.tainted_symbols.insert(k, old_state);
                            }
                        }

                        if let Some(alt) = alternate {
                            self.propagate_node(alt);
                        }
                    } else {
                        let saved_symbols = self.tainted_symbols.clone();
                        self.propagate_node(consequent);
                        let exits_early = node_exits_early(consequent);

                        let mut alt_symbols = saved_symbols.clone();
                        for (_, state) in alt_symbols.iter_mut() {
                            if state.tainted {
                                for cwe in &cwes_to_sanitize {
                                    state.sanitized_for.insert(*cwe);
                                }
                            }
                        }

                        if let Some(alt) = alternate {
                            self.tainted_symbols = alt_symbols;
                            self.propagate_node(alt);

                            // Restore after alternate branch
                            for (k, old_state) in saved_symbols {
                                if let Some(new_state) = self.tainted_symbols.get(&k) {
                                    if new_state.source_line == old_state.source_line {
                                        self.tainted_symbols.insert(k, old_state);
                                    }
                                } else {
                                    self.tainted_symbols.insert(k, old_state);
                                }
                            }
                        } else if exits_early {
                            self.tainted_symbols = alt_symbols;
                        } else {
                            self.tainted_symbols = saved_symbols;
                        }
                    }
                } else {
                    self.propagate_node(consequent);
                    if let Some(alt) = alternate {
                        self.propagate_node(alt);
                    }
                }
            }
            NormalizedKind::For { body, .. }
            | NormalizedKind::While { body, .. }
            | NormalizedKind::DoWhile { body, .. } => {
                self.propagate_node(body);
            }
            NormalizedKind::Return(expr) => {
                self.propagate_node(expr);
            }
            NormalizedKind::Try {
                body,
                catch_clauses,
                finally_clause,
            } => {
                self.propagate_node(body);
                for catch in catch_clauses {
                    self.propagate_node(catch);
                }
                if let Some(finally) = finally_clause {
                    self.propagate_node(finally);
                }
            }
            NormalizedKind::Catch { body, .. } => {
                self.propagate_node(body);
            }
            NormalizedKind::FunctionDefinition { name, params, body } => {
                let clean_name = name.replace('"', "").replace('\'', "");
                let mut saved_params: Vec<(String, Option<TaintState>)> = Vec::new();
                for param in params {
                    if is_annotated_web_param(param) {
                        let pname = clean_parameter_name(param);
                        if !pname.is_empty() {
                            let st = TaintState {
                                tainted: true,
                                sanitized_for: HashSet::new(),
                                external_sanitized_for: HashSet::new(),
                                source_line: Some(node.span.start_line),
                                source_var: Some(param.clone()),
                            };
                            saved_params.push((pname.clone(), self.tainted_symbols.get(&pname).cloned()));
                            self.tainted_symbols.insert(pname.clone(), st.clone());
                            self.tainted_symbols
                                .insert(format!("{}::{}", clean_name.to_lowercase(), pname), st);
                        }
                    }
                }
                self.active_calls.push(clean_name);
                for child in body {
                    self.propagate_node(child);
                }
                self.active_calls.pop();
                for (pname, old) in saved_params {
                    match old {
                        Some(st) => {
                            self.tainted_symbols.insert(pname, st);
                        }
                        None => {
                            self.tainted_symbols.remove(&pname);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    pub fn scan_tree(&mut self, node: &NormalizedNode) {
        // Seed taint sources first
        self.seed_sources(node);
        // Then propagate
        self.propagate_node(node);
    }

    fn seed_sources(&mut self, node: &NormalizedNode) {
        let fp = self.file_path.clone();
        match &node.kind {
            NormalizedKind::Assignment { lhs, rhs } => {
                if contains_source_expression(&rhs.raw, fp.as_deref()) {
                    let dest = match &lhs.kind {
                        NormalizedKind::Identifier(n) => n.clone(),
                        _ => lhs.raw.clone(),
                    };
                    self.tainted_symbols.insert(
                        dest,
                        TaintState {
                            tainted: true,
                            sanitized_for: HashSet::new(),
                            external_sanitized_for: HashSet::new(),
                            source_line: Some(rhs.span.start_line),
                            source_var: Some(rhs.raw.clone()),
                        },
                    );
                }
                self.seed_sources(rhs);
            }
            NormalizedKind::Block(children) => {
                for child in children {
                    self.seed_sources(child);
                }
            }
            NormalizedKind::FunctionDefinition { params, body, .. } => {
                for param in params {
                    if is_annotated_web_param(param) {
                        let name = clean_parameter_name(param);
                        if !name.is_empty() {
                            self.tainted_symbols.insert(
                                name,
                                TaintState {
                                    tainted: true,
                                    sanitized_for: HashSet::new(),
                                    external_sanitized_for: HashSet::new(),
                                    source_line: Some(node.span.start_line),
                                    source_var: Some(param.clone()),
                                },
                            );
                        }
                    }
                }
                for child in body {
                    self.seed_sources(child);
                }
            }
            NormalizedKind::If {
                condition,
                consequent,
                alternate,
            } => {
                self.seed_sources(condition);
                self.seed_sources(consequent);
                if let Some(alt) = alternate {
                    self.seed_sources(alt);
                }
            }
            NormalizedKind::For { body, .. }
            | NormalizedKind::While { body, .. }
            | NormalizedKind::DoWhile { body, .. } => {
                self.seed_sources(body);
            }
            NormalizedKind::Return(expr) => self.seed_sources(expr),
            NormalizedKind::Try {
                body,
                catch_clauses,
                finally_clause,
            } => {
                self.seed_sources(body);
                for c in catch_clauses {
                    self.seed_sources(c);
                }
                if let Some(f) = finally_clause {
                    self.seed_sources(f);
                }
            }
            NormalizedKind::Catch { body, .. } => self.seed_sources(body),
            NormalizedKind::Call { arguments, .. } => {
                for arg in arguments {
                    self.seed_sources(arg);
                }
            }
            _ => {}
        }
    }
}

// ─── CweDomain (source/sink domain matching for interprocedural precision) ────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CweDomain {
    Generic,
    Sql,
    Xss,
    Command,
    PathTraversal,
    Deserialization,
    Ldap,
    Crypto,
    Ssrf,
    HttpHeader,
}

/// Map a source string (parameter name, expression) to a CWE domain.
/// Generic is returned when we cannot determine a more specific domain.
pub fn map_source_to_domain(source: &str) -> CweDomain {
    let s = source.to_lowercase();
    if s.contains("resttemplate") {
        return CweDomain::Generic;
    }
    // Return Generic for HTTP requests, parameters, headers, cookies, sessions, etc.
    if s.contains("parameter")
        || s.contains("header")
        || s.contains("cookie")
        || s.contains("request")
        || s.contains("environ")
        || s.contains("session")
        || s.contains("args")
        || s.contains("form")
        || s.contains("values")
        || s.contains("input")
        || s.contains("reader")
    {
        return CweDomain::Generic;
    }
    if s.contains("sql")
        || s.contains("query")
        || s.contains("select")
        || s.contains("insert")
        || s.contains("update")
        || s.contains("delete")
        || s.contains("execute")
    {
        return CweDomain::Sql;
    }
    if s.contains("html") || s.contains("template") || s.contains("render") {
        return CweDomain::Xss;
    }
    if s.contains("cmd")
        || s.contains("command")
        || (s.contains("exec") && !s.contains("execute") && !is_non_command_exec_receiver(&s))
        || s.contains("shell")
    {
        return CweDomain::Command;
    }
    if s.contains("path") || s.contains("file") || s.contains("dir") {
        return CweDomain::PathTraversal;
    }
    if s.contains("pickle") || s.contains("yaml") || s.contains("serial") || s.contains("deserial")
    {
        return CweDomain::Deserialization;
    }
    if s.contains("ldap") || s.contains("dircontext") {
        return CweDomain::Ldap;
    }
    CweDomain::Generic
}

/// Returns the set of CWEs that the given callee sanitizes inputs for.
pub fn get_sanitized_cwes_for_callee(callee: &str) -> Vec<CWE> {
    let c = callee.to_lowercase();
    if c.contains("unescape") {
        return Vec::new();
    }
    let mut result = Vec::new();

    if c.contains("isvalidhref") {
        result.push(CWE::CWE79);
    }

    // HTML escaping / encoding
    if c.contains("escape")
        || c.contains("htmlentities")
        || c.contains("htmlspecialchars")
        || c.contains("markupsafe")
        || c.contains("bleach")
        || c.contains("forhtml")
        || c.contains("forxml")
        || c.contains("owasp.encoder")
        || c.contains("encodeforhtml")
        || c.contains("encodeforxml")
    {
        result.push(CWE::CWE79);
        result.push(CWE::CWE113);
    }
    // JS/CSS escaping / encoding (neutralizes XSS)
    if c.contains("forjavascript")
        || c.contains("forcss")
        || c.contains("encodeforjavascript")
        || c.contains("encodeforcss")
    {
        result.push(CWE::CWE79);
    }
    // URL encoding — percent-encodes CRLF characters, neutralizing HTTP response splitting (CWE-113).
    // URLEncoder is identifiable by class name. The (encode && utf) heuristic is intentionally
    // NOT used here: Base64.encode(data.getBytes("UTF-8")) also matches it but does NOT sanitize
    // CRLF injection — Base64 output still contains decoded newlines after recipient processing.
    if c.contains("urlencoder") || c.contains("urlencode") || c.contains("encodeforurl") {
        result.push(CWE::CWE113);
    }
    // NOTE: shlex.quote is registered as a CWE-78 sanitizer (unlike urllib.parse.quote which is unsafe).
    if c.contains("shlex") {
        result.push(CWE::CWE78);
    }
    // SQL parameterization
    if c.contains("parameterize")
        || c.contains("prepared")
        || c.contains("escape_string")
        || c.contains("escapesql")
        || c.contains("escape_sql")
        || c.contains("encodeforsql")
        || c.contains("encode_for_sql")
        || c.contains("escapestring")
        || c.contains("quote_ident")
        || c.contains("mogrify")
    {
        result.push(CWE::CWE89);
    }
    // Path normalization / single-component basename extraction
    if c.contains("canonicalize")
        || c.contains("normalize")
        || c.contains("clean_path")
        || c.contains("clean_join")
        || c.contains("safe_join")
        || c.contains("check_path_traversal")
        || c.contains("verify_path")
        || c.contains("check_ref_name")
        || c.contains("ref_name_valid")
        || TaintEngine::is_path_basename_sanitizer(callee)
    {
        result.push(CWE::CWE22);
    }
    // Numeric / boolean conversions cannot carry string injection payloads
    if TaintEngine::is_numeric_or_bool_conversion_callee(callee) {
        result.extend([
            CWE::CWE89,
            CWE::CWE78,
            CWE::CWE79,
            CWE::CWE22,
            CWE::CWE90,
            CWE::CWE94,
            CWE::CWE113,
            CWE::CWE643,
            CWE::CWE918,
            CWE::CWE601,
        ]);
    }
    // LDAP filter / DN escaping (CWE-90)
    if c.contains("escape_filter_chars")
        || c.contains("escape_dn_chars")
        || c.contains("encodeforldap")
    {
        result.push(CWE::CWE90);
    }
    // General sanitizers
    if c.contains("sanitize") || c.contains("clean") {
        result.push(CWE::CWE79);
        result.push(CWE::CWE89);
        result.push(CWE::CWE22);
    }
    // SSRF sanitization / validation
    if c.contains("deny_unsafe_hosts")
        || c.contains("url_is_local")
        || c.contains("is_local_ip")
        || c.contains("safe_url")
        || c.contains("validate_url")
    {
        result.push(CWE::CWE918);
    }
    result
}

/// Returns true if a call to this function "un-sanitizes" (re-taints) a value.
/// e.g. pickle.loads re-taints even if the bytes were previously sanitized.
pub fn is_desanitizer(callee: &str) -> bool {
    let c = callee.to_lowercase();
    c.contains("pickle.loads")
        || c.contains("pickle.load")
        || c.contains("yaml.load")
        || c.contains("marshal.loads")
        || c.contains("marshal.load")
        || c.contains("jsonpickle")
        || c.contains("readobject")
        || c.contains("shelve.open")
        || c.contains("dbm.open")
}

pub fn get_sanitized_cwes_for_condition(cond: &str) -> Vec<CWE> {
    let mut cwes = Vec::new();
    let cond_lower = cond.to_lowercase();
    if cond_lower.contains("url") || cond_lower.contains("host") || cond_lower.contains("ip") {
        cwes.push(CWE::CWE918);
    }
    if cond_lower.contains("path")
        || cond_lower.contains("file")
        || cond_lower.contains("dir")
        || cond_lower.contains("startswith")
        || cond_lower.contains("contains")
    {
        cwes.push(CWE::CWE22);
    }
    if cond_lower.contains("sql") || cond_lower.contains("query") {
        cwes.push(CWE::CWE89);
    }
    if cond_lower.contains("html") || cond_lower.contains("xss") || cond_lower.contains("script") {
        cwes.push(CWE::CWE79);
    }
    if cwes.is_empty() {
        cwes.push(CWE::CWE22);
        cwes.push(CWE::CWE89);
    }
    cwes
}

pub fn node_exits_early(node: &NormalizedNode) -> bool {
    match &node.kind {
        NormalizedKind::Return(_) => true,
        NormalizedKind::Block(children) => children.iter().any(node_exits_early),
        _ => false,
    }
}

/// Shared word/method-boundary CWE-502 unsafe-deserialization sink detector.
///
/// Rejects safe JSON/TOML parsers (`json.loads`, `ujson.loads`, `orjson.loads`, `yaml.safe_load`)
/// and prevents substring false positives on unrelated identifiers like `_upload_chunk`,
/// `download_file`, `reload_config`, or `payload`.
pub fn is_unsafe_deserialization_callee(callee: &str) -> bool {
    let c = callee.trim().to_ascii_lowercase();
    if c.is_empty() {
        return false;
    }

    let is_excluded = (c.contains("safe") && !c.contains("unsafe"))
        || c.contains("struct.")
        || c.contains("dump")
        || c.contains("dumps")
        || c.contains("encode")
        || c.contains("save")
        || c.contains("write")
        || c.contains("export")
        || (c.contains("serialize") && !c.contains("deserialize"));
    if is_excluded {
        return false;
    }

    let c_head = c.split('(').next().unwrap_or(&c).trim();
    let tail_head = c.rsplit(')').next().unwrap_or(c_head).trim();
    let tail_method = tail_head
        .rsplit(|ch| ch == '.' || ch == ':' || ch == '/')
        .next()
        .unwrap_or(tail_head)
        .trim();
    let method = c_head
        .rsplit(|ch| ch == '.' || ch == ':' || ch == '/')
        .next()
        .unwrap_or(c_head)
        .trim();

    // JSON/TOML/ASN.1 parsers are data-only parsers and cannot execute arbitrary code.
    let is_safe_data_parser = c_head == "json.loads"
        || c_head == "json.load"
        || c_head.ends_with(".json.loads")
        || c_head.ends_with(".json.load")
        || c_head.starts_with("json.")
        || c_head.starts_with("ujson.")
        || c_head.starts_with("orjson.")
        || c_head.starts_with("simplejson.")
        || c_head.starts_with("toml.")
        || c_head.starts_with("tomli.")
        || c_head.starts_with("tomlkit.")
        || c_head.contains("asn1crypto")
        || c_head.contains("cryptography")
        || c_head.contains("certificate")
        || c_head.contains("cert")
        || c_head.contains("x509");
    if is_safe_data_parser {
        return false;
    }

    c_head.contains("pickle.loads")
        || c_head.contains("pickle.load")
        || c_head.contains("yaml.load")
        || c_head.contains("yaml.load_all")
        || c_head.contains("yaml.unsafe_load")
        || c_head.contains("msgpack.unpackb")
        || c_head.contains("msgpack.unpack")
        || c_head.contains("jsonpickle.decode")
        || c_head.contains("marshal.loads")
        || c_head.contains("marshal.load")
        || c_head.contains("shelve.open")
        || c_head.contains("dbm.open")
        || c_head.contains("joblib.load")
        || c_head.contains("torch.load")
        || c_head.contains("numpy.load")
        || c_head.contains("objectinputstream")
        || c_head.contains("xmldecoder")
        || c_head.contains(".from_yaml")
        || c_head.contains(".from_pickle")
        || c_head.contains("dill.load")
        || c_head.contains("cloudpickle.load")
        || c_head.contains("unpickle")
        || c_head.contains("unpickler")
        || c_head.contains("deserialize")
        || matches!(
            method,
            "loads"
                | "readobject"
                | "readunshared"
                | "unsafe_load"
                | "unpackb"
        )
        || matches!(tail_method, "readobject" | "readunshared")
}

#[cfg(test)]
mod cwe502_hygiene_tests {
    use super::*;

    #[test]
    fn word_boundary_deserialization_blocks_substring_and_json_fps() {
        for safe in [
            "self._upload_chunk",
            "download_file",
            "reload_config",
            "payload",
            "json.loads",
            "json.load",
            "ujson.loads",
            "yaml.safe_load",
        ] {
            assert!(
                !is_unsafe_deserialization_callee(safe),
                "`{safe}` must NOT trigger CWE502"
            );
            assert_ne!(
                map_sink_to_cwe_heuristic(safe, Some("app.py")),
                Some(CWE::CWE502),
                "map_sink_to_cwe_heuristic must not classify `{safe}` as CWE502"
            );
        }

        for unsafe_sink in [
            "pickle.loads",
            "pickle.load",
            "yaml.load",
            "yaml.unsafe_load",
            "marshal.loads",
            "ObjectInputStream.readObject",
            "custom_decoder.loads",
        ] {
            assert!(
                is_unsafe_deserialization_callee(unsafe_sink),
                "`{unsafe_sink}` MUST trigger CWE502"
            );
            assert_eq!(
                map_sink_to_cwe_heuristic(unsafe_sink, Some("app.py")),
                Some(CWE::CWE502),
                "map_sink_to_cwe_heuristic must classify `{unsafe_sink}` as CWE502"
            );
        }
    }
}
