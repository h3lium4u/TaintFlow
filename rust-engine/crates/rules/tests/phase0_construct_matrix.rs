//! Phase 0 — IR-Construct Conformance Matrix (non-invasive baseline audit).
//!
//! Covers one minimal `source -> construct -> sink` snippet per major Java & Python
//! construct and records which constructs currently emit `NodeKind::Unknown` or
//! `NormalizedKind::Unknown`, plus whether the classic engine emits a finding.

use normalizer::{NormalizedKind, NormalizedNode, Normalizer};
use parser::{AstNode, NodeKind, UnifiedParser};
use rules::{evaluate_rules_recursive, Finding, RuleEngine};
use std::collections::BTreeSet;
use taint::TaintEngine;

fn collect_ast_unknowns(node: &AstNode, out: &mut BTreeSet<String>) {
    if let NodeKind::Unknown(tag) = &node.kind {
        out.insert(tag.clone());
    }
    for c in &node.children {
        collect_ast_unknowns(c, out);
    }
}

fn collect_norm_unknowns(node: &NormalizedNode, out: &mut BTreeSet<String>) {
    match &node.kind {
        NormalizedKind::Unknown(tag) => {
            out.insert(tag.clone());
        }
        NormalizedKind::Call { arguments, .. } => {
            for a in arguments {
                collect_norm_unknowns(a, out);
            }
        }
        NormalizedKind::Assignment { lhs, rhs } => {
            collect_norm_unknowns(lhs, out);
            collect_norm_unknowns(rhs, out);
        }
        NormalizedKind::Concat { parts } => {
            for p in parts {
                collect_norm_unknowns(p, out);
            }
        }
        NormalizedKind::Block(stmts) => {
            for s in stmts {
                collect_norm_unknowns(s, out);
            }
        }
        NormalizedKind::If {
            condition,
            consequent,
            alternate,
        } => {
            collect_norm_unknowns(condition, out);
            collect_norm_unknowns(consequent, out);
            if let Some(alt) = alternate {
                collect_norm_unknowns(alt, out);
            }
        }
        NormalizedKind::FunctionDefinition { body, .. } => {
            for s in body {
                collect_norm_unknowns(s, out);
            }
        }
        NormalizedKind::Return(inner) => collect_norm_unknowns(inner, out),
        NormalizedKind::For {
            init,
            condition,
            update,
            body,
        } => {
            if let Some(i) = init {
                collect_norm_unknowns(i, out);
            }
            if let Some(c) = condition {
                collect_norm_unknowns(c, out);
            }
            if let Some(u) = update {
                collect_norm_unknowns(u, out);
            }
            collect_norm_unknowns(body, out);
        }
        NormalizedKind::While { condition, body }
        | NormalizedKind::DoWhile { body, condition } => {
            collect_norm_unknowns(condition, out);
            collect_norm_unknowns(body, out);
        }
        NormalizedKind::Try {
            body,
            catch_clauses,
            finally_clause,
        } => {
            collect_norm_unknowns(body, out);
            for cc in catch_clauses {
                collect_norm_unknowns(cc, out);
            }
            if let Some(fin) = finally_clause {
                collect_norm_unknowns(fin, out);
            }
        }
        NormalizedKind::Catch { body, .. } => collect_norm_unknowns(body, out),
        NormalizedKind::Identifier(_)
        | NormalizedKind::Literal(_)
        | NormalizedKind::Import { .. }
        | NormalizedKind::TypeDeclaration { .. } => {}
    }
}

struct MatrixRow {
    construct: &'static str,
    language: &'static str,
    ast_unknowns: Vec<String>,
    norm_unknowns: Vec<String>,
    findings: Vec<Finding>,
}

fn evaluate_snippet(construct: &'static str, language: &'static str, code: &str) -> MatrixRow {
    let ast = UnifiedParser::parse(code, language).expect("parse should succeed");
    let mut ast_unknowns = BTreeSet::new();
    collect_ast_unknowns(&ast, &mut ast_unknowns);

    let mut norm = Normalizer::new();
    let normalized = norm.normalize(&ast, language);
    let mut norm_unknowns = BTreeSet::new();
    collect_norm_unknowns(&normalized, &mut norm_unknowns);

    let file_path = if language == "java" {
        "TestMatrix.java"
    } else {
        "test_matrix.py"
    };

    let mut taint_engine = TaintEngine::new(10, 5, 200);
    taint_engine.file_path = Some(file_path.to_string());
    taint_engine.language = Some(language.to_string());
    taint_engine.build_cha_from_code(code);
    taint_engine.propagate_node(&normalized);

    let mut rule_engine = RuleEngine::new();
    rule_engine.language = Some(language.to_string());
    evaluate_rules_recursive(&mut rule_engine, file_path, &normalized, &taint_engine);

    MatrixRow {
        construct,
        language,
        ast_unknowns: ast_unknowns.into_iter().collect(),
        norm_unknowns: norm_unknowns.into_iter().collect(),
        findings: rule_engine.get_findings(),
    }
}

#[test]
fn phase0_construct_conformance_matrix() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "java_lambda",
            "java",
            r#"
class TestMatrix {
    void run(HttpServletRequest request, Statement stmt) throws Exception {
        String id = request.getParameter("id");
        java.util.function.Function<String, String> fn = s -> s;
        String out = fn.apply(id);
        stmt.executeQuery(out);
    }
}
"#,
        ),
        (
            "java_stream",
            "java",
            r#"
class TestMatrix {
    void run(HttpServletRequest request, Statement stmt) throws Exception {
        String id = request.getParameter("id");
        String out = java.util.List.of(id).stream().map(x -> x).findFirst().orElse("");
        stmt.executeQuery(out);
    }
}
"#,
        ),
        (
            "java_optional",
            "java",
            r#"
class TestMatrix {
    void run(HttpServletRequest request, Statement stmt) throws Exception {
        String id = request.getParameter("id");
        String out = java.util.Optional.ofNullable(id).orElse("default");
        stmt.executeQuery(out);
    }
}
"#,
        ),
        (
            "java_dto_getter_setter",
            "java",
            r#"
class UserDto {
    private String name;
    void setName(String n) { this.name = n; }
    String getName() { return this.name; }
}
class TestMatrix {
    void run(HttpServletRequest request, Statement stmt) throws Exception {
        String id = request.getParameter("id");
        UserDto dto = new UserDto();
        dto.setName(id);
        stmt.executeQuery(dto.getName());
    }
}
"#,
        ),
        (
            "java_try_with_resources",
            "java",
            r#"
class TestMatrix {
    void run(HttpServletRequest request, Connection conn) throws Exception {
        String id = request.getParameter("id");
        try (Statement stmt = conn.createStatement()) {
            stmt.executeQuery(id);
        }
    }
}
"#,
        ),
        (
            "python_comprehension",
            "python",
            r#"
def handle(request, cursor):
    uid = request.args["id"]
    items = [x for x in [uid]]
    cursor.execute(items[0])
"#,
        ),
        (
            "python_decorator",
            "python",
            r#"
@app.route("/q")
def handle(request, cursor):
    uid = request.args["id"]
    cursor.execute(uid)
"#,
        ),
        (
            "python_with",
            "python",
            r#"
def handle(request, cursor):
    uid = request.args["id"]
    with open("tmp.txt", "r") as f:
        cursor.execute(uid)
"#,
        ),
        (
            "python_async",
            "python",
            r#"
async def handle(request, cursor):
    uid = await request.json()
    cursor.execute(uid)
"#,
        ),
        (
            "python_fstring",
            "python",
            r#"
def handle(request, cursor):
    uid = request.args["id"]
    q = f"SELECT * FROM users WHERE id = {uid}"
    cursor.execute(q)
"#,
        ),
        (
            "python_match_case",
            "python",
            r#"
def handle(request, cursor, mode):
    uid = request.args["id"]
    match mode:
        case "sql":
            cursor.execute(uid)
"#,
        ),
        (
            "python_args_kwargs",
            "python",
            r#"
def relay(*args, **kwargs):
    return args[0]

def handle(request, cursor):
    uid = request.args["id"]
    q = relay(uid, mode="fast")
    cursor.execute(q)
"#,
        ),
    ];

    println!("=== PHASE 0 CONSTRUCT CONFORMANCE MATRIX ===");
    for &(construct, lang, code) in cases {
        let row = evaluate_snippet(construct, lang, code);
        println!(
            "{} | {} | findings={} | ast_unknowns={:?} | norm_unknowns={:?}",
            row.construct,
            row.language,
            row.findings.len(),
            row.ast_unknowns,
            row.norm_unknowns
        );
        // Every snippet must parse and normalize cleanly without panic.
        assert!(!row.construct.is_empty());
    }
}
