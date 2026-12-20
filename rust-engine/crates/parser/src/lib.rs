use serde::{Deserialize, Serialize};
use std::cell::RefCell;

thread_local! {
    static PY_PARSER: RefCell<Option<tree_sitter::Parser>> = const { RefCell::new(None) };
    static JAVA_PARSER: RefCell<Option<tree_sitter::Parser>> = const { RefCell::new(None) };
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Span {
    pub start_line: usize,
    pub start_column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum NodeKind {
    CallExpression,
    AssignmentExpression,
    VariableDeclarator,
    ReturnStatement,
    Identifier,
    Literal,
    IfStatement,
    WhileStatement,
    ForStatement,
    DoWhileStatement,
    TryStatement,
    CatchClause,
    WithStatement,
    WithItem,
    Block,
    Unknown(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AstNode {
    pub id: String,
    pub kind: NodeKind,
    pub span: Span,
    pub children: Vec<AstNode>,
    pub raw: String,
}

pub struct UnifiedParser;

impl UnifiedParser {
    pub fn parse(code: &str, language: &str) -> Result<AstNode, String> {
        let is_python = language.eq_ignore_ascii_case("python");
        let is_java = language.eq_ignore_ascii_case("java");
        if !is_python && !is_java {
            return Err(format!("Unsupported language: {}", language));
        }

        let preprocessed_code;
        let code_to_parse = if is_python {
            preprocessed_code = preprocess_python(code);
            &preprocessed_code
        } else {
            code
        };

        let slot = if is_python { &PY_PARSER } else { &JAVA_PARSER };
        slot.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if borrow.is_none() {
                let mut p = tree_sitter::Parser::new();
                let lang = if is_python {
                    tree_sitter_python::language()
                } else {
                    tree_sitter_java::language()
                };
                p.set_language(lang).map_err(|e| e.to_string())?;
                *borrow = Some(p);
            }
            let parser = borrow.as_mut().expect("parser initialized");
            let tree = parser
                .parse(code_to_parse, None)
                .ok_or_else(|| "Failed to parse code".to_string())?;

            let root_node = tree.root_node();
            let mut next_id: u64 = 1;
            Ok(Self::convert_node(
                root_node,
                code_to_parse,
                language,
                &mut next_id,
            ))
        })
    }

    fn convert_node(
        node: tree_sitter::Node,
        code: &str,
        language: &str,
        next_id: &mut u64,
    ) -> AstNode {
        let node_type = node.kind();
        let raw = node.utf8_text(code.as_bytes()).unwrap_or("").to_string();

        let start = node.start_position();
        let end = node.end_position();
        let span = Span {
            start_line: start.row + 1,
            start_column: start.column,
            end_line: end.row + 1,
            end_column: end.column,
        };

        let kind = match (is_py_java(language), node_type) {
            // Python Mapping
            (true, "call") => NodeKind::CallExpression,
            (true, "assignment")
            | (true, "augmented_assignment")
            | (true, "named_expression") => NodeKind::AssignmentExpression,
            (true, "identifier") => NodeKind::Identifier,
            (true, "string")
            | (true, "integer")
            | (true, "float")
            | (true, "true")
            | (true, "false")
            | (true, "none") => NodeKind::Literal,
            (true, "if_statement") => NodeKind::IfStatement,
            (true, "while_statement") => NodeKind::WhileStatement,
            (true, "for_statement") => NodeKind::ForStatement,
            (true, "try_statement") => NodeKind::TryStatement,
            (true, "except_clause") => NodeKind::CatchClause,
            (true, "with_statement") => NodeKind::WithStatement,
            (true, "with_item") => NodeKind::WithItem,
            (true, "block") => NodeKind::Block,
            (true, "return_statement") => NodeKind::ReturnStatement,

            // Java Mapping
            (false, "method_invocation") | (false, "object_creation_expression") => {
                NodeKind::CallExpression
            }
            (false, "assignment_expression") => NodeKind::AssignmentExpression,
            (false, "variable_declarator") => NodeKind::VariableDeclarator,
            (false, "identifier") => NodeKind::Identifier,
            (false, "string_literal")
            | (false, "decimal_integer_literal")
            | (false, "boolean_literal")
            | (false, "null_literal") => NodeKind::Literal,
            (false, "if_statement") => NodeKind::IfStatement,
            (false, "while_statement") => NodeKind::WhileStatement,
            (false, "for_statement") | (false, "enhanced_for_statement") => {
                NodeKind::ForStatement
            }
            (false, "do_statement") => NodeKind::DoWhileStatement,
            (false, "try_statement") | (false, "try_with_resources_statement") => {
                NodeKind::TryStatement
            }
            (false, "catch_clause") => NodeKind::CatchClause,
            (false, "block") => NodeKind::Block,
            (false, "return_statement") => NodeKind::ReturnStatement,

            // Fallbacks
            (_, other) => NodeKind::Unknown(other.to_string()),
        };

        let my_id = *next_id;
        *next_id += 1;

        let mut children = Vec::new();
        let mut cursor = node.walk();
        if cursor.goto_first_child() {
            loop {
                let child = cursor.node();
                if child.is_named() {
                    children.push(Self::convert_node(child, code, language, next_id));
                }
                if !cursor.goto_next_sibling() {
                    break;
                }
            }
        }

        AstNode {
            id: my_id.to_string(),
            kind,
            span,
            children,
            raw,
        }
    }
}

#[inline]
fn is_py_java(language: &str) -> bool {
    language.eq_ignore_ascii_case("python")
}

fn preprocess_python(code: &str) -> String {
    // Guard: only preprocess if the first non-empty line has indent >= 8.
    let first_nonempty_indent = code
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .unwrap_or(0);
    if first_nonempty_indent < 8 {
        return code.to_string();
    }

    let mut cleaned_lines = Vec::new();
    let mut in_top_level = true;
    let mut in_class_header = false;
    let mut open_parens = 0;
    let mut inserted_pass = false;

    for line in code.split('\n') {
        let stripped = line.trim();
        if stripped.is_empty() {
            cleaned_lines.push(line.to_string());
            continue;
        }

        if in_top_level {
            if stripped.starts_with("class ") || stripped.starts_with("def ") {
                in_top_level = false;
            }
        }

        let mut line_to_add = if in_top_level {
            line.trim_start().to_string()
        } else {
            line.to_string()
        };

        let is_class = stripped.starts_with("class ");
        let is_def = stripped.starts_with("def ");

        if is_class {
            in_class_header = true;
            inserted_pass = false;
        } else if is_def || stripped.starts_with('@') {
            in_class_header = false;
        }

        if in_class_header && !is_class && !stripped.starts_with('@') {
            let mut line_parens = 0i32;
            for c in stripped.chars() {
                if c == '(' || c == '[' || c == '{' {
                    line_parens += 1;
                } else if c == ')' || c == ']' || c == '}' {
                    line_parens -= 1;
                }
            }

            let indent = line.len() - line.trim_start().len();
            let is_comment = stripped.starts_with('#');
            let is_docstring = stripped.starts_with("\"\"\"") || stripped.starts_with("'''");

            if (line_parens < 0 && open_parens == 0)
                || (indent >= 12 && !is_comment && !is_docstring)
            {
                if !inserted_pass {
                    line_to_add = "    pass".to_string();
                    inserted_pass = true;
                } else {
                    line_to_add = format!("# stripped: {}", stripped);
                }
            } else {
                open_parens = std::cmp::max(0, open_parens + line_parens);
            }
        }

        cleaned_lines.push(line_to_add);
    }

    cleaned_lines.join("\n")
}
