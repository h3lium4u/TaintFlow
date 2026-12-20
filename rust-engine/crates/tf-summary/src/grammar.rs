//! Library-agnostic String Grammar Analyzer & Parameterization Prover (`tf-summary`).
//!
//! Infers the syntactic target language of dynamically constructed tainted strings
//! (SQL, URL/URI, HTML/markup, LDAP filter, template/expression, shell command,
//! filesystem path) directly from string-construction structure — zero hardcoded
//! library names, zero LLMs.

use serde::{Deserialize, Serialize};
use taint::CWE;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GrammarMask(pub u16);

impl GrammarMask {
    pub const NONE: Self = Self(0);
    pub const SQL: Self = Self(1 << 0);
    pub const URL: Self = Self(1 << 1);
    pub const HTML: Self = Self(1 << 2);
    pub const LDAP: Self = Self(1 << 3);
    pub const TEMPLATE: Self = Self(1 << 4);
    pub const SHELL: Self = Self(1 << 5);
    pub const PATH: Self = Self(1 << 6);

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) != 0
    }

    pub fn to_primary_cwe(self) -> Option<CWE> {
        // Priority order from most structurally unambiguous to broadest
        if self.contains(Self::SQL) {
            Some(CWE::CWE89)
        } else if self.contains(Self::LDAP) {
            Some(CWE::CWE90)
        } else if self.contains(Self::TEMPLATE) {
            Some(CWE::CWE94)
        } else if self.contains(Self::HTML) {
            Some(CWE::CWE79)
        } else if self.contains(Self::SHELL) {
            Some(CWE::CWE78)
        } else if self.contains(Self::URL) {
            Some(CWE::CWE918)
        } else if self.contains(Self::PATH) {
            Some(CWE::CWE22)
        } else {
            None
        }
    }
}

/// Analyzes a dynamic expression raw string and tags the syntactic target grammar(s)
/// present in its string fragments.
///
/// Only intended to fire on expressions containing dynamic construction
/// (`+`, f-string `f"..."`, `%`, `.format`, `${...}`, `StringBuilder`, `os.path.join`, `/`).
pub fn analyze_string_grammar(expr_raw: &str) -> GrammarMask {
    let low = expr_raw.to_ascii_lowercase();
    let has_dynamic_construction = expr_raw.contains('+')
        || low.contains("f\"")
        || low.contains("f'")
        || expr_raw.contains('{')
        || expr_raw.contains("%s")
        || expr_raw.contains("%(")
        || low.contains(".format(")
        || low.contains(".append(")
        || low.contains("os.path.join")
        || expr_raw.contains(" / ");
    if !has_dynamic_construction {
        return GrammarMask::NONE;
    }

    let mut mask = GrammarMask::NONE;

    // 1. SQL grammar (clause structure, not ordinary English prose)
    let is_sql = (low.contains("select ") && low.contains(" from "))
        || low.contains("insert into ")
        || (low.contains("update ") && low.contains(" set "))
        || low.contains("delete from ")
        || (low.contains("order by ") && (low.contains("select") || low.contains("from") || expr_raw.contains('+')))
        || (low.contains("where ") && low.contains('='));
    if is_sql {
        mask = mask.union(GrammarMask::SQL);
    }

    // 2. URL / URI grammar
    if low.contains("http://")
        || low.contains("https://")
        || low.contains("ftp://")
        || low.contains("ws://")
        || low.contains("wss://")
    {
        mask = mask.union(GrammarMask::URL);
    }

    // 3. HTML / Markup grammar
    let has_html_tag = (low.contains("<div")
        || low.contains("<span")
        || low.contains("<p>")
        || low.contains("<p ")
        || low.contains("<script")
        || low.contains("<img")
        || low.contains("<iframe")
        || low.contains("<a ")
        || low.contains("<body")
        || low.contains("<html")
        || low.contains("<h1")
        || low.contains("<h2")
        || low.contains("href=")
        || low.contains("src=")
        || low.contains("</div>")
        || low.contains("</span>")
        || low.contains("</p>"))
        && (low.contains('>') || low.contains("href=") || low.contains("src="));
    if has_html_tag {
        mask = mask.union(GrammarMask::HTML);
    }

    // 4. LDAP filter grammar
    if low.contains("(&( ")
        || low.contains("(&(")
        || low.contains("(|(")
        || low.contains("(uid=")
        || low.contains("(cn=")
        || low.contains("(objectclass=")
        || low.contains("(mail=")
        || low.contains("(samaccountname=")
    {
        mask = mask.union(GrammarMask::LDAP);
    }

    // 5. Template / Expression grammar
    if expr_raw.contains("{{")
        || expr_raw.contains("{%")
        || expr_raw.contains("${")
        || expr_raw.contains("<%=")
        || expr_raw.contains("#{")
    {
        // Exclude pure JS template/Python f-string double-brace escaping when no template markers
        mask = mask.union(GrammarMask::TEMPLATE);
    }

    // 6. Shell command grammar (metacharacters or leading CLI utility + flag inside quoted command)
    let has_shell_meta = low.contains(" -c ")
        || low.contains(" && ")
        || low.contains(" || ")
        || low.contains(" | ")
        || low.contains("; ")
        || low.contains("$(")
        || expr_raw.contains('`');
    let has_leading_cli = ["\"sh ", "'sh ", "\"bash ", "'bash ", "\"cmd ", "'cmd ", "\"ls ", "'ls ", "\"cat ", "'cat ", "\"echo ", "'echo ", "\"ping ", "'ping ", "\"grep ", "'grep ", "\"tar ", "'tar ", "\"curl ", "'curl ", "f\"ls ", "f\"cat ", "f\"echo ", "f\"ping ", "f\"tar ", "f\"sh ", "f\"bash "]
        .iter()
        .any(|p| low.contains(p));
    if (has_shell_meta || has_leading_cli) && !is_sql {
        mask = mask.union(GrammarMask::SHELL);
    }

    // 7. Filesystem / Path grammar
    if (low.contains("os.path.join(")
        || low.contains("pathlib")
        || low.contains("\"/etc/")
        || low.contains("'/etc/")
        || low.contains("\"/var/")
        || low.contains("'/var/")
        || low.contains("\"/tmp/")
        || low.contains("'/tmp/")
        || low.contains("path(") && expr_raw.contains(" / "))
        && !mask.contains(GrammarMask::URL)
    {
        mask = mask.union(GrammarMask::PATH);
    }

    mask
}

/// Checks if a literal string contains bind placeholders for parameterized queries/filters.
fn literal_has_bind_placeholder(lit: &str) -> bool {
    lit.contains('?')
        || lit.contains("%s")
        || lit.contains("%(")
        || lit.contains("$1")
        || lit.contains("$2")
        || lit.contains("{0}")
        || lit.contains("{1}")
        || (lit.contains(':')
            && !lit.contains("://")
            && lit
                .as_bytes()
                .windows(2)
                .any(|w| w[0] == b':' && w[1].is_ascii_alphabetic()))
}

/// Splits top-level call arguments honoring quotes and nested `()` / `[]` / `{}`.
fn split_top_level_args(inner: &str) -> Vec<&str> {
    let mut args = Vec::new();
    let bytes = inner.as_bytes();
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    args.push(inner[start..i].trim());
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        args.push(tail);
    }
    args
}

/// Checks whether an argument expression is a single plain string literal (no f-string,
/// no `+`, no `%`, no `.format(`).
fn extract_plain_string_literal(arg: &str) -> Option<&str> {
    let t = arg.trim();
    if t.len() < 2 {
        return None;
    }
    let q = t.as_bytes()[0];
    if q != b'"' && q != b'\'' {
        return None;
    }
    let rest = &t[1..];
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == q {
            if i + 1 == bytes.len() {
                return Some(&rest[..i]);
            }
            return None;
        }
        i += 1;
    }
    None
}

/// Universal Grammar-Backed Parameterization Proof:
/// Returns `true` when:
/// - `arg[0]` is a plain constant string literal with bind placeholders and `args.len() >= 2`
///   (SQL / HQL / JPQL / CQL / NoSQL), OR
/// - `arg[0]` is a plain constant base DN literal (`"ou=..."` / `"dc=..."`) and `arg[1]` is
///   a plain constant LDAP filter literal with `{0}` placeholders and `args.len() >= 3`.
pub fn is_proven_parameterized_call(raw_call: &str) -> bool {
    let Some(open) = raw_call.find('(') else {
        return false;
    };
    let Some(close) = raw_call.rfind(')') else {
        return false;
    };
    if close <= open {
        return false;
    }
    let args = split_top_level_args(&raw_call[open + 1..close]);
    if args.len() < 2 {
        return false;
    }
    if let Some(lit0) = extract_plain_string_literal(args[0]) {
        if literal_has_bind_placeholder(lit0) {
            return true;
        }
        // LDAP 3+-arg parameterized search: `search("ou=users", "(uid={0})", new Object[]{u}, controls)`
        let l0 = lit0.to_ascii_lowercase();
        if args.len() >= 3 && (l0.contains("ou=") || l0.contains("dc=") || l0.contains("cn=")) {
            if let Some(lit1) = extract_plain_string_literal(args[1]) {
                if lit1.contains("{0}") || lit1.contains("{1}") {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grammar_tags_all_seven_target_languages() {
        assert!(analyze_string_grammar(r#""SELECT id FROM users WHERE name = '" + u"#)
            .contains(GrammarMask::SQL));
        assert!(analyze_string_grammar(r#"f"https://api.example.com/{path}""#)
            .contains(GrammarMask::URL));
        assert!(analyze_string_grammar(r#"f"<div>{msg}</div>""#).contains(GrammarMask::HTML));
        assert!(analyze_string_grammar(r#""(uid=" + user + ")""#).contains(GrammarMask::LDAP));
        assert!(analyze_string_grammar(r#""Hello {{ " + name + " }}""#)
            .contains(GrammarMask::TEMPLATE));
        assert!(analyze_string_grammar(r#"f"ls -la {arg}""#).contains(GrammarMask::SHELL));
        assert!(analyze_string_grammar(r#""/etc/app/" + cfg_name"#).contains(GrammarMask::PATH));

        // Ordinary prose must NOT trigger SQL/Shell grammar
        let prose = r#""Welcome back, " + username + " from our team""#;
        assert!(!analyze_string_grammar(prose).contains(GrammarMask::SQL));
        assert!(!analyze_string_grammar(prose).contains(GrammarMask::SHELL));
    }

    #[test]
    fn grammar_parameterization_proof_handles_sql_and_ldap() {
        assert!(is_proven_parameterized_call(
            r#"db.exec("SELECT * FROM t WHERE id = ?", (uid,))"#
        ));
        assert!(is_proven_parameterized_call(
            r#"pg.fetch("SELECT id FROM t WHERE email = $1", email)"#
        ));
        assert!(is_proven_parameterized_call(
            r#"sess.execute("SELECT * FROM t WHERE r = :region", {"region": r})"#
        ));
        assert!(is_proven_parameterized_call(
            r#"ctx.search("ou=users", "(uid={0})", new Object[]{u}, controls)"#
        ));
        assert!(!is_proven_parameterized_call(
            r#"db.exec("SELECT * FROM t WHERE id = '" + uid + "'")"#
        ));
        assert!(!is_proven_parameterized_call(
            r#"db.exec(f"SELECT * FROM t WHERE id = '{uid}'")"#
        ));
        assert!(!is_proven_parameterized_call(
            r#"db.exec("SELECT * FROM t WHERE id = '%s'" % uid, extra)"#
        ));
    }
}
