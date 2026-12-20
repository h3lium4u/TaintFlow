//! 128-bit ASCII Character-Set Abstract Domain (`CharSetMask`) & Regex-to-Bitmask Compiler.
//!
//! Represents a finite-height Character-Inclusion upper bound over ASCII bytes `0..=127`
//! that a string value *may* contain, with O(1) bitwise lattice operations:
//!   - `join(a, b) = a | b`
//!   - `meet(a, b) = a & b`
//!   - `from_literal(s)` -> exact ASCII bits present in `s`
//!   - `remove_chars(s)` -> `mask & !from_literal(s)`
//!
//! Soundness:
//!   - Unrecognized/non-ASCII/unanchored/leaky regex patterns soundly fall back to `TOP`.
//!   - `CWE-22` danger bits explicitly retain `.` so `^[a-zA-Z0-9._-]+$` does NOT falsely
//!     suppress `..` traversal unless `..` or separators are also proven absent.

use serde::{Deserialize, Serialize};
use taint::CWE;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CharSetMask(pub u128);

impl Default for CharSetMask {
    fn default() -> Self {
        Self::TOP
    }
}

impl CharSetMask {
    pub const EMPTY: Self = Self(0);
    pub const TOP: Self = Self(u128::MAX);

    pub const fn bit(b: u8) -> Self {
        if b < 128 {
            Self(1u128 << b)
        } else {
            Self(0)
        }
    }

    pub const fn range(lo: u8, hi: u8) -> Self {
        if lo > hi || lo >= 128 {
            return Self::EMPTY;
        }
        let end = if hi >= 128 { 127 } else { hi };
        let mut bits = 0u128;
        let mut c = lo;
        while c <= end {
            bits |= 1u128 << c;
            if c == 127 {
                break;
            }
            c += 1;
        }
        Self(bits)
    }

    pub const fn join(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn meet(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn is_top(self) -> bool {
        self.0 == u128::MAX
    }

    pub const fn complement(self) -> Self {
        Self(!self.0)
    }

    pub fn from_literal(s: &str) -> Self {
        let mut bits = 0u128;
        for &b in s.as_bytes() {
            if b < 128 {
                bits |= 1u128 << b;
            } else {
                // Non-ASCII byte conservatively widens to TOP only if caller cares about unicode confusables;
                // for ASCII danger-char tracking keep ASCII bits.
            }
        }
        Self(bits)
    }

    pub fn remove_chars(self, s: &str) -> Self {
        self.difference(Self::from_literal(s))
    }

    /// Applies `.replace(old_lit, new_lit)` soundly:
    /// clears `old_lit` ONLY when `old_lit` is a single character (multi-char `.replace("../", "")`
    /// can be bypassed via `....//`!), and always joins `new_lit`.
    pub fn apply_replace(self, old_lit: &str, new_lit: &str) -> Self {
        let mut out = self;
        if old_lit.chars().count() == 1 {
            out = out.remove_chars(old_lit);
        }
        out.join(Self::from_literal(new_lit))
    }

    /// Formats surviving danger characters for proof certificates (`residual_danger_chars`).
    pub fn format_danger_chars(self, danger: Self) -> String {
        if self.is_top() {
            return "unrestricted".to_string();
        }
        let residual = self.meet(danger);
        if residual.is_empty() {
            return "none".to_string();
        }
        let mut labels = Vec::new();
        for b in 0u8..128 {
            if residual.intersects(Self::bit(b)) {
                let lbl = match b {
                    b'\r' => "\\r".to_string(),
                    b'\n' => "\\n".to_string(),
                    b'\t' => "\\t".to_string(),
                    b'\0' => "\\0".to_string(),
                    b' ' => "space".to_string(),
                    _ if b.is_ascii_graphic() => (b as char).to_string(),
                    _ => format!("\\x{b:02x}"),
                };
                labels.push(lbl);
                if labels.len() >= 12 {
                    labels.push("...".to_string());
                    break;
                }
            }
        }
        labels.join(", ")
    }

    pub const ALPHA: Self = Self(Self::range(b'a', b'z').0 | Self::range(b'A', b'Z').0);
    pub const DIGIT: Self = Self::range(b'0', b'9');
    pub const ALNUM: Self = Self(Self::ALPHA.0 | Self::DIGIT.0);
    pub const IDENT: Self = Self(Self::ALNUM.0 | Self::bit(b'_').0);
    pub const SAFE_SLUG: Self = Self(Self::IDENT.0 | Self::bit(b'-').0);
    pub const HEX: Self = Self(
        Self::DIGIT.0 | Self::range(b'a', b'f').0 | Self::range(b'A', b'F').0,
    );
    pub const UUID_CHARS: Self = Self(Self::HEX.0 | Self::bit(b'-').0);
    pub const INT_CHARS: Self = Self(Self::DIGIT.0 | Self::bit(b'+').0 | Self::bit(b'-').0);
    pub const FLOAT_CHARS: Self = Self(
        Self::INT_CHARS.0 | Self::bit(b'.').0 | Self::bit(b'e').0 | Self::bit(b'E').0,
    );
    pub const WHITESPACE: Self =
        Self(Self::bit(b' ').0 | Self::bit(b'\t').0 | Self::bit(b'\r').0 | Self::bit(b'\n').0);
}

/// Exact ASCII danger characters required to mount an injection payload for `cwe`.
pub fn cwe_danger_bits(cwe: CWE) -> CharSetMask {
    match cwe {
        CWE::CWE113 => CharSetMask::from_literal("\r\n"),
        CWE::CWE117 => CharSetMask::from_literal("\r\n"),
        CWE::CWE79 => CharSetMask::from_literal("<>\"'"),
        CWE::CWE78 => CharSetMask::from_literal(";|&$`\n\r()<>'\"\\ \t"),
        CWE::CWE89 => CharSetMask::from_literal("'\";-/*=() \t\n"),
        CWE::CWE90 => CharSetMask::from_literal("()*\\\0"),
        // CRITICAL: keep '.' in CWE-22 danger bits so `[a-zA-Z0-9._-]+` does NOT clear `..`!
        CWE::CWE22 => CharSetMask::from_literal("/\\."),
        CWE::CWE601 | CWE::CWE918 => CharSetMask::from_literal("/:@?#\\"),
        _ => CharSetMask::TOP,
    }
}

/// Algebraic proof rule: returns `true` iff `mask` cannot carry ANY danger byte required by `cwe`.
pub fn charset_proves_safe_for_cwe(mask: CharSetMask, cwe: CWE) -> bool {
    // Strictly typed numeric/UUID casts can contain at most a single leading/separator `-`
    // (never `--` comment tokens, quotes, spaces, semicolons, or parens).
    if cwe == CWE::CWE89
        && (mask == CharSetMask::INT_CHARS
            || mask == CharSetMask::FLOAT_CHARS
            || mask == CharSetMask::UUID_CHARS)
    {
        return true;
    }
    let danger = cwe_danger_bits(cwe);
    !danger.is_top() && !mask.intersects(danger)
}

/// Pure-Rust compiler mapping an anchored regex literal to the upper-bound `CharSetMask`
/// of characters it can accept.
///
/// If `require_explicit_anchors` is `true` (e.g., `re.match` / `re.search` rather than
/// `re.fullmatch` / Java `String.matches`), the pattern MUST begin with `^`/`\A` and end
/// with `$`/`\Z`/`\z`; otherwise returns `CharSetMask::TOP` soundly.
///
/// Also returns `CharSetMask::TOP` for unescaped `.`, negated classes `[^...]`,
/// backreferences, or any parse error.
pub fn compile_anchored_regex_charset(pattern: &str, require_explicit_anchors: bool) -> CharSetMask {
    let mut pat = pattern.trim();
    if pat.is_empty() {
        return CharSetMask::EMPTY;
    }

    let has_start = pat.starts_with('^') || pat.starts_with("\\A");
    let has_end = pat.ends_with('$') || pat.ends_with("\\Z") || pat.ends_with("\\z");
    if require_explicit_anchors && (!has_start || !has_end) {
        return CharSetMask::TOP;
    }

    if pat.starts_with("\\A") {
        pat = &pat[2..];
    } else if pat.starts_with('^') {
        pat = &pat[1..];
    }
    if pat.ends_with("\\Z") || pat.ends_with("\\z") {
        pat = &pat[..pat.len() - 2];
    } else if pat.ends_with('$') && !pat.ends_with("\\$") {
        pat = &pat[..pat.len() - 1];
    }

    let bytes = pat.as_bytes();
    let mut i = 0usize;
    let mut out = CharSetMask::EMPTY;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'.' => return CharSetMask::TOP, // unescaped wildcard matches anything
            b'^' | b'$' => {
                i += 1;
            }
            b'(' | b')' | b'|' | b'+' | b'*' | b'?' => {
                i += 1;
            }
            b'{' => {
                // Skip quantifier `{m}`, `{m,}`, `{m,n}`
                let Some(rel_end) = bytes[i + 1..].iter().position(|&c| c == b'}') else {
                    return CharSetMask::TOP;
                };
                let body = &bytes[i + 1..i + 1 + rel_end];
                if !body.iter().all(|c| c.is_ascii_digit() || *c == b',') {
                    return CharSetMask::TOP;
                }
                i += rel_end + 2;
            }
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    return CharSetMask::TOP;
                }
                let esc = bytes[i];
                let cls = match esc {
                    b'd' => CharSetMask::DIGIT,
                    b'w' => CharSetMask::IDENT,
                    b's' => CharSetMask::WHITESPACE,
                    b't' => CharSetMask::bit(b'\t'),
                    b'r' => CharSetMask::bit(b'\r'),
                    b'n' => CharSetMask::bit(b'\n'),
                    b'D' | b'W' | b'S' => return CharSetMask::TOP,
                    _ if esc.is_ascii() => CharSetMask::bit(esc),
                    _ => return CharSetMask::TOP,
                };
                out = out.join(cls);
                i += 1;
            }
            b'[' => {
                i += 1;
                if i >= bytes.len() {
                    return CharSetMask::TOP;
                }
                if bytes[i] == b'^' {
                    // Negated class in an acceptance regex allows arbitrary metacharacters
                    return CharSetMask::TOP;
                }
                let (cls, next_i) = parse_char_class_body(bytes, i);
                if cls.is_top() {
                    return CharSetMask::TOP;
                }
                out = out.join(cls);
                i = next_i;
            }
            _ if b < 128 => {
                out = out.join(CharSetMask::bit(b));
                i += 1;
            }
            _ => return CharSetMask::TOP,
        }
    }
    out
}

/// Compiles a stripping regex used in `re.sub(r"[^ALLOWED]", "", x)` or
/// `x.replaceAll("[^ALLOWED]", "")` into the allowed `CharSetMask`.
///
/// Returns `None` if the pattern is not a pure single negated character class `[^...]`.
pub fn compile_negated_strip_class(pattern: &str) -> Option<CharSetMask> {
    let pat = pattern.trim();
    if !pat.starts_with("[^") || !pat.ends_with(']') {
        return None;
    }
    let bytes = pat.as_bytes();
    let (allowed, next_i) = parse_char_class_body(bytes, 2);
    if next_i != bytes.len() || allowed.is_top() {
        return None;
    }
    Some(allowed)
}

fn parse_char_class_body(bytes: &[u8], mut i: usize) -> (CharSetMask, usize) {
    let mut cls = CharSetMask::EMPTY;
    let mut prev: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b']' {
            return (cls, i + 1);
        }
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return (CharSetMask::TOP, i);
            }
            let esc = bytes[i];
            let m = match esc {
                b'd' => CharSetMask::DIGIT,
                b'w' => CharSetMask::IDENT,
                b's' => CharSetMask::WHITESPACE,
                b't' => CharSetMask::bit(b'\t'),
                b'r' => CharSetMask::bit(b'\r'),
                b'n' => CharSetMask::bit(b'\n'),
                b'D' | b'W' | b'S' => return (CharSetMask::TOP, i + 1),
                _ if esc < 128 => CharSetMask::bit(esc),
                _ => return (CharSetMask::TOP, i + 1),
            };
            cls = cls.join(m);
            prev = if matches!(esc, b'd' | b'w' | b's') {
                None
            } else {
                Some(esc)
            };
            i += 1;
            continue;
        }
        if b == b'-' && prev.is_some() && i + 1 < bytes.len() && bytes[i + 1] != b']' {
            let start = prev.unwrap();
            let end = if bytes[i + 1] == b'\\' && i + 2 < bytes.len() {
                i += 2;
                bytes[i]
            } else {
                i += 1;
                bytes[i]
            };
            if start <= end && end < 128 {
                cls = cls.join(CharSetMask::range(start, end));
                prev = None;
                i += 1;
                continue;
            }
            return (CharSetMask::TOP, i + 1);
        }
        if b < 128 {
            cls = cls.join(CharSetMask::bit(b));
            prev = Some(b);
            i += 1;
        } else {
            return (CharSetMask::TOP, i + 1);
        }
    }
    (CharSetMask::TOP, i)
}

/// Computes the exact `CharSetMask` produced by known safe encoders/conversions.
pub fn encoder_output_charset(callee: &str, input_mask: CharSetMask) -> Option<CharSetMask> {
    let low = callee.trim().to_ascii_lowercase();
    let tail = low.rsplit('.').next().unwrap_or(&low);
    if matches!(
        tail,
        "int" | "parseint" | "parselong" | "valueof" | "tointeger"
    ) && (low == "int"
        || low.contains("integer.")
        || low.contains("long.")
        || low.contains("short.")
        || low.contains("byte."))
    {
        return Some(CharSetMask::INT_CHARS);
    }
    if tail == "float" || low.contains("double.parsedouble") || low.contains("float.parsefloat") {
        return Some(CharSetMask::FLOAT_CHARS);
    }
    if tail == "uuid" || low.contains("uuid.fromstring") {
        return Some(CharSetMask::UUID_CHARS);
    }
    if tail == "quote" && low.contains("shlex") {
        // `shlex.quote` wraps/escapes all shell metacharacters
        return Some(input_mask.difference(cwe_danger_bits(CWE::CWE78)));
    }
    if tail == "escape"
        || tail == "htmlescape"
        || tail == "encodeforhtml"
        || tail == "forhtml"
        || tail == "encodeforxml"
        || tail == "forxml"
    {
        return Some(input_mask.difference(cwe_danger_bits(CWE::CWE79)));
    }
    if tail == "basename" || tail == "getfilename" || tail == "secure_filename" {
        return Some(input_mask.remove_chars("/\\"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchored_regex_compilation_and_sound_top_fallback() {
        let alnum = compile_anchored_regex_charset(r"^[a-zA-Z0-9_-]{1,32}$", true);
        assert!(charset_proves_safe_for_cwe(alnum, CWE::CWE79));
        assert!(charset_proves_safe_for_cwe(alnum, CWE::CWE22));
        assert!(charset_proves_safe_for_cwe(alnum, CWE::CWE78));
        assert!(charset_proves_safe_for_cwe(alnum, CWE::CWE90));
        assert!(charset_proves_safe_for_cwe(alnum, CWE::CWE113));

        // CRITICAL: dot in `[a-zA-Z0-9._-]+` MUST preserve CWE-22 danger bit!
        let with_dot = compile_anchored_regex_charset(r"[a-zA-Z0-9._-]+", false);
        assert!(!charset_proves_safe_for_cwe(with_dot, CWE::CWE22));
        assert!(charset_proves_safe_for_cwe(with_dot, CWE::CWE78));
        assert!(charset_proves_safe_for_cwe(with_dot, CWE::CWE79));

        // Unanchored or wildcard or leaky regexes MUST soundly fall back to TOP
        assert!(compile_anchored_regex_charset(r"[a-z]+", true).is_top());
        assert!(compile_anchored_regex_charset(r"^.*$", true).is_top());
        assert!(compile_anchored_regex_charset(r"^[^/]+$", true).is_top());

        // Leaky regex permitting `;` cannot prove CWE-78 safe
        let leaky = compile_anchored_regex_charset(r"^[a-z;]+$", true);
        assert!(!charset_proves_safe_for_cwe(leaky, CWE::CWE78));
    }

    #[test]
    fn negated_strip_and_replace_bit_clearing() {
        let allowed = compile_negated_strip_class(r"[^a-zA-Z0-9_]")
            .expect("valid identifier class");
        assert!(charset_proves_safe_for_cwe(allowed, CWE::CWE89));
        assert!(charset_proves_safe_for_cwe(allowed, CWE::CWE22));
        assert!(charset_proves_safe_for_cwe(allowed, CWE::CWE79));
        let with_hyphen = compile_negated_strip_class(r"[^a-zA-Z0-9_-]").expect("valid slug");
        assert!(charset_proves_safe_for_cwe(with_hyphen, CWE::CWE22));
        assert!(charset_proves_safe_for_cwe(with_hyphen, CWE::CWE79));

        // Single-char CRLF stripping proves CWE-113 safe
        let crlf_clean = CharSetMask::TOP.apply_replace("\r", "").apply_replace("\n", "");
        assert!(charset_proves_safe_for_cwe(crlf_clean, CWE::CWE113));
        assert!(!charset_proves_safe_for_cwe(crlf_clean, CWE::CWE89));

        // Multi-char replace("../", "") must NOT clear '/' or '.' (bypassable via "....//")
        let weak = CharSetMask::TOP.apply_replace("../", "");
        assert!(!charset_proves_safe_for_cwe(weak, CWE::CWE22));
    }

    #[test]
    fn encoder_and_residual_danger_formatting() {
        assert!(charset_proves_safe_for_cwe(
            encoder_output_charset("Integer.parseInt", CharSetMask::TOP).unwrap(),
            CWE::CWE89
        ));
        assert!(charset_proves_safe_for_cwe(
            encoder_output_charset("shlex.quote", CharSetMask::TOP).unwrap(),
            CWE::CWE78
        ));
        assert!(charset_proves_safe_for_cwe(
            encoder_output_charset("html.escape", CharSetMask::TOP).unwrap(),
            CWE::CWE79
        ));
        assert_eq!(
            CharSetMask::from_literal("a'b;c").format_danger_chars(cwe_danger_bits(CWE::CWE89)),
            "', ;"
        );
        assert_eq!(
            CharSetMask::IDENT.format_danger_chars(cwe_danger_bits(CWE::CWE79)),
            "none"
        );
    }
}
