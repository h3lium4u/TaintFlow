//! Masked-source text scanning helpers for declarative `ast_rules`.
//!
//! Blanks comments and string-literal contents with spaces while preserving every
//! byte offset and newline (`\n` / `\r`). Structural matching runs on the masked
//! buffer (so comments, strings, and parens inside literals cannot confuse scans),
//! while literal value checks read the original source at identical byte ranges.

use std::ops::Range;

/// Bump whenever `decode_source` normalization rules change so cached hashes invalidate.
pub const SOURCE_NORMALIZE_VERSION: u32 = 1;

/// Decodes raw source bytes into UTF-8 text: strips UTF-8/UTF-16 BOMs, decodes
/// UTF-16LE/BE (common with PowerShell 5.1 redirection / `Out-File`), and normalizes
/// CRLF / lone CR to LF so parsers, line numbers, and masked-text scanners agree.
pub fn decode_source(bytes: &[u8]) -> String {
    let decoded = match bytes {
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        [0xFF, 0xFE, rest @ ..] => decode_utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => decode_utf16(rest, u16::from_be_bytes),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    };
    if decoded.contains('\r') {
        decoded.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        decoded
    }
}

fn decode_utf16(b: &[u8], f: fn([u8; 2]) -> u16) -> String {
    let units = b.as_chunks::<2>().0.iter().copied().map(f);
    char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect()
}

/// Returns `true` if `b` can be part of a Python/Java identifier.
#[inline]
pub fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Zero-allocation ASCII case-insensitive substring check for fast prefiltering.
#[inline]
pub fn contains_ascii_icase(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() {
        return true;
    }
    if h.len() < n.len() {
        return false;
    }
    let first = n[0];
    let last_start = h.len() - n.len();
    let mut i = 0;
    while i <= last_start {
        if h[i].to_ascii_lowercase() == first {
            let mut matched = true;
            for j in 1..n.len() {
                if h[i + j].to_ascii_lowercase() != n[j] {
                    matched = false;
                    break;
                }
            }
            if matched {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[inline]
fn blank(out: &mut [u8], from: usize, to: usize) {
    let limit = to.min(out.len());
    for byte in &mut out[from..limit] {
        if *byte != b'\n' && *byte != b'\r' {
            *byte = b' ';
        }
    }
}

/// Produces a byte-offset-preserving masked copy of `code` with comments and
/// string/char literal bodies blanked to ASCII spaces.
pub fn mask_source(lang: &str, code: &str) -> String {
    let b = code.as_bytes();
    let n = b.len();
    let py = lang.trim().eq_ignore_ascii_case("python");
    let mut out = b.to_vec();
    let mut i = 0;

    while i < n {
        let c = b[i];
        if (py && c == b'#') || (!py && c == b'/' && b.get(i + 1) == Some(&b'/')) {
            let start = i;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            blank(&mut out, start, i);
        } else if !py && c == b'/' && b.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i < n && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                i += 1;
            }
            i = (i + 2).min(n);
            blank(&mut out, start, i);
        } else if c == b'"' || c == b'\'' {
            // Python: ''' and """. Java: """ (text blocks); ' is a char literal.
            let triple =
                (py || c == b'"') && b.get(i + 1) == Some(&c) && b.get(i + 2) == Some(&c);
            let open = if triple { 3 } else { 1 };
            let start = i + open;
            let mut j = start;
            let mut closed = false;
            while j < n {
                if b[j] == b'\\' {
                    j = (j + 2).min(n);
                    continue;
                }
                if triple {
                    if b[j] == c && b.get(j + 1) == Some(&c) && b.get(j + 2) == Some(&c) {
                        closed = true;
                        break;
                    }
                } else if b[j] == c {
                    closed = true;
                    break;
                } else if b[j] == b'\n' {
                    break;
                }
                j += 1;
            }
            let end = j.min(n);
            blank(&mut out, start, end);
            i = if closed { end + open } else { end };
        } else {
            i += 1;
        }
    }

    String::from_utf8(out).unwrap_or_else(|_| code.to_string())
}

#[inline]
fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

/// Computes starting byte offset of every line in `code` (0-based index -> 1-based line = idx + 1).
pub fn line_starts(code: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (i, &ch) in code.as_bytes().iter().enumerate() {
        if ch == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

/// Maps a byte offset to a 1-based line number using precomputed `line_starts`.
#[inline]
pub fn line_of(starts: &[usize], byte_pos: usize) -> usize {
    match starts.binary_search(&byte_pos) {
        Ok(idx) => idx + 1,
        Err(idx) => idx.max(1),
    }
}

/// Returns the byte offset of the line start containing `pos`.
#[inline]
pub fn line_begin(b: &[u8], mut pos: usize) -> usize {
    while pos > 0 && b[pos - 1] != b'\n' {
        pos -= 1;
    }
    pos
}

/// Returns the byte offset of the line end (`\n` or EOF) for the line containing `pos`.
#[inline]
pub fn line_end(b: &[u8], mut pos: usize) -> usize {
    while pos < b.len() && b[pos] != b'\n' {
        pos += 1;
    }
    pos
}

/// Occurrences of `name` with identifier boundaries on both sides.
pub fn find_idents<'a>(m: &'a str, name: &'a str) -> impl Iterator<Item = usize> + 'a {
    let b = m.as_bytes();
    m.match_indices(name).map(|(i, _)| i).filter(move |&i| {
        let after = i + name.len();
        (i == 0 || !is_ident(b[i - 1])) && (after >= b.len() || !is_ident(b[after]))
    })
}

/// Matching close delimiter for the opener at `open` (operates on masked bytes).
pub fn match_delim(b: &[u8], open: usize) -> Option<usize> {
    let (o, c) = match *b.get(open)? {
        b'(' => (b'(', b')'),
        b'{' => (b'{', b'}'),
        b'[' => (b'[', b']'),
        _ => return None,
    };
    let mut depth = 0usize;
    for (k, &ch) in b.iter().enumerate().skip(open) {
        if ch == o {
            depth += 1;
        } else if ch == c {
            depth -= 1;
            if depth == 0 {
                return Some(k);
            }
        }
    }
    None
}

/// Finds occurrences of `callee(...)` on masked text with a left identifier boundary
/// and returns `(match_start, close_paren_end_exclusive)`.
pub fn find_call_windows(m: &str, callee_lower: &str, case_sensitive: bool) -> Vec<Range<usize>> {
    let b = m.as_bytes();
    let needle = callee_lower.as_bytes();
    let mut hits = Vec::new();
    if needle.is_empty() || b.len() < needle.len() + 1 {
        return hits;
    }
    let last_start = b.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        let eq = if case_sensitive {
            &b[i..i + needle.len()] == needle
        } else {
            b[i..i + needle.len()]
                .iter()
                .zip(needle.iter())
                .all(|(x, y)| x.to_ascii_lowercase() == *y)
        };
        let left_ok = needle[0] == b'.' || i == 0 || !is_ident(b[i - 1]);
        if eq && left_ok {
            let after = skip_ws(b, i + needle.len());
            if b.get(after) == Some(&b'(') {
                let end = match_delim(b, after)
                    .map(|close| close + 1)
                    .unwrap_or_else(|| line_end(b, after));
                hits.push(i..end);
                i += needle.len();
                continue;
            }
        }
        i += 1;
    }
    hits
}

/// Matches chained method calls like `["csrf", "disable"]` across whitespace and newlines:
/// `csrf( ... ) . disable( ... )`. Returns `(start_of_first_name, end_of_last_call)`.
pub fn find_chains(m: &str, chain: &[String]) -> Vec<Range<usize>> {
    let b = m.as_bytes();
    let mut hits = Vec::new();
    let Some(first) = chain.first() else {
        return hits;
    };
    if first.is_empty() {
        return hits;
    }
    'outer: for start in find_idents(m, first) {
        let mut cur = skip_ws(b, start + first.len());
        if b.get(cur) != Some(&b'(') {
            continue;
        }
        let Some(mut close) = match_delim(b, cur) else {
            continue;
        };
        for step in &chain[1..] {
            cur = skip_ws(b, close + 1);
            if b.get(cur) != Some(&b'.') {
                continue 'outer;
            }
            cur = skip_ws(b, cur + 1);
            let sb = step.as_bytes();
            if b.get(cur..cur + sb.len()) != Some(sb) {
                continue 'outer;
            }
            if cur + sb.len() < b.len() && is_ident(b[cur + sb.len()]) {
                continue 'outer;
            }
            cur = skip_ws(b, cur + sb.len());
            if b.get(cur) != Some(&b'(') {
                continue 'outer;
            }
            let Some(next_close) = match_delim(b, cur) else {
                continue 'outer;
            };
            close = next_close;
        }
        hits.push(start..(close + 1));
    }
    hits
}

/// Finds Python decorators or Java annotations (`@<name>` or `@pkg.<name>` with optional `(...)`).
pub fn find_decorators(m: &str, name: &str, lang: &str) -> Vec<Range<usize>> {
    let b = m.as_bytes();
    let py = lang.trim().eq_ignore_ascii_case("python");
    let mut hits = Vec::new();
    if name.is_empty() {
        return hits;
    }
    for pos in find_idents(m, name) {
        // Walk backwards across optional dotted prefix (e.g. `views.csrf_exempt`) to find `@`.
        let mut k = pos;
        while k > 0 {
            if b[k - 1] == b'.' {
                k -= 1;
                while k > 0 && is_ident(b[k - 1]) {
                    k -= 1;
                }
            } else {
                break;
            }
        }
        // Skip optional whitespace between `@` and name (rare but valid in Java)
        while k > 0 && (b[k - 1] == b' ' || b[k - 1] == b'\t') {
            k -= 1;
        }
        if k == 0 || b[k - 1] != b'@' {
            continue;
        }
        let at_pos = k - 1;
        // In Python, `@` must begin the line (after indentation) so `a @ b` is excluded.
        if py {
            let lb = line_begin(b, at_pos);
            if !b[lb..at_pos].iter().all(|&ch| ch == b' ' || ch == b'\t') {
                continue;
            }
        } else {
            // In Java, `@` cannot be immediately preceded by an identifier or quote.
            if at_pos > 0 && is_ident(b[at_pos - 1]) {
                continue;
            }
        }
        let after = skip_ws(b, pos + name.len());
        let end = if b.get(after) == Some(&b'(') {
            match_delim(b, after)
                .map(|close| close + 1)
                .unwrap_or_else(|| line_end(b, after))
        } else {
            pos + name.len()
        };
        hits.push(at_pos..end);
    }
    hits
}

/// Finds assignments `<name> [=|: type =] <rhs>` on masked text.
/// If `scope == Some("module")`, restricts to column-0 statements (outside `def`/`class`).
pub fn find_assignments(m: &str, name: &str, scope: Option<&str>) -> Vec<Range<usize>> {
    let b = m.as_bytes();
    let module_only = scope
        .map(|s| s.trim().eq_ignore_ascii_case("module"))
        .unwrap_or(false);
    let mut hits = Vec::new();
    if name.is_empty() {
        return hits;
    }
    for pos in find_idents(m, name) {
        let lb = line_begin(b, pos);
        if !b[lb..pos].iter().all(|&ch| ch == b' ' || ch == b'\t') {
            continue;
        }
        if module_only && pos != lb {
            continue;
        }
        let mut after = skip_ws(b, pos + name.len());
        // Skip optional Python type annotation (`DEBUG: bool = True`)
        if b.get(after) == Some(&b':') {
            after += 1;
            let le = line_end(b, after);
            let mut eq_found = None;
            for (idx, &ch) in b.iter().enumerate().take(le).skip(after) {
                if ch == b'=' {
                    eq_found = Some(idx);
                    break;
                }
            }
            if let Some(eq_idx) = eq_found {
                after = eq_idx;
            } else {
                continue;
            }
        }
        if b.get(after) != Some(&b'=') {
            continue;
        }
        // Reject `==`
        if b.get(after + 1) == Some(&b'=') {
            continue;
        }
        let rhs_start = skip_ws(b, after + 1);
        let end = match b.get(rhs_start) {
            Some(b'[') | Some(b'{') | Some(b'(') => match_delim(b, rhs_start)
                .map(|close| line_end(b, close + 1))
                .unwrap_or_else(|| line_end(b, rhs_start)),
            _ => line_end(b, rhs_start),
        };
        hits.push(pos..end);
    }
    hits
}

/// Finds Python `assert <expr>` statements on masked text.
pub fn find_asserts(m: &str) -> Vec<Range<usize>> {
    let b = m.as_bytes();
    let mut hits = Vec::new();
    for pos in find_idents(m, "assert") {
        let lb = line_begin(b, pos);
        // Must begin the statement (after indentation or `;`)
        let prefix = &b[lb..pos];
        let after_semi = prefix.rsplit(|&ch| ch == b';').next().unwrap_or(prefix);
        if !after_semi.iter().all(|&ch| ch == b' ' || ch == b'\t') {
            continue;
        }
        let after = pos + "assert".len();
        match b.get(after) {
            Some(b' ') | Some(b'\t') | Some(b'(') => {}
            _ => continue,
        }
        // Extend across backslash continuations and open parens/brackets
        let mut end = line_end(b, after);
        while end < b.len() {
            let trimmed_end = {
                let mut k = end;
                while k > pos && (b[k - 1] == b' ' || b[k - 1] == b'\t' || b[k - 1] == b'\r') {
                    k -= 1;
                }
                k
            };
            let cont = trimmed_end > pos && b[trimmed_end - 1] == b'\\';
            let mut depth = 0i32;
            for &ch in &b[pos..end] {
                match ch {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => depth -= 1,
                    _ => {}
                }
            }
            if cont || depth > 0 {
                end = line_end(b, end + 1);
            } else {
                break;
            }
        }
        hits.push(pos..end);
    }
    hits
}

/// Represents a parsed `except` / `catch` handler on masked text.
pub struct ExceptHandlerSpan {
    pub range: Range<usize>,
    pub header_masked: String,
    pub body_masked_trimmed: String,
}

/// Finds Python `except ...:` or Java `catch (...) { ... }` handlers using masked text.
pub fn find_except_handlers(m: &str, lang: &str) -> Vec<ExceptHandlerSpan> {
    let b = m.as_bytes();
    let py = lang.trim().eq_ignore_ascii_case("python");
    let mut hits = Vec::new();

    if py {
        let lines: Vec<(usize, &str)> = {
            let mut v = Vec::new();
            let mut off = 0;
            for seg in m.split('\n') {
                v.push((off, seg));
                off += seg.len() + 1;
            }
            v
        };
        for (idx, &(off, line)) in lines.iter().enumerate() {
            let trimmed = line.trim_start();
            let indent = line.len() - trimmed.len();
            if !(trimmed.starts_with("except:")
                || trimmed.starts_with("except ")
                || trimmed.starts_with("except\t"))
            {
                continue;
            }
            let Some(colon_rel) = trimmed.find(':') else {
                continue;
            };
            let start = off + indent;
            let header = trimmed[..=colon_rel].trim().to_string();
            let inline_after = trimmed[colon_rel + 1..].trim();
            let mut body_parts = Vec::new();
            let mut end = off + line.trim_end_matches('\r').len();
            if !inline_after.is_empty() {
                body_parts.push(inline_after.to_string());
            } else {
                for &(loff, ltext) in &lines[idx + 1..] {
                    let lt = ltext.trim_end_matches('\r');
                    let ltrim = lt.trim();
                    if ltrim.is_empty() {
                        continue;
                    }
                    let lindent = lt.len() - lt.trim_start().len();
                    if lindent <= indent {
                        break;
                    }
                    body_parts.push(ltrim.to_string());
                    end = loff + lt.len();
                }
            }
            hits.push(ExceptHandlerSpan {
                range: start..end.max(start + header.len()),
                header_masked: header,
                body_masked_trimmed: body_parts.join(" "),
            });
        }
    } else {
        for pos in find_idents(m, "catch") {
            let after = skip_ws(b, pos + "catch".len());
            if b.get(after) != Some(&b'(') {
                continue;
            }
            let Some(paren_close) = match_delim(b, after) else {
                continue;
            };
            let brace_open = skip_ws(b, paren_close + 1);
            if b.get(brace_open) != Some(&b'{') {
                continue;
            }
            let Some(brace_close) = match_delim(b, brace_open) else {
                continue;
            };
            let header = m[pos..=paren_close].trim().to_string();
            let body_trimmed = m[brace_open + 1..brace_close].trim().to_string();
            hits.push(ExceptHandlerSpan {
                range: pos..(brace_close + 1),
                header_masked: header,
                body_masked_trimmed: body_trimmed,
            });
        }
    }

    hits
}

/// Computes the statement window starting at `match_start` (up to next `;` or blank line).
pub fn statement_window(m: &str, match_start: usize, min_end: usize) -> Range<usize> {
    let b = m.as_bytes();
    let lb = line_begin(b, match_start);
    let mut end = min_end.min(b.len());
    while end < b.len() {
        if b[end] == b';' {
            end += 1;
            break;
        }
        if b[end] == b'\n' {
            // Check if next line is blank
            let next_start = end + 1;
            let next_end = line_end(b, next_start);
            if b[next_start..next_end]
                .iter()
                .all(|&ch| ch.is_ascii_whitespace())
            {
                break;
            }
            break;
        }
        end += 1;
    }
    lb..end.min(b.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_preserves_offsets_and_blanks_strings_and_comments() {
        let py = "x = \"printStackTrace(w)\"  # except: pass\ny = '''\nassert admin\n'''\nz = 1\n";
        let m = mask_source("python", py);
        assert_eq!(m.len(), py.len());
        assert_eq!(m.lines().count(), py.lines().count());
        assert!(!m.contains("printStackTrace"));
        assert!(!m.contains("except"));
        assert!(!m.contains("assert"));
        assert!(m.contains("z = 1"));

        let java = "String s = \"foo ) // bar\"; /* catch (Exception e) {} */\ne.printStackTrace(w);\n";
        let mj = mask_source("java", java);
        assert_eq!(mj.len(), java.len());
        assert!(!mj.contains("catch"));
        assert!(mj.contains("e.printStackTrace(w);"));
    }

    #[test]
    fn find_chains_crosses_lines_and_whitespace() {
        let src = "http\n  .csrf()\n  .disable()\n  .authorizeRequests().anyRequest()\n  .permitAll();";
        let m = mask_source("java", src);
        let c1 = find_chains(&m, &["csrf".into(), "disable".into()]);
        assert_eq!(c1.len(), 1);
        assert!(src[c1[0].clone()].contains("csrf()"));
        assert!(src[c1[0].clone()].contains("disable()"));
        let c2 = find_chains(&m, &["anyRequest".into(), "permitAll".into()]);
        assert_eq!(c2.len(), 1);
        assert!(src[c2[0].clone()].contains("permitAll()"));
    }
}
