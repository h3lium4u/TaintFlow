//! Shared sink argument-gating logic used by both Rust `ScopeGCatalog` sinks
//! and declarative YAML/JSON `ModelPack` sinks so the two paths cannot drift.

/// Which positional argument slots of a sink carry the dangerous value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PosSel<'a> {
    /// Deliberate: every argument position matters (e.g. `logging.info("x %s", user)`).
    Any,
    /// Only the listed 0-based positional indices matter.
    Only(&'a [usize]),
    /// No positional arguments matter (receiver-only sink).
    None,
}

/// Mandatory argument-gating specification for curated Rust sinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkArgs {
    pub pos: PosSel<'static>,
    /// Python keyword-argument names that map to dangerous slots (case-insensitive).
    pub kw: &'static [&'static str],
    /// If `true`, taint flowing on the receiver object reaches the sink.
    pub receiver: bool,
}

impl SinkArgs {
    pub const ANY: Self = Self {
        pos: PosSel::Any,
        kw: &[],
        receiver: false,
    };
    pub const RECEIVER: Self = Self {
        pos: PosSel::None,
        kw: &[],
        receiver: true,
    };
    pub const fn pos(p: &'static [usize]) -> Self {
        Self {
            pos: PosSel::Only(p),
            kw: &[],
            receiver: false,
        }
    }
    pub const fn pos_kw(p: &'static [usize], kw: &'static [&'static str]) -> Self {
        Self {
            pos: PosSel::Only(p),
            kw,
            receiver: false,
        }
    }
}

/// Extracts `name` from a Python keyword argument `name=value`.
/// Rejects comparisons (`a==b`, `a<=b`, `x!=y`), quoted literals (`"a=b"`), and non-identifiers.
pub fn kw_name(raw: &str) -> Option<&str> {
    let t = raw.trim_start();
    let eq = t.find('=')?;
    if t[eq + 1..].starts_with('=') {
        return None;
    }
    let name = t[..eq].trim_end();
    let mut cs = name.chars();
    let first = cs.next()?;
    let valid_start = !first.is_ascii_digit() && (first.is_alphabetic() || first == '_');
    (valid_start && cs.all(|c| c.is_alphanumeric() || c == '_')).then_some(name)
}

/// Returns `true` if the current argument bundle can deliver taint to a dangerous sink slot.
///
/// `raw` is `None` for appended `*args` / `**kwargs` bundles whose exact position is unknown.
/// `pos_idx` counts positional arguments only (skipping Python keyword arguments).
pub fn sink_arg_relevant<K: AsRef<str>>(
    pos: PosSel<'_>,
    kw: &[K],
    raw: Option<&str>,
    python: bool,
    pos_idx: &mut usize,
) -> bool {
    let Some(raw) = raw else {
        // Unknown position (`*args`/`**kwargs`): stay conservative unless receiver-only.
        return !matches!(pos, PosSel::None);
    };
    let kwd = if python { kw_name(raw) } else { None };
    if kwd.is_none() {
        *pos_idx += 1;
    }
    match pos {
        PosSel::Any => true,
        PosSel::None => false,
        PosSel::Only(p) => match kwd {
            Some(n) => kw.iter().any(|k| k.as_ref().eq_ignore_ascii_case(n)),
            None => p.contains(&(*pos_idx - 1)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kw_name_accepts_kwargs_and_rejects_comparisons() {
        assert_eq!(kw_name("content=user"), Some("content"));
        assert_eq!(kw_name("  url = target"), Some("url"));
        assert_eq!(kw_name("a==b"), None);
        assert_eq!(kw_name("a!=b"), None);
        assert_eq!(kw_name("a<=b"), None);
        assert_eq!(kw_name("\"a=b\""), None);
        assert_eq!(kw_name("123=x"), None);
    }

    #[test]
    fn sink_arg_relevant_counts_positionals_separately_from_kwargs() {
        let mut idx = 0;
        // HttpResponse(status=200, content=user)
        assert!(!sink_arg_relevant(
            PosSel::Only(&[0]),
            &["content", "response"],
            Some("status=200"),
            true,
            &mut idx
        ));
        assert_eq!(idx, 0);
        assert!(sink_arg_relevant(
            PosSel::Only(&[0]),
            &["content", "response"],
            Some("content=user"),
            true,
            &mut idx
        ));
        assert_eq!(idx, 0);
        // First positional after kwargs still maps to positional index 0
        assert!(sink_arg_relevant(
            PosSel::Only(&[0]),
            &["content"],
            Some("body"),
            true,
            &mut idx
        ));
        assert_eq!(idx, 1);
        assert!(!sink_arg_relevant(
            PosSel::Only(&[0]),
            &["content"],
            Some("other"),
            true,
            &mut idx
        ));
    }
}
