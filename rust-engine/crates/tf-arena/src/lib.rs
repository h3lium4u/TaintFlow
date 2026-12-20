//! `tf-arena`: Compact `u32`-indexed IDs, `k = 2` access-path trie interning,
//! 18-bit CWE `TaintMask` bitmask algebra, and deterministic BLAKE3 hashing.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;

// ─── Compact u32 Indexed IDs ──────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SymId(pub u32);

/// Fast O(1) string-to-`SymId(u32)` interner for hot-path variable/receiver/field indexing.
#[derive(Debug, Clone, Default)]
pub struct SymInterner {
    map: HashMap<String, SymId>,
    rev: Vec<String>,
}

impl SymInterner {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            map: HashMap::with_capacity(cap),
            rev: Vec::with_capacity(cap),
        }
    }

    #[inline]
    pub fn intern(&mut self, s: &str) -> SymId {
        if let Some(&id) = self.map.get(s) {
            return id;
        }
        let id = SymId(self.rev.len() as u32);
        let owned = s.to_string();
        self.rev.push(owned.clone());
        self.map.insert(owned, id);
        id
    }

    #[inline]
    pub fn get(&self, s: &str) -> Option<SymId> {
        self.map.get(s).copied()
    }

    #[inline]
    pub fn resolve(&self, id: SymId) -> &str {
        self.rev
            .get(id.0 as usize)
            .map(String::as_str)
            .unwrap_or("")
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.rev.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rev.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FnId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ValId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FieldId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AccessPathId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EdgeId(pub u32);

// ─── TaintMask / RuleMask (u128 bitmask — up to 128 CWE / rule slots) ────────

/// Total addressable CWE / rule bit slots in `TaintMask` / `RuleMask`.
pub const CWE_BIT_COUNT: u32 = 128;
/// Mask with all 128 rule bit slots set.
pub const ALL_CWE_BITS: u128 = u128::MAX;

/// Bitmask of taint classes carried along an access path or transformed by an edge.
///
/// Bit positions 0..31 correspond 1-to-1 to the 32 built-in variants of `taint::CWE`:
/// 0: CWE22, 1: CWE78, 2: CWE79, 3: CWE89, 4: CWE90, 5: CWE113,
/// 6: CWE327, 7: CWE328, 8: CWE330, 9: CWE338, 10: CWE400, 11: CWE501,
/// 12: CWE502, 13: CWE601, 14: CWE614, 15: CWE643, 16: CWE798, 17: CWE918,
/// 18: CWE532, 19: CWE94, 20: CWE755, 21: CWE329, 22: CWE347, 23: CWE362,
/// 24: CWE943, 25: CWE611, 26: CWE208, 27: CWE117, 28: CWE470, 29: CWE295,
/// 30: CWE377, 31: CWE915. Slots 32..127 are reserved for future CWEs / dynamic rules.
#[repr(transparent)]
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct TaintMask(pub u128);

/// Alias emphasizing the 128-bit rule/CWE slot capacity.
pub type RuleMask = TaintMask;

impl TaintMask {
    pub const EMPTY: Self = Self(0);
    pub const ALL: Self = Self(ALL_CWE_BITS);

    #[inline]
    pub const fn from_raw(bits: u128) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn from_bit(bit_index: u32) -> Self {
        if bit_index < 128 {
            Self(1u128 << bit_index)
        } else {
            Self(0)
        }
    }

    #[inline]
    pub const fn bits(self) -> u128 {
        self.0
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    #[inline]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    #[inline]
    pub const fn contains_any(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[inline]
    pub const fn contains_all(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

// ─── Deterministic BLAKE3 Digest & Hasher ─────────────────────────────────────

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct HashDigest(pub [u8; 32]);

impl HashDigest {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for &b in &self.0 {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }
}

impl fmt::Display for HashDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Length-prefixed deterministic BLAKE3 hasher.
///
/// Always feeds domain-separated, length-prefixed data so concatenation cannot collide.
pub struct DeterministicHasher {
    inner: blake3::Hasher,
}

impl DeterministicHasher {
    pub fn new(domain_tag: &str) -> Self {
        let mut h = Self {
            inner: blake3::Hasher::new(),
        };
        h.update_str(domain_tag);
        h
    }

    pub fn update_u8(&mut self, v: u8) {
        self.inner.update(&[v]);
    }

    pub fn update_u32(&mut self, v: u32) {
        self.inner.update(&v.to_le_bytes());
    }

    pub fn update_u64(&mut self, v: u64) {
        self.inner.update(&v.to_le_bytes());
    }

    pub fn update_u128(&mut self, v: u128) {
        self.inner.update(&v.to_le_bytes());
    }

    pub fn update_bytes(&mut self, bytes: &[u8]) {
        self.update_u64(bytes.len() as u64);
        self.inner.update(bytes);
    }

    pub fn update_str(&mut self, s: &str) {
        self.update_bytes(s.as_bytes());
    }

    pub fn update_digest(&mut self, d: &HashDigest) {
        self.inner.update(&d.0);
    }

    pub fn finish(self) -> HashDigest {
        HashDigest(*self.inner.finalize().as_bytes())
    }
}

// ─── K-Limited Access Path Trie (strict depth k = 2) ──────────────────────────

/// Strict maximum field projection depth (`x` -> 0, `x.f` -> 1, `x.f.g` -> 2).
/// Deeper chains (`x.f.g.h...`) collapse to `x.f.*` (wildcard node at depth 2).
pub const ACCESS_PATH_K_LIMIT: usize = 2;

/// Interned representation of an access path in `AccessPathTrie`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AccessPathNode {
    pub id: AccessPathId,
    pub parent: Option<AccessPathId>,
    /// `None` denotes the `.*` wildcard segment (used when depth > `k`).
    pub segment: Option<String>,
    pub depth: u8,
    pub is_wildcard: bool,
}

/// Result of interning an access path into `AccessPathTrie`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InternedPath {
    pub id: AccessPathId,
    /// `true` when the raw path exceeded `k = 2` field projections and collapsed to `.*`.
    pub truncated: bool,
}

/// Deterministic `k = 2` trie for interning variable and field-chain access paths.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccessPathTrie {
    nodes: Vec<AccessPathNode>,
    /// Root lookup: base variable name -> `AccessPathId` (depth 0).
    roots: BTreeMap<String, AccessPathId>,
    /// Child lookup: `(parent_id, segment_key)` where `None` = `.*` wildcard.
    children: BTreeMap<(AccessPathId, Option<String>), AccessPathId>,
}

impl AccessPathTrie {
    pub fn new() -> Self {
        Self::default()
    }

    /// Interns `root` followed by `fields` with strict depth limit `k = 2`.
    ///
    /// - `fields = []` -> `root` (depth 0)
    /// - `fields = ["f"]` -> `root.f` (depth 1)
    /// - `fields = ["f", "g"]` -> `root.f.g` (depth 2)
    /// - `fields = ["f", "g", "h", ...]` -> `root.f.*` (depth 2, `is_wildcard = true`, `truncated = true`)
    pub fn intern(&mut self, root: &str, fields: &[&str]) -> InternedPath {
        let root_id = self.intern_root(root);
        if fields.is_empty() {
            return InternedPath {
                id: root_id,
                truncated: false,
            };
        }

        if fields.len() <= ACCESS_PATH_K_LIMIT {
            let mut curr = root_id;
            for (idx, seg) in fields.iter().enumerate() {
                curr = self.intern_child(curr, Some((*seg).to_string()), (idx + 1) as u8, false);
            }
            InternedPath {
                id: curr,
                truncated: false,
            }
        } else {
            // Depth > 2: keep first field `f` (depth 1) and collapse tail to `.*` (depth 2).
            let depth1 = self.intern_child(root_id, Some(fields[0].to_string()), 1, false);
            let wildcard = self.intern_child(depth1, None, ACCESS_PATH_K_LIMIT as u8, true);
            InternedPath {
                id: wildcard,
                truncated: true,
            }
        }
    }

    /// Splits a dotted access path into `(atomic_root_symbol, runtime_field_hops)` so
    /// leading static package/module/class qualifiers (e.g. `org.owasp.esapi.ESAPI`,
    /// `java.sql.DriverManager`, `urllib.parse`) do NOT consume `k = 2` field depth.
    pub fn split_static_qualifier_and_fields(dotted: &str) -> (String, Vec<&str>) {
        // Strip call parens/args if a collapsed expression accidentally slipped into an identifier slot.
        let clean = dotted.split('(').next().unwrap_or(dotted).trim();
        let parts: Vec<&str> = clean
            .split('.')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() {
            return (String::new(), Vec::new());
        }
        if parts.len() == 1 {
            return (parts[0].to_string(), Vec::new());
        }

        const KNOWN_PKG_ROOTS: &[&str] = &[
            "java", "javax", "jakarta", "org", "com", "net", "io", "edu", "gov", "sun", "jdk",
            "urllib", "werkzeug", "flask", "helpers", "os", "sys", "shlex", "html", "json",
        ];

        // 1. Package prefix followed by a capitalized Java ClassName (`org.owasp.esapi.ESAPI` or `a.b.Foo`)
        let is_lower_ident = |s: &str| -> bool {
            s.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
        };
        let is_upper_ident = |s: &str| -> bool {
            s.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        };

        let mut pkg_end = None;
        if KNOWN_PKG_ROOTS.contains(&parts[0]) || (parts.len() >= 3 && is_lower_ident(parts[0]) && is_lower_ident(parts[1])) {
            let mut idx = 0usize;
            while idx < parts.len() && is_lower_ident(parts[idx]) {
                idx += 1;
            }
            if idx > 0 && idx < parts.len() && is_upper_ident(parts[idx]) {
                // Consume through the class name (and any nested static UpperCase class if adjacent)
                let mut cls_end = idx;
                while cls_end + 1 < parts.len() && is_upper_ident(parts[cls_end + 1]) {
                    // Only treat adjacent ALL-UPPERCASE constant like `TYPE_FORWARD_ONLY` as a member,
                    // not a nested class (constants contain `_` or are all uppercase len > 2).
                    let next_seg = parts[cls_end + 1];
                    if next_seg.chars().any(|c| c.is_ascii_lowercase()) {
                        cls_end += 1;
                    } else {
                        break;
                    }
                }
                pkg_end = Some(cls_end);
            } else if KNOWN_PKG_ROOTS.contains(&parts[0]) && idx > 1 {
                // Python dotted stdlib module prefix like `urllib.parse.quote` or `helpers.utils.DIR`
                pkg_end = Some(idx - 1);
            }
        }

        if let Some(root_idx) = pkg_end {
            let root = parts[..=root_idx].join(".");
            return (root, parts[root_idx + 1..].to_vec());
        }

        (parts[0].to_string(), parts[1..].to_vec())
    }

    /// Parses a dotted path expression (e.g. `"req.user.profile.name"`) and interns it,
    /// preserving static Java/Python package+class prefixes as atomic root symbols.
    pub fn intern_dotted(&mut self, dotted: &str) -> InternedPath {
        let (root, fields) = Self::split_static_qualifier_and_fields(dotted);
        if root.is_empty() {
            return self.intern("", &[]);
        }
        self.intern(&root, &fields)
    }

    pub fn get(&self, id: AccessPathId) -> Option<&AccessPathNode> {
        self.nodes.get(id.0 as usize)
    }

    /// Reconstructs the canonical string form (e.g. `"x.f.*"`).
    pub fn format_path(&self, id: AccessPathId) -> String {
        let mut segments = Vec::new();
        let mut cur = Some(id);
        while let Some(nid) = cur {
            if let Some(node) = self.get(nid) {
                match (&node.segment, node.is_wildcard) {
                    (Some(s), _) => segments.push(s.as_str()),
                    (None, true) => segments.push("*"),
                    (None, false) => {}
                }
                cur = node.parent;
            } else {
                break;
            }
        }
        segments.reverse();
        segments.join(".")
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    fn intern_root(&mut self, root: &str) -> AccessPathId {
        if let Some(&id) = self.roots.get(root) {
            return id;
        }
        let id = AccessPathId(self.nodes.len() as u32);
        self.nodes.push(AccessPathNode {
            id,
            parent: None,
            segment: Some(root.to_string()),
            depth: 0,
            is_wildcard: false,
        });
        self.roots.insert(root.to_string(), id);
        id
    }

    fn intern_child(
        &mut self,
        parent: AccessPathId,
        segment: Option<String>,
        depth: u8,
        is_wildcard: bool,
    ) -> AccessPathId {
        let key = (parent, segment.clone());
        if let Some(&id) = self.children.get(&key) {
            return id;
        }
        let id = AccessPathId(self.nodes.len() as u32);
        self.nodes.push(AccessPathNode {
            id,
            parent: Some(parent),
            segment,
            depth,
            is_wildcard,
        });
        self.children.insert(key, id);
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn access_path_k_limit_collapses_depth_gt_2() {
        let mut trie = AccessPathTrie::new();

        let p0 = trie.intern("user", &[]);
        assert!(!p0.truncated);
        assert_eq!(trie.format_path(p0.id), "user");

        let p1 = trie.intern("user", &["profile"]);
        assert!(!p1.truncated);
        assert_eq!(trie.format_path(p1.id), "user.profile");

        let p2 = trie.intern("user", &["profile", "email"]);
        assert!(!p2.truncated);
        assert_eq!(trie.format_path(p2.id), "user.profile.email");

        let p3 = trie.intern("user", &["profile", "email", "domain"]);
        assert!(p3.truncated);
        assert_eq!(trie.format_path(p3.id), "user.profile.*");

        let p4 = trie.intern("user", &["profile", "address", "zip", "code"]);
        assert!(p4.truncated);
        assert_eq!(p3.id, p4.id, "all chains >2 under user.profile collapse identically");
    }

    #[test]
    fn static_package_and_class_qualifiers_do_not_consume_k_limit() {
        let mut trie = AccessPathTrie::new();

        let esapi = trie.intern_dotted("org.owasp.esapi.ESAPI.encoder");
        assert!(!esapi.truncated, "static qualifier must not truncate");
        assert_eq!(trie.format_path(esapi.id), "org.owasp.esapi.ESAPI.encoder");

        let sql_dm = trie.intern_dotted("java.sql.DriverManager.getConnection");
        assert!(!sql_dm.truncated);
        assert_eq!(trie.format_path(sql_dm.id), "java.sql.DriverManager.getConnection");

        let urllib = trie.intern_dotted("urllib.parse.quote_plus");
        assert!(!urllib.truncated);
        assert_eq!(trie.format_path(urllib.id), "urllib.parse.quote_plus");

        // Runtime field chain still truncates strictly at k = 2
        let runtime = trie.intern_dotted("req.user.profile.email");
        assert!(runtime.truncated);
        assert_eq!(trie.format_path(runtime.id), "req.user.*");
    }

    #[test]
    fn u128_rule_mask_supports_high_bits_without_overflow() {
        let b40 = RuleMask::from_bit(40);
        let b100 = RuleMask::from_bit(100);
        let b127 = RuleMask::from_bit(127);
        let b128 = RuleMask::from_bit(128);
        assert!(b128.is_empty());
        let combined = b40.union(b100).union(b127);
        assert!(combined.contains_any(b40));
        assert!(combined.contains_all(b40.union(b100)));
        assert!(!combined.difference(b100).contains_any(b100));
        assert!(combined.difference(b100).contains_any(b127));
        assert_eq!(TaintMask::ALL.bits(), u128::MAX);
        assert_eq!(combined.bits().to_le_bytes().len(), 16);
        assert_eq!(RuleMask::from_raw(u128::from_le_bytes(combined.bits().to_le_bytes())), combined);
    }

    #[test]
    fn sym_interner_dedups_and_resolves() {
        let mut interner = SymInterner::new();
        let a = interner.intern("req_body");
        let b = interner.intern("cursor");
        let a2 = interner.intern("req_body");
        assert_eq!(a, a2);
        assert_ne!(a, b);
        assert_eq!(interner.len(), 2);
        assert_eq!(interner.get("cursor"), Some(b));
        assert_eq!(interner.get("missing"), None);
        assert_eq!(interner.resolve(a), "req_body");
        assert_eq!(interner.resolve(b), "cursor");
    }

    #[test]
    fn deterministic_hasher_domain_and_length_separation() {
        let mut h1 = DeterministicHasher::new("test");
        h1.update_str("ab");
        h1.update_str("c");

        let mut h2 = DeterministicHasher::new("test");
        h2.update_str("a");
        h2.update_str("bc");

        assert_ne!(h1.finish(), h2.finish());
    }

    proptest! {
        #[test]
        fn k_limit_always_bounds_depth_to_2(
            root in "[a-z]{1,6}",
            fields in prop::collection::vec("[a-z]{1,6}", 0..8)
        ) {
            let mut trie = AccessPathTrie::new();
            let field_refs: Vec<&str> = fields.iter().map(String::as_str).collect();
            let interned = trie.intern(&root, &field_refs);
            let node = trie.get(interned.id).expect("interned node must exist");
            prop_assert!(usize::from(node.depth) <= ACCESS_PATH_K_LIMIT);
            prop_assert_eq!(interned.truncated, fields.len() > ACCESS_PATH_K_LIMIT);
            prop_assert_eq!(node.is_wildcard, fields.len() > ACCESS_PATH_K_LIMIT);
        }
    }
}
