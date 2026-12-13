//! Trust Lattice & Asymmetric Security Firewall (May-Propagate / Must-Kill).

use serde::{Deserialize, Serialize};
use tf_arena::TaintMask;

use crate::algebra::EdgeTransformer;

/// Ordered provenance trust lattice for summaries, edges, and sanitizers.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[repr(u8)]
pub enum TrustLevel {
    /// Unresolved calls, widened SCCs, unhandled IR fallback, weak guesses.
    Heuristic = 0,
    /// Static dataflow derivation over local code or project-local models.
    Inferred = 1,
    /// Sound deterministic IR proof (e.g. strict cast, parameterized API).
    Proven = 2,
    /// Built-in verified security rule / curated trusted model pack.
    Curated = 3,
}

/// Outcome of attempting to apply a sanitizer mask under the Trust Firewall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SanitizerOutcome {
    /// Both `all_branches_sanitized` and `trust >= TrustLevel::Proven` held; `keep_mask` cleared.
    KilledBits(TaintMask),
    /// Sanitization candidate rejected (insufficient trust or non-dominating branch); `keep_mask` preserved.
    AnnotatedOnly,
}

/// Min-rule: any derived summary or edge has trust equal to the minimum of its local trust
/// and all dependency trusts.
#[inline]
pub fn combine_trust(local: TrustLevel, deps: &[TrustLevel]) -> TrustLevel {
    deps.iter().copied().fold(local, std::cmp::min)
}

/// Asymmetric Security Firewall for sanitization:
///
/// Clearing bits in `keep_mask` is permitted **only** when:
/// 1. `all_branches_sanitized` is `true` (dominating sanitization), AND
/// 2. `trust >= TrustLevel::Proven` (`Proven` or `Curated`).
///
/// `Heuristic` and `Inferred` sanitizer candidates NEVER clear `keep_mask`;
/// they leave the transformer untouched so findings cannot be silently suppressed.
pub fn apply_sanitizer(
    transformer: EdgeTransformer,
    sanitize_mask: TaintMask,
    trust: TrustLevel,
    all_branches_sanitized: bool,
) -> (EdgeTransformer, SanitizerOutcome) {
    if all_branches_sanitized && trust >= TrustLevel::Proven && !sanitize_mask.is_empty() {
        let cleared = EdgeTransformer {
            keep_mask: transformer.keep_mask.difference(sanitize_mask),
            gen_mask: transformer.gen_mask.difference(sanitize_mask),
        };
        (cleared, SanitizerOutcome::KilledBits(sanitize_mask))
    } else {
        (transformer, SanitizerOutcome::AnnotatedOnly)
    }
}

/// Untrusted project-local repo models are capped at `TrustLevel::Inferred`
/// unless explicitly allowlisted by user CLI/config.
#[inline]
pub fn cap_repo_model_trust(trust: TrustLevel, allowlisted: bool) -> TrustLevel {
    if allowlisted {
        trust
    } else {
        std::cmp::min(trust, TrustLevel::Inferred)
    }
}

/// Cache rehydration invariant: reading a record from persistent storage NEVER upgrades its trust.
/// If a stored record claims a trust higher than `max_allowed`, it is clamped down.
#[inline]
pub fn rehydrate_trust(stored: TrustLevel, max_allowed: TrustLevel) -> TrustLevel {
    std::cmp::min(stored, max_allowed)
}
