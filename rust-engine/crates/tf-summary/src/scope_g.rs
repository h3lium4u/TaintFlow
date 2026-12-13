//! Scope G: Curated Offline Library Summary Catalog (`TrustLevel::Curated`).
//!
//! Deterministic, compiled-in stdlib and framework summaries for high-frequency
//! Java and Python APIs. Sanitizers in this catalog clear ONLY their exact target
//! CWE bit(s) in `keep_mask` and NEVER blanket-clear all 18 CWEs.

use taint::CWE;
use tf_arena::{DeterministicHasher, HashDigest, TaintMask};

use crate::summarizer::cwe_to_mask;
use crate::trust::TrustLevel;

pub const SCOPE_G_CATALOG_VERSION: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeGKind {
    /// Kills ONLY `kill_mask` bits on incoming taint (`TrustLevel::Curated`), leaving
    /// all unrelated CWE bits active.
    Sanitizer {
        kill_mask: TaintMask,
        label: &'static str,
    },
    /// Propagates receiver/arguments deterministically at `TrustLevel::Curated`.
    Propagator {
        propagate_receiver: bool,
        propagate_args: bool,
        mutates_receiver: bool,
        higher_order_arg_idx: Option<usize>,
    },
    /// Curated framework sink (e.g. `flask.render_template_string`, `flask.redirect`).
    Sink {
        sink_mask: TaintMask,
        label: &'static str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeGEntry {
    pub language: &'static str,
    pub canonical_symbol: &'static str,
    pub trust: TrustLevel,
    pub kind: ScopeGKind,
    /// If true, unambiguous suffix `.method` also matches (`sb.append` -> `StringBuilder.append`).
    /// Strict security-sensitive sanitizers keep this `false` and use explicit qualifiers.
    pub allow_method_suffix: bool,
}

const fn mask_of_cwes(cwes: &[CWE]) -> TaintMask {
    let mut bits = 0u32;
    let mut i = 0;
    while i < cwes.len() {
        bits |= cwe_to_mask(cwes[i]).0;
        i += 1;
    }
    TaintMask(bits)
}

/// String/markup/command/path/deser injection CWEs eliminated by strict numeric conversion.
/// Intentionally leaves `CWE400` (unbounded loop/allocation DoS) and non-injection bits intact
/// so no Scope G entry ever blanket-clears all 18 CWEs.
const NUMERIC_CAST_KILL_MASK: TaintMask = mask_of_cwes(&[
    CWE::CWE22,
    CWE::CWE78,
    CWE::CWE79,
    CWE::CWE89,
    CWE::CWE90,
    CWE::CWE113,
    CWE::CWE502,
    CWE::CWE601,
    CWE::CWE643,
    CWE::CWE918,
]);

const XSS_ONLY_MASK: TaintMask = mask_of_cwes(&[CWE::CWE79]);
const SQLI_ONLY_MASK: TaintMask = mask_of_cwes(&[CWE::CWE89]);
const URL_HEADER_MASK: TaintMask = mask_of_cwes(&[CWE::CWE113, CWE::CWE601]);
const REDIRECT_ONLY_MASK: TaintMask = mask_of_cwes(&[CWE::CWE601]);
const CMDI_ONLY_MASK: TaintMask = mask_of_cwes(&[CWE::CWE78]);

pub const SCOPE_G_ENTRIES: &[ScopeGEntry] = &[
    // ── Java StringBuilder / StringBuffer ──────────────────────────────────
    ScopeGEntry {
        language: "java",
        canonical_symbol: "StringBuilder.append",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "StringBuilder.toString",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "StringBuffer.append",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "StringBuffer.toString",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    // ── Java String ────────────────────────────────────────────────────────
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.concat",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.format",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.trim",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.strip",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.substring",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.replace",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.toLowerCase",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.toUpperCase",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.valueOf",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.join",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    // ── Java Collections / Stream / Optional / Function ────────────────────
    ScopeGEntry {
        language: "java",
        canonical_symbol: "List.of",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Set.of",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Collection.add",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Collection.addAll",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Map.put",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Collection.values",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Collection.stream",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Stream.of",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Stream.map",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: Some(0),
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Stream.flatMap",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: Some(0),
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Stream.filter",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Stream.collect",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Stream.findFirst",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Stream.findAny",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Stream.toList",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Stream.sorted",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Stream.distinct",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Stream.limit",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Optional.of",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Optional.ofNullable",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Optional.orElse",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Optional.orElseGet",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: Some(0),
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Optional.orElseThrow",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Optional.get",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Function.apply",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    // ── Java Curated Sanitizers (exact CWE bit clears) ─────────────────────
    ScopeGEntry {
        language: "java",
        canonical_symbol: "HtmlUtils.htmlEscape",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: XSS_ONLY_MASK,
            label: "Spring HtmlUtils.htmlEscape",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "HtmlUtils.htmlEscapeDecimal",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: XSS_ONLY_MASK,
            label: "Spring HtmlUtils.htmlEscapeDecimal",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "HtmlUtils.htmlEscapeHex",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: XSS_ONLY_MASK,
            label: "Spring HtmlUtils.htmlEscapeHex",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Integer.parseInt",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: NUMERIC_CAST_KILL_MASK,
            label: "Java Integer.parseInt",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Integer.valueOf",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: NUMERIC_CAST_KILL_MASK,
            label: "Java Integer.valueOf",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Long.parseLong",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: NUMERIC_CAST_KILL_MASK,
            label: "Java Long.parseLong",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Long.valueOf",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: NUMERIC_CAST_KILL_MASK,
            label: "Java Long.valueOf",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Double.parseDouble",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: NUMERIC_CAST_KILL_MASK,
            label: "Java Double.parseDouble",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Float.parseFloat",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: NUMERIC_CAST_KILL_MASK,
            label: "Java Float.parseFloat",
        },
        allow_method_suffix: false,
    },
    // ── Java Spring MVC Curated Web & Persistence APIs ─────────────────────
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Model.addAttribute",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "ModelMap.addAttribute",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "RedirectAttributes.addFlashAttribute",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "RedirectAttributes.addAttribute",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "ResponseEntity.ok",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "ResponseEntity.body",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "ResponseEntity.status",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "UriComponentsBuilder.fromHttpUrl",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "UriComponentsBuilder.fromUriString",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "UriComponentsBuilder.path",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "UriComponentsBuilder.queryParam",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "UriComponentsBuilder.build",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "UriComponentsBuilder.toUriString",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "BindingResult.hasErrors",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "BindingResult.rejectValue",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "WebDataBinder.setDisallowedFields",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "StringUtils.hasText",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Objects.equals",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Assert.notNull",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Assert.state",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    // ── Python str / list / dict / json ────────────────────────────────────
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.format",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.join",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.strip",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.lstrip",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.rstrip",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.lower",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.upper",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.replace",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "list.append",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "list.extend",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "dict.get",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "dict.values",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "dict.items",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "json.loads",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "json.dumps",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    // ── Python Curated Sanitizers (exact CWE bit clears) ───────────────────
    ScopeGEntry {
        language: "python",
        canonical_symbol: "html.escape",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: XSS_ONLY_MASK,
            label: "Python html.escape",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "urllib.parse.quote",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: URL_HEADER_MASK,
            label: "Python urllib.parse.quote",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "urllib.parse.quote_plus",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: URL_HEADER_MASK,
            label: "Python urllib.parse.quote_plus",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "shlex.quote",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: CMDI_ONLY_MASK,
            label: "Python shlex.quote",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "int",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: NUMERIC_CAST_KILL_MASK,
            label: "Python int() cast",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "float",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: NUMERIC_CAST_KILL_MASK,
            label: "Python float() cast",
        },
        allow_method_suffix: false,
    },
    // ── Python Flask Curated Propagators & Sinks ───────────────────────────
    ScopeGEntry {
        language: "python",
        canonical_symbol: "flask.make_response",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "make_response",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "flask.jsonify",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "jsonify",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "flask.render_template_string",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sink {
            sink_mask: XSS_ONLY_MASK,
            label: "Flask render_template_string (XSS/SSTI)",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "render_template_string",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sink {
            sink_mask: XSS_ONLY_MASK,
            label: "Flask render_template_string (XSS/SSTI)",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "flask.redirect",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sink {
            sink_mask: REDIRECT_ONLY_MASK,
            label: "Flask redirect (Open Redirect CWE601)",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "redirect",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sink {
            sink_mask: REDIRECT_ONLY_MASK,
            label: "Flask redirect (Open Redirect CWE601)",
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "app.route",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "Flask.route",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "Blueprint.route",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    // ── Phase 3.5 Java OWASP / ESAPI / Stdlib Curated Entries ──────────────
    ScopeGEntry {
        language: "java",
        canonical_symbol: "org.owasp.esapi.ESAPI.encoder",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "ESAPI.encoder",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "ESAPI.encodeForHTML",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: XSS_ONLY_MASK,
            label: "OWASP ESAPI encodeForHTML (CWE79 only)",
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "ESAPI.encodeForHTMLAttribute",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: XSS_ONLY_MASK,
            label: "OWASP ESAPI encodeForHTMLAttribute (CWE79 only)",
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "ESAPI.encodeForJavaScript",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: XSS_ONLY_MASK,
            label: "OWASP ESAPI encodeForJavaScript (CWE79 only)",
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "ESAPI.encodeForSQL",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: SQLI_ONLY_MASK,
            label: "OWASP ESAPI encodeForSQL (CWE89 only)",
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "ESAPI.encodeForOS",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Sanitizer {
            kill_mask: CMDI_ONLY_MASK,
            label: "OWASP ESAPI encodeForOS (CWE78 only)",
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "ESAPI.encodeForBase64",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "ESAPI.decodeFromBase64",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "java.net.URLDecoder.decode",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "URLDecoder.decode",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "java.net.URLEncoder.encode",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "URLEncoder.encode",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "java.util.Arrays.copyOf",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Arrays.copyOf",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "new String",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.indexOf",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.lastIndexOf",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.length",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Collection.size",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Throwable.getMessage",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Cookie.setSecure",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    // ── Phase 3.6 Stdlib-Only Scope G v4 (Python) ──────────────────────────
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.find",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.rfind",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.index",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.count",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.startswith",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.endswith",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "isinstance",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "issubclass",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "len",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "type",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "id",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "bool",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "io.IOBase.close",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "dict.__contains__",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "str.encode",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "bytes.decode",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "base64.b64encode",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "base64.b64decode",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "base64.urlsafe_b64encode",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "base64.urlsafe_b64decode",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "list.pop",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "dict.pop",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "hashlib.sha256",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "hashlib.sha512",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "hashlib.sha1",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "hashlib.md5",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "hashlib.new",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "hashlib.HASH.update",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "hashlib.HASH.hexdigest",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "python",
        canonical_symbol: "hashlib.HASH.digest",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    // ── Phase 3.6 Stdlib-Only Scope G v4 (Java) ────────────────────────────
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Enumeration.hasMoreElements",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Enumeration.nextElement",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Iterator.hasNext",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Iterator.next",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Object.equals",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.equalsIgnoreCase",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.startsWith",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.endsWith",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.contains",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Map.isEmpty",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Map.containsKey",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Closeable.close",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "String.getBytes",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: false,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "StringBuilder",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "StringBuffer",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Base64.Encoder.encode",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Base64.Encoder.encodeToString",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Base64.Decoder.decode",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Cipher.doFinal",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "MessageDigest.update",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: true,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "MessageDigest.digest",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: true,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: false,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Base64.encodeBase64",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
    ScopeGEntry {
        language: "java",
        canonical_symbol: "Base64.decodeBase64",
        trust: TrustLevel::Curated,
        kind: ScopeGKind::Propagator {
            propagate_receiver: false,
            propagate_args: true,
            mutates_receiver: false,
            higher_order_arg_idx: None,
        },
        allow_method_suffix: true,
    },
];

/// Read-only offline Scope G library summary catalog.
pub struct ScopeGCatalog;

impl ScopeGCatalog {
    /// Deterministic BLAKE3 digest over `(SCOPE_G_CATALOG_VERSION, entries)` for epoch keying.
    pub fn version_digest() -> HashDigest {
        let mut h = DeterministicHasher::new("tf-summary.scope-g-catalog.v1");
        h.update_u32(SCOPE_G_CATALOG_VERSION);
        h.update_u32(SCOPE_G_ENTRIES.len() as u32);
        for e in SCOPE_G_ENTRIES {
            h.update_str(e.language);
            h.update_str(e.canonical_symbol);
            h.update_u8(e.trust as u8);
            match e.kind {
                ScopeGKind::Sanitizer { kill_mask, label } => {
                    h.update_u8(1);
                    h.update_u32(kill_mask.0);
                    h.update_str(label);
                }
                ScopeGKind::Propagator {
                    propagate_receiver,
                    propagate_args,
                    mutates_receiver,
                    higher_order_arg_idx,
                } => {
                    h.update_u8(2);
                    h.update_u8(u8::from(propagate_receiver));
                    h.update_u8(u8::from(propagate_args));
                    h.update_u8(u8::from(mutates_receiver));
                    h.update_u32(higher_order_arg_idx.unwrap_or(u32::MAX as usize) as u32);
                }
                ScopeGKind::Sink { sink_mask, label } => {
                    h.update_u8(3);
                    h.update_u32(sink_mask.0);
                    h.update_str(label);
                }
            }
        }
        h.finish()
    }

    /// Looks up a curated Scope G library model for `(language, callee)`.
    pub fn lookup(language: &str, callee: &str) -> Option<&'static ScopeGEntry> {
        let lang = language.trim().to_ascii_lowercase();
        let trimmed = callee.trim();
        if trimmed.is_empty() {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();

        // 1. Exact canonical match (or fully-qualified package prefix e.g.
        //    `org.springframework.web.util.HtmlUtils.htmlEscape` or `java.util.List.of`)
        for entry in SCOPE_G_ENTRIES {
            if entry.language != lang {
                continue;
            }
            let sym_lower = entry.canonical_symbol.to_ascii_lowercase();
            if lower == sym_lower || lower.ends_with(&format!(".{sym_lower}")) {
                return Some(entry);
            }
        }

        // 2. Method-only suffix match ONLY when explicitly marked `allow_method_suffix`
        if let Some(method) = lower.rsplit('.').next() {
            for entry in SCOPE_G_ENTRIES {
                if entry.language != lang || !entry.allow_method_suffix {
                    continue;
                }
                if let Some((_, canon_method)) = entry.canonical_symbol.rsplit_once('.') {
                    if canon_method.eq_ignore_ascii_case(method) {
                        return Some(entry);
                    }
                }
            }
        }

        None
    }
}
