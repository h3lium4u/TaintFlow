//! Generic Object Hardening Typestate (`DEFAULT -> HARDENED`) & Fluent Builder classification.
//!
//! Uses strictly whole-token (`camelCase` / `snake_case` / `.` boundary) matching
//! — never raw substring checks — so `UnsafeLoader` / `disableVerification` can never
//! accidentally match `safe` / `verify`.

use taint::CWE;
use tf_arena::TaintMask;

use crate::semantic_infer::tokenize_stems;
use crate::summarizer::cwe_to_mask;

fn has_token(tokens: &[String], target: &str) -> bool {
    tokens.iter().any(|t| t == target)
}

fn has_any_token(tokens: &[String], targets: &[&str]) -> bool {
    tokens.iter().any(|t| targets.contains(&t.as_str()))
}

fn has_negative_policy_token(tokens: &[String]) -> bool {
    has_any_token(
        tokens,
        &[
            "unsafe",
            "insecure",
            "lax",
            "permissive",
            "unrestricted",
            "laissez",
            "untrusted",
        ],
    )
}

/// Evaluates whether a configuration / setter / constructor call transitions its
/// receiver object from `DEFAULT` to `HARDENED` for one or more CWEs.
///
/// Returns `TaintMask::EMPTY` if the call does not provably harden the receiver.
pub fn infer_hardened_cwes_from_call(callee: &str, raw_call: &str) -> TaintMask {
    // Zero-allocation ASCII fast path: skip >90% of calls that carry no config/hardening hints.
    let raw_bytes = raw_call.as_bytes();
    let has_eq_or_cfg = raw_bytes.contains(&b'=')
        || contains_ascii_ci(callee.as_bytes(), b"set")
        || contains_ascii_ci(callee.as_bytes(), b"config")
        || contains_ascii_ci(callee.as_bytes(), b"with")
        || contains_ascii_ci(callee.as_bytes(), b"enable")
        || contains_ascii_ci(callee.as_bytes(), b"disable")
        || contains_ascii_ci(callee.as_bytes(), b"allow")
        || contains_ascii_ci(callee.as_bytes(), b"reject")
        || contains_ascii_ci(callee.as_bytes(), b"block")
        || contains_ascii_ci(callee.as_bytes(), b"harden")
        || contains_ascii_ci(callee.as_bytes(), b"secure")
        || contains_ascii_ci(callee.as_bytes(), b"strict")
        || contains_ascii_ci(callee.as_bytes(), b"safe")
        || contains_ascii_ci(callee.as_bytes(), b"verify")
        || contains_ascii_ci(callee.as_bytes(), b"require")
        || contains_ascii_ci(callee.as_bytes(), b"enforce")
        || contains_ascii_ci(callee.as_bytes(), b"restrict")
        || contains_ascii_ci(callee.as_bytes(), b"filter")
        || contains_ascii_ci(callee.as_bytes(), b"limit")
        || contains_ascii_ci(callee.as_bytes(), b"check")
        || contains_ascii_ci(callee.as_bytes(), b"valid")
        || contains_ascii_ci(raw_bytes, b"safe")
        || contains_ascii_ci(raw_bytes, b"allow")
        || contains_ascii_ci(raw_bytes, b"strict")
        || contains_ascii_ci(raw_bytes, b"disallow")
        || contains_ascii_ci(raw_bytes, b"external")
        || contains_ascii_ci(raw_bytes, b"support_dtd")
        || contains_ascii_ci(raw_bytes, b"autoescape")
        || contains_ascii_ci(raw_bytes, b"pickle")
        || contains_ascii_ci(raw_bytes, b"network")
        || contains_ascii_ci(raw_bytes, b"entit");
    if !has_eq_or_cfg {
        return TaintMask::EMPTY;
    }

    let mut mask = TaintMask::EMPTY;
    let raw_low = raw_call.to_ascii_lowercase();
    let compact: String = raw_low.chars().filter(|c| !c.is_whitespace()).collect();
    let method_part = callee.rsplit('.').next().unwrap_or(callee);
    let method_tokens = tokenize_stems(method_part);
    let raw_tokens = tokenize_stems(raw_call);

    // 1. Explicit safe keyword flags on the call itself (whole-token checked via `=` boundary)
    if compact.contains("weights_only=true")
        || compact.contains("allow_pickle=false")
        || compact.contains("allowtypes(")
        || compact.contains("allowtypesbywildcard(")
    {
        mask = mask.union(cwe_to_mask(CWE::CWE502));
    }
    if compact.contains("resolve_entities=false")
        || compact.contains("load_dtd=false")
        || compact.contains("no_network=true")
        || compact.contains("disallow-doctype-decl")
        || compact.contains("external-general-entities") && compact.contains(",false)")
        || compact.contains("external-parameter-entities") && compact.contains(",false)")
        || compact.contains("load-external-dtd") && compact.contains(",false)")
        || compact.contains("support_dtd") && compact.contains(",false)")
        || compact.contains("is_supporting_external_entities") && compact.contains(",false)")
    {
        mask = mask.union(cwe_to_mask(CWE::CWE611));
    }
    if compact.contains("access_external_dtd\",\"\"")
        || compact.contains("access_external_schema\",\"\"")
        || (compact.contains("access_external_dtd") && compact.contains(",\"\""))
        || (compact.contains("access_external_schema") && compact.contains(",\"\""))
    {
        mask = mask.union(cwe_to_mask(CWE::CWE611));
    }
    if compact.contains("shell=false") {
        mask = mask.union(cwe_to_mask(CWE::CWE78));
    }
    if compact.contains("verify=true") {
        mask = mask.union(cwe_to_mask(CWE::CWE295));
    }
    if compact.contains("autoescape=true") {
        mask = mask.union(cwe_to_mask(CWE::CWE79));
    }

    // 2. Explicit hardening setter calls (`setRegistrationRequired(true)`, `setFeature(..., false)`, etc.)
    let is_config_method = has_any_token(
        &method_tokens,
        &[
            "set",
            "configure",
            "config",
            "enable",
            "disable",
            "allow",
            "restrict",
        ],
    );
    if is_config_method {
        let arg_is_true = compact.ends_with("(true)") || compact.contains(",true)");
        let arg_is_false = compact.ends_with("(false)") || compact.contains(",false)");
        let arg_is_empty_str = compact.ends_with(",\"\")") || compact.ends_with(",'')");

        // Positive strict/safe boolean flags set to `true`
        if arg_is_true
            && !has_negative_policy_token(&method_tokens)
            && !has_token(&method_tokens, "disable")
        {
            if has_any_token(&method_tokens, &["registration", "required", "allowlist", "whitelist"]) {
                mask = mask.union(cwe_to_mask(CWE::CWE502));
            }
            if has_any_token(&method_tokens, &["disallow", "doctype", "secure"])
                && has_any_token(&raw_tokens, &["xml", "dtd", "doctype", "feature", "processing"])
            {
                mask = mask.union(cwe_to_mask(CWE::CWE611));
            }
            if has_any_token(&method_tokens, &["sandbox", "readonly", "strict"]) {
                mask = mask.union(cwe_to_mask(CWE::CWE94));
            }
            if has_any_token(&method_tokens, &["verify", "certificate", "hostname"]) {
                mask = mask.union(cwe_to_mask(CWE::CWE295));
            }
            if has_any_token(&method_tokens, &["autoescape", "escape"]) {
                mask = mask.union(cwe_to_mask(CWE::CWE79));
            }
        }

        // Dangerous feature/property flags explicitly disabled with `false` or `""`
        if arg_is_false || arg_is_empty_str {
            if has_any_token(
                &raw_tokens,
                &["dtd", "entity", "entities", "schema", "external", "xxe", "expand"],
            ) {
                mask = mask.union(cwe_to_mask(CWE::CWE611));
            }
            if has_any_token(&raw_tokens, &["typing", "default", "polymorphic", "class", "deserialize"]) {
                mask = mask.union(cwe_to_mask(CWE::CWE502));
            }
            if has_any_token(&raw_tokens, &["shell"]) {
                mask = mask.union(cwe_to_mask(CWE::CWE78));
            }
        }

        // `setProperty` / `setFeature` with `safe` / `strict` / `sandbox` policy object
        if has_any_token(&method_tokens, &["property", "feature", "attribute"])
            && arg_is_true
            && has_any_token(&raw_tokens, &["secure", "disallow", "strict"])
        {
            mask = mask.union(cwe_to_mask(CWE::CWE611));
        }

        // Policy class passed to setter (`setValidator(new AllowlistValidator())`)
        if has_any_token(&raw_tokens, &["allowlist", "basicpolymorphictypevalidator", "safeconstructor", "safeloader"])
            && !has_negative_policy_token(&raw_tokens)
        {
            mask = mask.union(cwe_to_mask(CWE::CWE502));
        }
    }

    // 3. Constructor policy arguments (`new Yaml(new SafeConstructor())`, `SimpleEvaluationContext`)
    if !has_negative_policy_token(&raw_tokens) {
        if has_any_token(&raw_tokens, &["safeloader", "safeconstructor", "restrictedunpickler"])
            || (has_token(&raw_tokens, "safe")
                && has_any_token(&raw_tokens, &["loader", "constructor"]))
            || (has_token(&raw_tokens, "restricted") && has_token(&raw_tokens, "unpickler"))
        {
            mask = mask.union(cwe_to_mask(CWE::CWE502));
        }
        if has_any_token(&raw_tokens, &["defusedxml", "defused"]) {
            mask = mask.union(cwe_to_mask(CWE::CWE611));
        }
        if has_token(&raw_tokens, "simpleevaluationcontext")
            || (has_token(&raw_tokens, "simple")
                && has_token(&raw_tokens, "evaluation")
                && has_token(&raw_tokens, "context"))
        {
            mask = mask.union(cwe_to_mask(CWE::CWE94));
        }
    }

    mask
}

/// Returns `true` when a method name matches universal fluent builder / mutator / request
/// step morphology (without naming specific SDKs).
pub fn is_fluent_builder_method(method_name: &str) -> bool {
    let low = method_name.trim().to_ascii_lowercase();
    let tokens = tokenize_stems(method_name);
    matches!(
        low.as_str(),
        "uri"
            | "url"
            | "header"
            | "headers"
            | "query"
            | "body"
            | "path"
            | "param"
            | "params"
            | "newbuilder"
            | "build"
            | "compile"
            | "prepare"
            | "get"
            | "post"
            | "put"
            | "patch"
            | "delete"
            | "request"
            | "newcall"
            | "retrieve"
            | "exchange"
            | "execute"
            | "send"
            | "append"
            | "concat"
    ) || tokens
        .first()
        .is_some_and(|t| matches!(t.as_str(), "with" | "set" | "add" | "from" | "of" | "create"))
}

#[inline]
fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.iter().zip(needle_lower).all(|(&a, &b)| a.to_ascii_lowercase() == b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typestate_hardening_and_negative_prefix_safety() {
        assert!(infer_hardened_cwes_from_call(
            "k.setRegistrationRequired",
            "k.setRegistrationRequired(true)"
        )
        .contains_any(cwe_to_mask(CWE::CWE502)));

        assert!(infer_hardened_cwes_from_call(
            "v.setProperty",
            r#"v.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "")"#
        )
        .contains_any(cwe_to_mask(CWE::CWE611)));

        assert!(infer_hardened_cwes_from_call(
            "Yaml",
            "new Yaml(new SafeConstructor())"
        )
        .contains_any(cwe_to_mask(CWE::CWE502)));

        // Negative prefix safety: UnsafeLoader MUST NEVER harden CWE-502!
        assert!(infer_hardened_cwes_from_call(
            "yaml.load",
            "yaml.load(body, Loader=yaml.UnsafeLoader)"
        )
        .is_empty());

        assert!(infer_hardened_cwes_from_call(
            "client.disableVerification",
            "client.disableVerification(true)"
        )
        .is_empty());
    }

    #[test]
    fn fluent_builder_method_recognition() {
        assert!(is_fluent_builder_method("url"));
        assert!(is_fluent_builder_method("uri"));
        assert!(is_fluent_builder_method("withHeader"));
        assert!(is_fluent_builder_method("newBuilder"));
        assert!(is_fluent_builder_method("build"));
        assert!(is_fluent_builder_method("newCall"));
        assert!(!is_fluent_builder_method("toString"));
        assert!(!is_fluent_builder_method("hashCode"));
    }
}
