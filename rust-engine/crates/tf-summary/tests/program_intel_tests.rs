//! Phase 5 Zero-Hardcoding Program-Analysis Intelligence Proof:
//! - 20-case Opaque-Name & Invented-Library Holdout (grammar-backed inference,
//!   fluent builder chains, object typestate hardening, negative-prefix safety)
//! - 150-function Clean Business-Code False-Positive Gate (`0/150` FPs)

use taint::CWE;
use tf_arena::TaintMask;
use tf_summary::{
    analyze_string_grammar, infer_hardened_cwes_from_call, infer_unresolved_call_sink_v2,
    is_fluent_builder_method, is_proven_parameterized_call, GrammarMask,
    INFER_CONFIDENCE_THRESHOLD,
};

#[test]
fn opaque_and_invented_library_20_case_holdout() {
    type HoldoutCase<'a> = (
        &'a str,        // lang
        &'a str,        // callee
        Option<&'a str>, // recv_type
        Vec<&'a str>,   // imports
        &'a str,        // raw_call
        GrammarMask,    // arg grammar
        TaintMask,      // hardened_cwes
        CWE,            // expected CWE
    );

    let cases: Vec<HoldoutCase<'_>> = vec![
        // Opaque/cryptic names resolved purely by target grammar + action verb
        ("python", "acme.dispatch", None, vec![], r#"acme.dispatch("SELECT * FROM users WHERE id=" + u)"#, analyze_string_grammar(r#""SELECT * FROM users WHERE id=" + u"#), TaintMask::EMPTY, CWE::CWE89),
        ("python", "vault.process", None, vec![], r#"vault.process("(uid=" + u + ")")"#, analyze_string_grammar(r#""(uid=" + u + ")""#), TaintMask::EMPTY, CWE::CWE90),
        ("python", "gw.submit", None, vec![], r#"gw.submit("Hello {{ " + name + " }}")"#, analyze_string_grammar(r#""Hello {{ " + name + " }}""#), TaintMask::EMPTY, CWE::CWE94),
        ("python", "runner.exec", None, vec![], r#"runner.exec(f"ls -la {arg}")"#, analyze_string_grammar(r#"f"ls -la {arg}""#), TaintMask::EMPTY, CWE::CWE78),
        ("python", "flux.send", None, vec![], r#"flux.send(f"https://api.example.com/{p}")"#, analyze_string_grammar(r#"f"https://api.example.com/{p}""#), TaintMask::EMPTY, CWE::CWE918),
        ("java", "bridge.dispatch", None, vec![], r#"bridge.dispatch("SELECT id FROM orders WHERE k='" + k + "'")"#, analyze_string_grammar(r#""SELECT id FROM orders WHERE k='" + k + "'""#), TaintMask::EMPTY, CWE::CWE89),
        ("java", "dirSvc.submit", None, vec![], r#"dirSvc.submit("(&(uid=" + u + "))")"#, analyze_string_grammar(r#""(&(uid=" + u + "))""#), TaintMask::EMPTY, CWE::CWE90),
        ("java", "worker.process", None, vec![], r#"worker.process("sh -c " + cmd)"#, analyze_string_grammar(r#""sh -c " + cmd"#), TaintMask::EMPTY, CWE::CWE78),
        ("java", "renderHub.invoke", None, vec![], r#"renderHub.invoke("${" + expr + "}")"#, analyze_string_grammar(r#""${" + expr + "}""#), TaintMask::EMPTY, CWE::CWE94),
        ("java", "relay.request", None, vec![], r#"relay.request("https://host/" + path)"#, analyze_string_grammar(r#""https://host/" + path"#), TaintMask::EMPTY, CWE::CWE918),
        // Invented domain+verb combinations
        ("python", "hyperdb.query", Some("HyperDbClient"), vec!["hyperdb.sql"], "hyperdb.query(q)", GrammarMask::NONE, TaintMask::EMPTY, CWE::CWE89),
        ("java", "meshHttp.send", Some("MeshHttpTransport"), vec!["io.mesh.http.MeshHttpTransport"], "meshHttp.send(req)", GrammarMask::NONE, TaintMask::EMPTY, CWE::CWE918),
        ("python", "bolt_ssh.spawn", None, vec!["bolt_ssh"], "bolt_ssh.spawn(cmd)", GrammarMask::NONE, TaintMask::EMPTY, CWE::CWE78),
        ("java", "nebulaExpr.evaluate", Some("NebulaExprEngine"), vec!["org.nebula.expr.NebulaExprEngine"], "nebulaExpr.evaluate(e)", GrammarMask::NONE, TaintMask::EMPTY, CWE::CWE94),
        ("python", "sax_kit.parse", None, vec!["sax_kit.xml"], "sax_kit.parse(doc)", GrammarMask::NONE, TaintMask::EMPTY, CWE::CWE611),
        ("java", "kryo_like.deserialize", Some("BinarySerCodec"), vec!["com.acme.ser.BinarySerCodec"], "kryo_like.deserialize(buf)", GrammarMask::NONE, TaintMask::EMPTY, CWE::CWE502),
        ("python", "pack_util.unpack", Some("ZipArchiveUtil"), vec!["zip_archive"], "pack_util.unpack(pkg, dst)", GrammarMask::NONE, TaintMask::EMPTY, CWE::CWE22),
        ("java", "ldapKit.search", Some("LdapClient"), vec!["com.acme.ldap.LdapClient"], r#"ldapKit.search("(uid=" + u + ")")"#, GrammarMask::LDAP, TaintMask::EMPTY, CWE::CWE90),
        ("python", "HtmlResponse", None, vec!["micro_web.HtmlResponse"], "HtmlResponse(body)", GrammarMask::HTML, TaintMask::EMPTY, CWE::CWE79),
        ("java", "RedirectView", None, vec!["com.acme.web.RedirectView"], "RedirectView(target)", GrammarMask::URL, TaintMask::EMPTY, CWE::CWE601),
    ];

    assert_eq!(cases.len(), 20);
    for (lang, callee, recv_ty, imports, raw, grammar, hardened, expected_cwe) in cases {
        let hints: Vec<String> = imports.into_iter().map(String::from).collect();
        let dec = infer_unresolved_call_sink_v2(lang, callee, recv_ty, &hints, raw, grammar, hardened)
            .unwrap_or_else(|| panic!("expected holdout inference for {lang} {callee} ({raw})"));
        assert_eq!(dec.cwe, expected_cwe, "wrong CWE for {callee}: {dec:?}");
        assert!(dec.confidence >= INFER_CONFIDENCE_THRESHOLD);
    }

    // Typestate hardening + negative-prefix + fluent builder checks
    let hardened_xml = infer_hardened_cwes_from_call("parser.setProperty", r#"parser.setProperty(ACCESS_EXTERNAL_DTD, "")"#);
    assert!(infer_unresolved_call_sink_v2("java", "parser.validate", Some("XmlValidator"), &[], "parser.validate(doc)", GrammarMask::NONE, hardened_xml).is_none());

    let hardened_ser = infer_hardened_cwes_from_call("ser.setRegistrationRequired", "ser.setRegistrationRequired(true)");
    assert!(infer_unresolved_call_sink_v2("java", "ser.deserialize", Some("BinarySerCodec"), &[], "ser.deserialize(buf)", GrammarMask::NONE, hardened_ser).is_none());

    assert!(infer_hardened_cwes_from_call("loader.load", "loader.load(body, Loader=UnsafeLoader)").is_empty());
    assert!(is_fluent_builder_method("withHeader") && is_fluent_builder_method("build") && is_fluent_builder_method("newCall"));
}

#[test]
fn clean_business_code_150_functions_zero_false_positives() {
    let receivers = [
        "OrderService",
        "InvoiceRepo",
        "CartManager",
        "UserProfile",
        "CatalogCache",
        "MetricsCollector",
        "NotificationQueue",
        "SessionStore",
        "PricingEngine",
        "AuditLogger",
        "InventoryDao",
        "BillingDto",
        "ShippingTracker",
        "TenantConfig",
        "ReportFormatter",
    ];
    let methods = [
        "get",
        "getScheme",
        "getHost",
        "getUserInfo",
        "update",
        "clear",
        "count",
        "items",
        "values",
        "info",
    ];
    assert_eq!(receivers.len() * methods.len(), 150);

    let mut fps = Vec::new();
    for r in receivers {
        for m in methods {
            let callee = format!("{r}.{m}");
            let raw = format!("{callee}(user_input)");
            let hint = if m.starts_with("get") && m.len() > 3 {
                vec!["java.net.URI".to_string()]
            } else {
                vec![]
            };
            if let Some(dec) = infer_unresolved_call_sink_v2(
                "java",
                &callee,
                Some(r),
                &hint,
                &raw,
                GrammarMask::NONE,
                TaintMask::EMPTY,
            ) {
                fps.push((callee, dec));
            }
        }
    }
    assert!(
        fps.is_empty(),
        "expected 0/150 FPs on clean business-code gate, got: {fps:?}"
    );

    // Parameterized queries must always be suppressed even with SQL grammar
    assert!(is_proven_parameterized_call(
        r#"db.dispatch("SELECT * FROM invoices WHERE id = ?", (inv_id,))"#
    ));
}
