//! Permanent regression & precision tests for the pure-Rust zero-LLM `tf-infer` engine.
//!
//! Uses 20 completely invented third-party library APIs (never seen in any benchmark)
//! plus 100 clean ordinary business-logic calls asserting `0/100` false positives.

use taint::CWE;
use tf_summary::{
    export_inferred_decisions_yaml, extract_import_hints, infer_unresolved_call_sink,
    looks_parameterized_literal_first_arg, tokenize_stems, INFER_CONFIDENCE_THRESHOLD,
};

#[test]
fn tokenize_stems_handles_camel_snake_and_acronyms() {
    assert_eq!(tokenize_stems("rawQuery_v2"), vec!["raw", "query", "v2"]);
    assert_eq!(
        tokenize_stems("HTMLResponseBuilder.sendHeader"),
        vec!["html", "response", "builder", "send", "header"]
    );
}

#[test]
fn parameterized_literal_first_arg_distinguishes_safe_from_concat() {
    assert!(looks_parameterized_literal_first_arg(
        r#"db.execute("SELECT * FROM items WHERE sku = ?", (sku,))"#
    ));
    assert!(looks_parameterized_literal_first_arg(
        r#"pg.query("SELECT id FROM t WHERE id = $1", [user_id])"#
    ));
    assert!(looks_parameterized_literal_first_arg(
        r#"ctx.search("(uid={0})", args)"#
    ));
    assert!(!looks_parameterized_literal_first_arg(
        r#"db.execute("SELECT * FROM items WHERE sku = '" + sku + "'")"#
    ));
    assert!(!looks_parameterized_literal_first_arg(
        r#"db.execute(f"SELECT * FROM items WHERE sku = '{sku}'")"#
    ));
    assert!(!looks_parameterized_literal_first_arg(
        r#"db.execute("SELECT * FROM items WHERE sku = '%s'" % sku)"#
    ));
    assert!(!looks_parameterized_literal_first_arg(
        r#"db.execute("SELECT * FROM items WHERE sku = '{}'".format(sku))"#
    ));
}

#[test]
fn infers_20_completely_invented_library_sinks() {
    type InferCase<'a> = (&'a str, &'a str, Option<&'a str>, Vec<&'a str>, &'a str, CWE);
    // (language, callee, recv_type, imports, raw_call, expected_cwe)
    let cases: Vec<InferCase<'_>> = vec![
        (
            "python",
            "novadb.raw_query",
            None,
            vec!["novadb.sql"],
            r#"novadb.raw_query("SELECT * FROM x WHERE id=" + uid)"#,
            CWE::CWE89,
        ),
        (
            "python",
            "qclient.execute",
            Some("PostgresAdapter"),
            vec!["qclient.pg"],
            r#"qclient.execute(f"DELETE FROM orders WHERE k={k}")"#,
            CWE::CWE89,
        ),
        (
            "java",
            "jdbcRunner.query",
            Some("CustomJdbcClient"),
            vec!["com.acme.jdbc.CustomJdbcClient"],
            r#"jdbcRunner.query("SELECT id FROM u WHERE name='" + name + "'")"#,
            CWE::CWE89,
        ),
        (
            "python",
            "fetch_client.get",
            Some("AsyncHttpTransport"),
            vec!["zephyr_http"],
            "fetch_client.get(target_url)",
            CWE::CWE918,
        ),
        (
            "java",
            "webClient.send",
            Some("VertexHttpClient"),
            vec!["io.vertex.http.VertexHttpClient"],
            "webClient.send(url)",
            CWE::CWE918,
        ),
        (
            "python",
            "remote_shell.exec",
            None,
            vec!["kronos_ssh"],
            "remote_shell.exec(cmd)",
            CWE::CWE78,
        ),
        (
            "java",
            "procRunner.spawn",
            Some("ShellExecutor"),
            vec!["net.tools.ShellExecutor"],
            "procRunner.spawn(args)",
            CWE::CWE78,
        ),
        (
            "python",
            "tmpl_engine.render",
            Some("NanoTemplate"),
            vec!["nano_tmpl"],
            "tmpl_engine.render(tpl_str)",
            CWE::CWE94,
        ),
        (
            "java",
            "exprEngine.evaluate",
            Some("CustomScriptEngine"),
            vec!["org.acme.script.CustomScriptEngine"],
            "exprEngine.evaluate(scriptText)",
            CWE::CWE94,
        ),
        (
            "python",
            "xml_reader.fromstring",
            None,
            vec!["fastxml.etree"],
            "xml_reader.fromstring(payload)",
            CWE::CWE611,
        ),
        (
            "java",
            "schemaValidator.validate",
            Some("XmlSchemaValidator"),
            vec!["org.xml.validator.XmlSchemaValidator"],
            "schemaValidator.validate(doc)",
            CWE::CWE611,
        ),
        (
            "python",
            "ckpt_loader.load",
            Some("TensorCheckpointLoader"),
            vec!["tensor_checkpoint"],
            "ckpt_loader.load(stream)",
            CWE::CWE502,
        ),
        (
            "java",
            "codec.deserialize",
            Some("BinaryCodec"),
            vec!["io.acme.ser.BinaryCodec"],
            "codec.deserialize(rawBytes)",
            CWE::CWE502,
        ),
        (
            "python",
            "archive_util.unpack",
            None,
            vec!["tar_archive"],
            "archive_util.unpack(pkg, dest)",
            CWE::CWE22,
        ),
        (
            "java",
            "fileUtils.move",
            Some("ArchiveFileUtils"),
            vec!["org.acme.ArchiveFileUtils"],
            "fileUtils.move(src, dst)",
            CWE::CWE22,
        ),
        (
            "java",
            "ldapDir.search",
            Some("LdapContext"),
            vec!["javax.naming.ldap.LdapContext"],
            r#"ldapDir.search("ou=people", "(uid=" + u + ")")"#,
            CWE::CWE90,
        ),
        (
            "python",
            "RedirectResponse",
            None,
            vec!["star_web.responses.RedirectResponse"],
            "RedirectResponse(next_url)",
            CWE::CWE601,
        ),
        (
            "python",
            "HtmlResponse",
            None,
            vec!["star_web.responses.HtmlResponse"],
            "HtmlResponse(body)",
            CWE::CWE79,
        ),
        (
            "java",
            "responseEntity.header",
            Some("ResponseEntity"),
            vec!["org.spring.http.ResponseEntity"],
            r#"responseEntity.header("X-User", raw)"#,
            CWE::CWE113,
        ),
        (
            "python",
            "custom_ser.loads",
            None,
            vec!["wire_pickle"],
            "custom_ser.loads(data)",
            CWE::CWE502,
        ),
    ];

    assert_eq!(cases.len(), 20);
    for (lang, callee, recv_ty, imports, raw, expected_cwe) in cases {
        let hints: Vec<String> = imports.into_iter().map(String::from).collect();
        let dec = infer_unresolved_call_sink(lang, callee, recv_ty, &hints, raw)
            .unwrap_or_else(|| panic!("expected inference for {lang} {callee} ({raw})"));
        assert_eq!(dec.cwe, expected_cwe, "wrong CWE for {callee}: {dec:?}");
        assert!(dec.confidence >= INFER_CONFIDENCE_THRESHOLD);
    }
}

#[test]
fn safe_configs_and_parameterized_calls_are_suppressed() {
    let hints = vec!["novadb.sql".to_string(), "tensor_checkpoint".to_string(), "fastxml".to_string()];
    assert!(infer_unresolved_call_sink(
        "python",
        "novadb.execute",
        None,
        &hints,
        r#"novadb.execute("SELECT id FROM u WHERE email = ?", (email,))"#
    )
    .is_none());
    assert!(infer_unresolved_call_sink(
        "python",
        "ckpt_loader.load",
        Some("TensorCheckpointLoader"),
        &hints,
        "ckpt_loader.load(path, weights_only=True)"
    )
    .is_none());
    assert!(infer_unresolved_call_sink(
        "python",
        "xml_reader.fromstring",
        None,
        &hints,
        "xml_reader.fromstring(data, resolve_entities=False)"
    )
    .is_none());
    assert!(infer_unresolved_call_sink(
        "python",
        "defusedxml.ElementTree.fromstring",
        None,
        &hints,
        "defusedxml.ElementTree.fromstring(data)"
    )
    .is_none());
    assert!(infer_unresolved_call_sink(
        "python",
        "custom_yaml.load",
        None,
        &hints,
        "custom_yaml.load(text, Loader=SafeLoader)"
    )
    .is_none());
}

#[test]
fn zero_false_positives_on_100_clean_ordinary_business_methods() {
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
    ];
    let methods = [
        "get",
        "load",
        "update",
        "clear",
        "count",
        "items",
        "keys",
        "values",
        "info",
        "tostring",
    ];
    let mut tested = 0usize;
    let mut fps = Vec::new();
    for r in receivers {
        for m in methods {
            tested += 1;
            let callee = format!("{r}.{m}");
            let raw = format!("{callee}(item_id)");
            if let Some(dec) = infer_unresolved_call_sink("python", &callee, Some(r), &[], &raw) {
                fps.push((callee, dec));
            }
        }
    }
    assert_eq!(tested, 100);
    assert!(fps.is_empty(), "expected 0/100 FPs on ordinary business code, got: {fps:?}");
}

#[test]
fn export_inferred_decisions_produces_valid_yaml_pack() {
    let dec = infer_unresolved_call_sink(
        "python",
        "novadb.raw_query",
        None,
        &["novadb.sql".to_string()],
        r#"novadb.raw_query(f"SELECT * FROM t WHERE a={a}")"#,
    )
    .expect("inferred decision");
    let yaml = export_inferred_decisions_yaml(&[dec], "test-inferred");
    assert!(yaml.contains("pack: test-inferred"));
    assert!(yaml.contains("callee: \"novadb.raw_query\""));
    assert!(yaml.contains("cwe: \"CWE-89\""));
    assert!(yaml.contains("trust: \"Inferred\""));
}

#[test]
fn extract_import_hints_parses_python_and_java() {
    let py = "import os\nfrom aiohttp import ClientSession as CS\nfrom foo.bar import baz";
    let py_hints = extract_import_hints(py, "python");
    assert!(py_hints.contains(&"aiohttp.ClientSession".to_string()));
    assert!(py_hints.contains(&"foo.bar.baz".to_string()));

    let java = "import java.util.List;\nimport static org.acme.Helper.run;\n";
    let java_hints = extract_import_hints(java, "java");
    assert!(java_hints.contains(&"java.util.List".to_string()));
    assert!(java_hints.contains(&"org.acme.Helper.run".to_string()));
}
