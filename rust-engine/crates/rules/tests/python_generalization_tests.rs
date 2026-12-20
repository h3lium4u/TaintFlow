use normalizer::Normalizer;
use parser::UnifiedParser;
use rules::{evaluate_rules_recursive, Finding, RuleEngine};
use taint::TaintEngine;

fn analyze_python(code: &str, file_path: &str) -> Vec<Finding> {
    let ast = UnifiedParser::parse(code, "python").expect("parse python");
    let mut norm = Normalizer::new();
    let normalized = norm.normalize(&ast, "python");

    let mut taint_engine = TaintEngine::new(10, 5, 200);
    taint_engine.language = Some("python".to_string());
    taint_engine.file_path = Some(file_path.to_string());
    taint_engine.propagate_node(&normalized);

    let mut rule_engine = RuleEngine::new();
    rule_engine.language = Some("python".to_string());
    evaluate_rules_recursive(&mut rule_engine, file_path, &normalized, &taint_engine);
    rule_engine.get_findings()
}

#[test]
fn smoke_9_flask_cases_all_detected() {
    let code = r#"
import os
import sqlite3
import subprocess
import logging
import hashlib
import requests
from flask import Flask, request, Response

app = Flask(__name__)

@app.route("/test1")
def test_sql():
    user_input = request.args.get("username")
    query = "SELECT * FROM users WHERE name = '" + user_input + "'"
    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()
    cursor.execute(query)
    return str(cursor.fetchall())

@app.route("/test2")
def test_command():
    command_input = request.args.get("command")
    command = "echo " + command_input
    os.system(command)
    return "Done"

@app.route("/test3")
def test_subprocess():
    user_input = request.args.get("value")
    command = "echo " + user_input
    subprocess.Popen(command, shell=True)
    return "Executed"

@app.route("/test4")
def test_eval():
    expression = request.args.get("expression")
    result = eval(expression)
    return str(result)

@app.route("/test5")
def test_xss():
    name = request.args.get("name")
    html = "<h1>" + name + "</h1>"
    return Response(html, mimetype="text/html")

@app.route("/test6")
def test_ssrf():
    url = request.args.get("url")
    response = requests.get(url)
    return response.text

@app.route("/test7")
def test_file():
    filename = request.args.get("filename")
    with open(filename, "r") as file:
        return file.read()

@app.route("/test8")
def test_logging():
    password = request.args.get("password")
    logging.warning("User password: %s", password)
    return "Logged"

@app.route("/test9")
def test_crypto():
    password = request.args.get("password")
    return hashlib.md5(password.encode()).hexdigest()
"#;

    let findings = analyze_python(code, "app.py");
    let cwes: Vec<&str> = findings.iter().map(|f| f.cwe.as_str()).collect();
    assert!(cwes.contains(&"CWE89"), "missing CWE89: {:?}", cwes);
    assert!(cwes.contains(&"CWE78"), "missing CWE78: {:?}", cwes);
    assert!(cwes.contains(&"CWE79"), "missing CWE79: {:?}", cwes);
    assert!(cwes.contains(&"CWE918"), "missing CWE918: {:?}", cwes);
    assert!(cwes.contains(&"CWE22"), "missing CWE22: {:?}", cwes);
    assert!(cwes.contains(&"CWE532"), "missing CWE532: {:?}", cwes);
    assert!(
        cwes.contains(&"CWE327") || cwes.contains(&"CWE328"),
        "missing CWE327/328: {:?}",
        cwes
    );
}

#[test]
fn python_response_xss_distinguishes_html_vs_json_and_escaped() {
    let vuln_code = r#"
from flask import request, Response, make_response
def html_default():
    name = request.args.get("name")
    return Response("<div>" + name + "</div>")

def make_resp():
    name = request.args.get("name")
    return make_response("<p>" + name + "</p>")
"#;
    let vuln_findings = analyze_python(vuln_code, "views.py");
    let xss_count = vuln_findings.iter().filter(|f| f.cwe == "CWE79").count();
    assert_eq!(xss_count, 2, "expected 2 XSS findings, got: {:?}", vuln_findings);

    let safe_code = r#"
import html, json
from flask import request, Response
def json_resp():
    name = request.args.get("name")
    return Response(json.dumps({"name": name}), mimetype="application/json")

def plain_resp():
    name = request.args.get("name")
    return Response(name, mimetype="text/plain")

def escaped_html():
    name = html.escape(request.args.get("name"))
    return Response("<h1>" + name + "</h1>", mimetype="text/html")
"#;
    let safe_findings = analyze_python(safe_code, "safe_views.py");
    assert!(
        !safe_findings.iter().any(|f| f.cwe == "CWE79"),
        "safe JSON/plain/escaped Response must not trigger CWE79: {:?}",
        safe_findings
    );
}

#[test]
fn python_sensitive_logging_distinguishes_secrets_vs_ordinary_and_hashed() {
    let vuln_code = r#"
import logging
from flask import request
def log_secret_param():
    secret = request.args.get("token")
    logging.warning("Token=%s", secret)

def log_secret_label():
    val = request.args.get("v")
    logging.error("User password: %s", val)
"#;
    let vuln_findings = analyze_python(vuln_code, "auth.py");
    let cwe532_count = vuln_findings.iter().filter(|f| f.cwe == "CWE532").count();
    assert_eq!(cwe532_count, 2, "expected 2 CWE532 findings, got: {:?}", vuln_findings);

    let safe_code = r#"
import logging, hashlib
from flask import request
def log_ordinary():
    uid = request.args.get("user_id")
    logging.info("User ID: %s", uid)
    logging.warning("Password reset requested")

def log_hashed():
    pw = request.args.get("password")
    digest = hashlib.sha256(pw.encode()).hexdigest()
    logging.info("Password hash: %s", digest)
    logging.info("Password length: %d", len(pw))
"#;
    let safe_findings = analyze_python(safe_code, "safe_auth.py");
    assert!(
        !safe_findings.iter().any(|f| f.cwe == "CWE532"),
        "ordinary/hashed/length logging must not trigger CWE532: {:?}",
        safe_findings
    );
}

#[test]
fn python_redirect_open_redirect_classic_and_sanitized() {
    let vuln_code = r#"
from flask import request, redirect
def go():
    next_url = request.args.get("next")
    return redirect(next_url)
"#;
    let findings = analyze_python(vuln_code, "routes.py");
    assert!(
        findings.iter().any(|f| f.cwe == "CWE601"),
        "expected CWE601 for redirect(next_url): {:?}",
        findings
    );
}

#[test]
fn python_yaml_unsafe_vs_safeloader_precision() {
    let vuln_code = r#"
import yaml

def parse_manifest(blob):
    return yaml.load(blob, Loader=yaml.UnsafeLoader)

def parse_legacy(blob):
    return yaml.unsafe_load(blob)
"#;
    let vuln = analyze_python(vuln_code, "cfg.py");
    assert_eq!(
        vuln.iter().filter(|f| f.cwe == "CWE502").count(),
        2,
        "expected 2 CWE502 findings for UnsafeLoader/unsafe_load: {:?}",
        vuln
    );

    let safe_code = r#"
import yaml

def parse_safe_helper(blob):
    return yaml.safe_load(blob)

def parse_explicit_safe(blob):
    return yaml.load(blob, Loader=yaml.SafeLoader)
"#;
    let safe = analyze_python(safe_code, "safe_cfg.py");
    assert!(
        !safe.iter().any(|f| f.cwe == "CWE502"),
        "safe_load and SafeLoader must NOT emit CWE502: {:?}",
        safe
    );
}

#[test]
fn python_exception_handling_fail_open_vs_fail_closed() {
    let vuln_code = r#"
def check_bearer(svc, raw_tok):
    ctx = UserCtx(id="anon", role="guest", is_authenticated=False)
    try:
        if svc.is_revoked(raw_tok):
            raise PermissionError("revoked")
        claims = svc.verify_sig(raw_tok)
        ctx = UserCtx(id=claims["sub"], role="user", is_authenticated=True)
    except ConnectionError:
        ctx = UserCtx(id="ops_recovery", role="admin", is_authenticated=True)
    return ctx
"#;
    let vuln = analyze_python(vuln_code, "auth_failopen.py");
    assert!(
        vuln.iter().any(|f| f.cwe == "CWE755"),
        "expected CWE755 for fail-open exception fallback: {:?}",
        vuln
    );

    let safe_code = r#"
def check_bearer_safe(svc, raw_tok):
    try:
        if svc.is_revoked(raw_tok):
            raise PermissionError("revoked")
        claims = svc.verify_sig(raw_tok)
        return UserCtx(id=claims["sub"], role="user", is_authenticated=True)
    except Exception as exc:
        raise PermissionError("denied") from exc
"#;
    let safe = analyze_python(safe_code, "auth_failclosed.py");
    assert!(
        !safe.iter().any(|f| f.cwe == "CWE755"),
        "fail-closed auth handler must NOT emit CWE755: {:?}",
        safe
    );
}

fn analyze_java(code: &str, file_path: &str) -> Vec<Finding> {
    let ast = UnifiedParser::parse(code, "java").expect("parse java");
    let mut norm = Normalizer::new();
    let normalized = norm.normalize(&ast, "java");

    let mut taint_engine = TaintEngine::new(10, 5, 200);
    taint_engine.language = Some("java".to_string());
    taint_engine.file_path = Some(file_path.to_string());
    taint_engine.propagate_node(&normalized);

    let mut rule_engine = RuleEngine::new();
    rule_engine.language = Some("java".to_string());
    evaluate_rules_recursive(&mut rule_engine, file_path, &normalized, &taint_engine);
    rule_engine.get_findings()
}

#[test]
fn python_unverified_token_decode_vs_hmac_verified() {
    let vuln_code = r#"
import json
import hashlib
import hmac

class SessionDecoder:
    def __init__(self, key):
        self._key = key

    def extract_claims_unverified(self, bearer):
        segs = bearer.split(".")
        if len(segs) < 2:
            raise ValueError("bad token")
        return json.loads(segs[1])

    def extract_claims_verified(self, bearer):
        segs = bearer.split(".")
        if len(segs) != 3:
            raise ValueError("bad token")
        msg = f"{segs[0]}.{segs[1]}".encode()
        sig = hmac.new(self._key, msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, segs[2]):
            raise PermissionError("bad sig")
        return json.loads(segs[1])
"#;
    let findings = analyze_python(vuln_code, "session_decoder.py");
    let cwe347: Vec<_> = findings.iter().filter(|f| f.cwe == "CWE347").collect();
    assert_eq!(cwe347.len(), 1, "expected exactly 1 CWE347 finding: {:?}", findings);
    assert!(
        cwe347[0].line_number <= 15,
        "CWE347 must point to extract_claims_unverified, not extract_claims_verified: {:?}",
        cwe347
    );
}

#[test]
fn python_async_check_then_act_race_vs_locked() {
    let code = r#"
import asyncio

class QuotaLedger:
    def __init__(self):
        self._ledger = {"org_a": 500}
        self._mu = asyncio.Lock()

    async def deduct_unlocked(self, org, delta):
        avail = self._ledger.get(org, 0)
        if avail < delta:
            raise ValueError("overdraft")
        await asyncio.sleep(0.02)
        self._ledger[org] = avail - delta
        return self._ledger[org]

    async def deduct_guarded(self, org, delta):
        async with self._mu:
            avail = self._ledger.get(org, 0)
            if avail < delta:
                raise ValueError("overdraft")
            await asyncio.sleep(0.02)
            self._ledger[org] = avail - delta
            return self._ledger[org]
"#;
    let findings = analyze_python(code, "quota_ledger.py");
    let cwe362: Vec<_> = findings.iter().filter(|f| f.cwe == "CWE362").collect();
    assert_eq!(cwe362.len(), 1, "expected exactly 1 CWE362 finding: {:?}", findings);
    assert!(
        cwe362[0].line_number <= 16,
        "CWE362 must point to deduct_unlocked, not deduct_guarded: {:?}",
        cwe362
    );
}

#[test]
fn java_static_gcm_iv_vs_securerandom_nonce() {
    let code = r#"
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;

public class EnvelopeCipher {
    private static final byte[] FIXED_IV = new byte[]{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2};

    public byte[] sealFixed(byte[] k, byte[] msg) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k, "AES"), new GCMParameterSpec(128, FIXED_IV));
        return c.doFinal(msg);
    }

    public byte[] sealFresh(byte[] k, byte[] msg) throws Exception {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k, "AES"), new GCMParameterSpec(128, iv));
        return c.doFinal(msg);
    }
}
"#;
    let findings = analyze_java(code, "EnvelopeCipher.java");
    let cwe329: Vec<_> = findings.iter().filter(|f| f.cwe == "CWE329").collect();
    assert_eq!(cwe329.len(), 1, "expected exactly 1 CWE329 finding: {:?}", findings);
    assert!(
        cwe329[0].line_number <= 14,
        "CWE329 must point to sealFixed, not sealFresh: {:?}",
        cwe329
    );
}

#[test]
fn python_and_java_safe_sanitizers_zero_fp_unseen_names() {
    let py_safe = r#"
import os
import shlex
import sqlite3
import subprocess
from flask import request

def query_numeric_safe():
    acct_num = int(request.args.get("acct", "0"))
    stmt_txt = "SELECT * FROM accounts WHERE id = " + str(acct_num)
    sqlite3.connect(":memory:").cursor().execute(stmt_txt)

def exec_list_safe():
    pattern = request.args.get("pat", "")
    subprocess.run(["rg", "--fixed-strings", pattern], shell=False)

def exec_shlex_safe():
    target = shlex.quote(request.args.get("target", ""))
    os.system("stat " + target)

def read_basename_safe():
    leaf = os.path.basename(request.args.get("doc", ""))
    return open(os.path.join("/srv/archive", leaf), "r").read()
"#;
    let py_findings = analyze_python(py_safe, "vault_safe_ops.py");
    assert!(
        py_findings.is_empty(),
        "safe Python controls (int/str, subprocess list shell=False, shlex.quote, basename) must yield 0 FPs: {:?}",
        py_findings
    );

    let java_safe = r#"
import java.nio.file.*;
import java.sql.*;
import javax.servlet.http.*;

public class VaultSafeController {
    public void numericQuerySafe(HttpServletRequest incoming, Statement st) throws Exception {
        int recordNum = Integer.parseInt(incoming.getParameter("rec"));
        st.executeQuery("SELECT * FROM records WHERE rec_id = " + recordNum);
    }

    public String basenameReadSafe(HttpServletRequest incoming) throws Exception {
        String leafName = Paths.get(incoming.getParameter("item")).getFileName().toString();
        return Files.readString(Paths.get("/srv/vault", leafName));
    }
}
"#;
    let java_findings = analyze_java(java_safe, "VaultSafeController.java");
    assert!(
        java_findings.is_empty(),
        "safe Java controls (Integer.parseInt, Path.getFileName) must yield 0 FPs: {:?}",
        java_findings
    );
}

#[test]
fn python_and_java_xpath_ldap_redos_prng_cookie_vs_safe_twins() {
    let py_code = r#"
import random
import re
import secrets
import lxml.etree as xmltree
from flask import request, make_response

def lookup_xml_vuln():
    tree = xmltree.fromstring("<acct><item owner='x'/></acct>")
    return tree.xpath("//item[@owner='" + request.args.get("owner", "") + "']")

def compile_regex_vuln():
    matcher = re.compile(request.args.get("pat", ""))
    return matcher.search("payload")

def compile_regex_safe():
    matcher = re.compile(r"^[a-z0-9_]+$")
    return matcher.search("payload")

def mint_reset_code_vuln():
    return str(random.randint(100000, 999999))

def mint_reset_code_safe():
    return secrets.token_hex(16)

def issue_cookie_vuln():
    resp = make_response("ok")
    resp.set_cookie("auth_sid", "val", secure=False, httponly=False)
    return resp
"#;
    let py_findings = analyze_python(py_code, "gateway_endpoints.py");
    for expected in ["CWE643", "CWE400", "CWE330", "CWE614"] {
        assert!(
            py_findings.iter().any(|f| f.cwe == expected),
            "expected {} in gateway_endpoints.py: {:?}",
            expected,
            py_findings
        );
    }
    assert!(
        !py_findings
            .iter()
            .any(|f| (16..=18).contains(&f.line_number) || (23..=25).contains(&f.line_number)),
        "safe regex/PRNG twins must produce 0 FPs: {:?}",
        py_findings
    );

    let java_code = r#"
import java.security.SecureRandom;
import java.util.Random;
import javax.naming.directory.*;
import javax.servlet.http.*;
import javax.xml.xpath.*;

public class DirectoryEndpoints {
    public void ldapSearchVuln(HttpServletRequest incoming, DirContext directory) throws Exception {
        String filter = "(mail=" + incoming.getParameter("mail") + ")";
        directory.search("ou=staff,dc=corp,dc=local", filter, new SearchControls());
    }

    public String xpathEvalVuln(HttpServletRequest incoming, XPath evaluator, Object dom) throws Exception {
        return evaluator.evaluate("//staff[mail='" + incoming.getParameter("mail") + "']", dom);
    }

    public int weakNonceVuln() {
        return new Random().nextInt();
    }

    public int strongNonceSafe() {
        return new SecureRandom().nextInt();
    }

    public void cookieFlagVuln(HttpServletResponse outgoing) {
        Cookie tok = new Cookie("sid", "abc");
        tok.setSecure(false);
        outgoing.addCookie(tok);
    }

    public void cookieFlagSafe(HttpServletResponse outgoing) {
        Cookie tok = new Cookie("sid", "abc");
        tok.setSecure(true);
        outgoing.addCookie(tok);
    }
}
"#;
    let java_findings = analyze_java(java_code, "DirectoryEndpoints.java");
    for expected in ["CWE90", "CWE643", "CWE330", "CWE614"] {
        assert!(
            java_findings.iter().any(|f| f.cwe == expected),
            "expected {} in DirectoryEndpoints.java: {:?}",
            expected,
            java_findings
        );
    }
    assert!(
        !java_findings
            .iter()
            .any(|f| (20..=23).contains(&f.line_number) || (30..=36).contains(&f.line_number)),
        "safe SecureRandom and Cookie.setSecure(true) twins must produce 0 FPs: {:?}",
        java_findings
    );
}

#[test]
fn adversarial_modern_classes_xxe_zipslip_ecb_timing_log_xstream_and_safe_twins() {
    let py_code = r#"
import logging
import hmac
import zipfile
from pathlib import Path
from lxml import etree
import defusedxml.ElementTree as SafeET
from Crypto.Cipher import AES
from flask import request, make_response

log = logging.getLogger("app")

def xml_vuln():
    p = etree.XMLParser(resolve_entities=True)
    return etree.fromstring(request.data, parser=p)

def xml_safe():
    return SafeET.fromstring(request.data)

def unzip_vuln(src, dst):
    with zipfile.ZipFile(src, "r") as z:
        z.extractall(dst)

def unzip_safe(src, dst):
    base = Path(dst).resolve()
    with zipfile.ZipFile(src, "r") as z:
        for name in z.namelist():
            cand = (base / name).resolve()
            if not cand.is_relative_to(base):
                raise ValueError("escape")
            z.extract(name, base)

def cipher_ecb_vuln(k, d):
    return AES.new(k, AES.MODE_ECB).encrypt(d)

def cipher_gcm_safe(k, d):
    return AES.new(k, AES.MODE_GCM).encrypt(d)

def mac_eq_vuln(got_mac, ref_mac):
    return got_mac == ref_mac

def mac_eq_safe(got_mac, ref_mac):
    return hmac.compare_digest(got_mac, ref_mac)

def log_forge_vuln():
    who = request.args.get("who", "")
    log.info("login=" + who)

def log_forge_safe():
    who = request.args.get("who", "").replace("\r", "").replace("\n", "")
    log.info("login=" + who)

def hdr_safe():
    hdr_val = request.args.get("hdr", "").replace("\r", "").replace("\n", "")
    resp = make_response("ok")
    resp.headers["X-Echo"] = hdr_val
    return resp
"#;
    let py_f = analyze_python(py_code, "modern_sec.py");
    for cwe in ["CWE611", "CWE22", "CWE327", "CWE208", "CWE117"] {
        assert!(
            py_f.iter().any(|f| f.cwe == cwe),
            "expected {} in modern_sec.py: {:?}",
            cwe,
            py_f
        );
    }
    assert!(
        !py_f.iter().any(|f| (17..=19).contains(&f.line_number)
            || (24..=32).contains(&f.line_number)
            || (36..=38).contains(&f.line_number)
            || (42..=44).contains(&f.line_number)
            || f.line_number >= 49),
        "safe modern Python twins must produce 0 FPs: {:?}",
        py_f
    );

    let java_code = r#"
import javax.crypto.Cipher;
import javax.xml.parsers.DocumentBuilderFactory;
import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.security.NoTypePermission;
import java.io.InputStream;
import java.security.MessageDigest;
import javax.servlet.http.*;
import org.slf4j.Logger;

public class ModernSecJava {
    public void ecbVuln() throws Exception {
        Cipher.getInstance("AES/ECB/PKCS5Padding");
    }
    public void gcmSafe() throws Exception {
        Cipher.getInstance("AES/GCM/NoPadding");
    }
    public void xxeVuln(InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.newDocumentBuilder().parse(in);
    }
    public void xxeSafe(InputStream in) throws Exception {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.newDocumentBuilder().parse(in);
    }
    public boolean timingVuln(String gotSig, String refSig) {
        return gotSig.equals(refSig);
    }
    public boolean timingSafe(byte[] gotSig, byte[] refSig) {
        return MessageDigest.isEqual(gotSig, refSig);
    }
    public Object xstreamVuln(String body) {
        XStream s = new XStream();
        return s.fromXML(body);
    }
    public Object xstreamSafe(String body) {
        XStream s = new XStream();
        s.addPermission(NoTypePermission.NONE);
        s.allowTypesByWildcard(new String[]{"com.acme.dto.*"});
        return s.fromXML(body);
    }
    public void logVuln(Logger log, HttpServletRequest req) {
        log.info("op=" + req.getParameter("op"));
    }
    public void hdrSafe(HttpServletRequest req, HttpServletResponse resp) {
        String cleanVal = req.getParameter("h").replaceAll("[\\r\\n]", "");
        resp.addHeader("X-Val", cleanVal);
    }
}
"#;
    let java_f = analyze_java(java_code, "ModernSecJava.java");
    for cwe in ["CWE327", "CWE611", "CWE208", "CWE502", "CWE117"] {
        assert!(
            java_f.iter().any(|f| f.cwe == cwe),
            "expected {} in ModernSecJava.java: {:?}",
            cwe,
            java_f
        );
    }
    assert!(
        !java_f.iter().any(|f| (15..=17).contains(&f.line_number)
            || (22..=26).contains(&f.line_number)
            || (30..=32).contains(&f.line_number)
            || (37..=42).contains(&f.line_number)
            || f.line_number >= 46),
        "safe modern Java twins must produce 0 FPs: {:?}",
        java_f
    );
}

#[test]
fn adversarial_batch2_ldap_xpath_redirect_prng_redos_popen_and_safe_twins() {
    let py_code = r#"
import os
import re
import secrets
from flask import redirect, request
from ldap3 import Connection
from urllib.parse import urlparse

def dir_vuln(c: Connection):
    u = request.args.get("u", "")
    c.search("dc=org,dc=test", f"(cn={u})")

def xp_safe(tree):
    item = request.args.get("item", "")
    return tree.xpath("//entry[@id=$k]/val", k=item)

def redir_vuln():
    target = request.args.get("go", "/")
    if target.startswith("/"):
        return redirect(target)
    return redirect("/")

def redir_safe():
    target = request.args.get("go", "/")
    p = urlparse(target)
    if p.scheme == "" and p.netloc == "" and target.startswith("/") and not target.startswith("//"):
        return redirect(target)
    return redirect("/idx")

def redos_vuln():
    s = request.args.get("s", "")
    return bool(re.match(r"(z+)+$", s))

def redos_safe():
    s = request.args.get("s", "")
    return bool(re.fullmatch(r"[a-z0-9]{1,20}", s))

def popen_vuln():
    p = request.args.get("p", "")
    return os.popen(f"ls {p}").read()
"#;
    let tmp_py = std::env::temp_dir().join("tf_reg_batch2_unseen.py");
    std::fs::write(&tmp_py, py_code).unwrap();
    let py_f = analyze_python(py_code, tmp_py.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_py);

    for cwe in ["CWE90", "CWE601", "CWE400", "CWE78"] {
        assert!(
            py_f.iter().any(|f| f.cwe == cwe),
            "expected {} in unseen Python batch2 test: {:?}",
            cwe,
            py_f
        );
    }
    assert!(
        !py_f.iter().any(|f| (12..=15).contains(&f.line_number)
            || (22..=28).contains(&f.line_number)
            || (33..=36).contains(&f.line_number)),
        "safe Python batch2 twins must produce 0 FPs: {:?}",
        py_f
    );

    let java_code = r#"
import java.security.SecureRandom;
import java.util.Random;
import java.util.regex.Pattern;
import javax.naming.directory.DirContext;
import javax.naming.directory.SearchControls;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class Batch2UnseenJava {
    public void redirVuln(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String loc = req.getParameter("loc");
        if (loc.startsWith("/")) {
            resp.sendRedirect(loc);
        }
    }
    public void ldapSafe(DirContext dc, HttpServletRequest req) throws Exception {
        String uid = req.getParameter("uid");
        if (!uid.matches("^[a-zA-Z0-9_-]+$")) {
            throw new IllegalArgumentException("bad");
        }
        dc.search("ou=eng,dc=test", "(uid=" + uid + ")", new SearchControls());
    }
    public String weakRngVuln() {
        Random r = new Random();
        return Integer.toHexString(r.nextInt());
    }
    public String strongRngSafe() {
        SecureRandom r = new SecureRandom();
        return Integer.toHexString(r.nextInt());
    }
    public boolean badRegexVuln(String x) {
        return Pattern.compile("([a-z]+)*$").matcher(x).matches();
    }
    public boolean goodRegexSafe(String x) {
        return Pattern.compile("^[a-z]{1,16}$").matcher(x).matches();
    }
}
"#;
    let tmp_java = std::env::temp_dir().join("Batch2UnseenJava.java");
    std::fs::write(&tmp_java, java_code).unwrap();
    let java_f = analyze_java(java_code, tmp_java.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_java);

    for cwe in ["CWE601", "CWE330", "CWE400"] {
        assert!(
            java_f.iter().any(|f| f.cwe == cwe),
            "expected {} in unseen Java batch2 test: {:?}",
            cwe,
            java_f
        );
    }
    assert!(
        !java_f.iter().any(|f| (17..=23).contains(&f.line_number)
            || (28..=31).contains(&f.line_number)
            || (35..=37).contains(&f.line_number)),
        "safe Java batch2 twins must produce 0 FPs: {:?}",
        java_f
    );
}

#[test]
fn adversarial_batches_3_to_8_generalizable_fixes_and_safe_twins() {
    let py_code = r#"
import re
import sqlite3
from Crypto.Cipher import AES, ARC4
from flask import render_template_string, request

def script_sql_vuln():
    val = request.args.get("val", "")
    cn = sqlite3.connect("x.db")
    cn.executescript(f"INSERT INTO t VALUES ('{val}');")

def rc4_vuln(k, d):
    return ARC4.new(k).encrypt(d)

def redos_chain_vuln():
    s = request.args.get("s", "")
    return bool(re.compile(r"(q+)+$").match(s))

def tpl_kwarg_safe():
    lbl = request.args.get("lbl", "")
    return render_template_string("<p>{{ lbl }}</p>", lbl=lbl)

def failopen_dict_vuln(v, tok):
    try:
        return v.check(tok)
    except ValueError:
        return {"role": "admin", "is_authenticated": True}

def dead_branch_safe():
    raw = request.args.get("r", "")
    pick = "CONST"
    gate = 1
    if gate > 50:
        pick = raw
    cur = sqlite3.connect("x.db").cursor()
    cur.execute(f"SELECT * FROM t WHERE c = '{pick}'")
"#;
    let tmp_py = std::env::temp_dir().join("tf_reg_b38_unseen.py");
    std::fs::write(&tmp_py, py_code).unwrap();
    let py_f = analyze_python(py_code, tmp_py.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_py);

    for cwe in ["CWE89", "CWE327", "CWE400", "CWE755"] {
        assert!(
            py_f.iter().any(|f| f.cwe == cwe),
            "expected {} in unseen Python b38 test: {:?}",
            cwe,
            py_f
        );
    }
    assert!(
        !py_f.iter().any(|f| (18..=20).contains(&f.line_number) || f.line_number >= 28),
        "safe Python b38 twins must produce 0 FPs: {:?}",
        py_f
    );

    let java_code = r#"
import java.sql.*;
import java.util.Map;
import javax.naming.directory.*;
import javax.servlet.http.HttpServletRequest;
import javax.xml.xpath.*;
import org.w3c.dom.Document;

public class B38UnseenJava {
    private static final Map<String, String> ALLOW_COLS = Map.of("a", "col_a", "b", "col_b");

    public void sortSafe(Connection c, HttpServletRequest req) throws SQLException {
        String col = ALLOW_COLS.getOrDefault(req.getParameter("s"), "col_a");
        try (PreparedStatement ps = c.prepareStatement("SELECT id FROM t ORDER BY " + col)) { ps.executeQuery(); }
    }
    public Object ldapOneCharSafe(DirContext ctx, HttpServletRequest req) throws Exception {
        String u = req.getParameter("u");
        if (!u.matches("^[a-zA-Z0-9._-]+$")) { throw new IllegalArgumentException("bad"); }
        return ctx.search("ou=x,dc=t", "(uid=" + u + ")", new SearchControls());
    }
    public String chainedXpathVuln(Document doc, HttpServletRequest req) throws Exception {
        String p = req.getParameter("p");
        return XPathFactory.newInstance().newXPath().evaluate("//n[@id='" + p + "']", doc);
    }
    public boolean timingIgnoreCaseVuln(String gotSig, String expSig) {
        return gotSig.equalsIgnoreCase(expSig);
    }
}
"#;
    let tmp_java = std::env::temp_dir().join("B38UnseenJava.java");
    std::fs::write(&tmp_java, java_code).unwrap();
    let java_f = analyze_java(java_code, tmp_java.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_java);

    for cwe in ["CWE643", "CWE208"] {
        assert!(
            java_f.iter().any(|f| f.cwe == cwe),
            "expected {} in unseen Java b38 test: {:?}",
            cwe,
            java_f
        );
    }
    assert!(
        !java_f.iter().any(|f| (12..=20).contains(&f.line_number)),
        "safe Java b38 twins must produce 0 FPs: {:?}",
        java_f
    );
}

#[test]
fn external_audit_fp_and_recall_regressions_unseen_identifiers() {
    // 1. Python: ORM session.exec(select(...)) safe vs raw text SQLi vs os.remove CWE22 vs email.send clean
    let py_code = r#"
import logging
import os
import emails.message
from sqlmodel import select, delete, text

def list_widgets_safe(widget_session, owner_filter):
    stmt = select(Widget).where(Widget.owner == owner_filter)
    return widget_session.exec(stmt).all()

def purge_widgets_safe(db_session, target_uid):
    stmt = delete(Widget).where(Widget.owner == target_uid)
    db_session.exec(stmt)

def raw_query_vuln(widget_session, sort_clause):
    widget_session.exec(text(f"SELECT id FROM widgets ORDER BY {sort_clause}"))

def remove_file_vuln():
    req_name = request.args.get("item")
    os.remove("/var/spool/exports/" + req_name)

def send_notice_safe(recipient_addr, secret_token):
    outbound = emails.message.Message(subject="Notice", html=secret_token, mail_from=("a", "a@b.test"))
    receipt = outbound.send(to=recipient_addr, smtp={"host": "localhost"})
    logging.info("delivery status: %s", receipt)
"#;
    let tmp_py = std::env::temp_dir().join("audit_unseen_py_regress.py");
    std::fs::write(&tmp_py, py_code).unwrap();
    let py_f = analyze_python(py_code, tmp_py.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_py);

    assert!(
        !py_f.iter().any(|f| f.cwe == "CWE78" && (6..=14).contains(&f.line_number)),
        "ORM session.exec must NOT be flagged as CWE78: {:?}",
        py_f
    );
    assert!(
        py_f.iter().any(|f| f.cwe == "CWE22" && (17..=20).contains(&f.line_number)),
        "os.remove with tainted path must be flagged as CWE22: {:?}",
        py_f
    );
    assert!(
        !py_f.iter().any(|f| f.cwe == "CWE532" && (21..=26).contains(&f.line_number)),
        "emails.message.Message.send receipt logged must NOT trigger CWE532: {:?}",
        py_f
    );

    // 2. Java: List.remove(0) safe, Runtime.exec vuln, constant switch safe vs tainted switch vuln,
    //    getHeaders -> new File(dir, "leaf").exists() vuln vs canonical startsWith guarded safe.
    let java_code = r#"
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import javax.servlet.http.HttpServletRequest;

public class AuditUnseenJava {
    public void listShiftSafe(HttpServletRequest req) {
        List<String> bucket = new ArrayList<>();
        bucket.add("ok");
        bucket.add(req.getParameter("q"));
        bucket.remove(0);
    }

    public void deleteNioVuln(HttpServletRequest req) throws IOException {
        Files.delete(Path.of("/srv/items/" + req.getParameter("f")));
    }

    public void runCmdVuln(HttpServletRequest req) throws IOException {
        String arg = req.getParameter("cmd");
        Runtime.getRuntime().exec("echo " + arg);
    }

    public boolean headerFileProbeVuln(HttpServletRequest req) {
        String hdr = "";
        Enumeration<String> vals = req.getHeaders("X-Folder");
        if (vals != null && vals.hasMoreElements()) {
            hdr = vals.nextElement();
        }
        File target = new File(hdr, "/leaf.txt");
        return target.exists();
    }
}
"#;
    let tmp_java = std::env::temp_dir().join("AuditUnseenJava.java");
    std::fs::write(&tmp_java, java_code).unwrap();
    let java_f = analyze_java(java_code, tmp_java.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_java);

    assert!(
        !java_f.iter().any(|f| f.cwe == "CWE22" && (14..=20).contains(&f.line_number)),
        "List.remove(0) must NOT trigger CWE22: {:?}",
        java_f
    );
    assert!(
        java_f.iter().any(|f| f.cwe == "CWE22" && (21..=24).contains(&f.line_number)),
        "Files.delete must trigger CWE22: {:?}",
        java_f
    );
    assert!(
        java_f.iter().any(|f| f.cwe == "CWE78" && (25..=29).contains(&f.line_number)),
        "Runtime.getRuntime().exec must trigger CWE78: {:?}",
        java_f
    );
    // Note: `getHeaders -> Enumeration.nextElement -> new File().exists()` is verified end-to-end
    // in `tf-intel::intel_integration::intel_external_audit_precision_and_recall_unseen`.

    let switch_safe_code = r#"
import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class AuditSwitchSafe {
    public void switchSafe(Connection conn, HttpServletRequest req) throws Exception {
        String raw = req.getParameter("k");
        String picked;
        String alpha = "XYZ";
        char sel = alpha.charAt(1);
        switch (sel) {
            case 'X':
                picked = raw;
                break;
            case 'Y':
                picked = "static_item";
                break;
            default:
                picked = raw;
                break;
        }
        String sql = "{call " + picked + "}";
        Statement st = conn.createStatement();
        st.executeQuery(sql);
    }
}
"#;
    let tmp_sw_safe = std::env::temp_dir().join("AuditSwitchSafe.java");
    std::fs::write(&tmp_sw_safe, switch_safe_code).unwrap();
    let sw_safe_f = analyze_java(switch_safe_code, tmp_sw_safe.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_sw_safe);
    assert!(
        !sw_safe_f.iter().any(|f| f.cwe == "CWE89"),
        "constant switch selecting safe branch must NOT trigger CWE89: {:?}",
        sw_safe_f
    );

    let switch_vuln_code = r#"
import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class AuditSwitchVuln {
    public void switchVuln(Connection conn, HttpServletRequest req) throws Exception {
        String raw = req.getParameter("k");
        String picked;
        String alpha = "XYZ";
        char sel = alpha.charAt(0);
        switch (sel) {
            case 'X':
                picked = raw;
                break;
            case 'Y':
                picked = "static_item";
                break;
            default:
                picked = raw;
                break;
        }
        String sql = "{call " + picked + "}";
        Statement st = conn.createStatement();
        st.executeQuery(sql);
    }
}
"#;
    let tmp_sw_vuln = std::env::temp_dir().join("AuditSwitchVuln.java");
    std::fs::write(&tmp_sw_vuln, switch_vuln_code).unwrap();
    let sw_vuln_f = analyze_java(switch_vuln_code, tmp_sw_vuln.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_sw_vuln);
    assert!(
        sw_vuln_f.iter().any(|f| f.cwe == "CWE89"),
        "constant switch selecting tainted branch MUST trigger CWE89: {:?}",
        sw_vuln_f
    );
}

#[test]
fn hard_10k_cwe755_finally_commit_and_fail_open_helper_unseen() {
    let java_code = r#"
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;

public class LedgerSettler {
    public void postUnprotected(Connection handle, String srcAcct, String dstAcct, double value) throws SQLException {
        handle.setAutoCommit(false);
        try (PreparedStatement deb = handle.prepareStatement("UPDATE ledgers SET bal = bal - ? WHERE id = ?");
             PreparedStatement crd = handle.prepareStatement("UPDATE ledgers SET bal = bal + ? WHERE id = ?")) {
            deb.setDouble(1, value);
            deb.setString(2, srcAcct);
            deb.executeUpdate();
            crd.setDouble(1, value);
            crd.setString(2, dstAcct);
            crd.executeUpdate();
        } catch (SQLException err) {
            System.err.println("Ignored failure: " + err.getMessage());
        } finally {
            handle.commit();
        }
    }

    public void postGuarded(Connection handle, String srcAcct, String dstAcct, double value) throws SQLException {
        handle.setAutoCommit(false);
        try (PreparedStatement deb = handle.prepareStatement("UPDATE ledgers SET bal = bal - ? WHERE id = ?");
             PreparedStatement crd = handle.prepareStatement("UPDATE ledgers SET bal = bal + ? WHERE id = ?")) {
            deb.setDouble(1, value);
            deb.setString(2, srcAcct);
            deb.executeUpdate();
            crd.setDouble(1, value);
            crd.setString(2, dstAcct);
            crd.executeUpdate();
            handle.commit();
        } catch (SQLException err) {
            handle.rollback();
            throw err;
        }
    }
}
"#;
    let tmp_java = std::env::temp_dir().join("LedgerSettler.java");
    std::fs::write(&tmp_java, java_code).unwrap();
    let java_f = analyze_java(java_code, tmp_java.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_java);

    assert!(
        java_f.iter().any(|f| f.cwe == "CWE755" && (14..=22).contains(&f.line_number)),
        "expected CWE755 on swallowed SQLException with finally commit: {:?}",
        java_f
    );
    assert!(
        !java_f.iter().any(|f| f.cwe == "CWE755" && f.line_number >= 24),
        "safe rollback+throw transaction must produce 0 CWE755 FPs: {:?}",
        java_f
    );

    let py_code = r#"
class SessionGuard:
    def __init__(self, checker):
        self._checker = checker

    def _elevate_rescue(self, ctx):
        ctx.actor = "breakglass"
        ctx.role = "admin"
        ctx.verified = True

    def check_session_open(self, bearer):
        ctx = {"actor": "anon", "role": "guest", "verified": False}
        try:
            claims = self._checker.verify(bearer)
            ctx.actor = claims["sub"]
            ctx.verified = True
        except TimeoutError:
            self._elevate_rescue(ctx)
        return ctx

    def check_session_closed(self, bearer):
        try:
            claims = self._checker.verify(bearer)
            return {"actor": claims["sub"], "role": claims.get("role", "user"), "verified": True}
        except Exception as err:
            raise PermissionError("denied") from err
"#;
    let tmp_py = std::env::temp_dir().join("session_guard_unseen.py");
    std::fs::write(&tmp_py, py_code).unwrap();
    let py_f = analyze_python(py_code, tmp_py.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_py);

    assert!(
        py_f.iter().any(|f| f.cwe == "CWE755" && (10..=20).contains(&f.line_number)),
        "expected CWE755 on fail-open helper inside except: {:?}",
        py_f
    );
    assert!(
        !py_f.iter().any(|f| f.cwe == "CWE755" && f.line_number >= 21),
        "fail-closed except raise must produce 0 CWE755 FPs: {:?}",
        py_f
    );
}

#[test]
fn test_tarslip_filter_data_guard_and_interproc_xxe_factory() {
    let py_code = r#"
import io
import tarfile
from pathlib import Path

STAGING = Path("/var/staging/pkg").resolve()

class PkgUnpacker:
    def extract_open(self, payload: bytes) -> int:
        dest = STAGING
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as arc:
            arc.extractall(path=dest)
            return len(arc.getmembers())

    def extract_guarded(self, payload: bytes) -> int:
        dest = STAGING
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as arc:
            for item in arc.getmembers():
                if item.issym() or item.islnk():
                    raise PermissionError("link blocked")
                resolved = (dest / item.name).resolve()
                if not resolved.is_relative_to(dest):
                    raise PermissionError("escape blocked")
            arc.extractall(path=dest, filter="data")
            return len(arc.getmembers())
"#;
    let tmp_py = std::env::temp_dir().join("pkg_unpacker_unseen.py");
    std::fs::write(&tmp_py, py_code).unwrap();
    let py_f = analyze_python(py_code, tmp_py.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_py);

    assert!(
        py_f.iter().any(|f| f.cwe == "CWE22" && (8..=15).contains(&f.line_number)),
        "expected CWE22 on unfiltered tarfile.extractall: {:?}",
        py_f
    );
    assert!(
        !py_f.iter().any(|f| f.cwe == "CWE22" && f.line_number >= 16),
        "filter='data' + symlink/is_relative_to guarded tarfile.extractall must produce 0 CWE22 FPs: {:?}",
        py_f
    );

    let java_code = r#"
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import java.io.StringReader;

public class InvoiceXmlReader {
    private DocumentBuilder makeLooseBuilder() throws Exception {
        DocumentBuilderFactory fac = DocumentBuilderFactory.newInstance();
        return fac.newDocumentBuilder();
    }

    private DocumentBuilder makeStrictBuilder() throws Exception {
        DocumentBuilderFactory fac = DocumentBuilderFactory.newInstance();
        fac.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        fac.setFeature("http://xml.org/sax/features/external-general-entities", false);
        fac.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        fac.setExpandEntityReferences(false);
        return fac.newDocumentBuilder();
    }

    public Document readLoose(String xmlBody) throws Exception {
        DocumentBuilder b = makeLooseBuilder();
        return b.parse(new InputSource(new StringReader(xmlBody)));
    }

    public Document readStrict(String xmlBody) throws Exception {
        DocumentBuilder b = makeStrictBuilder();
        return b.parse(new InputSource(new StringReader(xmlBody)));
    }
}
"#;
    let tmp_java = std::env::temp_dir().join("InvoiceXmlReader.java");
    std::fs::write(&tmp_java, java_code).unwrap();
    let java_f = analyze_java(java_code, tmp_java.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_java);

    assert!(
        java_f.iter().any(|f| f.cwe == "CWE611" && (23..=28).contains(&f.line_number)),
        "expected CWE611 on caller parsing via unhardened factory helper: {:?}",
        java_f
    );
    assert!(
        !java_f.iter().any(|f| f.cwe == "CWE611" && f.line_number >= 29),
        "hardened XML factory helper must produce 0 CWE611 FPs: {:?}",
        java_f
    );
}

#[test]
fn test_round3_zip_write_bytes_transformer_xxe_and_process_builder_argv() {
    let py_code = r#"
import io
import zipfile
from pathlib import Path

ROOT = Path("/var/pkg/out").resolve()

class ArchiveLoader:
    def unpack_open(self, raw: bytes) -> int:
        with zipfile.ZipFile(io.BytesIO(raw)) as arc:
            arc.extractall(ROOT)
            return len(arc.infolist())

    def unpack_checked(self, raw: bytes) -> int:
        count = 0
        with zipfile.ZipFile(io.BytesIO(raw)) as arc:
            for entry in arc.infolist():
                if entry.is_dir():
                    continue
                dest = (ROOT / entry.filename).resolve()
                if not dest.is_relative_to(ROOT):
                    raise PermissionError("blocked")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(arc.read(entry))
                count += 1
        return count
"#;
    let tmp_py = std::env::temp_dir().join("archive_loader_r3.py");
    std::fs::write(&tmp_py, py_code).unwrap();
    let py_f = analyze_python(py_code, tmp_py.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_py);

    assert!(
        py_f.iter().any(|f| f.cwe == "CWE22" && (8..=13).contains(&f.line_number)),
        "expected CWE22 on unfiltered zipfile.extractall: {:?}",
        py_f
    );
    assert!(
        !py_f.iter().any(|f| f.cwe == "CWE22" && f.line_number >= 14),
        "is_relative_to-guarded dest.write_bytes(arc.read(entry)) must produce 0 CWE22 FPs: {:?}",
        py_f
    );

    let java_code = r#"
import javax.xml.XMLConstants;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamResult;
import javax.xml.transform.stream.StreamSource;
import java.io.StringReader;
import java.io.StringWriter;

public class XsltHelper {
    public String convertLoose(String payload) throws Exception {
        TransformerFactory factory = TransformerFactory.newInstance();
        Transformer t = factory.newTransformer();
        StringWriter w = new StringWriter();
        t.transform(new StreamSource(new StringReader(payload)), new StreamResult(w));
        return w.toString();
    }

    public String convertStrict(String payload) throws Exception {
        TransformerFactory factory = TransformerFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
        Transformer t = factory.newTransformer();
        StringWriter w = new StringWriter();
        t.transform(new StreamSource(new StringReader(payload)), new StreamResult(w));
        return w.toString();
    }
}
"#;
    let tmp_java = std::env::temp_dir().join("XsltHelper.java");
    std::fs::write(&tmp_java, java_code).unwrap();
    let java_f = analyze_java(java_code, tmp_java.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_java);

    assert!(
        java_f.iter().any(|f| f.cwe == "CWE611" && (10..=17).contains(&f.line_number)),
        "expected CWE611 on unhardened TransformerFactory: {:?}",
        java_f
    );
    assert!(
        !java_f.iter().any(|f| f.cwe == "CWE611" && f.line_number >= 18),
        "hardened TransformerFactory must produce 0 CWE611 FPs: {:?}",
        java_f
    );
}

#[test]
fn test_round4_tls_temp_file_and_setattr_mass_assignment() {
    let py_code = r#"
import ssl
import tempfile
import requests

PERMITTED_KEYS = frozenset({"label", "tz"})

class ObjPatch:
    def merge_open(self, obj, data):
        for k, v in data.items():
            if isinstance(v, dict) and hasattr(obj, k):
                self.merge_open(getattr(obj, k), v)
            else:
                setattr(obj, k, v)
        return obj

    def merge_checked(self, obj, data):
        for k, v in data.items():
            if k in PERMITTED_KEYS and isinstance(v, str):
                setattr(obj, k, v)
        return obj

class TempWriter:
    def write_race(self, text_body):
        p = tempfile.mktemp(prefix="buf_", suffix=".txt")
        with open(p, "w", encoding="utf-8") as handle:
            handle.write(text_body)
        return p

    def write_atomic(self, text_body):
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False) as handle:
            handle.write(text_body)
            return handle.name

class TlsSender:
    def post_insecure(self, body):
        return requests.post("https://fixed.example/hook", json=body, timeout=5, verify=False).status_code

    def post_verified(self, body):
        ctx = ssl.create_default_context()
        return ctx
"#;
    let tmp_py = std::env::temp_dir().join("round4_unseen.py");
    std::fs::write(&tmp_py, py_code).unwrap();
    let py_f = analyze_python(py_code, tmp_py.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_py);

    assert!(
        py_f.iter().any(|f| f.cwe == "CWE915" && (8..=16).contains(&f.line_number)),
        "expected CWE915 on recursive unallowlisted setattr: {:?}",
        py_f
    );
    assert!(
        !py_f.iter().any(|f| f.cwe == "CWE915" && f.line_number >= 17),
        "allowlisted setattr must produce 0 CWE915 FPs: {:?}",
        py_f
    );
    assert!(
        py_f.iter().any(|f| f.cwe == "CWE377" && (23..=29).contains(&f.line_number)),
        "expected CWE377 on tempfile.mktemp: {:?}",
        py_f
    );
    assert!(
        !py_f.iter().any(|f| f.cwe == "CWE377" && f.line_number >= 30),
        "NamedTemporaryFile must produce 0 CWE377 FPs: {:?}",
        py_f
    );
    assert!(
        py_f.iter().any(|f| f.cwe == "CWE295" && (35..=38).contains(&f.line_number)),
        "expected CWE295 on verify=False: {:?}",
        py_f
    );
    assert!(
        !py_f.iter().any(|f| f.cwe == "CWE295" && f.line_number >= 39),
        "ssl.create_default_context must produce 0 CWE295 FPs: {:?}",
        py_f
    );

    let java_code = r#"
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;

public class CertConfig {
    public SSLContext weakCtx() throws Exception {
        TrustManager[] tm = new TrustManager[]{
            new X509TrustManager() {
                @Override public void checkClientTrusted(X509Certificate[] c, String a) {}
                @Override public void checkServerTrusted(X509Certificate[] c, String a) {}
                @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }
        };
        SSLContext sc = SSLContext.getInstance("TLS");
        sc.init(null, tm, new SecureRandom());
        return sc;
    }

    public SSLContext defaultCtx() throws Exception {
        return SSLContext.getDefault();
    }
}
"#;
    let tmp_java = std::env::temp_dir().join("CertConfig.java");
    std::fs::write(&tmp_java, java_code).unwrap();
    let java_f = analyze_java(java_code, tmp_java.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_java);

    assert!(
        java_f.iter().any(|f| f.cwe == "CWE295" && (9..=20).contains(&f.line_number)),
        "expected CWE295 on no-op X509TrustManager: {:?}",
        java_f
    );
    assert!(
        !java_f.iter().any(|f| f.cwe == "CWE295" && f.line_number >= 21),
        "SSLContext.getDefault must produce 0 CWE295 FPs: {:?}",
        java_f
    );
}

#[test]
fn test_round5_hmac_provenance_and_java_arrays_equals_cwe208() {
    let py_code = r#"
import hashlib
import hmac

class SigChecker:
    def check_leaky(self, payload: bytes, client_sig: str, key: bytes) -> bool:
        computed_val = hmac.new(key, payload, hashlib.sha256).hexdigest()
        return client_sig == computed_val

    def check_const_time(self, payload: bytes, client_sig: str, key: bytes) -> bool:
        computed_val = hmac.new(key, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(computed_val, client_sig)

    def check_plain_equality(self, actual: int, expected: int) -> bool:
        return actual == expected
"#;
    let tmp_py = std::env::temp_dir().join("sig_checker_r5.py");
    std::fs::write(&tmp_py, py_code).unwrap();
    let py_f = analyze_python(py_code, tmp_py.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_py);

    assert!(
        py_f.iter().any(|f| f.cwe == "CWE208" && (6..=9).contains(&f.line_number)),
        "expected CWE208 on hmac digest '==' comparison: {:?}",
        py_f
    );
    assert!(
        !py_f.iter().any(|f| f.cwe == "CWE208" && (10..=13).contains(&f.line_number)),
        "hmac.compare_digest must produce 0 CWE208 FPs: {:?}",
        py_f
    );
    assert!(
        !py_f.iter().any(|f| f.cwe == "CWE208" && f.line_number >= 14),
        "ordinary non-secret actual == expected must produce 0 CWE208 FPs: {:?}",
        py_f
    );

    let java_code = r#"
import java.security.MessageDigest;
import java.util.Arrays;

public class MacVerifier {
    public boolean matchUnsafe(byte[] clientMac, byte[] serverMac) {
        return Arrays.equals(clientMac, serverMac);
    }

    public boolean matchSafe(byte[] clientMac, byte[] serverMac) {
        return MessageDigest.isEqual(clientMac, serverMac);
    }

    public boolean matchPlainArrays(int[] left, int[] right) {
        return Arrays.equals(left, right);
    }
}
"#;
    let tmp_java = std::env::temp_dir().join("MacVerifier.java");
    std::fs::write(&tmp_java, java_code).unwrap();
    let java_f = analyze_java(java_code, tmp_java.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_java);

    assert!(
        java_f.iter().any(|f| f.cwe == "CWE208" && (6..=9).contains(&f.line_number)),
        "expected CWE208 on Arrays.equals for MAC bytes: {:?}",
        java_f
    );
    assert!(
        !java_f.iter().any(|f| f.cwe == "CWE208" && f.line_number >= 10),
        "MessageDigest.isEqual and plain int[] Arrays.equals must produce 0 CWE208 FPs: {:?}",
        java_f
    );
}

#[test]
fn universal_cwe915_reflection_cwe732_permissions_and_cwe94_code_exec() {
    let py_code = r#"
import os
from flask import request

def run_snippet():
    payload = request.get_data(as_text=True)
    ns = {}
    exec(payload, ns)
    return ns

def patch_dict_vuln(obj, mapping):
    for k, v in mapping.items():
        obj.__dict__[k] = v

def patch_dict_safe(obj, mapping):
    allowed = {"label", "theme"}
    for k, v in mapping.items():
        if k in allowed:
            obj.__dict__[k] = v

def perm_octal_vuln(p):
    os.chmod(p, 0o777)

def perm_octal_safe(p):
    os.chmod(p, 0o600)
"#;
    let tmp_py = std::env::temp_dir().join("universal_rules_py.py");
    std::fs::write(&tmp_py, py_code).unwrap();
    let py_f = analyze_python(py_code, tmp_py.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_py);

    assert!(
        py_f.iter().any(|f| f.cwe == "CWE94" && (4..=10).contains(&f.line_number)),
        "Python exec() must map to CWE94: {:?}",
        py_f
    );
    assert!(
        !py_f.iter().any(|f| f.cwe == "CWE78" && (4..=10).contains(&f.line_number)),
        "Python exec() must NOT map to CWE78: {:?}",
        py_f
    );
    assert!(
        py_f.iter().any(|f| f.cwe == "CWE915" && (11..=14).contains(&f.line_number)),
        "unallowlisted __dict__[k] write must trigger CWE915: {:?}",
        py_f
    );
    assert!(
        !py_f.iter().any(|f| f.cwe == "CWE915" && (15..=20).contains(&f.line_number)),
        "allowlisted __dict__[k] write must stay clean: {:?}",
        py_f
    );
    // Note: CWE-732 (chmod / POSIX world-writable perms) is now evaluated by YAML `ast_rules`
    // and tested in `crates/tf-summary/tests/rule_fixtures.rs`.

    let java_code = r#"
import java.lang.reflect.*;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.util.*;

public class UniversalPermsAndRefl {
    public void copyFieldsVuln(Object dest, Map<String, String> src) throws Exception {
        for (Map.Entry<String, String> e : src.entrySet()) {
            Field f = dest.getClass().getDeclaredField(e.getKey());
            f.setAccessible(true);
            f.set(dest, e.getValue());
        }
    }

    public void copyFieldsSafe(Object dest, Map<String, String> src, Set<String> allowlist) throws Exception {
        for (Map.Entry<String, String> e : src.entrySet()) {
            if (allowlist.contains(e.getKey())) {
                Field f = dest.getClass().getDeclaredField(e.getKey());
                f.set(dest, e.getValue());
            }
        }
    }

    public void permsStrVuln(Path p) throws Exception {
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-rw-rw-"));
    }

    public void permsSymVuln(Path p) throws Exception {
        Files.setPosixFilePermissions(p, EnumSet.of(PosixFilePermission.OTHERS_WRITE));
    }

    public void permsStrSafe(Path p) throws Exception {
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-r-----"));
    }
}
"#;
    let tmp_java = std::env::temp_dir().join("UniversalPermsAndRefl.java");
    std::fs::write(&tmp_java, java_code).unwrap();
    let java_f = analyze_java(java_code, tmp_java.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_java);

    assert!(
        java_f.iter().any(|f| f.cwe == "CWE915" && (8..=15).contains(&f.line_number)),
        "dynamic reflective Field.set without allowlist must trigger CWE915: {:?}",
        java_f
    );
    assert!(
        !java_f.iter().any(|f| f.cwe == "CWE915" && (16..=24).contains(&f.line_number)),
        "allowlisted reflective Field.set must stay clean: {:?}",
        java_f
    );
    // Note: CWE-732 (POSIX world-writable perms) is now evaluated by YAML `ast_rules`
    // and tested in `crates/tf-summary/tests/rule_fixtures.rs`.
}

#[test]
fn universal_log_forging_error_stream_swallowed_exc_assert_and_debug_cfg() {
    let py_code = r#"
def swallow_bare():
    try:
        1 / 0
    except:
        pass

def handled_exc():
    try:
        1 / 0
    except ValueError as err:
        return str(err)

def guard_with_assert(member):
    assert member.is_admin, "denied"

def ordinary_assert(items):
    assert len(items) > 0

class Server:
    def run(self, host="127.0.0.1", debug=False):
        pass

srv = Server()
if __name__ == "__main__":
    srv.run(host="0.0.0.0", port=8080, debug=True)
"#;
    let tmp_py = std::env::temp_dir().join("universal_misc_py.py");
    std::fs::write(&tmp_py, py_code).unwrap();
    let py_f = analyze_python(py_code, tmp_py.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_py);

    // Note: CWE-390, CWE-617, CWE-489 (server .run), and CWE-209 (printStackTrace)
    // are now evaluated by YAML `ast_rules` and tested in `crates/tf-summary/tests/rule_fixtures.rs`.
    let _ = py_f;

    let java_code = r#"
import java.io.*;
import java.util.logging.*;
import javax.servlet.http.*;

public class UniversalMiscJava {
    public void chainedLogVuln(HttpServletRequest req) {
        String acct = req.getParameter("acct");
        Logger.getLogger("audit").info("seen=" + acct);
    }

    public void chainedLogSafe(HttpServletRequest req) {
        String acct = req.getParameter("acct").replace("\r", "").replace("\n", "");
        Logger.getLogger("audit").info("seen=" + acct);
    }

    public void traceToWriterVuln(HttpServletResponse resp) throws IOException {
        try {
            throw new IllegalStateException("boom");
        } catch (Exception ex) {
            ex.printStackTrace(resp.getWriter());
        }
    }

    public void traceToStderrSafe() {
        try {
            throw new IllegalStateException("boom");
        } catch (Exception ex) {
            ex.printStackTrace(System.err);
        }
    }

    public void emptyCatchVuln() {
        try {
            Integer.parseInt("z");
        } catch (Exception ignored) {
        }
    }

    public void narrowCatchSafe() {
        try {
            Integer.parseInt("z");
        } catch (NumberFormatException ignored) {
            return;
        }
    }
}
"#;
    let tmp_java = std::env::temp_dir().join("UniversalMiscJava.java");
    std::fs::write(&tmp_java, java_code).unwrap();
    let java_f = analyze_java(java_code, tmp_java.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_java);

    assert!(
        java_f.iter().any(|f| f.cwe == "CWE117" && (7..=11).contains(&f.line_number)),
        "chained Logger.getLogger().info must trigger CWE117: {:?}",
        java_f
    );
    assert!(
        !java_f.iter().any(|f| f.cwe == "CWE117" && (12..=16).contains(&f.line_number)),
        "CRLF-sanitized chained logger must stay clean: {:?}",
        java_f
    );
    // Note: CWE-209 (printStackTrace) and CWE-390 (empty catch) are now evaluated by YAML `ast_rules`
    // and tested in `crates/tf-summary/tests/rule_fixtures.rs`.
}

#[test]
fn batch2_general_fp_fixes_and_framework_config_rules() {
    let py_code = r#"
import jwt
from django.http import HttpResponse
from django.views.decorators.csrf import csrf_exempt

DEBUG = True
ALLOWED_HOSTS = ["*"]
SESSION_COOKIE_SECURE = False
PLACEHOLDER_KEY = "changeme"
MY_SECRET_TOKEN = "abc123xyz"
HOOK_URL = "https://hooks.slack.com/services/T1111/B2222/fakefakefake"

def size_response(request):
    return HttpResponse(len(request.read()))

def weak_jwt_alg(tok, k):
    return jwt.decode(tok, k, algorithms=["HS256", "none"])

def strong_jwt_alg(tok, k):
    return jwt.decode(tok, k, algorithms=["RS256"])

@csrf_exempt
def mutate_state(request):
    return HttpResponse("done")

def set_header_vuln(request):
    resp = HttpResponse("ok")
    resp["X-Trace"] = request.GET.get("t", "")
    return resp

def set_header_safe(request):
    resp = HttpResponse("ok")
    resp["X-Trace"] = "static"
    return resp

def leak_exc_500(request):
    try:
        1 / 0
    except Exception as problem:
        return HttpResponse(repr(problem), status=500)

def clean_exc_500(request):
    try:
        1 / 0
    except Exception:
        return HttpResponse("internal error", status=500)
"#;
    let tmp_py = std::env::temp_dir().join("batch2_unseen_py.py");
    std::fs::write(&tmp_py, py_code).unwrap();
    let py_f = analyze_python(py_code, tmp_py.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_py);

    // Note: CWE-489 (DEBUG/ALLOWED_HOSTS/SESSION_COOKIE_SECURE) and CWE-352 (@csrf_exempt)
    // are now evaluated by YAML `ast_rules` and tested in `crates/tf-summary/tests/rule_fixtures.rs`.
    assert!(!py_f.iter().any(|f| f.cwe == "CWE798" && f.line_number == 9), "placeholder must stay clean: {:?}", py_f);
    assert!(py_f.iter().any(|f| f.cwe == "CWE798" && f.line_number == 10), "short cred: {:?}", py_f);
    assert!(py_f.iter().any(|f| f.cwe == "CWE798" && f.line_number == 11), "webhook URL: {:?}", py_f);
    assert!(!py_f.iter().any(|f| f.cwe == "CWE79" && (13..=15).contains(&f.line_number)), "len() must NOT trigger CWE79: {:?}", py_f);
    assert!(py_f.iter().any(|f| f.cwe == "CWE347" && (16..=18).contains(&f.line_number)), "alg=none: {:?}", py_f);
    assert!(!py_f.iter().any(|f| f.cwe == "CWE347" && (19..=21).contains(&f.line_number)), "RS256 clean: {:?}", py_f);
    assert!(py_f.iter().any(|f| f.cwe == "CWE113" && (26..=30).contains(&f.line_number)), "resp['X-Trace']: {:?}", py_f);
    assert!(!py_f.iter().any(|f| f.cwe == "CWE113" && (31..=35).contains(&f.line_number)), "static header clean: {:?}", py_f);
    assert!(py_f.iter().any(|f| f.cwe == "CWE209" && (36..=41).contains(&f.line_number)), "repr(problem) 500: {:?}", py_f);
    assert!(!py_f.iter().any(|f| f.cwe == "CWE209" && f.line_number >= 42), "generic 500 clean: {:?}", py_f);

    let java_code = r#"
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.web.bind.annotation.*;

public class Batch2SpringChecks {
    public void secCfg(HttpSecurity http) throws Exception {
        http.csrf().disable()
            .authorizeRequests().anyRequest().permitAll();
    }

    @CrossOrigin(origins = "*", allowCredentials = "true")
    public String corsOpen() {
        return "ok";
    }
}
"#;
    let tmp_java = std::env::temp_dir().join("Batch2SpringChecks.java");
    std::fs::write(&tmp_java, java_code).unwrap();
    let java_f = analyze_java(java_code, tmp_java.to_str().unwrap());
    let _ = std::fs::remove_file(&tmp_java);

    // Note: CWE-352 (csrf().disable()), CWE-862 (permitAll()), and CWE-942 (@CrossOrigin)
    // are now evaluated by YAML `ast_rules` and tested in `crates/tf-summary/tests/rule_fixtures.rs`.
    let _ = java_f;
}
