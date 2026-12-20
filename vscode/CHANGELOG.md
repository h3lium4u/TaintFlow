# Changelog

## 1.3.0

- **Unified Always-On Intel Engine:** Removed `--intel=off` across CLI, daemon, and extension (legacy `"off"` config coerces to `"on"`), combining interprocedural summaries, `GuardCollector`, `FlowWitness`, and incremental `redb` caching by default.
- **Real-World Precision & Recall Upgrades:**
  - Excluded SQLModel / SQLAlchemy ORM `Session.exec(...)` from `CWE-78` (parameterized builders stay clean; raw `text(...)`/concat/f-string SQL emits `CWE-89`).
  - Removed bare `.remove()` from `CWE-22` receiver-sink matching and preserved full receiver context so `List.remove(0)` is never flagged.
  - Added clean-return Scope G summaries for `emails.message.Message.send` and `smtplib.SMTP`/`SMTP_SSL` send methods, eliminating conservative `CWE-532` log-response FPs.
  - Added constant `switch` / `String.charAt(i)` dead-branch pruning with single-line `if` and multi-line def-chain tracing in `rules`.
  - Modeled Java `File` constructors as propagators, typed `File.{exists,isFile,isDirectory,delete,mkdir,mkdirs,createNewFile}` as `CWE-22` sinks, and fixed balanced `getCanonicalPath().startsWith(... + File.separator)` containment guarding.
  - Added Java local-allocation interface devirtualization (`Interface x = new Impl()`), interprocedurally normalized `Path` guard tracking, and prevented empty interface declarations from shadowing curated Scope G methods.
  - Added Java deferred `commit()` inside `finally` partial-commit detection and Python interprocedural 1-hop fail-open helper detection inside `except` (`CWE-755`).
  - Added Python inline `lambda` higher-order parameter propagation and 2-level nested mutable dict (`setdefault`/`[][]`) mutation propagation back to callers (`CWE-89`).
  - Added Python TarSlip safe-guard recognition (`filter="data"` and member-loop symlink + `is_relative_to()` checks) and excluded in-memory `tarfile.open(fileobj=...)` / `ZipFile` streams from heuristic `CWE-22`.
  - Added interprocedural Java XML parser factory tracking so callers invoking `.parse(...)` on parsers from unhardened factory helpers emit `CWE-611` while hardened helpers remain clean.
  - Added `java.util.Optional` pipeline propagators (`of`, `ofNullable`, `map`, `flatMap`, `filter`, `orElse`, `orElseGet`, `orElseThrow`, `get`), unbound method-reference receiver forwarding (`String::trim`), and JNDI `InitialContext`/`Context`/`DirContext.lookup` sinks (`CWE-90`).
  - Added Python field-sensitive exception-channel taint propagation (`raise CustomError(tainted, "const")` → `except CustomError as err:`), preserving static fields untainted and scoping same-class/same-file summary resolution.
  - Added `CWE-470` unsafe reflection (`Class.forName`), `asyncio.create_subprocess_shell` (`CWE-78`), `TransformerFactory.newInstance()` XXE (`CWE-611`), chained fluent mutator root-receiver propagation (`StringBuilder.append`), non-shell `ProcessBuilder` argv precision, and `is_relative_to`-guarded `write_bytes`/`write_text` precision.
  - Added single-pass file loading and BLAKE3-manifest classic snapshot caching alongside `cache.redb`, reducing warm CLI wall-clock scans on 10k-line suites from `~535 ms` to `~62–90 ms` with exact finding parity.
  - Added `CWE-295` (Python `verify=False` / unverified SSL context & Java no-op `X509TrustManager`), `CWE-377` (Python `tempfile.mktemp`), and `CWE-915` (unallowlisted dynamic Python `setattr`), plus `EntityManager.createQuery`/`createNativeQuery` (`CWE-89`), `UriComponentsBuilder` + `RestTemplate` (`CWE-918`), and `CompletableFuture.supplyAsync` + `GroovyShell.evaluate` (`CWE-94`).
  - Eliminated false positives from Python `with open()` / `NamedTemporaryFile` local `.write()` (`CWE-79`) and fixed-URL HTTP request body kwargs (`requests.*` / `httpx.*` / `urllib.request.Request`/`urlopen` `CWE-918` URL-only gating).
  - Added `re.escape` `CWE-400` sanitizer, `XPath.setXPathVariableResolver` + arg-0 `XPath.evaluate`/`compile` gating (`CWE-643`), structured MongoDB `$eq` filter precision & Spring `BasicQuery`/`MongoTemplate` support (`CWE-943`), and sound `CWE-208` timing checks for Python `hmac.new`/`hmac.digest` provenance and Java `Arrays.equals`.
- **Self-Extending Data-Driven Engine Architecture:**
  - Widened `TaintMask` / `RuleMask` from 32 bits (`u32`) to 128 bits (`u128`), removing the CWE bit ceiling (`ir_version` bumped `5 → 6`).
  - Added layered declarative YAML/JSON **Model Packs** & stateless **AST Pattern Rules** (`--models <path>`, workspace `.taintflow/models/*.{yaml,yml,json}`, and embedded `models/builtin_python.yaml` / `builtin_java.yaml`) with BLAKE3 digest cache invalidation for both `cache.redb` and `classic_snapshot.json`. Migrated Round 5 library definitions (`re.escape`, `XPath`, `BasicQuery`/`MongoTemplate`, `Criteria`/`Query`) out of Rust `ScopeGCatalog` into built-in YAML packs with zero behavior regression.
  - Added bounded on-demand offline dependency summarization (`tf-deps`: Python `.venv`/`venv`/`$VIRTUAL_ENV`/local packages and Java `src/main/java`/`--dep-path`, opt-out via `--no-dep-summary`), tagging inferred summaries `TrustLevel::Inferred`.
  - Added `--draft-models <out.yaml>` gap-driven clustering to emit ranked, syntactically valid candidate `ModelPack` YAML templates from remaining opaque `UnresolvedCall` gaps.
- **Production CI/CD & Flagship DX Upgrades:**
  - Moved Java non-HTTP output streams/writers and Python file/memory stream factories into declarative `safe_receivers` sections inside `builtin_java.yaml` and `builtin_python.yaml` (`UTF-8 BOM` stripping included).
  - Upgraded classic snapshot caching (`.taintflow/classic_snapshot.json`) from whole-workspace invalidation to **per-file BLAKE3 caching** with atomic writes (`0` writes on unchanged workspaces).
  - Added spec-compliant **SARIF 2.1.0** (`--format sarif`) with `rules`, `codeFlows`, `relatedLocations`, and deterministic `partialFingerprints.primaryLocationLineHash`.
  - Added line-shift-resilient **baseline diffing** (`--write-baseline`, `--baseline`), **inline suppressions** (`# taintflow: ignore[CWE-89]` / `// taintflow: ignore[CWE-89]`), workspace **`.taintflowignore`** glob/prefix support across CLI and daemon, and **CI exit-code gating** (`--fail-on <critical|high|medium|low|none>`).
  - Enhanced VS Code DX with labeled clickable hop-by-hop `DiagnosticRelatedInformation` traces (`Source:` / `Propagates via:` / `Sink:`), Quick-Fix `CodeAction` to insert inline suppressions with reason placeholders, fixed MITRE CWE guidance links, and the **`TaintFlow: Draft Custom YAML Models from Knowledge Gaps`** (`taintflow.draftModels`) Command Palette action.
  - Added tag-triggered (`v*`) & `workflow_dispatch` dry-run `.github/workflows/release.yml` for all 4 platform targets (`win32-x64`, `linux-x64`, `darwin-arm64`, `darwin-x64`) with hygiene assertions, `SHA256SUMS.txt`, and secret-gated Marketplace/Open VSX publishing.
- **Zero-LLM Semantic API Inference (`tf-infer v2`), Grammar & Typestate Intelligence, and `tf-deps v3`:**
  - Added library-agnostic **String Grammar Analyzer (`grammar.rs`)** tagging dynamic tainted strings (`SQL`, `URL`, `HTML`, `LDAP`, `TEMPLATE`, `SHELL`, `PATH`), propagating `GrammarMask` across assignments, enabling grammar-backed inference for opaque/cryptic API names, and universally proving parameterized bind calls (`?`, `%s`, `$1`, `:param`, `{0}`) safe across frameworks.
  - Added generic whole-token **Object Hardening Typestate (`typestate.rs`, `DEFAULT → HARDENED`)** tracking safe policy constructors and explicit setter/feature/property hardening calls (with negative-prefix safety so `UnsafeLoader` / `disableVerification` never harden) plus universal fluent builder mutator/chain propagation (`b.url(tainted); req = b.build()`).
  - Upgraded **`tf-infer v2`** (`--no-infer` opt-out, `--export-inferred <out.yaml>`, `ir_version` `9 → 10`) with 4-signal calibrated evidence fusion (`S_domain + S_verb + S_grammar + S_shape - S_dampeners`), whole-method HTTP verb gating (preventing `URI.getScheme`/`getHost`/`getUserInfo` getter FPs), and mandatory FP circuit breakers (`0/150` FPs on clean business-code gate, `20/20` opaque & invented-library holdout).
  - Upgraded **`tf-deps v3`** with per-file import-scoped summary isolation (eliminating cross-file bare-name collisions and imported-module shadowing), `fn_ast` + `import_hints` + `enable_semantic_infer` inside external dependencies (recovering chained calls like `urlopen(u).read()`, `cursor().execute(s).fetchall()`, `open(p).read()`, and `new GroovyShell().evaluate(s)`), `MAX_INTERNAL_DEPTH = 3`, and a zero-dependency pure-Rust `.class`/`.jar` bytecode call-graph reader (`jar_reader.rs`).
  - Added f-string inline sanitizer honoring (`f"<div>{escape(msg)}</div>"`, `f"ls -la {shlex.quote(path)}"`), chained `.replace("\r","").replace("\n","")` `CWE-113` sanitization, `Ognl.getValue` arg-0 gating, chained-call `find_sink_call_args_raw` guard recovery, removed bare `.load` from heuristic `CWE-502`, and added Python `yield` / `ThreadLocal` / `functools.partial` / `operator.attrgetter|methodcaller` / `Method.invoke` propagation plus structural invariants (`CWE-295`, `CWE-327` ECB, `CWE-329` static IV/nonce, `CWE-732` world-writable `chmod`, `CWE-916` weak KDF iterations).
- **Expanded Vulnerability Coverage (OWASP Top 10:2025 & modern classes):** `CWE-22`, `CWE-78`, `CWE-79`, `CWE-89`, `CWE-90`, `CWE-94`, `CWE-113`, `CWE-117`, `CWE-208`, `CWE-295`, `CWE-327`, `CWE-329`, `CWE-330`, `CWE-347`, `CWE-362`, `CWE-377`, `CWE-400`, `CWE-470`, `CWE-502`, `CWE-532`, `CWE-601`, `CWE-611`, `CWE-614`, `CWE-643`, `CWE-755`, `CWE-798`, `CWE-915`, `CWE-918`, and `CWE-943`.
- **Milestone A — Algebraic & Demand-Driven Accuracy Engine (100% Pure Rust, Zero LLMs, Zero Library Hardcoding):**
  - Added 128-bit ASCII **`CharSetMask` Abstract Domain & Regex-to-Bitmask Compiler (`charset.rs`)** with O(1) lattice ops, anchored regex compilation, `re.sub` negated-class intersection, sound `TOP` fallback on leaky/wildcard/unanchored patterns, strict `.` preservation for `CWE-22`, and algebraic sink suppression.
  - Added **Demand-Driven Backward Sparse Refiner (`backward_refiner.rs`)** running exclusively on candidate findings (both `classic` and `intel`) for strong updates, branch-sound constant propagation, exact Java `record` sibling-field isolation, static dict/Map allowlist proof, factory-to-instance typestate hardening (`TransformerFactory → Transformer`, `ALLOWS_NOTHING_RESOLVER → Template`), static literal template proof, and f-string inline sanitizer verification.
  - Upgraded `jar_reader.rs` to a pure-Rust **JVM Bytecode Operand-Stack Parameter-Flow Simulator** (`aload*`/`astore*`/`dup`/`pop`/`swap`/`ldc`/`new`/`getfield`/`putfield`/`getstatic`/`invoke*`/`invokedynamic`/`areturn`, exact `param_sinks` masks), fixed imported-class bare-method shadowing in `summarizer.rs` + Step 3.5 precedence in `pipeline.rs` (`tf-deps` **`10/10 TP, 0 FP`**), and added a machine-wide content-addressed **Global Dependency Atlas (`atlas.rs`, `~/.taintflow/atlas.redb`)** (`--atlas-path`, `--no-global-atlas`, `ir_version: 10 → 11`).
  - Added backwards-compatible **Algebraic Proof Certificates** (`confidence_tier`, `residual_danger_chars`, `refiner_status`) in JSON, daemon, and SARIF 2.1.0 `result.properties`.
- **Milestone B — Hyper-Speed Incremental Runtime:**
  - Fixed Java intra-workspace enclosing-type extraction (`find_enclosing_java_class`), restoring `round6_deps` (`2` findings: `HealthController.java:11 CWE78`, `app.py:8 CWE89`, `0` safe hits) with zero cross-file collisions.
  - Replaced per-node `Uuid::new_v4()` generation with deterministic monotonic IDs and thread-local `tree_sitter::Parser` reuse in `parser`, split consolidated per-file classic caching into `classic_findings_v2` (JSON-encoded findings payload inside `postcard`, fixing `skip_serializing_if` decode misses) + lazy `classic_summary_bundles_v2` (never read on warm `dirty_indices.is_empty()` scans; atomic single write/prune on changes; `ir_version: 12 → 13`), retired `classic_snapshot.json`, and added per-file zero-alloc `"taintflow:"` inline-suppression fast-path + lazy `file_sources` materialization.
  - Added O(1) `SymId(u32)` / `SymInterner` (`tf-arena`), contiguous `VarState` indexing and zero-alloc `typestate.rs` fast paths (`tf-summary`), additive Salsa early-cutoff stats (`functions_reanalyzed`, `early_cutoff_triggered`), sound fast byte pre-filter (`file_needs_ast_parse`), lock-free `rayon` parallel parsing, and eliminated three O(N²) hotspots in `tf-intel/src/pipeline.rs` (`fn_ast_paths` index, per-file `exc_init_fields`, and O(callees) `name_to_fn_ids` lookup).
  - Verified speedups (exact finding parity, `0` safe hits): **`stress_10k_v2` multi-file cold `~3.30 s → ~1.55 s` (2.12× faster)**, **multi-file warm `277 ms → ~119 ms` wall (`79 ms` internal, `100%` cache hit rate, `0` write tx)**, **1-file body edit `607 ms → 386 ms` (`early_cutoff: true`, `96.3%` reused)**, **monolith cold `6,388 ms → 2,181 ms` (2.93× faster)**, **monolith warm `559 ms → 275 ms` wall / `52 ms` internal (`hit_rate: 1.0`, `write_tx: 0`)**, **held-out 100-pattern suite cold `504 ms → 149 ms` internal (`75/100 TP, 1/100 FP, 10/10 tf-deps`)**.
- **Verified Benchmarks & Real-World Metrics:**
  - **Held-out 100-pattern suite (`blind_audit_100_unseen`, zero library hardcoding, no custom `--models`):** **48 TP / 15 FP** (baseline) → **68 TP / 10 FP** (`v1`) → **74 TP / 6 FP** (`v2`) → **`75/100 TP` (`74` exact CWE), `1/100 FP`** (**`98.7%` precision / `85.2%` F1**; `Java: 37/50 TP, 0 FP`; `Python: 38/50 TP, 1 FP`; **`10/10 tf-deps`**; warm internal **`49 ms`**, `100%` cache hit rate).
  - **Rounds 3–6 Safe-Twin Gate:** `round3: 0 safe hits`, `round4: 0 safe hits`, `round5: 0 safe hits`, `round6: 0 safe hits`, `round6_deps: 0 safe hits`.
  - **OWASP BenchmarkJava 1.2** (`2,740` files, `10,071` functions): **85.09% TPR**, **78.80% F1**, **52.11% Youden**, `4.0 s` warm rescan (`100%` cache hit).
  - **Clean Production Repo (`fastapi/full-stack-fastapi-template`)**: **0 false positives**, `1` informational finding (`CWE-79` default Jinja autoescape), `91 ms` cold / `4 ms` warm.
  - **Internal 120-Scenario Suite (`test_120_scenarios.js`)**: **99/100 TP (99.0%)**, **0/20 FP** *(frozen binary misses `S012`: Python `try`/`except` `CWE-89` reassignment)*.
- **Archive, Interprocedural & Soundness Refinements (`ir_version: 13 → 14`):**
  - Added Python `os.symlink` / `Path.symlink_to` (`CWE-22`) and `zipfile.ZipFile` (`namelist`/`infolist`/`read`/`open`) propagators in `builtin_python.yaml`, plus manual `namelist()`/`infolist()` ZipSlip and symlink-escape detection in `rules`.
  - Added Java `List`/`Set`/`Collection`/`Iterable`/`Queue`/`Deque`/`Vector` `.iterator()` / `.listIterator()` / `Iterator.next()` propagators in `builtin_java.yaml`.
  - Excluded non-sink lifecycle methods (`close`, `flush`, `available`, `mark`, `reset`, `markSupported`, `hashCode`, `equals`, `toString`) from `CWE-22` matching and non-SQL Java `*.execute` receivers from heuristic/classic `CWE-89` matching.
  - Fixed unqualified Java field reads (`return field;`) in `eval_expr`/`lookup_symbol_flow`, DTO local-object field merging on `return dto;` in `MutationMode::Receiver`, constructor field-init propagation, nested `param.dict["k"] = rhs` mutation + f-string subscript/dotted hole resolution, and `charset_by_var` invalidation on strong updates to unknown dynamic expressions in `backward_refiner.rs`.
  - Improved CLI source-line fallback scanning backwards inside enclosing functions for real source calls instead of route decorators or signatures.
  - **Held-out 100-pattern suite update:** **`76/100 TP`**, **`1/100 FP`** (`+1` new real TP `py34.py:3 CWE22`, `0` regressions).
- **General Engine-Level Analysis Upgrades (`ir_version: 14 → 15`):**
  - Added **`CWE-209`** (bit `32` of `u128` `TaintMask`) with a universal exception-message flow channel across built-in and custom Python `raise` statements (`@exc:<type>:__msg__`), `str()`/`repr()` propagation, Python tuple-return evaluation (`return expr, status`), and HTTP error-response sink checking (0 FP on static literal error messages).
  - Generalized **`CWE-915`** from Python `setattr()` alone to dynamic Python `.__dict__[k]` writes and Java reflective `Field.set` calls backed by non-literal `getDeclaredField`/`getField` lookups, honoring allowlist guards.
  - Generalized **`CWE-732`** from Python octal `chmod()` alone to a universal world-writable permission invariant covering octal `& 0o002`, 9-char POSIX permission mode strings (`bytes[7] == 'w'`), and symbolic `OTHERS_WRITE`/`S_IWOTH` flags across permission-setting calls.
  - Separated in-process Python `eval`/`exec` (**`CWE-94`**) from OS process execution (`os.system`/`os.exec*`/`subprocess`/`os.spawn*`/`Runtime.exec` → **`CWE-78`**).
  - Added higher-order callable resolution (`operator.attrgetter("m")(obj)`, `getattr(obj, "m")`) and lexical closure-factory analysis for nested `FunctionDefinition` bodies.
  - **Held-out 100-pattern suite update:** **`77/100 TP`**, **`1/100 FP`** (`98.7%` precision, `77.0%` recall, `86.5%` F1; `+` `py34.py:3 CWE22`, `py41.py:4 CWE78`, `py43.py:9 CWE78→CWE94`; `0` regressions).
- **Logging, Error-Stream, Exception-Handling & Config Hygiene (`ir_version: 15 → 16`):**
  - Generalized **`CWE-117`** log-forging detection in `rules` to match chained logger receivers (e.g., `Logger.getLogger("auth").info(...)`), and relabeled non-secret, non-CRLF-sanitized Python public-parameter log flows from `CWE-532` to `CWE-117` in `pipeline.rs` (while adding `"token"`/`"tokens"` sub-token matching so `*_token` secrets remain `CWE-532`).
  - Added Java **`CWE-209`** detection for `.printStackTrace(<writer>)` targeting non-console output streams/writers.
  - Added **`CWE-390`** (`LOW`) for broad/bare swallowed exception handlers (empty Java `catch (Exception|Throwable|RuntimeException)` and Python bare/broad `except: pass`).
  - Added **`CWE-617`** for Python `assert` statements guarding security/auth attributes (`admin`, `auth`, `role`, `perm`, `token`, `signature`, `owner`, `verified`, `access`, `tenant`, `csrf`) and **`CWE-489`** for web server `.run(...)` calls with `debug=True` or `host="0.0.0.0"`.
  - Exposed `CWE-390`, `CWE-489`, and `CWE-617` in CLI `supported_cwes`.
  - **Tagged 41-VULN / 7-SAFE Java + Python Suite:** **`41/41 TP (100%)`**, **`7/7 SAFE TN (0 FP)`**.
- **Django / Spring Precision & Framework Security Checks:**
  - **FP fixes:** Suppressed `CWE-79` on Python scalar numeric/boolean wrappers (`len()`, `int()`, `float()`, `bool()`) inside HTTP responses; recognized Java `File.getCanonicalFile().toPath().startsWith(...)` containment checks in `GuardCollector` (eliminating `Files.copy` `CWE-22` FP in canonicalized ZipSlip extractors).
  - **New general checks:** Added `CWE-400` arg-0 rules for `re.match`/`search`/`findall`/`fullmatch`/`finditer`/`sub` in `builtin_python.yaml`; JWT `algorithms` containing `"none"` (`CWE-347`); Python dict-style response headers `resp["X-..."] = ...` (`CWE-113`); Python HTTP 500 `str(e)`/`repr(e)` error leaks (`CWE-209`); Django `@csrf_exempt` (`CWE-352`) and module settings (`DEBUG=True`, `ALLOWED_HOSTS=["*"]`, `*_COOKIE_SECURE=False` → `CWE-489`); Spring `.csrf().disable()` (`CWE-352`), `.anyRequest().permitAll()` (`CWE-862`), and `@CrossOrigin(origins="*", allowCredentials="true")` (`CWE-942`); and webhook URL / short unambiguous credential detection (`CWE-798`).
  - Exposed `CWE-352`, `CWE-862`, and `CWE-942` in CLI `supported_cwes`.
  - **Batch 2 (Django + Spring):** `32 → 45` findings (`4/4` Python safe controls clean, `unzipSafe` `Files.copy` FP fixed, `len(request.read())` `CWE-79` FP fixed), **`0` regressions** across `blind_100`, `eval_tagged`, `round3`–`round6`, `stress_10k_v2`, `test_120_scenarios.js`, and `test_extension_intel.js`.
- **Frozen `v1.3.0` Release-Candidate Hardening:**
  - **Source Decoding & Config Packs:** Added `decode_source` (UTF-8 / UTF-16LE / UTF-16BE BOM stripping + CRLF→LF normalization with raw-byte BLAKE3 cache keying), masked-text v2 YAML `ast_rules` (`builtin_python_config.yaml`, `builtin_java_config.yaml`), and removed migrated shape checks from `rules/src/lib.rs`.
  - **Precision & Ownership:** Added compiler-enforced `SinkArgs` gating (with `kwargs` / `receiver` / `any_arg` support and `RestTemplate.*` migrated to YAML), `output_param` boundary-parameter exclusion, exact-segment `CWE-79` matching, HTTP builder metadata `CWE-918` clearing, `HostAllowlist` SSRF guard with module-level constant sets, `XMLInputFactory.newFactory` / `createXMLEventReader` XXE checks with value verification, classic deduplication (`[Heuristic Candidate]`), and `intel_owned_cwes` (`CWE-79`, `CWE-89`, `CWE-90`).
  - **New Model Coverage:** Added `python-ldap` `search_s`/`ldap3` (`CWE-90`, `escape_filter_chars`/`filter_format` sanitizers) and `ScriptEngine.eval`/`Compilable.compile` (`CWE-94`, `args: [0]`).

## 1.2.0

- **Persistent Incremental Semantic Intelligence (`taintflow.intel.mode`):** Merges summary-backed findings and bypass witnesses (`on`, `shadow`, `off`), with configurable `taintflow.intel.mutationMode` (`receiver` or `aliased`).
- **Persistent Background Daemon (`taintflow.intel.usePersistentDaemon`):** Keeps `taintflow-cli daemon` resident for sub-second incremental `did_save` updates with automatic CLI fallback.
- **New Command:** `TaintFlow: Show Knowledge Gaps` (`taintflow.showKnowledgeGaps`) to inspect unresolved semantic gaps.
- **Windows x64 Release:** Packaged for `win32-x64` with the updated `taintflow-cli.exe` binary.

## 1.1.3

- **3-Stage Calm Review Request System:** Non-intrusive review prompts that never interrupt scan results.
  - Stage 1: Calm welcome message 30 seconds after first install.
  - Stage 2: Warm follow-up 5 minutes after next VS Code startup (if Stage 1 was deferred).
  - Stage 3: Heartfelt message after 7 days of use (if Stage 2 was deferred).
- **New Command:** `TaintFlow+: Rate Extension` — opens Open VSX review page at any time from the Command Palette.
- **New Setting:** `taintflow.enableReviewPrompt` — set to `false` to permanently silence all review prompts.
- All review state stored locally in VS Code globalState. Zero telemetry. Zero external tracking.

## 1.1.2

- Updated VS Code Marketplace README sub-logo description text.

## 1.1.1

- Updated Visual Studio Marketplace short description for TaintFlow SAST.
- Transitioned Marketplace README hero banner to raw branch-based URL referencing `hero-v2.png`.

## 1.1.0

- **Enterprise Readiness Release** of TaintFlow SAST.
- **Zero-Configuration Deployment:** Bundled native platform-specific Rust executables for Windows, Linux, and macOS.
- **Ignore File Support:** Added support for `.taintflowignore` files to bypass scanning of third-party vendors and output folders.
- **Incremental Caching:** Bypasses scanning unmodified files using local SHA-256 content hashing to achieve <1ms check speeds.
- **Rich HTML Reporting:** Automatically generates interactive `report.html` in the workspace root with diagrams and trace navigation.
- **SARIF Exporter:** Implemented command to export project findings to standardized SARIF 2.1 compliance JSON reports.
- **Workspace Dashboard:** Added a centralized webview panel displaying scanned counts, cache hit ratios, and severity charts.
- **Advanced WebView Explanations:** View full CWE breakdowns, attack scenarios, mitigation snippets, and links to official documentation.
- **Live Inline UX:** Highlights vulnerable statement flows, renders virtual text annotations next to code, and registers CodeLens quick fixes.

## 1.0.3

- Initial public Marketplace release of **TaintFlow SAST**.
- Rebranded static security analysis engine supporting Python and Java.
- Integrated offline interprocedural control flow analysis.
- Exposes Command Palette commands for scanning files/workspaces.
- Outputs detailed taint trace reports to the VS Code Problems panel.
