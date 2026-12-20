//! Declarative Models-as-Data (`ModelPack`) and stateless AST pattern rules.
//!
//! Layered precedence (highest to lowest):
//! 1. CLI `--models <path>` packs
//! 2. Workspace `.taintflow/models/*.{yaml,yml,json}` packs
//! 3. Embedded built-in packs (`rust-engine/models/builtin_*.yaml`)
//! 4. Rust `ScopeGCatalog` defaults
//! 5. On-demand offline dependency summaries (`tf-deps`)
//! 6. Heuristic fallback

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use taint::CWE;
use tf_arena::{DeterministicHasher, HashDigest, TaintMask};

use crate::ast_scan;
use crate::sink_args::PosSel;
use crate::summarizer::cwe_to_mask;
use crate::trust::TrustLevel;

pub const BUILTIN_PYTHON_YAML: &str = include_str!("../../../models/builtin_python.yaml");
pub const BUILTIN_PYTHON_CONFIG_YAML: &str =
    include_str!("../../../models/builtin_python_config.yaml");
pub const BUILTIN_JAVA_YAML: &str = include_str!("../../../models/builtin_java.yaml");
pub const BUILTIN_JAVA_CONFIG_YAML: &str =
    include_str!("../../../models/builtin_java_config.yaml");

/// Raw YAML/JSON declarative model pack schema.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModelPack {
    #[serde(default)]
    pub pack: String,
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub sources: Vec<SourceModel>,
    #[serde(default)]
    pub sinks: Vec<SinkModel>,
    #[serde(default)]
    pub propagators: Vec<PropagatorModel>,
    #[serde(default)]
    pub sanitizers: Vec<SanitizerModel>,
    #[serde(default)]
    pub clean_calls: Vec<CleanCallModel>,
    #[serde(default)]
    pub ast_rules: Vec<AstPatternRule>,
    #[serde(default)]
    pub safe_receivers: Vec<SafeReceiverModel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeReceiverModel {
    pub lang: String,
    #[serde(default)]
    pub types: Vec<String>,
    #[serde(default)]
    pub factories: Vec<String>,
    #[serde(default = "default_filewriter_role")]
    pub role: String,
}

fn default_filewriter_role() -> String {
    "filewriter".to_string()
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceModel {
    pub lang: String,
    #[serde(default)]
    pub callee: Option<String>,
    #[serde(default)]
    pub callees: Vec<String>,
    /// `"ALL"` or a single CWE string (`"CWE-89"`).
    #[serde(default = "default_all")]
    pub cwe: String,
    #[serde(default)]
    pub trust: Option<String>,
    #[serde(default)]
    pub allow_method_suffix: bool,
}

fn default_all() -> String {
    "ALL".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SinkModel {
    pub lang: String,
    #[serde(default)]
    pub callee: Option<String>,
    #[serde(default)]
    pub callees: Vec<String>,
    pub cwe: String,
    /// Optional 0-based argument indices gated for taint.
    #[serde(default)]
    pub args: Option<Vec<usize>>,
    /// Python keyword-argument names mapping to dangerous slots (case-insensitive).
    #[serde(default)]
    pub kwargs: Vec<String>,
    /// If `true`, taint flowing on the receiver object reaches the sink.
    #[serde(default)]
    pub receiver: bool,
    /// Explicit opt-in for sinks where every argument position matters.
    #[serde(default)]
    pub any_arg: bool,
    #[serde(default)]
    pub trust: Option<String>,
    #[serde(default)]
    pub allow_method_suffix: bool,
}

impl SinkModel {
    pub fn validate(&self, pack_version: u32, label: &str) -> Result<(), String> {
        if parse_cwe_name(&self.cwe).is_none() {
            return Err(format!(
                "unknown sink CWE '{}' in pack '{label}' ({:?})",
                self.cwe, self.callees
            ));
        }
        if pack_version >= 2 && self.args.is_none() && !self.receiver && !self.any_arg {
            return Err(format!(
                "v{pack_version} sink {:?} in pack '{label}' must specify `args`, `receiver: true`, or `any_arg: true`",
                self.callees
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PropagatorModel {
    pub lang: String,
    #[serde(default)]
    pub callee: Option<String>,
    #[serde(default)]
    pub callees: Vec<String>,
    /// Optional 0-based argument indices that flow to the return value (None = all args).
    #[serde(default)]
    pub args: Option<Vec<usize>>,
    #[serde(default)]
    pub propagate_receiver: bool,
    #[serde(default)]
    pub mutates_receiver: bool,
    #[serde(default)]
    pub trust: Option<String>,
    #[serde(default)]
    pub allow_method_suffix: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SanitizerModel {
    pub lang: String,
    #[serde(default)]
    pub callee: Option<String>,
    #[serde(default)]
    pub callees: Vec<String>,
    pub clears: Vec<String>,
    #[serde(default)]
    pub trust: Option<String>,
    #[serde(default)]
    pub allow_method_suffix: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanCallModel {
    pub lang: String,
    #[serde(default)]
    pub callee: Option<String>,
    #[serde(default)]
    pub callees: Vec<String>,
    #[serde(default)]
    pub allow_method_suffix: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    #[default]
    Call,
    Decorator,
    Annotation,
    Assignment,
    Assert,
    ExceptHandler,
    Chain,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlessScope {
    #[default]
    Call,
    Statement,
    File,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlessClause {
    #[serde(default)]
    pub scope: UnlessScope,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub contains: Option<String>,
}

#[derive(Debug)]
struct CompiledUnless {
    scope: UnlessScope,
    regex: Option<Regex>,
    contains_lower: Option<String>,
    contains_exact: Option<String>,
}

#[derive(Debug)]
struct CompiledAstRule {
    callees_lower: Vec<String>,
    prefilter_literals: Vec<String>,
    prefilter_icase: bool,
    arg_regex_any: Vec<Regex>,
    arg_regex_all: Vec<Regex>,
    header_regex: Option<Regex>,
    body_empty_or_regex: Option<Regex>,
    unless: Vec<CompiledUnless>,
    case_sensitive: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AstPatternRule {
    pub id: String,
    pub lang: String,
    pub cwe: String,
    #[serde(default = "default_severity")]
    pub severity: String,
    pub message: String,
    #[serde(default)]
    pub kind: RuleKind,
    #[serde(default)]
    pub callees: Vec<String>,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub chain: Vec<String>,
    #[serde(default)]
    pub header_regex: Option<String>,
    #[serde(default)]
    pub body_empty_or_regex: Option<String>,
    #[serde(default)]
    pub kwarg_equals: BTreeMap<String, String>,
    #[serde(default)]
    pub arg_contains: Vec<String>,
    #[serde(default)]
    pub arg_regex_any: Vec<String>,
    #[serde(default)]
    pub arg_regex_all: Vec<String>,
    #[serde(default)]
    pub unless_contains: Vec<String>,
    #[serde(default)]
    pub unless: Vec<UnlessClause>,
    #[serde(default)]
    pub match_case: Option<bool>,
    #[serde(skip)]
    compiled: OnceLock<Arc<CompiledAstRule>>,
}

impl Clone for AstPatternRule {
    fn clone(&self) -> Self {
        let compiled = OnceLock::new();
        if let Some(c) = self.compiled.get() {
            let _ = compiled.set(Arc::clone(c));
        }
        Self {
            id: self.id.clone(),
            lang: self.lang.clone(),
            cwe: self.cwe.clone(),
            severity: self.severity.clone(),
            message: self.message.clone(),
            kind: self.kind,
            callees: self.callees.clone(),
            names: self.names.clone(),
            scope: self.scope.clone(),
            chain: self.chain.clone(),
            header_regex: self.header_regex.clone(),
            body_empty_or_regex: self.body_empty_or_regex.clone(),
            kwarg_equals: self.kwarg_equals.clone(),
            arg_contains: self.arg_contains.clone(),
            arg_regex_any: self.arg_regex_any.clone(),
            arg_regex_all: self.arg_regex_all.clone(),
            unless_contains: self.unless_contains.clone(),
            unless: self.unless.clone(),
            match_case: self.match_case,
            compiled,
        }
    }
}

impl AstPatternRule {
    fn compile_inner(&self) -> Result<Arc<CompiledAstRule>, String> {
        let case_sensitive = self.match_case.unwrap_or(self.kind != RuleKind::Call);
        let callees_lower: Vec<String> = self
            .callees
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        let compile_rx = |pat: &str| -> Result<Regex, String> {
            Regex::new(pat).map_err(|e| format!("rule '{}' invalid regex '{pat}': {e}", self.id))
        };
        let mut arg_regex_any = Vec::with_capacity(self.arg_regex_any.len());
        for p in &self.arg_regex_any {
            arg_regex_any.push(compile_rx(p)?);
        }
        let mut arg_regex_all = Vec::with_capacity(self.arg_regex_all.len());
        for p in &self.arg_regex_all {
            arg_regex_all.push(compile_rx(p)?);
        }
        let header_regex = match self.header_regex.as_deref() {
            Some(p) if !p.is_empty() => Some(compile_rx(p)?),
            _ => None,
        };
        let body_empty_or_regex = match self.body_empty_or_regex.as_deref() {
            Some(p) if !p.is_empty() => Some(compile_rx(p)?),
            _ => None,
        };
        let mut unless = Vec::with_capacity(self.unless.len());
        for u in &self.unless {
            let rx = match u.regex.as_deref() {
                Some(p) if !p.is_empty() => Some(compile_rx(p)?),
                _ => None,
            };
            unless.push(CompiledUnless {
                scope: u.scope,
                regex: rx,
                contains_lower: u.contains.as_ref().map(|s| s.to_ascii_lowercase()),
                contains_exact: u.contains.clone(),
            });
        }

        let (prefilter_literals, prefilter_icase) = match self.kind {
            RuleKind::Call => {
                let lits: Vec<String> = self
                    .callees
                    .iter()
                    .map(|c| c.trim())
                    .filter(|c| !c.is_empty())
                    .map(|c| {
                        let tail = c.rsplit('.').next().unwrap_or(c);
                        if case_sensitive {
                            tail.to_string()
                        } else {
                            tail.to_ascii_lowercase()
                        }
                    })
                    .collect();
                (lits, !case_sensitive)
            }
            RuleKind::Decorator | RuleKind::Annotation | RuleKind::Assignment => {
                let src = if !self.names.is_empty() {
                    &self.names
                } else {
                    &self.callees
                };
                let lits = src
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                (lits, false)
            }
            RuleKind::Chain => {
                let lits = self
                    .chain
                    .first()
                    .map(|s| vec![s.trim().to_string()])
                    .unwrap_or_default();
                (lits, false)
            }
            RuleKind::Assert => (vec!["assert".to_string()], false),
            RuleKind::ExceptHandler => {
                let kw = if self.lang.trim().eq_ignore_ascii_case("python") {
                    "except"
                } else {
                    "catch"
                };
                (vec![kw.to_string()], false)
            }
        };

        Ok(Arc::new(CompiledAstRule {
            callees_lower,
            prefilter_literals,
            prefilter_icase,
            arg_regex_any,
            arg_regex_all,
            header_regex,
            body_empty_or_regex,
            unless,
            case_sensitive,
        }))
    }

    pub fn validate(&self) -> Result<(), String> {
        let compiled = self.compile_inner()?;
        let _ = self.compiled.set(compiled);
        Ok(())
    }

    fn compiled(&self) -> Option<&Arc<CompiledAstRule>> {
        if let Some(c) = self.compiled.get() {
            return Some(c);
        }
        match self.compile_inner() {
            Ok(c) => {
                let _ = self.compiled.set(c);
                self.compiled.get()
            }
            Err(_) => None,
        }
    }

    /// Cheap literal prefilter run before `mask_source` so non-matching files allocate nothing.
    pub fn prefilter(&self, code: &str) -> bool {
        let Some(c) = self.compiled() else {
            return false;
        };
        if c.prefilter_literals.is_empty() {
            return false;
        }
        if c.prefilter_icase {
            c.prefilter_literals
                .iter()
                .any(|lit| ast_scan::contains_ascii_icase(code, lit))
        } else {
            c.prefilter_literals.iter().any(|lit| code.contains(lit))
        }
    }

    fn is_valid_trigger(&self) -> bool {
        match self.kind {
            RuleKind::Call => !self.callees.is_empty(),
            RuleKind::Decorator | RuleKind::Annotation | RuleKind::Assignment => {
                !self.names.is_empty() || !self.callees.is_empty()
            }
            RuleKind::Chain => self.chain.len() >= 2,
            RuleKind::Assert | RuleKind::ExceptHandler => true,
        }
    }

    fn regex_filters_match(&self, text: &str) -> bool {
        let Some(c) = self.compiled() else {
            return false;
        };
        if !c.arg_regex_any.is_empty() && !c.arg_regex_any.iter().any(|r| r.is_match(text)) {
            return false;
        }
        if !c.arg_regex_all.iter().all(|r| r.is_match(text)) {
            return false;
        }
        true
    }

    fn unless_hits(
        &self,
        orig: &str,
        masked: &str,
        match_start: usize,
        match_end: usize,
    ) -> bool {
        let Some(c) = self.compiled() else {
            return false;
        };
        if c.unless.is_empty() {
            return false;
        }
        c.unless.iter().any(|u| {
            let slice = match u.scope {
                UnlessScope::Call => orig.get(match_start..match_end).unwrap_or(orig),
                UnlessScope::Statement => {
                    let sr = ast_scan::statement_window(masked, match_start, match_end);
                    orig.get(sr).unwrap_or(orig)
                }
                UnlessScope::File => orig,
            };
            if let Some(rx) = &u.regex {
                if rx.is_match(slice) {
                    return true;
                }
            }
            if c.case_sensitive {
                if let Some(sub) = &u.contains_exact {
                    if slice.contains(sub) {
                        return true;
                    }
                }
            } else if let Some(sub) = &u.contains_lower {
                if ast_scan::contains_ascii_icase(slice, sub) {
                    return true;
                }
            }
            false
        })
    }
}

fn default_severity() -> String {
    "HIGH".to_string()
}

/// Compiled rule hit emitted by `evaluate_ast_pattern_rules`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstRuleMatch {
    pub rule_id: String,
    pub cwe: String,
    pub severity: String,
    pub message: String,
    pub line_number: usize,
}

#[derive(Debug, Clone)]
pub enum ResolvedPackEntry {
    Source {
        mask: TaintMask,
        trust: TrustLevel,
    },
    Sink {
        mask: TaintMask,
        args: Option<Vec<usize>>,
        kwargs: Vec<String>,
        receiver: bool,
        any_arg: bool,
        trust: TrustLevel,
    },
    Propagator {
        args: Option<Vec<usize>>,
        propagate_receiver: bool,
        mutates_receiver: bool,
        trust: TrustLevel,
    },
    Sanitizer {
        kill_mask: TaintMask,
        trust: TrustLevel,
    },
    CleanCall,
}

#[derive(Debug, Clone)]
struct IndexedEntry {
    lang: String,
    canon_lower: String,
    allow_method_suffix: bool,
    priority: u8, // 3 = CLI --models, 2 = workspace .taintflow/models, 1 = built-in YAML
    entry: ResolvedPackEntry,
}

/// Compiled, layered model pack store with deterministic BLAKE3 digest for cache invalidation.
#[derive(Debug, Clone)]
pub struct ModelPackStore {
    exact_index: BTreeMap<(String, String), IndexedEntry>,
    suffix_index: BTreeMap<(String, String), IndexedEntry>,
    ast_rules: Vec<AstPatternRule>,
    safe_receiver_types: BTreeSet<(String, String)>,
    safe_receiver_factories: BTreeSet<(String, String)>,
    output_param_types: BTreeSet<(String, String)>,
    digest: HashDigest,
    loaded_pack_names: Vec<String>,
}

impl Default for ModelPackStore {
    fn default() -> Self {
        Self::builtin_only()
    }
}

impl ModelPackStore {
    pub fn empty() -> Self {
        let mut h = DeterministicHasher::new("tf-summary.model-packs.v1");
        h.update_u32(0);
        Self {
            exact_index: BTreeMap::new(),
            suffix_index: BTreeMap::new(),
            ast_rules: Vec::new(),
            safe_receiver_types: BTreeSet::new(),
            safe_receiver_factories: BTreeSet::new(),
            output_param_types: BTreeSet::new(),
            digest: h.finish(),
            loaded_pack_names: Vec::new(),
        }
    }

    pub fn builtin_only() -> Self {
        Self::load_layered(None, &[])
    }

    /// Loads layered packs in exact precedence order:
    /// `cli_paths` (3) > `<workspace>/.taintflow/models/*.{yaml,yml,json}` (2) > built-in YAML (1).
    pub fn load_layered(workspace_root: Option<&Path>, cli_paths: &[PathBuf]) -> Self {
        let mut hasher = DeterministicHasher::new("tf-summary.model-packs.v1");
        let mut exact_index: BTreeMap<(String, String), IndexedEntry> = BTreeMap::new();
        let mut suffix_index: BTreeMap<(String, String), IndexedEntry> = BTreeMap::new();
        let mut ast_rules_by_id: BTreeMap<String, AstPatternRule> = BTreeMap::new();
        let mut safe_receiver_types: BTreeSet<(String, String)> = BTreeSet::new();
        let mut safe_receiver_factories: BTreeSet<(String, String)> = BTreeSet::new();
        let mut output_param_types: BTreeSet<(String, String)> = BTreeSet::new();
        let mut loaded_pack_names = Vec::new();

        let mut ingest_raw = |label: &str, raw: &str, is_json: bool, priority: u8| {
            hasher.update_str(label);
            hasher.update_u8(priority);
            hasher.update_str(raw);
            let parsed = if is_json {
                parse_json_pack(raw, label)
            } else {
                parse_yaml_pack(raw, label)
            };
            let Some(pack) = parsed else {
                return;
            };
            if !pack.pack.is_empty() {
                loaded_pack_names.push(pack.pack.clone());
            } else {
                loaded_pack_names.push(label.to_string());
            }
            index_pack(
                &pack,
                label,
                priority,
                &mut exact_index,
                &mut suffix_index,
                &mut ast_rules_by_id,
                &mut safe_receiver_types,
                &mut safe_receiver_factories,
                &mut output_param_types,
            );
        };

        // 1. Embedded built-in YAML packs (priority 1)
        ingest_raw("builtin:python.yaml", BUILTIN_PYTHON_YAML, false, 1);
        ingest_raw(
            "builtin:python_config.yaml",
            BUILTIN_PYTHON_CONFIG_YAML,
            false,
            1,
        );
        ingest_raw("builtin:java.yaml", BUILTIN_JAVA_YAML, false, 1);
        ingest_raw(
            "builtin:java_config.yaml",
            BUILTIN_JAVA_CONFIG_YAML,
            false,
            1,
        );

        // 2. Workspace `.taintflow/models/*.{yaml,yml,json}` (priority 2)
        if let Some(root) = workspace_root {
            let ws_models_dir = root.join(".taintflow").join("models");
            for path in collect_model_files(&ws_models_dir) {
                if let Ok(raw) = fs::read_to_string(&path) {
                    let is_json = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
                    ingest_raw(&path.to_string_lossy(), &raw, is_json, 2);
                }
            }
        }

        // 3. Explicit CLI `--models <path>` packs (priority 3)
        for cli_p in cli_paths {
            let files = if cli_p.is_dir() {
                collect_model_files(cli_p)
            } else if cli_p.is_file() {
                vec![cli_p.clone()]
            } else {
                eprintln!(
                    "[taintflow-models] warning: --models path not found: {}",
                    cli_p.display()
                );
                Vec::new()
            };
            for path in files {
                if let Ok(raw) = fs::read_to_string(&path) {
                    let is_json = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
                    ingest_raw(&path.to_string_lossy(), &raw, is_json, 3);
                }
            }
        }

        Self {
            exact_index,
            suffix_index,
            ast_rules: ast_rules_by_id.into_values().collect(),
            safe_receiver_types,
            safe_receiver_factories,
            output_param_types,
            digest: hasher.finish(),
            loaded_pack_names,
        }
    }

    pub fn parse_yaml(raw: &str) -> Result<ModelPack, String> {
        let cleaned = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        serde_yaml::from_str(cleaned).map_err(|e| e.to_string())
    }

    pub fn digest(&self) -> HashDigest {
        self.digest
    }

    pub fn loaded_packs(&self) -> &[String] {
        &self.loaded_pack_names
    }

    pub fn ast_rules(&self) -> &[AstPatternRule] {
        &self.ast_rules
    }

    pub fn is_safe_receiver_type(&self, language: &str, type_name: &str) -> bool {
        let key = (
            language.trim().to_ascii_lowercase(),
            type_name.trim().to_ascii_lowercase(),
        );
        self.safe_receiver_types.contains(&key)
    }

    pub fn is_safe_receiver_factory(&self, language: &str, callee: &str) -> bool {
        let key = (
            language.trim().to_ascii_lowercase(),
            callee.trim().to_ascii_lowercase(),
        );
        self.safe_receiver_factories.contains(&key)
    }

    pub fn is_output_param_type(&self, language: &str, type_name: &str) -> bool {
        let key = (
            language.trim().to_ascii_lowercase(),
            type_name.trim().to_ascii_lowercase(),
        );
        self.output_param_types.contains(&key)
    }

    pub fn is_empty(&self) -> bool {
        self.exact_index.is_empty() && self.suffix_index.is_empty() && self.ast_rules.is_empty()
    }

    /// Looks up the highest-precedence declarative model for `(language, callee)`.
    pub fn lookup(&self, language: &str, callee: &str) -> Option<&ResolvedPackEntry> {
        let lang = language.trim().to_ascii_lowercase();
        let trimmed = callee.trim();
        if trimmed.is_empty() {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();

        // 1. Exact canonical key
        if let Some(hit) = self.exact_index.get(&(lang.clone(), lower.clone())) {
            return Some(&hit.entry);
        }

        // 2. Package-qualified suffix (e.g. `org.springframework...MongoTemplate.find` -> `mongotemplate.find`)
        if let Some(pos) = lower.rfind('.') {
            if let Some(prev) = lower[..pos].rfind('.') {
                let tail = &lower[prev + 1..];
                if let Some(hit) = self.exact_index.get(&(lang.clone(), tail.to_string())) {
                    return Some(&hit.entry);
                }
            }
        }

        // 3. Method-only suffix ONLY when `allow_method_suffix: true`
        if let Some(method) = lower.rsplit('.').next() {
            if let Some(hit) = self.suffix_index.get(&(lang, method.to_string())) {
                return Some(&hit.entry);
            }
        }

        None
    }

    /// Returns `true` if a curated built-in YAML pack (ignoring workspace/CLI overlays)
    /// explicitly defines `(language, callee)`. Used to catch dead shadowed Rust entries.
    pub fn builtin_covers(&self, language: &str, callee: &str) -> bool {
        let lang = language.trim().to_ascii_lowercase();
        let lower = callee.trim().to_ascii_lowercase();
        self.exact_index
            .get(&(lang.clone(), lower.clone()))
            .is_some_and(|h| h.priority == 1)
            || lower.rsplit('.').next().is_some_and(|m| {
                self.suffix_index
                    .get(&(lang, m.to_string()))
                    .is_some_and(|h| h.priority == 1)
            })
    }

    /// Returns `true` if `(language, callee)` is already explicitly covered by a loaded pack.
    pub fn covers(&self, language: &str, callee: &str) -> bool {
        self.lookup(language, callee).is_some()
    }
}

impl ResolvedPackEntry {
    pub fn sink_pos_sel<'a>(
        args: &'a Option<Vec<usize>>,
        receiver: bool,
        any_arg: bool,
    ) -> PosSel<'a> {
        if any_arg {
            PosSel::Any
        } else if let Some(idxs) = args.as_deref() {
            PosSel::Only(idxs)
        } else if receiver {
            PosSel::None
        } else {
            PosSel::Any
        }
    }
}

fn collect_model_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "yaml" | "yml" | "json") {
            out.push(path);
        }
    }
    out.sort();
    out
}

fn parse_yaml_pack(raw: &str, label: &str) -> Option<ModelPack> {
    let cleaned = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    match serde_yaml::from_str::<ModelPack>(cleaned) {
        Ok(pack) => Some(pack),
        Err(err) => {
            eprintln!("[taintflow-models] warning: skipping invalid YAML pack '{label}': {err}");
            None
        }
    }
}

fn parse_json_pack(raw: &str, label: &str) -> Option<ModelPack> {
    let cleaned = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    match serde_json::from_str::<ModelPack>(cleaned) {
        Ok(pack) => Some(pack),
        Err(err) => {
            eprintln!("[taintflow-models] warning: skipping invalid JSON pack '{label}': {err}");
            None
        }
    }
}

fn parse_trust(raw: Option<&str>) -> TrustLevel {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("proven") => TrustLevel::Proven,
        Some("inferred") => TrustLevel::Inferred,
        Some("heuristic") => TrustLevel::Heuristic,
        _ => TrustLevel::Curated,
    }
}

pub fn parse_cwe_name(raw: &str) -> Option<CWE> {
    let norm = raw.trim().to_ascii_uppercase().replace('-', "");
    match norm.as_str() {
        "CWE22" => Some(CWE::CWE22),
        "CWE78" => Some(CWE::CWE78),
        "CWE79" => Some(CWE::CWE79),
        "CWE89" => Some(CWE::CWE89),
        "CWE90" => Some(CWE::CWE90),
        "CWE94" => Some(CWE::CWE94),
        "CWE113" => Some(CWE::CWE113),
        "CWE117" => Some(CWE::CWE117),
        "CWE208" => Some(CWE::CWE208),
        "CWE209" => Some(CWE::CWE209),
        "CWE295" => Some(CWE::CWE295),
        "CWE327" => Some(CWE::CWE327),
        "CWE328" => Some(CWE::CWE328),
        "CWE329" => Some(CWE::CWE329),
        "CWE330" => Some(CWE::CWE330),
        "CWE338" => Some(CWE::CWE338),
        "CWE347" => Some(CWE::CWE347),
        "CWE362" => Some(CWE::CWE362),
        "CWE377" => Some(CWE::CWE377),
        "CWE400" => Some(CWE::CWE400),
        "CWE470" => Some(CWE::CWE470),
        "CWE501" => Some(CWE::CWE501),
        "CWE502" => Some(CWE::CWE502),
        "CWE532" => Some(CWE::CWE532),
        "CWE601" => Some(CWE::CWE601),
        "CWE611" => Some(CWE::CWE611),
        "CWE614" => Some(CWE::CWE614),
        "CWE643" => Some(CWE::CWE643),
        "CWE755" => Some(CWE::CWE755),
        "CWE798" => Some(CWE::CWE798),
        "CWE915" => Some(CWE::CWE915),
        "CWE918" => Some(CWE::CWE918),
        "CWE943" => Some(CWE::CWE943),
        _ => None,
    }
}

fn expand_callees(single: &Option<String>, many: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(c) = single {
        if !c.trim().is_empty() {
            out.push(c.trim().to_string());
        }
    }
    for c in many {
        if !c.trim().is_empty() {
            out.push(c.trim().to_string());
        }
    }
    out
}

fn insert_entry(
    exact_index: &mut BTreeMap<(String, String), IndexedEntry>,
    suffix_index: &mut BTreeMap<(String, String), IndexedEntry>,
    item: IndexedEntry,
) {
    let key = (item.lang.clone(), item.canon_lower.clone());
    let replace_exact = exact_index
        .get(&key)
        .is_none_or(|prev| item.priority >= prev.priority);
    if replace_exact {
        exact_index.insert(key, item.clone());
    }
    if item.allow_method_suffix {
        if let Some(method) = item.canon_lower.rsplit('.').next() {
            let skey = (item.lang.clone(), method.to_string());
            let replace_suffix = suffix_index
                .get(&skey)
                .is_none_or(|prev| item.priority >= prev.priority);
            if replace_suffix {
                suffix_index.insert(skey, item);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn index_pack(
    pack: &ModelPack,
    label: &str,
    priority: u8,
    exact_index: &mut BTreeMap<(String, String), IndexedEntry>,
    suffix_index: &mut BTreeMap<(String, String), IndexedEntry>,
    ast_rules_by_id: &mut BTreeMap<String, AstPatternRule>,
    safe_receiver_types: &mut BTreeSet<(String, String)>,
    safe_receiver_factories: &mut BTreeSet<(String, String)>,
    output_param_types: &mut BTreeSet<(String, String)>,
) {
    for src in &pack.sources {
        let lang = src.lang.trim().to_ascii_lowercase();
        let mask = if src.cwe.trim().eq_ignore_ascii_case("ALL") {
            TaintMask::ALL
        } else if let Some(c) = parse_cwe_name(&src.cwe) {
            cwe_to_mask(c)
        } else {
            eprintln!(
                "[taintflow-models] warning: unknown source CWE '{}' in pack '{label}'",
                src.cwe
            );
            continue;
        };
        let trust = parse_trust(src.trust.as_deref());
        for c in expand_callees(&src.callee, &src.callees) {
            insert_entry(
                exact_index,
                suffix_index,
                IndexedEntry {
                    lang: lang.clone(),
                    canon_lower: c.to_ascii_lowercase(),
                    allow_method_suffix: src.allow_method_suffix,
                    priority,
                    entry: ResolvedPackEntry::Source { mask, trust },
                },
            );
        }
    }

    for sink in &pack.sinks {
        let lang = sink.lang.trim().to_ascii_lowercase();
        let Some(c) = parse_cwe_name(&sink.cwe) else {
            eprintln!(
                "[taintflow-models] error: unknown sink CWE '{}' in pack '{label}'",
                sink.cwe
            );
            continue;
        };
        if let Err(err) = sink.validate(pack.version, label) {
            eprintln!("[taintflow-models] error: {err}");
            continue;
        }
        let mask = cwe_to_mask(c);
        let trust = parse_trust(sink.trust.as_deref());
        for cal in expand_callees(&sink.callee, &sink.callees) {
            insert_entry(
                exact_index,
                suffix_index,
                IndexedEntry {
                    lang: lang.clone(),
                    canon_lower: cal.to_ascii_lowercase(),
                    allow_method_suffix: sink.allow_method_suffix,
                    priority,
                    entry: ResolvedPackEntry::Sink {
                        mask,
                        args: sink.args.clone(),
                        kwargs: sink.kwargs.clone(),
                        receiver: sink.receiver,
                        any_arg: sink.any_arg,
                        trust,
                    },
                },
            );
        }
    }

    for prop in &pack.propagators {
        let lang = prop.lang.trim().to_ascii_lowercase();
        let trust = parse_trust(prop.trust.as_deref());
        for cal in expand_callees(&prop.callee, &prop.callees) {
            insert_entry(
                exact_index,
                suffix_index,
                IndexedEntry {
                    lang: lang.clone(),
                    canon_lower: cal.to_ascii_lowercase(),
                    allow_method_suffix: prop.allow_method_suffix,
                    priority,
                    entry: ResolvedPackEntry::Propagator {
                        args: prop.args.clone(),
                        propagate_receiver: prop.propagate_receiver,
                        mutates_receiver: prop.mutates_receiver,
                        trust,
                    },
                },
            );
        }
    }

    for san in &pack.sanitizers {
        let lang = san.lang.trim().to_ascii_lowercase();
        let mut kill_mask = TaintMask::EMPTY;
        for cwe_str in &san.clears {
            if let Some(c) = parse_cwe_name(cwe_str) {
                kill_mask = kill_mask.union(cwe_to_mask(c));
            } else {
                eprintln!(
                    "[taintflow-models] warning: unknown sanitizer CWE '{cwe_str}' in pack '{label}'"
                );
            }
        }
        if kill_mask.is_empty() {
            continue;
        }
        let trust = parse_trust(san.trust.as_deref());
        for cal in expand_callees(&san.callee, &san.callees) {
            insert_entry(
                exact_index,
                suffix_index,
                IndexedEntry {
                    lang: lang.clone(),
                    canon_lower: cal.to_ascii_lowercase(),
                    allow_method_suffix: san.allow_method_suffix,
                    priority,
                    entry: ResolvedPackEntry::Sanitizer { kill_mask, trust },
                },
            );
        }
    }

    for cc in &pack.clean_calls {
        let lang = cc.lang.trim().to_ascii_lowercase();
        for cal in expand_callees(&cc.callee, &cc.callees) {
            insert_entry(
                exact_index,
                suffix_index,
                IndexedEntry {
                    lang: lang.clone(),
                    canon_lower: cal.to_ascii_lowercase(),
                    allow_method_suffix: cc.allow_method_suffix,
                    priority,
                    entry: ResolvedPackEntry::CleanCall,
                },
            );
        }
    }

    for rule in &pack.ast_rules {
        if rule.id.trim().is_empty() || !rule.is_valid_trigger() {
            continue;
        }
        let compiled = rule.clone();
        if let Err(err) = compiled.validate() {
            eprintln!("[taintflow-models] warning: skipping invalid ast_rule in '{label}': {err}");
            continue;
        }
        ast_rules_by_id.insert(compiled.id.clone(), compiled);
    }

    for sr in &pack.safe_receivers {
        let lang = sr.lang.trim().to_ascii_lowercase();
        let is_output_param = sr.role.trim().eq_ignore_ascii_case("output_param");
        for ty in &sr.types {
            let t = ty.trim().to_ascii_lowercase();
            if !t.is_empty() {
                if is_output_param {
                    output_param_types.insert((lang.clone(), t));
                } else {
                    safe_receiver_types.insert((lang.clone(), t));
                }
            }
        }
        for fac in &sr.factories {
            let f = fac.trim().to_ascii_lowercase();
            if !f.is_empty() {
                safe_receiver_factories.insert((lang.clone(), f));
            }
        }
    }
}

/// Evaluates stateless YAML `ast_rules` against a single source file deterministically.
/// Uses zero-allocation prefiltering and lazy masked-text scanning so warm rescans stay fast
/// and comments/string literals never trigger false positives or break paren balancing.
pub fn evaluate_ast_pattern_rules(
    rules: &[AstPatternRule],
    language: &str,
    code: &str,
) -> Vec<AstRuleMatch> {
    if rules.is_empty() || code.is_empty() {
        return Vec::new();
    }
    let lang_low = language.trim().to_ascii_lowercase();
    let candidates: Vec<&AstPatternRule> = rules
        .iter()
        .filter(|r| r.lang.trim().eq_ignore_ascii_case(&lang_low) && r.prefilter(code))
        .collect();
    if candidates.is_empty() {
        return Vec::new();
    }

    let masked = ast_scan::mask_source(&lang_low, code);
    let starts = ast_scan::line_starts(code);
    let mut hits = Vec::new();
    let mut seen: BTreeSet<(String, usize)> = BTreeSet::new();

    for rule in candidates {
        let Some(comp) = rule.compiled() else {
            continue;
        };
        let cwe_norm = rule.cwe.trim().to_ascii_uppercase().replace('-', "");
        let severity_raw = rule.severity.trim().to_ascii_uppercase();
        let severity = if severity_raw.is_empty() {
            "HIGH".to_string()
        } else {
            severity_raw
        };
        let push_hit = |line_number: usize,
                        seen: &mut BTreeSet<(String, usize)>,
                        hits: &mut Vec<AstRuleMatch>| {
            if seen.insert((rule.id.clone(), line_number)) {
                hits.push(AstRuleMatch {
                    rule_id: rule.id.clone(),
                    cwe: cwe_norm.clone(),
                    severity: severity.clone(),
                    message: rule.message.clone(),
                    line_number,
                });
            }
        };

        match rule.kind {
            RuleKind::Call => {
                for callee in &comp.callees_lower {
                    let windows = if comp.case_sensitive {
                        let exact = rule
                            .callees
                            .iter()
                            .find(|c| c.trim().eq_ignore_ascii_case(callee))
                            .map(|c| c.trim())
                            .unwrap_or(callee.as_str());
                        ast_scan::find_call_windows(&masked, exact, true)
                    } else {
                        ast_scan::find_call_windows(&masked, callee, false)
                    };
                    for range in windows {
                        let win_orig = code.get(range.clone()).unwrap_or("");
                        let win_low = win_orig.to_ascii_lowercase();
                        let win_compact: String =
                            win_low.chars().filter(|c| !c.is_whitespace()).collect();

                        // Legacy `kwarg_equals`
                        let kwargs_ok = rule.kwarg_equals.iter().all(|(k, v)| {
                            let kl = k.trim().to_ascii_lowercase();
                            let vl = v.trim().to_ascii_lowercase();
                            win_compact.contains(&format!("{kl}={vl}"))
                                || win_compact.contains(&format!("{kl}=\"{vl}\""))
                                || win_compact.contains(&format!("{kl}='{vl}'"))
                        });
                        if !kwargs_ok {
                            continue;
                        }

                        // Legacy `arg_contains`
                        let args_ok = rule
                            .arg_contains
                            .iter()
                            .all(|sub| win_low.contains(&sub.to_ascii_lowercase()));
                        if !args_ok {
                            continue;
                        }

                        // Legacy `unless_contains`
                        let suppressed_legacy = !rule.unless_contains.is_empty()
                            && rule
                                .unless_contains
                                .iter()
                                .any(|g| win_low.contains(&g.to_ascii_lowercase()));
                        if suppressed_legacy {
                            continue;
                        }

                        if !rule.regex_filters_match(win_orig) {
                            continue;
                        }
                        if rule.unless_hits(code, &masked, range.start, range.end) {
                            continue;
                        }
                        let line_number = ast_scan::line_of(&starts, range.start);
                        push_hit(line_number, &mut seen, &mut hits);
                    }
                }
            }
            RuleKind::Decorator | RuleKind::Annotation => {
                let names = if !rule.names.is_empty() {
                    &rule.names
                } else {
                    &rule.callees
                };
                for name in names {
                    for range in ast_scan::find_decorators(&masked, name.trim(), &lang_low) {
                        let text = code.get(range.clone()).unwrap_or("");
                        if !rule.regex_filters_match(text) {
                            continue;
                        }
                        if rule.unless_hits(code, &masked, range.start, range.end) {
                            continue;
                        }
                        push_hit(ast_scan::line_of(&starts, range.start), &mut seen, &mut hits);
                    }
                }
            }
            RuleKind::Assignment => {
                let names = if !rule.names.is_empty() {
                    &rule.names
                } else {
                    &rule.callees
                };
                for name in names {
                    for range in
                        ast_scan::find_assignments(&masked, name.trim(), rule.scope.as_deref())
                    {
                        let text = code.get(range.clone()).unwrap_or("");
                        if !rule.regex_filters_match(text) {
                            continue;
                        }
                        if rule.unless_hits(code, &masked, range.start, range.end) {
                            continue;
                        }
                        push_hit(ast_scan::line_of(&starts, range.start), &mut seen, &mut hits);
                    }
                }
            }
            RuleKind::Assert => {
                for range in ast_scan::find_asserts(&masked) {
                    let text = code.get(range.clone()).unwrap_or("");
                    if !rule.regex_filters_match(text) {
                        continue;
                    }
                    if rule.unless_hits(code, &masked, range.start, range.end) {
                        continue;
                    }
                    push_hit(ast_scan::line_of(&starts, range.start), &mut seen, &mut hits);
                }
            }
            RuleKind::ExceptHandler => {
                for h in ast_scan::find_except_handlers(&masked, &lang_low) {
                    if let Some(hrx) = &comp.header_regex {
                        if !hrx.is_match(&h.header_masked) {
                            continue;
                        }
                    }
                    if let Some(brx) = &comp.body_empty_or_regex {
                        if !brx.is_match(&h.body_masked_trimmed) {
                            continue;
                        }
                    }
                    let text = code.get(h.range.clone()).unwrap_or("");
                    if !rule.regex_filters_match(text) {
                        continue;
                    }
                    if rule.unless_hits(code, &masked, h.range.start, h.range.end) {
                        continue;
                    }
                    push_hit(
                        ast_scan::line_of(&starts, h.range.start),
                        &mut seen,
                        &mut hits,
                    );
                }
            }
            RuleKind::Chain => {
                for range in ast_scan::find_chains(&masked, &rule.chain) {
                    let text = code.get(range.clone()).unwrap_or("");
                    if !rule.regex_filters_match(text) {
                        continue;
                    }
                    if rule.unless_hits(code, &masked, range.start, range.end) {
                        continue;
                    }
                    push_hit(ast_scan::line_of(&starts, range.start), &mut seen, &mut hits);
                }
            }
        }
    }

    hits
}
