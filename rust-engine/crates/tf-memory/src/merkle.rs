//! Deterministic BLAKE3 Merkle keying, AnalysisEpoch, and Recorded Environment Queries.

use serde::{Deserialize, Serialize};
use tf_arena::{DeterministicHasher, HashDigest};
use tf_summary::{CanonicalIrHash, MutationMode};

pub const SUMMARY_SCHEMA_VERSION: u32 = 2;

/// Engine configuration epoch included in every Merkle key.
/// Changing any field invalidates stale cached summaries cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisEpoch {
    pub engine_version: String,
    pub ir_version: u32,
    pub rulepack_hash: HashDigest,
    pub k_limit: u32,
    pub mutation_mode: MutationMode,
}

impl AnalysisEpoch {
    pub fn digest(&self) -> HashDigest {
        let mut h = DeterministicHasher::new("tf-memory.epoch.v1");
        h.update_u32(SUMMARY_SCHEMA_VERSION);
        h.update_str(&self.engine_version);
        h.update_u32(self.ir_version);
        h.update_digest(&self.rulepack_hash);
        h.update_u32(self.k_limit);
        h.update_u8(match self.mutation_mode {
            MutationMode::Receiver => 0,
            MutationMode::Aliased => 1,
        });
        h.finish()
    }
}

/// Non-local lookup kind recorded during resolution/summarization so hidden
/// dependency changes (new Java subclass, DI bean, Python import/MRO) invalidate callers.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum EnvQueryKind {
    SubtypesOf,
    ResolveDiBean,
    ResolveImport,
    ClassMro,
}

impl EnvQueryKind {
    #[inline]
    pub const fn tag(self) -> u8 {
        match self {
            Self::SubtypesOf => 1,
            Self::ResolveDiBean => 2,
            Self::ResolveImport => 3,
            Self::ClassMro => 4,
        }
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct RecordedEnvQuery {
    pub kind: EnvQueryKind,
    pub subject: String,
    pub result_hash: HashDigest,
}

impl RecordedEnvQuery {
    /// Deterministically hashes a list of result strings (sorted & deduplicated) for an env query.
    pub fn hash_string_list(kind: EnvQueryKind, subject: &str, values: &[String]) -> HashDigest {
        let mut sorted: Vec<&str> = values.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        sorted.dedup();
        let mut h = DeterministicHasher::new("tf-memory.env-query-result.v1");
        h.update_u8(kind.tag());
        h.update_str(subject);
        h.update_u32(sorted.len() as u32);
        for v in sorted {
            h.update_str(v);
        }
        h.finish()
    }

    pub fn from_strings(kind: EnvQueryKind, subject: impl Into<String>, values: &[String]) -> Self {
        let subj = subject.into();
        let result_hash = Self::hash_string_list(kind, &subj, values);
        Self {
            kind,
            subject: subj,
            result_hash,
        }
    }
}

/// Named model dependency hash `(model_id, model_hash)`.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct ModelDigest {
    pub model_id: String,
    pub model_hash: HashDigest,
}

/// Computes the deterministic BLAKE3 Merkle key for a function summary:
/// `BLAKE3(alpha_ir_hash, sorted(callee_summary_hashes), sorted(env_queries), sorted(model_hashes), epoch_hash)`.
pub fn compute_merkle_key(
    alpha_ir_hash: CanonicalIrHash,
    callee_summary_hashes: &[HashDigest],
    env_queries: &[RecordedEnvQuery],
    model_hashes: &[ModelDigest],
    epoch_hash: HashDigest,
) -> HashDigest {
    let mut sorted_callees = callee_summary_hashes.to_vec();
    sorted_callees.sort();
    sorted_callees.dedup();

    let mut sorted_queries = env_queries.to_vec();
    sorted_queries.sort();
    sorted_queries.dedup();

    let mut sorted_models = model_hashes.to_vec();
    sorted_models.sort();
    sorted_models.dedup();

    let mut h = DeterministicHasher::new("tf-memory.merkle-key.v1");
    h.update_digest(&alpha_ir_hash.0);

    h.update_u32(sorted_callees.len() as u32);
    for ch in &sorted_callees {
        h.update_digest(ch);
    }

    h.update_u32(sorted_queries.len() as u32);
    for q in &sorted_queries {
        h.update_u8(q.kind.tag());
        h.update_str(&q.subject);
        h.update_digest(&q.result_hash);
    }

    h.update_u32(sorted_models.len() as u32);
    for m in &sorted_models {
        h.update_str(&m.model_id);
        h.update_digest(&m.model_hash);
    }

    h.update_digest(&epoch_hash);
    h.finish()
}

/// Computes a function-scoped deterministic BLAKE3 Merkle key so two distinct
/// functions with structurally identical bodies (e.g. different DTO setters/getters)
/// never overwrite each other in persistent storage.
pub fn compute_scoped_merkle_key(
    fn_key: &str,
    alpha_ir_hash: CanonicalIrHash,
    callee_summary_hashes: &[HashDigest],
    env_queries: &[RecordedEnvQuery],
    model_hashes: &[ModelDigest],
    epoch_hash: HashDigest,
) -> HashDigest {
    let base = compute_merkle_key(
        alpha_ir_hash,
        callee_summary_hashes,
        env_queries,
        model_hashes,
        epoch_hash,
    );
    let mut h = DeterministicHasher::new("tf-memory.scoped-merkle-key.v1");
    h.update_str(fn_key);
    h.update_digest(&base);
    h.finish()
}
