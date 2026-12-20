//! `SummaryStore` trait + `RedbSummaryStore` (`redb` + `postcard` + BLAKE3 checksums).

use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::Mutex;
use tf_arena::{DeterministicHasher, HashDigest};
use tf_summary::{rehydrate_trust, CanonicalIrHash, FunctionSummary, TrustLevel};

use crate::merkle::{EnvQueryKind, RecordedEnvQuery, SUMMARY_SCHEMA_VERSION};

const SUMMARIES_TABLE: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("summaries");
const INDEX_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("fn_index");
const CLASSIC_FINDINGS_TABLE: TableDefinition<&[u8; 32], &[u8]> =
    TableDefinition::new("classic_findings_v2");
const CLASSIC_SUMMARY_BUNDLES_TABLE: TableDefinition<&[u8; 32], &[u8]> =
    TableDefinition::new("classic_summary_bundles_v2");
const LAST_INDEX_KEY: &str = "latest_index_v1";

/// Wraps arbitrary serialized payload bytes in a BLAKE3-checksummed envelope.
pub fn checksum_seal_bytes(payload: &[u8]) -> StoreResult<Vec<u8>> {
    let checksum = compute_payload_checksum(payload).0;
    let env = ChecksummedEnvelope {
        payload: payload.to_vec(),
        checksum,
    };
    postcard::to_allocvec(&env).map_err(|e| StoreError::Codec(e.to_string()))
}

/// Verifies and unwraps a BLAKE3-checksummed byte envelope; returns `None` on corruption.
pub fn checksum_unseal_bytes(bytes: &[u8]) -> Option<Vec<u8>> {
    let env: ChecksummedEnvelope = postcard::from_bytes(bytes).ok()?;
    let actual = compute_payload_checksum(&env.payload);
    if actual.0 != env.checksum {
        return None;
    }
    Some(env.payload)
}

#[derive(Debug, Clone)]
pub enum StoreError {
    Io(String),
    Backend(String),
    Codec(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(m) => write!(f, "store io error: {m}"),
            Self::Backend(m) => write!(f, "store backend error: {m}"),
            Self::Codec(m) => write!(f, "store codec error: {m}"),
        }
    }
}

impl std::error::Error for StoreError {}

pub type StoreResult<T> = Result<T, StoreError>;

/// Cached Tier 1 / Tier 2 verdict for a sink edge inside `FunctionSummary` so
/// warm 0-parse cache hits reproduce identical witnesses & guard filtering without re-parsing AST/IR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedSinkVerdict {
    pub rel_sink_line: u32,
    pub cwe_code: String,
    pub sink_callee: String,
    pub suppress_intel_finding: bool,
    pub extra_steps: Vec<(u32, String, TrustLevel)>,
    pub budget_exceeded: Option<usize>,
}

/// Persisted record payload stored under `merkle_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedSummaryRecord {
    pub schema_version: u32,
    pub epoch_hash: HashDigest,
    pub merkle_key: HashDigest,
    pub summary: FunctionSummary,
    pub env_queries: Vec<RecordedEnvQuery>,
    /// Maximum trust recorded at write time; cache read NEVER promotes above this.
    pub recorded_trust_cap: TrustLevel,
    #[serde(default)]
    pub sink_verdicts: Vec<CachedSinkVerdict>,
}

impl CachedSummaryRecord {
    pub fn new(
        epoch_hash: HashDigest,
        merkle_key: HashDigest,
        summary: FunctionSummary,
        env_queries: Vec<RecordedEnvQuery>,
    ) -> Self {
        Self::with_verdicts(epoch_hash, merkle_key, summary, env_queries, Vec::new())
    }

    pub fn with_verdicts(
        epoch_hash: HashDigest,
        merkle_key: HashDigest,
        summary: FunctionSummary,
        env_queries: Vec<RecordedEnvQuery>,
        sink_verdicts: Vec<CachedSinkVerdict>,
    ) -> Self {
        let recorded_trust_cap = summary.trust;
        Self {
            schema_version: SUMMARY_SCHEMA_VERSION,
            epoch_hash,
            merkle_key,
            summary,
            env_queries,
            recorded_trust_cap,
            sink_verdicts,
        }
    }

    /// Rehydration invariant: never upgrades `TrustLevel` on read.
    pub fn enforce_no_trust_promotion(&mut self) {
        let hard_cap = if self.summary.is_widened {
            TrustLevel::Heuristic
        } else {
            self.recorded_trust_cap
        };
        self.summary.trust = rehydrate_trust(self.summary.trust, hard_cap);
        if self.summary.is_widened {
            for edge in &mut self.summary.edges {
                edge.trust = TrustLevel::Heuristic;
            }
        }
    }
}

/// On-disk envelope with explicit BLAKE3 payload integrity checksum.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChecksummedEnvelope {
    payload: Vec<u8>,
    checksum: [u8; 32],
}

impl ChecksummedEnvelope {
    fn seal(record: &CachedSummaryRecord) -> StoreResult<Vec<u8>> {
        let payload =
            postcard::to_allocvec(record).map_err(|e| StoreError::Codec(e.to_string()))?;
        let checksum = compute_payload_checksum(&payload).0;
        let env = Self { payload, checksum };
        postcard::to_allocvec(&env).map_err(|e| StoreError::Codec(e.to_string()))
    }

    fn unseal(bytes: &[u8], expected_epoch: HashDigest) -> Option<CachedSummaryRecord> {
        let env: Self = postcard::from_bytes(bytes).ok()?;
        let actual = compute_payload_checksum(&env.payload);
        if actual.0 != env.checksum {
            return None;
        }
        let mut rec: CachedSummaryRecord = postcard::from_bytes(&env.payload).ok()?;
        if rec.schema_version != SUMMARY_SCHEMA_VERSION || rec.epoch_hash != expected_epoch {
            return None;
        }
        rec.enforce_no_trust_promotion();
        Some(rec)
    }
}

fn compute_payload_checksum(payload: &[u8]) -> HashDigest {
    let mut h = DeterministicHasher::new("tf-memory.record-checksum.v1");
    h.update_bytes(payload);
    h.finish()
}

/// Persisted function index mapping canonical function key -> last-seen Merkle & env-query state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnIndexEntry {
    pub fn_key: String,
    pub merkle_key: HashDigest,
    pub summary_hash: HashDigest,
    pub env_queries: Vec<RecordedEnvQuery>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedFnParseMeta {
    pub fn_key: String,
    pub fn_name: String,
    pub enclosing_type: Option<String>,
    pub fn_start_line: u32,
    pub params: Vec<String>,
    pub alpha_ir_hash: CanonicalIrHash,
    pub callee_names: Vec<String>,
    pub env_query_subjects: Vec<(EnvQueryKind, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedGapEvent {
    pub symbol: String,
    pub file_path: String,
    pub line: u32,
    pub assumption: String,
    pub sink_reachable: bool,
    pub tainted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedFileMeta {
    pub file_blake3: HashDigest,
    pub language: String,
    pub functions: Vec<CachedFnParseMeta>,
    pub ast_gaps: Vec<CachedGapEvent>,
    pub imports: Vec<(String, String)>,
    pub direct_subtypes: Vec<(String, String)>,
    pub di_bindings: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectIndexSnapshot {
    pub epoch_hash: HashDigest,
    pub entries: BTreeMap<String, FnIndexEntry>,
    #[serde(default)]
    pub files: BTreeMap<String, CachedFileMeta>,
}

/// Swappable persistence abstraction (`Scope G` / local project store).
pub trait SummaryStore: Send + Sync {
    fn get(
        &self,
        key: &HashDigest,
        expected_epoch: HashDigest,
    ) -> StoreResult<Option<CachedSummaryRecord>>;
    fn put(&self, record: &CachedSummaryRecord) -> StoreResult<()>;
    /// Writes all dirty summary records and the index snapshot in a single atomic transaction.
    fn put_batch_and_index(
        &self,
        records: &[CachedSummaryRecord],
        snapshot: &ProjectIndexSnapshot,
    ) -> StoreResult<()>;
    fn delete(&self, key: &HashDigest) -> StoreResult<()>;
    fn load_index(&self, expected_epoch: HashDigest) -> StoreResult<Option<ProjectIndexSnapshot>>;
    fn save_index(&self, snapshot: &ProjectIndexSnapshot) -> StoreResult<()>;
    fn logical_bytes(&self) -> u64;
    fn store_bytes(&self) -> u64;
    fn compact(&self) -> StoreResult<bool>;
    fn clear(&self) -> StoreResult<()>;
    /// Loads per-file classic findings blobs ONLY (never touches `classic_summary_bundles_v2`).
    fn get_classic_findings_batch(&self, keys: &[[u8; 32]]) -> StoreResult<Vec<Option<Vec<u8>>>> {
        Ok(vec![None; keys.len()])
    }
    /// Lazily loads per-file classic `FileSummaryBundle` blobs (called only when dirty files exist).
    fn get_classic_summary_bundles_batch(
        &self,
        keys: &[[u8; 32]],
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        Ok(vec![None; keys.len()])
    }
    /// Atomically writes dirty classic findings and summary bundles and prunes deleted keys from both tables.
    fn put_classic_split_batch(
        &self,
        _findings_entries: &[([u8; 32], Vec<u8>)],
        _bundle_entries: &[([u8; 32], Vec<u8>)],
        _keep_keys: &[[u8; 32]],
    ) -> StoreResult<()> {
        Ok(())
    }
    /// Checks via read transaction whether stale classic keys exist and prunes both tables only if needed.
    fn prune_classic_stale_if_needed(&self, _keep_keys: &[[u8; 32]]) -> StoreResult<bool> {
        Ok(false)
    }
}

/// Pure in-memory store (used for `--no-cache` or ephemeral unit tests).
#[derive(Default)]
pub struct InMemorySummaryStore {
    records: Mutex<BTreeMap<HashDigest, Vec<u8>>>,
    index: Mutex<Option<Vec<u8>>>,
}

impl InMemorySummaryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SummaryStore for InMemorySummaryStore {
    fn get(
        &self,
        key: &HashDigest,
        expected_epoch: HashDigest,
    ) -> StoreResult<Option<CachedSummaryRecord>> {
        let guard = self
            .records
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some(bytes) = guard.get(key) else {
            return Ok(None);
        };
        Ok(ChecksummedEnvelope::unseal(bytes, expected_epoch))
    }

    fn put(&self, record: &CachedSummaryRecord) -> StoreResult<()> {
        let bytes = ChecksummedEnvelope::seal(record)?;
        let mut guard = self
            .records
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        guard.insert(record.merkle_key, bytes);
        Ok(())
    }

    fn put_batch_and_index(
        &self,
        records: &[CachedSummaryRecord],
        snapshot: &ProjectIndexSnapshot,
    ) -> StoreResult<()> {
        {
            let mut guard = self
                .records
                .lock()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            for record in records {
                let bytes = ChecksummedEnvelope::seal(record)?;
                guard.insert(record.merkle_key, bytes);
            }
        }
        self.save_index(snapshot)
    }

    fn delete(&self, key: &HashDigest) -> StoreResult<()> {
        let mut guard = self
            .records
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        guard.remove(key);
        Ok(())
    }

    fn load_index(&self, expected_epoch: HashDigest) -> StoreResult<Option<ProjectIndexSnapshot>> {
        let guard = self
            .index
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some(bytes) = guard.as_ref() else {
            return Ok(None);
        };
        let Ok(env) = postcard::from_bytes::<ChecksummedEnvelope>(bytes) else {
            return Ok(None);
        };
        if compute_payload_checksum(&env.payload).0 != env.checksum {
            return Ok(None);
        }
        let Ok(snap) = postcard::from_bytes::<ProjectIndexSnapshot>(&env.payload) else {
            return Ok(None);
        };
        if snap.epoch_hash != expected_epoch {
            return Ok(None);
        }
        Ok(Some(snap))
    }

    fn save_index(&self, snapshot: &ProjectIndexSnapshot) -> StoreResult<()> {
        let payload =
            postcard::to_allocvec(snapshot).map_err(|e| StoreError::Codec(e.to_string()))?;
        let checksum = compute_payload_checksum(&payload).0;
        let bytes = postcard::to_allocvec(&ChecksummedEnvelope { payload, checksum })
            .map_err(|e| StoreError::Codec(e.to_string()))?;
        let mut guard = self
            .index
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        *guard = Some(bytes);
        Ok(())
    }

    fn logical_bytes(&self) -> u64 {
        let rec_bytes: u64 = self
            .records
            .lock()
            .map(|g| g.values().map(|v| v.len() as u64).sum())
            .unwrap_or(0);
        let idx_bytes: u64 = self
            .index
            .lock()
            .map(|g| g.as_ref().map_or(0, |v| v.len() as u64))
            .unwrap_or(0);
        rec_bytes + idx_bytes
    }

    fn store_bytes(&self) -> u64 {
        self.logical_bytes()
    }

    fn compact(&self) -> StoreResult<bool> {
        Ok(false)
    }

    fn clear(&self) -> StoreResult<()> {
        if let Ok(mut g) = self.records.lock() {
            g.clear();
        }
        if let Ok(mut idx) = self.index.lock() {
            *idx = None;
        }
        Ok(())
    }
}

/// Persistent `redb` + `postcard` + BLAKE3-checksummed summary store.
pub struct RedbSummaryStore {
    db: Mutex<Database>,
    path: std::path::PathBuf,
}

impl RedbSummaryStore {
    /// Opens (or initializes) a `redb` store at `path`.
    ///
    /// If the existing file is corrupted or unreadable by `redb`, logs a warning
    /// and cleanly recreates the database file (fail-open).
    pub fn open_or_recover(path: &Path) -> StoreResult<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| StoreError::Io(e.to_string()))?;
        }

        let db = match Database::builder()
            .set_cache_size(4 * 1024 * 1024)
            .create(path)
        {
            Ok(db) => db,
            Err(first_err) => {
                eprintln!(
                    "[taintflow-memory] warning: resetting corrupt cache at {:?}: {}",
                    path, first_err
                );
                let _ = std::fs::remove_file(path);
                Database::builder()
                    .set_cache_size(4 * 1024 * 1024)
                    .create(path)
                    .map_err(|e| StoreError::Backend(e.to_string()))?
            }
        };

        // Check via read transaction first so warm 0-edit opens perform ZERO write transactions!
        let tables_exist = db.begin_read().ok().is_some_and(|rx| {
            rx.open_table(SUMMARIES_TABLE).is_ok()
                && rx.open_table(INDEX_TABLE).is_ok()
                && rx.open_table(CLASSIC_FINDINGS_TABLE).is_ok()
                && rx.open_table(CLASSIC_SUMMARY_BUNDLES_TABLE).is_ok()
        });
        if !tables_exist {
            let tx = db
                .begin_write()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            {
                let _ = tx
                    .open_table(SUMMARIES_TABLE)
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
                let _ = tx
                    .open_table(INDEX_TABLE)
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
                let _ = tx
                    .open_table(CLASSIC_FINDINGS_TABLE)
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
                let _ = tx
                    .open_table(CLASSIC_SUMMARY_BUNDLES_TABLE)
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
            }
            tx.commit()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        }

        Ok(Self {
            db: Mutex::new(db),
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Overwrites raw bytes in the summaries table (used in corruption-recovery tests).
    pub fn write_raw_for_test(&self, key: &HashDigest, raw_bytes: &[u8]) -> StoreResult<()> {
        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tx = db
            .begin_write()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        {
            let mut tbl = tx
                .open_table(SUMMARIES_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            tbl.insert(&key.0, raw_bytes)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    /// Overwrites raw bytes in `classic_summary_bundles_v2` (used in lazy-read tests).
    pub fn write_raw_classic_bundle_for_test(
        &self,
        key: &[u8; 32],
        raw_bytes: &[u8],
    ) -> StoreResult<()> {
        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tx = db
            .begin_write()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        {
            let mut tbl = tx
                .open_table(CLASSIC_SUMMARY_BUNDLES_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            tbl.insert(key, raw_bytes)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    /// Returns the number of rows currently stored in `classic_summary_bundles_v2`.
    pub fn classic_summary_bundle_count(&self) -> StoreResult<u64> {
        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rx = db
            .begin_read()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tbl = rx
            .open_table(CLASSIC_SUMMARY_BUNDLES_TABLE)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        tbl.len().map_err(|e| StoreError::Backend(e.to_string()))
    }

    /// Returns the number of rows currently stored in `classic_findings_v2`.
    pub fn classic_findings_count(&self) -> StoreResult<u64> {
        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rx = db
            .begin_read()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tbl = rx
            .open_table(CLASSIC_FINDINGS_TABLE)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        tbl.len().map_err(|e| StoreError::Backend(e.to_string()))
    }
}

impl RedbSummaryStore {
    fn logical_bytes_locked(&self, db: &Database) -> u64 {
        let Ok(rx) = db.begin_read() else {
            return 0;
        };
        let mut total = 0u64;
        if let Ok(tbl) = rx.open_table(SUMMARIES_TABLE) {
            if let Ok(iter) = tbl.iter() {
                for entry in iter.flatten() {
                    total += 32 + entry.1.value().len() as u64;
                }
            }
        }
        if let Ok(idx_tbl) = rx.open_table(INDEX_TABLE) {
            if let Ok(Some(v)) = idx_tbl.get(LAST_INDEX_KEY) {
                total += LAST_INDEX_KEY.len() as u64 + v.value().len() as u64;
            }
        }
        total
    }
}

impl SummaryStore for RedbSummaryStore {
    fn get(
        &self,
        key: &HashDigest,
        expected_epoch: HashDigest,
    ) -> StoreResult<Option<CachedSummaryRecord>> {
        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rx = db
            .begin_read()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tbl = rx
            .open_table(SUMMARIES_TABLE)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some(val) = tbl
            .get(&key.0)
            .map_err(|e| StoreError::Backend(e.to_string()))?
        else {
            return Ok(None);
        };
        Ok(ChecksummedEnvelope::unseal(val.value(), expected_epoch))
    }

    fn put(&self, record: &CachedSummaryRecord) -> StoreResult<()> {
        let bytes = ChecksummedEnvelope::seal(record)?;
        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tx = db
            .begin_write()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        {
            let mut tbl = tx
                .open_table(SUMMARIES_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            tbl.insert(&record.merkle_key.0, bytes.as_slice())
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    fn put_batch_and_index(
        &self,
        records: &[CachedSummaryRecord],
        snapshot: &ProjectIndexSnapshot,
    ) -> StoreResult<()> {
        let mut encoded: Vec<([u8; 32], Vec<u8>)> = Vec::with_capacity(records.len());
        for record in records {
            encoded.push((record.merkle_key.0, ChecksummedEnvelope::seal(record)?));
        }

        let idx_payload =
            postcard::to_allocvec(snapshot).map_err(|e| StoreError::Codec(e.to_string()))?;
        let idx_checksum = compute_payload_checksum(&idx_payload).0;
        let idx_bytes = postcard::to_allocvec(&ChecksummedEnvelope {
            payload: idx_payload,
            checksum: idx_checksum,
        })
        .map_err(|e| StoreError::Codec(e.to_string()))?;

        let mut db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tx = db
            .begin_write()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        {
            let mut tbl = tx
                .open_table(SUMMARIES_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            for (k, v) in &encoded {
                tbl.insert(k, v.as_slice())
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
            }
            let mut idx_tbl = tx
                .open_table(INDEX_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            idx_tbl
                .insert(LAST_INDEX_KEY, idx_bytes.as_slice())
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        // Compact only when dead-page bloat is >4x logical payload and file > 512 KiB
        let file_bytes = std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        if file_bytes > 512 * 1024 {
            let logical = self.logical_bytes_locked(&db);
            if file_bytes > logical.saturating_mul(4).max(512 * 1024) {
                let _ = db.compact();
            }
        }
        Ok(())
    }

    fn delete(&self, key: &HashDigest) -> StoreResult<()> {
        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tx = db
            .begin_write()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        {
            let mut tbl = tx
                .open_table(SUMMARIES_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let _ = tbl
                .remove(&key.0)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    fn load_index(&self, expected_epoch: HashDigest) -> StoreResult<Option<ProjectIndexSnapshot>> {
        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rx = db
            .begin_read()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tbl = rx
            .open_table(INDEX_TABLE)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some(val) = tbl
            .get(LAST_INDEX_KEY)
            .map_err(|e| StoreError::Backend(e.to_string()))?
        else {
            return Ok(None);
        };
        let Ok(env) = postcard::from_bytes::<ChecksummedEnvelope>(val.value()) else {
            return Ok(None);
        };
        if compute_payload_checksum(&env.payload).0 != env.checksum {
            return Ok(None);
        }
        let Ok(snap) = postcard::from_bytes::<ProjectIndexSnapshot>(&env.payload) else {
            return Ok(None);
        };
        if snap.epoch_hash != expected_epoch {
            return Ok(None);
        }
        Ok(Some(snap))
    }

    fn save_index(&self, snapshot: &ProjectIndexSnapshot) -> StoreResult<()> {
        let payload =
            postcard::to_allocvec(snapshot).map_err(|e| StoreError::Codec(e.to_string()))?;
        let checksum = compute_payload_checksum(&payload).0;
        let bytes = postcard::to_allocvec(&ChecksummedEnvelope { payload, checksum })
            .map_err(|e| StoreError::Codec(e.to_string()))?;

        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tx = db
            .begin_write()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        {
            let mut tbl = tx
                .open_table(INDEX_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            tbl.insert(LAST_INDEX_KEY, bytes.as_slice())
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    fn logical_bytes(&self) -> u64 {
        let Ok(db) = self.db.lock() else {
            return 0;
        };
        self.logical_bytes_locked(&db)
    }

    fn store_bytes(&self) -> u64 {
        std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0)
    }

    fn compact(&self) -> StoreResult<bool> {
        let mut db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        db.compact()
            .map_err(|e| StoreError::Backend(e.to_string()))
    }

    fn clear(&self) -> StoreResult<()> {
        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tx = db
            .begin_write()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        {
            let mut tbl = tx
                .open_table(SUMMARIES_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let keys: Vec<[u8; 32]> = tbl
                .iter()
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .filter_map(|res| res.ok().map(|(k, _)| *k.value()))
                .collect();
            for k in keys {
                let _ = tbl.remove(&k);
            }
            let mut idx_tbl = tx
                .open_table(INDEX_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let _ = idx_tbl.remove(LAST_INDEX_KEY);
            let mut cls_tbl = tx
                .open_table(CLASSIC_FINDINGS_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let cls_keys: Vec<[u8; 32]> = cls_tbl
                .iter()
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .filter_map(|res| res.ok().map(|(k, _)| *k.value()))
                .collect();
            for k in cls_keys {
                let _ = cls_tbl.remove(&k);
            }
            let mut bdl_tbl = tx
                .open_table(CLASSIC_SUMMARY_BUNDLES_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let bdl_keys: Vec<[u8; 32]> = bdl_tbl
                .iter()
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .filter_map(|res| res.ok().map(|(k, _)| *k.value()))
                .collect();
            for k in bdl_keys {
                let _ = bdl_tbl.remove(&k);
            }
        }
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    fn get_classic_findings_batch(&self, keys: &[[u8; 32]]) -> StoreResult<Vec<Option<Vec<u8>>>> {
        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rx = db
            .begin_read()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tbl = rx
            .open_table(CLASSIC_FINDINGS_TABLE)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            let val = tbl
                .get(k)
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .and_then(|v| checksum_unseal_bytes(v.value()));
            out.push(val);
        }
        Ok(out)
    }

    fn get_classic_summary_bundles_batch(
        &self,
        keys: &[[u8; 32]],
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rx = db
            .begin_read()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tbl = rx
            .open_table(CLASSIC_SUMMARY_BUNDLES_TABLE)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let mut out = Vec::with_capacity(keys.len());
        for k in keys {
            let val = tbl
                .get(k)
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .and_then(|v| checksum_unseal_bytes(v.value()));
            out.push(val);
        }
        Ok(out)
    }

    fn put_classic_split_batch(
        &self,
        findings_entries: &[([u8; 32], Vec<u8>)],
        bundle_entries: &[([u8; 32], Vec<u8>)],
        keep_keys: &[[u8; 32]],
    ) -> StoreResult<()> {
        let keep_set: std::collections::BTreeSet<[u8; 32]> = keep_keys.iter().copied().collect();
        let mut sealed_findings: Vec<([u8; 32], Vec<u8>)> =
            Vec::with_capacity(findings_entries.len());
        for (k, raw) in findings_entries {
            sealed_findings.push((*k, checksum_seal_bytes(raw)?));
        }
        let mut sealed_bundles: Vec<([u8; 32], Vec<u8>)> =
            Vec::with_capacity(bundle_entries.len());
        for (k, raw) in bundle_entries {
            sealed_bundles.push((*k, checksum_seal_bytes(raw)?));
        }

        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let tx = db
            .begin_write()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        {
            let mut f_tbl = tx
                .open_table(CLASSIC_FINDINGS_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let f_stale: Vec<[u8; 32]> = f_tbl
                .iter()
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .filter_map(|res| {
                    res.ok().and_then(|(k, _)| {
                        let kv = *k.value();
                        if keep_set.contains(&kv) {
                            None
                        } else {
                            Some(kv)
                        }
                    })
                })
                .collect();
            for sk in f_stale {
                let _ = f_tbl.remove(&sk);
            }
            for (k, v) in &sealed_findings {
                f_tbl
                    .insert(k, v.as_slice())
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
            }

            let mut b_tbl = tx
                .open_table(CLASSIC_SUMMARY_BUNDLES_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let b_stale: Vec<[u8; 32]> = b_tbl
                .iter()
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .filter_map(|res| {
                    res.ok().and_then(|(k, _)| {
                        let kv = *k.value();
                        if keep_set.contains(&kv) {
                            None
                        } else {
                            Some(kv)
                        }
                    })
                })
                .collect();
            for sk in b_stale {
                let _ = b_tbl.remove(&sk);
            }
            for (k, v) in &sealed_bundles {
                b_tbl
                    .insert(k, v.as_slice())
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
            }
        }
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    fn prune_classic_stale_if_needed(&self, keep_keys: &[[u8; 32]]) -> StoreResult<bool> {
        let keep_len = keep_keys.len() as u64;
        let db = self
            .db
            .lock()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let needs_prune = {
            let rx = db
                .begin_read()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let f_len = rx
                .open_table(CLASSIC_FINDINGS_TABLE)
                .ok()
                .and_then(|t| t.len().ok())
                .unwrap_or(0);
            let b_len = rx
                .open_table(CLASSIC_SUMMARY_BUNDLES_TABLE)
                .ok()
                .and_then(|t| t.len().ok())
                .unwrap_or(0);
            f_len != keep_len || b_len != keep_len
        };
        if !needs_prune {
            return Ok(false);
        }
        let keep_set: std::collections::BTreeSet<[u8; 32]> = keep_keys.iter().copied().collect();
        let tx = db
            .begin_write()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let mut removed_any = false;
        {
            let mut f_tbl = tx
                .open_table(CLASSIC_FINDINGS_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let f_stale: Vec<[u8; 32]> = f_tbl
                .iter()
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .filter_map(|res| {
                    res.ok().and_then(|(k, _)| {
                        let kv = *k.value();
                        if keep_set.contains(&kv) {
                            None
                        } else {
                            Some(kv)
                        }
                    })
                })
                .collect();
            for sk in f_stale {
                removed_any = true;
                let _ = f_tbl.remove(&sk);
            }

            let mut b_tbl = tx
                .open_table(CLASSIC_SUMMARY_BUNDLES_TABLE)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let b_stale: Vec<[u8; 32]> = b_tbl
                .iter()
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .filter_map(|res| {
                    res.ok().and_then(|(k, _)| {
                        let kv = *k.value();
                        if keep_set.contains(&kv) {
                            None
                        } else {
                            Some(kv)
                        }
                    })
                })
                .collect();
            for sk in b_stale {
                removed_any = true;
                let _ = b_tbl.remove(&sk);
            }
        }
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(removed_any)
    }
}
