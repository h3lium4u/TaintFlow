//! Machine-wide content-addressed Global Dependency Atlas (`atlas.redb`).
//!
//! Caches verified external dependency summaries (`.venv` Python modules, `.java`
//! `--dep-path` sources, and `.jar` bytecode summaries) keyed by:
//!   `(ecosystem, blake3_digest, symbol_key, ir_version)`
//!
//! Defaults to `~/.taintflow/atlas.redb`; overridable via `TAINTFLOW_ATLAS_PATH`
//! or `--atlas-path <path>`, and disableable via `--no-global-atlas`.
//! Gracefully fails open (never panics or blocks a scan if locked by another process).

use redb::{Database, TableDefinition};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tf_arena::{DeterministicHasher, HashDigest};
use tf_summary::FunctionSummary;

const ATLAS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("dep_atlas_v1");

pub const ATLAS_IR_VERSION: u32 = 16;

/// Resolves the effective global Atlas database path.
/// Precedence: explicit CLI override > `TAINTFLOW_ATLAS_PATH` env var > `~/.taintflow/atlas.redb`.
pub fn resolve_atlas_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Ok(env_p) = std::env::var("TAINTFLOW_ATLAS_PATH") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)?;
    Some(home.join(".taintflow").join("atlas.redb"))
}

pub fn atlas_entry_key(ecosystem: &str, content_hash: &HashDigest, symbol_key: &str) -> String {
    let mut h = DeterministicHasher::new("tf-intel.atlas-key.v1");
    h.update_str(ecosystem);
    h.update_digest(content_hash);
    h.update_str(&symbol_key.to_ascii_lowercase());
    h.update_u32(ATLAS_IR_VERSION);
    let dig = h.finish();
    let mut hex = String::with_capacity(32);
    for b in &dig.0[..16] {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

pub struct GlobalDependencyAtlas {
    db: Database,
    path: PathBuf,
}

impl GlobalDependencyAtlas {
    pub fn open_or_create(path: &Path) -> Option<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let db = Database::create(path).ok()?;
        let write_tx = db.begin_write().ok()?;
        let _ = write_tx.open_table(ATLAS_TABLE).ok()?;
        write_tx.commit().ok()?;
        Some(Self {
            db,
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn get_bundle(
        &self,
        ecosystem: &str,
        content_hash: &HashDigest,
        bundle_key: &str,
    ) -> Option<BTreeMap<String, FunctionSummary>> {
        let key = atlas_entry_key(ecosystem, content_hash, bundle_key);
        let read_tx = self.db.begin_read().ok()?;
        let table = read_tx.open_table(ATLAS_TABLE).ok()?;
        let bytes = table.get(key.as_str()).ok()??;
        postcard::from_bytes(bytes.value()).ok()
    }

    pub fn put_bundle(
        &self,
        ecosystem: &str,
        content_hash: &HashDigest,
        bundle_key: &str,
        summaries: &BTreeMap<String, FunctionSummary>,
    ) -> bool {
        let Ok(encoded) = postcard::to_allocvec(summaries) else {
            return false;
        };
        let key = atlas_entry_key(ecosystem, content_hash, bundle_key);
        let Ok(write_tx) = self.db.begin_write() else {
            return false;
        };
        let ok = {
            match write_tx.open_table(ATLAS_TABLE) {
                Ok(mut table) => table.insert(key.as_str(), encoded.as_slice()).is_ok(),
                Err(_) => false,
            }
        };
        if !ok {
            return false;
        }
        write_tx.commit().is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tf_summary::{FunctionSummary, TrustLevel};

    #[test]
    fn global_atlas_persists_and_reuses_content_addressed_bundles() {
        let dir = std::env::temp_dir().join(format!("tf_atlas_unit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("atlas.redb");

        let atlas = GlobalDependencyAtlas::open_or_create(&db_path).expect("open atlas");
        let mut h = DeterministicHasher::new("test");
        h.update_str("def foo(x): return x");
        let digest = h.finish();

        let mut bundle = BTreeMap::new();
        bundle.insert(
            "mod.foo".to_string(),
            FunctionSummary {
                fn_name: "foo".to_string(),
                enclosing_type: None,
                file_path: "mod.py".to_string(),
                fn_start_line: 1,
                param_count: 1,
                param_names: vec!["x".to_string()],
                edges: vec![],
                param_calls: vec![],
                trust: TrustLevel::Inferred,
                opacity_events: vec![],
                is_widened: false,
                summary_hash: digest,
            },
        );

        assert!(atlas.put_bundle("python", &digest, "mod.py#foo", &bundle));
        drop(atlas);

        // Re-open in a brand-new handle simulating a second workspace
        let atlas2 = GlobalDependencyAtlas::open_or_create(&db_path).expect("reopen atlas");
        let hit = atlas2
            .get_bundle("python", &digest, "mod.py#foo")
            .expect("atlas cache hit");
        assert!(hit.contains_key("mod.foo"));

        // Different content hash MUST miss
        let mut h2 = DeterministicHasher::new("test");
        h2.update_str("def foo(x): return eval(x)");
        assert!(atlas2.get_bundle("python", &h2.finish(), "mod.py#foo").is_none());

        drop(atlas2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
