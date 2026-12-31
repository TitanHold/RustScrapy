//! Persistent on-disk `KeyValueStore` for unstructured crawl snapshots (raw HTML,
//! Markdown, metadata JSON, screenshots) inspired by Crawlee's `KeyValueStore`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{EngineError, Result};

/// Metadata envelope persisted alongside each stored record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvRecordMeta {
    pub key: String,
    pub content_type: String,
    pub bytes_len: usize,
    pub sha256: String,
    pub stored_at_unix: i64,
}

/// Safe, path-traversal-proof directory-backed key-value snapshot store.
#[derive(Debug, Clone)]
pub struct KeyValueStore {
    root: PathBuf,
}

impl KeyValueStore {
    /// Opens or creates a `KeyValueStore` rooted at `root`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let path = root.into();
        std::fs::create_dir_all(&path)?;
        Ok(Self { root: path })
    }

    /// Stores raw bytes under `key` with `content_type`, returning integrity metadata.
    pub fn put_bytes(&self, key: &str, bytes: &[u8], content_type: &str) -> Result<KvRecordMeta> {
        let safe = sanitize_key(key)?;
        let data_path = self.root.join(&safe);
        let meta_path = self.root.join(format!("{safe}.meta.json"));

        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hex::encode(hasher.finalize());
        let meta = KvRecordMeta {
            key: key.to_string(),
            content_type: content_type.to_string(),
            bytes_len: bytes.len(),
            sha256: digest,
            stored_at_unix: jiff::Timestamp::now().as_second(),
        };
        let meta_bytes = serde_json::to_vec_pretty(&meta)
            .map_err(|err| EngineError::Core(rustscrapy_core::RustScrapyError::Serialization(err.to_string())))?;

        write_atomic(&data_path, bytes)?;
        write_atomic(&meta_path, &meta_bytes)?;
        Ok(meta)
    }

    /// Stores a JSON-serializable value under `key`.
    pub fn put_json<T: Serialize>(&self, key: &str, value: &T) -> Result<KvRecordMeta> {
        let bytes = serde_json::to_vec_pretty(value)
            .map_err(|err| EngineError::Core(rustscrapy_core::RustScrapyError::Serialization(err.to_string())))?;
        self.put_bytes(key, &bytes, "application/json")
    }

    /// Retrieves stored bytes for `key`, if present.
    pub fn get_bytes(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let safe = sanitize_key(key)?;
        let data_path = self.root.join(safe);
        if !data_path.exists() {
            return Ok(None);
        }
        Ok(Some(std::fs::read(data_path)?))
    }

    /// Lists metadata records currently stored in this `KeyValueStore`.
    pub fn list_meta(&self) -> Result<Vec<KvRecordMeta>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let p = entry?.path();
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".meta.json"))
                && let Ok(raw) = std::fs::read(&p)
                && let Ok(meta) = serde_json::from_slice::<KvRecordMeta>(&raw)
            {
                out.push(meta);
            }
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }

    /// Deletes a record and its metadata if present.
    pub fn remove(&self, key: &str) -> Result<()> {
        let safe = sanitize_key(key)?;
        let data_path = self.root.join(&safe);
        let meta_path = self.root.join(format!("{safe}.meta.json"));
        if data_path.exists() {
            std::fs::remove_file(data_path)?;
        }
        if meta_path.exists() {
            std::fs::remove_file(meta_path)?;
        }
        Ok(())
    }
}

fn sanitize_key(key: &str) -> Result<String> {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(EngineError::Core(rustscrapy_core::RustScrapyError::SecurityBlocked {
            target: trimmed.to_string(),
            reason: "invalid KeyValueStore key (path traversal characters forbidden)".to_string(),
        }));
    }
    let clean: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean == "." {
        return Err(EngineError::Core(rustscrapy_core::RustScrapyError::InvalidSetting {
            key: "kv_key".to_string(),
            reason: "key normalized to empty".to_string(),
        }));
    }
    Ok(clean)
}

fn write_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = target.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    if target.exists() {
        let _ = std::fs::remove_file(target);
    }
    std::fs::rename(&tmp, target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kv_store_roundtrips_and_blocks_traversal() {
        let dir = tempfile::tempdir().expect("tmp");
        let store = KeyValueStore::open(dir.path()).expect("open");
        let meta = store.put_bytes("page_1.md", b"# Hello", "text/markdown").expect("put");
        assert_eq!(meta.bytes_len, 7);
        assert_eq!(
            store.get_bytes("page_1.md").expect("get").as_deref(),
            Some(b"# Hello".as_slice())
        );
        assert_eq!(store.list_meta().expect("list").len(), 1);
        assert!(store.put_bytes("../evil", b"no", "text/plain").is_err());
        assert!(store.put_bytes("a/b", b"no", "text/plain").is_err());
        store.remove("page_1.md").expect("remove");
        assert!(store.get_bytes("page_1.md").expect("get").is_none());
    }
}
