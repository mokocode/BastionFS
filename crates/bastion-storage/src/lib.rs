pub mod cache;
pub mod directory;
pub mod metadata;
pub mod postgres;
pub mod s3;

pub use cache::CachedChunkStore;
pub use directory::{
    DirectoryGroup, DirectoryStore, DirectoryUser, EffectiveDirectoryUser, IdentityDirectory,
};
pub use metadata::{MetadataStore, ShareInfo, SqliteMetadataStore, normalize_path};
pub use postgres::{PostgresIdentityDirectory, PostgresMetadataStore, PostgresSessionStore};
pub use s3::{S3ChunkStore, S3Config};

use async_trait::async_trait;
use bastion_crypto::{EncryptedChunk, compute_audit_hash};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("postgres error: {0}")]
    Postgres(String),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("audit chain integrity violation at entry id={0}")]
    AuditTampered(i64),
}

/// Pluggable encrypted content-addressed chunk store (local disk, S3/MinIO, or cached).
#[async_trait]
pub trait ChunkStore: Send + Sync {
    async fn put_chunk(&self, chunk: &EncryptedChunk) -> Result<String, StorageError>;
    async fn get_chunk(&self, chunk_hash: &str) -> Result<EncryptedChunk, StorageError>;
    async fn exists(&self, chunk_hash: &str) -> Result<bool, StorageError>;
    async fn delete_chunk(&self, chunk_hash: &str) -> Result<bool, StorageError>;
    async fn list_all_hashes(&self) -> Result<Vec<String>, StorageError>;
}

/// Local filesystem content-addressed chunk store with sharded hex paths and atomic writes.
pub struct LocalDiskChunkStore {
    root: PathBuf,
}

impl LocalDiskChunkStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, StorageError> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn chunk_path(&self, hash: &str) -> PathBuf {
        let (a, b) = if hash.len() >= 4 {
            (&hash[0..2], &hash[2..4])
        } else {
            ("00", "00")
        };
        self.root.join(a).join(b).join(hash)
    }
}

#[async_trait]
impl ChunkStore for LocalDiskChunkStore {
    async fn put_chunk(&self, chunk: &EncryptedChunk) -> Result<String, StorageError> {
        let hash = chunk.content_hash();
        let target = self.chunk_path(&hash);
        if target.exists() {
            return Ok(hash);
        }
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let encoded = serde_json::to_vec(chunk)?;
        let tmp_path = target.with_extension("tmp");
        tokio::fs::write(&tmp_path, &encoded).await?;
        tokio::fs::rename(&tmp_path, &target).await?;
        Ok(hash)
    }

    async fn get_chunk(&self, chunk_hash: &str) -> Result<EncryptedChunk, StorageError> {
        let path = self.chunk_path(chunk_hash);
        if !path.exists() {
            return Err(StorageError::NotFound(chunk_hash.to_string()));
        }
        let data = tokio::fs::read(&path).await?;
        let chunk: EncryptedChunk = serde_json::from_slice(&data)?;
        Ok(chunk)
    }

    async fn exists(&self, chunk_hash: &str) -> Result<bool, StorageError> {
        Ok(self.chunk_path(chunk_hash).exists())
    }

    async fn delete_chunk(&self, chunk_hash: &str) -> Result<bool, StorageError> {
        let path = self.chunk_path(chunk_hash);
        if path.exists() {
            tokio::fs::remove_file(&path).await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn list_all_hashes(&self) -> Result<Vec<String>, StorageError> {
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || {
            let mut hashes = Vec::new();
            let mut stack = vec![root];
            while let Some(dir) = stack.pop() {
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p.is_file()
                        && let Some(name) = p.file_name().and_then(|n| n.to_str())
                        && !name.ends_with(".tmp")
                    {
                        hashes.push(name.to_string());
                    }
                }
            }
            Ok(hashes)
        })
        .await
        .map_err(|e| StorageError::Io(std::io::Error::other(e.to_string())))?
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub timestamp: DateTime<Utc>,
    pub subject: String,
    pub session_id: String,
    pub device_id: String,
    pub share: String,
    pub path: String,
    pub action: String,
    pub allowed: bool,
}

/// Tamper-evident hash-chained Audit Log backed by SQLite WAL.
pub struct AuditLog {
    conn: Mutex<Connection>,
}

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

impl AuditLog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn append(&self, event: &AuditEvent) -> Result<String, StorageError> {
        let conn = self.conn.lock().expect("audit lock poisoned");
        let prev_hash: String = conn
            .query_row(
                "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap_or_else(|_| GENESIS_HASH.to_string());

        let payload_json = serde_json::to_string(event)?;
        let entry_hash = compute_audit_hash(&prev_hash, &payload_json);

        conn.execute(
            "INSERT INTO audit_log (prev_hash, entry_hash, payload_json) VALUES (?1, ?2, ?3)",
            params![prev_hash, entry_hash, payload_json],
        )?;
        Ok(entry_hash)
    }

    /// Walks the entire audit log and verifies that no entry was modified or deleted.
    pub fn verify_chain(&self) -> Result<usize, StorageError> {
        let conn = self.conn.lock().expect("audit lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, prev_hash, entry_hash, payload_json FROM audit_log ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;

        let mut expected_prev = GENESIS_HASH.to_string();
        let mut count = 0usize;

        for row in rows {
            let (id, prev_hash, entry_hash, payload_json) = row?;
            if prev_hash != expected_prev {
                return Err(StorageError::AuditTampered(id));
            }
            let recomputed = compute_audit_hash(&prev_hash, &payload_json);
            if recomputed != entry_hash {
                return Err(StorageError::AuditTampered(id));
            }
            expected_prev = entry_hash;
            count += 1;
        }
        Ok(count)
    }

    /// Returns the most recent `limit` audit events, newest first.
    pub fn recent(&self, limit: usize) -> Result<Vec<AuditEvent>, StorageError> {
        let conn = self.conn.lock().expect("audit lock poisoned");
        let mut stmt =
            conn.prepare("SELECT payload_json FROM audit_log ORDER BY id DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit as i64], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            let json = r?;
            out.push(serde_json::from_str(&json)?);
        }
        Ok(out)
    }

    /// Exports audit records with `id > since_id` as NDJSON/JSONL lines for SIEM ingestion
    /// (Splunk, Elastic, Microsoft Sentinel, QRadar), including hash-chain fields.
    pub fn export_jsonl_since(&self, since_id: i64, limit: usize) -> Result<String, StorageError> {
        let conn = self.conn.lock().expect("audit lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, prev_hash, entry_hash, payload_json
             FROM audit_log
             WHERE id > ?1
             ORDER BY id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since_id, limit as i64], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;

        let mut out = String::new();
        for r in rows {
            let (id, prev_hash, entry_hash, payload_json) = r?;
            let event: serde_json::Value = serde_json::from_str(&payload_json)?;
            let record = serde_json::json!({
                "id": id,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "event": event
            });
            out.push_str(&serde_json::to_string(&record)?);
            out.push('\n');
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bastion_crypto::{EnvelopeCipher, KeyEncryptionKey};
    use tempfile::tempdir;

    #[tokio::test]
    async fn encrypted_chunk_store_roundtrip() {
        let dir = tempdir().unwrap();
        let store = LocalDiskChunkStore::new(dir.path()).unwrap();
        let kek = KeyEncryptionKey::generate(1);

        let chunk =
            EnvelopeCipher::encrypt_chunk(&kek, "defense-nord", b"classified payload").unwrap();
        let hash = store.put_chunk(&chunk).await.unwrap();
        assert!(store.exists(&hash).await.unwrap());

        let loaded = store.get_chunk(&hash).await.unwrap();
        let plain = EnvelopeCipher::decrypt_chunk(&kek, "defense-nord", &loaded).unwrap();
        assert_eq!(plain, b"classified payload");
    }

    #[test]
    fn audit_log_detects_tampering() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("audit.sqlite");
        let audit = AuditLog::open(&db_path).unwrap();

        for i in 0..3 {
            audit
                .append(&AuditEvent {
                    timestamp: Utc::now(),
                    subject: "alice@example.no".into(),
                    session_id: "sess-1".into(),
                    device_id: "laptop-1".into(),
                    share: "defense-nord".into(),
                    path: format!("/doc-{i}.pdf"),
                    action: "read".into(),
                    allowed: true,
                })
                .unwrap();
        }

        assert_eq!(audit.verify_chain().unwrap(), 3);

        // Tamper directly with SQLite row 2 to simulate an attacker altering logs.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE audit_log SET payload_json = replace(payload_json, 'true', 'false') WHERE id = 2",
                [],
            )
            .unwrap();
        }

        let err = audit.verify_chain().unwrap_err();
        assert!(matches!(err, StorageError::AuditTampered(2)));
    }
}
