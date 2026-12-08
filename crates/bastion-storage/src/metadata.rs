use crate::StorageError;
use bastion_proto::{ChunkRef, Classification, EntryKind, FileAttr, FileVersion};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone)]
pub struct ShareInfo {
    pub name: String,
    pub default_classification: Classification,
    pub default_compartment: String,
    /// Optional per-share storage quota in bytes (`0` = unlimited).
    pub quota_bytes: u64,
}

/// Pluggable metadata store trait (implemented by `SqliteMetadataStore`; ready for PostgreSQL HA).
pub trait MetadataStore: Send + Sync {
    fn create_share(
        &self,
        name: &str,
        default_classification: Classification,
        default_compartment: &str,
    ) -> Result<ShareInfo, StorageError>;
    fn list_shares(&self) -> Result<Vec<ShareInfo>, StorageError>;
    fn get_share(&self, name: &str) -> Result<ShareInfo, StorageError>;
    fn stat(&self, share: &str, raw_path: &str) -> Result<FileAttr, StorageError>;
    fn readdir(&self, share: &str, raw_path: &str) -> Result<Vec<FileAttr>, StorageError>;
    fn mkdir(&self, share: &str, raw_path: &str) -> Result<FileAttr, StorageError>;
    fn put_file_chunks(
        &self,
        share: &str,
        raw_path: &str,
        total_size: u64,
        chunks: &[ChunkRef],
    ) -> Result<FileAttr, StorageError>;
    fn get_file_chunks(
        &self,
        share: &str,
        raw_path: &str,
    ) -> Result<(FileAttr, Vec<ChunkRef>), StorageError>;
    fn rename(&self, share: &str, raw_from: &str, raw_to: &str) -> Result<(), StorageError>;
    fn delete(&self, share: &str, raw_path: &str) -> Result<(), StorageError>;
    fn list_versions(&self, share: &str, raw_path: &str) -> Result<Vec<FileVersion>, StorageError>;
    fn get_version_chunks(
        &self,
        share: &str,
        raw_path: &str,
        version: u64,
    ) -> Result<(FileAttr, Vec<ChunkRef>), StorageError>;
    fn restore_version(
        &self,
        share: &str,
        raw_path: &str,
        version: u64,
    ) -> Result<FileAttr, StorageError>;
    fn set_share_quota(&self, share: &str, quota_bytes: u64) -> Result<(), StorageError>;
    fn share_usage_bytes(&self, share: &str) -> Result<u64, StorageError>;
    fn set_label(
        &self,
        share: &str,
        raw_path: &str,
        classification: Classification,
        compartment: &str,
    ) -> Result<FileAttr, StorageError>;
    fn all_referenced_chunk_hashes(&self) -> Result<HashSet<String>, StorageError>;
}

/// Normalizes a virtual filesystem path and prevents directory traversal (`..`) or NUL injection.
pub fn normalize_path(raw: &str) -> Result<String, StorageError> {
    if raw.contains('\0') {
        return Err(StorageError::InvalidPath("path contains NUL byte".into()));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                return Err(StorageError::InvalidPath(
                    "parent traversal ('..') is forbidden".into(),
                ));
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

fn parent_of(norm_path: &str) -> Option<String> {
    if norm_path == "/" {
        return None;
    }
    match norm_path.rfind('/') {
        Some(0) => Some("/".to_string()),
        Some(idx) => Some(norm_path[..idx].to_string()),
        None => Some("/".to_string()),
    }
}

/// SQLite WAL-backed metadata store for shares, directory trees, file attributes, and chunk maps.
pub struct SqliteMetadataStore {
    conn: Mutex<Connection>,
}

impl SqliteMetadataStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS shares (
                name TEXT PRIMARY KEY,
                default_classification INTEGER NOT NULL,
                default_compartment TEXT NOT NULL,
                quota_bytes INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS entries (
                inode INTEGER PRIMARY KEY AUTOINCREMENT,
                share TEXT NOT NULL REFERENCES shares(name) ON DELETE CASCADE,
                path TEXT NOT NULL,
                parent_path TEXT,
                kind TEXT NOT NULL,
                size INTEGER NOT NULL DEFAULT 0,
                version INTEGER NOT NULL DEFAULT 1,
                classification INTEGER NOT NULL,
                compartment TEXT NOT NULL,
                created_at TEXT NOT NULL,
                modified_at TEXT NOT NULL,
                UNIQUE(share, path)
            );

            CREATE INDEX IF NOT EXISTS idx_entries_parent ON entries(share, parent_path);

            CREATE TABLE IF NOT EXISTS file_chunks (
                inode INTEGER NOT NULL REFERENCES entries(inode) ON DELETE CASCADE,
                seq INTEGER NOT NULL,
                chunk_hash TEXT NOT NULL,
                offset INTEGER NOT NULL,
                plaintext_len INTEGER NOT NULL,
                PRIMARY KEY (inode, seq)
            );

            CREATE TABLE IF NOT EXISTS file_versions (
                inode INTEGER NOT NULL REFERENCES entries(inode) ON DELETE CASCADE,
                version INTEGER NOT NULL,
                size INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                chunks_json TEXT NOT NULL,
                PRIMARY KEY (inode, version)
            );",
        )?;
        // Backward-compatible migration for existing SQLite databases created prior to v1.0
        let _ = conn.execute(
            "ALTER TABLE shares ADD COLUMN quota_bytes INTEGER NOT NULL DEFAULT 0",
            [],
        );
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn create_share(
        &self,
        name: &str,
        default_classification: Classification,
        default_compartment: &str,
    ) -> Result<ShareInfo, StorageError> {
        let conn = self.conn.lock().expect("metadata lock poisoned");
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT OR IGNORE INTO shares (name, default_classification, default_compartment)
             VALUES (?1, ?2, ?3)",
            params![name, default_classification.as_i64(), default_compartment],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO entries
                (share, path, parent_path, kind, size, version, classification, compartment, created_at, modified_at)
             VALUES (?1, '/', NULL, 'dir', 0, 1, ?2, ?3, ?4, ?4)",
            params![name, default_classification.as_i64(), default_compartment, now],
        )?;
        Ok(ShareInfo {
            name: name.to_string(),
            default_classification,
            default_compartment: default_compartment.to_string(),
            quota_bytes: 0,
        })
    }

    pub fn list_shares(&self) -> Result<Vec<ShareInfo>, StorageError> {
        let conn = self.conn.lock().expect("metadata lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT name, default_classification, default_compartment, quota_bytes FROM shares ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ShareInfo {
                name: row.get(0)?,
                default_classification: Classification::from_i64(row.get(1)?),
                default_compartment: row.get(2)?,
                quota_bytes: row.get::<_, i64>(3)?.max(0) as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_share(&self, name: &str) -> Result<ShareInfo, StorageError> {
        let conn = self.conn.lock().expect("metadata lock poisoned");
        conn.query_row(
            "SELECT name, default_classification, default_compartment, quota_bytes FROM shares WHERE name = ?1",
            params![name],
            |row| {
                Ok(ShareInfo {
                    name: row.get(0)?,
                    default_classification: Classification::from_i64(row.get(1)?),
                    default_compartment: row.get(2)?,
                    quota_bytes: row.get::<_, i64>(3)?.max(0) as u64,
                })
            },
        )
        .optional()?
        .ok_or_else(|| StorageError::NotFound(format!("share '{name}'")))
    }

    fn row_to_attr(row: &rusqlite::Row<'_>) -> rusqlite::Result<FileAttr> {
        let kind_str: String = row.get(3)?;
        let kind = if kind_str == "dir" {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        let created_str: String = row.get(8)?;
        let modified_str: String = row.get(9)?;
        let created_at = DateTime::parse_from_rfc3339(&created_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        let modified_at = DateTime::parse_from_rfc3339(&modified_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        Ok(FileAttr {
            inode: row.get::<_, i64>(0)? as u64,
            share: row.get(1)?,
            path: row.get(2)?,
            kind,
            size: row.get::<_, i64>(4)? as u64,
            version: row.get::<_, i64>(5)? as u64,
            classification: Classification::from_i64(row.get(6)?),
            compartment: row.get(7)?,
            created_at,
            modified_at,
        })
    }

    pub fn stat(&self, share: &str, raw_path: &str) -> Result<FileAttr, StorageError> {
        let path = normalize_path(raw_path)?;
        let conn = self.conn.lock().expect("metadata lock poisoned");
        conn.query_row(
            "SELECT inode, share, path, kind, size, version, classification, compartment, created_at, modified_at
             FROM entries WHERE share = ?1 AND path = ?2",
            params![share, path],
            Self::row_to_attr,
        )
        .optional()?
        .ok_or_else(|| StorageError::NotFound(format!("{share}:{path}")))
    }

    pub fn readdir(&self, share: &str, raw_path: &str) -> Result<Vec<FileAttr>, StorageError> {
        let path = normalize_path(raw_path)?;
        let conn = self.conn.lock().expect("metadata lock poisoned");

        // Ensure target directory exists.
        let exists: Option<String> = conn
            .query_row(
                "SELECT kind FROM entries WHERE share = ?1 AND path = ?2",
                params![share, path],
                |r| r.get(0),
            )
            .optional()?;
        match exists.as_deref() {
            Some("dir") => {}
            Some(_) => {
                return Err(StorageError::InvalidPath(format!(
                    "{share}:{path} is not a directory"
                )));
            }
            None => return Err(StorageError::NotFound(format!("{share}:{path}"))),
        }

        let mut stmt = conn.prepare(
            "SELECT inode, share, path, kind, size, version, classification, compartment, created_at, modified_at
             FROM entries WHERE share = ?1 AND parent_path = ?2 ORDER BY path ASC",
        )?;
        let rows = stmt.query_map(params![share, path], Self::row_to_attr)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn mkdir(&self, share: &str, raw_path: &str) -> Result<FileAttr, StorageError> {
        let path = normalize_path(raw_path)?;
        if path == "/" {
            return Err(StorageError::AlreadyExists(format!("{share}:/")));
        }
        let parent = parent_of(&path).unwrap_or_else(|| "/".into());
        let share_info = self.get_share(share)?;

        let conn = self.conn.lock().expect("metadata lock poisoned");
        // Verify parent directory exists
        let parent_kind: Option<String> = conn
            .query_row(
                "SELECT kind FROM entries WHERE share = ?1 AND path = ?2",
                params![share, parent],
                |r| r.get(0),
            )
            .optional()?;
        if parent_kind.as_deref() != Some("dir") {
            return Err(StorageError::NotFound(format!(
                "parent directory {share}:{parent}"
            )));
        }

        let now = Utc::now().to_rfc3339();
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO entries
                (share, path, parent_path, kind, size, version, classification, compartment, created_at, modified_at)
             VALUES (?1, ?2, ?3, 'dir', 0, 1, ?4, ?5, ?6, ?6)",
            params![
                share,
                path,
                parent,
                share_info.default_classification.as_i64(),
                share_info.default_compartment,
                now
            ],
        )?;
        if inserted == 0 {
            return Err(StorageError::AlreadyExists(format!("{share}:{path}")));
        }

        conn.query_row(
            "SELECT inode, share, path, kind, size, version, classification, compartment, created_at, modified_at
             FROM entries WHERE share = ?1 AND path = ?2",
            params![share, path],
            Self::row_to_attr,
        )
        .map_err(StorageError::from)
    }

    /// Creates or updates a file's metadata and ordered chunk references atomically.
    pub fn put_file_chunks(
        &self,
        share: &str,
        raw_path: &str,
        total_size: u64,
        chunks: &[ChunkRef],
    ) -> Result<FileAttr, StorageError> {
        let path = normalize_path(raw_path)?;
        if path == "/" {
            return Err(StorageError::InvalidPath("cannot write to root '/'".into()));
        }
        let parent = parent_of(&path).unwrap_or_else(|| "/".into());
        let share_info = self.get_share(share)?;

        let mut conn = self.conn.lock().expect("metadata lock poisoned");
        let tx = conn.transaction()?;

        let parent_kind: Option<String> = tx
            .query_row(
                "SELECT kind FROM entries WHERE share = ?1 AND path = ?2",
                params![share, parent],
                |r| r.get(0),
            )
            .optional()?;
        if parent_kind.as_deref() != Some("dir") {
            return Err(StorageError::NotFound(format!(
                "parent directory {share}:{parent}"
            )));
        }

        let now = Utc::now().to_rfc3339();
        let existing: Option<(i64, String, i64)> = tx
            .query_row(
                "SELECT inode, kind, version FROM entries WHERE share = ?1 AND path = ?2",
                params![share, path],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        let (inode, new_version): (i64, i64) = match existing {
            Some((inode, kind, version)) => {
                if kind == "dir" {
                    return Err(StorageError::InvalidPath(format!(
                        "{share}:{path} is a directory"
                    )));
                }
                let next_ver = version + 1;
                tx.execute(
                    "UPDATE entries SET size = ?1, version = ?2, modified_at = ?3 WHERE inode = ?4",
                    params![total_size as i64, next_ver, now, inode],
                )?;
                tx.execute("DELETE FROM file_chunks WHERE inode = ?1", params![inode])?;
                (inode, next_ver)
            }
            None => {
                tx.execute(
                    "INSERT INTO entries
                        (share, path, parent_path, kind, size, version, classification, compartment, created_at, modified_at)
                     VALUES (?1, ?2, ?3, 'file', ?4, 1, ?5, ?6, ?7, ?7)",
                    params![
                        share,
                        path,
                        parent,
                        total_size as i64,
                        share_info.default_classification.as_i64(),
                        share_info.default_compartment,
                        now
                    ],
                )?;
                (tx.last_insert_rowid(), 1)
            }
        };

        for (seq, c) in chunks.iter().enumerate() {
            tx.execute(
                "INSERT INTO file_chunks (inode, seq, chunk_hash, offset, plaintext_len)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    inode,
                    seq as i64,
                    c.chunk_hash,
                    c.offset as i64,
                    c.plaintext_len as i64
                ],
            )?;
        }

        // Snapshot this version immutably in `file_versions` for ransomware/tamper recovery.
        let chunks_json = serde_json::to_string(chunks)?;
        tx.execute(
            "INSERT OR REPLACE INTO file_versions (inode, version, size, created_at, chunks_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![inode, new_version, total_size as i64, now, chunks_json],
        )?;

        let attr = tx.query_row(
            "SELECT inode, share, path, kind, size, version, classification, compartment, created_at, modified_at
             FROM entries WHERE inode = ?1",
            params![inode],
            Self::row_to_attr,
        )?;
        tx.commit()?;
        Ok(attr)
    }

    pub fn get_file_chunks(
        &self,
        share: &str,
        raw_path: &str,
    ) -> Result<(FileAttr, Vec<ChunkRef>), StorageError> {
        let path = normalize_path(raw_path)?;
        let conn = self.conn.lock().expect("metadata lock poisoned");
        let attr = conn
            .query_row(
                "SELECT inode, share, path, kind, size, version, classification, compartment, created_at, modified_at
                 FROM entries WHERE share = ?1 AND path = ?2",
                params![share, path],
                Self::row_to_attr,
            )
            .optional()?
            .ok_or_else(|| StorageError::NotFound(format!("{share}:{path}")))?;

        if attr.kind != EntryKind::File {
            return Err(StorageError::InvalidPath(format!(
                "{share}:{path} is not a file"
            )));
        }

        let mut stmt = conn.prepare(
            "SELECT chunk_hash, offset, plaintext_len FROM file_chunks WHERE inode = ?1 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map(params![attr.inode as i64], |r| {
            Ok(ChunkRef {
                chunk_hash: r.get(0)?,
                offset: r.get::<_, i64>(1)? as u64,
                plaintext_len: r.get::<_, i64>(2)? as u32,
            })
        })?;
        let mut chunks = Vec::new();
        for r in rows {
            chunks.push(r?);
        }
        Ok((attr, chunks))
    }

    pub fn rename(&self, share: &str, raw_from: &str, raw_to: &str) -> Result<(), StorageError> {
        let from = normalize_path(raw_from)?;
        let to = normalize_path(raw_to)?;
        if from == "/" || to == "/" {
            return Err(StorageError::InvalidPath("cannot rename root '/'".into()));
        }
        let to_parent = parent_of(&to).unwrap_or_else(|| "/".into());
        let conn = self.conn.lock().expect("metadata lock poisoned");

        let parent_kind: Option<String> = conn
            .query_row(
                "SELECT kind FROM entries WHERE share = ?1 AND path = ?2",
                params![share, to_parent],
                |r| r.get(0),
            )
            .optional()?;
        if parent_kind.as_deref() != Some("dir") {
            return Err(StorageError::NotFound(format!(
                "destination parent {share}:{to_parent}"
            )));
        }

        let now = Utc::now().to_rfc3339();
        let updated = conn.execute(
            "UPDATE entries SET path = ?1, parent_path = ?2, modified_at = ?3
             WHERE share = ?4 AND path = ?5",
            params![to, to_parent, now, share, from],
        )?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("{share}:{from}")));
        }
        Ok(())
    }

    pub fn delete(&self, share: &str, raw_path: &str) -> Result<(), StorageError> {
        let path = normalize_path(raw_path)?;
        if path == "/" {
            return Err(StorageError::InvalidPath("cannot delete root '/'".into()));
        }
        let conn = self.conn.lock().expect("metadata lock poisoned");
        let deleted = conn.execute(
            "DELETE FROM entries WHERE share = ?1 AND path = ?2",
            params![share, path],
        )?;
        if deleted == 0 {
            return Err(StorageError::NotFound(format!("{share}:{path}")));
        }
        Ok(())
    }

    /// Lists all immutable historical versions of a file, newest first.
    pub fn list_versions(
        &self,
        share: &str,
        raw_path: &str,
    ) -> Result<Vec<FileVersion>, StorageError> {
        let attr = self.stat(share, raw_path)?;
        let conn = self.conn.lock().expect("metadata lock poisoned");
        let mut stmt = conn.prepare(
            "SELECT version, size, created_at FROM file_versions WHERE inode = ?1 ORDER BY version DESC",
        )?;
        let rows = stmt.query_map(params![attr.inode as i64], |r| {
            let ts: String = r.get(2)?;
            let created_at = DateTime::parse_from_rfc3339(&ts)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            Ok(FileVersion {
                version: r.get::<_, i64>(0)? as u64,
                size: r.get::<_, i64>(1)? as u64,
                created_at,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Retrieves the chunk list for a specific historical version of a file.
    pub fn get_version_chunks(
        &self,
        share: &str,
        raw_path: &str,
        version: u64,
    ) -> Result<(FileAttr, Vec<ChunkRef>), StorageError> {
        let attr = self.stat(share, raw_path)?;
        let conn = self.conn.lock().expect("metadata lock poisoned");
        let chunks_json: String = conn
            .query_row(
                "SELECT chunks_json FROM file_versions WHERE inode = ?1 AND version = ?2",
                params![attr.inode as i64, version as i64],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| {
                StorageError::NotFound(format!("{share}:{} version {version}", attr.path))
            })?;
        let chunks: Vec<ChunkRef> = serde_json::from_str(&chunks_json)?;
        Ok((attr, chunks))
    }

    /// Restores a file to a previous immutable version (creates version `N+1` pointing to the old chunks).
    pub fn restore_version(
        &self,
        share: &str,
        raw_path: &str,
        version: u64,
    ) -> Result<FileAttr, StorageError> {
        let (_attr, chunks) = self.get_version_chunks(share, raw_path, version)?;
        let total_size: u64 = chunks.iter().map(|c| c.plaintext_len as u64).sum();
        self.put_file_chunks(share, raw_path, total_size, &chunks)
    }

    /// Configures a per-share storage quota in bytes (`0` = unlimited).
    pub fn set_share_quota(&self, share: &str, quota_bytes: u64) -> Result<(), StorageError> {
        let conn = self.conn.lock().expect("metadata lock poisoned");
        let updated = conn.execute(
            "UPDATE shares SET quota_bytes = ?1 WHERE name = ?2",
            params![quota_bytes as i64, share],
        )?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("share '{share}'")));
        }
        Ok(())
    }

    /// Returns total logical file bytes currently stored in `share`.
    pub fn share_usage_bytes(&self, share: &str) -> Result<u64, StorageError> {
        let conn = self.conn.lock().expect("metadata lock poisoned");
        let total: i64 = conn.query_row(
            "SELECT COALESCE(SUM(size), 0) FROM entries WHERE share = ?1 AND kind = 'file'",
            params![share],
            |r| r.get(0),
        )?;
        Ok(total.max(0) as u64)
    }

    /// Updates a specific file or directory's MAC security classification and compartment label.
    pub fn set_label(
        &self,
        share: &str,
        raw_path: &str,
        classification: Classification,
        compartment: &str,
    ) -> Result<FileAttr, StorageError> {
        let path = normalize_path(raw_path)?;
        let conn = self.conn.lock().expect("metadata lock poisoned");
        let now = Utc::now().to_rfc3339();
        let updated = conn.execute(
            "UPDATE entries SET classification = ?1, compartment = ?2, modified_at = ?3
             WHERE share = ?4 AND path = ?5",
            params![classification.as_i64(), compartment, now, share, path],
        )?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("{share}:{path}")));
        }
        conn.query_row(
            "SELECT inode, share, path, kind, size, version, classification, compartment, created_at, modified_at
             FROM entries WHERE share = ?1 AND path = ?2",
            params![share, path],
            Self::row_to_attr,
        )
        .map_err(StorageError::from)
    }

    /// Returns the set of every chunk hash referenced by any active file OR retained file version.
    /// Used by Garbage Collection so live files and historical snapshots are NEVER purged.
    pub fn all_referenced_chunk_hashes(&self) -> Result<HashSet<String>, StorageError> {
        let conn = self.conn.lock().expect("metadata lock poisoned");
        let mut set = HashSet::new();
        {
            let mut stmt = conn.prepare("SELECT DISTINCT chunk_hash FROM file_chunks")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for r in rows {
                set.insert(r?);
            }
        }
        {
            let mut stmt = conn.prepare("SELECT chunks_json FROM file_versions")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for r in rows {
                let json = r?;
                if let Ok(chunks) = serde_json::from_str::<Vec<ChunkRef>>(&json) {
                    for c in chunks {
                        set.insert(c.chunk_hash);
                    }
                }
            }
        }
        Ok(set)
    }
}

impl MetadataStore for SqliteMetadataStore {
    fn create_share(
        &self,
        name: &str,
        default_classification: Classification,
        default_compartment: &str,
    ) -> Result<ShareInfo, StorageError> {
        SqliteMetadataStore::create_share(self, name, default_classification, default_compartment)
    }
    fn list_shares(&self) -> Result<Vec<ShareInfo>, StorageError> {
        SqliteMetadataStore::list_shares(self)
    }
    fn get_share(&self, name: &str) -> Result<ShareInfo, StorageError> {
        SqliteMetadataStore::get_share(self, name)
    }
    fn stat(&self, share: &str, raw_path: &str) -> Result<FileAttr, StorageError> {
        SqliteMetadataStore::stat(self, share, raw_path)
    }
    fn readdir(&self, share: &str, raw_path: &str) -> Result<Vec<FileAttr>, StorageError> {
        SqliteMetadataStore::readdir(self, share, raw_path)
    }
    fn mkdir(&self, share: &str, raw_path: &str) -> Result<FileAttr, StorageError> {
        SqliteMetadataStore::mkdir(self, share, raw_path)
    }
    fn put_file_chunks(
        &self,
        share: &str,
        raw_path: &str,
        total_size: u64,
        chunks: &[ChunkRef],
    ) -> Result<FileAttr, StorageError> {
        SqliteMetadataStore::put_file_chunks(self, share, raw_path, total_size, chunks)
    }
    fn get_file_chunks(
        &self,
        share: &str,
        raw_path: &str,
    ) -> Result<(FileAttr, Vec<ChunkRef>), StorageError> {
        SqliteMetadataStore::get_file_chunks(self, share, raw_path)
    }
    fn rename(&self, share: &str, raw_from: &str, raw_to: &str) -> Result<(), StorageError> {
        SqliteMetadataStore::rename(self, share, raw_from, raw_to)
    }
    fn delete(&self, share: &str, raw_path: &str) -> Result<(), StorageError> {
        SqliteMetadataStore::delete(self, share, raw_path)
    }
    fn list_versions(&self, share: &str, raw_path: &str) -> Result<Vec<FileVersion>, StorageError> {
        SqliteMetadataStore::list_versions(self, share, raw_path)
    }
    fn get_version_chunks(
        &self,
        share: &str,
        raw_path: &str,
        version: u64,
    ) -> Result<(FileAttr, Vec<ChunkRef>), StorageError> {
        SqliteMetadataStore::get_version_chunks(self, share, raw_path, version)
    }
    fn restore_version(
        &self,
        share: &str,
        raw_path: &str,
        version: u64,
    ) -> Result<FileAttr, StorageError> {
        SqliteMetadataStore::restore_version(self, share, raw_path, version)
    }
    fn set_share_quota(&self, share: &str, quota_bytes: u64) -> Result<(), StorageError> {
        SqliteMetadataStore::set_share_quota(self, share, quota_bytes)
    }
    fn share_usage_bytes(&self, share: &str) -> Result<u64, StorageError> {
        SqliteMetadataStore::share_usage_bytes(self, share)
    }
    fn set_label(
        &self,
        share: &str,
        raw_path: &str,
        classification: Classification,
        compartment: &str,
    ) -> Result<FileAttr, StorageError> {
        SqliteMetadataStore::set_label(self, share, raw_path, classification, compartment)
    }
    fn all_referenced_chunk_hashes(&self) -> Result<HashSet<String>, StorageError> {
        SqliteMetadataStore::all_referenced_chunk_hashes(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn metadata_store_crud_and_path_traversal_protection() {
        let dir = tempdir().unwrap();
        let store = SqliteMetadataStore::open(dir.path().join("meta.sqlite")).unwrap();

        store
            .create_share("defense-nord", Classification::Secret, "nord-radar")
            .unwrap();
        assert_eq!(store.list_shares().unwrap().len(), 1);

        // Path traversal must be rejected
        assert!(matches!(
            store.stat("defense-nord", "/../../etc/passwd"),
            Err(StorageError::InvalidPath(_))
        ));

        store.mkdir("defense-nord", "/specs").unwrap();
        let attr = store
            .put_file_chunks(
                "defense-nord",
                "/specs/radar.pdf",
                128,
                &[ChunkRef {
                    chunk_hash: "abc123".into(),
                    offset: 0,
                    plaintext_len: 128,
                }],
            )
            .unwrap();
        assert_eq!(attr.version, 1);
        assert_eq!(attr.classification, Classification::Secret);

        let entries = store.readdir("defense-nord", "/specs").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "/specs/radar.pdf");

        store
            .rename("defense-nord", "/specs/radar.pdf", "/specs/radar-v2.pdf")
            .unwrap();
        let (loaded, chunks) = store
            .get_file_chunks("defense-nord", "/specs/radar-v2.pdf")
            .unwrap();
        assert_eq!(loaded.size, 128);
        assert_eq!(chunks.len(), 1);

        store.delete("defense-nord", "/specs/radar-v2.pdf").unwrap();
        assert!(matches!(
            store.stat("defense-nord", "/specs/radar-v2.pdf"),
            Err(StorageError::NotFound(_))
        ));
    }
}
