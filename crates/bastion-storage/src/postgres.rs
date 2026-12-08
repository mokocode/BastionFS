//! PostgreSQL High-Availability (HA) backends for multi-node BastionFS clusters:
//! - `PostgresMetadataStore` (`MetadataStore`)
//! - `PostgresIdentityDirectory` (`IdentityDirectory`)
//! - `PostgresSessionStore` (`SessionStore`)
//!
//! Uses pure-Rust `postgres` (no native `libpq` dependency) with idempotent schema initialization.

use crate::{
    DirectoryGroup, DirectoryUser, EffectiveDirectoryUser, IdentityDirectory, MetadataStore,
    ShareInfo, StorageError, normalize_path,
};
use bastion_auth::{ActiveSession, SessionStore};
use bastion_proto::{ChunkRef, Classification, EntryKind, FileAttr, FileVersion};
use chrono::{DateTime, Duration, Utc};
use postgres::{Client, NoTls, Row};
use std::collections::HashSet;
use std::sync::Mutex;
use uuid::Uuid;

fn pg_err(e: postgres::Error) -> StorageError {
    if let Some(db_err) = e.as_db_error()
        && db_err.code().code() == "23505"
    {
        return StorageError::AlreadyExists(db_err.message().to_string());
    }
    StorageError::Postgres(e.to_string())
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

/// PostgreSQL-backed `MetadataStore` for multi-node HA BastionFS clusters.
pub struct PostgresMetadataStore {
    client: Mutex<Client>,
}

impl PostgresMetadataStore {
    pub fn connect(conn_url: &str) -> Result<Self, StorageError> {
        let mut client = Client::connect(conn_url, NoTls).map_err(pg_err)?;
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS shares (
                    name TEXT PRIMARY KEY,
                    default_classification BIGINT NOT NULL,
                    default_compartment TEXT NOT NULL,
                    quota_bytes BIGINT NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS entries (
                    inode BIGSERIAL PRIMARY KEY,
                    share TEXT NOT NULL REFERENCES shares(name) ON DELETE CASCADE,
                    path TEXT NOT NULL,
                    parent_path TEXT,
                    kind TEXT NOT NULL,
                    size BIGINT NOT NULL DEFAULT 0,
                    version BIGINT NOT NULL DEFAULT 1,
                    classification BIGINT NOT NULL,
                    compartment TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    modified_at TEXT NOT NULL,
                    UNIQUE(share, path)
                );

                CREATE INDEX IF NOT EXISTS idx_entries_parent ON entries(share, parent_path);

                CREATE TABLE IF NOT EXISTS file_chunks (
                    inode BIGINT NOT NULL REFERENCES entries(inode) ON DELETE CASCADE,
                    seq BIGINT NOT NULL,
                    chunk_hash TEXT NOT NULL,
                    chunk_offset BIGINT NOT NULL,
                    plaintext_len BIGINT NOT NULL,
                    PRIMARY KEY (inode, seq)
                );

                CREATE TABLE IF NOT EXISTS file_versions (
                    inode BIGINT NOT NULL REFERENCES entries(inode) ON DELETE CASCADE,
                    version BIGINT NOT NULL,
                    size BIGINT NOT NULL,
                    created_at TEXT NOT NULL,
                    chunks_json TEXT NOT NULL,
                    PRIMARY KEY (inode, version)
                );",
            )
            .map_err(pg_err)?;

        Ok(Self {
            client: Mutex::new(client),
        })
    }

    fn row_to_attr(row: &Row) -> FileAttr {
        let kind_str: String = row.get(3);
        let kind = if kind_str == "dir" {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        let created_str: String = row.get(8);
        let modified_str: String = row.get(9);
        let created_at = DateTime::parse_from_rfc3339(&created_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        let modified_at = DateTime::parse_from_rfc3339(&modified_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        FileAttr {
            inode: row.get::<_, i64>(0) as u64,
            share: row.get(1),
            path: row.get(2),
            kind,
            size: row.get::<_, i64>(4) as u64,
            version: row.get::<_, i64>(5) as u64,
            classification: Classification::from_i64(row.get(6)),
            compartment: row.get(7),
            created_at,
            modified_at,
        }
    }
}

impl MetadataStore for PostgresMetadataStore {
    fn create_share(
        &self,
        name: &str,
        default_classification: Classification,
        default_compartment: &str,
    ) -> Result<ShareInfo, StorageError> {
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let now = Utc::now().to_rfc3339();
        let cls = default_classification.as_i64();
        client
            .execute(
                "INSERT INTO shares (name, default_classification, default_compartment, quota_bytes)
                 VALUES ($1, $2, $3, 0) ON CONFLICT (name) DO NOTHING",
                &[&name, &cls, &default_compartment],
            )
            .map_err(pg_err)?;
        client
            .execute(
                "INSERT INTO entries (share, path, parent_path, kind, size, version, classification, compartment, created_at, modified_at)
                 VALUES ($1, '/', NULL, 'dir', 0, 1, $2, $3, $4, $4) ON CONFLICT (share, path) DO NOTHING",
                &[&name, &cls, &default_compartment, &now],
            )
            .map_err(pg_err)?;
        Ok(ShareInfo {
            name: name.to_string(),
            default_classification,
            default_compartment: default_compartment.to_string(),
            quota_bytes: 0,
        })
    }

    fn list_shares(&self) -> Result<Vec<ShareInfo>, StorageError> {
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let rows = client
            .query(
                "SELECT name, default_classification, default_compartment, quota_bytes FROM shares ORDER BY name ASC",
                &[],
            )
            .map_err(pg_err)?;
        Ok(rows
            .into_iter()
            .map(|r| ShareInfo {
                name: r.get(0),
                default_classification: Classification::from_i64(r.get(1)),
                default_compartment: r.get(2),
                quota_bytes: r.get::<_, i64>(3).max(0) as u64,
            })
            .collect())
    }

    fn get_share(&self, name: &str) -> Result<ShareInfo, StorageError> {
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let row = client
            .query_opt(
                "SELECT name, default_classification, default_compartment, quota_bytes FROM shares WHERE name = $1",
                &[&name],
            )
            .map_err(pg_err)?
            .ok_or_else(|| StorageError::NotFound(format!("share '{name}'")))?;
        Ok(ShareInfo {
            name: row.get(0),
            default_classification: Classification::from_i64(row.get(1)),
            default_compartment: row.get(2),
            quota_bytes: row.get::<_, i64>(3).max(0) as u64,
        })
    }

    fn stat(&self, share: &str, raw_path: &str) -> Result<FileAttr, StorageError> {
        let path = normalize_path(raw_path)?;
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let row = client
            .query_opt(
                "SELECT inode, share, path, kind, size, version, classification, compartment, created_at, modified_at
                 FROM entries WHERE share = $1 AND path = $2",
                &[&share, &path],
            )
            .map_err(pg_err)?
            .ok_or_else(|| StorageError::NotFound(format!("{share}:{path}")))?;
        Ok(Self::row_to_attr(&row))
    }

    fn readdir(&self, share: &str, raw_path: &str) -> Result<Vec<FileAttr>, StorageError> {
        let path = normalize_path(raw_path)?;
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let kind: Option<String> = client
            .query_opt(
                "SELECT kind FROM entries WHERE share = $1 AND path = $2",
                &[&share, &path],
            )
            .map_err(pg_err)?
            .map(|r| r.get(0));
        match kind.as_deref() {
            Some("dir") => {}
            Some(_) => {
                return Err(StorageError::InvalidPath(format!(
                    "{share}:{path} is not a directory"
                )));
            }
            None => return Err(StorageError::NotFound(format!("{share}:{path}"))),
        }
        let rows = client
            .query(
                "SELECT inode, share, path, kind, size, version, classification, compartment, created_at, modified_at
                 FROM entries WHERE share = $1 AND parent_path = $2 ORDER BY path ASC",
                &[&share, &path],
            )
            .map_err(pg_err)?;
        Ok(rows.iter().map(Self::row_to_attr).collect())
    }

    fn mkdir(&self, share: &str, raw_path: &str) -> Result<FileAttr, StorageError> {
        let path = normalize_path(raw_path)?;
        if path == "/" {
            return Err(StorageError::AlreadyExists(format!("{share}:/")));
        }
        let parent = parent_of(&path).unwrap_or_else(|| "/".into());
        let share_info = self.get_share(share)?;
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let parent_kind: Option<String> = client
            .query_opt(
                "SELECT kind FROM entries WHERE share = $1 AND path = $2",
                &[&share, &parent],
            )
            .map_err(pg_err)?
            .map(|r| r.get(0));
        if parent_kind.as_deref() != Some("dir") {
            return Err(StorageError::NotFound(format!(
                "parent directory {share}:{parent}"
            )));
        }
        let now = Utc::now().to_rfc3339();
        let cls = share_info.default_classification.as_i64();
        let row = client
            .query_one(
                "INSERT INTO entries (share, path, parent_path, kind, size, version, classification, compartment, created_at, modified_at)
                 VALUES ($1, $2, $3, 'dir', 0, 1, $4, $5, $6, $6)
                 RETURNING inode, share, path, kind, size, version, classification, compartment, created_at, modified_at",
                &[&share, &path, &parent, &cls, &share_info.default_compartment, &now],
            )
            .map_err(pg_err)?;
        Ok(Self::row_to_attr(&row))
    }

    fn put_file_chunks(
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
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let mut tx = client.transaction().map_err(pg_err)?;

        let parent_kind: Option<String> = tx
            .query_opt(
                "SELECT kind FROM entries WHERE share = $1 AND path = $2",
                &[&share, &parent],
            )
            .map_err(pg_err)?
            .map(|r| r.get(0));
        if parent_kind.as_deref() != Some("dir") {
            return Err(StorageError::NotFound(format!(
                "parent directory {share}:{parent}"
            )));
        }

        let now = Utc::now().to_rfc3339();
        let existing = tx
            .query_opt(
                "SELECT inode, kind, version FROM entries WHERE share = $1 AND path = $2",
                &[&share, &path],
            )
            .map_err(pg_err)?;

        let size_i64 = total_size as i64;
        let (inode, new_version): (i64, i64) = match existing {
            Some(row) => {
                let inode: i64 = row.get(0);
                let kind: String = row.get(1);
                let version: i64 = row.get(2);
                if kind == "dir" {
                    return Err(StorageError::InvalidPath(format!(
                        "{share}:{path} is a directory"
                    )));
                }
                let next_ver = version + 1;
                tx.execute(
                    "UPDATE entries SET size = $1, version = $2, modified_at = $3 WHERE inode = $4",
                    &[&size_i64, &next_ver, &now, &inode],
                )
                .map_err(pg_err)?;
                tx.execute("DELETE FROM file_chunks WHERE inode = $1", &[&inode])
                    .map_err(pg_err)?;
                (inode, next_ver)
            }
            None => {
                let cls = share_info.default_classification.as_i64();
                let row = tx
                    .query_one(
                        "INSERT INTO entries (share, path, parent_path, kind, size, version, classification, compartment, created_at, modified_at)
                         VALUES ($1, $2, $3, 'file', $4, 1, $5, $6, $7, $7) RETURNING inode",
                        &[&share, &path, &parent, &size_i64, &cls, &share_info.default_compartment, &now],
                    )
                    .map_err(pg_err)?;
                (row.get(0), 1)
            }
        };

        for (seq, c) in chunks.iter().enumerate() {
            let seq_i64 = seq as i64;
            let off_i64 = c.offset as i64;
            let len_i64 = c.plaintext_len as i64;
            tx.execute(
                "INSERT INTO file_chunks (inode, seq, chunk_hash, chunk_offset, plaintext_len)
                 VALUES ($1, $2, $3, $4, $5)",
                &[&inode, &seq_i64, &c.chunk_hash, &off_i64, &len_i64],
            )
            .map_err(pg_err)?;
        }

        let chunks_json = serde_json::to_string(chunks)?;
        tx.execute(
            "INSERT INTO file_versions (inode, version, size, created_at, chunks_json)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (inode, version) DO UPDATE SET size = EXCLUDED.size, created_at = EXCLUDED.created_at, chunks_json = EXCLUDED.chunks_json",
            &[&inode, &new_version, &size_i64, &now, &chunks_json],
        )
        .map_err(pg_err)?;

        let attr_row = tx
            .query_one(
                "SELECT inode, share, path, kind, size, version, classification, compartment, created_at, modified_at
                 FROM entries WHERE inode = $1",
                &[&inode],
            )
            .map_err(pg_err)?;
        tx.commit().map_err(pg_err)?;
        Ok(Self::row_to_attr(&attr_row))
    }

    fn get_file_chunks(
        &self,
        share: &str,
        raw_path: &str,
    ) -> Result<(FileAttr, Vec<ChunkRef>), StorageError> {
        let attr = self.stat(share, raw_path)?;
        if attr.kind != EntryKind::File {
            return Err(StorageError::InvalidPath(format!(
                "{share}:{} is not a file",
                attr.path
            )));
        }
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let inode = attr.inode as i64;
        let rows = client
            .query(
                "SELECT chunk_hash, chunk_offset, plaintext_len FROM file_chunks WHERE inode = $1 ORDER BY seq ASC",
                &[&inode],
            )
            .map_err(pg_err)?;
        let chunks = rows
            .into_iter()
            .map(|r| ChunkRef {
                chunk_hash: r.get(0),
                offset: r.get::<_, i64>(1) as u64,
                plaintext_len: r.get::<_, i64>(2) as u32,
            })
            .collect();
        Ok((attr, chunks))
    }

    fn rename(&self, share: &str, raw_from: &str, raw_to: &str) -> Result<(), StorageError> {
        let from = normalize_path(raw_from)?;
        let to = normalize_path(raw_to)?;
        if from == "/" || to == "/" {
            return Err(StorageError::InvalidPath("cannot rename root '/'".into()));
        }
        let to_parent = parent_of(&to).unwrap_or_else(|| "/".into());
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let parent_kind: Option<String> = client
            .query_opt(
                "SELECT kind FROM entries WHERE share = $1 AND path = $2",
                &[&share, &to_parent],
            )
            .map_err(pg_err)?
            .map(|r| r.get(0));
        if parent_kind.as_deref() != Some("dir") {
            return Err(StorageError::NotFound(format!(
                "destination parent {share}:{to_parent}"
            )));
        }
        let now = Utc::now().to_rfc3339();
        let updated = client
            .execute(
                "UPDATE entries SET path = $1, parent_path = $2, modified_at = $3
                 WHERE share = $4 AND path = $5",
                &[&to, &to_parent, &now, &share, &from],
            )
            .map_err(pg_err)?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("{share}:{from}")));
        }
        Ok(())
    }

    fn delete(&self, share: &str, raw_path: &str) -> Result<(), StorageError> {
        let path = normalize_path(raw_path)?;
        if path == "/" {
            return Err(StorageError::InvalidPath("cannot delete root '/'".into()));
        }
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let deleted = client
            .execute(
                "DELETE FROM entries WHERE share = $1 AND path = $2",
                &[&share, &path],
            )
            .map_err(pg_err)?;
        if deleted == 0 {
            return Err(StorageError::NotFound(format!("{share}:{path}")));
        }
        Ok(())
    }

    fn list_versions(&self, share: &str, raw_path: &str) -> Result<Vec<FileVersion>, StorageError> {
        let attr = self.stat(share, raw_path)?;
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let inode = attr.inode as i64;
        let rows = client
            .query(
                "SELECT version, size, created_at FROM file_versions WHERE inode = $1 ORDER BY version DESC",
                &[&inode],
            )
            .map_err(pg_err)?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let ts: String = r.get(2);
                let created_at = DateTime::parse_from_rfc3339(&ts)
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now());
                FileVersion {
                    version: r.get::<_, i64>(0) as u64,
                    size: r.get::<_, i64>(1) as u64,
                    created_at,
                }
            })
            .collect())
    }

    fn get_version_chunks(
        &self,
        share: &str,
        raw_path: &str,
        version: u64,
    ) -> Result<(FileAttr, Vec<ChunkRef>), StorageError> {
        let attr = self.stat(share, raw_path)?;
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let inode = attr.inode as i64;
        let ver = version as i64;
        let row = client
            .query_opt(
                "SELECT chunks_json FROM file_versions WHERE inode = $1 AND version = $2",
                &[&inode, &ver],
            )
            .map_err(pg_err)?
            .ok_or_else(|| {
                StorageError::NotFound(format!("{share}:{} version {version}", attr.path))
            })?;
        let chunks_json: String = row.get(0);
        let chunks: Vec<ChunkRef> = serde_json::from_str(&chunks_json)?;
        Ok((attr, chunks))
    }

    fn restore_version(
        &self,
        share: &str,
        raw_path: &str,
        version: u64,
    ) -> Result<FileAttr, StorageError> {
        let (_attr, chunks) = self.get_version_chunks(share, raw_path, version)?;
        let total_size: u64 = chunks.iter().map(|c| c.plaintext_len as u64).sum();
        self.put_file_chunks(share, raw_path, total_size, &chunks)
    }

    fn set_share_quota(&self, share: &str, quota_bytes: u64) -> Result<(), StorageError> {
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let q = quota_bytes as i64;
        let updated = client
            .execute(
                "UPDATE shares SET quota_bytes = $1 WHERE name = $2",
                &[&q, &share],
            )
            .map_err(pg_err)?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("share '{share}'")));
        }
        Ok(())
    }

    fn share_usage_bytes(&self, share: &str) -> Result<u64, StorageError> {
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let row = client
            .query_one(
                "SELECT COALESCE(SUM(size), 0)::BIGINT FROM entries WHERE share = $1 AND kind = 'file'",
                &[&share],
            )
            .map_err(pg_err)?;
        Ok(row.get::<_, i64>(0).max(0) as u64)
    }

    fn set_label(
        &self,
        share: &str,
        raw_path: &str,
        classification: Classification,
        compartment: &str,
    ) -> Result<FileAttr, StorageError> {
        let path = normalize_path(raw_path)?;
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let now = Utc::now().to_rfc3339();
        let cls = classification.as_i64();
        let row = client
            .query_opt(
                "UPDATE entries SET classification = $1, compartment = $2, modified_at = $3
                 WHERE share = $4 AND path = $5
                 RETURNING inode, share, path, kind, size, version, classification, compartment, created_at, modified_at",
                &[&cls, &compartment, &now, &share, &path],
            )
            .map_err(pg_err)?
            .ok_or_else(|| StorageError::NotFound(format!("{share}:{path}")))?;
        Ok(Self::row_to_attr(&row))
    }

    fn all_referenced_chunk_hashes(&self) -> Result<HashSet<String>, StorageError> {
        let mut client = self.client.lock().expect("pg metadata lock poisoned");
        let mut set = HashSet::new();
        for row in client
            .query("SELECT DISTINCT chunk_hash FROM file_chunks", &[])
            .map_err(pg_err)?
        {
            set.insert(row.get::<_, String>(0));
        }
        for row in client
            .query("SELECT chunks_json FROM file_versions", &[])
            .map_err(pg_err)?
        {
            let json: String = row.get(0);
            if let Ok(chunks) = serde_json::from_str::<Vec<ChunkRef>>(&json) {
                for c in chunks {
                    set.insert(c.chunk_hash);
                }
            }
        }
        Ok(set)
    }
}

/// PostgreSQL-backed SCIM 2.0 `IdentityDirectory` for multi-node HA clusters.
pub struct PostgresIdentityDirectory {
    client: Mutex<Client>,
}

impl PostgresIdentityDirectory {
    pub fn connect(conn_url: &str) -> Result<Self, StorageError> {
        let mut client = Client::connect(conn_url, NoTls).map_err(pg_err)?;
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS scim_users (
                    id TEXT PRIMARY KEY,
                    external_id TEXT,
                    user_name TEXT NOT NULL UNIQUE,
                    display_name TEXT,
                    active BOOLEAN NOT NULL DEFAULT TRUE,
                    clearance BIGINT NOT NULL DEFAULT 0,
                    compartments_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scim_groups (
                    id TEXT PRIMARY KEY,
                    external_id TEXT,
                    display_name TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scim_group_members (
                    group_id TEXT NOT NULL REFERENCES scim_groups(id) ON DELETE CASCADE,
                    user_id TEXT NOT NULL REFERENCES scim_users(id) ON DELETE CASCADE,
                    PRIMARY KEY (group_id, user_id)
                );

                CREATE INDEX IF NOT EXISTS idx_scim_members_user ON scim_group_members(user_id);",
            )
            .map_err(pg_err)?;
        Ok(Self {
            client: Mutex::new(client),
        })
    }

    fn row_to_user(row: &Row) -> DirectoryUser {
        let comp_json: String = row.get(6);
        let compartments: Vec<String> = serde_json::from_str(&comp_json).unwrap_or_default();
        DirectoryUser {
            id: row.get(0),
            external_id: row.get(1),
            user_name: row.get(2),
            display_name: row.get(3),
            active: row.get(4),
            clearance: row.get(5),
            compartments,
            created_at: row.get(7),
            updated_at: row.get(8),
        }
    }

    fn load_group_members(
        client: &mut Client,
        group_id: &str,
    ) -> Result<Vec<String>, StorageError> {
        let rows = client
            .query(
                "SELECT user_id FROM scim_group_members WHERE group_id = $1 ORDER BY user_id ASC",
                &[&group_id],
            )
            .map_err(pg_err)?;
        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }
}

impl IdentityDirectory for PostgresIdentityDirectory {
    fn create_user(
        &self,
        external_id: Option<String>,
        user_name: String,
        display_name: Option<String>,
        active: bool,
        clearance: i64,
        compartments: Vec<String>,
    ) -> Result<DirectoryUser, StorageError> {
        let mut client = self.client.lock().expect("pg dir lock poisoned");
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let comp_json = serde_json::to_string(&compartments)?;
        client
            .execute(
                "INSERT INTO scim_users (id, external_id, user_name, display_name, active, clearance, compartments_json, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)",
                &[&id, &external_id, &user_name, &display_name, &active, &clearance, &comp_json, &now],
            )
            .map_err(pg_err)?;
        Ok(DirectoryUser {
            id,
            external_id,
            user_name,
            display_name,
            active,
            clearance,
            compartments,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    fn get_user(&self, id: &str) -> Result<DirectoryUser, StorageError> {
        let mut client = self.client.lock().expect("pg dir lock poisoned");
        let row = client
            .query_opt(
                "SELECT id, external_id, user_name, display_name, active, clearance, compartments_json, created_at, updated_at
                 FROM scim_users WHERE id = $1",
                &[&id],
            )
            .map_err(pg_err)?
            .ok_or_else(|| StorageError::NotFound(format!("user '{id}'")))?;
        Ok(Self::row_to_user(&row))
    }

    fn list_users(
        &self,
        filter_username: Option<&str>,
    ) -> Result<Vec<DirectoryUser>, StorageError> {
        let mut client = self.client.lock().expect("pg dir lock poisoned");
        let rows = if let Some(uname) = filter_username {
            client
                .query(
                    "SELECT id, external_id, user_name, display_name, active, clearance, compartments_json, created_at, updated_at
                     FROM scim_users WHERE LOWER(user_name) = LOWER($1) ORDER BY user_name ASC",
                    &[&uname],
                )
                .map_err(pg_err)?
        } else {
            client
                .query(
                    "SELECT id, external_id, user_name, display_name, active, clearance, compartments_json, created_at, updated_at
                     FROM scim_users ORDER BY user_name ASC",
                    &[],
                )
                .map_err(pg_err)?
        };
        Ok(rows.iter().map(Self::row_to_user).collect())
    }

    fn update_user(&self, user: &DirectoryUser) -> Result<DirectoryUser, StorageError> {
        let mut client = self.client.lock().expect("pg dir lock poisoned");
        let now = Utc::now().to_rfc3339();
        let comp_json = serde_json::to_string(&user.compartments)?;
        let updated = client
            .execute(
                "UPDATE scim_users
                 SET external_id = $1, user_name = $2, display_name = $3, active = $4, clearance = $5, compartments_json = $6, updated_at = $7
                 WHERE id = $8",
                &[
                    &user.external_id,
                    &user.user_name,
                    &user.display_name,
                    &user.active,
                    &user.clearance,
                    &comp_json,
                    &now,
                    &user.id,
                ],
            )
            .map_err(pg_err)?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("user '{}'", user.id)));
        }
        let mut copy = user.clone();
        copy.updated_at = now;
        Ok(copy)
    }

    fn delete_user(&self, id: &str) -> Result<DirectoryUser, StorageError> {
        let existing = self.get_user(id)?;
        let mut client = self.client.lock().expect("pg dir lock poisoned");
        client
            .execute("DELETE FROM scim_users WHERE id = $1", &[&id])
            .map_err(pg_err)?;
        Ok(existing)
    }

    fn create_group(
        &self,
        external_id: Option<String>,
        display_name: String,
        member_ids: Vec<String>,
    ) -> Result<DirectoryGroup, StorageError> {
        let mut client = self.client.lock().expect("pg dir lock poisoned");
        let mut tx = client.transaction().map_err(pg_err)?;
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO scim_groups (id, external_id, display_name, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $4)",
            &[&id, &external_id, &display_name, &now],
        )
        .map_err(pg_err)?;
        for uid in &member_ids {
            tx.execute(
                "INSERT INTO scim_group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                &[&id, uid],
            )
            .map_err(pg_err)?;
        }
        tx.commit().map_err(pg_err)?;
        Ok(DirectoryGroup {
            id,
            external_id,
            display_name,
            member_ids,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    fn get_group(&self, id: &str) -> Result<DirectoryGroup, StorageError> {
        let mut client = self.client.lock().expect("pg dir lock poisoned");
        let row = client
            .query_opt(
                "SELECT id, external_id, display_name, created_at, updated_at FROM scim_groups WHERE id = $1",
                &[&id],
            )
            .map_err(pg_err)?
            .ok_or_else(|| StorageError::NotFound(format!("group '{id}'")))?;
        let member_ids = Self::load_group_members(&mut client, id)?;
        Ok(DirectoryGroup {
            id: row.get(0),
            external_id: row.get(1),
            display_name: row.get(2),
            member_ids,
            created_at: row.get(3),
            updated_at: row.get(4),
        })
    }

    fn list_groups(
        &self,
        filter_display_name: Option<&str>,
    ) -> Result<Vec<DirectoryGroup>, StorageError> {
        let mut client = self.client.lock().expect("pg dir lock poisoned");
        let rows = if let Some(name) = filter_display_name {
            client
                .query(
                    "SELECT id, external_id, display_name, created_at, updated_at FROM scim_groups WHERE display_name = $1 ORDER BY display_name ASC",
                    &[&name],
                )
                .map_err(pg_err)?
        } else {
            client
                .query(
                    "SELECT id, external_id, display_name, created_at, updated_at FROM scim_groups ORDER BY display_name ASC",
                    &[],
                )
                .map_err(pg_err)?
        };
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let gid: String = r.get(0);
            let members = Self::load_group_members(&mut client, &gid)?;
            out.push(DirectoryGroup {
                id: gid,
                external_id: r.get(1),
                display_name: r.get(2),
                member_ids: members,
                created_at: r.get(3),
                updated_at: r.get(4),
            });
        }
        Ok(out)
    }

    fn replace_group(
        &self,
        id: &str,
        external_id: Option<String>,
        display_name: String,
        member_ids: Vec<String>,
    ) -> Result<DirectoryGroup, StorageError> {
        {
            let mut client = self.client.lock().expect("pg dir lock poisoned");
            let mut tx = client.transaction().map_err(pg_err)?;
            let now = Utc::now().to_rfc3339();
            let updated = tx
                .execute(
                    "UPDATE scim_groups SET external_id = $1, display_name = $2, updated_at = $3 WHERE id = $4",
                    &[&external_id, &display_name, &now, &id],
                )
                .map_err(pg_err)?;
            if updated == 0 {
                return Err(StorageError::NotFound(format!("group '{id}'")));
            }
            tx.execute("DELETE FROM scim_group_members WHERE group_id = $1", &[&id])
                .map_err(pg_err)?;
            for uid in &member_ids {
                tx.execute(
                    "INSERT INTO scim_group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                    &[&id, uid],
                )
                .map_err(pg_err)?;
            }
            tx.commit().map_err(pg_err)?;
        }
        self.get_group(id)
    }

    fn add_group_members(
        &self,
        group_id: &str,
        user_ids: &[String],
    ) -> Result<DirectoryGroup, StorageError> {
        let _ = self.get_group(group_id)?;
        {
            let mut client = self.client.lock().expect("pg dir lock poisoned");
            let mut tx = client.transaction().map_err(pg_err)?;
            let now = Utc::now().to_rfc3339();
            for uid in user_ids {
                tx.execute(
                    "INSERT INTO scim_group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                    &[&group_id, uid],
                )
                .map_err(pg_err)?;
            }
            tx.execute(
                "UPDATE scim_groups SET updated_at = $1 WHERE id = $2",
                &[&now, &group_id],
            )
            .map_err(pg_err)?;
            tx.commit().map_err(pg_err)?;
        }
        self.get_group(group_id)
    }

    fn remove_group_members(
        &self,
        group_id: &str,
        user_ids: &[String],
    ) -> Result<DirectoryGroup, StorageError> {
        let _ = self.get_group(group_id)?;
        {
            let mut client = self.client.lock().expect("pg dir lock poisoned");
            let mut tx = client.transaction().map_err(pg_err)?;
            let now = Utc::now().to_rfc3339();
            for uid in user_ids {
                tx.execute(
                    "DELETE FROM scim_group_members WHERE group_id = $1 AND user_id = $2",
                    &[&group_id, uid],
                )
                .map_err(pg_err)?;
            }
            tx.execute(
                "UPDATE scim_groups SET updated_at = $1 WHERE id = $2",
                &[&now, &group_id],
            )
            .map_err(pg_err)?;
            tx.commit().map_err(pg_err)?;
        }
        self.get_group(group_id)
    }

    fn delete_group(&self, id: &str) -> Result<(), StorageError> {
        let mut client = self.client.lock().expect("pg dir lock poisoned");
        let deleted = client
            .execute("DELETE FROM scim_groups WHERE id = $1", &[&id])
            .map_err(pg_err)?;
        if deleted == 0 {
            return Err(StorageError::NotFound(format!("group '{id}'")));
        }
        Ok(())
    }

    fn resolve_effective_identity(
        &self,
        user_name: &str,
    ) -> Result<Option<EffectiveDirectoryUser>, StorageError> {
        let mut client = self.client.lock().expect("pg dir lock poisoned");
        let row = client
            .query_opt(
                "SELECT id, external_id, user_name, display_name, active, clearance, compartments_json, created_at, updated_at
                 FROM scim_users WHERE LOWER(user_name) = LOWER($1)",
                &[&user_name],
            )
            .map_err(pg_err)?;
        let Some(r) = row else {
            return Ok(None);
        };
        let u = Self::row_to_user(&r);
        let group_rows = client
            .query(
                "SELECT g.display_name
                 FROM scim_groups g
                 INNER JOIN scim_group_members m ON g.id = m.group_id
                 WHERE m.user_id = $1
                 ORDER BY g.display_name ASC",
                &[&u.id],
            )
            .map_err(pg_err)?;
        let groups = group_rows.into_iter().map(|gr| gr.get(0)).collect();
        Ok(Some(EffectiveDirectoryUser {
            id: u.id,
            user_name: u.user_name,
            active: u.active,
            groups,
            clearance: u.clearance,
            compartments: u.compartments,
        }))
    }
}

/// PostgreSQL-backed `SessionStore` enabling instant cross-node session validation and revocation.
pub struct PostgresSessionStore {
    client: Mutex<Client>,
}

impl PostgresSessionStore {
    pub fn connect(conn_url: &str) -> Result<Self, StorageError> {
        let mut client = Client::connect(conn_url, NoTls).map_err(pg_err)?;
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS active_sessions (
                    session_id TEXT PRIMARY KEY,
                    subject TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    revoked BOOLEAN NOT NULL DEFAULT FALSE
                );
                CREATE INDEX IF NOT EXISTS idx_sessions_subject ON active_sessions(subject);",
            )
            .map_err(pg_err)?;
        Ok(Self {
            client: Mutex::new(client),
        })
    }
}

impl SessionStore for PostgresSessionStore {
    fn create_session(
        &self,
        subject: String,
        idp_name: String,
        groups: Vec<String>,
        clearance: i64,
        compartments: Vec<String>,
        device_id: String,
        device_hardware_backed: bool,
        ttl_secs: i64,
    ) -> ActiveSession {
        let now = Utc::now();
        let session = ActiveSession {
            session_id: Uuid::new_v4(),
            subject: subject.clone(),
            idp_name,
            groups,
            clearance,
            compartments,
            device_id,
            device_hardware_backed,
            issued_at: now,
            expires_at: now + Duration::seconds(ttl_secs),
            revoked: false,
        };
        if let Ok(payload_json) = serde_json::to_string(&session) {
            let sid = session.session_id.to_string();
            let mut client = self.client.lock().expect("pg session lock poisoned");
            let _ = client.execute(
                "INSERT INTO active_sessions (session_id, subject, payload_json, revoked) VALUES ($1, $2, $3, FALSE)",
                &[&sid, &subject, &payload_json],
            );
        }
        session
    }

    fn validate(&self, session_id: Uuid) -> Option<ActiveSession> {
        let sid = session_id.to_string();
        let mut client = self.client.lock().expect("pg session lock poisoned");
        let row = client
            .query_opt(
                "SELECT payload_json, revoked FROM active_sessions WHERE session_id = $1",
                &[&sid],
            )
            .ok()??;
        let payload_json: String = row.get(0);
        let revoked: bool = row.get(1);
        let mut sess: ActiveSession = serde_json::from_str(&payload_json).ok()?;
        sess.revoked = revoked;
        if sess.is_valid(Utc::now()) {
            Some(sess)
        } else {
            None
        }
    }

    fn revoke_session(&self, session_id: Uuid) -> bool {
        let sid = session_id.to_string();
        let mut client = self.client.lock().expect("pg session lock poisoned");
        client
            .execute(
                "UPDATE active_sessions SET revoked = TRUE WHERE session_id = $1 AND revoked = FALSE",
                &[&sid],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    fn revoke_user(&self, subject: &str) -> usize {
        let mut client = self.client.lock().expect("pg session lock poisoned");
        client
            .execute(
                "UPDATE active_sessions SET revoked = TRUE WHERE subject = $1 AND revoked = FALSE",
                &[&subject],
            )
            .map(|n| n as usize)
            .unwrap_or(0)
    }

    fn list_active_sessions(&self) -> Vec<ActiveSession> {
        let now = Utc::now();
        let mut client = self.client.lock().expect("pg session lock poisoned");
        let Ok(rows) = client.query(
            "SELECT payload_json FROM active_sessions WHERE revoked = FALSE",
            &[],
        ) else {
            return Vec::new();
        };
        rows.into_iter()
            .filter_map(|r| {
                let json: String = r.get(0);
                let s: ActiveSession = serde_json::from_str(&json).ok()?;
                s.is_valid(now).then_some(s)
            })
            .collect()
    }
}
