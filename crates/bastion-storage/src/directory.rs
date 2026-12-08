use crate::StorageError;
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryUser {
    pub id: String,
    pub external_id: Option<String>,
    pub user_name: String,
    pub display_name: Option<String>,
    pub active: bool,
    pub clearance: i64,
    pub compartments: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryGroup {
    pub id: String,
    pub external_id: Option<String>,
    pub display_name: String,
    pub member_ids: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Live effective identity resolved from SCIM-provisioned `DirectoryStore`.
#[derive(Debug, Clone)]
pub struct EffectiveDirectoryUser {
    pub id: String,
    pub user_name: String,
    pub active: bool,
    pub groups: Vec<String>,
    pub clearance: i64,
    pub compartments: Vec<String>,
}

/// Pluggable SCIM identity directory trait (implemented by `DirectoryStore`; ready for PostgreSQL HA).
pub trait IdentityDirectory: Send + Sync {
    fn create_user(
        &self,
        external_id: Option<String>,
        user_name: String,
        display_name: Option<String>,
        active: bool,
        clearance: i64,
        compartments: Vec<String>,
    ) -> Result<DirectoryUser, StorageError>;
    fn get_user(&self, id: &str) -> Result<DirectoryUser, StorageError>;
    fn list_users(&self, filter_username: Option<&str>)
    -> Result<Vec<DirectoryUser>, StorageError>;
    fn update_user(&self, user: &DirectoryUser) -> Result<DirectoryUser, StorageError>;
    fn delete_user(&self, id: &str) -> Result<DirectoryUser, StorageError>;
    fn create_group(
        &self,
        external_id: Option<String>,
        display_name: String,
        member_ids: Vec<String>,
    ) -> Result<DirectoryGroup, StorageError>;
    fn get_group(&self, id: &str) -> Result<DirectoryGroup, StorageError>;
    fn list_groups(
        &self,
        filter_display_name: Option<&str>,
    ) -> Result<Vec<DirectoryGroup>, StorageError>;
    fn replace_group(
        &self,
        id: &str,
        external_id: Option<String>,
        display_name: String,
        member_ids: Vec<String>,
    ) -> Result<DirectoryGroup, StorageError>;
    fn add_group_members(
        &self,
        group_id: &str,
        user_ids: &[String],
    ) -> Result<DirectoryGroup, StorageError>;
    fn remove_group_members(
        &self,
        group_id: &str,
        user_ids: &[String],
    ) -> Result<DirectoryGroup, StorageError>;
    fn delete_group(&self, id: &str) -> Result<(), StorageError>;
    fn resolve_effective_identity(
        &self,
        user_name: &str,
    ) -> Result<Option<EffectiveDirectoryUser>, StorageError>;
}

/// SQLite WAL-backed identity directory populated via SCIM 2.0 (Entra ID / Authentik).
pub struct DirectoryStore {
    conn: Mutex<Connection>,
}

impl DirectoryStore {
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
            "CREATE TABLE IF NOT EXISTS scim_users (
                id TEXT PRIMARY KEY,
                external_id TEXT,
                user_name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                display_name TEXT,
                active INTEGER NOT NULL DEFAULT 1,
                clearance INTEGER NOT NULL DEFAULT 0,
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
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn row_to_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<DirectoryUser> {
        let comp_json: String = row.get(6)?;
        let compartments: Vec<String> = serde_json::from_str(&comp_json).unwrap_or_default();
        Ok(DirectoryUser {
            id: row.get(0)?,
            external_id: row.get(1)?,
            user_name: row.get(2)?,
            display_name: row.get(3)?,
            active: row.get::<_, i64>(4)? != 0,
            clearance: row.get(5)?,
            compartments,
            created_at: row.get(7)?,
            updated_at: row.get(8)?,
        })
    }

    pub fn create_user(
        &self,
        external_id: Option<String>,
        user_name: String,
        display_name: Option<String>,
        active: bool,
        clearance: i64,
        compartments: Vec<String>,
    ) -> Result<DirectoryUser, StorageError> {
        let conn = self.conn.lock().expect("directory lock poisoned");
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let comp_json = serde_json::to_string(&compartments)?;

        let res = conn.execute(
            "INSERT INTO scim_users (id, external_id, user_name, display_name, active, clearance, compartments_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
            params![
                id,
                external_id,
                user_name,
                display_name,
                if active { 1i64 } else { 0i64 },
                clearance,
                comp_json,
                now
            ],
        );
        if let Err(rusqlite::Error::SqliteFailure(err, _)) = &res
            && err.extended_code == 2067
        {
            return Err(StorageError::AlreadyExists(format!("user '{user_name}'")));
        }
        res?;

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

    pub fn get_user(&self, id: &str) -> Result<DirectoryUser, StorageError> {
        let conn = self.conn.lock().expect("directory lock poisoned");
        conn.query_row(
            "SELECT id, external_id, user_name, display_name, active, clearance, compartments_json, created_at, updated_at
             FROM scim_users WHERE id = ?1",
            params![id],
            Self::row_to_user,
        )
        .optional()?
        .ok_or_else(|| StorageError::NotFound(format!("user '{id}'")))
    }

    pub fn list_users(
        &self,
        filter_username: Option<&str>,
    ) -> Result<Vec<DirectoryUser>, StorageError> {
        let conn = self.conn.lock().expect("directory lock poisoned");
        let mut out = Vec::new();
        if let Some(uname) = filter_username {
            let mut stmt = conn.prepare(
                "SELECT id, external_id, user_name, display_name, active, clearance, compartments_json, created_at, updated_at
                 FROM scim_users WHERE user_name = ?1 ORDER BY user_name ASC",
            )?;
            let rows = stmt.query_map(params![uname], Self::row_to_user)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, external_id, user_name, display_name, active, clearance, compartments_json, created_at, updated_at
                 FROM scim_users ORDER BY user_name ASC",
            )?;
            let rows = stmt.query_map([], Self::row_to_user)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn update_user(&self, user: &DirectoryUser) -> Result<DirectoryUser, StorageError> {
        let conn = self.conn.lock().expect("directory lock poisoned");
        let now = Utc::now().to_rfc3339();
        let comp_json = serde_json::to_string(&user.compartments)?;
        let updated = conn.execute(
            "UPDATE scim_users
             SET external_id = ?1, user_name = ?2, display_name = ?3, active = ?4, clearance = ?5, compartments_json = ?6, updated_at = ?7
             WHERE id = ?8",
            params![
                user.external_id,
                user.user_name,
                user.display_name,
                if user.active { 1i64 } else { 0i64 },
                user.clearance,
                comp_json,
                now,
                user.id
            ],
        )?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("user '{}'", user.id)));
        }
        let mut copy = user.clone();
        copy.updated_at = now;
        Ok(copy)
    }

    pub fn delete_user(&self, id: &str) -> Result<DirectoryUser, StorageError> {
        let existing = self.get_user(id)?;
        let conn = self.conn.lock().expect("directory lock poisoned");
        conn.execute("DELETE FROM scim_users WHERE id = ?1", params![id])?;
        Ok(existing)
    }

    fn load_group_members(conn: &Connection, group_id: &str) -> Result<Vec<String>, StorageError> {
        let mut stmt = conn.prepare(
            "SELECT user_id FROM scim_group_members WHERE group_id = ?1 ORDER BY user_id ASC",
        )?;
        let rows = stmt.query_map(params![group_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn create_group(
        &self,
        external_id: Option<String>,
        display_name: String,
        member_ids: Vec<String>,
    ) -> Result<DirectoryGroup, StorageError> {
        let mut conn = self.conn.lock().expect("directory lock poisoned");
        let tx = conn.transaction()?;
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();

        let res = tx.execute(
            "INSERT INTO scim_groups (id, external_id, display_name, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?4)",
            params![id, external_id, display_name, now],
        );
        if let Err(rusqlite::Error::SqliteFailure(err, _)) = &res
            && err.extended_code == 2067
        {
            return Err(StorageError::AlreadyExists(format!(
                "group '{display_name}'"
            )));
        }
        res?;

        for uid in &member_ids {
            tx.execute(
                "INSERT OR IGNORE INTO scim_group_members (group_id, user_id) VALUES (?1, ?2)",
                params![id, uid],
            )?;
        }
        tx.commit()?;

        Ok(DirectoryGroup {
            id,
            external_id,
            display_name,
            member_ids,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub fn get_group(&self, id: &str) -> Result<DirectoryGroup, StorageError> {
        let conn = self.conn.lock().expect("directory lock poisoned");
        let mut group = conn
            .query_row(
                "SELECT id, external_id, display_name, created_at, updated_at
                 FROM scim_groups WHERE id = ?1",
                params![id],
                |r| {
                    Ok(DirectoryGroup {
                        id: r.get(0)?,
                        external_id: r.get(1)?,
                        display_name: r.get(2)?,
                        member_ids: Vec::new(),
                        created_at: r.get(3)?,
                        updated_at: r.get(4)?,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| StorageError::NotFound(format!("group '{id}'")))?;
        group.member_ids = Self::load_group_members(&conn, &group.id)?;
        Ok(group)
    }

    pub fn list_groups(
        &self,
        filter_display_name: Option<&str>,
    ) -> Result<Vec<DirectoryGroup>, StorageError> {
        let conn = self.conn.lock().expect("directory lock poisoned");
        let mut groups = Vec::new();
        if let Some(name) = filter_display_name {
            let mut stmt = conn.prepare(
                "SELECT id, external_id, display_name, created_at, updated_at
                 FROM scim_groups WHERE display_name = ?1 ORDER BY display_name ASC",
            )?;
            let rows = stmt.query_map(params![name], |r| {
                Ok(DirectoryGroup {
                    id: r.get(0)?,
                    external_id: r.get(1)?,
                    display_name: r.get(2)?,
                    member_ids: Vec::new(),
                    created_at: r.get(3)?,
                    updated_at: r.get(4)?,
                })
            })?;
            for r in rows {
                groups.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, external_id, display_name, created_at, updated_at
                 FROM scim_groups ORDER BY display_name ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(DirectoryGroup {
                    id: r.get(0)?,
                    external_id: r.get(1)?,
                    display_name: r.get(2)?,
                    member_ids: Vec::new(),
                    created_at: r.get(3)?,
                    updated_at: r.get(4)?,
                })
            })?;
            for r in rows {
                groups.push(r?);
            }
        }
        for g in &mut groups {
            g.member_ids = Self::load_group_members(&conn, &g.id)?;
        }
        Ok(groups)
    }

    pub fn replace_group(
        &self,
        id: &str,
        external_id: Option<String>,
        display_name: String,
        member_ids: Vec<String>,
    ) -> Result<DirectoryGroup, StorageError> {
        let mut conn = self.conn.lock().expect("directory lock poisoned");
        let tx = conn.transaction()?;
        let now = Utc::now().to_rfc3339();
        let updated = tx.execute(
            "UPDATE scim_groups SET external_id = ?1, display_name = ?2, updated_at = ?3 WHERE id = ?4",
            params![external_id, display_name, now, id],
        )?;
        if updated == 0 {
            return Err(StorageError::NotFound(format!("group '{id}'")));
        }
        tx.execute(
            "DELETE FROM scim_group_members WHERE group_id = ?1",
            params![id],
        )?;
        for uid in &member_ids {
            tx.execute(
                "INSERT OR IGNORE INTO scim_group_members (group_id, user_id) VALUES (?1, ?2)",
                params![id, uid],
            )?;
        }
        tx.commit()?;
        drop(conn);
        self.get_group(id)
    }

    pub fn add_group_members(
        &self,
        group_id: &str,
        user_ids: &[String],
    ) -> Result<DirectoryGroup, StorageError> {
        let _ = self.get_group(group_id)?;
        {
            let mut conn = self.conn.lock().expect("directory lock poisoned");
            let tx = conn.transaction()?;
            let now = Utc::now().to_rfc3339();
            for uid in user_ids {
                tx.execute(
                    "INSERT OR IGNORE INTO scim_group_members (group_id, user_id) VALUES (?1, ?2)",
                    params![group_id, uid],
                )?;
            }
            tx.execute(
                "UPDATE scim_groups SET updated_at = ?1 WHERE id = ?2",
                params![now, group_id],
            )?;
            tx.commit()?;
        }
        self.get_group(group_id)
    }

    pub fn remove_group_members(
        &self,
        group_id: &str,
        user_ids: &[String],
    ) -> Result<DirectoryGroup, StorageError> {
        let _ = self.get_group(group_id)?;
        {
            let mut conn = self.conn.lock().expect("directory lock poisoned");
            let tx = conn.transaction()?;
            let now = Utc::now().to_rfc3339();
            for uid in user_ids {
                tx.execute(
                    "DELETE FROM scim_group_members WHERE group_id = ?1 AND user_id = ?2",
                    params![group_id, uid],
                )?;
            }
            tx.execute(
                "UPDATE scim_groups SET updated_at = ?1 WHERE id = ?2",
                params![now, group_id],
            )?;
            tx.commit()?;
        }
        self.get_group(group_id)
    }

    pub fn delete_group(&self, id: &str) -> Result<(), StorageError> {
        let conn = self.conn.lock().expect("directory lock poisoned");
        let deleted = conn.execute("DELETE FROM scim_groups WHERE id = ?1", params![id])?;
        if deleted == 0 {
            return Err(StorageError::NotFound(format!("group '{id}'")));
        }
        Ok(())
    }

    /// Resolves a user's live SCIM-provisioned `active` status, group names, clearance, and compartments.
    /// Returns `Ok(None)` if the user has not been provisioned via SCIM.
    pub fn resolve_effective_identity(
        &self,
        user_name: &str,
    ) -> Result<Option<EffectiveDirectoryUser>, StorageError> {
        let conn = self.conn.lock().expect("directory lock poisoned");
        let user: Option<DirectoryUser> = conn
            .query_row(
                "SELECT id, external_id, user_name, display_name, active, clearance, compartments_json, created_at, updated_at
                 FROM scim_users WHERE user_name = ?1",
                params![user_name],
                Self::row_to_user,
            )
            .optional()?;

        let Some(u) = user else {
            return Ok(None);
        };

        let mut stmt = conn.prepare(
            "SELECT g.display_name
             FROM scim_groups g
             INNER JOIN scim_group_members m ON g.id = m.group_id
             WHERE m.user_id = ?1
             ORDER BY g.display_name ASC",
        )?;
        let rows = stmt.query_map(params![u.id], |r| r.get::<_, String>(0))?;
        let mut groups = Vec::new();
        for r in rows {
            groups.push(r?);
        }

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

impl IdentityDirectory for DirectoryStore {
    fn create_user(
        &self,
        external_id: Option<String>,
        user_name: String,
        display_name: Option<String>,
        active: bool,
        clearance: i64,
        compartments: Vec<String>,
    ) -> Result<DirectoryUser, StorageError> {
        DirectoryStore::create_user(
            self,
            external_id,
            user_name,
            display_name,
            active,
            clearance,
            compartments,
        )
    }
    fn get_user(&self, id: &str) -> Result<DirectoryUser, StorageError> {
        DirectoryStore::get_user(self, id)
    }
    fn list_users(
        &self,
        filter_username: Option<&str>,
    ) -> Result<Vec<DirectoryUser>, StorageError> {
        DirectoryStore::list_users(self, filter_username)
    }
    fn update_user(&self, user: &DirectoryUser) -> Result<DirectoryUser, StorageError> {
        DirectoryStore::update_user(self, user)
    }
    fn delete_user(&self, id: &str) -> Result<DirectoryUser, StorageError> {
        DirectoryStore::delete_user(self, id)
    }
    fn create_group(
        &self,
        external_id: Option<String>,
        display_name: String,
        member_ids: Vec<String>,
    ) -> Result<DirectoryGroup, StorageError> {
        DirectoryStore::create_group(self, external_id, display_name, member_ids)
    }
    fn get_group(&self, id: &str) -> Result<DirectoryGroup, StorageError> {
        DirectoryStore::get_group(self, id)
    }
    fn list_groups(
        &self,
        filter_display_name: Option<&str>,
    ) -> Result<Vec<DirectoryGroup>, StorageError> {
        DirectoryStore::list_groups(self, filter_display_name)
    }
    fn replace_group(
        &self,
        id: &str,
        external_id: Option<String>,
        display_name: String,
        member_ids: Vec<String>,
    ) -> Result<DirectoryGroup, StorageError> {
        DirectoryStore::replace_group(self, id, external_id, display_name, member_ids)
    }
    fn add_group_members(
        &self,
        group_id: &str,
        user_ids: &[String],
    ) -> Result<DirectoryGroup, StorageError> {
        DirectoryStore::add_group_members(self, group_id, user_ids)
    }
    fn remove_group_members(
        &self,
        group_id: &str,
        user_ids: &[String],
    ) -> Result<DirectoryGroup, StorageError> {
        DirectoryStore::remove_group_members(self, group_id, user_ids)
    }
    fn delete_group(&self, id: &str) -> Result<(), StorageError> {
        DirectoryStore::delete_group(self, id)
    }
    fn resolve_effective_identity(
        &self,
        user_name: &str,
    ) -> Result<Option<EffectiveDirectoryUser>, StorageError> {
        DirectoryStore::resolve_effective_identity(self, user_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn directory_store_provisions_users_groups_and_resolves_live_identity() {
        let dir = tempdir().unwrap();
        let store = DirectoryStore::open(dir.path().join("directory.sqlite")).unwrap();

        let alice = store
            .create_user(
                Some("ext-1".into()),
                "alice@defense.no".into(),
                Some("Alice".into()),
                true,
                3,
                vec!["nord-radar".into()],
            )
            .unwrap();

        let grp = store
            .create_group(
                Some("grp-1".into()),
                "project-nord".into(),
                vec![alice.id.clone()],
            )
            .unwrap();

        let eff = store
            .resolve_effective_identity("alice@defense.no")
            .unwrap()
            .unwrap();
        assert!(eff.active);
        assert_eq!(eff.groups, vec!["project-nord"]);
        assert_eq!(eff.clearance, 3);
        assert_eq!(eff.compartments, vec!["nord-radar"]);

        store
            .remove_group_members(&grp.id, std::slice::from_ref(&alice.id))
            .unwrap();
        let eff2 = store
            .resolve_effective_identity("alice@defense.no")
            .unwrap()
            .unwrap();
        assert!(eff2.groups.is_empty());
    }
}
