pub mod oidc;

pub use oidc::{AuthError, OidcVerifier, PkceChallenge, VerifiedIdentity, build_authorize_url};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::RwLock;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdpKind {
    Authentik,
    EntraId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdpConfig {
    pub name: String,
    pub kind: IdpKind,
    pub issuer: String,
    pub audience: String,
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Optional local JWKS JSON file for air-gapped deployments.
    pub static_jwks_path: Option<String>,
    /// Enable Microsoft Graph lookup when Entra ID emits a group overage claim (>200 groups).
    #[serde(default)]
    pub entra_group_overage_enabled: bool,
    /// Enable Entra ID Continuous Access Evaluation (CAE) enforcement.
    #[serde(default)]
    pub entra_cae_enabled: bool,
}

fn default_groups_claim() -> String {
    "groups".to_string()
}

/// Active authenticated session bound to a short-lived mTLS client certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveSession {
    pub session_id: Uuid,
    pub subject: String,
    pub idp_name: String,
    pub groups: Vec<String>,
    pub clearance: i64,
    pub compartments: Vec<String>,
    pub device_id: String,
    pub device_hardware_backed: bool,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
}

impl ActiveSession {
    pub fn is_valid(&self, now: DateTime<Utc>) -> bool {
        !self.revoked && now < self.expires_at
    }
}

/// Pluggable session registry trait supporting in-memory single-node (`SessionManager`)
/// and shared multi-node HA stores (`PostgresSessionStore`).
pub trait SessionStore: Send + Sync {
    #[allow(clippy::too_many_arguments)]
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
    ) -> ActiveSession;
    fn validate(&self, session_id: Uuid) -> Option<ActiveSession>;
    fn revoke_session(&self, session_id: Uuid) -> bool;
    fn revoke_user(&self, subject: &str) -> usize;
    fn list_active_sessions(&self) -> Vec<ActiveSession>;
}

/// In-memory session registry providing millisecond-level revocation for
/// Admin CLI, OIDC Back-Channel Logout (Authentik), and Entra ID CAE.
#[derive(Default)]
pub struct SessionManager {
    sessions: RwLock<HashMap<Uuid, ActiveSession>>,
}

impl SessionManager {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_session(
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
            subject,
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
        let mut map = self.sessions.write().expect("session lock poisoned");
        map.insert(session.session_id, session.clone());
        session
    }

    pub fn validate(&self, session_id: Uuid) -> Option<ActiveSession> {
        let map = self.sessions.read().expect("session lock poisoned");
        let sess = map.get(&session_id)?;
        if sess.is_valid(Utc::now()) {
            Some(sess.clone())
        } else {
            None
        }
    }

    pub fn revoke_session(&self, session_id: Uuid) -> bool {
        let mut map = self.sessions.write().expect("session lock poisoned");
        if let Some(sess) = map.get_mut(&session_id) {
            sess.revoked = true;
            true
        } else {
            false
        }
    }

    pub fn revoke_user(&self, subject: &str) -> usize {
        let mut map = self.sessions.write().expect("session lock poisoned");
        let mut count = 0;
        for sess in map.values_mut() {
            if sess.subject == subject && !sess.revoked {
                sess.revoked = true;
                count += 1;
            }
        }
        count
    }

    pub fn list_active_sessions(&self) -> Vec<ActiveSession> {
        let now = Utc::now();
        let map = self.sessions.read().expect("session lock poisoned");
        map.values().filter(|s| s.is_valid(now)).cloned().collect()
    }
}

impl SessionStore for SessionManager {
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
        SessionManager::create_session(
            self,
            subject,
            idp_name,
            groups,
            clearance,
            compartments,
            device_id,
            device_hardware_backed,
            ttl_secs,
        )
    }

    fn validate(&self, session_id: Uuid) -> Option<ActiveSession> {
        SessionManager::validate(self, session_id)
    }

    fn revoke_session(&self, session_id: Uuid) -> bool {
        SessionManager::revoke_session(self, session_id)
    }

    fn revoke_user(&self, subject: &str) -> usize {
        SessionManager::revoke_user(self, subject)
    }

    fn list_active_sessions(&self) -> Vec<ActiveSession> {
        SessionManager::list_active_sessions(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instant_session_revocation_works() {
        let mgr = SessionManager::new();
        let sess = mgr.create_session(
            "bob@defense.no".into(),
            "authentik-internal".into(),
            vec!["project-nord".into()],
            3,
            vec!["nord-radar".into()],
            "workstation-01".into(),
            true,
            3600,
        );

        assert!(mgr.validate(sess.session_id).is_some());
        assert_eq!(mgr.revoke_user("bob@defense.no"), 1);
        assert!(mgr.validate(sess.session_id).is_none());
    }
}
