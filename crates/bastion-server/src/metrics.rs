//! Lock-free Prometheus text exposition metrics for BastionFS.

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct ServerMetrics {
    pub quic_connections: AtomicU64,
    pub fs_requests: AtomicU64,
    pub policy_allow: AtomicU64,
    pub policy_deny: AtomicU64,
    pub auth_exchange_ok: AtomicU64,
    pub auth_exchange_err: AtomicU64,
    pub scim_operations: AtomicU64,
    pub bytes_read: AtomicU64,
    pub bytes_written: AtomicU64,
}

impl ServerMetrics {
    pub fn render_prometheus(
        &self,
        active_sessions: usize,
        shares_total: usize,
        scim_users_total: usize,
        scim_groups_total: usize,
    ) -> String {
        format!(
            concat!(
                "# HELP bastionfs_quic_connections_total Total accepted mTLS QUIC connections.\n",
                "# TYPE bastionfs_quic_connections_total counter\n",
                "bastionfs_quic_connections_total {}\n",
                "# HELP bastionfs_fs_requests_total Total filesystem requests handled over QUIC.\n",
                "# TYPE bastionfs_fs_requests_total counter\n",
                "bastionfs_fs_requests_total {}\n",
                "# HELP bastionfs_policy_decisions_total Cedar authorization decisions by outcome.\n",
                "# TYPE bastionfs_policy_decisions_total counter\n",
                "bastionfs_policy_decisions_total{{decision=\"allow\"}} {}\n",
                "bastionfs_policy_decisions_total{{decision=\"deny\"}} {}\n",
                "# HELP bastionfs_auth_exchanges_total OIDC-to-mTLS token exchanges.\n",
                "# TYPE bastionfs_auth_exchanges_total counter\n",
                "bastionfs_auth_exchanges_total{{result=\"ok\"}} {}\n",
                "bastionfs_auth_exchanges_total{{result=\"error\"}} {}\n",
                "# HELP bastionfs_scim_operations_total Mutating SCIM 2.0 provisioning operations.\n",
                "# TYPE bastionfs_scim_operations_total counter\n",
                "bastionfs_scim_operations_total {}\n",
                "# HELP bastionfs_bytes_read_total Total plaintext bytes decrypted and read.\n",
                "# TYPE bastionfs_bytes_read_total counter\n",
                "bastionfs_bytes_read_total {}\n",
                "# HELP bastionfs_bytes_written_total Total plaintext bytes encrypted and written.\n",
                "# TYPE bastionfs_bytes_written_total counter\n",
                "bastionfs_bytes_written_total {}\n",
                "# HELP bastionfs_active_sessions Currently active mTLS sessions.\n",
                "# TYPE bastionfs_active_sessions gauge\n",
                "bastionfs_active_sessions {}\n",
                "# HELP bastionfs_shares_total Configured shares.\n",
                "# TYPE bastionfs_shares_total gauge\n",
                "bastionfs_shares_total {}\n",
                "# HELP bastionfs_scim_users_total Provisioned SCIM users.\n",
                "# TYPE bastionfs_scim_users_total gauge\n",
                "bastionfs_scim_users_total {}\n",
                "# HELP bastionfs_scim_groups_total Provisioned SCIM groups.\n",
                "# TYPE bastionfs_scim_groups_total gauge\n",
                "bastionfs_scim_groups_total {}\n",
            ),
            self.quic_connections.load(Ordering::Relaxed),
            self.fs_requests.load(Ordering::Relaxed),
            self.policy_allow.load(Ordering::Relaxed),
            self.policy_deny.load(Ordering::Relaxed),
            self.auth_exchange_ok.load(Ordering::Relaxed),
            self.auth_exchange_err.load(Ordering::Relaxed),
            self.scim_operations.load(Ordering::Relaxed),
            self.bytes_read.load(Ordering::Relaxed),
            self.bytes_written.load(Ordering::Relaxed),
            active_sessions,
            shares_total,
            scim_users_total,
            scim_groups_total,
        )
    }
}
