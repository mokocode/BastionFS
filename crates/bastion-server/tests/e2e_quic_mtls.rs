use axum::{
    Json, Router,
    body::Bytes,
    extract::{Form, Path as AxumPath, State as AxumState},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bastion_auth::{IdpConfig, IdpKind, OidcVerifier, SessionManager};
use bastion_client_core::{
    BastionClient, ClientError, exchange_oidc_token, exchange_oidc_token_with_csr,
    exchange_oidc_token_with_provider, export_audit_via_admin, list_sessions_via_admin,
    oidc_login::PkceLoopbackFlow, reload_policy_via_admin, revoke_via_admin, rotate_kek_via_admin,
    run_gc_via_admin, verify_audit_via_admin,
};
use bastion_crypto::{
    EnvelopeCipher, KeyEncryptionKey,
    key_provider::AttestedHardwareKeyProvider,
    keystore::{MasterKey, SealedKeyStore},
    pki::{CertificateAuthority, ExternalSignerCa, InternalCa},
};
use bastion_policy::PolicyEngine;
use bastion_proto::{
    AuthExchangeRequest, Classification, ExternalSignRequest, ExternalSignResponse, ProtoError,
    RevokeRequest,
};
use bastion_server::{
    ServerState, bind_quic_endpoint, build_auth_router, https::serve_https, serve_quic,
};
use bastion_storage::{
    AuditLog, CachedChunkStore, ChunkStore, DirectoryStore, LocalDiskChunkStore, S3ChunkStore,
    S3Config, SqliteMetadataStore,
};
use jsonwebtoken::{
    Algorithm, EncodingKey, Header, encode,
    jwk::{
        AlgorithmParameters, CommonParameters, EllipticCurve, Jwk, JwkSet, OctetKeyPairParameters,
        OctetKeyPairType,
    },
};
use rcgen::{KeyPair, PKCS_ED25519};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use tempfile::tempdir;

const POLICIES_CEDAR: &str = include_str!("../../../config/policies.cedar");
const ADMIN_TOKEN: &str = "super-secret-bastion-admin-token";
const SCIM_TOKEN: &str = "super-secret-bastion-scim-token";

fn generate_test_oidc_keypair() -> (KeyPair, JwkSet) {
    let kp = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let x = URL_SAFE_NO_PAD.encode(kp.public_key_raw());
    let jwk = Jwk {
        common: CommonParameters {
            key_id: Some("test-ed25519-key".into()),
            ..Default::default()
        },
        algorithm: AlgorithmParameters::OctetKeyPair(OctetKeyPairParameters {
            key_type: OctetKeyPairType::OctetKeyPair,
            curve: EllipticCurve::Ed25519,
            x,
        }),
    };
    (kp, JwkSet { keys: vec![jwk] })
}

fn sign_test_id_token(kp: &KeyPair, claims: &serde_json::Value) -> String {
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("test-ed25519-key".into());
    let encoding_key = EncodingKey::from_ed_der(kp.serialize_der().as_slice());
    encode(&header, claims, &encoding_key).unwrap()
}

fn build_persisted_state(root: &Path, jwks: JwkSet) -> Arc<ServerState> {
    let pki_dir = root.join("pki");
    let mk = MasterKey::load_or_generate_file(&pki_dir.join("master.key")).unwrap();
    let keystore = SealedKeyStore::open(pki_dir.join("keystore.sealed"), mk).unwrap();
    let ca: Arc<dyn CertificateAuthority> =
        Arc::new(InternalCa::load_or_generate(&pki_dir, "BastionFS E2E Root CA").unwrap());

    let idp_cfg = IdpConfig {
        name: "authentik-internal".into(),
        kind: IdpKind::Authentik,
        issuer: "https://auth.internal.example/application/o/bastionfs/".into(),
        audience: "bastionfs".into(),
        groups_claim: "groups".into(),
        static_jwks_path: None,
        entra_group_overage_enabled: false,
        entra_cae_enabled: false,
    };
    let oidc = OidcVerifier::new(vec![idp_cfg], true).unwrap();
    oidc.set_static_jwks("authentik-internal", jwks);

    let policy = PolicyEngine::from_cedar_src(POLICIES_CEDAR).unwrap();
    let sessions = Arc::new(SessionManager::new());
    let disk_chunks = LocalDiskChunkStore::new(root.join("chunks")).unwrap();
    let chunks = Arc::new(CachedChunkStore::new(disk_chunks, 64));
    let metadata = Arc::new(SqliteMetadataStore::open(root.join("meta.sqlite")).unwrap());
    let directory = Arc::new(DirectoryStore::open(root.join("directory.sqlite")).unwrap());
    let audit = AuditLog::open(root.join("audit.sqlite")).unwrap();

    let state = Arc::new(ServerState::new(
        ca,
        oidc,
        sessions,
        policy,
        None,
        chunks,
        metadata,
        directory,
        audit,
        keystore,
        Some(ADMIN_TOKEN.to_string()),
        Some(SCIM_TOKEN.to_string()),
        3600,
    ));
    state
        .register_share("engineering-docs", Classification::Unclassified, "")
        .unwrap();
    state
        .register_share("defense-nord", Classification::Secret, "nord-radar")
        .unwrap();
    state
}

async fn spawn_server(
    state: Arc<ServerState>,
) -> (
    SocketAddr,
    String,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let quic_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let endpoint = bind_quic_endpoint(&state, quic_bind, &["localhost".into()]).unwrap();
    let quic_addr = endpoint.local_addr().unwrap();
    let quic_state = state.clone();
    let quic_task = tokio::spawn(async move {
        serve_quic(quic_state, endpoint).await;
    });

    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let auth_url = format!("http://{http_addr}");
    let router = build_auth_router(state);
    let http_task = tokio::spawn(async move {
        axum::serve(http_listener, router).await.unwrap();
    });

    (quic_addr, auth_url, quic_task, http_task)
}

#[tokio::test]
async fn e2e_oidc_mtls_quic_crud_policy_revocation_and_audit() {
    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();
    let state = build_persisted_state(dir.path(), jwks);
    let (quic_addr, auth_url, _qt, _ht) = spawn_server(state.clone()).await;

    let alice_claims = serde_json::json!({
        "iss": "https://auth.internal.example/application/o/bastionfs/",
        "aud": "bastionfs",
        "sub": "alice-sub-123",
        "preferred_username": "alice@defense.no",
        "groups": ["project-nord"],
        "clearance": 3,
        "compartments": ["nord-radar"],
        "exp": chrono::Utc::now().timestamp() + 600,
        "nbf": chrono::Utc::now().timestamp() - 10
    });
    let alice_jwt = sign_test_id_token(&idp_kp, &alice_claims);

    let auth_resp = exchange_oidc_token(
        &auth_url,
        &AuthExchangeRequest {
            idp_name: "authentik-internal".into(),
            id_token: alice_jwt.clone(),
            device_id: "tpm-workstation-01".into(),
            device_hardware_backed: true,
            csr_pem: None,
            hardware_attestation: None,
            client_version: None,
        },
    )
    .await
    .unwrap();

    let client = BastionClient::connect(
        quic_addr,
        "localhost",
        &auth_resp.ca_cert_pem,
        &auth_resp.client_cert_pem,
        auth_resp.client_key_pem.as_deref().unwrap(),
    )
    .await
    .unwrap();

    // Zero Trust share visibility
    assert_eq!(
        client.list_shares().await.unwrap(),
        vec!["defense-nord".to_string()]
    );

    // CRUD over QUIC with server-side Envelope Encryption
    client.mkdir("defense-nord", "/specs").await.unwrap();
    let payload = b"CLASSIFIED RADAR TELEMETRY SPEC v2".to_vec();
    let (written, ver) = client
        .write("defense-nord", "/specs/radar.bin", 0, payload.clone())
        .await
        .unwrap();
    assert_eq!(written, payload.len() as u64);
    assert_eq!(ver, 1);

    assert_eq!(
        client
            .read("defense-nord", "/specs/radar.bin", 0, 0)
            .await
            .unwrap(),
        payload
    );
    assert_eq!(
        client
            .read("defense-nord", "/specs/radar.bin", 11, 5)
            .await
            .unwrap(),
        b"RADAR"
    );

    // Cedar forbid rule: non-security-admins cannot delete classified files
    let del_err = client
        .delete("defense-nord", "/specs/radar.bin")
        .await
        .unwrap_err();
    assert!(matches!(
        del_err,
        ClientError::Proto(ProtoError::AccessDenied(_))
    ));

    // Hardware-key enforcement
    let sw_auth = exchange_oidc_token(
        &auth_url,
        &AuthExchangeRequest {
            idp_name: "authentik-internal".into(),
            id_token: alice_jwt,
            device_id: "unmanaged-laptop".into(),
            device_hardware_backed: false,
            csr_pem: None,
            hardware_attestation: None,
            client_version: None,
        },
    )
    .await
    .unwrap();
    let sw_client = BastionClient::connect(
        quic_addr,
        "localhost",
        &sw_auth.ca_cert_pem,
        &sw_auth.client_cert_pem,
        sw_auth.client_key_pem.as_deref().unwrap(),
    )
    .await
    .unwrap();
    assert!(matches!(
        sw_client
            .read("defense-nord", "/specs/radar.bin", 0, 0)
            .await
            .unwrap_err(),
        ClientError::Proto(ProtoError::AccessDenied(_))
    ));

    // Admin API MUST reject wrong Bearer token
    assert!(
        revoke_via_admin(
            &auth_url,
            "wrong-token",
            &RevokeRequest {
                session_id: None,
                subject: Some("alice@defense.no".into()),
            },
        )
        .await
        .is_err()
    );

    // Admin sessions listing works with valid Bearer token
    let active = list_sessions_via_admin(&auth_url, ADMIN_TOKEN)
        .await
        .unwrap();
    assert_eq!(active.len(), 2);

    // Instant Session Revocation on an ALREADY-OPEN QUIC connection
    let rev = revoke_via_admin(
        &auth_url,
        ADMIN_TOKEN,
        &RevokeRequest {
            session_id: None,
            subject: Some("alice@defense.no".into()),
        },
    )
    .await
    .unwrap();
    assert_eq!(rev.revoked_count, 2);

    assert!(matches!(
        client
            .read("defense-nord", "/specs/radar.bin", 0, 0)
            .await
            .unwrap_err(),
        ClientError::Proto(ProtoError::SessionInvalid(_))
    ));

    // Rogue CA mTLS rejection
    let rogue_ca = InternalCa::generate("Rogue Attacker CA").unwrap();
    let rogue_client = rogue_ca
        .issue_client_cert_sync(auth_resp.session_id, "alice@defense.no", 3600)
        .unwrap();
    let rogue_result = match BastionClient::connect(
        quic_addr,
        "localhost",
        &auth_resp.ca_cert_pem,
        &rogue_client.cert_pem,
        &rogue_client.key_pem,
    )
    .await
    {
        Err(e) => Err(e),
        Ok(rogue_conn) => rogue_conn.who_am_i().await.map(|_| ()),
    };
    assert!(rogue_result.is_err());

    // Remote audit chain verification
    let audit_resp = verify_audit_via_admin(&auth_url, ADMIN_TOKEN)
        .await
        .unwrap();
    assert!(audit_resp.intact);
    assert!(audit_resp.verified_entries >= 6);

    client.close();
    sw_client.close();
}

#[tokio::test]
async fn e2e_kek_rotation_policy_hot_reload_and_server_restart() {
    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();

    let alice_claims = serde_json::json!({
        "iss": "https://auth.internal.example/application/o/bastionfs/",
        "aud": "bastionfs",
        "sub": "alice-sub-123",
        "preferred_username": "alice@defense.no",
        "groups": ["project-nord"],
        "clearance": 3,
        "compartments": ["nord-radar"],
        "exp": chrono::Utc::now().timestamp() + 600,
        "nbf": chrono::Utc::now().timestamp() - 10
    });
    let alice_jwt = sign_test_id_token(&idp_kp, &alice_claims);

    let ca_pem_before_restart: String;
    {
        // --- Server Instance 1 ---
        let state1 = build_persisted_state(dir.path(), jwks.clone());
        ca_pem_before_restart = state1.ca.ca_cert_pem().to_string();
        let (quic_addr, auth_url, qt, ht) = spawn_server(state1).await;

        let auth = exchange_oidc_token(
            &auth_url,
            &AuthExchangeRequest {
                idp_name: "authentik-internal".into(),
                id_token: alice_jwt.clone(),
                device_id: "tpm-01".into(),
                device_hardware_backed: true,
                csr_pem: None,
                hardware_attestation: None,
                client_version: None,
            },
        )
        .await
        .unwrap();

        let client = BastionClient::connect(
            quic_addr,
            "localhost",
            &auth.ca_cert_pem,
            &auth.client_cert_pem,
            auth.client_key_pem.as_deref().unwrap(),
        )
        .await
        .unwrap();

        // Write file encrypted with KEK v1
        client
            .write(
                "defense-nord",
                "/v1.txt",
                0,
                b"encrypted-with-kek-v1".to_vec(),
            )
            .await
            .unwrap();

        // Online KEK rotation to v2
        let rot = rotate_kek_via_admin(&auth_url, ADMIN_TOKEN, "defense-nord")
            .await
            .unwrap();
        assert_eq!(rot.new_key_version, 2);

        // Write file encrypted with KEK v2
        client
            .write(
                "defense-nord",
                "/v2.txt",
                0,
                b"encrypted-with-kek-v2".to_vec(),
            )
            .await
            .unwrap();

        // Both v1 and v2 files decrypt cleanly on the same connection
        assert_eq!(
            client.read("defense-nord", "/v1.txt", 0, 0).await.unwrap(),
            b"encrypted-with-kek-v1"
        );
        assert_eq!(
            client.read("defense-nord", "/v2.txt", 0, 0).await.unwrap(),
            b"encrypted-with-kek-v2"
        );

        // Live Cedar Policy Hot-Reload: grant project-nord access to engineering-docs WITHOUT reconnecting
        assert_eq!(client.list_shares().await.unwrap(), vec!["defense-nord"]);
        let updated_policy = format!(
            "{POLICIES_CEDAR}\npermit (principal, action == Bastion::Action::\"list\", resource) when {{ resource.share == \"engineering-docs\" && principal.groups.contains(\"project-nord\") }};"
        );
        reload_policy_via_admin(&auth_url, ADMIN_TOKEN, Some(updated_policy))
            .await
            .unwrap();

        let shares_after = client.list_shares().await.unwrap();
        assert_eq!(
            shares_after,
            vec!["defense-nord".to_string(), "engineering-docs".to_string()]
        );

        client.close();
        qt.abort();
        ht.abort();
    }

    // --- Server Instance 2 (Simulated Restart from same disk directory) ---
    let state2 = build_persisted_state(dir.path(), jwks);
    // Persisted Root CA certificate MUST be identical byte-for-byte after restart
    assert_eq!(state2.ca.ca_cert_pem(), ca_pem_before_restart);

    let (quic_addr2, auth_url2, qt2, ht2) = spawn_server(state2).await;
    let auth2 = exchange_oidc_token(
        &auth_url2,
        &AuthExchangeRequest {
            idp_name: "authentik-internal".into(),
            id_token: alice_jwt,
            device_id: "tpm-01".into(),
            device_hardware_backed: true,
            csr_pem: None,
            hardware_attestation: None,
            client_version: None,
        },
    )
    .await
    .unwrap();

    // Client pinned to the OLD CA cert from before restart connects seamlessly!
    let client2 = BastionClient::connect(
        quic_addr2,
        "localhost",
        &ca_pem_before_restart,
        &auth2.client_cert_pem,
        auth2.client_key_pem.as_deref().unwrap(),
    )
    .await
    .unwrap();

    // Both KEK v1 and KEK v2 files survive server restart and decrypt cleanly!
    assert_eq!(
        client2.read("defense-nord", "/v1.txt", 0, 0).await.unwrap(),
        b"encrypted-with-kek-v1"
    );
    assert_eq!(
        client2.read("defense-nord", "/v2.txt", 0, 0).await.unwrap(),
        b"encrypted-with-kek-v2"
    );

    client2.close();
    qt2.abort();
    ht2.abort();
}

#[tokio::test]
async fn e2e_oidc_pkce_loopback_flow() {
    let (idp_kp, _jwks) = generate_test_oidc_keypair();
    let expected_jwt = sign_test_id_token(
        &idp_kp,
        &serde_json::json!({
            "iss": "https://mock-idp.local/",
            "aud": "bastionfs",
            "sub": "bob@defense.no",
            "exp": chrono::Utc::now().timestamp() + 300
        }),
    );

    // Start a mock OIDC /token endpoint that verifies PKCE S256 code_verifier
    let expected_challenge = Arc::new(std::sync::Mutex::new(String::new()));
    let challenge_for_server = expected_challenge.clone();
    let jwt_for_server = expected_jwt.clone();

    let idp_router = Router::new().route(
        "/token",
        post(move |Form(params): Form<HashMap<String, String>>| {
            let challenge_lock = challenge_for_server.clone();
            let jwt = jwt_for_server.clone();
            async move {
                assert_eq!(
                    params.get("grant_type").map(String::as_str),
                    Some("authorization_code")
                );
                assert_eq!(
                    params.get("code").map(String::as_str),
                    Some("auth-code-xyz")
                );
                let verifier = params.get("code_verifier").expect("missing code_verifier");
                let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                assert_eq!(computed, *challenge_lock.lock().unwrap());
                Json(serde_json::json!({ "id_token": jwt }))
            }
        }),
    );

    let idp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_addr = idp_listener.local_addr().unwrap();
    let idp_task = tokio::spawn(async move {
        axum::serve(idp_listener, idp_router).await.unwrap();
    });

    let token_ep = format!("http://{idp_addr}/token");
    let flow = PkceLoopbackFlow::start(
        "http://mock-idp.local/authorize",
        &token_ep,
        "bastionfs-cli",
    )
    .await
    .unwrap();

    // Parse state and code_challenge from generated authorize_url (simulating IdP browser redirect)
    let auth_url = flow.authorize_url().to_string();
    let query = auth_url.split_once('?').unwrap().1;
    let mut state_val = String::new();
    let mut challenge_val = String::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "state" {
                state_val = v.to_string();
            } else if k == "code_challenge" {
                challenge_val = v.to_string();
            }
        }
    }
    *expected_challenge.lock().unwrap() = challenge_val;

    let callback_url = format!(
        "{}?code=auth-code-xyz&state={state_val}",
        flow.redirect_uri()
    );
    let browser_task = tokio::spawn(async move {
        let resp = reqwest::get(&callback_url).await.unwrap();
        assert!(resp.status().is_success());
    });

    let obtained_jwt = flow.wait_and_exchange().await.unwrap();
    assert_eq!(obtained_jwt, expected_jwt);

    browser_task.await.unwrap();
    idp_task.abort();
}

#[tokio::test]
async fn e2e_scim_live_provisioning_group_removal_and_deactivation() {
    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();
    let state = build_persisted_state(dir.path(), jwks);
    let (quic_addr, auth_url, qt, ht) = spawn_server(state.clone()).await;

    let http = reqwest::Client::new();

    // 1. SCIM API must reject missing/wrong Bearer token (and reject admin_token!)
    let unauth = http
        .get(format!("{auth_url}/scim/v2/ServiceProviderConfig"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. ServiceProviderConfig discovery succeeds with dedicated SCIM_TOKEN
    let spc = http
        .get(format!("{auth_url}/scim/v2/ServiceProviderConfig"))
        .bearer_auth(SCIM_TOKEN)
        .send()
        .await
        .unwrap();
    assert!(spc.status().is_success());

    // 3. Provision Alice via SCIM 2.0 with clearance=3 and compartment="nord-radar"
    let create_user_resp = http
        .post(format!("{auth_url}/scim/v2/Users"))
        .bearer_auth(SCIM_TOKEN)
        .json(&serde_json::json!({
            "schemas": [
                "urn:ietf:params:scim:schemas:core:2.0:User",
                "urn:ietf:params:scim:schemas:extension:bastionfs:2.0:User"
            ],
            "externalId": "entra-obj-alice-01",
            "userName": "alice@defense.no",
            "displayName": "Alice Engineer",
            "active": true,
            "urn:ietf:params:scim:schemas:extension:bastionfs:2.0:User": {
                "clearance": 3,
                "compartments": ["nord-radar"]
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_user_resp.status(), reqwest::StatusCode::CREATED);
    let alice_scim: serde_json::Value = create_user_resp.json().await.unwrap();
    let alice_id = alice_scim["id"].as_str().unwrap().to_string();

    // 4. Provision "project-nord" group with Alice as member
    let create_grp_resp = http
        .post(format!("{auth_url}/scim/v2/Groups"))
        .bearer_auth(SCIM_TOKEN)
        .json(&serde_json::json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "displayName": "project-nord",
            "members": [{ "value": alice_id }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_grp_resp.status(), reqwest::StatusCode::CREATED);
    let grp_scim: serde_json::Value = create_grp_resp.json().await.unwrap();
    let grp_id = grp_scim["id"].as_str().unwrap().to_string();

    // 5. Alice logs in with a MINIMAL OIDC token (empty groups, clearance=0 — e.g. Entra group overage!)
    // SCIM DirectoryStore overlays her live groups/clearance/compartments automatically.
    let minimal_jwt = sign_test_id_token(
        &idp_kp,
        &serde_json::json!({
            "iss": "https://auth.internal.example/application/o/bastionfs/",
            "aud": "bastionfs",
            "sub": "alice-sub-123",
            "preferred_username": "alice@defense.no",
            "groups": [],
            "exp": chrono::Utc::now().timestamp() + 600,
            "nbf": chrono::Utc::now().timestamp() - 10
        }),
    );

    let auth = exchange_oidc_token(
        &auth_url,
        &AuthExchangeRequest {
            idp_name: "authentik-internal".into(),
            id_token: minimal_jwt.clone(),
            device_id: "tpm-01".into(),
            device_hardware_backed: true,
            csr_pem: None,
            hardware_attestation: None,
            client_version: None,
        },
    )
    .await
    .unwrap();

    let client = BastionClient::connect(
        quic_addr,
        "localhost",
        &auth.ca_cert_pem,
        &auth.client_cert_pem,
        auth.client_key_pem.as_deref().unwrap(),
    )
    .await
    .unwrap();

    // Alice can write & read defense-nord thanks to SCIM directory!
    client
        .write("defense-nord", "/live.txt", 0, b"scim-live-data".to_vec())
        .await
        .unwrap();
    assert_eq!(
        client
            .read("defense-nord", "/live.txt", 0, 0)
            .await
            .unwrap(),
        b"scim-live-data"
    );

    // 6. Entra-style SCIM PATCH removes Alice from "project-nord"
    // Access MUST be denied IMMEDIATELY on her already-open QUIC connection (no re-login)!
    let remove_resp = http
        .patch(format!("{auth_url}/scim/v2/Groups/{grp_id}"))
        .bearer_auth(SCIM_TOKEN)
        .json(&serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{
                "op": "Remove",
                "path": format!("members[value eq \"{alice_id}\"]")
            }]
        }))
        .send()
        .await
        .unwrap();
    assert!(remove_resp.status().is_success());

    let denied_after_group_removal = client
        .read("defense-nord", "/live.txt", 0, 0)
        .await
        .unwrap_err();
    assert!(matches!(
        denied_after_group_removal,
        ClientError::Proto(ProtoError::AccessDenied(_))
    ));

    // 7. Re-add Alice to "project-nord" via SCIM PATCH -> access immediately restored!
    let readd_resp = http
        .patch(format!("{auth_url}/scim/v2/Groups/{grp_id}"))
        .bearer_auth(SCIM_TOKEN)
        .json(&serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{
                "op": "Add",
                "path": "members",
                "value": [{ "value": alice_id }]
            }]
        }))
        .send()
        .await
        .unwrap();
    assert!(readd_resp.status().is_success());
    assert_eq!(
        client
            .read("defense-nord", "/live.txt", 0, 0)
            .await
            .unwrap(),
        b"scim-live-data"
    );

    // 8. Offboarding: SCIM PATCH sets active=false -> open QUIC connection immediately gets SessionInvalid
    // AND subsequent OIDC login attempts are blocked with 403 Forbidden!
    let deactivate_resp = http
        .patch(format!("{auth_url}/scim/v2/Users/{alice_id}"))
        .bearer_auth(SCIM_TOKEN)
        .json(&serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{
                "op": "Replace",
                "value": { "active": false }
            }]
        }))
        .send()
        .await
        .unwrap();
    assert!(deactivate_resp.status().is_success());

    let after_offboard = client
        .read("defense-nord", "/live.txt", 0, 0)
        .await
        .unwrap_err();
    assert!(matches!(
        after_offboard,
        ClientError::Proto(ProtoError::SessionInvalid(_))
    ));

    let relogin = exchange_oidc_token(
        &auth_url,
        &AuthExchangeRequest {
            idp_name: "authentik-internal".into(),
            id_token: minimal_jwt,
            device_id: "tpm-01".into(),
            device_hardware_backed: true,
            csr_pem: None,
            hardware_attestation: None,
            client_version: None,
        },
    )
    .await;
    assert!(relogin.is_err());

    // 9. Audit chain includes all SCIM + file events and verifies intact
    let audit_resp = verify_audit_via_admin(&auth_url, ADMIN_TOKEN)
        .await
        .unwrap();
    assert!(audit_resp.intact);
    assert!(audit_resp.verified_entries >= 8);

    client.close();
    qt.abort();
    ht.abort();
}

#[tokio::test]
async fn e2e_csr_flow_over_native_https_auth_api() {
    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();
    let state = build_persisted_state(dir.path(), jwks);

    // Start QUIC/mTLS server
    let quic_bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let endpoint = bind_quic_endpoint(&state, quic_bind, &["localhost".into()]).unwrap();
    let quic_addr = endpoint.local_addr().unwrap();
    let qt = tokio::spawn({
        let s = state.clone();
        async move { serve_quic(s, endpoint).await }
    });

    // Start Auth/Admin/SCIM API over NATIVE HTTPS (TLS 1.3) signed by InternalCa
    let https_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = https_listener.local_addr().unwrap();
    let tls_cfg = state
        .build_https_server_config(&["localhost".into()], &[IpAddr::V4(Ipv4Addr::LOCALHOST)])
        .unwrap();
    let router = build_auth_router(state.clone());
    let ht = tokio::spawn(async move {
        serve_https(https_listener, tls_cfg, router).await.unwrap();
    });

    let https_url = format!("https://localhost:{}", https_addr.port());
    let ca_pem = state.ca.ca_cert_pem().to_string();

    let alice_jwt = sign_test_id_token(
        &idp_kp,
        &serde_json::json!({
            "iss": "https://auth.internal.example/application/o/bastionfs/",
            "aud": "bastionfs",
            "sub": "alice-sub-123",
            "preferred_username": "alice@defense.no",
            "groups": ["project-nord"],
            "clearance": 3,
            "compartments": ["nord-radar"],
            "exp": chrono::Utc::now().timestamp() + 600,
            "nbf": chrono::Utc::now().timestamp() - 10
        }),
    );

    // Client generates ECDSA P-256 keypair + PKCS#10 CSR locally, exchanges over HTTPS pinned to InternalCa
    let (auth_resp, local_private_key_pem) = exchange_oidc_token_with_csr(
        &https_url,
        Some(&ca_pem),
        "authentik-internal".into(),
        alice_jwt,
        "secure-enclave-mac".into(),
        true,
    )
    .await
    .unwrap();

    // Server MUST NOT return a private key in CSR mode!
    assert!(auth_resp.client_key_pem.is_none());

    // Connect over QUIC/mTLS using the locally generated private key + server-signed cert
    let client = BastionClient::connect(
        quic_addr,
        "localhost",
        &auth_resp.ca_cert_pem,
        &auth_resp.client_cert_pem,
        &local_private_key_pem,
    )
    .await
    .unwrap();

    client
        .write("defense-nord", "/csr.txt", 0, b"zero-trust-csr-ok".to_vec())
        .await
        .unwrap();
    assert_eq!(
        client.read("defense-nord", "/csr.txt", 0, 0).await.unwrap(),
        b"zero-trust-csr-ok"
    );

    client.close();
    qt.abort();
    ht.abort();
}

#[tokio::test]
async fn e2e_external_signer_ca_bridge() {
    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();

    // 1. Spin up a mock external PKI signing service (simulating Vault PKI / step-ca / EJBCA)
    let external_pki_ca = Arc::new(InternalCa::generate("External Vault PKI Root CA").unwrap());
    let ext_ca_for_route = external_pki_ca.clone();
    let signer_router = Router::new().route(
        "/sign",
        post(move |Json(req): Json<ExternalSignRequest>| {
            let ca = ext_ca_for_route.clone();
            async move {
                let cert_pem = ca
                    .sign_client_csr_sync(&req.csr_pem, req.session_id, &req.subject, req.ttl_secs)
                    .unwrap();
                Json(ExternalSignResponse {
                    cert_pem,
                    ca_cert_pem: Some(ca.ca_cert_pem().to_string()),
                })
            }
        }),
    );
    let signer_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signer_addr = signer_listener.local_addr().unwrap();
    let signer_task = tokio::spawn(async move {
        axum::serve(signer_listener, signer_router).await.unwrap();
    });

    // 2. Configure BastionFS with ExternalSignerCa + trust External Vault PKI Root CA for mTLS
    let pki_dir = dir.path().join("pki");
    let mk = MasterKey::load_or_generate_file(&pki_dir.join("master.key")).unwrap();
    let keystore = SealedKeyStore::open(pki_dir.join("keystore.sealed"), mk).unwrap();
    let local_ca = InternalCa::load_or_generate(&pki_dir, "BastionFS Server TLS CA").unwrap();
    let ext_bridge: Arc<dyn CertificateAuthority> = Arc::new(ExternalSignerCa::new(
        local_ca,
        format!("http://{signer_addr}/sign"),
        Some("vault-token".into()),
    ));

    let idp_cfg = IdpConfig {
        name: "authentik-internal".into(),
        kind: IdpKind::Authentik,
        issuer: "https://auth.internal.example/application/o/bastionfs/".into(),
        audience: "bastionfs".into(),
        groups_claim: "groups".into(),
        static_jwks_path: None,
        entra_group_overage_enabled: false,
        entra_cae_enabled: false,
    };
    let oidc = OidcVerifier::new(vec![idp_cfg], true).unwrap();
    oidc.set_static_jwks("authentik-internal", jwks);

    let state = Arc::new(
        ServerState::new(
            ext_bridge,
            oidc,
            Arc::new(SessionManager::new()),
            PolicyEngine::from_cedar_src(POLICIES_CEDAR).unwrap(),
            None,
            Arc::new(CachedChunkStore::new(
                LocalDiskChunkStore::new(dir.path().join("chunks")).unwrap(),
                32,
            )),
            Arc::new(SqliteMetadataStore::open(dir.path().join("meta.sqlite")).unwrap()),
            Arc::new(DirectoryStore::open(dir.path().join("directory.sqlite")).unwrap()),
            AuditLog::open(dir.path().join("audit.sqlite")).unwrap(),
            keystore,
            Some(ADMIN_TOKEN.into()),
            Some(SCIM_TOKEN.into()),
            3600,
        )
        .with_trusted_client_cas(vec![external_pki_ca.ca_cert_pem().to_string()], true),
    );
    state
        .register_share("defense-nord", Classification::Secret, "nord-radar")
        .unwrap();

    let (quic_addr, auth_url, qt, ht) = spawn_server(state).await;

    let alice_jwt = sign_test_id_token(
        &idp_kp,
        &serde_json::json!({
            "iss": "https://auth.internal.example/application/o/bastionfs/",
            "aud": "bastionfs",
            "sub": "alice-sub-123",
            "preferred_username": "alice@defense.no",
            "groups": ["project-nord"],
            "clearance": 3,
            "compartments": ["nord-radar"],
            "exp": chrono::Utc::now().timestamp() + 600,
            "nbf": chrono::Utc::now().timestamp() - 10
        }),
    );

    let (auth_resp, local_key_pem) = exchange_oidc_token_with_csr(
        &auth_url,
        None,
        "authentik-internal".into(),
        alice_jwt,
        "vault-workstation".into(),
        true,
    )
    .await
    .unwrap();
    assert!(auth_resp.client_key_pem.is_none());

    let client = BastionClient::connect(
        quic_addr,
        "localhost",
        &auth_resp.ca_cert_pem,
        &auth_resp.client_cert_pem,
        &local_key_pem,
    )
    .await
    .unwrap();

    client
        .write(
            "defense-nord",
            "/vault.txt",
            0,
            b"signed-by-external-ca".to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(
        client
            .read("defense-nord", "/vault.txt", 0, 0)
            .await
            .unwrap(),
        b"signed-by-external-ca"
    );

    client.close();
    qt.abort();
    ht.abort();
    signer_task.abort();
}

#[tokio::test]
async fn e2e_byo_pki_smartcard_mtls_with_scim() {
    let dir = tempdir().unwrap();
    let (_idp_kp, jwks) = generate_test_oidc_keypair();

    // 1. Separate Corporate Smartcard / MDM Root CA (completely external to BastionFS!)
    let smartcard_ca = InternalCa::generate("Defense Smartcard Root CA").unwrap();
    let alice_smartcard = smartcard_ca
        .issue_external_user_cert("alice@defense.no", 365)
        .unwrap();

    // 2. Configure BastionFS to trust the Corporate Smartcard CA
    let pki_dir = dir.path().join("pki");
    let mk = MasterKey::load_or_generate_file(&pki_dir.join("master.key")).unwrap();
    let keystore = SealedKeyStore::open(pki_dir.join("keystore.sealed"), mk).unwrap();
    let server_ca: Arc<dyn CertificateAuthority> =
        Arc::new(InternalCa::load_or_generate(&pki_dir, "BastionFS Server CA").unwrap());

    let idp_cfg = IdpConfig {
        name: "authentik-internal".into(),
        kind: IdpKind::Authentik,
        issuer: "https://auth.internal.example/application/o/bastionfs/".into(),
        audience: "bastionfs".into(),
        groups_claim: "groups".into(),
        static_jwks_path: None,
        entra_group_overage_enabled: false,
        entra_cae_enabled: false,
    };
    let oidc = OidcVerifier::new(vec![idp_cfg], true).unwrap();
    oidc.set_static_jwks("authentik-internal", jwks);

    let state = Arc::new(
        ServerState::new(
            server_ca,
            oidc,
            Arc::new(SessionManager::new()),
            PolicyEngine::from_cedar_src(POLICIES_CEDAR).unwrap(),
            None,
            Arc::new(CachedChunkStore::new(
                LocalDiskChunkStore::new(dir.path().join("chunks")).unwrap(),
                32,
            )),
            Arc::new(SqliteMetadataStore::open(dir.path().join("meta.sqlite")).unwrap()),
            Arc::new(DirectoryStore::open(dir.path().join("directory.sqlite")).unwrap()),
            AuditLog::open(dir.path().join("audit.sqlite")).unwrap(),
            keystore,
            Some(ADMIN_TOKEN.into()),
            Some(SCIM_TOKEN.into()),
            3600,
        )
        .with_trusted_client_cas(vec![smartcard_ca.ca_cert_pem().to_string()], true),
    );
    state
        .register_share("defense-nord", Classification::Secret, "nord-radar")
        .unwrap();

    let (quic_addr, auth_url, qt, ht) = spawn_server(state.clone()).await;

    // 3. Provision Alice + project-nord via SCIM 2.0 (NO OIDC login at all!)
    let http = reqwest::Client::new();
    let alice_res: serde_json::Value = http
        .post(format!("{auth_url}/scim/v2/Users"))
        .bearer_auth(SCIM_TOKEN)
        .json(&serde_json::json!({
            "userName": "alice@defense.no",
            "active": true,
            "urn:ietf:params:scim:schemas:extension:bastionfs:2.0:User": {
                "clearance": 3,
                "compartments": ["nord-radar"]
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alice_id = alice_res["id"].as_str().unwrap().to_string();

    http.post(format!("{auth_url}/scim/v2/Groups"))
        .bearer_auth(SCIM_TOKEN)
        .json(&serde_json::json!({
            "displayName": "project-nord",
            "members": [{ "value": alice_id }]
        }))
        .send()
        .await
        .unwrap();

    // 4. Alice connects directly over QUIC/mTLS with her external Smartcard cert (ZERO /v1/auth/exchange!)
    let client = BastionClient::connect(
        quic_addr,
        "localhost",
        state.ca.ca_cert_pem(),
        &alice_smartcard.cert_pem,
        &alice_smartcard.key_pem,
    )
    .await
    .unwrap();

    client
        .write(
            "defense-nord",
            "/smartcard.txt",
            0,
            b"byo-pki-works".to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(
        client
            .read("defense-nord", "/smartcard.txt", 0, 0)
            .await
            .unwrap(),
        b"byo-pki-works"
    );

    // 5. SCIM deactivates Alice -> her Smartcard QUIC connection is IMMEDIATELY cut off!
    http.patch(format!("{auth_url}/scim/v2/Users/{alice_id}"))
        .bearer_auth(SCIM_TOKEN)
        .json(&serde_json::json!({
            "Operations": [{ "op": "Replace", "value": { "active": false } }]
        }))
        .send()
        .await
        .unwrap();

    let err = client
        .read("defense-nord", "/smartcard.txt", 0, 0)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ClientError::Proto(ProtoError::SessionInvalid(_))
    ));

    client.close();
    qt.abort();
    ht.abort();
}

#[tokio::test]
async fn e2e_immutable_versioning_ransomware_rollback_and_safe_gc() {
    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();
    let state = build_persisted_state(dir.path(), jwks);
    let (quic_addr, auth_url, qt, ht) = spawn_server(state.clone()).await;

    let alice_jwt = sign_test_id_token(
        &idp_kp,
        &serde_json::json!({
            "iss": "https://auth.internal.example/application/o/bastionfs/",
            "aud": "bastionfs",
            "sub": "alice-sub-123",
            "preferred_username": "alice@defense.no",
            "groups": ["project-nord"],
            "clearance": 3,
            "compartments": ["nord-radar"],
            "exp": chrono::Utc::now().timestamp() + 600,
            "nbf": chrono::Utc::now().timestamp() - 10
        }),
    );

    let (auth, key_pem) = exchange_oidc_token_with_csr(
        &auth_url,
        None,
        "authentik-internal".into(),
        alice_jwt,
        "tpm-01".into(),
        true,
    )
    .await
    .unwrap();

    let client = BastionClient::connect(
        quic_addr,
        "localhost",
        &auth.ca_cert_pem,
        &auth.client_cert_pem,
        &key_pem,
    )
    .await
    .unwrap();

    // 1. Write v1 (clean blueprint)
    let (_, v1) = client
        .write(
            "defense-nord",
            "/blueprint.bin",
            0,
            b"CLEAN-BLUEPRINT-V1".to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(v1, 1);

    // 2. Simulate ransomware overwriting the file with garbage in v2
    let (_, v2) = client
        .write(
            "defense-nord",
            "/blueprint.bin",
            0,
            b"RANSOMWARE-ENCRYPTED-GARBAGE".to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(v2, 2);

    // 3. List immutable versions and read v1 directly
    let versions = client
        .list_versions("defense-nord", "/blueprint.bin")
        .await
        .unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(versions[0].version, 2);
    assert_eq!(versions[1].version, 1);

    let v1_bytes = client
        .read_version("defense-nord", "/blueprint.bin", 1, 0, 0)
        .await
        .unwrap();
    assert_eq!(v1_bytes, b"CLEAN-BLUEPRINT-V1");

    // 4. Instant rollback: restore v1 -> creates v3 pointing to v1's immutable encrypted chunks
    let restored = client
        .restore_version("defense-nord", "/blueprint.bin", 1)
        .await
        .unwrap();
    assert_eq!(restored.version, 3);
    assert_eq!(
        client
            .read("defense-nord", "/blueprint.bin", 0, 0)
            .await
            .unwrap(),
        b"CLEAN-BLUEPRINT-V1"
    );

    // 5. Plant an unreferenced orphan chunk directly in the ChunkStore and run Admin GC
    let orphan_kek = KeyEncryptionKey::generate(1);
    let orphan_chunk =
        EnvelopeCipher::encrypt_chunk(&orphan_kek, "defense-nord", b"orphaned-blob").unwrap();
    let orphan_hash = state.chunks.put_chunk(&orphan_chunk).await.unwrap();
    assert!(state.chunks.exists(&orphan_hash).await.unwrap());

    let gc = run_gc_via_admin(&auth_url, ADMIN_TOKEN).await.unwrap();
    assert_eq!(gc.deleted_chunks, 1);
    assert_eq!(gc.retained_chunks, 2); // v1 + v2 chunks both preserved!
    assert!(!state.chunks.exists(&orphan_hash).await.unwrap());

    // After GC, BOTH current restored file (v3) AND historical v1 still decrypt cleanly!
    assert_eq!(
        client
            .read("defense-nord", "/blueprint.bin", 0, 0)
            .await
            .unwrap(),
        b"CLEAN-BLUEPRINT-V1"
    );

    client.close();
    qt.abort();
    ht.abort();
}

#[tokio::test]
async fn e2e_s3_chunk_store_sigv4_roundtrip() {
    type BucketMap = Arc<std::sync::Mutex<HashMap<String, Vec<u8>>>>;
    let bucket: BucketMap = Arc::new(std::sync::Mutex::new(HashMap::new()));

    let s3_router = Router::new()
        .route(
            "/{bucket}/{prefix}/{key}",
            get(
                |AxumState(b): AxumState<BucketMap>,
                 headers: HeaderMap,
                 AxumPath((_, _, key)): AxumPath<(String, String, String)>| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    assert!(auth.starts_with("AWS4-HMAC-SHA256 "));
                    match b.lock().unwrap().get(&key).cloned() {
                        Some(data) => (StatusCode::OK, data),
                        None => (StatusCode::NOT_FOUND, Vec::new()),
                    }
                },
            )
            .put(
                |AxumState(b): AxumState<BucketMap>,
                 headers: HeaderMap,
                 AxumPath((_, _, key)): AxumPath<(String, String, String)>,
                 body: Bytes| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    assert!(auth.starts_with("AWS4-HMAC-SHA256 "));
                    b.lock().unwrap().insert(key, body.to_vec());
                    StatusCode::OK
                },
            )
            .head(
                |AxumState(b): AxumState<BucketMap>,
                 AxumPath((_, _, key)): AxumPath<(String, String, String)>| async move {
                    if b.lock().unwrap().contains_key(&key) {
                        StatusCode::OK
                    } else {
                        StatusCode::NOT_FOUND
                    }
                },
            )
            .delete(
                |AxumState(b): AxumState<BucketMap>,
                 AxumPath((_, _, key)): AxumPath<(String, String, String)>| async move {
                    b.lock().unwrap().remove(&key);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .with_state(bucket);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let s3_task = tokio::spawn(async move {
        axum::serve(listener, s3_router).await.unwrap();
    });

    let store = S3ChunkStore::new(S3Config {
        endpoint: format!("http://{addr}"),
        bucket: "bastionfs".into(),
        region: "eu-north-1".into(),
        prefix: "chunks".into(),
        access_key: "minioadmin".into(),
        secret_key: "minioadmin-secret".into(),
    });

    let kek = KeyEncryptionKey::generate(1);
    let chunk = EnvelopeCipher::encrypt_chunk(&kek, "defense-nord", b"s3-encrypted-blob").unwrap();
    let hash = store.put_chunk(&chunk).await.unwrap();
    assert!(store.exists(&hash).await.unwrap());

    let loaded = store.get_chunk(&hash).await.unwrap();
    let plain = EnvelopeCipher::decrypt_chunk(&kek, "defense-nord", &loaded).unwrap();
    assert_eq!(plain, b"s3-encrypted-blob");

    assert!(store.delete_chunk(&hash).await.unwrap());
    assert!(!store.exists(&hash).await.unwrap());

    s3_task.abort();
}

#[tokio::test]
async fn e2e_admin_web_ui_and_overview_api() {
    let dir = tempdir().unwrap();
    let (_idp_kp, jwks) = generate_test_oidc_keypair();
    let state = build_persisted_state(dir.path(), jwks);
    let (_quic_addr, auth_url, qt, ht) = spawn_server(state).await;

    let http = reqwest::Client::new();

    // 1. Embedded Admin Web-UI loads with zero external deps and strict security headers
    let ui_resp = http.get(format!("{auth_url}/admin")).send().await.unwrap();
    assert!(ui_resp.status().is_success());
    assert_eq!(ui_resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert!(ui_resp.headers().contains_key("content-security-policy"));
    let html = ui_resp.text().await.unwrap();
    assert!(html.contains("BastionFS"));
    assert!(html.contains("ZERO TRUST ADMIN"));

    // 2. Overview API rejects unauthenticated access
    let unauth = http
        .get(format!("{auth_url}/v1/admin/overview"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 3. Overview API returns shares, audit chain status, and SCIM directory with valid Bearer token
    let ov: serde_json::Value = http
        .get(format!("{auth_url}/v1/admin/overview"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ov["audit_intact"], true);
    assert_eq!(ov["shares"].as_array().unwrap().len(), 2);

    // 4. Recent audit endpoint works with valid Bearer token
    let recent: serde_json::Value = http
        .get(format!("{auth_url}/v1/admin/audit/recent"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(recent.is_array());

    qt.abort();
    ht.abort();
}

#[tokio::test]
async fn e2e_prometheus_metrics_and_siem_jsonl_export() {
    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();
    let state = build_persisted_state(dir.path(), jwks);
    let (quic_addr, auth_url, qt, ht) = spawn_server(state).await;

    let alice_jwt = sign_test_id_token(
        &idp_kp,
        &serde_json::json!({
            "iss": "https://auth.internal.example/application/o/bastionfs/",
            "aud": "bastionfs",
            "sub": "alice-sub-123",
            "preferred_username": "alice@defense.no",
            "groups": ["project-nord"],
            "clearance": 3,
            "compartments": ["nord-radar"],
            "exp": chrono::Utc::now().timestamp() + 600,
            "nbf": chrono::Utc::now().timestamp() - 10
        }),
    );

    let (auth, key_pem) = exchange_oidc_token_with_csr(
        &auth_url,
        None,
        "authentik-internal".into(),
        alice_jwt,
        "tpm-metrics".into(),
        true,
    )
    .await
    .unwrap();

    let client = BastionClient::connect(
        quic_addr,
        "localhost",
        &auth.ca_cert_pem,
        &auth.client_cert_pem,
        &key_pem,
    )
    .await
    .unwrap();

    // Generate allow + deny + read/write metrics and audit events
    client
        .write("defense-nord", "/m.txt", 0, b"1234567890".to_vec())
        .await
        .unwrap();
    let _ = client.read("defense-nord", "/m.txt", 0, 0).await.unwrap();
    let _ = client.delete("defense-nord", "/m.txt").await; // denied by Cedar

    // 1. Prometheus /metrics requires Bearer auth and exposes counters & gauges
    let http = reqwest::Client::new();
    let unauth = http
        .get(format!("{auth_url}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    let metrics_text = http
        .get(format!("{auth_url}/metrics"))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_text.contains("bastionfs_quic_connections_total 1"));
    assert!(metrics_text.contains("bastionfs_policy_decisions_total{decision=\"allow\"} 2"));
    assert!(metrics_text.contains("bastionfs_policy_decisions_total{decision=\"deny\"} 1"));
    assert!(metrics_text.contains("bastionfs_bytes_written_total 10"));
    assert!(metrics_text.contains("bastionfs_bytes_read_total 10"));
    assert!(metrics_text.contains("bastionfs_active_sessions 1"));

    // 2. SIEM NDJSON/JSONL export with cursor pagination (`since_id`)
    let ndjson_all = export_audit_via_admin(&auth_url, ADMIN_TOKEN, 0, 100)
        .await
        .unwrap();
    let lines: Vec<&str> = ndjson_all.lines().collect();
    assert_eq!(lines.len(), 3);
    let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["id"], 1);
    assert!(first["entry_hash"].as_str().unwrap().len() == 64);

    // Cursor `since_id=2` returns only entry 3
    let ndjson_tail = export_audit_via_admin(&auth_url, ADMIN_TOKEN, 2, 100)
        .await
        .unwrap();
    let tail_lines: Vec<&str> = ndjson_tail.lines().collect();
    assert_eq!(tail_lines.len(), 1);
    let third: serde_json::Value = serde_json::from_str(tail_lines[0]).unwrap();
    assert_eq!(third["id"], 3);
    assert_eq!(third["event"]["allowed"], false);

    client.close();
    qt.abort();
    ht.abort();
}

#[tokio::test]
async fn e2e_hardware_attestation_prevents_spoofing() {
    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();

    // Create a trusted Enterprise TPM/YubiKey Attestation CA and a Rogue Attestation CA
    let trusted_att_ca = InternalCa::generate("Enterprise TPM Attestation CA").unwrap();
    let rogue_att_ca = InternalCa::generate("Rogue Attestation CA").unwrap();

    // Build ServerState with `require_verified_attestation = true`
    let pki_dir = dir.path().join("pki");
    let mk = MasterKey::load_or_generate_file(&pki_dir.join("master.key")).unwrap();
    let keystore = SealedKeyStore::open(pki_dir.join("keystore.sealed"), mk).unwrap();
    let ca: Arc<dyn CertificateAuthority> =
        Arc::new(InternalCa::load_or_generate(&pki_dir, "BastionFS Attest CA").unwrap());

    let idp_cfg = IdpConfig {
        name: "authentik-internal".into(),
        kind: IdpKind::Authentik,
        issuer: "https://auth.internal.example/application/o/bastionfs/".into(),
        audience: "bastionfs".into(),
        groups_claim: "groups".into(),
        static_jwks_path: None,
        entra_group_overage_enabled: false,
        entra_cae_enabled: false,
    };
    let oidc = OidcVerifier::new(vec![idp_cfg], true).unwrap();
    oidc.set_static_jwks("authentik-internal", jwks);

    let state = Arc::new(
        ServerState::new(
            ca,
            oidc,
            Arc::new(SessionManager::new()),
            PolicyEngine::from_cedar_src(POLICIES_CEDAR).unwrap(),
            None,
            Arc::new(CachedChunkStore::new(
                LocalDiskChunkStore::new(dir.path().join("chunks")).unwrap(),
                32,
            )),
            Arc::new(SqliteMetadataStore::open(dir.path().join("meta.sqlite")).unwrap()),
            Arc::new(DirectoryStore::open(dir.path().join("directory.sqlite")).unwrap()),
            AuditLog::open(dir.path().join("audit.sqlite")).unwrap(),
            keystore,
            Some(ADMIN_TOKEN.into()),
            Some(SCIM_TOKEN.into()),
            3600,
        )
        .with_hardware_attestation(true, vec![trusted_att_ca.ca_cert_pem().to_string()]),
    );
    state
        .register_share("defense-nord", Classification::Secret, "nord-radar")
        .unwrap();

    let (quic_addr, auth_url, qt, ht) = spawn_server(state).await;

    let alice_jwt = sign_test_id_token(
        &idp_kp,
        &serde_json::json!({
            "iss": "https://auth.internal.example/application/o/bastionfs/",
            "aud": "bastionfs",
            "sub": "alice-sub-123",
            "preferred_username": "alice@defense.no",
            "groups": ["project-nord"],
            "clearance": 3,
            "compartments": ["nord-radar"],
            "exp": chrono::Utc::now().timestamp() + 600,
            "nbf": chrono::Utc::now().timestamp() - 10
        }),
    );

    // 1. Spoofing attempt: client claims `device_hardware_backed = true` WITHOUT cryptographic attestation.
    // Server MUST downgrade session to `device_hardware_backed = false`, so Cedar DENIES access to defense-nord!
    let (spoof_resp, spoof_key) = exchange_oidc_token_with_csr(
        &auth_url,
        None,
        "authentik-internal".into(),
        alice_jwt.clone(),
        "spoofed-laptop".into(),
        true,
    )
    .await
    .unwrap();
    let spoof_client = BastionClient::connect(
        quic_addr,
        "localhost",
        &spoof_resp.ca_cert_pem,
        &spoof_resp.client_cert_pem,
        &spoof_key,
    )
    .await
    .unwrap();
    assert!(matches!(
        spoof_client
            .write("defense-nord", "/spoof.txt", 0, b"nope".to_vec())
            .await
            .unwrap_err(),
        ClientError::Proto(ProtoError::AccessDenied(_))
    ));

    // 2. Rogue Attestation CA attempt: ALSO downgraded and DENIED by Cedar!
    let rogue_dev = rogue_att_ca
        .issue_external_user_cert("rogue-tpm@evil.example", 30)
        .unwrap();
    let rogue_provider = AttestedHardwareKeyProvider::new(rogue_dev.cert_pem, rogue_dev.key_pem);
    let (rogue_resp, rogue_key) = exchange_oidc_token_with_provider(
        &auth_url,
        None,
        &rogue_provider,
        "authentik-internal".into(),
        alice_jwt.clone(),
        "rogue-tpm".into(),
    )
    .await
    .unwrap();
    let rogue_client = BastionClient::connect(
        quic_addr,
        "localhost",
        &rogue_resp.ca_cert_pem,
        &rogue_resp.client_cert_pem,
        &rogue_key,
    )
    .await
    .unwrap();
    assert!(matches!(
        rogue_client
            .write("defense-nord", "/rogue.txt", 0, b"nope".to_vec())
            .await
            .unwrap_err(),
        ClientError::Proto(ProtoError::AccessDenied(_))
    ));

    // 3. Legitimate hardware-attested device (signed by trusted Enterprise TPM Attestation CA) -> ALLOWED!
    let trusted_dev = trusted_att_ca
        .issue_external_user_cert("tpm-workstation-01@defense.no", 365)
        .unwrap();
    let hw_provider = AttestedHardwareKeyProvider::new(trusted_dev.cert_pem, trusted_dev.key_pem);
    let (hw_resp, hw_key) = exchange_oidc_token_with_provider(
        &auth_url,
        None,
        &hw_provider,
        "authentik-internal".into(),
        alice_jwt,
        "tpm-workstation-01".into(),
    )
    .await
    .unwrap();
    let hw_client = BastionClient::connect(
        quic_addr,
        "localhost",
        &hw_resp.ca_cert_pem,
        &hw_resp.client_cert_pem,
        &hw_key,
    )
    .await
    .unwrap();
    hw_client
        .write(
            "defense-nord",
            "/attested.txt",
            0,
            b"tpm-verified-ok".to_vec(),
        )
        .await
        .unwrap();
    assert_eq!(
        hw_client
            .read("defense-nord", "/attested.txt", 0, 0)
            .await
            .unwrap(),
        b"tpm-verified-ok"
    );

    spoof_client.close();
    rogue_client.close();
    hw_client.close();
    qt.abort();
    ht.abort();
}

#[tokio::test]
async fn e2e_share_quota_and_per_file_mac_labeling() {
    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();
    let state = build_persisted_state(dir.path(), jwks);
    // Set a strict 50-byte quota on defense-nord
    state.metadata.set_share_quota("defense-nord", 50).unwrap();

    let (quic_addr, auth_url, qt, ht) = spawn_server(state).await;

    let alice_jwt = sign_test_id_token(
        &idp_kp,
        &serde_json::json!({
            "iss": "https://auth.internal.example/application/o/bastionfs/",
            "aud": "bastionfs",
            "sub": "alice-sub-123",
            "preferred_username": "alice@defense.no",
            "groups": ["project-nord"],
            "clearance": 3,
            "compartments": ["nord-radar"],
            "exp": chrono::Utc::now().timestamp() + 600,
            "nbf": chrono::Utc::now().timestamp() - 10
        }),
    );

    let (auth, key_pem) = exchange_oidc_token_with_csr(
        &auth_url,
        None,
        "authentik-internal".into(),
        alice_jwt,
        "tpm-quota".into(),
        true,
    )
    .await
    .unwrap();

    let client = BastionClient::connect(
        quic_addr,
        "localhost",
        &auth.ca_cert_pem,
        &auth.client_cert_pem,
        &key_pem,
    )
    .await
    .unwrap();

    // 1. Write 30 bytes -> within 50-byte quota (OK)
    client
        .write("defense-nord", "/a.txt", 0, vec![b'A'; 30])
        .await
        .unwrap();

    // 2. Write another 30 bytes (total 60 > 50) -> rejected with QuotaExceeded!
    let quota_err = client
        .write("defense-nord", "/b.txt", 0, vec![b'B'; 30])
        .await
        .unwrap_err();
    assert!(matches!(
        quota_err,
        ClientError::Proto(ProtoError::QuotaExceeded(_))
    ));

    // 3. Per-file MAC labeling: upgrade `/a.txt` to TopSecret (4).
    // Alice (clearance=3) MUST immediately lose read access to `/a.txt`!
    let labeled = client
        .set_label(
            "defense-nord",
            "/a.txt",
            Classification::TopSecret,
            "nord-radar",
        )
        .await
        .unwrap();
    assert_eq!(labeled.classification, Classification::TopSecret);

    let denied = client
        .read("defense-nord", "/a.txt", 0, 0)
        .await
        .unwrap_err();
    assert!(matches!(
        denied,
        ClientError::Proto(ProtoError::AccessDenied(_))
    ));

    client.close();
    qt.abort();
    ht.abort();
}

#[tokio::test]
async fn e2e_auth_rate_limiting() {
    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();

    let pki_dir = dir.path().join("pki");
    let mk = MasterKey::load_or_generate_file(&pki_dir.join("master.key")).unwrap();
    let keystore = SealedKeyStore::open(pki_dir.join("keystore.sealed"), mk).unwrap();
    let ca: Arc<dyn CertificateAuthority> =
        Arc::new(InternalCa::load_or_generate(&pki_dir, "BastionFS RL CA").unwrap());

    let idp_cfg = IdpConfig {
        name: "authentik-internal".into(),
        kind: IdpKind::Authentik,
        issuer: "https://auth.internal.example/application/o/bastionfs/".into(),
        audience: "bastionfs".into(),
        groups_claim: "groups".into(),
        static_jwks_path: None,
        entra_group_overage_enabled: false,
        entra_cae_enabled: false,
    };
    let oidc = OidcVerifier::new(vec![idp_cfg], true).unwrap();
    oidc.set_static_jwks("authentik-internal", jwks);

    // Strict rate limit: max 2 auth exchanges per 60s per device_id
    let state = Arc::new(
        ServerState::new(
            ca,
            oidc,
            Arc::new(SessionManager::new()),
            PolicyEngine::from_cedar_src(POLICIES_CEDAR).unwrap(),
            None,
            Arc::new(CachedChunkStore::new(
                LocalDiskChunkStore::new(dir.path().join("chunks")).unwrap(),
                16,
            )),
            Arc::new(SqliteMetadataStore::open(dir.path().join("meta.sqlite")).unwrap()),
            Arc::new(DirectoryStore::open(dir.path().join("directory.sqlite")).unwrap()),
            AuditLog::open(dir.path().join("audit.sqlite")).unwrap(),
            keystore,
            Some(ADMIN_TOKEN.into()),
            Some(SCIM_TOKEN.into()),
            3600,
        )
        .with_auth_rate_limit(2, 60),
    );
    let (_quic_addr, auth_url, qt, ht) = spawn_server(state).await;

    let alice_jwt = sign_test_id_token(
        &idp_kp,
        &serde_json::json!({
            "iss": "https://auth.internal.example/application/o/bastionfs/",
            "aud": "bastionfs",
            "sub": "alice-sub-123",
            "preferred_username": "alice@defense.no",
            "exp": chrono::Utc::now().timestamp() + 600,
            "nbf": chrono::Utc::now().timestamp() - 10
        }),
    );

    let http = reqwest::Client::new();
    let payload = serde_json::json!({
        "idp_name": "authentik-internal",
        "id_token": alice_jwt,
        "device_id": "burst-client-1",
        "device_hardware_backed": false
    });

    // First 2 requests succeed
    for _ in 0..2 {
        let r = http
            .post(format!("{auth_url}/v1/auth/exchange"))
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK);
    }

    // 3rd request within the window MUST be rate-limited with 429 Too Many Requests
    let third = http
        .post(format!("{auth_url}/v1/auth/exchange"))
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(third.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    qt.abort();
    ht.abort();
}

#[tokio::test]
async fn e2e_binary_framing_chunk_range_read_and_cow_write() {
    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();
    let state = build_persisted_state(dir.path(), jwks);
    let (quic_addr, auth_url, qt, ht) = spawn_server(state.clone()).await;

    let alice_jwt = sign_test_id_token(
        &idp_kp,
        &serde_json::json!({
            "iss": "https://auth.internal.example/application/o/bastionfs/",
            "aud": "bastionfs",
            "sub": "alice-sub-123",
            "preferred_username": "alice@defense.no",
            "groups": ["project-nord"],
            "clearance": 3,
            "compartments": ["nord-radar"],
            "exp": chrono::Utc::now().timestamp() + 600,
            "nbf": chrono::Utc::now().timestamp() - 10
        }),
    );

    let (auth, key_pem) = exchange_oidc_token_with_csr(
        &auth_url,
        None,
        "authentik-internal".into(),
        alice_jwt,
        "tpm-perf".into(),
        true,
    )
    .await
    .unwrap();

    let client = BastionClient::connect(
        quic_addr,
        "localhost",
        &auth.ca_cert_pem,
        &auth.client_cert_pem,
        &key_pem,
    )
    .await
    .unwrap();

    // 1. Write a 3.5 MiB multi-chunk file (4 encrypted 1 MiB chunks) via binary-framed QUIC
    let total_size = 3 * 1024 * 1024 + 512 * 1024;
    let original: Vec<u8> = (0..total_size).map(|i| (i % 251) as u8).collect();
    let (written, v1) = client
        .write_all("defense-nord", "/big.bin", &original)
        .await
        .unwrap();
    assert_eq!(written, total_size as u64);
    assert_eq!(v1, 1);

    // Record chunk hashes before partial patch
    let (_, chunks_v1) = state
        .metadata
        .get_file_chunks("defense-nord", "/big.bin")
        .unwrap();
    assert_eq!(chunks_v1.len(), 4);

    // 2. Chunk-range read spanning the boundary between chunk 1 and chunk 2
    let boundary_off = (2 * 1024 * 1024 - 64) as u64;
    let slice = client
        .read("defense-nord", "/big.bin", boundary_off, 128)
        .await
        .unwrap();
    assert_eq!(
        slice,
        &original[boundary_off as usize..boundary_off as usize + 128]
    );

    // 3. Copy-on-Write partial write strictly inside chunk 1 (offset 1.5 MiB)
    let patch_off = (1024 * 1024 + 512 * 1024) as u64;
    let patch_bytes = b"PATCHED-CHUNK-1-WITH-FRESH-DEK".to_vec();
    client
        .write("defense-nord", "/big.bin", patch_off, patch_bytes.clone())
        .await
        .unwrap();

    let (_, chunks_v2) = state
        .metadata
        .get_file_chunks("defense-nord", "/big.bin")
        .unwrap();
    assert_eq!(chunks_v2.len(), 4);
    // Unmodified chunks 0, 2, 3 MUST keep their exact immutable chunk hashes (true CoW!)
    assert_eq!(chunks_v2[0].chunk_hash, chunks_v1[0].chunk_hash);
    assert_eq!(chunks_v2[2].chunk_hash, chunks_v1[2].chunk_hash);
    assert_eq!(chunks_v2[3].chunk_hash, chunks_v1[3].chunk_hash);
    // Modified chunk 1 MUST have a brand-new encrypted chunk hash (fresh DEK + nonce)
    assert_ne!(chunks_v2[1].chunk_hash, chunks_v1[1].chunk_hash);

    // Verify patched bytes read back cleanly
    let read_patch = client
        .read(
            "defense-nord",
            "/big.bin",
            patch_off,
            patch_bytes.len() as u32,
        )
        .await
        .unwrap();
    assert_eq!(read_patch, patch_bytes);

    // 4. Immutable version rollback to v1 restores the exact original 3.5 MiB file
    client
        .restore_version("defense-nord", "/big.bin", 1)
        .await
        .unwrap();
    let restored = client.read_all("defense-nord", "/big.bin").await.unwrap();
    assert_eq!(restored, original);

    // 5. Partial write at offset == 0 via `write_at` (e.g. POSIX FUSE pwrite updating a 4 KiB header)
    // MUST NOT truncate the 3.5 MiB file and MUST preserve unmodified trailing chunks!
    let header_patch = vec![0xABu8; 4096];
    client
        .write_at("defense-nord", "/big.bin", 0, header_patch.clone())
        .await
        .unwrap();
    let (_, chunks_v4) = state
        .metadata
        .get_file_chunks("defense-nord", "/big.bin")
        .unwrap();
    assert_eq!(chunks_v4.len(), 4);
    assert_ne!(chunks_v4[0].chunk_hash, chunks_v1[0].chunk_hash);
    assert_eq!(chunks_v4[1].chunk_hash, chunks_v1[1].chunk_hash);
    assert_eq!(chunks_v4[2].chunk_hash, chunks_v1[2].chunk_hash);
    assert_eq!(chunks_v4[3].chunk_hash, chunks_v1[3].chunk_hash);
    let after_header_patch = client.read_all("defense-nord", "/big.bin").await.unwrap();
    assert_eq!(after_header_patch.len(), original.len());
    assert_eq!(&after_header_patch[..4096], &header_patch[..]);
    assert_eq!(&after_header_patch[4096..], &original[4096..]);

    client.close();
    qt.abort();
    ht.abort();
}

#[tokio::test]
async fn e2e_localhost_webdav_bridge_crud() {
    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();
    let state = build_persisted_state(dir.path(), jwks);
    let (quic_addr, auth_url, qt, ht) = spawn_server(state.clone()).await;

    let alice_jwt = sign_test_id_token(
        &idp_kp,
        &serde_json::json!({
            "iss": "https://auth.internal.example/application/o/bastionfs/",
            "aud": "bastionfs",
            "sub": "alice-webdav",
            "preferred_username": "alice@defense.no",
            "groups": ["project-nord"],
            "clearance": 3,
            "compartments": ["nord-radar"],
            "exp": chrono::Utc::now().timestamp() + 600,
            "nbf": chrono::Utc::now().timestamp() - 10
        }),
    );

    let (auth, key_pem) = exchange_oidc_token_with_csr(
        &auth_url,
        None,
        "authentik-internal".into(),
        alice_jwt,
        "macbook-finder".into(),
        true,
    )
    .await
    .unwrap();

    let client = BastionClient::connect(
        quic_addr,
        "localhost",
        &auth.ca_cert_pem,
        &auth.client_cert_pem,
        &key_pem,
    )
    .await
    .unwrap();

    // Start localhost-only WebDAV bridge (enforces per-mount 244-bit capability token or Basic Auth)
    let (dav_addr, dav_token, dav_task) = bastion_client_core::webdav::start_localhost_webdav(
        client.clone(),
        "defense-nord".into(),
        0,
    )
    .await
    .unwrap();
    let root_base = format!("http://{dav_addr}");
    let cap_base = format!("http://{dav_addr}/{dav_token}");
    let http = reqwest::Client::new();

    // 0. Unauthenticated, wrong-capability-prefix, or wrong-Basic-Auth local probes MUST get 401
    let unauth = http
        .request(
            reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
            format!("{root_base}/"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    let wrong_prefix = http
        .request(
            reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
            format!("{root_base}/wrong-capability-token/"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_prefix.status(), 401);

    let wrong_auth = http
        .request(
            reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
            format!("{root_base}/"),
        )
        .basic_auth("bastion", Some("wrong-token"))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_auth.status(), 401);

    // 0b. Basic Auth on root path `/` also works for curl / Basic-Auth clients
    let opt_basic = http
        .request(reqwest::Method::OPTIONS, format!("{root_base}/"))
        .basic_auth("bastion", Some(&dav_token))
        .send()
        .await
        .unwrap();
    assert_eq!(opt_basic.status(), 200);

    // 1. OPTIONS over capability URL (how macOS mount_webdav & Windows Explorer connect!)
    let opt = http
        .request(reqwest::Method::OPTIONS, format!("{cap_base}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(opt.status(), 200);
    assert_eq!(opt.headers().get("dav").unwrap(), "1, 2");

    // 2. MKCOL creates a directory over QUIC/mTLS
    let mkcol = http
        .request(
            reqwest::Method::from_bytes(b"MKCOL").unwrap(),
            format!("{cap_base}/davdir"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(mkcol.status(), 201);

    // 3. PUT uploads a file and GET reads it back
    let put = http
        .put(format!("{cap_base}/davdir/hello.txt"))
        .body("hello from finder webdav")
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 201);

    let get = http
        .get(format!("{cap_base}/davdir/hello.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(get.status(), 200);
    assert_eq!(get.text().await.unwrap(), "hello from finder webdav");

    // 4. PROPFIND returns 207 Multi-Status XML with capability-prefixed href
    let propfind = http
        .request(
            reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
            format!("{cap_base}/davdir"),
        )
        .header("Depth", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(propfind.status(), 207);
    let xml = propfind.text().await.unwrap();
    assert!(xml.contains(&format!("/{dav_token}/davdir/hello.txt")));

    // 5. macOS junk dotfiles (.DS_Store) are kept ephemeral and NEVER pollute remote share
    let ds_put = http
        .put(format!("{cap_base}/.DS_Store"))
        .body(vec![0u8, 1, 2, 3])
        .send()
        .await
        .unwrap();
    assert_eq!(ds_put.status(), 201);
    let ds_get = http
        .get(format!("{cap_base}/.DS_Store"))
        .send()
        .await
        .unwrap();
    assert_eq!(ds_get.status(), 200);
    let remote_root = state.metadata.readdir("defense-nord", "/").unwrap();
    assert!(remote_root.iter().all(|e| !e.path.contains(".DS_Store")));

    // 6. LOCK / UNLOCK succeeds for Finder read-write support
    let lock = http
        .request(
            reqwest::Method::from_bytes(b"LOCK").unwrap(),
            format!("{cap_base}/davdir/hello.txt"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(lock.status(), 200);
    let lock_xml = lock.text().await.unwrap();
    assert!(lock_xml.contains("opaquelocktoken:"));

    let unlock = http
        .request(
            reqwest::Method::from_bytes(b"UNLOCK").unwrap(),
            format!("{cap_base}/davdir/hello.txt"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(unlock.status(), 204);

    // 7. DELETE enforces Cedar policy (Alice is not in security-admins -> 403 Forbidden!)
    let del = http
        .delete(format!("{cap_base}/davdir/hello.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), 403);

    dav_task.abort();
    client.close();
    qt.abort();
    ht.abort();
}

#[tokio::test]
async fn e2e_client_version_governance_mdm_and_builtin_signed_updates() {
    use bastion_client_core::{
        download_verified_release, fetch_release_manifest, fetch_server_version,
    };
    use bastion_crypto::release_sign::{generate_release_keypair, sign_release_artifact};
    use bastion_proto::{ReleaseArtifact, ReleaseManifest};
    use bastion_server::ClientUpdatesConfig;

    let dir = tempdir().unwrap();
    let (idp_kp, jwks) = generate_test_oidc_keypair();

    // --- PART 1: MDM mode with min_client_version = "1.4.0" ---
    let mut state_mdm = Arc::try_unwrap(build_persisted_state(
        dir.path().join("mdm").as_path(),
        jwks.clone(),
    ))
    .ok()
    .unwrap();
    state_mdm.client_updates = ClientUpdatesConfig {
        mode: "mdm".into(),
        recommended_client_version: Some("1.4.0".into()),
        min_client_version: Some("1.4.0".into()),
        release_dir: None,
    };
    let (quic_mdm, auth_mdm, qt1, ht1) = spawn_server(Arc::new(state_mdm)).await;
    let _ = quic_mdm;

    let status = fetch_server_version(&auth_mdm, None).await.unwrap();
    assert_eq!(status.update_mode, "mdm");
    assert_eq!(status.min_client_version.as_deref(), Some("1.4.0"));

    // Built-in /v1/updates/manifest MUST return 404 in MDM mode!
    assert!(fetch_release_manifest(&auth_mdm, None).await.is_err());

    let alice_jwt = sign_test_id_token(
        &idp_kp,
        &serde_json::json!({
            "iss": "https://auth.internal.example/application/o/bastionfs/",
            "aud": "bastionfs",
            "sub": "alice-ver",
            "preferred_username": "alice@defense.no",
            "groups": ["project-nord"],
            "clearance": 3,
            "compartments": ["nord-radar"],
            "exp": chrono::Utc::now().timestamp() + 600,
            "nbf": chrono::Utc::now().timestamp() - 10
        }),
    );

    // Outdated client (v1.2.0) MUST be rejected with 426 Upgrade Required!
    let outdated = exchange_oidc_token(
        &auth_mdm,
        &AuthExchangeRequest {
            idp_name: "authentik-internal".into(),
            id_token: alice_jwt.clone(),
            device_id: "old-laptop".into(),
            device_hardware_backed: true,
            csr_pem: None,
            hardware_attestation: None,
            client_version: Some("1.2.0".into()),
        },
    )
    .await
    .unwrap_err();
    assert!(outdated.to_string().contains("426"));

    // Compliant client (v1.4.0) MUST succeed!
    let ok_resp = exchange_oidc_token(
        &auth_mdm,
        &AuthExchangeRequest {
            idp_name: "authentik-internal".into(),
            id_token: alice_jwt,
            device_id: "new-laptop".into(),
            device_hardware_backed: true,
            csr_pem: None,
            hardware_attestation: None,
            client_version: Some("1.4.0".into()),
        },
    )
    .await
    .unwrap();
    assert_eq!(ok_resp.update_mode, "mdm");
    qt1.abort();
    ht1.abort();

    // --- PART 2: Built-in mode with offline Ed25519-signed release binary ---
    let rel_dir = dir.path().join("releases");
    std::fs::create_dir_all(&rel_dir).unwrap();
    let release_kp = generate_release_keypair().unwrap();
    let fake_bin = b"BASTION-SIGNED-BINARY-v1.4.0-DARWIN-AARCH64";
    let (sha256_hex, sig_hex) = sign_release_artifact(
        &release_kp.private_pkcs8_hex,
        "1.4.0",
        "darwin-aarch64",
        fake_bin,
    )
    .unwrap();
    std::fs::write(rel_dir.join("bastion-1.4.0-darwin-aarch64"), fake_bin).unwrap();

    let mut artifacts = std::collections::BTreeMap::new();
    artifacts.insert(
        "darwin-aarch64".into(),
        ReleaseArtifact {
            filename: "bastion-1.4.0-darwin-aarch64".into(),
            sha256_hex,
            size: fake_bin.len() as u64,
            signature_hex: sig_hex,
        },
    );
    let manifest = ReleaseManifest {
        version: "1.4.0".into(),
        min_client_version: Some("1.4.0".into()),
        artifacts,
    };
    std::fs::write(
        rel_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let mut state_builtin = Arc::try_unwrap(build_persisted_state(
        dir.path().join("builtin").as_path(),
        jwks,
    ))
    .ok()
    .unwrap();
    state_builtin.client_updates = ClientUpdatesConfig {
        mode: "builtin".into(),
        recommended_client_version: Some("1.4.0".into()),
        min_client_version: None,
        release_dir: Some(rel_dir.clone()),
    };
    let (_quic_b, auth_b, qt2, ht2) = spawn_server(Arc::new(state_builtin)).await;

    // 1. Valid Ed25519-signed download succeeds
    let (ver, downloaded) =
        download_verified_release(&auth_b, None, "darwin-aarch64", &release_kp.public_key_hex)
            .await
            .unwrap();
    assert_eq!(ver, "1.4.0");
    assert_eq!(downloaded, fake_bin);

    // 2. Simulate a compromised server tampering with the binary on disk -> client MUST reject it!
    std::fs::write(
        rel_dir.join("bastion-1.4.0-darwin-aarch64"),
        b"MALICIOUS-BACKDOORED-BINARY",
    )
    .unwrap();
    let tampered =
        download_verified_release(&auth_b, None, "darwin-aarch64", &release_kp.public_key_hex)
            .await;
    assert!(tampered.is_err());

    qt2.abort();
    ht2.abort();
}
