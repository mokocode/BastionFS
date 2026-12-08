use crate::{IdpConfig, IdpKind};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{Jwk, JwkSet},
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::RwLock;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("unknown identity provider: {0}")]
    UnknownIdp(String),
    #[error(
        "air-gapped mode forbids outbound JWKS discovery for IdP '{0}'; configure static_jwks_path"
    )]
    AirGappedNoStaticJwks(String),
    #[error("failed to load JWKS: {0}")]
    JwksLoad(String),
    #[error("invalid JWT header: {0}")]
    InvalidHeader(String),
    #[error("no matching JWK found for kid={0:?}")]
    NoMatchingKey(Option<String>),
    #[error("JWT verification failed: {0}")]
    InvalidToken(String),
    #[error("missing required claim: {0}")]
    MissingClaim(String),
}

/// Verified identity extracted from an Authentik or Microsoft Entra ID OIDC token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedIdentity {
    pub subject: String,
    pub idp_name: String,
    pub groups: Vec<String>,
    pub clearance: i64,
    pub compartments: Vec<String>,
    pub group_overage_detected: bool,
}

#[derive(Debug, Deserialize)]
struct OidcDiscoveryDoc {
    jwks_uri: String,
}

/// Multi-IdP OIDC JWT/JWKS verifier supporting both online (Entra ID / Authentik)
/// and fully air-gapped (static local JWKS file) deployments.
pub struct OidcVerifier {
    idps: HashMap<String, IdpConfig>,
    jwks_cache: RwLock<HashMap<String, JwkSet>>,
    air_gapped: bool,
    http: reqwest::Client,
}

impl OidcVerifier {
    pub fn new(idps: Vec<IdpConfig>, air_gapped: bool) -> Result<Self, AuthError> {
        let mut idp_map = HashMap::new();
        let mut cache = HashMap::new();

        for idp in idps {
            if let Some(ref path) = idp.static_jwks_path {
                let raw = std::fs::read_to_string(path)
                    .map_err(|e| AuthError::JwksLoad(format!("{path}: {e}")))?;
                let jwks: JwkSet = serde_json::from_str(&raw)
                    .map_err(|e| AuthError::JwksLoad(format!("{path}: {e}")))?;
                cache.insert(idp.name.clone(), jwks);
            }
            idp_map.insert(idp.name.clone(), idp);
        }

        Ok(Self {
            idps: idp_map,
            jwks_cache: RwLock::new(cache),
            air_gapped,
            http: reqwest::Client::new(),
        })
    }

    /// Injects a pre-loaded JWKSet for an IdP (useful for air-gapped configs or unit tests).
    pub fn set_static_jwks(&self, idp_name: &str, jwks: JwkSet) {
        let mut cache = self.jwks_cache.write().expect("jwks cache lock poisoned");
        cache.insert(idp_name.to_string(), jwks);
    }

    pub fn get_idp(&self, idp_name: &str) -> Option<&IdpConfig> {
        self.idps.get(idp_name)
    }

    async fn fetch_or_get_jwks(&self, idp: &IdpConfig) -> Result<JwkSet, AuthError> {
        if let Some(cached) = self
            .jwks_cache
            .read()
            .expect("jwks cache lock poisoned")
            .get(&idp.name)
            .cloned()
        {
            return Ok(cached);
        }

        if self.air_gapped {
            return Err(AuthError::AirGappedNoStaticJwks(idp.name.clone()));
        }

        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            idp.issuer.trim_end_matches('/')
        );
        let doc: OidcDiscoveryDoc = self
            .http
            .get(&discovery_url)
            .send()
            .await
            .map_err(|e| AuthError::JwksLoad(e.to_string()))?
            .error_for_status()
            .map_err(|e| AuthError::JwksLoad(e.to_string()))?
            .json()
            .await
            .map_err(|e| AuthError::JwksLoad(e.to_string()))?;

        let jwks: JwkSet = self
            .http
            .get(&doc.jwks_uri)
            .send()
            .await
            .map_err(|e| AuthError::JwksLoad(e.to_string()))?
            .error_for_status()
            .map_err(|e| AuthError::JwksLoad(e.to_string()))?
            .json()
            .await
            .map_err(|e| AuthError::JwksLoad(e.to_string()))?;

        self.jwks_cache
            .write()
            .expect("jwks cache lock poisoned")
            .insert(idp.name.clone(), jwks.clone());

        Ok(jwks)
    }

    fn select_jwk<'a>(jwks: &'a JwkSet, kid: Option<&str>) -> Option<&'a Jwk> {
        if let Some(kid) = kid {
            jwks.find(kid)
        } else {
            jwks.keys.first()
        }
    }

    /// Cryptographically verifies an OIDC ID token and extracts BastionFS identity attributes.
    pub async fn verify_id_token(
        &self,
        idp_name: &str,
        id_token: &str,
    ) -> Result<VerifiedIdentity, AuthError> {
        let idp = self
            .idps
            .get(idp_name)
            .ok_or_else(|| AuthError::UnknownIdp(idp_name.to_string()))?;

        let header =
            decode_header(id_token).map_err(|e| AuthError::InvalidHeader(e.to_string()))?;

        // Reject symmetric HS* algorithms to prevent alg-confusion attacks.
        match header.alg {
            Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::PS256
            | Algorithm::EdDSA => {}
            other => {
                return Err(AuthError::InvalidToken(format!(
                    "disallowed JWT signing algorithm: {other:?}"
                )));
            }
        }

        let jwks = self.fetch_or_get_jwks(idp).await?;
        let jwk = Self::select_jwk(&jwks, header.kid.as_deref())
            .ok_or_else(|| AuthError::NoMatchingKey(header.kid.clone()))?;

        let decoding_key =
            DecodingKey::from_jwk(jwk).map_err(|e| AuthError::InvalidToken(e.to_string()))?;

        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[idp.issuer.as_str()]);
        validation.set_audience(&[idp.audience.as_str()]);
        validation.validate_exp = true;
        validation.validate_nbf = true;

        let token_data = decode::<serde_json::Value>(id_token, &decoding_key, &validation)
            .map_err(|e| AuthError::InvalidToken(e.to_string()))?;

        let claims = token_data.claims;

        // Subject resolution: prefer preferred_username / upn / email when present, fallback to sub.
        let subject = claims
            .get("preferred_username")
            .or_else(|| claims.get("upn"))
            .or_else(|| claims.get("email"))
            .or_else(|| claims.get("sub"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| AuthError::MissingClaim("sub".into()))?
            .to_string();

        let groups = claims
            .get(&idp.groups_claim)
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        // Detect Microsoft Entra ID group overage (>200 groups)
        let group_overage_detected = idp.kind == IdpKind::EntraId
            && (claims
                .get("_claim_names")
                .and_then(|v| v.get("groups"))
                .is_some()
                || claims
                    .get("hasgroups")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false));

        let clearance = claims
            .get("clearance")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);

        let compartments = claims
            .get("compartments")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        Ok(VerifiedIdentity {
            subject,
            idp_name: idp.name.clone(),
            groups,
            clearance,
            compartments,
            group_overage_detected,
        })
    }
}

/// RFC 7636 PKCE S256 verifier & challenge pair for CLI OIDC Authorization Code flow.
#[derive(Debug, Clone)]
pub struct PkceChallenge {
    pub verifier: String,
    pub challenge: String,
}

impl PkceChallenge {
    pub fn generate() -> Self {
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let verifier = URL_SAFE_NO_PAD.encode(raw);
        let digest = Sha256::digest(verifier.as_bytes());
        let challenge = URL_SAFE_NO_PAD.encode(digest);
        Self {
            verifier,
            challenge,
        }
    }
}

/// Builds an OIDC Authorization Code + PKCE URL for Authentik or Entra ID.
pub fn build_authorize_url(
    authorize_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    pkce: &PkceChallenge,
) -> String {
    format!(
        "{authorize_endpoint}?response_type=code&client_id={client_id}&redirect_uri={redirect_uri}&scope=openid%20profile%20email%20groups&state={state}&code_challenge={}&code_challenge_method=S256",
        pkce.challenge
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{
        EncodingKey, Header, encode,
        jwk::{AlgorithmParameters, CommonParameters, OctetKeyPairParameters, OctetKeyPairType},
    };

    #[test]
    fn pkce_challenge_is_deterministic_s256() {
        let pkce = PkceChallenge::generate();
        let digest = Sha256::digest(pkce.verifier.as_bytes());
        assert_eq!(pkce.challenge, URL_SAFE_NO_PAD.encode(digest));
    }

    #[tokio::test]
    async fn air_gapped_verifier_rejects_unconfigured_jwks() {
        let idp = IdpConfig {
            name: "authentik-airgap".into(),
            kind: IdpKind::Authentik,
            issuer: "https://auth.airgap.local/".into(),
            audience: "bastionfs".into(),
            groups_claim: "groups".into(),
            static_jwks_path: None,
            entra_group_overage_enabled: false,
            entra_cae_enabled: false,
        };
        let verifier = OidcVerifier::new(vec![idp], true).unwrap();
        // Create a dummy EdDSA header token (will fail on missing static JWKS before signature)
        let dummy_jwk = Jwk {
            common: CommonParameters {
                key_id: Some("k1".into()),
                ..Default::default()
            },
            algorithm: AlgorithmParameters::OctetKeyPair(OctetKeyPairParameters {
                key_type: OctetKeyPairType::OctetKeyPair,
                curve: jsonwebtoken::jwk::EllipticCurve::Ed25519,
                x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".into(),
            }),
        };
        let _ = dummy_jwk;
        let fake_header = URL_SAFE_NO_PAD.encode(r#"{"alg":"EdDSA","kid":"k1","typ":"JWT"}"#);
        let fake_payload = URL_SAFE_NO_PAD.encode(r#"{"sub":"alice"}"#);
        let fake_sig = URL_SAFE_NO_PAD.encode(b"sig");
        let fake_jwt = format!("{fake_header}.{fake_payload}.{fake_sig}");

        let err = verifier
            .verify_id_token("authentik-airgap", &fake_jwt)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::AirGappedNoStaticJwks(_)));
    }

    #[tokio::test]
    async fn rejects_hs256_algorithm_confusion() {
        let idp = IdpConfig {
            name: "authentik-internal".into(),
            kind: IdpKind::Authentik,
            issuer: "https://auth.internal.example/".into(),
            audience: "bastionfs".into(),
            groups_claim: "groups".into(),
            static_jwks_path: None,
            entra_group_overage_enabled: false,
            entra_cae_enabled: false,
        };
        let verifier = OidcVerifier::new(vec![idp], true).unwrap();

        let claims = serde_json::json!({
            "iss": "https://auth.internal.example/",
            "aud": "bastionfs",
            "sub": "attacker@evil.example",
            "exp": chrono::Utc::now().timestamp() + 300
        });
        let hs_token = encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(b"supersecret"),
        )
        .unwrap();

        let err = verifier
            .verify_id_token("authentik-internal", &hs_token)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidToken(_)));
    }
}
