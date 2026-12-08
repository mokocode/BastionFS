//! RFC 8252 / RFC 7636 OIDC Authorization Code + PKCE loopback login flow
//! for Authentik and Microsoft Entra ID.

use crate::ClientError;
use bastion_auth::{PkceChallenge, build_authorize_url};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Debug, Clone, Deserialize)]
pub struct OidcEndpoints {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
}

/// Fetches `authorization_endpoint` and `token_endpoint` from `{issuer}/.well-known/openid-configuration`.
pub async fn discover_oidc_endpoints(issuer_url: &str) -> Result<OidcEndpoints, ClientError> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer_url.trim_end_matches('/')
    );
    let http = reqwest::Client::new();
    let resp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(ClientError::AuthHttp(format!(
            "OIDC discovery failed with HTTP {}",
            resp.status()
        )));
    }
    resp.json::<OidcEndpoints>()
        .await
        .map_err(|e| ClientError::AuthHttp(e.to_string()))
}

#[derive(Debug, Deserialize)]
struct TokenEndpointResponse {
    id_token: String,
}

/// Ephemeral localhost loopback listener implementing OIDC Authorization Code + PKCE (S256).
pub struct PkceLoopbackFlow {
    listener: TcpListener,
    redirect_uri: String,
    authorize_url: String,
    token_endpoint: String,
    client_id: String,
    state: String,
    pkce: PkceChallenge,
}

impl PkceLoopbackFlow {
    pub async fn start(
        authorize_endpoint: &str,
        token_endpoint: &str,
        client_id: &str,
    ) -> Result<Self, ClientError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        let pkce = PkceChallenge::generate();
        let state = Uuid::new_v4().to_string();
        let authorize_url =
            build_authorize_url(authorize_endpoint, client_id, &redirect_uri, &state, &pkce);

        Ok(Self {
            listener,
            redirect_uri,
            authorize_url,
            token_endpoint: token_endpoint.to_string(),
            client_id: client_id.to_string(),
            state,
            pkce,
        })
    }

    pub fn authorize_url(&self) -> &str {
        &self.authorize_url
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Waits for the IdP browser redirect to `127.0.0.1:<port>/callback`, verifies CSRF `state`,
    /// and exchanges the authorization code + PKCE `code_verifier` for an OIDC `id_token`.
    pub async fn wait_and_exchange(self) -> Result<String, ClientError> {
        let (mut stream, _) = self.listener.accept().await?;
        let mut buf = vec![0u8; 8192];
        let n = stream.read(&mut buf).await?;
        let req_str = String::from_utf8_lossy(&buf[..n]);

        let first_line = req_str.lines().next().unwrap_or("");
        let target = first_line.split_whitespace().nth(1).unwrap_or("");
        let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");

        let mut code: Option<String> = None;
        let mut returned_state: Option<String> = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "code" => code = Some(v.to_string()),
                    "state" => returned_state = Some(v.to_string()),
                    _ => {}
                }
            }
        }

        let valid_state = returned_state.as_deref() == Some(self.state.as_str());
        if !valid_state || code.is_none() {
            let body = "<html><body><h3>BastionFS login failed (invalid state or missing code).</h3></body></html>";
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return Err(ClientError::AuthHttp(
                "OIDC callback state mismatch or missing authorization code".into(),
            ));
        }

        let ok_body = "<html><body><h3>BastionFS login succeeded. You may close this window.</h3></body></html>";
        let ok_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ok_body.len(),
            ok_body
        );
        let _ = stream.write_all(ok_resp.as_bytes()).await;

        let code = code.unwrap();
        let http = reqwest::Client::new();
        let token_resp = http
            .post(&self.token_endpoint)
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("client_id", self.client_id.as_str()),
                ("code_verifier", self.pkce.verifier.as_str()),
            ])
            .send()
            .await
            .map_err(|e| ClientError::AuthHttp(e.to_string()))?;

        if !token_resp.status().is_success() {
            let status = token_resp.status();
            let text = token_resp.text().await.unwrap_or_default();
            return Err(ClientError::AuthHttp(format!(
                "OIDC token endpoint returned HTTP {status}: {text}"
            )));
        }

        let parsed: TokenEndpointResponse = token_resp
            .json()
            .await
            .map_err(|e| ClientError::AuthHttp(e.to_string()))?;

        Ok(parsed.id_token)
    }
}
