use async_trait::async_trait;
use bastion_proto::{ExternalSignRequest, ExternalSignResponse};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateSigningRequestParams,
    DistinguishedName, DnType, ExtendedKeyUsagePurpose, Ia5String, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io::Cursor;
use std::net::IpAddr;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use x509_parser::extensions::GeneralName;

pub const SESSION_URI_PREFIX: &str = "urn:bastionfs:session:";

#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    #[error("certificate generation failed: {0}")]
    CertGen(String),
    #[error("x509 parse error: {0}")]
    Parse(String),
    #[error("missing bastionfs session URI in client certificate")]
    MissingSessionUri,
    #[error("missing subject identity (SAN email or CN) in external client certificate")]
    MissingSubjectIdentity,
    #[error("invalid session uuid in certificate: {0}")]
    InvalidSessionUuid(String),
    #[error("external signer error: {0}")]
    ExternalSigner(String),
}

/// PEM-encoded certificate + private key pair.
#[derive(Debug, Clone)]
pub struct CertKeyPair {
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: Vec<u8>,
}

/// Identity extracted from a verified mTLS client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerCertIdentity {
    /// Short-lived BastionFS certificate cryptographically bound to a server session UUID.
    SessionBound(Uuid),
    /// BYO-PKI / Corporate / Smartcard certificate without a BastionFS session URI;
    /// identity is extracted from SAN Email or Subject CN and resolved live via SCIM DirectoryStore.
    ExternalSubject { subject: String },
}

/// Pluggable Certificate Authority trait supporting:
/// 1. `InternalCa` (built-in ECDSA P-256 CA for standalone & air-gapped deployments)
/// 2. `ExternalSignerCa` (delegates client CSR signing to Vault PKI, step-ca, EJBCA, or HSM bridge)
#[async_trait]
pub trait CertificateAuthority: Send + Sync {
    fn ca_cert_pem(&self) -> &str;
    fn ca_cert_der(&self) -> Vec<u8>;
    fn issue_server_cert(
        &self,
        dns_names: &[String],
        ip_addrs: &[IpAddr],
        ttl_days: i64,
    ) -> Result<CertKeyPair, PkiError>;
    async fn sign_client_csr(
        &self,
        csr_pem: &str,
        session_id: Uuid,
        subject: &str,
        ttl_secs: i64,
    ) -> Result<String, PkiError>;
    async fn issue_client_cert(
        &self,
        session_id: Uuid,
        subject: &str,
        ttl_secs: i64,
    ) -> Result<CertKeyPair, PkiError>;
}

/// Generates a local ECDSA P-256 keypair and a signed PKCS#10 CSR on the client device.
/// Returns `(csr_pem, private_key_pem)` so the private key never leaves the client.
pub fn generate_client_csr(subject: &str) -> Result<(String, String), PkiError> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, subject);
    params.distinguished_name = dn;

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| PkiError::CertGen(e.to_string()))?;
    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| PkiError::CertGen(e.to_string()))?;
    let csr_pem = csr.pem().map_err(|e| PkiError::CertGen(e.to_string()))?;
    Ok((csr_pem, key_pair.serialize_pem()))
}

/// Internal Root CA used by BastionFS for mTLS server and short-lived client certificates.
/// Works identically in online and completely air-gapped environments.
pub struct InternalCa {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_pem: String,
    ca_cert_der: Vec<u8>,
}

impl InternalCa {
    /// Generates a new ECDSA P-256 internal Root CA.
    pub fn generate(common_name: &str) -> Result<Self, PkiError> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        dn.push(DnType::OrganizationName, "BastionFS Internal PKI");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(3650);

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| PkiError::CertGen(e.to_string()))?;
        let ca_cert = params
            .self_signed(&ca_key)
            .map_err(|e| PkiError::CertGen(e.to_string()))?;
        let ca_cert_pem = ca_cert.pem();
        let ca_cert_der = ca_cert.der().to_vec();

        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_pem,
            ca_cert_der,
        })
    }

    /// Loads an existing Internal CA from `dir/ca.crt` and `dir/ca.key`, or generates and persists a new one.
    pub fn load_or_generate(dir: &std::path::Path, common_name: &str) -> Result<Self, PkiError> {
        std::fs::create_dir_all(dir).map_err(|e| PkiError::CertGen(e.to_string()))?;
        let cert_path = dir.join("ca.crt");
        let key_path = dir.join("ca.key");

        if cert_path.exists() && key_path.exists() {
            let ca_cert_pem =
                std::fs::read_to_string(&cert_path).map_err(|e| PkiError::Parse(e.to_string()))?;
            let ca_key_pem =
                std::fs::read_to_string(&key_path).map_err(|e| PkiError::Parse(e.to_string()))?;

            let ca_certs = parse_certs_pem(&ca_cert_pem)?;
            let ca_cert_der = ca_certs
                .first()
                .ok_or_else(|| PkiError::Parse("empty ca.crt".into()))?
                .to_vec();

            let ca_key =
                KeyPair::from_pem(&ca_key_pem).map_err(|e| PkiError::Parse(e.to_string()))?;
            let params = CertificateParams::from_ca_cert_pem(&ca_cert_pem)
                .map_err(|e| PkiError::Parse(e.to_string()))?;
            let ca_cert = params
                .self_signed(&ca_key)
                .map_err(|e| PkiError::CertGen(e.to_string()))?;

            return Ok(Self {
                ca_cert,
                ca_key,
                ca_cert_pem,
                ca_cert_der,
            });
        }

        let ca = Self::generate(common_name)?;
        std::fs::write(&cert_path, &ca.ca_cert_pem)
            .map_err(|e| PkiError::CertGen(e.to_string()))?;
        std::fs::write(&key_path, ca.ca_key.serialize_pem())
            .map_err(|e| PkiError::CertGen(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| PkiError::CertGen(e.to_string()))?;
        }
        Ok(ca)
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn ca_cert_der(&self) -> Vec<u8> {
        self.ca_cert_der.clone()
    }

    /// Issues a TLS server certificate signed by this internal CA.
    pub fn issue_server_cert(
        &self,
        dns_names: &[String],
        ip_addrs: &[IpAddr],
        ttl_days: i64,
    ) -> Result<CertKeyPair, PkiError> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            dns_names
                .first()
                .map(|s| s.as_str())
                .unwrap_or("bastionfs-server"),
        );
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        for dns in dns_names {
            let ia5 =
                Ia5String::try_from(dns.clone()).map_err(|e| PkiError::CertGen(e.to_string()))?;
            params.subject_alt_names.push(SanType::DnsName(ia5));
        }
        for ip in ip_addrs {
            params.subject_alt_names.push(SanType::IpAddress(*ip));
        }

        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(ttl_days);

        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| PkiError::CertGen(e.to_string()))?;
        let cert = params
            .signed_by(&key_pair, &self.ca_cert, &self.ca_key)
            .map_err(|e| PkiError::CertGen(e.to_string()))?;

        Ok(CertKeyPair {
            cert_der: cert.der().to_vec(),
            cert_pem: cert.pem(),
            key_pem: key_pair.serialize_pem(),
        })
    }

    /// Signs a client-generated PKCS#10 CSR with strictly server-controlled subject,
    /// ClientAuth EKU, session SAN URI, and short TTL. The client's private key is never seen.
    pub fn sign_client_csr_sync(
        &self,
        csr_pem: &str,
        session_id: Uuid,
        subject: &str,
        ttl_secs: i64,
    ) -> Result<String, PkiError> {
        let mut csr = CertificateSigningRequestParams::from_pem(csr_pem)
            .map_err(|e| PkiError::Parse(format!("invalid PKCS#10 CSR: {e}")))?;

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, subject);
        csr.params.distinguished_name = dn;
        csr.params.is_ca = IsCa::NoCa;
        csr.params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        csr.params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];

        let uri = format!("{SESSION_URI_PREFIX}{session_id}");
        let ia5 = Ia5String::try_from(uri).map_err(|e| PkiError::CertGen(e.to_string()))?;
        csr.params.subject_alt_names = vec![SanType::URI(ia5)];

        let now = OffsetDateTime::now_utc();
        csr.params.not_before = now - Duration::seconds(60);
        csr.params.not_after = now + Duration::seconds(ttl_secs);

        let cert = csr
            .signed_by(&self.ca_cert, &self.ca_key)
            .map_err(|e| PkiError::CertGen(e.to_string()))?;
        Ok(cert.pem())
    }

    /// Issues a short-lived mTLS client certificate cryptographically bound to `session_id`
    /// via SAN URI `urn:bastionfs:session:<uuid>`.
    pub fn issue_client_cert_sync(
        &self,
        session_id: Uuid,
        subject: &str,
        ttl_secs: i64,
    ) -> Result<CertKeyPair, PkiError> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, subject);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];

        let uri = format!("{SESSION_URI_PREFIX}{session_id}");
        let ia5 = Ia5String::try_from(uri).map_err(|e| PkiError::CertGen(e.to_string()))?;
        params.subject_alt_names.push(SanType::URI(ia5));

        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::seconds(60);
        params.not_after = now + Duration::seconds(ttl_secs);

        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| PkiError::CertGen(e.to_string()))?;
        let cert = params
            .signed_by(&key_pair, &self.ca_cert, &self.ca_key)
            .map_err(|e| PkiError::CertGen(e.to_string()))?;

        Ok(CertKeyPair {
            cert_der: cert.der().to_vec(),
            cert_pem: cert.pem(),
            key_pem: key_pair.serialize_pem(),
        })
    }

    /// Issues a standard enterprise/smartcard-style user certificate (SAN RFC822 email,
    /// no BastionFS session URI) — useful for testing BYO-PKI / external CA mTLS.
    pub fn issue_external_user_cert(
        &self,
        email: &str,
        ttl_days: i64,
    ) -> Result<CertKeyPair, PkiError> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, email);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];

        let ia5 =
            Ia5String::try_from(email.to_string()).map_err(|e| PkiError::CertGen(e.to_string()))?;
        params.subject_alt_names.push(SanType::Rfc822Name(ia5));

        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(ttl_days);

        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| PkiError::CertGen(e.to_string()))?;
        let cert = params
            .signed_by(&key_pair, &self.ca_cert, &self.ca_key)
            .map_err(|e| PkiError::CertGen(e.to_string()))?;

        Ok(CertKeyPair {
            cert_der: cert.der().to_vec(),
            cert_pem: cert.pem(),
            key_pem: key_pair.serialize_pem(),
        })
    }
}

#[async_trait]
impl CertificateAuthority for InternalCa {
    fn ca_cert_pem(&self) -> &str {
        self.ca_cert_pem()
    }

    fn ca_cert_der(&self) -> Vec<u8> {
        self.ca_cert_der()
    }

    fn issue_server_cert(
        &self,
        dns_names: &[String],
        ip_addrs: &[IpAddr],
        ttl_days: i64,
    ) -> Result<CertKeyPair, PkiError> {
        self.issue_server_cert(dns_names, ip_addrs, ttl_days)
    }

    async fn sign_client_csr(
        &self,
        csr_pem: &str,
        session_id: Uuid,
        subject: &str,
        ttl_secs: i64,
    ) -> Result<String, PkiError> {
        self.sign_client_csr_sync(csr_pem, session_id, subject, ttl_secs)
    }

    async fn issue_client_cert(
        &self,
        session_id: Uuid,
        subject: &str,
        ttl_secs: i64,
    ) -> Result<CertKeyPair, PkiError> {
        self.issue_client_cert_sync(session_id, subject, ttl_secs)
    }
}

/// Pluggable external PKI bridge (e.g. HashiCorp Vault PKI, Smallstep `step-ca`, EJBCA, HSM signer).
/// Uses a local CA for server TLS certificates while delegating client CSR signing to an external HTTPS API.
pub struct ExternalSignerCa {
    local_ca: InternalCa,
    signer_url: String,
    bearer_token: Option<String>,
    http: reqwest::Client,
}

impl ExternalSignerCa {
    pub fn new(local_ca: InternalCa, signer_url: String, bearer_token: Option<String>) -> Self {
        Self {
            local_ca,
            signer_url,
            bearer_token,
            http: reqwest::Client::new(),
        }
    }
}

#[async_trait]
impl CertificateAuthority for ExternalSignerCa {
    fn ca_cert_pem(&self) -> &str {
        self.local_ca.ca_cert_pem()
    }

    fn ca_cert_der(&self) -> Vec<u8> {
        self.local_ca.ca_cert_der()
    }

    fn issue_server_cert(
        &self,
        dns_names: &[String],
        ip_addrs: &[IpAddr],
        ttl_days: i64,
    ) -> Result<CertKeyPair, PkiError> {
        self.local_ca
            .issue_server_cert(dns_names, ip_addrs, ttl_days)
    }

    async fn sign_client_csr(
        &self,
        csr_pem: &str,
        session_id: Uuid,
        subject: &str,
        ttl_secs: i64,
    ) -> Result<String, PkiError> {
        let payload = ExternalSignRequest {
            csr_pem: csr_pem.to_string(),
            subject: subject.to_string(),
            session_id,
            san_uri: format!("{SESSION_URI_PREFIX}{session_id}"),
            ttl_secs,
        };
        let mut req = self.http.post(&self.signer_url).json(&payload);
        if let Some(ref tok) = self.bearer_token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| PkiError::ExternalSigner(e.to_string()))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(PkiError::ExternalSigner(format!("HTTP {status}: {body}")));
        }
        let parsed: ExternalSignResponse = resp
            .json()
            .await
            .map_err(|e| PkiError::ExternalSigner(e.to_string()))?;
        Ok(parsed.cert_pem)
    }

    async fn issue_client_cert(
        &self,
        session_id: Uuid,
        subject: &str,
        ttl_secs: i64,
    ) -> Result<CertKeyPair, PkiError> {
        let (csr_pem, key_pem) = generate_client_csr(subject)?;
        let cert_pem = self
            .sign_client_csr(&csr_pem, session_id, subject, ttl_secs)
            .await?;
        let certs = parse_certs_pem(&cert_pem)?;
        let cert_der = certs
            .first()
            .ok_or_else(|| {
                PkiError::ExternalSigner("empty cert returned by external signer".into())
            })?
            .to_vec();
        Ok(CertKeyPair {
            cert_pem,
            key_pem,
            cert_der,
        })
    }
}

/// Extracts the BastionFS `session_id` UUID from a peer's X.509 DER certificate SAN URI.
pub fn extract_session_id_from_der(cert_der: &[u8]) -> Result<Uuid, PkiError> {
    match extract_peer_identity_from_der(cert_der)? {
        PeerCertIdentity::SessionBound(id) => Ok(id),
        PeerCertIdentity::ExternalSubject { .. } => Err(PkiError::MissingSessionUri),
    }
}

/// Extracts either a BastionFS `SessionBound(Uuid)` (via SAN URI) or an `ExternalSubject`
/// (via SAN RFC822Name email or Subject CommonName) for BYO-PKI / smartcard certificates.
pub fn extract_peer_identity_from_der(cert_der: &[u8]) -> Result<PeerCertIdentity, PkiError> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| PkiError::Parse(e.to_string()))?;

    let mut fallback_email: Option<String> = None;

    if let Some(san) = cert
        .subject_alternative_name()
        .map_err(|e| PkiError::Parse(e.to_string()))?
    {
        for name in &san.value.general_names {
            match name {
                GeneralName::URI(uri) => {
                    if let Some(id_str) = uri.strip_prefix(SESSION_URI_PREFIX) {
                        let id = Uuid::parse_str(id_str)
                            .map_err(|e| PkiError::InvalidSessionUuid(e.to_string()))?;
                        return Ok(PeerCertIdentity::SessionBound(id));
                    }
                }
                GeneralName::RFC822Name(email) if fallback_email.is_none() => {
                    fallback_email = Some((*email).to_string());
                }
                _ => {}
            }
        }
    }

    if let Some(email) = fallback_email {
        return Ok(PeerCertIdentity::ExternalSubject { subject: email });
    }

    if let Some(cn_attr) = cert.subject().iter_common_name().next()
        && let Ok(cn) = cn_attr.as_str()
        && !cn.is_empty()
    {
        return Ok(PeerCertIdentity::ExternalSubject {
            subject: cn.to_string(),
        });
    }

    Err(PkiError::MissingSubjectIdentity)
}

/// Parses PEM-encoded X.509 certificates into rustls `CertificateDer`.
pub fn parse_certs_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>, PkiError> {
    let mut cursor = Cursor::new(pem.as_bytes());
    let certs: Result<Vec<_>, _> = rustls_pemfile::certs(&mut cursor).collect();
    certs.map_err(|e| PkiError::Parse(e.to_string()))
}

/// Parses a PEM-encoded private key into rustls `PrivateKeyDer`.
pub fn parse_private_key_pem(pem: &str) -> Result<PrivateKeyDer<'static>, PkiError> {
    let mut cursor = Cursor::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut cursor)
        .map_err(|e| PkiError::Parse(e.to_string()))?
        .ok_or_else(|| PkiError::Parse("no private key found in PEM".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn internal_ca_issues_client_cert_with_extractable_session_id() {
        let ca = InternalCa::generate("BastionFS Test CA").unwrap();
        let session_id = Uuid::new_v4();

        let client = ca
            .issue_client_cert_sync(session_id, "alice@defense.no", 3600)
            .unwrap();
        let extracted = extract_session_id_from_der(&client.cert_der).unwrap();
        assert_eq!(extracted, session_id);

        assert_eq!(parse_certs_pem(&client.cert_pem).unwrap().len(), 1);
        assert!(parse_private_key_pem(&client.key_pem).is_ok());

        let server = ca
            .issue_server_cert(
                &["localhost".into()],
                &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                30,
            )
            .unwrap();
        assert_eq!(parse_certs_pem(&server.cert_pem).unwrap().len(), 1);
    }

    #[test]
    fn csr_signing_preserves_client_key_privacy_and_binds_session_id() {
        let ca = InternalCa::generate("BastionFS CSR CA").unwrap();
        let (csr_pem, client_key_pem) = generate_client_csr("alice@defense.no").unwrap();
        let session_id = Uuid::new_v4();

        let signed_cert_pem = ca
            .sign_client_csr_sync(&csr_pem, session_id, "alice@defense.no", 3600)
            .unwrap();
        let certs = parse_certs_pem(&signed_cert_pem).unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(
            extract_peer_identity_from_der(certs[0].as_ref()).unwrap(),
            PeerCertIdentity::SessionBound(session_id)
        );
        assert!(parse_private_key_pem(&client_key_pem).is_ok());
    }

    #[test]
    fn extracts_external_subject_from_byo_smartcard_cert() {
        let corp_ca = InternalCa::generate("Corp Smartcard Root CA").unwrap();
        let cert = corp_ca
            .issue_external_user_cert("alice@defense.no", 30)
            .unwrap();
        assert_eq!(
            extract_peer_identity_from_der(&cert.cert_der).unwrap(),
            PeerCertIdentity::ExternalSubject {
                subject: "alice@defense.no".into()
            }
        );
    }
}
