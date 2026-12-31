//! Wave 3 pure-Rust `OIDC + PKCE (S256)` client & `EdDSA` ID-token verifier.
//!
//! Targets Cloudflare Access OIDC, Synology SSO Server (`DSM 7.2+`), and Windows
//! Server AD FS OIDC Application Groups using zero external crates beyond the
//! existing locked `titanium-entd` dependencies.

use crate::envelope::NoDupJsonValue;
use crate::fetcher::{fetch_https_post_form, FetchError};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

/// Strict maximum clock skew permitted for OIDC ID token `iat`/`nbf`/`exp` (`ENTERPRISE_ARCHITECTURE.md` §4.2).
pub const MAX_OIDC_CLOCK_SKEW_SECS: i64 = 60;

#[derive(Debug, Error)]
pub enum OidcError {
    #[error("invalid OIDC issuer URL (must be https:// FQDN, no bare IP or QuickConnect): {0}")]
    InvalidIssuer(String),
    #[error("invalid PKCE verifier or challenge: {0}")]
    InvalidPkce(&'static str),
    #[error("invalid OIDC token format: {0}")]
    InvalidToken(&'static str),
    #[error("unsupported or rejected JWS algorithm '{0}' (only EdDSA is accepted)")]
    UnsupportedAlgorithm(String),
    #[error("unknown JWK key ID '{0}'")]
    UnknownKeyId(String),
    #[error("OIDC ID token signature verification failed")]
    BadSignature,
    #[error("OIDC ID token claim validation failed: {0}")]
    ClaimRejected(String),
    #[error("identity normalization failed: {0}")]
    InvalidIdentity(String),
    #[error("TLS/HTTP token exchange error: {0}")]
    Fetch(#[from] FetchError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// RFC 7636 `S256` PKCE verifier (zeroized on drop) and challenge pair.
#[derive(Clone)]
pub struct PkcePair {
    verifier: Zeroizing<String>,
    pub challenge: String,
}

impl PkcePair {
    /// Builds a PKCE `S256` pair from an explicit verifier (`43..=128` RFC 7636 unreserved chars).
    pub fn from_verifier(verifier: String) -> Result<Self, OidcError> {
        if verifier.len() < 43 || verifier.len() > 128 {
            return Err(OidcError::InvalidPkce("verifier length must be 43..=128"));
        }
        if !verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        {
            return Err(OidcError::InvalidPkce(
                "verifier contains non-RFC-7636 characters",
            ));
        }
        let digest = Sha256::digest(verifier.as_bytes());
        let challenge = B64URL.encode(digest);
        Ok(Self {
            verifier: Zeroizing::new(verifier),
            challenge,
        })
    }

    #[must_use]
    pub fn verifier(&self) -> &str {
        &self.verifier
    }
}

/// Maximum permitted raw OIDC ID token size (32 KiB).
pub const MAX_OIDC_JWT_BYTES: usize = 32 * 1024;

/// Validates an OIDC issuer URL (HTTPS-only, FQDN required, rejects QuickConnect & bare IP).
pub fn validate_oidc_issuer(issuer: &str) -> Result<String, OidcError> {
    let Some(rest) = issuer.strip_prefix("https://") else {
        return Err(OidcError::InvalidIssuer(issuer.to_string()));
    };
    if issuer.len() > 512
        || !issuer.is_ascii()
        || rest.is_empty()
        || issuer
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '?' | '#' | '\\'))
    {
        return Err(OidcError::InvalidIssuer(issuer.to_string()));
    }
    let host_port = rest.split('/').next().unwrap_or("");
    let host = if let Some(after) = host_port.strip_prefix('[') {
        after.split_once(']').map(|(v6, _)| v6).unwrap_or("")
    } else if let Some((h, p)) = host_port.split_once(':') {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(OidcError::InvalidIssuer(issuer.to_string()));
        }
        if p.parse::<u16>().ok().filter(|&v| v > 0).is_none() {
            return Err(OidcError::InvalidIssuer(issuer.to_string()));
        }
        h
    } else {
        host_port
    };
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if lower_host.is_empty()
        || lower_host.parse::<IpAddr>().is_ok()
        || lower_host.ends_with(".quickconnect.to")
        || lower_host == "quickconnect.to"
    {
        return Err(OidcError::InvalidIssuer(issuer.to_string()));
    }
    Ok(issuer.trim_end_matches('/').to_string())
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Builds an OIDC authorization request URL enforcing `response_type=code` and `S256` PKCE.
pub fn build_authorization_url(
    authorization_endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    pkce: &PkcePair,
    state: &str,
    nonce: &str,
    scope: &str,
) -> Result<String, OidcError> {
    if !authorization_endpoint.starts_with("https://")
        || authorization_endpoint
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(OidcError::InvalidIssuer(authorization_endpoint.to_string()));
    }
    if state.is_empty() || nonce.is_empty() || client_id.is_empty() || redirect_uri.is_empty() {
        return Err(OidcError::ClaimRejected(
            "client_id, redirect_uri, state, and nonce must be non-empty".into(),
        ));
    }
    let sep = if authorization_endpoint.contains('?') {
        "&"
    } else {
        "?"
    };
    Ok(format!(
        "{authorization_endpoint}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        percent_encode_component(client_id),
        percent_encode_component(redirect_uri),
        percent_encode_component(scope),
        percent_encode_component(state),
        percent_encode_component(nonce),
        percent_encode_component(&pkce.challenge),
    ))
}

/// Pinned Ed25519 JWK (`OKP` / `Ed25519`) for verifying `EdDSA` ID tokens.
#[derive(Debug, Clone)]
pub struct Ed25519Jwk {
    pub kid: String,
    pub verifying_key: VerifyingKey,
}

#[derive(Debug, Deserialize)]
struct JwsHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

/// OIDC `aud` claim supporting both single string and array of strings per RFC 7519 §4.1.3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OidcAudience {
    Single(String),
    Multiple(Vec<String>),
}

impl OidcAudience {
    #[must_use]
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(s) => s == expected,
            Self::Multiple(list) => list.iter().any(|s| s == expected),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Multiple(list) => list.len(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Validated OIDC ID-token claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcIdTokenClaims {
    pub iss: String,
    pub aud: OidcAudience,
    #[serde(default)]
    pub azp: Option<String>,
    pub sub: String,
    pub exp: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
    pub iat: i64,
    pub nonce: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub upn: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
}

/// Normalized enterprise identity mapped to canonical `<user>@<org_id>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedIdentity {
    pub account_id: String,
    pub groups: Vec<String>,
}

/// Normalizes `DOMAIN\user`, `user@domain`, or `user` into `<sanitized>@<org_id>`.
pub fn normalize_enterprise_identity(
    raw_user: &str,
    org_id: &str,
    groups: &[String],
) -> Result<NormalizedIdentity, OidcError> {
    let trimmed = raw_user.trim();
    if trimmed.is_empty() {
        return Err(OidcError::InvalidIdentity("empty username".into()));
    }
    let after_domain = trimmed.rsplit_once('\\').map(|(_, u)| u).unwrap_or(trimmed);
    let local = after_domain
        .split_once('@')
        .map(|(u, _)| u)
        .unwrap_or(after_domain)
        .to_ascii_lowercase();
    if local.is_empty()
        || local.len() > 32
        || local == "."
        || local == ".."
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return Err(OidcError::InvalidIdentity(format!(
            "local username '{local}' violates [a-z0-9._-]{{1,32}} allowlist"
        )));
    }
    let mut group_set = BTreeSet::new();
    for g in groups {
        let gt = g.trim();
        if !gt.is_empty() && !gt.chars().any(|c| c.is_control()) {
            group_set.insert(gt.to_ascii_lowercase());
        }
    }
    Ok(NormalizedIdentity {
        account_id: format!("{local}@{}", org_id.to_ascii_lowercase()),
        groups: group_set.into_iter().collect(),
    })
}

/// Verifies an `EdDSA` JWS ID token against pinned JWKs and validates all OIDC claims.
pub fn verify_eddsa_id_token(
    jwt: &str,
    jwks: &[Ed25519Jwk],
    expected_issuer: &str,
    expected_audience: &str,
    expected_nonce: &str,
    now: DateTime<Utc>,
) -> Result<OidcIdTokenClaims, OidcError> {
    if jwt.len() > MAX_OIDC_JWT_BYTES {
        return Err(OidcError::InvalidToken("JWT exceeds 32 KiB limit"));
    }
    let mut parts = jwt.split('.');
    let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(OidcError::InvalidToken(
            "expected 3 dot-separated JWS parts",
        ));
    };

    let hdr_bytes = B64URL
        .decode(hdr_b64)
        .map_err(|_| OidcError::InvalidToken("invalid base64url header"))?;
    let hdr_nd: NoDupJsonValue = serde_json::from_slice(&hdr_bytes)?;
    let header: JwsHeader = serde_json::from_value(hdr_nd.0)?;
    if header.alg != "EdDSA" {
        return Err(OidcError::UnsupportedAlgorithm(header.alg));
    }
    if header.crit.is_some() {
        return Err(OidcError::InvalidToken(
            "unsupported critical (crit) JWS header parameter",
        ));
    }
    let kid = header
        .kid
        .as_deref()
        .ok_or_else(|| OidcError::UnknownKeyId("<missing>".into()))?;
    let jwk = jwks
        .iter()
        .find(|k| k.kid == kid)
        .ok_or_else(|| OidcError::UnknownKeyId(kid.to_string()))?;

    let sig_bytes = B64URL
        .decode(sig_b64)
        .map_err(|_| OidcError::InvalidToken("invalid base64url signature"))?;
    let sig = Ed25519Signature::from_slice(&sig_bytes).map_err(|_| OidcError::BadSignature)?;
    let signing_input = format!("{hdr_b64}.{pay_b64}");
    jwk.verifying_key
        .verify_strict(signing_input.as_bytes(), &sig)
        .map_err(|_| OidcError::BadSignature)?;

    let pay_bytes = B64URL
        .decode(pay_b64)
        .map_err(|_| OidcError::InvalidToken("invalid base64url payload"))?;
    let pay_nd: NoDupJsonValue = serde_json::from_slice(&pay_bytes)?;
    let claims: OidcIdTokenClaims = serde_json::from_value(pay_nd.0)?;
    validate_id_token_claims(
        &claims,
        expected_issuer,
        expected_audience,
        expected_nonce,
        now,
    )?;
    Ok(claims)
}

/// Validates `iss`, `aud`, `nonce`, `exp`, `nbf`, and `iat` with strict 60s skew.
pub fn validate_id_token_claims(
    claims: &OidcIdTokenClaims,
    expected_issuer: &str,
    expected_audience: &str,
    expected_nonce: &str,
    now: DateTime<Utc>,
) -> Result<(), OidcError> {
    if claims.iss.trim_end_matches('/') != expected_issuer.trim_end_matches('/') {
        return Err(OidcError::ClaimRejected(format!(
            "issuer mismatch: '{}' != '{expected_issuer}'",
            claims.iss
        )));
    }
    if !claims.aud.contains(expected_audience) {
        return Err(OidcError::ClaimRejected("audience mismatch".into()));
    }
    if claims.aud.len() > 1 && claims.azp.as_deref() != Some(expected_audience) {
        return Err(OidcError::ClaimRejected(
            "multi-audience ID token requires matching azp claim".into(),
        ));
    }
    if claims.sub.trim().is_empty() || expected_nonce.is_empty() {
        return Err(OidcError::ClaimRejected(
            "sub and expected nonce must be non-empty".into(),
        ));
    }
    let nonce_ok: bool = claims
        .nonce
        .as_bytes()
        .ct_eq(expected_nonce.as_bytes())
        .into();
    if !nonce_ok {
        return Err(OidcError::ClaimRejected("nonce mismatch".into()));
    }
    let now_ts = now.timestamp();
    if now_ts >= claims.exp.saturating_add(MAX_OIDC_CLOCK_SKEW_SECS) {
        return Err(OidcError::ClaimRejected("ID token expired".into()));
    }
    if let Some(nbf) = claims.nbf {
        if now_ts.saturating_add(MAX_OIDC_CLOCK_SKEW_SECS) < nbf {
            return Err(OidcError::ClaimRejected(
                "ID token not yet valid (nbf)".into(),
            ));
        }
    }
    if claims.iat > now_ts.saturating_add(MAX_OIDC_CLOCK_SKEW_SECS) {
        return Err(OidcError::ClaimRejected(
            "ID token iat too far in future".into(),
        ));
    }
    Ok(())
}

/// Exchanges an authorization code over pinned TLS 1.3 and returns the raw `id_token`.
pub fn exchange_authorization_code(
    token_endpoint: &str,
    tls_config: Arc<ClientConfig>,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    pkce: &PkcePair,
) -> Result<String, OidcError> {
    let form = Zeroizing::new(format!(
        "grant_type=authorization_code&client_id={}&redirect_uri={}&code={}&code_verifier={}",
        percent_encode_component(client_id),
        percent_encode_component(redirect_uri),
        percent_encode_component(code),
        percent_encode_component(pkce.verifier()),
    ));
    let body = fetch_https_post_form(token_endpoint, tls_config, form.as_bytes())?;
    let val: serde_json::Value = serde_json::from_slice(&body)?;
    val.get("id_token")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
        .ok_or(OidcError::InvalidToken("token response missing id_token"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    fn sign_jws(
        header: &serde_json::Value,
        payload: &serde_json::Value,
        sk: &SigningKey,
    ) -> String {
        let h = B64URL.encode(serde_json::to_vec(header).unwrap());
        let p = B64URL.encode(serde_json::to_vec(payload).unwrap());
        let input = format!("{h}.{p}");
        let s = B64URL.encode(sk.sign(input.as_bytes()).to_bytes());
        format!("{input}.{s}")
    }

    #[test]
    fn pkce_issuer_validation_and_identity_normalization() {
        let pkce = PkcePair::from_verifier("a".repeat(43)).unwrap();
        assert!(!pkce.challenge.is_empty());
        assert!(PkcePair::from_verifier("short".into()).is_err());

        assert!(validate_oidc_issuer("https://sso.corp.example/oidc").is_ok());
        assert!(validate_oidc_issuer("http://sso.corp.example/oidc").is_err());
        assert!(validate_oidc_issuer("https://10.0.0.5/oidc").is_err());
        assert!(validate_oidc_issuer("https://my-nas.quickconnect.to/sso").is_err());

        let mut rng_buf = [0u8; 32];
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .secure_random
            .fill(&mut rng_buf)
            .unwrap();
        let test_state = hex::encode(&rng_buf[..16]);
        let test_nonce = hex::encode(&rng_buf[16..]);
        let auth_url = build_authorization_url(
            "https://sso.corp.example/auth",
            "titaniumos-ws",
            "https://localhost/cb",
            &pkce,
            &test_state,
            &test_nonce,
            "openid email groups",
        )
        .unwrap();
        assert!(auth_url.contains("code_challenge_method=S256"));

        let id1 = normalize_enterprise_identity(
            r"CORP\Alice.Smith",
            "corp.example",
            &["SecOps".into(), "secops".into()],
        )
        .unwrap();
        assert_eq!(id1.account_id, "alice.smith@corp.example");
        assert_eq!(id1.groups, vec!["secops"]);
        let id2 = normalize_enterprise_identity("bob@other.internal", "corp.example", &[]).unwrap();
        assert_eq!(id2.account_id, "bob@corp.example");
        assert!(normalize_enterprise_identity("../root", "corp.example", &[]).is_err());
    }

    #[test]
    fn verifies_eddsa_id_token_and_rejects_downgrades_skew_and_wrong_nonce() {
        let sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let jwk = Ed25519Jwk {
            kid: "k1".into(),
            verifying_key: sk.verifying_key(),
        };
        let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let hdr = json!({ "alg": "EdDSA", "kid": "k1" });
        let claims = json!({
            "iss": "https://sso.corp.example",
            "aud": "titaniumos-ws",
            "sub": "alice",
            "iat": now.timestamp(),
            "nbf": now.timestamp() - 5,
            "exp": now.timestamp() + 300,
            "nonce": "nonce-123",
            "groups": ["Staff", "SecOps"]
        });

        let good_jwt = sign_jws(&hdr, &claims, &sk);
        let parsed = verify_eddsa_id_token(
            &good_jwt,
            std::slice::from_ref(&jwk),
            "https://sso.corp.example",
            "titaniumos-ws",
            "nonce-123",
            now,
        )
        .unwrap();
        assert_eq!(parsed.groups, vec!["Staff", "SecOps"]);

        // Reject alg: none
        let none_jwt = sign_jws(&json!({ "alg": "none", "kid": "k1" }), &claims, &sk);
        assert!(matches!(
            verify_eddsa_id_token(
                &none_jwt,
                std::slice::from_ref(&jwk),
                "https://sso.corp.example",
                "titaniumos-ws",
                "nonce-123",
                now
            ),
            Err(OidcError::UnsupportedAlgorithm(_))
        ));

        // Reject wrong nonce
        assert!(verify_eddsa_id_token(
            &good_jwt,
            std::slice::from_ref(&jwk),
            "https://sso.corp.example",
            "titaniumos-ws",
            "wrong",
            now
        )
        .is_err());

        // Reject expired beyond 60s skew
        assert!(verify_eddsa_id_token(
            &good_jwt,
            &[jwk],
            "https://sso.corp.example",
            "titaniumos-ws",
            "nonce-123",
            now + chrono::Duration::seconds(361)
        )
        .is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn exchanges_authorization_code_over_pinned_tls13_loopback() {
        use crate::fetcher::{build_tls13_pinned_config, cert_sha256};
        use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
        use rustls::pki_types::PrivateKeyDer;
        use rustls::{ServerConfig, ServerConnection, StreamOwned};
        use std::io::{Read, Write};
        use std::net::{Shutdown, TcpListener};
        use std::thread;

        let sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let jwk = Ed25519Jwk {
            kid: "oidc-loopback-1".into(),
            verifying_key: sk.verifying_key(),
        };
        let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let hdr = json!({ "alg": "EdDSA", "kid": "oidc-loopback-1" });
        let claims = json!({
            "iss": "https://sso.corp.example",
            "aud": "titaniumos-ws",
            "sub": "alice",
            "iat": now.timestamp(),
            "nbf": now.timestamp() - 5,
            "exp": now.timestamp() + 300,
            "nonce": "nonce-tls-loopback",
            "groups": ["SecOps"]
        });
        let issued_jwt = sign_jws(&hdr, &claims, &sk);
        let pkce = PkcePair::from_verifier("v".repeat(64)).unwrap();
        let expected_verifier = pkce.verifier().to_string();

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_der = ca_issuer.der().clone();
        let ca_pin = hex::encode(cert_sha256(ca_der.as_ref()));

        let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        leaf_params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();
        let leaf_priv = PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap();

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf_cert.der().clone()], leaf_priv)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let resp_json = json!({ "id_token": issued_jwt }).to_string();
        let handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = ServerConnection::new(server_cfg).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut req_buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = tls.read(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&chunk[..n]);
                let req_str = String::from_utf8_lossy(&req_buf);
                if let Some((head, body)) = req_str.split_once("\r\n\r\n") {
                    let content_len = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if body.len() >= content_len {
                        break;
                    }
                }
            }
            let req_text = String::from_utf8_lossy(&req_buf);
            assert!(req_text.contains(&format!("code_verifier={expected_verifier}")));
            assert!(req_text.contains("grant_type=authorization_code"));
            assert!(req_text.contains("code=auth-code-xyz"));

            let http_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_json.len(),
                resp_json
            );
            tls.write_all(http_resp.as_bytes()).unwrap();
            tls.flush().unwrap();
            tls.conn.send_close_notify();
            let _ = tls.flush();
            let _ = tls.sock.shutdown(Shutdown::Write);
            let mut drain = [0u8; 64];
            let _ = tls.sock.read(&mut drain);
        });

        let tls_cfg = build_tls13_pinned_config(ca_der, &ca_pin).unwrap();
        let token = exchange_authorization_code(
            &format!("https://127.0.0.1:{port}/token"),
            tls_cfg,
            "titaniumos-ws",
            "https://localhost/cb",
            "auth-code-xyz",
            &pkce,
        )
        .expect("loopback OIDC token exchange must succeed");

        let parsed = verify_eddsa_id_token(
            &token,
            &[jwk],
            "https://sso.corp.example",
            "titaniumos-ws",
            "nonce-tls-loopback",
            now,
        )
        .expect("exchanged EdDSA id_token must verify");
        assert_eq!(parsed.sub, "alice");
        assert_eq!(parsed.groups, vec!["SecOps"]);
        handle.join().unwrap();
    }
}
