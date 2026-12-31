//! Wave 3 pure-Rust `OIDC + PKCE (S256)` client & `ES384` / `ML-DSA-87` ID-token verifier.
//!
//! Targets Cloudflare Access OIDC, Synology SSO Server (`DSM 7.2+`), and Windows
//! Server AD FS OIDC Application Groups using zero external crates beyond the
//! existing locked `titanium-entd` dependencies.
//!
//! Enforces CNSA 2.0 / NIST Dec 2026 transition policy:
//! - Default verification accepts only `ES384` (`ECDSA P-384` + `SHA-384`) and
//!   `ML-DSA-87` (FIPS 204).
//! - Legacy `EdDSA` (`Ed25519`) is rejected by default and accepted only when
//!   `OidcVerifyOptions { allow_legacy_eddsa: true }` is explicitly supplied.
//! - `ES256`, `RS256`, `HS256`, `alg: "none"`, and `crit` headers are always rejected.

use crate::envelope::NoDupJsonValue;
use crate::fetcher::{fetch_https_post_form, FetchError};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use fips204::ml_dsa_87;
use fips204::traits::{SerDes as MlDsaSerDes, Verifier as MlDsaVerifier};
use ring::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_FIXED};
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

/// Strict maximum clock skew permitted for OIDC ID token `iat`/`nbf`/`exp` (`ENTERPRISE_ARCHITECTURE.md` §4.2).
pub const MAX_OIDC_CLOCK_SKEW_SECS: i64 = 60;

/// Expected byte length of an uncompressed SEC1 `P-384` public key (`0x04 || X(48) || Y(48)`).
pub const P384_UNCOMPRESSED_PK_LEN: usize = 97;

/// Expected byte length of an IEEE P1363 `ES384` signature (`r(48) || s(48)`).
pub const ES384_SIG_LEN: usize = 96;

#[derive(Debug, Error)]
pub enum OidcError {
    #[error("invalid OIDC issuer URL (must be https:// FQDN, no bare IP or QuickConnect): {0}")]
    InvalidIssuer(String),
    #[error("invalid PKCE verifier or challenge: {0}")]
    InvalidPkce(&'static str),
    #[error("invalid OIDC token format: {0}")]
    InvalidToken(&'static str),
    #[error("invalid JWK: {0}")]
    InvalidJwk(String),
    #[error("unsupported or rejected JWS algorithm '{0}' (expected ES384 or ML-DSA-87)")]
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

/// Options controlling OIDC ID-token signature verification.
///
/// By default (`allow_legacy_eddsa: false`), legacy `EdDSA` (`Ed25519`) tokens are
/// rejected and only `ES384` and `ML-DSA-87` are accepted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OidcVerifyOptions {
    pub allow_legacy_eddsa: bool,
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

/// Typed public key material for pinned OIDC JWKs.
#[derive(Clone)]
pub enum OidcJwkKey {
    /// `EC` / `P-384` uncompressed SEC1 point (`0x04 || X(48) || Y(48)`).
    EcP384([u8; P384_UNCOMPRESSED_PK_LEN]),
    /// FIPS 204 `ML-DSA-87` (`2592`-byte public key).
    MlDsa87(Box<ml_dsa_87::PublicKey>),
    /// Legacy `OKP` / `Ed25519` (`32`-byte verifying key), gated behind `OidcVerifyOptions::allow_legacy_eddsa`.
    LegacyEd25519(VerifyingKey),
}

impl fmt::Debug for OidcJwkKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EcP384(_) => f.write_str("EcP384(<97 bytes>)"),
            Self::MlDsa87(_) => f.write_str("MlDsa87(<2592 bytes>)"),
            Self::LegacyEd25519(_) => f.write_str("LegacyEd25519(<32 bytes>)"),
        }
    }
}

/// Pinned typed OIDC JWK (`EC P-384`, `ML-DSA-87`, or legacy opt-in `OKP Ed25519`).
#[derive(Debug, Clone)]
pub struct OidcJwk {
    pub kid: String,
    pub key: OidcJwkKey,
}

fn validate_jwk_kid(kid: &str) -> Result<String, OidcError> {
    if kid.trim().is_empty() || kid.len() > 256 || kid.chars().any(|c| c.is_control()) {
        return Err(OidcError::InvalidJwk(
            "kid must be non-empty without control chars".into(),
        ));
    }
    Ok(kid.to_string())
}

fn decode_b64url_field(
    obj: &serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<Vec<u8>, OidcError> {
    let raw = obj
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| OidcError::InvalidJwk(format!("missing string field '{field}'")))?;
    B64URL
        .decode(raw)
        .map_err(|_| OidcError::InvalidJwk(format!("invalid base64url in field '{field}'")))
}

impl OidcJwk {
    /// Builds a pinned `ES384` (`EC` / `P-384`) JWK from an uncompressed SEC1 point (`0x04 || X || Y`).
    pub fn ec_p384(
        kid: impl Into<String>,
        uncompressed_point: [u8; P384_UNCOMPRESSED_PK_LEN],
    ) -> Result<Self, OidcError> {
        let kid = validate_jwk_kid(&kid.into())?;
        if uncompressed_point[0] != 0x04 || uncompressed_point[1..].iter().all(|&b| b == 0) {
            return Err(OidcError::InvalidJwk(
                "P-384 public key must be a non-zero 97-byte uncompressed SEC1 point".into(),
            ));
        }
        Ok(Self {
            kid,
            key: OidcJwkKey::EcP384(uncompressed_point),
        })
    }

    /// Builds a pinned `ES384` (`EC` / `P-384`) JWK from 48-byte big-endian `x` and `y` coordinates.
    pub fn ec_p384_xy(kid: impl Into<String>, x: &[u8], y: &[u8]) -> Result<Self, OidcError> {
        if x.len() != 48 || y.len() != 48 {
            return Err(OidcError::InvalidJwk(
                "P-384 x and y coordinates must each be exactly 48 bytes".into(),
            ));
        }
        let mut pt = [0u8; P384_UNCOMPRESSED_PK_LEN];
        pt[0] = 0x04;
        pt[1..49].copy_from_slice(x);
        pt[49..97].copy_from_slice(y);
        Self::ec_p384(kid, pt)
    }

    /// Builds a pinned `ML-DSA-87` JWK from a validated FIPS 204 public key.
    pub fn ml_dsa_87(
        kid: impl Into<String>,
        public_key: ml_dsa_87::PublicKey,
    ) -> Result<Self, OidcError> {
        let kid = validate_jwk_kid(&kid.into())?;
        Ok(Self {
            kid,
            key: OidcJwkKey::MlDsa87(Box::new(public_key)),
        })
    }

    /// Builds a pinned `ML-DSA-87` JWK from raw 2592-byte serialized public key bytes.
    pub fn ml_dsa_87_bytes(kid: impl Into<String>, bytes: &[u8]) -> Result<Self, OidcError> {
        let arr: [u8; ml_dsa_87::PK_LEN] = bytes.try_into().map_err(|_| {
            OidcError::InvalidJwk(format!(
                "ML-DSA-87 public key must be {} bytes",
                ml_dsa_87::PK_LEN
            ))
        })?;
        let pk = ml_dsa_87::PublicKey::try_from_bytes(arr)
            .map_err(|e| OidcError::InvalidJwk(format!("invalid ML-DSA-87 public key: {e}")))?;
        Self::ml_dsa_87(kid, pk)
    }

    /// Builds a legacy `EdDSA` (`OKP` / `Ed25519`) JWK (rejected unless `allow_legacy_eddsa: true`).
    pub fn legacy_ed25519(
        kid: impl Into<String>,
        verifying_key: VerifyingKey,
    ) -> Result<Self, OidcError> {
        let kid = validate_jwk_kid(&kid.into())?;
        Ok(Self {
            kid,
            key: OidcJwkKey::LegacyEd25519(verifying_key),
        })
    }

    /// Parses a single typed JWK JSON document (`NoDupJsonValue` enforces duplicate-key rejection).
    pub fn from_jwk_json(raw: &str) -> Result<Self, OidcError> {
        let nd: NoDupJsonValue = serde_json::from_str(raw)?;
        Self::from_json_value(&nd.0)
    }

    /// Parses a single typed JWK from a `serde_json::Value`.
    pub fn from_json_value(val: &serde_json::Value) -> Result<Self, OidcError> {
        let obj = val
            .as_object()
            .ok_or_else(|| OidcError::InvalidJwk("JWK must be a JSON object".into()))?;
        let kid = obj
            .get("kid")
            .and_then(|v| v.as_str())
            .ok_or_else(|| OidcError::InvalidJwk("missing string field 'kid'".into()))?;
        let kid = validate_jwk_kid(kid)?;

        if let Some(use_val) = obj.get("use") {
            let use_str = use_val
                .as_str()
                .ok_or_else(|| OidcError::InvalidJwk("JWK 'use' must be a string".into()))?;
            if use_str != "sig" {
                return Err(OidcError::InvalidJwk(format!(
                    "unsupported JWK use '{use_str}' (expected 'sig')"
                )));
            }
        }

        let kty = obj
            .get("kty")
            .and_then(|v| v.as_str())
            .ok_or_else(|| OidcError::InvalidJwk("missing string field 'kty'".into()))?;
        let alg_opt = match obj.get("alg") {
            None => None,
            Some(v) => Some(
                v.as_str()
                    .ok_or_else(|| OidcError::InvalidJwk("JWK 'alg' must be a string".into()))?,
            ),
        };

        match kty {
            "EC" => {
                let crv = obj
                    .get("crv")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| OidcError::InvalidJwk("EC JWK missing 'crv'".into()))?;
                if crv != "P-384" {
                    return Err(OidcError::UnsupportedAlgorithm(format!("EC/{crv}")));
                }
                if let Some(alg) = alg_opt {
                    if alg != "ES384" {
                        return Err(OidcError::UnsupportedAlgorithm(alg.to_string()));
                    }
                }
                let x = decode_b64url_field(obj, "x")?;
                let y = decode_b64url_field(obj, "y")?;
                Self::ec_p384_xy(kid, &x, &y)
            }
            "AKP" | "ML-DSA-87" => {
                if obj.contains_key("crv") {
                    return Err(OidcError::InvalidJwk(
                        "ML-DSA-87 JWK must not specify 'crv'".into(),
                    ));
                }
                match (kty, alg_opt) {
                    ("AKP", Some("ML-DSA-87")) => {}
                    ("AKP", Some(other)) => {
                        return Err(OidcError::UnsupportedAlgorithm(other.to_string()))
                    }
                    ("AKP", None) => {
                        return Err(OidcError::InvalidJwk(
                            "AKP JWK requires 'alg': 'ML-DSA-87'".into(),
                        ))
                    }
                    ("ML-DSA-87", None | Some("ML-DSA-87")) => {}
                    ("ML-DSA-87", Some(other)) => {
                        return Err(OidcError::UnsupportedAlgorithm(other.to_string()))
                    }
                    _ => unreachable!(),
                }
                let field = match (obj.contains_key("pub"), obj.contains_key("x")) {
                    (true, true) => {
                        return Err(OidcError::InvalidJwk(
                            "ML-DSA-87 JWK must not specify both 'pub' and 'x'".into(),
                        ))
                    }
                    (true, false) => "pub",
                    (false, true) => "x",
                    (false, false) => {
                        return Err(OidcError::InvalidJwk(
                            "ML-DSA-87 JWK missing 'pub' public key field".into(),
                        ))
                    }
                };
                let pk_bytes = decode_b64url_field(obj, field)?;
                Self::ml_dsa_87_bytes(kid, &pk_bytes)
            }
            "OKP" => {
                let crv = obj
                    .get("crv")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| OidcError::InvalidJwk("OKP JWK missing 'crv'".into()))?;
                if crv != "Ed25519" {
                    return Err(OidcError::UnsupportedAlgorithm(format!("OKP/{crv}")));
                }
                if let Some(alg) = alg_opt {
                    if alg != "EdDSA" {
                        return Err(OidcError::UnsupportedAlgorithm(alg.to_string()));
                    }
                }
                let x = decode_b64url_field(obj, "x")?;
                let arr: [u8; 32] = x.try_into().map_err(|_| {
                    OidcError::InvalidJwk("Ed25519 'x' coordinate must be 32 bytes".into())
                })?;
                let vk = VerifyingKey::from_bytes(&arr)
                    .map_err(|_| OidcError::InvalidJwk("invalid Ed25519 public key".into()))?;
                Self::legacy_ed25519(kid, vk)
            }
            other => Err(OidcError::UnsupportedAlgorithm(other.to_string())),
        }
    }
}

/// Parses a JSON Web Key Set (`{"keys": [...]}`) into typed [`OidcJwk`] entries.
pub fn parse_jwks_json(raw: &str) -> Result<Vec<OidcJwk>, OidcError> {
    let nd: NoDupJsonValue = serde_json::from_str(raw)?;
    let keys_arr =
        nd.0.get("keys")
            .and_then(|v| v.as_array())
            .ok_or_else(|| OidcError::InvalidJwk("JWKS object missing 'keys' array".into()))?;
    if keys_arr.is_empty() {
        return Err(OidcError::InvalidJwk("JWKS 'keys' array is empty".into()));
    }
    let mut out = Vec::with_capacity(keys_arr.len());
    for item in keys_arr {
        out.push(OidcJwk::from_json_value(item)?);
    }
    Ok(out)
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

/// Verifies an OIDC ID token using default verification options (`ES384` and `ML-DSA-87` only;
/// legacy `EdDSA` is rejected).
pub fn verify_id_token_default(
    jwt: &str,
    jwks: &[OidcJwk],
    expected_issuer: &str,
    expected_audience: &str,
    expected_nonce: &str,
    now: DateTime<Utc>,
) -> Result<OidcIdTokenClaims, OidcError> {
    verify_id_token(
        jwt,
        jwks,
        expected_issuer,
        expected_audience,
        expected_nonce,
        now,
        &OidcVerifyOptions::default(),
    )
}

/// Verifies an OIDC ID token JWS against typed pinned JWKs and validates all OIDC claims.
///
/// Accepts `ES384` (`ECDSA P-384` + `SHA-384`) and `ML-DSA-87` (FIPS 204) by default.
/// Legacy `EdDSA` (`Ed25519`) is rejected unless `opts.allow_legacy_eddsa` is `true`.
pub fn verify_id_token(
    jwt: &str,
    jwks: &[OidcJwk],
    expected_issuer: &str,
    expected_audience: &str,
    expected_nonce: &str,
    now: DateTime<Utc>,
    opts: &OidcVerifyOptions,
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
    if header.crit.is_some() {
        return Err(OidcError::InvalidToken(
            "unsupported critical (crit) JWS header parameter",
        ));
    }
    match header.alg.as_str() {
        "ES384" | "ML-DSA-87" => {}
        "EdDSA" if opts.allow_legacy_eddsa => {}
        _ => return Err(OidcError::UnsupportedAlgorithm(header.alg)),
    }

    let kid = header
        .kid
        .as_deref()
        .ok_or_else(|| OidcError::UnknownKeyId("<missing>".into()))?;
    let mut matches = jwks.iter().filter(|k| k.kid == kid);
    let jwk = matches
        .next()
        .ok_or_else(|| OidcError::UnknownKeyId(kid.to_string()))?;
    if matches.next().is_some() {
        return Err(OidcError::InvalidJwk(format!(
            "duplicate JWK key ID '{kid}'"
        )));
    }

    let sig_bytes = B64URL
        .decode(sig_b64)
        .map_err(|_| OidcError::InvalidToken("invalid base64url signature"))?;
    let signing_input = format!("{hdr_b64}.{pay_b64}");

    match (header.alg.as_str(), &jwk.key) {
        ("ES384", OidcJwkKey::EcP384(pub_bytes)) => {
            if sig_bytes.len() != ES384_SIG_LEN {
                return Err(OidcError::BadSignature);
            }
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, pub_bytes)
                .verify(signing_input.as_bytes(), &sig_bytes)
                .map_err(|_| OidcError::BadSignature)?;
        }
        ("ML-DSA-87", OidcJwkKey::MlDsa87(pk)) => {
            let sig_arr: [u8; ml_dsa_87::SIG_LEN] =
                sig_bytes.try_into().map_err(|_| OidcError::BadSignature)?;
            if !pk.verify(signing_input.as_bytes(), &sig_arr, b"") {
                return Err(OidcError::BadSignature);
            }
        }
        ("EdDSA", OidcJwkKey::LegacyEd25519(vk)) if opts.allow_legacy_eddsa => {
            let sig =
                Ed25519Signature::from_slice(&sig_bytes).map_err(|_| OidcError::BadSignature)?;
            vk.verify_strict(signing_input.as_bytes(), &sig)
                .map_err(|_| OidcError::BadSignature)?;
        }
        _ => {
            return Err(OidcError::InvalidToken(
                "JWK key type does not match JWS algorithm",
            ));
        }
    }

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
    use crate::fetcher::tls_crypto_provider;
    use chrono::TimeZone;
    use ed25519_dalek::{Signer as EdSigner, SigningKey};
    use fips204::traits::{KeyGen as MlDsaKeyGen, Signer as MlDsaSigner};
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair as RingKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};
    use serde_json::json;

    fn sign_eddsa_jws(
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

    fn sign_es384_jws(
        header: &serde_json::Value,
        payload: &serde_json::Value,
        kp: &EcdsaKeyPair,
        rng: &SystemRandom,
    ) -> String {
        let h = B64URL.encode(serde_json::to_vec(header).unwrap());
        let p = B64URL.encode(serde_json::to_vec(payload).unwrap());
        let input = format!("{h}.{p}");
        let sig = kp.sign(rng, input.as_bytes()).unwrap();
        let s = B64URL.encode(sig.as_ref());
        format!("{input}.{s}")
    }

    fn sign_mldsa87_jws(
        header: &serde_json::Value,
        payload: &serde_json::Value,
        sk: &ml_dsa_87::PrivateKey,
        seed: &[u8; 32],
    ) -> String {
        let h = B64URL.encode(serde_json::to_vec(header).unwrap());
        let p = B64URL.encode(serde_json::to_vec(payload).unwrap());
        let input = format!("{h}.{p}");
        let sig = sk.try_sign_with_seed(seed, input.as_bytes(), b"").unwrap();
        let s = B64URL.encode(sig);
        format!("{input}.{s}")
    }

    fn generate_test_nonce(tag: &str) -> String {
        #[cfg(not(miri))]
        {
            use ring::rand::SecureRandom;
            let _ = tag;
            let mut bytes = [0u8; 16];
            SystemRandom::new()
                .fill(&mut bytes)
                .expect("SystemRandom fill");
            hex::encode(bytes)
        }
        #[cfg(miri)]
        {
            format!("{tag}-{:?}", std::thread::current().id())
        }
    }

    fn sample_claims(now: DateTime<Utc>, nonce: &str) -> serde_json::Value {
        json!({
            "iss": "https://sso.corp.example",
            "aud": "titaniumos-ws",
            "sub": "alice",
            "iat": now.timestamp(),
            "nbf": now.timestamp() - 5,
            "exp": now.timestamp() + 300,
            "nonce": nonce,
            "groups": ["Staff", "SecOps"]
        })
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

        let test_state = generate_test_nonce("state");
        let test_nonce = generate_test_nonce("nonce");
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
    fn parses_typed_ec_p384_and_legacy_ed25519_jwks_and_rejects_weak_curves() {
        let p384_x = [0x11u8; 48];
        let p384_y = [0x22u8; 48];
        let ed_sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let jwks_json = json!({
            "keys": [
                {
                    "kty": "EC",
                    "crv": "P-384",
                    "alg": "ES384",
                    "use": "sig",
                    "kid": "ec-p384-1",
                    "x": B64URL.encode(p384_x),
                    "y": B64URL.encode(p384_y)
                },
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "alg": "EdDSA",
                    "kid": "ed-legacy-1",
                    "x": B64URL.encode(ed_sk.verifying_key().as_bytes())
                }
            ]
        })
        .to_string();

        let jwks = parse_jwks_json(&jwks_json).unwrap();
        assert_eq!(jwks.len(), 2);
        assert!(matches!(jwks[0].key, OidcJwkKey::EcP384(_)));
        assert!(matches!(jwks[1].key, OidcJwkKey::LegacyEd25519(_)));

        // Reject P-256, RSA, wrong coord length, enc use, and missing kid.
        assert!(OidcJwk::from_jwk_json(
            &json!({
                "kty": "EC",
                "crv": "P-256",
                "kid": "bad-p256",
                "x": B64URL.encode([1u8; 32]),
                "y": B64URL.encode([2u8; 32])
            })
            .to_string()
        )
        .is_err());
        assert!(OidcJwk::from_jwk_json(
            &json!({
                "kty": "EC",
                "crv": "P-384",
                "alg": "ES256",
                "kid": "bad-alg",
                "x": B64URL.encode(p384_x),
                "y": B64URL.encode(p384_y)
            })
            .to_string()
        )
        .is_err());
        assert!(OidcJwk::from_jwk_json(
            &json!({
                "kty": "RSA",
                "kid": "bad-rsa",
                "n": "AQAB",
                "e": "AQAB"
            })
            .to_string()
        )
        .is_err());
        assert!(OidcJwk::from_jwk_json(
            &json!({
                "kty": "EC",
                "crv": "P-384",
                "use": "enc",
                "kid": "bad-use",
                "x": B64URL.encode(p384_x),
                "y": B64URL.encode(p384_y)
            })
            .to_string()
        )
        .is_err());
        assert!(OidcJwk::from_jwk_json(
            &json!({
                "kty": "EC",
                "crv": "P-384",
                "x": B64URL.encode([0u8; 32]),
                "y": B64URL.encode(p384_y)
            })
            .to_string()
        )
        .is_err());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "ring C/asm FFI unsupported under Miri; verified natively"
    )]
    fn verifies_es384_id_token_and_rejects_bad_sig_wrong_curve_and_key_confusion() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_bytes: [u8; 97] = kp.public_key().as_ref().try_into().unwrap();

        let jwk_json = json!({
            "kty": "EC",
            "crv": "P-384",
            "alg": "ES384",
            "kid": "es384-1",
            "x": B64URL.encode(&pub_bytes[1..49]),
            "y": B64URL.encode(&pub_bytes[49..97])
        })
        .to_string();
        let es384_jwk = OidcJwk::from_jwk_json(&jwk_json).unwrap();
        let ed_sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let ed_jwk = OidcJwk::legacy_ed25519("ed-1", ed_sk.verifying_key()).unwrap();
        let jwks = vec![es384_jwk, ed_jwk];

        let now = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
        let hdr = json!({ "alg": "ES384", "kid": "es384-1" });
        let nonce = generate_test_nonce("es384");
        let claims = sample_claims(now, &nonce);
        let good_jwt = sign_es384_jws(&hdr, &claims, &kp, &rng);

        let parsed = verify_id_token_default(
            &good_jwt,
            &jwks,
            "https://sso.corp.example",
            "titaniumos-ws",
            &nonce,
            now,
        )
        .expect("valid ES384 ID token must verify by default");
        assert_eq!(parsed.sub, "alice");
        assert_eq!(parsed.groups, vec!["Staff", "SecOps"]);

        // Tampered signature byte must fail.
        let mut parts: Vec<&str> = good_jwt.split('.').collect();
        let mut raw_sig = B64URL.decode(parts[2]).unwrap();
        raw_sig[0] ^= 0x01;
        let bad_sig_b64 = B64URL.encode(&raw_sig);
        parts[2] = &bad_sig_b64;
        let bad_jwt = parts.join(".");
        assert!(matches!(
            verify_id_token_default(
                &bad_jwt,
                &jwks,
                "https://sso.corp.example",
                "titaniumos-ws",
                &nonce,
                now
            ),
            Err(OidcError::BadSignature)
        ));

        // Malformed 64-byte (P-256 sized) signature must fail.
        let mut jwt_parts = good_jwt.split('.');
        let short_sig_jwt = format!(
            "{}.{}.{}",
            jwt_parts.next().unwrap(),
            jwt_parts.next().unwrap(),
            B64URL.encode([0x11u8; 64])
        );
        assert!(matches!(
            verify_id_token_default(
                &short_sig_jwt,
                &jwks,
                "https://sso.corp.example",
                "titaniumos-ws",
                &nonce,
                now
            ),
            Err(OidcError::BadSignature)
        ));

        // Key-type confusion: ES384 header pointing to LegacyEd25519 kid must fail even with allow_legacy_eddsa=true.
        let confused_jwt = sign_es384_jws(
            &json!({ "alg": "ES384", "kid": "ed-1" }),
            &claims,
            &kp,
            &rng,
        );
        assert!(verify_id_token(
            &confused_jwt,
            &jwks,
            "https://sso.corp.example",
            "titaniumos-ws",
            &nonce,
            now,
            &OidcVerifyOptions {
                allow_legacy_eddsa: true
            }
        )
        .is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn verifies_mldsa87_id_token_and_rejects_tampering_and_key_confusion() {
        let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(&[0x42u8; 32]);
        let pk_bytes = pk.into_bytes();

        let akp_jwk_json = json!({
            "kty": "AKP",
            "alg": "ML-DSA-87",
            "use": "sig",
            "kid": "mldsa-akp-1",
            "pub": B64URL.encode(pk_bytes)
        })
        .to_string();
        let direct_jwk_json = json!({
            "kty": "ML-DSA-87",
            "kid": "mldsa-direct-1",
            "pub": B64URL.encode(pk_bytes)
        })
        .to_string();

        let akp_jwk = OidcJwk::from_jwk_json(&akp_jwk_json).unwrap();
        let direct_jwk = OidcJwk::from_jwk_json(&direct_jwk_json).unwrap();
        let p384_jwk = OidcJwk::ec_p384_xy("ec-1", &[0x11u8; 48], &[0x22u8; 48]).unwrap();
        let jwks = vec![akp_jwk, direct_jwk, p384_jwk];

        // Reject invalid AKP JWK forms.
        assert!(OidcJwk::from_jwk_json(
            &json!({ "kty": "AKP", "kid": "no-alg", "pub": B64URL.encode(pk_bytes) }).to_string()
        )
        .is_err());
        assert!(OidcJwk::from_jwk_json(
            &json!({ "kty": "AKP", "alg": "ML-DSA-65", "kid": "wrong-alg", "pub": B64URL.encode(pk_bytes) }).to_string()
        )
        .is_err());

        let now = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
        let nonce = generate_test_nonce("mldsa");
        let claims = sample_claims(now, &nonce);
        let jwt = sign_mldsa87_jws(
            &json!({ "alg": "ML-DSA-87", "kid": "mldsa-akp-1" }),
            &claims,
            &sk,
            &[0x55u8; 32],
        );
        let parsed = verify_id_token_default(
            &jwt,
            &jwks,
            "https://sso.corp.example",
            "titaniumos-ws",
            &nonce,
            now,
        )
        .expect("valid ML-DSA-87 ID token must verify by default");
        assert_eq!(parsed.sub, "alice");

        let direct_jwt = sign_mldsa87_jws(
            &json!({ "alg": "ML-DSA-87", "kid": "mldsa-direct-1" }),
            &claims,
            &sk,
            &[0x56u8; 32],
        );
        assert!(verify_id_token_default(
            &direct_jwt,
            &jwks,
            "https://sso.corp.example",
            "titaniumos-ws",
            &nonce,
            now,
        )
        .is_ok());

        // Tampered payload rejected.
        let mut tampered_claims = claims.clone();
        tampered_claims["sub"] = json!("mallory");
        let tampered_pay_b64 = B64URL.encode(serde_json::to_vec(&tampered_claims).unwrap());
        let parts: Vec<&str> = jwt.split('.').collect();
        let tampered_jwt = format!("{}.{}.{}", parts[0], tampered_pay_b64, parts[2]);
        assert!(matches!(
            verify_id_token_default(
                &tampered_jwt,
                &jwks,
                "https://sso.corp.example",
                "titaniumos-ws",
                &nonce,
                now
            ),
            Err(OidcError::BadSignature)
        ));

        // Flip signature byte rejected.
        let mut sig_bytes = B64URL.decode(parts[2]).unwrap();
        sig_bytes[10] ^= 0x80;
        let bad_sig_jwt = format!("{}.{}.{}", parts[0], parts[1], B64URL.encode(sig_bytes));
        assert!(matches!(
            verify_id_token_default(
                &bad_sig_jwt,
                &jwks,
                "https://sso.corp.example",
                "titaniumos-ws",
                &nonce,
                now
            ),
            Err(OidcError::BadSignature)
        ));

        // Key-type confusion: ML-DSA-87 header pointing to EcP384 kid rejected.
        let confused_jwt = sign_mldsa87_jws(
            &json!({ "alg": "ML-DSA-87", "kid": "ec-1" }),
            &claims,
            &sk,
            &[0x57u8; 32],
        );
        assert!(verify_id_token_default(
            &confused_jwt,
            &jwks,
            "https://sso.corp.example",
            "titaniumos-ws",
            &nonce,
            now,
        )
        .is_err());
    }

    #[test]
    fn rejects_legacy_eddsa_by_default_accepts_only_with_opt_in_and_rejects_weak_algs_and_claims() {
        let sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let jwk = OidcJwk::legacy_ed25519("k1", sk.verifying_key()).unwrap();
        let jwks = vec![jwk];
        let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let hdr = json!({ "alg": "EdDSA", "kid": "k1" });
        let nonce = generate_test_nonce("eddsa");
        let wrong_nonce = generate_test_nonce("wrong");
        let claims = sample_claims(now, &nonce);

        let ed_jwt = sign_eddsa_jws(&hdr, &claims, &sk);

        // Default entrypoint MUST reject EdDSA!
        assert!(matches!(
            verify_id_token_default(
                &ed_jwt,
                &jwks,
                "https://sso.corp.example",
                "titaniumos-ws",
                &nonce,
                now,
            ),
            Err(OidcError::UnsupportedAlgorithm(ref a)) if a == "EdDSA"
        ));
        assert!(matches!(
            verify_id_token(
                &ed_jwt,
                &jwks,
                "https://sso.corp.example",
                "titaniumos-ws",
                &nonce,
                now,
                &OidcVerifyOptions::default(),
            ),
            Err(OidcError::UnsupportedAlgorithm(ref a)) if a == "EdDSA"
        ));

        // Explicit opt-in accepts valid EdDSA.
        let legacy_opts = OidcVerifyOptions {
            allow_legacy_eddsa: true,
        };
        let parsed = verify_id_token(
            &ed_jwt,
            &jwks,
            "https://sso.corp.example",
            "titaniumos-ws",
            &nonce,
            now,
            &legacy_opts,
        )
        .unwrap();
        assert_eq!(parsed.groups, vec!["Staff", "SecOps"]);

        // Always reject alg: none, ES256, RS256, HS256 even when allow_legacy_eddsa is true.
        for weak_alg in ["none", "ES256", "RS256", "HS256"] {
            let bad_jwt = sign_eddsa_jws(&json!({ "alg": weak_alg, "kid": "k1" }), &claims, &sk);
            assert!(
                matches!(
                    verify_id_token(
                        &bad_jwt,
                        &jwks,
                        "https://sso.corp.example",
                        "titaniumos-ws",
                        &nonce,
                        now,
                        &legacy_opts,
                    ),
                    Err(OidcError::UnsupportedAlgorithm(ref a)) if a == weak_alg
                ),
                "expected UnsupportedAlgorithm for {weak_alg}"
            );
        }

        // Reject crit header parameter.
        let crit_jwt = sign_eddsa_jws(
            &json!({ "alg": "EdDSA", "kid": "k1", "crit": ["exp"] }),
            &claims,
            &sk,
        );
        assert!(matches!(
            verify_id_token(
                &crit_jwt,
                &jwks,
                "https://sso.corp.example",
                "titaniumos-ws",
                &nonce,
                now,
                &legacy_opts,
            ),
            Err(OidcError::InvalidToken(_))
        ));

        // Reject missing kid and unknown kid.
        let no_kid_jwt = sign_eddsa_jws(&json!({ "alg": "EdDSA" }), &claims, &sk);
        assert!(matches!(
            verify_id_token(
                &no_kid_jwt,
                &jwks,
                "https://sso.corp.example",
                "titaniumos-ws",
                &nonce,
                now,
                &legacy_opts,
            ),
            Err(OidcError::UnknownKeyId(_))
        ));
        let bad_kid_jwt =
            sign_eddsa_jws(&json!({ "alg": "EdDSA", "kid": "unknown" }), &claims, &sk);
        assert!(matches!(
            verify_id_token(
                &bad_kid_jwt,
                &jwks,
                "https://sso.corp.example",
                "titaniumos-ws",
                &nonce,
                now,
                &legacy_opts,
            ),
            Err(OidcError::UnknownKeyId(_))
        ));

        // Reject wrong issuer, wrong audience, multi-aud without azp, wrong nonce.
        assert!(verify_id_token(
            &ed_jwt,
            &jwks,
            "https://evil.corp.example",
            "titaniumos-ws",
            &nonce,
            now,
            &legacy_opts,
        )
        .is_err());
        assert!(verify_id_token(
            &ed_jwt,
            &jwks,
            "https://sso.corp.example",
            "other-client",
            &nonce,
            now,
            &legacy_opts,
        )
        .is_err());
        let mut multi_aud_claims = claims.clone();
        multi_aud_claims["aud"] = json!(["titaniumos-ws", "other-app"]);
        let multi_aud_jwt = sign_eddsa_jws(&hdr, &multi_aud_claims, &sk);
        assert!(verify_id_token(
            &multi_aud_jwt,
            &jwks,
            "https://sso.corp.example",
            "titaniumos-ws",
            &nonce,
            now,
            &legacy_opts,
        )
        .is_err());
        assert!(verify_id_token(
            &ed_jwt,
            &jwks,
            "https://sso.corp.example",
            "titaniumos-ws",
            &wrong_nonce,
            now,
            &legacy_opts,
        )
        .is_err());

        // Reject expired beyond 60s skew, future nbf beyond 60s skew, and future iat beyond 60s skew.
        assert!(verify_id_token(
            &ed_jwt,
            &jwks,
            "https://sso.corp.example",
            "titaniumos-ws",
            &nonce,
            now + chrono::Duration::seconds(360),
            &legacy_opts,
        )
        .is_err());
        assert!(verify_id_token(
            &ed_jwt,
            &jwks,
            "https://sso.corp.example",
            "titaniumos-ws",
            &nonce,
            now - chrono::Duration::seconds(66),
            &legacy_opts,
        )
        .is_err());
        let mut future_iat_claims = claims;
        future_iat_claims["iat"] = json!(now.timestamp() + 61);
        let future_iat_jwt = sign_eddsa_jws(&hdr, &future_iat_claims, &sk);
        assert!(verify_id_token(
            &future_iat_jwt,
            &jwks,
            "https://sso.corp.example",
            "titaniumos-ws",
            &nonce,
            now,
            &legacy_opts,
        )
        .is_err());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "ring C/asm FFI and sockets unsupported under Miri; verified natively"
    )]
    fn exchanges_authorization_code_over_pinned_tls13_loopback() {
        use crate::fetcher::{build_tls13_pinned_config, cert_sha256};
        use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
        use rustls::pki_types::PrivateKeyDer;
        use rustls::{ServerConfig, ServerConnection, StreamOwned};
        use std::io::{Read, Write};
        use std::net::{Shutdown, TcpListener};
        use std::thread;

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_bytes: [u8; 97] = kp.public_key().as_ref().try_into().unwrap();
        let jwk = OidcJwk::ec_p384("oidc-loopback-1", pub_bytes).unwrap();

        let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let hdr = json!({ "alg": "ES384", "kid": "oidc-loopback-1" });
        let nonce = generate_test_nonce("tls-loopback");
        let claims = sample_claims(now, &nonce);
        let issued_jwt = sign_es384_jws(&hdr, &claims, &kp, &rng);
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

        let provider = tls_crypto_provider();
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

        let parsed = verify_id_token_default(
            &token,
            &[jwk],
            "https://sso.corp.example",
            "titaniumos-ws",
            &nonce,
            now,
        )
        .expect("exchanged ES384 id_token must verify");
        assert_eq!(parsed.sub, "alice");
        assert_eq!(parsed.groups, vec!["Staff", "SecOps"]);
        handle.join().unwrap();
    }
}
