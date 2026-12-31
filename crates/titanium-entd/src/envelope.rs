//! Offline hybrid/pure PQC enterprise envelope verifier for TitaniumOS
//! (`titanium-enroll-v1`, `titanium-policy-v1`, and `titanium-action-v1`).
//!
//! Supports three signing profiles (`SigningProfile`):
//! - `hybrid_ed25519_mldsa87` (`ed25519+mldsa87`): legacy v1/v2 backward-compatible hybrid
//! - `hybrid_p384_mldsa87` (`ecdsa-p384+mldsa87`): CNSA-aligned `ECDSA P-384 + SHA-384 + ML-DSA-87`
//! - `pure_mldsa87` (`mldsa87`): post-2027 strict FIPS 204 `ML-DSA-87` only
//!
//! Wire format and canonical serialization match `offutt-core::enterprise`
//! byte-for-byte.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Verifier as MlDsaVerifier};
use ring::digest::{digest as ring_digest, SHA256 as RING_SHA256};
use ring::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_FIXED};
use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

pub const ENROLL_SCHEMA: &str = "titanium-enroll-v1";
pub const ENROLL_DOMAIN_PREFIX: &[u8] = b"titanium-enroll-v1:";
pub const ENROLL_MLDSA_CONTEXT: &[u8] = b"titanium-enroll-v1";
/// Maximum allowed TTL for enrollment bundles (90 days).
pub const MAX_ENROLL_TTL_SECS: i64 = 90 * 86_400;

pub const POLICY_SCHEMA: &str = "titanium-policy-v1";
pub const POLICY_DOMAIN_PREFIX: &[u8] = b"titanium-policy-v1:";
pub const POLICY_MLDSA_CONTEXT: &[u8] = b"titanium-policy-v1";
/// Maximum allowed TTL for policy bundles (30 days).
pub const MAX_POLICY_TTL_SECS: i64 = 30 * 86_400;

pub const ACTION_SCHEMA: &str = "titanium-action-v1";
pub const ACTION_DOMAIN_PREFIX: &[u8] = b"titanium-action-v1:";
pub const ACTION_MLDSA_CONTEXT: &[u8] = b"titanium-action-v1";
/// Maximum allowed TTL for bounded lifecycle actions (7 days).
pub const MAX_ACTION_TTL_SECS: i64 = 7 * 86_400;

/// Maximum permitted future skew for `issued_at` relative to `now` (5 minutes).
pub const MAX_CLOCK_SKEW_SECS: i64 = 300;
/// Maximum permitted `grace_seconds` for `REBOOT_SCHEDULED` (24 hours).
pub const MAX_REBOOT_GRACE_SECONDS: u32 = 86_400;
/// Maximum permitted raw JSON byte length for an enterprise envelope (1 MiB).
pub const MAX_ENVELOPE_JSON_BYTES: usize = 1024 * 1024;
/// Maximum permitted JSON nesting depth when parsing enterprise envelopes.
pub const MAX_JSON_DEPTH: usize = 32;

pub const CANONICAL_CHANNELS: [&str; 4] = ["stable", "beta", "alpha", "canary"];

/// Uncompressed SEC1 `P-384` public key length (`0x04 || X(48) || Y(48)`).
pub const P384_PUBKEY_SEC1_LEN: usize = 97;
/// Raw IEEE P1363 `ECDSA P-384` signature length (`r(48 BE) || s(48 BE)`).
pub const P384_SIG_LEN: usize = 96;

/// DER SubjectPublicKeyInfo prefix for NIST `P-384` (`secp384r1`) uncompressed keys.
const P384_SPKI_DER_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

const RESERVED_SIG_FIELDS: [&str; 7] = [
    "signing_profile",
    "key_id",
    "p384_key_id",
    "pqc_key_id",
    "signature_ed25519_b64",
    "signature_p384_b64",
    "signature_ml_dsa_87_b64",
];

/// Cryptographic signing/verification profile for Offutt catalogs, Omaha responses,
/// and `titanium-entd` enterprise envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SigningProfile {
    /// Backward-compatible v1/v2 hybrid `Ed25519 + FIPS 204 ML-DSA-87`.
    #[default]
    HybridEd25519MlDsa87,
    /// CNSA-aligned interim hybrid `ECDSA P-384 (SHA-384) + FIPS 204 ML-DSA-87`.
    HybridP384MlDsa87,
    /// Post-2027 strict pure PQC `FIPS 204 ML-DSA-87` only (zero classical signatures).
    PureMlDsa87,
}

impl SigningProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HybridEd25519MlDsa87 => "hybrid_ed25519_mldsa87",
            Self::HybridP384MlDsa87 => "hybrid_p384_mldsa87",
            Self::PureMlDsa87 => "pure_mldsa87",
        }
    }

    #[must_use]
    pub const fn omaha_header_value(self) -> &'static str {
        match self {
            Self::HybridEd25519MlDsa87 => "ed25519+mldsa87",
            Self::HybridP384MlDsa87 => "ecdsa-p384+mldsa87",
            Self::PureMlDsa87 => "mldsa87",
        }
    }
}

impl fmt::Display for SigningProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SigningProfile {
    type Err = EnvelopeError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s {
            "hybrid_ed25519_mldsa87" | "ed25519+mldsa87" => Ok(Self::HybridEd25519MlDsa87),
            "hybrid_p384_mldsa87" | "ecdsa-p384+mldsa87" => Ok(Self::HybridP384MlDsa87),
            "pure_mldsa87" | "mldsa87" => Ok(Self::PureMlDsa87),
            other => Err(EnvelopeError::InvalidEnvelope(format!(
                "unsupported signing_profile '{other}'"
            ))),
        }
    }
}

impl Serialize for SigningProfile {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SigningProfile {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(de::Error::custom)
    }
}

#[derive(Debug, Error)]
pub enum EnvelopeError {
    #[error("invalid enterprise envelope: {0}")]
    InvalidEnvelope(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("envelope expired at {expires_at} (now={now})")]
    Expired { expires_at: String, now: String },
    #[error("epoch regression: current={current}, candidate={candidate}")]
    EpochRegression { current: u64, candidate: u64 },
    #[error("action replay rejected: last_seq={last_seq}, candidate_seq={candidate_seq}")]
    ActionReplay { last_seq: u64, candidate_seq: u64 },
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, EnvelopeError>;

/// Strict RFC 3339 UTC whole-second timestamp serialization (`YYYY-MM-DDTHH:MM:SSZ`).
pub mod rfc3339_utc_secs {
    use chrono::{DateTime, SecondsFormat, Utc};
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(dt: &DateTime<Utc>, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let formatted = dt.to_rfc3339_opts(SecondsFormat::Secs, true);
        serializer.serialize_str(&formatted)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<DateTime<Utc>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        if !raw.ends_with('Z') {
            return Err(serde::de::Error::custom(
                "timestamp must be canonical RFC 3339 UTC ending in 'Z'",
            ));
        }
        let parsed = DateTime::parse_from_rfc3339(&raw).map_err(|e| {
            serde::de::Error::custom(format!("invalid RFC 3339 timestamp '{raw}': {e}"))
        })?;
        if parsed.timestamp_subsec_nanos() != 0 {
            return Err(serde::de::Error::custom(
                "timestamp must have whole-second precision (no fractional seconds)",
            ));
        }
        let utc = parsed.with_timezone(&Utc);
        let canonical = utc.to_rfc3339_opts(SecondsFormat::Secs, true);
        if raw != canonical {
            return Err(serde::de::Error::custom(format!(
                "timestamp '{raw}' is not in canonical RFC 3339 UTC form '{canonical}'"
            )));
        }
        Ok(utc)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BackendMode {
    CloudflareZt,
    SynologyTierA,
    SynologyTierB,
    WindowsAdTierA,
    WindowsAdTierB,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LdapsSchema {
    AdMemberof,
    Rfc2307Posix,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    Persistent,
    Ephemeral,
    ManagedGuest,
    KioskPwa,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryTier {
    None,
    HealthOnly,
    SecurityAudit,
    FullFleet,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DohMode {
    Secure,
    Automatic,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    None,
    Warp,
    Wireguard,
    Ikev2,
}

/// Strict 5-action allowlist (`ADR-ENT-006`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LifecycleAction {
    ForceOtaCheck,
    LockSession,
    RevokeAuthLease,
    RebootScheduled,
    RemoteWipe,
}

impl LifecycleAction {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ForceOtaCheck => "FORCE_OTA_CHECK",
            Self::LockSession => "LOCK_SESSION",
            Self::RevokeAuthLease => "REVOKE_AUTH_LEASE",
            Self::RebootScheduled => "REBOOT_SCHEDULED",
            Self::RemoteWipe => "REMOTE_WIPE",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollPayload {
    pub schema: String,
    pub org_id: String,
    pub org_display_name: String,
    pub backend_mode: BackendMode,
    #[serde(with = "rfc3339_utc_secs")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "rfc3339_utc_secs")]
    pub expires_at: DateTime<Utc>,
    pub epoch: u64,
    pub endpoints: EnrollEndpoints,
    pub trust_anchors: EnrollTrustAnchors,
    pub device_pin: DevicePinPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollEndpoints {
    pub policy_url: String,
    #[serde(default)]
    pub actions_url: Option<String>,
    #[serde(default)]
    pub offutt_mirror_url: Option<String>,
    #[serde(default)]
    pub oidc_issuer: Option<String>,
    #[serde(default)]
    pub oidc_client_id: Option<String>,
    #[serde(default)]
    pub ldaps_urls: Vec<String>,
    #[serde(default)]
    pub ldaps_schema: Option<LdapsSchema>,
    #[serde(default)]
    pub ldaps_base_dn: Option<String>,
    #[serde(default)]
    pub ad_nested_groups: bool,
    #[serde(default)]
    pub syslog_tls_host: Option<String>,
    #[serde(default)]
    pub telemetry_api_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollTrustAnchors {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_ed25519_pubkey_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_p384_pubkey_b64: Option<String>,
    pub org_mldsa87_pubkey_b64: String,
    pub org_tls_ca_pem_sha256: String,
    #[serde(default)]
    pub offutt_ed25519_pubkey_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offutt_p384_pubkey_b64: Option<String>,
    #[serde(default)]
    pub offutt_mldsa87_pubkey_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DevicePinPolicy {
    pub allow_re_enroll_same_org: bool,
    pub require_tpm_ek_attestation: bool,
    pub require_chaps_mtls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyPayload {
    pub schema: String,
    pub org_id: String,
    pub scope: String,
    pub policy_epoch: u64,
    #[serde(with = "rfc3339_utc_secs")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "rfc3339_utc_secs")]
    pub expires_at: DateTime<Utc>,
    pub auth: AuthPolicy,
    pub network_onc: NetworkOncPolicy,
    pub browser_policy: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub usbguard_allowlist_rules: Vec<String>,
    pub offutt: OffuttPolicy,
    pub telemetry: TelemetryPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KioskPwaConfig {
    pub kiosk_app_url: String,
    #[serde(default)]
    pub watchdog_timeout_seconds: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthPolicy {
    pub session_modes_allowed: Vec<SessionMode>,
    pub offline_lease_ttl_hours: u32,
    pub min_password_length: u8,
    pub allow_pin_unlock: bool,
    pub pin_min_length: u8,
    pub idle_lock_seconds: u32,
    #[serde(default)]
    pub kiosk_pwa: Option<KioskPwaConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Wifi8021xPolicy {
    pub ssid: String,
    pub eap: String,
    pub use_chaps_system_cert: bool,
    pub server_ca_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TunnelPolicy {
    pub mode: TunnelMode,
    #[serde(default)]
    pub warp_org: Option<String>,
    #[serde(default)]
    pub wireguard_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetworkOncPolicy {
    #[serde(default)]
    pub org_ca_pem_b64: Option<String>,
    pub doh_mode: DohMode,
    #[serde(default)]
    pub doh_templates: Option<String>,
    #[serde(default)]
    pub wifi_8021x: Option<Wifi8021xPolicy>,
    pub tunnel: TunnelPolicy,
    #[serde(default)]
    pub allowed_enterprise_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OffuttPolicy {
    #[serde(default)]
    pub mirror_url: Option<String>,
    pub channel: String,
    #[serde(default)]
    pub target_version_prefix: Option<String>,
    #[serde(default)]
    pub min_allowed_version: Option<String>,
    pub scatter_max_days: u32,
    #[serde(default)]
    pub maintenance_window_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TelemetryPolicy {
    pub tier: TelemetryTier,
    pub heartbeat_interval_seconds: u32,
    pub syslog_tls_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct ActionParams {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub grace_seconds: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActionPayload {
    pub schema: String,
    pub org_id: String,
    pub action_id: String,
    pub target_device_id: String,
    pub tpm_ek_sha256: String,
    pub action_seq: u64,
    pub action: LifecycleAction,
    #[serde(default)]
    pub params: ActionParams,
    #[serde(with = "rfc3339_utc_secs")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "rfc3339_utc_secs")]
    pub expires_at: DateTime<Utc>,
}

pub trait EnterprisePayload: Serialize + DeserializeOwned {
    const SCHEMA: &'static str;
    const DOMAIN_PREFIX: &'static [u8];
    const MLDSA_CONTEXT: &'static [u8];
    const MAX_TTL_SECS: i64;

    fn schema(&self) -> &str;
    fn org_id(&self) -> &str;
    fn issued_at(&self) -> DateTime<Utc>;
    fn expires_at(&self) -> DateTime<Utc>;
    fn validate_payload(&self) -> Result<()>;
    fn validate_for_profile(&self, _profile: SigningProfile) -> Result<()> {
        Ok(())
    }
}

impl EnterprisePayload for EnrollPayload {
    const SCHEMA: &'static str = ENROLL_SCHEMA;
    const DOMAIN_PREFIX: &'static [u8] = ENROLL_DOMAIN_PREFIX;
    const MLDSA_CONTEXT: &'static [u8] = ENROLL_MLDSA_CONTEXT;
    const MAX_TTL_SECS: i64 = MAX_ENROLL_TTL_SECS;

    fn schema(&self) -> &str {
        &self.schema
    }
    fn org_id(&self) -> &str {
        &self.org_id
    }
    fn issued_at(&self) -> DateTime<Utc> {
        self.issued_at
    }
    fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    fn validate_payload(&self) -> Result<()> {
        if self.schema != Self::SCHEMA {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "unexpected enrollment schema '{}' (expected '{}')",
                self.schema,
                Self::SCHEMA
            )));
        }
        validate_org_id(&self.org_id)?;
        validate_no_control_chars("org_display_name", &self.org_display_name, 256, true)?;
        if self.epoch == 0 {
            return Err(EnvelopeError::InvalidEnvelope(
                "enrollment epoch must be >= 1".into(),
            ));
        }
        validate_https_url("endpoints.policy_url", &self.endpoints.policy_url)?;
        if let Some(ref url) = self.endpoints.actions_url {
            validate_https_url("endpoints.actions_url", url)?;
        }
        if let Some(ref url) = self.endpoints.offutt_mirror_url {
            validate_https_url("endpoints.offutt_mirror_url", url)?;
        }
        if let Some(ref url) = self.endpoints.oidc_issuer {
            validate_https_url("endpoints.oidc_issuer", url)?;
        }
        if let Some(ref cid) = self.endpoints.oidc_client_id {
            validate_no_control_chars("endpoints.oidc_client_id", cid, 256, true)?;
        }
        for url in &self.endpoints.ldaps_urls {
            validate_ldaps_url("endpoints.ldaps_urls", url)?;
        }
        if let Some(ref dn) = self.endpoints.ldaps_base_dn {
            validate_no_control_chars("endpoints.ldaps_base_dn", dn, 512, true)?;
        }
        if let Some(ref host) = self.endpoints.syslog_tls_host {
            validate_host_port("endpoints.syslog_tls_host", host)?;
        }
        if let Some(ref url) = self.endpoints.telemetry_api_url {
            validate_https_url("endpoints.telemetry_api_url", url)?;
        }
        if let Some(ref ed_pk) = self.trust_anchors.org_ed25519_pubkey_b64 {
            decode_ed25519_pubkey_b64(ed_pk)?;
        }
        if let Some(ref p384_pk) = self.trust_anchors.org_p384_pubkey_b64 {
            decode_p384_pubkey_b64(p384_pk)?;
        }
        decode_mldsa87_pubkey_b64(&self.trust_anchors.org_mldsa87_pubkey_b64)?;
        validate_hex_exact(
            "trust_anchors.org_tls_ca_pem_sha256",
            &self.trust_anchors.org_tls_ca_pem_sha256,
            64,
        )?;
        let has_offutt_ed = self.trust_anchors.offutt_ed25519_pubkey_b64.is_some();
        let has_offutt_p384 = self.trust_anchors.offutt_p384_pubkey_b64.is_some();
        if let Some(ed_pk) = self.trust_anchors.offutt_ed25519_pubkey_b64.as_deref() {
            decode_ed25519_pubkey_b64(ed_pk)?;
        }
        if let Some(p384_pk) = self.trust_anchors.offutt_p384_pubkey_b64.as_deref() {
            decode_p384_pubkey_b64(p384_pk)?;
        }
        if let Some(ml_pk) = self.trust_anchors.offutt_mldsa87_pubkey_b64.as_deref() {
            decode_mldsa87_pubkey_b64(ml_pk)?;
        } else if has_offutt_ed || has_offutt_p384 {
            return Err(EnvelopeError::InvalidEnvelope(
                "trust_anchors must provide offutt_mldsa87_pubkey_b64 whenever an Offutt classical anchor is specified (hybrid downgrade rejected)".into(),
            ));
        }
        Ok(())
    }

    fn validate_for_profile(&self, profile: SigningProfile) -> Result<()> {
        match profile {
            SigningProfile::HybridEd25519MlDsa87 => {
                if self.trust_anchors.org_ed25519_pubkey_b64.is_none() {
                    return Err(EnvelopeError::InvalidEnvelope(
                        "trust_anchors.org_ed25519_pubkey_b64 is required for hybrid_ed25519_mldsa87"
                            .into(),
                    ));
                }
                if self.trust_anchors.offutt_mldsa87_pubkey_b64.is_some()
                    && self.trust_anchors.offutt_ed25519_pubkey_b64.is_none()
                {
                    return Err(EnvelopeError::InvalidEnvelope(
                        "trust_anchors.offutt_ed25519_pubkey_b64 and trust_anchors.offutt_mldsa87_pubkey_b64 must either both be present or both be null".into(),
                    ));
                }
            }
            SigningProfile::HybridP384MlDsa87 => {
                if self.trust_anchors.org_p384_pubkey_b64.is_none() {
                    return Err(EnvelopeError::InvalidEnvelope(
                        "trust_anchors.org_p384_pubkey_b64 is required for hybrid_p384_mldsa87"
                            .into(),
                    ));
                }
                if self.trust_anchors.org_ed25519_pubkey_b64.is_some()
                    || self.trust_anchors.offutt_ed25519_pubkey_b64.is_some()
                {
                    return Err(EnvelopeError::InvalidEnvelope(
                        "forbidden <384-bit Ed25519 trust anchor present in hybrid_p384_mldsa87"
                            .into(),
                    ));
                }
                if self.trust_anchors.offutt_mldsa87_pubkey_b64.is_some()
                    && self.trust_anchors.offutt_p384_pubkey_b64.is_none()
                {
                    return Err(EnvelopeError::InvalidEnvelope(
                        "trust_anchors.offutt_p384_pubkey_b64 is required when offutt_mldsa87_pubkey_b64 is set under hybrid_p384_mldsa87".into(),
                    ));
                }
            }
            SigningProfile::PureMlDsa87 => {
                if self.trust_anchors.org_ed25519_pubkey_b64.is_some()
                    || self.trust_anchors.offutt_ed25519_pubkey_b64.is_some()
                    || self.trust_anchors.org_p384_pubkey_b64.is_some()
                    || self.trust_anchors.offutt_p384_pubkey_b64.is_some()
                {
                    return Err(EnvelopeError::InvalidEnvelope(
                        "classical trust anchors are forbidden in pure_mldsa87 profile".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl EnterprisePayload for PolicyPayload {
    const SCHEMA: &'static str = POLICY_SCHEMA;
    const DOMAIN_PREFIX: &'static [u8] = POLICY_DOMAIN_PREFIX;
    const MLDSA_CONTEXT: &'static [u8] = POLICY_MLDSA_CONTEXT;
    const MAX_TTL_SECS: i64 = MAX_POLICY_TTL_SECS;

    fn schema(&self) -> &str {
        &self.schema
    }
    fn org_id(&self) -> &str {
        &self.org_id
    }
    fn issued_at(&self) -> DateTime<Utc> {
        self.issued_at
    }
    fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    fn validate_payload(&self) -> Result<()> {
        if self.schema != Self::SCHEMA {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "unexpected policy schema '{}' (expected '{}')",
                self.schema,
                Self::SCHEMA
            )));
        }
        validate_org_id(&self.org_id)?;
        validate_no_control_chars("scope", &self.scope, 256, true)?;
        if self.policy_epoch == 0 {
            return Err(EnvelopeError::InvalidEnvelope(
                "policy_epoch must be >= 1".into(),
            ));
        }
        if self.auth.session_modes_allowed.is_empty() {
            return Err(EnvelopeError::InvalidEnvelope(
                "auth.session_modes_allowed cannot be empty".into(),
            ));
        }
        if let Some(ref kiosk) = self.auth.kiosk_pwa {
            validate_https_url("auth.kiosk_pwa.kiosk_app_url", &kiosk.kiosk_app_url)?;
        }
        if let Some(ref ca_b64) = self.network_onc.org_ca_pem_b64 {
            if ca_b64.is_empty() || BASE64.decode(ca_b64).is_err() {
                return Err(EnvelopeError::InvalidEnvelope(
                    "network_onc.org_ca_pem_b64 must be valid non-empty base64".into(),
                ));
            }
        }
        if let Some(ref doh) = self.network_onc.doh_templates {
            validate_https_url("network_onc.doh_templates", doh)?;
        }
        if let Some(ref wifi) = self.network_onc.wifi_8021x {
            validate_no_control_chars("network_onc.wifi_8021x.ssid", &wifi.ssid, 64, true)?;
            validate_no_control_chars("network_onc.wifi_8021x.eap", &wifi.eap, 32, true)?;
            validate_hex_exact(
                "network_onc.wifi_8021x.server_ca_sha256",
                &wifi.server_ca_sha256,
                64,
            )?;
        }
        if let Some(ref url) = self.offutt.mirror_url {
            validate_https_url("offutt.mirror_url", url)?;
        }
        if !CANONICAL_CHANNELS.contains(&self.offutt.channel.as_str()) {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "offutt.channel '{}' is not a canonical channel ({CANONICAL_CHANNELS:?})",
                self.offutt.channel
            )));
        }
        if let Some(ref min_ver) = self.offutt.min_allowed_version {
            validate_release_version(min_ver)?;
        }
        for rule in &self.usbguard_allowlist_rules {
            validate_no_control_chars("usbguard_allowlist_rules", rule, 512, true)?;
        }
        Ok(())
    }
}

impl EnterprisePayload for ActionPayload {
    const SCHEMA: &'static str = ACTION_SCHEMA;
    const DOMAIN_PREFIX: &'static [u8] = ACTION_DOMAIN_PREFIX;
    const MLDSA_CONTEXT: &'static [u8] = ACTION_MLDSA_CONTEXT;
    const MAX_TTL_SECS: i64 = MAX_ACTION_TTL_SECS;

    fn schema(&self) -> &str {
        &self.schema
    }
    fn org_id(&self) -> &str {
        &self.org_id
    }
    fn issued_at(&self) -> DateTime<Utc> {
        self.issued_at
    }
    fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    fn validate_payload(&self) -> Result<()> {
        if self.schema != Self::SCHEMA {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "unexpected action schema '{}' (expected '{}')",
                self.schema,
                Self::SCHEMA
            )));
        }
        validate_org_id(&self.org_id)?;
        validate_safe_id("action_id", &self.action_id)?;
        validate_safe_id("target_device_id", &self.target_device_id)?;
        validate_hex_exact("tpm_ek_sha256", &self.tpm_ek_sha256, 64)?;
        if self.action_seq == 0 {
            return Err(EnvelopeError::InvalidEnvelope(
                "action_seq must be >= 1".into(),
            ));
        }
        if let Some(ref reason) = self.params.reason {
            validate_no_control_chars("params.reason", reason, 256, false)?;
        }
        if let Some(grace) = self.params.grace_seconds {
            if grace > MAX_REBOOT_GRACE_SECONDS {
                return Err(EnvelopeError::InvalidEnvelope(format!(
                    "params.grace_seconds {grace} exceeds maximum {MAX_REBOOT_GRACE_SECONDS}"
                )));
            }
        }
        Ok(())
    }
}

/// Flat signed enterprise envelope supporting `hybrid_ed25519_mldsa87`,
/// `hybrid_p384_mldsa87`, and `pure_mldsa87`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEnvelope<T> {
    pub payload: T,
    pub signing_profile: Option<SigningProfile>,
    pub key_id: Option<String>,
    pub p384_key_id: Option<String>,
    pub pqc_key_id: String,
    pub signature_ed25519_b64: Option<String>,
    pub signature_p384_b64: Option<String>,
    pub signature_ml_dsa_87_b64: String,
}

pub type SignedEnrollEnvelope = SignedEnvelope<EnrollPayload>;
pub type SignedPolicyEnvelope = SignedEnvelope<PolicyPayload>;
pub type SignedActionEnvelope = SignedEnvelope<ActionPayload>;

impl<T: Serialize> Serialize for SignedEnvelope<T> {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let payload_val = serde_json::to_value(&self.payload).map_err(serde::ser::Error::custom)?;
        let payload_obj = payload_val.as_object().ok_or_else(|| {
            serde::ser::Error::custom("enterprise envelope payload must be a JSON object")
        })?;
        for reserved in RESERVED_SIG_FIELDS {
            if payload_obj.contains_key(reserved) {
                return Err(serde::ser::Error::custom(format!(
                    "enterprise payload contains reserved signature field '{reserved}'"
                )));
            }
        }
        let extra_fields = 2
            + usize::from(self.signing_profile.is_some())
            + usize::from(self.key_id.is_some())
            + usize::from(self.p384_key_id.is_some())
            + usize::from(self.signature_ed25519_b64.is_some())
            + usize::from(self.signature_p384_b64.is_some());
        let mut map = serializer.serialize_map(Some(payload_obj.len() + extra_fields))?;
        for (k, v) in payload_obj {
            map.serialize_entry(k, v)?;
        }
        if let Some(profile) = self.signing_profile {
            map.serialize_entry("signing_profile", &profile)?;
        }
        if let Some(ref kid) = self.key_id {
            map.serialize_entry("key_id", kid)?;
        }
        if let Some(ref p384_kid) = self.p384_key_id {
            map.serialize_entry("p384_key_id", p384_kid)?;
        }
        map.serialize_entry("pqc_key_id", &self.pqc_key_id)?;
        if let Some(ref ed_sig) = self.signature_ed25519_b64 {
            map.serialize_entry("signature_ed25519_b64", ed_sig)?;
        }
        if let Some(ref p384_sig) = self.signature_p384_b64 {
            map.serialize_entry("signature_p384_b64", p384_sig)?;
        }
        map.serialize_entry("signature_ml_dsa_87_b64", &self.signature_ml_dsa_87_b64)?;
        map.end()
    }
}

/// JSON value deserializer that strictly rejects duplicate object keys at any nesting depth
/// and enforces `MAX_JSON_DEPTH` to prevent stack exhaustion from hostile payloads.
pub(crate) struct NoDupJsonValue(pub(crate) serde_json::Value);

fn parse_no_dup_value<'de, D>(
    deserializer: D,
    depth: usize,
) -> std::result::Result<serde_json::Value, D::Error>
where
    D: Deserializer<'de>,
{
    if depth > MAX_JSON_DEPTH {
        return Err(de::Error::custom(format!(
            "JSON nesting depth exceeds maximum {MAX_JSON_DEPTH}"
        )));
    }

    struct DepthVisitor(usize);

    impl<'de> Visitor<'de> for DepthVisitor {
        type Value = serde_json::Value;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any valid JSON value without duplicate object keys")
        }

        fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::Bool(v))
        }
        fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::Number(v.into()))
        }
        fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::Number(v.into()))
        }
        fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
            serde_json::Number::from_f64(v)
                .map(serde_json::Value::Number)
                .ok_or_else(|| de::Error::custom("non-finite JSON number"))
        }
        fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::String(v.to_owned()))
        }
        fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::String(v))
        }
        fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::Null)
        }
        fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::Null)
        }
        fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let next_depth = self.0 + 1;
            if next_depth > MAX_JSON_DEPTH {
                return Err(de::Error::custom(format!(
                    "JSON nesting depth exceeds maximum {MAX_JSON_DEPTH}"
                )));
            }
            let mut vec = Vec::new();
            while let Some(elem) = seq.next_element_seed(DepthSeed(next_depth))? {
                vec.push(elem);
            }
            Ok(serde_json::Value::Array(vec))
        }
        fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let next_depth = self.0 + 1;
            if next_depth > MAX_JSON_DEPTH {
                return Err(de::Error::custom(format!(
                    "JSON nesting depth exceeds maximum {MAX_JSON_DEPTH}"
                )));
            }
            let mut out = serde_json::Map::new();
            while let Some((k, v)) =
                map.next_entry_seed(std::marker::PhantomData::<String>, DepthSeed(next_depth))?
            {
                if out.contains_key(&k) {
                    return Err(de::Error::custom(format!(
                        "duplicate JSON object key '{k}'"
                    )));
                }
                out.insert(k, v);
            }
            Ok(serde_json::Value::Object(out))
        }
    }

    deserializer.deserialize_any(DepthVisitor(depth))
}

struct DepthSeed(usize);

impl<'de> de::DeserializeSeed<'de> for DepthSeed {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        parse_no_dup_value(deserializer, self.0)
    }
}

impl<'de> Deserialize<'de> for NoDupJsonValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        parse_no_dup_value(deserializer, 1).map(NoDupJsonValue)
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for SignedEnvelope<T> {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EnvelopeVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: DeserializeOwned> Visitor<'de> for EnvelopeVisitor<T> {
            type Value = SignedEnvelope<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a flat signed enterprise envelope JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut seen = BTreeSet::new();
                let mut signing_profile: Option<SigningProfile> = None;
                let mut key_id: Option<String> = None;
                let mut p384_key_id: Option<String> = None;
                let mut pqc_key_id: Option<String> = None;
                let mut signature_ed25519_b64: Option<String> = None;
                let mut signature_p384_b64: Option<String> = None;
                let mut signature_ml_dsa_87_b64: Option<String> = None;
                let mut payload_map = serde_json::Map::new();

                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!("duplicate JSON field '{key}'")));
                    }
                    match key.as_str() {
                        "signing_profile" => {
                            signing_profile = map.next_value::<Option<SigningProfile>>()?
                        }
                        "key_id" => key_id = map.next_value::<Option<String>>()?,
                        "p384_key_id" => p384_key_id = map.next_value::<Option<String>>()?,
                        "pqc_key_id" => pqc_key_id = Some(map.next_value::<String>()?),
                        "signature_ed25519_b64" => {
                            signature_ed25519_b64 = map.next_value::<Option<String>>()?
                        }
                        "signature_p384_b64" => {
                            signature_p384_b64 = map.next_value::<Option<String>>()?
                        }
                        "signature_ml_dsa_87_b64" => {
                            signature_ml_dsa_87_b64 = Some(map.next_value::<String>()?)
                        }
                        _ => {
                            let val = map.next_value::<NoDupJsonValue>()?;
                            payload_map.insert(key, val.0);
                        }
                    }
                }

                let pqc_key_id =
                    pqc_key_id.ok_or_else(|| de::Error::missing_field("pqc_key_id"))?;
                let signature_ml_dsa_87_b64 = signature_ml_dsa_87_b64
                    .ok_or_else(|| de::Error::missing_field("signature_ml_dsa_87_b64"))?;

                let payload: T = serde_json::from_value(serde_json::Value::Object(payload_map))
                    .map_err(de::Error::custom)?;

                Ok(SignedEnvelope {
                    payload,
                    signing_profile,
                    key_id,
                    p384_key_id,
                    pqc_key_id,
                    signature_ed25519_b64,
                    signature_p384_b64,
                    signature_ml_dsa_87_b64,
                })
            }
        }

        deserializer.deserialize_map(EnvelopeVisitor(std::marker::PhantomData))
    }
}

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub now: DateTime<Utc>,
    pub allow_expired: bool,
    pub expected_org_id: Option<String>,
    pub min_epoch: Option<u64>,
    pub last_action_seq: Option<u64>,
    pub expected_device_id: Option<String>,
    pub expected_tpm_ek_sha256: Option<String>,
    pub required_profile: Option<SigningProfile>,
}

impl VerifyOptions {
    #[must_use]
    pub fn at(now: DateTime<Utc>) -> Self {
        Self {
            now,
            allow_expired: false,
            expected_org_id: None,
            min_epoch: None,
            last_action_seq: None,
            expected_device_id: None,
            expected_tpm_ek_sha256: None,
            required_profile: None,
        }
    }
}

/// Organization verifying keys supplied to profile-aware envelope verification.
#[derive(Clone, Copy)]
pub struct OrgVerifyingKeys<'a> {
    pub ed25519: Option<&'a VerifyingKey>,
    pub p384_sec1: Option<&'a [u8; P384_PUBKEY_SEC1_LEN]>,
    pub mldsa87: &'a ml_dsa_87::PublicKey,
}

impl fmt::Debug for OrgVerifyingKeys<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrgVerifyingKeys")
            .field("ed25519", &self.ed25519.map(ed25519_key_id))
            .field("p384_sec1", &self.p384_sec1.map(p384_key_id))
            .field("mldsa87", &mldsa87_key_id(self.mldsa87))
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnySignedEnvelope {
    Enroll(SignedEnrollEnvelope),
    Policy(SignedPolicyEnvelope),
    Action(SignedActionEnvelope),
}

/// Computes `key_id` as the first 8 bytes of `SHA-256(raw_ed25519_pk)` in lowercase hex.
#[must_use]
pub fn ed25519_key_id(verifying_key: &VerifyingKey) -> String {
    let digest = Sha256::digest(verifying_key.as_bytes());
    hex::encode(&digest[..8])
}

/// Computes `p384_key_id` as the first 8 bytes of `SHA-256(sec1_97B)` in lowercase hex.
#[must_use]
pub fn p384_key_id(sec1_pubkey: &[u8; P384_PUBKEY_SEC1_LEN]) -> String {
    let digest = ring_digest(&RING_SHA256, sec1_pubkey);
    hex::encode(&digest.as_ref()[..8])
}

/// Computes `pqc_key_id` as the first 8 bytes of `SHA-256(raw_mldsa87_pk)` in lowercase hex.
#[must_use]
pub fn mldsa87_key_id(public_key: &ml_dsa_87::PublicKey) -> String {
    let digest = Sha256::digest(public_key.clone().into_bytes());
    hex::encode(&digest[..8])
}

/// Decodes a raw 32-byte Ed25519 public key from standard Base64.
pub fn decode_ed25519_pubkey_b64(b64: &str) -> Result<VerifyingKey> {
    let raw = BASE64
        .decode(b64)
        .map_err(|e| EnvelopeError::InvalidEnvelope(format!("invalid Ed25519 pubkey b64: {e}")))?;
    let arr: [u8; 32] = raw.try_into().map_err(|_| {
        EnvelopeError::InvalidEnvelope("Ed25519 pubkey must decode to exactly 32 raw bytes".into())
    })?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| EnvelopeError::InvalidEnvelope(format!("invalid Ed25519 public key: {e}")))
}

/// Decodes a 97-byte uncompressed SEC1 `P-384` public key (`0x04 || X(48) || Y(48)`) from standard Base64.
pub fn decode_p384_pubkey_b64(b64: &str) -> Result<[u8; P384_PUBKEY_SEC1_LEN]> {
    let raw = BASE64
        .decode(b64)
        .map_err(|e| EnvelopeError::InvalidEnvelope(format!("invalid P-384 pubkey b64: {e}")))?;
    let arr: [u8; P384_PUBKEY_SEC1_LEN] = raw.try_into().map_err(|_| {
        EnvelopeError::InvalidEnvelope(format!(
            "P-384 pubkey must decode to exactly {P384_PUBKEY_SEC1_LEN} raw SEC1 bytes"
        ))
    })?;
    if arr[0] != 0x04 || arr[1..].iter().all(|&b| b == 0) {
        return Err(EnvelopeError::InvalidEnvelope(
            "P-384 pubkey must be a non-zero 97-byte uncompressed SEC1 point".into(),
        ));
    }
    Ok(arr)
}

/// Decodes a `P-384` public key from either SPKI PEM (`-----BEGIN PUBLIC KEY-----`)
/// or raw 97-byte uncompressed SEC1 Base64.
pub fn decode_p384_pubkey_str(text: &str) -> Result<[u8; P384_PUBKEY_SEC1_LEN]> {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("-----BEGIN PUBLIC KEY-----") {
        let Some((body, _)) = rest.split_once("-----END PUBLIC KEY-----") else {
            return Err(EnvelopeError::InvalidEnvelope(
                "truncated P-384 SPKI PEM public key".into(),
            ));
        };
        let clean: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let der = BASE64.decode(&clean).map_err(|e| {
            EnvelopeError::InvalidEnvelope(format!("invalid P-384 SPKI PEM base64: {e}"))
        })?;
        if der.len() != P384_SPKI_DER_PREFIX.len() + P384_PUBKEY_SEC1_LEN
            || !der.starts_with(&P384_SPKI_DER_PREFIX)
        {
            return Err(EnvelopeError::InvalidEnvelope(
                "P-384 SPKI PEM must be an uncompressed secp384r1 SubjectPublicKeyInfo".into(),
            ));
        }
        let mut arr = [0u8; P384_PUBKEY_SEC1_LEN];
        arr.copy_from_slice(&der[P384_SPKI_DER_PREFIX.len()..]);
        if arr[0] != 0x04 || arr[1..].iter().all(|&b| b == 0) {
            return Err(EnvelopeError::InvalidEnvelope(
                "P-384 SPKI PEM contains invalid uncompressed SEC1 point".into(),
            ));
        }
        Ok(arr)
    } else {
        decode_p384_pubkey_b64(trimmed)
    }
}

/// Decodes a raw 2592-byte FIPS 204 ML-DSA-87 public key from standard Base64.
pub fn decode_mldsa87_pubkey_b64(b64: &str) -> Result<ml_dsa_87::PublicKey> {
    let raw = BASE64.decode(b64).map_err(|e| {
        EnvelopeError::InvalidEnvelope(format!("invalid ML-DSA-87 pubkey b64: {e}"))
    })?;
    let arr: [u8; ml_dsa_87::PK_LEN] = raw.try_into().map_err(|_| {
        EnvelopeError::InvalidEnvelope(format!(
            "ML-DSA-87 pubkey must decode to exactly {} raw bytes",
            ml_dsa_87::PK_LEN
        ))
    })?;
    ml_dsa_87::PublicKey::try_from_bytes(arr)
        .map_err(|e| EnvelopeError::InvalidEnvelope(format!("invalid ML-DSA-87 public key: {e}")))
}

/// Serializes any enterprise payload into deterministic compact canonical JSON bytes
/// with object keys recursively sorted in UTF-8 byte order.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let val = serde_json::to_value(value)?;
    let mut out = Vec::with_capacity(512);
    write_canonical_value(&mut out, &val)?;
    Ok(out)
}

fn write_canonical_value(out: &mut Vec<u8>, value: &serde_json::Value) -> Result<()> {
    match value {
        serde_json::Value::Null => out.extend_from_slice(b"null"),
        serde_json::Value::Bool(true) => out.extend_from_slice(b"true"),
        serde_json::Value::Bool(false) => out.extend_from_slice(b"false"),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else if let Some(i) = n.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else {
                return Err(EnvelopeError::InvalidEnvelope(
                    "floating-point numbers are not permitted in canonical enterprise envelopes"
                        .into(),
                ));
            }
        }
        serde_json::Value::String(s) => {
            serde_json::to_writer(&mut *out, s)?;
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_value(out, item)?;
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push(b'{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k)?;
                out.push(b':');
                write_canonical_value(out, v)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Computes `T::DOMAIN_PREFIX || canonical_json_bytes(payload)`.
pub fn envelope_signing_message<T: EnterprisePayload>(payload: &T) -> Result<Vec<u8>> {
    let canonical = canonical_json_bytes(payload)?;
    let mut msg = Vec::with_capacity(T::DOMAIN_PREFIX.len() + canonical.len());
    msg.extend_from_slice(T::DOMAIN_PREFIX);
    msg.extend_from_slice(&canonical);
    Ok(msg)
}

fn verify_ed25519_b64(
    verifying_key: &VerifyingKey,
    data: &[u8],
    signature_b64: &str,
) -> Result<()> {
    let raw = BASE64
        .decode(signature_b64)
        .map_err(|e| EnvelopeError::InvalidSignature(format!("invalid Ed25519 base64: {e}")))?;
    let sig = Ed25519Signature::from_slice(&raw)
        .map_err(|e| EnvelopeError::InvalidSignature(format!("invalid Ed25519 sig bytes: {e}")))?;
    verifying_key
        .verify_strict(data, &sig)
        .map_err(|e| EnvelopeError::InvalidSignature(format!("Ed25519 verify failed: {e}")))
}

fn verify_p384_b64(
    sec1_pubkey: &[u8; P384_PUBKEY_SEC1_LEN],
    data: &[u8],
    signature_b64: &str,
) -> Result<()> {
    let raw = BASE64
        .decode(signature_b64)
        .map_err(|e| EnvelopeError::InvalidSignature(format!("invalid P-384 base64: {e}")))?;
    if raw.len() != P384_SIG_LEN {
        return Err(EnvelopeError::InvalidSignature(format!(
            "invalid P-384 sig length (expected {P384_SIG_LEN} raw IEEE P1363 bytes)"
        )));
    }
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, sec1_pubkey)
        .verify(data, &raw)
        .map_err(|_| EnvelopeError::InvalidSignature("ECDSA P-384 verify failed".into()))
}

fn verify_mldsa87_b64(
    public_key: &ml_dsa_87::PublicKey,
    data: &[u8],
    context: &[u8],
    signature_b64: &str,
) -> Result<()> {
    let raw = BASE64
        .decode(signature_b64)
        .map_err(|e| EnvelopeError::InvalidSignature(format!("invalid ML-DSA-87 base64: {e}")))?;
    let sig: [u8; ml_dsa_87::SIG_LEN] = raw.try_into().map_err(|_| {
        EnvelopeError::InvalidSignature(format!(
            "invalid ML-DSA-87 sig length (expected {} bytes)",
            ml_dsa_87::SIG_LEN
        ))
    })?;
    if !public_key.verify(data, &sig, context) {
        return Err(EnvelopeError::InvalidSignature(
            "ML-DSA-87 verify failed".into(),
        ));
    }
    Ok(())
}

/// Verifies key IDs, profile-mandated signature(s), schema invariants,
/// and anti-freeze timestamp bounds on a signed enterprise envelope.
pub fn verify_envelope_with_keys<'a, T: EnterprisePayload>(
    envelope: &'a SignedEnvelope<T>,
    keys: &OrgVerifyingKeys<'_>,
    opts: &VerifyOptions,
) -> Result<&'a T> {
    let profile = envelope.signing_profile.unwrap_or_default();
    if let Some(required) = opts.required_profile {
        if profile != required {
            return Err(EnvelopeError::InvalidSignature(format!(
                "envelope signing_profile '{}' does not match required '{}'",
                profile.as_str(),
                required.as_str()
            )));
        }
    }

    validate_hex_exact("pqc_key_id", &envelope.pqc_key_id, 16)?;
    let expected_pqc_key_id = mldsa87_key_id(keys.mldsa87);
    let pqc_key_matches: bool = envelope
        .pqc_key_id
        .as_bytes()
        .ct_eq(expected_pqc_key_id.as_bytes())
        .into();
    if !pqc_key_matches {
        return Err(EnvelopeError::InvalidSignature(format!(
            "envelope pqc_key_id '{}' does not match ML-DSA-87 verifying key '{expected_pqc_key_id}'",
            envelope.pqc_key_id
        )));
    }
    if envelope.signature_ml_dsa_87_b64.is_empty()
        || envelope.signature_ml_dsa_87_b64.trim() != envelope.signature_ml_dsa_87_b64
    {
        return Err(EnvelopeError::InvalidSignature(
            "missing or non-canonical ML-DSA-87 signature".into(),
        ));
    }

    match profile {
        SigningProfile::HybridEd25519MlDsa87 => {
            if envelope.p384_key_id.is_some() || envelope.signature_p384_b64.is_some() {
                return Err(EnvelopeError::InvalidSignature(
                    "hybrid_ed25519_mldsa87 envelope must not carry P-384 signature fields".into(),
                ));
            }
            let ed_vk = keys.ed25519.ok_or_else(|| {
                EnvelopeError::InvalidSignature(
                    "missing Ed25519 verifying key for hybrid_ed25519_mldsa87 profile".into(),
                )
            })?;
            let key_id = envelope
                .key_id
                .as_deref()
                .ok_or_else(|| EnvelopeError::InvalidSignature("missing Ed25519 key_id".into()))?;
            validate_hex_exact("key_id", key_id, 16)?;
            let expected_key_id = ed25519_key_id(ed_vk);
            let key_matches: bool = key_id.as_bytes().ct_eq(expected_key_id.as_bytes()).into();
            if !key_matches {
                return Err(EnvelopeError::InvalidSignature(format!(
                    "envelope key_id '{key_id}' does not match Ed25519 verifying key '{expected_key_id}'"
                )));
            }
            let sig_ed = envelope.signature_ed25519_b64.as_deref().ok_or_else(|| {
                EnvelopeError::InvalidSignature("missing Ed25519 signature".into())
            })?;
            if sig_ed.is_empty() || sig_ed.trim() != sig_ed {
                return Err(EnvelopeError::InvalidSignature(
                    "missing or non-canonical Ed25519 signature".into(),
                ));
            }
        }
        SigningProfile::HybridP384MlDsa87 => {
            if envelope.key_id.is_some() || envelope.signature_ed25519_b64.is_some() {
                return Err(EnvelopeError::InvalidSignature(
                    "hybrid_p384_mldsa87 envelope must not carry Ed25519 signature fields".into(),
                ));
            }
            let p384_pk = keys.p384_sec1.ok_or_else(|| {
                EnvelopeError::InvalidSignature(
                    "missing P-384 verifying key for hybrid_p384_mldsa87 profile".into(),
                )
            })?;
            let p384_kid = envelope
                .p384_key_id
                .as_deref()
                .ok_or_else(|| EnvelopeError::InvalidSignature("missing p384_key_id".into()))?;
            validate_hex_exact("p384_key_id", p384_kid, 16)?;
            let expected_p384_kid = p384_key_id(p384_pk);
            let key_matches: bool = p384_kid
                .as_bytes()
                .ct_eq(expected_p384_kid.as_bytes())
                .into();
            if !key_matches {
                return Err(EnvelopeError::InvalidSignature(format!(
                    "envelope p384_key_id '{p384_kid}' does not match P-384 verifying key '{expected_p384_kid}'"
                )));
            }
            let sig_p384 = envelope
                .signature_p384_b64
                .as_deref()
                .ok_or_else(|| EnvelopeError::InvalidSignature("missing P-384 signature".into()))?;
            if sig_p384.is_empty() || sig_p384.trim() != sig_p384 {
                return Err(EnvelopeError::InvalidSignature(
                    "missing or non-canonical P-384 signature".into(),
                ));
            }
        }
        SigningProfile::PureMlDsa87 => {
            if envelope.key_id.is_some()
                || envelope.signature_ed25519_b64.is_some()
                || envelope.p384_key_id.is_some()
                || envelope.signature_p384_b64.is_some()
            {
                return Err(EnvelopeError::InvalidSignature(
                    "pure_mldsa87 profile prohibits classical key_id or signature fields".into(),
                ));
            }
        }
    }

    envelope.payload.validate_payload()?;
    envelope.payload.validate_for_profile(profile)?;

    let signing_msg = envelope_signing_message(&envelope.payload)?;
    match profile {
        SigningProfile::HybridEd25519MlDsa87 => {
            let ed_vk = keys.ed25519.ok_or_else(|| {
                EnvelopeError::InvalidSignature("missing Ed25519 verifying key".into())
            })?;
            let sig_ed = envelope.signature_ed25519_b64.as_deref().ok_or_else(|| {
                EnvelopeError::InvalidSignature("missing Ed25519 signature".into())
            })?;
            verify_ed25519_b64(ed_vk, &signing_msg, sig_ed)?;
        }
        SigningProfile::HybridP384MlDsa87 => {
            let p384_pk = keys.p384_sec1.ok_or_else(|| {
                EnvelopeError::InvalidSignature("missing P-384 verifying key".into())
            })?;
            let sig_p384 = envelope
                .signature_p384_b64
                .as_deref()
                .ok_or_else(|| EnvelopeError::InvalidSignature("missing P-384 signature".into()))?;
            verify_p384_b64(p384_pk, &signing_msg, sig_p384)?;
        }
        SigningProfile::PureMlDsa87 => {}
    }
    verify_mldsa87_b64(
        keys.mldsa87,
        &signing_msg,
        T::MLDSA_CONTEXT,
        &envelope.signature_ml_dsa_87_b64,
    )?;

    validate_time_bounds(
        envelope.payload.issued_at(),
        envelope.payload.expires_at(),
        T::MAX_TTL_SECS,
        opts.now,
        opts.allow_expired,
    )?;

    if let Some(ref expected_org) = opts.expected_org_id {
        if envelope.payload.org_id() != expected_org {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "envelope org_id '{}' does not match expected '{expected_org}'",
                envelope.payload.org_id()
            )));
        }
    }

    Ok(&envelope.payload)
}

/// Verifies key IDs, BOTH Ed25519 and FIPS 204 ML-DSA-87 signatures, schema invariants,
/// and anti-freeze timestamp bounds on a signed enterprise envelope.
pub fn verify_envelope<'a, T: EnterprisePayload>(
    envelope: &'a SignedEnvelope<T>,
    ed_verifying_key: &VerifyingKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
    opts: &VerifyOptions,
) -> Result<&'a T> {
    let keys = OrgVerifyingKeys {
        ed25519: Some(ed_verifying_key),
        p384_sec1: None,
        mldsa87: mldsa_verifying_key,
    };
    verify_envelope_with_keys(envelope, &keys, opts)
}

fn enforce_min_epoch(min_epoch: Option<u64>, candidate: u64) -> Result<()> {
    if let Some(current) = min_epoch {
        if candidate < current {
            return Err(EnvelopeError::EpochRegression { current, candidate });
        }
    }
    Ok(())
}

fn enforce_action_seq_monotonic(last_action_seq: Option<u64>, candidate_seq: u64) -> Result<()> {
    if let Some(last_seq) = last_action_seq {
        if candidate_seq <= last_seq {
            return Err(EnvelopeError::ActionReplay {
                last_seq,
                candidate_seq,
            });
        }
    }
    Ok(())
}

pub fn verify_enroll_envelope_with_keys<'a>(
    envelope: &'a SignedEnrollEnvelope,
    keys: &OrgVerifyingKeys<'_>,
    opts: &VerifyOptions,
) -> Result<&'a EnrollPayload> {
    let payload = verify_envelope_with_keys(envelope, keys, opts)?;
    enforce_min_epoch(opts.min_epoch, payload.epoch)?;
    Ok(payload)
}

pub fn verify_enroll_envelope<'a>(
    envelope: &'a SignedEnrollEnvelope,
    ed_verifying_key: &VerifyingKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
    opts: &VerifyOptions,
) -> Result<&'a EnrollPayload> {
    let payload = verify_envelope(envelope, ed_verifying_key, mldsa_verifying_key, opts)?;
    enforce_min_epoch(opts.min_epoch, payload.epoch)?;
    Ok(payload)
}

pub fn verify_policy_envelope_with_keys<'a>(
    envelope: &'a SignedPolicyEnvelope,
    keys: &OrgVerifyingKeys<'_>,
    opts: &VerifyOptions,
) -> Result<&'a PolicyPayload> {
    let payload = verify_envelope_with_keys(envelope, keys, opts)?;
    enforce_min_epoch(opts.min_epoch, payload.policy_epoch)?;
    Ok(payload)
}

pub fn verify_policy_envelope<'a>(
    envelope: &'a SignedPolicyEnvelope,
    ed_verifying_key: &VerifyingKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
    opts: &VerifyOptions,
) -> Result<&'a PolicyPayload> {
    let payload = verify_envelope(envelope, ed_verifying_key, mldsa_verifying_key, opts)?;
    enforce_min_epoch(opts.min_epoch, payload.policy_epoch)?;
    Ok(payload)
}

pub fn verify_action_envelope_with_keys<'a>(
    envelope: &'a SignedActionEnvelope,
    keys: &OrgVerifyingKeys<'_>,
    opts: &VerifyOptions,
) -> Result<&'a ActionPayload> {
    let payload = verify_envelope_with_keys(envelope, keys, opts)?;
    enforce_action_seq_monotonic(opts.last_action_seq, payload.action_seq)?;
    if let Some(ref expected_dev) = opts.expected_device_id {
        if payload.target_device_id != *expected_dev {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "action target_device_id '{}' does not match expected '{expected_dev}'",
                payload.target_device_id
            )));
        }
    }
    if let Some(ref expected_ek) = opts.expected_tpm_ek_sha256 {
        let matches: bool = payload
            .tpm_ek_sha256
            .as_bytes()
            .ct_eq(expected_ek.as_bytes())
            .into();
        if !matches {
            return Err(EnvelopeError::InvalidEnvelope(
                "action tpm_ek_sha256 does not match target device EK".into(),
            ));
        }
    }
    Ok(payload)
}

pub fn verify_action_envelope<'a>(
    envelope: &'a SignedActionEnvelope,
    ed_verifying_key: &VerifyingKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
    opts: &VerifyOptions,
) -> Result<&'a ActionPayload> {
    let keys = OrgVerifyingKeys {
        ed25519: Some(ed_verifying_key),
        p384_sec1: None,
        mldsa87: mldsa_verifying_key,
    };
    verify_action_envelope_with_keys(envelope, &keys, opts)
}

pub fn parse_any_envelope(raw_json: &str) -> Result<AnySignedEnvelope> {
    if raw_json.len() > MAX_ENVELOPE_JSON_BYTES {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "envelope JSON length {} exceeds maximum {MAX_ENVELOPE_JSON_BYTES} bytes",
            raw_json.len()
        )));
    }
    let parsed: NoDupJsonValue = serde_json::from_str(raw_json)?;
    let obj = parsed.0.as_object().ok_or_else(|| {
        EnvelopeError::InvalidEnvelope("envelope JSON root must be an object".into())
    })?;
    let schema = obj.get("schema").and_then(|v| v.as_str()).ok_or_else(|| {
        EnvelopeError::InvalidEnvelope("envelope missing string 'schema' field".into())
    })?;

    match schema {
        ENROLL_SCHEMA => Ok(AnySignedEnvelope::Enroll(serde_json::from_str(raw_json)?)),
        POLICY_SCHEMA => Ok(AnySignedEnvelope::Policy(serde_json::from_str(raw_json)?)),
        ACTION_SCHEMA => Ok(AnySignedEnvelope::Action(serde_json::from_str(raw_json)?)),
        other => Err(EnvelopeError::InvalidEnvelope(format!(
            "unsupported enterprise envelope schema '{other}'"
        ))),
    }
}

pub fn verify_any_envelope_with_keys(
    raw_json: &str,
    keys: &OrgVerifyingKeys<'_>,
    opts: &VerifyOptions,
) -> Result<AnySignedEnvelope> {
    let env = parse_any_envelope(raw_json)?;
    match &env {
        AnySignedEnvelope::Enroll(e) => {
            verify_enroll_envelope_with_keys(e, keys, opts)?;
        }
        AnySignedEnvelope::Policy(p) => {
            verify_policy_envelope_with_keys(p, keys, opts)?;
        }
        AnySignedEnvelope::Action(a) => {
            verify_action_envelope_with_keys(a, keys, opts)?;
        }
    }
    Ok(env)
}

pub fn verify_any_envelope(
    raw_json: &str,
    ed_verifying_key: &VerifyingKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
    opts: &VerifyOptions,
) -> Result<AnySignedEnvelope> {
    let keys = OrgVerifyingKeys {
        ed25519: Some(ed_verifying_key),
        p384_sec1: None,
        mldsa87: mldsa_verifying_key,
    };
    verify_any_envelope_with_keys(raw_json, &keys, opts)
}

fn validate_time_bounds(
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    max_ttl_secs: i64,
    now: DateTime<Utc>,
    allow_expired: bool,
) -> Result<()> {
    if expires_at <= issued_at {
        return Err(EnvelopeError::InvalidEnvelope(
            "expires_at must be strictly after issued_at".into(),
        ));
    }
    let ttl_secs = expires_at.signed_duration_since(issued_at).num_seconds();
    if ttl_secs <= 0 || ttl_secs > max_ttl_secs {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "envelope TTL {ttl_secs}s exceeds maximum allowed {max_ttl_secs}s"
        )));
    }
    if !allow_expired {
        if now >= expires_at {
            return Err(EnvelopeError::Expired {
                expires_at: expires_at.to_rfc3339(),
                now: now.to_rfc3339(),
            });
        }
        let skew_secs = issued_at.signed_duration_since(now).num_seconds();
        if skew_secs > MAX_CLOCK_SKEW_SECS {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "issued_at is {skew_secs}s in the future (max skew {MAX_CLOCK_SKEW_SECS}s)"
            )));
        }
        let remaining_secs = expires_at.signed_duration_since(now).num_seconds();
        if remaining_secs > max_ttl_secs.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "expires_at is {remaining_secs}s in the future (max bound {max_ttl_secs}s + skew {MAX_CLOCK_SKEW_SECS}s)"
            )));
        }
    }
    Ok(())
}

fn validate_org_id(org_id: &str) -> Result<()> {
    if org_id.is_empty() || org_id.len() > 128 {
        return Err(EnvelopeError::InvalidEnvelope(
            "org_id must be 1..=128 ASCII characters".into(),
        ));
    }
    if org_id.starts_with('.') || org_id.ends_with('.') || org_id.contains("..") {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "org_id '{org_id}' contains invalid dot placement"
        )));
    }
    if !org_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "org_id '{org_id}' contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_safe_id(field: &str, val: &str) -> Result<()> {
    if val.is_empty()
        || val.len() > 128
        || val == "."
        || val == ".."
        || val.starts_with('.')
        || val.ends_with('.')
        || val.contains("..")
    {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "{field} must be 1..=128 ASCII characters without '.'/'..' traversal"
        )));
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "{field} '{val}' contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_hex_exact(field: &str, val: &str, expected_len: usize) -> Result<()> {
    if val.len() != expected_len || !val.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "{field} must be exactly {expected_len} lowercase hex characters"
        )));
    }
    Ok(())
}

fn validate_https_url(field: &str, val: &str) -> Result<()> {
    if !val.starts_with("https://")
        || val.len() <= "https://".len()
        || val.len() > 2048
        || !val.is_ascii()
        || val
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '#' | '\\'))
    {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "{field} must be a valid ASCII https:// URL without userinfo, fragment, or control chars"
        )));
    }
    Ok(())
}

fn validate_ldaps_url(field: &str, val: &str) -> Result<()> {
    if !val.starts_with("ldaps://")
        || val.len() <= "ldaps://".len()
        || val.len() > 2048
        || val.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "{field} must be a valid ldaps:// URL (cleartext ldap:// is prohibited)"
        )));
    }
    Ok(())
}

fn validate_host_port(field: &str, val: &str) -> Result<()> {
    if val.is_empty()
        || val.len() > 260
        || !val.is_ascii()
        || val.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "{field} must be a valid host:port without whitespace or control characters"
        )));
    }
    let (host, port_str) = if let Some(after_bracket) = val.strip_prefix('[') {
        let Some((v6, tail)) = after_bracket.split_once(']') else {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "{field} has unclosed IPv6 bracket '{val}'"
            )));
        };
        let Some(port_s) = tail.strip_prefix(':') else {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "{field} must include ':port'"
            )));
        };
        if v6.is_empty() || v6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "{field} has invalid IPv6 host '{val}'"
            )));
        }
        (v6, port_s)
    } else {
        let Some((host, port_s)) = val.rsplit_once(':') else {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "{field} must include ':port'"
            )));
        };
        if host.contains(':') {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "{field} contains multiple colons outside IPv6 brackets '{val}'"
            )));
        }
        (host, port_s)
    };
    if host.is_empty() || port_str.parse::<u16>().ok().filter(|p| *p > 0).is_none() {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "{field} has invalid host or port '{val}'"
        )));
    }
    Ok(())
}

fn validate_no_control_chars(
    field: &str,
    val: &str,
    max_len: usize,
    require_non_empty: bool,
) -> Result<()> {
    if require_non_empty && val.trim().is_empty() {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "{field} cannot be empty"
        )));
    }
    if val.len() > max_len || val.chars().any(|c| c.is_control()) {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "{field} exceeds max length {max_len} or contains control characters"
        )));
    }
    Ok(())
}

fn validate_release_version(val: &str) -> Result<()> {
    if val.is_empty() || val != val.trim() {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "offutt.min_allowed_version '{val}' must be non-empty without leading or trailing whitespace"
        )));
    }
    let parts: Vec<&str> = val.split('.').collect();
    if parts.is_empty() || parts.len() > 8 {
        return Err(EnvelopeError::InvalidEnvelope(format!(
            "offutt.min_allowed_version '{val}' must contain 1..=8 dot-separated segments"
        )));
    }
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(EnvelopeError::InvalidEnvelope(format!(
                "offutt.min_allowed_version '{val}' contains non-digit segment '{part}'"
            )));
        }
        part.parse::<u64>().map_err(|_| {
            EnvelopeError::InvalidEnvelope(format!(
                "offutt.min_allowed_version '{val}' segment '{part}' overflows u64"
            ))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usbguard::validate_usbguard_rule;
    use serde_json::Value;

    const FIXTURE_JSON: &str = include_str!("../tests/fixtures/enterprise_vectors.json");

    fn load_fixture() -> Value {
        serde_json::from_str(FIXTURE_JSON).expect("valid enterprise_vectors.json fixture")
    }

    fn fixture_keys(fix: &Value) -> (VerifyingKey, ml_dsa_87::PublicKey, DateTime<Utc>) {
        let ed_vk = decode_ed25519_pubkey_b64(fix["ed25519_pubkey_b64"].as_str().unwrap()).unwrap();
        let ml_pk = decode_mldsa87_pubkey_b64(fix["mldsa87_pubkey_b64"].as_str().unwrap()).unwrap();
        let now = DateTime::parse_from_rfc3339(fix["verify_now"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
        (ed_vk, ml_pk, now)
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn verifies_offutt_cross_crate_vectors_byte_for_byte() {
        let fix = load_fixture();
        let (ed_vk, ml_pk, now) = fixture_keys(&fix);

        assert_eq!(ed25519_key_id(&ed_vk), fix["key_id"].as_str().unwrap());
        assert_eq!(mldsa87_key_id(&ml_pk), fix["pqc_key_id"].as_str().unwrap());
        assert_eq!(
            hex::encode(Sha256::digest(ml_pk.clone().into_bytes())),
            fix["mldsa87_pubkey_sha256"].as_str().unwrap()
        );

        // 1. titanium-enroll-v1
        let enroll_raw = serde_json::to_string(&fix["enroll"]["envelope"]).unwrap();
        let enroll_env: SignedEnrollEnvelope = serde_json::from_str(&enroll_raw).unwrap();
        let enroll_canon = canonical_json_bytes(&enroll_env.payload).unwrap();
        assert_eq!(
            std::str::from_utf8(&enroll_canon).unwrap(),
            fix["enroll"]["canonical_json"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(Sha256::digest(&enroll_canon)),
            fix["enroll"]["canonical_sha256"].as_str().unwrap()
        );
        let enroll_msg = envelope_signing_message(&enroll_env.payload).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&enroll_msg)),
            fix["enroll"]["signing_message_sha256"].as_str().unwrap()
        );
        assert_eq!(
            enroll_env.signature_ed25519_b64.as_deref(),
            Some(fix["enroll"]["signature_ed25519_b64"].as_str().unwrap())
        );
        assert_eq!(
            hex::encode(Sha256::digest(
                BASE64.decode(&enroll_env.signature_ml_dsa_87_b64).unwrap()
            )),
            fix["enroll"]["signature_mldsa87_sha256"].as_str().unwrap()
        );
        let mut enroll_opts = VerifyOptions::at(now);
        enroll_opts.expected_org_id = Some("corp.example".into());
        enroll_opts.min_epoch = Some(1);
        verify_enroll_envelope(&enroll_env, &ed_vk, &ml_pk, &enroll_opts).unwrap();

        // 2. titanium-policy-v1
        let policy_raw = serde_json::to_string(&fix["policy"]["envelope"]).unwrap();
        let policy_env: SignedPolicyEnvelope = serde_json::from_str(&policy_raw).unwrap();
        let policy_canon = canonical_json_bytes(&policy_env.payload).unwrap();
        assert_eq!(
            std::str::from_utf8(&policy_canon).unwrap(),
            fix["policy"]["canonical_json"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(Sha256::digest(&policy_canon)),
            fix["policy"]["canonical_sha256"].as_str().unwrap()
        );
        let policy_msg = envelope_signing_message(&policy_env.payload).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&policy_msg)),
            fix["policy"]["signing_message_sha256"].as_str().unwrap()
        );
        assert_eq!(
            policy_env.signature_ed25519_b64.as_deref(),
            Some(fix["policy"]["signature_ed25519_b64"].as_str().unwrap())
        );
        assert_eq!(
            hex::encode(Sha256::digest(
                BASE64.decode(&policy_env.signature_ml_dsa_87_b64).unwrap()
            )),
            fix["policy"]["signature_mldsa87_sha256"].as_str().unwrap()
        );
        let mut policy_opts = VerifyOptions::at(now);
        policy_opts.expected_org_id = Some("corp.example".into());
        policy_opts.min_epoch = Some(42);
        let policy_payload =
            verify_policy_envelope(&policy_env, &ed_vk, &ml_pk, &policy_opts).unwrap();
        // Defense-in-depth: the signed fixture contains trailing USBGuard attributes
        // (`serial "*" name "YubiKey" with-interface 03:00:*`), which our stricter
        // local drop-in validator intentionally rejects unless reduced to `allow id <VID>:<PID>`.
        assert_eq!(
            policy_payload.usbguard_allowlist_rules,
            vec!["allow id 1050:0407 serial \"*\" name \"YubiKey\" with-interface 03:00:*"]
        );
        assert!(validate_usbguard_rule(&policy_payload.usbguard_allowlist_rules[0]).is_err());
        assert_eq!(
            validate_usbguard_rule("allow id 1050:0407").unwrap(),
            "allow id 1050:0407"
        );

        // 3. titanium-action-v1
        let action_raw = serde_json::to_string(&fix["action"]["envelope"]).unwrap();
        let action_env: SignedActionEnvelope = serde_json::from_str(&action_raw).unwrap();
        let action_canon = canonical_json_bytes(&action_env.payload).unwrap();
        assert_eq!(
            std::str::from_utf8(&action_canon).unwrap(),
            fix["action"]["canonical_json"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(Sha256::digest(&action_canon)),
            fix["action"]["canonical_sha256"].as_str().unwrap()
        );
        let action_msg = envelope_signing_message(&action_env.payload).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&action_msg)),
            fix["action"]["signing_message_sha256"].as_str().unwrap()
        );
        assert_eq!(
            action_env.signature_ed25519_b64.as_deref(),
            Some(fix["action"]["signature_ed25519_b64"].as_str().unwrap())
        );
        assert_eq!(
            hex::encode(Sha256::digest(
                BASE64.decode(&action_env.signature_ml_dsa_87_b64).unwrap()
            )),
            fix["action"]["signature_mldsa87_sha256"].as_str().unwrap()
        );
        let mut action_opts = VerifyOptions::at(now);
        action_opts.expected_org_id = Some("corp.example".into());
        action_opts.last_action_seq = Some(18);
        action_opts.expected_device_id = Some("d-7f3a91c0".into());
        action_opts.expected_tpm_ek_sha256 = Some(action_env.payload.tpm_ek_sha256.clone());
        let action_payload =
            verify_action_envelope(&action_env, &ed_vk, &ml_pk, &action_opts).unwrap();
        assert_eq!(action_payload.action, LifecycleAction::RevokeAuthLease);

        // verify_any_envelope handles all three cleanly.
        assert!(matches!(
            verify_any_envelope(&enroll_raw, &ed_vk, &ml_pk, &VerifyOptions::at(now)).unwrap(),
            AnySignedEnvelope::Enroll(_)
        ));
        assert!(matches!(
            verify_any_envelope(&policy_raw, &ed_vk, &ml_pk, &VerifyOptions::at(now)).unwrap(),
            AnySignedEnvelope::Policy(_)
        ));
        assert!(matches!(
            verify_any_envelope(&action_raw, &ed_vk, &ml_pk, &VerifyOptions::at(now)).unwrap(),
            AnySignedEnvelope::Action(_)
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn rejects_single_sig_downgrade_tampering_and_wrong_key_ids() {
        let fix = load_fixture();
        let (ed_vk, ml_pk, now) = fixture_keys(&fix);
        let opts = VerifyOptions::at(now);
        let policy_raw = serde_json::to_string(&fix["policy"]["envelope"]).unwrap();
        let base: SignedPolicyEnvelope = serde_json::from_str(&policy_raw).unwrap();

        // Missing/empty Ed25519 signature.
        let mut no_ed = base.clone();
        no_ed.signature_ed25519_b64 = Some(String::new());
        assert!(verify_policy_envelope(&no_ed, &ed_vk, &ml_pk, &opts).is_err());
        let mut none_ed = base.clone();
        none_ed.signature_ed25519_b64 = None;
        assert!(verify_policy_envelope(&none_ed, &ed_vk, &ml_pk, &opts).is_err());

        // Missing/empty ML-DSA-87 signature.
        let mut no_ml = base.clone();
        no_ml.signature_ml_dsa_87_b64.clear();
        assert!(verify_policy_envelope(&no_ml, &ed_vk, &ml_pk, &opts).is_err());

        // Tampered ML-DSA-87 signature (valid Ed25519 still must NOT pass).
        let mut bad_ml = base.clone();
        let mut ml_bytes = BASE64.decode(&bad_ml.signature_ml_dsa_87_b64).unwrap();
        ml_bytes[0] ^= 0x01;
        bad_ml.signature_ml_dsa_87_b64 = BASE64.encode(&ml_bytes);
        assert!(verify_policy_envelope(&bad_ml, &ed_vk, &ml_pk, &opts).is_err());

        // Tampered Ed25519 signature (valid ML-DSA-87 still must NOT pass).
        let mut bad_ed = base.clone();
        let mut ed_bytes = BASE64
            .decode(bad_ed.signature_ed25519_b64.as_deref().unwrap())
            .unwrap();
        ed_bytes[0] ^= 0x01;
        bad_ed.signature_ed25519_b64 = Some(BASE64.encode(&ed_bytes));
        assert!(verify_policy_envelope(&bad_ed, &ed_vk, &ml_pk, &opts).is_err());

        // Wrong key_id / pqc_key_id.
        let mut bad_kid = base.clone();
        bad_kid.key_id = Some("0000000000000000".into());
        assert!(verify_policy_envelope(&bad_kid, &ed_vk, &ml_pk, &opts).is_err());

        let mut bad_pkid = base.clone();
        bad_pkid.pqc_key_id = "0000000000000000".into();
        assert!(verify_policy_envelope(&bad_pkid, &ed_vk, &ml_pk, &opts).is_err());

        // Tampered payload field.
        let mut tampered = base;
        tampered.payload.policy_epoch = 43;
        assert!(verify_policy_envelope(&tampered, &ed_vk, &ml_pk, &opts).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn rejects_replay_regression_expiry_and_unknown_actions() {
        let fix = load_fixture();
        let (ed_vk, ml_pk, now) = fixture_keys(&fix);

        let policy_raw = serde_json::to_string(&fix["policy"]["envelope"]).unwrap();
        let policy_env: SignedPolicyEnvelope = serde_json::from_str(&policy_raw).unwrap();

        // Regressed policy_epoch.
        let mut regressed = VerifyOptions::at(now);
        regressed.min_epoch = Some(43);
        assert!(matches!(
            verify_policy_envelope(&policy_env, &ed_vk, &ml_pk, &regressed),
            Err(EnvelopeError::EpochRegression {
                current: 43,
                candidate: 42
            })
        ));

        // Expired envelope.
        let expired_opts = VerifyOptions::at(policy_env.payload.expires_at);
        assert!(matches!(
            verify_policy_envelope(&policy_env, &ed_vk, &ml_pk, &expired_opts),
            Err(EnvelopeError::Expired { .. })
        ));

        // Action replay (action_seq == last_action_seq).
        let action_raw = serde_json::to_string(&fix["action"]["envelope"]).unwrap();
        let action_env: SignedActionEnvelope = serde_json::from_str(&action_raw).unwrap();
        let mut replay_opts = VerifyOptions::at(now);
        replay_opts.last_action_seq = Some(19);
        assert!(matches!(
            verify_action_envelope(&action_env, &ed_vk, &ml_pk, &replay_opts),
            Err(EnvelopeError::ActionReplay {
                last_seq: 19,
                candidate_seq: 19
            })
        ));

        // Wrong target_device_id and wrong tpm_ek_sha256.
        let mut wrong_dev = VerifyOptions::at(now);
        wrong_dev.expected_device_id = Some("d-other".into());
        assert!(verify_action_envelope(&action_env, &ed_vk, &ml_pk, &wrong_dev).is_err());

        let mut wrong_ek = VerifyOptions::at(now);
        wrong_ek.expected_tpm_ek_sha256 = Some("00".repeat(32));
        assert!(verify_action_envelope(&action_env, &ed_vk, &ml_pk, &wrong_ek).is_err());

        // Unknown action enum value rejected at parse time.
        let mut unknown_action = fix["action"]["envelope"].clone();
        unknown_action["action"] = Value::String("RUN_SHELL".into());
        assert!(parse_any_envelope(&serde_json::to_string(&unknown_action).unwrap()).is_err());

        // Unknown field in action params rejected at parse time.
        let mut bad_params = fix["action"]["envelope"].clone();
        bad_params["params"]["command"] = Value::String("id".into());
        assert!(parse_any_envelope(&serde_json::to_string(&bad_params).unwrap()).is_err());

        // Duplicate top-level key rejected at parse time.
        let dup_json = format!("{{\"schema\":\"titanium-action-v1\",{}", &action_raw[1..]);
        assert!(parse_any_envelope(&dup_json).is_err());

        // Swapped ML-DSA-87 domain context rejected even on identical bytes.
        let policy_msg = envelope_signing_message(&policy_env.payload).unwrap();
        assert!(verify_mldsa87_b64(
            &ml_pk,
            &policy_msg,
            ACTION_MLDSA_CONTEXT,
            &policy_env.signature_ml_dsa_87_b64
        )
        .is_err());

        // Unbounded future expires_at and excessive issued_at skew rejected.
        let far_future = policy_env.payload.issued_at + chrono::Duration::days(31);
        assert!(validate_time_bounds(
            policy_env.payload.issued_at,
            far_future,
            MAX_POLICY_TTL_SECS,
            now,
            false
        )
        .is_err());
        let future_issued = now + chrono::Duration::seconds(MAX_CLOCK_SKEW_SECS + 1);
        assert!(validate_time_bounds(
            future_issued,
            future_issued + chrono::Duration::hours(1),
            MAX_POLICY_TTL_SECS,
            now,
            false
        )
        .is_err());

        // Cross-repo parity: min_allowed_version rejects leading '+', whitespace, and >8 segments.
        assert!(validate_release_version("2026.12.15.4").is_ok());
        assert!(validate_release_version("1.2.3").is_ok());
        assert!(validate_release_version("1.2.3.4.5.6.7.8").is_ok());
        for bad_ver in [
            "",
            " 2026.12.15.4",
            "2026.12.15.4 ",
            "+1.2.3.4",
            "1.-2.3.4",
            "1.2.3.4.5.6.7.8.9",
            "1..3.4",
            "1.2.3.alpha",
        ] {
            assert!(
                validate_release_version(bad_ver).is_err(),
                "expected invalid version: {bad_ver:?}"
            );
        }

        // Cross-repo parity: partial Offutt hybrid trust anchor override rejected.
        let enroll_raw = serde_json::to_string(&fix["enroll"]["envelope"]).unwrap();
        let mut partial_anchor: SignedEnrollEnvelope = serde_json::from_str(&enroll_raw).unwrap();
        partial_anchor
            .payload
            .trust_anchors
            .offutt_ed25519_pubkey_b64 = partial_anchor
            .payload
            .trust_anchors
            .org_ed25519_pubkey_b64
            .clone();
        partial_anchor
            .payload
            .trust_anchors
            .offutt_mldsa87_pubkey_b64 = None;
        assert!(partial_anchor.payload.validate_payload().is_err());
    }

    #[test]
    fn signing_profile_parses_all_aliases_and_rejects_unknown() {
        assert_eq!(
            "hybrid_ed25519_mldsa87".parse::<SigningProfile>().unwrap(),
            SigningProfile::HybridEd25519MlDsa87
        );
        assert_eq!(
            "ed25519+mldsa87".parse::<SigningProfile>().unwrap(),
            SigningProfile::HybridEd25519MlDsa87
        );
        assert_eq!(
            "hybrid_p384_mldsa87".parse::<SigningProfile>().unwrap(),
            SigningProfile::HybridP384MlDsa87
        );
        assert_eq!(
            "ecdsa-p384+mldsa87".parse::<SigningProfile>().unwrap(),
            SigningProfile::HybridP384MlDsa87
        );
        assert_eq!(
            "pure_mldsa87".parse::<SigningProfile>().unwrap(),
            SigningProfile::PureMlDsa87
        );
        assert_eq!(
            "mldsa87".parse::<SigningProfile>().unwrap(),
            SigningProfile::PureMlDsa87
        );
        assert!("es256+mldsa87".parse::<SigningProfile>().is_err());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "ring P-384 FFI and slow PQC lattice crypto under Miri; verified natively"
    )]
    fn verifies_hybrid_p384_mldsa87_and_pure_mldsa87_profiles_and_rejects_downgrades() {
        use fips204::traits::{KeyGen, Signer as MlDsaSigner};
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};

        let fix = load_fixture();
        let (ed_vk, _, now) = fixture_keys(&fix);

        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
            .expect("P-384 keygen");
        let p384_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .expect("P-384 parse");
        let p384_pk: [u8; P384_PUBKEY_SEC1_LEN] = p384_kp
            .public_key()
            .as_ref()
            .try_into()
            .expect("97-byte SEC1 P-384 pubkey");
        let p384_b64 = BASE64.encode(p384_pk);
        assert_eq!(decode_p384_pubkey_b64(&p384_b64).unwrap(), p384_pk);

        let (ml_pk, ml_sk) = ml_dsa_87::KG::try_keygen().expect("ml-dsa-87 keygen");

        // Build an enrollment envelope with P-384 + ML-DSA-87 trust anchors signed under HybridP384MlDsa87.
        let mut enroll_env: SignedEnrollEnvelope =
            serde_json::from_value(fix["enroll"]["envelope"].clone()).unwrap();
        enroll_env.payload.trust_anchors.org_ed25519_pubkey_b64 = None;
        enroll_env.payload.trust_anchors.org_p384_pubkey_b64 = Some(p384_b64.clone());
        enroll_env.payload.trust_anchors.org_mldsa87_pubkey_b64 =
            BASE64.encode(ml_pk.clone().into_bytes());
        enroll_env.payload.trust_anchors.offutt_p384_pubkey_b64 = Some(p384_b64);
        enroll_env.payload.trust_anchors.offutt_mldsa87_pubkey_b64 =
            Some(BASE64.encode(ml_pk.clone().into_bytes()));

        let enroll_msg = envelope_signing_message(&enroll_env.payload).unwrap();
        let enroll_p384_sig = p384_kp.sign(&rng, &enroll_msg).unwrap();
        let enroll_ml_sig = ml_sk.try_sign(&enroll_msg, ENROLL_MLDSA_CONTEXT).unwrap();
        let p384_env = SignedEnrollEnvelope {
            payload: enroll_env.payload.clone(),
            signing_profile: Some(SigningProfile::HybridP384MlDsa87),
            key_id: None,
            p384_key_id: Some(p384_key_id(&p384_pk)),
            pqc_key_id: mldsa87_key_id(&ml_pk),
            signature_ed25519_b64: None,
            signature_p384_b64: Some(BASE64.encode(enroll_p384_sig.as_ref())),
            signature_ml_dsa_87_b64: BASE64.encode(enroll_ml_sig),
        };

        let p384_json = serde_json::to_string(&p384_env).unwrap();
        let parsed: SignedEnrollEnvelope = serde_json::from_str(&p384_json).unwrap();
        assert_eq!(parsed, p384_env);

        let keys_p384 = OrgVerifyingKeys {
            ed25519: Some(&ed_vk),
            p384_sec1: Some(&p384_pk),
            mldsa87: &ml_pk,
        };
        let opts = VerifyOptions::at(now);
        assert!(verify_enroll_envelope_with_keys(&parsed, &keys_p384, &opts).is_ok());

        // HybridP384MlDsa87 fails closed if P-384 signature is tampered or Ed25519 field is injected.
        let mut bad_p384_sig = parsed.clone();
        let mut raw_sig = BASE64
            .decode(bad_p384_sig.signature_p384_b64.as_deref().unwrap())
            .unwrap();
        raw_sig[0] ^= 0xff;
        bad_p384_sig.signature_p384_b64 = Some(BASE64.encode(raw_sig));
        assert!(verify_enroll_envelope_with_keys(&bad_p384_sig, &keys_p384, &opts).is_err());

        let mut mixed_ed = parsed.clone();
        mixed_ed.key_id = Some(ed25519_key_id(&ed_vk));
        assert!(verify_enroll_envelope_with_keys(&mixed_ed, &keys_p384, &opts).is_err());

        // Required profile mismatch fails closed.
        let mut req_pure = opts.clone();
        req_pure.required_profile = Some(SigningProfile::PureMlDsa87);
        assert!(verify_enroll_envelope_with_keys(&parsed, &keys_p384, &req_pure).is_err());

        // PureMlDsa87 policy envelope with zero classical keys/signatures.
        let policy_base: SignedPolicyEnvelope =
            serde_json::from_value(fix["policy"]["envelope"].clone()).unwrap();
        let policy_msg = envelope_signing_message(&policy_base.payload).unwrap();
        let policy_ml_sig = ml_sk.try_sign(&policy_msg, POLICY_MLDSA_CONTEXT).unwrap();
        let pure_policy = SignedPolicyEnvelope {
            payload: policy_base.payload,
            signing_profile: Some(SigningProfile::PureMlDsa87),
            key_id: None,
            p384_key_id: None,
            pqc_key_id: mldsa87_key_id(&ml_pk),
            signature_ed25519_b64: None,
            signature_p384_b64: None,
            signature_ml_dsa_87_b64: BASE64.encode(policy_ml_sig),
        };
        let pure_json = serde_json::to_string(&pure_policy).unwrap();
        assert!(!pure_json.contains("signature_ed25519_b64"));
        assert!(!pure_json.contains("signature_p384_b64"));

        let pure_keys = OrgVerifyingKeys {
            ed25519: None,
            p384_sec1: None,
            mldsa87: &ml_pk,
        };
        assert!(verify_any_envelope_with_keys(&pure_json, &pure_keys, &req_pure).is_ok());

        // PureMlDsa87 rejects any stray classical signature or key_id.
        let mut pure_with_p384 = pure_policy.clone();
        pure_with_p384.p384_key_id = Some(p384_key_id(&p384_pk));
        assert!(verify_policy_envelope_with_keys(&pure_with_p384, &keys_p384, &opts).is_err());
        let mut pure_with_ed = pure_policy;
        pure_with_ed.signature_ed25519_b64 = Some("AAAA".into());
        assert!(verify_policy_envelope_with_keys(&pure_with_ed, &keys_p384, &opts).is_err());

        // Signed enroll envelopes violating validate_for_profile MUST fail verify_enroll_envelope_with_keys:
        // 1. HybridP384MlDsa87 missing org_p384_pubkey_b64 (both classical org anchors None).
        let mut hybrid_missing_p384 = enroll_env.payload.clone();
        hybrid_missing_p384.trust_anchors.org_p384_pubkey_b64 = None;
        hybrid_missing_p384.trust_anchors.offutt_p384_pubkey_b64 = None;
        hybrid_missing_p384.trust_anchors.offutt_mldsa87_pubkey_b64 = None;
        let m1 = envelope_signing_message(&hybrid_missing_p384).unwrap();
        let e1 = SignedEnrollEnvelope {
            payload: hybrid_missing_p384,
            signing_profile: Some(SigningProfile::HybridP384MlDsa87),
            key_id: None,
            p384_key_id: Some(p384_key_id(&p384_pk)),
            pqc_key_id: mldsa87_key_id(&ml_pk),
            signature_ed25519_b64: None,
            signature_p384_b64: Some(BASE64.encode(p384_kp.sign(&rng, &m1).unwrap().as_ref())),
            signature_ml_dsa_87_b64: BASE64
                .encode(ml_sk.try_sign(&m1, ENROLL_MLDSA_CONTEXT).unwrap()),
        };
        assert!(verify_enroll_envelope_with_keys(&e1, &keys_p384, &opts).is_err());

        // 2. HybridP384MlDsa87 carrying <384-bit Ed25519 anchor.
        let mut hybrid_with_ed = enroll_env.payload.clone();
        hybrid_with_ed.trust_anchors.org_ed25519_pubkey_b64 = Some(BASE64.encode(ed_vk.as_bytes()));
        let m2 = envelope_signing_message(&hybrid_with_ed).unwrap();
        let e2 = SignedEnrollEnvelope {
            payload: hybrid_with_ed,
            signing_profile: Some(SigningProfile::HybridP384MlDsa87),
            key_id: None,
            p384_key_id: Some(p384_key_id(&p384_pk)),
            pqc_key_id: mldsa87_key_id(&ml_pk),
            signature_ed25519_b64: None,
            signature_p384_b64: Some(BASE64.encode(p384_kp.sign(&rng, &m2).unwrap().as_ref())),
            signature_ml_dsa_87_b64: BASE64
                .encode(ml_sk.try_sign(&m2, ENROLL_MLDSA_CONTEXT).unwrap()),
        };
        assert!(verify_enroll_envelope_with_keys(&e2, &keys_p384, &opts).is_err());

        // 3. HybridP384MlDsa87 setting offutt_mldsa87_pubkey_b64 without offutt_p384_pubkey_b64.
        let mut hybrid_missing_offutt_p384 = enroll_env.payload.clone();
        hybrid_missing_offutt_p384
            .trust_anchors
            .offutt_p384_pubkey_b64 = None;
        let m3 = envelope_signing_message(&hybrid_missing_offutt_p384).unwrap();
        let e3 = SignedEnrollEnvelope {
            payload: hybrid_missing_offutt_p384,
            signing_profile: Some(SigningProfile::HybridP384MlDsa87),
            key_id: None,
            p384_key_id: Some(p384_key_id(&p384_pk)),
            pqc_key_id: mldsa87_key_id(&ml_pk),
            signature_ed25519_b64: None,
            signature_p384_b64: Some(BASE64.encode(p384_kp.sign(&rng, &m3).unwrap().as_ref())),
            signature_ml_dsa_87_b64: BASE64
                .encode(ml_sk.try_sign(&m3, ENROLL_MLDSA_CONTEXT).unwrap()),
        };
        assert!(verify_enroll_envelope_with_keys(&e3, &keys_p384, &opts).is_err());

        // 4. PureMlDsa87 carrying classical P-384 or Ed25519 anchor.
        let m4 = envelope_signing_message(&enroll_env.payload).unwrap();
        let e4 = SignedEnrollEnvelope {
            payload: enroll_env.payload,
            signing_profile: Some(SigningProfile::PureMlDsa87),
            key_id: None,
            p384_key_id: None,
            pqc_key_id: mldsa87_key_id(&ml_pk),
            signature_ed25519_b64: None,
            signature_p384_b64: None,
            signature_ml_dsa_87_b64: BASE64
                .encode(ml_sk.try_sign(&m4, ENROLL_MLDSA_CONTEXT).unwrap()),
        };
        assert!(verify_enroll_envelope_with_keys(&e4, &pure_keys, &opts).is_err());
    }

    #[test]
    fn enroll_validate_for_profile_rejects_mismatched_and_weak_anchors() {
        let fix = load_fixture();
        let base_enroll: SignedEnrollEnvelope =
            serde_json::from_value(fix["enroll"]["envelope"].clone()).unwrap();
        let ed_b64 = base_enroll
            .payload
            .trust_anchors
            .org_ed25519_pubkey_b64
            .clone()
            .unwrap();
        let ml_b64 = base_enroll
            .payload
            .trust_anchors
            .org_mldsa87_pubkey_b64
            .clone();
        let fake_p384 = BASE64.encode([0x04u8; P384_PUBKEY_SEC1_LEN]);

        // 1. Hybrid profiles reject missing required classical org anchor (both None).
        let mut no_classical = base_enroll.payload.clone();
        no_classical.trust_anchors.org_ed25519_pubkey_b64 = None;
        no_classical.trust_anchors.org_p384_pubkey_b64 = None;
        assert!(no_classical
            .validate_for_profile(SigningProfile::HybridEd25519MlDsa87)
            .is_err());
        assert!(no_classical
            .validate_for_profile(SigningProfile::HybridP384MlDsa87)
            .is_err());
        // PureMlDsa87 accepts no classical anchors.
        assert!(no_classical
            .validate_for_profile(SigningProfile::PureMlDsa87)
            .is_ok());

        // 2. HybridP384MlDsa87 and PureMlDsa87 reject <384-bit Ed25519 anchors, and PureMlDsa87 rejects P-384 anchors.
        let mut p384_with_org_ed = no_classical.clone();
        p384_with_org_ed.trust_anchors.org_p384_pubkey_b64 = Some(fake_p384.clone());
        p384_with_org_ed.trust_anchors.org_ed25519_pubkey_b64 = Some(ed_b64.clone());
        assert!(p384_with_org_ed
            .validate_for_profile(SigningProfile::HybridP384MlDsa87)
            .is_err());

        let mut p384_with_offutt_ed = no_classical.clone();
        p384_with_offutt_ed.trust_anchors.org_p384_pubkey_b64 = Some(fake_p384.clone());
        p384_with_offutt_ed.trust_anchors.offutt_ed25519_pubkey_b64 = Some(ed_b64.clone());
        p384_with_offutt_ed.trust_anchors.offutt_mldsa87_pubkey_b64 = Some(ml_b64.clone());
        assert!(p384_with_offutt_ed
            .validate_for_profile(SigningProfile::HybridP384MlDsa87)
            .is_err());

        let mut pure_with_ed = no_classical.clone();
        pure_with_ed.trust_anchors.org_ed25519_pubkey_b64 = Some(ed_b64.clone());
        assert!(pure_with_ed
            .validate_for_profile(SigningProfile::PureMlDsa87)
            .is_err());

        let mut pure_with_offutt_ed = no_classical.clone();
        pure_with_offutt_ed.trust_anchors.offutt_ed25519_pubkey_b64 = Some(ed_b64);
        assert!(pure_with_offutt_ed
            .validate_for_profile(SigningProfile::PureMlDsa87)
            .is_err());

        let mut pure_with_p384 = no_classical.clone();
        pure_with_p384.trust_anchors.org_p384_pubkey_b64 = Some(fake_p384.clone());
        assert!(pure_with_p384
            .validate_for_profile(SigningProfile::PureMlDsa87)
            .is_err());

        let mut pure_with_offutt_p384 = no_classical.clone();
        pure_with_offutt_p384.trust_anchors.offutt_p384_pubkey_b64 = Some(fake_p384.clone());
        assert!(pure_with_offutt_p384
            .validate_for_profile(SigningProfile::PureMlDsa87)
            .is_err());

        // 3. HybridP384MlDsa87 rejects offutt_mldsa87_pubkey_b64 without offutt_p384_pubkey_b64,
        //    and HybridEd25519MlDsa87 rejects offutt_mldsa87_pubkey_b64 without offutt_ed25519_pubkey_b64.
        let mut p384_missing_offutt_p384 = no_classical.clone();
        p384_missing_offutt_p384.trust_anchors.org_p384_pubkey_b64 = Some(fake_p384.clone());
        p384_missing_offutt_p384
            .trust_anchors
            .offutt_mldsa87_pubkey_b64 = Some(ml_b64.clone());
        assert!(p384_missing_offutt_p384
            .validate_for_profile(SigningProfile::HybridP384MlDsa87)
            .is_err());

        let mut ed_missing_offutt_ed = base_enroll.payload;
        ed_missing_offutt_ed.trust_anchors.offutt_mldsa87_pubkey_b64 = Some(ml_b64);
        assert!(ed_missing_offutt_ed
            .validate_for_profile(SigningProfile::HybridEd25519MlDsa87)
            .is_err());

        p384_missing_offutt_p384
            .trust_anchors
            .offutt_p384_pubkey_b64 = Some(fake_p384);
        assert!(p384_missing_offutt_p384
            .validate_for_profile(SigningProfile::HybridP384MlDsa87)
            .is_ok());
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "ring P-384 FFI and slow PQC lattice crypto under Miri; verified natively"
    )]
    fn verifies_offutt_profile_vectors_byte_for_byte() {
        use crate::actions::{ActionReceipt, SignedActionReceipt, RECEIPT_DOMAIN_PREFIX};

        const PROFILE_FIXTURE_JSON: &str =
            include_str!("../tests/fixtures/enterprise_vectors_profiles.json");
        let fix: Value =
            serde_json::from_str(PROFILE_FIXTURE_JSON).expect("valid profile vectors fixture");

        let p384_pk = decode_p384_pubkey_b64(fix["p384_pubkey_b64"].as_str().unwrap()).unwrap();
        assert_eq!(
            decode_p384_pubkey_str(fix["p384_spki_pem"].as_str().unwrap()).unwrap(),
            p384_pk
        );
        assert_eq!(p384_key_id(&p384_pk), fix["p384_key_id"].as_str().unwrap());
        let ml_pk = decode_mldsa87_pubkey_b64(fix["mldsa87_pubkey_b64"].as_str().unwrap()).unwrap();
        assert_eq!(mldsa87_key_id(&ml_pk), fix["pqc_key_id"].as_str().unwrap());
        let now = DateTime::parse_from_rfc3339(fix["verify_now"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);

        // 1. hybrid_p384_mldsa87 profile vectors
        let h_keys = OrgVerifyingKeys {
            ed25519: None,
            p384_sec1: Some(&p384_pk),
            mldsa87: &ml_pk,
        };
        let h = &fix["hybrid_p384_mldsa87"];

        let h_enroll_raw = serde_json::to_string(&h["enroll"]["envelope"]).unwrap();
        let h_enroll: SignedEnrollEnvelope = serde_json::from_str(&h_enroll_raw).unwrap();
        let h_enroll_canon = canonical_json_bytes(&h_enroll.payload).unwrap();
        assert_eq!(
            std::str::from_utf8(&h_enroll_canon).unwrap(),
            h["enroll"]["canonical_json"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(Sha256::digest(&h_enroll_canon)),
            h["enroll"]["canonical_sha256"].as_str().unwrap()
        );
        assert_eq!(
            hex::encode(Sha256::digest(
                envelope_signing_message(&h_enroll.payload).unwrap()
            )),
            h["enroll"]["signing_message_sha256"].as_str().unwrap()
        );
        let mut h_opts = VerifyOptions::at(now);
        h_opts.expected_org_id = Some("corp.example".into());
        h_opts.required_profile = Some(SigningProfile::HybridP384MlDsa87);
        verify_enroll_envelope_with_keys(&h_enroll, &h_keys, &h_opts).unwrap();

        let h_policy_raw = serde_json::to_string(&h["policy"]["envelope"]).unwrap();
        let h_policy: SignedPolicyEnvelope = serde_json::from_str(&h_policy_raw).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(
                envelope_signing_message(&h_policy.payload).unwrap()
            )),
            h["policy"]["signing_message_sha256"].as_str().unwrap()
        );
        verify_policy_envelope_with_keys(&h_policy, &h_keys, &h_opts).unwrap();

        let h_action_raw = serde_json::to_string(&h["action"]["envelope"]).unwrap();
        let h_action: SignedActionEnvelope = serde_json::from_str(&h_action_raw).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(
                envelope_signing_message(&h_action.payload).unwrap()
            )),
            h["action"]["signing_message_sha256"].as_str().unwrap()
        );
        verify_action_envelope_with_keys(&h_action, &h_keys, &h_opts).unwrap();

        // Cross-crate P-384 device receipt vector
        let r = &h["receipt"];
        let dev_p384_pk =
            decode_p384_pubkey_b64(r["device_p384_pubkey_b64"].as_str().unwrap()).unwrap();
        let wire: SignedActionReceipt = serde_json::from_value(r["wire"].clone()).unwrap();
        assert_eq!(wire.device_key_id, r["device_key_id"].as_str().unwrap());
        let r_canon = canonical_json_bytes(&wire.receipt).unwrap();
        assert_eq!(
            std::str::from_utf8(&r_canon).unwrap(),
            r["canonical_json"].as_str().unwrap()
        );
        let _: ActionReceipt = wire.receipt.clone();
        let mut r_msg = RECEIPT_DOMAIN_PREFIX.to_vec();
        r_msg.extend_from_slice(&r_canon);
        verify_p384_b64(
            &dev_p384_pk,
            &r_msg,
            wire.device_signature_p384_b64.as_deref().unwrap(),
        )
        .unwrap();

        // 2. pure_mldsa87 profile vectors
        let p_keys = OrgVerifyingKeys {
            ed25519: None,
            p384_sec1: None,
            mldsa87: &ml_pk,
        };
        let p = &fix["pure_mldsa87"];
        let mut p_opts = VerifyOptions::at(now);
        p_opts.expected_org_id = Some("corp.example".into());
        p_opts.required_profile = Some(SigningProfile::PureMlDsa87);

        let p_enroll_raw = serde_json::to_string(&p["enroll"]["envelope"]).unwrap();
        let p_enroll: SignedEnrollEnvelope = serde_json::from_str(&p_enroll_raw).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(
                envelope_signing_message(&p_enroll.payload).unwrap()
            )),
            p["enroll"]["signing_message_sha256"].as_str().unwrap()
        );
        verify_enroll_envelope_with_keys(&p_enroll, &p_keys, &p_opts).unwrap();

        let p_policy_raw = serde_json::to_string(&p["policy"]["envelope"]).unwrap();
        let p_policy: SignedPolicyEnvelope = serde_json::from_str(&p_policy_raw).unwrap();
        verify_policy_envelope_with_keys(&p_policy, &p_keys, &p_opts).unwrap();

        let p_action_raw = serde_json::to_string(&p["action"]["envelope"]).unwrap();
        let p_action: SignedActionEnvelope = serde_json::from_str(&p_action_raw).unwrap();
        verify_action_envelope_with_keys(&p_action, &p_keys, &p_opts).unwrap();
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_epoch_and_seq_anti_rollback() {
        let current_epoch: u64 = kani::any();
        let candidate_epoch: u64 = kani::any();
        let epoch_res = enforce_min_epoch(Some(current_epoch), candidate_epoch);
        if candidate_epoch < current_epoch {
            assert!(matches!(
                epoch_res,
                Err(EnvelopeError::EpochRegression { .. })
            ));
        } else {
            assert!(epoch_res.is_ok());
        }

        let last_seq: u64 = kani::any();
        let candidate_seq: u64 = kani::any();
        let seq_res = enforce_action_seq_monotonic(Some(last_seq), candidate_seq);
        if candidate_seq <= last_seq {
            assert!(matches!(seq_res, Err(EnvelopeError::ActionReplay { .. })));
        } else {
            assert!(seq_res.is_ok());
        }
    }
}
