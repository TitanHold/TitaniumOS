//! End-to-end `titanium-entd` sync runtime wiring pinned TLS 1.3 policy fetch,
//! hybrid PQC envelope verification, atomic drop-in emission, bounded action
//! execution with signed receipts, and `RFC 5425` Syslog-over-TLS 1.3 reporting.

use crate::actions::{
    process_signed_action_with_keys, ActionError, ActionExecutor, DeviceReceiptKey,
};
use crate::config::{
    read_bounded, DaemonConfig, DaemonState, ReadBoundedError, StartupDecision, StateError,
    MAX_CONFIG_BYTES,
};
use crate::envelope::{
    decode_ed25519_pubkey_b64, decode_mldsa87_pubkey_b64, decode_p384_pubkey_str, ed25519_key_id,
    mldsa87_key_id, verify_policy_envelope_with_keys, EnvelopeError, OrgVerifyingKeys,
    PolicyPayload, SignedActionEnvelope, SignedEnvelope, SignedPolicyEnvelope, TelemetryTier,
    VerifyOptions, MAX_ENVELOPE_JSON_BYTES, P384_PUBKEY_SEC1_LEN,
};
use crate::fetcher::{
    build_tls13_pinned_config, fetch_https_get, fetch_https_post_json, parse_pem_cert_der,
    FetchError, MAX_RESPONSE_BYTES,
};
use crate::ipc::{render_enterprise_mirror_conf_effective, RuntimePaths};
use crate::network::{
    compile_enterprise_nftables_set, validate_and_compile_onc, NetworkPolicyError,
};
use crate::policy::{
    resolve_and_merge_policy_bundles, write_bytes_atomic, write_policy_atomic, PolicyMergeError,
    PolicyWriteError, SubjectContext,
};
use crate::syslog_tls::{send_rfc5424_over_tls, SyslogTlsError};
use crate::telemetry::{format_rfc5424, HealthTelemetry, TelemetryError, TelemetryRecord};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use fips204::ml_dsa_87;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};
use serde::de::{self, DeserializeOwned, SeqAccess, Visitor};
use serde::Deserialize;
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use std::thread;
use std::time::Duration;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

pub const MAX_ENVELOPES_PER_BATCH: usize = 64;
const MAX_KEY_FILE_BYTES: usize = 16 * 1024;
const MAX_CA_PEM_BYTES: usize = 64 * 1024;

pub const MIN_SYNC_INTERVAL_SECS: u64 = 60;
pub const MAX_SYNC_INTERVAL_SECS: u64 = 86_400;
pub const DEFAULT_SYNC_INTERVAL_SECS_FALLBACK: u64 = 900;

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("missing required config field: {0}")]
    MissingConfig(&'static str),
    #[error("invalid key material in {path}: {reason}")]
    InvalidKey { path: String, reason: &'static str },
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("state error: {0}")]
    State(#[from] StateError),
    #[error("TLS/HTTP fetch error: {0}")]
    Fetch(#[from] FetchError),
    #[error("envelope error: {0}")]
    Envelope(#[from] EnvelopeError),
    #[error("policy merge error: {0}")]
    Merge(#[from] PolicyMergeError),
    #[error("atomic write error: {0}")]
    Write(#[from] PolicyWriteError),
    #[error("network compiler error: {0}")]
    Network(#[from] NetworkPolicyError),
    #[error("action error: {0}")]
    Action(#[from] ActionError),
    #[error("telemetry error: {0}")]
    Telemetry(#[from] TelemetryError),
    #[error("syslog TLS error: {0}")]
    Syslog(#[from] SyslogTlsError),
    #[error("JSON parse/serialize error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Summary of a single `sync_once` pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncReport {
    /// Strict `ADR-ENT-001` unmanaged fast-exit: zero sockets, zero files written.
    Unmanaged { reason: &'static str },
    /// Managed sync completed successfully.
    Managed {
        org_id: String,
        policy_epoch: u64,
        floor_violations: usize,
        actions_executed: usize,
        receipts_acked: usize,
        syslog_sent: usize,
        mirror_active: bool,
    },
}

fn read_local_text_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Zeroizing<String>, RuntimeError> {
    let bytes = Zeroizing::new(read_bounded(path, max_bytes).map_err(|e| match e {
        ReadBoundedError::NotFound => RuntimeError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("missing file {}", path.display()),
        )),
        ReadBoundedError::TooLarge => RuntimeError::InvalidKey {
            path: path.display().to_string(),
            reason: "file exceeds size limit",
        },
        ReadBoundedError::Io(io_err) => RuntimeError::Io(io_err),
    })?);
    let text = String::from_utf8(bytes.to_vec()).map_err(|_| RuntimeError::InvalidKey {
        path: path.display().to_string(),
        reason: "file is not valid UTF-8",
    })?;
    Ok(Zeroizing::new(text))
}

fn load_ed25519_pub_optional(path: &Path) -> Result<Option<VerifyingKey>, RuntimeError> {
    let raw = match read_local_text_bounded(path, MAX_KEY_FILE_BYTES) {
        Ok(r) => r,
        Err(RuntimeError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    decode_ed25519_pubkey_b64(raw.trim())
        .map(Some)
        .map_err(|_| RuntimeError::InvalidKey {
            path: path.display().to_string(),
            reason: "invalid base64 Ed25519 public key",
        })
}

fn load_p384_pub_optional(path: &Path) -> Result<Option<[u8; P384_PUBKEY_SEC1_LEN]>, RuntimeError> {
    let raw = match read_local_text_bounded(path, MAX_KEY_FILE_BYTES) {
        Ok(r) => r,
        Err(RuntimeError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    decode_p384_pubkey_str(&raw)
        .map(Some)
        .map_err(|_| RuntimeError::InvalidKey {
            path: path.display().to_string(),
            reason: "invalid P-384 public key (expected SPKI PEM or 97-byte SEC1 base64)",
        })
}

fn load_mldsa87_pub(path: &Path) -> Result<ml_dsa_87::PublicKey, RuntimeError> {
    let raw = read_local_text_bounded(path, MAX_KEY_FILE_BYTES)?;
    decode_mldsa87_pubkey_b64(raw.trim()).map_err(|_| RuntimeError::InvalidKey {
        path: path.display().to_string(),
        reason: "invalid base64 ML-DSA-87 public key",
    })
}

fn load_device_ed25519_signing_key(path: &Path) -> Result<SigningKey, RuntimeError> {
    let raw = read_local_text_bounded(path, MAX_KEY_FILE_BYTES)?;
    let bytes =
        Zeroizing::new(
            BASE64
                .decode(raw.trim())
                .map_err(|_| RuntimeError::InvalidKey {
                    path: path.display().to_string(),
                    reason: "invalid base64 device Ed25519 signing key",
                })?,
        );
    if bytes.len() != 32 {
        return Err(RuntimeError::InvalidKey {
            path: path.display().to_string(),
            reason: "device Ed25519 seed must be 32 raw bytes",
        });
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&seed))
}

fn load_device_p384_signing_key_optional(
    path: &Path,
) -> Result<Option<EcdsaKeyPair>, RuntimeError> {
    let raw = match read_local_text_bounded(path, MAX_KEY_FILE_BYTES) {
        Ok(r) => r,
        Err(RuntimeError::Io(e)) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let trimmed = raw.trim();
    let der_b64: Zeroizing<String> =
        if let Some(rest) = trimmed.strip_prefix("-----BEGIN PRIVATE KEY-----") {
            let Some((body, _)) = rest.split_once("-----END PRIVATE KEY-----") else {
                return Err(RuntimeError::InvalidKey {
                    path: path.display().to_string(),
                    reason: "truncated P-384 PKCS#8 PEM private key",
                });
            };
            Zeroizing::new(body.chars().filter(|c| !c.is_ascii_whitespace()).collect())
        } else {
            Zeroizing::new(trimmed.to_string())
        };
    let der = Zeroizing::new(BASE64.decode(der_b64.as_bytes()).map_err(|_| {
        RuntimeError::InvalidKey {
            path: path.display().to_string(),
            reason: "invalid base64 device P-384 PKCS#8 signing key",
        }
    })?);
    let rng = SystemRandom::new();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &der, &rng)
        .map(Some)
        .map_err(|_| RuntimeError::InvalidKey {
            path: path.display().to_string(),
            reason: "invalid device P-384 PKCS#8 private key",
        })
}

struct BoundedEnvelopeBatch<T>(Vec<SignedEnvelope<T>>);

impl<'de, T: DeserializeOwned> Deserialize<'de> for BoundedEnvelopeBatch<T> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        struct BatchVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: DeserializeOwned> Visitor<'de> for BatchVisitor<T> {
            type Value = BoundedEnvelopeBatch<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON array of signed enterprise envelopes")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<SignedEnvelope<T>>()? {
                    if items.len() >= MAX_ENVELOPES_PER_BATCH {
                        return Err(de::Error::custom(format!(
                            "envelope batch exceeds maximum {MAX_ENVELOPES_PER_BATCH} items"
                        )));
                    }
                    items.push(item);
                }
                Ok(BoundedEnvelopeBatch(items))
            }
        }

        deserializer.deserialize_seq(BatchVisitor(std::marker::PhantomData))
    }
}

/// Parses either a single `SignedEnvelope<T>` or a bounded JSON array directly from
/// raw bytes without pre-parsing into `serde_json::Value` (preserving duplicate-key,
/// nesting-depth, and per-envelope size enforcement).
fn parse_envelopes_strict<T: DeserializeOwned>(
    bytes: &[u8],
) -> Result<Vec<SignedEnvelope<T>>, RuntimeError> {
    if bytes.len() > MAX_RESPONSE_BYTES.max(MAX_CONFIG_BYTES) {
        return Err(RuntimeError::Envelope(EnvelopeError::InvalidEnvelope(
            "envelope response exceeds maximum size".into(),
        )));
    }
    let first = bytes
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        .ok_or_else(|| {
            RuntimeError::Envelope(EnvelopeError::InvalidEnvelope(
                "empty envelope response".into(),
            ))
        })?;
    if first == b'[' {
        let batch: BoundedEnvelopeBatch<T> = serde_json::from_slice(bytes)?;
        Ok(batch.0)
    } else if first == b'{' {
        if bytes.len() > MAX_ENVELOPE_JSON_BYTES {
            return Err(RuntimeError::Envelope(EnvelopeError::InvalidEnvelope(
                format!("envelope JSON exceeds {MAX_ENVELOPE_JSON_BYTES} bytes"),
            )));
        }
        let single: SignedEnvelope<T> = serde_json::from_slice(bytes)?;
        Ok(vec![single])
    } else {
        Err(RuntimeError::Envelope(EnvelopeError::InvalidEnvelope(
            "expected JSON object or array of signed envelopes".into(),
        )))
    }
}

fn parse_policy_envelopes(bytes: &[u8]) -> Result<Vec<SignedPolicyEnvelope>, RuntimeError> {
    parse_envelopes_strict(bytes)
}

fn parse_action_envelopes(bytes: &[u8]) -> Result<Vec<SignedActionEnvelope>, RuntimeError> {
    parse_envelopes_strict(bytes)
}

/// Runs a single fail-closed sync cycle.
///
/// Unmanaged or missing enrollment configs return `Ok(SyncReport::Unmanaged)` immediately
/// with zero sockets opened and zero files written (`ADR-ENT-001`).
pub fn sync_once(
    paths: &RuntimePaths,
    subject: &SubjectContext,
    executor: &mut impl ActionExecutor,
    now: DateTime<Utc>,
    os_version: &str,
    hostname: &str,
) -> Result<SyncReport, RuntimeError> {
    let cfg = match DaemonConfig::load_or_unmanaged(&paths.enrolled_config_path) {
        StartupDecision::FastExitUnmanaged { reason } => {
            return Ok(SyncReport::Unmanaged { reason });
        }
        StartupDecision::RunManaged(cfg) => cfg,
    };

    let org_id = cfg
        .org_id
        .as_deref()
        .ok_or(RuntimeError::MissingConfig("org_id"))?;
    let policy_url = cfg
        .policy_url
        .as_deref()
        .ok_or(RuntimeError::MissingConfig("policy_url"))?;
    let ca_pin = cfg
        .org_tls_ca_pem_sha256
        .as_deref()
        .ok_or(RuntimeError::MissingConfig("org_tls_ca_pem_sha256"))?;

    let ca_pem = read_local_text_bounded(&paths.org_ca_pem_path, MAX_CA_PEM_BYTES)?;
    let ca_der = parse_pem_cert_der(&ca_pem)?;
    let tls_cfg = build_tls13_pinned_config(ca_der, ca_pin)?;

    let org_ed_vk = load_ed25519_pub_optional(&paths.org_ed25519_pub_path)?;
    let org_p384_path = paths.org_ed25519_pub_path.with_file_name("org-p384.pub");
    let org_p384_pk = load_p384_pub_optional(&org_p384_path)?;
    let org_ml_pk = load_mldsa87_pub(&paths.org_mldsa87_pub_path)?;

    if let Some(expected_ed_id) = cfg.org_ed25519_key_id.as_deref() {
        let ed_vk = org_ed_vk.as_ref().ok_or_else(|| RuntimeError::InvalidKey {
            path: paths.org_ed25519_pub_path.display().to_string(),
            reason: "missing org_ed25519.pub required by configured pin",
        })?;
        let actual = ed25519_key_id(ed_vk);
        if !bool::from(actual.as_bytes().ct_eq(expected_ed_id.as_bytes())) {
            return Err(RuntimeError::InvalidKey {
                path: paths.org_ed25519_pub_path.display().to_string(),
                reason: "org_ed25519_key_id mismatch against configured pin",
            });
        }
    }
    if let Some(expected_ml_id) = cfg.org_mldsa87_key_id.as_deref() {
        let actual = mldsa87_key_id(&org_ml_pk);
        if !bool::from(actual.as_bytes().ct_eq(expected_ml_id.as_bytes())) {
            return Err(RuntimeError::InvalidKey {
                path: paths.org_mldsa87_pub_path.display().to_string(),
                reason: "org_mldsa87_key_id mismatch against configured pin",
            });
        }
    }
    let org_keys = OrgVerifyingKeys {
        ed25519: org_ed_vk.as_ref(),
        p384_sec1: org_p384_pk.as_ref(),
        mldsa87: &org_ml_pk,
    };

    let mut state = DaemonState::load_from_path(&paths.state_path)?;
    if let Some(ref existing_org) = state.org_id {
        if existing_org != org_id {
            return Err(RuntimeError::Envelope(EnvelopeError::InvalidEnvelope(
                format!("state org_id '{existing_org}' mismatches enrolled org_id '{org_id}'"),
            )));
        }
    } else {
        state.org_id = Some(org_id.to_string());
    }
    if let Some(ref cfg_dev) = cfg.device_id {
        if let Some(ref existing_dev) = state.device_id {
            if existing_dev != cfg_dev {
                return Err(RuntimeError::Envelope(EnvelopeError::InvalidEnvelope(
                    format!("state device_id '{existing_dev}' mismatches enrolled device_id '{cfg_dev}'"),
                )));
            }
        } else {
            state.device_id = Some(cfg_dev.clone());
        }
    }

    // 1. Fetch & profile-verify signed policy bundle(s) with per-scope epoch monotonicity.
    let policy_bytes = fetch_https_get(policy_url, std::sync::Arc::clone(&tls_cfg))?;
    let envelopes = parse_policy_envelopes(&policy_bytes)?;
    let mut verified_payloads: Vec<PolicyPayload> = Vec::with_capacity(envelopes.len());
    for env in &envelopes {
        let mut opts = VerifyOptions::at(now);
        opts.expected_org_id = Some(org_id.to_string());
        opts.min_epoch = state
            .last_policy_epochs_by_scope
            .get(&env.payload.scope)
            .copied();
        verified_payloads.push(verify_policy_envelope_with_keys(env, &org_keys, &opts)?.clone());
    }

    // 2. Resolve multi-layer policy + enforce Hardening Floor.
    let eff = resolve_and_merge_policy_bundles(&verified_payloads, subject)?;
    write_policy_atomic(&paths.managed_policy_path, &eff.browser_policy)?;

    // Always write the USBGuard drop-in so revoked rules (empty list) are cleared on disk.
    write_bytes_atomic(
        &paths.usbguard_dropin_path,
        eff.usbguard_dropin.as_bytes(),
        0o644,
    )?;

    let nft_dropin = compile_enterprise_nftables_set(&eff.network_onc.allowed_enterprise_cidrs)?;
    write_bytes_atomic(&paths.nftables_dropin_path, nft_dropin.as_bytes(), 0o640)?;

    let onc_json = validate_and_compile_onc(&eff.network_onc)?;
    let mut onc_bytes = serde_json::to_vec_pretty(&onc_json)?;
    onc_bytes.push(b'\n');
    write_bytes_atomic(&paths.onc_output_path, &onc_bytes, 0o640)?;

    // Render enterprise-mirror.conf strictly from the scope-filtered effective policy.
    let mirror_active = if let Some(exp) = eff.offutt_expires_at {
        if let Some(conf) =
            render_enterprise_mirror_conf_effective(&eff.offutt, exp, eff.max_policy_epoch)
        {
            write_bytes_atomic(&paths.enterprise_mirror_conf_path, conf.as_bytes(), 0o644)?;
            true
        } else {
            let _ = fs::remove_file(&paths.enterprise_mirror_conf_path);
            false
        }
    } else {
        let _ = fs::remove_file(&paths.enterprise_mirror_conf_path);
        false
    };

    for p in &verified_payloads {
        state.advance_scope_policy_epoch(&p.scope, p.policy_epoch)?;
    }
    state.advance_policy_epoch(eff.max_policy_epoch)?;
    state.save_atomic(&paths.state_path)?;

    // 3. Optional bounded lifecycle actions + signed receipts + RFC 5425 syslog.
    let mut actions_executed = 0usize;
    let mut receipts_acked = 0usize;
    let mut syslog_sent = 0usize;
    let syslog_host = cfg.syslog_tls_host.as_deref();

    if let Some(actions_url) = cfg.actions_url.as_deref() {
        let dev_p384_path = paths
            .device_ed25519_key_path
            .with_file_name("device-p384.key");
        let dev_p384_kp = load_device_p384_signing_key_optional(&dev_p384_path)?;
        let dev_ed_sk = if dev_p384_kp.is_none() {
            Some(load_device_ed25519_signing_key(
                &paths.device_ed25519_key_path,
            )?)
        } else {
            None
        };
        let device_key = match (dev_p384_kp.as_ref(), dev_ed_sk.as_ref()) {
            (Some(kp), _) => DeviceReceiptKey::P384(kp),
            (None, Some(sk)) => DeviceReceiptKey::Ed25519(sk),
            (None, None) => unreachable!("checked above"),
        };
        let action_bytes = fetch_https_get(actions_url, std::sync::Arc::clone(&tls_cfg))?;
        let mut action_envs = parse_action_envelopes(&action_bytes)?;
        action_envs.sort_by_key(|e| e.payload.action_seq);
        for env in &action_envs {
            if env.payload.action_seq <= state.last_action_seq {
                continue;
            }
            let signed_receipt = match process_signed_action_with_keys(
                env,
                &org_keys,
                device_key,
                &mut state,
                executor,
                now,
                os_version,
                hostname,
                eff.telemetry.tier,
                |s| {
                    s.save_atomic(&paths.state_path).map_err(|_| {
                        ActionError::InvalidBinding("failed to persist state before action")
                    })
                },
            ) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!(
                        "titanium-entd: skipping action seq={} id={}: {err}",
                        env.payload.action_seq, env.payload.action_id
                    );
                    continue;
                }
            };
            actions_executed += 1;

            if let Some(ack_base) = cfg.ack_base_url.as_deref() {
                let ack_url = format!(
                    "{}{}",
                    ack_base.trim_end_matches('/'),
                    signed_receipt.ack_path
                );
                let body = serde_json::to_vec(&signed_receipt)?;
                match fetch_https_post_json(&ack_url, std::sync::Arc::clone(&tls_cfg), &body) {
                    Ok(_) => receipts_acked += 1,
                    Err(err) => eprintln!("titanium-entd: receipt ack failed for {ack_url}: {err}"),
                }
            }
            if eff.telemetry.syslog_tls_enabled {
                if let (Some(host), Some(line)) =
                    (syslog_host, signed_receipt.syslog_event.as_deref())
                {
                    match send_rfc5424_over_tls(host, std::sync::Arc::clone(&tls_cfg), line) {
                        Ok(()) => syslog_sent += 1,
                        Err(err) => eprintln!("titanium-entd: syslog send failed: {err}"),
                    }
                }
            }
        }
    }

    // 4. Optional RFC 5425 health heartbeat.
    if eff.telemetry.syslog_tls_enabled && eff.telemetry.tier != TelemetryTier::None {
        if let Some(host) = syslog_host {
            let hb = TelemetryRecord::Health(HealthTelemetry {
                org_id: eff.org_id.clone(),
                device_id: state.device_id.clone().unwrap_or_else(|| "unknown".into()),
                os_version: os_version.to_string(),
                channel: eff.offutt.channel.clone(),
                policy_epoch: state.last_policy_epoch,
                boot_slot: 'A',
                verity_ok: true,
                disk_free_pct: 50,
            });
            if let Some(line) =
                format_rfc5424(eff.telemetry.tier, now, hostname, std::process::id(), &hb)?
            {
                send_rfc5424_over_tls(host, std::sync::Arc::clone(&tls_cfg), &line)?;
                syslog_sent += 1;
            }
        }
    }

    Ok(SyncReport::Managed {
        org_id: eff.org_id,
        policy_epoch: state.last_policy_epoch,
        floor_violations: eff.violations.len(),
        actions_executed,
        receipts_acked,
        syslog_sent,
        mirror_active,
    })
}

/// Runs periodic sync loop (or single pass when `once` is true).
///
/// In daemon mode (`!once`), transient errors are logged and retried with bounded
/// exponential backoff so temporary network outages at boot never kill the daemon.
pub fn run_daemon_loop(
    paths: &RuntimePaths,
    subject: &SubjectContext,
    executor: &mut impl ActionExecutor,
    os_version: &str,
    hostname: &str,
    interval_secs: u64,
    once: bool,
) -> Result<SyncReport, RuntimeError> {
    let clamped = interval_secs.clamp(MIN_SYNC_INTERVAL_SECS, MAX_SYNC_INTERVAL_SECS);
    let mut backoff_secs = 15u64.min(clamped);
    loop {
        match sync_once(paths, subject, executor, Utc::now(), os_version, hostname) {
            Ok(report) => {
                backoff_secs = 15u64.min(clamped);
                if once || matches!(report, SyncReport::Unmanaged { .. }) {
                    return Ok(report);
                }
                thread::sleep(Duration::from_secs(clamped));
            }
            Err(err) if once => return Err(err),
            Err(err) => {
                eprintln!(
                    "titanium-entd: transient sync failure (retrying in {backoff_secs}s): {err}"
                );
                thread::sleep(Duration::from_secs(backoff_secs));
                backoff_secs = (backoff_secs.saturating_mul(2)).min(clamped);
            }
        }
    }
}
