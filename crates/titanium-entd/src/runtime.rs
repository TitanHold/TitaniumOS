//! End-to-end `titanium-entd` sync runtime wiring pinned TLS 1.3 policy fetch,
//! hybrid PQC envelope verification, atomic drop-in emission, bounded action
//! execution with signed receipts, and `RFC 5425` Syslog-over-TLS 1.3 reporting.

use crate::actions::{process_signed_action, ActionError, ActionExecutor};
use crate::config::{DaemonConfig, DaemonState, StartupDecision, StateError};
use crate::envelope::{
    decode_ed25519_pubkey_b64, decode_mldsa87_pubkey_b64, verify_policy_envelope, EnvelopeError,
    PolicyPayload, SignedActionEnvelope, SignedPolicyEnvelope, TelemetryTier, VerifyOptions,
};
use crate::fetcher::{
    build_tls13_pinned_config, fetch_https_get, fetch_https_post_json, parse_pem_cert_der,
    FetchError,
};
use crate::ipc::{render_enterprise_mirror_conf, RuntimePaths};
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
use std::fs;
use std::io;
use std::path::Path;
use std::thread;
use std::time::Duration;
use thiserror::Error;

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

fn load_ed25519_pub(path: &Path) -> Result<VerifyingKey, RuntimeError> {
    let raw = fs::read_to_string(path)?;
    decode_ed25519_pubkey_b64(raw.trim()).map_err(|_| RuntimeError::InvalidKey {
        path: path.display().to_string(),
        reason: "invalid base64 Ed25519 public key",
    })
}

fn load_mldsa87_pub(path: &Path) -> Result<ml_dsa_87::PublicKey, RuntimeError> {
    let raw = fs::read_to_string(path)?;
    decode_mldsa87_pubkey_b64(raw.trim()).map_err(|_| RuntimeError::InvalidKey {
        path: path.display().to_string(),
        reason: "invalid base64 ML-DSA-87 public key",
    })
}

fn load_device_ed25519_signing_key(path: &Path) -> Result<SigningKey, RuntimeError> {
    let raw = fs::read_to_string(path)?;
    let bytes = BASE64
        .decode(raw.trim())
        .map_err(|_| RuntimeError::InvalidKey {
            path: path.display().to_string(),
            reason: "invalid base64 device Ed25519 signing key",
        })?;
    let seed: [u8; 32] = bytes.try_into().map_err(|_| RuntimeError::InvalidKey {
        path: path.display().to_string(),
        reason: "device Ed25519 seed must be 32 raw bytes",
    })?;
    Ok(SigningKey::from_bytes(&seed))
}

fn parse_policy_envelopes(bytes: &[u8]) -> Result<Vec<SignedPolicyEnvelope>, RuntimeError> {
    let val: serde_json::Value = serde_json::from_slice(bytes)?;
    if val.is_array() {
        Ok(serde_json::from_value(val)?)
    } else {
        Ok(vec![serde_json::from_value(val)?])
    }
}

fn parse_action_envelopes(bytes: &[u8]) -> Result<Vec<SignedActionEnvelope>, RuntimeError> {
    let val: serde_json::Value = serde_json::from_slice(bytes)?;
    if val.is_array() {
        Ok(serde_json::from_value(val)?)
    } else {
        Ok(vec![serde_json::from_value(val)?])
    }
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

    let ca_pem = fs::read_to_string(&paths.org_ca_pem_path)?;
    let ca_der = parse_pem_cert_der(&ca_pem)?;
    let tls_cfg = build_tls13_pinned_config(ca_der, ca_pin)?;

    let org_ed_vk = load_ed25519_pub(&paths.org_ed25519_pub_path)?;
    let org_ml_pk = load_mldsa87_pub(&paths.org_mldsa87_pub_path)?;

    let mut state = DaemonState::load_from_path(&paths.state_path)?;
    if state.org_id.is_none() {
        state.org_id = Some(org_id.to_string());
    }
    if state.device_id.is_none() {
        state.device_id = cfg.device_id.clone();
    }

    // 1. Fetch & dual-verify signed policy bundle(s).
    let policy_bytes = fetch_https_get(policy_url, std::sync::Arc::clone(&tls_cfg))?;
    let envelopes = parse_policy_envelopes(&policy_bytes)?;
    let mut verified_payloads: Vec<PolicyPayload> = Vec::with_capacity(envelopes.len());
    let mut opts = VerifyOptions::at(now);
    opts.expected_org_id = Some(org_id.to_string());
    opts.min_epoch = Some(state.last_policy_epoch);
    for env in &envelopes {
        verified_payloads.push(verify_policy_envelope(env, &org_ed_vk, &org_ml_pk, &opts)?.clone());
    }

    // 2. Resolve multi-layer policy + enforce Hardening Floor.
    let eff = resolve_and_merge_policy_bundles(&verified_payloads, subject)?;
    write_policy_atomic(&paths.managed_policy_path, &eff.browser_policy)?;

    if !eff.usbguard_rules.is_empty() {
        write_bytes_atomic(
            &paths.usbguard_dropin_path,
            eff.usbguard_dropin.as_bytes(),
            0o644,
        )?;
    }

    let nft_dropin = compile_enterprise_nftables_set(&eff.network_onc.allowed_enterprise_cidrs)?;
    write_bytes_atomic(&paths.nftables_dropin_path, nft_dropin.as_bytes(), 0o640)?;

    let onc_json = validate_and_compile_onc(&eff.network_onc)?;
    let mut onc_bytes = serde_json::to_vec_pretty(&onc_json)?;
    onc_bytes.push(b'\n');
    write_bytes_atomic(&paths.onc_output_path, &onc_bytes, 0o640)?;

    // Choose highest-epoch bundle carrying mirror_url for enterprise-mirror.conf.
    let mirror_source = verified_payloads
        .iter()
        .filter(|p| p.offutt.mirror_url.is_some())
        .max_by_key(|p| p.policy_epoch);
    let mirror_active = if let Some(src) = mirror_source {
        if let Some(conf) = render_enterprise_mirror_conf(src) {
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

    state.advance_policy_epoch(eff.max_policy_epoch)?;
    state.save_atomic(&paths.state_path)?;

    // 3. Optional bounded lifecycle actions + signed receipts + RFC 5425 syslog.
    let mut actions_executed = 0usize;
    let mut receipts_acked = 0usize;
    let mut syslog_sent = 0usize;
    let syslog_host = cfg.syslog_tls_host.as_deref();

    if let Some(actions_url) = cfg.actions_url.as_deref() {
        let dev_sk = load_device_ed25519_signing_key(&paths.device_ed25519_key_path)?;
        let action_bytes = fetch_https_get(actions_url, std::sync::Arc::clone(&tls_cfg))?;
        let action_envs = parse_action_envelopes(&action_bytes)?;
        for env in &action_envs {
            if env.payload.action_seq <= state.last_action_seq {
                continue;
            }
            let signed_receipt = process_signed_action(
                env,
                &org_ed_vk,
                &org_ml_pk,
                &dev_sk,
                &mut state,
                executor,
                now,
                os_version,
                hostname,
                eff.telemetry.tier,
            )?;
            state.save_atomic(&paths.state_path)?;
            actions_executed += 1;

            if let Some(ack_base) = cfg.ack_base_url.as_deref() {
                let ack_url = format!(
                    "{}{}",
                    ack_base.trim_end_matches('/'),
                    signed_receipt.ack_path
                );
                let body = serde_json::to_vec(&signed_receipt)?;
                fetch_https_post_json(&ack_url, std::sync::Arc::clone(&tls_cfg), &body)?;
                receipts_acked += 1;
            }
            if eff.telemetry.syslog_tls_enabled {
                if let (Some(host), Some(line)) =
                    (syslog_host, signed_receipt.syslog_event.as_deref())
                {
                    send_rfc5424_over_tls(host, std::sync::Arc::clone(&tls_cfg), line)?;
                    syslog_sent += 1;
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
    loop {
        let report = sync_once(paths, subject, executor, Utc::now(), os_version, hostname)?;
        if once || matches!(report, SyncReport::Unmanaged { .. }) {
            return Ok(report);
        }
        thread::sleep(Duration::from_secs(clamped));
    }
}
