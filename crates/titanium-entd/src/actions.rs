//! Bounded lifecycle action dispatcher and signed completion receipt emitter (`ADR-ENT-006`).
//!
//! Strictly executes only the 5 allowlisted actions (`FORCE_OTA_CHECK`, `LOCK_SESSION`,
//! `REVOKE_AUTH_LEASE`, `REBOOT_SCHEDULED`, `REMOTE_WIPE`) after verifying profile-mandated
//! signatures (`hybrid_ed25519_mldsa87`, `hybrid_p384_mldsa87`, or `pure_mldsa87`),
//! device/org/TPM-EK binding, expiry, and strictly monotonic `action_seq`. Never spawns `/bin/sh`.

use crate::config::DaemonState;
use crate::envelope::TelemetryTier;
use crate::envelope::{
    canonical_json_bytes, ed25519_key_id, p384_key_id, verify_action_envelope_with_keys,
    ActionPayload, EnvelopeError, LifecycleAction, OrgVerifyingKeys, SignedActionEnvelope,
    VerifyOptions, MAX_REBOOT_GRACE_SECONDS, P384_PUBKEY_SEC1_LEN,
};
use crate::telemetry::{format_rfc5424, SecurityAuditTelemetry, TelemetryError, TelemetryRecord};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use fips204::ml_dsa_87;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const RECEIPT_SCHEMA: &str = "titanium-receipt-v1";
pub const RECEIPT_DOMAIN_PREFIX: &[u8] = b"titanium-receipt-v1:";

#[derive(Debug, Error)]
pub enum ActionError {
    #[error("action envelope verification failed: {0}")]
    Verify(#[from] EnvelopeError),
    #[error("missing or invalid local device binding: {0}")]
    InvalidBinding(&'static str),
    #[error("reboot grace_seconds {0} exceeds maximum {MAX_REBOOT_GRACE_SECONDS}")]
    InvalidGraceSeconds(u32),
    #[error("unsafe action_id for receipt path: {0}")]
    InvalidActionId(String),
    #[error("device receipt signing failed: {0}")]
    SigningFailed(&'static str),
    #[error("telemetry formatting error: {0}")]
    Telemetry(#[from] TelemetryError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Executed,
    Deferred,
    Failed,
}

/// Abstract IPC executor for bounded actions (D-Bus in production, mock in unit tests).
pub trait ActionExecutor {
    fn force_ota_check(&mut self) -> ActionStatus;
    fn lock_session(&mut self) -> ActionStatus;
    fn revoke_auth_lease(&mut self, reason: Option<&str>) -> ActionStatus;
    fn schedule_reboot(&mut self, grace_seconds: u32, reason: Option<&str>) -> ActionStatus;
    fn initiate_remote_wipe(&mut self, reason: Option<&str>) -> ActionStatus;
}

/// Canonical receipt payload signed by the device Ed25519 key for `/v1/actions/{id}/ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionReceipt {
    pub schema: String,
    pub org_id: String,
    pub device_id: String,
    pub action_id: String,
    pub action_seq: u64,
    pub action: LifecycleAction,
    pub status: ActionStatus,
    #[serde(with = "crate::envelope::rfc3339_utc_secs")]
    pub completed_at: DateTime<Utc>,
}

/// Signed receipt envelope returned for `/v1/actions/{action_id}/ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedActionReceipt {
    pub receipt: ActionReceipt,
    pub ack_path: String,
    pub device_key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_signature_ed25519_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_signature_p384_b64: Option<String>,
    pub syslog_event: Option<String>,
}

/// Device signing key used to sign completion receipts (`Ed25519` or `ECDSA P-384`).
#[derive(Clone, Copy)]
pub enum DeviceReceiptKey<'a> {
    Ed25519(&'a SigningKey),
    P384(&'a EcdsaKeyPair),
}

/// Validates and builds the relative ack endpoint path `/v1/actions/{action_id}/ack`.
pub fn action_ack_path(action_id: &str) -> Result<String, ActionError> {
    if action_id.is_empty()
        || action_id.len() > 128
        || action_id == "."
        || action_id == ".."
        || action_id.starts_with('.')
        || action_id.ends_with('.')
        || action_id.contains("..")
        || !action_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ActionError::InvalidActionId(action_id.to_string()));
    }
    Ok(format!("/v1/actions/{action_id}/ack"))
}

/// Signs an `ActionReceipt` with Ed25519 over domain prefix `titanium-receipt-v1:`.
pub fn sign_receipt(
    receipt: &ActionReceipt,
    device_signing_key: &SigningKey,
) -> Result<(String, String), ActionError> {
    let canon = canonical_json_bytes(receipt)?;
    let mut msg = Vec::with_capacity(RECEIPT_DOMAIN_PREFIX.len() + canon.len());
    msg.extend_from_slice(RECEIPT_DOMAIN_PREFIX);
    msg.extend_from_slice(&canon);
    let sig = device_signing_key.sign(&msg);
    let key_id = ed25519_key_id(&device_signing_key.verifying_key());
    Ok((key_id, BASE64.encode(sig.to_bytes())))
}

/// Signs an `ActionReceipt` with `ECDSA P-384 + SHA-384` (96-byte IEEE P1363 base64)
/// over domain prefix `titanium-receipt-v1:`.
pub fn sign_receipt_p384(
    receipt: &ActionReceipt,
    device_p384_key: &EcdsaKeyPair,
) -> Result<(String, String), ActionError> {
    let canon = canonical_json_bytes(receipt)?;
    let mut msg = Vec::with_capacity(RECEIPT_DOMAIN_PREFIX.len() + canon.len());
    msg.extend_from_slice(RECEIPT_DOMAIN_PREFIX);
    msg.extend_from_slice(&canon);
    let rng = SystemRandom::new();
    let sig = device_p384_key
        .sign(&rng, &msg)
        .map_err(|_| ActionError::SigningFailed("ECDSA P-384 receipt signing failed"))?;
    let pk_bytes: [u8; P384_PUBKEY_SEC1_LEN] = device_p384_key
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| ActionError::SigningFailed("device P-384 public key must be 97-byte SEC1"))?;
    let key_id = p384_key_id(&pk_bytes);
    Ok((key_id, BASE64.encode(sig.as_ref())))
}

/// Executes a verified action envelope using profile-aware `OrgVerifyingKeys` and
/// `DeviceReceiptKey`, persists state via `persist_state` BEFORE invoking `executor`,
/// and emits a signed receipt plus optional RFC 5424 security audit line.
#[allow(clippy::too_many_arguments)]
pub fn process_signed_action_with_keys<E: ActionExecutor, F>(
    envelope: &SignedActionEnvelope,
    org_keys: &OrgVerifyingKeys<'_>,
    device_key: DeviceReceiptKey<'_>,
    state: &mut DaemonState,
    executor: &mut E,
    now: DateTime<Utc>,
    os_version: &str,
    hostname: &str,
    telemetry_tier: TelemetryTier,
    persist_state: F,
) -> Result<SignedActionReceipt, ActionError>
where
    F: FnOnce(&DaemonState) -> Result<(), ActionError>,
{
    let expected_org = state
        .org_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(ActionError::InvalidBinding("missing org_id"))?;
    let expected_dev = state
        .device_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or(ActionError::InvalidBinding("missing device_id"))?;
    let expected_ek = state
        .tpm_ek_sha256
        .as_deref()
        .filter(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or(ActionError::InvalidBinding(
            "missing or invalid tpm_ek_sha256",
        ))?;

    let mut opts = VerifyOptions::at(now);
    opts.expected_org_id = Some(expected_org.to_string());
    opts.expected_device_id = Some(expected_dev.to_string());
    opts.expected_tpm_ek_sha256 = Some(expected_ek.to_string());
    opts.last_action_seq = Some(state.last_action_seq);

    let payload: &ActionPayload = verify_action_envelope_with_keys(envelope, org_keys, &opts)?;

    let grace_seconds = payload.params.grace_seconds.unwrap_or(0);
    if grace_seconds > MAX_REBOOT_GRACE_SECONDS {
        return Err(ActionError::InvalidGraceSeconds(grace_seconds));
    }
    let ack_path = action_ack_path(&payload.action_id)?;

    // Advance AND durably persist monotonic sequence BEFORE side effects so crash-loops
    // cannot replay an action.
    state.last_action_seq = payload.action_seq;
    persist_state(state)?;

    let reason = payload.params.reason.as_deref();
    let status = match payload.action {
        LifecycleAction::ForceOtaCheck => executor.force_ota_check(),
        LifecycleAction::LockSession => executor.lock_session(),
        LifecycleAction::RevokeAuthLease => executor.revoke_auth_lease(reason),
        LifecycleAction::RebootScheduled => executor.schedule_reboot(grace_seconds, reason),
        LifecycleAction::RemoteWipe => executor.initiate_remote_wipe(reason),
    };

    let receipt = ActionReceipt {
        schema: RECEIPT_SCHEMA.to_string(),
        org_id: payload.org_id.clone(),
        device_id: payload.target_device_id.clone(),
        action_id: payload.action_id.clone(),
        action_seq: payload.action_seq,
        action: payload.action,
        status,
        completed_at: now,
    };
    let (device_key_id, device_signature_ed25519_b64, device_signature_p384_b64) = match device_key
    {
        DeviceReceiptKey::Ed25519(sk) => {
            let (kid, sig) = sign_receipt(&receipt, sk)?;
            (kid, Some(sig), None)
        }
        DeviceReceiptKey::P384(kp) => {
            let (kid, sig) = sign_receipt_p384(&receipt, kp)?;
            (kid, None, Some(sig))
        }
    };

    let syslog_event = format_rfc5424(
        telemetry_tier,
        now,
        hostname,
        std::process::id(),
        &TelemetryRecord::SecurityAudit(SecurityAuditTelemetry {
            org_id: receipt.org_id.clone(),
            device_id: receipt.device_id.clone(),
            os_version: os_version.to_string(),
            policy_epoch: state.last_policy_epoch,
            verity_ok: true,
            event_code: "ACTION_RECEIPT".to_string(),
            usbguard_deny_count: 0,
            avc_deny_count: 0,
            nft_drop_count: 0,
            message: format!(
                "action={} seq={} status={:?}",
                receipt.action.as_str(),
                receipt.action_seq,
                receipt.status
            ),
        }),
    )?;

    Ok(SignedActionReceipt {
        receipt,
        ack_path,
        device_key_id,
        device_signature_ed25519_b64,
        device_signature_p384_b64,
        syslog_event,
    })
}

/// Executes a verified action envelope, updates monotonic `state.last_action_seq`,
/// persists state via `persist_state` BEFORE invoking `executor`, and emits a signed
/// receipt plus optional RFC 5424 security audit line.
#[allow(clippy::too_many_arguments)]
pub fn process_signed_action_with_persist<E: ActionExecutor, F>(
    envelope: &SignedActionEnvelope,
    org_ed_vk: &VerifyingKey,
    org_mldsa_pk: &ml_dsa_87::PublicKey,
    device_signing_key: &SigningKey,
    state: &mut DaemonState,
    executor: &mut E,
    now: DateTime<Utc>,
    os_version: &str,
    hostname: &str,
    telemetry_tier: TelemetryTier,
    persist_state: F,
) -> Result<SignedActionReceipt, ActionError>
where
    F: FnOnce(&DaemonState) -> Result<(), ActionError>,
{
    let org_keys = OrgVerifyingKeys {
        ed25519: Some(org_ed_vk),
        p384_sec1: None,
        mldsa87: org_mldsa_pk,
    };
    process_signed_action_with_keys(
        envelope,
        &org_keys,
        DeviceReceiptKey::Ed25519(device_signing_key),
        state,
        executor,
        now,
        os_version,
        hostname,
        telemetry_tier,
        persist_state,
    )
}

/// Convenience wrapper for `process_signed_action_with_persist` without an external persist hook.
#[allow(clippy::too_many_arguments)]
pub fn process_signed_action<E: ActionExecutor>(
    envelope: &SignedActionEnvelope,
    org_ed_vk: &VerifyingKey,
    org_mldsa_pk: &ml_dsa_87::PublicKey,
    device_signing_key: &SigningKey,
    state: &mut DaemonState,
    executor: &mut E,
    now: DateTime<Utc>,
    os_version: &str,
    hostname: &str,
    telemetry_tier: TelemetryTier,
) -> Result<SignedActionReceipt, ActionError> {
    process_signed_action_with_persist(
        envelope,
        org_ed_vk,
        org_mldsa_pk,
        device_signing_key,
        state,
        executor,
        now,
        os_version,
        hostname,
        telemetry_tier,
        |_| Ok(()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{decode_ed25519_pubkey_b64, decode_mldsa87_pubkey_b64};
    use ed25519_dalek::Verifier;
    use serde_json::Value;

    const FIXTURE_JSON: &str = include_str!("../tests/fixtures/enterprise_vectors.json");

    #[derive(Default)]
    struct MockExecutor {
        calls: Vec<String>,
    }

    impl ActionExecutor for MockExecutor {
        fn force_ota_check(&mut self) -> ActionStatus {
            self.calls.push("FORCE_OTA_CHECK".into());
            ActionStatus::Executed
        }
        fn lock_session(&mut self) -> ActionStatus {
            self.calls.push("LOCK_SESSION".into());
            ActionStatus::Executed
        }
        fn revoke_auth_lease(&mut self, reason: Option<&str>) -> ActionStatus {
            self.calls
                .push(format!("REVOKE_AUTH_LEASE:{}", reason.unwrap_or("")));
            ActionStatus::Executed
        }
        fn schedule_reboot(&mut self, grace_seconds: u32, _reason: Option<&str>) -> ActionStatus {
            self.calls.push(format!("REBOOT_SCHEDULED:{grace_seconds}"));
            ActionStatus::Deferred
        }
        fn initiate_remote_wipe(&mut self, _reason: Option<&str>) -> ActionStatus {
            self.calls.push("REMOTE_WIPE".into());
            ActionStatus::Executed
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn executes_verified_action_emits_signed_receipt_and_blocks_replay() {
        let fix: Value = serde_json::from_str(FIXTURE_JSON).unwrap();
        let org_ed_vk =
            decode_ed25519_pubkey_b64(fix["ed25519_pubkey_b64"].as_str().unwrap()).unwrap();
        let org_ml_pk =
            decode_mldsa87_pubkey_b64(fix["mldsa87_pubkey_b64"].as_str().unwrap()).unwrap();
        let now = DateTime::parse_from_rfc3339(fix["verify_now"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
        let env: SignedActionEnvelope =
            serde_json::from_value(fix["action"]["envelope"].clone()).unwrap();

        let dev_sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let mut state = DaemonState {
            org_id: Some("corp.example".into()),
            device_id: Some("d-7f3a91c0".into()),
            tpm_ek_sha256: Some("b".repeat(64)),
            last_enroll_epoch: 1,
            last_policy_epoch: 42,
            last_action_seq: 18,
            ..DaemonState::default()
        };
        let mut exec = MockExecutor::default();

        let signed = process_signed_action(
            &env,
            &org_ed_vk,
            &org_ml_pk,
            &dev_sk,
            &mut state,
            &mut exec,
            now,
            "2026.12.15.4",
            "wks-001",
            TelemetryTier::SecurityAudit,
        )
        .unwrap();

        assert_eq!(state.last_action_seq, 19);
        assert_eq!(exec.calls, vec!["REVOKE_AUTH_LEASE:offboarding_ticket_418"]);
        assert_eq!(signed.ack_path, "/v1/actions/act-20261220-00019/ack");
        assert_eq!(signed.receipt.status, ActionStatus::Executed);
        assert!(signed.syslog_event.unwrap().contains("ACTION_RECEIPT"));

        // Verify device signature on receipt.
        let canon = canonical_json_bytes(&signed.receipt).unwrap();
        let mut msg = RECEIPT_DOMAIN_PREFIX.to_vec();
        msg.extend_from_slice(&canon);
        let sig_bytes: [u8; 64] = BASE64
            .decode(signed.device_signature_ed25519_b64.as_deref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        dev_sk.verifying_key().verify(&msg, &sig).unwrap();

        // Replaying the exact same envelope MUST fail closed.
        assert!(process_signed_action(
            &env,
            &org_ed_vk,
            &org_ml_pk,
            &dev_sk,
            &mut state,
            &mut exec,
            now,
            "2026.12.15.4",
            "wks-001",
            TelemetryTier::None,
        )
        .is_err());

        // Missing TPM EK binding fails closed.
        state.last_action_seq = 0;
        state.tpm_ek_sha256 = None;
        assert!(process_signed_action(
            &env,
            &org_ed_vk,
            &org_ml_pk,
            &dev_sk,
            &mut state,
            &mut exec,
            now,
            "2026.12.15.4",
            "wks-001",
            TelemetryTier::None,
        )
        .is_err());
    }

    #[test]
    fn ack_path_rejects_traversal_and_special_chars() {
        assert!(action_ack_path("act-1").is_ok());
        for bad in ["", "../etc/passwd", "a/b", "a?b=1", "a;id"] {
            assert!(action_ack_path(bad).is_err(), "expected reject for {bad:?}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn exercises_all_five_actions_grace_bounds_and_ek_mismatch() {
        use crate::envelope::{
            envelope_signing_message, mldsa87_key_id, ActionParams, ACTION_MLDSA_CONTEXT,
            ACTION_SCHEMA,
        };
        use chrono::TimeZone;
        use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner};

        let org_ed_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let org_ed_vk = org_ed_sk.verifying_key();
        let (org_ml_pk, org_ml_sk) = ml_dsa_87::KG::try_keygen().expect("ml-dsa-87 keygen");
        let dev_sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let ek = "c".repeat(64);

        let sign_action =
            |seq: u64, action: LifecycleAction, grace_seconds: Option<u32>, target_ek: &str| {
                let payload = ActionPayload {
                    schema: ACTION_SCHEMA.into(),
                    org_id: "corp.example".into(),
                    action_id: format!("act-{seq}"),
                    target_device_id: "dev-all-5".into(),
                    tpm_ek_sha256: target_ek.to_string(),
                    action_seq: seq,
                    action,
                    params: ActionParams {
                        reason: Some("sprint_test".into()),
                        grace_seconds,
                    },
                    issued_at: now - chrono::Duration::seconds(60),
                    expires_at: now + chrono::Duration::seconds(3600),
                };
                let msg = envelope_signing_message(&payload).unwrap();
                let ed_sig = org_ed_sk.sign(&msg);
                let ml_sig = org_ml_sk
                    .try_sign(&msg, ACTION_MLDSA_CONTEXT)
                    .expect("ml-dsa-87 sign");
                SignedActionEnvelope {
                    payload,
                    signing_profile: None,
                    key_id: Some(ed25519_key_id(&org_ed_vk)),
                    p384_key_id: None,
                    pqc_key_id: mldsa87_key_id(&org_ml_pk),
                    signature_ed25519_b64: Some(BASE64.encode(ed_sig.to_bytes())),
                    signature_p384_b64: None,
                    signature_ml_dsa_87_b64: BASE64.encode(ml_sig),
                }
            };

        let mut state = DaemonState {
            org_id: Some("corp.example".into()),
            device_id: Some("dev-all-5".into()),
            tpm_ek_sha256: Some(ek.clone()),
            last_enroll_epoch: 1,
            last_policy_epoch: 1,
            last_action_seq: 0,
            ..DaemonState::default()
        };
        let mut exec = MockExecutor::default();

        let seq_cases = [
            (1, LifecycleAction::ForceOtaCheck, None),
            (2, LifecycleAction::LockSession, None),
            (3, LifecycleAction::RevokeAuthLease, None),
            (4, LifecycleAction::RebootScheduled, Some(300)),
            (5, LifecycleAction::RemoteWipe, None),
        ];
        for (seq, act, grace) in seq_cases {
            let env = sign_action(seq, act, grace, &ek);
            let rec = process_signed_action(
                &env,
                &org_ed_vk,
                &org_ml_pk,
                &dev_sk,
                &mut state,
                &mut exec,
                now,
                "2026.12.15.4",
                "wks-002",
                TelemetryTier::SecurityAudit,
            )
            .unwrap();
            assert_eq!(rec.receipt.action, act);
            assert_eq!(rec.receipt.action_seq, seq);
            assert_eq!(state.last_action_seq, seq);
        }

        // Reboot grace_seconds > 86400 rejected.
        let bad_grace = sign_action(
            6,
            LifecycleAction::RebootScheduled,
            Some(MAX_REBOOT_GRACE_SECONDS + 1),
            &ek,
        );
        assert!(process_signed_action(
            &bad_grace,
            &org_ed_vk,
            &org_ml_pk,
            &dev_sk,
            &mut state,
            &mut exec,
            now,
            "2026.12.15.4",
            "wks-002",
            TelemetryTier::None,
        )
        .is_err());

        // RemoteWipe with mismatched TPM EK rejected.
        let bad_ek = sign_action(7, LifecycleAction::RemoteWipe, None, &"d".repeat(64));
        assert!(process_signed_action(
            &bad_ek,
            &org_ed_vk,
            &org_ml_pk,
            &dev_sk,
            &mut state,
            &mut exec,
            now,
            "2026.12.15.4",
            "wks-002",
            TelemetryTier::None,
        )
        .is_err());
        assert_eq!(exec.calls.len(), 5);
        assert_eq!(exec.calls[3], "REBOOT_SCHEDULED:300");
        assert_eq!(exec.calls[4], "REMOTE_WIPE");
        let _ = org_ml_pk.clone().into_bytes();
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn verifies_offutt_cross_crate_receipt_vector_byte_for_byte() {
        let fix: Value = serde_json::from_str(FIXTURE_JSON).unwrap();
        let entry = &fix["receipt"];
        let dev_vk =
            decode_ed25519_pubkey_b64(entry["device_ed25519_pubkey_b64"].as_str().unwrap())
                .unwrap();
        let wire: SignedActionReceipt = serde_json::from_value(entry["wire"].clone()).unwrap();
        assert_eq!(wire.device_key_id, entry["device_key_id"].as_str().unwrap());
        let canon = canonical_json_bytes(&wire.receipt).unwrap();
        assert_eq!(
            std::str::from_utf8(&canon).unwrap(),
            entry["canonical_json"].as_str().unwrap()
        );
        let mut msg = RECEIPT_DOMAIN_PREFIX.to_vec();
        msg.extend_from_slice(&canon);
        let sig_bytes: [u8; 64] = BASE64
            .decode(wire.device_signature_ed25519_b64.as_deref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        dev_vk.verify(&msg, &sig).unwrap();
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "ring P-384 FFI and slow PQC lattice crypto under Miri; verified natively"
    )]
    fn executes_hybrid_p384_action_and_emits_p384_signed_receipt() {
        use crate::envelope::{
            envelope_signing_message, mldsa87_key_id, ActionParams, SigningProfile,
            ACTION_MLDSA_CONTEXT, ACTION_SCHEMA, P384_SIG_LEN,
        };
        use chrono::TimeZone;
        use fips204::traits::{KeyGen, Signer as MlDsaSigner};
        use ring::signature::{
            UnparsedPublicKey, ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING,
        };

        let rng = SystemRandom::new();
        let org_p384_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let org_p384_kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            org_p384_pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let org_p384_pk: [u8; P384_PUBKEY_SEC1_LEN] =
            org_p384_kp.public_key().as_ref().try_into().unwrap();
        let (org_ml_pk, org_ml_sk) = ml_dsa_87::KG::try_keygen().unwrap();

        let dev_p384_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let dev_p384_kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            dev_p384_pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        let dev_p384_pk: [u8; P384_PUBKEY_SEC1_LEN] =
            dev_p384_kp.public_key().as_ref().try_into().unwrap();

        let now = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
        let ek = "e".repeat(64);
        let payload = ActionPayload {
            schema: ACTION_SCHEMA.into(),
            org_id: "corp.example".into(),
            action_id: "act-p384-1".into(),
            target_device_id: "dev-p384".into(),
            tpm_ek_sha256: ek.clone(),
            action_seq: 1,
            action: LifecycleAction::LockSession,
            params: ActionParams::default(),
            issued_at: now - chrono::Duration::seconds(30),
            expires_at: now + chrono::Duration::seconds(3600),
        };
        let msg = envelope_signing_message(&payload).unwrap();
        let p384_sig = org_p384_kp.sign(&rng, &msg).unwrap();
        let ml_sig = org_ml_sk.try_sign(&msg, ACTION_MLDSA_CONTEXT).unwrap();
        let env = SignedActionEnvelope {
            payload,
            signing_profile: Some(SigningProfile::HybridP384MlDsa87),
            key_id: None,
            p384_key_id: Some(p384_key_id(&org_p384_pk)),
            pqc_key_id: mldsa87_key_id(&org_ml_pk),
            signature_ed25519_b64: None,
            signature_p384_b64: Some(BASE64.encode(p384_sig.as_ref())),
            signature_ml_dsa_87_b64: BASE64.encode(ml_sig),
        };

        let mut state = DaemonState {
            org_id: Some("corp.example".into()),
            device_id: Some("dev-p384".into()),
            tpm_ek_sha256: Some(ek),
            last_enroll_epoch: 1,
            last_policy_epoch: 1,
            last_action_seq: 0,
            ..DaemonState::default()
        };
        let mut exec = MockExecutor::default();
        let org_keys = OrgVerifyingKeys {
            ed25519: None,
            p384_sec1: Some(&org_p384_pk),
            mldsa87: &org_ml_pk,
        };
        let receipt = process_signed_action_with_keys(
            &env,
            &org_keys,
            DeviceReceiptKey::P384(&dev_p384_kp),
            &mut state,
            &mut exec,
            now,
            "2026.12.31.1",
            "wks-p384",
            TelemetryTier::SecurityAudit,
            |_| Ok(()),
        )
        .unwrap();

        assert_eq!(receipt.device_key_id, p384_key_id(&dev_p384_pk));
        assert!(receipt.device_signature_ed25519_b64.is_none());
        let sig_raw = BASE64
            .decode(receipt.device_signature_p384_b64.as_deref().unwrap())
            .unwrap();
        assert_eq!(sig_raw.len(), P384_SIG_LEN);
        let canon = canonical_json_bytes(&receipt.receipt).unwrap();
        let mut r_msg = RECEIPT_DOMAIN_PREFIX.to_vec();
        r_msg.extend_from_slice(&canon);
        UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &dev_p384_pk)
            .verify(&r_msg, &sig_raw)
            .unwrap();
    }
}
