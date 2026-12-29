//! Production runtime paths, `enterprise-mirror.conf` renderer, and lock-free action spool IPC.
//!
//! `SpoolActionExecutor` never spawns `/bin/sh` or any subprocess: it atomically writes
//! structured JSON action request descriptors under `/run/titaniumos/actions/requests/`
//! for consumption by a privileged D-Bus bridge (`session_manager` / `update_engine` / `powerd`).

use crate::actions::{ActionExecutor, ActionStatus};
use crate::envelope::{OffuttPolicy, PolicyPayload};
use crate::fetcher::HttpsUrl;
use crate::policy::write_bytes_atomic;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SPOOL_SEQ: AtomicU64 = AtomicU64::new(0);

/// Filesystem paths owned or consumed by `titanium-entd`.
#[derive(Debug, Clone)]
pub struct RuntimePaths {
    pub enrolled_config_path: PathBuf,
    pub state_path: PathBuf,
    pub org_ca_pem_path: PathBuf,
    pub org_ed25519_pub_path: PathBuf,
    pub org_mldsa87_pub_path: PathBuf,
    pub device_ed25519_key_path: PathBuf,
    pub managed_policy_path: PathBuf,
    pub usbguard_dropin_path: PathBuf,
    pub nftables_dropin_path: PathBuf,
    pub onc_output_path: PathBuf,
    pub enterprise_mirror_conf_path: PathBuf,
    pub action_spool_dir: PathBuf,
}

impl RuntimePaths {
    /// Constructs paths relative to a state directory and runtime directory.
    #[must_use]
    pub fn from_roots(state_dir: &Path, run_dir: &Path, usbguard_path: PathBuf) -> Self {
        Self {
            enrolled_config_path: state_dir.join("enrolled.json"),
            state_path: state_dir.join("state.json"),
            org_ca_pem_path: state_dir.join("org-ca.pem"),
            org_ed25519_pub_path: state_dir.join("org-ed25519.pub"),
            org_mldsa87_pub_path: state_dir.join("org-mldsa87.pub"),
            device_ed25519_key_path: state_dir.join("device-ed25519.key"),
            managed_policy_path: run_dir.join("policies/managed/90-enterprise.json"),
            usbguard_dropin_path: usbguard_path,
            nftables_dropin_path: run_dir.join("nftables/enterprise-endpoints.nft"),
            onc_output_path: run_dir.join("onc/enterprise.onc"),
            enterprise_mirror_conf_path: run_dir.join("offutt/enterprise-mirror.conf"),
            action_spool_dir: run_dir.join("actions/requests"),
        }
    }

    /// Standard production paths on TitaniumOS rootfs/stateful/tmpfs.
    #[must_use]
    pub fn production(enrolled_config_path: PathBuf) -> Self {
        let mut paths = Self::from_roots(
            Path::new("/var/lib/titaniumos-ent"),
            Path::new("/run/titaniumos"),
            PathBuf::from("/run/titaniumos/usbguard/90-enterprise.conf"),
        );
        paths.enrolled_config_path = enrolled_config_path;
        paths.state_path = PathBuf::from("/var/lib/titaniumos-ent/state/state.json");
        paths
    }
}

/// Validates and normalizes an enterprise mirror URL to match `PATCH-OTA-MIRROR`.
fn normalize_enterprise_mirror_url(raw_url: &str) -> Option<String> {
    if raw_url.len() > 512
        || !raw_url.is_ascii()
        || raw_url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '?' | '#' | '\\'))
    {
        return None;
    }
    let parsed = HttpsUrl::parse(raw_url).ok()?;
    if parsed.host.is_empty()
        || parsed.host.starts_with('.')
        || parsed.host.ends_with('.')
        || parsed.host.contains("..")
    {
        return None;
    }
    let normalized = if raw_url.ends_with('/') {
        raw_url.to_string()
    } else {
        format!("{raw_url}/")
    };
    if normalized.len() > 512
        || normalized.contains("/../")
        || normalized.ends_with("/..")
        || !normalized.starts_with("https://")
    {
        return None;
    }
    let rest = &normalized["https://".len()..];
    if rest.find('/').is_none_or(|idx| idx == 0) {
        return None;
    }
    Some(normalized)
}

/// Renders `/run/titaniumos/offutt/enterprise-mirror.conf` from an effective merged
/// `OffuttPolicy` and its bound expiry/epoch.
#[must_use]
pub fn render_enterprise_mirror_conf_effective(
    offutt: &OffuttPolicy,
    expires_at: DateTime<Utc>,
    policy_epoch: u64,
) -> Option<String> {
    let raw_url = offutt.mirror_url.as_deref()?;
    let normalized = normalize_enterprise_mirror_url(raw_url)?;
    let expires_epoch = expires_at.timestamp();
    if expires_epoch <= 0 {
        return None;
    }
    if !offutt
        .channel
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }

    let mut out = format!(
        "# Managed by titanium-entd (verified via Ed25519 + FIPS 204 ML-DSA-87)\n\
         ENTERPRISE_MIRROR_VERIFIED=true\n\
         OFFUTT_MIRROR_URL={normalized}\n\
         OFFUTT_MIRROR_EXPIRES_EPOCH={expires_epoch}\n\
         OFFUTT_POLICY_EPOCH={policy_epoch}\n\
         OFFUTT_CHANNEL={}\n",
        offutt.channel
    );
    if let Some(ref min_ver) = offutt.min_allowed_version {
        if !min_ver.is_empty() && min_ver.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            out.push_str(&format!("OFFUTT_MIN_ALLOWED_VERSION={min_ver}\n"));
        }
    }
    Some(out)
}

/// Renders `/run/titaniumos/offutt/enterprise-mirror.conf` consumed by
/// `PATCH-OTA-MIRROR` in `0002-update-engine-offutt-pinning.patch`.
///
/// Returns `None` if `mirror_url` is absent or fails strict `https://` validation.
#[must_use]
pub fn render_enterprise_mirror_conf(policy: &PolicyPayload) -> Option<String> {
    render_enterprise_mirror_conf_effective(&policy.offutt, policy.expires_at, policy.policy_epoch)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpoolActionRequest {
    pub action: String,
    pub reason: Option<String>,
    pub grace_seconds: Option<u32>,
}

/// Non-shell action executor that atomically writes JSON action requests to tmpfs.
pub struct SpoolActionExecutor {
    spool_dir: PathBuf,
}

impl SpoolActionExecutor {
    #[must_use]
    pub fn new(spool_dir: PathBuf) -> Self {
        Self { spool_dir }
    }

    fn write_request(&self, req: &SpoolActionRequest) -> ActionStatus {
        let seq = SPOOL_SEQ.fetch_add(1, Ordering::Relaxed);
        let target =
            self.spool_dir
                .join(format!("{}-{}.json", req.action.to_ascii_lowercase(), seq));
        let Ok(mut payload) = serde_json::to_vec_pretty(&json!(req)) else {
            return ActionStatus::Failed;
        };
        payload.push(b'\n');
        match write_bytes_atomic(&target, &payload, 0o640) {
            Ok(()) => ActionStatus::Deferred,
            Err(_) => ActionStatus::Failed,
        }
    }
}

impl ActionExecutor for SpoolActionExecutor {
    fn force_ota_check(&mut self) -> ActionStatus {
        self.write_request(&SpoolActionRequest {
            action: "FORCE_OTA_CHECK".into(),
            reason: None,
            grace_seconds: None,
        })
    }

    fn lock_session(&mut self) -> ActionStatus {
        self.write_request(&SpoolActionRequest {
            action: "LOCK_SESSION".into(),
            reason: None,
            grace_seconds: None,
        })
    }

    fn revoke_auth_lease(&mut self, reason: Option<&str>) -> ActionStatus {
        self.write_request(&SpoolActionRequest {
            action: "REVOKE_AUTH_LEASE".into(),
            reason: reason.map(ToOwned::to_owned),
            grace_seconds: None,
        })
    }

    fn schedule_reboot(&mut self, grace_seconds: u32, reason: Option<&str>) -> ActionStatus {
        self.write_request(&SpoolActionRequest {
            action: "REBOOT_SCHEDULED".into(),
            reason: reason.map(ToOwned::to_owned),
            grace_seconds: Some(grace_seconds),
        })
    }

    fn initiate_remote_wipe(&mut self, reason: Option<&str>) -> ActionStatus {
        self.write_request(&SpoolActionRequest {
            action: "REMOTE_WIPE".into(),
            reason: reason.map(ToOwned::to_owned),
            grace_seconds: None,
        })
    }
}
