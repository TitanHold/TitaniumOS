//! Deterministic policy layering merger and atomic Chromium policy writer.
//!
//! Precedence (lowest -> highest):
//! `Org Default -> Device Group/OU -> User/Group -> Device Override -> Immutable Floor`

use crate::envelope::{AuthPolicy, NetworkOncPolicy, OffuttPolicy, PolicyPayload, TelemetryPolicy};
use crate::hardening::{enforce_hardening_floor, FloorViolation};
use crate::usbguard::{render_usbguard_dropin, validate_usbguard_rule, UsbGuardRuleError};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const MAX_ATOMIC_TMP_ATTEMPTS: usize = 64;

#[derive(Debug, Error)]
pub enum PolicyWriteError {
    #[error("parent directory missing for policy path: {0}")]
    MissingParent(String),
    #[error("invalid target filename for atomic write: {0}")]
    InvalidTarget(String),
    #[error("JSON serialization failed: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("I/O error writing managed policy: {0}")]
    Io(#[from] io::Error),
}

/// Ordered policy input layers matching `ENTERPRISE_ARCHITECTURE.md` section 5.1.
#[derive(Debug, Default, Clone)]
pub struct PolicyLayers<'a> {
    pub org_default: Option<&'a Map<String, Value>>,
    pub device_group_ou: Option<&'a Map<String, Value>>,
    pub user_group: Option<&'a Map<String, Value>>,
    pub device_override: Option<&'a Map<String, Value>>,
}

/// Output of merging policy layers and applying the immutable hardening floor last.
#[derive(Debug, Clone)]
pub struct MergedPolicy {
    pub policy: Map<String, Value>,
    pub violations: Vec<FloorViolation>,
}

/// Deterministically merges policy layers and guarantees the immutable floor wins last.
#[must_use]
pub fn merge_policy_layers(layers: &PolicyLayers<'_>) -> MergedPolicy {
    let mut merged = Map::new();
    for layer in [
        layers.org_default,
        layers.device_group_ou,
        layers.user_group,
        layers.device_override,
    ]
    .into_iter()
    .flatten()
    {
        for (k, v) in layer {
            merged.insert(k.clone(), v.clone());
        }
    }

    let (policy, violations) = enforce_hardening_floor(&merged);
    MergedPolicy { policy, violations }
}

/// Errors produced when parsing policy scopes or resolving multi-bundle policy layers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyMergeError {
    #[error("no policy bundles supplied")]
    EmptyBundles,
    #[error("invalid policy scope: {0}")]
    InvalidScope(String),
    #[error("policy bundles span multiple org_ids: {first} vs {other}")]
    OrgMismatch { first: String, other: String },
    #[error("no policy bundles matched subject context")]
    NoMatchingBundles,
    #[error("invalid USBGuard allowlist rule: {0}")]
    UsbGuard(#[from] UsbGuardRuleError),
}

/// Parsed scope identifier matching `docs/ENTERPRISE_ARCHITECTURE.md` Section 5.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyScope {
    OrgDefault,
    DeviceGroup(String),
    /// DN components ordered from leaf to root as written in LDAP (e.g. `["OU=Eng", "OU=Staff", "DC=corp", "DC=internal"]`).
    OrgUnit(Vec<String>),
    Group(String),
    Device(String),
}

impl PolicyScope {
    /// Parses a canonical scope string (`org_default`, `device_group:<name>`, `ou:<dn>`, `group:<name>`, `device:<id>`).
    pub fn parse(raw: &str) -> Result<Self, PolicyMergeError> {
        if raw.is_empty()
            || raw.len() > 512
            || !raw.is_ascii()
            || raw.chars().any(|c| c.is_control())
        {
            return Err(PolicyMergeError::InvalidScope(raw.to_string()));
        }
        if raw == "org_default" || raw == "default" {
            return Ok(Self::OrgDefault);
        }
        let Some((prefix, val)) = raw.split_once(':') else {
            return Err(PolicyMergeError::InvalidScope(raw.to_string()));
        };
        let trimmed = val.trim();
        if trimmed.is_empty() {
            return Err(PolicyMergeError::InvalidScope(raw.to_string()));
        }
        match prefix {
            "device_group" => Ok(Self::DeviceGroup(trimmed.to_ascii_lowercase())),
            "ou" => {
                let parts: Vec<String> = trimmed
                    .split(',')
                    .map(|p| p.trim().to_ascii_lowercase())
                    .filter(|p| !p.is_empty())
                    .collect();
                if parts.is_empty() {
                    return Err(PolicyMergeError::InvalidScope(raw.to_string()));
                }
                Ok(Self::OrgUnit(parts))
            }
            "group" => Ok(Self::Group(trimmed.to_ascii_lowercase())),
            "device" => Ok(Self::Device(trimmed.to_string())),
            _ => Err(PolicyMergeError::InvalidScope(raw.to_string())),
        }
    }

    /// Returns `(tier_rank, specificity)` for deterministic ascending precedence ordering.
    #[must_use]
    fn sort_key(&self) -> (u8, usize, String) {
        match self {
            Self::OrgDefault => (0, 0, String::new()),
            Self::DeviceGroup(g) => (1, 0, g.clone()),
            // Shorter DN (closer to root) applies earlier; longer/deeper OU overrides parent.
            Self::OrgUnit(parts) => (2, parts.len(), parts.join(",")),
            Self::Group(g) => (3, 0, g.clone()),
            Self::Device(d) => (4, 0, d.clone()),
        }
    }
}

/// Device and authenticated-subject attributes used to match signed policy scopes.
#[derive(Debug, Clone, Default)]
pub struct SubjectContext {
    pub device_id: String,
    pub device_groups: Vec<String>,
    pub ou_dn: Option<String>,
    pub user_groups: Vec<String>,
}

/// Result of resolving and merging all matching signed policy bundles with monotonic safety bounds.
#[derive(Debug, Clone)]
pub struct EffectiveEnterprisePolicy {
    pub org_id: String,
    pub max_policy_epoch: u64,
    pub applied_scopes: Vec<String>,
    pub browser_policy: Map<String, Value>,
    pub violations: Vec<FloorViolation>,
    pub auth: AuthPolicy,
    pub network_onc: NetworkOncPolicy,
    pub offutt: OffuttPolicy,
    /// Expiry of the matched bundle(s) carrying `offutt.mirror_url` (minimum across matched bundles).
    pub offutt_expires_at: Option<DateTime<Utc>>,
    pub telemetry: TelemetryPolicy,
    pub usbguard_rules: Vec<String>,
    pub usbguard_dropin: String,
}

fn parse_dn_parts(dn: &str) -> Vec<String> {
    dn.split(',')
        .map(|p| p.trim().to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect()
}

/// Returns true if `ou_scope` is a suffix (same or ancestor OU) of `subject_dn`.
fn ou_matches_subject(ou_scope: &[String], subject_dn: &[String]) -> bool {
    if ou_scope.is_empty() || ou_scope.len() > subject_dn.len() {
        return false;
    }
    subject_dn[subject_dn.len() - ou_scope.len()..] == *ou_scope
}

fn parse_version_tuple(v: &str) -> Option<Vec<u64>> {
    let mut out = Vec::new();
    for seg in v.split('.') {
        out.push(seg.parse::<u64>().ok()?);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Returns the strictly higher dotted-numeric release version (monotonic floor raise).
fn max_release_version(a: Option<String>, b: Option<&str>) -> Option<String> {
    let Some(b_str) = b else {
        return a;
    };
    let Some(a_str) = a else {
        return Some(b_str.to_string());
    };
    match (parse_version_tuple(&a_str), parse_version_tuple(b_str)) {
        (Some(av), Some(bv)) => {
            if bv > av {
                Some(b_str.to_string())
            } else {
                Some(a_str)
            }
        }
        _ => Some(a_str),
    }
}

fn scope_matches_subject(scope: &PolicyScope, ctx: &SubjectContext) -> bool {
    match scope {
        PolicyScope::OrgDefault => true,
        PolicyScope::DeviceGroup(g) => ctx
            .device_groups
            .iter()
            .any(|dg| dg.trim().eq_ignore_ascii_case(g)),
        PolicyScope::OrgUnit(ou_parts) => ctx
            .ou_dn
            .as_deref()
            .is_some_and(|dn| ou_matches_subject(ou_parts, &parse_dn_parts(dn))),
        PolicyScope::Group(g) => ctx
            .user_groups
            .iter()
            .any(|ug| ug.trim().eq_ignore_ascii_case(g)),
        PolicyScope::Device(d) => !ctx.device_id.is_empty() && ctx.device_id == *d,
    }
}

/// Resolves and merges matching `PolicyPayload` bundles in exact `ADR-ENT-007` precedence:
/// `OrgDefault -> DeviceGroup -> OrgUnit (root-to-leaf) -> Group -> Device -> Immutable Floor`.
pub fn resolve_and_merge_policy_bundles(
    bundles: &[PolicyPayload],
    ctx: &SubjectContext,
) -> Result<EffectiveEnterprisePolicy, PolicyMergeError> {
    if bundles.is_empty() {
        return Err(PolicyMergeError::EmptyBundles);
    }

    let org_id = bundles[0].org_id.clone();
    let mut matched: Vec<(PolicyScope, &PolicyPayload)> = Vec::new();
    for bundle in bundles {
        if bundle.org_id != org_id {
            return Err(PolicyMergeError::OrgMismatch {
                first: org_id,
                other: bundle.org_id.clone(),
            });
        }
        let scope = PolicyScope::parse(&bundle.scope)?;
        if scope_matches_subject(&scope, ctx) {
            matched.push((scope, bundle));
        }
    }

    if matched.is_empty() {
        return Err(PolicyMergeError::NoMatchingBundles);
    }

    matched.sort_by_key(|(sa, bundle)| (sa.sort_key(), bundle.policy_epoch));

    let mut browser_raw = Map::new();
    let mut applied_scopes = Vec::new();
    let mut max_policy_epoch = 0u64;
    let first = matched[0].1;
    let mut auth = first.auth.clone();
    let mut network_onc = first.network_onc.clone();
    let mut offutt = first.offutt.clone();
    let mut offutt_expires_at = first.offutt.mirror_url.as_ref().map(|_| first.expires_at);
    let mut telemetry = first.telemetry.clone();
    let mut usb_seen = BTreeSet::new();
    let mut usb_rules = Vec::new();

    for (idx, (_, bundle)) in matched.iter().enumerate() {
        applied_scopes.push(bundle.scope.clone());
        max_policy_epoch = max_policy_epoch.max(bundle.policy_epoch);
        for (k, v) in &bundle.browser_policy {
            browser_raw.insert(k.clone(), v.clone());
        }
        if idx > 0 {
            // Security-monotonic auth bounds: password/PIN floors can only tighten (max),
            // PIN unlock can only tighten (AND), idle lock tightens to smallest non-zero timeout.
            auth.session_modes_allowed = bundle.auth.session_modes_allowed.clone();
            auth.offline_lease_ttl_hours = auth
                .offline_lease_ttl_hours
                .min(bundle.auth.offline_lease_ttl_hours);
            auth.min_password_length = auth
                .min_password_length
                .max(bundle.auth.min_password_length);
            auth.allow_pin_unlock &= bundle.auth.allow_pin_unlock;
            auth.pin_min_length = auth.pin_min_length.max(bundle.auth.pin_min_length);
            auth.idle_lock_seconds = match (auth.idle_lock_seconds, bundle.auth.idle_lock_seconds) {
                (0, b) => b,
                (a, 0) => a,
                (a, b) => a.min(b),
            };
            if bundle.auth.kiosk_pwa.is_some() {
                auth.kiosk_pwa = bundle.auth.kiosk_pwa.clone();
            }

            // Offutt min_allowed_version is strictly monotonic (can only raise, never lower).
            let raised_min = max_release_version(
                offutt.min_allowed_version.take(),
                bundle.offutt.min_allowed_version.as_deref(),
            );
            network_onc = bundle.network_onc.clone();
            offutt = bundle.offutt.clone();
            offutt.min_allowed_version = raised_min;
            if bundle.offutt.mirror_url.is_some() {
                offutt_expires_at = Some(match offutt_expires_at {
                    Some(prev) => prev.min(bundle.expires_at),
                    None => bundle.expires_at,
                });
            }
            telemetry = bundle.telemetry.clone();
        }
        for rule in &bundle.usbguard_allowlist_rules {
            let normalized = validate_usbguard_rule(rule)?;
            if usb_seen.insert(normalized.clone()) {
                usb_rules.push(normalized);
            }
        }
    }

    let usbguard_dropin = render_usbguard_dropin(&usb_rules)?;
    let (browser_policy, violations) = enforce_hardening_floor(&browser_raw);

    Ok(EffectiveEnterprisePolicy {
        org_id,
        max_policy_epoch,
        applied_scopes,
        browser_policy,
        violations,
        auth,
        network_onc,
        offutt,
        offutt_expires_at,
        telemetry,
        usbguard_rules: usb_rules,
        usbguard_dropin,
    })
}

fn unique_tmp_suffix(path: &Path, seq: u64, attempt: usize) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = Sha256::new();
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update((attempt as u64).to_le_bytes());
    hasher.update(nanos.to_le_bytes());
    hasher.update(path.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

/// Atomically writes raw bytes using collision-safe temp file + fsync + rename + dir sync.
///
/// Designed to survive PID-1 namespaces (`minijail0 -p`) where leftover `.tmp` files
/// from prior crashes could share the same PID and sequence counter.
pub fn write_bytes_atomic(
    path: &Path,
    payload: &[u8],
    unix_mode: u32,
) -> Result<(), PolicyWriteError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| PolicyWriteError::MissingParent(path.display().to_string()))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| PolicyWriteError::InvalidTarget(path.display().to_string()))?;

    if path.is_dir() {
        return Err(PolicyWriteError::InvalidTarget(path.display().to_string()));
    }

    fs::create_dir_all(parent)?;

    let mut last_err: Option<io::Error> = None;
    let mut created: Option<(std::path::PathBuf, File)> = None;
    for attempt in 0..MAX_ATOMIC_TMP_ATTEMPTS {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let suffix = unique_tmp_suffix(path, seq, attempt);
        let tmp_path = parent.join(format!(".{file_name}.{suffix}.tmp"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(unix_mode);
        }
        #[cfg(not(unix))]
        let _ = unix_mode;

        match opts.open(&tmp_path) {
            Ok(file) => {
                created = Some((tmp_path, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
                continue;
            }
            Err(err) => return Err(PolicyWriteError::Io(err)),
        }
    }

    let (tmp_path, mut file) = created.ok_or_else(|| {
        PolicyWriteError::Io(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exhausted temporary filename attempts for atomic write",
            )
        }))
    })?;

    let write_res = (|| -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(unix_mode))?;
        }

        file.write_all(payload)?;
        file.sync_all()?;
        drop(file);

        // `std::fs::rename` atomically replaces existing targets on both Unix (`rename(2)`)
        // and Windows (`MoveFileExW` / `SetFileInformationByHandle` with replace-existing),
        // so never delete `path` first (preserving the active policy file on rename failure).
        fs::rename(&tmp_path, path)?;

        #[cfg(unix)]
        {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(PolicyWriteError::Io(err));
    }

    Ok(())
}

/// Atomically writes managed Chromium policy JSON using temp-file + fsync + rename.
///
/// Sets mode `0644` on Unix platforms so `chronos` can read the policy file written by
/// `titanium-entd` without making it group/world-writable.
pub fn write_policy_atomic(
    path: &Path,
    policy: &Map<String, Value>,
) -> Result<(), PolicyWriteError> {
    let mut payload = serde_json::to_vec_pretty(&Value::Object(policy.clone()))?;
    payload.push(b'\n');
    write_bytes_atomic(path, &payload, 0o644)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardening::validate_policy_strict;
    use serde_json::json;

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().expect("json object").clone()
    }

    #[test]
    fn layer_precedence_and_immutable_floor_always_win() {
        let org = obj(json!({
            "BookmarkBarEnabled": false,
            "PrintingEnabled": false,
            "VideoCaptureAllowed": false,
            "SitePerProcess": true
        }));
        let ou = obj(json!({
            "BookmarkBarEnabled": true,
            "PrintingEnabled": true
        }));
        let user_group = obj(json!({
            "VideoCaptureAllowed": true,
            "MetricsReportingEnabled": true
        }));
        let device = obj(json!({
            "PrintingEnabled": false,
            "HttpsOnlyMode": "allowed",
            "ExtensionInstallBlocklist": []
        }));

        let merged = merge_policy_layers(&PolicyLayers {
            org_default: Some(&org),
            device_group_ou: Some(&ou),
            user_group: Some(&user_group),
            device_override: Some(&device),
        });

        assert_eq!(merged.policy.get("BookmarkBarEnabled"), Some(&json!(true)));
        assert_eq!(merged.policy.get("VideoCaptureAllowed"), Some(&json!(true)));
        assert_eq!(merged.policy.get("PrintingEnabled"), Some(&json!(false)));
        // Floor overrides hostile attempts from user_group and device_override.
        assert_eq!(
            merged.policy.get("MetricsReportingEnabled"),
            Some(&json!(false))
        );
        assert_eq!(
            merged.policy.get("HttpsOnlyMode"),
            Some(&json!("force_enabled"))
        );
        assert_eq!(
            merged.policy.get("ExtensionInstallBlocklist"),
            Some(&json!(["*"]))
        );
        assert_eq!(merged.violations.len(), 3);
        assert!(validate_policy_strict(&merged.policy).is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn atomic_writer_creates_and_replaces_lf_only_json() {
        let dir =
            std::env::temp_dir().join(format!("titanium-entd-policy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let target = dir.join("90-enterprise.json");

        let first = obj(json!({ "BookmarkBarEnabled": false }));
        write_policy_atomic(&target, &first).expect("first write");
        let content1 = fs::read_to_string(&target).expect("read first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644);
        }
        assert!(!content1.contains('\r'), "must be LF-only");
        assert!(content1.ends_with('\n'));
        assert_eq!(
            serde_json::from_str::<Value>(&content1).unwrap()["BookmarkBarEnabled"],
            json!(false)
        );

        let second = obj(json!({ "BookmarkBarEnabled": true, "SitePerProcess": true }));
        write_policy_atomic(&target, &second).expect("second write");
        let content2 = fs::read_to_string(&target).expect("read second");
        assert_eq!(
            serde_json::from_str::<Value>(&content2).unwrap()["BookmarkBarEnabled"],
            json!(true)
        );

        // No leftover temp files.
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().filter_map(Result::ok).collect();
        assert_eq!(entries.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_bundle_scope_precedence_and_monotonic_bounds() {
        use crate::envelope::{DohMode, SessionMode, TelemetryTier, TunnelMode, TunnelPolicy};
        use chrono::{TimeZone, Utc};

        let make_bundle = |scope: &str, epoch: u64, min_ver: &str, pw_len: u8, bm: bool| {
            let mut browser_policy = std::collections::BTreeMap::new();
            browser_policy.insert("BookmarkBarEnabled".into(), json!(bm));
            browser_policy.insert("SitePerProcess".into(), json!(false));
            PolicyPayload {
                schema: "titanium-policy-v1".into(),
                org_id: "corp.example".into(),
                scope: scope.into(),
                policy_epoch: epoch,
                issued_at: Utc.with_ymd_and_hms(2026, 12, 20, 8, 0, 0).unwrap(),
                expires_at: Utc.with_ymd_and_hms(2026, 12, 27, 8, 0, 0).unwrap(),
                auth: AuthPolicy {
                    session_modes_allowed: vec![SessionMode::Persistent],
                    offline_lease_ttl_hours: 168,
                    min_password_length: pw_len,
                    allow_pin_unlock: true,
                    pin_min_length: 6,
                    idle_lock_seconds: 300,
                    kiosk_pwa: None,
                },
                network_onc: NetworkOncPolicy {
                    org_ca_pem_b64: None,
                    doh_mode: DohMode::Secure,
                    doh_templates: None,
                    wifi_8021x: None,
                    tunnel: TunnelPolicy {
                        mode: TunnelMode::None,
                        warp_org: None,
                        wireguard_endpoint: None,
                    },
                    allowed_enterprise_cidrs: vec![],
                },
                browser_policy,
                usbguard_allowlist_rules: vec!["allow id 1050:0407".into()],
                offutt: OffuttPolicy {
                    mirror_url: None,
                    channel: "stable".into(),
                    target_version_prefix: None,
                    min_allowed_version: Some(min_ver.into()),
                    scatter_max_days: 3,
                    maintenance_window_utc: None,
                },
                telemetry: TelemetryPolicy {
                    tier: TelemetryTier::HealthOnly,
                    heartbeat_interval_seconds: 900,
                    syslog_tls_enabled: false,
                },
            }
        };

        let bundles = vec![
            make_bundle("device:d-1", 50, "2026.12.1.0", 12, true),
            make_bundle("group:secops", 45, "2026.12.20.1", 16, false),
            make_bundle(
                "ou:OU=Staff,DC=corp,DC=internal",
                41,
                "2026.12.10.1",
                14,
                true,
            ),
            make_bundle(
                "ou:OU=Ops,OU=Staff,DC=corp,DC=internal",
                42,
                "2026.12.12.1",
                15,
                false,
            ),
            make_bundle("device_group:workstations", 40, "2026.12.5.1", 13, true),
            make_bundle("org_default", 39, "2026.11.0.1", 12, false),
            make_bundle("group:unrelated", 99, "2099.1.1.1", 64, false),
        ];

        let ctx = SubjectContext {
            device_id: "d-1".into(),
            device_groups: vec!["workstations".into()],
            ou_dn: Some("CN=wks1,OU=Ops,OU=Staff,DC=corp,DC=internal".into()),
            user_groups: vec!["SecOps".into()],
        };

        let eff = resolve_and_merge_policy_bundles(&bundles, &ctx).unwrap();
        assert_eq!(
            eff.applied_scopes,
            vec![
                "org_default",
                "device_group:workstations",
                "ou:OU=Staff,DC=corp,DC=internal",
                "ou:OU=Ops,OU=Staff,DC=corp,DC=internal",
                "group:secops",
                "device:d-1",
            ]
        );
        // Device wins for non-floor browser policy.
        assert_eq!(
            eff.browser_policy.get("BookmarkBarEnabled"),
            Some(&json!(true))
        );
        // Floor always wins.
        assert_eq!(eff.browser_policy.get("SitePerProcess"), Some(&json!(true)));
        assert!(validate_policy_strict(&eff.browser_policy).is_ok());
        // Security-monotonic bounds hold (unrelated group ignored).
        assert_eq!(eff.auth.min_password_length, 16);
        assert_eq!(
            eff.offutt.min_allowed_version.as_deref(),
            Some("2026.12.20.1")
        );
        assert_eq!(eff.max_policy_epoch, 50);
    }
}
