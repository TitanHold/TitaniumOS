//! Privacy-bounded `RFC 5424` structured telemetry formatter (`ENTERPRISE_ARCHITECTURE.md` §7).
//!
//! Enforces a strict compile-time PII-free field allowlist and honors `TelemetryTier`:
//! - `TelemetryTier::None` always suppresses all emission (`Ok(None)`).
//! - `HealthOnly` emits only `Health` records.
//! - `SecurityAudit` emits `Health` and `SecurityAudit` records.
//! - `FullFleet` emits `Health`, `SecurityAudit`, and `Fleet` records.

use crate::envelope::TelemetryTier;
use chrono::{DateTime, SecondsFormat, Utc};
use thiserror::Error;

/// Private Enterprise Number placeholder used in `[titanium@59999 ...]`.
pub const TITANIUM_SD_ID: &str = "titanium@59999";
/// Maximum total RFC 5424 line length (bytes).
pub const MAX_SYSLOG_LINE_BYTES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TelemetryError {
    #[error("RFC 5424 field '{field}' contains forbidden control or non-ASCII character")]
    InvalidCharacter { field: &'static str },
    #[error("RFC 5424 field '{field}' is empty or exceeds max length {max}")]
    InvalidLength { field: &'static str, max: usize },
    #[error("formatted RFC 5424 message exceeds {MAX_SYSLOG_LINE_BYTES} bytes")]
    MessageTooLarge,
}

/// Strictly bounded health telemetry fields (zero PII, zero URLs, zero user identifiers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthTelemetry {
    pub org_id: String,
    pub device_id: String,
    pub os_version: String,
    pub channel: String,
    pub policy_epoch: u64,
    pub boot_slot: char,
    pub verity_ok: bool,
    pub disk_free_pct: u8,
}

/// Security audit counters & event code (no browsing history, filenames, or credentials).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityAuditTelemetry {
    pub org_id: String,
    pub device_id: String,
    pub os_version: String,
    pub policy_epoch: u64,
    pub verity_ok: bool,
    pub event_code: String,
    pub usbguard_deny_count: u64,
    pub avc_deny_count: u64,
    pub nft_drop_count: u64,
    pub message: String,
}

/// Full-fleet aggregate inventory record (still strictly PII-free).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetTelemetry {
    pub org_id: String,
    pub device_id: String,
    pub os_version: String,
    pub policy_epoch: u64,
    pub mem_used_pct: u8,
    pub cert_expiry_days: u32,
    pub policy_drift_count: u32,
    pub approved_usb_count: u32,
    pub blocked_usb_count: u32,
}

/// Compile-time allowlisted telemetry event variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelemetryRecord {
    Health(HealthTelemetry),
    SecurityAudit(SecurityAuditTelemetry),
    Fleet(FleetTelemetry),
}

impl TelemetryRecord {
    #[must_use]
    pub fn min_tier(&self) -> TelemetryTier {
        match self {
            Self::Health(_) => TelemetryTier::HealthOnly,
            Self::SecurityAudit(_) => TelemetryTier::SecurityAudit,
            Self::Fleet(_) => TelemetryTier::FullFleet,
        }
    }
}

fn tier_rank(tier: TelemetryTier) -> u8 {
    match tier {
        TelemetryTier::None => 0,
        TelemetryTier::HealthOnly => 1,
        TelemetryTier::SecurityAudit => 2,
        TelemetryTier::FullFleet => 3,
    }
}

fn validate_ascii_token(
    field: &'static str,
    val: &str,
    max: usize,
    allow_space: bool,
) -> Result<(), TelemetryError> {
    if val.is_empty() || val.len() > max {
        return Err(TelemetryError::InvalidLength { field, max });
    }
    for ch in val.chars() {
        if !ch.is_ascii() || ch.is_control() || (!allow_space && ch == ' ') {
            return Err(TelemetryError::InvalidCharacter { field });
        }
    }
    Ok(())
}

/// Escapes RFC 5424 SD-PARAM values per §6.3.3 (`\`, `"`, `]`).
fn escape_sd_param_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '"' | ']' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn format_sd_param(
    field: &'static str,
    key: &str,
    val: &str,
    max: usize,
) -> Result<String, TelemetryError> {
    validate_ascii_token(field, val, max, true)?;
    Ok(format!("{key}=\"{}\"", escape_sd_param_value(val)))
}

/// Formats an allowlisted telemetry record as an `RFC 5424` syslog line (without trailing LF).
///
/// Returns `Ok(None)` when `active_tier` suppresses the record (and always returns `Ok(None)`
/// for `TelemetryTier::None` so unmanaged systems emit zero bytes).
pub fn format_rfc5424(
    active_tier: TelemetryTier,
    timestamp: DateTime<Utc>,
    hostname: &str,
    proc_id: u32,
    record: &TelemetryRecord,
) -> Result<Option<String>, TelemetryError> {
    if active_tier == TelemetryTier::None || tier_rank(active_tier) < tier_rank(record.min_tier()) {
        return Ok(None);
    }
    validate_ascii_token("hostname", hostname, 64, false)?;
    let ts = timestamp.to_rfc3339_opts(SecondsFormat::Secs, true);

    let (pri, msgid, params, msg) = match record {
        TelemetryRecord::Health(h) => {
            if h.boot_slot != 'A' && h.boot_slot != 'B' {
                return Err(TelemetryError::InvalidCharacter { field: "boot_slot" });
            }
            let params = vec![
                format_sd_param("org_id", "org", &h.org_id, 128)?,
                format_sd_param("device_id", "dev", &h.device_id, 128)?,
                format_sd_param("os_version", "ver", &h.os_version, 64)?,
                format_sd_param("channel", "chan", &h.channel, 32)?,
                format!("epoch=\"{}\"", h.policy_epoch),
                format!("slot=\"{}\"", h.boot_slot),
                format!("verity=\"{}\"", if h.verity_ok { "ok" } else { "fail" }),
                format!("disk_free_pct=\"{}\"", h.disk_free_pct.min(100)),
            ];
            (134u8, "HEALTH", params, "heartbeat".to_string())
        }
        TelemetryRecord::SecurityAudit(s) => {
            validate_ascii_token("event_code", &s.event_code, 64, false)?;
            validate_ascii_token("message", &s.message, 256, true)?;
            let params = vec![
                format_sd_param("org_id", "org", &s.org_id, 128)?,
                format_sd_param("device_id", "dev", &s.device_id, 128)?,
                format_sd_param("os_version", "ver", &s.os_version, 64)?,
                format!("epoch=\"{}\"", s.policy_epoch),
                format!("verity=\"{}\"", if s.verity_ok { "ok" } else { "fail" }),
                format!("usbguard_deny=\"{}\"", s.usbguard_deny_count),
                format!("avc_deny=\"{}\"", s.avc_deny_count),
                format!("nft_drop=\"{}\"", s.nft_drop_count),
            ];
            (134u8, s.event_code.as_str(), params, s.message.clone())
        }
        TelemetryRecord::Fleet(f) => {
            let params = vec![
                format_sd_param("org_id", "org", &f.org_id, 128)?,
                format_sd_param("device_id", "dev", &f.device_id, 128)?,
                format_sd_param("os_version", "ver", &f.os_version, 64)?,
                format!("epoch=\"{}\"", f.policy_epoch),
                format!("mem_used_pct=\"{}\"", f.mem_used_pct.min(100)),
                format!("cert_expiry_days=\"{}\"", f.cert_expiry_days),
                format!("policy_drift=\"{}\"", f.policy_drift_count),
                format!("usb_ok=\"{}\"", f.approved_usb_count),
                format!("usb_blocked=\"{}\"", f.blocked_usb_count),
            ];
            (134u8, "FLEET_STATUS", params, "fleet_summary".to_string())
        }
    };

    let line = format!(
        "<{pri}>1 {ts} {hostname} titanium-entd {proc_id} {msgid} [{TITANIUM_SD_ID} {}] {msg}",
        params.join(" ")
    );
    if line.len() > MAX_SYSLOG_LINE_BYTES {
        return Err(TelemetryError::MessageTooLarge);
    }
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn ts() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap()
    }

    #[test]
    fn telemetry_tier_gates_emission() {
        let health = TelemetryRecord::Health(HealthTelemetry {
            org_id: "corp.example".into(),
            device_id: "d-7f3a".into(),
            os_version: "2026.12.15.4".into(),
            channel: "stable".into(),
            policy_epoch: 42,
            boot_slot: 'A',
            verity_ok: true,
            disk_free_pct: 71,
        });
        let audit = TelemetryRecord::SecurityAudit(SecurityAuditTelemetry {
            org_id: "corp.example".into(),
            device_id: "d-7f3a".into(),
            os_version: "2026.12.15.4".into(),
            policy_epoch: 42,
            verity_ok: true,
            event_code: "SECURITY_EVENT".into(),
            usbguard_deny_count: 2,
            avc_deny_count: 0,
            nft_drop_count: 5,
            message: "usbguard_rejected_mass_storage".into(),
        });
        let fleet = TelemetryRecord::Fleet(FleetTelemetry {
            org_id: "corp.example".into(),
            device_id: "d-7f3a".into(),
            os_version: "2026.12.15.4".into(),
            policy_epoch: 42,
            mem_used_pct: 48,
            cert_expiry_days: 27,
            policy_drift_count: 0,
            approved_usb_count: 2,
            blocked_usb_count: 1,
        });

        assert_eq!(
            format_rfc5424(TelemetryTier::None, ts(), "wks-001", 1042, &health).unwrap(),
            None
        );
        assert_eq!(
            format_rfc5424(TelemetryTier::None, ts(), "wks-001", 1042, &audit).unwrap(),
            None
        );
        assert_eq!(
            format_rfc5424(TelemetryTier::None, ts(), "wks-001", 1042, &fleet).unwrap(),
            None
        );

        assert!(
            format_rfc5424(TelemetryTier::HealthOnly, ts(), "wks-001", 1042, &health)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            format_rfc5424(TelemetryTier::HealthOnly, ts(), "wks-001", 1042, &audit).unwrap(),
            None
        );

        let line = format_rfc5424(TelemetryTier::SecurityAudit, ts(), "wks-001", 1042, &audit)
            .unwrap()
            .unwrap();
        assert_eq!(
            line,
            "<134>1 2026-12-20T12:00:00Z wks-001 titanium-entd 1042 SECURITY_EVENT [titanium@59999 org=\"corp.example\" dev=\"d-7f3a\" ver=\"2026.12.15.4\" epoch=\"42\" verity=\"ok\" usbguard_deny=\"2\" avc_deny=\"0\" nft_drop=\"5\"] usbguard_rejected_mass_storage"
        );
        assert_eq!(
            format_rfc5424(TelemetryTier::SecurityAudit, ts(), "wks-001", 1042, &fleet).unwrap(),
            None
        );
        assert!(
            format_rfc5424(TelemetryTier::FullFleet, ts(), "wks-001", 1042, &fleet)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn rfc5424_escapes_sd_params_and_rejects_log_injection() {
        let escaped = escape_sd_param_value(r#"a"b\c]d"#);
        assert_eq!(escaped, r#"a\"b\\c\]d"#);

        let bad = TelemetryRecord::SecurityAudit(SecurityAuditTelemetry {
            org_id: "corp.example".into(),
            device_id: "d-7f3a".into(),
            os_version: "2026.12.15.4".into(),
            policy_epoch: 1,
            verity_ok: true,
            event_code: "SECURITY_EVENT".into(),
            usbguard_deny_count: 0,
            avc_deny_count: 0,
            nft_drop_count: 0,
            message: "ok\n<134>forged".into(),
        });
        assert!(format_rfc5424(TelemetryTier::SecurityAudit, ts(), "wks-001", 1042, &bad).is_err());
        assert!(
            format_rfc5424(TelemetryTier::SecurityAudit, ts(), "bad host", 1042, &bad).is_err()
        );
    }
}
