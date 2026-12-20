//! Immutable Hardening Floor Validator (`ADR-ENT-007`).
//!
//! Ensures signed enterprise policy envelopes can never weaken TitaniumOS's core
//! browser, cryptographic, telemetry, or local recovery-escrow trust invariants.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// Describes a single policy key attempting to weaken the immutable hardening floor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloorViolation {
    pub key: String,
    pub attempted: String,
    pub enforced: String,
    pub reason: &'static str,
}

/// Canonical immutable boolean/integer/string values that always win over enterprise policy.
#[must_use]
pub fn immutable_floor_entries() -> BTreeMap<&'static str, Value> {
    let mut floor = BTreeMap::new();
    // Process & transport security
    floor.insert("SitePerProcess", json!(true));
    floor.insert("HttpsOnlyMode", json!("force_enabled"));
    floor.insert("PostQuantumKeyAgreementEnabled", json!(true));
    floor.insert("EncryptedClientHello", json!(true));
    // Extension default-deny semantics
    floor.insert("ExtensionInstallBlocklist", json!(["*"]));
    // Google sign-in, sync, telemetry, crash, reporting, RLZ, safe-browsing phone-home disables
    floor.insert("BrowserSignin", json!(0));
    floor.insert("SyncDisabled", json!(true));
    floor.insert("MetricsReportingEnabled", json!(false));
    floor.insert("UrlKeyedAnonymizedDataCollectionEnabled", json!(false));
    floor.insert("FeedbackAllowed", json!(false));
    floor.insert("UserFeedbackAllowed", json!(false));
    floor.insert("CloudReportingEnabled", json!(false));
    floor.insert("DeviceMetricsReportingEnabled", json!(false));
    floor.insert("SafeBrowsingExtendedReportingEnabled", json!(false));
    floor.insert("SearchSuggestEnabled", json!(false));
    floor.insert("AlternateErrorPagesEnabled", json!(false));
    floor.insert("WebRtcTextLogCollectionAllowed", json!(false));
    floor.insert("PrivacySandboxPromptEnabled", json!(false));
    floor.insert("PrivacySandboxAdMeasurementEnabled", json!(false));
    floor.insert("PrivacySandboxAdTopicsEnabled", json!(false));
    floor.insert("PrivacySandboxSiteEnabledAdsEnabled", json!(false));
    floor.insert("GoogleLocationServicesEnabled", json!(false));
    floor.insert("ContextualGoogleIntegrationsEnabled", json!(false));
    floor.insert("WallpaperGooglePhotosIntegrationEnabled", json!(false));
    floor.insert("EssentialSearchEnabled", json!(false));
    floor.insert("SpellCheckServiceEnabled", json!(false));
    floor.insert("LensRegionSearchEnabled", json!(false));
    floor.insert("LensDesktopNTPSearchEnabled", json!(false));
    floor.insert("LensOnGalleryEnabled", json!(false));
    floor.insert("LensOverlaySettings", json!(1));
    floor.insert("GoogleSearchSidePanelEnabled", json!(false));
    floor.insert(
        "DevToolsGoogleDeveloperProgramProfileAvailability",
        json!(2),
    );
    floor.insert("CrashReportingEnabled", json!(false));
    floor.insert("RlzEnabled", json!(false));
    // Cryptohome recovery escrow block
    floor.insert("CryptohomeRecoveryEnabled", json!(false));
    floor.insert("RecoveryFactorBehavior", json!("not_allowed"));
    floor
}

/// Rank TLS minimum version strings; higher is strictly stronger.
fn ssl_version_rank(val: &Value) -> Option<u8> {
    match val.as_str() {
        Some("tls1.2") => Some(2),
        Some("tls1.3") => Some(3),
        _ => None,
    }
}

/// Returns true if the JSON value references `AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY`.
fn references_cryptohome_recovery(val: &Value) -> bool {
    match val {
        Value::String(s) => s
            .to_ascii_uppercase()
            .contains("AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY"),
        Value::Array(items) => items.iter().any(references_cryptohome_recovery),
        Value::Object(map) => map.iter().any(|(k, v)| {
            k.to_ascii_uppercase()
                .contains("AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY")
                || references_cryptohome_recovery(v)
        }),
        _ => false,
    }
}

/// Strictly inspects a candidate policy object and returns all floor violations
/// without mutating the input.
pub fn validate_policy_strict(policy: &Map<String, Value>) -> Result<(), Vec<FloorViolation>> {
    let violations = collect_violations(policy);
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Collects every key in `policy` that attempts to weaken the immutable floor.
#[must_use]
pub fn collect_violations(policy: &Map<String, Value>) -> Vec<FloorViolation> {
    let floor = immutable_floor_entries();
    let mut violations = Vec::new();

    for (key, value) in policy {
        if key == "SSLVersionMin" {
            if ssl_version_rank(value).is_none() {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!("tls1.2").to_string(),
                    reason: "SSLVersionMin cannot be weakened below tls1.2",
                });
            }
            continue;
        }

        if key == "ExtensionInstallBlocklist" {
            let has_wildcard = value
                .as_array()
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("*")));
            if !has_wildcard {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!(["*"]).to_string(),
                    reason: "ExtensionInstallBlocklist must preserve default-deny [\"*\"]",
                });
            }
            continue;
        }

        if let Some(expected) = floor.get(key.as_str()) {
            if value != expected {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: expected.to_string(),
                    reason: "key is locked by the immutable TitaniumOS hardening floor",
                });
            }
            continue;
        }

        if key
            .to_ascii_uppercase()
            .contains("AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY")
            || (references_cryptohome_recovery(value) && key != "BlockedAuthFactors")
        {
            violations.push(FloorViolation {
                key: key.clone(),
                attempted: value.to_string(),
                enforced: json!(null).to_string(),
                reason: "AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY is unconditionally blocked",
            });
            continue;
        }

        // Catch alternate RLZ / telemetry / crash reporting keys trying to opt back in.
        let lower = key.to_ascii_lowercase();
        if (lower.contains("rlz") || lower.contains("crashreport") || lower.contains("telemetry"))
            && matches!(value, Value::Bool(true))
        {
            violations.push(FloorViolation {
                key: key.clone(),
                attempted: value.to_string(),
                enforced: json!(false).to_string(),
                reason: "telemetry, crash reporting, and RLZ cannot be enabled by policy",
            });
        }
    }

    violations
}

/// Strips forbidden weakening attempts and applies every immutable floor entry on top.
///
/// The returned policy map is guaranteed to pass `validate_policy_strict`.
#[must_use]
pub fn enforce_hardening_floor(
    input: &Map<String, Value>,
) -> (Map<String, Value>, Vec<FloorViolation>) {
    let violations = collect_violations(input);
    let mut out = input.clone();

    // Remove keys flagged for recovery escrow or generic telemetry/RLZ opt-ins.
    for v in &violations {
        if v.key != "SSLVersionMin" {
            out.remove(&v.key);
        }
    }

    // Preserve tls1.3 if explicitly set (strictly stronger than tls1.2), else lock tls1.2.
    match out.get("SSLVersionMin") {
        Some(val) if ssl_version_rank(val) == Some(3) => {}
        _ => {
            out.insert("SSLVersionMin".to_string(), json!("tls1.2"));
        }
    }

    // Always stamp immutable floor values last so they unconditionally win.
    for (k, v) in immutable_floor_entries() {
        out.insert(k.to_string(), v);
    }

    (out, violations)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map_from(value: Value) -> Map<String, Value> {
        value.as_object().expect("object").clone()
    }

    #[test]
    fn clean_enterprise_policy_passes_strict_validation() {
        let candidate = map_from(json!({
            "BookmarkBarEnabled": true,
            "ExtensionInstallAllowlist": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
            "PrintingEnabled": false,
            "SSLVersionMin": "tls1.3"
        }));
        assert!(validate_policy_strict(&candidate).is_ok());
    }

    #[test]
    fn weakening_core_security_keys_is_rejected_and_overridden() {
        let hostile = map_from(json!({
            "SitePerProcess": false,
            "HttpsOnlyMode": "allowed",
            "SSLVersionMin": "tls1.0",
            "PostQuantumKeyAgreementEnabled": false,
            "EncryptedClientHello": false,
            "ExtensionInstallBlocklist": ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
            "BookmarkBarEnabled": true
        }));

        let err = validate_policy_strict(&hostile).expect_err("must reject weakening");
        let keys: Vec<&str> = err.iter().map(|v| v.key.as_str()).collect();
        for required in [
            "SitePerProcess",
            "HttpsOnlyMode",
            "SSLVersionMin",
            "PostQuantumKeyAgreementEnabled",
            "EncryptedClientHello",
            "ExtensionInstallBlocklist",
        ] {
            assert!(keys.contains(&required), "missing violation for {required}");
        }

        let (sanitized, violations) = enforce_hardening_floor(&hostile);
        assert!(violations.len() >= 6);
        assert_eq!(sanitized.get("SitePerProcess"), Some(&json!(true)));
        assert_eq!(
            sanitized.get("HttpsOnlyMode"),
            Some(&json!("force_enabled"))
        );
        assert_eq!(sanitized.get("SSLVersionMin"), Some(&json!("tls1.2")));
        assert_eq!(
            sanitized.get("PostQuantumKeyAgreementEnabled"),
            Some(&json!(true))
        );
        assert_eq!(sanitized.get("EncryptedClientHello"), Some(&json!(true)));
        assert_eq!(
            sanitized.get("ExtensionInstallBlocklist"),
            Some(&json!(["*"]))
        );
        assert_eq!(sanitized.get("BookmarkBarEnabled"), Some(&json!(true)));
        assert!(validate_policy_strict(&sanitized).is_ok());
    }

    #[test]
    fn telemetry_and_phone_home_weakening_is_rejected_and_overridden() {
        let hostile = map_from(json!({
            "MetricsReportingEnabled": true,
            "CloudReportingEnabled": true,
            "DeviceMetricsReportingEnabled": true,
            "SafeBrowsingExtendedReportingEnabled": true,
            "UrlKeyedAnonymizedDataCollectionEnabled": true,
            "FeedbackAllowed": true,
            "CrashReportingEnabled": true,
            "RlzEnabled": true,
            "CustomRlzPing": true,
            "BrowserSignin": 1,
            "SyncDisabled": false
        }));

        let (sanitized, violations) = enforce_hardening_floor(&hostile);
        assert!(violations.len() >= 11);
        assert_eq!(
            sanitized.get("MetricsReportingEnabled"),
            Some(&json!(false))
        );
        assert_eq!(sanitized.get("CloudReportingEnabled"), Some(&json!(false)));
        assert_eq!(
            sanitized.get("DeviceMetricsReportingEnabled"),
            Some(&json!(false))
        );
        assert_eq!(
            sanitized.get("SafeBrowsingExtendedReportingEnabled"),
            Some(&json!(false))
        );
        assert_eq!(
            sanitized.get("UrlKeyedAnonymizedDataCollectionEnabled"),
            Some(&json!(false))
        );
        assert_eq!(sanitized.get("FeedbackAllowed"), Some(&json!(false)));
        assert_eq!(sanitized.get("CrashReportingEnabled"), Some(&json!(false)));
        assert_eq!(sanitized.get("RlzEnabled"), Some(&json!(false)));
        assert!(!sanitized.contains_key("CustomRlzPing"));
        assert_eq!(sanitized.get("BrowserSignin"), Some(&json!(0)));
        assert_eq!(sanitized.get("SyncDisabled"), Some(&json!(true)));
        assert!(validate_policy_strict(&sanitized).is_ok());
    }

    #[test]
    fn cryptohome_recovery_factor_is_always_blocked() {
        let hostile = map_from(json!({
            "AuthFactorsAllowed": [
                "AUTH_FACTOR_TYPE_PASSWORD",
                "AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY"
            ],
            "CryptohomeRecoveryEnabled": true,
            "RecoveryFactorBehavior": "recommended"
        }));

        let err = validate_policy_strict(&hostile).expect_err("must reject recovery factor");
        assert!(err.iter().any(|v| v.key == "AuthFactorsAllowed"));
        assert!(err.iter().any(|v| v.key == "CryptohomeRecoveryEnabled"));
        assert!(err.iter().any(|v| v.key == "RecoveryFactorBehavior"));

        let (sanitized, _) = enforce_hardening_floor(&hostile);
        assert!(!sanitized.contains_key("AuthFactorsAllowed"));
        assert_eq!(
            sanitized.get("CryptohomeRecoveryEnabled"),
            Some(&json!(false))
        );
        assert_eq!(
            sanitized.get("RecoveryFactorBehavior"),
            Some(&json!("not_allowed"))
        );
        assert!(validate_policy_strict(&sanitized).is_ok());
    }

    #[test]
    fn extension_allowlist_cannot_drop_default_deny_blocklist() {
        let hostile = map_from(json!({
            "ExtensionInstallBlocklist": [],
            "ExtensionInstallAllowlist": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
        }));
        let (sanitized, violations) = enforce_hardening_floor(&hostile);
        assert_eq!(violations.len(), 1);
        assert_eq!(
            sanitized.get("ExtensionInstallBlocklist"),
            Some(&json!(["*"]))
        );
        assert_eq!(
            sanitized.get("ExtensionInstallAllowlist"),
            Some(&json!(["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]))
        );
    }
}
