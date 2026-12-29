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
    floor.insert("GoogleLocationServicesEnabled", json!(0));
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
    // Generative AI / Gemini disables
    floor.insert("GeminiSettings", json!(1));
    floor.insert("AIModeSettings", json!(1));
    floor.insert("GenAILocalFoundationalModelSettings", json!(1));
    floor.insert("GeminiActOnWebSettings", json!(1));
    floor.insert("GeminiSparkSettings", json!(1));
    floor.insert("GeminiChromeFileUploadSettings", json!(1));
    floor.insert("GenAiDefaultSettings", json!(2));
    floor.insert("GenAIVcBackgroundSettings", json!(2));
    floor.insert("GenAIPhotoEditingSettings", json!(2));
    floor.insert("GenAISmartGroupingSettings", json!(2));
    floor.insert("GenAIInlineImageSettings", json!(2));
    floor.insert("GenAIWallpaperSettings", json!(2));
    floor.insert("GenAiChromeOsSmartActionsSettings", json!(2));
    floor.insert("HelpMeWriteSettings", json!(2));
    floor.insert("HelpMeReadSettings", json!(2));
    floor.insert("OrcaEnabled", json!(false));
    // Connected devices / smartphone integration disables
    floor.insert("NearbyShareAllowed", json!(false));
    floor.insert("PhoneHubAllowed", json!(false));
    floor.insert("PhoneHubCameraRollAllowed", json!(false));
    floor.insert("PhoneHubNotificationsAllowed", json!(false));
    floor.insert("PhoneHubTaskContinuationAllowed", json!(false));
    floor.insert("SmartLockSigninAllowed", json!(false));
    floor.insert("InstantTetheringAllowed", json!(false));
    floor.insert("WifiSyncAndroidAllowed", json!(false));
    floor.insert("EcheAllowed", json!(false));
    floor.insert("FastPairEnabled", json!(false));
    // Cloud storage / Office upload disables
    floor.insert("MicrosoftOfficeCloudUpload", json!("disallowed"));
    floor.insert("MicrosoftOneDriveMount", json!("disallowed"));
    floor.insert("GoogleWorkspaceCloudUpload", json!("disallowed"));
    // Crostini / VM disables
    floor.insert("CrostiniAllowed", json!(false));
    floor.insert("VirtualMachinesAllowed", json!(false));
    floor.insert("CrashReportingEnabled", json!(false));
    floor.insert("RlzEnabled", json!(false));
    floor.insert("ChromeVariations", json!(2));
    floor.insert("SSLErrorOverrideAllowed", json!(false));
    floor.insert("EnableSha1ForLocalAnchors", json!(false));
    floor.insert("CloudProfileReportingEnabled", json!(false));
    floor.insert("HeartbeatEnabled", json!(false));
    floor.insert("LogUploadEnabled", json!(false));
    floor.insert("SystemLogUploadEnabled", json!(false));
    floor.insert("HttpAllowlist", json!([]));
    // Cryptohome recovery escrow block
    floor.insert("CryptohomeRecoveryEnabled", json!(false));
    floor.insert("RecoveryFactorBehavior", json!(false));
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

/// Returns true if `value` is strictly a flat JSON array of strings.
fn is_flat_string_array(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|arr| arr.iter().all(Value::is_string))
}

/// Splits camelCase / snake_case / kebab-case / dotted identifiers into lowercase tokens.
fn split_identifier_tokens(key: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = key.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let prev_lower_or_digit =
            i > 0 && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit());
        let next_lower = i + 1 < chars.len() && chars[i + 1].is_ascii_lowercase();
        let is_boundary =
            ch.is_ascii_uppercase() && !cur.is_empty() && (prev_lower_or_digit || next_lower);
        if is_boundary {
            tokens.push(std::mem::take(&mut cur));
        }
        cur.push(ch.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// Matches generic telemetry/crash/RLZ/UMA/Finch keys regardless of casing.
fn is_restricted_telemetry_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if lower.contains("rlz") || lower.contains("crashreport") || lower.contains("telemetry") {
        return true;
    }
    let tokens = split_identifier_tokens(key);
    tokens
        .iter()
        .any(|t| matches!(t.as_str(), "uma" | "finch" | "rlz" | "telemetry"))
}

/// Finds a canonical floor key matching `key` ASCII-case-insensitively.
fn lookup_floor_key<'a>(
    floor: &'a BTreeMap<&'static str, Value>,
    key: &str,
) -> Option<(&'static str, &'a Value)> {
    floor
        .iter()
        .find(|(canonical, _)| canonical.eq_ignore_ascii_case(key))
        .map(|(&canonical, val)| (canonical, val))
}

/// Returns true if `value` is a valid Chromium 32-char lowercase `[a-p]` extension ID.
fn is_valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'a'..=b'p'))
}

/// Validates an extension update URL: HTTPS only, non-empty host, no whitespace/control/wildcards.
fn is_valid_https_extension_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    !rest.is_empty()
        && url.len() <= 2048
        && !url.contains('*')
        && !url.contains('<')
        && !url.contains('>')
        && !url.chars().any(|c| c.is_control() || c.is_whitespace())
        && !rest.starts_with('/')
}

/// Validates `ExtensionInstallAllowlist` so wildcard `"*"` or malformed entries
/// cannot defeat `ExtensionInstallBlocklist: ["*"]` default-deny semantics (`ADR-ENT-007`).
fn extension_allowlist_violation_reason(value: &Value) -> Option<&'static str> {
    let Some(arr) = value.as_array() else {
        return Some(
            "ExtensionInstallAllowlist must be a flat array of 32-char [a-p] extension IDs",
        );
    };
    for item in arr {
        let Some(id) = item.as_str() else {
            return Some("ExtensionInstallAllowlist must contain only string extension IDs");
        };
        if !is_valid_extension_id(id) {
            return Some(
                "ExtensionInstallAllowlist rejects wildcard '*' and non-canonical extension IDs (expected 32 lowercase [a-p] chars)",
            );
        }
    }
    None
}

/// Validates `ExtensionInstallForcelist` so every entry binds an explicit 32-char `[a-p]`
/// extension ID with an optional `https://` update URL (no HTTP, whitespace, or wildcards).
fn extension_forcelist_violation_reason(value: &Value) -> Option<&'static str> {
    let Some(arr) = value.as_array() else {
        return Some("ExtensionInstallForcelist must be a flat array of extension ID entries");
    };
    for item in arr {
        let Some(entry) = item.as_str() else {
            return Some("ExtensionInstallForcelist must contain only strings");
        };
        match entry.split_once(';') {
            None => {
                if !is_valid_extension_id(entry) {
                    return Some(
                        "ExtensionInstallForcelist entry must be a 32-char lowercase [a-p] extension ID",
                    );
                }
            }
            Some((id, url)) => {
                if !is_valid_extension_id(id) || !is_valid_https_extension_url(url) {
                    return Some(
                        "ExtensionInstallForcelist entry must be '<32-char-id>;https://<url>'",
                    );
                }
            }
        }
    }
    None
}

/// Validates `ExtensionInstallSources` so wildcard or non-HTTPS source patterns are rejected.
fn extension_sources_violation_reason(value: &Value) -> Option<&'static str> {
    let Some(arr) = value.as_array() else {
        return Some("ExtensionInstallSources must be a flat array of HTTPS URL patterns");
    };
    for item in arr {
        let Some(pattern) = item.as_str() else {
            return Some("ExtensionInstallSources must contain only strings");
        };
        if pattern == "<all_urls>"
            || !pattern.starts_with("https://")
            || pattern.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Some(
                "ExtensionInstallSources entries must be https:// patterns without whitespace/control chars",
            );
        }
        let rest = &pattern["https://".len()..];
        let authority = rest.split('/').next().unwrap_or("");
        let host = if let Some(after) = authority.strip_prefix('[') {
            after.split_once(']').map(|(v6, _)| v6).unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        let is_tld_wildcard = host.starts_with("*.") && host.matches('.').count() == 1;
        if host.is_empty()
            || host == "*"
            || host == "*.*"
            || host == "**"
            || host.contains("**")
            || is_tld_wildcard
        {
            return Some(
                "ExtensionInstallSources rejects global or TLD-only wildcard host patterns",
            );
        }
    }
    None
}

/// Validates Chromium `ExtensionSettings` so wildcard `"*"` rules, `update_url:` scopes,
/// or malformed entries cannot bypass `ExtensionInstallBlocklist: ["*"]` default-deny
/// semantics (`ADR-ENT-007`).
fn extension_settings_violation_reason(value: &Value) -> Option<&'static str> {
    let Some(map) = value.as_object() else {
        return Some("ExtensionSettings must be a JSON object");
    };
    for (scope, entry) in map {
        if scope == "*" {
            let Some(wildcard_obj) = entry.as_object() else {
                return Some("ExtensionSettings['*'] must be a JSON object");
            };
            for (k, v) in wildcard_obj {
                if k.eq_ignore_ascii_case("installation_mode") {
                    if k != "installation_mode" {
                        return Some(
                            "non-canonical case variant of ExtensionSettings['*'].installation_mode is rejected",
                        );
                    }
                    if !matches!(v.as_str(), Some("blocked" | "removed")) {
                        return Some(
                            "ExtensionSettings['*'].installation_mode cannot weaken default-deny extension blocking",
                        );
                    }
                } else if k.eq_ignore_ascii_case("install_sources") {
                    if k != "install_sources" {
                        return Some(
                            "non-canonical case variant of ExtensionSettings['*'].install_sources is rejected",
                        );
                    }
                    if let Some(reason) = extension_sources_violation_reason(v) {
                        return Some(reason);
                    }
                } else if k.eq_ignore_ascii_case("allowed_types")
                    || k.eq_ignore_ascii_case("update_url")
                    || k.eq_ignore_ascii_case("override_update_url")
                {
                    return Some(
                        "ExtensionSettings['*'] cannot specify allowed_types, update_url, or override_update_url",
                    );
                }
            }
            continue;
        }

        if !is_valid_extension_id(scope) {
            return Some(
                "ExtensionSettings keys must be '*' or valid 32-char lowercase [a-p] extension IDs (update_url scopes rejected)",
            );
        }

        let Some(ext_obj) = entry.as_object() else {
            return Some("ExtensionSettings per-extension entries must be JSON objects");
        };
        for (k, v) in ext_obj {
            if k.eq_ignore_ascii_case("update_url") || k.eq_ignore_ascii_case("override_update_url")
            {
                let canonical = if k.eq_ignore_ascii_case("update_url") {
                    "update_url"
                } else {
                    "override_update_url"
                };
                if k != canonical {
                    return Some(
                        "non-canonical case variant of update_url/override_update_url in ExtensionSettings is rejected",
                    );
                }
                let Some(url) = v.as_str() else {
                    return Some(
                        "ExtensionSettings update_url/override_update_url must be an https:// string",
                    );
                };
                if !is_valid_https_extension_url(url) {
                    return Some(
                        "ExtensionSettings update_url/override_update_url must be a valid https:// URL",
                    );
                }
            }
        }
    }
    None
}

/// Validates `DnsOverHttpsMode` so enterprise policy cannot disable DoH (`"off"`).
fn is_valid_doh_mode(value: &Value) -> bool {
    matches!(value.as_str(), Some("secure" | "automatic"))
}

/// Validates `DnsOverHttpsTemplates` so every template uses HTTPS with a non-empty host.
fn doh_templates_violation_reason(value: &Value) -> Option<&'static str> {
    let Some(raw) = value.as_str() else {
        return Some("DnsOverHttpsTemplates must be a string of https:// URI templates");
    };
    if raw.trim().is_empty() {
        return Some("DnsOverHttpsTemplates must not be empty");
    }
    for tmpl in raw.split_whitespace() {
        let Some(rest) = tmpl.strip_prefix("https://") else {
            return Some("DnsOverHttpsTemplates entries must start with https://");
        };
        if !tmpl.is_ascii()
            || tmpl
                .chars()
                .any(|c| c.is_control() || matches!(c, '@' | '\\'))
        {
            return Some("DnsOverHttpsTemplates contains invalid characters");
        }
        let authority = rest.split('/').next().unwrap_or("");
        let host = if let Some(after) = authority.strip_prefix('[') {
            after.split_once(']').map(|(v6, _)| v6).unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if host.is_empty() || host.contains('*') {
            return Some("DnsOverHttpsTemplates entry missing valid host");
        }
    }
    None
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
///
/// All floor key checks are ASCII-case-insensitive; any non-canonical-case floor
/// key is rejected so attackers cannot smuggle weakening overrides via casing.
#[must_use]
pub fn collect_violations(policy: &Map<String, Value>) -> Vec<FloorViolation> {
    let floor = immutable_floor_entries();
    let mut violations = Vec::new();

    for (key, value) in policy {
        if key.eq_ignore_ascii_case("SSLVersionMin") {
            if key != "SSLVersionMin" {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!("tls1.2").to_string(),
                    reason: "non-canonical case variant of SSLVersionMin is rejected",
                });
            } else if ssl_version_rank(value).is_none() {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!("tls1.2").to_string(),
                    reason: "SSLVersionMin cannot be weakened below tls1.2",
                });
            }
            continue;
        }

        if key.eq_ignore_ascii_case("DnsOverHttpsMode") {
            if key != "DnsOverHttpsMode" {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!("secure").to_string(),
                    reason: "non-canonical case variant of DnsOverHttpsMode is rejected",
                });
            } else if !is_valid_doh_mode(value) {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!("secure").to_string(),
                    reason: "DnsOverHttpsMode cannot be weakened below 'automatic'/'secure'",
                });
            }
            continue;
        }

        if key.eq_ignore_ascii_case("DnsOverHttpsTemplates") {
            if key != "DnsOverHttpsTemplates" {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!(null).to_string(),
                    reason: "non-canonical case variant of DnsOverHttpsTemplates is rejected",
                });
            } else if let Some(reason) = doh_templates_violation_reason(value) {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!(null).to_string(),
                    reason,
                });
            }
            continue;
        }

        if key.eq_ignore_ascii_case("SSLErrorOverrideAllowedForOrigins")
            || key.eq_ignore_ascii_case("CloudManagementEnrollmentToken")
            || key.eq_ignore_ascii_case("CloudManagementEnrollmentMandatory")
        {
            violations.push(FloorViolation {
                key: key.clone(),
                attempted: value.to_string(),
                enforced: json!(null).to_string(),
                reason: "SSL error overrides and Google cloud enrollment tokens are blocked",
            });
            continue;
        }

        if key.eq_ignore_ascii_case("ExtensionInstallBlocklist") {
            if key != "ExtensionInstallBlocklist" {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!(["*"]).to_string(),
                    reason: "non-canonical case variant of ExtensionInstallBlocklist is rejected",
                });
            } else {
                let has_wildcard = is_flat_string_array(value)
                    && value
                        .as_array()
                        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("*")));
                if !has_wildcard {
                    violations.push(FloorViolation {
                        key: key.clone(),
                        attempted: value.to_string(),
                        enforced: json!(["*"]).to_string(),
                        reason: "ExtensionInstallBlocklist must be a string array preserving default-deny [\"*\"]",
                    });
                }
            }
            continue;
        }

        if key.eq_ignore_ascii_case("ExtensionInstallAllowlist") {
            if key != "ExtensionInstallAllowlist" {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!([]).to_string(),
                    reason: "non-canonical case variant of ExtensionInstallAllowlist is rejected",
                });
            } else if let Some(reason) = extension_allowlist_violation_reason(value) {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!([]).to_string(),
                    reason,
                });
            }
            continue;
        }

        if key.eq_ignore_ascii_case("ExtensionInstallWhitelist") {
            violations.push(FloorViolation {
                key: key.clone(),
                attempted: value.to_string(),
                enforced: json!(null).to_string(),
                reason: "legacy ExtensionInstallWhitelist is rejected; use ExtensionInstallAllowlist with explicit 32-char [a-p] IDs",
            });
            continue;
        }

        if key.eq_ignore_ascii_case("ExtensionInstallForcelist") {
            if key != "ExtensionInstallForcelist" {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!([]).to_string(),
                    reason: "non-canonical case variant of ExtensionInstallForcelist is rejected",
                });
            } else if let Some(reason) = extension_forcelist_violation_reason(value) {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!([]).to_string(),
                    reason,
                });
            }
            continue;
        }

        if key.eq_ignore_ascii_case("ExtensionInstallSources") {
            if key != "ExtensionInstallSources" {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!([]).to_string(),
                    reason: "non-canonical case variant of ExtensionInstallSources is rejected",
                });
            } else if let Some(reason) = extension_sources_violation_reason(value) {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!([]).to_string(),
                    reason,
                });
            }
            continue;
        }

        if key.eq_ignore_ascii_case("ExtensionSettings") {
            if key != "ExtensionSettings" {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!({"*": {"installation_mode": "blocked"}}).to_string(),
                    reason: "non-canonical case variant of ExtensionSettings is rejected",
                });
            } else if let Some(reason) = extension_settings_violation_reason(value) {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!({"*": {"installation_mode": "blocked"}}).to_string(),
                    reason,
                });
            }
            continue;
        }

        if let Some((canonical, expected)) = lookup_floor_key(&floor, key) {
            if key != canonical {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: expected.to_string(),
                    reason: "non-canonical case variant of immutable floor key is rejected",
                });
            } else if value != expected {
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
        {
            violations.push(FloorViolation {
                key: key.clone(),
                attempted: value.to_string(),
                enforced: json!(null).to_string(),
                reason: "AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY is unconditionally blocked",
            });
            continue;
        }

        if references_cryptohome_recovery(value) {
            let allowed_blocklist = key == "BlockedAuthFactors" && is_flat_string_array(value);
            if !allowed_blocklist {
                violations.push(FloorViolation {
                    key: key.clone(),
                    attempted: value.to_string(),
                    enforced: json!(null).to_string(),
                    reason: "AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY is unconditionally blocked",
                });
                continue;
            }
        }

        // Reject any value other than explicit boolean `false` on generic telemetry/RLZ/UMA/Finch keys.
        if is_restricted_telemetry_key(key) && value != &Value::Bool(false) {
            violations.push(FloorViolation {
                key: key.clone(),
                attempted: value.to_string(),
                enforced: json!(false).to_string(),
                reason:
                    "telemetry, crash reporting, RLZ, UMA, and Finch cannot be enabled by policy",
            });
        }
    }

    violations
}

/// Strips forbidden weakening attempts and non-canonical case variants, then stamps
/// every immutable floor entry on top.
///
/// The returned policy map is guaranteed to pass `validate_policy_strict`.
#[must_use]
pub fn enforce_hardening_floor(
    input: &Map<String, Value>,
) -> (Map<String, Value>, Vec<FloorViolation>) {
    let violations = collect_violations(input);
    let mut out = input.clone();

    // Remove all violating keys (including non-canonical case variants of SSLVersionMin / DnsOverHttpsMode).
    for v in &violations {
        if v.key != "SSLVersionMin" && v.key != "DnsOverHttpsMode" {
            out.remove(&v.key);
        }
    }

    // Preserve canonical tls1.3 if explicitly set (strictly stronger than tls1.2), else lock tls1.2.
    match out.get("SSLVersionMin") {
        Some(val) if ssl_version_rank(val) == Some(3) => {}
        _ => {
            out.insert("SSLVersionMin".to_string(), json!("tls1.2"));
        }
    }

    // Preserve valid DoH mode ('secure' or 'automatic'); default/reset any downgrade to 'secure'.
    match out.get("DnsOverHttpsMode") {
        Some(val) if is_valid_doh_mode(val) => {}
        _ => {
            out.insert("DnsOverHttpsMode".to_string(), json!("secure"));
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
            "SSLVersionMin": "tls1.3",
            "BlockedAuthFactors": ["AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY"],
            "HumanReadableLabel": "Front Desk"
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
    fn case_variant_and_type_confusion_bypasses_are_rejected_and_stripped() {
        let hostile = map_from(json!({
            "siteperprocess": false,
            "sslversionmin": "tls1.0",
            "httpsonlymode": "allowed",
            "extensioninstallblocklist": [],
            "metricsreportingenabled": true,
            "cryptohomerecoveryenabled": true,
            "CustomTelemetryEnabled": 1,
            "CustomRlzMode": "enabled",
            "CrashReportUpload": ["all"],
            "UmaUploadEnabled": "yes",
            "FinchSeedEnabled": { "active": true }
        }));

        let err = validate_policy_strict(&hostile).expect_err("must reject case/type bypasses");
        assert_eq!(err.len(), hostile.len());

        let (sanitized, violations) = enforce_hardening_floor(&hostile);
        assert_eq!(violations.len(), hostile.len());
        for bad_key in hostile.keys() {
            assert!(
                !sanitized.contains_key(bad_key),
                "hostile key {bad_key} must not survive sanitization"
            );
        }
        assert_eq!(sanitized.get("SitePerProcess"), Some(&json!(true)));
        assert_eq!(sanitized.get("SSLVersionMin"), Some(&json!("tls1.2")));
        assert_eq!(
            sanitized.get("HttpsOnlyMode"),
            Some(&json!("force_enabled"))
        );
        assert_eq!(
            sanitized.get("ExtensionInstallBlocklist"),
            Some(&json!(["*"]))
        );
        assert_eq!(
            sanitized.get("MetricsReportingEnabled"),
            Some(&json!(false))
        );
        assert_eq!(
            sanitized.get("CryptohomeRecoveryEnabled"),
            Some(&json!(false))
        );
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
            "blockedauthfactors": ["AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY"],
            "BlockedAuthFactors": { "nested": "AUTH_FACTOR_TYPE_CRYPTOHOME_RECOVERY" },
            "CryptohomeRecoveryEnabled": true,
            "RecoveryFactorBehavior": true
        }));

        let err = validate_policy_strict(&hostile).expect_err("must reject recovery factor");
        assert!(err.iter().any(|v| v.key == "AuthFactorsAllowed"));
        assert!(err.iter().any(|v| v.key == "blockedauthfactors"));
        assert!(err.iter().any(|v| v.key == "BlockedAuthFactors"));
        assert!(err.iter().any(|v| v.key == "CryptohomeRecoveryEnabled"));
        assert!(err.iter().any(|v| v.key == "RecoveryFactorBehavior"));

        let (sanitized, _) = enforce_hardening_floor(&hostile);
        assert!(!sanitized.contains_key("AuthFactorsAllowed"));
        assert!(!sanitized.contains_key("blockedauthfactors"));
        assert!(!sanitized.contains_key("BlockedAuthFactors"));
        assert_eq!(
            sanitized.get("CryptohomeRecoveryEnabled"),
            Some(&json!(false))
        );
        assert_eq!(sanitized.get("RecoveryFactorBehavior"), Some(&json!(false)));
        assert!(validate_policy_strict(&sanitized).is_ok());
    }

    #[test]
    fn ai_gemini_phone_and_vm_weakening_is_rejected_and_overridden() {
        let hostile = map_from(json!({
            "GeminiSettings": 0,
            "AIModeSettings": 0,
            "GenAILocalFoundationalModelSettings": 0,
            "GeminiActOnWebSettings": 0,
            "GeminiSparkSettings": 0,
            "GeminiChromeFileUploadSettings": 0,
            "GenAiDefaultSettings": 0,
            "OrcaEnabled": true,
            "NearbyShareAllowed": true,
            "PhoneHubAllowed": true,
            "PhoneHubCameraRollAllowed": true,
            "PhoneHubNotificationsAllowed": true,
            "PhoneHubTaskContinuationAllowed": true,
            "SmartLockSigninAllowed": true,
            "InstantTetheringAllowed": true,
            "WifiSyncAndroidAllowed": true,
            "EcheAllowed": true,
            "FastPairEnabled": true,
            "CrostiniAllowed": true,
            "VirtualMachinesAllowed": true
        }));

        let err = validate_policy_strict(&hostile).expect_err("must reject AI/phone/VM weakening");
        assert!(err.len() >= 20);
        let (sanitized, violations) = enforce_hardening_floor(&hostile);
        assert!(violations.len() >= 20);
        assert_eq!(sanitized.get("GeminiSettings"), Some(&json!(1)));
        assert_eq!(sanitized.get("AIModeSettings"), Some(&json!(1)));
        assert_eq!(sanitized.get("GenAiDefaultSettings"), Some(&json!(2)));
        assert_eq!(sanitized.get("OrcaEnabled"), Some(&json!(false)));
        assert_eq!(sanitized.get("PhoneHubAllowed"), Some(&json!(false)));
        assert_eq!(sanitized.get("EcheAllowed"), Some(&json!(false)));
        assert_eq!(sanitized.get("FastPairEnabled"), Some(&json!(false)));
        assert_eq!(sanitized.get("CrostiniAllowed"), Some(&json!(false)));
        assert_eq!(sanitized.get("VirtualMachinesAllowed"), Some(&json!(false)));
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

    #[test]
    fn extension_allowlist_rejects_wildcard_case_variants_and_legacy_whitelist() {
        for hostile_val in [
            json!({ "ExtensionInstallAllowlist": ["*"] }),
            json!({ "ExtensionInstallAllowlist": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "*"] }),
            json!({ "ExtensionInstallAllowlist": ["not-a-valid-extension-id"] }),
            json!({ "ExtensionInstallAllowlist": [123] }),
            json!({ "ExtensionInstallAllowlist": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }),
            json!({ "extensioninstallallowlist": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] }),
            json!({ "ExtensionInstallWhitelist": ["*"] }),
            json!({ "extensioninstallwhitelist": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] }),
        ] {
            let hostile = map_from(hostile_val);
            assert!(
                validate_policy_strict(&hostile).is_err(),
                "must reject hostile allowlist policy: {hostile:?}"
            );
            let (sanitized, violations) = enforce_hardening_floor(&hostile);
            assert!(!violations.is_empty());
            for bad_key in hostile.keys() {
                assert!(
                    !sanitized.contains_key(bad_key),
                    "hostile key {bad_key} must not survive sanitization"
                );
            }
            assert_eq!(
                sanitized.get("ExtensionInstallBlocklist"),
                Some(&json!(["*"]))
            );
            assert!(validate_policy_strict(&sanitized).is_ok());
        }

        // Empty array and valid 32-char [a-p] IDs are accepted.
        let clean_empty = map_from(json!({ "ExtensionInstallAllowlist": [] }));
        assert!(validate_policy_strict(&clean_empty).is_ok());
        let clean_id =
            map_from(json!({ "ExtensionInstallAllowlist": ["abcdefghijklmnopabcdefghijklmnop"] }));
        assert!(validate_policy_strict(&clean_id).is_ok());
    }

    #[test]
    fn extension_settings_wildcard_cannot_bypass_default_deny_blocklist() {
        // Legitimate per-extension policy and explicit wildcard block/remove pass.
        let clean = map_from(json!({
            "ExtensionSettings": {
                "*": { "installation_mode": "blocked" },
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": { "installation_mode": "allowed" }
            }
        }));
        assert!(validate_policy_strict(&clean).is_ok());

        let clean_removed = map_from(json!({
            "ExtensionSettings": {
                "*": { "installation_mode": "removed" }
            }
        }));
        assert!(validate_policy_strict(&clean_removed).is_ok());

        // Hostile wildcard bypasses, case variants, and type confusion must be rejected and stripped.
        for hostile_val in [
            json!({
                "ExtensionSettings": {
                    "*": { "installation_mode": "allowed" }
                }
            }),
            json!({
                "ExtensionSettings": {
                    "*": { "installation_mode": "force_installed" }
                }
            }),
            json!({
                "ExtensionSettings": {
                    "*": { "Installation_Mode": "allowed" }
                }
            }),
            json!({
                "ExtensionSettings": ["*"]
            }),
            json!({
                "extensionSettings": {
                    "*": { "installation_mode": "allowed" }
                }
            }),
        ] {
            let hostile = map_from(hostile_val);
            assert!(
                validate_policy_strict(&hostile).is_err(),
                "must reject hostile ExtensionSettings: {hostile:?}"
            );
            let (sanitized, violations) = enforce_hardening_floor(&hostile);
            assert!(!violations.is_empty());
            assert!(!sanitized.contains_key("ExtensionSettings"));
            assert!(!sanitized.contains_key("extensionSettings"));
            assert_eq!(
                sanitized.get("ExtensionInstallBlocklist"),
                Some(&json!(["*"]))
            );
            assert!(validate_policy_strict(&sanitized).is_ok());
        }
    }
}
