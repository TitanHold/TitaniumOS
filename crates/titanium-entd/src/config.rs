//! Daemon configuration and strict `management_mode = unmanaged` fast-exit logic (`ADR-ENT-001`).

use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::Path;

/// Supported management modes for TitaniumOS (`ADR-ENT-001`, `ADR-ENT-005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementMode {
    /// Strict zero-telemetry, zero-socket, zero-timer default.
    #[default]
    Unmanaged,
    CloudflareZt,
    SynologyTierA,
    SynologyTierB,
    WindowsAdTierA,
    WindowsAdTierB,
}

impl ManagementMode {
    #[must_use]
    pub fn is_managed(self) -> bool {
        !matches!(self, Self::Unmanaged)
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unmanaged => "unmanaged",
            Self::CloudflareZt => "cloudflare_zt",
            Self::SynologyTierA => "synology_tier_a",
            Self::SynologyTierB => "synology_tier_b",
            Self::WindowsAdTierA => "windows_ad_tier_a",
            Self::WindowsAdTierB => "windows_ad_tier_b",
        }
    }
}

/// Top-level local enrollment state stored under `/var/lib/titaniumos-ent/enrolled.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default)]
    pub management_mode: ManagementMode,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub policy_url: Option<String>,
    #[serde(default)]
    pub org_tls_ca_pem_sha256: Option<String>,
    #[serde(default)]
    pub org_ed25519_key_id: Option<String>,
    #[serde(default)]
    pub org_mldsa87_key_id: Option<String>,
}

/// Outcome of the daemon startup gate before opening any socket or timer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupDecision {
    /// Exit cleanly with status 0: zero sockets, zero outbound network, zero timers.
    FastExitUnmanaged { reason: &'static str },
    /// Device is explicitly enrolled and ready to run in managed mode.
    RunManaged(DaemonConfig),
}

impl DaemonConfig {
    /// Loads local enrollment config from disk.
    ///
    /// Missing or empty config files are treated strictly as `unmanaged` so fresh
    /// `profiles/base` and `profiles/appliance` installs never emit network traffic.
    pub fn load_or_unmanaged(path: &Path) -> StartupDecision {
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return StartupDecision::FastExitUnmanaged {
                    reason: "enrollment config missing",
                };
            }
            Err(_) => {
                return StartupDecision::FastExitUnmanaged {
                    reason: "enrollment config unreadable",
                };
            }
        };

        Self::decide_from_bytes(&bytes)
    }

    /// Evaluates raw config bytes without touching the filesystem or network.
    #[must_use]
    pub fn decide_from_bytes(bytes: &[u8]) -> StartupDecision {
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return StartupDecision::FastExitUnmanaged {
                reason: "enrollment config empty",
            };
        }

        let Ok(cfg) = serde_json::from_slice::<Self>(bytes) else {
            return StartupDecision::FastExitUnmanaged {
                reason: "enrollment config invalid",
            };
        };

        if !cfg.management_mode.is_managed() {
            return StartupDecision::FastExitUnmanaged {
                reason: "management_mode is unmanaged",
            };
        }

        let has_org = cfg.org_id.as_deref().is_some_and(|s| !s.trim().is_empty());
        if !has_org {
            return StartupDecision::FastExitUnmanaged {
                reason: "enrolled mode missing org_id",
            };
        }

        StartupDecision::RunManaged(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_fast_exits_unmanaged() {
        let path = std::env::temp_dir().join("titanium-entd-nonexistent-config-test.json");
        let _ = fs::remove_file(&path);
        assert_eq!(
            DaemonConfig::load_or_unmanaged(&path),
            StartupDecision::FastExitUnmanaged {
                reason: "enrollment config missing"
            }
        );
    }

    #[test]
    fn empty_and_invalid_configs_fast_exit_unmanaged() {
        assert!(matches!(
            DaemonConfig::decide_from_bytes(b"   \n\t "),
            StartupDecision::FastExitUnmanaged { .. }
        ));
        assert!(matches!(
            DaemonConfig::decide_from_bytes(b"{not-json"),
            StartupDecision::FastExitUnmanaged { .. }
        ));
    }

    #[test]
    fn explicit_unmanaged_fast_exits() {
        let raw = br#"{"management_mode":"unmanaged","org_id":"corp.example"}"#;
        assert_eq!(
            DaemonConfig::decide_from_bytes(raw),
            StartupDecision::FastExitUnmanaged {
                reason: "management_mode is unmanaged"
            }
        );
    }

    #[test]
    fn managed_without_org_id_fast_exits() {
        let raw = br#"{"management_mode":"synology_tier_a"}"#;
        assert_eq!(
            DaemonConfig::decide_from_bytes(raw),
            StartupDecision::FastExitUnmanaged {
                reason: "enrolled mode missing org_id"
            }
        );
    }

    #[test]
    fn valid_managed_config_runs() {
        let raw = br#"{
            "management_mode": "windows_ad_tier_a",
            "org_id": "corp.example",
            "device_id": "d-7f3a91c0",
            "policy_url": "https://fleet.corp.internal/policies/default.signed.json"
        }"#;
        match DaemonConfig::decide_from_bytes(raw) {
            StartupDecision::RunManaged(cfg) => {
                assert_eq!(cfg.management_mode, ManagementMode::WindowsAdTierA);
                assert_eq!(cfg.org_id.as_deref(), Some("corp.example"));
            }
            other => panic!("expected RunManaged, got {other:?}"),
        }
    }
}
