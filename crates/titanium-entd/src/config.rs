//! Daemon configuration and strict `management_mode = unmanaged` fast-exit logic (`ADR-ENT-001`).

use crate::policy::{write_bytes_atomic, PolicyWriteError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;
use thiserror::Error;

/// Maximum permitted byte size for local enrollment config and daemon state files (64 KiB).
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum StateError {
    #[error("state file exceeds maximum size ({MAX_CONFIG_BYTES} bytes)")]
    TooLarge,
    #[error("state epoch regression: current={current}, candidate={candidate}")]
    EpochRegression { current: u64, candidate: u64 },
    #[error("state action_seq replay: last={last}, candidate={candidate}")]
    ActionSeqReplay { last: u64, candidate: u64 },
    #[error("I/O error reading state file: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error parsing/serializing state: {0}")]
    Json(#[from] serde_json::Error),
    #[error("atomic write error: {0}")]
    Write(#[from] PolicyWriteError),
}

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
    pub actions_url: Option<String>,
    #[serde(default)]
    pub ack_base_url: Option<String>,
    #[serde(default)]
    pub syslog_tls_host: Option<String>,
    #[serde(default)]
    pub org_tls_ca_pem_sha256: Option<String>,
    #[serde(default)]
    pub org_ed25519_key_id: Option<String>,
    #[serde(default)]
    pub org_mldsa87_key_id: Option<String>,
}

/// Outcome of the daemon startup gate before opening any socket or timer.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupDecision {
    /// Exit cleanly with status 0: zero sockets, zero outbound network, zero timers.
    FastExitUnmanaged { reason: &'static str },
    /// Device is explicitly enrolled and ready to run in managed mode.
    RunManaged(DaemonConfig),
}

impl DaemonConfig {
    /// Loads local enrollment config from disk with a strict `MAX_CONFIG_BYTES` cap.
    ///
    /// Missing or empty config files are treated strictly as `unmanaged` so fresh
    /// `profiles/base` and `profiles/appliance` installs never emit network traffic.
    pub fn load_or_unmanaged(path: &Path) -> StartupDecision {
        let bytes = match read_bounded(path, MAX_CONFIG_BYTES) {
            Ok(b) => b,
            Err(ReadBoundedError::NotFound) => {
                return StartupDecision::FastExitUnmanaged {
                    reason: "enrollment config missing",
                };
            }
            Err(ReadBoundedError::TooLarge) => {
                return StartupDecision::FastExitUnmanaged {
                    reason: "enrollment config exceeds max size",
                };
            }
            Err(ReadBoundedError::Io(_)) => {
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
        if bytes.len() > MAX_CONFIG_BYTES {
            return StartupDecision::FastExitUnmanaged {
                reason: "enrollment config exceeds max size",
            };
        }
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

pub(crate) enum ReadBoundedError {
    NotFound,
    TooLarge,
    Io(io::Error),
}

pub(crate) fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, ReadBoundedError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // libc::O_NOFOLLOW | libc::O_NONBLOCK avoids symlink following and FIFO blocking.
        opts.custom_flags(0o400000 | 0o4000);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(ReadBoundedError::NotFound)
        }
        Err(err) => return Err(ReadBoundedError::Io(err)),
    };
    if !file.metadata().map_err(ReadBoundedError::Io)?.is_file() {
        return Err(ReadBoundedError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to read non-regular file",
        )));
    }
    let mut buf = Vec::new();
    let mut limited = file.take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(ReadBoundedError::Io)?;
    if buf.len() > max_bytes {
        return Err(ReadBoundedError::TooLarge);
    }
    Ok(buf)
}

/// Persistent monotonic anti-rollback/anti-replay state stored under
/// `/var/lib/titaniumos-ent/state/state.json` (mode `0600`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DaemonState {
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub tpm_ek_sha256: Option<String>,
    #[serde(default)]
    pub last_enroll_epoch: u64,
    #[serde(default)]
    pub last_policy_epoch: u64,
    #[serde(default)]
    pub last_policy_epochs_by_scope: BTreeMap<String, u64>,
    #[serde(default)]
    pub last_action_seq: u64,
}

impl DaemonState {
    /// Loads state from disk; returns `Default` when the file does not yet exist.
    pub fn load_from_path(path: &Path) -> Result<Self, StateError> {
        let bytes = match read_bounded(path, MAX_CONFIG_BYTES) {
            Ok(b) => b,
            Err(ReadBoundedError::NotFound) => return Ok(Self::default()),
            Err(ReadBoundedError::TooLarge) => return Err(StateError::TooLarge),
            Err(ReadBoundedError::Io(e)) => return Err(StateError::Io(e)),
        };
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(Self::default());
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Persists state atomically with mode `0600` (owner read/write only).
    pub fn save_atomic(&self, path: &Path) -> Result<(), StateError> {
        let mut payload = serde_json::to_vec_pretty(self)?;
        payload.push(b'\n');
        write_bytes_atomic(path, &payload, 0o600)?;
        Ok(())
    }

    /// Monotonically advances `last_policy_epoch` (allows equal epoch per `ADR-ENT-003`).
    pub fn advance_policy_epoch(&mut self, candidate: u64) -> Result<(), StateError> {
        if candidate < self.last_policy_epoch {
            return Err(StateError::EpochRegression {
                current: self.last_policy_epoch,
                candidate,
            });
        }
        self.last_policy_epoch = candidate;
        Ok(())
    }

    /// Monotonically advances `last_policy_epoch` for a given scope (allows equal epoch).
    pub fn advance_scope_policy_epoch(
        &mut self,
        scope: &str,
        candidate: u64,
    ) -> Result<(), StateError> {
        let current = self
            .last_policy_epochs_by_scope
            .get(scope)
            .copied()
            .unwrap_or(0);
        if candidate < current {
            return Err(StateError::EpochRegression { current, candidate });
        }
        self.last_policy_epochs_by_scope
            .insert(scope.to_string(), candidate);
        Ok(())
    }

    /// Monotonically advances `last_enroll_epoch` (allows equal epoch).
    pub fn advance_enroll_epoch(&mut self, candidate: u64) -> Result<(), StateError> {
        if candidate < self.last_enroll_epoch {
            return Err(StateError::EpochRegression {
                current: self.last_enroll_epoch,
                candidate,
            });
        }
        self.last_enroll_epoch = candidate;
        Ok(())
    }

    /// Strictly advances `last_action_seq` (`candidate` must be `> last_action_seq`).
    pub fn advance_action_seq(&mut self, candidate: u64) -> Result<(), StateError> {
        if candidate <= self.last_action_seq {
            return Err(StateError::ActionSeqReplay {
                last: self.last_action_seq,
                candidate,
            });
        }
        self.last_action_seq = candidate;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    #[cfg_attr(miri, ignore)]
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
