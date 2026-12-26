//! Deterministic policy layering merger and atomic Chromium policy writer.
//!
//! Precedence (lowest -> highest):
//! `Org Default -> Device Group/OU -> User/Group -> Device Override -> Immutable Floor`

use crate::hardening::{enforce_hardening_floor, FloorViolation};
use serde_json::{Map, Value};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum PolicyWriteError {
    #[error("parent directory missing for policy path: {0}")]
    MissingParent(String),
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

/// Atomically writes managed Chromium policy JSON using temp-file + fsync + rename.
///
/// Sets mode `0644` on Unix platforms so `chronos` can read the policy file written by
/// `titanium-entd` without making it group/world-writable.
pub fn write_policy_atomic(
    path: &Path,
    policy: &Map<String, Value>,
) -> Result<(), PolicyWriteError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| PolicyWriteError::MissingParent(path.display().to_string()))?;

    fs::create_dir_all(parent)?;

    let mut payload = serde_json::to_vec_pretty(&Value::Object(policy.clone()))?;
    payload.push(b'\n');

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("90-enterprise.json");
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));

    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
        }

        file.write_all(&payload)?;
        file.sync_all()?;
        drop(file);

        // `std::fs::rename` atomically replaces existing targets on both Unix (`rename(2)`)
        // and Windows (`MoveFileExW` / `SetFileInformationByHandle` with replace-existing),
        // so never delete `path` first (preserving the active policy file on rename failure).
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(PolicyWriteError::Io(err));
    }

    Ok(())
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
}
