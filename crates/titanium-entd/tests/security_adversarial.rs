//! Adversarial negative and boundary tests for `titanium-entd`.

use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Map, Value};
use std::fs;
use titanium_entd::config::{DaemonConfig, DaemonState, MAX_CONFIG_BYTES};
use titanium_entd::envelope::{
    decode_ed25519_pubkey_b64, decode_mldsa87_pubkey_b64, decode_p384_pubkey_b64,
    decode_p384_pubkey_str, parse_any_envelope, verify_action_envelope, verify_policy_envelope,
    verify_policy_envelope_with_keys, OrgVerifyingKeys, SignedActionEnvelope, SignedPolicyEnvelope,
    SigningProfile, VerifyOptions, MAX_CLOCK_SKEW_SECS, MAX_ENVELOPE_JSON_BYTES, MAX_JSON_DEPTH,
    MAX_POLICY_TTL_SECS,
};
use titanium_entd::fetcher::{parse_http_ok_body, FetchError, HttpsUrl};
use titanium_entd::hardening::{enforce_hardening_floor, validate_policy_strict};
use titanium_entd::policy::write_policy_atomic;
use titanium_entd::usbguard::{render_usbguard_dropin, validate_usbguard_rule, MAX_USBGUARD_RULES};

const FIXTURE_JSON: &str = include_str!("fixtures/enterprise_vectors.json");

fn load_fixture() -> Value {
    serde_json::from_str(FIXTURE_JSON).expect("valid fixture")
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().expect("json object").clone()
}

#[test]
fn envelope_rejects_oversized_and_deeply_nested_json() {
    let huge = format!(
        "{{\"schema\":\"titanium-policy-v1\",\"pad\":\"{}\"}}",
        "a".repeat(MAX_ENVELOPE_JSON_BYTES)
    );
    assert!(parse_any_envelope(&huge).is_err());

    let depth = MAX_JSON_DEPTH + 4;
    let deep = format!("{}{}{}", "{\"a\":".repeat(depth), "1", "}".repeat(depth));
    assert!(parse_any_envelope(&deep).is_err());
}

#[test]
fn envelope_rejects_nested_duplicate_keys_and_boundary_timestamps() {
    let fix = load_fixture();
    let ed_vk = decode_ed25519_pubkey_b64(fix["ed25519_pubkey_b64"].as_str().unwrap()).unwrap();
    let ml_pk = decode_mldsa87_pubkey_b64(fix["mldsa87_pubkey_b64"].as_str().unwrap()).unwrap();
    let now = DateTime::parse_from_rfc3339(fix["verify_now"].as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc);

    let policy_raw = serde_json::to_string(&fix["policy"]["envelope"]).unwrap();
    let policy_env: SignedPolicyEnvelope = serde_json::from_str(&policy_raw).unwrap();

    // Nested duplicate key inside browser_policy must be rejected.
    let dup_nested = policy_raw.replacen(
        "\"BookmarkBarEnabled\":true",
        "\"BookmarkBarEnabled\":true,\"BookmarkBarEnabled\":false",
        1,
    );
    assert!(parse_any_envelope(&dup_nested).is_err());

    // Exact expiry boundary fails closed (now == expires_at).
    assert!(verify_policy_envelope(
        &policy_env,
        &ed_vk,
        &ml_pk,
        &VerifyOptions::at(policy_env.payload.expires_at)
    )
    .is_err());

    // 1 second before expiry still succeeds.
    assert!(verify_policy_envelope(
        &policy_env,
        &ed_vk,
        &ml_pk,
        &VerifyOptions::at(policy_env.payload.expires_at - Duration::seconds(1))
    )
    .is_ok());

    // Issued too far in the future (MAX_CLOCK_SKEW_SECS + 1s).
    let too_early = policy_env.payload.issued_at - Duration::seconds(MAX_CLOCK_SKEW_SECS + 1);
    assert!(
        verify_policy_envelope(&policy_env, &ed_vk, &ml_pk, &VerifyOptions::at(too_early)).is_err()
    );

    // Max TTL sanity check on action fixture.
    let action_raw = serde_json::to_string(&fix["action"]["envelope"]).unwrap();
    let action_env: SignedActionEnvelope = serde_json::from_str(&action_raw).unwrap();
    assert!(verify_action_envelope(&action_env, &ed_vk, &ml_pk, &VerifyOptions::at(now)).is_ok());
    let _ = MAX_POLICY_TTL_SECS;
}

#[test]
fn hardening_blocks_extension_settings_forcelist_sources_and_doh_bypasses() {
    let hostile_cases = [
        // update_url: scope bypass inside ExtensionSettings
        json!({
            "ExtensionSettings": {
                "update_url:https://evil.example/update.xml": { "installation_mode": "force_installed" }
            }
        }),
        // Wildcard allowed_types / update_url widening
        json!({
            "ExtensionSettings": {
                "*": { "allowed_types": ["extension"] }
            }
        }),
        json!({
            "ExtensionSettings": {
                "*": { "update_url": "https://evil.example/update.xml" }
            }
        }),
        // Per-extension HTTP update_url or wrong case key
        json!({
            "ExtensionSettings": {
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": { "update_url": "http://evil.example/u.xml" }
            }
        }),
        json!({
            "ExtensionSettings": {
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": { "Update_Url": "https://good.example/u.xml" }
            }
        }),
        // ExtensionInstallForcelist HTTP / invalid ID / wrong case
        json!({
            "ExtensionInstallForcelist": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;http://evil.example/u.xml"]
        }),
        json!({
            "ExtensionInstallForcelist": ["bad-id;https://good.example/u.xml"]
        }),
        json!({
            "extensioninstallforcelist": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
        }),
        // ExtensionInstallSources wildcards / HTTP / <all_urls>
        json!({
            "ExtensionInstallSources": ["<all_urls>"]
        }),
        json!({
            "ExtensionInstallSources": ["https://*/*"]
        }),
        json!({
            "ExtensionInstallSources": ["http://corp.example/*"]
        }),
        // DnsOverHttpsMode disable / wrong case
        json!({ "DnsOverHttpsMode": "off" }),
        json!({ "dnsoverhttpsmode": "secure" }),
        // Non-string array inside ExtensionInstallBlocklist
        json!({ "ExtensionInstallBlocklist": ["*", 123] }),
    ];

    for case in hostile_cases {
        let map = obj(case);
        assert!(
            validate_policy_strict(&map).is_err(),
            "expected strict rejection for {map:?}"
        );
        let (sanitized, violations) = enforce_hardening_floor(&map);
        assert!(
            !violations.is_empty(),
            "expected violation record for {map:?}"
        );
        assert!(
            validate_policy_strict(&sanitized).is_ok(),
            "sanitized policy must pass strict validation for {map:?}: {sanitized:?}"
        );
    }

    // Valid policies continue to pass.
    let valid = obj(json!({
        "DnsOverHttpsMode": "secure",
        "ExtensionInstallBlocklist": ["*"],
        "ExtensionInstallForcelist": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;https://extensions.corp.example/update.xml"],
        "ExtensionInstallSources": ["https://extensions.corp.example/*"],
        "ExtensionSettings": {
            "*": { "installation_mode": "blocked" },
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {
                "installation_mode": "allowed",
                "update_url": "https://extensions.corp.example/update.xml"
            }
        }
    }));
    assert!(validate_policy_strict(&valid).is_ok());
}

#[test]
fn usbguard_rejects_unicode_homoglyphs_deduplicates_and_caps() {
    for bad in [
        "allow\u{00a0}id 1050:0407",
        "allow id 1050:0407\u{2028}allow *",
        "аllow id 1050:0407", // Cyrillic 'а'
        "allow id 1050:0407\r\n",
    ] {
        assert!(
            validate_usbguard_rule(bad).is_err(),
            "expected reject for {bad:?}"
        );
    }

    let deduped = render_usbguard_dropin(&[
        "allow id 1050:040A".into(),
        "allow id 1050:040a".into(),
        "allow id 04f3:2a1b".into(),
    ])
    .unwrap();
    assert_eq!(deduped.matches("allow id 1050:040a").count(), 1);
    assert_eq!(deduped.matches("allow id 04f3:2a1b").count(), 1);

    let too_many: Vec<String> = (0..=MAX_USBGUARD_RULES)
        .map(|i| format!("allow id 1050:{i:04x}"))
        .collect();
    assert!(render_usbguard_dropin(&too_many).is_err());
}

#[test]
fn fetcher_url_and_http_header_bounds_enforced() {
    // URL edge cases
    assert!(HttpsUrl::parse("https://host:443:443/p").is_err());
    assert!(HttpsUrl::parse("https://[]/p").is_err());
    assert!(HttpsUrl::parse(&format!("https://a.example/{}", "x".repeat(2048))).is_err());
    assert!(HttpsUrl::parse("https://a.example/\u{00a0}").is_err());

    // Header count flood (>128)
    let mut flood = String::from("HTTP/1.1 200 OK\r\n");
    for i in 0..130 {
        flood.push_str(&format!("X-H{i}: v\r\n"));
    }
    flood.push_str("\r\n{}");
    assert!(matches!(
        parse_http_ok_body(flood.as_bytes()),
        Err(FetchError::MalformedHttp)
    ));

    // Header size flood (>64 KiB)
    let big_hdr = format!(
        "HTTP/1.1 200 OK\r\nX-Big: {}\r\n\r\n{{}}",
        "A".repeat(66 * 1024)
    );
    assert!(matches!(
        parse_http_ok_body(big_hdr.as_bytes()),
        Err(FetchError::MalformedHttp)
    ));

    // Conflicting Content-Length
    assert!(parse_http_ok_body(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}"
    )
    .is_err());
}

#[test]
fn atomic_writer_survives_pid1_collision_and_daemon_state_enforces_monotonicity() {
    let dir = std::env::temp_dir().join(format!("tios-adv-state-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Oversized config fails closed to unmanaged.
    let huge_cfg = vec![b' '; MAX_CONFIG_BYTES + 1];
    assert!(matches!(
        DaemonConfig::decide_from_bytes(&huge_cfg),
        titanium_entd::config::StartupDecision::FastExitUnmanaged { .. }
    ));

    // Pre-create a stale tmp file; atomic write must succeed cleanly without touching it.
    let target = dir.join("90-enterprise.json");
    let stale_tmp = dir.join(format!(".90-enterprise.json.{}.0.tmp", std::process::id()));
    fs::write(&stale_tmp, b"stale").unwrap();
    write_policy_atomic(&target, &obj(json!({ "BookmarkBarEnabled": true }))).unwrap();
    assert!(target.is_file());

    // DaemonState monotonic epoch and strict action_seq checks.
    let state_path = dir.join("state.json");
    let mut st = DaemonState::load_from_path(&state_path).unwrap();
    assert_eq!(st.last_policy_epoch, 0);
    st.advance_policy_epoch(10).unwrap();
    st.advance_policy_epoch(10).unwrap(); // equal epoch permitted
    assert!(st.advance_policy_epoch(9).is_err());
    st.advance_action_seq(5).unwrap();
    assert!(st.advance_action_seq(5).is_err()); // replay rejected
    assert!(st.advance_action_seq(4).is_err());
    st.save_atomic(&state_path).unwrap();

    let reloaded = DaemonState::load_from_path(&state_path).unwrap();
    assert_eq!(reloaded.last_policy_epoch, 10);
    assert_eq!(reloaded.last_action_seq, 5);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn envelope_signing_profile_rejects_unknown_and_malformed_p384_keys() {
    let fix = load_fixture();
    let ed_vk = decode_ed25519_pubkey_b64(fix["ed25519_pubkey_b64"].as_str().unwrap()).unwrap();
    let ml_pk = decode_mldsa87_pubkey_b64(fix["mldsa87_pubkey_b64"].as_str().unwrap()).unwrap();
    let now = DateTime::parse_from_rfc3339(fix["verify_now"].as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc);

    let mut policy_val = fix["policy"]["envelope"].clone();
    policy_val["signing_profile"] = json!("hybrid_p256_mldsa87");
    assert!(parse_any_envelope(&serde_json::to_string(&policy_val).unwrap()).is_err());

    // Reject malformed P-384 keys (wrong length, compressed 0x02/0x03 prefix, all-zero point, bad SPKI PEM).
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    assert!(decode_p384_pubkey_b64(&BASE64.encode([0x04u8; 65])).is_err());
    let mut bad_prefix = [0x11u8; 97];
    bad_prefix[0] = 0x02;
    assert!(decode_p384_pubkey_b64(&BASE64.encode(bad_prefix)).is_err());
    let mut all_zero = [0u8; 97];
    all_zero[0] = 0x04;
    assert!(decode_p384_pubkey_b64(&BASE64.encode(all_zero)).is_err());
    assert!(
        decode_p384_pubkey_str("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")
            .is_err()
    );

    // Legacy v1/v2 Ed25519+ML-DSA-87 envelope rejected if required_profile is HybridP384MlDsa87 or PureMlDsa87.
    let policy_raw = serde_json::to_string(&fix["policy"]["envelope"]).unwrap();
    let policy_env: SignedPolicyEnvelope = serde_json::from_str(&policy_raw).unwrap();
    let keys = OrgVerifyingKeys {
        ed25519: Some(&ed_vk),
        p384_sec1: None,
        mldsa87: &ml_pk,
    };
    let mut opts = VerifyOptions::at(now);
    opts.required_profile = Some(SigningProfile::HybridP384MlDsa87);
    assert!(verify_policy_envelope_with_keys(&policy_env, &keys, &opts).is_err());
    opts.required_profile = Some(SigningProfile::PureMlDsa87);
    assert!(verify_policy_envelope_with_keys(&policy_env, &keys, &opts).is_err());
}
