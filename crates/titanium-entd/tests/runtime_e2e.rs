//! End-to-end loopback TLS 1.3 integration test for `titanium-entd::runtime::sync_once`.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{Duration, TimeZone, Utc};
use ed25519_dalek::{Signer, SigningKey};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair as RingKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};
use rustls::pki_types::PrivateKeyDer;
use rustls::{ServerConfig, StreamOwned};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use titanium_entd::config::{DaemonConfig, DaemonState, ManagementMode};
use titanium_entd::envelope::{
    ed25519_key_id, envelope_signing_message, mldsa87_key_id, p384_key_id, ActionParams,
    ActionPayload, AuthPolicy, DohMode, LifecycleAction, NetworkOncPolicy, OffuttPolicy,
    PolicyPayload, SessionMode, SignedActionEnvelope, SignedPolicyEnvelope, SigningProfile,
    TelemetryPolicy, TelemetryTier, TunnelMode, TunnelPolicy, Wifi8021xPolicy,
    ACTION_MLDSA_CONTEXT, ACTION_SCHEMA, P384_PUBKEY_SEC1_LEN, POLICY_MLDSA_CONTEXT, POLICY_SCHEMA,
};
use titanium_entd::fetcher::cert_sha256;
use titanium_entd::ipc::{RuntimePaths, SpoolActionExecutor};
use titanium_entd::policy::SubjectContext;
use titanium_entd::runtime::{sync_once, SyncReport};

fn make_tls_server() -> (String, String, Arc<ServerConfig>) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_pem = ca_issuer.pem();
    let ca_pin = hex::encode(cert_sha256(ca_issuer.der().as_ref()));

    let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    leaf_params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();
    let leaf_priv = PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_cert.der().clone()], leaf_priv)
            .unwrap(),
    );
    (ca_pem, ca_pin, server_cfg)
}

#[test]
fn runtime_sync_once_fetches_verifies_emits_dropins_acks_and_ships_syslog() {
    let dir = std::env::temp_dir().join(format!("tios-runtime-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let state_dir = dir.join("state");
    let run_dir = dir.join("run");
    let usb_path = dir.join("usbguard/90-enterprise.conf");
    fs::create_dir_all(&state_dir).unwrap();
    let paths = RuntimePaths::from_roots(&state_dir, &run_dir, usb_path.clone());

    let (ca_pem, ca_pin, server_cfg) = make_tls_server();
    let org_ed_sk = SigningKey::from_bytes(&[0x19u8; 32]);
    let org_ed_vk = org_ed_sk.verifying_key();
    let (org_ml_pk, org_ml_sk) = ml_dsa_87::KG::try_keygen().expect("ml-dsa-87 keygen");
    let dev_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
    let ek = "b".repeat(64);

    // Build signed policy envelope (with hostile SitePerProcess=false to verify floor wins!).
    let mut browser_policy = BTreeMap::new();
    browser_policy.insert("BookmarkBarEnabled".into(), json!(true));
    browser_policy.insert("SitePerProcess".into(), json!(false));
    let policy_payload = PolicyPayload {
        schema: POLICY_SCHEMA.into(),
        org_id: "corp.example".into(),
        scope: "org_default".into(),
        policy_epoch: 7,
        issued_at: now - Duration::seconds(60),
        expires_at: now + Duration::hours(24),
        auth: AuthPolicy {
            session_modes_allowed: vec![SessionMode::Persistent],
            offline_lease_ttl_hours: 48,
            min_password_length: 14,
            allow_pin_unlock: true,
            pin_min_length: 6,
            idle_lock_seconds: 300,
            kiosk_pwa: None,
        },
        network_onc: NetworkOncPolicy {
            org_ca_pem_b64: Some(BASE64.encode(ca_pem.as_bytes())),
            doh_mode: DohMode::Secure,
            doh_templates: Some("https://dns.quad9.net/dns-query".into()),
            wifi_8021x: Some(Wifi8021xPolicy {
                ssid: "Corp-TLS".into(),
                eap: "EAP-TLS".into(),
                use_chaps_system_cert: true,
                server_ca_sha256: ca_pin.clone(),
            }),
            tunnel: TunnelPolicy {
                mode: TunnelMode::None,
                warp_org: None,
                wireguard_endpoint: None,
            },
            allowed_enterprise_cidrs: vec!["10.20.0.10/32".into()],
        },
        browser_policy,
        usbguard_allowlist_rules: vec!["allow id 1050:0407".into()],
        offutt: OffuttPolicy {
            mirror_url: Some("https://offutt.nas.corp.internal".into()),
            channel: "stable".into(),
            target_version_prefix: None,
            min_allowed_version: Some("2026.12.15.4".into()),
            scatter_max_days: 2,
            maintenance_window_utc: None,
        },
        telemetry: TelemetryPolicy {
            tier: TelemetryTier::SecurityAudit,
            heartbeat_interval_seconds: 900,
            syslog_tls_enabled: true,
        },
    };
    let p_msg = envelope_signing_message(&policy_payload).unwrap();
    let policy_env = SignedPolicyEnvelope {
        payload: policy_payload,
        signing_profile: None,
        key_id: Some(ed25519_key_id(&org_ed_vk)),
        p384_key_id: None,
        pqc_key_id: mldsa87_key_id(&org_ml_pk),
        signature_ed25519_b64: Some(BASE64.encode(org_ed_sk.sign(&p_msg).to_bytes())),
        signature_p384_b64: None,
        signature_ml_dsa_87_b64: BASE64
            .encode(org_ml_sk.try_sign(&p_msg, POLICY_MLDSA_CONTEXT).unwrap()),
    };
    let policy_body = serde_json::to_vec(&policy_env).unwrap();

    // Build signed action envelope.
    let action_payload = ActionPayload {
        schema: ACTION_SCHEMA.into(),
        org_id: "corp.example".into(),
        action_id: "act-e2e-1".into(),
        target_device_id: "d-e2e".into(),
        tpm_ek_sha256: ek.clone(),
        action_seq: 1,
        action: LifecycleAction::LockSession,
        params: ActionParams::default(),
        issued_at: now - Duration::seconds(30),
        expires_at: now + Duration::hours(1),
    };
    let a_msg = envelope_signing_message(&action_payload).unwrap();
    let action_env = SignedActionEnvelope {
        payload: action_payload,
        signing_profile: None,
        key_id: Some(ed25519_key_id(&org_ed_vk)),
        p384_key_id: None,
        pqc_key_id: mldsa87_key_id(&org_ml_pk),
        signature_ed25519_b64: Some(BASE64.encode(org_ed_sk.sign(&a_msg).to_bytes())),
        signature_p384_b64: None,
        signature_ml_dsa_87_b64: BASE64
            .encode(org_ml_sk.try_sign(&a_msg, ACTION_MLDSA_CONTEXT).unwrap()),
    };
    let action_body = serde_json::to_vec(&vec![action_env]).unwrap();

    // Start mock HTTPS server (serves policy GET, actions GET, and receipt POST ack).
    let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let acked_bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let acked_clone = Arc::clone(&acked_bodies);
    let http_cfg = Arc::clone(&server_cfg);
    let http_thread = thread::spawn(move || {
        for _ in 0..3 {
            let (tcp, _) = http_listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(Arc::clone(&http_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut buf = vec![0u8; 32 * 1024];
            let n = tls.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp_body = if req.starts_with("GET /policy ") {
                policy_body.clone()
            } else if req.starts_with("GET /actions ") {
                action_body.clone()
            } else if req.starts_with("POST /v1/actions/act-e2e-1/ack ") {
                if let Some((_, body)) = req.split_once("\r\n\r\n") {
                    acked_clone.lock().unwrap().push(body.to_string());
                }
                b"{\"ok\":true}".to_vec()
            } else {
                b"{}".to_vec()
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            tls.write_all(hdr.as_bytes()).unwrap();
            tls.write_all(&resp_body).unwrap();
            tls.flush().unwrap();
        }
    });

    // Start mock RFC 5425 TLS 1.3 syslog server (expects 2 frames: action receipt + health heartbeat).
    let log_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let log_port = log_listener.local_addr().unwrap().port();
    let log_cfg = Arc::clone(&server_cfg);
    let log_thread = thread::spawn(move || {
        let mut frames = Vec::new();
        for _ in 0..2 {
            let (tcp, _) = log_listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(Arc::clone(&log_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 4096];
            let n = tls.read(&mut buf).unwrap();
            frames.push(String::from_utf8_lossy(&buf[..n]).to_string());
        }
        frames
    });

    // Write enrollment config, keys, and initial state.
    let cfg = DaemonConfig {
        management_mode: ManagementMode::SynologyTierA,
        org_id: Some("corp.example".into()),
        device_id: Some("d-e2e".into()),
        policy_url: Some(format!("https://127.0.0.1:{http_port}/policy")),
        actions_url: Some(format!("https://127.0.0.1:{http_port}/actions")),
        ack_base_url: Some(format!("https://127.0.0.1:{http_port}")),
        syslog_tls_host: Some(format!("127.0.0.1:{log_port}")),
        org_tls_ca_pem_sha256: Some(ca_pin),
        org_ed25519_key_id: Some(ed25519_key_id(&org_ed_vk)),
        org_mldsa87_key_id: Some(mldsa87_key_id(&org_ml_pk)),
    };
    fs::write(
        &paths.enrolled_config_path,
        serde_json::to_vec_pretty(&cfg).unwrap(),
    )
    .unwrap();
    fs::write(&paths.org_ca_pem_path, ca_pem).unwrap();
    fs::write(
        &paths.org_ed25519_pub_path,
        BASE64.encode(org_ed_vk.as_bytes()),
    )
    .unwrap();
    fs::write(
        &paths.org_mldsa87_pub_path,
        BASE64.encode(org_ml_pk.clone().into_bytes()),
    )
    .unwrap();
    fs::write(
        &paths.device_ed25519_key_path,
        BASE64.encode(dev_sk.to_bytes()),
    )
    .unwrap();
    DaemonState {
        org_id: Some("corp.example".into()),
        device_id: Some("d-e2e".into()),
        tpm_ek_sha256: Some(ek),
        last_enroll_epoch: 1,
        last_policy_epoch: 0,
        last_action_seq: 0,
        ..DaemonState::default()
    }
    .save_atomic(&paths.state_path)
    .unwrap();

    let mut executor = SpoolActionExecutor::new(paths.action_spool_dir.clone());
    let report = sync_once(
        &paths,
        &SubjectContext {
            device_id: "d-e2e".into(),
            ..SubjectContext::default()
        },
        &mut executor,
        now,
        "2026.12.15.4",
        "wks-e2e",
    )
    .expect("sync_once must succeed");

    assert_eq!(
        report,
        SyncReport::Managed {
            org_id: "corp.example".into(),
            policy_epoch: 7,
            floor_violations: 1,
            actions_executed: 1,
            receipts_acked: 1,
            syslog_sent: 2,
            mirror_active: true,
        }
    );

    // Verify all emitted atomic files.
    let policy_out: Value =
        serde_json::from_str(&fs::read_to_string(&paths.managed_policy_path).unwrap()).unwrap();
    assert_eq!(policy_out["SitePerProcess"], json!(true));
    assert_eq!(policy_out["BookmarkBarEnabled"], json!(true));
    assert!(fs::read_to_string(&usb_path)
        .unwrap()
        .contains("allow id 1050:0407"));
    assert!(fs::read_to_string(&paths.nftables_dropin_path)
        .unwrap()
        .contains("10.20.0.10/32"));
    assert!(fs::read_to_string(&paths.onc_output_path)
        .unwrap()
        .contains("Corp-TLS"));
    let mirror_conf = fs::read_to_string(&paths.enterprise_mirror_conf_path).unwrap();
    assert!(mirror_conf.contains("ENTERPRISE_MIRROR_VERIFIED=true"));
    assert!(mirror_conf.contains("OFFUTT_MIRROR_URL=https://offutt.nas.corp.internal/"));
    let persisted = DaemonState::load_from_path(&paths.state_path).unwrap();
    assert_eq!(persisted.last_policy_epoch, 7);
    assert_eq!(persisted.last_action_seq, 1);

    http_thread.join().unwrap();
    let frames = log_thread.join().unwrap();
    assert_eq!(frames.len(), 2);
    assert!(frames[0].contains("ACTION_RECEIPT"));
    assert!(frames[1].contains("HEALTH"));
    assert_eq!(acked_bodies.lock().unwrap().len(), 1);
    assert!(acked_bodies.lock().unwrap()[0].contains("titanium-receipt-v1"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn runtime_sync_once_supports_hybrid_p384_mldsa87_and_pure_mldsa87_profiles() {
    let dir = std::env::temp_dir().join(format!("tios-runtime-p384-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let state_dir = dir.join("state");
    let run_dir = dir.join("run");
    let usb_path = dir.join("usbguard/90-enterprise.conf");
    fs::create_dir_all(&state_dir).unwrap();
    let paths = RuntimePaths::from_roots(&state_dir, &run_dir, usb_path);

    let (ca_pem, ca_pin, server_cfg) = make_tls_server();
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
    let dev_p384_pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
    let (org_ml_pk, org_ml_sk) = ml_dsa_87::KG::try_keygen().expect("ml-dsa-87 keygen");

    let now = Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap();
    let ek = "d".repeat(64);

    let mut browser_policy = BTreeMap::new();
    browser_policy.insert("BookmarkBarEnabled".into(), json!(true));
    let policy_payload = PolicyPayload {
        schema: POLICY_SCHEMA.into(),
        org_id: "corp.example".into(),
        scope: "org_default".into(),
        policy_epoch: 9,
        issued_at: now - Duration::seconds(60),
        expires_at: now + Duration::hours(24),
        auth: AuthPolicy {
            session_modes_allowed: vec![SessionMode::Persistent],
            offline_lease_ttl_hours: 48,
            min_password_length: 14,
            allow_pin_unlock: true,
            pin_min_length: 6,
            idle_lock_seconds: 300,
            kiosk_pwa: None,
        },
        network_onc: NetworkOncPolicy {
            org_ca_pem_b64: Some(BASE64.encode(ca_pem.as_bytes())),
            doh_mode: DohMode::Secure,
            doh_templates: Some("https://dns.quad9.net/dns-query".into()),
            wifi_8021x: None,
            tunnel: TunnelPolicy {
                mode: TunnelMode::None,
                warp_org: None,
                wireguard_endpoint: None,
            },
            allowed_enterprise_cidrs: vec!["10.20.0.10/32".into()],
        },
        browser_policy,
        usbguard_allowlist_rules: vec![],
        offutt: OffuttPolicy {
            mirror_url: None,
            channel: "stable".into(),
            target_version_prefix: None,
            min_allowed_version: Some("2026.12.31.1".into()),
            scatter_max_days: 1,
            maintenance_window_utc: None,
        },
        telemetry: TelemetryPolicy {
            tier: TelemetryTier::None,
            heartbeat_interval_seconds: 900,
            syslog_tls_enabled: false,
        },
    };
    let p_msg = envelope_signing_message(&policy_payload).unwrap();
    let policy_env = SignedPolicyEnvelope {
        payload: policy_payload,
        signing_profile: Some(SigningProfile::HybridP384MlDsa87),
        key_id: None,
        p384_key_id: Some(p384_key_id(&org_p384_pk)),
        pqc_key_id: mldsa87_key_id(&org_ml_pk),
        signature_ed25519_b64: None,
        signature_p384_b64: Some(BASE64.encode(org_p384_kp.sign(&rng, &p_msg).unwrap().as_ref())),
        signature_ml_dsa_87_b64: BASE64
            .encode(org_ml_sk.try_sign(&p_msg, POLICY_MLDSA_CONTEXT).unwrap()),
    };
    let policy_body = serde_json::to_vec(&policy_env).unwrap();

    // PureMlDsa87 action envelope (no Ed25519 or P-384 org signatures).
    let action_payload = ActionPayload {
        schema: ACTION_SCHEMA.into(),
        org_id: "corp.example".into(),
        action_id: "act-p384-e2e-1".into(),
        target_device_id: "d-p384-e2e".into(),
        tpm_ek_sha256: ek.clone(),
        action_seq: 1,
        action: LifecycleAction::ForceOtaCheck,
        params: ActionParams::default(),
        issued_at: now - Duration::seconds(30),
        expires_at: now + Duration::hours(1),
    };
    let a_msg = envelope_signing_message(&action_payload).unwrap();
    let action_env = SignedActionEnvelope {
        payload: action_payload,
        signing_profile: Some(SigningProfile::PureMlDsa87),
        key_id: None,
        p384_key_id: None,
        pqc_key_id: mldsa87_key_id(&org_ml_pk),
        signature_ed25519_b64: None,
        signature_p384_b64: None,
        signature_ml_dsa_87_b64: BASE64
            .encode(org_ml_sk.try_sign(&a_msg, ACTION_MLDSA_CONTEXT).unwrap()),
    };
    let action_body = serde_json::to_vec(&vec![action_env]).unwrap();

    let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    let acked_bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let acked_clone = Arc::clone(&acked_bodies);
    let http_cfg = Arc::clone(&server_cfg);
    let http_thread = thread::spawn(move || {
        for _ in 0..3 {
            let (tcp, _) = http_listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(Arc::clone(&http_cfg)).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut buf = vec![0u8; 32 * 1024];
            let n = tls.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp_body = if req.starts_with("GET /policy ") {
                policy_body.clone()
            } else if req.starts_with("GET /actions ") {
                action_body.clone()
            } else if req.starts_with("POST /v1/actions/act-p384-e2e-1/ack ") {
                if let Some((_, body)) = req.split_once("\r\n\r\n") {
                    acked_clone.lock().unwrap().push(body.to_string());
                }
                b"{\"ok\":true}".to_vec()
            } else {
                b"{}".to_vec()
            };
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            tls.write_all(hdr.as_bytes()).unwrap();
            tls.write_all(&resp_body).unwrap();
            tls.flush().unwrap();
        }
    });

    let cfg = DaemonConfig {
        management_mode: ManagementMode::SynologyTierA,
        org_id: Some("corp.example".into()),
        device_id: Some("d-p384-e2e".into()),
        policy_url: Some(format!("https://127.0.0.1:{http_port}/policy")),
        actions_url: Some(format!("https://127.0.0.1:{http_port}/actions")),
        ack_base_url: Some(format!("https://127.0.0.1:{http_port}")),
        syslog_tls_host: None,
        org_tls_ca_pem_sha256: Some(ca_pin),
        org_ed25519_key_id: None,
        org_mldsa87_key_id: Some(mldsa87_key_id(&org_ml_pk)),
    };
    fs::write(
        &paths.enrolled_config_path,
        serde_json::to_vec_pretty(&cfg).unwrap(),
    )
    .unwrap();
    fs::write(&paths.org_ca_pem_path, ca_pem).unwrap();
    // Provision ONLY org-p384.pub, org-mldsa87.pub, and device-p384.key (no Ed25519 keys on disk).
    fs::write(
        paths.org_ed25519_pub_path.with_file_name("org-p384.pub"),
        BASE64.encode(org_p384_pk),
    )
    .unwrap();
    fs::write(
        &paths.org_mldsa87_pub_path,
        BASE64.encode(org_ml_pk.clone().into_bytes()),
    )
    .unwrap();
    fs::write(
        paths
            .device_ed25519_key_path
            .with_file_name("device-p384.key"),
        BASE64.encode(dev_p384_pkcs8.as_ref()),
    )
    .unwrap();
    DaemonState {
        org_id: Some("corp.example".into()),
        device_id: Some("d-p384-e2e".into()),
        tpm_ek_sha256: Some(ek),
        last_enroll_epoch: 1,
        last_policy_epoch: 0,
        last_action_seq: 0,
        ..DaemonState::default()
    }
    .save_atomic(&paths.state_path)
    .unwrap();

    let mut executor = SpoolActionExecutor::new(paths.action_spool_dir.clone());
    let report = sync_once(
        &paths,
        &SubjectContext {
            device_id: "d-p384-e2e".into(),
            ..SubjectContext::default()
        },
        &mut executor,
        now,
        "2026.12.31.1",
        "wks-p384",
    )
    .expect("sync_once with P-384 and PureMlDsa87 must succeed");

    assert_eq!(
        report,
        SyncReport::Managed {
            org_id: "corp.example".into(),
            policy_epoch: 9,
            floor_violations: 0,
            actions_executed: 1,
            receipts_acked: 1,
            syslog_sent: 0,
            mirror_active: false,
        }
    );

    http_thread.join().unwrap();
    let acks = acked_bodies.lock().unwrap();
    assert_eq!(acks.len(), 1);
    assert!(acks[0].contains("device_signature_p384_b64"));
    assert!(!acks[0].contains("device_signature_ed25519_b64"));

    let _ = fs::remove_dir_all(&dir);
}
