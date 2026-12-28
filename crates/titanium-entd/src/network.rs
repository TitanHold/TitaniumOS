//! Enterprise `nftables` endpoint-set and ChromiumOS `ONC` policy compilers.
//!
//! Guarantees that enterprise endpoint allowlists never puncture guest `crosvm`/`vmtap`
//! RFC1918 isolation (`table inet titaniumos_fw`) and rejects insecure Wi-Fi/EAP/TLS configs.

use crate::envelope::{DohMode, NetworkOncPolicy, TunnelMode};
use crate::fetcher::parse_pem_cert_der;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use thiserror::Error;

/// Allowed outbound ports for host `titanium-entd` / `update_engine` traffic.
pub const ENTERPRISE_ALLOWED_PORTS: [u16; 3] = [443, 636, 6514];

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NetworkPolicyError {
    #[error("invalid CIDR '{0}'")]
    InvalidCidr(String),
    #[error("CIDR '{0}' is overly broad or targets a forbidden range")]
    ForbiddenCidr(String),
    #[error("invalid org CA PEM in network_onc.org_ca_pem_b64: {0}")]
    InvalidCaPem(&'static str),
    #[error("invalid DoH template URL (must be https://): {0}")]
    InvalidDohTemplate(String),
    #[error("unsupported or insecure 802.1X EAP method '{0}' (allowed: EAP-TLS, PEAP)")]
    InsecureEap(String),
    #[error("EAP-TLS requires use_chaps_system_cert=true")]
    EapTlsRequiresChaps,
    #[error("invalid Wi-Fi 802.1X field: {0}")]
    InvalidWifi(&'static str),
    #[error("invalid tunnel configuration: {0}")]
    InvalidTunnel(&'static str),
}

enum ParsedCidr {
    V4(String),
    V6(String),
}

fn v4_range(net: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
    let start = u32::from(net) & mask;
    let end = start | !mask;
    (start, end)
}

fn v6_range(net: Ipv6Addr, prefix: u8) -> (u128, u128) {
    let mask = u128::MAX.checked_shl(u32::from(128 - prefix)).unwrap_or(0);
    let start = u128::from(net) & mask;
    let end = start | !mask;
    (start, end)
}

fn ranges_overlap<T: Ord>(a: (T, T), b: (T, T)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
}

fn validate_cidr(raw: &str) -> Result<ParsedCidr, NetworkPolicyError> {
    if raw.is_empty()
        || !raw.is_ascii()
        || raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == ';')
    {
        return Err(NetworkPolicyError::InvalidCidr(raw.to_string()));
    }
    let Some((ip_str, prefix_str)) = raw.split_once('/') else {
        return Err(NetworkPolicyError::InvalidCidr(raw.to_string()));
    };
    let prefix = prefix_str
        .parse::<u8>()
        .map_err(|_| NetworkPolicyError::InvalidCidr(raw.to_string()))?;

    if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
        if prefix > 32 {
            return Err(NetworkPolicyError::InvalidCidr(raw.to_string()));
        }
        if prefix < 8 {
            return Err(NetworkPolicyError::ForbiddenCidr(raw.to_string()));
        }
        let candidate = v4_range(v4, prefix);
        let forbidden_v4: [(Ipv4Addr, u8); 5] = [
            (Ipv4Addr::new(0, 0, 0, 0), 8),
            (Ipv4Addr::new(127, 0, 0, 0), 8),
            (Ipv4Addr::new(169, 254, 0, 0), 16),
            (Ipv4Addr::new(224, 0, 0, 0), 4),
            (Ipv4Addr::new(240, 0, 0, 0), 4),
        ];
        if forbidden_v4
            .into_iter()
            .any(|(base, pfx)| ranges_overlap(candidate, v4_range(base, pfx)))
        {
            return Err(NetworkPolicyError::ForbiddenCidr(raw.to_string()));
        }
        let net = Ipv4Addr::from(candidate.0);
        return Ok(ParsedCidr::V4(format!("{net}/{prefix}")));
    }

    if let Ok(v6) = ip_str.parse::<Ipv6Addr>() {
        if prefix > 128 {
            return Err(NetworkPolicyError::InvalidCidr(raw.to_string()));
        }
        if prefix < 16 {
            return Err(NetworkPolicyError::ForbiddenCidr(raw.to_string()));
        }
        let candidate = v6_range(v6, prefix);
        let forbidden_v6: [(Ipv6Addr, u8); 9] = [
            (Ipv6Addr::UNSPECIFIED, 128),
            (Ipv6Addr::UNSPECIFIED, 96),
            (Ipv6Addr::LOCALHOST, 128),
            (Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96),
            (Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96),
            (Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64),
            (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
            (Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0), 10),
            (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
        ];
        if forbidden_v6
            .into_iter()
            .any(|(base, pfx)| ranges_overlap(candidate, v6_range(base, pfx)))
        {
            return Err(NetworkPolicyError::ForbiddenCidr(raw.to_string()));
        }
        let net = Ipv6Addr::from(candidate.0);
        return Ok(ParsedCidr::V6(format!("{net}/{prefix}")));
    }

    Err(NetworkPolicyError::InvalidCidr(raw.to_string()))
}

/// Compiles a standalone LF-only `nftables` drop-in defining `@enterprise_allowed_endpoints_v4`
/// and `@enterprise_allowed_endpoints_v6` strictly for host output ports `{ 443, 636, 6514 }`.
///
/// Uses a separate table (`inet titaniumos_ent_endpoints`) so guest `crosvm`/`vmtap*`
/// RFC1918 isolation inside `table inet titaniumos_fw` is never modified or punctured.
pub fn compile_enterprise_nftables_set(cidrs: &[String]) -> Result<String, NetworkPolicyError> {
    if cidrs.len() > 256 {
        return Err(NetworkPolicyError::InvalidCidr(
            "allowed_enterprise_cidrs exceeds maximum 256 entries".into(),
        ));
    }
    let mut v4_set = BTreeSet::new();
    let mut v6_set = BTreeSet::new();
    for raw in cidrs {
        match validate_cidr(raw)? {
            ParsedCidr::V4(c) => {
                v4_set.insert(c);
            }
            ParsedCidr::V6(c) => {
                v6_set.insert(c);
            }
        }
    }

    let mut out = String::from(
        "#!/usr/sbin/nft -f\n\
         # Managed by titanium-entd (host-only enterprise endpoint sets; guest isolation untouched)\n\
         table inet titaniumos_ent_endpoints\n\
         flush table inet titaniumos_ent_endpoints\n\
         table inet titaniumos_ent_endpoints {\n",
    );
    out.push_str("  set enterprise_allowed_endpoints_v4 {\n");
    out.push_str("    type ipv4_addr\n");
    out.push_str("    flags interval\n");
    out.push_str("    auto-merge\n");
    if !v4_set.is_empty() {
        let joined: Vec<&str> = v4_set.iter().map(String::as_str).collect();
        out.push_str(&format!("    elements = {{ {} }}\n", joined.join(", ")));
    }
    out.push_str("  }\n\n");

    out.push_str("  set enterprise_allowed_endpoints_v6 {\n");
    out.push_str("    type ipv6_addr\n");
    out.push_str("    flags interval\n");
    out.push_str("    auto-merge\n");
    if !v6_set.is_empty() {
        let joined: Vec<&str> = v6_set.iter().map(String::as_str).collect();
        out.push_str(&format!("    elements = {{ {} }}\n", joined.join(", ")));
    }
    out.push_str("  }\n\n");

    out.push_str(
        "  chain output {\n\
         \x20   type filter hook output priority 10; policy accept;\n\
         \x20   ip daddr @enterprise_allowed_endpoints_v4 tcp dport { 443, 636, 6514 } counter accept\n\
         \x20   ip6 daddr @enterprise_allowed_endpoints_v6 tcp dport { 443, 636, 6514 } counter accept\n\
         \x20 }\n\
         }\n",
    );
    Ok(out)
}

/// Validates and compiles a `NetworkOncPolicy` into a deterministic ChromiumOS ONC JSON object.
pub fn validate_and_compile_onc(onc: &NetworkOncPolicy) -> Result<Value, NetworkPolicyError> {
    let mut certificates = Vec::new();
    let mut ca_guid: Option<String> = None;

    if let Some(ref b64) = onc.org_ca_pem_b64 {
        let raw = BASE64
            .decode(b64)
            .map_err(|_| NetworkPolicyError::InvalidCaPem("invalid base64"))?;
        let pem = std::str::from_utf8(&raw)
            .map_err(|_| NetworkPolicyError::InvalidCaPem("not UTF-8 PEM"))?;
        if pem.contains("PRIVATE KEY") {
            return Err(NetworkPolicyError::InvalidCaPem(
                "private key material rejected",
            ));
        }
        if !pem.contains("-----BEGIN CERTIFICATE-----")
            || !pem.contains("-----END CERTIFICATE-----")
        {
            return Err(NetworkPolicyError::InvalidCaPem(
                "missing X.509 CERTIFICATE PEM boundaries",
            ));
        }
        if parse_pem_cert_der(pem).is_err() {
            return Err(NetworkPolicyError::InvalidCaPem(
                "malformed X.509 CERTIFICATE PEM content",
            ));
        }
        let guid = "titaniumos-org-ca".to_string();
        certificates.push(json!({
            "GUID": guid,
            "Type": "Authority",
            "X509": pem,
            "TrustBits": ["Web"]
        }));
        ca_guid = Some(guid);
    }

    if let Some(ref doh) = onc.doh_templates {
        if !doh.starts_with("https://") || doh.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(NetworkPolicyError::InvalidDohTemplate(doh.clone()));
        }
    }

    let mut network_configs = Vec::new();
    if let Some(ref wifi) = onc.wifi_8021x {
        if wifi.ssid.is_empty() || wifi.ssid.len() > 32 || wifi.ssid.chars().any(|c| c.is_control())
        {
            return Err(NetworkPolicyError::InvalidWifi("invalid SSID"));
        }
        if wifi.server_ca_sha256.len() != 64
            || !wifi
                .server_ca_sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(NetworkPolicyError::InvalidWifi(
                "server_ca_sha256 must be 64 lowercase hex chars",
            ));
        }
        let eap_upper = wifi.eap.to_ascii_uppercase();
        if eap_upper != "EAP-TLS" && eap_upper != "PEAP" {
            return Err(NetworkPolicyError::InsecureEap(wifi.eap.clone()));
        }
        if eap_upper == "EAP-TLS" && !wifi.use_chaps_system_cert {
            return Err(NetworkPolicyError::EapTlsRequiresChaps);
        }

        let mut eap_obj = json!({
            "Outer": eap_upper,
            "UseSystemCAs": false,
            "ServerCAPEMs": [],
            "TitaniumServerCASha256": wifi.server_ca_sha256,
        });
        if let Some(ref guid) = ca_guid {
            eap_obj["ServerCARefs"] = json!([guid]);
        }
        if wifi.use_chaps_system_cert {
            eap_obj["ClientCertType"] = json!("Pattern");
        }
        network_configs.push(json!({
            "GUID": format!("titaniumos-wifi-{}", wifi.ssid),
            "Name": wifi.ssid,
            "Type": "WiFi",
            "WiFi": {
                "AutoConnect": true,
                "SSID": wifi.ssid,
                "Security": "WPA-EAP",
                "EAP": eap_obj,
            }
        }));
    }

    let mut tunnel_cfg: Option<Value> = None;
    match onc.tunnel.mode {
        TunnelMode::None => {
            if onc.tunnel.warp_org.is_some() || onc.tunnel.wireguard_endpoint.is_some() {
                return Err(NetworkPolicyError::InvalidTunnel(
                    "tunnel.mode=none must not set warp_org or wireguard_endpoint",
                ));
            }
        }
        TunnelMode::Warp => {
            let Some(ref org) = onc.tunnel.warp_org else {
                return Err(NetworkPolicyError::InvalidTunnel(
                    "tunnel.mode=warp requires warp_org",
                ));
            };
            if org.is_empty()
                || !org.is_ascii()
                || org.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(NetworkPolicyError::InvalidTunnel("invalid warp_org"));
            }
            tunnel_cfg = Some(json!({ "Mode": "warp", "WarpOrg": org }));
        }
        TunnelMode::Wireguard => {
            let Some(ref ep) = onc.tunnel.wireguard_endpoint else {
                return Err(NetworkPolicyError::InvalidTunnel(
                    "tunnel.mode=wireguard requires wireguard_endpoint",
                ));
            };
            if !ep.is_ascii() || ep.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(NetworkPolicyError::InvalidTunnel(
                    "invalid wireguard_endpoint characters",
                ));
            }
            let Some((h, p)) = ep.rsplit_once(':') else {
                return Err(NetworkPolicyError::InvalidTunnel(
                    "wireguard_endpoint must be host:port",
                ));
            };
            if h.is_empty() || p.parse::<u16>().ok().filter(|v| *v > 0).is_none() {
                return Err(NetworkPolicyError::InvalidTunnel(
                    "invalid wireguard_endpoint host or port",
                ));
            }
            tunnel_cfg = Some(json!({ "Mode": "wireguard", "Endpoint": ep }));
        }
        TunnelMode::Ikev2 => {
            if onc.tunnel.warp_org.is_some() || onc.tunnel.wireguard_endpoint.is_some() {
                return Err(NetworkPolicyError::InvalidTunnel(
                    "tunnel.mode=ikev2 must not set warp_org or wireguard_endpoint",
                ));
            }
            tunnel_cfg = Some(json!({ "Mode": "ikev2" }));
        }
    }

    let doh_mode_str = match onc.doh_mode {
        DohMode::Secure => "secure",
        DohMode::Automatic => "automatic",
    };

    let mut global_cfg = json!({
        "DisableNetworkTypes": [],
        "TitaniumDohMode": doh_mode_str,
        "TitaniumDohTemplates": onc.doh_templates,
    });
    if let Some(tc) = tunnel_cfg {
        global_cfg["TitaniumTunnel"] = tc;
    }

    Ok(json!({
        "Type": "UnencryptedConfiguration",
        "Certificates": certificates,
        "NetworkConfigurations": network_configs,
        "GlobalNetworkConfiguration": global_cfg,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{TunnelPolicy, Wifi8021xPolicy};

    #[test]
    fn compiles_safe_nftables_enterprise_sets_and_rejects_broad_or_local_cidrs() {
        let nft = compile_enterprise_nftables_set(&[
            "10.20.0.10/32".into(),
            "10.20.0.10/32".into(), // dedup
            "192.168.10.5/32".into(),
            "fd00:1234::10/128".into(),
        ])
        .unwrap();
        assert!(!nft.contains('\r'));
        assert!(nft.contains("table inet titaniumos_ent_endpoints"));
        assert!(!nft.contains("table inet titaniumos_fw"));
        assert!(!nft.contains("vmtap"));
        assert_eq!(nft.matches("10.20.0.10/32").count(), 1);
        assert!(nft.contains("192.168.10.0/32") || nft.contains("192.168.10.5/32"));
        assert!(nft.contains("tcp dport { 443, 636, 6514 }"));

        for bad in [
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/7",
            "127.0.0.1/32",
            "169.0.0.0/8",
            "169.254.1.1/32",
            "224.0.0.1/32",
            "::1/128",
            "::ffff:10.0.0.1/128",
            "fe80::1/128",
            "fe80::/16",
            "10.0.0.1/33",
            "10.0.0.1; drop table inet titaniumos_fw",
        ] {
            assert!(
                compile_enterprise_nftables_set(&[bad.into()]).is_err(),
                "expected reject for CIDR {bad:?}"
            );
        }
    }

    #[test]
    fn onc_compiler_validates_ca_eap_doh_and_tunnel() {
        let ca_pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let valid = NetworkOncPolicy {
            org_ca_pem_b64: Some(BASE64.encode(ca_pem)),
            doh_mode: DohMode::Secure,
            doh_templates: Some("https://dns.quad9.net/dns-query".into()),
            wifi_8021x: Some(Wifi8021xPolicy {
                ssid: "Corp-Enterprise".into(),
                eap: "EAP-TLS".into(),
                use_chaps_system_cert: true,
                server_ca_sha256: "a".repeat(64),
            }),
            tunnel: TunnelPolicy {
                mode: TunnelMode::None,
                warp_org: None,
                wireguard_endpoint: None,
            },
            allowed_enterprise_cidrs: vec!["10.20.0.10/32".into()],
        };
        let compiled = validate_and_compile_onc(&valid).unwrap();
        assert_eq!(compiled["Certificates"].as_array().unwrap().len(), 1);
        assert_eq!(
            compiled["NetworkConfigurations"][0]["WiFi"]["Security"],
            "WPA-EAP"
        );

        // Rejects private key masquerading as CA cert
        let mut priv_ca = valid.clone();
        priv_ca.org_ca_pem_b64 = Some(BASE64.encode("-----BEGIN PRIVATE KEY-----\nxxx"));
        assert!(validate_and_compile_onc(&priv_ca).is_err());

        // Rejects insecure EAP method
        let mut bad_eap = valid.clone();
        bad_eap.wifi_8021x.as_mut().unwrap().eap = "EAP-MD5".into();
        assert!(validate_and_compile_onc(&bad_eap).is_err());

        // Rejects EAP-TLS without chapsd system cert
        let mut no_chaps = valid.clone();
        no_chaps.wifi_8021x.as_mut().unwrap().use_chaps_system_cert = false;
        assert!(validate_and_compile_onc(&no_chaps).is_err());

        // Rejects plaintext DoH URL
        let mut http_doh = valid.clone();
        http_doh.doh_templates = Some("http://dns.evil/dns-query".into());
        assert!(validate_and_compile_onc(&http_doh).is_err());

        // Rejects stray tunnel endpoint when mode=none
        let mut stray_tunnel = valid;
        stray_tunnel.tunnel.warp_org = Some("corp".into());
        assert!(validate_and_compile_onc(&stray_tunnel).is_err());
    }
}
