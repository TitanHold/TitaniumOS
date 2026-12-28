//! `RFC 5425` Syslog-over-TLS 1.3 shipper for `RFC 5424` formatted audit records.
//!
//! Uses octet-counted framing (`<byte-len> <rfc5424-line>`) over pinned org CA TLS 1.3,
//! never falling back to plaintext UDP/514, TCP/514, or TLS 1.2.

use crate::fetcher::{connect_any_addr, FetchError};
use crate::telemetry::MAX_SYSLOG_LINE_BYTES;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use std::io::Write;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;

const SYSLOG_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum SyslogTlsError {
    #[error("invalid syslog host:port '{0}'")]
    InvalidEndpoint(String),
    #[error("invalid TLS server name: {0}")]
    InvalidServerName(String),
    #[error("RFC 5424 line contains CR/LF/NUL or exceeds {MAX_SYSLOG_LINE_BYTES} bytes")]
    InvalidMessage,
    #[error("TLS/TCP transport error: {0}")]
    Transport(#[from] FetchError),
    #[error("TLS configuration error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("I/O error writing syslog frame: {0}")]
    Io(#[from] std::io::Error),
}

/// Parses `host:port` or `[ipv6]:port` strictly (rejects plaintext/extra colons/port 0).
pub fn parse_syslog_endpoint(raw: &str) -> Result<(String, u16), SyslogTlsError> {
    if raw.is_empty()
        || raw.len() > 260
        || !raw.is_ascii()
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(SyslogTlsError::InvalidEndpoint(raw.to_string()));
    }
    let (host, port_str) = if let Some(after_bracket) = raw.strip_prefix('[') {
        let Some((v6, tail)) = after_bracket.split_once(']') else {
            return Err(SyslogTlsError::InvalidEndpoint(raw.to_string()));
        };
        let Some(p) = tail.strip_prefix(':') else {
            return Err(SyslogTlsError::InvalidEndpoint(raw.to_string()));
        };
        if v6.parse::<Ipv6Addr>().is_err() {
            return Err(SyslogTlsError::InvalidEndpoint(raw.to_string()));
        }
        (v6.to_string(), p)
    } else {
        let Some((h, p)) = raw.rsplit_once(':') else {
            return Err(SyslogTlsError::InvalidEndpoint(raw.to_string()));
        };
        if h.is_empty() || h.contains(':') {
            return Err(SyslogTlsError::InvalidEndpoint(raw.to_string()));
        }
        (h.to_string(), p)
    };
    let port = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| SyslogTlsError::InvalidEndpoint(raw.to_string()))?;
    Ok((host, port))
}

/// Sends a single `RFC 5424` line using `RFC 5425` octet-counted framing over TLS 1.3.
pub fn send_rfc5424_over_tls(
    host_port: &str,
    tls_config: Arc<ClientConfig>,
    rfc5424_line: &str,
) -> Result<(), SyslogTlsError> {
    if rfc5424_line.is_empty()
        || rfc5424_line.len() > MAX_SYSLOG_LINE_BYTES
        || rfc5424_line
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b == 0)
    {
        return Err(SyslogTlsError::InvalidMessage);
    }

    let (host, port) = parse_syslog_endpoint(host_port)?;
    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| SyslogTlsError::InvalidServerName(host.clone()))?;

    let deadline = Instant::now() + SYSLOG_TIMEOUT;
    let tcp = connect_any_addr(&host, port, deadline)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    tcp.set_read_timeout(Some(remaining.max(Duration::from_millis(100))))?;
    tcp.set_write_timeout(Some(remaining.max(Duration::from_millis(100))))?;

    let conn = ClientConnection::new(tls_config, server_name)?;
    let mut stream = StreamOwned::new(conn, tcp);

    let frame = format!("{} {rfc5424_line}", rfc5424_line.len());
    stream.write_all(frame.as_bytes())?;
    stream.flush()?;
    stream.conn.send_close_notify();
    let _ = stream.flush();
    // Best-effort read until peer closes so TLS 1.3 record delivery finishes cleanly
    // before TCP socket teardown.
    let _ = stream.sock.shutdown(std::net::Shutdown::Write);
    let _ = stream
        .sock
        .set_read_timeout(Some(Duration::from_millis(250)));
    let mut drain = [0u8; 64];
    let _ = std::io::Read::read(&mut stream, &mut drain);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetcher::{build_tls13_pinned_config, cert_sha256};
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
    use rustls::pki_types::PrivateKeyDer;
    use rustls::ServerConfig;
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn endpoint_parser_handles_hostname_ipv4_ipv6_and_rejects_bad() {
        assert_eq!(
            parse_syslog_endpoint("log.nas.corp.internal:6514").unwrap(),
            ("log.nas.corp.internal".into(), 6514)
        );
        assert_eq!(
            parse_syslog_endpoint("[::1]:6514").unwrap(),
            ("::1".into(), 6514)
        );
        for bad in [
            "",
            "log.local",
            "log.local:0",
            "a:b:6514",
            "log.local:6514\n",
        ] {
            assert!(
                parse_syslog_endpoint(bad).is_err(),
                "expected reject for {bad:?}"
            );
        }
    }

    #[test]
    fn sends_octet_counted_frame_over_tls13_and_rejects_wrong_ca() {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_der = ca_issuer.der().clone();
        let ca_pin = hex::encode(cert_sha256(ca_der.as_ref()));

        let mut other_params = CertificateParams::default();
        other_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let other_key = KeyPair::generate().unwrap();
        let other_issuer = CertifiedIssuer::self_signed(other_params, other_key).unwrap();
        let other_der = other_issuer.der().clone();
        let other_pin = hex::encode(cert_sha256(other_der.as_ref()));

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

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let mut received = String::new();
            for _ in 0..2 {
                if let Ok((tcp, _)) = listener.accept() {
                    let conn = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                    let mut tls = StreamOwned::new(conn, tcp);
                    let mut buf = [0u8; 4096];
                    loop {
                        match tls.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => received.push_str(&String::from_utf8_lossy(&buf[..n])),
                            Err(_) => break,
                        }
                    }
                }
            }
            received
        });

        let msg = "<134>1 2026-12-20T12:00:00Z wks-001 titanium-entd 1 HEALTH [titanium@59999 dev=\"d-1\"] ok";
        let good_cfg = build_tls13_pinned_config(ca_der, &ca_pin).unwrap();
        let bad_cfg = build_tls13_pinned_config(other_der, &other_pin).unwrap();
        send_rfc5424_over_tls(&format!("127.0.0.1:{port}"), good_cfg, msg)
            .expect("pinned TLS 1.3 syslog send must succeed");
        assert!(send_rfc5424_over_tls(&format!("127.0.0.1:{port}"), bad_cfg, msg).is_err());

        let got = handle.join().unwrap();
        assert_eq!(got, format!("{} {msg}", msg.len()));
    }
}
