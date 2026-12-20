//! Static `Tier A` HTTPS fetcher using pure-Rust `rustls` with TLS 1.3 and
//! pinned organization CA SHA-256 fingerprint verification.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, RootCertStore,
    SignatureScheme, StreamOwned,
};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use thiserror::Error;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024; // 4 MiB hard cap

#[derive(Debug, Error)]
pub enum FetchError {
    #[error("invalid URL (only https:// is permitted): {0}")]
    InvalidUrl(String),
    #[error("invalid pinned CA SHA-256 fingerprint (expected 64 hex chars)")]
    InvalidCaPin,
    #[error("invalid TLS server name: {0}")]
    InvalidServerName(String),
    #[error("TLS configuration error: {0}")]
    TlsConfig(#[from] RustlsError),
    #[error("TCP/TLS I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed HTTP response")]
    MalformedHttp,
    #[error("HTTP status {0} is not 200 OK")]
    HttpStatus(u16),
    #[error("HTTP response exceeded maximum allowed size ({0} bytes)")]
    ResponseTooLarge(usize),
}

/// Parsed HTTPS URL components (no redirects, no plaintext HTTP, no credentials).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsUrl {
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl HttpsUrl {
    pub fn parse(raw: &str) -> Result<Self, FetchError> {
        let rest = raw
            .strip_prefix("https://")
            .ok_or_else(|| FetchError::InvalidUrl(raw.to_string()))?;

        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].to_string()),
            None => (rest, "/".to_string()),
        };

        if authority.is_empty() || authority.contains('@') {
            return Err(FetchError::InvalidUrl(raw.to_string()));
        }
        if path_and_query.chars().any(|c| c.is_control() || c == ' ') {
            return Err(FetchError::InvalidUrl(raw.to_string()));
        }

        let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
            let (v6, tail) = after_bracket
                .split_once(']')
                .ok_or_else(|| FetchError::InvalidUrl(raw.to_string()))?;
            let port = if tail.is_empty() {
                443
            } else {
                tail.strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .filter(|&p| p > 0)
                    .ok_or_else(|| FetchError::InvalidUrl(raw.to_string()))?
            };
            (v6.to_string(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            let port = p
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| FetchError::InvalidUrl(raw.to_string()))?;
            (h.to_string(), port)
        } else {
            (authority.to_string(), 443)
        };

        if host.is_empty() {
            return Err(FetchError::InvalidUrl(raw.to_string()));
        }

        Ok(Self {
            host,
            port,
            path_and_query,
        })
    }
}

/// Parses a 64-character hex SHA-256 fingerprint into 32 raw bytes.
pub fn parse_sha256_pin(hex_pin: &str) -> Result<[u8; 32], FetchError> {
    let raw = hex::decode(hex_pin.trim()).map_err(|_| FetchError::InvalidCaPin)?;
    raw.try_into().map_err(|_| FetchError::InvalidCaPin)
}

/// Computes lowercase hex SHA-256 digest of DER-encoded certificate bytes.
#[must_use]
pub fn cert_sha256(der: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(der);
    hasher.finalize().into()
}

/// Verifier that chains through `webpki` against the explicitly provided org CA
/// AND enforces a constant-time SHA-256 fingerprint pin on the org CA DER bytes.
#[derive(Debug)]
struct PinnedCaVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    expected_ca_sha256: [u8; 32],
    pinned_ca_der: Vec<u8>,
}

/// Returns the `rustls` `ring` crypto provider.
///
/// Wave 2a keeps `ring` to avoid pulling `cmake`/`nasm` (`aws-lc-rs`) into Windows MSVC
/// offline builds; post-quantum authenticity is enforced independently via hybrid
/// `Ed25519 + FIPS 204 ML-DSA-87` envelopes (`ADR-ENT-003`).
#[allow(deprecated)]
fn tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl PinnedCaVerifier {
    fn new(
        ca_cert_der: CertificateDer<'static>,
        expected_ca_sha256: [u8; 32],
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Self, FetchError> {
        let actual = cert_sha256(ca_cert_der.as_ref());
        if actual.ct_eq(&expected_ca_sha256).unwrap_u8() != 1 {
            return Err(FetchError::TlsConfig(RustlsError::General(
                "pinned org CA certificate SHA-256 mismatch".to_string(),
            )));
        }

        let pinned_ca_der = ca_cert_der.as_ref().to_vec();
        let mut roots = RootCertStore::empty();
        roots.add(ca_cert_der)?;
        let inner =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| RustlsError::General(e.to_string()))?;

        Ok(Self {
            inner,
            expected_ca_sha256,
            pinned_ca_der,
        })
    }
}

impl ServerCertVerifier for PinnedCaVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        // Re-verify pinned CA digest in constant time on every handshake.
        let ca_digest = cert_sha256(&self.pinned_ca_der);
        if ca_digest.ct_eq(&self.expected_ca_sha256).unwrap_u8() != 1 {
            return Err(RustlsError::General(
                "pinned org CA SHA-256 integrity failure".to_string(),
            ));
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Builds a TLS 1.3-only `rustls::ClientConfig` pinned to the organization CA certificate
/// and its expected SHA-256 fingerprint.
pub fn build_tls13_pinned_config(
    org_ca_der: CertificateDer<'static>,
    expected_ca_sha256_hex: &str,
) -> Result<Arc<ClientConfig>, FetchError> {
    let expected = parse_sha256_pin(expected_ca_sha256_hex)?;
    let provider = tls_crypto_provider();
    let verifier = Arc::new(PinnedCaVerifier::new(
        org_ca_der,
        expected,
        Arc::clone(&provider),
    )?);
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Performs a bounded HTTP/1.1 `GET` over TLS 1.3 using the pinned org CA config.
pub fn fetch_https_get(url: &str, tls_config: Arc<ClientConfig>) -> Result<Vec<u8>, FetchError> {
    let parsed = HttpsUrl::parse(url)?;
    let server_name = ServerName::try_from(parsed.host.clone())
        .map_err(|_| FetchError::InvalidServerName(parsed.host.clone()))?;

    let addr = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "address resolution failed")
        })?;

    let tcp = TcpStream::connect_timeout(&addr, DEFAULT_TIMEOUT)?;
    tcp.set_read_timeout(Some(DEFAULT_TIMEOUT))?;
    tcp.set_write_timeout(Some(DEFAULT_TIMEOUT))?;

    let conn = ClientConnection::new(tls_config, server_name)?;
    let mut stream = StreamOwned::new(conn, tcp);

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: titanium-entd/0.1\r\n\r\n",
        parsed.path_and_query, parsed.host
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > MAX_RESPONSE_BYTES {
                    return Err(FetchError::ResponseTooLarge(MAX_RESPONSE_BYTES));
                }
                raw.extend_from_slice(&buf[..n]);
            }
            // Peer closed TLS stream without close_notify after HTTP body completion.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(FetchError::Io(e)),
        }
    }

    parse_http_ok_body(&raw)
}

/// Parses an HTTP/1.1 response and returns the body strictly when status is `200`.
pub fn parse_http_ok_body(raw: &[u8]) -> Result<Vec<u8>, FetchError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(FetchError::MalformedHttp)?;
    let headers = std::str::from_utf8(&raw[..header_end]).map_err(|_| FetchError::MalformedHttp)?;
    let status_line = headers.lines().next().ok_or(FetchError::MalformedHttp)?;
    let code = status_line
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(FetchError::MalformedHttp)?;
    if code != 200 {
        return Err(FetchError::HttpStatus(code));
    }

    Ok(raw[header_end + 4..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};
    use rustls::pki_types::PrivateKeyDer;
    use rustls::ServerConfig;
    use std::net::TcpListener;
    use std::thread;

    fn make_test_ca_and_leaf() -> (
        CertificateDer<'static>,
        String,
        CertificateDer<'static>,
        PrivateKeyDer<'static>,
    ) {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = ca_cert.der().clone();
        let ca_pin = hex::encode(cert_sha256(ca_der.as_ref()));

        let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        leaf_params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
        let leaf_der = leaf_cert.der().clone();
        let leaf_priv = PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap();

        (ca_der, ca_pin, leaf_der, leaf_priv)
    }

    #[test]
    fn url_parser_enforces_https_only() {
        assert!(
            HttpsUrl::parse("http://fleet.corp.internal/policies/default.signed.json").is_err()
        );
        assert!(HttpsUrl::parse("https://user:pass@fleet.corp.internal/p").is_err());
        assert!(HttpsUrl::parse("https://fleet.corp.internal/p with space").is_err());

        let parsed =
            HttpsUrl::parse("https://fleet.corp.internal:8443/policies/default.signed.json")
                .unwrap();
        assert_eq!(parsed.host, "fleet.corp.internal");
        assert_eq!(parsed.port, 8443);
        assert_eq!(parsed.path_and_query, "/policies/default.signed.json");
    }

    #[test]
    fn rejects_mismatched_ca_pin() {
        let (ca_der, _, _, _) = make_test_ca_and_leaf();
        let wrong_pin = "00".repeat(32);
        assert!(build_tls13_pinned_config(ca_der, &wrong_pin).is_err());
    }

    #[test]
    fn loopback_tls13_pinned_fetch_succeeds_and_rejects_wrong_ca() {
        let (ca_der, ca_pin, leaf_der, leaf_key) = make_test_ca_and_leaf();
        let (other_ca_der, other_ca_pin, _, _) = make_test_ca_and_leaf();

        let server_provider = tls_crypto_provider();
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(server_provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf_der], leaf_key)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let handle = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((tcp, _)) = listener.accept() {
                    let conn = rustls::ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                    let mut tls = StreamOwned::new(conn, tcp);
                    let mut req_buf = [0u8; 1024];
                    if tls.read(&mut req_buf).is_ok() {
                        let body = b"{\"ok\":true}";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = tls.write_all(resp.as_bytes());
                        let _ = tls.write_all(body);
                        let _ = tls.flush();
                    }
                }
            }
        });

        let url = format!("https://127.0.0.1:{port}/policies/default.signed.json");

        // Matching pinned CA succeeds over TLS 1.3.
        let good_cfg = build_tls13_pinned_config(ca_der, &ca_pin).unwrap();
        let body = fetch_https_get(&url, good_cfg).expect("pinned TLS 1.3 fetch must succeed");
        assert_eq!(body, b"{\"ok\":true}");

        // Wrong pinned CA fails handshake verification.
        let bad_cfg = build_tls13_pinned_config(other_ca_der, &other_ca_pin).unwrap();
        assert!(fetch_https_get(&url, bad_cfg).is_err());

        handle.join().unwrap();
    }

    #[test]
    fn http_parser_rejects_non_200_and_malformed() {
        assert!(parse_http_ok_body(b"HTTP/1.1 404 Not Found\r\n\r\nnope").is_err());
        assert!(
            parse_http_ok_body(b"HTTP/1.1 302 Found\r\nLocation: https://evil\r\n\r\n").is_err()
        );
        assert!(parse_http_ok_body(b"garbage").is_err());
        assert_eq!(
            parse_http_ok_body(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}")
                .unwrap(),
            b"{}"
        );
    }
}
