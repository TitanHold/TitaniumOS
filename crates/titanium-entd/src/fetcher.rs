//! Static `Tier A` HTTPS fetcher using pure-Rust `rustls` with TLS 1.3 and
//! pinned organization CA SHA-256 fingerprint verification.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, GetRandomFailed, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, NamedGroup,
    PeerMisbehaved, ProtocolVersion, RootCertStore, SignatureScheme, StreamOwned,
};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TOTAL_FETCH_DURATION: Duration = Duration::from_secs(30);
const MAX_URL_BYTES: usize = 2048;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADER_COUNT: usize = 128;
pub(crate) const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024; // 4 MiB hard cap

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
    #[error("unsupported transfer-encoding (chunked/encoded bodies are rejected in Tier A static fetch)")]
    UnsupportedTransferEncoding,
    #[error("HTTP content-length mismatch: header={expected}, actual={actual}")]
    ContentLengthMismatch { expected: usize, actual: usize },
    #[error("HTTP status {0} is not 200 OK")]
    HttpStatus(u16),
    #[error("HTTP response exceeded maximum allowed size ({0} bytes)")]
    ResponseTooLarge(usize),
    #[error("invalid PEM certificate: {0}")]
    InvalidPem(&'static str),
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
        if raw.len() > MAX_URL_BYTES || !raw.is_ascii() || raw.contains('\\') {
            return Err(FetchError::InvalidUrl(raw.to_string()));
        }

        let rest = raw
            .strip_prefix("https://")
            .ok_or_else(|| FetchError::InvalidUrl(raw.to_string()))?;

        if rest
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '#')
        {
            return Err(FetchError::InvalidUrl(raw.to_string()));
        }

        let (authority, path_and_query) = match rest.find(['/', '?']) {
            Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], rest[idx..].to_string()),
            Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
            None => (rest, "/".to_string()),
        };

        if authority.is_empty() || authority.contains('@') || authority.contains('?') {
            return Err(FetchError::InvalidUrl(raw.to_string()));
        }

        let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
            let (v6, tail) = after_bracket
                .split_once(']')
                .ok_or_else(|| FetchError::InvalidUrl(raw.to_string()))?;
            if v6.is_empty() || v6.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(FetchError::InvalidUrl(raw.to_string()));
            }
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
            if h.contains(':') {
                return Err(FetchError::InvalidUrl(raw.to_string()));
            }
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

    /// Formats the RFC 9110 `Host` header value, bracketing IPv6 literals and
    /// appending `:port` when `port != 443`.
    #[must_use]
    pub fn host_header(&self) -> String {
        let host_part = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host_part
        } else {
            format!("{host_part}:{}", self.port)
        }
    }
}

/// Parses a 64-character hex SHA-256 fingerprint into 32 raw bytes.
pub fn parse_sha256_pin(hex_pin: &str) -> Result<[u8; 32], FetchError> {
    let raw = hex::decode(hex_pin.trim()).map_err(|_| FetchError::InvalidCaPin)?;
    raw.try_into().map_err(|_| FetchError::InvalidCaPin)
}

/// Computes SHA-256 digest of DER-encoded certificate bytes.
#[must_use]
pub fn cert_sha256(der: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(der);
    hasher.finalize().into()
}

/// Verifier that chains through `webpki` against the explicitly provided org CA
/// AND enforces a constant-time SHA-256 fingerprint pin on the org CA DER bytes.
///
/// Unconditionally rejects TLS 1.2 signatures so downgrade attempts fail closed.
#[derive(Debug)]
struct PinnedCaVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    expected_ca_sha256: [u8; 32],
    pinned_ca_der: Vec<u8>,
}

const MLKEM768_EK_LEN: usize = ml_kem_768::EK_LEN;
const MLKEM768_CT_LEN: usize = ml_kem_768::CT_LEN;
const X25519_KEY_LEN: usize = 32;
const X25519_MLKEM768_CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_KEY_LEN;
const X25519_MLKEM768_SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_KEY_LEN;
const X25519_MLKEM768_SECRET_LEN: usize = 32 + X25519_KEY_LEN;

fn encode_hybrid_client_share(
    ek_bytes: &[u8; MLKEM768_EK_LEN],
    x25519_pk: &[u8],
) -> Result<Vec<u8>, RustlsError> {
    if x25519_pk.len() != X25519_KEY_LEN {
        return Err(PeerMisbehaved::InvalidKeyShare.into());
    }
    let mut out = Vec::with_capacity(X25519_MLKEM768_CLIENT_SHARE_LEN);
    out.extend_from_slice(ek_bytes);
    out.extend_from_slice(x25519_pk);
    Ok(out)
}

fn split_hybrid_client_share(
    client_share: &[u8],
) -> Result<([u8; MLKEM768_EK_LEN], &[u8]), RustlsError> {
    if client_share.len() != X25519_MLKEM768_CLIENT_SHARE_LEN {
        return Err(PeerMisbehaved::InvalidKeyShare.into());
    }
    let ek_arr: [u8; MLKEM768_EK_LEN] = client_share[..MLKEM768_EK_LEN]
        .try_into()
        .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
    Ok((ek_arr, &client_share[MLKEM768_EK_LEN..]))
}

fn encode_hybrid_server_share(
    ct_bytes: &[u8; MLKEM768_CT_LEN],
    x25519_pk: &[u8],
) -> Result<Vec<u8>, RustlsError> {
    if x25519_pk.len() != X25519_KEY_LEN {
        return Err(PeerMisbehaved::InvalidKeyShare.into());
    }
    let mut out = Vec::with_capacity(X25519_MLKEM768_SERVER_SHARE_LEN);
    out.extend_from_slice(ct_bytes);
    out.extend_from_slice(x25519_pk);
    Ok(out)
}

fn split_hybrid_server_share(
    server_share: &[u8],
) -> Result<([u8; MLKEM768_CT_LEN], &[u8]), RustlsError> {
    if server_share.len() != X25519_MLKEM768_SERVER_SHARE_LEN {
        return Err(PeerMisbehaved::InvalidKeyShare.into());
    }
    let ct_arr: [u8; MLKEM768_CT_LEN] = server_share[..MLKEM768_CT_LEN]
        .try_into()
        .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
    Ok((ct_arr, &server_share[MLKEM768_CT_LEN..]))
}

fn combine_hybrid_shared_secret(
    mlkem_ss: &[u8; 32],
    x25519_ss: &[u8],
) -> Result<SharedSecret, RustlsError> {
    if x25519_ss.len() != X25519_KEY_LEN {
        return Err(PeerMisbehaved::InvalidKeyShare.into());
    }
    let mut combined = Vec::with_capacity(X25519_MLKEM768_SECRET_LEN);
    combined.extend_from_slice(mlkem_ss);
    combined.extend_from_slice(x25519_ss);
    Ok(SharedSecret::from(combined))
}

/// Pure-Rust hybrid post-quantum key exchange (`X25519MLKEM768`, IANA `0x11ec`,
/// `draft-ietf-tls-ecdhe-mlkem`) combining FIPS 203 `ML-KEM-768` and `X25519`.
#[derive(Debug)]
struct X25519MlKem768Group;

static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768Group;

struct X25519MlKem768Active {
    dk: ml_kem_768::DecapsKey,
    x25519: Box<dyn ActiveKeyExchange>,
    pub_key: Vec<u8>,
}

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, RustlsError> {
        let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|_| GetRandomFailed)?;
        let x25519 = rustls::crypto::ring::kx_group::X25519.start()?;
        let ek_bytes = ek.into_bytes();
        let pub_key = encode_hybrid_client_share(&ek_bytes, x25519.pub_key())?;
        Ok(Box::new(X25519MlKem768Active {
            dk,
            x25519,
            pub_key,
        }))
    }

    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, RustlsError> {
        let (ek_bytes, x25519_peer_pub) = split_hybrid_client_share(peer_pub_key)?;
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_bytes)
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let (mlkem_ss, ct) = ek.try_encaps().map_err(|_| GetRandomFailed)?;
        let x25519_kx =
            rustls::crypto::ring::kx_group::X25519.start_and_complete(x25519_peer_pub)?;
        let pub_key = encode_hybrid_server_share(&ct.into_bytes(), &x25519_kx.pub_key)?;
        let mlkem_ss_bytes = Zeroizing::new(mlkem_ss.into_bytes());
        let secret =
            combine_hybrid_shared_secret(&mlkem_ss_bytes, x25519_kx.secret.secret_bytes())?;
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret,
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for X25519MlKem768Active {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, RustlsError> {
        let (ct_bytes, x25519_peer_pub) = split_hybrid_server_share(peer_pub_key)?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_bytes)
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let mlkem_ss = self
            .dk
            .try_decaps(&ct)
            .map_err(|_| PeerMisbehaved::InvalidKeyShare)?;
        let x25519_ss = self.x25519.complete(x25519_peer_pub)?;
        let mlkem_ss_bytes = Zeroizing::new(mlkem_ss.into_bytes());
        combine_hybrid_shared_secret(&mlkem_ss_bytes, x25519_ss.secret_bytes())
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        None
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// Returns the hardened pure-Rust `rustls` `CryptoProvider` configured for TLS 1.3 only,
/// prioritizing hybrid `X25519MLKEM768` (`0x11ec`) with `SECP384R1` (`P-384`) as the sole
/// classical fallback (`X25519` and `SECP256R1` are strictly excluded).
#[allow(deprecated)]
pub(crate) fn tls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![X25519MLKEM768, rustls::crypto::ring::kx_group::SECP384R1];
    provider
        .cipher_suites
        .retain(|cs| cs.version() == &rustls::version::TLS13);
    Arc::new(provider)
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
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        // Defense-in-depth: TLS 1.2 is unconditionally prohibited in titanium-entd.
        Err(RustlsError::General(
            "TLS 1.2 is rejected; TLS 1.3 is required".to_string(),
        ))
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

fn remaining_timeout(deadline: Instant) -> Result<Duration, FetchError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(FetchError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "HTTP fetch exceeded total deadline",
        )));
    }
    Ok(DEFAULT_TIMEOUT.min(deadline.duration_since(now)))
}

/// Connects to the first reachable socket address returned by DNS resolution so
/// dual-stack hosts (AAAA + A) and multi-VIP endpoints fail over cleanly within `deadline`.
pub(crate) fn connect_any_addr(
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<TcpStream, FetchError> {
    let addrs: Vec<_> = (host, port).to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(FetchError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "address resolution failed",
        )));
    }
    let mut last_err: Option<std::io::Error> = None;
    for (idx, addr) in addrs.iter().enumerate() {
        let remaining = remaining_timeout(deadline)?;
        // Cap per-address wait so a silently unreachable first address (e.g. IPv6 ::1
        // on an IPv4-only listener on Windows) leaves headroom for remaining candidates.
        let candidates_left = u32::try_from(addrs.len() - idx).unwrap_or(u32::MAX);
        let fair_share = remaining
            .checked_div(candidates_left)
            .unwrap_or(remaining)
            .max(Duration::from_millis(250))
            .min(remaining);
        match TcpStream::connect_timeout(addr, fair_share) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(FetchError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotConnected, "all addresses failed")
    })))
}

/// Decodes the first X.509 certificate block from PEM text into DER bytes.
///
/// Rejects private key material so callers can never confuse key and CA files.
pub fn parse_pem_cert_der(pem: &str) -> Result<CertificateDer<'static>, FetchError> {
    if pem.contains("PRIVATE KEY") {
        return Err(FetchError::InvalidPem("private key material rejected"));
    }
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem
        .find(BEGIN)
        .ok_or(FetchError::InvalidPem("missing BEGIN CERTIFICATE marker"))?;
    let rest = &pem[start + BEGIN.len()..];
    let end = rest
        .find(END)
        .ok_or(FetchError::InvalidPem("missing END CERTIFICATE marker"))?;
    let b64_compact: String = rest[..end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if b64_compact.is_empty() {
        return Err(FetchError::InvalidPem("empty certificate block"));
    }
    let der = BASE64
        .decode(&b64_compact)
        .map_err(|_| FetchError::InvalidPem("invalid base64 in PEM block"))?;
    Ok(CertificateDer::from(der))
}

/// Performs a bounded HTTP/1.1 `GET` over TLS 1.3 using the pinned org CA config.
pub fn fetch_https_get(url: &str, tls_config: Arc<ClientConfig>) -> Result<Vec<u8>, FetchError> {
    fetch_https_request("GET", url, tls_config, None, None)
}

/// Performs a bounded HTTP/1.1 `POST` with `application/json` body over pinned TLS 1.3.
pub fn fetch_https_post_json(
    url: &str,
    tls_config: Arc<ClientConfig>,
    json_body: &[u8],
) -> Result<Vec<u8>, FetchError> {
    fetch_https_request(
        "POST",
        url,
        tls_config,
        Some("application/json"),
        Some(json_body),
    )
}

/// Performs a bounded HTTP/1.1 `POST` with `application/x-www-form-urlencoded` body over pinned TLS 1.3.
pub fn fetch_https_post_form(
    url: &str,
    tls_config: Arc<ClientConfig>,
    form_body: &[u8],
) -> Result<Vec<u8>, FetchError> {
    fetch_https_request(
        "POST",
        url,
        tls_config,
        Some("application/x-www-form-urlencoded"),
        Some(form_body),
    )
}

fn fetch_https_request(
    method: &str,
    url: &str,
    tls_config: Arc<ClientConfig>,
    content_type: Option<&str>,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, FetchError> {
    let parsed = HttpsUrl::parse(url)?;
    let server_name = ServerName::try_from(parsed.host.clone())
        .map_err(|_| FetchError::InvalidServerName(parsed.host.clone()))?;

    let deadline = Instant::now() + MAX_TOTAL_FETCH_DURATION;
    let tcp = connect_any_addr(parsed.host.as_str(), parsed.port, deadline)?;
    let rw_timeout = remaining_timeout(deadline)?;
    tcp.set_read_timeout(Some(rw_timeout))?;
    tcp.set_write_timeout(Some(rw_timeout))?;

    let conn = ClientConnection::new(tls_config, server_name)?;
    let mut stream = StreamOwned::new(conn, tcp);

    let mut req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: titanium-entd/0.1\r\n",
        parsed.path_and_query,
        parsed.host_header()
    );
    if let Some(payload) = body {
        let ct = content_type.unwrap_or("application/octet-stream");
        req.push_str(&format!(
            "Content-Type: {ct}\r\nContent-Length: {}\r\n",
            payload.len()
        ));
    }
    req.push_str("\r\n");

    let mut req_bytes = req.into_bytes();
    if let Some(payload) = body {
        req_bytes.extend_from_slice(payload);
    }

    let mut written = 0usize;
    while written < req_bytes.len() {
        let timeout = remaining_timeout(deadline)?;
        stream.sock.set_write_timeout(Some(timeout))?;
        match stream.write(&req_bytes[written..]) {
            Ok(0) => {
                return Err(FetchError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write HTTP request",
                )));
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FetchError::Io(e)),
        }
    }
    loop {
        let timeout = remaining_timeout(deadline)?;
        stream.sock.set_write_timeout(Some(timeout))?;
        match stream.flush() {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FetchError::Io(e)),
        }
    }

    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let mut saw_unexpected_eof = false;
    let mut expected_total_len: Option<usize> = None;
    loop {
        if let Some(total) = expected_total_len {
            if raw.len() >= total {
                break;
            }
        }
        let timeout = remaining_timeout(deadline)?;
        stream.sock.set_read_timeout(Some(timeout))?;
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > MAX_RESPONSE_BYTES {
                    return Err(FetchError::ResponseTooLarge(MAX_RESPONSE_BYTES));
                }
                raw.extend_from_slice(&buf[..n]);
                if expected_total_len.is_none() {
                    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        if let Ok(hdr_str) = std::str::from_utf8(&raw[..hdr_end]) {
                            let has_chunked = hdr_str.lines().any(|ln| {
                                ln.split_once(':').is_some_and(|(k, v)| {
                                    k.eq_ignore_ascii_case("transfer-encoding")
                                        && v.to_ascii_lowercase().contains("chunked")
                                })
                            });
                            if !has_chunked {
                                if let Some(cl) = hdr_str.lines().find_map(|ln| {
                                    let (k, v) = ln.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                }) {
                                    if hdr_end + 4 + cl <= MAX_RESPONSE_BYTES {
                                        expected_total_len = Some(hdr_end + 4 + cl);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            // Only tolerate missing close_notify if a complete Content-Length body arrived.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                saw_unexpected_eof = true;
                break;
            }
            Err(e) => return Err(FetchError::Io(e)),
        }
    }

    stream.conn.send_close_notify();
    let _ = stream.flush();

    let allow_dynamic = method != "GET";
    let (resp_body, has_content_length) = parse_http_body_inner(&raw, allow_dynamic)?;
    if saw_unexpected_eof && !has_content_length {
        return Err(FetchError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "TLS stream closed without close_notify and no Content-Length header",
        )));
    }
    Ok(resp_body)
}

/// Decodes a bounded HTTP/1.1 `chunked` body for dynamic POST endpoints.
fn decode_chunked_body(mut rest: &[u8]) -> Result<Vec<u8>, FetchError> {
    let mut out = Vec::new();
    loop {
        let crlf = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or(FetchError::MalformedHttp)?;
        let size_line =
            std::str::from_utf8(&rest[..crlf]).map_err(|_| FetchError::MalformedHttp)?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(FetchError::MalformedHttp);
        }
        let chunk_len =
            usize::from_str_radix(size_hex, 16).map_err(|_| FetchError::MalformedHttp)?;
        rest = &rest[crlf + 2..];
        if chunk_len == 0 {
            if !rest.starts_with(b"\r\n") && !rest.windows(4).any(|w| w == b"\r\n\r\n") {
                return Err(FetchError::MalformedHttp);
            }
            return Ok(out);
        }
        if rest.len() < chunk_len + 2 || &rest[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(FetchError::MalformedHttp);
        }
        if out.len().saturating_add(chunk_len) > MAX_RESPONSE_BYTES {
            return Err(FetchError::ResponseTooLarge(MAX_RESPONSE_BYTES));
        }
        out.extend_from_slice(&rest[..chunk_len]);
        rest = &rest[chunk_len + 2..];
    }
}

/// Parses an HTTP/1.1 response and returns the body strictly when status is `200`,
/// rejecting `Transfer-Encoding` and validating `Content-Length` if present.
pub fn parse_http_ok_body(raw: &[u8]) -> Result<Vec<u8>, FetchError> {
    let (body, _) = parse_http_body_inner(raw, false)?;
    Ok(body)
}

fn parse_http_body_inner(raw: &[u8], allow_dynamic: bool) -> Result<(Vec<u8>, bool), FetchError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(FetchError::MalformedHttp)?;
    if header_end > MAX_HEADER_BYTES {
        return Err(FetchError::MalformedHttp);
    }
    let headers = std::str::from_utf8(&raw[..header_end]).map_err(|_| FetchError::MalformedHttp)?;
    let mut lines = headers.split("\r\n");
    let status_line = lines.next().ok_or(FetchError::MalformedHttp)?;
    if status_line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(FetchError::MalformedHttp);
    }
    let mut status_parts = status_line.split(' ');
    let http_version = status_parts.next().ok_or(FetchError::MalformedHttp)?;
    if http_version != "HTTP/1.1" && http_version != "HTTP/1.0" {
        return Err(FetchError::MalformedHttp);
    }
    let code_str = status_parts.next().ok_or(FetchError::MalformedHttp)?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FetchError::MalformedHttp);
    }
    let code = code_str
        .parse::<u16>()
        .map_err(|_| FetchError::MalformedHttp)?;
    let status_ok = if allow_dynamic {
        matches!(code, 200 | 201 | 202 | 204)
    } else {
        code == 200
    };
    if !status_ok {
        return Err(FetchError::HttpStatus(code));
    }

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut header_count = 0usize;
    for line in lines {
        header_count += 1;
        if header_count > MAX_HEADER_COUNT
            || line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(FetchError::MalformedHttp);
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(FetchError::MalformedHttp);
        };
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err(FetchError::MalformedHttp);
        }
        let lower_name = name.to_ascii_lowercase();
        let trimmed_val = val.trim();
        if lower_name == "transfer-encoding" {
            if allow_dynamic && trimmed_val.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else {
                return Err(FetchError::UnsupportedTransferEncoding);
            }
        }
        if lower_name == "content-length" {
            if trimmed_val.is_empty() || !trimmed_val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(FetchError::MalformedHttp);
            }
            let parsed_len = trimmed_val
                .parse::<usize>()
                .map_err(|_| FetchError::MalformedHttp)?;
            if let Some(prev) = content_length {
                if prev != parsed_len {
                    return Err(FetchError::MalformedHttp);
                }
            }
            content_length = Some(parsed_len);
        }
    }

    let body = &raw[header_end + 4..];
    if is_chunked {
        if content_length.is_some() {
            return Err(FetchError::MalformedHttp);
        }
        return Ok((decode_chunked_body(body)?, true));
    }
    if code == 204 {
        return Ok((Vec::new(), true));
    }
    if let Some(expected) = content_length {
        if body.len() != expected {
            return Err(FetchError::ContentLengthMismatch {
                expected,
                actual: body.len(),
            });
        }
    }

    Ok((body.to_vec(), content_length.is_some()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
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
        let ca_issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_der = ca_issuer.der().clone();
        let ca_pin = hex::encode(cert_sha256(ca_der.as_ref()));

        let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        leaf_params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();
        let leaf_der = leaf_cert.der().clone();
        let leaf_priv = PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap();

        (ca_der, ca_pin, leaf_der, leaf_priv)
    }

    #[test]
    fn url_parser_enforces_https_only_and_formats_host_header() {
        assert!(
            HttpsUrl::parse("http://fleet.corp.internal/policies/default.signed.json").is_err()
        );
        assert!(HttpsUrl::parse("https://user:pass@fleet.corp.internal/p").is_err());
        assert!(HttpsUrl::parse("https://fleet.corp.internal/p with space").is_err());
        assert!(HttpsUrl::parse("https://evil.internal\r\nX-Injected: 1/p").is_err());
        assert!(HttpsUrl::parse("https://fleet.corp.internal/p#frag").is_err());
        assert!(HttpsUrl::parse("https://fleet.corp.internal\\evil/p").is_err());

        let query_without_slash = HttpsUrl::parse("https://fleet.corp.internal?v=1").unwrap();
        assert_eq!(query_without_slash.host, "fleet.corp.internal");
        assert_eq!(query_without_slash.path_and_query, "/?v=1");

        let default_port = HttpsUrl::parse("https://fleet.corp.internal/policies").unwrap();
        assert_eq!(default_port.host_header(), "fleet.corp.internal");

        let parsed =
            HttpsUrl::parse("https://fleet.corp.internal:8443/policies/default.signed.json")
                .unwrap();
        assert_eq!(parsed.host, "fleet.corp.internal");
        assert_eq!(parsed.port, 8443);
        assert_eq!(parsed.host_header(), "fleet.corp.internal:8443");
        assert_eq!(parsed.path_and_query, "/policies/default.signed.json");

        let v6_default = HttpsUrl::parse("https://[::1]/p").unwrap();
        assert_eq!(v6_default.host_header(), "[::1]");
        let v6_port = HttpsUrl::parse("https://[::1]:8443/p").unwrap();
        assert_eq!(v6_port.host_header(), "[::1]:8443");
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "ring C/asm FFI unsupported under Miri; verified natively"
    )]
    fn rejects_mismatched_ca_pin() {
        let (ca_der, _, _, _) = make_test_ca_and_leaf();
        let wrong_pin = "00".repeat(32);
        assert!(build_tls13_pinned_config(ca_der, &wrong_pin).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn connect_any_addr_succeeds_via_localhost_resolution() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = connect_any_addr("localhost", port, Instant::now() + Duration::from_secs(2))
            .expect("localhost resolution should fall back across IPv6/IPv4 addresses");
        drop(stream);
        drop(listener);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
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
    #[cfg_attr(
        miri,
        ignore = "ring C/asm FFI unsupported under Miri; verified natively"
    )]
    fn rejects_tls12_only_server() {
        let (ca_der, ca_pin, leaf_der, leaf_key) = make_test_ca_and_leaf();
        #[allow(deprecated)]
        let server_provider = Arc::new(rustls::crypto::ring::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(server_provider)
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf_der], leaf_key)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            if let Ok((tcp, _)) = listener.accept() {
                let conn = rustls::ServerConnection::new(server_cfg).unwrap();
                let mut tls = StreamOwned::new(conn, tcp);
                let mut buf = [0u8; 64];
                let _ = tls.read(&mut buf);
            }
        });

        let cfg = build_tls13_pinned_config(ca_der, &ca_pin).unwrap();
        let url = format!("https://127.0.0.1:{port}/policies/default.signed.json");
        assert!(fetch_https_get(&url, cfg).is_err());
        handle.join().unwrap();
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "ring C/asm FFI unsupported under Miri; verified natively"
    )]
    fn tls_crypto_provider_enforces_x25519_mlkem768_and_secp384r1_tls13_only() {
        let provider = tls_crypto_provider();
        let kx_names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            kx_names,
            vec![NamedGroup::X25519MLKEM768, NamedGroup::secp384r1]
        );
        assert!(!kx_names.contains(&NamedGroup::X25519));
        assert!(!kx_names.contains(&NamedGroup::secp256r1));

        assert!(!provider.cipher_suites.is_empty());
        assert!(provider
            .cipher_suites
            .iter()
            .all(|cs| cs.version() == &rustls::version::TLS13));

        assert_eq!(u16::from(X25519MLKEM768.name()), 0x11ec);
        assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(X25519MLKEM768.ffdhe_group().is_none());

        let kx = X25519MLKEM768.start().unwrap();
        assert_eq!(kx.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(kx.pub_key().len(), 1216);
        assert!(kx.hybrid_component().is_none());
        assert!(kx.ffdhe_group().is_none());

        let completed = X25519MLKEM768.start_and_complete(kx.pub_key()).unwrap();
        assert_eq!(completed.group, NamedGroup::X25519MLKEM768);
        assert_eq!(completed.pub_key.len(), 1120);
        assert_eq!(completed.secret.secret_bytes().len(), 64);

        let client_secret = kx.complete(&completed.pub_key).unwrap();
        assert_eq!(
            client_secret.secret_bytes(),
            completed.secret.secret_bytes()
        );
    }

    #[test]
    fn x25519_mlkem768_share_codec_and_deterministic_mlkem_miri_safe() {
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed([0x11u8; 32], [0x22u8; 32]);
        let ek_bytes = ek.into_bytes();
        let x25519_client_pk = [0xA1u8; X25519_KEY_LEN];

        let client_share = encode_hybrid_client_share(&ek_bytes, &x25519_client_pk).unwrap();
        assert_eq!(client_share.len(), 1216);
        let (parsed_ek_bytes, parsed_x25519_client_pk) =
            split_hybrid_client_share(&client_share).unwrap();
        assert_eq!(parsed_ek_bytes, ek_bytes);
        assert_eq!(parsed_x25519_client_pk, x25519_client_pk);

        let parsed_ek = ml_kem_768::EncapsKey::try_from_bytes(parsed_ek_bytes).unwrap();
        let (ssk_server, ct) = parsed_ek.encaps_from_seed(&[0x33u8; 32]);
        let ct_bytes = ct.into_bytes();
        let x25519_server_pk = [0xB2u8; X25519_KEY_LEN];

        let server_share = encode_hybrid_server_share(&ct_bytes, &x25519_server_pk).unwrap();
        assert_eq!(server_share.len(), 1120);
        let (parsed_ct_bytes, parsed_x25519_server_pk) =
            split_hybrid_server_share(&server_share).unwrap();
        assert_eq!(parsed_ct_bytes, ct_bytes);
        assert_eq!(parsed_x25519_server_pk, x25519_server_pk);

        let parsed_ct = ml_kem_768::CipherText::try_from_bytes(parsed_ct_bytes).unwrap();
        let ssk_client = dk.try_decaps(&parsed_ct).unwrap();
        assert_eq!(ssk_client, ssk_server);

        let x25519_ss = [0xC3u8; X25519_KEY_LEN];
        let ssk_server_bytes = ssk_server.into_bytes();
        let ssk_client_bytes = ssk_client.into_bytes();
        let sec_a = combine_hybrid_shared_secret(&ssk_server_bytes, &x25519_ss).unwrap();
        let sec_b = combine_hybrid_shared_secret(&ssk_client_bytes, &x25519_ss).unwrap();
        assert_eq!(sec_a.secret_bytes().len(), 64);
        assert_eq!(sec_a.secret_bytes(), sec_b.secret_bytes());
        assert_eq!(&sec_a.secret_bytes()[..32], &ssk_server_bytes);
        assert_eq!(&sec_a.secret_bytes()[32..], &x25519_ss);

        // Length and malformed modulus rejections.
        assert!(split_hybrid_client_share(&[]).is_err());
        assert!(split_hybrid_client_share(&client_share[..1215]).is_err());
        assert!(split_hybrid_server_share(&[]).is_err());
        assert!(split_hybrid_server_share(&server_share[..1119]).is_err());
        assert!(combine_hybrid_shared_secret(&ssk_server_bytes, &[0u8; 31]).is_err());
        assert!(ml_kem_768::EncapsKey::try_from_bytes([0xffu8; MLKEM768_EK_LEN]).is_err());
    }

    fn run_loopback_kx_probe(
        server_kx_groups: Vec<&'static dyn SupportedKxGroup>,
    ) -> Result<(Vec<u8>, NamedGroup, NamedGroup), FetchError> {
        let (ca_der, ca_pin, leaf_der, leaf_key) = make_test_ca_and_leaf();
        #[allow(deprecated)]
        let mut server_provider = rustls::crypto::ring::default_provider();
        server_provider.kx_groups = server_kx_groups;
        server_provider
            .cipher_suites
            .retain(|cs| cs.version() == &rustls::version::TLS13);

        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(server_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf_der], leaf_key)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(server_cfg).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let mut req_buf = [0u8; 1024];
            if tls.read(&mut req_buf).is_err() {
                return None;
            }
            let srv_group = tls.conn.negotiated_key_exchange_group().map(|g| g.name());
            let body = b"{\"kx\":\"ok\"}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(resp.as_bytes());
            let _ = tls.write_all(body);
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.flush();
            conn_group_from_opt(srv_group)
        });

        let client_cfg = build_tls13_pinned_config(ca_der, &ca_pin)?;
        let tcp = TcpStream::connect(format!("127.0.0.1:{port}"))?;
        let server_name = ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let conn = ClientConnection::new(client_cfg, server_name)?;
        let mut tls = StreamOwned::new(conn, tcp);
        let req =
            format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        let res = (|| -> Result<(Vec<u8>, NamedGroup), FetchError> {
            tls.write_all(req.as_bytes())?;
            tls.flush()?;
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                match tls.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(FetchError::Io(e)),
                }
            }
            let cli_group = tls
                .conn
                .negotiated_key_exchange_group()
                .map(|g| g.name())
                .ok_or_else(|| {
                    FetchError::TlsConfig(RustlsError::General(
                        "missing negotiated kx group".into(),
                    ))
                })?;
            let body = parse_http_ok_body(&raw)?;
            Ok((body, cli_group))
        })();

        let srv_group = handle.join().unwrap();
        let (body, cli_group) = res?;
        Ok((body, cli_group, srv_group.unwrap()))
    }

    fn conn_group_from_opt(opt: Option<NamedGroup>) -> Option<NamedGroup> {
        opt
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "ring C/asm FFI and sockets unsupported under Miri; verified natively"
    )]
    fn loopback_tls13_negotiates_x25519_mlkem768_and_secp384r1_hrr_and_rejects_weak_groups() {
        // 1. Server with X25519MLKEM768 + SECP384R1 negotiates X25519MLKEM768 directly.
        let (body, cli_g, srv_g) = run_loopback_kx_probe(vec![
            X25519MLKEM768,
            rustls::crypto::ring::kx_group::SECP384R1,
        ])
        .expect("X25519MLKEM768 handshake must succeed");
        assert_eq!(body, b"{\"kx\":\"ok\"}");
        assert_eq!(cli_g, NamedGroup::X25519MLKEM768);
        assert_eq!(srv_g, NamedGroup::X25519MLKEM768);

        // 2. Server with SECP384R1 only succeeds via HelloRetryRequest.
        let (body_hrr, cli_hrr, srv_hrr) =
            run_loopback_kx_probe(vec![rustls::crypto::ring::kx_group::SECP384R1])
                .expect("SECP384R1-only server must succeed via HRR");
        assert_eq!(body_hrr, b"{\"kx\":\"ok\"}");
        assert_eq!(cli_hrr, NamedGroup::secp384r1);
        assert_eq!(srv_hrr, NamedGroup::secp384r1);

        // 3. Classical X25519-only server fails closed.
        assert!(run_loopback_kx_probe(vec![rustls::crypto::ring::kx_group::X25519]).is_err());

        // 4. Classical SECP256R1-only server fails closed.
        assert!(run_loopback_kx_probe(vec![rustls::crypto::ring::kx_group::SECP256R1]).is_err());
    }

    #[test]
    fn http_parser_rejects_non_200_chunked_malformed_and_length_mismatch() {
        assert!(parse_http_ok_body(b"HTTP/1.1 404 Not Found\r\n\r\nnope").is_err());
        assert!(
            parse_http_ok_body(b"HTTP/1.1 302 Found\r\nLocation: https://evil\r\n\r\n").is_err()
        );
        assert!(parse_http_ok_body(b"garbage").is_err());
        assert!(parse_http_ok_body(b"JUNK 200 OK\r\n\r\n{}").is_err());
        assert!(
            parse_http_ok_body(b"HTTP/1.1 200 OK\r\nX-Foo: a\nContent-Length: 2\r\n\r\n{}")
                .is_err()
        );
        assert!(parse_http_ok_body(b"HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\n{}").is_err());
        assert!(matches!(
            parse_http_ok_body(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
            ),
            Err(FetchError::UnsupportedTransferEncoding)
        ));
        assert!(matches!(
            parse_http_ok_body(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n{}"),
            Err(FetchError::ContentLengthMismatch {
                expected: 10,
                actual: 2
            })
        ));
        assert!(parse_http_ok_body(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}"
        )
        .is_err());
        assert_eq!(
            parse_http_ok_body(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
            )
            .unwrap(),
            b"{}"
        );
    }
}
