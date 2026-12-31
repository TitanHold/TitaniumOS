//! Wave 3 pure-Rust `LDAPS` (`TCP/636`, TLS 1.3) client with zero C `libldap`/Samba/Kerberos.
//!
//! Enforces:
//! - Strictly `ldaps://` (rejects `ldap://`, port `389`, StartTLS).
//! - Ordered multi-DC failover over pinned org CA TLS 1.3.
//! - RFC 4515 filter escaping (`\`, `*`, `(`, `)`, `\0`, control/non-ASCII).
//! - Active Directory `userAccountControl` (`ACCOUNTDISABLE`, `LOCKOUT`), `accountExpires`,
//!   and `pwdLastSet == 0` enforcement.
//! - `Zeroizing<String>` credential scrubbing.

use crate::envelope::LdapsSchema;
use crate::fetcher::{connect_any_addr, FetchError};
use chrono::{DateTime, Utc};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::Zeroizing;

pub const AD_UAC_ACCOUNTDISABLE: u32 = 0x0002;
pub const AD_UAC_LOCKOUT: u32 = 0x0010;
pub const MAX_LDAP_FRAME_BYTES: usize = 1024 * 1024;
const LDAPS_TIMEOUT: Duration = Duration::from_secs(10);
/// Difference in 100ns ticks between Windows FILETIME epoch (1601-01-01) and Unix epoch (1970-01-01).
const FILETIME_UNIX_DIFF: u64 = 116_444_736_000_000_000;

#[derive(Debug, Error)]
pub enum LdapsError {
    #[error("invalid or prohibited LDAPS URL (cleartext ldap:// and port 389 rejected): {0}")]
    InvalidEndpoint(String),
    #[error("invalid TLS server name: {0}")]
    InvalidServerName(String),
    #[error("LDAP filter value contains unsafe character")]
    InvalidFilterInput,
    #[error("LDAP bind rejected (resultCode={0})")]
    BindRejected(u8),
    #[error("AD account state blocked login: {0}")]
    AccountBlocked(&'static str),
    #[error("malformed ASN.1 BER LDAP message: {0}")]
    MalformedBer(&'static str),
    #[error("all LDAPS endpoints failed: {0}")]
    AllEndpointsFailed(String),
    #[error("TLS/TCP transport error: {0}")]
    Transport(#[from] FetchError),
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Parsed `ldaps://` endpoint (rejects `ldap://`, port `389`, port `0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapsEndpoint {
    pub host: String,
    pub port: u16,
}

impl LdapsEndpoint {
    pub fn parse(raw: &str) -> Result<Self, LdapsError> {
        if raw.len() > 512 || !raw.is_ascii() {
            return Err(LdapsError::InvalidEndpoint(raw.to_string()));
        }
        let Some(rest) = raw.strip_prefix("ldaps://") else {
            return Err(LdapsError::InvalidEndpoint(raw.to_string()));
        };
        if rest.is_empty()
            || rest
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@'))
        {
            return Err(LdapsError::InvalidEndpoint(raw.to_string()));
        }
        let (host, port) = if let Some(after) = rest.strip_prefix('[') {
            let Some((v6, tail)) = after.split_once(']') else {
                return Err(LdapsError::InvalidEndpoint(raw.to_string()));
            };
            let port = if tail.is_empty() {
                636
            } else {
                tail.strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .ok_or_else(|| LdapsError::InvalidEndpoint(raw.to_string()))?
            };
            if v6.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(LdapsError::InvalidEndpoint(raw.to_string()));
            }
            (v6.to_string(), port)
        } else if let Some((h, p)) = rest.rsplit_once(':') {
            if h.is_empty() || h.contains(':') {
                return Err(LdapsError::InvalidEndpoint(raw.to_string()));
            }
            let port = p
                .parse::<u16>()
                .map_err(|_| LdapsError::InvalidEndpoint(raw.to_string()))?;
            (h.to_string(), port)
        } else {
            (rest.to_string(), 636)
        };
        if port == 0 || port == 389 {
            return Err(LdapsError::InvalidEndpoint(raw.to_string()));
        }
        Ok(Self { host, port })
    }
}

/// Strictly escapes a value per RFC 4515 (`\`, `*`, `(`, `)`, `\0`, control, non-ASCII).
#[must_use]
pub fn escape_ldap_filter_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        match b {
            b'\\' => out.push_str(r"\5c"),
            b'*' => out.push_str(r"\2a"),
            b'(' => out.push_str(r"\28"),
            b')' => out.push_str(r"\29"),
            0 => out.push_str(r"\00"),
            b if !(0x20..0x7f).contains(&b) => out.push_str(&format!(r"\{b:02x}")),
            _ => out.push(b as char),
        }
    }
    out
}

/// Builds a safe LDAP group membership search filter for AD DS or RFC 2307 POSIX LDAP.
#[must_use]
pub fn build_group_search_filter(
    schema: LdapsSchema,
    user_dn_or_uid: &str,
    ad_nested_groups: bool,
) -> String {
    let escaped = escape_ldap_filter_value(user_dn_or_uid);
    match schema {
        LdapsSchema::AdMemberof if ad_nested_groups => {
            format!("(member:1.2.840.113556.1.4.1941:={escaped})")
        }
        LdapsSchema::AdMemberof => format!("(member={escaped})"),
        LdapsSchema::Rfc2307Posix => format!("(&(objectClass=posixGroup)(memberUid={escaped}))"),
    }
}

/// Active Directory account-state metadata checked on bind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdAccountState {
    pub user_account_control: u32,
    /// Windows FILETIME; `0` or `i64::MAX`/`u64::MAX` means "never expires".
    pub account_expires: u64,
    /// Windows FILETIME; `0` means user must change password at next logon.
    pub pwd_last_set: u64,
}

/// Enforces AD account disabled, locked, expired, and forced-password-reset invariants.
pub fn check_ad_account_state(
    state: &AdAccountState,
    now: DateTime<Utc>,
) -> Result<(), LdapsError> {
    if (state.user_account_control & AD_UAC_ACCOUNTDISABLE) != 0 {
        return Err(LdapsError::AccountBlocked(
            "account is disabled (UAC 0x0002)",
        ));
    }
    if (state.user_account_control & AD_UAC_LOCKOUT) != 0 {
        return Err(LdapsError::AccountBlocked(
            "account is locked out (UAC 0x0010)",
        ));
    }
    if state.pwd_last_set == 0 {
        return Err(LdapsError::AccountBlocked(
            "password reset required (pwdLastSet=0)",
        ));
    }
    if state.account_expires != 0 && state.account_expires < 0x7fff_ffff_ffff_ffff {
        let now_ts = now.timestamp().max(0) as u64;
        let now_ft = now_ts
            .saturating_mul(10_000_000)
            .saturating_add(FILETIME_UNIX_DIFF);
        if state.account_expires <= now_ft {
            return Err(LdapsError::AccountBlocked("account has expired"));
        }
    }
    Ok(())
}

fn encode_ber_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap_or(0));
    } else if let Ok(b) = u8::try_from(len) {
        out.push(0x81);
        out.push(b);
    } else if let Ok(w) = u16::try_from(len) {
        out.push(0x82);
        out.extend_from_slice(&w.to_be_bytes());
    } else {
        let bytes = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
        out.push(0x84);
        out.extend_from_slice(&bytes);
    }
}

fn encode_ber_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + body.len());
    out.push(tag);
    encode_ber_len(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

fn encode_ber_int(val: i32) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let mut start = 0;
    while start < 3
        && ((bytes[start] == 0 && (bytes[start + 1] & 0x80) == 0)
            || (bytes[start] == 0xff && (bytes[start + 1] & 0x80) != 0))
    {
        start += 1;
    }
    encode_ber_tlv(0x02, &bytes[start..])
}

/// Encodes an LDAPv3 Simple BindRequest (`APPLICATION 0`) into a `Zeroizing` buffer.
#[must_use]
pub fn encode_simple_bind_request(
    msg_id: i32,
    bind_dn: &str,
    password: &Zeroizing<String>,
) -> Zeroizing<Vec<u8>> {
    let cred_tlv = Zeroizing::new(encode_ber_tlv(0x80, password.as_bytes()));
    let mut bind_body = Zeroizing::new(Vec::new());
    bind_body.extend_from_slice(&encode_ber_int(3)); // LDAPv3
    bind_body.extend_from_slice(&encode_ber_tlv(0x04, bind_dn.as_bytes()));
    bind_body.extend_from_slice(&cred_tlv); // simple auth
    let bind_req = Zeroizing::new(encode_ber_tlv(0x60, &bind_body));

    let mut msg_body = Zeroizing::new(encode_ber_int(msg_id));
    msg_body.extend_from_slice(&bind_req);
    Zeroizing::new(encode_ber_tlv(0x30, &msg_body))
}

/// Encodes an LDAPv3 UnbindRequest (`APPLICATION 2`).
#[must_use]
pub fn encode_unbind_request(msg_id: i32) -> Vec<u8> {
    let mut msg_body = encode_ber_int(msg_id);
    msg_body.extend_from_slice(&encode_ber_tlv(0x42, &[]));
    encode_ber_tlv(0x30, &msg_body)
}

/// Encodes a minimal LDAPv3 SearchRequest for equality/extensible group lookup.
#[must_use]
pub fn encode_group_search_request(
    msg_id: i32,
    base_dn: &str,
    schema: LdapsSchema,
    user_dn_or_uid: &str,
) -> Vec<u8> {
    encode_group_search_request_ext(msg_id, base_dn, schema, user_dn_or_uid, false)
}

/// Encodes a minimal LDAPv3 SearchRequest with optional AD nested-group
/// `LDAP_MATCHING_RULE_IN_CHAIN` (`1.2.840.113556.1.4.1941`) and RFC 2307
/// `(&(objectClass=posixGroup)(memberUid=<uid>))` filters.
#[must_use]
pub fn encode_group_search_request_ext(
    msg_id: i32,
    base_dn: &str,
    schema: LdapsSchema,
    user_dn_or_uid: &str,
    ad_nested_groups: bool,
) -> Vec<u8> {
    let filter_tlv = match schema {
        LdapsSchema::AdMemberof if ad_nested_groups => {
            // extensibleMatch [9]: matchingRule = 1.2.840.113556.1.4.1941, type = member, matchValue = user_dn
            let mut body = encode_ber_tlv(0x81, b"1.2.840.113556.1.4.1941");
            body.extend_from_slice(&encode_ber_tlv(0x82, b"member"));
            body.extend_from_slice(&encode_ber_tlv(0x83, user_dn_or_uid.as_bytes()));
            encode_ber_tlv(0xa9, &body)
        }
        LdapsSchema::AdMemberof => {
            // equalityMatch: member = user_dn_or_uid
            let mut body = encode_ber_tlv(0x04, b"member");
            body.extend_from_slice(&encode_ber_tlv(0x04, user_dn_or_uid.as_bytes()));
            encode_ber_tlv(0xa3, &body)
        }
        LdapsSchema::Rfc2307Posix => {
            // AND [0]: (&(objectClass=posixGroup)(memberUid=user_dn_or_uid))
            let mut oc = encode_ber_tlv(0x04, b"objectClass");
            oc.extend_from_slice(&encode_ber_tlv(0x04, b"posixGroup"));
            let mut mu = encode_ber_tlv(0x04, b"memberUid");
            mu.extend_from_slice(&encode_ber_tlv(0x04, user_dn_or_uid.as_bytes()));
            let mut and_body = encode_ber_tlv(0xa3, &oc);
            and_body.extend_from_slice(&encode_ber_tlv(0xa3, &mu));
            encode_ber_tlv(0xa0, &and_body)
        }
    };
    let attrs = encode_ber_tlv(0x30, &encode_ber_tlv(0x04, b"cn"));

    let mut req_body = Vec::new();
    req_body.extend_from_slice(&encode_ber_tlv(0x04, base_dn.as_bytes()));
    req_body.extend_from_slice(&encode_ber_tlv(0x0a, &[2])); // scope: wholeSubtree
    req_body.extend_from_slice(&encode_ber_tlv(0x0a, &[0])); // derefAliases: never
    req_body.extend_from_slice(&encode_ber_int(256)); // sizeLimit
    req_body.extend_from_slice(&encode_ber_int(10)); // timeLimit
    req_body.extend_from_slice(&encode_ber_tlv(0x01, &[0x00])); // typesOnly: false
    req_body.extend_from_slice(&filter_tlv);
    req_body.extend_from_slice(&attrs);

    let mut msg_body = encode_ber_int(msg_id);
    msg_body.extend_from_slice(&encode_ber_tlv(0x63, &req_body));
    encode_ber_tlv(0x30, &msg_body)
}

fn read_ber_len(input: &[u8]) -> Result<(usize, usize), LdapsError> {
    if input.is_empty() {
        return Err(LdapsError::MalformedBer("truncated BER length"));
    }
    let first = input[0];
    if first < 0x80 {
        return Ok((first as usize, 1));
    }
    let nbytes = (first & 0x7f) as usize;
    if nbytes == 0 || nbytes > 4 || input.len() < 1 + nbytes {
        return Err(LdapsError::MalformedBer("invalid BER long-form length"));
    }
    let mut len = 0usize;
    for &b in &input[1..1 + nbytes] {
        len = (len << 8) | (b as usize);
    }
    if len > MAX_LDAP_FRAME_BYTES {
        return Err(LdapsError::MalformedBer("BER frame exceeds 1 MiB cap"));
    }
    Ok((len, 1 + nbytes))
}

/// Reads a single length-bounded ASN.1 BER LDAP message frame from a TLS stream.
fn read_ldap_frame(stream: &mut impl Read) -> Result<Vec<u8>, LdapsError> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header)?;
    if header[0] != 0x30 {
        return Err(LdapsError::MalformedBer("expected SEQUENCE (0x30)"));
    }
    let mut frame = vec![header[0], header[1]];
    let body_len = if header[1] < 0x80 {
        header[1] as usize
    } else {
        let nbytes = (header[1] & 0x7f) as usize;
        if nbytes == 0 || nbytes > 4 {
            return Err(LdapsError::MalformedBer("invalid BER length byte count"));
        }
        let mut len_bytes = vec![0u8; nbytes];
        stream.read_exact(&mut len_bytes)?;
        frame.extend_from_slice(&len_bytes);
        let mut len = 0usize;
        for b in len_bytes {
            len = (len << 8) | (b as usize);
        }
        len
    };
    if body_len > MAX_LDAP_FRAME_BYTES {
        return Err(LdapsError::MalformedBer("LDAP frame exceeds 1 MiB cap"));
    }
    let mut body = vec![0u8; body_len];
    stream.read_exact(&mut body)?;
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Extracts `(op_tag, op_body)` from a complete LDAPMessage SEQUENCE.
fn decode_ldap_op(frame: &[u8]) -> Result<(u8, &[u8]), LdapsError> {
    if frame.is_empty() || frame[0] != 0x30 {
        return Err(LdapsError::MalformedBer("expected LDAPMessage SEQUENCE"));
    }
    let (seq_len, hdr_off) = read_ber_len(&frame[1..])?;
    let body = frame
        .get(1 + hdr_off..1 + hdr_off + seq_len)
        .ok_or(LdapsError::MalformedBer("truncated LDAPMessage"))?;
    if body.is_empty() || body[0] != 0x02 {
        return Err(LdapsError::MalformedBer("missing messageID INTEGER"));
    }
    let (id_len, id_off) = read_ber_len(&body[1..])?;
    let op_slice = body
        .get(1 + id_off + id_len..)
        .ok_or(LdapsError::MalformedBer("missing protocolOp"))?;
    if op_slice.is_empty() {
        return Err(LdapsError::MalformedBer("empty protocolOp"));
    }
    let tag = op_slice[0];
    let (op_len, op_off) = read_ber_len(&op_slice[1..])?;
    let op_body = op_slice
        .get(1 + op_off..1 + op_off + op_len)
        .ok_or(LdapsError::MalformedBer("truncated protocolOp"))?;
    Ok((tag, op_body))
}

fn decode_result_code(op_body: &[u8]) -> Result<u8, LdapsError> {
    if op_body.len() < 3 || op_body[0] != 0x0a || op_body[1] != 0x01 {
        return Err(LdapsError::MalformedBer("missing resultCode ENUMERATED"));
    }
    Ok(op_body[2])
}

/// Extracts `cn` value strings from a SearchResultEntry (`APPLICATION 4`).
fn decode_search_entry_cn(op_body: &[u8]) -> Vec<String> {
    let mut cns = Vec::new();
    // Skip objectName OCTET STRING.
    let Some((dn_len, dn_off)) = op_body
        .first()
        .filter(|&&t| t == 0x04)
        .and_then(|_| read_ber_len(&op_body[1..]).ok())
    else {
        return cns;
    };
    let Some(attrs_wrap) = op_body.get(1 + dn_off + dn_len..) else {
        return cns;
    };
    if attrs_wrap.first() != Some(&0x30) {
        return cns;
    }
    let Ok((attrs_len, attrs_off)) = read_ber_len(&attrs_wrap[1..]) else {
        return cns;
    };
    let mut cursor = attrs_wrap
        .get(1 + attrs_off..1 + attrs_off + attrs_len)
        .unwrap_or(&[]);
    while !cursor.is_empty() {
        if cursor[0] != 0x30 {
            break;
        }
        let Ok((pa_len, pa_off)) = read_ber_len(&cursor[1..]) else {
            break;
        };
        let Some(pa) = cursor.get(1 + pa_off..1 + pa_off + pa_len) else {
            break;
        };
        cursor = cursor.get(1 + pa_off + pa_len..).unwrap_or(&[]);
        if pa.first() != Some(&0x04) {
            continue;
        }
        let Ok((k_len, k_off)) = read_ber_len(&pa[1..]) else {
            continue;
        };
        let Some(key_bytes) = pa.get(1 + k_off..1 + k_off + k_len) else {
            continue;
        };
        let key = std::str::from_utf8(key_bytes).unwrap_or("");
        let rest = pa.get(1 + k_off + k_len..).unwrap_or(&[]);
        if !key.eq_ignore_ascii_case("cn") || rest.first() != Some(&0x31) {
            continue;
        }
        let Ok((set_len, set_off)) = read_ber_len(&rest[1..]) else {
            continue;
        };
        let mut vals = rest.get(1 + set_off..1 + set_off + set_len).unwrap_or(&[]);
        while !vals.is_empty() {
            if vals[0] != 0x04 {
                break;
            }
            let Ok((v_len, v_off)) = read_ber_len(&vals[1..]) else {
                break;
            };
            if let Some(vb) = vals.get(1 + v_off..1 + v_off + v_len) {
                if let Ok(s) = std::str::from_utf8(vb) {
                    cns.push(s.to_string());
                }
            }
            vals = vals.get(1 + v_off + v_len..).unwrap_or(&[]);
        }
    }
    cns
}

/// Authenticates against ordered `ldaps://` DCs (with multi-DC failover over pinned TLS 1.3)
/// and returns discovered group CNs. Password is always wrapped in `Zeroizing<String>`.
#[allow(clippy::too_many_arguments)]
pub fn authenticate_and_resolve_groups(
    endpoints: &[String],
    tls_config: Arc<ClientConfig>,
    bind_dn: &str,
    password: Zeroizing<String>,
    base_dn: &str,
    schema: LdapsSchema,
    ad_account_state: Option<&AdAccountState>,
    now: DateTime<Utc>,
) -> Result<Vec<String>, LdapsError> {
    if bind_dn.trim().is_empty() || password.is_empty() {
        return Err(LdapsError::BindRejected(49));
    }
    if endpoints.is_empty() {
        return Err(LdapsError::AllEndpointsFailed(
            "no endpoints configured".into(),
        ));
    }
    // Validate ALL URLs first so an injected ldap:// entry fails fast before any connection.
    let mut parsed_eps = Vec::with_capacity(endpoints.len());
    for raw in endpoints {
        parsed_eps.push(LdapsEndpoint::parse(raw)?);
    }

    if let Some(st) = ad_account_state {
        check_ad_account_state(st, now)?;
    }

    let mut last_err = String::new();
    for ep in &parsed_eps {
        let server_name = ServerName::try_from(ep.host.clone())
            .map_err(|_| LdapsError::InvalidServerName(ep.host.clone()))?;
        let deadline = Instant::now() + LDAPS_TIMEOUT;
        let tcp = match connect_any_addr(&ep.host, ep.port, deadline) {
            Ok(t) => t,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };
        let _ = tcp.set_read_timeout(Some(LDAPS_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(LDAPS_TIMEOUT));

        let conn = ClientConnection::new(Arc::clone(&tls_config), server_name)?;
        let mut tls = StreamOwned::new(conn, tcp);

        // 1. Simple BindRequest
        let bind_req = encode_simple_bind_request(1, bind_dn, &password);
        if let Err(e) = tls.write_all(&bind_req).and_then(|()| tls.flush()) {
            last_err = e.to_string();
            continue;
        }
        let bind_frame = match read_ldap_frame(&mut tls) {
            Ok(f) => f,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };
        let (bind_tag, bind_body) = decode_ldap_op(&bind_frame)?;
        if bind_tag != 0x61 {
            return Err(LdapsError::MalformedBer("expected BindResponse (0x61)"));
        }
        let bind_rc = decode_result_code(bind_body)?;
        if bind_rc != 0 {
            return Err(LdapsError::BindRejected(bind_rc));
        }

        // 2. Group SearchRequest
        let search_req = encode_group_search_request(2, base_dn, schema, bind_dn);
        tls.write_all(&search_req)?;
        tls.flush()?;

        let mut groups = Vec::new();
        let mut entry_count = 0usize;
        const MAX_LDAP_ENTRIES: usize = 1024;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(LdapsError::MalformedBer("LDAP search exceeded deadline"));
            }
            let _ = tls.sock.set_read_timeout(Some(rem));
            let frame = read_ldap_frame(&mut tls)?;
            let (tag, body) = decode_ldap_op(&frame)?;
            match tag {
                0x64 => {
                    entry_count += 1;
                    if entry_count > MAX_LDAP_ENTRIES {
                        return Err(LdapsError::MalformedBer(
                            "LDAP search exceeded max entry cap",
                        ));
                    }
                    groups.extend(decode_search_entry_cn(body));
                }
                0x73 => continue, // SearchResultReference (AD ForestDnsZones/DomainDnsZones referrals)
                0x65 => {
                    let rc = decode_result_code(body)?;
                    if rc != 0 {
                        return Err(LdapsError::BindRejected(rc));
                    }
                    break;
                }
                _ => return Err(LdapsError::MalformedBer("unexpected search response tag")),
            }
        }

        let _ = tls.write_all(&encode_unbind_request(3));
        let _ = tls.flush();
        tls.conn.send_close_notify();
        let _ = tls.flush();
        groups.sort();
        groups.dedup();
        return Ok(groups);
    }

    Err(LdapsError::AllEndpointsFailed(last_err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetcher::{build_tls13_pinned_config, cert_sha256};
    use chrono::TimeZone;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
    use rustls::pki_types::PrivateKeyDer;
    use rustls::ServerConfig;
    use std::net::TcpListener;
    use std::thread;

    fn make_search_entry(msg_id: i32, dn: &str, cn: &str) -> Vec<u8> {
        let mut pa_body = encode_ber_tlv(0x04, b"cn");
        pa_body.extend_from_slice(&encode_ber_tlv(0x31, &encode_ber_tlv(0x04, cn.as_bytes())));
        let attrs = encode_ber_tlv(0x30, &encode_ber_tlv(0x30, &pa_body));
        let mut entry = encode_ber_tlv(0x04, dn.as_bytes());
        entry.extend_from_slice(&attrs);
        let mut msg = encode_ber_int(msg_id);
        msg.extend_from_slice(&encode_ber_tlv(0x64, &entry));
        encode_ber_tlv(0x30, &msg)
    }

    fn make_ldap_done(msg_id: i32, op_tag: u8, result_code: u8) -> Vec<u8> {
        let mut res = encode_ber_tlv(0x0a, &[result_code]);
        res.extend_from_slice(&encode_ber_tlv(0x04, b""));
        res.extend_from_slice(&encode_ber_tlv(0x04, b""));
        let mut msg = encode_ber_int(msg_id);
        msg.extend_from_slice(&encode_ber_tlv(op_tag, &res));
        encode_ber_tlv(0x30, &msg)
    }

    #[test]
    fn endpoint_filter_escaping_and_ad_account_state_guards() {
        assert!(LdapsEndpoint::parse("ldaps://dc1.corp.internal").is_ok());
        assert!(LdapsEndpoint::parse("ldaps://[::1]:636").is_ok());
        assert!(LdapsEndpoint::parse("ldap://dc1.corp.internal:389").is_err());
        assert!(LdapsEndpoint::parse("ldaps://dc1.corp.internal:389").is_err());
        assert!(LdapsEndpoint::parse("ldaps://dc1.corp.internal:0").is_err());

        assert_eq!(
            escape_ldap_filter_value("alice)(|(uid=*))\0"),
            r"alice\29\28|\28uid=\2a\29\29\00"
        );
        let nested = build_group_search_filter(LdapsSchema::AdMemberof, "CN=a,DC=corp", true);
        assert!(nested.contains("1.2.840.113556.1.4.1941"));
        let posix = build_group_search_filter(LdapsSchema::Rfc2307Posix, "alice*", false);
        assert_eq!(posix, r"(&(objectClass=posixGroup)(memberUid=alice\2a))");

        let now = Utc.with_ymd_and_hms(2026, 12, 20, 12, 0, 0).unwrap();
        let ok = AdAccountState {
            user_account_control: 0x0200,
            account_expires: 0,
            pwd_last_set: 133_000_000_000_000_000,
        };
        assert!(check_ad_account_state(&ok, now).is_ok());
        assert!(check_ad_account_state(
            &AdAccountState {
                user_account_control: AD_UAC_ACCOUNTDISABLE,
                ..ok.clone()
            },
            now
        )
        .is_err());
        assert!(check_ad_account_state(
            &AdAccountState {
                user_account_control: AD_UAC_LOCKOUT,
                ..ok.clone()
            },
            now
        )
        .is_err());
        assert!(check_ad_account_state(
            &AdAccountState {
                pwd_last_set: 0,
                ..ok.clone()
            },
            now
        )
        .is_err());
        assert!(check_ad_account_state(
            &AdAccountState {
                account_expires: FILETIME_UNIX_DIFF + 1,
                ..ok
            },
            now
        )
        .is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn multi_dc_failover_and_tls13_group_resolution() {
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

        // Bind a closed port for DC1 (failover trigger) and a live TLS 1.3 mock for DC2.
        let dead = TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(server_cfg).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let _bind = read_ldap_frame(&mut tls).unwrap();
            tls.write_all(&make_ldap_done(1, 0x61, 0)).unwrap();
            tls.flush().unwrap();
            let _search = read_ldap_frame(&mut tls).unwrap();
            tls.write_all(&make_search_entry(2, "CN=SecOps,DC=corp", "SecOps"))
                .unwrap();
            tls.write_all(&make_search_entry(2, "CN=Staff,DC=corp", "Staff"))
                .unwrap();
            tls.write_all(&make_ldap_done(2, 0x65, 0)).unwrap();
            tls.flush().unwrap();
            let _ = read_ldap_frame(&mut tls);
        });

        let tls_cfg = build_tls13_pinned_config(ca_der, &ca_pin).unwrap();
        let endpoints = vec![
            format!("ldaps://127.0.0.1:{dead_port}"),
            format!("ldaps://127.0.0.1:{live_port}"),
        ];
        let groups = authenticate_and_resolve_groups(
            &endpoints,
            tls_cfg,
            "CN=alice,DC=corp,DC=internal",
            Zeroizing::new("S3cretPass!".into()),
            "DC=corp,DC=internal",
            LdapsSchema::AdMemberof,
            None,
            Utc::now(),
        )
        .expect("failover to DC2 must succeed");

        assert_eq!(groups, vec!["SecOps", "Staff"]);
        handle.join().unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn rfc2307_posix_group_resolution_and_bind_rejection_without_failover() {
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

        // 1. RFC 2307 posixGroup lookup verifies memberUid equality filter and returns CNs.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let posix_port = listener.local_addr().unwrap().port();
        let srv_cfg_1 = Arc::clone(&server_cfg);
        let h1 = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(srv_cfg_1).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let _bind = read_ldap_frame(&mut tls).unwrap();
            tls.write_all(&make_ldap_done(1, 0x61, 0)).unwrap();
            tls.flush().unwrap();
            let search = read_ldap_frame(&mut tls).unwrap();
            assert!(
                search
                    .windows(b"memberUid".len())
                    .any(|w| w == b"memberUid"),
                "RFC 2307 search must query memberUid"
            );
            tls.write_all(&make_search_entry(2, "cn=ops,ou=groups,dc=corp", "ops"))
                .unwrap();
            tls.write_all(&make_ldap_done(2, 0x65, 0)).unwrap();
            tls.flush().unwrap();
            let _ = read_ldap_frame(&mut tls);
        });

        let tls_cfg = build_tls13_pinned_config(ca_der.clone(), &ca_pin).unwrap();
        let posix_groups = authenticate_and_resolve_groups(
            &[format!("ldaps://127.0.0.1:{posix_port}")],
            tls_cfg,
            "alice",
            Zeroizing::new("Pass123!".into()),
            "ou=groups,dc=corp",
            LdapsSchema::Rfc2307Posix,
            None,
            Utc::now(),
        )
        .expect("RFC 2307 POSIX group lookup must succeed");
        assert_eq!(posix_groups, vec!["ops"]);
        h1.join().unwrap();

        // 2. Rejected BindResponse (resultCode=49 invalidCredentials) returns BindRejected(49)
        //    immediately without failing over to the second DC.
        let dc1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let dc1_port = dc1.local_addr().unwrap().port();
        let dc2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let dc2_port = dc2.local_addr().unwrap().port();
        let dc2_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dc2_called_flag = Arc::clone(&dc2_called);

        let srv_cfg_2 = Arc::clone(&server_cfg);
        let h2 = thread::spawn(move || {
            let (tcp, _) = dc1.accept().unwrap();
            let conn = rustls::ServerConnection::new(srv_cfg_2).unwrap();
            let mut tls = StreamOwned::new(conn, tcp);
            let _bind = read_ldap_frame(&mut tls).unwrap();
            tls.write_all(&make_ldap_done(1, 0x61, 49)).unwrap();
            tls.flush().unwrap();
        });

        dc2.set_nonblocking(true).unwrap();
        let tls_cfg_2 = build_tls13_pinned_config(ca_der, &ca_pin).unwrap();
        let err = authenticate_and_resolve_groups(
            &[
                format!("ldaps://127.0.0.1:{dc1_port}"),
                format!("ldaps://127.0.0.1:{dc2_port}"),
            ],
            tls_cfg_2,
            "CN=alice,DC=corp",
            Zeroizing::new("wrong-pass".into()),
            "DC=corp",
            LdapsSchema::AdMemberof,
            None,
            Utc::now(),
        )
        .expect_err("invalid credentials must fail");
        if dc2.accept().is_ok() {
            dc2_called_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        assert!(matches!(err, LdapsError::BindRejected(49)));
        assert!(
            !dc2_called.load(std::sync::atomic::Ordering::SeqCst),
            "must not fail over to DC2 after BindRejected(49)"
        );
        h2.join().unwrap();
    }
}
