//! Strict USBGuard drop-in validator for `/etc/usbguard/rules.d/90-enterprise.conf`.
//!
//! Accepts ONLY explicit `allow id <VID>:<PID>` rules with 4 hex digits each (and
//! rejects wildcard `allow`, `allow *`, shell metacharacters, control characters,
//! or broad class/interface-only directives).

use std::collections::BTreeSet;
use thiserror::Error;

/// Maximum number of explicit enterprise USBGuard rules permitted in a drop-in.
pub const MAX_USBGUARD_RULES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UsbGuardRuleError {
    #[error("USBGuard rule is empty")]
    Empty,
    #[error("USBGuard rule contains forbidden control, non-ASCII, or shell character: {0:?}")]
    ForbiddenCharacter(char),
    #[error("USBGuard rule must start with exact 'allow id <VID>:<PID>'")]
    InvalidPrefix,
    #[error("USBGuard rule must specify exact 4-hex-digit VID:PID (wildcards rejected): {0}")]
    InvalidVidPid(String),
    #[error("USBGuard rule contains unexpected trailing tokens: {0}")]
    TrailingTokens(String),
    #[error("USBGuard drop-in rule count {count} exceeds maximum {max}")]
    TooManyRules { count: usize, max: usize },
}

/// Validates a single USBGuard allowlist rule and returns its canonical lowercase form.
pub fn validate_usbguard_rule(raw: &str) -> Result<String, UsbGuardRuleError> {
    if raw.is_empty() {
        return Err(UsbGuardRuleError::Empty);
    }

    for ch in raw.chars() {
        if !ch.is_ascii()
            || ch.is_control()
            || matches!(
                ch,
                ';' | '|' | '&' | '$' | '`' | '>' | '<' | '(' | ')' | '{' | '}' | '\\' | '"' | '\''
            )
        {
            return Err(UsbGuardRuleError::ForbiddenCharacter(ch));
        }
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UsbGuardRuleError::Empty);
    }

    let mut parts = trimmed.split_ascii_whitespace();
    let kw_allow = parts.next().ok_or(UsbGuardRuleError::InvalidPrefix)?;
    let kw_id = parts.next().ok_or(UsbGuardRuleError::InvalidPrefix)?;
    if kw_allow != "allow" || kw_id != "id" {
        return Err(UsbGuardRuleError::InvalidPrefix);
    }

    let vid_pid = parts.next().ok_or(UsbGuardRuleError::InvalidPrefix)?;
    if let Some(extra) = parts.next() {
        return Err(UsbGuardRuleError::TrailingTokens(extra.to_string()));
    }

    let (vid, pid) = vid_pid
        .split_once(':')
        .ok_or_else(|| UsbGuardRuleError::InvalidVidPid(vid_pid.to_string()))?;

    if vid.len() != 4
        || pid.len() != 4
        || !vid.bytes().all(|b| b.is_ascii_hexdigit())
        || !pid.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(UsbGuardRuleError::InvalidVidPid(vid_pid.to_string()));
    }

    Ok(format!(
        "allow id {}:{}",
        vid.to_ascii_lowercase(),
        pid.to_ascii_lowercase()
    ))
}

/// Validates a full batch of enterprise USBGuard rules, deduplicates identical entries
/// preserving deterministic order, enforces `MAX_USBGUARD_RULES`, and renders LF-only content.
pub fn render_usbguard_dropin(rules: &[String]) -> Result<String, UsbGuardRuleError> {
    if rules.len() > MAX_USBGUARD_RULES {
        return Err(UsbGuardRuleError::TooManyRules {
            count: rules.len(),
            max: MAX_USBGUARD_RULES,
        });
    }
    let mut seen = BTreeSet::new();
    let mut out = String::from("# Managed by titanium-entd (strict explicit VID:PID allowlist)\n");
    for rule in rules {
        let canonical = validate_usbguard_rule(rule)?;
        if seen.insert(canonical.clone()) {
            out.push_str(&canonical);
            out.push('\n');
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_explicit_hex_vid_pid_rules() {
        assert_eq!(
            validate_usbguard_rule("allow id 1050:0407").unwrap(),
            "allow id 1050:0407"
        );
        assert_eq!(
            validate_usbguard_rule("allow id 1050:040A").unwrap(),
            "allow id 1050:040a"
        );
        let dropin = render_usbguard_dropin(&[
            "allow id 1050:0407".to_string(),
            "allow id 04F3:2A1B".to_string(),
        ])
        .unwrap();
        assert!(!dropin.contains('\r'));
        assert!(dropin.contains("allow id 1050:0407\nallow id 04f3:2a1b\n"));
    }

    #[test]
    fn rejects_wildcards_shell_chars_and_broad_rules() {
        for bad in [
            "",
            "   ",
            "allow",
            "allow *",
            "allow id *:*",
            "allow id 1050:*",
            "allow id *:0407",
            "allow id 1050:040",
            "allow id 1050:04070",
            "allow id 1050:zzzz",
            "allow with-interface equals { 03:00:* }",
            "allow id 1050:0407; rm -rf /",
            "allow id 1050:0407\nallow *",
            "allow id 1050:0407 $(id)",
            "allow id 1050:0407 `whoami`",
            "allow id 1050:0407 serial \"*\"",
            "allow id 1050:0407 extra",
            "reject id 1050:0407",
        ] {
            assert!(
                validate_usbguard_rule(bad).is_err(),
                "expected rejection for rule: {bad:?}"
            );
        }
    }
}
