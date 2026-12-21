use std::net::IpAddr;

use ipnet::IpNet;
use thiserror::Error;

use crate::models::{IpFamily, SetKind, SetName};

/// Errors produced when validating untrusted firewall input.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("input must not be empty")]
    EmptyInput,
    #[error("input contains forbidden character: {0:?}")]
    ForbiddenCharacter(char),
    #[error("invalid IP address or CIDR notation: {0}")]
    InvalidIpOrCidr(String),
    #[error("invalid port specification: {0}")]
    InvalidPort(String),
    #[error("invalid port range {start}-{end}: start must be strictly less than end")]
    InvalidPortRange { start: u16, end: u16 },
    #[error("entry family {actual:?} does not match set {set} (expected {expected:?})")]
    FamilyMismatch {
        set: SetName,
        expected: SetKind,
        actual: IpFamily,
    },
}

/// Validated IP address or CIDR prefix with auto-detected [`IpFamily`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedIpEntry {
    pub family: IpFamily,
    pub net: IpNet,
    pub canonical: String,
}

/// Validated TCP/UDP port or inclusive port range (`1..=65535`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidatedPortSpec {
    Single(u16),
    Range { start: u16, end: u16 },
}

impl ValidatedPortSpec {
    /// Returns the canonical `nftables` representation (`"443"` or `"8000-8080"`).
    pub fn canonical(&self) -> String {
        match self {
            Self::Single(p) => p.to_string(),
            Self::Range { start, end } => format!("{start}-{end}"),
        }
    }
}

/// Rejects empty strings, whitespace, control characters, and `nftables` syntax delimiters.
fn reject_dangerous_chars(input: &str) -> Result<(), ValidationError> {
    if input.is_empty() {
        return Err(ValidationError::EmptyInput);
    }

    for ch in input.chars() {
        if ch.is_whitespace()
            || ch.is_control()
            || matches!(
                ch,
                '{' | '}' | ';' | '#' | '"' | '\'' | '\\' | '$' | '@' | ',' | '`'
            )
        {
            return Err(ValidationError::ForbiddenCharacter(ch));
        }
    }

    Ok(())
}

/// Validates a single IPv4/IPv6 address or CIDR prefix and auto-detects its [`IpFamily`].
pub fn validate_ip_or_cidr(input: &str) -> Result<ValidatedIpEntry, ValidationError> {
    reject_dangerous_chars(input)?;

    if input.contains('/') {
        let net: IpNet = input
            .parse::<IpNet>()
            .map_err(|_| ValidationError::InvalidIpOrCidr(input.to_string()))?
            .trunc();
        let family = match net {
            IpNet::V4(_) => IpFamily::Ipv4,
            IpNet::V6(_) => IpFamily::Ipv6,
        };
        let canonical = net.to_string();
        Ok(ValidatedIpEntry {
            family,
            net,
            canonical,
        })
    } else {
        let addr: IpAddr = input
            .parse()
            .map_err(|_| ValidationError::InvalidIpOrCidr(input.to_string()))?;
        let family = match addr {
            IpAddr::V4(_) => IpFamily::Ipv4,
            IpAddr::V6(_) => IpFamily::Ipv6,
        };
        Ok(ValidatedIpEntry {
            family,
            net: IpNet::from(addr),
            canonical: addr.to_string(),
        })
    }
}

fn parse_nonzero_port(raw: &str) -> Result<u16, ValidationError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ValidationError::InvalidPort(raw.to_string()));
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| ValidationError::InvalidPort(raw.to_string()))?;
    if port == 0 {
        return Err(ValidationError::InvalidPort(raw.to_string()));
    }
    Ok(port)
}

/// Validates a single port (`1..=65535`) or a strictly ascending port range (`start-end`).
pub fn validate_port_spec(input: &str) -> Result<ValidatedPortSpec, ValidationError> {
    reject_dangerous_chars(input)?;

    if let Some((start_raw, end_raw)) = input.split_once('-') {
        if end_raw.contains('-') {
            return Err(ValidationError::InvalidPort(input.to_string()));
        }
        let start = parse_nonzero_port(start_raw)?;
        let end = parse_nonzero_port(end_raw)?;
        if start >= end {
            return Err(ValidationError::InvalidPortRange { start, end });
        }
        Ok(ValidatedPortSpec::Range { start, end })
    } else {
        let port = parse_nonzero_port(input)?;
        Ok(ValidatedPortSpec::Single(port))
    }
}

/// Validates an untrusted element string against the expected type of a target [`SetName`],
/// returning its canonical `nftables`-safe representation.
pub fn validate_set_entry(set: SetName, input: &str) -> Result<String, ValidationError> {
    match set.set_kind() {
        SetKind::Port => Ok(validate_port_spec(input)?.canonical()),
        SetKind::Ipv4 => {
            let entry = validate_ip_or_cidr(input)?;
            if entry.family != IpFamily::Ipv4 {
                return Err(ValidationError::FamilyMismatch {
                    set,
                    expected: SetKind::Ipv4,
                    actual: entry.family,
                });
            }
            Ok(entry.canonical)
        }
        SetKind::Ipv6 => {
            let entry = validate_ip_or_cidr(input)?;
            if entry.family != IpFamily::Ipv6 {
                return Err(ValidationError::FamilyMismatch {
                    set,
                    expected: SetKind::Ipv6,
                    actual: entry.family,
                });
            }
            Ok(entry.canonical)
        }
    }
}
