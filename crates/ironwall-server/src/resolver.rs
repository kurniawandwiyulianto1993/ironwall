use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;

use ironwall_shared::models::{IpFamily, SetName};
use ironwall_shared::validation::{validate_ip_or_cidr, validate_port_spec, ValidationError};
use thiserror::Error;

/// All managed static/runtime-configurable sets produced by the 3-layer resolver.
pub const MANAGED_SETS: &[SetName] = &[
    SetName::PublicTcpPorts,
    SetName::PublicUdpPorts,
    SetName::StaffIps,
    SetName::StaffIpv6,
    SetName::OfficeIps,
    SetName::OfficeIpv6,
    SetName::BastionIps,
    SetName::BastionIpv6,
    SetName::MonitoringIps,
    SetName::MonitoringIpv6,
    SetName::MetricsTcpPorts,
    SetName::InternalClientIps,
    SetName::InternalClientIpv6,
    SetName::InternalTcpPorts,
    SetName::TrapTcpPorts,
    SetName::BlockedIps,
    SetName::BlockedIpv6,
];

/// Scope layer in the 3-tier inheritance hierarchy: Global -> Group -> Server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryScope {
    Global,
    Group(i64),
    Server(i64),
}

/// Whether a scoped entry adds or removes an element from the effective set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryAction {
    Include,
    Exclude,
}

/// Logical set identifier allowing automatic IPv4/IPv6 routing for IP sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogicalSet {
    Staff,
    Office,
    Bastion,
    Monitoring,
    InternalClient,
    PublicTcpPorts,
    PublicUdpPorts,
    MetricsTcpPorts,
    InternalTcpPorts,
    TrapTcpPorts,
    Blocked,
}

impl LogicalSet {
    /// Validates and canonicalizes a raw entry value, returning its target IPv4/IPv6/port `SetName`.
    pub fn validate_entry_value(&self, raw: &str) -> Result<(SetName, String), ValidationError> {
        self.resolve_target_and_value(raw)
    }

    fn resolve_target_and_value(&self, raw: &str) -> Result<(SetName, String), ValidationError> {
        match self {
            Self::Staff => {
                let parsed = validate_ip_or_cidr(raw)?;
                let target = match parsed.family {
                    IpFamily::Ipv4 => SetName::StaffIps,
                    IpFamily::Ipv6 => SetName::StaffIpv6,
                };
                Ok((target, parsed.canonical))
            }
            Self::Office => {
                let parsed = validate_ip_or_cidr(raw)?;
                let target = match parsed.family {
                    IpFamily::Ipv4 => SetName::OfficeIps,
                    IpFamily::Ipv6 => SetName::OfficeIpv6,
                };
                Ok((target, parsed.canonical))
            }
            Self::Bastion => {
                let parsed = validate_ip_or_cidr(raw)?;
                let target = match parsed.family {
                    IpFamily::Ipv4 => SetName::BastionIps,
                    IpFamily::Ipv6 => SetName::BastionIpv6,
                };
                Ok((target, parsed.canonical))
            }
            Self::Monitoring => {
                let parsed = validate_ip_or_cidr(raw)?;
                let target = match parsed.family {
                    IpFamily::Ipv4 => SetName::MonitoringIps,
                    IpFamily::Ipv6 => SetName::MonitoringIpv6,
                };
                Ok((target, parsed.canonical))
            }
            Self::InternalClient => {
                let parsed = validate_ip_or_cidr(raw)?;
                let target = match parsed.family {
                    IpFamily::Ipv4 => SetName::InternalClientIps,
                    IpFamily::Ipv6 => SetName::InternalClientIpv6,
                };
                Ok((target, parsed.canonical))
            }
            Self::Blocked => {
                let parsed = validate_ip_or_cidr(raw)?;
                let target = match parsed.family {
                    IpFamily::Ipv4 => SetName::BlockedIps,
                    IpFamily::Ipv6 => SetName::BlockedIpv6,
                };
                Ok((target, parsed.canonical))
            }
            Self::PublicTcpPorts => Ok((
                SetName::PublicTcpPorts,
                validate_port_spec(raw)?.canonical(),
            )),
            Self::PublicUdpPorts => Ok((
                SetName::PublicUdpPorts,
                validate_port_spec(raw)?.canonical(),
            )),
            Self::MetricsTcpPorts => Ok((
                SetName::MetricsTcpPorts,
                validate_port_spec(raw)?.canonical(),
            )),
            Self::InternalTcpPorts => Ok((
                SetName::InternalTcpPorts,
                validate_port_spec(raw)?.canonical(),
            )),
            Self::TrapTcpPorts => Ok((SetName::TrapTcpPorts, validate_port_spec(raw)?.canonical())),
        }
    }
}

impl FromStr for LogicalSet {
    type Err = ResolverError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "staff" | "staff_ips" | "staff_ipv6" => Ok(Self::Staff),
            "office" | "office_ips" | "office_ipv6" => Ok(Self::Office),
            "bastion" | "bastion_ips" | "bastion_ipv6" => Ok(Self::Bastion),
            "monitoring" | "monitoring_ips" | "monitoring_ipv6" => Ok(Self::Monitoring),
            "internal_client" | "internal_client_ips" | "internal_client_ipv6" => {
                Ok(Self::InternalClient)
            }
            "public_tcp_ports" => Ok(Self::PublicTcpPorts),
            "public_udp_ports" => Ok(Self::PublicUdpPorts),
            "metrics_tcp_ports" => Ok(Self::MetricsTcpPorts),
            "internal_tcp_ports" => Ok(Self::InternalTcpPorts),
            "trap_tcp_ports" => Ok(Self::TrapTcpPorts),
            "blocked" | "blocked_ips" | "blocked_ipv6" => Ok(Self::Blocked),
            other => Err(ResolverError::UnknownLogicalSet(other.to_string())),
        }
    }
}

/// A single unscoped or scoped set entry ready for inheritance resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedSetEntry {
    pub scope: EntryScope,
    pub set: LogicalSet,
    pub value: String,
    pub action: EntryAction,
}

/// Errors produced during 3-layer set inheritance resolution.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ResolverError {
    #[error("unknown logical set name: {0}")]
    UnknownLogicalSet(String),
    #[error("invalid set entry value: {0}")]
    Validation(#[from] ValidationError),
}

/// Effective, validated, deduplicated, and sorted `nftables` sets for a single server.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedSets {
    sets: HashMap<SetName, BTreeSet<String>>,
}

impl ResolvedSets {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, set: SetName, value: String) {
        self.sets.entry(set).or_default().insert(value);
    }

    pub fn remove(&mut self, set: SetName, value: &str) {
        if let Some(entries) = self.sets.get_mut(&set) {
            entries.remove(value);
        }
    }

    /// Returns deterministically sorted elements for `set`.
    pub fn elements(&self, set: SetName) -> Vec<String> {
        self.sets
            .get(&set)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns a reference to the underlying sorted set, if present.
    pub fn element_set(&self, set: SetName) -> Option<&BTreeSet<String>> {
        self.sets.get(&set)
    }
}

/// Resolves effective firewall sets using 3-layer inheritance:
/// 1. Global includes (minus Global excludes)
/// 2. Group includes (minus Group excludes)
/// 3. Server includes (minus Server excludes)
///
/// All values are strictly validated and canonicalized via `ironwall-shared`,
/// and IP entries are automatically routed to their IPv4 or IPv6 set.
pub fn resolve_server_sets(entries: &[ScopedSetEntry]) -> Result<ResolvedSets, ResolverError> {
    let mut resolved = ResolvedSets::new();

    // Pre-validate and resolve every entry first so any invalid value fails fast.
    let mut validated: Vec<(u8, EntryAction, SetName, String)> = Vec::with_capacity(entries.len());
    for entry in entries {
        let (target_set, canonical) = entry.set.resolve_target_and_value(&entry.value)?;
        let layer = match entry.scope {
            EntryScope::Global => 0,
            EntryScope::Group(_) => 1,
            EntryScope::Server(_) => 2,
        };
        validated.push((layer, entry.action, target_set, canonical));
    }

    for layer in 0..=2u8 {
        for &(entry_layer, action, target_set, ref canonical) in &validated {
            if entry_layer == layer && action == EntryAction::Include {
                resolved.insert(target_set, canonical.clone());
            }
        }
        for &(entry_layer, action, target_set, ref canonical) in &validated {
            if entry_layer == layer && action == EntryAction::Exclude {
                resolved.remove(target_set, canonical);
            }
        }
    }

    Ok(resolved)
}
