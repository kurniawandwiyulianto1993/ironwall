use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when parsing an unknown or invalid `nftables` set name.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown nftables set name: {0}")]
pub struct ParseSetNameError(pub String);

/// Value category accepted by an `nftables` set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetKind {
    Ipv4,
    Ipv6,
    Port,
}

/// IP address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    Ipv4,
    Ipv6,
}

/// Canonical `nftables` named sets defined in Ironwall's `table inet filter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetName {
    PublicTcpPorts,
    PublicUdpPorts,
    StaffIps,
    StaffIpv6,
    OfficeIps,
    OfficeIpv6,
    BastionIps,
    BastionIpv6,
    MonitoringIps,
    MonitoringIpv6,
    MetricsTcpPorts,
    InternalClientIps,
    InternalClientIpv6,
    InternalTcpPorts,
    TrapTcpPorts,
    KnockAllowedIps,
    KnockAllowedIpv6,
    BannedIps,
    BannedIpv6,
    BlockedIps,
    BlockedIpv6,
}

impl SetName {
    /// Returns the exact set identifier used inside `nftables.conf`.
    pub const fn as_nft_name(&self) -> &'static str {
        match self {
            Self::PublicTcpPorts => "public_tcp_ports",
            Self::PublicUdpPorts => "public_udp_ports",
            Self::StaffIps => "staff_ips",
            Self::StaffIpv6 => "staff_ipv6",
            Self::OfficeIps => "office_ips",
            Self::OfficeIpv6 => "office_ipv6",
            Self::BastionIps => "bastion_ips",
            Self::BastionIpv6 => "bastion_ipv6",
            Self::MonitoringIps => "monitoring_ips",
            Self::MonitoringIpv6 => "monitoring_ipv6",
            Self::MetricsTcpPorts => "metrics_tcp_ports",
            Self::InternalClientIps => "internal_client_ips",
            Self::InternalClientIpv6 => "internal_client_ipv6",
            Self::InternalTcpPorts => "internal_tcp_ports",
            Self::TrapTcpPorts => "trap_tcp_ports",
            Self::KnockAllowedIps => "knock_allowed_ips",
            Self::KnockAllowedIpv6 => "knock_allowed_ipv6",
            Self::BannedIps => "banned_ips",
            Self::BannedIpv6 => "banned_ipv6",
            Self::BlockedIps => "blocked_ips",
            Self::BlockedIpv6 => "blocked_ipv6",
        }
    }

    /// Returns the expected element kind (`ipv4_addr`, `ipv6_addr`, or `inet_service`).
    pub const fn set_kind(&self) -> SetKind {
        match self {
            Self::PublicTcpPorts
            | Self::PublicUdpPorts
            | Self::MetricsTcpPorts
            | Self::InternalTcpPorts
            | Self::TrapTcpPorts => SetKind::Port,
            Self::StaffIps
            | Self::OfficeIps
            | Self::BastionIps
            | Self::MonitoringIps
            | Self::InternalClientIps
            | Self::KnockAllowedIps
            | Self::BannedIps
            | Self::BlockedIps => SetKind::Ipv4,
            Self::StaffIpv6
            | Self::OfficeIpv6
            | Self::BastionIpv6
            | Self::MonitoringIpv6
            | Self::InternalClientIpv6
            | Self::KnockAllowedIpv6
            | Self::BannedIpv6
            | Self::BlockedIpv6 => SetKind::Ipv6,
        }
    }
}

impl fmt::Display for SetName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_nft_name())
    }
}

impl FromStr for SetName {
    type Err = ParseSetNameError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "public_tcp_ports" => Ok(Self::PublicTcpPorts),
            "public_udp_ports" => Ok(Self::PublicUdpPorts),
            "staff_ips" => Ok(Self::StaffIps),
            "staff_ipv6" => Ok(Self::StaffIpv6),
            "office_ips" => Ok(Self::OfficeIps),
            "office_ipv6" => Ok(Self::OfficeIpv6),
            "bastion_ips" => Ok(Self::BastionIps),
            "bastion_ipv6" => Ok(Self::BastionIpv6),
            "monitoring_ips" => Ok(Self::MonitoringIps),
            "monitoring_ipv6" => Ok(Self::MonitoringIpv6),
            "metrics_tcp_ports" => Ok(Self::MetricsTcpPorts),
            "internal_client_ips" => Ok(Self::InternalClientIps),
            "internal_client_ipv6" => Ok(Self::InternalClientIpv6),
            "internal_tcp_ports" => Ok(Self::InternalTcpPorts),
            "trap_tcp_ports" => Ok(Self::TrapTcpPorts),
            "knock_allowed_ips" => Ok(Self::KnockAllowedIps),
            "knock_allowed_ipv6" => Ok(Self::KnockAllowedIpv6),
            "banned_ips" => Ok(Self::BannedIps),
            "banned_ipv6" => Ok(Self::BannedIpv6),
            "blocked_ips" => Ok(Self::BlockedIps),
            "blocked_ipv6" => Ok(Self::BlockedIpv6),
            other => Err(ParseSetNameError(other.to_string())),
        }
    }
}

/// Strategy recorded on a configuration revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyMode {
    FullReload,
    SetDelta,
}

/// Incremental element additions/removals for a single `nftables` named set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetDelta {
    pub set_name: SetName,
    pub add: Vec<String>,
    pub remove: Vec<String>,
}
