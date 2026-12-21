#![allow(clippy::unwrap_used)]

use std::str::FromStr;

use ironwall_shared::models::{ApplyMode, IpFamily, SetDelta, SetKind, SetName};

#[test]
fn set_name_display_and_from_str_roundtrip() {
    let all = [
        (SetName::PublicTcpPorts, "public_tcp_ports", SetKind::Port),
        (SetName::PublicUdpPorts, "public_udp_ports", SetKind::Port),
        (SetName::StaffIps, "staff_ips", SetKind::Ipv4),
        (SetName::StaffIpv6, "staff_ipv6", SetKind::Ipv6),
        (SetName::OfficeIps, "office_ips", SetKind::Ipv4),
        (SetName::OfficeIpv6, "office_ipv6", SetKind::Ipv6),
        (SetName::BastionIps, "bastion_ips", SetKind::Ipv4),
        (SetName::BastionIpv6, "bastion_ipv6", SetKind::Ipv6),
        (SetName::MonitoringIps, "monitoring_ips", SetKind::Ipv4),
        (SetName::MonitoringIpv6, "monitoring_ipv6", SetKind::Ipv6),
        (SetName::MetricsTcpPorts, "metrics_tcp_ports", SetKind::Port),
        (
            SetName::InternalClientIps,
            "internal_client_ips",
            SetKind::Ipv4,
        ),
        (
            SetName::InternalClientIpv6,
            "internal_client_ipv6",
            SetKind::Ipv6,
        ),
        (
            SetName::InternalTcpPorts,
            "internal_tcp_ports",
            SetKind::Port,
        ),
        (SetName::TrapTcpPorts, "trap_tcp_ports", SetKind::Port),
        (SetName::KnockAllowedIps, "knock_allowed_ips", SetKind::Ipv4),
        (
            SetName::KnockAllowedIpv6,
            "knock_allowed_ipv6",
            SetKind::Ipv6,
        ),
        (SetName::BannedIps, "banned_ips", SetKind::Ipv4),
        (SetName::BannedIpv6, "banned_ipv6", SetKind::Ipv6),
        (SetName::BlockedIps, "blocked_ips", SetKind::Ipv4),
        (SetName::BlockedIpv6, "blocked_ipv6", SetKind::Ipv6),
    ];

    for (variant, expected_name, expected_kind) in all {
        assert_eq!(variant.to_string(), expected_name);
        assert_eq!(variant.as_nft_name(), expected_name);
        assert_eq!(variant.set_kind(), expected_kind);
        assert_eq!(SetName::from_str(expected_name).unwrap(), variant);
    }

    assert!(SetName::from_str("nonexistent_set").is_err());
    assert_eq!(IpFamily::Ipv4, IpFamily::Ipv4);
    assert_eq!(ApplyMode::FullReload, ApplyMode::FullReload);
}

#[test]
fn set_delta_serde_roundtrip() {
    let delta = SetDelta {
        set_name: SetName::StaffIps,
        add: vec!["203.0.113.10".to_string()],
        remove: vec!["198.51.100.2".to_string()],
    };
    let json = serde_json::to_string(&delta).unwrap();
    let decoded: SetDelta = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, delta);
}
