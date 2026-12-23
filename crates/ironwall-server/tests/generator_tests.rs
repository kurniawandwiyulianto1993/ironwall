#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironwall_server::generator::{render_nftables_conf, ServerConfigProfile};
use ironwall_server::resolver::{
    resolve_server_sets, EntryAction, EntryScope, LogicalSet, ScopedSetEntry,
};

#[test]
fn renders_web_server_profile_matching_baseline_structure() {
    let profile = ServerConfigProfile {
        ssh_port: 22,
        ssh_knock_port: 2222,
        snmp_port: 161,
        enable_public_udp: false,
        enable_port_knock: true,
        enable_trap_ban: true,
    };

    let entries = vec![
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Staff,
            value: "203.0.113.10".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Staff,
            value: "2001:db8::/48".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Group(1),
            set: LogicalSet::PublicTcpPorts,
            value: "80".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Group(1),
            set: LogicalSet::PublicTcpPorts,
            value: "443".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::TrapTcpPorts,
            value: "23".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::TrapTcpPorts,
            value: "3389".to_string(),
            action: EntryAction::Include,
        },
    ];

    let resolved = resolve_server_sets(&entries).unwrap();
    let conf = render_nftables_conf(&profile, &resolved).unwrap();

    // Baseline invariants from nftables.conf
    assert!(conf.starts_with("#!/usr/sbin/nft -f\n"));
    assert!(conf.contains("flush ruleset"));
    assert!(conf.contains("define SSH_PORT = 22"));
    assert!(conf.contains("define SSH_KNOCK_PORT = 2222"));
    assert!(conf.contains("define SNMP_PORT = 161"));
    assert!(conf.contains("table inet filter {"));
    assert!(conf.contains("set public_tcp_ports {"));
    assert!(conf.contains("elements = { 443, 80 }"));
    assert!(conf.contains("set staff_ips {"));
    assert!(conf.contains("elements = { 203.0.113.10 }"));
    assert!(conf.contains("set staff_ipv6 {"));
    assert!(conf.contains("elements = { 2001:db8::/48 }"));
    assert!(conf.contains("set trap_tcp_ports {"));
    assert!(conf.contains("elements = { 23, 3389 }"));
    assert!(conf.contains("set banned_ips {"));
    assert!(conf.contains("set banned_ipv6 {"));
    assert!(conf.contains("chain port_knock {"));
    assert!(conf.contains("type filter hook input priority filter; policy drop;"));
    assert!(conf.contains("ct state established,related accept"));
    assert!(conf.contains("ct state invalid drop"));
    assert!(conf.contains("meta nfproto ipv4 udp sport 67 udp dport 68 accept"));
    assert!(conf.contains("ip saddr @banned_ips meta l4proto tcp reject with tcp reset"));
    assert!(conf.contains(
        "tcp dport @internal_tcp_ports limit rate 10/minute log prefix \"nft-internal-deny: \""
    ));
    assert!(conf.contains("meta nfproto ipv4 tcp dport @trap_tcp_ports limit rate 10/minute log prefix \"nft-trap-ban: \""));
    assert!(conf.contains("meta l4proto tcp reject with tcp reset"));
    assert!(conf.contains("type filter hook forward priority filter; policy drop;"));
    assert!(conf.contains("type filter hook output priority filter; policy accept;"));
    assert!(!conf.contains("udp dport @public_udp_ports accept"));

    // Deterministic rendering
    let conf_again = render_nftables_conf(&profile, &resolved).unwrap();
    assert_eq!(conf, conf_again);
}

#[test]
fn renders_db_server_profile_with_internal_clients_and_ports() {
    let profile = ServerConfigProfile::default();
    let entries = vec![
        ScopedSetEntry {
            scope: EntryScope::Group(2),
            set: LogicalSet::InternalClient,
            value: "10.10.2.0/24".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Group(2),
            set: LogicalSet::InternalClient,
            value: "fd00:10::/64".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Server(5),
            set: LogicalSet::InternalTcpPorts,
            value: "5432".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Server(5),
            set: LogicalSet::MetricsTcpPorts,
            value: "9100".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Monitoring,
            value: "10.10.20.5".to_string(),
            action: EntryAction::Include,
        },
    ];

    let resolved = resolve_server_sets(&entries).unwrap();
    let conf = render_nftables_conf(&profile, &resolved).unwrap();

    assert!(conf.contains("set internal_client_ips {"));
    assert!(conf.contains("elements = { 10.10.2.0/24 }"));
    assert!(conf.contains("set internal_client_ipv6 {"));
    assert!(conf.contains("elements = { fd00:10::/64 }"));
    assert!(conf.contains("set internal_tcp_ports {"));
    assert!(conf.contains("elements = { 5432 }"));
    assert!(conf.contains("set metrics_tcp_ports {"));
    assert!(conf.contains("elements = { 9100 }"));
    assert!(conf.contains("ip saddr @internal_client_ips tcp dport @internal_tcp_ports accept"));
    assert!(conf.contains("nft-internal-deny: "));
}

#[test]
fn renders_bastion_profile_with_custom_ports_and_public_udp() {
    let profile = ServerConfigProfile {
        ssh_port: 2200,
        ssh_knock_port: 22220,
        snmp_port: 1161,
        enable_public_udp: true,
        enable_port_knock: true,
        enable_trap_ban: true,
    };

    let entries = vec![
        ScopedSetEntry {
            scope: EntryScope::Server(9),
            set: LogicalSet::PublicUdpPorts,
            value: "51820".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Bastion,
            value: "203.0.113.50".to_string(),
            action: EntryAction::Include,
        },
    ];

    let resolved = resolve_server_sets(&entries).unwrap();
    let conf = render_nftables_conf(&profile, &resolved).unwrap();

    assert!(conf.contains("define SSH_PORT = 2200"));
    assert!(conf.contains("define SSH_KNOCK_PORT = 22220"));
    assert!(conf.contains("define SNMP_PORT = 1161"));
    assert!(conf.contains("set public_udp_ports {"));
    assert!(conf.contains("elements = { 51820 }"));
    assert!(conf.contains("udp dport @public_udp_ports accept"));
    assert!(conf.contains("set bastion_ips {"));
    assert!(conf.contains("elements = { 203.0.113.50 }"));
}

#[test]
fn includes_permanent_dhcpv4_client_rule_in_input_chain_across_profiles() {
    let empty = resolve_server_sets(&[]).unwrap();
    let dhcp_rule = "meta nfproto ipv4 udp sport 67 udp dport 68 accept";

    let profiles = [
        ServerConfigProfile::default(),
        ServerConfigProfile {
            enable_public_udp: false,
            enable_port_knock: false,
            enable_trap_ban: false,
            ..ServerConfigProfile::default()
        },
        ServerConfigProfile {
            enable_public_udp: true,
            enable_port_knock: true,
            enable_trap_ban: true,
            ..ServerConfigProfile::default()
        },
    ];

    for profile in profiles {
        let conf = render_nftables_conf(&profile, &empty).unwrap();

        let input_start = conf
            .find("chain input {")
            .expect("chain input should exist");
        let forward_start = conf
            .find("chain forward {")
            .expect("chain forward should exist");
        let input_chain = &conf[input_start..forward_start];

        let icmpv6_pos = input_chain
            .find("nd-neighbor-advert")
            .expect("ICMPv6 block should exist in chain input");
        let dhcp_pos = input_chain
            .find(dhcp_rule)
            .expect("DHCPv4 client rule should exist in chain input");
        let next_rule_marker = if profile.enable_port_knock {
            "ip saddr @knock_allowed_ips tcp dport { $SSH_PORT, $SSH_KNOCK_PORT } accept"
        } else {
            "ip saddr @staff_ips tcp dport $SSH_PORT accept"
        };
        let next_rule_pos = input_chain
            .find(next_rule_marker)
            .expect("SSH or port-knocking rule should exist in chain input");

        assert!(
            icmpv6_pos < dhcp_pos && dhcp_pos < next_rule_pos,
            "DHCPv4 rule must appear after ICMPv6 block and before port-knocking/SSH rules"
        );
        assert!(!conf.contains("udp sport 547"));
        assert!(!conf.contains("udp dport 546"));
    }
}

#[test]
fn rejects_zero_port_in_server_profile() {
    let bad = ServerConfigProfile {
        ssh_port: 0,
        ..ServerConfigProfile::default()
    };
    let empty = resolve_server_sets(&[]).unwrap();
    assert!(render_nftables_conf(&bad, &empty).is_err());
}

#[test]
fn renders_permanent_blocked_sets_and_early_drop_rules_independent_of_trap_ban() {
    let profile = ServerConfigProfile {
        enable_trap_ban: false,
        enable_port_knock: false,
        enable_public_udp: false,
        ..ServerConfigProfile::default()
    };

    let entries = vec![
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Blocked,
            value: "198.51.100.0/24".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Global,
            set: LogicalSet::Blocked,
            value: "203.0.113.99".to_string(),
            action: EntryAction::Include,
        },
        ScopedSetEntry {
            scope: EntryScope::Group(1),
            set: LogicalSet::Blocked,
            value: "2001:db8:bad::/48".to_string(),
            action: EntryAction::Include,
        },
    ];

    let resolved = resolve_server_sets(&entries).unwrap();
    let conf = render_nftables_conf(&profile, &resolved).unwrap();

    // Independent of enable_trap_ban: banned_ips is omitted, blocked_ips/blocked_ipv6 remain
    assert!(!conf.contains("set banned_ips {"));
    assert!(conf.contains(
        "    set blocked_ips {\n        type ipv4_addr\n        flags interval\n        elements = { 198.51.100.0/24, 203.0.113.99 }\n    }"
    ));
    assert!(conf.contains(
        "    set blocked_ipv6 {\n        type ipv6_addr\n        flags interval\n        elements = { 2001:db8:bad::/48 }\n    }"
    ));

    let input_start = conf
        .find("chain input {")
        .expect("chain input should exist");
    let forward_start = conf
        .find("chain forward {")
        .expect("chain forward should exist");
    let input_chain = &conf[input_start..forward_start];

    let lo_pos = input_chain
        .find(r#"iif "lo" accept"#)
        .expect("loopback rule should exist");
    let blocked_v4_pos = input_chain
        .find("ip saddr @blocked_ips drop")
        .expect("blocked_ips drop rule should exist");
    let blocked_v6_pos = input_chain
        .find("ip6 saddr @blocked_ipv6 drop")
        .expect("blocked_ipv6 drop rule should exist");
    let established_pos = input_chain
        .find("ct state established,related accept")
        .expect("established,related rule should exist");

    assert!(
        lo_pos < blocked_v4_pos
            && blocked_v4_pos < blocked_v6_pos
            && blocked_v6_pos < established_pos,
        "blocked_ips/blocked_ipv6 drop rules must appear right after iif \"lo\" accept and before ct state established,related accept"
    );
}

#[test]
fn uses_one_hour_timeout_for_trap_auto_ban_sets_and_rules() {
    let profile = ServerConfigProfile {
        enable_trap_ban: true,
        ..ServerConfigProfile::default()
    };
    let empty = resolve_server_sets(&[]).unwrap();
    let conf = render_nftables_conf(&profile, &empty).unwrap();

    assert!(conf.contains(
        "    set banned_ips {\n        type ipv4_addr\n        flags dynamic, timeout\n        timeout 1h\n    }"
    ));
    assert!(conf.contains(
        "    set banned_ipv6 {\n        type ipv6_addr\n        flags dynamic, timeout\n        timeout 1h\n    }"
    ));
    assert!(conf.contains("add @banned_ips { ip saddr timeout 1h }"));
    assert!(conf.contains("add @banned_ipv6 { ip6 saddr timeout 1h }"));
    assert!(!conf.contains("timeout 8m"));
}
