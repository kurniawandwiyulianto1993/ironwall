#![allow(clippy::unwrap_used, clippy::expect_used)]

use ironwall_shared::models::{IpFamily, SetName};
use ironwall_shared::validation::{
    validate_ip_or_cidr, validate_port_spec, validate_set_entry, ValidatedPortSpec, ValidationError,
};

#[test]
fn accepts_single_ipv4_and_detects_family() {
    let entry = validate_ip_or_cidr("203.0.113.10").unwrap();
    assert_eq!(entry.family, IpFamily::Ipv4);
    assert_eq!(entry.canonical, "203.0.113.10");
}

#[test]
fn accepts_ipv4_cidr_and_normalizes_network() {
    let entry = validate_ip_or_cidr("192.168.10.0/24").unwrap();
    assert_eq!(entry.family, IpFamily::Ipv4);
    assert_eq!(entry.canonical, "192.168.10.0/24");

    let host_bits = validate_ip_or_cidr("192.168.10.42/24").unwrap();
    assert_eq!(host_bits.family, IpFamily::Ipv4);
    assert_eq!(host_bits.canonical, "192.168.10.0/24");
}

#[test]
fn accepts_single_ipv6_and_detects_family() {
    let entry = validate_ip_or_cidr("2001:0db8::0001").unwrap();
    assert_eq!(entry.family, IpFamily::Ipv6);
    assert_eq!(entry.canonical, "2001:db8::1");
}

#[test]
fn accepts_ipv6_cidr_and_detects_family() {
    let entry = validate_ip_or_cidr("2001:db8:1::/48").unwrap();
    assert_eq!(entry.family, IpFamily::Ipv6);
    assert_eq!(entry.canonical, "2001:db8:1::/48");
}

#[test]
fn rejects_malicious_and_invalid_ip_inputs() {
    let bad_inputs = [
        "",
        "   ",
        "203.0.113.10\nflush ruleset",
        "203.0.113.10; flush ruleset",
        "203.0.113.10 { accept }",
        "203.0.113.10}",
        "203.0.113.10#comment",
        "203.0.113.10/33",
        "2001:db8::/129",
        "999.999.999.999",
        "not-an-ip",
        " 203.0.113.10",
        "203.0.113.10 ",
        "203.0.113.10\r\n",
    ];

    for bad in bad_inputs {
        assert!(
            validate_ip_or_cidr(bad).is_err(),
            "expected error for malicious/invalid IP input: {bad:?}"
        );
    }
}

#[test]
fn accepts_valid_single_ports_and_ranges() {
    assert_eq!(
        validate_port_spec("1").unwrap(),
        ValidatedPortSpec::Single(1)
    );
    assert_eq!(
        validate_port_spec("443").unwrap(),
        ValidatedPortSpec::Single(443)
    );
    assert_eq!(
        validate_port_spec("65535").unwrap(),
        ValidatedPortSpec::Single(65535)
    );
    assert_eq!(
        validate_port_spec("8000-8080").unwrap(),
        ValidatedPortSpec::Range {
            start: 8000,
            end: 8080
        }
    );
    assert_eq!(
        validate_port_spec("8000-8080").unwrap().canonical(),
        "8000-8080"
    );
    assert_eq!(validate_port_spec("443").unwrap().canonical(), "443");
}

#[test]
fn rejects_invalid_and_malicious_port_inputs() {
    let bad_ports = [
        "",
        "0",
        "65536",
        "-1",
        "8080-80",
        "80-80",
        "0-80",
        "80-65536",
        "80-90-100",
        "80\n443",
        "80; flush ruleset",
        "80 { accept }",
        "80}",
        " 80",
        "80 ",
        "http",
    ];

    for bad in bad_ports {
        assert!(
            validate_port_spec(bad).is_err(),
            "expected error for invalid/malicious port input: {bad:?}"
        );
    }

    assert_eq!(
        validate_port_spec("8080-80"),
        Err(ValidationError::InvalidPortRange {
            start: 8080,
            end: 80
        })
    );
}

#[test]
fn validates_entries_against_set_kind() {
    assert_eq!(
        validate_set_entry(SetName::StaffIps, "203.0.113.10").unwrap(),
        "203.0.113.10"
    );
    assert_eq!(
        validate_set_entry(SetName::StaffIpv6, "2001:db8::/48").unwrap(),
        "2001:db8::/48"
    );
    assert_eq!(
        validate_set_entry(SetName::PublicTcpPorts, "8000-8080").unwrap(),
        "8000-8080"
    );

    // Mismatched families must be rejected
    assert!(validate_set_entry(SetName::StaffIps, "2001:db8::1").is_err());
    assert!(validate_set_entry(SetName::StaffIpv6, "203.0.113.10").is_err());
    assert!(validate_set_entry(SetName::PublicTcpPorts, "203.0.113.10").is_err());
    assert!(validate_set_entry(SetName::StaffIps, "443").is_err());
}
