use ironwall_shared::models::SetName;
use minijinja::{context, Environment};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::resolver::ResolvedSets;

const NFTABLES_TEMPLATE: &str = include_str!("../templates/nftables.conf.j2");

/// Per-server `define` ports and feature toggles for `nftables.conf` rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfigProfile {
    pub ssh_port: u16,
    pub ssh_knock_port: u16,
    pub snmp_port: u16,
    pub enable_public_udp: bool,
    pub enable_port_knock: bool,
    pub enable_trap_ban: bool,
}

impl Default for ServerConfigProfile {
    fn default() -> Self {
        Self {
            ssh_port: 22,
            ssh_knock_port: 2222,
            snmp_port: 161,
            enable_public_udp: false,
            enable_port_knock: true,
            enable_trap_ban: true,
        }
    }
}

/// Errors produced when rendering `nftables.conf`.
#[derive(Debug, Error)]
pub enum GeneratorError {
    #[error("invalid port value 0 for {0}")]
    InvalidZeroPort(&'static str),
    #[error("template rendering error: {0}")]
    Template(#[from] minijinja::Error),
}

/// Renders a complete, deterministic `nftables.conf` for a target server.
pub fn render_nftables_conf(
    profile: &ServerConfigProfile,
    sets: &ResolvedSets,
) -> Result<String, GeneratorError> {
    if profile.ssh_port == 0 {
        return Err(GeneratorError::InvalidZeroPort("ssh_port"));
    }
    if profile.ssh_knock_port == 0 {
        return Err(GeneratorError::InvalidZeroPort("ssh_knock_port"));
    }
    if profile.snmp_port == 0 {
        return Err(GeneratorError::InvalidZeroPort("snmp_port"));
    }

    let mut env = Environment::new();
    env.add_template("nftables.conf", NFTABLES_TEMPLATE)?;
    let tmpl = env.get_template("nftables.conf")?;

    let rendered = tmpl.render(context! {
        ssh_port => profile.ssh_port,
        ssh_knock_port => profile.ssh_knock_port,
        snmp_port => profile.snmp_port,
        enable_public_udp => profile.enable_public_udp,
        enable_port_knock => profile.enable_port_knock,
        enable_trap_ban => profile.enable_trap_ban,
        public_tcp_ports => sets.elements(SetName::PublicTcpPorts),
        public_udp_ports => sets.elements(SetName::PublicUdpPorts),
        staff_ips => sets.elements(SetName::StaffIps),
        staff_ipv6 => sets.elements(SetName::StaffIpv6),
        office_ips => sets.elements(SetName::OfficeIps),
        office_ipv6 => sets.elements(SetName::OfficeIpv6),
        bastion_ips => sets.elements(SetName::BastionIps),
        bastion_ipv6 => sets.elements(SetName::BastionIpv6),
        monitoring_ips => sets.elements(SetName::MonitoringIps),
        monitoring_ipv6 => sets.elements(SetName::MonitoringIpv6),
        metrics_tcp_ports => sets.elements(SetName::MetricsTcpPorts),
        internal_client_ips => sets.elements(SetName::InternalClientIps),
        internal_client_ipv6 => sets.elements(SetName::InternalClientIpv6),
        internal_tcp_ports => sets.elements(SetName::InternalTcpPorts),
        trap_tcp_ports => sets.elements(SetName::TrapTcpPorts),
        blocked_ips => sets.elements(SetName::BlockedIps),
        blocked_ipv6 => sets.elements(SetName::BlockedIpv6),
    })?;

    Ok(format!("{rendered}\n"))
}
