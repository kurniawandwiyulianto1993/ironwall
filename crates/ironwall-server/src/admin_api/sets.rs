use std::str::FromStr;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use tower_sessions::Session;

use crate::db::{NewAuditLog, NewSetEntry, SetEntryRecord};
use crate::resolver::LogicalSet;
use crate::web::WebState;

use super::{require_admin_json, verify_csrf_header, ApiError};

#[derive(Serialize)]
pub(super) struct SetCatalogItem {
    key: &'static str,
    label: &'static str,
    description: &'static str,
    value_kind: &'static str,
    example: &'static str,
    nft_sets: &'static [&'static str],
}

#[derive(Serialize)]
pub(super) struct SetCatalogResponse {
    sets: Vec<SetCatalogItem>,
}

#[derive(Serialize)]
pub(super) struct SetEntryItem {
    id: i64,
    scope: String,
    scope_id: Option<i64>,
    set_name: String,
    value: String,
    action: String,
    label: Option<String>,
    created_at: i64,
}

impl From<SetEntryRecord> for SetEntryItem {
    fn from(r: SetEntryRecord) -> Self {
        Self {
            id: r.id,
            scope: r.scope,
            scope_id: r.scope_id,
            set_name: r.set_name,
            value: r.value,
            action: r.action,
            label: r.label,
            created_at: r.created_at,
        }
    }
}

#[derive(Serialize)]
pub(super) struct SetsResponse {
    entries: Vec<SetEntryItem>,
}

#[derive(Deserialize)]
pub(super) struct CreateSetEntryRequest {
    scope: String,
    scope_id: Option<i64>,
    set_name: String,
    value: String,
    action: String,
    label: Option<String>,
}

#[derive(Serialize)]
pub(super) struct CreateSetEntryResponse {
    entry: SetEntryItem,
}

#[derive(Serialize)]
pub(super) struct DeleteSetEntryResponse {
    deleted: bool,
    id: i64,
}

pub(super) async fn set_catalog(
    State(state): State<WebState>,
    session: Session,
) -> Result<Json<SetCatalogResponse>, ApiError> {
    require_admin_json(&state, &session).await?;
    Ok(Json(SetCatalogResponse {
        sets: vec![
            SetCatalogItem {
                key: "staff",
                label: "Staff / Admin IPs",
                description: "Trusted operator IPv4/IPv6 addresses or CIDRs allowed direct SSH and admin access.",
                value_kind: "ip_or_cidr",
                example: "203.0.113.10 or 198.51.100.0/24",
                nft_sets: &["staff_ips", "staff_ipv6"],
            },
            SetCatalogItem {
                key: "office",
                label: "Office / VPN IPs",
                description: "Office egress or corporate VPN IPv4/IPv6 ranges allowed management access.",
                value_kind: "ip_or_cidr",
                example: "198.51.100.0/24 or 2001:db8:office::/48",
                nft_sets: &["office_ips", "office_ipv6"],
            },
            SetCatalogItem {
                key: "bastion",
                label: "Bastion Hosts",
                description: "Jump hosts allowed to connect to SSH across managed servers.",
                value_kind: "ip_or_cidr",
                example: "10.0.1.5",
                nft_sets: &["bastion_ips", "bastion_ipv6"],
            },
            SetCatalogItem {
                key: "monitoring",
                label: "Monitoring / Scrapers",
                description: "Prometheus, SNMP, and observability collectors permitted to scrape metrics.",
                value_kind: "ip_or_cidr",
                example: "10.0.2.10/32",
                nft_sets: &["monitoring_ips", "monitoring_ipv6"],
            },
            SetCatalogItem {
                key: "internal_client",
                label: "Internal Service Clients",
                description: "Backend services allowed to reach internal_tcp_ports (DB, Redis, RPC).",
                value_kind: "ip_or_cidr",
                example: "10.20.0.0/16",
                nft_sets: &["internal_client_ips", "internal_client_ipv6"],
            },
            SetCatalogItem {
                key: "public_tcp_ports",
                label: "Public TCP Ports",
                description: "TCP ports exposed to the public internet (e.g. HTTP/HTTPS).",
                value_kind: "port_or_range",
                example: "80, 443, or 8000-8080",
                nft_sets: &["public_tcp_ports"],
            },
            SetCatalogItem {
                key: "public_udp_ports",
                label: "Public UDP Ports",
                description: "UDP ports exposed publicly when enable_public_udp is active (e.g. WireGuard, QUIC).",
                value_kind: "port_or_range",
                example: "443 or 51820",
                nft_sets: &["public_udp_ports"],
            },
            SetCatalogItem {
                key: "metrics_tcp_ports",
                label: "Metrics TCP Ports",
                description: "TCP exporter ports restricted to monitoring_ips.",
                value_kind: "port_or_range",
                example: "9100",
                nft_sets: &["metrics_tcp_ports"],
            },
            SetCatalogItem {
                key: "internal_tcp_ports",
                label: "Internal TCP Ports",
                description: "Private service TCP ports restricted to internal_client_ips.",
                value_kind: "port_or_range",
                example: "5432 or 6379",
                nft_sets: &["internal_tcp_ports"],
            },
            SetCatalogItem {
                key: "trap_tcp_ports",
                label: "Honeypot / Trap TCP Ports",
                description: "Decoy TCP ports that automatically ban scanners into banned_ips when enable_trap_ban is active.",
                value_kind: "port_or_range",
                example: "23 or 3389",
                nft_sets: &["trap_tcp_ports"],
            },
            SetCatalogItem {
                key: "blocked",
                label: "Blocked IPs / CIDRs (Permanent)",
                description: "Permanent static IPv4/IPv6 addresses or CIDR ranges silently dropped before all other rules (including established connections).",
                value_kind: "ip_or_cidr",
                example: "198.51.100.0/24 or 2001:db8:bad::/48",
                nft_sets: &["blocked_ips", "blocked_ipv6"],
            },
        ],
    }))
}

pub(super) async fn list_sets(
    State(state): State<WebState>,
    session: Session,
) -> Result<Json<SetsResponse>, ApiError> {
    require_admin_json(&state, &session).await?;
    let rows = state.repo.list_all_set_entries().await?;
    Ok(Json(SetsResponse {
        entries: rows.into_iter().map(SetEntryItem::from).collect(),
    }))
}

pub(super) async fn create_set_entry(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Json(req): Json<CreateSetEntryRequest>,
) -> Result<(StatusCode, Json<CreateSetEntryResponse>), ApiError> {
    let admin_email = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let scope = req.scope.trim();
    if !matches!(scope, "global" | "group" | "server") {
        return Err(ApiError::Unprocessable(format!("Invalid scope: {scope}")));
    }
    if scope != "global" && req.scope_id.is_none() {
        return Err(ApiError::Unprocessable(format!(
            "scope '{scope}' requires scope_id"
        )));
    }

    let action = req.action.trim();
    if !matches!(action, "include" | "exclude") {
        return Err(ApiError::Unprocessable(format!("Invalid action: {action}")));
    }

    let logical_set = LogicalSet::from_str(req.set_name.trim())
        .map_err(|e| ApiError::Unprocessable(e.to_string()))?;
    let (_target, canonical_val) = logical_set
        .validate_entry_value(&req.value)
        .map_err(|e| ApiError::Unprocessable(format!("Validation failed: {e}")))?;

    let label = req
        .label
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let created = state
        .repo
        .create_set_entry(NewSetEntry {
            scope: scope.to_string(),
            scope_id: if scope == "global" {
                None
            } else {
                req.scope_id
            },
            set_name: req.set_name.trim().to_string(),
            value: canonical_val,
            action: action.to_string(),
            label,
        })
        .await
        .map_err(|e| ApiError::Unprocessable(format!("Failed to save entry: {e}")))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "create_set_entry".to_string(),
            target_type: "set_entry".to_string(),
            target_id: created.id.to_string(),
            detail_json: serde_json::json!({
                "scope": created.scope,
                "set_name": created.set_name,
                "value": created.value,
                "action": created.action,
            })
            .to_string(),
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(CreateSetEntryResponse {
            entry: SetEntryItem::from(created),
        }),
    ))
}

pub(super) async fn delete_set_entry(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(entry_id): Path<i64>,
) -> Result<Json<DeleteSetEntryResponse>, ApiError> {
    let admin_email = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let deleted = state.repo.delete_set_entry(entry_id).await?;
    if !deleted {
        return Err(ApiError::NotFound("set entry not found".to_string()));
    }

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "delete_set_entry".to_string(),
            target_type: "set_entry".to_string(),
            target_id: entry_id.to_string(),
            detail_json: "{}".to_string(),
        })
        .await;

    Ok(Json(DeleteSetEntryResponse {
        deleted: true,
        id: entry_id,
    }))
}
