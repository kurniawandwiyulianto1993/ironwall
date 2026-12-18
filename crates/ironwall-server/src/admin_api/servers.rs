use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ironwall_shared::crypto::sha256_hex;
use serde::{Deserialize, Deserializer, Serialize};
use tower_sessions::Session;

use crate::auth::generate_random_hex;
use crate::db::{DbError, NewAuditLog, NewGroup, NewServer, ServerRecord, ServerSettingsUpdate};
use crate::keys::hash_server_token;
use crate::web::WebState;

use super::{require_admin_json, verify_csrf_header, ApiError};

fn status_label(sync_status: &str, desired_revision: i64) -> &'static str {
    if desired_revision == 0 {
        return "Draft";
    }
    match sync_status {
        "published" | "applied" => "Published",
        "rolled_back" => "Rolled Back",
        _ => "Published",
    }
}

fn sanitize_filename_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "server".to_string()
    } else {
        cleaned
    }
}

const FALLBACK_PUBLIC_ORIGIN: &str = "https://ironwall.example.internal";

fn is_valid_host_header(host: &str) -> bool {
    !host.is_empty()
        && !host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '\\'))
}

fn resolve_public_origin(state: &WebState, headers: &HeaderMap) -> String {
    if let Some(public_url) = state
        .public_url
        .as_deref()
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty())
    {
        return public_url.to_string();
    }

    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| is_valid_host_header(h))
    {
        let forwarded_proto = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| raw.split(',').next())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| matches!(s.as_str(), "http" | "https"));

        let scheme = match forwarded_proto.as_deref() {
            Some("https") => "https",
            Some("http") => "http",
            _ if state.auth_config.cookie_secure => "https",
            _ => "http",
        };
        return format!("{scheme}://{host}");
    }

    FALLBACK_PUBLIC_ORIGIN.to_string()
}

fn build_pull_command(origin: &str, server_token: &str) -> String {
    let base = origin.trim_end_matches('/');
    format!(
        r#"curl -fsSL -H "Authorization: Bearer {server_token}" \
  {base}/api/v1/pull/nftables.conf \
  -o /tmp/nftables.conf.new && \
sudo nft -c -f /tmp/nftables.conf.new && \
sudo cp -p /etc/nftables.conf /etc/nftables.conf.bak && \
sudo install -o root -g root -m 0755 /tmp/nftables.conf.new /etc/nftables.conf && \
rm -f /tmp/nftables.conf.new && \
sudo nft -f /etc/nftables.conf"#
    )
}

#[derive(Serialize)]
pub(super) struct ServerItem {
    id: i64,
    name: String,
    hostname: String,
    group_id: Option<i64>,
    group_name: Option<String>,
    ssh_port: i64,
    ssh_knock_port: i64,
    snmp_port: i64,
    enable_public_udp: bool,
    enable_port_knock: bool,
    enable_trap_ban: bool,
    desired_revision: i64,
    sync_status: String,
    status_label: &'static str,
    last_seen_at: Option<i64>,
}

impl ServerItem {
    fn from_record(s: ServerRecord, group: Option<(i64, String)>) -> Self {
        let label = status_label(&s.sync_status, s.desired_revision);
        let (group_id, group_name) = match group {
            Some((id, name)) => (Some(id), Some(name)),
            None => (None, None),
        };
        Self {
            id: s.id,
            name: s.name,
            hostname: s.hostname,
            group_id,
            group_name,
            ssh_port: s.ssh_port,
            ssh_knock_port: s.ssh_knock_port,
            snmp_port: s.snmp_port,
            enable_public_udp: s.enable_public_udp,
            enable_port_knock: s.enable_port_knock,
            enable_trap_ban: s.enable_trap_ban,
            desired_revision: s.desired_revision,
            sync_status: s.sync_status,
            status_label: label,
            last_seen_at: s.last_seen_at,
        }
    }
}

#[derive(Serialize)]
pub(super) struct ServersResponse {
    servers: Vec<ServerItem>,
}

#[derive(Deserialize)]
pub(super) struct RegisterServerRequest {
    name: String,
    hostname: String,
    group_id: Option<i64>,
    ssh_port: Option<u16>,
    ssh_knock_port: Option<u16>,
    snmp_port: Option<u16>,
    enable_public_udp: Option<bool>,
    enable_port_knock: Option<bool>,
    enable_trap_ban: Option<bool>,
}

fn deserialize_optional_nullable_i64<'de, D>(
    deserializer: D,
) -> Result<Option<Option<i64>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<i64>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
pub(super) struct UpdateServerSettingsRequest {
    ssh_port: u16,
    ssh_knock_port: u16,
    snmp_port: u16,
    enable_public_udp: bool,
    enable_port_knock: bool,
    enable_trap_ban: bool,
    #[serde(default, deserialize_with = "deserialize_optional_nullable_i64")]
    group_id: Option<Option<i64>>,
}

#[derive(Deserialize)]
pub(super) struct CloneServerRequest {
    name: String,
    hostname: String,
}

#[derive(Deserialize)]
pub(super) struct CreateGroupRequest {
    name: String,
    description: Option<String>,
}

#[derive(Serialize)]
pub(super) struct CreateGroupResponse {
    group: GroupItem,
}

#[derive(Serialize)]
pub(super) struct DeleteGroupResponse {
    deleted: bool,
    id: i64,
}

#[derive(Serialize)]
pub(super) struct UpdateServerSettingsResponse {
    server: ServerItem,
}

fn validate_server_settings(
    ssh_port: u16,
    ssh_knock_port: u16,
    snmp_port: u16,
    enable_port_knock: bool,
) -> Result<(), ApiError> {
    if ssh_port == 0 || ssh_knock_port == 0 || snmp_port == 0 {
        return Err(ApiError::Unprocessable(
            "ssh_port, ssh_knock_port, and snmp_port must be between 1 and 65535".to_string(),
        ));
    }
    if enable_port_knock && ssh_port == ssh_knock_port {
        return Err(ApiError::Unprocessable(
            "ssh_port and ssh_knock_port must be different when port knocking is enabled"
                .to_string(),
        ));
    }
    Ok(())
}

#[derive(Serialize)]
pub(super) struct ServerCredentialsResponse {
    server_id: i64,
    server_name: String,
    hostname: String,
    server_token: String,
    pull_command: String,
}

#[derive(Serialize)]
pub(super) struct GroupItem {
    id: i64,
    name: String,
    description: Option<String>,
    created_at: i64,
}

#[derive(Serialize)]
pub(super) struct GroupsResponse {
    groups: Vec<GroupItem>,
}

#[derive(Serialize)]
pub(super) struct RevisionItem {
    revision: i64,
    apply_mode: String,
    config_sha256: String,
    created_at: i64,
}

#[derive(Serialize)]
pub(super) struct PreviewResponse {
    server_id: i64,
    server_name: String,
    rendered_conf: String,
    diff_lines: Vec<String>,
    revisions: Vec<RevisionItem>,
    has_unpublished_changes: bool,
    published_revision: Option<i64>,
}

#[derive(Deserialize)]
pub(super) struct DownloadQuery {
    source: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct RollbackRequest {
    target_revision: u64,
}

#[derive(Serialize)]
pub(super) struct RollbackResponse {
    server_id: i64,
    target_revision: u64,
    new_revision: i64,
}

#[derive(Serialize)]
pub(super) struct PublishServerResponse {
    server_id: i64,
    revision: i64,
    config_sha256: String,
}

#[derive(Serialize)]
pub(super) struct PublishAllResponse {
    server_count: usize,
    server_ids: Vec<i64>,
}

fn is_unique_violation(err: &DbError) -> bool {
    matches!(
        err,
        DbError::Sqlx(sqlx::Error::Database(db_err)) if db_err.is_unique_violation()
    )
}

fn generate_server_token() -> Result<(String, String), ApiError> {
    let token_suffix = generate_random_hex(24)
        .map_err(|_| ApiError::Internal("token generation failed".to_string()))?;
    let raw_token = format!("iw_{token_suffix}");
    let token_hash = hash_server_token(&raw_token);
    Ok((raw_token, token_hash))
}

pub(super) async fn list_servers(
    State(state): State<WebState>,
    session: Session,
) -> Result<Json<ServersResponse>, ApiError> {
    require_admin_json(&state, &session).await?;
    let rows = state.repo.list_servers().await?;
    let group_map = state.repo.list_server_group_map().await?;
    Ok(Json(ServersResponse {
        servers: rows
            .into_iter()
            .map(|s| {
                let grp = group_map.get(&s.id).cloned();
                ServerItem::from_record(s, grp)
            })
            .collect(),
    }))
}

pub(super) async fn register_server(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Json(req): Json<RegisterServerRequest>,
) -> Result<(StatusCode, Json<ServerCredentialsResponse>), ApiError> {
    let admin_email = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let name = req.name.trim();
    let hostname = req.hostname.trim();
    if name.is_empty() || hostname.is_empty() {
        return Err(ApiError::Unprocessable(
            "name and hostname are required".to_string(),
        ));
    }

    let ssh_port = req.ssh_port.unwrap_or(22);
    let ssh_knock_port = req.ssh_knock_port.unwrap_or(2222);
    let snmp_port = req.snmp_port.unwrap_or(161);
    let enable_public_udp = req.enable_public_udp.unwrap_or(false);
    let enable_port_knock = req.enable_port_knock.unwrap_or(true);
    let enable_trap_ban = req.enable_trap_ban.unwrap_or(true);
    validate_server_settings(ssh_port, ssh_knock_port, snmp_port, enable_port_knock)?;

    if let Some(gid) = req.group_id {
        if state.repo.get_group(gid).await?.is_none() {
            return Err(ApiError::Unprocessable(
                "selected group not found".to_string(),
            ));
        }
    }

    let (raw_token, token_hash) = generate_server_token()?;

    let created = state
        .repo
        .create_server(NewServer {
            name: name.to_string(),
            hostname: hostname.to_string(),
            agent_token_hash: token_hash,
            ssh_port,
            ssh_knock_port,
            snmp_port,
            enable_public_udp,
            enable_port_knock,
            enable_trap_ban,
        })
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                ApiError::Conflict("server name already exists".to_string())
            } else {
                ApiError::Unprocessable("failed to create server".to_string())
            }
        })?;

    if let Some(gid) = req.group_id {
        state.repo.set_server_group(created.id, Some(gid)).await?;
    }

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "register_server".to_string(),
            target_type: "server".to_string(),
            target_id: created.id.to_string(),
            detail_json: serde_json::json!({
                "name": created.name,
                "hostname": created.hostname,
            })
            .to_string(),
        })
        .await;

    let origin = resolve_public_origin(&state, &headers);
    let pull_command = build_pull_command(&origin, &raw_token);

    Ok((
        StatusCode::CREATED,
        Json(ServerCredentialsResponse {
            server_id: created.id,
            server_name: created.name,
            hostname: created.hostname,
            server_token: raw_token,
            pull_command,
        }),
    ))
}

pub(super) async fn update_server_settings(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
    Json(req): Json<UpdateServerSettingsRequest>,
) -> Result<Json<UpdateServerSettingsResponse>, ApiError> {
    let admin_email = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;
    validate_server_settings(
        req.ssh_port,
        req.ssh_knock_port,
        req.snmp_port,
        req.enable_port_knock,
    )?;

    if let Some(Some(gid)) = req.group_id {
        if state.repo.get_group(gid).await?.is_none() {
            return Err(ApiError::Unprocessable(
                "selected group not found".to_string(),
            ));
        }
    }

    let updated = state
        .repo
        .update_server_settings(
            server_id,
            ServerSettingsUpdate {
                ssh_port: req.ssh_port,
                ssh_knock_port: req.ssh_knock_port,
                snmp_port: req.snmp_port,
                enable_public_udp: req.enable_public_udp,
                enable_port_knock: req.enable_port_knock,
                enable_trap_ban: req.enable_trap_ban,
            },
        )
        .await?
        .ok_or_else(|| ApiError::NotFound("server not found".to_string()))?;

    if let Some(next_group) = req.group_id {
        state.repo.set_server_group(server_id, next_group).await?;
    }

    let group_info = state
        .repo
        .list_groups_for_server(server_id)
        .await?
        .into_iter()
        .next()
        .map(|g| (g.id, g.name));

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "update_server_settings".to_string(),
            target_type: "server".to_string(),
            target_id: server_id.to_string(),
            detail_json: serde_json::json!({
                "name": updated.name,
                "group_id": group_info.as_ref().map(|(id, _)| *id),
                "ssh_port": updated.ssh_port,
                "ssh_knock_port": updated.ssh_knock_port,
                "snmp_port": updated.snmp_port,
                "enable_public_udp": updated.enable_public_udp,
                "enable_port_knock": updated.enable_port_knock,
                "enable_trap_ban": updated.enable_trap_ban,
            })
            .to_string(),
        })
        .await;

    Ok(Json(UpdateServerSettingsResponse {
        server: ServerItem::from_record(updated, group_info),
    }))
}

pub(super) async fn clone_server(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(source_server_id): Path<i64>,
    Json(req): Json<CloneServerRequest>,
) -> Result<(StatusCode, Json<ServerCredentialsResponse>), ApiError> {
    let admin_email = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let name = req.name.trim();
    let hostname = req.hostname.trim();
    if name.is_empty() || hostname.is_empty() {
        return Err(ApiError::Unprocessable(
            "name and hostname are required".to_string(),
        ));
    }

    let (raw_token, token_hash) = generate_server_token()?;
    let cloned = state
        .repo
        .clone_server(source_server_id, name, hostname, &token_hash)
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                ApiError::Conflict("server name already exists".to_string())
            } else {
                ApiError::from(err)
            }
        })?
        .ok_or_else(|| ApiError::NotFound("source server not found".to_string()))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "clone_server".to_string(),
            target_type: "server".to_string(),
            target_id: cloned.id.to_string(),
            detail_json: serde_json::json!({
                "source_server_id": source_server_id,
                "name": cloned.name,
                "hostname": cloned.hostname,
            })
            .to_string(),
        })
        .await;

    let origin = resolve_public_origin(&state, &headers);
    let pull_command = build_pull_command(&origin, &raw_token);

    Ok((
        StatusCode::CREATED,
        Json(ServerCredentialsResponse {
            server_id: cloned.id,
            server_name: cloned.name,
            hostname: cloned.hostname,
            server_token: raw_token,
            pull_command,
        }),
    ))
}

pub(super) async fn rotate_server_token(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
) -> Result<Json<ServerCredentialsResponse>, ApiError> {
    let admin_email = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let server = state
        .repo
        .get_server(server_id)
        .await?
        .ok_or_else(|| ApiError::NotFound("server not found".to_string()))?;

    let token_suffix = generate_random_hex(24)
        .map_err(|_| ApiError::Internal("token generation failed".to_string()))?;
    let raw_token = format!("iw_{token_suffix}");
    let token_hash = hash_server_token(&raw_token);

    let updated = state
        .repo
        .update_server_agent_token_hash(server_id, &token_hash)
        .await?;
    if !updated {
        return Err(ApiError::NotFound("server not found".to_string()));
    }

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "rotate_server_token".to_string(),
            target_type: "server".to_string(),
            target_id: server_id.to_string(),
            detail_json: serde_json::json!({ "name": server.name }).to_string(),
        })
        .await;

    let origin = resolve_public_origin(&state, &headers);
    let pull_command = build_pull_command(&origin, &raw_token);

    Ok(Json(ServerCredentialsResponse {
        server_id: server.id,
        server_name: server.name,
        hostname: server.hostname,
        server_token: raw_token,
        pull_command,
    }))
}

pub(super) async fn list_groups(
    State(state): State<WebState>,
    session: Session,
) -> Result<Json<GroupsResponse>, ApiError> {
    require_admin_json(&state, &session).await?;
    let rows = state.repo.list_groups().await?;
    Ok(Json(GroupsResponse {
        groups: rows
            .into_iter()
            .map(|g| GroupItem {
                id: g.id,
                name: g.name,
                description: g.description,
                created_at: g.created_at,
            })
            .collect(),
    }))
}

pub(super) async fn create_group(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Json(req): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<CreateGroupResponse>), ApiError> {
    let admin_email = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::Unprocessable(
            "group name is required".to_string(),
        ));
    }
    let description = req
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let created = state
        .repo
        .create_group(NewGroup {
            name: name.to_string(),
            description,
        })
        .await
        .map_err(|err| {
            if is_unique_violation(&err) {
                ApiError::Conflict("group name already exists".to_string())
            } else {
                ApiError::from(err)
            }
        })?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "create_group".to_string(),
            target_type: "group".to_string(),
            target_id: created.id.to_string(),
            detail_json: serde_json::json!({ "name": created.name }).to_string(),
        })
        .await;

    Ok((
        StatusCode::CREATED,
        Json(CreateGroupResponse {
            group: GroupItem {
                id: created.id,
                name: created.name,
                description: created.description,
                created_at: created.created_at,
            },
        }),
    ))
}

pub(super) async fn delete_group(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(group_id): Path<i64>,
) -> Result<Json<DeleteGroupResponse>, ApiError> {
    let admin_email = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let deleted = state.repo.delete_group(group_id).await?;
    if !deleted {
        return Err(ApiError::NotFound("group not found".to_string()));
    }

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "delete_group".to_string(),
            target_type: "group".to_string(),
            target_id: group_id.to_string(),
            detail_json: serde_json::json!({ "id": group_id }).to_string(),
        })
        .await;

    Ok(Json(DeleteGroupResponse {
        deleted: true,
        id: group_id,
    }))
}

pub(super) async fn preview_server(
    State(state): State<WebState>,
    session: Session,
    Path(server_id): Path<i64>,
) -> Result<Json<PreviewResponse>, ApiError> {
    require_admin_json(&state, &session).await?;
    let server = state
        .repo
        .get_server(server_id)
        .await?
        .ok_or_else(|| ApiError::NotFound("server not found".to_string()))?;

    let preview = state
        .rollout
        .preview_server_config(server_id)
        .await
        .map_err(|_| ApiError::Internal("preview failed".to_string()))?;

    let live_sha = sha256_hex(preview.rendered_conf.as_bytes());
    let latest = state.repo.latest_config_revision(server_id).await?;
    let published_revision = latest.as_ref().map(|r| r.revision);
    let has_unpublished_changes = match latest.as_ref() {
        Some(rev) => rev.config_sha256 != live_sha,
        None => true,
    };

    let revisions = state
        .repo
        .list_config_revisions(server_id)
        .await?
        .into_iter()
        .map(|r| RevisionItem {
            revision: r.revision,
            apply_mode: r.apply_mode,
            config_sha256: r.config_sha256,
            created_at: r.created_at,
        })
        .collect();

    Ok(Json(PreviewResponse {
        server_id: server.id,
        server_name: server.name,
        rendered_conf: preview.rendered_conf,
        diff_lines: preview.diff_lines,
        revisions,
        has_unpublished_changes,
        published_revision,
    }))
}

pub(super) async fn download_server_config(
    State(state): State<WebState>,
    session: Session,
    Path(server_id): Path<i64>,
    Query(query): Query<DownloadQuery>,
) -> Result<Response, ApiError> {
    require_admin_json(&state, &session).await?;
    let server = state
        .repo
        .get_server(server_id)
        .await?
        .ok_or_else(|| ApiError::NotFound("server not found".to_string()))?;

    let source = query.source.as_deref().unwrap_or("published");
    let (conf, rev_num, sha, source_header) = match source {
        "published" => {
            let latest = state.repo.latest_config_revision(server_id).await?;
            match latest.and_then(|r| {
                r.nftables_conf
                    .map(|c| (c, Some(r.revision), r.config_sha256, "published"))
            }) {
                Some(found) => found,
                None => {
                    let preview = state
                        .rollout
                        .preview_server_config(server_id)
                        .await
                        .map_err(|_| ApiError::Internal("render failed".to_string()))?;
                    let digest = sha256_hex(preview.rendered_conf.as_bytes());
                    (preview.rendered_conf, None, digest, "draft")
                }
            }
        }
        "draft" => {
            let preview = state
                .rollout
                .preview_server_config(server_id)
                .await
                .map_err(|_| ApiError::Internal("render failed".to_string()))?;
            let digest = sha256_hex(preview.rendered_conf.as_bytes());
            (preview.rendered_conf, None, digest, "draft")
        }
        _ => {
            return Err(ApiError::Unprocessable(
                "source query must be 'published' or 'draft'".to_string(),
            ));
        }
    };

    let safe_name = sanitize_filename_segment(&server.name);
    let disposition = format!("attachment; filename=\"{safe_name}-nftables.conf\"");

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp_headers.insert(
        HeaderName::from_static("x-ironwall-source"),
        HeaderValue::from_static(source_header),
    );
    if let Ok(val) = HeaderValue::from_str(&disposition) {
        resp_headers.insert(header::CONTENT_DISPOSITION, val);
    }
    if let Some(rev) = rev_num {
        if let Ok(val) = HeaderValue::from_str(&rev.to_string()) {
            resp_headers.insert(HeaderName::from_static("x-ironwall-revision"), val);
        }
    }
    if let Ok(val) = HeaderValue::from_str(&sha) {
        resp_headers.insert(HeaderName::from_static("x-ironwall-sha256"), val);
    }

    Ok((StatusCode::OK, resp_headers, conf).into_response())
}

pub(super) async fn publish_server(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
) -> Result<Json<PublishServerResponse>, ApiError> {
    let admin_email = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let created = state
        .rollout
        .publish_servers(&[server_id])
        .await
        .map_err(|_| ApiError::Unprocessable("publish failed".to_string()))?;

    let rev = created
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::Internal("no revision produced".to_string()))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "publish_revision".to_string(),
            target_type: "server".to_string(),
            target_id: server_id.to_string(),
            detail_json: serde_json::json!({
                "revision": rev.revision,
                "config_sha256": rev.config_sha256,
            })
            .to_string(),
        })
        .await;

    Ok(Json(PublishServerResponse {
        server_id,
        revision: rev.revision,
        config_sha256: rev.config_sha256,
    }))
}

pub(super) async fn publish_all(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
) -> Result<Json<PublishAllResponse>, ApiError> {
    let admin_email = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let servers = state.repo.list_servers().await?;
    let ids: Vec<i64> = servers.iter().map(|s| s.id).collect();
    state
        .rollout
        .publish_servers(&ids)
        .await
        .map_err(|_| ApiError::Unprocessable("publish all failed".to_string()))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "publish_all".to_string(),
            target_type: "fleet".to_string(),
            target_id: "all".to_string(),
            detail_json: serde_json::json!({ "server_count": ids.len() }).to_string(),
        })
        .await;

    Ok(Json(PublishAllResponse {
        server_count: ids.len(),
        server_ids: ids,
    }))
}

pub(super) async fn rollback_server(
    State(state): State<WebState>,
    session: Session,
    headers: HeaderMap,
    Path(server_id): Path<i64>,
    Json(req): Json<RollbackRequest>,
) -> Result<Json<RollbackResponse>, ApiError> {
    let admin_email = require_admin_json(&state, &session).await?;
    verify_csrf_header(&session, &headers).await?;

    let created = state
        .rollout
        .rollback_to_revision(server_id, req.target_revision)
        .await
        .map_err(|_| ApiError::Unprocessable("rollback failed".to_string()))?;

    let _ = state
        .repo
        .append_audit_log(NewAuditLog {
            actor: admin_email,
            action: "rollback_revision".to_string(),
            target_type: "server".to_string(),
            target_id: server_id.to_string(),
            detail_json: serde_json::json!({
                "target_revision": req.target_revision,
                "new_revision": created.revision,
            })
            .to_string(),
        })
        .await;

    Ok(Json(RollbackResponse {
        server_id,
        target_revision: req.target_revision,
        new_revision: created.revision,
    }))
}
