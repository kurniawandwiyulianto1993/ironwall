#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use http_body_util::BodyExt;
use ironwall_server::app::build_combined_router;
use ironwall_server::auth::{create_admin_user, AuthConfig};
use ironwall_server::db::{NewGroup, Repository};
use ironwall_server::rollout::RolloutService;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn setup_app() -> (Repository, axum::Router) {
    let repo = Repository::connect("sqlite::memory:").await.unwrap();
    repo.run_migrations().await.unwrap();
    create_admin_user(&repo, "admin@example.com", "AdminPass!2026")
        .await
        .unwrap();
    let rollout = RolloutService::new(repo.clone());
    let app = build_combined_router(repo.clone(), rollout, AuthConfig::default_for_tests(), None);
    (repo, app)
}

async fn read_json(res: axum::http::Response<Body>) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn login_json(app: &axum::Router) -> (String, String) {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/login")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "10.0.0.10")
                .body(Body::from(
                    json!({
                        "email": "admin@example.com",
                        "password": "AdminPass!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let cookie = common::extract_cookie(&res);
    let body = read_json(res).await;
    assert_eq!(body["authenticated"], true);
    assert_eq!(body["email"], "admin@example.com");
    let csrf = body["csrf_token"].as_str().unwrap().to_string();
    assert!(!csrf.is_empty());
    (cookie, csrf)
}

#[tokio::test]
async fn admin_api_enforces_session_auth_csrf_and_login_logout() {
    let (_repo, app) = setup_app().await;

    // 1. /me when unauthenticated returns 200 with authenticated: false
    let me_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_unauth.status(), StatusCode::OK);
    let me_body = read_json(me_unauth).await;
    assert_eq!(me_body["authenticated"], false);
    assert_eq!(me_body["password_auth_enabled"], true);
    assert_eq!(me_body["google_sso_enabled"], false);

    // 2. Protected GET without session -> 401 JSON
    let unauth_servers = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/servers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_servers.status(), StatusCode::UNAUTHORIZED);
    let err_json = read_json(unauth_servers).await;
    assert!(err_json["error"].as_str().is_some());

    // 3. Invalid password -> 401 JSON
    let bad_login = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/login")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "10.0.0.11")
                .body(Body::from(
                    json!({
                        "email": "admin@example.com",
                        "password": "WrongPassword"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid login -> session cookie + CSRF token
    let (cookie, csrf) = login_json(&app).await;

    // 5. /me when authenticated returns email + csrf_token
    let me_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_auth.status(), StatusCode::OK);
    let me_auth_body = read_json(me_auth).await;
    assert_eq!(me_auth_body["authenticated"], true);
    assert_eq!(me_auth_body["email"], "admin@example.com");
    assert_eq!(me_auth_body["csrf_token"], csrf);

    // 6. Mutation without X-CSRF-Token -> 403 Forbidden
    let no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "edge-01", "hostname": "edge-01.internal" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 7. Logout with valid CSRF invalidates session
    let logout_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/logout")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_res.status(), StatusCode::OK);

    let after_logout = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_logout.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn admin_api_servers_groups_sets_preview_publish_download_rollback_and_audit_flow() {
    let (repo, app) = setup_app().await;
    let (cookie, csrf) = login_json(&app).await;

    // Seed a group for dropdown verification
    repo.create_group(NewGroup {
        name: "web-tier".to_string(),
        description: Some("Frontend web servers".to_string()),
    })
    .await
    .unwrap();

    // 1. Register server
    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "app-01", "hostname": "app-01.internal" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let reg_json = read_json(reg).await;
    let server_id = reg_json["server_id"].as_i64().unwrap();
    let token1 = reg_json["server_token"].as_str().unwrap().to_string();
    assert!(token1.starts_with("iw_"));
    assert!(reg_json["pull_command"].as_str().unwrap().contains(&token1));

    // 2. Rotate server token
    let rot = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/servers/{server_id}/rotate-token"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rot.status(), StatusCode::OK);
    let rot_json = read_json(rot).await;
    let token2 = rot_json["server_token"].as_str().unwrap().to_string();
    assert_ne!(token1, token2);

    // 3. List servers & groups & set-catalog
    let list_srv = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/servers")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(list_srv["servers"].as_array().unwrap().len(), 1);
    assert_eq!(list_srv["servers"][0]["name"], "app-01");

    let list_grp = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/groups")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(list_grp["groups"][0]["name"], "web-tier");

    let catalog = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/set-catalog")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let sets_meta = catalog["sets"].as_array().unwrap();
    assert_eq!(sets_meta.len(), 11);
    assert!(sets_meta.iter().any(|s| s["key"] == "staff"));
    assert!(sets_meta.iter().any(|s| s["key"] == "blocked"));

    // 4. Create & list & delete set entry
    let add_set = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/sets")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "scope": "global",
                        "scope_id": null,
                        "set_name": "staff",
                        "value": "203.0.113.10",
                        "action": "include",
                        "label": "HQ VPN"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add_set.status(), StatusCode::CREATED);
    let entry_id = read_json(add_set).await["entry"]["id"].as_i64().unwrap();

    let sets_list = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/sets")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(sets_list["entries"].as_array().unwrap().len(), 1);

    // 5. Publish server -> revision 1, delete entry, publish-all -> revision 2, preview, rollback -> revision 3
    let pub_one = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/servers/{server_id}/publish"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_one.status(), StatusCode::OK);

    let del_set = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/admin/sets/{entry_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_set.status(), StatusCode::OK);

    let pub_all = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/publish-all")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub_all.status(), StatusCode::OK);

    let preview = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/admin/servers/{server_id}/preview"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(preview["rendered_conf"]
        .as_str()
        .unwrap()
        .contains("table inet filter"));
    assert_eq!(preview["revisions"].as_array().unwrap().len(), 2);

    let rollback = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/servers/{server_id}/rollback"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "target_revision": 1 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rollback.status(), StatusCode::OK);
    let rb_json = read_json(rollback).await;
    assert_eq!(rb_json["new_revision"], 3);

    // 6. Audit logs contain our recorded actions
    let audit = read_json(
        app.oneshot(
            Request::builder()
                .uri("/api/v1/admin/audit-logs?limit=20")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    let logs = audit["logs"].as_array().unwrap();
    assert!(logs.len() >= 5);
    assert!(logs.iter().any(|l| l["action"] == "publish_revision"));
    assert!(logs.iter().any(|l| l["action"] == "publish_all"));
    assert!(logs.iter().any(|l| l["action"] == "rollback_revision"));
}

#[tokio::test]
async fn admin_api_server_settings_update_validation_preview_audit_and_default_knock_port() {
    let (_repo, app) = setup_app().await;
    let (cookie, csrf) = login_json(&app).await;

    // 1. Register server without custom ports -> default ssh_knock_port must be 2222
    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "edge-02", "hostname": "edge-02.internal" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let server_id = read_json(reg).await["server_id"].as_i64().unwrap();

    let list_before = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/servers")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let srv_before = &list_before["servers"][0];
    assert_eq!(srv_before["ssh_port"], 22);
    assert_eq!(srv_before["ssh_knock_port"], 2222);
    assert_eq!(srv_before["snmp_port"], 161);
    assert_eq!(srv_before["enable_port_knock"], true);
    assert_eq!(srv_before["enable_trap_ban"], true);
    assert_eq!(srv_before["enable_public_udp"], false);

    // 2. PATCH without auth -> 401
    let unauth_patch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/servers/{server_id}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "ssh_port": 2202,
                        "ssh_knock_port": 2222,
                        "snmp_port": 1161,
                        "enable_port_knock": true,
                        "enable_trap_ban": false,
                        "enable_public_udp": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_patch.status(), StatusCode::UNAUTHORIZED);

    // 3. PATCH without CSRF -> 403
    let no_csrf_patch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/servers/{server_id}"))
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "ssh_port": 2202,
                        "ssh_knock_port": 2222,
                        "snmp_port": 1161,
                        "enable_port_knock": true,
                        "enable_trap_ban": false,
                        "enable_public_udp": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf_patch.status(), StatusCode::FORBIDDEN);

    // 4. Validation: reject port 0 with 422
    for invalid_payload in [
        json!({
            "ssh_port": 0,
            "ssh_knock_port": 2222,
            "snmp_port": 161,
            "enable_port_knock": true,
            "enable_trap_ban": true,
            "enable_public_udp": false
        }),
        json!({
            "ssh_port": 22,
            "ssh_knock_port": 0,
            "snmp_port": 161,
            "enable_port_knock": true,
            "enable_trap_ban": true,
            "enable_public_udp": false
        }),
        json!({
            "ssh_port": 22,
            "ssh_knock_port": 2222,
            "snmp_port": 0,
            "enable_port_knock": true,
            "enable_trap_ban": true,
            "enable_public_udp": false
        }),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/admin/servers/{server_id}"))
                    .header(header::COOKIE, &cookie)
                    .header("X-CSRF-Token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(invalid_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    // 5. Validation: reject ssh_port == ssh_knock_port when enable_port_knock is true -> 422
    let same_port_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/servers/{server_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "ssh_port": 2222,
                        "ssh_knock_port": 2222,
                        "snmp_port": 161,
                        "enable_port_knock": true,
                        "enable_trap_ban": true,
                        "enable_public_udp": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(same_port_res.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 6. Non-existent server -> 404
    let not_found_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/servers/99999")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "ssh_port": 2202,
                        "ssh_knock_port": 22220,
                        "snmp_port": 1161,
                        "enable_port_knock": true,
                        "enable_trap_ban": false,
                        "enable_public_udp": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(not_found_res.status(), StatusCode::NOT_FOUND);

    // 7. Valid PATCH updates all ports and feature flags
    let valid_patch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/servers/{server_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "ssh_port": 2202,
                        "ssh_knock_port": 22220,
                        "snmp_port": 1161,
                        "enable_port_knock": true,
                        "enable_trap_ban": false,
                        "enable_public_udp": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(valid_patch.status(), StatusCode::OK);
    let updated_json = read_json(valid_patch).await;
    assert_eq!(updated_json["server"]["ssh_port"], 2202);
    assert_eq!(updated_json["server"]["ssh_knock_port"], 22220);
    assert_eq!(updated_json["server"]["snmp_port"], 1161);
    assert_eq!(updated_json["server"]["enable_port_knock"], true);
    assert_eq!(updated_json["server"]["enable_trap_ban"], false);
    assert_eq!(updated_json["server"]["enable_public_udp"], true);

    // 8. Preview immediately reflects updated ports and flags
    let preview = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/admin/servers/{server_id}/preview"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let conf = preview["rendered_conf"].as_str().unwrap();
    assert!(conf.contains("define SSH_PORT = 2202"));
    assert!(conf.contains("define SSH_KNOCK_PORT = 22220"));
    assert!(conf.contains("define SNMP_PORT = 1161"));

    // 9. Audit log records update_server_settings
    let audit = read_json(
        app.oneshot(
            Request::builder()
                .uri("/api/v1/admin/audit-logs?limit=20")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    let logs = audit["logs"].as_array().unwrap();
    assert!(logs.iter().any(|l| l["action"] == "update_server_settings"));
}

#[tokio::test]
async fn admin_api_server_groups_crud_assignment_preview_inheritance_and_safe_delete() {
    let (_repo, app) = setup_app().await;
    let (cookie, csrf) = login_json(&app).await;

    // 1. Auth & CSRF enforcement on POST /api/v1/admin/groups
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/groups")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "edge" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let no_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/groups")
                .header(header::COOKIE, &cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "edge" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 2. Reject empty group name -> 422
    let empty_grp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/groups")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "   " }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(empty_grp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 3. Create group -> 201
    let create_grp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/groups")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "web-edge", "description": "Edge web nodes" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_grp.status(), StatusCode::CREATED);
    let grp_json = read_json(create_grp).await;
    let group_id = grp_json["group"]["id"].as_i64().unwrap();
    assert_eq!(grp_json["group"]["name"], "web-edge");

    // 4. Reject duplicate group name -> 409
    let dup_grp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/groups")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "web-edge" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_grp.status(), StatusCode::CONFLICT);

    // 5. Add a group-scoped set entry (public_tcp_ports = 8443)
    let add_grp_set = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/sets")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "scope": "group",
                        "scope_id": group_id,
                        "set_name": "public_tcp_ports",
                        "value": "8443",
                        "action": "include",
                        "label": "Alt HTTPS"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add_grp_set.status(), StatusCode::CREATED);

    // 6. Register server with group_id -> server inherits group entry in preview
    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "web-01",
                        "hostname": "web-01.internal",
                        "group_id": group_id
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let server_id = read_json(reg).await["server_id"].as_i64().unwrap();

    let list_after_reg = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/servers")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(list_after_reg["servers"][0]["group_id"], group_id);
    assert_eq!(list_after_reg["servers"][0]["group_name"], "web-edge");

    let preview_with_grp = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/admin/servers/{server_id}/preview"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(preview_with_grp["rendered_conf"]
        .as_str()
        .unwrap()
        .contains("8443"));

    // 7. Unassign group via PATCH with group_id: null
    let unassign = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/servers/{server_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "ssh_port": 22,
                        "ssh_knock_port": 2222,
                        "snmp_port": 161,
                        "enable_port_knock": true,
                        "enable_trap_ban": true,
                        "enable_public_udp": false,
                        "group_id": null
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unassign.status(), StatusCode::OK);
    let unassign_json = read_json(unassign).await;
    assert!(unassign_json["server"]["group_id"].is_null());
    assert!(unassign_json["server"]["group_name"].is_null());

    // Re-assign group before deleting group to test ON DELETE CASCADE / safe delete
    let reassign = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/servers/{server_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "ssh_port": 22,
                        "ssh_knock_port": 2222,
                        "snmp_port": 161,
                        "enable_port_knock": true,
                        "enable_trap_ban": true,
                        "enable_public_udp": false,
                        "group_id": group_id
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reassign.status(), StatusCode::OK);

    // 8. Delete group -> server's group_id becomes null cleanly
    let del_grp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/admin/groups/{group_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_grp.status(), StatusCode::OK);

    let list_after_del = read_json(
        app.oneshot(
            Request::builder()
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert!(list_after_del["servers"][0]["group_id"].is_null());
}

#[tokio::test]
async fn admin_api_clone_server_copies_profile_group_and_server_set_entries_atomically() {
    let (_repo, app) = setup_app().await;
    let (cookie, csrf) = login_json(&app).await;

    // 1. Create a group and source server with custom ports, flags, and server-scoped set entry
    let grp_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/groups")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "name": "app-cluster" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(grp_res.status(), StatusCode::CREATED);
    let group_id = read_json(grp_res).await["group"]["id"].as_i64().unwrap();

    let reg_src = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "web01",
                        "hostname": "web01.internal",
                        "group_id": group_id,
                        "ssh_port": 2202,
                        "ssh_knock_port": 22220,
                        "snmp_port": 1161,
                        "enable_port_knock": true,
                        "enable_trap_ban": false,
                        "enable_public_udp": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg_src.status(), StatusCode::CREATED);
    let src_json = read_json(reg_src).await;
    let src_id = src_json["server_id"].as_i64().unwrap();
    let src_token = src_json["server_token"].as_str().unwrap().to_string();

    // Add a server-scoped set entry on web01
    let add_srv_set = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/sets")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "scope": "server",
                        "scope_id": src_id,
                        "set_name": "staff",
                        "value": "198.51.100.42",
                        "action": "include",
                        "label": "Bastion IP"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add_srv_set.status(), StatusCode::CREATED);

    // 2. Clone web01 -> web02
    let clone_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/servers/{src_id}/clone"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "web02", "hostname": "web02.internal" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(clone_res.status(), StatusCode::CREATED);
    let clone_json = read_json(clone_res).await;
    let clone_id = clone_json["server_id"].as_i64().unwrap();
    let clone_token = clone_json["server_token"].as_str().unwrap().to_string();
    assert_ne!(clone_id, src_id);
    assert!(clone_token.starts_with("iw_"));
    assert_ne!(clone_token, src_token);
    assert!(clone_json["pull_command"]
        .as_str()
        .unwrap()
        .contains(&clone_token));

    // 3. Verify cloned server inherited ports, flags, group, and server-scoped set entry
    let servers_list = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/servers")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let cloned_srv = servers_list["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == clone_id)
        .unwrap();
    assert_eq!(cloned_srv["group_id"], group_id);
    assert_eq!(cloned_srv["ssh_port"], 2202);
    assert_eq!(cloned_srv["ssh_knock_port"], 22220);
    assert_eq!(cloned_srv["snmp_port"], 1161);
    assert_eq!(cloned_srv["enable_port_knock"], true);
    assert_eq!(cloned_srv["enable_trap_ban"], false);
    assert_eq!(cloned_srv["enable_public_udp"], true);

    let clone_preview = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/admin/servers/{clone_id}/preview"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert!(clone_preview["rendered_conf"]
        .as_str()
        .unwrap()
        .contains("198.51.100.42"));

    // 4. Modifying cloned server does NOT affect source server
    let patch_clone = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/servers/{clone_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "ssh_port": 2299,
                        "ssh_knock_port": 22229,
                        "snmp_port": 161,
                        "enable_port_knock": false,
                        "enable_trap_ban": true,
                        "enable_public_udp": false,
                        "group_id": null
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_clone.status(), StatusCode::OK);

    let servers_after = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/servers")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let src_after = servers_after["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == src_id)
        .unwrap();
    assert_eq!(src_after["ssh_port"], 2202);
    assert_eq!(src_after["group_id"], group_id);

    // 5. Audit log contains clone_server
    let audit = read_json(
        app.oneshot(
            Request::builder()
                .uri("/api/v1/admin/audit-logs?limit=20")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert!(audit["logs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l["action"] == "clone_server"));
}

#[tokio::test]
async fn admin_api_users_crud_anti_lockout_immediate_revocation_and_audit_flow() {
    let (_repo, app) = setup_app().await;
    let (cookie, csrf) = login_json(&app).await;

    // 1. GET /api/v1/admin/users lists seeded admin without exposing password_hash
    let list_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/users")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_res.status(), StatusCode::OK);
    let list_json = read_json(list_res).await;
    let users = list_json["users"].as_array().unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0]["email"], "admin@example.com");
    assert_eq!(users[0]["has_password"], true);
    assert_eq!(users[0]["is_active"], true);
    assert!(users[0].get("password_hash").is_none());
    let primary_id = users[0]["id"].as_i64().unwrap();

    // 2. Anti-lockout: cannot disable or delete self (and last active admin)
    let self_disable = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/users/{primary_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "is_active": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(self_disable.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let self_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/admin/users/{primary_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(self_delete.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 3. POST /api/v1/admin/users validation (invalid email -> 422, duplicate -> 409)
    let bad_email = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/users")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "email": "not-an-email" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_email.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let dup_email = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/users")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "email": "admin@example.com" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_email.status(), StatusCode::CONFLICT);

    // 4. Create SSO-only admin and password admin
    let create_sso = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/users")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "email": "sso-ops@example.com" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_sso.status(), StatusCode::CREATED);
    let sso_user = read_json(create_sso).await;
    assert_eq!(sso_user["user"]["has_password"], false);
    assert_eq!(sso_user["user"]["is_active"], true);

    let create_pw = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/users")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "email": "ops2@example.com",
                        "password": "SecondAdmin!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_pw.status(), StatusCode::CREATED);
    let ops2_id = read_json(create_pw).await["user"]["id"].as_i64().unwrap();

    // 5. Log in as ops2@example.com
    let login2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/login")
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-forwarded-for", "10.0.0.30")
                .body(Body::from(
                    json!({
                        "email": "ops2@example.com",
                        "password": "SecondAdmin!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login2.status(), StatusCode::OK);
    let cookie2 = common::extract_cookie(&login2);

    let ops2_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ops2_ok.status(), StatusCode::OK);

    // 6. Disable ops2 -> immediate revocation (existing session cookie2 returns 401)
    let disable_ops2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/users/{ops2_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "is_active": false }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disable_ops2.status(), StatusCode::OK);

    let ops2_revoked = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ops2_revoked.status(), StatusCode::UNAUTHORIZED);

    // 7. Re-enable ops2 + reset password, then delete ops2 -> immediate revocation again
    let reset_pw = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/users/{ops2_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "is_active": true,
                        "password": "NewPassword!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reset_pw.status(), StatusCode::OK);

    let del_ops2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/admin/users/{ops2_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_ops2.status(), StatusCode::OK);

    let ops2_deleted_revoked = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie2)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ops2_deleted_revoked.status(), StatusCode::UNAUTHORIZED);

    // 8. Audit logs contain create_admin_user, update_admin_user, delete_admin_user
    let audit = read_json(
        app.oneshot(
            Request::builder()
                .uri("/api/v1/admin/audit-logs?limit=20")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    let logs = audit["logs"].as_array().unwrap();
    assert!(logs.iter().any(|l| l["action"] == "create_admin_user"));
    assert!(logs.iter().any(|l| l["action"] == "update_admin_user"));
    assert!(logs.iter().any(|l| l["action"] == "delete_admin_user"));
}

#[tokio::test]
async fn admin_api_preview_unpublished_indicator_and_download_source_modes() {
    let (_repo, app) = setup_app().await;
    let (cookie, csrf) = login_json(&app).await;

    // 1. Register server
    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "preview-01", "hostname": "preview-01.internal" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let server_id = read_json(reg).await["server_id"].as_i64().unwrap();

    // 2. Before first publish: has_unpublished_changes = true, published_revision = null
    let preview_initial = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/admin/servers/{server_id}/preview"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(preview_initial["has_unpublished_changes"], true);
    assert!(preview_initial["published_revision"].is_null());

    // 3. Publish revision 1 -> has_unpublished_changes = false, published_revision = 1
    let pub1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/servers/{server_id}/publish"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pub1.status(), StatusCode::OK);

    let preview_after_pub1 = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/admin/servers/{server_id}/preview"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(preview_after_pub1["has_unpublished_changes"], false);
    assert_eq!(preview_after_pub1["published_revision"], 1);

    // 4. Add a set entry without publishing -> has_unpublished_changes = true, published_revision = 1
    let add_set = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/sets")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "scope": "global",
                        "scope_id": null,
                        "set_name": "staff",
                        "value": "203.0.113.55",
                        "action": "include",
                        "label": "New Admin IP"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add_set.status(), StatusCode::CREATED);

    let preview_dirty = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/admin/servers/{server_id}/preview"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(preview_dirty["has_unpublished_changes"], true);
    assert_eq!(preview_dirty["published_revision"], 1);
    assert!(preview_dirty["rendered_conf"]
        .as_str()
        .unwrap()
        .contains("203.0.113.55"));

    // 5. Default download (published) returns rev 1 without 203.0.113.55 & X-Ironwall-Source: published
    let dl_pub = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/admin/servers/{server_id}/download"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl_pub.status(), StatusCode::OK);
    assert_eq!(
        dl_pub.headers().get("x-ironwall-source").unwrap(),
        "published"
    );
    assert_eq!(dl_pub.headers().get("x-ironwall-revision").unwrap(), "1");
    assert!(dl_pub.headers().get("x-ironwall-sha256").is_some());
    let dl_pub_body = String::from_utf8(
        dl_pub
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(!dl_pub_body.contains("203.0.113.55"));

    // 6. ?source=draft returns live rendered config WITH 203.0.113.55 & X-Ironwall-Source: draft
    let dl_draft = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/admin/servers/{server_id}/download?source=draft"
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl_draft.status(), StatusCode::OK);
    assert_eq!(
        dl_draft.headers().get("x-ironwall-source").unwrap(),
        "draft"
    );
    assert!(dl_draft.headers().get("x-ironwall-revision").is_none());
    assert!(dl_draft.headers().get("x-ironwall-sha256").is_some());
    let dl_draft_body = String::from_utf8(
        dl_draft
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(dl_draft_body.contains("203.0.113.55"));

    // 7. Invalid source query -> 422
    let dl_bad = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/admin/servers/{server_id}/download?source=invalid"
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl_bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn pull_command_uses_forwarded_proto_and_host_headers_for_register_clone_and_rotate() {
    let (_repo, app) = setup_app().await;
    let (cookie, csrf) = login_json(&app).await;

    // 1. Register server with X-Forwarded-Proto: https and Host: fw.company.net
    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header("X-Forwarded-Proto", "https")
                .header(header::HOST, "fw.company.net")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "edge-01", "hostname": "edge-01.internal" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let reg_json = read_json(reg).await;
    let server_id = reg_json["server_id"].as_i64().unwrap();
    let reg_cmd = reg_json["pull_command"].as_str().unwrap();
    assert!(
        reg_cmd.contains("https://fw.company.net/api/v1/pull/nftables.conf"),
        "expected dynamic origin in register pull_command, got: {reg_cmd}"
    );
    assert!(!reg_cmd.contains("ironwall.example.internal"));

    // 2. Clone server with X-Forwarded-Proto: https and Host: fw.company.net:8443
    let cloned = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/servers/{server_id}/clone"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header("X-Forwarded-Proto", "https")
                .header(header::HOST, "fw.company.net:8443")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "edge-02", "hostname": "edge-02.internal" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cloned.status(), StatusCode::CREATED);
    let clone_json = read_json(cloned).await;
    let clone_cmd = clone_json["pull_command"].as_str().unwrap();
    assert!(
        clone_cmd.contains("https://fw.company.net:8443/api/v1/pull/nftables.conf"),
        "expected dynamic origin in clone pull_command, got: {clone_cmd}"
    );
    assert!(!clone_cmd.contains("ironwall.example.internal"));

    // 3. Rotate token with Host only (no X-Forwarded-Proto, cookie_secure=false -> http)
    let rotated = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/servers/{server_id}/rotate-token"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::HOST, "localhost:8080")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rotated.status(), StatusCode::OK);
    let rot_json = read_json(rotated).await;
    let rot_cmd = rot_json["pull_command"].as_str().unwrap();
    assert!(
        rot_cmd.contains("http://localhost:8080/api/v1/pull/nftables.conf"),
        "expected http://localhost:8080 in rotate-token pull_command, got: {rot_cmd}"
    );
    assert!(!rot_cmd.contains("ironwall.example.internal"));
}

#[tokio::test]
async fn pull_command_prefers_public_url_over_request_headers() {
    let repo = Repository::connect("sqlite::memory:").await.unwrap();
    repo.run_migrations().await.unwrap();
    create_admin_user(&repo, "admin@example.com", "AdminPass!2026")
        .await
        .unwrap();
    let rollout = RolloutService::new(repo.clone());
    let app = ironwall_server::app::build_combined_router_with_public_url(
        repo.clone(),
        rollout,
        AuthConfig::default_for_tests(),
        None,
        Some("https://fw.prod.internal/".to_string()),
    );
    let (cookie, csrf) = login_json(&app).await;

    let reg = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header("X-Forwarded-Proto", "http")
                .header(header::HOST, "internal.local")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "prod-01", "hostname": "prod-01.internal" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let reg_json = read_json(reg).await;
    let reg_cmd = reg_json["pull_command"].as_str().unwrap();
    assert!(
        reg_cmd.contains("https://fw.prod.internal/api/v1/pull/nftables.conf"),
        "expected IRONWALL_PUBLIC_URL with trimmed slash, got: {reg_cmd}"
    );
}

#[tokio::test]
async fn pull_command_preserves_root_ownership_and_0755_permissions() {
    let (_repo, app) = setup_app().await;
    let (cookie, csrf) = login_json(&app).await;

    let reg = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "name": "perm-01", "hostname": "perm-01.internal" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let reg_json = read_json(reg).await;
    let reg_cmd = reg_json["pull_command"].as_str().unwrap();

    assert!(
        reg_cmd.contains("sudo cp -p /etc/nftables.conf /etc/nftables.conf.bak"),
        "expected cp -p backup in pull_command, got: {reg_cmd}"
    );
    assert!(
        reg_cmd.contains(
            "sudo install -o root -g root -m 0755 /tmp/nftables.conf.new /etc/nftables.conf"
        ),
        "expected install -o root -g root -m 0755 in pull_command, got: {reg_cmd}"
    );
    assert!(
        reg_cmd.contains("rm -f /tmp/nftables.conf.new"),
        "expected cleanup rm -f /tmp/nftables.conf.new in pull_command, got: {reg_cmd}"
    );
    assert!(
        !reg_cmd.contains("mv /tmp/nftables.conf.new /etc/nftables.conf"),
        "pull_command must not use mv /tmp/nftables.conf.new /etc/nftables.conf, got: {reg_cmd}"
    );
}

#[tokio::test]
async fn admin_api_permanent_blocked_set_crud_inheritance_preview_and_download() {
    let (repo, app) = setup_app().await;
    let (cookie, csrf) = login_json(&app).await;

    // 1. Verify `blocked` appears in set-catalog with expected metadata
    let catalog = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/admin/set-catalog")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let blocked_meta = catalog["sets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key"] == "blocked")
        .expect("blocked set must be registered in set-catalog");
    assert_eq!(blocked_meta["value_kind"], "ip_or_cidr");
    assert_eq!(
        blocked_meta["nft_sets"],
        json!(["blocked_ips", "blocked_ipv6"])
    );

    // 2. Create group and server assigned to that group (with trap_ban disabled to confirm independence)
    let group = repo
        .create_group(NewGroup {
            name: "edge-block-test".to_string(),
            description: Some("Blocklist test group".to_string()),
        })
        .await
        .unwrap();

    let reg = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/servers")
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "edge-blk-01",
                        "hostname": "edge-blk-01.internal",
                        "group_id": group.id,
                        "enable_trap_ban": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::CREATED);
    let server_id = read_json(reg).await["server_id"].as_i64().unwrap();

    // 3. Add Global, Group, and Server blocked entries (including a server-level exclude override)
    let create_entry = |payload: Value| {
        let app = app.clone();
        let cookie = cookie.clone();
        let csrf = csrf.clone();
        async move {
            let res = app
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/admin/sets")
                        .header(header::COOKIE, &cookie)
                        .header("X-CSRF-Token", &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(payload.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::CREATED);
            read_json(res).await["entry"]["id"].as_i64().unwrap()
        }
    };

    let _global_cidr = create_entry(json!({
        "scope": "global",
        "scope_id": null,
        "set_name": "blocked",
        "value": "198.51.100.42/24",
        "action": "include",
        "label": "Known scanner subnet"
    }))
    .await;
    let _global_ip = create_entry(json!({
        "scope": "global",
        "scope_id": null,
        "set_name": "blocked",
        "value": "203.0.113.55",
        "action": "include",
        "label": "Temporarily exempted on edge-blk-01"
    }))
    .await;
    let _group_v6 = create_entry(json!({
        "scope": "group",
        "scope_id": group.id,
        "set_name": "blocked",
        "value": "2001:db8:bad::/48",
        "action": "include",
        "label": "Abusive IPv6 range"
    }))
    .await;
    let _server_exclude = create_entry(json!({
        "scope": "server",
        "scope_id": server_id,
        "set_name": "blocked",
        "value": "203.0.113.55",
        "action": "exclude",
        "label": "Allow on this node"
    }))
    .await;
    let server_temp_id = create_entry(json!({
        "scope": "server",
        "scope_id": server_id,
        "set_name": "blocked",
        "value": "192.0.2.88",
        "action": "include",
        "label": "Temporary block to delete"
    }))
    .await;

    // 4. Delete the temporary server entry via DELETE /api/v1/admin/sets/{id}
    let del_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/admin/sets/{server_temp_id}"))
                .header(header::COOKIE, &cookie)
                .header("X-CSRF-Token", &csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_res.status(), StatusCode::OK);

    // 5. Verify preview & draft download render blocked_ips/blocked_ipv6 and early drop rules
    let preview = read_json(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/admin/servers/{server_id}/preview"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let rendered = preview["rendered_conf"].as_str().unwrap();
    assert!(rendered.contains("set blocked_ips {"));
    assert!(rendered.contains("elements = { 198.51.100.0/24 }"));
    assert!(!rendered.contains("203.0.113.55"));
    assert!(!rendered.contains("192.0.2.88"));
    assert!(rendered.contains("set blocked_ipv6 {"));
    assert!(rendered.contains("elements = { 2001:db8:bad::/48 }"));
    assert!(rendered.contains("ip saddr @blocked_ips drop"));
    assert!(rendered.contains("ip6 saddr @blocked_ipv6 drop"));

    let dl = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/admin/servers/{server_id}/download?source=draft"
                ))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    let dl_text =
        String::from_utf8(dl.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(dl_text.contains("elements = { 198.51.100.0/24 }"));
    assert!(dl_text.contains("ip saddr @blocked_ips drop"));
}
