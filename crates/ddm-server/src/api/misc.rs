use crate::auth::{bad_request, forbidden, not_found, ok, AuthUser};
use crate::permissions::can_access_service;
use crate::AppState;
use axum::{
    extract::{Path, Query, State},
    response::Response,
    Json,
};
use serde::Deserialize;

// ---------------------------------------------------------------------------
// config
// ---------------------------------------------------------------------------

/// Redact secrets from the effective config before returning it.
fn redact(cfg: &crate::config::AppConfig) -> serde_json::Value {
    let mut v = serde_json::to_value(cfg).unwrap_or_default();
    if let Some(b) = v.pointer_mut("/backup/repository_base") {
        *b = redact_url_creds(b.as_str().unwrap_or_default());
    }
    if let Some(b) = v.pointer_mut("/backup/extra_env") {
        if let Some(m) = b.as_object_mut() {
            for (_k, val) in m.iter_mut() {
                *val = serde_json::Value::String("***".into());
            }
        }
    }
    if let Some(n) = v.pointer_mut("/monitoring/notifiers") {
        if let Some(arr) = n.as_array_mut() {
            for item in arr.iter_mut() {
                for key in [
                    "url",
                    "url_env",
                    "bot_token",
                    "bot_token_env",
                    "username",
                    "password",
                    "password_env",
                    "username_env",
                ] {
                    if let Some(map) = item.as_object_mut() {
                        if let Some(val) = map.get_mut(key) {
                            if !val.is_null() {
                                *val = serde_json::Value::String("***".into());
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(g) = v.pointer_mut("/gitops") {
        for key in ["token", "token_env", "webhook_secret", "webhook_secret_env"] {
            if let Some(val) = g.get_mut(key) {
                if !val.is_null() {
                    *val = serde_json::Value::String("***".into());
                }
            }
        }
        // the remote URL may embed user:token@ credentials
        if let Some(u) = g.get_mut("url") {
            *u = redact_url_creds(u.as_str().unwrap_or_default());
        }
    }
    v
}

fn redact_url_creds(u: &str) -> serde_json::Value {
    // strip user:pass@ from URLs
    match url_creds(u) {
        Some((pre, post)) => serde_json::Value::String(format!("{pre}***:***@{post}")),
        None => serde_json::Value::String(u.to_string()),
    }
}

fn url_creds(u: &str) -> Option<(String, String)> {
    let (scheme, rest) = u.split_once("://")?;
    let (creds, host) = rest.split_once('@')?;
    Some((format!("{scheme}://"), host.to_string())).map(|(a, b)| {
        let _ = creds;
        (a, b)
    })
}

pub async fn get_config(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    let cfg = state.config.get().await;
    Ok(Json(redact(&cfg)))
}

pub async fn config_status(
    _user: AuthUser,
    State(state): State<AppState>,
) -> Json<crate::auth::SuccessResponse<crate::config::ReloadStatus>> {
    ok(state.config.reload_status().await)
}

pub async fn health(State(state): State<AppState>) -> Json<serde_json::Value> {
    let runtime = state
        .agent
        .runtime_status()
        .await
        .unwrap_or_else(|e| serde_json::json!({ "error": format!("{e:#}") }));
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "runtime": runtime,
    }))
}

/// WebDAV surface status — lets the UI tell users the /dav mount exists
/// and whether it is enabled. No secrets involved.
pub async fn webdav_status(
    _user: AuthUser,
    State(state): State<AppState>,
) -> Json<crate::auth::SuccessResponse<serde_json::Value>> {
    let cfg = state.config.get().await;
    let w = &cfg.webdav;
    ok(serde_json::json!({
        "enabled": w.enabled,
        "max_upload_mb": w.max_upload_bytes / (1024 * 1024),
        "lock_timeout_secs": w.lock_timeout_secs,
    }))
}

// ---------------------------------------------------------------------------
// policy introspection
// ---------------------------------------------------------------------------

pub async fn effective_policy(
    user: AuthUser,
    State(state): State<AppState>,
) -> Json<crate::auth::SuccessResponse<serde_json::Value>> {
    let cfg = state.config.get().await;
    let name = user
        .user
        .compose_policy
        .clone()
        .unwrap_or_else(|| cfg.security.default_policy.clone());
    // effective_policy_for_user reports what is actually enforced:
    // resolved policy plus the user's hard restrictions
    let policy = match crate::api::services::effective_policy_for_user(&cfg, &user.user) {
        None => serde_json::Value::String("unrestricted".into()),
        Some(p) => serde_json::to_value(&p).unwrap_or(serde_json::Value::Null),
    };
    let restricted = !user.user.is_admin() && user.user.restrictions.has_restrictions();
    let name = if restricted {
        format!("{}+restrictions", name)
    } else {
        name
    };
    ok(serde_json::json!({ "policy": name, "rules": policy }))
}

pub async fn templates(
    _user: AuthUser,
    State(state): State<AppState>,
) -> Json<crate::auth::SuccessResponse<Vec<serde_json::Value>>> {
    let cfg = state.config.get().await;
    ok(cfg
        .service_templates
        .iter()
        .map(|t| {
            serde_json::json!({
                "id": t.id, "title": t.title, "description": t.description,
                "create_unit": t.create_unit, "vars": t.vars,
            })
        })
        .collect())
}

pub async fn audit_entries(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::auth::SuccessResponse<Vec<crate::audit::AuditEntry>>>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    Ok(ok(state.audit.entries()))
}

// ---------------------------------------------------------------------------
// executions
// ---------------------------------------------------------------------------

pub async fn executions(
    user: AuthUser,
    State(state): State<AppState>,
) -> Json<crate::auth::SuccessResponse<Vec<crate::protocol::ExecutionInfo>>> {
    // Admins see everything; others only their own executions (output and
    // args may contain secrets).
    let hist = state.exec.history();
    let hist = if user.user.is_admin() {
        hist
    } else {
        hist.into_iter()
            .filter(|e| e.user == user.user.name)
            .collect()
    };
    ok(hist)
}

pub async fn execution(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<crate::auth::SuccessResponse<crate::protocol::ExecutionInfo>>, Response> {
    let info = state
        .exec
        .get(&id)
        .filter(|i| user.user.is_admin() || i.user == user.user.name)
        .ok_or_else(|| not_found("execution not found"))?;
    Ok(ok(info))
}

/// Cancel a running execution. Allowed for admins and for the execution's
/// owner; service-scoped tokens may only cancel executions bound to an
/// in-scope service. Local executions are killed here; agent-hosted ones
/// are forwarded via `SyncVerb::ExecCancel` (the other side is a no-op).
pub async fn execution_cancel(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    let info = state
        .exec
        .get(&id)
        .ok_or_else(|| not_found("execution not found"))?;
    let allowed = if user.user.is_admin() {
        true
    } else if info.user == user.user.name {
        match &user.claims.scope {
            None => true,
            Some(s) => match (&info.service, &s.services) {
                (Some(svc), Some(services)) => services.iter().any(|x| x == svc),
                _ => false,
            },
        }
    } else {
        false
    };
    if !allowed {
        return Err(forbidden());
    }
    if info.finished_at.is_some() {
        return Err(bad_request("execution already finished"));
    }
    let local = crate::exec::request_cancel(&id);
    let agent = state
        .agent
        .call(
            crate::agent::proto::SyncVerb::ExecCancel {
                execution_id: id.clone(),
            },
            &user.token,
        )
        .await;
    state
        .audit
        .record(&user.user.name, "execution_cancel", &id, "");
    Ok(ok(serde_json::json!({
        "cancelled": local || agent.is_ok(),
    })))
}

// ---------------------------------------------------------------------------
// monitoring
// ---------------------------------------------------------------------------

pub async fn monitor_status_all(
    user: AuthUser,
    State(state): State<AppState>,
) -> Json<crate::auth::SuccessResponse<serde_json::Value>> {
    let cfg = state.config.get().await;
    let all: serde_json::Value = state
        .agent
        .call(crate::agent::proto::SyncVerb::MonitorStatusAll, &user.token)
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    let filtered: serde_json::Map<String, serde_json::Value> = all
        .as_object()
        .map(|m| {
            m.iter()
                .filter(|(name, _)| {
                    can_access_service(&user.user, name, cfg.security.default_access)
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();
    ok(serde_json::Value::Object(filtered))
}

pub async fn monitor_status(
    user: AuthUser,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    let cfg = state.config.get().await;
    if !can_access_service(&user.user, &name, cfg.security.default_access) {
        return Err(forbidden());
    }
    let st = state
        .agent
        .call(crate::agent::proto::SyncVerb::MonitorStatusAll, &user.token)
        .await
        .unwrap_or_else(|_| serde_json::json!({}));
    Ok(ok(st
        .get(&name)
        .cloned()
        .unwrap_or(serde_json::Value::Null)))
}

#[derive(Deserialize)]
pub struct EventsQuery {
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

pub async fn monitor_events(
    user: AuthUser,
    State(state): State<AppState>,
    Query(q): Query<EventsQuery>,
) -> Json<crate::auth::SuccessResponse<Vec<crate::protocol::AlertEvent>>> {
    let cfg = state.config.get().await;
    let mut evs: Vec<crate::protocol::AlertEvent> = state
        .agent
        .call(crate::agent::proto::SyncVerb::MonitorEvents, &user.token)
        .await
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    evs.retain(|e| {
        let svc_ok = q.service.as_deref().map(|s| s == e.service).unwrap_or(true);
        svc_ok && can_access_service(&user.user, &e.service, cfg.security.default_access)
    });
    let limit = q.limit.unwrap_or(100);
    let tail: Vec<_> = evs.into_iter().rev().take(limit).rev().collect();
    ok(tail)
}

pub async fn notifiers(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::auth::SuccessResponse<Vec<serde_json::Value>>>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    let cfg = state.config.get().await;
    Ok(ok(crate::notify::describe(&cfg.monitoring.notifiers)))
}

#[derive(Deserialize)]
pub struct NotifierTest {
    #[serde(default = "default_test_msg")]
    pub message: String,
}
fn default_test_msg() -> String {
    "ddm test notification".into()
}

pub async fn notifier_test(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<NotifierTest>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    state
        .agent
        .call(
            crate::agent::proto::SyncVerb::NotifyTest {
                id: id.clone(),
                message: req.message,
            },
            &user.token,
        )
        .await
        .map_err(|e| bad_request(format!("send failed: {e:#}")))?;
    state
        .audit
        .record(&user.user.name, "notifier_test", &id, "");
    Ok(ok(true))
}

// ---------------------------------------------------------------------------
// notifier CRUD — writes through to config.yaml via SharedConfig::mutate
// ---------------------------------------------------------------------------

fn valid_notifier_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
}

#[allow(clippy::result_large_err)]
fn parse_notifier(v: &serde_json::Value) -> Result<crate::config::NotifierConfig, Response> {
    serde_json::from_value(v.clone()).map_err(|e| bad_request(format!("invalid notifier: {e}")))
}

pub async fn notifier_create(
    user: AuthUser,
    State(state): State<AppState>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    let n = parse_notifier(&body)?;
    if !valid_notifier_id(n.id()) {
        return Err(bad_request("id must be 1-64 chars of [a-z0-9_-]"));
    }
    let id = n.id().to_string();
    state
        .agent
        .call(
            crate::agent::proto::SyncVerb::NotifierMut {
                op: crate::agent::proto::NotifierMut::Add { notifier: n },
            },
            &user.token,
        )
        .await
        .map_err(|e| bad_request(e.to_string()))?;
    state
        .audit
        .record(&user.user.name, "notifier_create", &id, "");
    Ok(ok(true))
}

pub async fn notifier_update(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    // Secret merge happens inside the agent against the real stored
    // notifier — this process only ever holds redacted config.
    let cfg = state.config.get().await;
    if !cfg.monitoring.notifiers.iter().any(|n| n.id() == id) {
        return Err(not_found("notifier not found"));
    }
    if body
        .get("id")
        .and_then(|v| v.as_str())
        .map(|v| v != id)
        .unwrap_or(false)
    {
        return Err(bad_request("id cannot be changed"));
    }
    state
        .agent
        .call(
            crate::agent::proto::SyncVerb::NotifierMut {
                op: crate::agent::proto::NotifierMut::Update {
                    id: id.clone(),
                    patch: body,
                },
            },
            &user.token,
        )
        .await
        .map_err(|e| bad_request(e.to_string()))?;
    state
        .audit
        .record(&user.user.name, "notifier_update", &id, "");
    Ok(ok(true))
}

pub async fn notifier_delete(
    user: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    state
        .agent
        .call(
            crate::agent::proto::SyncVerb::NotifierMut {
                op: crate::agent::proto::NotifierMut::Delete { id: id.clone() },
            },
            &user.token,
        )
        .await
        .map_err(|e| not_found(e.to_string()))?;
    state
        .audit
        .record(&user.user.name, "notifier_delete", &id, "");
    Ok(ok(true))
}

// ---------------------------------------------------------------------------
// gitops
// ---------------------------------------------------------------------------

pub async fn gitops_status(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    // Status leaks repo URL/targets/errors — same sensitivity as sync,
    // admin-only like gitops_sync/gitops_push.
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    let v = state
        .agent
        .call(crate::agent::proto::SyncVerb::GitSyncStatus, &user.token)
        .await
        .unwrap_or_else(|_| serde_json::json!({"error":"agent unavailable"}));
    Ok(ok(v))
}

/// Admin: current gitops config (secrets redacted to "***" by the agent's
/// config view — the UI must not echo them back as real values).
pub async fn gitops_config_get(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    let cfg = state.config.get().await;
    let mut v = serde_json::to_value(&cfg.gitops).unwrap_or_default();
    // Secrets are write-only through this API: report "***" when set so
    // the UI can show "configured" without ever receiving the value.
    // (In split-agent mode the config is already redacted; in single
    // process it is not — redact here unconditionally.)
    if let Some(obj) = v.as_object_mut() {
        for key in ["token", "webhook_secret"] {
            if obj.get(key).map(|s| !s.is_null()).unwrap_or(false) {
                obj.insert(key.into(), serde_json::Value::String("***".into()));
            }
        }
    }
    Ok(ok(v))
}

/// Admin: replace the gitops config. Secret fields (token,
/// webhook_secret) that are empty or "***" keep their stored values —
/// the merge happens agent-side where the real secrets live.
pub async fn gitops_config_put(
    user: AuthUser,
    State(state): State<AppState>,
    Json(patch): Json<serde_json::Value>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    state
        .agent
        .call(
            crate::agent::proto::SyncVerb::GitOpsPut { cfg: patch },
            &user.token,
        )
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    state
        .audit
        .record(&user.user.name, "gitops_config", "gitops", "");
    Ok(ok(true))
}

/// Admin: global backup config (config.yaml `backup:`) — editable subset
/// only; repository paths and extra_env stay file-managed.
pub async fn backup_global_get(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    let v = state
        .agent
        .call(crate::agent::proto::SyncVerb::BackupGlobalGet, &user.token)
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    Ok(ok(v))
}

/// Admin: patch the global backup config (whitelisted keys only,
/// enforced agent-side).
pub async fn backup_global_put(
    user: AuthUser,
    State(state): State<AppState>,
    Json(patch): Json<serde_json::Value>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    state
        .agent
        .call(
            crate::agent::proto::SyncVerb::BackupGlobalPut { patch },
            &user.token,
        )
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    state
        .audit
        .record(&user.user.name, "backup_global", "backup", "");
    Ok(ok(true))
}

pub async fn gitops_sync(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    state
        .agent
        .call(crate::agent::proto::SyncVerb::GitSyncRun, &user.token)
        .await
        .map_err(|e| bad_request(e.to_string()))?;
    state
        .audit
        .record(&user.user.name, "gitops_sync", "gitops", "");
    Ok(ok(true))
}

pub async fn gitops_push(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    if !user.user.is_admin() {
        return Err(forbidden());
    }
    let pushed: bool = state
        .agent
        .call(crate::agent::proto::SyncVerb::GitSyncPush, &user.token)
        .await
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or(false);
    state
        .audit
        .record(&user.user.name, "gitops_push", "gitops", "");
    Ok(ok(pushed))
}

/// GitHub/GitLab webhook — unauthenticated but secret-verified.
/// GitHub: X-Hub-Signature-256: sha256=<hmac(body)>.
/// GitLab: X-Gitlab-Token: <secret>.
pub async fn gitops_webhook(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    let cfg = state.config.get().await;
    if !cfg.gitops.enabled {
        return Err(not_found("gitops disabled"));
    }
    let sig = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let gl = headers
        .get("x-gitlab-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    // Signature verification + sync trigger happen atomically inside the
    // agent — the secret never leaves it.
    state
        .agent
        .crypto(crate::agent::proto::CryptoOp::WebhookSync {
            sig256: sig,
            gitlab_token: gl,
            body: body.to_vec(),
        })
        .await
        .map_err(|_| forbidden())?;
    Ok(ok(true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_ids() {
        assert!(valid_notifier_id("slack-ops_1"));
        assert!(!valid_notifier_id("Bad Id"));
        assert!(!valid_notifier_id(""));
    }
}
