use crate::auth::{bad_request, forbidden, not_found, ok, AuthUser};
use crate::users::{AccessRule, User, UserFeatures};
use crate::AppState;
use axum::{extract::Path, extract::State, response::Response, Json};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
pub struct UserView {
    pub name: String,
    pub roles: Vec<String>,
    pub access: Vec<AccessRule>,
    pub features: UserFeatures,
    pub compose_policy: Option<String>,
    pub restrictions: crate::users::UserRestrictions,
}

fn view(u: &User) -> UserView {
    UserView {
        name: u.name.clone(),
        roles: u.roles.clone(),
        access: u.access.clone(),
        features: u.features.clone(),
        compose_policy: u.compose_policy.clone(),
        restrictions: u.restrictions.clone(),
    }
}

#[allow(clippy::result_large_err)]
fn require_admin(user: &AuthUser) -> Result<(), Response> {
    if user.user.is_admin() {
        Ok(())
    } else {
        Err(forbidden())
    }
}

pub async fn list(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::auth::SuccessResponse<Vec<UserView>>>, Response> {
    require_admin(&user)?;
    let users: Vec<crate::users::User> = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::UsersList {
            token: user.token.clone(),
        })
        .await
        .and_then(|v| serde_json::from_value(v).map_err(|e| anyhow::anyhow!("{e}")))
        .map_err(|e| crate::auth::internal(e.to_string()))?;
    Ok(ok(users.iter().map(view).collect()))
}

pub async fn get_one(
    user: AuthUser,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<crate::auth::SuccessResponse<UserView>>, Response> {
    // users may read themselves; everything else is admin
    if !user.user.is_admin() && user.user.name != name {
        return Err(forbidden());
    }
    let u = state
        .users
        .get(&name)
        .await
        .ok_or_else(|| not_found("user not found"))?;
    Ok(ok(view(&u)))
}

/// Effective permissions preview for one user: per-service access as
/// actually enforced (roles + access rules + default_access), the
/// resolved compose policy, and whether hard restrictions apply.
/// Admins may inspect anyone; users may inspect themselves.
pub async fn effective(
    user: AuthUser,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    if !user.user.is_admin() && user.user.name != name {
        return Err(forbidden());
    }
    let u = state
        .users
        .get(&name)
        .await
        .ok_or_else(|| not_found("user not found"))?;
    let cfg = state.config.get().await;
    // Service names come from the agent (authoritative dir listing).
    let svc_names: Vec<String> = state
        .agent
        .call(crate::agent::proto::SyncVerb::ServicesList, &user.token)
        .await
        .ok()
        .and_then(|v| serde_json::from_value::<Vec<serde_json::Value>>(v).ok())
        .unwrap_or_default()
        .iter()
        .filter_map(|s| s["name"].as_str().map(String::from))
        .collect();
    let mut services = serde_json::Map::new();
    for s in &svc_names {
        services.insert(
            s.clone(),
            serde_json::Value::Bool(crate::permissions::can_access_service(
                &u,
                s,
                cfg.security.default_access,
            )),
        );
    }
    let policy_name = u
        .compose_policy
        .clone()
        .unwrap_or_else(|| cfg.security.default_policy.clone());
    let policy_name = if !u.is_admin() && u.restrictions.has_restrictions() {
        format!("{policy_name}+restrictions")
    } else {
        policy_name
    };
    Ok(ok(serde_json::json!({
        "services": services,
        "default_access": format!("{:?}", cfg.security.default_access).to_lowercase(),
        "compose_policy": policy_name,
        "features": u.features,
        "restrictions": u.restrictions,
    })))
}

#[derive(Deserialize)]
pub struct CreateUser {
    pub name: String,
    pub password: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub access: Vec<AccessRule>,
    #[serde(default)]
    pub features: Option<UserFeatures>,
    #[serde(default)]
    pub compose_policy: Option<String>,
    #[serde(default)]
    pub restrictions: Option<crate::users::UserRestrictions>,
}

pub async fn create(
    user: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<CreateUser>,
) -> Result<Json<crate::auth::SuccessResponse<UserView>>, Response> {
    require_admin(&user)?;
    if req.name.is_empty() || req.password.len() < 8 {
        return Err(bad_request("name required; password min 8 chars"));
    }
    for r in &req.access {
        crate::users::parse_access_spec(&format!("{}:{}", r.kind.as_str(), r.pattern), r.effect)
            .map_err(|e| bad_request(format!("invalid access rule: {e}")))?;
    }
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::UserMutate {
            token: user.token.clone(),
            op: crate::agent::proto::UserMut::Create {
                name: req.name.clone(),
                password: req.password.clone(),
                roles: req.roles.clone(),
                access: req.access.clone(),
                features: req.features.clone(),
                compose_policy: req.compose_policy.clone(),
                restrictions: req.restrictions.clone(),
            },
        })
        .await
        .map_err(|e| bad_request(e.to_string()))?;
    state
        .audit
        .record(&user.user.name, "user_create", &req.name, "");
    let u: crate::users::User =
        serde_json::from_value(v).map_err(|e| crate::auth::internal(e.to_string()))?;
    Ok(ok(view(&u)))
}

#[derive(Deserialize)]
pub struct UpdateUser {
    pub roles: Option<Vec<String>>,
    pub features: Option<UserFeatures>,
    pub compose_policy: Option<Option<String>>,
    pub restrictions: Option<crate::users::UserRestrictions>,
}

pub async fn update(
    user: AuthUser,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(req): Json<UpdateUser>,
) -> Result<Json<crate::auth::SuccessResponse<UserView>>, Response> {
    require_admin(&user)?;
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::UserMutate {
            token: user.token.clone(),
            op: crate::agent::proto::UserMut::Update {
                name: name.clone(),
                roles: req.roles.clone(),
                features: req.features.clone(),
                compose_policy: req.compose_policy.clone(),
                restrictions: req.restrictions.clone(),
            },
        })
        .await
        .map_err(|e| not_found(e.to_string()))?;
    state
        .audit
        .record(&user.user.name, "user_update", &name, "");
    let u: crate::users::User =
        serde_json::from_value(v).map_err(|e| crate::auth::internal(e.to_string()))?;
    Ok(ok(view(&u)))
}

pub async fn delete(
    user: AuthUser,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    require_admin(&user)?;
    if name == user.user.name {
        return Err(bad_request("cannot delete yourself"));
    }
    state
        .agent
        .crypto(crate::agent::proto::CryptoOp::UserMutate {
            token: user.token.clone(),
            op: crate::agent::proto::UserMut::Delete { name: name.clone() },
        })
        .await
        .map_err(|e| not_found(e.to_string()))?;
    state
        .audit
        .record(&user.user.name, "user_delete", &name, "");
    Ok(ok(true))
}

#[derive(Deserialize)]
pub struct SetPassword {
    pub password: String,
    /// Required when a non-admin changes their own password.
    #[serde(default)]
    pub current_password: Option<String>,
}

pub async fn set_password(
    user: AuthUser,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(req): Json<SetPassword>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    // All rules (scope check, admin-or-self, current password) are
    // re-enforced inside the agent — do not weaken them here.
    state
        .agent
        .crypto(crate::agent::proto::CryptoOp::SetPassword {
            token: user.token.clone(),
            name: name.clone(),
            password: req.password.clone(),
            current_password: req.current_password.clone(),
        })
        .await
        .map_err(|e| match format!("{e:#}").as_str() {
            m if m.contains("scoped") => forbidden(),
            m if m.contains("another user") => forbidden(),
            m if m.contains("current password incorrect") => forbidden(),
            m if m.contains("required") => bad_request(m),
            m if m.contains("too short") => bad_request(m),
            m => not_found(m),
        })?;
    state
        .audit
        .record(&user.user.name, "user_password", &name, "");
    Ok(ok(true))
}

/// Passkey management for an arbitrary user: admins may manage anyone's
/// keys (provisioning, recovery); users may manage their own — the agent
/// re-checks admin-ness whenever `for_user` differs from the caller.
#[allow(clippy::result_large_err)]
fn require_admin_or_self(user: &AuthUser, name: &str) -> Result<(), Response> {
    if user.user.is_admin() || user.user.name == name {
        Ok(())
    } else {
        Err(forbidden())
    }
}

pub async fn passkeys_list_user(
    user: AuthUser,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    require_admin_or_self(&user, &name)?;
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::PasskeysList {
            token: user.token.clone(),
            for_user: Some(name),
        })
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    Ok(ok(v))
}

#[derive(Deserialize)]
pub struct PasskeyRegisterStart {
    /// Human label for the key ("laptop", "yubikey", ...).
    #[serde(default)]
    pub name: Option<String>,
}

pub async fn passkey_register_start_user(
    user: AuthUser,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(req): Json<PasskeyRegisterStart>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    require_admin_or_self(&user, &name)?;
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::PasskeyRegisterStart {
            token: user.token.clone(),
            name: req.name,
            for_user: Some(name),
        })
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    Ok(ok(v))
}

#[derive(Deserialize)]
pub struct PasskeyRegisterFinish {
    pub ceremony_id: String,
    pub credential: serde_json::Value,
}

/// No `for_user` here: the ceremony id is bound agent-side to the user the
/// registration was started for; the agent allows the target user or an
/// admin to complete it.
pub async fn passkey_register_finish_user(
    user: AuthUser,
    State(state): State<AppState>,
    Path(_name): Path<String>,
    Json(req): Json<PasskeyRegisterFinish>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::PasskeyRegisterFinish {
            token: user.token.clone(),
            ceremony_id: req.ceremony_id,
            credential: req.credential,
        })
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    state
        .audit
        .record(&user.user.name, "passkey_register", "passkey", "");
    Ok(ok(v))
}

pub async fn passkey_delete_user(
    user: AuthUser,
    State(state): State<AppState>,
    Path((name, credential_id)): Path<(String, String)>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    require_admin_or_self(&user, &name)?;
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::PasskeyDelete {
            token: user.token.clone(),
            credential_id,
            for_user: Some(name),
        })
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    state
        .audit
        .record(&user.user.name, "passkey_delete", "passkey", "");
    Ok(ok(v))
}

pub async fn set_access(
    user: AuthUser,
    State(state): State<AppState>,
    Path(name): Path<String>,
    Json(rules): Json<Vec<AccessRule>>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    require_admin(&user)?;
    for r in &rules {
        crate::users::parse_access_spec(&format!("{}:{}", r.kind.as_str(), r.pattern), r.effect)
            .map_err(|e| bad_request(format!("invalid access rule: {e}")))?;
    }
    state
        .agent
        .crypto(crate::agent::proto::CryptoOp::UserMutate {
            token: user.token.clone(),
            op: crate::agent::proto::UserMut::SetAccess {
                name: name.clone(),
                access: rules.clone(),
            },
        })
        .await
        .map_err(|e| not_found(e.to_string()))?;
    state
        .audit
        .record(&user.user.name, "user_access", &name, "");
    Ok(ok(true))
}
