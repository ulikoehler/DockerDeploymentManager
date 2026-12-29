use crate::auth::{bad_request, ok, AuthUser};
use crate::AppState;
use axum::{extract::State, http::StatusCode, response::Response, Json};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub struct LoginRequest {
    pub name: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub name: String,
    pub roles: Vec<String>,
    pub expires_at: i64,
}

pub async fn login(
    State(state): State<AppState>,
    addr: Option<axum::extract::ConnectInfo<std::net::SocketAddr>>,
    ua_header: Option<axum_extra::TypedHeader<axum_extra::headers::UserAgent>>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<crate::auth::SuccessResponse<LoginResponse>>, Response> {
    // Authentication (argon2 verify + throttle + signing) happens entirely
    // inside the agent — the server never sees key material.
    let res: crate::agent::proto::AuthResult = match state
        .agent
        .crypto(crate::agent::proto::CryptoOp::Authenticate {
            name: req.name.clone(),
            password: req.password,
            ip: addr.map(|a| a.0.ip().to_string()),
            ua: ua_header.map(|h| h.as_str().to_string()),
        })
        .await
    {
        Ok(v) => match serde_json::from_value(v) {
            Ok(r) => r,
            Err(_) => return Err(bad_request("invalid credentials")),
        },
        Err(e) => {
            let msg = e.to_string();
            return if msg.contains("too many failed attempts") {
                Err(crate::auth::error_response(
                    axum::http::StatusCode::TOO_MANY_REQUESTS,
                    &msg,
                ))
            } else {
                Err(bad_request("invalid credentials"))
            };
        }
    };
    state
        .audit
        .record(&res.user.name, "login", "session", "token issued");
    Ok(ok(LoginResponse {
        token: res.token,
        name: res.user.name,
        roles: res.user.roles,
        expires_at: res.expires_at,
    }))
}

/// Unauthenticated: is first-run setup still needed (zero users)?
/// Safe to expose — it reveals nothing beyond "no users exist yet".
pub async fn setup_status(
    State(state): State<AppState>,
) -> Json<crate::auth::SuccessResponse<serde_json::Value>> {
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::SetupNeeded)
        .await
        .unwrap_or_else(|_| serde_json::json!({"needed": false}));
    ok(v)
}

#[derive(Deserialize)]
pub struct SetupRequest {
    pub name: String,
    pub password: String,
}

/// Unauthenticated first-admin creation. The agent enforces the only
/// rule that matters: it succeeds solely while the user store is empty.
pub async fn setup_create(
    State(state): State<AppState>,
    Json(req): Json<SetupRequest>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    state
        .agent
        .crypto(crate::agent::proto::CryptoOp::SetupCreate {
            name: req.name,
            password: req.password,
        })
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    state
        .audit
        .record("setup", "user_create", "bootstrap", "first admin");
    Ok(ok(true))
}

/// Mint a single-use WebSocket ticket for the caller's session — use
/// `?ticket=` on `/ws/*` instead of `?token=` so the JWT never appears
/// in a URL.
pub async fn ws_ticket(
    user: AuthUser,
    State(state): State<AppState>,
) -> Json<crate::auth::SuccessResponse<serde_json::Value>> {
    let ticket = state.ws_tickets.issue(&user.token);
    ok(serde_json::json!({"ticket": ticket, "expires_in": 60}))
}

#[derive(Deserialize)]
pub struct TokenRequest {
    /// Lifetime in minutes. Clamped to [1, 10 years].
    #[serde(default)]
    pub ttl_minutes: Option<i64>,
    /// If set, the token can only access these services.
    #[serde(default)]
    pub services: Option<Vec<String>>,
    /// If set, the token keeps only these capabilities (role names +
    /// feature flags + "unrestricted"). Can only narrow, never widen.
    #[serde(default)]
    pub actions: Option<Vec<String>>,
    /// Optional operation categories the token may perform: read, logs,
    /// files, compose, meta, monitoring, backup, git, units, services,
    /// exec. Can only narrow, never widen.
    #[serde(default)]
    pub ops: Option<Vec<String>>,
    /// Cap on how many services the token may create. Accepts a number,
    /// or `true` for the default limit of 1. Omitted/`false` = unlimited.
    /// Can only narrow a parent's cap (min wins).
    #[serde(default)]
    pub service_creates: Option<ServiceCreateLimit>,
    /// If true, the token may fully access services it created itself
    /// (matched via its `jti` in the service meta), even outside the
    /// `services` allowlist. Can only be kept when the caller's own
    /// scope permits it.
    #[serde(default)]
    pub manage_created: bool,
    /// Optional domain limit for compose writes: declared public
    /// hostnames must equal this domain or be a subdomain of it
    /// (e.g. `example.com` allows `app.example.com`). Omit for all.
    /// A scoped parent can only pass on a subdomain of its own domain.
    #[serde(default)]
    pub create_domain: Option<String>,
    /// `false` forbids exchanging this token for a browser session via
    /// `/api/auth/token-login` — the token keeps working as an API/MCP
    /// bearer credential. Default (omitted/true) = allowed.
    #[serde(default)]
    pub browser_login: Option<bool>,
    /// `true` lets the token *read* files and config (file tree, stat,
    /// download, compose read, unit read) of services outside its
    /// `services` allowlist — read-only, still bounded by the user's
    /// own access rules; privileged files (`.git`, `.restic_*`,
    /// `meta.yaml`, `backup.sh`) stay denied. Default off.
    #[serde(default)]
    pub read_other_service_files: bool,
    /// Optional human label shown in the token list (max 80 chars).
    #[serde(default)]
    pub name: Option<String>,
    /// Optional supported OpenSSH public key (`ssh-ed25519`, `ssh-rsa`, or
    /// `ecdsa-sha2-nistp256/384/521`). When set, no bearer secret is returned:
    /// the minted record is key-bound and is activated by signing a one-time
    /// challenge with the private key.
    #[serde(default)]
    pub public_key: Option<String>,
}

/// `service_creates` request value: `true` → default limit 1, a number →
/// that limit, `false` → no limit.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum ServiceCreateLimit {
    Enabled(bool),
    Count(u32),
}

impl ServiceCreateLimit {
    fn limit(&self) -> Option<u32> {
        match self {
            Self::Enabled(true) => Some(1),
            Self::Enabled(false) => None,
            Self::Count(n) => Some(*n),
        }
    }
}

#[derive(Serialize)]
pub struct TokenResponse {
    pub token: String,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    #[serde(default)]
    pub public_key_auth: bool,
}

/// Issue a time-limited, optionally scope-restricted token — e.g. for MCP
/// clients. Scoped tokens intersect with the caller's own permissions.
pub async fn issue_token(
    user: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<TokenRequest>,
) -> Result<Json<crate::auth::SuccessResponse<TokenResponse>>, Response> {
    // Validate input syntax up front so malformed keys are a client error
    // (the agent validates again authoritatively before minting).
    if let Some(key) = req.public_key.as_deref() {
        crate::agent::core::parse_ssh_public_key(key).map_err(|e| bad_request(format!("{e:#}")))?;
    }
    // The agent verifies the parent token, intersects scopes and caps the
    // lifetime itself — the server cannot widen or extend what it relays.
    let now = chrono::Utc::now().timestamp();
    let ttl_secs = req.ttl_minutes.unwrap_or(60).clamp(1, 5_256_000) * 60;
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::Mint {
            token: user.token.clone(),
            ttl_minutes: req.ttl_minutes,
            services: req.services.clone(),
            actions: req.actions.clone(),
            ops: req.ops.clone(),
            service_creates: req.service_creates.as_ref().and_then(|l| l.limit()),
            manage_created: req.manage_created,
            create_domain: req.create_domain.clone(),
            browser_login: req.browser_login,
            read_other_service_files: req.read_other_service_files,
            name: req.name.clone(),
            public_key: req.public_key.clone(),
        })
        .await
        .map_err(|e| crate::auth::error_response(StatusCode::UNAUTHORIZED, format!("{e:#}")))?;
    let token = v["token"].as_str().unwrap_or_default().to_string();
    let expires_at = v["expires_at"].as_i64().unwrap_or(now);
    let token_id = v["token_id"].as_str().map(str::to_string);
    let public_key_auth = v["public_key_auth"].as_bool().unwrap_or(false);
    let fmt = |v: &Option<Vec<String>>| match v {
        Some(s) if !s.is_empty() => s.join(","),
        Some(_) => "none".into(),
        None => "*".into(),
    };
    let detail = format!(
        "ttl={ttl_secs}s services={} actions={} ops={} service_creates={} manage_created={} create_domain={} browser_login={} read_other_files={} name={}",
        fmt(&req.services),
        fmt(&req.actions),
        fmt(&req.ops),
        req.service_creates
            .as_ref()
            .and_then(|l| l.limit())
            .map(|n| n.to_string())
            .unwrap_or_else(|| "*".into()),
        req.manage_created,
        req.create_domain.as_deref().unwrap_or("*"),
        req.browser_login.unwrap_or(true),
        req.read_other_service_files,
        req.name.as_deref().unwrap_or("-")
    );
    state
        .audit
        .record(&user.user.name, "token_issue", "session", &detail);
    Ok(ok(TokenResponse {
        token,
        expires_at,
        token_id,
        public_key_auth,
    }))
}

// ---------------------------------------------------------------------------
// Passkeys (WebAuthn)
// ---------------------------------------------------------------------------

fn login_response_from_agent(v: serde_json::Value) -> LoginResponse {
    LoginResponse {
        token: v["token"].as_str().unwrap_or_default().to_string(),
        name: v["user"]["name"]
            .as_str()
            .or_else(|| v["name"].as_str())
            .unwrap_or_default()
            .to_string(),
        roles: serde_json::from_value(v["user"]["roles"].clone())
            .or_else(|_| serde_json::from_value(v["roles"].clone()))
            .unwrap_or_default(),
        expires_at: v["expires_at"].as_i64().unwrap_or(0),
    }
}

#[derive(Deserialize)]
pub struct PasskeyRegisterStartRequest {
    #[serde(default)]
    pub name: Option<String>,
}

pub async fn passkey_register_start(
    user: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<PasskeyRegisterStartRequest>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::PasskeyRegisterStart {
            token: user.token.clone(),
            name: req.name,
            for_user: None,
        })
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    Ok(ok(v))
}

#[derive(Deserialize)]
pub struct PasskeyRegisterFinishRequest {
    pub ceremony_id: String,
    pub credential: serde_json::Value,
}

pub async fn passkey_register_finish(
    user: AuthUser,
    State(state): State<AppState>,
    Json(req): Json<PasskeyRegisterFinishRequest>,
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

pub async fn passkeys_list(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::PasskeysList {
            token: user.token.clone(),
            for_user: None,
        })
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    Ok(ok(v))
}

pub async fn passkey_delete(
    user: AuthUser,
    State(state): State<AppState>,
    axum::extract::Path(credential_id): axum::extract::Path<String>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::PasskeyDelete {
            token: user.token.clone(),
            credential_id: credential_id.clone(),
            for_user: None,
        })
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    state
        .audit
        .record(&user.user.name, "passkey_delete", &credential_id, "");
    Ok(ok(v))
}

#[derive(Deserialize)]
pub struct PasskeyLoginStartRequest {
    pub name: String,
}

pub async fn passkey_login_start(
    State(state): State<AppState>,
    addr: Option<axum::extract::ConnectInfo<std::net::SocketAddr>>,
    Json(req): Json<PasskeyLoginStartRequest>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::PasskeyLoginStart {
            name: req.name,
            ip: addr.map(|a| a.0.ip().to_string()),
        })
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("too many failed attempts") || msg.contains("too many pending") {
                crate::auth::error_response(StatusCode::TOO_MANY_REQUESTS, msg)
            } else {
                // Do not turn account existence or server-side WebAuthn
                // details into an unauthenticated oracle.
                bad_request("passkey login unavailable")
            }
        })?;
    Ok(ok(v))
}

#[derive(Deserialize)]
pub struct PasskeyLoginFinishRequest {
    pub ceremony_id: String,
    pub credential: serde_json::Value,
}

pub async fn passkey_login_finish(
    State(state): State<AppState>,
    addr: Option<axum::extract::ConnectInfo<std::net::SocketAddr>>,
    ua_header: Option<axum_extra::TypedHeader<axum_extra::headers::UserAgent>>,
    Json(req): Json<PasskeyLoginFinishRequest>,
) -> Result<Json<crate::auth::SuccessResponse<LoginResponse>>, Response> {
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::PasskeyLoginFinish {
            ceremony_id: req.ceremony_id,
            credential: req.credential,
            ip: addr.map(|a| a.0.ip().to_string()),
            ua: ua_header.map(|h| h.as_str().to_string()),
        })
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("too many failed attempts") {
                crate::auth::error_response(StatusCode::TOO_MANY_REQUESTS, msg)
            } else {
                bad_request("passkey authentication failed")
            }
        })?;
    let out = login_response_from_agent(v);
    state
        .audit
        .record(&out.name, "passkey_login", "session", "token issued");
    Ok(ok(out))
}

// ---------------------------------------------------------------------------
// Public-key-bound token activation
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct TokenKeyChallengeRequest {
    /// The `token_id`/`jti` returned when the key-bound token was minted.
    pub token_id: String,
}

pub async fn token_key_challenge(
    State(state): State<AppState>,
    Json(req): Json<TokenKeyChallengeRequest>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::TokenKeyChallenge {
            token_id: req.token_id,
        })
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    Ok(ok(v))
}

#[derive(Deserialize)]
pub struct TokenKeyLoginRequest {
    pub challenge_id: String,
    /// Raw signature over `b"ddm/token-key-login/v1\0" + challenge`,
    /// base64url or standard base64 encoded. Ed25519 uses its raw 64-byte
    /// signature, RSA a raw PKCS#1 v1.5 SHA-256/SHA-512 signature, and ECDSA
    /// the usual ASN.1 DER encoding with the curve-mandated SHA-2 hash.
    pub signature: String,
}

pub async fn token_key_login(
    State(state): State<AppState>,
    Json(req): Json<TokenKeyLoginRequest>,
) -> Result<Json<crate::auth::SuccessResponse<LoginResponse>>, Response> {
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::TokenKeyLogin {
            challenge_id: req.challenge_id,
            signature: req.signature,
        })
        .await
        .map_err(|e| bad_request(format!("{e:#}")))?;
    let out = login_response_from_agent(v);
    state
        .audit
        .record(&out.name, "token_key_login", "session", "token issued");
    Ok(ok(out))
}

#[derive(Deserialize)]
pub struct TokenLoginRequest {
    /// The minted token to exchange — the short token handed out at
    /// mint time or the underlying JWT.
    pub token: String,
}

/// Exchange a minted token for a browser session. Returns the same
/// session shape as `/api/auth/login`; the resolved JWT carries the
/// token's scopes unchanged. Tokens minted with `browser_login: false`
/// are rejected.
pub async fn token_login(
    State(state): State<AppState>,
    Json(req): Json<TokenLoginRequest>,
) -> Result<Json<crate::auth::SuccessResponse<LoginResponse>>, Response> {
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::TokenLogin { token: req.token })
        .await
        .map_err(|e| crate::auth::bad_request(format!("{e:#}")))?;
    Ok(ok(LoginResponse {
        token: v["token"].as_str().unwrap_or_default().to_string(),
        name: v["name"].as_str().unwrap_or_default().to_string(),
        roles: serde_json::from_value(v["roles"].clone()).unwrap_or_default(),
        expires_at: v["expires_at"].as_i64().unwrap_or(0),
    }))
}

/// List registered sessions and minted tokens: admins see all, other
/// users only their own.
pub async fn tokens_list(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::auth::SuccessResponse<serde_json::Value>>, Response> {
    let v = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::TokensList {
            token: user.token.clone(),
        })
        .await
        .map_err(|e| crate::auth::internal(format!("{e:#}")))?;
    Ok(ok(v))
}

/// Rename a registered token/session record. Same permission rule as
/// revoke (enforced agent-side): admins any, users their own.
#[derive(Deserialize)]
pub struct RenameTokenRequest {
    /// New label; empty/`null` clears it. Trimmed, capped at 120 chars.
    #[serde(default)]
    pub name: Option<String>,
}

pub async fn rename_token(
    user: AuthUser,
    State(state): State<AppState>,
    axum::extract::Path(jti): axum::extract::Path<String>,
    Json(req): Json<RenameTokenRequest>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    state
        .agent
        .crypto(crate::agent::proto::CryptoOp::RenameToken {
            token: user.token.clone(),
            jti,
            name: req.name,
        })
        .await
        .map_err(|e| crate::auth::bad_request(format!("{e:#}")))?;
    Ok(ok(true))
}

/// Revoke a minted token by jti — takes effect on the next request.
pub async fn revoke_token(
    user: AuthUser,
    State(state): State<AppState>,
    axum::extract::Path(jti): axum::extract::Path<String>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    state
        .agent
        .crypto(crate::agent::proto::CryptoOp::RevokeToken {
            token: user.token.clone(),
            jti,
        })
        .await
        .map_err(|e| crate::auth::bad_request(format!("{e:#}")))?;
    Ok(ok(true))
}

#[derive(Serialize)]
pub struct MeResponse {
    pub name: String,
    pub roles: Vec<String>,
    pub features: crate::users::UserFeatures,
    pub access: Vec<crate::users::AccessRule>,
    pub compose_policy: Option<String>,
}

pub async fn me(user: AuthUser) -> Json<crate::auth::SuccessResponse<MeResponse>> {
    ok(MeResponse {
        name: user.user.name,
        roles: user.user.roles,
        features: user.user.features,
        access: user.user.access,
        compose_policy: user.user.compose_policy,
    })
}

pub async fn logout_all(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<crate::auth::SuccessResponse<bool>>, Response> {
    if !user.user.is_admin() {
        return Err(crate::auth::forbidden());
    }
    state
        .agent
        .crypto(crate::agent::proto::CryptoOp::Rotate {
            token: user.token.clone(),
        })
        .await
        .map_err(|e| crate::auth::internal(format!("{e:#}")))?;
    state.audit.record(
        &user.user.name,
        "logout_all",
        "sessions",
        "jwt secret rotated",
    );
    Ok(ok(true))
}
