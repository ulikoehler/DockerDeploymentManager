use crate::users::User;
use axum::{
    extract::FromRequestParts,
    http::{request::Parts, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use std::sync::RwLock;
use tracing::warn;

// ---------------------------------------------------------------------------
// JWT
// ---------------------------------------------------------------------------

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String, // user name
    pub roles: Vec<String>,
    pub exp: i64,
    pub iat: i64,
    /// Secret generation; incremented on logout-all to invalidate old tokens.
    pub gen: u64,
    /// Optional restrictions baked into the token (e.g. time-limited MCP
    /// tokens). Applied on top of the user's own permissions — can only
    /// narrow, never widen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<TokenScope>,
    /// The user's `token_version` at issue time; bumped on password change
    /// so old tokens die. Missing (=0) matches users never rotated.
    #[serde(default)]
    pub sv: u64,
    /// Unique id for minted tokens and registered browser/API sessions —
    /// enables per-token revocation via the token registry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// True only for short-lived credentials derived from a public-key-bound
    /// grant by a successful challenge signature. The grant JWT itself is
    /// never bearer-usable, even if it is accidentally disclosed internally.
    #[serde(default, skip_serializing_if = "is_false")]
    pub key_activated: bool,
}

/// Restrictions embedded in a token. When present, the authenticated user is
/// intersected with this scope before any permission check runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenScope {
    /// If set, only these service names are accessible.
    #[serde(default)]
    pub services: Option<Vec<String>>,
    /// If set, the token keeps only these capabilities: role names
    /// (e.g. "operator", "admin"), feature flags (e.g. "edit_compose",
    /// "run_commands") and "unrestricted" (compose policy bypass).
    #[serde(default)]
    pub actions: Option<Vec<String>>,
    /// If set, the token may only perform these operation categories:
    /// read, logs, files, compose, meta, monitoring, backup, git, units,
    /// services, exec. Enforced agent-side per verb; can only narrow.
    #[serde(default)]
    pub ops: Option<Vec<String>>,
    /// If set, the token may create at most this many services. Creations
    /// are attributed to the token's `jti` in the service meta, so the cap
    /// survives restarts and is per-token, not per-user. Child tokens
    /// intersect with `min(parent, requested)` — can only narrow.
    #[serde(default)]
    pub service_creates: Option<u32>,
    /// If true, the token may access services it created itself
    /// (meta `created_by_token` == `jti`) regardless of the `services`
    /// allowlist — combine with `services: []` + `service_creates` for a
    /// "provision-and-manage only" token. Can only narrow: a parent
    /// without it cannot pass it on.
    #[serde(default)]
    pub manage_created: bool,
    /// If set, compose content this token writes (service creation,
    /// compose PUT, compose-file file writes) may only declare public
    /// hostnames equal to this domain or to a subdomain of it — e.g.
    /// `example.com` permits `app.example.com` and `a.b.example.com`.
    /// "All" (absent) = unrestricted. Children may only narrow to a
    /// subdomain of the parent's domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create_domain: Option<String>,
    /// `Some(false)` forbids exchanging this token for a browser
    /// session via `/api/auth/token-login` — API/MCP bearer use is
    /// unaffected. Absent = allowed (the default). Can only narrow:
    /// a parent that denies it cannot mint a child that allows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_login: Option<bool>,
    /// If true, the token may *read* files and config (file tree,
    /// stat, download, compose read, unit read) of services outside its
    /// `services` allowlist — still bounded by the user's own access
    /// rules, and the file layer's privileged-file denylist (`.git`,
    /// `.restic_*`, `meta.yaml`, `backup.sh`) applies unchanged. No
    /// writes, exec, git or monitoring/backup config. Default off;
    /// a scoped parent without it cannot pass it to a child.
    #[serde(default)]
    pub read_other_service_files: bool,
}

/// Normalize a `create_domain` scope value: lowercase, no trailing dot,
/// must look like a DNS name. Returns `None` for empty/invalid input —
/// callers decide whether that means "unrestricted" or an error.
pub fn normalize_create_domain(raw: &str) -> Option<String> {
    let d = raw.trim().trim_end_matches('.').to_lowercase();
    if d.is_empty() || d.len() > 253 {
        return None;
    }
    let ok = d.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    }) && d.contains('.');
    ok.then_some(d)
}

/// Grant a scoped user access to services created by its token — prepends
/// exact allow rules (first match wins) for each `names` entry, so the
/// grant survives the `services` scope and the user's own later denies.
/// `names` comes from the agent, which owns the service dir.
pub fn grant_created_services(user: &mut User, claims: &Claims, names: &[String]) {
    let Some(scope) = &claims.scope else { return };
    if !scope.manage_created || claims.jti.is_none() {
        return;
    }
    for n in names {
        user.access.insert(
            0,
            crate::users::AccessRule {
                kind: crate::users::AccessRuleType::Exact,
                pattern: n.clone(),
                effect: crate::users::AccessEffect::Allow,
            },
        );
    }
}

/// Apply a token scope to a user, narrowing their effective permissions.
/// `default_access` is the server's fallback for users with no matching
/// access rule — the service scope is intersected with the user's *current*
/// access, so a scope can only ever narrow, never widen.
pub fn apply_token_scope(
    user: &mut User,
    scope: &TokenScope,
    default_access: crate::config::DefaultAccess,
) {
    use crate::users::{AccessEffect, AccessRuleType};
    // Reference for "what could this user already reach" before any scope
    // narrowing — evaluated against the pre-scope roles/rules.
    let pre_scope = user.clone();
    if let Some(actions) = &scope.actions {
        let has = |a: &str| actions.iter().any(|x| x == a);
        // Keep only the requested roles the user actually has (has_role
        // treats admin as having every role, so an admin scoping a token to
        // "operator" gets operator rights).
        let kept: Vec<String> = actions
            .iter()
            .filter(|a| user.has_role(a))
            .cloned()
            .collect();
        user.roles = kept;
        // Features are evaluated against the *effective* pre-scope
        // capabilities: admins implicitly hold every feature even though
        // their stored flags are false, so `actions` must not AND them
        // down to nothing.
        let f = &mut user.features;
        let cap = |name: &str, cur: bool| has(name) && (pre_scope.is_admin() || cur);
        f.create_services = cap("create_services", f.create_services);
        f.edit_compose = cap("edit_compose", f.edit_compose);
        f.edit_units = cap("edit_units", f.edit_units);
        f.run_commands = cap("run_commands", f.run_commands);
        f.manage_backup = cap("manage_backup", f.manage_backup);
        f.manage_monitoring = cap("manage_monitoring", f.manage_monitoring);
        f.edit_files = cap("edit_files", f.edit_files);
        f.exec_containers = cap("exec_containers", f.exec_containers);
        f.mount_files = cap("mount_files", f.mount_files);
        f.push_images = cap("push_images", f.push_images);
        if !has("unrestricted") && user.compose_policy.as_deref() == Some("unrestricted") {
            user.compose_policy = None; // fall back to the default policy
        }
    }
    if let Some(services) = &scope.services {
        // `admin` bypasses all service-access rules — a service-scoped token
        // must not keep it, or the scope is a silent no-op.
        user.roles.retain(|r| r != "admin");
        // …but admin *implies* operator, and core service operations
        // (compose actions, unit writes) require the operator role — an
        // admin-minted service token keeps operator rights on its allowed
        // services. An explicit `actions` list stays fully user-controlled.
        if scope.actions.is_none()
            && pre_scope.is_admin()
            && !user.roles.iter().any(|r| r == "operator")
        {
            user.roles.push("operator".to_string());
        }
        // Intersection semantics: the user's explicit denies still apply,
        // then exact allows for the scoped services the user could already
        // reach, then deny the rest. Services outside the user's current
        // access are dropped — the scope narrows, it never widens.
        let mut rules: Vec<crate::users::AccessRule> = user
            .access
            .iter()
            .filter(|r| r.effect == AccessEffect::Deny)
            .cloned()
            .collect();
        rules.extend(
            services
                .iter()
                .filter(|s| crate::permissions::can_access_service(&pre_scope, s, default_access))
                .map(|s| crate::users::AccessRule {
                    kind: AccessRuleType::Exact,
                    pattern: s.clone(),
                    effect: AccessEffect::Allow,
                }),
        );
        rules.push(crate::users::AccessRule {
            kind: AccessRuleType::Glob,
            pattern: "*".into(),
            effect: AccessEffect::Deny,
        });
        user.access = rules;
    }
    // A scoped token without an explicit `actions` list stays a full
    // operator *within its allowed services*: carry forward every
    // operational feature the pre-scope principal could exercise —
    // admins implicitly have all of them, and dropping the `admin`
    // role for a `services` scope must not silently strip edit_files /
    // exec_containers / manage_backup / etc. `actions` still narrows
    // when present, and global capabilities are never granted here:
    // create_services (unless a service_creates cap is set below),
    // push_images, mount_files.
    if scope.actions.is_none() {
        let f = &mut user.features;
        f.edit_files |= pre_scope.is_admin() || pre_scope.features.edit_files;
        f.exec_containers |= pre_scope.is_admin() || pre_scope.features.exec_containers;
        f.manage_backup |= pre_scope.is_admin() || pre_scope.features.manage_backup;
        f.manage_monitoring |= pre_scope.is_admin() || pre_scope.features.manage_monitoring;
        f.edit_compose |= pre_scope.is_admin() || pre_scope.features.edit_compose;
        f.edit_units |= pre_scope.is_admin() || pre_scope.features.edit_units;
        f.run_commands |= pre_scope.is_admin() || pre_scope.features.run_commands;
    }
    // A `service_creates` cap implies the right to create — otherwise a
    // `services`-scoped token (which drops `admin`) could never use it.
    // Still gated on the pre-scope user actually being able to create:
    // the scope carries the capability forward, never grants it.
    if scope.service_creates.is_some()
        && (pre_scope.is_admin() || pre_scope.features.create_services)
    {
        user.features.create_services = true;
    }
}

/// Holds the JWT secret. Secret rotation invalidates all issued tokens.
pub struct JwtKeys {
    secret: RwLock<String>,
    generation: RwLock<u64>,
}

impl JwtKeys {
    pub fn new(secret: String) -> Self {
        Self {
            secret: RwLock::new(secret),
            generation: RwLock::new(0),
        }
    }

    pub fn issue(
        &self,
        user: &User,
        ttl_seconds: i64,
        scope: Option<TokenScope>,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let now = chrono::Utc::now().timestamp();
        let claims = Claims {
            sub: user.name.clone(),
            roles: user.roles.clone(),
            iat: now,
            exp: now + ttl_seconds,
            gen: *self.generation.read().unwrap(),
            scope,
            sv: user.token_version,
            jti: None,
            key_activated: false,
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.secret.read().unwrap().as_bytes()),
        )
    }

    /// Issue a token from raw claims fields — used by the agent when
    /// minting scoped children (the caller's narrowed roles are preserved).
    /// `jti` registers the token for revocation; pass `None` for
    /// unregistered tokens.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_claims(
        &self,
        sub: &str,
        roles: Vec<String>,
        ttl_seconds: i64,
        scope: Option<TokenScope>,
        sv: u64,
        jti: Option<String>,
        key_activated: bool,
    ) -> Result<String, jsonwebtoken::errors::Error> {
        let now = chrono::Utc::now().timestamp();
        let claims = Claims {
            sub: sub.to_string(),
            roles,
            iat: now,
            exp: now + ttl_seconds,
            gen: *self.generation.read().unwrap(),
            scope,
            sv,
            jti,
            key_activated,
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(self.secret.read().unwrap().as_bytes()),
        )
    }

    pub fn verify(&self, token: &str) -> Option<Claims> {
        let claims = decode::<Claims>(
            token,
            &DecodingKey::from_secret(self.secret.read().unwrap().as_bytes()),
            &Validation::default(),
        )
        .ok()?
        .claims;
        if claims.gen != *self.generation.read().unwrap() {
            warn!("token with stale generation rejected");
            return None;
        }
        Some(claims)
    }

    /// Rotate secret + bump generation: invalidates every issued token.
    pub fn rotate(&self) {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let new_secret: String = (0..64)
            .map(|_| {
                let idx = rng.gen_range(0..62);
                b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[idx] as char
            })
            .collect();
        *self.secret.write().unwrap() = new_secret;
        *self.generation.write().unwrap() += 1;
    }
}

// ---------------------------------------------------------------------------
// Axum extractor
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user: User,
    /// Verified claims (scope already applied to `user`). Kept for
    /// introspection (e.g. `claims.scope`, `jti`) — not currently read.
    #[allow(dead_code)]
    pub claims: Claims,
    /// The raw bearer token — passed to the agent as the justification for
    /// privileged ops. Never logged.
    pub token: String,
}

#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub success: bool,
    pub error: String,
}

pub fn error_response(status: StatusCode, msg: impl Into<String>) -> Response {
    (
        status,
        Json(ErrorBody {
            success: false,
            error: msg.into(),
        }),
    )
        .into_response()
}

pub fn forbidden() -> Response {
    error_response(StatusCode::FORBIDDEN, "forbidden")
}

pub fn bad_request(msg: impl Into<String>) -> Response {
    error_response(StatusCode::BAD_REQUEST, msg)
}

pub fn not_found(msg: impl Into<String>) -> Response {
    error_response(StatusCode::NOT_FOUND, msg)
}

pub fn internal(msg: impl Into<String>) -> Response {
    error_response(StatusCode::INTERNAL_SERVER_ERROR, msg)
}

/// One-time WebSocket tickets: `POST /api/auth/ws-ticket` mints a random
/// single-use ticket bound to the caller's session token. Browser WS
/// clients use `?ticket=` instead of `?token=` so the JWT itself never
/// appears in a URL (access logs, browser history, Referer headers).
#[derive(Default)]
pub struct TicketStore {
    inner: std::sync::Mutex<std::collections::HashMap<String, (String, std::time::Instant)>>,
}

impl TicketStore {
    const TTL: std::time::Duration = std::time::Duration::from_secs(60);

    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a single-use ticket for `token`, valid for `TTL`.
    pub fn issue(&self, token: &str) -> String {
        let mut map = self.inner.lock().unwrap();
        let now = std::time::Instant::now();
        map.retain(|_, (_, exp)| *exp > now);
        let ticket = uuid::Uuid::new_v4().to_string();
        map.insert(ticket.clone(), (token.to_string(), now + Self::TTL));
        ticket
    }

    /// Consume a ticket — single-use even before expiry.
    pub fn redeem(&self, ticket: &str) -> Option<String> {
        let (token, exp) = self.inner.lock().unwrap().remove(ticket)?;
        (exp > std::time::Instant::now()).then_some(token)
    }
}

/// `?ticket=` on `/ws/*`: redeem a single-use ticket into its session
/// token. Tickets only exist where `?token=` is already accepted.
fn ticket_token(parts: &Parts, state: &crate::AppState) -> Option<String> {
    if !parts.uri.path().starts_with("/ws/") {
        return None;
    }
    let ticket = parts.uri.query().and_then(|q| {
        q.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            (k == "ticket").then_some(v.to_string())
        })
    })?;
    state.ws_tickets.redeem(&ticket)
}

/// Verify the bearer token in `parts` (header, `?token=`/`?ticket=` on
/// WebSocket routes), load the user and apply any token scope. Shared by
/// the `AuthUser` extractor and the MCP auth middleware.
pub async fn authenticate(parts: &Parts, state: &crate::AppState) -> Result<AuthUser, Response> {
    let token = bearer_token(parts)
        .map(str::to_owned)
        .or_else(|| ticket_token(parts, state))
        .ok_or_else(|| error_response(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
    let verified: serde_json::Value = state
        .agent
        .crypto(crate::agent::proto::CryptoOp::Verify {
            token: token.to_string(),
        })
        .await
        .map_err(|e| error_response(StatusCode::UNAUTHORIZED, e.to_string()))?;
    let claims: Claims = serde_json::from_value(verified["claims"].clone())
        .map_err(|_| error_response(StatusCode::UNAUTHORIZED, "invalid token"))?;
    let mut user: User = serde_json::from_value(verified["user"].clone())
        .map_err(|_| error_response(StatusCode::UNAUTHORIZED, "unknown user"))?;
    if let Some(scope) = &claims.scope {
        let default_access = state.config.get().await.security.default_access;
        apply_token_scope(&mut user, scope, default_access);
        let created: Vec<String> =
            serde_json::from_value(verified["created_services"].clone()).unwrap_or_default();
        grant_created_services(&mut user, &claims, &created);
    }
    Ok(AuthUser {
        user,
        claims,
        token: token.to_string(),
    })
}

#[axum::async_trait]
impl FromRequestParts<crate::AppState> for AuthUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &crate::AppState,
    ) -> Result<Self, Self::Rejection> {
        authenticate(parts, state).await
    }
}

/// Extract bearer token from Authorization header or `?token=`/`access_token`
/// (needed for WebSocket clients that can't set headers).
pub fn bearer_token(parts: &Parts) -> Option<&str> {
    if let Some(v) = parts
        .headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    {
        return Some(v);
    }
    // `?token=` is only honored on WebSocket routes — elsewhere tokens must
    // use the Authorization header so they can't leak via URLs in logs,
    // browser history or Referer headers.
    if !parts.uri.path().starts_with("/ws/") {
        return None;
    }
    parts.uri.query().and_then(|q| {
        q.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            matches!(k, "token" | "access_token").then_some(v)
        })
    })
}

// ---------------------------------------------------------------------------
// Login throttling
// ---------------------------------------------------------------------------

/// Per-username login failure limiter: after `MAX_FAILS` consecutive
/// failures the account is locked for `LOCKOUT`. In-memory only — a restart
/// resets it, which is acceptable since the lockout's purpose is slowing
/// online brute force, not punishing users.
pub struct LoginThrottle {
    inner: std::sync::Mutex<std::collections::HashMap<String, FailState>>,
}

struct FailState {
    count: u32,
    locked_until: Option<std::time::Instant>,
}

impl LoginThrottle {
    const MAX_FAILS: u32 = 5;
    const LOCKOUT: std::time::Duration = std::time::Duration::from_secs(60);

    pub fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// True while `name` is locked out.
    pub fn is_locked(&self, name: &str) -> bool {
        let mut map = self.inner.lock().unwrap();
        let Some(st) = map.get(name) else {
            return false;
        };
        match st.locked_until {
            Some(until) if until > std::time::Instant::now() => true,
            Some(_) => {
                map.remove(name); // lockout expired
                false
            }
            None => false,
        }
    }

    pub fn record_failure(&self, name: &str) {
        let mut map = self.inner.lock().unwrap();
        let st = map.entry(name.to_string()).or_insert(FailState {
            count: 0,
            locked_until: None,
        });
        st.count += 1;
        if st.count >= Self::MAX_FAILS {
            st.locked_until = Some(std::time::Instant::now() + Self::LOCKOUT);
        }
    }

    pub fn record_success(&self, name: &str) {
        self.inner.lock().unwrap().remove(name);
    }
}

#[derive(Debug, Serialize)]
pub struct SuccessResponse<T: Serialize> {
    pub success: bool,
    pub data: T,
}

pub fn ok<T: Serialize>(data: T) -> Json<SuccessResponse<T>> {
    Json(SuccessResponse {
        success: true,
        data,
    })
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use crate::users::{User, UserFeatures};

    fn u() -> User {
        User {
            name: "alice".into(),
            password_hash: String::new(),
            roles: vec!["operator".into()],
            access: vec![],
            features: UserFeatures::default(),
            compose_policy: None,
            token_version: 0,
            restrictions: crate::users::UserRestrictions::default(),
            passkeys: vec![],
        }
    }

    #[test]
    fn forged_signature_rejected() {
        let keys = JwtKeys::new("secret-a".into());
        let t = keys.issue(&u(), 60, None).unwrap();
        let other = JwtKeys::new("secret-b".into());
        assert!(other.verify(&t).is_none());
    }

    #[test]
    fn tampered_payload_rejected() {
        let keys = JwtKeys::new("s".into());
        let t = keys.issue(&u(), 60, None).unwrap();
        // flip a char in the payload segment
        let mut parts: Vec<String> = t.split('.').map(String::from).collect();
        let payload = parts[1].as_bytes().to_vec();
        let flip = if payload[0] == b'A' { b'B' } else { b'A' };
        let mut p = payload;
        p[0] = flip;
        parts[1] = String::from_utf8(p).unwrap();
        let forged = parts.join(".");
        assert!(keys.verify(&forged).is_none());
    }

    #[test]
    fn expired_rejected() {
        let keys = JwtKeys::new("s".into());
        let t = keys.issue(&u(), -120, None).unwrap(); // expired (past 60s leeway)
        assert!(keys.verify(&t).is_none());
    }

    #[test]
    fn rotate_invalidates_all_tokens() {
        let keys = JwtKeys::new("s".into());
        let t = keys.issue(&u(), 60, None).unwrap();
        assert!(keys.verify(&t).is_some());
        keys.rotate();
        assert!(keys.verify(&t).is_none());
    }

    #[test]
    fn alg_none_style_garbage_rejected() {
        let keys = JwtKeys::new("s".into());
        // unsigned-looking token, garbage, empty
        for t in ["eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.", "a.b.c", ""] {
            assert!(keys.verify(t).is_none());
        }
    }

    #[test]
    fn token_scope_narrows_but_never_widens() {
        use crate::config::DefaultAccess;
        use crate::permissions::can_access_service;
        use crate::users::{AccessEffect, AccessRule, AccessRuleType};

        // scope keeps only listed actions
        let mut user = u();
        user.features.edit_compose = true;
        let scope = TokenScope {
            services: Some(vec!["web1".into()]),
            actions: Some(vec!["edit_compose".into()]),
            ops: None,
            service_creates: None,
            manage_created: false,
            create_domain: None,
            browser_login: None,
            read_other_service_files: false,
        };
        apply_token_scope(&mut user, &scope, DefaultAccess::Allow);
        assert!(!user.roles.iter().any(|r| r == "operator"));
        assert!(user.features.edit_compose);
        assert!(!user.features.run_commands);
        assert!(can_access_service(&user, "web1", DefaultAccess::Allow));
        assert!(!can_access_service(&user, "db", DefaultAccess::Allow));

        // a user's own deny beats the scope's allow (intersection)
        let mut user = u();
        user.access = vec![AccessRule {
            kind: AccessRuleType::Exact,
            pattern: "web1".into(),
            effect: AccessEffect::Deny,
        }];
        apply_token_scope(&mut user, &scope, DefaultAccess::Allow);
        assert!(!can_access_service(&user, "web1", DefaultAccess::Allow));

        // a service scope must not widen access: with default-deny and an
        // allow only for "web", scoping to ["web", "db"] grants web but not db
        let mut user = u();
        user.access = vec![AccessRule {
            kind: AccessRuleType::Exact,
            pattern: "web".into(),
            effect: AccessEffect::Allow,
        }];
        let scope3 = TokenScope {
            services: Some(vec!["web".into(), "db".into()]),
            actions: None,
            ops: None,
            service_creates: None,
            manage_created: false,
            create_domain: None,
            browser_login: None,
            read_other_service_files: false,
        };
        apply_token_scope(&mut user, &scope3, DefaultAccess::Deny);
        assert!(can_access_service(&user, "web", DefaultAccess::Deny));
        assert!(!can_access_service(&user, "db", DefaultAccess::Deny));

        // ...and a user with no access at all gets nothing from a scope
        let mut user = u();
        apply_token_scope(&mut user, &scope3, DefaultAccess::Deny);
        assert!(!can_access_service(&user, "web", DefaultAccess::Deny));
        assert!(!can_access_service(&user, "db", DefaultAccess::Deny));

        // admin scoping to "operator" keeps operator rights (admin implies
        // all roles) but loses admin itself
        let mut user = u();
        user.roles = vec!["admin".into()];
        let scope2 = TokenScope {
            services: None,
            actions: Some(vec!["operator".into()]),
            ops: None,
            service_creates: None,
            manage_created: false,
            create_domain: None,
            browser_login: None,
            read_other_service_files: false,
        };
        apply_token_scope(&mut user, &scope2, DefaultAccess::Deny);
        assert!(!user.is_admin());
        assert!(user.has_role("operator"));

        // no scope = unchanged
        let mut user = u();
        apply_token_scope(
            &mut user,
            &TokenScope {
                services: None,
                actions: None,
                ops: None,
                service_creates: None,
                manage_created: false,
                create_domain: None,
                browser_login: None,
                read_other_service_files: false,
            },
            DefaultAccess::Deny,
        );
        assert_eq!(user.roles, vec!["operator"]);
        assert!(user.access.is_empty());
    }

    #[test]
    fn scoped_token_keeps_operational_features() {
        use crate::config::DefaultAccess;

        // admin + services scope, no actions list: the token must remain
        // a full operator *within* the allowed services — dropping admin
        // may not strip edit_files/exec_containers/manage_backup/etc.
        let mut admin = u();
        admin.roles = vec!["admin".into()];
        apply_token_scope(
            &mut admin,
            &TokenScope {
                services: Some(vec!["web".into()]),
                actions: None,
                ops: None,
                service_creates: None,
                manage_created: false,
                create_domain: None,
                browser_login: None,
                read_other_service_files: false,
            },
            DefaultAccess::Deny,
        );
        assert!(!admin.is_admin());
        let f = &admin.features;
        assert!(f.edit_files && f.exec_containers && f.manage_backup);
        assert!(f.manage_monitoring && f.edit_compose && f.edit_units);
        assert!(f.run_commands);
        // ...but global capabilities are never granted by a scope
        assert!(!f.create_services && !f.push_images && !f.mount_files);

        // an explicit actions list still narrows capabilities exactly
        let mut admin = u();
        admin.roles = vec!["admin".into()];
        apply_token_scope(
            &mut admin,
            &TokenScope {
                services: Some(vec!["web".into()]),
                actions: Some(vec!["edit_files".into()]),
                ops: None,
                service_creates: None,
                manage_created: false,
                create_domain: None,
                browser_login: None,
                read_other_service_files: false,
            },
            DefaultAccess::Deny,
        );
        assert!(admin.features.edit_files);
        assert!(!admin.features.exec_containers && !admin.features.manage_backup);

        // a non-admin never gains features it did not have
        let mut op = u(); // operator, default features
        apply_token_scope(
            &mut op,
            &TokenScope {
                services: Some(vec!["web".into()]),
                actions: None,
                ops: None,
                service_creates: None,
                manage_created: false,
                create_domain: None,
                browser_login: None,
                read_other_service_files: false,
            },
            DefaultAccess::Deny,
        );
        assert!(!op.features.edit_files && !op.features.exec_containers);
        assert!(!op.features.manage_backup && !op.features.edit_compose);
        assert!(op.features.run_commands); // pre-existing default
    }

    #[test]
    fn tickets_are_single_use() {
        let store = TicketStore::new();
        let t = store.issue("session-token");
        assert_eq!(store.redeem(&t).as_deref(), Some("session-token"));
        assert!(store.redeem(&t).is_none(), "ticket replayed");
        assert!(store.redeem("nonexistent").is_none());
    }

    #[test]
    fn bearer_from_query_only_for_ws_keys() {
        use axum::http::Request;
        let req = Request::builder()
            .uri("/ws/x?token=abc&other=1")
            .body(())
            .unwrap();
        let (parts, _) = req.into_parts();
        assert_eq!(bearer_token(&parts), Some("abc"));

        let req = Request::builder().uri("/ws/x?tok=notit").body(()).unwrap();
        let (parts, _) = req.into_parts();
        assert_eq!(bearer_token(&parts), None);

        // query tokens are ignored outside /ws/*
        let req = Request::builder()
            .uri("/api/services?token=abc")
            .body(())
            .unwrap();
        let (parts, _) = req.into_parts();
        assert_eq!(bearer_token(&parts), None);

        // header beats query
        let req = Request::builder()
            .uri("/x?token=query")
            .header(axum::http::header::AUTHORIZATION, "Bearer hdr")
            .body(())
            .unwrap();
        let (parts, _) = req.into_parts();
        assert_eq!(bearer_token(&parts), Some("hdr"));
    }
}
