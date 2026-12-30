use anyhow::{Context, Result};
use notify::{Config as NotifyConfig, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, RwLock};
use tracing::{error, info};

// ---------------------------------------------------------------------------
// Config schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub paths: PathsConfig,
    #[serde(default)]
    pub docker: DockerConfig,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub backup: BackupConfig,
    #[serde(default)]
    pub monitoring: MonitoringConfig,
    #[serde(default)]
    pub gitops: GitOpsConfig,
    #[serde(default)]
    pub service_templates: Vec<ServiceTemplate>,
    #[serde(default)]
    pub systemd: SystemdConfig,
    #[serde(default)]
    pub webdav: WebdavConfig,
    #[serde(default)]
    pub sections: Vec<Section>,
    /// Path to the users file (relative to config dir if not absolute).
    #[serde(default = "default_users_file")]
    pub users_file: String,
}

fn default_users_file() -> String {
    "users.yaml".to_string()
}

impl AppConfig {
    /// Strip all credential material in place — used by the unprivileged
    /// server in privilege-separated mode so a compromise exposes no
    /// notifier tokens, git credentials, webhook secrets, or backup env.
    /// `*_env` names are kept: they are variable *names*, not secrets.
    pub fn redact_secrets(&mut self) {
        const MASK: &str = "***";
        let mask_opt = |v: &mut Option<String>| {
            if v.is_some() {
                *v = Some(MASK.into());
            }
        };
        // notifiers — every secret-bearing field
        for n in &mut self.monitoring.notifiers {
            match n {
                NotifierConfig::SlackWebhook { url, .. } => mask_opt(url),
                NotifierConfig::Telegram { bot_token, .. } => mask_opt(bot_token),
                NotifierConfig::Email {
                    username, password, ..
                } => {
                    mask_opt(username);
                    mask_opt(password);
                }
                NotifierConfig::Webhook { url, headers, .. } => {
                    if !url.is_empty() {
                        *url = MASK.into();
                    }
                    for v in headers.values_mut() {
                        *v = MASK.into();
                    }
                }
            }
        }
        // gitops — token + webhook secret + creds embedded in the URL
        mask_opt(&mut self.gitops.token);
        mask_opt(&mut self.gitops.webhook_secret);
        self.gitops.url = strip_url_creds(&self.gitops.url);
        // backup — repo URL creds + env values (AWS keys, restic password, …)
        self.backup.repository_base = strip_url_creds(&self.backup.repository_base);
        if let Some(t) = &mut self.backup.repository_template {
            *t = strip_url_creds(t);
        }
        for v in self.backup.extra_env.values_mut() {
            *v = MASK.into();
        }
    }
}

/// Remove `user:pass@` from a URL, preserving scheme and host.
pub(crate) fn strip_url_creds(u: &str) -> String {
    match u.split_once("://") {
        Some((scheme, rest)) => match rest.split_once('@') {
            Some((_creds, host)) => format!("{scheme}://***:***@{host}"),
            None => u.to_string(),
        },
        None => u.to_string(),
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            paths: PathsConfig::default(),
            docker: DockerConfig::default(),
            runtime: RuntimeConfig::default(),
            logging: LoggingConfig::default(),
            security: SecurityConfig::default(),
            backup: BackupConfig::default(),
            monitoring: MonitoringConfig::default(),
            gitops: GitOpsConfig::default(),
            service_templates: vec![],
            systemd: SystemdConfig::default(),
            webdav: WebdavConfig::default(),
            sections: vec![],
            users_file: default_users_file(),
        }
    }
}

/// WebDAV file surface (`/dav`). Off by default: it is a second write path
/// into the service directories, so enabling it is an explicit decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebdavConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Largest single upload accepted, in bytes.
    #[serde(default = "default_max_upload")]
    pub max_upload_bytes: u64,
    /// How long a `LOCK` is held before it expires (seconds).
    #[serde(default = "default_lock_timeout")]
    pub lock_timeout_secs: u64,
}

fn default_max_upload() -> u64 {
    512 * 1024 * 1024
}

fn default_lock_timeout() -> u64 {
    3600
}

impl Default for WebdavConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_upload_bytes: default_max_upload(),
            lock_timeout_secs: default_lock_timeout(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_jwt_secret_env")]
    pub jwt_secret_env: String,
    #[serde(default = "default_token_ttl")]
    pub token_ttl_minutes: i64,
    #[serde(default)]
    pub cors_origins: Vec<String>,
    /// Directory containing built web assets (index.html + bundle). Optional.
    #[serde(default)]
    pub web_dir: Option<String>,
}

fn default_listen() -> String {
    "0.0.0.0:8080".to_string()
}
fn default_jwt_secret_env() -> String {
    "DDM_JWT_SECRET".to_string()
}
fn default_token_ttl() -> i64 {
    720
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            jwt_secret_env: default_jwt_secret_env(),
            token_ttl_minutes: default_token_ttl(),
            cors_origins: vec![],
            web_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathsConfig {
    /// Path inside the container where service directories live.
    #[serde(default = "default_services_root")]
    pub services_root: String,
    /// Same directory as seen by the host (used in unit files / backup.sh).
    /// Defaults to services_root (correct when running bare-metal).
    #[serde(default)]
    pub host_services_root: Option<String>,
    #[serde(default = "default_compose_file")]
    pub compose_file: String,
    #[serde(default = "default_host_systemd_dir")]
    pub host_systemd_dir: String,
    #[serde(default)]
    pub host_exec: HostExecKind,
    #[serde(default = "default_nsenter_target")]
    pub nsenter_target: u32,
}

fn default_services_root() -> String {
    "/opt/services".to_string()
}
fn default_compose_file() -> String {
    "docker-compose.yml".to_string()
}
fn default_host_systemd_dir() -> String {
    "/host/systemd".to_string()
}
fn default_nsenter_target() -> u32 {
    1
}

impl Default for PathsConfig {
    fn default() -> Self {
        Self {
            services_root: default_services_root(),
            host_services_root: None,
            compose_file: default_compose_file(),
            host_systemd_dir: default_host_systemd_dir(),
            host_exec: HostExecKind::default(),
            nsenter_target: default_nsenter_target(),
        }
    }
}

impl PathsConfig {
    /// Host-side path of the services root.
    pub fn host_services_root(&self) -> &str {
        self.host_services_root
            .as_deref()
            .unwrap_or(&self.services_root)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum HostExecKind {
    #[default]
    Nsenter,
    Local,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerConfig {
    #[serde(default = "default_docker_socket")]
    pub socket: String,
    /// In-container compose invocation, e.g. ["docker", "compose"].
    #[serde(default = "default_compose_command")]
    pub compose_command: Vec<String>,
}

fn default_docker_socket() -> String {
    "/var/run/docker.sock".to_string()
}
fn default_compose_command() -> Vec<String> {
    vec!["docker".to_string(), "compose".to_string()]
}

impl Default for DockerConfig {
    fn default() -> Self {
        Self {
            socket: default_docker_socket(),
            compose_command: default_compose_command(),
        }
    }
}

/// Container engine backing DDM. Podman is consumed through its
/// Docker-compatible API socket, so the same `DockerApi` implementation
/// can serve both engines.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeEngine {
    #[default]
    Docker,
    Podman,
}

/// Whether containers live in the rootful engine or a rootless user's
/// engine. Rootless operation is socket-mediated: compose clients still
/// talk to the configured user socket, while systemd remains a system-level
/// supervisor for the compose client process.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeMode {
    #[default]
    Rootful,
    Rootless,
}

/// Runtime-specific settings. All fields are optional so the legacy
/// top-level `docker:` section remains a complete Docker configuration.
/// Once `engine: podman` is selected, Podman-compatible defaults are used
/// unless a field is explicitly overridden here.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuntimeConfig {
    #[serde(default)]
    pub engine: RuntimeEngine,
    /// API socket. Docker defaults to legacy `docker.socket`;
    /// rootful Podman to `/run/podman/podman.sock`. Rootless mode requires
    /// this to be set explicitly (normally `/run/user/<uid>/podman/podman.sock`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
    /// Compose provider argv. Podman defaults to `[podman, compose]` for
    /// rootful mode and `[docker-compose]` for rootless mode; Docker keeps
    /// legacy `docker.compose_command` unless overridden.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compose_command: Option<Vec<String>>,
    /// Extra environment for compose invocations and generated units.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub compose_env: HashMap<String, String>,
    /// Runtime CLI argv used for operations such as image load.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_command: Option<Vec<String>>,
    /// rootless is descriptive for socket-mediated operation; the owning
    /// user is recorded for documentation, validation, and future user-scoped
    /// execution backends.
    #[serde(default)]
    pub mode: RuntimeMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Unit dependency. Empty string explicitly omits Requires/After lines.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub systemd_dependency: Option<String>,
    /// Override generated unit User=. Empty string omits the line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_user: Option<String>,
    /// Override generated unit Group=. Empty string omits the line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_group: Option<String>,
    /// Additional rootless users services may be assigned to via
    /// `meta.yaml: runtime_user`. `runtime.user` is always allowed and is
    /// the default for services without an explicit assignment. Only
    /// meaningful with `mode: rootless`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<RuntimeUserConfig>,
}

/// An additional allowed rootless runtime user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeUserConfig {
    /// OS user name (also the value used in `meta.yaml: runtime_user`).
    pub user: String,
    /// Explicit API socket. When omitted the conventional
    /// `/run/user/<uid>/podman/podman.sock` is derived from the user's uid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket: Option<String>,
}

impl AppConfig {
    pub fn runtime_socket(&self) -> String {
        if let Some(s) = &self.runtime.socket {
            return s.clone();
        }
        match (self.runtime.engine, self.runtime.mode) {
            (RuntimeEngine::Docker, _) => self.docker.socket.clone(),
            (RuntimeEngine::Podman, RuntimeMode::Rootful) => "/run/podman/podman.sock".to_string(),
            (RuntimeEngine::Podman, RuntimeMode::Rootless) => String::new(),
        }
    }

    pub fn runtime_compose_command(&self) -> Vec<String> {
        if let Some(cmd) = &self.runtime.compose_command {
            return cmd.clone();
        }
        match (self.runtime.engine, self.runtime.mode) {
            (RuntimeEngine::Docker, _) => self.docker.compose_command.clone(),
            (RuntimeEngine::Podman, RuntimeMode::Rootful) => {
                vec!["podman".into(), "compose".into()]
            }
            // For rootless Podman the reliable composition model is a
            // Docker-compatible compose client talking to the user's API
            // socket. `podman compose` run as root would target rootful
            // Podman storage instead.
            (RuntimeEngine::Podman, RuntimeMode::Rootless) => vec!["docker-compose".into()],
        }
    }

    pub fn runtime_cli_command(&self) -> Vec<String> {
        if let Some(cmd) = &self.runtime.cli_command {
            return cmd.clone();
        }
        match (self.runtime.engine, self.runtime.mode) {
            // Rootless Podman is reached through its Docker-compatible API
            // socket; a root-run `podman load` would target rootful storage.
            (RuntimeEngine::Podman, RuntimeMode::Rootless) => vec!["docker".into()],
            (RuntimeEngine::Docker, _) => vec!["docker".into()],
            (RuntimeEngine::Podman, RuntimeMode::Rootful) => vec!["podman".into()],
        }
    }

    fn runtime_environment(&self) -> HashMap<String, String> {
        let mut env = self.runtime.compose_env.clone();
        if self.runtime.engine == RuntimeEngine::Podman {
            let socket = self.runtime_socket();
            if !socket.is_empty() {
                // Docker-compatible compose/CLI clients use DOCKER_HOST;
                // Podman's own CLI/provider path uses CONTAINER_HOST. Podman
                // ignores DOCKER_HOST and Docker ignores CONTAINER_HOST, so
                // setting both is safe and covers every supported provider.
                env.entry("DOCKER_HOST".into())
                    .or_insert_with(|| format!("unix://{socket}"));
                env.entry("CONTAINER_HOST".into())
                    .or_insert_with(|| format!("unix://{socket}"));
            }
        }
        env
    }

    /// Environment for runtime CLI commands such as `image load`.
    pub fn cli_environment(&self) -> HashMap<String, String> {
        self.runtime_environment()
    }

    /// Environment inherited by compose commands. For Podman, socket URLs are
    /// derived from the configured socket unless explicitly supplied. This
    /// covers Docker-compatible providers (`docker compose`, `docker-compose`)
    /// as well as Podman's own CLI/provider path, including host-side
    /// auto-detection falling back to a Docker-compatible provider.
    pub fn compose_environment(&self) -> HashMap<String, String> {
        self.runtime_environment()
    }

    pub fn runtime_systemd_dependency(&self) -> Option<String> {
        if let Some(dep) = &self.runtime.systemd_dependency {
            return (!dep.is_empty()).then(|| dep.clone());
        }
        match (self.runtime.engine, self.runtime.mode) {
            (RuntimeEngine::Docker, _) => Some("docker.service".into()),
            (RuntimeEngine::Podman, RuntimeMode::Rootful) => Some("podman.socket".into()),
            // A rootless user socket is managed by the user's systemd
            // instance, not a fixed system unit. Users can set
            // runtime.systemd_dependency explicitly when one is desired.
            (RuntimeEngine::Podman, RuntimeMode::Rootless) => None,
        }
    }

    pub fn runtime_unit_user(&self) -> Option<String> {
        if let Some(u) = &self.runtime.unit_user {
            return (!u.is_empty()).then(|| u.clone());
        }
        match (self.runtime.engine, self.runtime.mode) {
            (RuntimeEngine::Podman, RuntimeMode::Rootless) => self.runtime.user.clone(),
            _ => Some("root".into()),
        }
    }

    pub fn runtime_unit_group(&self) -> Option<String> {
        if let Some(g) = &self.runtime.unit_group {
            return (!g.is_empty()).then(|| g.clone());
        }
        match self.runtime.engine {
            // Historical Docker behavior; the group is not needed by the
            // root-running unit but remains for backward compatibility.
            RuntimeEngine::Docker => Some("docker".into()),
            // Podman hosts commonly have no docker group.
            RuntimeEngine::Podman => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    #[serde(default = "default_tail")]
    pub default_tail: usize,
    #[serde(default = "default_max_tail")]
    pub max_tail: usize,
    #[serde(default = "default_history")]
    pub history_executions: usize,
}

fn default_tail() -> usize {
    200
}
fn default_max_tail() -> usize {
    5000
}
fn default_history() -> usize {
    200
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            default_tail: default_tail(),
            max_tail: default_max_tail(),
            history_executions: default_history(),
        }
    }
}

// ---------------------------------------------------------------------------
// Security
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Default access decision for users without any matching rule.
    #[serde(default)]
    pub default_access: DefaultAccess,
    /// Name of the policy applied to users without an explicit one.
    #[serde(default = "default_policy_name")]
    pub default_policy: String,
    /// Name of the policy used as the agent-side compose floor. Every
    /// compose write must satisfy this policy no matter which user (or
    /// token) submitted it. Defaults to `default_policy`; set to
    /// `unrestricted` to disable the floor entirely.
    #[serde(default)]
    pub policy_floor: Option<String>,
    #[serde(default = "default_security_policies")]
    pub policies: HashMap<String, ComposePolicy>,
    /// Role required to write raw unit files. Default admin.
    #[serde(default = "default_unit_edit_role")]
    pub unit_edit_requires: String,
    /// Unix socket for the privileged agent. When set, the server process
    /// holds no secrets and performs no privileged operations itself.
    #[serde(default)]
    pub agent_socket: Option<String>,
    /// UID allowed to connect to the agent socket (enforced via SO_PEERCRED).
    /// When unset, any uid may connect — rely on socket file permissions.
    #[serde(default)]
    pub agent_peer_uid: Option<u32>,
    /// File containing the password pepper (root-readable only). Used by the
    /// agent for password hashing/verification.
    #[serde(default)]
    pub pepper_file: Option<String>,
    /// Permit `git clone` from local paths / file:// URLs. Off by default:
    /// the clone runs in the privileged agent, so a local URL could copy a
    /// host repository (e.g. an etckeeper /etc) into a service dir.
    #[serde(default)]
    pub allow_local_git_clone: bool,
    /// WebAuthn/passkey relying-party configuration. Production deployments
    /// should set this explicitly: passkeys are bound to the relying-party id
    /// and the browser-visible HTTPS origin.
    #[serde(default)]
    pub webauthn: WebauthnConfig,
}

/// WebAuthn/passkey relying-party configuration. `rp_id` is stable credential
/// scope (normally the bare host name, e.g. `ddm.example.com`); `origins` are
/// the exact browser origins allowed to complete ceremonies. Without explicit
/// configuration DDM falls back to localhost for development.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WebauthnConfig {
    #[serde(default)]
    pub rp_id: Option<String>,
    #[serde(default)]
    pub rp_name: Option<String>,
    #[serde(default)]
    pub origins: Vec<String>,
    /// Allow subdomains of the configured origins (normally off).
    #[serde(default)]
    pub allow_subdomains: bool,
    /// Ignore ports when comparing origins. Useful behind dev proxies, but
    /// keep off when multiple services share a host.
    #[serde(default)]
    pub allow_any_port: bool,
}

fn default_policy_name() -> String {
    "strict".to_string()
}
fn default_unit_edit_role() -> String {
    "admin".to_string()
}

fn default_security_policies() -> HashMap<String, ComposePolicy> {
    let mut policies = HashMap::new();
    policies.insert("strict".to_string(), ComposePolicy::strict_defaults());
    policies.insert(
        "relaxed".to_string(),
        ComposePolicy {
            deny_privileged: true,
            deny_host_namespaces: true,
            deny_docker_socket: true,
            ..ComposePolicy::strict_defaults()
        },
    );
    policies
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            default_access: DefaultAccess::default(),
            default_policy: default_policy_name(),
            policy_floor: None,
            policies: default_security_policies(),
            unit_edit_requires: default_unit_edit_role(),
            agent_socket: None,
            agent_peer_uid: None,
            pepper_file: None,
            allow_local_git_clone: false,
            webauthn: WebauthnConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DefaultAccess {
    Allow,
    #[default]
    Deny,
}

/// Rules applied to docker-compose files. `mode: allowlist` on list fields
/// means only listed entries are permitted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposePolicy {
    #[serde(default = "bool_true")]
    pub deny_privileged: bool,
    #[serde(default = "bool_true")]
    pub deny_host_namespaces: bool,
    #[serde(default = "bool_true")]
    pub deny_docker_socket: bool,
    #[serde(default = "bool_true")]
    pub deny_devices: bool,
    /// cap_add: if mode=allowlist, only entries in `list` allowed;
    /// mode=denylist means entries in `list` are forbidden, rest allowed.
    #[serde(default)]
    pub cap_add: ListRule,
    #[serde(default)]
    pub sysctls: ListRule,
    /// Glob patterns of allowed bind-mount source paths (host side).
    /// Empty list = deny all bind mounts. Supports `**`.
    #[serde(default)]
    pub allowed_bind_sources: Vec<String>,
    /// Glob patterns of forbidden bind-mount container targets.
    #[serde(default)]
    pub deny_bind_targets: Vec<String>,
    /// [min, max] allowed published host ports.
    #[serde(default = "default_port_range")]
    pub allowed_port_range: (u16, u16),
    /// Allowed image registries (prefix match). Empty = any.
    #[serde(default)]
    pub allowed_registries: Vec<String>,
    #[serde(default = "default_max_services")]
    pub max_services_per_compose: usize,
    /// Also deny `user: root` / `user: "0"`.
    #[serde(default)]
    pub deny_root_user: bool,
    /// Deny host userns_mode / cgroup_parent / security_opt overrides.
    #[serde(default = "bool_true")]
    pub deny_isolation_overrides: bool,
}

pub(crate) fn bool_true() -> bool {
    true
}
fn default_port_range() -> (u16, u16) {
    (1024, 65535)
}
fn default_max_services() -> usize {
    20
}

impl ComposePolicy {
    pub fn strict_defaults() -> Self {
        Self {
            deny_privileged: true,
            deny_host_namespaces: true,
            deny_docker_socket: true,
            deny_devices: true,
            cap_add: ListRule::allowlist(vec![]),
            sysctls: ListRule::allowlist(vec![]),
            allowed_bind_sources: vec![],
            deny_bind_targets: vec![
                "/".to_string(),
                "/etc/**".to_string(),
                "/root/**".to_string(),
                "/var/run/**".to_string(),
                "/proc/**".to_string(),
                "/sys/**".to_string(),
            ],
            allowed_port_range: default_port_range(),
            allowed_registries: vec![],
            max_services_per_compose: default_max_services(),
            deny_root_user: false,
            deny_isolation_overrides: true,
        }
    }
}

impl Default for ComposePolicy {
    fn default() -> Self {
        Self::strict_defaults()
    }
}

impl ComposePolicy {
    /// A policy that permits everything — the baseline a restricted user
    /// gets when their compose_policy is `unrestricted` but their
    /// `UserRestrictions` still force specific denies on.
    pub fn unrestricted_baseline() -> Self {
        Self {
            deny_privileged: false,
            deny_host_namespaces: false,
            deny_docker_socket: false,
            deny_devices: false,
            cap_add: ListRule {
                mode: ListRuleMode::Denylist,
                list: vec![],
            },
            sysctls: ListRule {
                mode: ListRuleMode::Denylist,
                list: vec![],
            },
            allowed_bind_sources: vec!["**".to_string()],
            deny_bind_targets: vec![],
            allowed_port_range: (0, 65535),
            allowed_registries: vec![],
            max_services_per_compose: usize::MAX,
            deny_root_user: false,
            deny_isolation_overrides: false,
        }
    }

    /// Force a user's runtime restrictions on top of this policy. Only
    /// ever adds denies — a restriction can tighten but never loosen.
    pub fn with_user_restrictions(mut self, r: &crate::users::UserRestrictions) -> Self {
        if r.deny_privileged {
            self.deny_privileged = true;
        }
        if r.deny_host_namespaces {
            self.deny_host_namespaces = true;
        }
        if r.deny_docker_socket {
            self.deny_docker_socket = true;
        }
        if r.deny_devices {
            self.deny_devices = true;
        }
        if r.deny_root_user {
            self.deny_root_user = true;
        }
        if r.deny_isolation_overrides {
            self.deny_isolation_overrides = true;
        }
        if r.deny_cap_add {
            self.cap_add = ListRule::allowlist(vec![]);
        }
        if r.deny_sysctls {
            self.sysctls = ListRule::allowlist(vec![]);
        }
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ListRule {
    #[serde(default)]
    pub mode: ListRuleMode,
    #[serde(default)]
    pub list: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ListRuleMode {
    #[default]
    Allowlist,
    Denylist,
}

impl ListRule {
    pub fn allowlist(list: Vec<String>) -> Self {
        Self {
            mode: ListRuleMode::Allowlist,
            list,
        }
    }
    /// Returns Some(item) if `item` is not permitted.
    pub fn rejected<'a>(&self, item: &'a str) -> Option<&'a str> {
        let in_list = self.list.iter().any(|e| e == item);
        match self.mode {
            ListRuleMode::Allowlist if !in_list => Some(item),
            ListRuleMode::Denylist if in_list => Some(item),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Backup
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupConfig {
    #[serde(default)]
    pub enabled: bool,
    /// resolved on the host via `which` when "auto".
    #[serde(default = "default_auto")]
    pub restic_binary: String,
    /// Per-service repo = base + service name.
    #[serde(default)]
    pub repository_base: String,
    /// Optional override; {base} and {service} substituted.
    #[serde(default)]
    pub repository_template: Option<String>,
    #[serde(default)]
    pub password_mode: PasswordMode,
    #[serde(default)]
    pub extra_env: HashMap<String, String>,
    #[serde(default)]
    pub excludes: Vec<String>,
    #[serde(default)]
    pub retention: Option<RetentionPolicy>,
    #[serde(default)]
    pub scheduler: BackupScheduler,
    #[serde(default = "default_on_calendar")]
    pub on_calendar: String,
    #[serde(default = "default_backup_unit_prefix")]
    pub unit_prefix: String,
}

fn default_auto() -> String {
    "auto".to_string()
}
fn default_on_calendar() -> String {
    "daily".to_string()
}
fn default_backup_unit_prefix() -> String {
    "ddm-backup".to_string()
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            restic_binary: default_auto(),
            repository_base: String::new(),
            repository_template: None,
            password_mode: PasswordMode::default(),
            extra_env: HashMap::new(),
            excludes: vec![],
            retention: None,
            scheduler: BackupScheduler::default(),
            on_calendar: default_on_calendar(),
            unit_prefix: default_backup_unit_prefix(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PasswordMode {
    /// .restic_password file inside the service dir (0600).
    #[default]
    PerServiceFile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionPolicy {
    #[serde(default)]
    pub keep_last: Option<u32>,
    #[serde(default)]
    pub keep_daily: Option<u32>,
    #[serde(default)]
    pub keep_weekly: Option<u32>,
    #[serde(default)]
    pub keep_monthly: Option<u32>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackupScheduler {
    #[default]
    SystemdTimer,
    Internal,
    None,
}

// ---------------------------------------------------------------------------
// Monitoring
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitoringConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "bool_true")]
    pub allow_auto_actions: bool,
    #[serde(default = "default_check_interval")]
    pub check_interval_secs: u64,
    #[serde(default = "default_state_dir")]
    pub state_dir: String,
    #[serde(default)]
    pub notifiers: Vec<NotifierConfig>,
    #[serde(default)]
    pub defaults: MonitorDefaults,
    #[serde(default)]
    pub rules: Vec<MonitorRule>,
}

fn default_check_interval() -> u64 {
    30
}
fn default_state_dir() -> String {
    "/var/lib/ddm".to_string()
}

impl Default for MonitoringConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_auto_actions: true,
            check_interval_secs: default_check_interval(),
            state_dir: default_state_dir(),
            notifiers: vec![],
            defaults: MonitorDefaults::default(),
            rules: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NotifierConfig {
    SlackWebhook {
        id: String,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        url_env: Option<String>,
    },
    Telegram {
        id: String,
        /// Bot token directly (prefer `bot_token_env` for secrets).
        #[serde(default)]
        bot_token: Option<String>,
        #[serde(default)]
        bot_token_env: Option<String>,
        chat_id: String,
    },
    Email {
        id: String,
        smtp_host: String,
        #[serde(default = "default_smtp_port")]
        smtp_port: u16,
        #[serde(default)]
        smtp_tls: SmtpTls,
        /// Credentials directly (prefer `*_env` for secrets).
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        username_env: Option<String>,
        #[serde(default)]
        password_env: Option<String>,
        from: String,
        to: Vec<String>,
    },
    Webhook {
        id: String,
        url: String,
        #[serde(default)]
        headers: HashMap<String, String>,
    },
}

fn default_smtp_port() -> u16 {
    587
}

// ---------------------------------------------------------------------------
// GitOps — sync a git repo into services_root / config dir
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitOpsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Clone URL (https recommended). Token auth via `token_env`.
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_branch")]
    pub branch: String,
    /// Personal access token inserted into https URLs (prefer `token_env`).
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub token_env: Option<String>,
    /// Poll interval; 0 = webhook only.
    #[serde(default = "default_gitops_interval")]
    pub interval_secs: u64,
    /// Webhook secret for HMAC (X-Hub-Signature-256) or GitLab token
    /// (X-Gitlab-Token). Prefer `webhook_secret_env`. Required for the
    /// webhook endpoint to accept requests.
    #[serde(default)]
    pub webhook_secret: Option<String>,
    #[serde(default)]
    pub webhook_secret_env: Option<String>,
    /// Opt-in: commit local changes back to the repo.
    #[serde(default)]
    pub push_changes: bool,
    /// How often dirty targets are committed+pushed (when push_changes).
    #[serde(default = "default_push_interval")]
    pub push_interval_secs: u64,
    #[serde(default = "default_commit_name")]
    pub commit_name: String,
    #[serde(default = "default_commit_email")]
    pub commit_email: String,
    /// Delete files in the target that are missing from the repo.
    /// .git and .restic_* files are never pruned.
    #[serde(default)]
    pub prune: bool,
    #[serde(default)]
    pub targets: Vec<GitOpsTarget>,
}

fn default_branch() -> String {
    "main".into()
}
fn default_gitops_interval() -> u64 {
    300
}
fn default_push_interval() -> u64 {
    60
}
fn default_commit_name() -> String {
    "ddm".into()
}
fn default_commit_email() -> String {
    "ddm@localhost".into()
}

impl Default for GitOpsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            branch: default_branch(),
            token: None,
            token_env: None,
            interval_secs: default_gitops_interval(),
            webhook_secret: None,
            webhook_secret_env: None,
            push_changes: false,
            push_interval_secs: default_push_interval(),
            commit_name: default_commit_name(),
            commit_email: default_commit_email(),
            prune: false,
            targets: vec![],
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GitOpsTargetKind {
    /// Repo subdir → `paths.services_root`.
    Services,
    /// Repo subdir → the config directory (contains config.yaml).
    Config,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitOpsTarget {
    pub into: GitOpsTargetKind,
    /// Subdirectory inside the repo mapped to the target. Must be a
    /// non-empty relative path (validated — no root mapping, no escapes).
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTls {
    None,
    #[default]
    Starttls,
    Tls,
}

impl NotifierConfig {
    pub fn id(&self) -> &str {
        match self {
            Self::SlackWebhook { id, .. } => id,
            Self::Telegram { id, .. } => id,
            Self::Email { id, .. } => id,
            Self::Webhook { id, .. } => id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MonitorDefaults {
    #[serde(default)]
    pub notify: Vec<String>,
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    #[serde(default = "default_cooldown")]
    pub cooldown_secs: u64,
}

fn default_failure_threshold() -> u32 {
    3
}
fn default_cooldown() -> u64 {
    300
}

/// A global monitoring rule applied to all services matching `services`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorRule {
    pub services: ServiceMatcher,
    #[serde(default)]
    pub log_alerts: Vec<LogAlertConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceMatcher {
    #[serde(default)]
    pub glob: Option<String>,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub exact: Option<String>,
}

// ---------------------------------------------------------------------------
// Service templates
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceTemplate {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    /// Path to a compose file template (supports ${var} substitution with
    /// `vars` defaults; {service}/{dir} also substituted).
    pub compose_template: String,
    #[serde(default)]
    pub create_unit: bool,
    /// Variables that can/must be provided; rendered into the template.
    #[serde(default)]
    pub vars: Vec<TemplateVar>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TemplateVar {
    pub name: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub placeholder: Option<String>,
}

// ---------------------------------------------------------------------------
// Systemd
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemdConfig {
    /// Optional path to a custom unit template. If absent, the built-in
    /// TechOverflow-style template is used. Substitutions: {service} {dir}
    /// {compose_file} {compose_bin}.
    #[serde(default)]
    pub unit_template: Option<String>,
    /// Compose binary on the host: "auto" | path | "docker compose".
    #[serde(default = "default_auto")]
    pub compose_binary: String,
    #[serde(default = "bool_true")]
    pub daemon_reload_after_change: bool,
    #[serde(default)]
    pub parallel_group_actions: Option<bool>,
    #[serde(default)]
    pub max_group_concurrency: Option<usize>,
    #[serde(default)]
    pub groups: Vec<SystemdGroup>,
}

impl Default for SystemdConfig {
    fn default() -> Self {
        Self {
            unit_template: None,
            compose_binary: default_auto(),
            daemon_reload_after_change: true,
            parallel_group_actions: None,
            max_group_concurrency: None,
            groups: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemdGroup {
    pub id: String,
    pub title: String,
    /// Regex matched against full unit name, e.g. "^my.*\\.service$"
    pub unit_regex: String,
    #[serde(default)]
    pub compose_dir_template: Option<String>,
    #[serde(default)]
    pub parallel_group_actions: Option<bool>,
    #[serde(default)]
    pub max_group_concurrency: Option<usize>,
    #[serde(default)]
    pub custom_commands: Vec<SystemdCommand>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SystemdCommand {
    DockerComposePull {
        id: String,
        label: String,
        #[serde(default)]
        work_dir_template: Option<String>,
    },
    DockerComposePullRestart {
        id: String,
        label: String,
        #[serde(default)]
        work_dir_template: Option<String>,
    },
    Shell {
        id: String,
        label: String,
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        work_dir_template: Option<String>,
    },
}

impl SystemdCommand {
    pub fn id(&self) -> &str {
        match self {
            Self::DockerComposePull { id, .. } => id,
            Self::DockerComposePullRestart { id, .. } => id,
            Self::Shell { id, .. } => id,
        }
    }
    pub fn label(&self) -> &str {
        match self {
            Self::DockerComposePull { label, .. } => label,
            Self::DockerComposePullRestart { label, .. } => label,
            Self::Shell { label, .. } => label,
        }
    }
    pub fn work_dir_template(&self) -> Option<&str> {
        match self {
            Self::DockerComposePull {
                work_dir_template, ..
            } => work_dir_template.as_deref(),
            Self::DockerComposePullRestart {
                work_dir_template, ..
            } => work_dir_template.as_deref(),
            Self::Shell {
                work_dir_template, ..
            } => work_dir_template.as_deref(),
        }
    }
}

// ---------------------------------------------------------------------------
// Generic command sections (parity with NoxecoDeploymentManager)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub title: String,
    #[serde(default)]
    pub collapsed: bool,
    #[serde(default)]
    pub items: Vec<CommandItem>,
    /// Optional role required to see/run items in this section.
    #[serde(default)]
    pub required_role: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandItem {
    pub title: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_work_dir")]
    pub work_dir: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub parameters: Vec<Parameter>,
    #[serde(default = "default_button_label")]
    pub button_label: String,
    pub command_sequence: Vec<CommandDefinition>,
    #[serde(default)]
    pub required_role: Option<String>,
    /// Whether commands run on the host via HostExec (default) or inside
    /// the container.
    #[serde(default = "bool_true")]
    pub on_host: bool,
}

fn default_work_dir() -> String {
    ".".to_string()
}
fn default_button_label() -> String {
    "Run".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Parameter {
    String {
        name: String,
        label: String,
        #[serde(default)]
        required: bool,
        #[serde(default)]
        placeholder: String,
        #[serde(default)]
        validation_regex: Option<String>,
        #[serde(default)]
        help: String,
        #[serde(default)]
        default: Option<String>,
    },
    Boolean {
        name: String,
        label: String,
        #[serde(default)]
        default: bool,
        #[serde(default)]
        help: String,
    },
    Number {
        name: String,
        label: String,
        #[serde(default)]
        required: bool,
        #[serde(default)]
        min: Option<f64>,
        #[serde(default)]
        max: Option<f64>,
        #[serde(default)]
        default: Option<f64>,
        #[serde(default)]
        help: String,
    },
}

impl Parameter {
    pub fn name(&self) -> &str {
        match self {
            Self::String { name, .. } => name,
            Self::Boolean { name, .. } => name,
            Self::Number { name, .. } => name,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandDefinition {
    pub program: String,
    #[serde(default)]
    pub args: Vec<CommandArg>,
    /// Environment applied to this command (inherited by children).
    #[serde(default)]
    pub env: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CommandArg {
    Value {
        value: String,
    },
    Variable {
        name: String,
    },
    Conditional {
        variable: String,
        #[serde(default)]
        true_args: Vec<String>,
        #[serde(default)]
        false_args: Vec<String>,
    },
    Optional {
        flag: String,
        variable: String,
    },
}

// ---------------------------------------------------------------------------
// Per-service meta.yaml (stored next to compose file)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceMeta {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub created_by: Option<String>,
    /// `jti` of the token that created the service — lets per-token
    /// service-creation caps count only their own creations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by_token: Option<String>,
    #[serde(default)]
    pub template: Option<String>,
    #[serde(default)]
    pub backup: Option<ServiceBackupConfig>,
    #[serde(default)]
    pub monitoring: Option<ServiceMonitoringConfig>,
    /// Rootless Podman only: OS user whose socket/storage this service's
    /// containers belong to. Must be `runtime.user` or an entry in
    /// `runtime.users`; ignored for other runtime modes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_user: Option<String>,
    /// Rootless Podman only: explicit API socket override for this
    /// service's runtime user. Absolute path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_socket: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceBackupConfig {
    #[serde(default = "bool_true")]
    pub enabled: bool,
    /// Paths relative to the service dir. Defaults to compose file + backup.sh.
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub excludes: Vec<String>,
    #[serde(default)]
    pub stdin_dumps: Vec<StdinDump>,
    #[serde(default = "bool_true")]
    pub schedule_enabled: bool,
}

impl Default for ServiceBackupConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            paths: vec![],
            excludes: vec![],
            stdin_dumps: vec![],
            schedule_enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StdinDump {
    /// Filename inside the repo for the streamed backup.
    pub filename: String,
    /// Compose service to exec into.
    pub service: String,
    /// Command + args; ${VAR} expanded from env_file / service .env.
    pub command: Vec<String>,
    /// Optional env file (e.g. ".env") sourced for ${VAR} expansion.
    #[serde(default)]
    pub env_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ServiceMonitoringConfig {
    #[serde(default)]
    pub health: Option<HealthCheckConfig>,
    #[serde(default)]
    pub log_alerts: Vec<LogAlertConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckConfig {
    #[serde(default = "bool_true")]
    pub enabled: bool,
    #[serde(default)]
    pub kind: HealthCheckKind,
    /// http: URL. tcp: host. Unused for docker_healthcheck/container_running.
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub expect_status: Option<u16>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub interval_secs: Option<u64>,
    #[serde(default)]
    pub failure_threshold: Option<u32>,
    #[serde(default)]
    pub recovery_threshold: Option<u32>,
    #[serde(default)]
    pub notify: Vec<String>,
    #[serde(default)]
    pub actions: Vec<AutoAction>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum HealthCheckKind {
    #[default]
    DockerHealthcheck,
    Http,
    Tcp,
    ContainerRunning,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogAlertConfig {
    pub id: String,
    pub regex: String,
    #[serde(default)]
    pub exclude_regex: Option<String>,
    /// Compose service filter; "*" = all.
    #[serde(default = "default_star")]
    pub container: String,
    #[serde(default)]
    pub notify: Vec<String>,
    #[serde(default)]
    pub cooldown_secs: Option<u64>,
    #[serde(default)]
    pub max_per_cooldown: Option<u32>,
    #[serde(default)]
    pub context_lines: Option<usize>,
    #[serde(default)]
    pub actions: Vec<AutoAction>,
}

fn default_star() -> String {
    "*".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AutoAction {
    Restart {
        #[serde(default)]
        after_failures: Option<u32>,
        #[serde(default)]
        cooldown_secs: Option<u64>,
        #[serde(default)]
        max_attempts: Option<u32>,
        #[serde(default)]
        window_secs: Option<u64>,
    },
    Stop {
        #[serde(default)]
        cooldown_secs: Option<u64>,
    },
    ExecCommand {
        section_index: usize,
        item_index: usize,
        #[serde(default)]
        cooldown_secs: Option<u64>,
    },
}

// ---------------------------------------------------------------------------
// Loading + hot reload
// ---------------------------------------------------------------------------

/// Load and validate config from a YAML file.
pub fn load_config(path: &Path) -> Result<AppConfig> {
    let f =
        std::fs::File::open(path).with_context(|| format!("opening config {}", path.display()))?;
    let cfg: AppConfig =
        serde_yaml::from_reader(f).with_context(|| format!("parsing config {}", path.display()))?;
    validate_config(&cfg)?;
    Ok(cfg)
}

/// Semantic validation that serde can't express.
pub fn validate_config(cfg: &AppConfig) -> Result<()> {
    if !cfg
        .security
        .policies
        .contains_key(&cfg.security.default_policy)
    {
        anyhow::bail!(
            "security.default_policy '{}' is not defined in security.policies",
            cfg.security.default_policy
        );
    }
    // WebAuthn values shape browser security boundaries. Reject malformed
    // input at config load time rather than failing ceremonies later with an
    // opaque authenticator error.
    if let Some(rp_id) = &cfg.security.webauthn.rp_id {
        let bad = rp_id.trim() != rp_id
            || rp_id.is_empty()
            || rp_id.chars().any(char::is_whitespace)
            || rp_id.contains(['/', ':', '@', '?', '#']);
        if bad {
            anyhow::bail!(
                "security.webauthn.rp_id must be a bare host name (no scheme, port or path)"
            );
        }
    }
    for origin in &cfg.security.webauthn.origins {
        let url = webauthn_rs::prelude::Url::parse(origin)
            .map_err(|_| anyhow::anyhow!("invalid security.webauthn origin '{origin}'"))?;
        let host = url.host_str().unwrap_or_default();
        let local_http = matches!(host, "localhost" | "127.0.0.1" | "::1")
            || host.strip_suffix(".localhost").is_some();
        let valid_scheme = url.scheme() == "https" || (url.scheme() == "http" && local_http);
        let bare_origin = (url.path().is_empty() || url.path() == "/")
            && url.query().is_none()
            && url.fragment().is_none()
            && url.username().is_empty()
            && url.password().is_none();
        if !valid_scheme || url.host_str().is_none() || !bare_origin {
            anyhow::bail!(
                "security.webauthn origin '{origin}' must be a bare HTTPS origin (HTTP is localhost-only)"
            );
        }
    }
    let ids: Vec<&str> = cfg.monitoring.notifiers.iter().map(|n| n.id()).collect();
    let mut seen = std::collections::HashSet::new();
    for id in &ids {
        if !seen.insert(*id) {
            anyhow::bail!("duplicate notifier id '{id}'");
        }
    }
    for t in &cfg.service_templates {
        if t.id.is_empty() {
            anyhow::bail!("service template with empty id");
        }
    }
    if cfg.gitops.enabled && cfg.gitops.url.is_empty() {
        anyhow::bail!("gitops.enabled requires gitops.url");
    }
    for t in &cfg.gitops.targets {
        let p = &t.path;
        if p.is_empty()
            || p.starts_with('/')
            || p.starts_with('\\')
            || p.split('/').any(|seg| seg == ".." || seg.is_empty())
        {
            anyhow::bail!("invalid gitops target path '{p}'");
        }
    }
    if cfg.runtime.mode == RuntimeMode::Rootless {
        if cfg.runtime.user.as_deref().unwrap_or("").is_empty() {
            anyhow::bail!("runtime.mode=rootless requires runtime.user");
        }
        if cfg.runtime.socket.as_deref().unwrap_or("").is_empty() {
            anyhow::bail!(
                "runtime.mode=rootless requires runtime.socket (for example /run/user/<uid>/podman/podman.sock)"
            );
        }
        // Rootless operation is mediated by the user's Docker-compatible
        // API socket. A Podman CLI provider would address rootful storage
        // when invoked by the root agent and bypass the configured socket.
        let argv = cfg.runtime_compose_command();
        let provider = argv
            .first()
            .map(|s| s.rsplit('/').next().unwrap_or(s).to_ascii_lowercase())
            .unwrap_or_default();
        if !provider.contains("docker") {
            anyhow::bail!(
                "runtime.mode=rootless requires a Docker-compatible compose provider (docker-compose/docker compose), not '{provider}'"
            );
        }
        let cli_argv = cfg.runtime_cli_command();
        let cli_provider = cli_argv
            .first()
            .map(|s| s.rsplit('/').next().unwrap_or(s).to_ascii_lowercase())
            .unwrap_or_default();
        if !cli_provider.contains("docker") {
            anyhow::bail!(
                "runtime.mode=rootless requires a Docker-compatible cli_command (docker), not '{cli_provider}'"
            );
        }
        if let Some(unit_user) = &cfg.runtime.unit_user {
            if unit_user != cfg.runtime.user.as_deref().unwrap_or("") {
                anyhow::bail!(
                    "runtime.mode=rootless requires unit_user to match runtime.user ('{}')",
                    cfg.runtime.user.as_deref().unwrap_or("")
                );
            }
        }
    }
    {
        let mut seen = std::collections::HashSet::new();
        for u in &cfg.runtime.users {
            let name = u.user.trim();
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                || name == "."
                || name == ".."
            {
                anyhow::bail!("invalid runtime.users entry '{name}'");
            }
            if !seen.insert(name.to_string()) {
                anyhow::bail!("duplicate runtime.users entry '{name}'");
            }
            if let Some(s) = &u.socket {
                if !s.starts_with('/') {
                    anyhow::bail!("runtime.users['{name}'].socket must be an absolute path");
                }
            }
        }
        if cfg
            .runtime
            .users
            .iter()
            .any(|u| Some(u.user.as_str()) == cfg.runtime.user.as_deref())
        {
            anyhow::bail!("runtime.users must not repeat runtime.user");
        }
    }
    if cfg
        .runtime
        .compose_command
        .as_ref()
        .map(|c| c.is_empty())
        .unwrap_or(false)
    {
        anyhow::bail!("runtime.compose_command must not be empty");
    }
    if cfg
        .runtime
        .cli_command
        .as_ref()
        .map(|c| c.is_empty())
        .unwrap_or(false)
    {
        anyhow::bail!("runtime.cli_command must not be empty");
    }
    Ok(())
}

/// Shared config holder with hot-reload broadcast.
#[derive(Clone)]
pub struct SharedConfig {
    inner: Arc<RwLock<AppConfig>>,
    pub changes: broadcast::Sender<Arc<AppConfig>>,
    /// Path of the loaded file (for status reporting).
    path: PathBuf,
    /// Last reload outcome.
    last_reload: Arc<RwLock<ReloadStatus>>,
    /// When true, every loaded config is secret-redacted — used by the
    /// unprivileged server process in privilege-separated mode so it never
    /// holds notifier/git/backup credentials in memory.
    redact: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReloadStatus {
    pub ok: bool,
    pub error: Option<String>,
    #[serde(with = "chrono::serde::ts_seconds_option")]
    pub at: Option<chrono::DateTime<chrono::Utc>>,
}

impl SharedConfig {
    pub fn new(cfg: AppConfig, path: PathBuf) -> Self {
        let (tx, _) = broadcast::channel(8);
        Self {
            inner: Arc::new(RwLock::new(cfg)),
            changes: tx,
            path,
            last_reload: Arc::new(RwLock::new(ReloadStatus {
                ok: true,
                error: None,
                at: Some(chrono::Utc::now()),
            })),
            redact: false,
        }
    }

    /// Server-side config in privilege-separated mode: identical loads and
    /// reloads, but secrets are stripped so the network-facing process
    /// never holds them. `mutate` is disabled — the agent owns writes.
    pub fn new_redacted(mut cfg: AppConfig, path: PathBuf) -> Self {
        cfg.redact_secrets();
        let mut s = Self::new(cfg, path);
        s.redact = true;
        s
    }

    pub async fn get(&self) -> Arc<AppConfig> {
        self.inner.read().await.clone().into()
    }

    /// Atomically mutate the config: apply `f`, validate, write the YAML
    /// file (tmp + rename under a flock), then swap the live value and
    /// broadcast the change. The watcher will reload the same content.
    pub async fn mutate<F>(&self, f: F) -> Result<()>
    where
        F: FnOnce(&mut AppConfig) -> Result<()>,
    {
        if self.redact {
            anyhow::bail!("config mutations run in the privileged agent only");
        }
        let mut new_cfg = self.inner.read().await.clone();
        f(&mut new_cfg)?;
        validate_config(&new_cfg)?;
        let text = serde_yaml::to_string(&new_cfg).context("serializing config")?;
        write_atomic(&self.path, text.as_bytes())?;
        let arc = Arc::new(new_cfg);
        *self.inner.write().await = (*arc).clone();
        *self.last_reload.write().await = ReloadStatus {
            ok: true,
            error: None,
            at: Some(chrono::Utc::now()),
        };
        let _ = self.changes.send(arc);
        Ok(())
    }

    /// Cheap synchronous snapshot for use inside non-async contexts is not
    /// needed elsewhere; handlers use `get().await`.
    pub async fn reload_status(&self) -> ReloadStatus {
        self.last_reload.read().await.clone()
    }

    /// Directory containing the loaded config file.
    pub fn dir(&self) -> PathBuf {
        self.path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    }

    /// Spawn a file watcher that hot-reloads the config on change.
    /// Invalid reloads are rejected; the previous config stays live.
    pub fn spawn_watcher(self: &Arc<Self>) {
        let this = self.clone();
        let path = self.path.clone();
        tokio::spawn(async move {
            if let Err(e) = watch_loop(this, path).await {
                error!("config watcher terminated: {e}");
            }
        });
    }
}

/// Write bytes to `path` atomically: flock + tmp file + rename.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use fs2::FileExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "config.yaml".into());
    let lock_path = dir.join(format!(".{name}.lock"));
    let lock_file = std::fs::File::create(&lock_path)?;
    lock_file.lock_exclusive()?;
    let tmp = dir.join(format!(".{name}.tmp"));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    let _ = std::fs::remove_file(&lock_path);
    Ok(())
}

async fn watch_loop(state: Arc<SharedConfig>, path: PathBuf) -> Result<()> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let mut watcher = RecommendedWatcher::new(
        move |res| {
            let _ = tx.blocking_send(res);
        },
        NotifyConfig::default(),
    )?;
    watcher.watch(&path, RecursiveMode::NonRecursive)?;
    info!("watching config file {}", path.display());

    while rx.recv().await.is_some() {
        // debounce — editors often write in several steps
        tokio::time::sleep(Duration::from_millis(150)).await;
        while rx.try_recv().is_ok() {}
        info!("config file changed, reloading");
        match load_config(&path) {
            Ok(mut new_cfg) => {
                if state.redact {
                    new_cfg.redact_secrets();
                }
                let arc = Arc::new(new_cfg);
                *state.inner.write().await = (*arc).clone();
                *state.last_reload.write().await = ReloadStatus {
                    ok: true,
                    error: None,
                    at: Some(chrono::Utc::now()),
                };
                let _ = state.changes.send(arc);
            }
            Err(e) => {
                error!("config reload failed: {e:#}");
                *state.last_reload.write().await = ReloadStatus {
                    ok: false,
                    error: Some(format!("{e:#}")),
                    at: Some(chrono::Utc::now()),
                };
            }
        }
    }
    Ok(())
}

/// Resolve `users_file` relative to the config file's directory.
pub fn resolve_users_path(config_path: &Path, cfg: &AppConfig) -> PathBuf {
    let p = Path::new(&cfg.users_file);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mutate_persists_and_reloads() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.yaml");
        let cfg = AppConfig::default();
        std::fs::write(&path, serde_yaml::to_string(&cfg).unwrap()).unwrap();
        let sc = SharedConfig::new(cfg, path.clone());
        sc.mutate(|c| {
            c.monitoring.notifiers.push(NotifierConfig::Telegram {
                id: "tg".into(),
                bot_token: Some("tok".into()),
                bot_token_env: None,
                chat_id: "42".into(),
            });
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(sc.get().await.monitoring.notifiers.len(), 1);
        let reloaded = load_config(&path).unwrap();
        assert_eq!(reloaded.monitoring.notifiers[0].id(), "tg");
        // duplicate id rejected
        let r = sc
            .mutate(|c| {
                c.monitoring.notifiers.push(NotifierConfig::Telegram {
                    id: "tg".into(),
                    bot_token: None,
                    bot_token_env: None,
                    chat_id: "x".into(),
                });
                Ok(())
            })
            .await;
        assert!(r.is_err());
    }

    #[test]
    fn user_restrictions_force_denies_on_unrestricted_baseline() {
        use crate::users::UserRestrictions;
        let p = ComposePolicy::unrestricted_baseline()
            .with_user_restrictions(&UserRestrictions::default());
        assert!(p.deny_privileged);
        assert!(p.deny_host_namespaces);
        assert!(p.deny_docker_socket);
        assert!(p.deny_devices);
        assert!(p.deny_root_user);
        assert!(p.deny_isolation_overrides);
        // empty allowlist = nothing permitted
        assert!(matches!(p.cap_add.mode, ListRuleMode::Allowlist));
        assert!(p.cap_add.list.is_empty());
        assert!(matches!(p.sysctls.mode, ListRuleMode::Allowlist));
        assert!(p.sysctls.list.is_empty());
        // but the baseline stays otherwise permissive
        assert_eq!(p.allowed_port_range, (0, 65535));
        assert_eq!(p.max_services_per_compose, usize::MAX);
    }

    #[test]
    fn user_restrictions_only_tighten_never_loosen() {
        use crate::users::UserRestrictions;
        // a named policy that allows privileged gets it re-denied by the
        // restriction; a restriction that is off does not force anything
        let mut named = ComposePolicy::unrestricted_baseline();
        named.deny_privileged = false;
        named.allowed_port_range = (8080, 8080);
        let r = UserRestrictions {
            deny_privileged: false, // admin explicitly allows privileged
            ..Default::default()
        };
        let p = named.with_user_restrictions(&r);
        assert!(!p.deny_privileged); // stays allowed
        assert_eq!(p.allowed_port_range, (8080, 8080)); // untouched
        assert!(p.deny_host_namespaces); // still denied by default
    }

    #[test]
    fn unrestricted_user_without_restrictions_stays_unrestricted() {
        use crate::users::{User, UserRestrictions};
        // effective_policy_for_user returns None → no validation at all
        let cfg = AppConfig::default();
        let user = User {
            name: "u".into(),
            password_hash: String::new(),
            roles: vec![],
            access: vec![],
            features: Default::default(),
            compose_policy: Some("unrestricted".into()),
            token_version: 0,
            restrictions: UserRestrictions {
                deny_privileged: false,
                deny_host_namespaces: false,
                deny_docker_socket: false,
                deny_devices: false,
                deny_root_user: false,
                deny_isolation_overrides: false,
                deny_cap_add: false,
                deny_sysctls: false,
            },
            passkeys: vec![],
        };
        assert!(crate::api::services::effective_policy_for_user(&cfg, &user).is_none());
        // same user with default restrictions → enforced policy exists
        let mut restricted = user.clone();
        restricted.restrictions = UserRestrictions::default();
        let p = crate::api::services::effective_policy_for_user(&cfg, &restricted)
            .expect("restrictions must produce an enforced policy");
        assert!(p.deny_privileged && p.deny_host_namespaces);
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn gitops_target_paths_cannot_escape() {
        for bad in ["../x", "/abs", "\\abs", "a//b", "a/../b", "..", ""] {
            let mut c = AppConfig::default();
            c.gitops.targets.push(GitOpsTarget {
                into: GitOpsTargetKind::Config,
                path: bad.into(),
            });
            assert!(validate_config(&c).is_err(), "{bad:?} accepted");
        }
        let mut c = AppConfig::default();
        c.gitops.targets.push(GitOpsTarget {
            into: GitOpsTargetKind::Services,
            path: "services/sub".into(),
        });
        assert!(validate_config(&c).is_ok());
    }

    #[test]
    fn gitops_enabled_without_url_rejected() {
        let mut c = AppConfig::default();
        c.gitops.enabled = true;
        assert!(validate_config(&c).is_err());
        c.gitops.url = "https://x/y.git".into();
        assert!(validate_config(&c).is_ok());
    }

    #[test]
    fn duplicate_notifier_ids_rejected() {
        let mut c = AppConfig::default();
        let n = serde_yaml::from_str::<NotifierConfig>("type: webhook\nid: dup\nurl: https://x\n")
            .unwrap();
        c.monitoring.notifiers.push(n.clone());
        c.monitoring.notifiers.push(n);
        assert!(validate_config(&c).is_err());
    }
}

#[cfg(test)]
mod redact_tests {
    use super::*;

    fn cfg_with_secrets() -> AppConfig {
        let mut c = AppConfig::default();
        c.monitoring.notifiers = vec![
            NotifierConfig::SlackWebhook {
                id: "s".into(),
                url: Some("https://hooks.slack.com/secret".into()),
                url_env: Some("SLACK_URL".into()),
            },
            NotifierConfig::Telegram {
                id: "t".into(),
                bot_token: Some("123:abc".into()),
                bot_token_env: Some("TG_TOKEN".into()),
                chat_id: "42".into(),
            },
            NotifierConfig::Webhook {
                id: "w".into(),
                url: "https://user:pass@hooks.example.com/x".into(),
                headers: HashMap::from([("Authorization".into(), "Bearer xyz".into())]),
            },
        ];
        c.gitops.token = Some("ghp_secret".into());
        c.gitops.webhook_secret = Some("whsec".into());
        c.gitops.url = "https://deploy:pw@example.com/repo.git".into();
        c.backup.repository_base = "s3://key:secret@host/bucket".into();
        c.backup
            .extra_env
            .insert("AWS_SECRET".into(), "leak".into());
        c
    }

    #[test]
    fn redact_secrets_strips_credentials() {
        let mut c = cfg_with_secrets();
        c.redact_secrets();
        let s = serde_yaml::to_string(&c).unwrap();
        for leaked in [
            "hooks.slack.com/secret",
            "123:abc",
            "ghp_secret",
            "whsec",
            "deploy:pw",
            "key:secret",
            "leak",
            "Bearer xyz",
        ] {
            assert!(
                !s.contains(leaked),
                "redacted config still contains {leaked}"
            );
        }
        // env-var *names* stay — they are not secrets
        assert!(s.contains("SLACK_URL") && s.contains("TG_TOKEN"));
    }

    #[tokio::test]
    async fn redacted_store_cannot_mutate() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.yaml");
        let cfg = cfg_with_secrets();
        std::fs::write(&path, serde_yaml::to_string(&cfg).unwrap()).unwrap();
        let sc = SharedConfig::new_redacted(cfg, path.clone());
        // stored view is already redacted
        let live = sc.get().await;
        assert_eq!(live.gitops.token.as_deref(), Some("***"));
        // and mutations are refused — the agent owns writes
        assert!(sc.mutate(|_| Ok(())).await.is_err());
        // the file on disk is untouched (real secrets intact)
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert!(on_disk.contains("ghp_secret"));
    }
}

#[cfg(test)]
mod runtime_tests {
    use super::*;

    #[test]
    fn docker_defaults_remain_backward_compatible() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.runtime_socket(), "/var/run/docker.sock");
        assert_eq!(cfg.runtime_compose_command(), vec!["docker", "compose"]);
        assert_eq!(cfg.runtime_cli_command(), vec!["docker"]);
        assert_eq!(
            cfg.runtime_systemd_dependency().as_deref(),
            Some("docker.service")
        );
        assert_eq!(cfg.runtime_unit_group().as_deref(), Some("docker"));
    }

    #[test]
    fn rootful_podman_defaults() {
        let mut cfg = AppConfig::default();
        cfg.runtime.engine = RuntimeEngine::Podman;
        assert_eq!(cfg.runtime_socket(), "/run/podman/podman.sock");
        assert_eq!(cfg.runtime_compose_command(), vec!["podman", "compose"]);
        assert_eq!(cfg.runtime_cli_command(), vec!["podman"]);
        assert_eq!(
            cfg.runtime_systemd_dependency().as_deref(),
            Some("podman.socket")
        );
        assert_eq!(cfg.runtime_unit_group(), None);
    }

    #[test]
    fn rootless_requires_explicit_socket_user_and_docker_provider() {
        let mut cfg = AppConfig::default();
        cfg.runtime.engine = RuntimeEngine::Podman;
        cfg.runtime.mode = RuntimeMode::Rootless;
        assert!(validate_config(&cfg).is_err());

        cfg.runtime.user = Some("podmanuser".into());
        cfg.runtime.socket = Some("/run/user/1000/podman/podman.sock".into());
        assert!(validate_config(&cfg).is_ok());
        assert_eq!(cfg.runtime_compose_command(), vec!["docker-compose"]);
        assert_eq!(cfg.runtime_cli_command(), vec!["docker"]);
        assert_eq!(cfg.runtime_systemd_dependency(), None);
        assert_eq!(cfg.runtime_unit_user().as_deref(), Some("podmanuser"));
        assert_eq!(
            cfg.compose_environment()
                .get("DOCKER_HOST")
                .map(String::as_str),
            Some("unix:///run/user/1000/podman/podman.sock")
        );
        assert_eq!(
            cfg.compose_environment()
                .get("CONTAINER_HOST")
                .map(String::as_str),
            Some("unix:///run/user/1000/podman/podman.sock")
        );
        assert_eq!(
            cfg.cli_environment().get("DOCKER_HOST").map(String::as_str),
            Some("unix:///run/user/1000/podman/podman.sock")
        );

        cfg.runtime.compose_command = Some(vec!["podman-compose".into()]);
        assert!(validate_config(&cfg).is_err());
        cfg.runtime.compose_command = Some(vec!["docker-compose".into()]);

        cfg.runtime.cli_command = Some(vec!["podman".into()]);
        assert!(validate_config(&cfg).is_err());
        cfg.runtime.cli_command = None;

        cfg.runtime.unit_user = Some("root".into());
        assert!(validate_config(&cfg).is_err());
        cfg.runtime.unit_user = Some("podmanuser".into());
        assert!(validate_config(&cfg).is_ok());
    }

    #[test]
    fn runtime_users_allowlist_validation() {
        let mut cfg = AppConfig::default();
        cfg.runtime.engine = RuntimeEngine::Podman;
        cfg.runtime.mode = RuntimeMode::Rootless;
        cfg.runtime.user = Some("alice".into());
        cfg.runtime.socket = Some("/run/user/1000/podman/podman.sock".into());
        cfg.runtime.compose_command = Some(vec!["docker-compose".into()]);
        cfg.runtime.unit_user = Some("alice".into());
        cfg.runtime.users = vec![
            RuntimeUserConfig {
                user: "bob".into(),
                socket: None,
            },
            RuntimeUserConfig {
                user: "carol".into(),
                socket: Some("/run/custom/c.sock".into()),
            },
        ];
        assert!(validate_config(&cfg).is_ok());

        // duplicate entries rejected
        let mut bad = cfg.clone();
        bad.runtime.users.push(RuntimeUserConfig {
            user: "bob".into(),
            socket: None,
        });
        assert!(validate_config(&bad).is_err());

        // repeating runtime.user rejected
        let mut bad = cfg.clone();
        bad.runtime.users.push(RuntimeUserConfig {
            user: "alice".into(),
            socket: None,
        });
        assert!(validate_config(&bad).is_err());

        // unsafe names / relative sockets rejected
        let mut bad = cfg.clone();
        bad.runtime.users[0].user = "bad/name".into();
        assert!(validate_config(&bad).is_err());
        let mut bad = cfg.clone();
        bad.runtime.users[1].socket = Some("relative.sock".into());
        assert!(validate_config(&bad).is_err());
    }

    #[test]
    fn partial_security_config_keeps_default_policies() {
        let cfg: AppConfig = serde_yaml::from_str(
            "security:\n  webauthn:\n    rp_id: localhost\n    origins: [http://localhost:18091]\n",
        )
        .unwrap();
        assert!(cfg.security.policies.contains_key("strict"));
        assert!(cfg.security.policies.contains_key("relaxed"));
        assert!(validate_config(&cfg).is_ok());
    }

    #[test]
    fn webauthn_config_validation() {
        let mut cfg = AppConfig::default();
        cfg.security.webauthn.rp_id = Some("ddm.example.com".into());
        cfg.security.webauthn.origins = vec!["https://ddm.example.com".into()];
        assert!(validate_config(&cfg).is_ok());

        for bad_rp in [
            "https://ddm.example.com",
            "ddm.example.com:443",
            " ddm.example.com",
        ] {
            let mut bad = cfg.clone();
            bad.security.webauthn.rp_id = Some(bad_rp.into());
            assert!(validate_config(&bad).is_err(), "{bad_rp} accepted");
        }
        let mut local = cfg.clone();
        local.security.webauthn.origins = vec!["http://localhost:8080".into()];
        assert!(validate_config(&local).is_ok());
        for bad_origin in [
            "not-a-url",
            "ftp://ddm.example.com",
            "http://ddm.example.com",
            "https://ddm.example.com/path",
            "https://user@ddm.example.com",
        ] {
            let mut bad = cfg.clone();
            bad.security.webauthn.origins = vec![bad_origin.into()];
            assert!(validate_config(&bad).is_err(), "{bad_origin} accepted");
        }
    }
}
