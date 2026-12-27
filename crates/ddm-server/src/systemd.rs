use crate::config::AppConfig;
use crate::hostexec::HostExec;
use crate::services::Service;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

/// Built-in unit template — TechOverflow docker-compose style:
/// foreground `up` under a `simple` unit, `down` on stop and before start.
pub const DEFAULT_UNIT_TEMPLATE: &str = r#"[Unit]
Description={service}
{runtime_dependency}
[Service]
Restart=always
TimeoutStopSec=15
{unit_user_line}{unit_group_line}{compose_env_lines}WorkingDirectory={dir}
# Shutdown container (if running) when unit is started
ExecStartPre={compose_bin} -f {compose_file} down
ExecStart={compose_bin} -f {compose_file} up
ExecStop={compose_bin} -f {compose_file} down

[Install]
WantedBy=multi-user.target
"#;

/// Runtime-specific pieces rendered into a systemd unit. Keeping these as
/// substitutions lets Docker keep its historical unit while Podman gets
/// podman.socket / no docker group / DOCKER_HOST environment.
#[derive(Debug, Clone, Default)]
pub struct UnitRuntimeContext {
    pub dependency: Option<String>,
    pub user: Option<String>,
    pub group: Option<String>,
    pub env: Vec<(String, String)>,
}

impl UnitRuntimeContext {
    #[cfg(test)]
    fn docker() -> Self {
        Self {
            dependency: Some("docker.service".into()),
            user: Some("root".into()),
            group: Some("docker".into()),
            env: vec![],
        }
    }

    pub fn for_config(cfg: &AppConfig) -> Self {
        let mut env = cfg.compose_environment().into_iter().collect::<Vec<_>>();
        env.sort_by(|a, b| a.0.cmp(&b.0));
        Self {
            dependency: cfg.runtime_systemd_dependency(),
            user: cfg.runtime_unit_user(),
            group: cfg.runtime_unit_group(),
            env,
        }
    }

    /// Per-service context: a rootless `meta.runtime_user` gets its own
    /// `User=` line and DOCKER_HOST/CONTAINER_HOST for that user's socket.
    /// Falls back to `for_config` for docker/rootful/no-assignment.
    pub async fn for_service(
        cfg: &AppConfig,
        host: &Arc<dyn HostExec>,
        svc: &Service,
    ) -> Result<Self> {
        let base = Self::for_config(cfg);
        let Some(user) = crate::runtime::service_runtime_user(cfg, &svc.meta)? else {
            return Ok(base);
        };
        let socket =
            crate::runtime::user_socket(cfg, host, &user, svc.meta.runtime_socket.as_deref())
                .await?;
        let mut env = crate::runtime::environment_for_socket(cfg, &socket)
            .into_iter()
            .collect::<Vec<_>>();
        env.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Self {
            user: Some(user),
            env,
            ..base
        })
    }
}

fn systemd_env_value(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Render a unit with an explicit runtime context.
pub fn render_unit_with_runtime(
    template: &str,
    service: &str,
    host_dir: &str,
    compose_file: &str,
    compose_bin: &str,
    runtime: &UnitRuntimeContext,
) -> String {
    let dependency = runtime
        .dependency
        .as_deref()
        .map(|d| format!("Requires={d}\nAfter={d}\n"))
        .unwrap_or_default();
    let user = runtime
        .user
        .as_deref()
        .map(|u| format!("User={u}\n"))
        .unwrap_or_default();
    let group = runtime
        .group
        .as_deref()
        .map(|g| format!("Group={g}\n"))
        .unwrap_or_default();
    let env = runtime
        .env
        .iter()
        .map(|(k, v)| format!("Environment={k}={}\n", systemd_env_value(v)))
        .collect::<String>();
    template
        .replace("{service}", service)
        .replace("{dir}", host_dir)
        .replace("{compose_file}", compose_file)
        .replace("{compose_bin}", compose_bin)
        .replace("{runtime_dependency}", &dependency)
        .replace("{unit_user_line}", &user)
        .replace("{unit_group_line}", &group)
        .replace("{compose_env_lines}", &env)
}

/// Render the unit file for a service. This compatibility wrapper preserves
/// the historical Docker rendering used by tests.
#[cfg(test)]
pub fn render_unit(
    template: &str,
    service: &str,
    host_dir: &str,
    compose_file: &str,
    compose_bin: &str,
) -> String {
    render_unit_with_runtime(
        template,
        service,
        host_dir,
        compose_file,
        compose_bin,
        &UnitRuntimeContext::docker(),
    )
}

fn load_template(cfg: &AppConfig) -> String {
    cfg.systemd
        .unit_template
        .as_deref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_else(|| DEFAULT_UNIT_TEMPLATE.to_string())
}

fn unit_word(s: &str) -> String {
    if s.contains(char::is_whitespace) || s.contains('\'') {
        crate::runtime::shell_quote(s)
    } else {
        s.to_string()
    }
}

fn argv_string(argv: &[String]) -> String {
    argv.iter()
        .map(|s| unit_word(s))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Resolve the compose command on the host for unit files. `auto` follows
/// the configured runtime: Docker keeps the historical docker-compose →
/// docker compose order; rootful Podman prefers `podman compose`; rootless
/// Podman is restricted to Docker-compatible providers so commands reach
/// the configured user API socket.
pub async fn resolve_compose_bin(cfg: &AppConfig, host: &Arc<dyn HostExec>) -> Result<String> {
    let pref = cfg.systemd.compose_binary.trim();
    if pref != "auto" {
        return Ok(pref.to_string());
    }
    if let Some(argv) = &cfg.runtime.compose_command {
        return Ok(argv_string(argv));
    }

    match (cfg.runtime.engine, cfg.runtime.mode) {
        (crate::config::RuntimeEngine::Podman, crate::config::RuntimeMode::Rootful) => {
            for cand in ["podman", "docker-compose", "docker"] {
                if let Some(p) = host.which(cand).await? {
                    if cand == "docker" {
                        let out = host
                            .run("docker", &["compose".into(), "version".into()])
                            .await?;
                        if out.success() {
                            return Ok(format!("{} compose", unit_word(&p)));
                        }
                        continue;
                    }
                    if cand == "podman" {
                        let out = host
                            .run("podman", &["compose".into(), "version".into()])
                            .await?;
                        if out.success() {
                            return Ok(format!("{} compose", unit_word(&p)));
                        }
                        continue;
                    }
                    return Ok(p);
                }
            }
            anyhow::bail!("no compose provider found on host (podman compose / docker-compose / docker compose)")
        }
        (crate::config::RuntimeEngine::Podman, crate::config::RuntimeMode::Rootless) => {
            // prefer docker-compose, then docker compose plugin
            for cand in ["docker-compose", "docker"] {
                if let Some(p) = host.which(cand).await? {
                    if cand == "docker" {
                        let out = host
                            .run("docker", &["compose".into(), "version".into()])
                            .await?;
                        if out.success() {
                            return Ok(format!("{} compose", unit_word(&p)));
                        }
                        continue;
                    }
                    return Ok(p);
                }
            }
            anyhow::bail!("no Docker-compatible compose provider found on host (docker-compose / docker compose)")
        }
        (crate::config::RuntimeEngine::Docker, _) => {
            // prefer docker-compose (v1 standalone matches the article), then plugin
            for cand in ["docker-compose", "docker"] {
                if let Some(p) = host.which(cand).await? {
                    if cand == "docker" {
                        // verify the compose plugin exists
                        let out = host
                            .run("docker", &["compose".into(), "version".into()])
                            .await?;
                        if out.success() {
                            return Ok(format!("{} compose", unit_word(&p)));
                        }
                        continue;
                    }
                    return Ok(p);
                }
            }
            anyhow::bail!("no compose binary found on host (docker-compose / docker compose)")
        }
    }
}

/// Render the unit for `svc` using host-resolved compose binary.
pub async fn render_unit_for(
    cfg: &AppConfig,
    host: &Arc<dyn HostExec>,
    svc: &Service,
) -> Result<String> {
    let compose_bin = resolve_compose_bin(cfg, host).await?;
    let template = load_template(cfg);
    let compose_file = svc
        .compose_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "docker-compose.yml".into());
    Ok(render_unit_with_runtime(
        &template,
        &svc.name,
        &svc.host_dir.to_string_lossy(),
        &compose_file,
        &compose_bin,
        &UnitRuntimeContext::for_service(cfg, host, svc).await?,
    ))
}

/// Path of the unit file on the host (via the bind-mounted systemd dir).
pub fn unit_path(cfg: &AppConfig, service: &str) -> std::path::PathBuf {
    Path::new(&cfg.paths.host_systemd_dir).join(format!("{service}.service"))
}

/// Write the unit file (to the bind-mounted host systemd dir) and reload.
pub async fn write_unit(
    cfg: &AppConfig,
    host: &Arc<dyn HostExec>,
    svc: &Service,
    content: &str,
) -> Result<()> {
    validate_unit(content)?;
    let p = unit_path(cfg, &svc.name);
    std::fs::write(&p, content).with_context(|| format!("writing {}", p.display()))?;
    if cfg.systemd.daemon_reload_after_change {
        host.run("systemctl", &["daemon-reload".to_string()])
            .await?;
    }
    Ok(())
}

/// Minimal sanity validation for unit files.
pub fn validate_unit(content: &str) -> Result<()> {
    if !content.contains("[Unit]") || !content.contains("[Service]") {
        anyhow::bail!("unit file must contain [Unit] and [Service] sections");
    }
    if content.contains("\0") {
        anyhow::bail!("unit file contains NUL bytes");
    }
    Ok(())
}

/// `systemctl is-enabled` / `is-active` on the host.
pub async fn unit_state(host: &Arc<dyn HostExec>, unit: &str) -> (Option<String>, Option<String>) {
    let enabled = host
        .run("systemctl", &["is-enabled".into(), unit.into()])
        .await
        .ok()
        .map(|o| o.stdout.trim().to_string());
    let active = host
        .run("systemctl", &["is-active".into(), unit.into()])
        .await
        .ok()
        .map(|o| o.stdout.trim().to_string());
    (enabled, active)
}

// ---------------------------------------------------------------------------
// UnitCheckReport — checks for existing services
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnitIssue {
    pub code: String,
    pub message: String,
    pub fixable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnitCheckReport {
    pub service: String,
    pub exists: bool,
    pub enabled: Option<String>,
    pub active: Option<String>,
    pub in_sync: bool,
    pub workdir_ok: bool,
    pub issues: Vec<UnitIssue>,
}

fn issue(code: &str, msg: impl Into<String>) -> UnitIssue {
    UnitIssue {
        code: code.to_string(),
        message: msg.into(),
        fixable: true,
    }
}

/// Check the systemd unit for a service (existence, enablement, drift).
pub async fn check_unit(
    cfg: &AppConfig,
    host: &Arc<dyn HostExec>,
    svc: &Service,
) -> UnitCheckReport {
    let unit = format!("{}.service", svc.name);
    let path = unit_path(cfg, &svc.name);
    let mut issues = vec![];

    let exists = path.is_file();
    if !exists {
        issues.push(issue("missing", "unit file does not exist"));
    }

    let (enabled, active) = unit_state(host, &unit).await;
    match enabled.as_deref() {
        Some("enabled") | Some("enabled-runtime") => {}
        Some(other) => issues.push(issue("not_enabled", format!("unit is {other}"))),
        None => {
            if exists {
                issues.push(issue("not_enabled", "unit is not enabled"));
            }
        }
    }
    match active.as_deref() {
        Some("active") | Some("activating") => {}
        Some(other) => issues.push(issue("inactive", format!("unit is {other}"))),
        None => {
            if exists {
                issues.push(issue("inactive", "unit state unknown"));
            }
        }
    }

    // content checks vs freshly rendered template
    let mut in_sync = false;
    let mut workdir_ok = false;
    if exists {
        let content = std::fs::read_to_string(&path).unwrap_or_default();
        let want_workdir = format!("WorkingDirectory={}", svc.host_dir.to_string_lossy());
        workdir_ok = content.lines().any(|l| l.trim() == want_workdir);
        if !workdir_ok {
            issues.push(issue(
                "workdir_mismatch",
                format!("WorkingDirectory differs from {}", svc.host_dir.display()),
            ));
        }
        if let Some(dep) = cfg.runtime_systemd_dependency() {
            if !content.contains(&format!("Requires={dep}")) {
                issues.push(issue(
                    "runtime_dep_missing",
                    format!("unit does not require {dep}"),
                ));
            }
        }
        let compose_file = svc
            .compose_path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        if !content.contains(&format!("-f {compose_file}")) {
            issues.push(issue(
                "compose_mismatch",
                format!("Exec* does not reference {compose_file}"),
            ));
        }
        match render_unit_for(cfg, host, svc).await {
            Ok(rendered) => {
                in_sync = content.trim_end() == rendered.trim_end();
                if !in_sync {
                    issues.push(issue(
                        "content_drift",
                        "unit differs from the rendered template",
                    ));
                }
            }
            Err(e) => {
                issues.push(UnitIssue {
                    code: "check_error".into(),
                    message: format!("could not render reference template: {e:#}"),
                    fixable: false,
                });
            }
        }
        // systemd-analyze verify (best effort)
        if let Ok(out) = host
            .run("systemd-analyze", &["verify".into(), unit.to_string()])
            .await
        {
            if !out.success() {
                issues.push(UnitIssue {
                    code: "invalid_unit".into(),
                    message: format!("systemd-analyze verify failed: {}", out.stderr.trim()),
                    fixable: true,
                });
            }
        }
    }

    UnitCheckReport {
        service: svc.name.clone(),
        exists,
        enabled,
        active,
        in_sync,
        workdir_ok,
        issues,
    }
}

// ---------------------------------------------------------------------------
// Host systemd helpers (groups / status / journal)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemdUnitStatus {
    pub unit: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
}

/// List host units matching a regex (systemctl list-units).
pub async fn list_units_matching(
    host: &Arc<dyn HostExec>,
    unit_regex: &str,
) -> Result<Vec<SystemdUnitStatus>> {
    let re = regex::Regex::new(unit_regex)?;
    let out = host
        .run(
            "systemctl",
            &[
                "list-units".into(),
                "--type=service".into(),
                "--all".into(),
                "--no-legend".into(),
                "--no-pager".into(),
            ],
        )
        .await?;
    if !out.success() {
        anyhow::bail!("systemctl list-units failed: {}", out.stderr);
    }
    let mut svcs = vec![];
    for line in out.stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut it = line.split_whitespace();
        let (Some(unit), Some(load), Some(active), Some(sub)) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        if !re.is_match(unit) {
            continue;
        }
        svcs.push(SystemdUnitStatus {
            unit: unit.to_string(),
            load: load.to_string(),
            active: active.to_string(),
            sub: sub.to_string(),
            description: it.collect::<Vec<_>>().join(" "),
        });
    }
    svcs.sort_by(|a, b| a.unit.cmp(&b.unit));
    Ok(svcs)
}

/// journalctl `-o` formats we allow callers to request. The value is
/// passed as a plain argv element (no shell), but keeping a whitelist
/// stops surprises if journalctl grows formats with side effects.
const JOURNAL_OUTPUTS: &[&str] = &[
    "cat",
    "short",
    "short-iso",
    "short-precise",
    "short-full",
    "verbose",
    "export",
    "json",
    "json-pretty",
    "json-sse",
    "with-unit",
];

/// `journalctl -u <unit>` on the host. `lines = None` dumps the whole
/// journal for the unit; `output` selects the journalctl `-o` format.
pub async fn journal_logs_opts(
    host: &Arc<dyn HostExec>,
    unit: &str,
    lines: Option<usize>,
    output: &str,
) -> Result<String> {
    if !JOURNAL_OUTPUTS.contains(&output) {
        anyhow::bail!("unsupported journalctl output format '{output}'");
    }
    let mut args = vec!["-u".into(), unit.into()];
    if let Some(n) = lines {
        args.push("-n".into());
        args.push(n.to_string());
    }
    args.extend(["--no-pager".into(), "-o".into(), output.into()]);
    let out = host.run("journalctl", &args).await?;
    if !out.success() {
        anyhow::bail!("journalctl failed: {}", out.stderr);
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hostexec::{HostOutput, MockExec};
    use std::path::PathBuf;

    #[test]
    fn render_default_unit() {
        let u = render_unit(
            DEFAULT_UNIT_TEMPLATE,
            "web-1",
            "/opt/services/web-1",
            "docker-compose.yml",
            "/usr/bin/docker-compose",
        );
        assert!(u.contains("Description=web-1"));
        assert!(u.contains("WorkingDirectory=/opt/services/web-1"));
        assert!(u.contains("ExecStart=/usr/bin/docker-compose -f docker-compose.yml up"));
        assert!(u.contains("ExecStartPre=/usr/bin/docker-compose -f docker-compose.yml down"));
        assert!(u.contains("ExecStop=/usr/bin/docker-compose -f docker-compose.yml down"));
        assert!(u.contains("Requires=docker.service"));
        assert!(u.contains("WantedBy=multi-user.target"));
    }

    #[test]
    fn unit_validation() {
        assert!(validate_unit(DEFAULT_UNIT_TEMPLATE).is_ok());
        assert!(validate_unit("nope").is_err());
    }

    #[tokio::test]
    async fn compose_bin_auto_prefers_docker_compose() {
        let mock = MockExec::new();
        mock.on("sh", |_, args| {
            // `command -v docker-compose` → found; `command -v docker` → found
            let cmd = args.get(1).cloned().unwrap_or_default();
            let found = cmd.contains("docker-compose") || cmd.contains("docker");
            HostOutput {
                status: if found { 0 } else { 1 },
                stdout: if cmd.contains("docker-compose") {
                    "/usr/bin/docker-compose\n".into()
                } else {
                    "/usr/bin/docker\n".into()
                },
                stderr: String::new(),
            }
        });
        let exec: Arc<dyn HostExec> = Arc::new(mock);
        let cfg = AppConfig {
            systemd: crate::config::SystemdConfig {
                compose_binary: "auto".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let bin = resolve_compose_bin(&cfg, &exec).await.unwrap();
        assert_eq!(bin, "/usr/bin/docker-compose");
    }

    #[test]
    fn list_units_parses() {
        // pure parse path exercised indirectly in api tests
    }

    fn test_service(dir: &Path) -> Service {
        Service {
            name: "podapp".into(),
            dir: dir.to_path_buf(),
            host_dir: PathBuf::from("/opt/services/podapp"),
            compose_path: dir.join("docker-compose.yml"),
            meta: Default::default(),
        }
    }

    #[tokio::test]
    async fn renders_rootful_podman_unit() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::default();
        cfg.runtime.engine = crate::config::RuntimeEngine::Podman;
        cfg.runtime.socket = Some("/run/podman/podman.sock".into());
        cfg.runtime.compose_command = Some(vec!["podman".into(), "compose".into()]);
        let svc = test_service(tmp.path());
        let host: Arc<dyn HostExec> = Arc::new(MockExec::new());
        let unit = render_unit_for(&cfg, &host, &svc).await.unwrap();
        assert!(unit.contains("Requires=podman.socket"), "{unit}");
        assert!(unit.contains("After=podman.socket"), "{unit}");
        assert!(!unit.contains("Group=docker"), "{unit}");
        assert!(
            unit.contains("ExecStart=podman compose -f docker-compose.yml up"),
            "{unit}"
        );
    }

    #[tokio::test]
    async fn renders_rootless_podman_unit_with_docker_host() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::default();
        cfg.runtime.engine = crate::config::RuntimeEngine::Podman;
        cfg.runtime.mode = crate::config::RuntimeMode::Rootless;
        cfg.runtime.user = Some("podmanuser".into());
        cfg.runtime.socket = Some("/run/user/1000/podman/podman.sock".into());
        cfg.runtime.compose_command = Some(vec!["docker-compose".into()]);
        let svc = test_service(tmp.path());
        let host: Arc<dyn HostExec> = Arc::new(MockExec::new());
        let unit = render_unit_for(&cfg, &host, &svc).await.unwrap();
        assert!(!unit.contains("Requires="), "{unit}");
        assert!(unit.contains("User=podmanuser"), "{unit}");
        assert!(!unit.contains("Group=docker"), "{unit}");
        assert!(
            unit.contains("Environment=DOCKER_HOST=\"unix:///run/user/1000/podman/podman.sock\""),
            "{unit}"
        );
        assert!(
            unit.contains("ExecStart=docker-compose -f docker-compose.yml up"),
            "{unit}"
        );
    }

    #[tokio::test]
    async fn renders_per_user_rootless_unit() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::default();
        cfg.runtime.engine = crate::config::RuntimeEngine::Podman;
        cfg.runtime.mode = crate::config::RuntimeMode::Rootless;
        cfg.runtime.user = Some("alice".into());
        cfg.runtime.socket = Some("/run/user/1000/podman/podman.sock".into());
        cfg.runtime.users = vec![crate::config::RuntimeUserConfig {
            user: "bob".into(),
            socket: None,
        }];
        cfg.runtime.compose_command = Some(vec!["docker".into(), "compose".into()]);
        let mock = MockExec::new();
        mock.on("id", |_, args| HostOutput {
            status: 0,
            stdout: match args.get(1).map(|s| s.as_str()) {
                Some("bob") => "1001\n".into(),
                _ => "1000\n".into(),
            },
            stderr: String::new(),
        });
        let host: Arc<dyn HostExec> = Arc::new(mock);
        let mut svc = test_service(tmp.path());
        svc.meta.runtime_user = Some("bob".into());
        let unit = render_unit_for(&cfg, &host, &svc).await.unwrap();
        assert!(unit.contains("User=bob"), "{unit}");
        assert!(
            unit.contains("Environment=DOCKER_HOST=\"unix:///run/user/1001/podman/podman.sock\""),
            "{unit}"
        );
        // a service without assignment stays on the default user/socket
        let svc2 = test_service(tmp.path());
        let unit2 = render_unit_for(&cfg, &host, &svc2).await.unwrap();
        assert!(unit2.contains("User=alice"), "{unit2}");
        assert!(
            unit2.contains("Environment=DOCKER_HOST=\"unix:///run/user/1000/podman/podman.sock\""),
            "{unit2}"
        );
    }

    #[tokio::test]
    async fn compose_bin_auto_supports_podman_and_rootless() {
        let mock = MockExec::new();
        mock.on("sh", |_, args| {
            let cmd = args.get(1).cloned().unwrap_or_default();
            let found = cmd.contains("podman") || cmd.contains("docker-compose");
            HostOutput {
                status: if found { 0 } else { 1 },
                stdout: if cmd.contains("podman") {
                    "/usr/bin/podman\n".into()
                } else {
                    "/usr/bin/docker-compose\n".into()
                },
                stderr: String::new(),
            }
        });
        mock.on("podman", |_, _| HostOutput {
            status: 0,
            stdout: "podman compose version\n".into(),
            stderr: String::new(),
        });
        let exec: Arc<dyn HostExec> = Arc::new(mock);

        let mut rootful = AppConfig::default();
        rootful.runtime.engine = crate::config::RuntimeEngine::Podman;
        assert_eq!(
            resolve_compose_bin(&rootful, &exec).await.unwrap(),
            "/usr/bin/podman compose"
        );

        let mut rootless = AppConfig::default();
        rootless.runtime.engine = crate::config::RuntimeEngine::Podman;
        rootless.runtime.mode = crate::config::RuntimeMode::Rootless;
        rootless.runtime.user = Some("u".into());
        rootless.runtime.socket = Some("/run/user/1000/podman/podman.sock".into());
        assert_eq!(
            resolve_compose_bin(&rootless, &exec).await.unwrap(),
            "/usr/bin/docker-compose"
        );
    }
}
