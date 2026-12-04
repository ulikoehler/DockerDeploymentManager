use crate::config::{AppConfig, RuntimeEngine, RuntimeMode, ServiceMeta};
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::sync::Arc;

use crate::hostexec::HostExec;

/// Runtime-aware compose argv for the current engine/configuration.
pub fn compose_command(cfg: &AppConfig) -> Vec<String> {
    cfg.runtime_compose_command()
}

/// Runtime-aware container CLI argv (`docker` or `podman` by default).
pub fn cli_command(cfg: &AppConfig) -> Vec<String> {
    cfg.runtime_cli_command()
}

/// Environment for runtime CLI commands.
pub fn cli_environment(cfg: &AppConfig) -> HashMap<String, String> {
    cfg.cli_environment()
}

/// Environment for compose invocations. Docker-compatible clients pointed
/// at a Podman socket receive `DOCKER_HOST` automatically unless the user
/// supplied one explicitly.
pub fn compose_environment(cfg: &AppConfig) -> HashMap<String, String> {
    cfg.compose_environment()
}

/// Absolute runtime API socket paths that compose files must never bind
/// into managed containers. Standard socket names are covered by policy;
/// this covers custom configured locations.
pub fn denied_socket_sources(cfg: &AppConfig) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let socket = cfg.runtime_socket();
    if !socket.is_empty() {
        out.push(socket);
    }
    for u in &cfg.runtime.users {
        if let Some(s) = &u.socket {
            if !s.is_empty() && !out.contains(s) {
                out.push(s.clone());
            }
        }
    }
    out.dedup();
    out
}

// ---------------------------------------------------------------------------
// Rootless per-user runtime identity
// ---------------------------------------------------------------------------

/// The effective runtime user for a service: `meta.runtime_user` when set
/// (validated against the allowlist), otherwise `runtime.user`. Returns
/// `Ok(None)` when rootless users do not apply (docker / rootful podman).
/// Fails closed when meta names a user outside the allowlist.
pub fn service_runtime_user(cfg: &AppConfig, meta: &ServiceMeta) -> Result<Option<String>> {
    if cfg.runtime.mode != RuntimeMode::Rootless {
        return Ok(None);
    }
    let Some(requested) = meta.runtime_user.as_deref() else {
        return Ok(cfg.runtime.user.clone());
    };
    let allowed = cfg.runtime.user.as_deref() == Some(requested)
        || cfg.runtime.users.iter().any(|u| u.user == requested);
    if !allowed {
        bail!("runtime_user '{requested}' is not in the runtime.users allowlist");
    }
    Ok(Some(requested.to_string()))
}

/// Resolve the API socket for a rootless user. Explicit per-user `socket`
/// config wins; `runtime.user` uses `runtime.socket`; anything else is
/// derived as `/run/user/<uid>/podman/podman.sock` via `id -u` on the host.
/// `meta_socket` (meta.yaml `runtime_socket`) overrides everything and must
/// be absolute — enforced by callers at write time.
pub async fn user_socket(
    cfg: &AppConfig,
    host: &Arc<dyn HostExec>,
    user: &str,
    meta_socket: Option<&str>,
) -> Result<String> {
    if let Some(s) = meta_socket {
        if !s.starts_with('/') {
            bail!("meta.runtime_socket must be an absolute path");
        }
        let base = s.rsplit('/').next().unwrap_or("");
        if base != "podman.sock" && base != "docker.sock" {
            bail!("meta.runtime_socket must end in podman.sock or docker.sock");
        }
        return Ok(s.to_string());
    }
    if let Some(entry) = cfg.runtime.users.iter().find(|u| u.user == user) {
        if let Some(s) = &entry.socket {
            return Ok(s.clone());
        }
    }
    if Some(user) == cfg.runtime.user.as_deref() {
        let s = cfg.runtime_socket();
        if !s.is_empty() {
            return Ok(s);
        }
    }
    let out = host.run("id", &["-u".into(), user.into()]).await?;
    let uid = out.stdout.trim();
    if !out.success() || uid.is_empty() || !uid.chars().all(|c| c.is_ascii_digit()) {
        bail!("cannot resolve uid for runtime user '{user}'");
    }
    Ok(format!("/run/user/{uid}/podman/podman.sock"))
}

/// Compose/CLI environment for an explicit socket path: `compose_env`
/// verbatim plus `DOCKER_HOST`/`CONTAINER_HOST` derived from `socket`
/// (explicit `compose_env` values win), for Podman engines only.
pub fn environment_for_socket(cfg: &AppConfig, socket: &str) -> HashMap<String, String> {
    let mut env = cfg.runtime.compose_env.clone();
    if cfg.runtime.engine == RuntimeEngine::Podman && !socket.is_empty() {
        env.entry("DOCKER_HOST".into())
            .or_insert_with(|| format!("unix://{socket}"));
        env.entry("CONTAINER_HOST".into())
            .or_insert_with(|| format!("unix://{socket}"));
    }
    env
}

/// Compose environment for a service: its runtime user's socket when
/// rootless users apply, otherwise the global runtime socket.
pub async fn service_compose_env(
    cfg: &AppConfig,
    host: &Arc<dyn HostExec>,
    meta: &ServiceMeta,
) -> Result<HashMap<String, String>> {
    match service_runtime_user(cfg, meta)? {
        Some(user) => {
            let socket = user_socket(cfg, host, &user, meta.runtime_socket.as_deref()).await?;
            Ok(environment_for_socket(cfg, &socket))
        }
        None => Ok(cfg.compose_environment()),
    }
}

/// Write-time validation for `meta.yaml` runtime fields: socket path must
/// be absolute, `runtime_user` must be in the rootless allowlist, and a
/// custom `runtime_socket` must keep a `podman.sock`/`docker.sock` basename
/// so the compose policy's socket denies still cover it as a bind source.
/// Non-rootless modes ignore `runtime_user` entirely (documented no-op).
pub fn validate_service_meta_runtime(cfg: &AppConfig, meta: &ServiceMeta) -> Result<()> {
    if let Some(s) = &meta.runtime_socket {
        if !s.starts_with('/') {
            bail!("meta.runtime_socket must be an absolute path");
        }
        let base = s.rsplit('/').next().unwrap_or("");
        if base != "podman.sock" && base != "docker.sock" {
            bail!(
                "meta.runtime_socket must end in podman.sock or docker.sock \
                 so compose policy denies mounting it"
            );
        }
    }
    service_runtime_user(cfg, meta)?;
    Ok(())
}

/// Provision a rootless runtime user on the host: linger enabled and the
/// user's `podman.socket` systemd unit activated. Idempotent; returns the
/// steps performed for reporting. Requires the user to exist already —
/// create accounts out of band (`useradd`) so uid/subuid ownership stays
/// an explicit admin decision.
pub async fn ensure_rootless_user(host: &Arc<dyn HostExec>, user: &str) -> Result<Vec<String>> {
    let mut done = Vec::new();
    let id = host.run("id", &["-u".into(), user.into()]).await?;
    let uid = id.stdout.trim().to_string();
    if !id.success() || uid.is_empty() {
        bail!("user '{user}' does not exist — create it first (useradd)");
    }
    done.push(format!("user {user} exists (uid {uid})"));

    let subuid = host.run("getent", &["subuid".into(), user.into()]).await?;
    if subuid.stdout.trim().is_empty() {
        done.push(format!(
            "WARNING: no subuid range for {user} — rootless podman may fail"
        ));
    }

    let linger = host
        .run("loginctl", &["enable-linger".into(), user.into()])
        .await?;
    if !linger.success() {
        bail!(
            "loginctl enable-linger {user} failed: {}",
            linger.stderr.trim()
        );
    }
    done.push(format!("linger enabled for {user}"));

    let runtime_dir = format!("/run/user/{uid}");
    let bus = format!("unix:path={runtime_dir}/bus");
    let sock = host
        .run(
            "runuser",
            &[
                "-u".into(),
                user.into(),
                "--".into(),
                "env".into(),
                format!("XDG_RUNTIME_DIR={runtime_dir}"),
                format!("DBUS_SESSION_BUS_ADDRESS={bus}"),
                "systemctl".into(),
                "--user".into(),
                "enable".into(),
                "--now".into(),
                "podman.socket".into(),
            ],
        )
        .await?;
    if !sock.success() {
        bail!(
            "systemctl --user enable podman.socket for {user} failed: {}",
            sock.stderr.trim()
        );
    }
    done.push(format!("podman.socket enabled for {user}"));

    let socket_path = format!("{runtime_dir}/podman/podman.sock");
    let test = host
        .run("test", &["-S".into(), socket_path.clone()])
        .await?;
    if test.success() {
        done.push(format!("socket ready: {socket_path}"));
    } else {
        done.push(format!("WARNING: {socket_path} not present yet"));
    }
    Ok(done)
}

pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn sorted_env(env: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut out: Vec<_> = env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn env_assignments(env: &HashMap<String, String>) -> Vec<String> {
    sorted_env(env)
        .into_iter()
        .map(|(k, v)| format!("{}={}", shell_quote(&k), shell_quote(&v)))
        .collect()
}

/// A shell-safe command prefix, including optional env assignments.
pub fn shell_command(argv: &[String], env: &HashMap<String, String>) -> String {
    let mut parts = Vec::new();
    if !env.is_empty() {
        parts.push("env".to_string());
        parts.extend(env_assignments(env));
    }
    parts.extend(argv.iter().map(|s| shell_quote(s)));
    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuntimeEngine;

    #[test]
    fn podman_compose_gets_docker_host_for_docker_provider() {
        let mut cfg = AppConfig::default();
        cfg.runtime.engine = RuntimeEngine::Podman;
        cfg.runtime.socket = Some("/run/podman/podman.sock".into());
        cfg.runtime.compose_command = Some(vec!["docker-compose".into()]);
        assert_eq!(
            cfg.compose_environment()
                .get("DOCKER_HOST")
                .map(String::as_str),
            Some("unix:///run/podman/podman.sock")
        );
    }

    #[test]
    fn explicit_docker_host_wins() {
        let mut cfg = AppConfig::default();
        cfg.runtime.engine = RuntimeEngine::Podman;
        cfg.runtime.socket = Some("/run/podman/podman.sock".into());
        cfg.runtime.compose_command = Some(vec!["docker-compose".into()]);
        cfg.runtime
            .compose_env
            .insert("DOCKER_HOST".into(), "tcp://podman:2375".into());
        assert_eq!(
            cfg.compose_environment()
                .get("DOCKER_HOST")
                .map(String::as_str),
            Some("tcp://podman:2375")
        );
    }

    #[test]
    fn podman_environment_sets_docker_and_container_host() {
        let mut cfg = AppConfig::default();
        cfg.runtime.engine = RuntimeEngine::Podman;
        cfg.runtime.socket = Some("/run/podman/podman.sock".into());
        let env = cfg.compose_environment();
        assert_eq!(
            env.get("DOCKER_HOST").map(String::as_str),
            Some("unix:///run/podman/podman.sock")
        );
        assert_eq!(
            env.get("CONTAINER_HOST").map(String::as_str),
            Some("unix:///run/podman/podman.sock")
        );
    }

    #[test]
    fn shell_command_quotes_argv_and_env() {
        let argv = vec!["podman".into(), "compose".into()];
        let env = HashMap::from([("DOCKER_HOST".to_string(), "unix:///x y.sock".to_string())]);
        let cmd = shell_command(&argv, &env);
        assert!(cmd.contains("env"), "{cmd}");
        assert!(cmd.contains("'DOCKER_HOST'='unix:///x y.sock'"), "{cmd}");
        assert!(cmd.contains("'podman' 'compose'"), "{cmd}");
    }

    #[test]
    fn denied_socket_sources_include_configured_socket() {
        let mut cfg = AppConfig::default();
        cfg.runtime.socket = Some("/run/custom/api.sock".into());
        assert_eq!(denied_socket_sources(&cfg), vec!["/run/custom/api.sock"]);
    }
}

#[cfg(test)]
mod user_tests {
    use super::*;
    use crate::config::RuntimeUserConfig;
    use crate::hostexec::{HostOutput, MockExec};

    fn rootless_cfg() -> AppConfig {
        let mut cfg = AppConfig::default();
        cfg.runtime.engine = RuntimeEngine::Podman;
        cfg.runtime.mode = RuntimeMode::Rootless;
        cfg.runtime.user = Some("alice".into());
        cfg.runtime.socket = Some("/run/user/1000/podman/podman.sock".into());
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
        cfg
    }

    fn id_host() -> Arc<dyn HostExec> {
        let m = MockExec::new();
        m.on("id", |_, args| HostOutput {
            status: 0,
            stdout: match args.get(1).map(|s| s.as_str()) {
                Some("bob") => "1001\n".into(),
                _ => "1000\n".into(),
            },
            stderr: String::new(),
        });
        Arc::new(m)
    }

    #[test]
    fn service_runtime_user_allowlist() {
        let cfg = rootless_cfg();
        assert_eq!(
            service_runtime_user(&cfg, &ServiceMeta::default())
                .unwrap()
                .as_deref(),
            Some("alice")
        );
        let m = ServiceMeta {
            runtime_user: Some("bob".into()),
            ..Default::default()
        };
        assert_eq!(
            service_runtime_user(&cfg, &m).unwrap().as_deref(),
            Some("bob")
        );
        let m = ServiceMeta {
            runtime_user: Some("mallory".into()),
            ..Default::default()
        };
        assert!(service_runtime_user(&cfg, &m).is_err());
        // non-rootless modes ignore runtime_user entirely
        let mut d = AppConfig::default();
        d.runtime.mode = RuntimeMode::Rootful;
        assert_eq!(service_runtime_user(&d, &m).unwrap(), None);
    }

    #[test]
    fn meta_runtime_validation() {
        let cfg = rootless_cfg();
        let m = ServiceMeta {
            runtime_socket: Some("relative/path".into()),
            ..Default::default()
        };
        assert!(validate_service_meta_runtime(&cfg, &m).is_err());
        let m = ServiceMeta {
            runtime_socket: Some("/run/custom/podman.sock".into()),
            runtime_user: Some("mallory".into()),
            ..Default::default()
        };
        assert!(validate_service_meta_runtime(&cfg, &m).is_err());
        // custom socket names that policy can't recognize are rejected
        let m = ServiceMeta {
            runtime_socket: Some("/run/custom/x.sock".into()),
            ..Default::default()
        };
        assert!(validate_service_meta_runtime(&cfg, &m).is_err());
        let m = ServiceMeta {
            runtime_socket: Some("/run/custom/podman.sock".into()),
            ..Default::default()
        };
        assert!(validate_service_meta_runtime(&cfg, &m).is_ok());
        let m = ServiceMeta {
            runtime_user: Some("carol".into()),
            ..Default::default()
        };
        assert!(validate_service_meta_runtime(&cfg, &m).is_ok());
    }

    #[tokio::test]
    async fn user_socket_resolution_order() {
        let cfg = rootless_cfg();
        let host = id_host();
        // runtime.user → configured runtime.socket
        assert_eq!(
            user_socket(&cfg, &host, "alice", None).await.unwrap(),
            "/run/user/1000/podman/podman.sock"
        );
        // allowlisted user without socket → /run/user/<uid>/...
        assert_eq!(
            user_socket(&cfg, &host, "bob", None).await.unwrap(),
            "/run/user/1001/podman/podman.sock"
        );
        // explicit runtime.users socket wins over uid derivation
        assert_eq!(
            user_socket(&cfg, &host, "carol", None).await.unwrap(),
            "/run/custom/c.sock"
        );
        // meta.runtime_socket wins over everything (podman.sock basename
        // required so compose policy keeps denying it as a bind source)
        assert_eq!(
            user_socket(&cfg, &host, "bob", Some("/meta/podman.sock"))
                .await
                .unwrap(),
            "/meta/podman.sock"
        );
        assert!(user_socket(&cfg, &host, "bob", Some("rel.sock"))
            .await
            .is_err());
        assert!(user_socket(&cfg, &host, "bob", Some("/x/custom.sock"))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn service_compose_env_per_user() {
        let cfg = rootless_cfg();
        let host = id_host();
        let meta = ServiceMeta {
            runtime_user: Some("bob".into()),
            ..Default::default()
        };
        let env = service_compose_env(&cfg, &host, &meta).await.unwrap();
        assert_eq!(
            env.get("DOCKER_HOST").unwrap(),
            "unix:///run/user/1001/podman/podman.sock"
        );
        assert_eq!(
            env.get("CONTAINER_HOST").unwrap(),
            "unix:///run/user/1001/podman/podman.sock"
        );
        // default service → runtime.socket env (unchanged behavior)
        let env = service_compose_env(&cfg, &host, &ServiceMeta::default())
            .await
            .unwrap();
        assert_eq!(
            env.get("DOCKER_HOST").unwrap(),
            "unix:///run/user/1000/podman/podman.sock"
        );
        // docker engine → no DOCKER_HOST injection at all
        let mut d = AppConfig::default();
        d.runtime.mode = RuntimeMode::Rootful;
        let env = service_compose_env(&d, &host, &meta).await.unwrap();
        assert!(!env.contains_key("DOCKER_HOST"));
    }
}
