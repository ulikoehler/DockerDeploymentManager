use crate::config::{AppConfig, BackupConfig, ServiceBackupConfig, StdinDump};
use crate::hostexec::HostExec;
use crate::services::{valid_rel_path, Service};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const PASSWORD_FILE: &str = ".restic_password";
pub const INITED_FILE: &str = ".restic_inited";
pub const SCRIPT_FILE: &str = "backup.sh";

/// Repository URL for a service: base + name, or custom template.
pub fn repository_for(cfg: &BackupConfig, service: &str) -> String {
    if let Some(tpl) = &cfg.repository_template {
        tpl.replace("{base}", &cfg.repository_base)
            .replace("{service}", service)
    } else {
        format!("{}{}", cfg.repository_base, service)
    }
}

/// Timer/service unit names for a service backup.
pub fn unit_names(cfg: &BackupConfig, service: &str) -> (String, String) {
    (
        format!("{}-{}.service", cfg.unit_prefix, service),
        format!("{}-{}.timer", cfg.unit_prefix, service),
    )
}

// ---------------------------------------------------------------------------
// backup.sh rendering
// ---------------------------------------------------------------------------

fn shell_words(s: &str) -> String {
    if s.contains(char::is_whitespace) {
        s.to_string()
    } else {
        shell_quote(s)
    }
}

fn compose_command_for_script(cfg: &AppConfig, env: &HashMap<String, String>) -> String {
    // Keep the legacy host-side override authoritative for generated units
    // and backup scripts, matching resolve_compose_bin.
    if cfg.systemd.compose_binary != "auto" {
        return shell_words(cfg.systemd.compose_binary.trim());
    }
    if let Some(argv) = &cfg.runtime.compose_command {
        return crate::runtime::shell_command(argv, env);
    }
    "$COMPOSE_BIN".to_string()
}

fn compose_detection_script(cfg: &AppConfig) -> &'static str {
    match (cfg.runtime.engine, cfg.runtime.mode) {
        (crate::config::RuntimeEngine::Podman, crate::config::RuntimeMode::Rootful) => {
            "if command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then COMPOSE_BIN='podman compose'; elif command -v docker-compose >/dev/null 2>&1; then COMPOSE_BIN='docker-compose'; else COMPOSE_BIN='docker compose'; fi"
        }
        (crate::config::RuntimeEngine::Podman, crate::config::RuntimeMode::Rootless)
        | (crate::config::RuntimeEngine::Docker, _) => {
            "if command -v docker-compose >/dev/null 2>&1; then COMPOSE_BIN='docker-compose'; else COMPOSE_BIN='docker compose'; fi"
        }
    }
}

/// Render the per-service backup script (TechOverflow style, generalized).
/// All paths are HOST paths.
pub fn render_backup_script(
    cfg: &AppConfig,
    svc: &Service,
    bcfg: &ServiceBackupConfig,
) -> Result<String> {
    let repo = repository_for(&cfg.backup, &svc.name);
    let dir = svc.host_dir.to_string_lossy();
    let compose_file = svc
        .compose_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "docker-compose.yml".into());
    let restic = if cfg.backup.restic_binary == "auto" {
        "restic".to_string()
    } else {
        shell_quote(&cfg.backup.restic_binary)
    };
    // Compose provider: explicit runtime vector or legacy pinned command;
    // otherwise detect at script runtime so host package changes are picked up.

    // Rootless per-service runtime user: point compose env at that user's
    // socket. Users without an explicit socket get a runtime `$(id -u)`
    // lookup — the script runs on the host as root, so the uid resolves
    // there even though this renderer is synchronous.
    let mut env_map = cfg.compose_environment();
    let mut deferred_exports: Vec<String> = Vec::new();
    if let Some(user) = crate::runtime::service_runtime_user(cfg, &svc.meta)? {
        let is_default =
            cfg.runtime.user.as_deref() == Some(user.as_str()) && svc.meta.runtime_socket.is_none();
        if !is_default {
            env_map.remove("DOCKER_HOST");
            env_map.remove("CONTAINER_HOST");
            let static_sock = svc.meta.runtime_socket.clone().or_else(|| {
                cfg.runtime
                    .users
                    .iter()
                    .find(|e| e.user == user)
                    .and_then(|e| e.socket.clone())
            });
            match static_sock {
                Some(sock) => {
                    env_map.insert("DOCKER_HOST".into(), format!("unix://{sock}"));
                    env_map.insert("CONTAINER_HOST".into(), format!("unix://{sock}"));
                }
                None => {
                    let q = shell_quote(&user);
                    deferred_exports.push(format!(
                        "export DOCKER_HOST=\"unix:///run/user/$(id -u {q})/podman/podman.sock\"\n"
                    ));
                    deferred_exports.push(format!(
                        "export CONTAINER_HOST=\"unix:///run/user/$(id -u {q})/podman/podman.sock\"\n"
                    ));
                }
            }
        }
    }
    let compose_bin = compose_command_for_script(cfg, &env_map);

    let mut s = String::new();
    s.push_str("#!/bin/bash\n# generated by ddm — do not edit by hand\n");
    s.push_str("set -euo pipefail\n");
    s.push_str(&format!("export NAME={}\n", shell_quote(&svc.name)));
    s.push_str(&format!(
        "export RESTIC_REPOSITORY={}\n",
        shell_quote(&repo)
    ));
    s.push_str(&format!(
        "export RESTIC_PASSWORD_FILE={}\n",
        shell_quote(&format!("{dir}/{PASSWORD_FILE}"))
    ));
    for (k, v) in &cfg.backup.extra_env {
        if !valid_env_key(k) {
            anyhow::bail!("invalid backup extra_env key '{k}'");
        }
        s.push_str(&format!("export {k}={}\n", shell_quote(v)));
    }
    let mut compose_env = env_map.into_iter().collect::<Vec<_>>();
    compose_env.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in compose_env {
        if !valid_env_key(&k) {
            anyhow::bail!("invalid runtime.compose_env key '{k}'");
        }
        s.push_str(&format!("export {k}={}\n", shell_quote(&v)));
    }
    for line in deferred_exports {
        s.push_str(&line);
    }
    s.push_str(&format!("cd {}\n\n", shell_quote(&dir)));

    // fail closed: never render an unvalidated dump command into a
    // root-executed script, no matter which path stored the config.
    validate_dumps(&bcfg.stdin_dumps)?;
    if cfg.runtime.compose_command.is_none() && cfg.systemd.compose_binary == "auto" {
        s.push_str(compose_detection_script(cfg));
        s.push_str("\n\n");
    }

    s.push_str(&format!(
        "if [ ! -f \"{INITED_FILE}\" ]; then\n  {restic} init\n  touch {INITED_FILE}\nfi\n\n"
    ));

    // stdin dumps (pg_dump-style)
    for dump in &bcfg.stdin_dumps {
        let mut cmd_parts: Vec<String> = vec![
            format!("{compose_bin} -f {}", shell_quote(&compose_file)),
            "exec".into(),
            "-T".into(),
            dump.service.clone(),
        ];
        cmd_parts.extend(dump.command.iter().cloned());
        let cmdline = cmd_parts.join(" ");
        if let Some(envf) = &dump.env_file {
            s.push_str(&format!("set -a; source {}; set +a\n", shell_quote(envf)));
        }
        // ${VAR} stays literal and expands at runtime from the sourced env file
        s.push_str(&format!(
            "{cmdline} | {restic} --verbose backup --stdin --stdin-filename={}\n\n",
            shell_quote(&dump.filename.replace("{service}", &svc.name))
        ));
    }

    // file backup
    let mut paths: Vec<String> = bcfg.paths.clone();
    if paths.is_empty() {
        paths = vec![compose_file, SCRIPT_FILE.to_string()];
    }
    for p in &paths {
        if !valid_rel_path(p) {
            anyhow::bail!("invalid backup path '{p}'");
        }
    }
    let mut excl: Vec<String> = cfg.backup.excludes.clone();
    excl.extend(bcfg.excludes.clone());
    // never back up the password into the repo
    excl.push(PASSWORD_FILE.to_string());
    let mut cmd = format!("{restic} --verbose backup");
    for p in &paths {
        cmd.push_str(&format!(" {}", shell_quote(p)));
    }
    for e in &excl {
        cmd.push_str(&format!(" --exclude {}", shell_quote(e)));
    }
    s.push_str(&cmd);
    s.push('\n');

    if let Some(r) = &cfg.backup.retention {
        let mut f = format!("\n{restic} forget --prune");
        if let Some(k) = r.keep_last {
            f.push_str(&format!(" --keep-last {k}"));
        }
        if let Some(k) = r.keep_daily {
            f.push_str(&format!(" --keep-daily {k}"));
        }
        if let Some(k) = r.keep_weekly {
            f.push_str(&format!(" --keep-weekly {k}"));
        }
        if let Some(k) = r.keep_monthly {
            f.push_str(&format!(" --keep-monthly {k}"));
        }
        s.push_str(&f);
        s.push('\n');
    }
    Ok(s)
}

pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Environment-variable name check for `backup.extra_env` — keys are
/// rendered unquoted into a root-executed script.
pub fn valid_env_key(k: &str) -> bool {
    !k.is_empty()
        && k.chars()
            .enumerate()
            .all(|(i, c)| c == '_' || c.is_ascii_alphanumeric() && (i > 0 || !c.is_ascii_digit()))
}

// ---------------------------------------------------------------------------
// Timer units
// ---------------------------------------------------------------------------

pub fn render_backup_units(cfg: &AppConfig, svc: &Service) -> (String, String) {
    let (svc_unit, timer_unit) = unit_names(&cfg.backup, &svc.name);
    let script = svc.host_dir.join(SCRIPT_FILE);
    let dependency = cfg
        .runtime_systemd_dependency()
        .map(|d| format!("Requires={d}\nAfter={d}\n"))
        .unwrap_or_default();
    let service_unit = format!(
        "[Unit]\nDescription=Backup for {name} (ddm)\n{dependency}\n[Service]\nType=oneshot\nWorkingDirectory={dir}\nExecStart={script}\n",
        name = svc.name,
        dependency = dependency,
        dir = svc.host_dir.to_string_lossy(),
        script = script.to_string_lossy(),
    );
    let timer_unit_content = format!(
        "[Unit]\nDescription=Backup timer for {name} (ddm)\n\n[Timer]\nOnCalendar={cal}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
        name = svc.name,
        cal = cfg.backup.on_calendar,
    );
    let _ = svc_unit;
    let _ = timer_unit;
    (service_unit, timer_unit_content)
}

// ---------------------------------------------------------------------------
// Provision & check
// ---------------------------------------------------------------------------

/// What `ensure_password_file` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordSetup {
    /// `.restic_password` already present in the service dir.
    Existing,
    /// Restored from the sidecar after the service dir was recreated.
    Restored,
    /// Newly generated (and sidecar-written).
    Created,
}

/// Directory holding per-service restic password sidecars, inside the
/// config dir: `<config_dir>/backup-passwords/<service>`.
///
/// The primary password file lives in the service dir, which is deleted
/// with the service — but the restic repository (and its encrypted
/// snapshots) lives outside it. Without a sidecar, deleting and
/// recreating a service would silently orphan every existing backup:
/// provision would generate a fresh random password that cannot unlock
/// the old repo ("wrong password or no key found"). The sidecar survives
/// service deletion and works for any repository type (local path, s3,
/// rest, sftp), unlike storing it next to the repo.
pub fn password_sidecar_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("backup-passwords")
}

fn password_sidecar_path(config_dir: &Path, service: &str) -> PathBuf {
    password_sidecar_dir(config_dir).join(service)
}

/// Ensure `.restic_password` exists in the service dir (0600).
///
/// Order: existing file → sidecar restore → generate new. The sidecar is
/// written best-effort on creation; a failure there only means a future
/// recreate can't restore (same as before this feature), never breaks
/// provisioning itself.
pub fn ensure_password_file(svc: &Service, config_dir: &Path) -> Result<PasswordSetup> {
    use std::os::unix::fs::PermissionsExt;
    let p = svc.dir.join(PASSWORD_FILE);
    if p.exists() {
        return Ok(PasswordSetup::Existing);
    }
    let sidecar = password_sidecar_path(config_dir, &svc.name);
    if let Ok(pw) = std::fs::read_to_string(&sidecar) {
        // write back byte-identical — restic may treat the file content
        // literally, so don't normalize whitespace
        if !pw.trim().is_empty() {
            std::fs::write(&p, &pw)?;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
            return Ok(PasswordSetup::Restored);
        }
    }
    let pw = crate::users::generate_password();
    std::fs::write(&p, &pw)?;
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
    // best-effort sidecar — ignore errors (read-only config dir etc.)
    let _ = std::fs::create_dir_all(password_sidecar_dir(config_dir));
    let _ = std::fs::write(&sidecar, &pw);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600));
    }
    Ok(PasswordSetup::Created)
}

/// Write script + units + init repo + enable timer. Idempotent.
/// `config_dir` is the directory containing the loaded config file —
/// used for the restic password sidecar so a recreated service can
/// unlock its pre-existing repository.
pub async fn provision(
    cfg: &AppConfig,
    host: &Arc<dyn HostExec>,
    svc: &Service,
    host_bin: &str,
    config_dir: &Path,
) -> Result<Vec<String>> {
    let mut done = vec![];
    let bcfg = svc.meta.backup.clone().unwrap_or_default();

    match ensure_password_file(svc, config_dir)? {
        PasswordSetup::Existing => {}
        PasswordSetup::Restored => done.push("restored .restic_password from sidecar".into()),
        PasswordSetup::Created => done.push("created .restic_password".into()),
    }
    let script = render_backup_script(cfg, svc, &bcfg)?;
    crate::services::write_service_file(&svc.dir, SCRIPT_FILE, &script, 0o755)?;
    done.push("wrote backup.sh".into());

    if bcfg.schedule_enabled {
        let (su, tu) = render_backup_units(cfg, svc);
        let (sname, tname) = unit_names(&cfg.backup, &svc.name);
        let sdir = Path::new(&cfg.paths.host_systemd_dir);
        std::fs::write(sdir.join(&sname), su)?;
        std::fs::write(sdir.join(&tname), tu)?;
        done.push(format!("wrote {sname} + {tname}"));
        host.run("systemctl", &["daemon-reload".into()]).await?;
        let en = host
            .run("systemctl", &["enable".into(), "--now".into(), tname])
            .await?;
        done.push(format!("enable --now timer: status {}", en.status));
    }

    // restic init on the host (idempotent; .restic_inited marker on host dir).
    // The marker lives in the service dir, so a recreated service loses it
    // while the repo survives — `restic init` then fails with "config file
    // already exists". Treat that as success by verifying repo access with
    // `restic cat config` (which also proves the password unlocks the repo).
    let inited_marker = svc.dir.join(INITED_FILE);
    if !inited_marker.exists() {
        let repo = repository_for(&cfg.backup, &svc.name);
        let script = format!(
            "cd {dir} && export RESTIC_REPOSITORY={repo} RESTIC_PASSWORD_FILE={pw} && \
             ({bin} init || {bin} cat config >/dev/null) && touch {marker}",
            dir = shell_quote(&svc.host_dir.to_string_lossy()),
            repo = shell_quote(&repo),
            pw = shell_quote(&svc.host_dir.join(PASSWORD_FILE).to_string_lossy()),
            bin = shell_quote(host_bin),
            marker = INITED_FILE,
        );
        let out = host.run("bash", &["-c".into(), script]).await?;
        done.push(format!("restic init exit {}", out.status));
    }
    Ok(done)
}

// ---------------------------------------------------------------------------
// Check report
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupIssue {
    pub code: String,
    pub message: String,
    pub fixable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupCheckReport {
    pub service: String,
    pub enabled: bool,
    pub password_file: bool,
    pub script: bool,
    pub repo_inited: bool,
    pub timer_exists: bool,
    pub timer_enabled: Option<String>,
    pub timer_active: Option<String>,
    pub last_run: Option<String>,
    pub repository: String,
    pub issues: Vec<BackupIssue>,
}

fn bissue(code: &str, msg: impl Into<String>) -> BackupIssue {
    BackupIssue {
        code: code.to_string(),
        message: msg.into(),
        fixable: true,
    }
}

pub async fn check(cfg: &AppConfig, host: &Arc<dyn HostExec>, svc: &Service) -> BackupCheckReport {
    let bcfg = svc.meta.backup.clone().unwrap_or_default();
    let mut issues = vec![];

    let password_file = svc.dir.join(PASSWORD_FILE).is_file();
    if !password_file {
        issues.push(bissue("password_missing", ".restic_password missing"));
    }
    let script = svc.dir.join(SCRIPT_FILE).is_file();
    if !script {
        issues.push(bissue("script_missing", "backup.sh missing"));
    }
    let repo_inited = svc.dir.join(INITED_FILE).is_file();
    if !repo_inited {
        issues.push(bissue("repo_not_inited", "restic repo not initialized"));
    }

    // restic present on host?
    match host.which("restic").await {
        Ok(None) => issues.push(BackupIssue {
            code: "restic_missing".into(),
            message: "restic binary not found on host".into(),
            fixable: false,
        }),
        Err(e) => issues.push(BackupIssue {
            code: "check_error".into(),
            message: format!("host exec failed: {e:#}"),
            fixable: false,
        }),
        _ => {}
    }

    let (sname, tname) = unit_names(&cfg.backup, &svc.name);
    let sdir = Path::new(&cfg.paths.host_systemd_dir);
    let timer_exists = sdir.join(&tname).is_file();
    if bcfg.schedule_enabled && !timer_exists {
        issues.push(bissue("timer_missing", "backup timer unit missing"));
    }
    let (t_enabled, t_active) = if timer_exists {
        crate::systemd::unit_state(host, &tname).await
    } else {
        (None, None)
    };
    if timer_exists {
        if !matches!(
            t_enabled.as_deref(),
            Some("enabled") | Some("enabled-runtime")
        ) {
            issues.push(bissue("timer_disabled", "timer not enabled"));
        }
        if !matches!(t_active.as_deref(), Some("active")) {
            issues.push(bissue("timer_inactive", "timer not active"));
        }
    }
    let _ = sname;

    // last_run: newest file mtime of .restic_* markers? read from
    // journalctl is heavy — use host `systemctl show -p ExecMainStatus`.
    let last_run = if timer_exists {
        host.run(
            "systemctl",
            &[
                "show".into(),
                sname.clone(),
                "-p".into(),
                "ExecMainStartTimestamp".into(),
            ],
        )
        .await
        .ok()
        .map(|o| {
            o.stdout
                .trim()
                .trim_start_matches("ExecMainStartTimestamp=")
                .to_string()
        })
        .filter(|s| !s.is_empty() && s != "n/a")
    } else {
        None
    };
    if last_run.is_none() && repo_inited {
        issues.push(bissue("never_run", "no backup run recorded"));
    }

    BackupCheckReport {
        service: svc.name.clone(),
        enabled: bcfg.enabled,
        password_file,
        script,
        repo_inited,
        timer_exists,
        timer_enabled: t_enabled,
        timer_active: t_active,
        last_run,
        repository: repository_for(&cfg.backup, &svc.name),
        issues,
    }
}

// ---------------------------------------------------------------------------
// restic query helpers
// ---------------------------------------------------------------------------

fn restic_env_script_prefix(cfg: &AppConfig, svc: &Service) -> String {
    let repo = repository_for(&cfg.backup, &svc.name);
    let mut s = format!(
        "cd {dir} && export RESTIC_REPOSITORY={repo} RESTIC_PASSWORD_FILE={pw}",
        dir = shell_quote(&svc.host_dir.to_string_lossy()),
        repo = shell_quote(&repo),
        pw = shell_quote(&svc.host_dir.join(PASSWORD_FILE).to_string_lossy()),
    );
    for (k, v) in &cfg.backup.extra_env {
        s.push_str(&format!(" {k}={}", shell_quote(v)));
    }
    s
}

/// `restic snapshots --json` for a service.
pub async fn snapshots(
    cfg: &AppConfig,
    host: &Arc<dyn HostExec>,
    svc: &Service,
    restic_bin: &str,
) -> Result<serde_json::Value> {
    let script = format!(
        "{} && {} snapshots --json",
        restic_env_script_prefix(cfg, svc),
        shell_quote(restic_bin)
    );
    let out = host.run("bash", &["-c".into(), script]).await?;
    if !out.success() {
        anyhow::bail!("restic snapshots failed: {}", out.stderr.trim());
    }
    Ok(serde_json::from_str(&out.stdout).unwrap_or(serde_json::json!([])))
}

/// Build the host script for forget --prune.
pub fn forget_script(cfg: &AppConfig, svc: &Service, restic_bin: &str) -> String {
    let mut extra = String::new();
    if let Some(r) = &cfg.backup.retention {
        if let Some(k) = r.keep_last {
            extra.push_str(&format!(" --keep-last {k}"));
        }
        if let Some(k) = r.keep_daily {
            extra.push_str(&format!(" --keep-daily {k}"));
        }
        if let Some(k) = r.keep_weekly {
            extra.push_str(&format!(" --keep-weekly {k}"));
        }
        if let Some(k) = r.keep_monthly {
            extra.push_str(&format!(" --keep-monthly {k}"));
        }
    }
    format!(
        "{} && {} forget --prune{}",
        restic_env_script_prefix(cfg, svc),
        shell_quote(restic_bin),
        extra
    )
}

/// Snapshot id validity — shared by every restic invocation that takes
/// one on the command line. `latest` is restic's special selector.
pub fn valid_snapshot(snapshot: &str) -> Result<()> {
    if snapshot == "latest" {
        return Ok(());
    }
    if snapshot.is_empty()
        || snapshot
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    {
        anyhow::bail!("invalid snapshot id");
    }
    Ok(())
}

/// A path inside the snapshot (`ls` dir arg, `--include` pattern): no
/// traversal, no flag-like leading dash, nothing the shell could expand
/// into a second token.
fn valid_snap_path(p: &str, what: &str) -> Result<()> {
    if p.is_empty()
        || p.contains("..")
        || p.starts_with('-')
        || p.contains('\\')
        || p.contains('\0')
    {
        anyhow::bail!("invalid snapshot {what} '{p}'");
    }
    Ok(())
}

/// `restic ls <snapshot> [path]` — list files inside a snapshot, JSON out.
pub fn ls_script(
    cfg: &AppConfig,
    svc: &Service,
    restic_bin: &str,
    snapshot: &str,
    path: Option<&str>,
) -> Result<String> {
    valid_snapshot(snapshot)?;
    let mut s = format!(
        "{} && {} ls --json {}",
        restic_env_script_prefix(cfg, svc),
        shell_quote(restic_bin),
        shell_quote(snapshot),
    );
    if let Some(p) = path.filter(|p| !p.is_empty()) {
        valid_snap_path(p, "path")?;
        s.push_str(&format!(" {}", shell_quote(p)));
    }
    Ok(s)
}

/// Build the host script for `restic restore`. `includes` selects paths
/// inside the snapshot (restic `--include` patterns); empty = full restore.
pub fn restore_script(
    cfg: &AppConfig,
    svc: &Service,
    restic_bin: &str,
    snapshot: &str,
    target_dir: &str,
    includes: &[String],
) -> Result<String> {
    valid_snapshot(snapshot)?;
    let rel_ok = valid_rel_path(target_dir);
    let abs_ok = PathBuf::from(target_dir).is_absolute() && !target_dir.contains("..");
    if !rel_ok && !abs_ok {
        anyhow::bail!("target_dir must be a relative or absolute path without '..'");
    }
    let mut s = format!(
        "{} && {} restore {} --target {}",
        restic_env_script_prefix(cfg, svc),
        shell_quote(restic_bin),
        shell_quote(snapshot),
        shell_quote(target_dir)
    );
    for i in includes {
        valid_snap_path(i, "include")?;
        s.push_str(&format!(" --include {}", shell_quote(i)));
    }
    Ok(s)
}

/// Script to run the backup now.
pub fn run_script(svc: &Service) -> String {
    shell_quote(&svc.host_dir.join(SCRIPT_FILE).to_string_lossy()).to_string()
}

/// Expand `${VAR}` in a dump command from an env file's contents.
/// (Used for validation of meta.yaml at save time.)
#[allow(dead_code)]
pub fn expand_env_vars(cmd: &[String], env: &HashMap<String, String>) -> Vec<String> {
    cmd.iter()
        .map(|a| {
            let mut s = a.clone();
            for (k, v) in env {
                s = s.replace(&format!("${{{k}}}"), v);
            }
            s
        })
        .collect()
}

/// Structural validation of `stdin_dumps`. The dump service name and
/// command argv are rendered *unquoted* into a root-run shell script
/// (`render_backup_script`), so every interpolated value must be free of
/// shell metacharacters. `${VAR}` references are intentional — they expand
/// at runtime from the sourced env file — and are allowed in that exact
/// form only.
pub fn validate_dumps(dumps: &[StdinDump]) -> Result<()> {
    for d in dumps {
        if d.filename.is_empty() || d.filename.contains('/') || d.filename.contains("..") {
            anyhow::bail!("invalid stdin_dump filename '{}'", d.filename);
        }
        check_dump_piece(&d.service, "service")?;
        if d.command.is_empty() {
            anyhow::bail!("stdin_dump '{}' has empty command", d.filename);
        }
        for arg in &d.command {
            check_dump_piece(arg, "command")?;
        }
        if let Some(envf) = &d.env_file {
            if !crate::services::valid_rel_path(envf) {
                anyhow::bail!("invalid stdin_dump env_file '{envf}'");
            }
        }
    }
    Ok(())
}

/// One argv piece rendered into the backup script: alnum + common flag/path
/// punctuation, plus `${VAR}` placeholders (validated as a whole so `$()`,
/// backticks and other expansions can't slip in).
fn check_dump_piece(s: &str, what: &str) -> Result<()> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(
            r"^[A-Za-z0-9_./:@%+=,-]*(\$\{[A-Za-z_][A-Za-z0-9_]*\}[A-Za-z0-9_./:@%+=,-]*)*$",
        )
        .unwrap()
    });
    if s.is_empty() || !re.is_match(s) {
        anyhow::bail!("invalid stdin_dump {what} value '{s}'");
    }
    Ok(())
}

/// Check dump service names against the compose file's service names.
/// Called agent-side where the compose file is available.
pub fn validate_dump_services(dumps: &[StdinDump], compose_yaml: &str) -> Result<()> {
    let doc: serde_yaml::Value = serde_yaml::from_str(compose_yaml)?;
    let services: Vec<String> = doc
        .get("services")
        .and_then(|s| s.as_mapping())
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    for d in dumps {
        if !services.iter().any(|s| s == &d.service) {
            anyhow::bail!("stdin_dump service '{}' not in compose services", d.service);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RetentionPolicy;

    fn cfg() -> AppConfig {
        let mut c = AppConfig::default();
        c.paths.services_root = "/tmp/svc".into();
        c.paths.host_services_root = Some("/opt/services".into());
        c.backup.enabled = true;
        c.backup.repository_base = "rest:http://restic:pw@10.0.0.1:8000/".into();
        c.backup.retention = Some(RetentionPolicy {
            keep_last: Some(7),
            keep_daily: Some(7),
            keep_weekly: Some(4),
            keep_monthly: None,
        });
        c.systemd.compose_binary = "/usr/bin/docker-compose".into();
        c
    }

    fn svc(dir: &Path) -> Service {
        let compose = dir.join("docker-compose.yml");
        std::fs::write(&compose, "services:\n  db:\n    image: postgres\n").unwrap();
        Service {
            name: "pg-app".into(),
            dir: dir.to_path_buf(),
            host_dir: PathBuf::from("/opt/services/pg-app"),
            compose_path: compose,
            meta: Default::default(),
        }
    }

    #[test]
    fn repo_template() {
        let c = cfg();
        assert_eq!(
            repository_for(&c.backup, "web-1"),
            "rest:http://restic:pw@10.0.0.1:8000/web-1"
        );
        let mut c2 = c.clone();
        c2.backup.repository_template = Some("s3:bucket/{service}".into());
        assert_eq!(repository_for(&c2.backup, "x"), "s3:bucket/x");
    }

    #[test]
    fn render_script() {
        let tmp = tempfile::tempdir().unwrap();
        let s = svc(tmp.path());
        let mut bcfg = ServiceBackupConfig {
            paths: vec!["docker-compose.yml".into(), "data".into()],
            ..Default::default()
        };
        bcfg.stdin_dumps.push(StdinDump {
            filename: "pg-app.sql".into(),
            service: "db".into(),
            command: vec!["pg_dump".into(), "-U".into(), "${POSTGRES_USER}".into()],
            env_file: Some(".env".into()),
        });
        let script = render_backup_script(&cfg(), &s, &bcfg).unwrap();
        assert!(script.contains("RESTIC_REPOSITORY='rest:http://restic:pw@10.0.0.1:8000/pg-app'"));
        assert!(script.contains("cd '/opt/services/pg-app'"));
        assert!(script.contains("restic init") || script.contains("init"));
        assert!(script.contains("--stdin-filename='pg-app.sql'"));
        assert!(script.contains("--exclude '.restic_password'"));
        assert!(script.contains("--keep-last 7"));
    }

    #[test]
    fn timer_units() {
        let tmp = tempfile::tempdir().unwrap();
        let s = svc(tmp.path());
        let c = cfg();
        let (su, tu) = render_backup_units(&c, &s);
        assert!(su.contains("ExecStart=/opt/services/pg-app/backup.sh"));
        assert!(su.contains("Type=oneshot"));
        assert!(tu.contains("OnCalendar=daily"));
        assert!(tu.contains("WantedBy=timers.target"));
    }

    #[test]
    fn valid_dump_names() {
        let dumps = vec![StdinDump {
            filename: "a.sql".into(),
            service: "db".into(),
            command: vec!["pg_dump".into()],
            env_file: None,
        }];
        assert!(validate_dumps(&dumps).is_ok());
        let compose = "services:\n  db:\n    image: postgres\n";
        assert!(validate_dump_services(&dumps, compose).is_ok());
        // service must exist in the compose file
        assert!(validate_dump_services(&dumps, "services:\n  other:\n    image: x\n").is_err());
        let bad = vec![StdinDump {
            filename: "../x".into(),
            service: "db".into(),
            command: vec!["x".into()],
            env_file: None,
        }];
        assert!(validate_dumps(&bad).is_err());
        // shell metacharacters in the service name or argv are rejected
        let inject = vec![StdinDump {
            filename: "a.sql".into(),
            service: "db; touch /tmp/pwned".into(),
            command: vec!["pg_dump".into()],
            env_file: None,
        }];
        assert!(validate_dumps(&inject).is_err());
        let inject_cmd = vec![StdinDump {
            filename: "a.sql".into(),
            service: "db".into(),
            command: vec!["$(id)".into()],
            env_file: None,
        }];
        assert!(validate_dumps(&inject_cmd).is_err());
        let backtick = vec![StdinDump {
            filename: "a.sql".into(),
            service: "db".into(),
            command: vec!["pg_dump `id`".into()],
            env_file: None,
        }];
        assert!(validate_dumps(&backtick).is_err());
        // intended ${VAR} expansion still allowed
        let envvar = vec![StdinDump {
            filename: "a.sql".into(),
            service: "db".into(),
            command: vec!["pg_dump".into(), "-U".into(), "${PGUSER}".into()],
            env_file: Some(".env".into()),
        }];
        assert!(validate_dumps(&envvar).is_ok());
        // env_file must be a relative in-service path
        let badenv = vec![StdinDump {
            filename: "a.sql".into(),
            service: "db".into(),
            command: vec!["pg_dump".into()],
            env_file: Some("../../etc/shadow".into()),
        }];
        assert!(validate_dumps(&badenv).is_err());
    }

    #[test]
    fn restore_target_validation() {
        let tmp = tempfile::tempdir().unwrap();
        let s = svc(tmp.path());
        let c = cfg();
        assert!(restore_script(&c, &s, "restic", "latest", "/tmp/restore-1", &[]).is_ok());
        assert!(restore_script(&c, &s, "restic", "abc;rm", "/tmp/x", &[]).is_err());
        assert!(restore_script(&c, &s, "restic", "latest", "rel/path", &[]).is_ok());
        assert!(restore_script(&c, &s, "restic", "latest", "/tmp/../x", &[]).is_err());
        // selective restore: include patterns are validated and quoted
        let inc = vec!["data".to_string(), "docker-compose.yml".to_string()];
        let out = restore_script(&c, &s, "restic", "latest", "/tmp/r", &inc).unwrap();
        assert!(out.contains("--include 'data'") && out.contains("--include 'docker-compose.yml'"));
        let bad = vec!["../escape".to_string()];
        assert!(restore_script(&c, &s, "restic", "latest", "/tmp/r", &bad).is_err());
        let bad = vec!["-rf".to_string()];
        assert!(restore_script(&c, &s, "restic", "latest", "/tmp/r", &bad).is_err());
        // restic ls: snapshot listing
        assert!(ls_script(&c, &s, "restic", "latest", None).is_ok());
        assert!(ls_script(&c, &s, "restic", "latest", Some("data/x")).is_ok());
        assert!(ls_script(&c, &s, "restic", "latest", Some("../x")).is_err());
        assert!(ls_script(&c, &s, "restic", "abc;rm", None).is_err());
    }

    #[test]
    fn password_sidecar_survives_service_recreate() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_dir = tmp.path().join("etc-ddm");
        let svc_dir = tmp.path().join("services").join("pg-app");
        std::fs::create_dir_all(&svc_dir).unwrap();
        let s = Service {
            name: "pg-app".into(),
            dir: svc_dir.clone(),
            host_dir: svc_dir.clone(),
            compose_path: svc_dir.join("docker-compose.yml"),
            meta: Default::default(),
        };

        // first provision: generates a password + sidecar
        assert_eq!(
            ensure_password_file(&s, &cfg_dir).unwrap(),
            PasswordSetup::Created
        );
        let pw1 = std::fs::read_to_string(svc_dir.join(PASSWORD_FILE)).unwrap();
        let sidecar = password_sidecar_path(&cfg_dir, "pg-app");
        assert_eq!(std::fs::read_to_string(&sidecar).unwrap(), pw1);

        // idempotent: existing file wins
        assert_eq!(
            ensure_password_file(&s, &cfg_dir).unwrap(),
            PasswordSetup::Existing
        );

        // simulate service delete + recreate: service dir gone, sidecar stays
        std::fs::remove_dir_all(&svc_dir).unwrap();
        std::fs::create_dir_all(&svc_dir).unwrap();
        assert_eq!(
            ensure_password_file(&s, &cfg_dir).unwrap(),
            PasswordSetup::Restored
        );
        assert_eq!(
            std::fs::read_to_string(svc_dir.join(PASSWORD_FILE)).unwrap(),
            pw1,
            "recreated service must recover the SAME password or the old repo is unreachable"
        );
    }

    #[test]
    fn renders_podman_backup_script_and_units() {
        let tmp = tempfile::tempdir().unwrap();
        let s = svc(tmp.path());
        let mut c = cfg();
        c.systemd.compose_binary = "auto".into();
        c.runtime.engine = crate::config::RuntimeEngine::Podman;
        c.runtime.mode = crate::config::RuntimeMode::Rootless;
        c.runtime.user = Some("podmanuser".into());
        c.runtime.socket = Some("/run/user/1000/podman/podman.sock".into());
        c.runtime.compose_command = Some(vec!["docker-compose".into()]);
        let mut bcfg = ServiceBackupConfig::default();
        bcfg.stdin_dumps.push(StdinDump {
            filename: "db.sql".into(),
            service: "db".into(),
            command: vec!["pg_dump".into()],
            env_file: None,
        });
        let script = render_backup_script(&c, &s, &bcfg).unwrap();
        assert!(
            script.contains("export DOCKER_HOST='unix:///run/user/1000/podman/podman.sock'"),
            "{script}"
        );
        assert!(
            script.contains("'docker-compose' -f 'docker-compose.yml' exec -T db pg_dump"),
            "{script}"
        );
        assert!(!script.contains("COMPOSE_BIN='podman compose'"), "{script}");

        let (unit, _) = render_backup_units(&c, &s);
        assert!(!unit.contains("Requires=docker.service"), "{unit}");
        assert!(!unit.contains("After=docker.service"), "{unit}");
    }

    #[test]
    fn backup_script_routes_per_service_runtime_user() {
        let tmp = tempfile::tempdir().unwrap();
        let mut s = svc(tmp.path());
        s.meta.runtime_user = Some("bob".into());
        let mut c = cfg();
        c.runtime.engine = crate::config::RuntimeEngine::Podman;
        c.runtime.mode = crate::config::RuntimeMode::Rootless;
        c.runtime.user = Some("alice".into());
        c.runtime.socket = Some("/run/user/1000/podman/podman.sock".into());
        c.runtime.users = vec![crate::config::RuntimeUserConfig {
            user: "bob".into(),
            socket: None,
        }];
        let script = render_backup_script(&c, &s, &ServiceBackupConfig::default()).unwrap();
        // uid is resolved on the host at script runtime — no static path baked in
        assert!(
            script.contains(
                "export DOCKER_HOST=\"unix:///run/user/$(id -u 'bob')/podman/podman.sock\""
            ),
            "{script}"
        );
        assert!(
            script.contains(
                "export CONTAINER_HOST=\"unix:///run/user/$(id -u 'bob')/podman/podman.sock\""
            ),
            "{script}"
        );
        // disallowed user fails closed at render time
        s.meta.runtime_user = Some("mallory".into());
        assert!(render_backup_script(&c, &s, &ServiceBackupConfig::default()).is_err());
    }
}
