use anyhow::{Context, Result};
use async_trait::async_trait;
use bollard::container::{ListContainersOptions, LogsOptions};
use bollard::Docker;
use futures::StreamExt;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

/// A docker container belonging to a compose project.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ContainerInfo {
    pub id: String,
    pub name: String,
    pub service: String,        // compose service name (label)
    pub state: String,          // created|running|paused|restarting|exited|...
    pub status: String,         // human status incl. health
    pub health: Option<String>, // healthy|unhealthy|starting|none
}

/// Line from a container log stream.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LogLine {
    pub text: String,
    pub stream: String, // stdout|stderr
}

pub type LogStream = Pin<Box<dyn futures::Stream<Item = Result<LogLine>> + Send>>;

/// Docker operations required by DDM. Abstracted so tests can mock.
#[async_trait]
pub trait DockerApi: Send + Sync {
    /// List containers of a compose project (label filter).
    async fn project_containers(&self, project: &str) -> Result<Vec<ContainerInfo>>;

    /// Names of volumes carrying the compose-project label.
    async fn project_volumes(&self, project: &str) -> Result<Vec<String>>;

    /// Health status string of a container ("healthy"/"unhealthy"/...).
    async fn container_health(&self, id: &str) -> Result<Option<String>>;

    /// Tail + optionally follow container logs.
    async fn logs(
        &self,
        id: &str,
        tail: usize,
        since: Option<i64>,
        follow: bool,
    ) -> Result<LogStream>;

    /// `docker exec` a command (argv, no shell), streaming output.
    /// Returns the output stream plus the exec id needed for
    /// [`DockerApi::exec_exit_code`].
    async fn exec_stream(&self, id: &str, cmd: &[String]) -> Result<(LogStream, String)>;

    /// Exit code of a finished exec instance started by `exec_stream`.
    async fn exec_exit_code(&self, exec_id: &str) -> Result<i64>;

    /// Compose project owning the container (`com.docker.compose.project`
    /// label), used to map a container id back to a managed service.
    async fn container_project(&self, id: &str) -> Result<Option<String>>;

    /// Tar archive of a path inside a container (docker archive API —
    /// works on running and stopped containers). Uncompressed tar in
    /// practice; callers sniff the compression magic.
    async fn container_archive(&self, id: &str, path: &str) -> Result<ArchiveStream>;

    /// Extract a tar stream into `path` inside a container (docker PUT
    /// archive — the daemon sanitizes entry paths itself).
    async fn container_extract(&self, id: &str, path: &str, tar: ArchiveStream) -> Result<()>;

    /// Mountpoint + compose project label of a named volume. `None` when
    /// the volume does not exist.
    async fn volume_info(&self, name: &str) -> Result<Option<VolumeInfo>>;
}

/// Byte stream of a container archive (tar, possibly compressed).
pub type ArchiveStream = Pin<Box<dyn futures::Stream<Item = Result<bytes::Bytes>> + Send>>;

/// What the agent needs to authorize and locate a named volume.
#[derive(Debug, Clone)]
pub struct VolumeInfo {
    /// Host path of the volume's `_data` dir.
    pub mountpoint: String,
    /// `com.docker.compose.project` label, if the volume belongs to a
    /// compose project.
    pub project: Option<String>,
}

// ---------------------------------------------------------------------------
// Bollard implementation
// ---------------------------------------------------------------------------

pub struct BollardDocker {
    docker: Docker,
}

impl BollardDocker {
    pub fn from_socket(socket_path: &str) -> Result<Self> {
        let docker = if socket_path.starts_with('/') {
            Docker::connect_with_unix(socket_path, 120, bollard::API_DEFAULT_VERSION)
                .context("connecting to docker socket")?
        } else {
            Docker::connect_with_defaults().context("connecting to docker")?
        };
        Ok(Self { docker })
    }

    /// Ping the socket and inspect `/version`. This is intentionally
    /// best-effort metadata: endpoint-specific compatibility is verified by
    /// the operations themselves.
    pub async fn probe(&self) -> Result<RuntimeProbe> {
        self.docker.ping().await?;
        let v = self.docker.version().await?;
        let components = v.components.as_deref().unwrap_or(&[]);
        let engine = if components
            .iter()
            .any(|c| c.name.to_ascii_lowercase().contains("podman"))
        {
            "podman".to_string()
        } else if components.iter().any(|c| {
            let name = c.name.to_ascii_lowercase();
            name == "engine" || name.contains("docker")
        }) {
            "docker".to_string()
        } else {
            "unknown".to_string()
        };
        Ok(RuntimeProbe {
            engine,
            version: v.version,
            api_version: v.api_version,
            min_api_version: v.min_api_version,
        })
    }
}

/// Result of probing a container runtime socket. Podman implements the
/// Docker-compatible endpoint, so the same client can serve both engines;
/// probing lets startup report which backend is actually present.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RuntimeProbe {
    /// Best-effort engine label: "podman", "docker", or "unknown".
    pub engine: String,
    pub version: Option<String>,
    pub api_version: Option<String>,
    pub min_api_version: Option<String>,
}

fn map_container(c: bollard::models::ContainerSummary) -> ContainerInfo {
    let labels = c.labels.unwrap_or_default();
    let service = labels
        .get("com.docker.compose.service")
        .cloned()
        .unwrap_or_default();
    let name = c
        .names
        .unwrap_or_default()
        .first()
        .cloned()
        .unwrap_or_default()
        .trim_start_matches('/')
        .to_string();
    let status = c.status.unwrap_or_default();
    let health = if status.contains("(healthy)") {
        Some("healthy".to_string())
    } else if status.contains("(unhealthy)") {
        Some("unhealthy".to_string())
    } else if status.contains("health: starting") {
        Some("starting".to_string())
    } else {
        None
    };
    ContainerInfo {
        id: c.id.unwrap_or_default(),
        name,
        service,
        state: c.state.unwrap_or_default(),
        status,
        health,
    }
}

#[async_trait]
impl DockerApi for BollardDocker {
    async fn project_containers(&self, project: &str) -> Result<Vec<ContainerInfo>> {
        let mut filters = HashMap::new();
        filters.insert(
            "label".to_string(),
            vec![format!("com.docker.compose.project={project}")],
        );
        let opts = ListContainersOptions {
            all: true,
            filters,
            ..Default::default()
        };
        let list = self.docker.list_containers(Some(opts)).await?;
        Ok(list.into_iter().map(map_container).collect())
    }

    async fn project_volumes(&self, project: &str) -> Result<Vec<String>> {
        use bollard::volume::ListVolumesOptions;
        let mut filters = HashMap::new();
        filters.insert(
            "label".to_string(),
            vec![format!("com.docker.compose.project={project}")],
        );
        let opts = ListVolumesOptions { filters };
        let resp = self.docker.list_volumes(Some(opts)).await?;
        Ok(resp
            .volumes
            .unwrap_or_default()
            .into_iter()
            .map(|v| v.name)
            .collect())
    }

    async fn container_health(&self, id: &str) -> Result<Option<String>> {
        let info = self.docker.inspect_container(id, None).await?;
        Ok(info
            .state
            .and_then(|s| s.health)
            .and_then(|h| h.status)
            .map(|s| s.to_string()))
    }

    async fn logs(
        &self,
        id: &str,
        tail: usize,
        since: Option<i64>,
        follow: bool,
    ) -> Result<LogStream> {
        let opts = LogsOptions::<String> {
            follow,
            stdout: true,
            stderr: true,
            tail: tail.to_string(),
            since: since.unwrap_or(0),
            timestamps: false,
            ..Default::default()
        };
        let stream = self
            .docker
            .logs(id, Some(opts))
            .filter_map(|item| async move {
                match item {
                    Ok(bollard::container::LogOutput::StdOut { message }) => Some(Ok(LogLine {
                        text: String::from_utf8_lossy(&message).to_string(),
                        stream: "stdout".to_string(),
                    })),
                    Ok(bollard::container::LogOutput::StdErr { message }) => Some(Ok(LogLine {
                        text: String::from_utf8_lossy(&message).to_string(),
                        stream: "stderr".to_string(),
                    })),
                    Ok(_) => None,
                    Err(e) => Some(Err(anyhow::anyhow!("log stream error: {e}"))),
                }
            });
        Ok(Box::pin(stream))
    }

    async fn exec_stream(&self, id: &str, cmd: &[String]) -> Result<(LogStream, String)> {
        use bollard::exec::{CreateExecOptions, StartExecResults};
        let exec = self
            .docker
            .create_exec(
                id,
                CreateExecOptions {
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    cmd: Some(cmd.to_vec()),
                    ..Default::default()
                },
            )
            .await?;
        let started = self.docker.start_exec(&exec.id, None).await?;
        let out = match started {
            StartExecResults::Attached { output, .. } => output,
            StartExecResults::Detached => return Ok((Box::pin(futures::stream::empty()), exec.id)),
        };
        let stream = out.filter_map(|item| async move {
            use bollard::container::LogOutput;
            match item {
                Ok(LogOutput::StdOut { message }) => Some(Ok(LogLine {
                    text: String::from_utf8_lossy(&message).to_string(),
                    stream: "stdout".to_string(),
                })),
                Ok(LogOutput::StdErr { message }) => Some(Ok(LogLine {
                    text: String::from_utf8_lossy(&message).to_string(),
                    stream: "stderr".to_string(),
                })),
                Ok(_) => None,
                Err(e) => Some(Err(anyhow::anyhow!("exec stream error: {e}"))),
            }
        });
        Ok((Box::pin(stream), exec.id))
    }

    async fn exec_exit_code(&self, exec_id: &str) -> Result<i64> {
        // The exit code may not be recorded the instant the attach stream
        // closes — poll briefly before giving up rather than reporting a
        // spurious failure for a fast command.
        for _ in 0..10 {
            let info = self.docker.inspect_exec(exec_id).await?;
            if let Some(code) = info.exit_code {
                return Ok(code);
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        Ok(-1)
    }

    async fn container_project(&self, id: &str) -> Result<Option<String>> {
        let info = self.docker.inspect_container(id, None).await?;
        Ok(info
            .config
            .and_then(|c| c.labels)
            .and_then(|l| l.get("com.docker.compose.project").cloned()))
    }

    async fn container_archive(&self, id: &str, path: &str) -> Result<ArchiveStream> {
        use bollard::container::DownloadFromContainerOptions;
        let opts = DownloadFromContainerOptions {
            path: path.to_string(),
        };
        Ok(Box::pin(
            self.docker
                .download_from_container(id, Some(opts))
                .map(|r| r.map_err(anyhow::Error::from)),
        ))
    }

    async fn container_extract(&self, id: &str, path: &str, tar: ArchiveStream) -> Result<()> {
        use bollard::container::UploadToContainerOptions;
        // bollard wants a plain Byte stream (no Result) — a mid-stream io
        // error truncates the tar and the daemon rejects it anyway.
        let bytes = tar.map(|r| r.unwrap_or_default());
        let opts = UploadToContainerOptions {
            path: path.to_string(),
            no_overwrite_dir_non_dir: "false".to_string(),
        };
        self.docker
            .upload_to_container_streaming(id, Some(opts), bytes)
            .await
            .map_err(anyhow::Error::from)
    }

    async fn volume_info(&self, name: &str) -> Result<Option<VolumeInfo>> {
        match self.docker.inspect_volume(name).await {
            Ok(v) => Ok(Some(VolumeInfo {
                mountpoint: v.mountpoint,
                project: v.labels.get("com.docker.compose.project").cloned(),
            })),
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("No such volume") || msg.contains("not found") {
                    Ok(None)
                } else {
                    Err(e.into())
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Mock for tests
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct MockDocker {
    pub containers: Mutex<Vec<ContainerInfo>>,
    pub health: Mutex<HashMap<String, Option<String>>>,
    pub log_lines: Mutex<Vec<LogLine>>,
    pub exec_outputs: Mutex<HashMap<String, String>>,
    /// container id -> compose project label, for container_project tests.
    pub projects: Mutex<HashMap<String, String>>,
    pub exec_exit: Mutex<i64>,
}

#[async_trait]
impl DockerApi for MockDocker {
    async fn project_containers(&self, project: &str) -> Result<Vec<ContainerInfo>> {
        let projects = self.projects.lock().unwrap();
        Ok(self
            .containers
            .lock()
            .unwrap()
            .iter()
            .filter(|c| projects.get(&c.id).map(|p| p == project).unwrap_or(false))
            .cloned()
            .collect())
    }
    async fn project_volumes(&self, _project: &str) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    async fn container_health(&self, id: &str) -> Result<Option<String>> {
        Ok(self.health.lock().unwrap().get(id).cloned().unwrap_or(None))
    }
    async fn logs(
        &self,
        _id: &str,
        _tail: usize,
        _since: Option<i64>,
        _follow: bool,
    ) -> Result<LogStream> {
        let lines = self.log_lines.lock().unwrap().clone();
        Ok(Box::pin(futures::stream::iter(lines.into_iter().map(Ok))))
    }
    async fn exec_stream(&self, id: &str, cmd: &[String]) -> Result<(LogStream, String)> {
        let key = format!("{id} {}", cmd.join(" "));
        let out = self
            .exec_outputs
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .unwrap_or_else(|| "mock exec output\n".to_string());
        let line = LogLine {
            text: out,
            stream: "stdout".to_string(),
        };
        Ok((
            Box::pin(futures::stream::iter(vec![Ok(line)])),
            "mock-exec".to_string(),
        ))
    }

    async fn exec_exit_code(&self, _exec_id: &str) -> Result<i64> {
        Ok(*self.exec_exit.lock().unwrap())
    }

    async fn container_project(&self, id: &str) -> Result<Option<String>> {
        Ok(self.projects.lock().unwrap().get(id).cloned())
    }

    async fn container_archive(&self, _id: &str, _path: &str) -> Result<ArchiveStream> {
        anyhow::bail!("container_archive not supported by mock")
    }

    async fn container_extract(&self, _id: &str, _path: &str, _tar: ArchiveStream) -> Result<()> {
        anyhow::bail!("container_extract not supported by mock")
    }

    async fn volume_info(&self, _name: &str) -> Result<Option<VolumeInfo>> {
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// Multi-socket router (rootless Podman per-service users)
// ---------------------------------------------------------------------------

/// `DockerApi` that multiplexes several runtime sockets. Client 0 is the
/// primary (default `runtime.socket`); additional clients are keyed by
/// rootless user name. Project-scoped calls route through the owning
/// service's `meta.yaml: runtime_user`; id-scoped calls resolve the owning
/// socket by probing and are cached.
pub struct RoutedDocker {
    /// (user key, client); index 0 is the primary/default socket.
    clients: Vec<(String, Arc<dyn DockerApi>)>,
    services_root: std::path::PathBuf,
    /// container id -> clients index
    owners: Mutex<HashMap<String, usize>>,
    /// exec id -> clients index
    exec_owners: Mutex<HashMap<String, usize>>,
}

impl RoutedDocker {
    pub fn new(
        primary: Arc<dyn DockerApi>,
        primary_user: &str,
        extra: Vec<(String, Arc<dyn DockerApi>)>,
        services_root: std::path::PathBuf,
    ) -> Self {
        let mut clients = vec![(primary_user.to_string(), primary)];
        clients.extend(extra);
        Self {
            clients,
            services_root,
            owners: Mutex::new(HashMap::new()),
            exec_owners: Mutex::new(HashMap::new()),
        }
    }

    /// `meta.yaml: runtime_user` for `project` (project == service dir name
    /// in DDM's model). `None` when absent/unreadable — callers then use the
    /// primary socket, matching single-user behavior.
    fn project_user(&self, project: &str) -> Option<String> {
        let meta_path = self.services_root.join(project).join("meta.yaml");
        let text = std::fs::read_to_string(meta_path).ok()?;
        let meta: crate::config::ServiceMeta = serde_yaml::from_str(&text).ok()?;
        meta.runtime_user
    }

    fn client_for_project(&self, project: &str) -> Result<usize> {
        match self.project_user(project) {
            Some(user) => self
                .clients
                .iter()
                .position(|(u, _)| u == &user)
                .ok_or_else(|| anyhow::anyhow!("no runtime client configured for user '{user}'")),
            None => Ok(0),
        }
    }

    /// Index of the client owning container `id`: cache, else probe each
    /// client's `container_project` (Ok(Some) = definite owner, Ok(None) =
    /// exists-but-unlabeled weak candidate, Err = absent). Falls back to
    /// primary so the real call surfaces the natural not-found error.
    async fn container_owner(&self, id: &str) -> Result<usize> {
        if let Some(&idx) = self.owners.lock().unwrap().get(id) {
            return Ok(idx);
        }
        let mut weak: Option<usize> = None;
        let mut last_err = None;
        for (i, (_, client)) in self.clients.iter().enumerate() {
            match client.container_project(id).await {
                Ok(Some(_)) => {
                    self.owners.lock().unwrap().insert(id.to_string(), i);
                    return Ok(i);
                }
                Ok(None) => {
                    if weak.is_none() {
                        weak = Some(i);
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        match weak {
            Some(i) => {
                self.owners.lock().unwrap().insert(id.to_string(), i);
                Ok(i)
            }
            None => Err(last_err.unwrap_or_else(|| {
                anyhow::anyhow!("container '{id}' not found on any runtime socket")
            })),
        }
    }
}

#[async_trait]
impl DockerApi for RoutedDocker {
    async fn project_containers(&self, project: &str) -> Result<Vec<ContainerInfo>> {
        let idx = self.client_for_project(project)?;
        self.clients[idx].1.project_containers(project).await
    }

    async fn project_volumes(&self, project: &str) -> Result<Vec<String>> {
        let idx = self.client_for_project(project)?;
        self.clients[idx].1.project_volumes(project).await
    }

    async fn container_health(&self, id: &str) -> Result<Option<String>> {
        let idx = self.container_owner(id).await?;
        self.clients[idx].1.container_health(id).await
    }

    async fn logs(
        &self,
        id: &str,
        tail: usize,
        since: Option<i64>,
        follow: bool,
    ) -> Result<LogStream> {
        let idx = self.container_owner(id).await?;
        self.clients[idx].1.logs(id, tail, since, follow).await
    }

    async fn exec_stream(&self, id: &str, cmd: &[String]) -> Result<(LogStream, String)> {
        let idx = self.container_owner(id).await?;
        let (stream, exec_id) = self.clients[idx].1.exec_stream(id, cmd).await?;
        self.exec_owners
            .lock()
            .unwrap()
            .insert(exec_id.clone(), idx);
        Ok((stream, exec_id))
    }

    async fn exec_exit_code(&self, exec_id: &str) -> Result<i64> {
        let cached = self.exec_owners.lock().unwrap().get(exec_id).copied();
        if let Some(idx) = cached {
            return self.clients[idx].1.exec_exit_code(exec_id).await;
        }
        // Uncached exec id: try each daemon; wrong ones error quickly.
        let mut last_err = None;
        for (i, (_, client)) in self.clients.iter().enumerate() {
            match client.exec_exit_code(exec_id).await {
                Ok(code) => {
                    self.exec_owners
                        .lock()
                        .unwrap()
                        .insert(exec_id.to_string(), i);
                    return Ok(code);
                }
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("exec '{exec_id}' not found")))
    }

    async fn container_project(&self, id: &str) -> Result<Option<String>> {
        let idx = self.container_owner(id).await?;
        self.clients[idx].1.container_project(id).await
    }

    async fn container_archive(&self, id: &str, path: &str) -> Result<ArchiveStream> {
        let idx = self.container_owner(id).await?;
        self.clients[idx].1.container_archive(id, path).await
    }

    async fn container_extract(&self, id: &str, path: &str, tar: ArchiveStream) -> Result<()> {
        let idx = self.container_owner(id).await?;
        self.clients[idx].1.container_extract(id, path, tar).await
    }

    async fn volume_info(&self, name: &str) -> Result<Option<VolumeInfo>> {
        // A volume lives on exactly one daemon; first hit wins. Ok(None)
        // means "daemon reachable, volume absent" — keep looking.
        let mut saw_none = false;
        let mut last_err = None;
        for (_, client) in &self.clients {
            match client.volume_info(name).await {
                Ok(Some(info)) => return Ok(Some(info)),
                Ok(None) => saw_none = true,
                Err(e) => last_err = Some(e),
            }
        }
        if saw_none {
            return Ok(None);
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("volume '{name}' lookup failed")))
    }
}

#[cfg(test)]
mod routed_tests {
    use super::*;
    use std::sync::Arc;

    fn mock_docker(id: &str, project: &str, log: &str, health: Option<&str>) -> Arc<MockDocker> {
        let m = Arc::new(MockDocker::default());
        m.containers.lock().unwrap().push(ContainerInfo {
            id: id.into(),
            name: format!("{id}-name"),
            service: "svc".into(),
            state: "running".into(),
            status: "Up".into(),
            health: None,
        });
        m.projects.lock().unwrap().insert(id.into(), project.into());
        m.log_lines.lock().unwrap().push(LogLine {
            text: log.into(),
            stream: "stdout".into(),
        });
        if let Some(h) = health {
            m.health.lock().unwrap().insert(id.into(), Some(h.into()));
        }
        *m.exec_exit.lock().unwrap() = 7;
        m
    }

    fn router(tmp: &std::path::Path) -> RoutedDocker {
        let primary = mock_docker("c1", "svc-a", "primary-log", Some("healthy"));
        let secondary = mock_docker("c2", "svc-b", "secondary-log", Some("unhealthy"));
        *secondary.exec_exit.lock().unwrap() = 3;
        std::fs::create_dir_all(tmp.join("svc-b")).unwrap();
        std::fs::write(tmp.join("svc-b/meta.yaml"), "runtime_user: bob\n").unwrap();
        RoutedDocker::new(
            primary,
            "alice",
            vec![("bob".into(), secondary)],
            tmp.to_path_buf(),
        )
    }

    #[tokio::test]
    async fn project_containers_routes_by_meta_user() {
        let tmp = tempfile::tempdir().unwrap();
        let r = router(tmp.path());
        // svc-b meta → bob's socket; svc-a has no meta → primary
        let b = r.project_containers("svc-b").await.unwrap();
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].id, "c2");
        let a = r.project_containers("svc-a").await.unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].id, "c1");
    }

    #[tokio::test]
    async fn container_ops_probe_and_cache_owner() {
        let tmp = tempfile::tempdir().unwrap();
        let r = router(tmp.path());
        // c2 lives on bob's mock → unhealthy there
        assert_eq!(
            r.container_health("c2").await.unwrap().as_deref(),
            Some("unhealthy")
        );
        assert_eq!(
            r.container_health("c1").await.unwrap().as_deref(),
            Some("healthy")
        );
        assert_eq!(
            r.container_project("c2").await.unwrap().as_deref(),
            Some("svc-b")
        );
        // logs stream comes from the owning mock
        use futures::StreamExt;
        let mut s = r.logs("c2", 10, None, false).await.unwrap();
        let line = s.next().await.unwrap().unwrap();
        assert_eq!(line.text, "secondary-log");
        // exec id → owning daemon's exit code
        let (_s, exec_id) = r
            .exec_stream("c2", &["echo".into(), "hi".into()])
            .await
            .unwrap();
        assert_eq!(r.exec_exit_code(&exec_id).await.unwrap(), 3);
        let (_s, exec_id) = r
            .exec_stream("c1", &["echo".into(), "hi".into()])
            .await
            .unwrap();
        assert_eq!(r.exec_exit_code(&exec_id).await.unwrap(), 7);
    }

    #[tokio::test]
    async fn unknown_project_user_errors_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let r = router(tmp.path());
        std::fs::create_dir_all(tmp.path().join("svc-c")).unwrap();
        std::fs::write(
            tmp.path().join("svc-c/meta.yaml"),
            "runtime_user: mallory\n",
        )
        .unwrap();
        assert!(r.project_containers("svc-c").await.is_err());
    }
}
