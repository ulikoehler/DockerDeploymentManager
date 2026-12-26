use anyhow::{Context, Result};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tracing::{error, info, warn};
use webauthn_rs::prelude::Passkey;

// ---------------------------------------------------------------------------
// Schema (users.yaml)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UsersFile {
    #[serde(default)]
    pub users: Vec<User>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub password_hash: String,
    #[serde(default)]
    pub roles: Vec<String>,
    /// Ordered access rules; first match wins. Empty = `default_access`.
    #[serde(default)]
    pub access: Vec<AccessRule>,
    #[serde(default)]
    pub features: UserFeatures,
    /// Named compose policy, or "unrestricted" to skip validation.
    #[serde(default)]
    pub compose_policy: Option<String>,
    /// Bumped on every password change; tokens carry it as `sv` and die
    /// when it no longer matches — password change revokes sessions.
    #[serde(default)]
    pub token_version: u64,
    /// Hard ceiling on dangerous container runtime modes, applied on top
    /// of whatever compose policy resolves — restrictions only ever add
    /// denies, they cannot loosen a policy. All fields default to denied
    /// ("default prevented"); an admin must explicitly allow a user to
    /// create privileged/host-mode containers. Not applied to `admin`
    /// users (they are root-equivalent anyway); scoped tokens that lose
    /// the admin role are restricted again.
    #[serde(default)]
    pub restrictions: UserRestrictions,
    /// Registered passkeys (WebAuthn credentials). These contain public
    /// keys and authenticator metadata only — no secret material.
    #[serde(default)]
    pub passkeys: Vec<PasskeyEntry>,
}

/// One registered WebAuthn passkey. `id` is the base64url credential id
/// used by management endpoints; `credential` is the full public credential
/// required for future assertions (including counter/backup state).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyEntry {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub created_at: i64,
    pub credential: Passkey,
}

/// Stable base64url encoding used for passkey credential ids.
pub fn passkey_id(id: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id)
}

/// Per-user restrictions on dangerous compose features. Each flag, when
/// true, forces the matching `ComposePolicy` deny on during validation —
/// even for `compose_policy: unrestricted` users.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct UserRestrictions {
    /// `privileged: true` containers.
    #[serde(default = "crate::config::bool_true")]
    pub deny_privileged: bool,
    /// Host network/pid/ipc/uts/cgroup modes and `service:`/`container:` joins.
    #[serde(default = "crate::config::bool_true")]
    pub deny_host_namespaces: bool,
    /// Bind-mounting the docker socket.
    #[serde(default = "crate::config::bool_true")]
    pub deny_docker_socket: bool,
    /// `devices:` and `device_cgroup_rules:`.
    #[serde(default = "crate::config::bool_true")]
    pub deny_devices: bool,
    /// `user: root` / `user: "0"`.
    #[serde(default = "crate::config::bool_true")]
    pub deny_root_user: bool,
    /// `userns_mode`, `cgroup_parent`, `security_opt` overrides.
    #[serde(default = "crate::config::bool_true")]
    pub deny_isolation_overrides: bool,
    /// Any `cap_add` at all (forced empty allowlist).
    #[serde(default = "crate::config::bool_true")]
    pub deny_cap_add: bool,
    /// Any `sysctls` at all (forced empty allowlist).
    #[serde(default = "crate::config::bool_true")]
    pub deny_sysctls: bool,
}

impl Default for UserRestrictions {
    fn default() -> Self {
        Self {
            deny_privileged: true,
            deny_host_namespaces: true,
            deny_docker_socket: true,
            deny_devices: true,
            deny_root_user: true,
            deny_isolation_overrides: true,
            deny_cap_add: true,
            deny_sysctls: true,
        }
    }
}

impl UserRestrictions {
    /// True when at least one restriction is active — i.e. the effective
    /// policy can never be fully unrestricted.
    pub fn has_restrictions(&self) -> bool {
        self.deny_privileged
            || self.deny_host_namespaces
            || self.deny_docker_socket
            || self.deny_devices
            || self.deny_root_user
            || self.deny_isolation_overrides
            || self.deny_cap_add
            || self.deny_sysctls
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRule {
    #[serde(rename = "type")]
    pub kind: AccessRuleType,
    pub pattern: String,
    #[serde(default)]
    pub effect: AccessEffect,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccessRuleType {
    Exact,
    Glob,
    Regex,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccessEffect {
    #[default]
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserFeatures {
    #[serde(default)]
    pub create_services: bool,
    #[serde(default)]
    pub edit_compose: bool,
    #[serde(default)]
    pub edit_units: bool,
    #[serde(default = "bool_true")]
    pub run_commands: bool,
    #[serde(default)]
    pub manage_backup: bool,
    #[serde(default)]
    pub manage_monitoring: bool,
    /// Edit arbitrary files inside service dirs and manage git repos there.
    #[serde(default)]
    pub edit_files: bool,
    /// Run arbitrary commands inside a service's containers (docker exec).
    #[serde(default)]
    pub exec_containers: bool,
    /// Mount the service directories over WebDAV (`/dav`). Reads need
    /// service access; writes additionally need `edit_files`.
    #[serde(default)]
    pub mount_files: bool,
    /// Push images to the built-in OCI registry (`/v2/`) and have them
    /// loaded into the local docker daemon.
    #[serde(default)]
    pub push_images: bool,
}

fn bool_true() -> bool {
    true
}

impl Default for UserFeatures {
    fn default() -> Self {
        Self {
            create_services: false,
            edit_compose: false,
            edit_units: false,
            run_commands: true,
            manage_backup: false,
            manage_monitoring: false,
            edit_files: false,
            exec_containers: false,
            mount_files: false,
            push_images: false,
        }
    }
}

impl AccessRuleType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Glob => "glob",
            Self::Regex => "regex",
        }
    }
}

impl User {
    pub fn is_admin(&self) -> bool {
        self.roles.iter().any(|r| r == "admin")
    }
    pub fn has_role(&self, role: &str) -> bool {
        self.is_admin() || self.roles.iter().any(|r| r == role)
    }
}

// ---------------------------------------------------------------------------
// Password hashing
// ---------------------------------------------------------------------------

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("argon2 hash failed: {e}"))?;
    Ok(hash.to_string())
}

/// A throwaway argon2 hash used to equalize timing for unknown users.
pub fn dummy_hash() -> String {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| hash_password("ddm-timing-equalizer").unwrap_or_default())
        .clone()
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

pub fn generate_password() -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = rand::thread_rng();
    (0..24)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

// ---------------------------------------------------------------------------
// User store with hot reload + atomic write-back
// ---------------------------------------------------------------------------

pub struct UserStore {
    inner: RwLock<UsersFile>,
    path: PathBuf,
    /// When true, `password_hash` is stripped from every load/reload — the
    /// unprivileged server never holds hashes; only the agent does.
    redact_hashes: bool,
}

impl UserStore {
    pub fn load(path: &Path) -> Result<Self> {
        Self::load_inner(path, false)
    }

    /// Server-side variant: password hashes are stripped so a compromised
    /// server holds no crackable material.
    pub fn load_public(path: &Path) -> Result<Self> {
        Self::load_inner(path, true)
    }

    fn load_inner(path: &Path, redact_hashes: bool) -> Result<Self> {
        let mut file = if path.exists() {
            let f = std::fs::File::open(path)
                .with_context(|| format!("opening users file {}", path.display()))?;
            serde_yaml::from_reader(f)
                .with_context(|| format!("parsing users file {}", path.display()))?
        } else {
            UsersFile::default()
        };
        if redact_hashes {
            for u in &mut file.users {
                u.password_hash.clear();
            }
        }
        Ok(Self {
            inner: RwLock::new(file),
            path: path.to_path_buf(),
            redact_hashes,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub async fn get(&self, name: &str) -> Option<User> {
        self.inner
            .read()
            .await
            .users
            .iter()
            .find(|u| u.name == name)
            .cloned()
    }

    pub async fn list(&self) -> Vec<User> {
        self.inner.read().await.users.clone()
    }

    /// Verify credentials; returns the user on success.
    pub async fn authenticate(&self, name: &str, password: &str) -> Option<User> {
        let user = self.get(name).await;
        // Always run one argon2 verification — including for unknown users —
        // so response timing doesn't reveal whether a username exists.
        let hash = match &user {
            Some(u) => u.password_hash.clone(),
            None => dummy_hash(),
        };
        if user.is_some() && verify_password(password, &hash) {
            return user;
        }
        warn!("failed login for user '{name}'");
        None
    }

    /// Apply a mutation and persist atomically (tmp + rename under flock).
    /// Refused on a redacted store — writing it would blank all hashes.
    pub async fn mutate<F>(&self, f: F) -> Result<()>
    where
        F: FnOnce(&mut UsersFile) -> Result<()>,
    {
        if self.redact_hashes {
            anyhow::bail!("user mutations run in the privileged agent only");
        }
        let mut guard = self.inner.write().await;
        let mut new_file = guard.clone();
        f(&mut new_file)?;
        write_users_atomic(&self.path, &new_file)?;
        *guard = new_file;
        Ok(())
    }

    /// Re-read from disk (after external edit / CLI write).
    pub async fn reload(&self) -> Result<()> {
        if !self.path.exists() {
            return Ok(());
        }
        let f = std::fs::File::open(&self.path)?;
        let mut file: UsersFile = serde_yaml::from_reader(f)?;
        if self.redact_hashes {
            for u in &mut file.users {
                u.password_hash.clear();
            }
        }
        *self.inner.write().await = file;
        Ok(())
    }

    /// Spawn a watcher so in-container CLI edits propagate to the daemon.
    pub fn spawn_watcher(self: &Arc<Self>) {
        let this = self.clone();
        let path = self.path.clone();
        tokio::spawn(async move {
            use notify::{Config, RecommendedWatcher, RecursiveMode, Watcher};
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            let mut watcher = match RecommendedWatcher::new(
                move |res| {
                    let _ = tx.blocking_send(res);
                },
                Config::default(),
            ) {
                Ok(w) => w,
                Err(e) => {
                    error!("users watcher init failed: {e}");
                    return;
                }
            };
            // Watch the parent dir: our own atomic rename replaces the file.
            let dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
            if let Err(e) = watcher.watch(&dir, RecursiveMode::NonRecursive) {
                error!("users watcher failed: {e}");
                return;
            }
            while rx.recv().await.is_some() {
                tokio::time::sleep(Duration::from_millis(150)).await;
                while rx.try_recv().is_ok() {}
                if let Err(e) = this.reload().await {
                    error!("users reload failed: {e:#}");
                } else {
                    info!("users file reloaded");
                }
            }
        });
    }
}

/// Write users.yaml atomically: flock + tmp file + rename.
pub fn write_users_atomic(path: &Path, file: &UsersFile) -> Result<()> {
    use fs2::FileExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let lock_path = dir.join(format!(".{}.lock", file_name(path)));
    let lock_file = std::fs::File::create(&lock_path)?;
    lock_file.lock_exclusive()?;

    let tmp = dir.join(format!(".{}.tmp", file_name(path)));
    {
        let f = std::fs::File::create(&tmp)?;
        serde_yaml::to_writer(f, file)?;
    }
    // The file carries password hashes — never leave it world-readable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o640))?;
    }
    std::fs::rename(&tmp, path)?;
    let _ = std::fs::remove_file(&lock_path);
    Ok(())
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "users.yaml".to_string())
}

// ---------------------------------------------------------------------------
// CLI-facing mutations (shared between HTTP handlers and the server CLI)
// ---------------------------------------------------------------------------

pub fn cli_add_user(
    file: &mut UsersFile,
    name: &str,
    password: &str,
    roles: Vec<String>,
) -> Result<()> {
    if file.users.iter().any(|u| u.name == name) {
        anyhow::bail!("user '{name}' already exists");
    }
    file.users.push(User {
        name: name.to_string(),
        password_hash: hash_password(password)?,
        roles,
        access: vec![],
        features: UserFeatures::default(),
        compose_policy: None,
        token_version: 0,
        restrictions: crate::users::UserRestrictions::default(),
        passkeys: vec![],
    });
    Ok(())
}

pub fn cli_remove_user(file: &mut UsersFile, name: &str) -> Result<()> {
    let before = file.users.len();
    file.users.retain(|u| u.name != name);
    if file.users.len() == before {
        anyhow::bail!("user '{name}' not found");
    }
    Ok(())
}

pub fn cli_set_password(file: &mut UsersFile, name: &str, password: &str) -> Result<()> {
    let user = file
        .users
        .iter_mut()
        .find(|u| u.name == name)
        .ok_or_else(|| anyhow::anyhow!("user '{name}' not found"))?;
    user.password_hash = hash_password(password)?;
    Ok(())
}

/// Parse "kind:pattern" CLI syntax like `glob:web-*`, `regex:^x$`, `exact:y`.
pub fn parse_access_spec(spec: &str, effect: AccessEffect) -> Result<AccessRule> {
    let (kind, pattern) = spec
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("access rule '{spec}' must be kind:pattern"))?;
    let kind = match kind {
        "exact" | "literal" => AccessRuleType::Exact,
        "glob" => AccessRuleType::Glob,
        "regex" | "re" => AccessRuleType::Regex,
        other => anyhow::bail!("unknown access rule kind '{other}'"),
    };
    if kind == AccessRuleType::Regex {
        regex::Regex::new(pattern).context("invalid regex")?;
    }
    if kind == AccessRuleType::Glob {
        globset::Glob::new(pattern).context("invalid glob")?;
    }
    Ok(AccessRule {
        kind,
        pattern: pattern.to_string(),
        effect,
    })
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn wrong_password_never_verifies() {
        let h = hash_password("correct horse battery staple").unwrap();
        for pw in [
            "",
            "correct horse battery stapl",
            "correct horse battery staple ",
            "CORRECT HORSE BATTERY STAPLE",
            "\u{0}correct horse battery staple",
        ] {
            assert!(!verify_password(pw, &h), "{pw:?} verified");
        }
        assert!(verify_password("correct horse battery staple", &h));
    }

    #[test]
    fn malformed_hashes_fail_closed() {
        for h in ["", "x", "$argon2id$garbage", "plaintext", "$2y$10$fake"] {
            assert!(!verify_password("anything", h), "{h:?} verified");
        }
    }

    #[test]
    fn generated_passwords_are_strong_and_unique() {
        let a = generate_password();
        let b = generate_password();
        assert_eq!(a.len(), 24);
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn access_spec_validates_patterns_at_write_time() {
        // invalid regex/glob cannot be persisted via the CLI
        assert!(parse_access_spec("regex:(", AccessEffect::Allow).is_err());
        assert!(parse_access_spec("glob:[", AccessEffect::Allow).is_err());
        assert!(parse_access_spec("wat:x", AccessEffect::Allow).is_err());
        assert!(parse_access_spec("nocolon", AccessEffect::Allow).is_err());
        assert!(parse_access_spec("exact:svc", AccessEffect::Deny).is_ok());
        assert!(parse_access_spec("regex:^prod-", AccessEffect::Allow).is_ok());
        // empty pattern is technically a valid (match-nothing) glob — but
        // empty exact is fine too; ensure no panic
        let _ = parse_access_spec("glob:", AccessEffect::Allow);
    }

    #[tokio::test]
    async fn authenticate_rejects_unknown_and_wrong() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.yaml");
        let mut f = UsersFile::default();
        f.users.push(User {
            name: "bob".into(),
            password_hash: hash_password("pw1").unwrap(),
            roles: vec!["viewer".into()],
            access: vec![],
            features: UserFeatures::default(),
            compose_policy: None,
            token_version: 0,
            restrictions: crate::users::UserRestrictions::default(),
            passkeys: vec![],
        });
        write_users_atomic(&path, &f).unwrap();
        let store = UserStore::load(&path).unwrap();
        assert!(store.authenticate("bob", "pw1").await.is_some());
        assert!(store.authenticate("bob", "wrong").await.is_none());
        assert!(store.authenticate("mallory", "pw1").await.is_none());
        assert!(store.authenticate("bob", "").await.is_none());
    }
}

#[cfg(test)]
mod redact_tests {
    use super::*;

    #[tokio::test]
    async fn load_public_strips_hashes() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("users.yaml");
        std::fs::write(
            &path,
            format!(
                "users:\n  - name: a\n    password_hash: \"{}\"\n    roles: [admin]\n",
                hash_password("x").unwrap()
            ),
        )
        .unwrap();
        let store = UserStore::load_public(&path).unwrap();
        let u = store.get("a").await.unwrap();
        assert!(u.password_hash.is_empty(), "public store held a hash");
        // write-back from a redacted store must be refused
        assert!(store.mutate(|_| Ok(())).await.is_err());
    }
}
