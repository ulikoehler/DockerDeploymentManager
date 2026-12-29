//! The privileged core: every secret-touching or host-touching operation.
//! Shared verbatim by the standalone `ddm-agent` process and the in-process
//! `LocalAgent` used by tests/development.

use super::proto::*;
use crate::auth::{Claims, JwtKeys, LoginThrottle, TokenScope};
use crate::config::{AppConfig, CommandArg, CommandDefinition, CommandItem, SharedConfig};
use crate::docker::DockerApi;
use crate::exec::{self, shell_item};
use crate::hostexec::HostExec;
use crate::protocol::{EventMessage, ServerMessage};
use crate::services::{self as svc_ops, Service};
use crate::users::{self, User, UsersFile};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use p256::ecdsa::signature::Verifier as _;
use rsa::traits::PublicKeyParts as _;
use sha2v11::Digest as _;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use webauthn_rs::prelude::{
    PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential,
    Url, Webauthn, WebauthnBuilder,
};

const MAX_FILE_WRITE: usize = 4 * 1024 * 1024;
/// Upper bound for minted-token lifetimes: 10 years in minutes.
const MAX_MINT_TTL_MINUTES: i64 = 5_256_000;
/// Passkey ceremonies are one-time and short-lived. The authenticator-side
/// timeout remains the WebAuthn default; this is the server-side state cap.
const PASSKEY_CEREMONY_TTL: std::time::Duration = std::time::Duration::from_secs(300);
/// Token public-key challenges are deliberately shorter than interactive
/// passkey ceremonies because automation signs them immediately.
const TOKEN_KEY_CHALLENGE_TTL: std::time::Duration = std::time::Duration::from_secs(120);
/// Bearer credentials derived from a key-bound token are intentionally
/// short-lived; the long-lived grant can only be exercised by the key.
const TOKEN_KEY_SESSION_TTL_SECS: i64 = 3600;
/// Domain separation for token-key signatures. Clients sign this prefix
/// plus the random server challenge, never an attacker-chosen raw message.
const TOKEN_KEY_SIGNATURE_DOMAIN: &[u8] = b"ddm/token-key-login/v1\0";
/// Pending-ceremony maps are agent-memory only; bound them so unauthenticated
/// endpoints cannot turn them into a memory growth vector.
const MAX_PENDING_PASSKEY_CEREMONIES: usize = 256;
/// Interactive ceremonies are unfinished by design while users touch their
/// authenticator; still cap them per principal/IP so a public endpoint cannot
/// fill the global table and lock everyone else out.
const MAX_PENDING_PASSKEY_CEREMONIES_PER_USER: usize = 4;
const MAX_PENDING_PASSKEY_CEREMONIES_PER_IP: usize = 16;
const MAX_PENDING_TOKEN_KEY_CHALLENGES: usize = 4096;
/// A single key-bound grant only needs one outstanding automation attempt;
/// a small per-grant cap prevents challenge spam for one leaked id from
/// starving every other activation.
const MAX_PENDING_CHALLENGES_PER_TOKEN: usize = 8;
/// OpenSSH key blobs are small even for the largest accepted RSA keys;
/// cap them before allocation-heavy parsing.
const MAX_OPENSSH_PUBLIC_KEY_B64_LEN: usize = 16 * 1024;
/// RSA-8192 signatures are 1024 bytes; this leaves generous headroom for
/// every supported key type without admitting unbounded attacker input.
const MAX_TOKEN_KEY_SIGNATURE_LEN: usize = 2048;
/// RSA-1024 is too small for new credentials. The upper bound matches the
/// RSA crate and bounds verification work for attacker-supplied public keys.
const MIN_RSA_MODULUS_BITS: usize = 2048;

struct PendingPasskeyRegistration {
    user: String,
    label: Option<String>,
    state: PasskeyRegistration,
    created: std::time::Instant,
}

struct PendingPasskeyAuthentication {
    user: String,
    ip: Option<String>,
    state: PasskeyAuthentication,
    created: std::time::Instant,
}

struct PendingTokenKeyChallenge {
    token_id: String,
    challenge: Vec<u8>,
    created: std::time::Instant,
}

/// An authorized streaming upload: the target and the caller are resolved
/// and checked before any payload is accepted.
pub struct PendingPut {
    pub svc: Service,
    pub user: User,
    pub service: String,
    pub path: String,
    /// Declared payload length — a short body means the client vanished
    /// mid-upload and the staged bytes must not be committed.
    pub len: u64,
    /// Token scope's create_domain, carried from authorize-time so the
    /// compose gate can enforce it on the staged bytes.
    pub create_domain: Option<String>,
}

/// Resolved destination of a container/volume upload.
pub enum TarDest {
    /// `path` is a directory for tar formats, a file path for raw.
    Container { id: String, path: String },
    /// tar formats extract into this directory (inside the volume
    /// mountpoint, already traversal-checked).
    VolumeDir { dir: PathBuf },
    /// raw format writes exactly one file at this path.
    VolumeFile { file: PathBuf },
}

/// An authorized container/volume upload: destination resolved and
/// checked before any payload is accepted.
pub struct PendingTarPut {
    pub format: TarFormat,
    /// Declared payload length — a short body aborts the transfer.
    pub len: u64,
    pub dest: TarDest,
}

fn arg(v: &str) -> CommandArg {
    CommandArg::Value {
        value: v.to_string(),
    }
}

fn cmd(program: &str, args: &[&str]) -> CommandDefinition {
    CommandDefinition {
        program: program.to_string(),
        args: args.iter().map(|a| arg(a)).collect(),
        env: HashMap::new(),
    }
}

fn sq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// When the agent runs inside a container (`host_exec = nsenter`), prefix
/// commands that must execute on the host (systemctl, unit management) with
/// `nsenter` into the host namespaces. Definitions containing non-literal
/// args (variables/conditionals) cannot be translated and are left as-is.
fn host_wrap(cfg: &AppConfig, defs: Vec<CommandDefinition>) -> Vec<CommandDefinition> {
    if !matches!(cfg.paths.host_exec, crate::config::HostExecKind::Nsenter) {
        return defs;
    }
    defs.into_iter()
        .map(|d| {
            if !d.args.iter().all(|a| matches!(a, CommandArg::Value { .. })) {
                return d;
            }
            let mut argv = vec![
                "--target".to_string(),
                cfg.paths.nsenter_target.to_string(),
                "--mount".to_string(),
                "--uts".to_string(),
                "--ipc".to_string(),
                "--net".to_string(),
                "--".to_string(),
                d.program,
            ];
            for a in d.args {
                if let CommandArg::Value { value } = a {
                    argv.push(value);
                }
            }
            CommandDefinition {
                program: "nsenter".to_string(),
                args: argv.iter().map(|s| arg(s)).collect(),
                env: d.env,
            }
        })
        .collect()
}

/// Wrap a `shell_item` script so it runs on the host under nsenter.
fn host_shell_item_for(cfg: &AppConfig, item: CommandItem) -> CommandItem {
    let mut item = item;
    item.command_sequence = host_wrap(cfg, std::mem::take(&mut item.command_sequence));
    item.on_host = true;
    item
}

/// Mirror of the server's group-membership check: a non-admin operator may
/// only touch systemd units covered by a configured group's regex.
fn unit_in_group(cfg: &AppConfig, unit: &str) -> bool {
    cfg.systemd.groups.iter().any(|g| {
        regex::Regex::new(&g.unit_regex)
            .map(|r| r.is_match(unit))
            .unwrap_or(false)
    })
}

/// Resolve a journalctl-accessible unit to the ddm service that owns it:
/// `<svc>.service`, or the backup units
/// `<backup.unit_prefix>-<svc>.service` / `.timer`. Returns the service
/// name, or None when the unit is not one of those shapes or the service
/// does not exist.
fn journal_unit_service(cfg: &AppConfig, unit: &str) -> Option<String> {
    let prefix = format!("{}-", cfg.backup.unit_prefix);
    if let Some(stem) = unit.strip_suffix(".service") {
        // The service's own unit wins over the backup-prefix reading —
        // a service may itself be named like a backup unit.
        if svc_ops::get_service(cfg, stem).is_ok() {
            return Some(stem.to_string());
        }
        if let Some(rest) = stem.strip_prefix(&prefix) {
            if svc_ops::get_service(cfg, rest).is_ok() {
                return Some(rest.to_string());
            }
        }
    }
    if let Some(stem) = unit.strip_suffix(".timer") {
        if let Some(rest) = stem.strip_prefix(&prefix) {
            if svc_ops::get_service(cfg, rest).is_ok() {
                return Some(rest.to_string());
            }
        }
    }
    None
}

/// Journal access: operators keep the group-scoped rule (admins
/// unrestricted); additionally any user with access to the service that
/// owns the unit — its compose unit or its backup units — may read it.
fn authorize_journal_unit(cfg: &AppConfig, u: &User, unit: &str) -> Result<()> {
    if u.has_role("operator") && (u.is_admin() || unit_in_group(cfg, unit)) {
        return Ok(());
    }
    if let Some(svc) = journal_unit_service(cfg, unit) {
        if crate::permissions::can_access_service(u, &svc, cfg.security.default_access) {
            return Ok(());
        }
    }
    bail!("journal access denied for unit {unit}")
}

pub struct AgentCore {
    pub cfg: Arc<SharedConfig>,
    pub config_dir: PathBuf,
    pub users_path: PathBuf,
    pub jwt: JwtKeys,
    pub throttle: LoginThrottle,
    pub pepper: String,
    pub docker: Arc<dyn DockerApi>,
    runtime_probe: Mutex<Option<crate::docker::RuntimeProbe>>,
    runtime_probe_error: Mutex<Option<String>>,
    /// Per-rootless-user availability for `/api/health` (user, available,
    /// engine/error — socket paths omitted).
    runtime_users: Mutex<Vec<serde_json::Value>>,
    pub host: Arc<dyn HostExec>,
    pub gitsync: Arc<crate::gitsync::Gitsync>,
    /// Root-owned append-only justification log.
    audit: Mutex<std::fs::File>,
    /// Monitor events broadcast (server subscribes via Watch).
    pub events: tokio::sync::broadcast::Sender<EventMessage>,
    /// The monitor lives inside the agent — it touches docker/systemd.
    pub monitor: Mutex<Option<Arc<crate::monitor::Monitor>>>,
    /// Webhook replay cache: recent (signature-or-token, body-hash) pairs.
    webhook_seen: Mutex<HashMap<String, std::time::Instant>>,
    /// Last accepted webhook sync, for rate limiting.
    last_webhook_sync: Mutex<Option<std::time::Instant>>,
    /// Registry of minted tokens (`<config_dir>/tokens.json`) — revocation
    /// is checked on every token verification.
    tokens: Mutex<TokenBook>,
    /// Short opaque agent tokens (`<config_dir>/short-tokens.json`) mapped
    /// to the JWT they stand in for — long JWTs are error-prone to paste.
    short_tokens: Mutex<ShortTokenMap>,
    /// In-flight passkey registrations/authentications. These must remain
    /// server-side (and inside the trust root) to prevent challenge replay.
    passkey_registrations: Mutex<HashMap<String, PendingPasskeyRegistration>>,
    passkey_authentications: Mutex<HashMap<String, PendingPasskeyAuthentication>>,
    /// One-time challenges for public-key-bound token activation.
    token_key_challenges: Mutex<HashMap<String, PendingTokenKeyChallenge>>,
}

/// A minted short token and the JWT it resolves to. `exp` mirrors the
/// JWT's expiry so dead entries can be pruned without verifying.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct ShortToken {
    jwt: String,
    exp: i64,
}

#[derive(Default)]
struct ShortTokenMap {
    path: PathBuf,
    map: HashMap<String, ShortToken>,
}

impl ShortTokenMap {
    fn load(path: PathBuf) -> Self {
        let map = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<HashMap<String, ShortToken>>(&t).ok())
            .unwrap_or_default();
        Self { path, map }
    }

    fn save(&self) -> Result<()> {
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        if let Some(p) = self.path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string(&self.map)?)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

/// Persisted registry of minted tokens. Records carry no secrets — only
/// the jti, owner, scope summary and timestamps.
#[derive(Default)]
struct TokenBook {
    path: PathBuf,
    records: Vec<TokenRecord>,
}

impl TokenBook {
    fn load(path: PathBuf) -> Self {
        let records = std::fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<Vec<TokenRecord>>(&t).ok())
            .unwrap_or_default();
        Self { path, records }
    }

    fn is_revoked(&self, jti: &str) -> bool {
        self.records.iter().any(|r| r.jti == jti && r.revoked)
    }

    /// Drop records that can never be useful again: expired and not
    /// revoked, or revoked longer than the display retention window.
    fn prune(&mut self, now: chrono::DateTime<chrono::Utc>) {
        self.records.retain(|r| {
            r.exp.with_timezone(&chrono::Utc) > now
                || (r.revoked
                    && r.revoked_at
                        .map(|t| now - t.with_timezone(&chrono::Utc) < chrono::Duration::days(30))
                        .unwrap_or(false))
        });
    }

    fn save(&self) -> Result<()> {
        if self.path.as_os_str().is_empty() {
            return Ok(());
        }
        if let Some(p) = self.path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&self.records)?)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

/// Decode either standard base64 or base64url, with or without padding.
fn decode_b64_any(input: &str) -> Result<Vec<u8>> {
    let s = input.trim();
    for engine in [
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
    ] {
        if let Ok(v) = engine.decode(s) {
            return Ok(v);
        }
    }
    bail!("invalid base64")
}

fn read_ssh_string<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    if buf.len().saturating_sub(*pos) < 4 {
        bail!("truncated OpenSSH key");
    }
    let len = u32::from_be_bytes(buf[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if buf.len().saturating_sub(*pos) < len {
        bail!("truncated OpenSSH key");
    }
    let out = &buf[*pos..*pos + len];
    *pos += len;
    Ok(out)
}

#[derive(Clone, Debug)]
pub(crate) enum TokenPublicKey {
    Ed25519(VerifyingKey),
    Rsa(rsa::PublicKey),
    EcdsaP256(p256::ecdsa::VerifyingKey),
    EcdsaP384(p384::ecdsa::VerifyingKey),
    EcdsaP521(p521::ecdsa::VerifyingKey),
    SkEcdsaP256 {
        key: p256::ecdsa::VerifyingKey,
        application: Vec<u8>,
    },
    SkEcdsaP384 {
        key: p384::ecdsa::VerifyingKey,
        application: Vec<u8>,
    },
    SkEd25519 {
        key: VerifyingKey,
        application: Vec<u8>,
    },
}

fn encode_ssh_string(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(bytes);
    out
}

/// Serialize a positive integer in OpenSSH's mpint representation. Inputs
/// are already trimmed unsigned big-endian bytes; zero is the empty string.
fn encode_ssh_mpint(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        body.push(0);
    }
    body.extend_from_slice(bytes);
    encode_ssh_string(&body)
}

fn read_ssh_mpint<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let raw = read_ssh_string(buf, pos)?;
    if raw.first().is_some_and(|b| b & 0x80 != 0) {
        bail!("negative mpint in OpenSSH key");
    }
    let mut bytes = raw;
    while bytes.first() == Some(&0) {
        bytes = &bytes[1..];
    }
    if bytes.is_empty() {
        bail!("zero mpint in OpenSSH RSA key");
    }
    Ok(bytes)
}

/// Parse and normalize a supported OpenSSH public key. Comments are
/// stripped; the returned tuple is `(validated key, normalized one-line key)`.
pub(crate) fn parse_ssh_public_key(input: &str) -> Result<(TokenPublicKey, String)> {
    let mut parts = input.split_whitespace();
    let input_kind = parts.next().unwrap_or_default();
    let encoded = parts.next().unwrap_or_default();
    if encoded.is_empty() || encoded.len() > MAX_OPENSSH_PUBLIC_KEY_B64_LEN {
        bail!("public_key must be an OpenSSH public key");
    }
    let rsa_kind = matches!(input_kind, "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512");
    let sk_ecdsa_kind = matches!(
        input_kind,
        "sk-ecdsa-sha2-nistp256@openssh.com" | "sk-ecdsa-sha2-nistp384@openssh.com"
    );
    let supported = input_kind == "ssh-ed25519"
        || rsa_kind
        || sk_ecdsa_kind
        || input_kind == "sk-ssh-ed25519@openssh.com"
        || matches!(
            input_kind,
            "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521"
        );
    if !supported {
        bail!(
            "unsupported OpenSSH public key type; supported types are ssh-ed25519, ssh-rsa, rsa-sha2-256, rsa-sha2-512, ecdsa-sha2-nistp256, ecdsa-sha2-nistp384, ecdsa-sha2-nistp521, sk-ecdsa-sha2-nistp256@openssh.com, sk-ecdsa-sha2-nistp384@openssh.com, sk-ssh-ed25519@openssh.com"
        );
    }
    let wire = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .context("invalid OpenSSH public key base64")?;
    if wire.len() > MAX_OPENSSH_PUBLIC_KEY_B64_LEN {
        bail!("OpenSSH public key is too large");
    }
    let mut pos = 0usize;
    let alg = read_ssh_string(&wire, &mut pos)?;

    let (key, canonical_kind, canonical_wire) = if input_kind == "ssh-ed25519" {
        if alg != b"ssh-ed25519" {
            bail!("OpenSSH key payload does not match ssh-ed25519");
        }
        let raw = read_ssh_string(&wire, &mut pos)?;
        if pos != wire.len() {
            bail!("unexpected trailing data in OpenSSH key");
        }
        let raw: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow!("ssh-ed25519 public key must be 32 bytes"))?;
        let key = VerifyingKey::from_bytes(&raw).context("invalid Ed25519 public key")?;
        if key.is_weak() {
            bail!("ssh-ed25519 public key is weak/small-order");
        }
        let mut canonical = encode_ssh_string(b"ssh-ed25519");
        canonical.extend_from_slice(&encode_ssh_string(&raw));
        (TokenPublicKey::Ed25519(key), "ssh-ed25519", canonical)
    } else if rsa_kind {
        // RFC 8332 keeps the public-key blob format and its embedded
        // algorithm string at "ssh-rsa" even when the signature algorithm is
        // rsa-sha2-256 or rsa-sha2-512.
        if alg != b"ssh-rsa" {
            bail!("OpenSSH key payload is not in ssh-rsa format");
        }
        let e_bytes = read_ssh_mpint(&wire, &mut pos)?;
        let n_bytes = read_ssh_mpint(&wire, &mut pos)?;
        if pos != wire.len() {
            bail!("unexpected trailing data in OpenSSH key");
        }
        let e = rsa::BoxedUint::from_be_slice_vartime(e_bytes);
        let n = rsa::BoxedUint::from_be_slice_vartime(n_bytes);
        let key = rsa::PublicKey::new_with_size_limits(
            n,
            e,
            MIN_RSA_MODULUS_BITS..=rsa::PublicKey::MAX_SIZE,
        )
        .context("invalid or unsupported RSA public key")?;
        let mut canonical = encode_ssh_string(b"ssh-rsa");
        canonical.extend_from_slice(&encode_ssh_mpint(&key.e_bytes()));
        canonical.extend_from_slice(&encode_ssh_mpint(&key.n_bytes()));
        (TokenPublicKey::Rsa(key), "ssh-rsa", canonical)
    } else if sk_ecdsa_kind || input_kind == "sk-ssh-ed25519@openssh.com" {
        fn validate_sk_application(application: &[u8]) -> Result<Vec<u8>> {
            if application.is_empty()
                || application.len() > 1024
                || application.contains(&0)
                || std::str::from_utf8(application).is_err()
            {
                bail!("invalid FIDO application string in OpenSSH key");
            }
            Ok(application.to_vec())
        }

        if input_kind == "sk-ssh-ed25519@openssh.com" {
            if alg != b"sk-ssh-ed25519@openssh.com" {
                bail!("OpenSSH key payload does not match sk-ssh-ed25519@openssh.com");
            }
            let raw = read_ssh_string(&wire, &mut pos)?;
            let application = read_ssh_string(&wire, &mut pos)?;
            if pos != wire.len() {
                bail!("unexpected trailing data in OpenSSH key");
            }
            let raw: [u8; 32] = raw
                .try_into()
                .map_err(|_| anyhow!("sk-ssh-ed25519 public key must be 32 bytes"))?;
            let key = VerifyingKey::from_bytes(&raw).context("invalid Ed25519 public key")?;
            if key.is_weak() {
                bail!("sk-ssh-ed25519 public key is weak/small-order");
            }
            let application = validate_sk_application(application)?;
            let mut canonical = encode_ssh_string(b"sk-ssh-ed25519@openssh.com");
            canonical.extend_from_slice(&encode_ssh_string(&raw));
            canonical.extend_from_slice(&encode_ssh_string(&application));
            (
                TokenPublicKey::SkEd25519 { key, application },
                "sk-ssh-ed25519@openssh.com",
                canonical,
            )
        } else {
            let curve_name = read_ssh_string(&wire, &mut pos)?;
            let point = read_ssh_string(&wire, &mut pos)?;
            let application = read_ssh_string(&wire, &mut pos)?;
            if pos != wire.len() {
                bail!("unexpected trailing data in OpenSSH key");
            }
            let application = validate_sk_application(application)?;
            macro_rules! sk_ecdsa_key {
                ($variant:ident, $module:ident, $kind:literal, $curve:literal) => {{
                    if alg != $kind.as_bytes() || curve_name != $curve.as_bytes() {
                        bail!(concat!("OpenSSH key payload does not match ", $kind));
                    }
                    let key = $module::ecdsa::VerifyingKey::from_sec1_bytes(point)
                        .map_err(|_| anyhow!(concat!("invalid ", $kind, " public key")))?;
                    let sec1 = key.to_sec1_point(false);
                    let mut canonical = encode_ssh_string($kind.as_bytes());
                    canonical.extend_from_slice(&encode_ssh_string($curve.as_bytes()));
                    canonical.extend_from_slice(&encode_ssh_string(sec1.as_bytes()));
                    canonical.extend_from_slice(&encode_ssh_string(&application));
                    (
                        TokenPublicKey::$variant { key, application },
                        $kind,
                        canonical,
                    )
                }};
            }
            match input_kind {
                "sk-ecdsa-sha2-nistp256@openssh.com" => sk_ecdsa_key!(
                    SkEcdsaP256,
                    p256,
                    "sk-ecdsa-sha2-nistp256@openssh.com",
                    "nistp256"
                ),
                "sk-ecdsa-sha2-nistp384@openssh.com" => sk_ecdsa_key!(
                    SkEcdsaP384,
                    p384,
                    "sk-ecdsa-sha2-nistp384@openssh.com",
                    "nistp384"
                ),
                _ => unreachable!("unsupported security-key kind was rejected above"),
            }
        }
    } else {
        let curve_name = read_ssh_string(&wire, &mut pos)?;
        let point = read_ssh_string(&wire, &mut pos)?;
        if pos != wire.len() {
            bail!("unexpected trailing data in OpenSSH key");
        }
        macro_rules! ecdsa_key {
            ($variant:ident, $module:ident, $kind:literal, $curve:literal) => {{
                if alg != $kind.as_bytes() || curve_name != $curve.as_bytes() {
                    bail!(concat!("OpenSSH key payload does not match ", $kind));
                }
                let key = $module::ecdsa::VerifyingKey::from_sec1_bytes(point)
                    .map_err(|_| anyhow!(concat!("invalid ", $kind, " public key")))?;
                let sec1 = key.to_sec1_point(false);
                let mut canonical = encode_ssh_string($kind.as_bytes());
                canonical.extend_from_slice(&encode_ssh_string($curve.as_bytes()));
                canonical.extend_from_slice(&encode_ssh_string(sec1.as_bytes()));
                (TokenPublicKey::$variant(key), $kind, canonical)
            }};
        }
        match input_kind {
            "ecdsa-sha2-nistp256" => {
                ecdsa_key!(EcdsaP256, p256, "ecdsa-sha2-nistp256", "nistp256")
            }
            "ecdsa-sha2-nistp384" => {
                ecdsa_key!(EcdsaP384, p384, "ecdsa-sha2-nistp384", "nistp384")
            }
            "ecdsa-sha2-nistp521" => {
                ecdsa_key!(EcdsaP521, p521, "ecdsa-sha2-nistp521", "nistp521")
            }
            _ => unreachable!("unsupported key kind was rejected above"),
        }
    };

    let normalized = format!(
        "{} {}",
        canonical_kind,
        base64::engine::general_purpose::STANDARD.encode(&canonical_wire)
    );
    Ok((key, normalized))
}

/// Message the token key must sign for activation: a domain-separation
/// prefix followed by the decoded one-time challenge bytes.
pub(crate) fn token_key_signing_message(challenge: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(TOKEN_KEY_SIGNATURE_DOMAIN.len() + challenge.len());
    out.extend_from_slice(TOKEN_KEY_SIGNATURE_DOMAIN);
    out.extend_from_slice(challenge);
    out
}

fn verify_rsa_signature(key: &rsa::PublicKey, message: &[u8], signature: &[u8]) -> bool {
    // RSA keys are algorithm-independent in SSH. OpenSSH no longer uses the
    // SHA-1 ssh-rsa signature algorithm, so accept only the two SHA-2 variants
    // defined for RSA keys. Trying both keeps the activation request compact
    // while preserving an explicit modern-hash-only policy.
    let sha256 = sha2v11::Sha256::digest(message);
    if key
        .verify(
            rsa::Pkcs1v15Sign::new::<sha2v11::Sha256>(),
            &sha256,
            signature,
        )
        .is_ok()
    {
        return true;
    }
    let sha512 = sha2v11::Sha512::digest(message);
    key.verify(
        rsa::Pkcs1v15Sign::new::<sha2v11::Sha512>(),
        &sha512,
        signature,
    )
    .is_ok()
}

/// Data a FIDO authenticator signs for an OpenSSH security key. Unlike
/// ordinary SSH keys this is not the message itself: the relying-party
/// application hash, authenticator flags and signature counter are part of
/// the signed input. No SSH extensions are currently defined, so the wire
/// signature carries no extension bytes.
pub(crate) fn token_sk_signing_message(
    application: &[u8],
    flags: u8,
    counter: u32,
    message: &[u8],
) -> Vec<u8> {
    let app_hash = sha2v11::Sha256::digest(application);
    let msg_hash = sha2v11::Sha256::digest(message);
    let mut out = Vec::with_capacity(32 + 1 + 4 + 32);
    out.extend_from_slice(&app_hash);
    out.push(flags);
    out.extend_from_slice(&counter.to_be_bytes());
    out.extend_from_slice(&msg_hash);
    out
}

struct SkSignature<'a> {
    alg: &'a [u8],
    material: &'a [u8],
    flags: u8,
    counter: u32,
}

fn parse_sk_signature(signature: &[u8]) -> Result<SkSignature<'_>> {
    let mut pos = 0usize;
    let alg = read_ssh_string(signature, &mut pos)?;
    let material = read_ssh_string(signature, &mut pos)?;
    if signature.len().saturating_sub(pos) != 5 {
        bail!("malformed OpenSSH security-key signature");
    }
    let flags = signature[pos];
    pos += 1;
    let counter = u32::from_be_bytes(signature[pos..pos + 4].try_into().unwrap());
    // Attestation data (0x40) never appears in assertions. Extension data
    // (0x80) would alter the signed byte layout, but the OpenSSH security-key
    // signature format has no field from which it could be reconstructed.
    if flags & 0xc0 != 0 {
        bail!("unsupported OpenSSH security-key signature flags");
    }
    Ok(SkSignature {
        alg,
        material,
        flags,
        counter,
    })
}

fn read_ssh_mpint_fixed<const N: usize>(buf: &[u8], pos: &mut usize) -> Result<[u8; N]> {
    let raw = read_ssh_mpint(buf, pos)?;
    if raw.len() > N {
        bail!("ECDSA signature scalar is too large");
    }
    let mut out = [0u8; N];
    out[N - raw.len()..].copy_from_slice(raw);
    Ok(out)
}

fn verify_token_key_signature(
    public_key: &str,
    message: &[u8],
    signature_b64: &str,
) -> Result<bool> {
    let (key, _) = parse_ssh_public_key(public_key)?;
    // Bound the encoded input before base64 allocation as well as the decoded
    // signature below; login is an unauthenticated endpoint.
    if signature_b64.len() > MAX_TOKEN_KEY_SIGNATURE_LEN.div_ceil(3) * 4 {
        bail!("token key signature is too large");
    }
    let sig_bytes = decode_b64_any(signature_b64)?;
    if sig_bytes.len() > MAX_TOKEN_KEY_SIGNATURE_LEN {
        bail!("token key signature is too large");
    }
    Ok(match key {
        TokenPublicKey::Ed25519(key) => {
            let sig_raw: [u8; 64] = match sig_bytes.as_slice().try_into() {
                Ok(v) => v,
                Err(_) => return Ok(false),
            };
            let sig = Signature::from_bytes(&sig_raw);
            // Strict verification rejects small-order public keys and signature R
            // values; ordinary RFC verification is malleable for such adversarial
            // keys, which matters because users paste the public key into the grant.
            key.verify_strict(message, &sig).is_ok()
        }
        TokenPublicKey::Rsa(key) => verify_rsa_signature(&key, message, &sig_bytes),
        TokenPublicKey::EcdsaP256(key) => match p256::ecdsa::DerSignature::from_bytes(&sig_bytes) {
            Ok(sig) => key.verify(message, &sig).is_ok(),
            Err(_) => false,
        },
        TokenPublicKey::EcdsaP384(key) => match p384::ecdsa::DerSignature::from_bytes(&sig_bytes) {
            Ok(sig) => key.verify(message, &sig).is_ok(),
            Err(_) => false,
        },
        TokenPublicKey::EcdsaP521(key) => match p521::ecdsa::DerSignature::from_bytes(&sig_bytes) {
            Ok(sig) => key.verify(message, &sig).is_ok(),
            Err(_) => false,
        },
        TokenPublicKey::SkEd25519 { key, application } => {
            let parsed = match parse_sk_signature(&sig_bytes) {
                Ok(v) => v,
                Err(_) => return Ok(false),
            };
            if parsed.alg != b"sk-ssh-ed25519@openssh.com" {
                return Ok(false);
            }
            let sig_raw: [u8; 64] = match parsed.material.try_into() {
                Ok(v) => v,
                Err(_) => return Ok(false),
            };
            let sig = Signature::from_bytes(&sig_raw);
            let signed =
                token_sk_signing_message(&application, parsed.flags, parsed.counter, message);
            key.verify_strict(&signed, &sig).is_ok()
        }
        TokenPublicKey::SkEcdsaP256 { key, application } => {
            let parsed = match parse_sk_signature(&sig_bytes) {
                Ok(v) => v,
                Err(_) => return Ok(false),
            };
            if parsed.alg != b"sk-ecdsa-sha2-nistp256@openssh.com" {
                return Ok(false);
            }
            let mut pos = 0usize;
            let (r, s) = match (
                read_ssh_mpint_fixed::<32>(parsed.material, &mut pos),
                read_ssh_mpint_fixed::<32>(parsed.material, &mut pos),
            ) {
                (Ok(r), Ok(s)) if pos == parsed.material.len() => (r, s),
                _ => return Ok(false),
            };
            let sig = match p256::ecdsa::Signature::from_scalars(r, s) {
                Ok(sig) => sig,
                Err(_) => return Ok(false),
            };
            let signed =
                token_sk_signing_message(&application, parsed.flags, parsed.counter, message);
            key.verify(&signed, &sig).is_ok()
        }
        TokenPublicKey::SkEcdsaP384 { key, application } => {
            let parsed = match parse_sk_signature(&sig_bytes) {
                Ok(v) => v,
                Err(_) => return Ok(false),
            };
            if parsed.alg != b"sk-ecdsa-sha2-nistp384@openssh.com" {
                return Ok(false);
            }
            let mut pos = 0usize;
            let (r, s) = match (
                read_ssh_mpint_fixed::<48>(parsed.material, &mut pos),
                read_ssh_mpint_fixed::<48>(parsed.material, &mut pos),
            ) {
                (Ok(r), Ok(s)) if pos == parsed.material.len() => (r, s),
                _ => return Ok(false),
            };
            let sig = match p384::ecdsa::Signature::from_scalars(r, s) {
                Ok(sig) => sig,
                Err(_) => return Ok(false),
            };
            let signed =
                token_sk_signing_message(&application, parsed.flags, parsed.counter, message);
            key.verify(&signed, &sig).is_ok()
        }
    })
}

fn random_urlsafe(len: usize) -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

impl AgentCore {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: Arc<SharedConfig>,
        config_dir: PathBuf,
        users_path: PathBuf,
        jwt: JwtKeys,
        pepper: String,
        docker: Arc<dyn DockerApi>,
        host: Arc<dyn HostExec>,
        gitsync: Arc<crate::gitsync::Gitsync>,
        audit_path: &Path,
    ) -> Result<Self> {
        if let Some(parent) = audit_path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(audit_path)
            .with_context(|| format!("opening justification log {}", audit_path.display()))?;
        let tokens_path = config_dir.join("tokens.json");
        let short_tokens_path = config_dir.join("short-tokens.json");
        Ok(Self {
            cfg,
            config_dir,
            users_path,
            jwt,
            throttle: LoginThrottle::new(),
            pepper,
            docker,
            runtime_probe: Mutex::new(None),
            runtime_probe_error: Mutex::new(None),
            runtime_users: Mutex::new(Vec::new()),
            host,
            gitsync,
            audit: Mutex::new(file),
            events: tokio::sync::broadcast::channel(256).0,
            monitor: Mutex::new(None),
            webhook_seen: Mutex::new(HashMap::new()),
            last_webhook_sync: Mutex::new(None),
            tokens: Mutex::new(TokenBook::load(tokens_path)),
            short_tokens: Mutex::new(ShortTokenMap::load(short_tokens_path)),
            passkey_registrations: Mutex::new(HashMap::new()),
            passkey_authentications: Mutex::new(HashMap::new()),
            token_key_challenges: Mutex::new(HashMap::new()),
        })
    }

    pub fn set_runtime_probe(
        &self,
        probe: Option<crate::docker::RuntimeProbe>,
        error: Option<String>,
    ) {
        *self.runtime_probe.lock().unwrap() = probe;
        *self.runtime_probe_error.lock().unwrap() = error;
    }

    pub fn set_runtime_users(&self, users: Vec<serde_json::Value>) {
        *self.runtime_users.lock().unwrap() = users;
    }

    /// Non-secret runtime capability summary for `/api/health` and status
    /// checks. The socket path is intentionally omitted.
    pub async fn runtime_status(&self) -> serde_json::Value {
        let cfg = self.cfg.get().await;
        serde_json::json!({
            "engine": cfg.runtime.engine,
            "mode": cfg.runtime.mode,
            "available": self.runtime_probe.lock().unwrap().is_some(),
            "probe": self.runtime_probe.lock().unwrap().clone(),
            "probe_error": self.runtime_probe_error.lock().unwrap().clone(),
            "socket_configured": !cfg.runtime_socket().is_empty(),
            "compose_command": cfg.runtime_compose_command(),
            "cli_command": cfg.runtime_cli_command(),
            "systemd_dependency": cfg.runtime_systemd_dependency(),
            "users": self.runtime_users.lock().unwrap().clone(),
        })
    }

    /// Internal (agent-side) justification — no token needed, the caller is
    /// the agent itself.
    pub fn justify_internal(&self, who: &str, verb: &str, detail: &str) {
        let rec = serde_json::json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "user": who,
            "internal": true,
            "verb": verb,
            "detail": detail,
        });
        let line = rec.to_string();
        let mut f = self.audit.lock().unwrap();
        if let Err(e) = f
            .write_all(line.as_bytes())
            .and_then(|_| f.write_all(b"\n"))
        {
            tracing::error!("justification log write failed: {e}");
        }
    }

    /// Run a configured command item internally (monitor auto-actions).
    /// Not reachable over the socket — no token required.
    pub fn exec_internal(
        self: &Arc<Self>,
        item: CommandItem,
        params: HashMap<String, String>,
        service: Option<String>,
        who: &str,
    ) -> String {
        let eid = uuid::Uuid::new_v4().to_string();
        self.justify_internal(
            who,
            &format!("exec:{}", item.title),
            service.as_deref().unwrap_or(""),
        );
        let (tx, mut rx) = mpsc::channel::<ServerMessage>(256);
        let eid2 = eid.clone();
        tokio::spawn(async move {
            let _ = exec::run_steps(item, params, tx, eid2).await;
        });
        // drain frames
        tokio::spawn(async move { while rx.recv().await.is_some() {} });
        eid
    }

    /// Build and start the monitor inside the agent (call once at startup).
    pub fn spawn_monitor(self: &Arc<Self>) -> Arc<crate::monitor::Monitor> {
        let m = crate::monitor::Monitor::new(
            self.cfg.clone(),
            self.docker.clone(),
            self.host.clone(),
            self.events.clone(),
            self.clone(),
        );
        *self.monitor.lock().unwrap() = Some(m.clone());
        let m2 = m.clone();
        tokio::spawn(async move { m2.run().await });
        m
    }

    fn peppered(&self, password: &str) -> String {
        if self.pepper.is_empty() {
            password.to_string()
        } else {
            format!("{}\u{1}{}", password, self.pepper)
        }
    }

    fn users_file(&self) -> Result<UsersFile> {
        if !self.users_path.exists() {
            return Ok(UsersFile::default());
        }
        let f = std::fs::File::open(&self.users_path)?;
        serde_yaml::from_reader(f).context("parsing users file")
    }

    fn write_users(&self, file: &UsersFile) -> Result<()> {
        users::write_users_atomic(&self.users_path, file)
    }

    /// Append a justification record. Never fails the op on I/O error but
    /// logs loudly — losing the trail silently would defeat the point.
    fn justify(&self, claims: &Claims, verb: &str, detail: &str) {
        let rec = serde_json::json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "user": claims.sub,
            "roles": claims.roles,
            "iat": claims.iat,
            "exp": claims.exp,
            "verb": verb,
            "detail": detail,
        });
        let line = rec.to_string();
        let mut f = self.audit.lock().unwrap();
        if let Err(e) = f
            .write_all(line.as_bytes())
            .and_then(|_| f.write_all(b"\n"))
        {
            tracing::error!("justification log write failed: {e}");
        }
    }

    /// Verify the justification token (signature + generation), confirm the
    /// user still exists in `users.yaml`, and log the request. The fresh
    /// user record is returned alongside the claims so role checks cannot
    /// rely on stale claims — a demoted admin loses agent privileges
    /// immediately, not when the token expires.
    fn justify_token(&self, token: &str, verb: &str, detail: &str) -> Result<(Claims, User)> {
        let (claims, user) = self.token_user(token)?;
        self.justify(&claims, verb, detail);
        Ok((claims, user))
    }

    /// Resolve a presented credential to the JWT it stands for. Minted
    /// agent tokens are 15-char opaque strings looked up in the short-token
    /// map; anything containing a `.` is treated as a JWT already.
    fn resolve_token(&self, token: &str) -> String {
        if token.contains('.') {
            return token.to_string();
        }
        self.short_tokens
            .lock()
            .unwrap()
            .map
            .get(token)
            .map(|s| s.jwt.clone())
            .unwrap_or_else(|| token.to_string())
    }

    /// Verify a caller-supplied credential (short token or JWT).
    fn verify_any(&self, token: &str) -> Option<Claims> {
        self.jwt.verify(&self.resolve_token(token))
    }

    /// Verify the justification token (signature + generation) and load the
    /// *fresh* user record — without writing a justification entry. Used by
    /// `precheck`/`scoped_user`, where the arm itself logs the op.
    pub(crate) fn token_user(&self, token: &str) -> Result<(Claims, User)> {
        let claims = self
            .verify_any(token)
            .ok_or_else(|| anyhow!("invalid justification token"))?;
        let file = self.users_file()?;
        let user = file
            .users
            .iter()
            .find(|u| u.name == claims.sub)
            .cloned()
            .ok_or_else(|| anyhow!("unknown user"))?;
        if claims.sv != user.token_version {
            bail!("token revoked (password changed)");
        }
        self.check_not_revoked(&claims)?;
        Ok((claims, user))
    }

    /// Minted tokens carry a `jti` registered in the token book; a revoked
    /// jti kills the token immediately, everywhere `token_user` runs.
    fn check_not_revoked(&self, claims: &Claims) -> Result<()> {
        if let Some(jti) = &claims.jti {
            let book = self.tokens.lock().unwrap();
            if book.is_revoked(jti) {
                bail!("token revoked");
            }
            // Key-bound grants are activation records, not bearer credentials.
            // They share their jti with activated child credentials so creation
            // ownership and revocation behave correctly; this claim is what
            // distinguishes a legitimately activated child from the never-
            // handed-out grant JWT.
            if !claims.key_activated
                && book
                    .records
                    .iter()
                    .any(|r| r.jti == *jti && r.public_key.is_some())
            {
                bail!("key-bound token requires challenge activation");
            }
        }
        Ok(())
    }

    /// Admin check against the *fresh* user record, not the signed claims —
    /// a compromised server may present an old token whose role set is stale.
    fn require_admin(user: &User) -> Result<()> {
        if user.roles.iter().any(|r| r == "admin") {
            Ok(())
        } else {
            bail!("admin role required")
        }
    }

    /// Verify the token (signature + generation), reload the fresh user,
    /// apply the token's scope, and return both. This is the *authoritative*
    /// user for agent-side authorization — narrower than the raw claims,
    /// never wider.
    fn scoped_user(&self, token: &str, cfg: &AppConfig) -> Result<(Claims, User)> {
        let (claims, mut user) = self.token_user(token)?;
        if let Some(scope) = &claims.scope {
            crate::auth::apply_token_scope(&mut user, scope, cfg.security.default_access);
            let created = self.services_created_by(&claims, cfg);
            crate::auth::grant_created_services(&mut user, &claims, &created);
        }
        Ok((claims, user))
    }

    /// Services whose meta was stamped with this token's `jti` — the basis
    /// for the `manage_created` scope grant and the `service_creates` cap.
    fn services_created_by(&self, claims: &Claims, cfg: &AppConfig) -> Vec<String> {
        let Some(jti) = claims.jti.as_deref() else {
            return vec![];
        };
        svc_ops::discover_services(cfg)
            .iter()
            .filter(|s| s.meta.created_by_token.as_deref() == Some(jti))
            .map(|s| s.name.clone())
            .collect()
    }

    /// For trust-root operations that must never run under a narrowed
    /// token: verify the token is *unscoped* and load the fresh user.
    /// A scoped (MCP/service/action) token cannot mutate users, list them,
    /// rotate keys, or change notifier config — scope only ever narrows.
    fn unscoped_admin(&self, token: &str) -> Result<(Claims, User)> {
        let (claims, user) = self.token_user(token)?;
        if claims.scope.is_some() {
            bail!("scoped tokens cannot perform this operation");
        }
        Self::require_admin(&user)?;
        Ok((claims, user))
    }

    /// Container-id → service authorization: resolve the owning compose
    /// project agent-side (same rule as `ContainerExec`) so arbitrary
    /// container ids cannot be read/touched by unrelated service users.
    /// Unmanaged containers are admin-only.
    async fn authorize_container(&self, cfg: &AppConfig, u: &User, container: &str) -> Result<()> {
        let project = self
            .docker
            .container_project(container)
            .await
            .context("inspect container")?;
        match project.as_deref() {
            Some(p) if svc_ops::get_service(cfg, p).is_ok() => {
                if crate::permissions::can_access_service(u, p, cfg.security.default_access) {
                    Ok(())
                } else {
                    bail!("service access denied: {p}")
                }
            }
            _ => Self::require_admin(u),
        }
    }

    /// `scoped_user` + service-access check — mirrors the server's
    /// `require_service_access` so a compromised server cannot send the
    /// agent a verb for a service the token's user may not touch.
    fn justify_service(
        &self,
        cfg: &AppConfig,
        token: &str,
        service: &str,
    ) -> Result<(Claims, User)> {
        let (claims, user) = self.scoped_user(token, cfg)?;
        if !crate::permissions::can_access_service(&user, service, cfg.security.default_access) {
            bail!("service access denied: {service}");
        }
        Ok((claims, user))
    }

    /// `justify_service` for read-only file/config verbs (file tree,
    /// stat, download, compose read, unit read). When the scoped user
    /// lacks access, a token carrying `read_other_service_files` may
    /// still read — but only services the *fresh* (pre-scope) user could
    /// access, so the flag widens the token's service list without
    /// exceeding the user's own permissions. The file layer's
    /// privileged-file denylist applies unchanged.
    fn justify_service_files_read(
        &self,
        cfg: &AppConfig,
        token: &str,
        service: &str,
    ) -> Result<(Claims, User)> {
        let (claims, mut user) = self.token_user(token)?;
        let fresh = user.clone();
        if let Some(scope) = &claims.scope {
            crate::auth::apply_token_scope(&mut user, scope, cfg.security.default_access);
            let created = self.services_created_by(&claims, cfg);
            crate::auth::grant_created_services(&mut user, &claims, &created);
        }
        if crate::permissions::can_access_service(&user, service, cfg.security.default_access) {
            return Ok((claims, user));
        }
        let flagged = claims
            .scope
            .as_ref()
            .map(|s| s.read_other_service_files)
            .unwrap_or(false);
        if flagged
            && crate::permissions::can_access_service(&fresh, service, cfg.security.default_access)
        {
            return Ok((claims, user));
        }
        bail!("service access denied: {service}");
    }

    /// Enforce a token scope's `ops` allowlist: when present, the verb's
    /// operation category must be listed. Unscoped tokens are unaffected.
    fn enforce_ops(&self, token: &str, op: Option<&'static str>) -> Result<()> {
        let claims = self
            .verify_any(token)
            .ok_or_else(|| anyhow!("invalid token"))?;
        let Some(ops) = claims.scope.as_ref().and_then(|s| s.ops.as_ref()) else {
            return Ok(());
        };
        match op {
            Some(o) if ops.iter().any(|x| x == o) => Ok(()),
            _ => bail!("token scope does not permit this operation"),
        }
    }

    /// Enforce a token scope's `service_creates` cap: count services whose
    /// meta was stamped with this token's `jti` and refuse once the cap is
    /// reached. Unscoped/unlimited tokens are unaffected.
    fn enforce_service_create_cap(&self, cfg: &AppConfig, claims: &Claims) -> Result<()> {
        let Some(limit) = claims.scope.as_ref().and_then(|s| s.service_creates) else {
            return Ok(());
        };
        if claims.jti.is_none() {
            bail!("scoped token missing jti");
        }
        let created = self.services_created_by(claims, cfg).len();
        if created >= limit as usize {
            bail!("service creation limit reached ({limit})");
        }
        Ok(())
    }

    /// Enforce a token scope's `create_domain` on compose content: every
    /// public hostname the file declares (router labels, domain-ish env
    /// vars) must equal the allowed domain or be a subdomain of it.
    /// `None` = unrestricted.
    fn enforce_create_domain(domain: Option<&str>, content: &str) -> Result<()> {
        let Some(domain) = domain else { return Ok(()) };
        let parsed = crate::compose::parse_check(content)?;
        for d in crate::compose::declared_domains(&parsed) {
            if d != domain && !d.ends_with(&format!(".{domain}")) {
                bail!("domain '{d}' is outside the token's create domain '{domain}'");
            }
        }
        Ok(())
    }

    fn require_feature(user: &User, ok: bool, what: &str) -> Result<()> {
        if user.is_admin() || ok {
            Ok(())
        } else {
            bail!("{what} required")
        }
    }

    /// Agent-side mirror of the server's per-verb authorization for
    /// [`SyncVerb`]s. Runs before the verb body; each arm's `justify_*`
    /// still produces the justification-log entry.
    fn precheck(&self, cfg: &AppConfig, verb: &SyncVerb, token: &str) -> Result<Option<User>> {
        let out = self.precheck_inner(cfg, verb, token)?;
        self.enforce_ops(token, sync_verb_op(verb))?;
        Ok(out)
    }

    fn precheck_inner(
        &self,
        cfg: &AppConfig,
        verb: &SyncVerb,
        token: &str,
    ) -> Result<Option<User>> {
        use crate::users::UserFeatures as F;
        let feat = |f: fn(&F) -> bool, u: &User| f(&u.features);
        match verb {
            // ---- writes / mutations: feature + service access ----
            SyncVerb::FileWrite { service, .. }
            | SyncVerb::FileMkdir { service, .. }
            | SyncVerb::FileRename { service, .. }
            | SyncVerb::FileCopy { service, .. }
            | SyncVerb::FileDelete { service, .. } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                Self::require_feature(&u, feat(|f| f.edit_files, &u), "edit_files")?;
                Ok(Some(u))
            }
            SyncVerb::MetaWrite { service, meta } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                // meta.yaml can carry monitoring/backup config — require the
                // matching feature, and admin when exec actions are present.
                if let Some(m) = &meta.monitoring {
                    crate::api::services::validate_monitoring_cfg(m, cfg)
                        .map_err(|e| anyhow!(e))?;
                    Self::require_feature(
                        &u,
                        feat(|f| f.manage_monitoring, &u) || feat(|f| f.edit_compose, &u),
                        "manage_monitoring",
                    )?;
                    if crate::api::services::monitoring_has_exec_actions(m) {
                        Self::require_admin(&u)?;
                    }
                }
                if meta.backup.is_some() {
                    Self::require_feature(&u, feat(|f| f.manage_backup, &u), "manage_backup")?;
                }
                Ok(Some(u))
            }
            SyncVerb::ComposeWrite { service, .. } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                Self::require_feature(&u, feat(|f| f.edit_compose, &u), "edit_compose")?;
                Ok(Some(u))
            }
            SyncVerb::MonitoringPut { service, cfg: m } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                Self::require_feature(
                    &u,
                    feat(|f| f.manage_monitoring, &u) || feat(|f| f.edit_compose, &u),
                    "manage_monitoring",
                )?;
                if crate::api::services::monitoring_has_exec_actions(m) {
                    Self::require_admin(&u)?;
                }
                Ok(Some(u))
            }
            SyncVerb::BackupPut { service, cfg: b } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                Self::require_feature(&u, feat(|f| f.manage_backup, &u), "manage_backup")?;
                crate::backup::validate_dumps(&b.stdin_dumps)?;
                Ok(Some(u))
            }
            SyncVerb::BackupProvision { service } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                Self::require_feature(&u, feat(|f| f.manage_backup, &u), "manage_backup")?;
                Ok(Some(u))
            }
            SyncVerb::ComposeSync { service, .. } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                Self::require_feature(&u, u.has_role("operator"), "operator role")?;
                Ok(Some(u))
            }
            // ---- reads on a service: access check only ----
            SyncVerb::ServiceGet { name } => {
                self.justify_service(cfg, token, name).map(|x| Some(x.1))
            }
            // Read-only file/config verbs additionally honor the
            // `read_other_service_files` scope flag.
            SyncVerb::FileNode { service, .. }
            | SyncVerb::FileStat { service, .. }
            | SyncVerb::ComposeRead { service }
            | SyncVerb::UnitFileRead { service } => self
                .justify_service_files_read(cfg, token, service)
                .map(|x| Some(x.1)),
            SyncVerb::GitRepos { service }
            | SyncVerb::GitStatus { service, .. }
            | SyncVerb::GitLog { service, .. }
            | SyncVerb::GitBranches { service, .. }
            | SyncVerb::GitDiff { service, .. }
            | SyncVerb::ProjectContainers { service }
            | SyncVerb::ProjectVolumes { service }
            | SyncVerb::UnitCheck { service }
            | SyncVerb::UnitRender { service }
            | SyncVerb::MonitoringGet { service }
            | SyncVerb::BackupGet { service }
            | SyncVerb::BackupCheck { service }
            | SyncVerb::BackupLs { service, .. }
            | SyncVerb::BackupSnapshots { service } => {
                self.justify_service(cfg, token, service).map(|x| Some(x.1))
            }
            // ---- systemd surface: operator, like the server ----
            // `ListUnits` backs the operator-only systemd API; `Journal`
            // allows operators (group-scoped unless admin) plus any user
            // with access to the service owning the unit or its backup
            // units — mirroring the server's per-service journal gate.
            SyncVerb::ListUnits { .. } => {
                let (_c, u) = self.scoped_user(token, cfg)?;
                Self::require_feature(&u, u.has_role("operator"), "operator role")?;
                Ok(Some(u))
            }
            SyncVerb::Journal { unit, .. } => {
                let (_c, u) = self.scoped_user(token, cfg)?;
                authorize_journal_unit(cfg, &u, unit)?;
                Ok(Some(u))
            }
            // `UnitState`/`UnitPathExists` also back the unit summary shown
            // in service list/detail — reachable with plain service access —
            // so allow either operator, or access to the matching service.
            SyncVerb::UnitState { unit } | SyncVerb::UnitPathExists { unit } => {
                let (_c, u) = self.scoped_user(token, cfg)?;
                let svc = unit.strip_suffix(".service").unwrap_or(unit);
                if u.has_role("operator")
                    || crate::permissions::can_access_service(&u, svc, cfg.security.default_access)
                {
                    return Ok(Some(u));
                }
                bail!("operator role required")
            }
            // ---- execution cancel: same gate as running command items ----
            SyncVerb::ExecCancel { .. } => {
                let (_c, u) = self.scoped_user(token, cfg)?;
                Self::require_feature(
                    &u,
                    u.features.run_commands || u.has_role("operator"),
                    "run_commands",
                )?;
                Ok(Some(u))
            }
            // ---- gitops surface is admin-only server-side ----
            SyncVerb::GitSyncRun | SyncVerb::GitSyncPush | SyncVerb::GitSyncStatus => {
                let (_c, u) = self.scoped_user(token, cfg)?;
                Self::require_admin(&u)?;
                Ok(Some(u))
            }
            _ => Ok(None),
        }
    }

    /// Same mirror for [`ExecVerb`]s.
    async fn precheck_exec(&self, cfg: &AppConfig, verb: &ExecVerb, token: &str) -> Result<User> {
        let u = self.precheck_exec_inner(cfg, verb, token).await?;
        self.enforce_ops(token, exec_verb_op(verb))?;
        Ok(u)
    }

    async fn precheck_exec_inner(
        &self,
        cfg: &AppConfig,
        verb: &ExecVerb,
        token: &str,
    ) -> Result<User> {
        use crate::users::UserFeatures as F;
        let feat = |f: fn(&F) -> bool, u: &User| f(&u.features);
        match verb {
            ExecVerb::Compose { service, .. } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                Self::require_feature(&u, u.has_role("operator"), "operator role")?;
                Ok(u)
            }
            ExecVerb::SectionItem { section, item, .. } => {
                let (_c, u) = self.scoped_user(token, cfg)?;
                // mirror api::commands_api::authorized_item on the fresh user
                if !u.is_admin() && !u.features.run_commands {
                    bail!("run_commands required");
                }
                let section_cfg = cfg
                    .sections
                    .get(*section)
                    .ok_or_else(|| anyhow!("invalid section index"))?;
                if let Some(r) = &section_cfg.required_role {
                    if !u.has_role(r) {
                        bail!("forbidden");
                    }
                }
                let it = section_cfg
                    .items
                    .get(*item)
                    .ok_or_else(|| anyhow!("invalid item index"))?;
                if let Some(r) = &it.required_role {
                    if !u.has_role(r) {
                        bail!("forbidden");
                    }
                }
                Ok(u)
            }
            ExecVerb::SystemdCommand { target, .. } | ExecVerb::SystemdRestart { target } => {
                let (_c, u) = self.scoped_user(token, cfg)?;
                Self::require_feature(&u, u.has_role("operator"), "operator role")?;
                // Mirror the server: non-admin operators may touch units
                // covered by a configured group, plus the unit of a
                // service they can access (`<svc>.service`).
                if let SystemdTarget::Unit(unit) = target {
                    let own_unit = unit
                        .strip_suffix(".service")
                        .filter(|s| svc_ops::get_service(cfg, s).is_ok())
                        .map(|s| {
                            crate::permissions::can_access_service(
                                &u,
                                s,
                                cfg.security.default_access,
                            )
                        })
                        .unwrap_or(false);
                    if !u.is_admin() && !own_unit && !unit_in_group(cfg, unit) {
                        bail!("unit outside configured systemd groups");
                    }
                }
                Ok(u)
            }
            ExecVerb::UnitRegen { service, .. } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                Self::require_feature(&u, feat(|f| f.edit_compose, &u), "edit_compose")?;
                Ok(u)
            }
            ExecVerb::UnitWrite { service, .. } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                let needed = cfg.security.unit_edit_requires.clone();
                let feature_ok = u.features.edit_units && needed != "admin";
                if !u.has_role(&needed) && !feature_ok {
                    bail!("{needed} required");
                }
                Ok(u)
            }
            ExecVerb::GitClone { service, .. } | ExecVerb::GitOp { service, .. } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                Self::require_feature(&u, feat(|f| f.edit_files, &u), "edit_files")?;
                Ok(u)
            }
            ExecVerb::BackupRun { service } | ExecVerb::BackupForget { service } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                Self::require_feature(&u, feat(|f| f.manage_backup, &u), "manage_backup")?;
                Ok(u)
            }
            ExecVerb::BackupRestore { service, .. } => {
                let (_c, u) = self.justify_service(cfg, token, service)?;
                let unrestricted = u.compose_policy.as_deref() == Some("unrestricted");
                Self::require_feature(&u, unrestricted, "admin or unrestricted policy")?;
                Ok(u)
            }
            ExecVerb::ServiceCreate { .. } => {
                let (c, u) = self.scoped_user(token, cfg)?;
                Self::require_feature(&u, feat(|f| f.create_services, &u), "create_services")?;
                self.enforce_service_create_cap(cfg, &c)?;
                Ok(u)
            }
            ExecVerb::ServiceDelete { name, .. } => {
                let (_c, u) = self.justify_service(cfg, token, name)?;
                Self::require_admin(&u)?;
                Ok(u)
            }
            // Passive log streams still get the container→service check:
            // a compromised server could feed any container id here.
            ExecVerb::ContainerLogs { id, .. } => {
                let (_c, u) = self.scoped_user(token, cfg)?;
                self.authorize_container(cfg, &u, id).await?;
                Ok(u)
            }
            // Free-form docker exec: `exec_containers` feature (or admin),
            // then the container's owning service from its compose project
            // label — resolved agent-side, so a compromised server cannot
            // relabel a foreign container into an allowed service.
            ExecVerb::ContainerExec { container, command } => {
                if command.is_empty() {
                    bail!("empty command");
                }
                let (claims, u) = self.scoped_user(token, cfg)?;
                Self::require_feature(&u, feat(|f| f.exec_containers, &u), "exec_containers")?;
                let project = self
                    .docker
                    .container_project(container)
                    .await
                    .context("inspect container")?;
                match project.as_deref() {
                    Some(p) if svc_ops::get_service(cfg, p).is_ok() => {
                        if !crate::permissions::can_access_service(
                            &u,
                            p,
                            cfg.security.default_access,
                        ) {
                            bail!("service access denied: {p}");
                        }
                    }
                    // No label / unknown project: unmanaged container —
                    // it isn't covered by per-service rights, admin only.
                    _ => Self::require_admin(&u)?,
                }
                // Authorized: record the argv the agent is about to run.
                // The exec title comes from the server; this line is the
                // authoritative one (attempts are already logged by
                // `justify_token` in `exec`).
                self.justify(
                    &claims,
                    "container_exec",
                    &format!(
                        "{container} (project: {}) : {}",
                        project.as_deref().unwrap_or("unmanaged"),
                        command.join(" ")
                    ),
                );
                Ok(u)
            }
            // Passive journal follow: same unit→service gate as the
            // synchronous `Journal` verb — operators (group-scoped) or
            // users with access to the owning service / its backup units.
            ExecVerb::JournalFollow { unit, .. } => {
                let (_c, u) = self.scoped_user(token, cfg)?;
                check_unit_name(unit)?;
                authorize_journal_unit(cfg, &u, unit)?;
                Ok(u)
            }
            ExecVerb::ImageLoad { .. } => {
                let (_c, u) = self.scoped_user(token, cfg)?;
                Self::require_feature(&u, feat(|f| f.push_images, &u), "push_images")?;
                Ok(u)
            }
        }
    }

    // ------------------------------------------------------------------
    // Passkeys and key-bound token activation
    // ------------------------------------------------------------------

    /// Build the WebAuthn relying-party verifier from the current config.
    /// Rebuilding per ceremony keeps config hot-reload semantics and is
    /// cheap compared with the authenticator interaction.
    fn webauthn(&self, cfg: &AppConfig) -> Result<Webauthn> {
        let wc = &cfg.security.webauthn;
        let origin_strings = if wc.origins.is_empty() {
            // Development default. When only rp_id is configured, assume the
            // production HTTPS origin of the same host; exact alternate
            // origins can always be listed explicitly.
            vec![wc
                .rp_id
                .as_deref()
                .map(|rp| format!("https://{rp}"))
                .unwrap_or_else(|| "http://localhost:8080".to_string())]
        } else {
            wc.origins.clone()
        };
        let mut origins = Vec::new();
        for o in &origin_strings {
            origins.push(Url::parse(o).with_context(|| format!("invalid webauthn origin '{o}'"))?);
        }
        let first = origins
            .first()
            .ok_or_else(|| anyhow!("webauthn has no origin"))?;
        let rp_id = wc
            .rp_id
            .clone()
            .or_else(|| first.host_str().map(str::to_string))
            .ok_or_else(|| anyhow!("webauthn rp_id could not be derived"))?;
        let rp_name = wc.rp_name.clone().unwrap_or_else(|| "DDM".to_string());
        let mut builder = WebauthnBuilder::new(&rp_id, first)
            .map_err(|e| anyhow!("invalid webauthn rp configuration: {e}"))?
            .rp_name(&rp_name)
            .allow_subdomains(wc.allow_subdomains)
            .allow_any_port(wc.allow_any_port);
        for extra in origins.iter().skip(1) {
            builder = builder.append_allowed_origin(extra);
        }
        builder
            .build()
            .map_err(|e| anyhow!("invalid webauthn configuration: {e}"))
    }

    fn passkey_user_uuid(name: &str) -> uuid::Uuid {
        uuid::Uuid::new_v5(
            &uuid::Uuid::NAMESPACE_URL,
            format!("ddm-user:{name}").as_bytes(),
        )
    }

    fn prune_passkey_states(&self) {
        let now = std::time::Instant::now();
        self.passkey_registrations
            .lock()
            .unwrap()
            .retain(|_, p| now.duration_since(p.created) < PASSKEY_CEREMONY_TTL);
        self.passkey_authentications
            .lock()
            .unwrap()
            .retain(|_, p| now.duration_since(p.created) < PASSKEY_CEREMONY_TTL);
    }

    fn passkey_views(user: &User) -> Vec<serde_json::Value> {
        user.passkeys
            .iter()
            .map(|p| {
                serde_json::json!({
                    "id": p.id,
                    "name": p.name,
                    "created_at": p.created_at,
                })
            })
            .collect()
    }

    /// Resolve which user's passkeys a management op targets. `for_user`
    /// naming someone else requires admin; naming the caller (or `None`)
    /// is plain self-service.
    fn passkey_target(&self, caller: &User, for_user: Option<&str>) -> Result<User> {
        match for_user {
            Some(name) if name != caller.name => {
                Self::require_admin(caller)?;
                let file = self.users_file()?;
                file.users
                    .iter()
                    .find(|u| u.name == name)
                    .cloned()
                    .ok_or_else(|| anyhow!("unknown user"))
            }
            _ => Ok(caller.clone()),
        }
    }

    async fn do_passkey_register_start(
        &self,
        token: &str,
        label: Option<String>,
        for_user: Option<&str>,
    ) -> Result<serde_json::Value> {
        let (claims, user) = self.token_user(token)?;
        if claims.scope.is_some() {
            bail!("scoped tokens cannot register passkeys");
        }
        self.justify(&claims, "passkey_register_start", &claims.sub);
        self.prune_passkey_states();
        let cfg = self.cfg.get().await;
        let wa = self.webauthn(&cfg)?;
        let target = self.passkey_target(&user, for_user)?;
        let exclude = if target.passkeys.is_empty() {
            None
        } else {
            Some(
                target
                    .passkeys
                    .iter()
                    .map(|p| p.credential.cred_id().clone())
                    .collect(),
            )
        };
        let (options, state) = wa
            .start_passkey_registration(
                Self::passkey_user_uuid(&target.name),
                &target.name,
                &target.name,
                exclude,
            )
            .map_err(|e| anyhow!("cannot start passkey registration: {e}"))?;
        let ceremony_id = uuid::Uuid::new_v4().to_string();
        let label = label
            .map(|n| n.trim().chars().take(80).collect::<String>())
            .filter(|n| !n.is_empty());
        {
            let mut pending = self.passkey_registrations.lock().unwrap();
            if pending.len() >= MAX_PENDING_PASSKEY_CEREMONIES
                || pending.values().filter(|p| p.user == user.name).count()
                    >= MAX_PENDING_PASSKEY_CEREMONIES_PER_USER
            {
                bail!("too many pending passkey ceremonies, try again later");
            }
            pending.insert(
                ceremony_id.clone(),
                PendingPasskeyRegistration {
                    user: target.name.clone(),
                    label,
                    state,
                    created: std::time::Instant::now(),
                },
            );
        }
        Ok(serde_json::json!({
            "ceremony_id": ceremony_id,
            "options": options,
        }))
    }

    async fn do_passkey_register_finish(
        &self,
        token: &str,
        ceremony_id: &str,
        credential_json: serde_json::Value,
    ) -> Result<serde_json::Value> {
        let (claims, user) = self.token_user(token)?;
        if claims.scope.is_some() {
            bail!("scoped tokens cannot register passkeys");
        }
        self.prune_passkey_states();
        let pending = self
            .passkey_registrations
            .lock()
            .unwrap()
            .remove(ceremony_id)
            .ok_or_else(|| anyhow!("unknown or expired passkey registration"))?;
        // The ceremony is bound to the user it was started for; an admin
        // may complete it on their behalf (provisioning a key for another
        // account), anyone else must be that user.
        if pending.user != user.name {
            Self::require_admin(&user).context("passkey registration belongs to another user")?;
        }
        let credential: RegisterPublicKeyCredential = serde_json::from_value(credential_json)
            .context("invalid passkey registration response")?;
        let cfg = self.cfg.get().await;
        let wa = self.webauthn(&cfg)?;
        let passkey = wa
            .finish_passkey_registration(&credential, &pending.state)
            .map_err(|e| anyhow!("passkey registration failed: {e}"))?;
        let id = users::passkey_id(passkey.cred_id());
        let mut file = self.users_file()?;
        // Credential ids are global identifiers: never let one key become
        // attached to two accounts, even if the browser/authenticator is
        // coerced into re-registering it.
        if file
            .users
            .iter()
            .any(|u| u.passkeys.iter().any(|p| p.id == id))
        {
            bail!("passkey is already registered");
        }
        let u = file
            .users
            .iter_mut()
            .find(|u| u.name == pending.user)
            .ok_or_else(|| anyhow!("unknown user"))?;
        u.passkeys.push(users::PasskeyEntry {
            id: id.clone(),
            name: pending.label.clone(),
            created_at: chrono::Utc::now().timestamp(),
            credential: passkey,
        });
        self.write_users(&file)?;
        self.justify(&claims, "passkey_register_finish", &id);
        let fresh = file
            .users
            .iter()
            .find(|u| u.name == pending.user)
            .ok_or_else(|| anyhow!("unknown user"))?;
        Ok(serde_json::json!({"passkeys": Self::passkey_views(fresh)}))
    }

    async fn do_passkeys_list(
        &self,
        token: &str,
        for_user: Option<&str>,
    ) -> Result<serde_json::Value> {
        let (claims, user) = self.token_user(token)?;
        if claims.scope.is_some() {
            bail!("scoped tokens cannot list passkeys");
        }
        let target = self.passkey_target(&user, for_user)?;
        Ok(serde_json::json!({"passkeys": Self::passkey_views(&target)}))
    }

    async fn do_passkey_delete(
        &self,
        token: &str,
        credential_id: &str,
        for_user: Option<&str>,
    ) -> Result<serde_json::Value> {
        let (claims, user) = self.token_user(token)?;
        if claims.scope.is_some() {
            bail!("scoped tokens cannot delete passkeys");
        }
        let target = self.passkey_target(&user, for_user)?;
        let mut file = self.users_file()?;
        let u = file
            .users
            .iter_mut()
            .find(|u| u.name == target.name)
            .ok_or_else(|| anyhow!("unknown user"))?;
        let before = u.passkeys.len();
        u.passkeys.retain(|p| p.id != credential_id);
        if u.passkeys.len() == before {
            bail!("passkey not found");
        }
        self.write_users(&file)?;
        self.justify(&claims, "passkey_delete", credential_id);
        let fresh = file
            .users
            .iter()
            .find(|u| u.name == target.name)
            .ok_or_else(|| anyhow!("unknown user"))?;
        Ok(serde_json::json!({"passkeys": Self::passkey_views(fresh)}))
    }

    async fn do_passkey_login_start(
        &self,
        name: &str,
        ip: Option<&str>,
    ) -> Result<serde_json::Value> {
        let ip_key = ip.map(|i| format!("ip:{i}"));
        let locked = self.throttle.is_locked(name)
            || ip_key
                .as_deref()
                .map(|k| self.throttle.is_locked(k))
                .unwrap_or(false);
        if locked {
            bail!("too many failed attempts, try again later");
        }
        self.prune_passkey_states();
        let file = self.users_file()?;
        let user = file
            .users
            .iter()
            .find(|u| u.name == name)
            .ok_or_else(|| anyhow!("passkey login unavailable"))?;
        if user.passkeys.is_empty() {
            bail!("passkey login unavailable");
        }
        let creds: Vec<_> = user.passkeys.iter().map(|p| p.credential.clone()).collect();
        let cfg = self.cfg.get().await;
        let wa = self.webauthn(&cfg)?;
        let (options, state) = wa
            .start_passkey_authentication(&creds)
            .map_err(|e| anyhow!("cannot start passkey login: {e}"))?;
        let ceremony_id = uuid::Uuid::new_v4().to_string();
        {
            let mut pending = self.passkey_authentications.lock().unwrap();
            let per_ip = ip
                .map(|caller| {
                    pending
                        .values()
                        .filter(|p| p.ip.as_deref() == Some(caller))
                        .count()
                })
                .unwrap_or(0);
            if pending.len() >= MAX_PENDING_PASSKEY_CEREMONIES
                || pending.values().filter(|p| p.user == user.name).count()
                    >= MAX_PENDING_PASSKEY_CEREMONIES_PER_USER
                || per_ip >= MAX_PENDING_PASSKEY_CEREMONIES_PER_IP
            {
                bail!("too many pending passkey ceremonies, try again later");
            }
            pending.insert(
                ceremony_id.clone(),
                PendingPasskeyAuthentication {
                    user: user.name.clone(),
                    ip: ip.map(str::to_string),
                    state,
                    created: std::time::Instant::now(),
                },
            );
        }
        Ok(serde_json::json!({
            "ceremony_id": ceremony_id,
            "options": options,
        }))
    }

    async fn do_passkey_login_finish(
        &self,
        ceremony_id: &str,
        credential_json: serde_json::Value,
        ip: Option<&str>,
        ua: Option<&str>,
    ) -> Result<serde_json::Value> {
        self.prune_passkey_states();
        let pending = self
            .passkey_authentications
            .lock()
            .unwrap()
            .remove(ceremony_id)
            .ok_or_else(|| anyhow!("unknown or expired passkey login"))?;
        let credential: PublicKeyCredential = serde_json::from_value(credential_json)
            .context("invalid passkey authentication response")?;
        let cfg = self.cfg.get().await;
        let wa = self.webauthn(&cfg)?;
        let result = match wa.finish_passkey_authentication(&credential, &pending.state) {
            Ok(r) => r,
            Err(e) => {
                self.throttle.record_failure(&pending.user);
                if let Some(i) = ip {
                    self.throttle.record_failure(&format!("ip:{i}"));
                }
                bail!("passkey authentication failed: {e}");
            }
        };
        let cred_id = users::passkey_id(result.cred_id());
        let mut file = self.users_file()?;
        let u = file
            .users
            .iter_mut()
            .find(|u| u.name == pending.user)
            .ok_or_else(|| anyhow!("unknown user"))?;
        let entry = u
            .passkeys
            .iter_mut()
            .find(|p| p.id == cred_id)
            .ok_or_else(|| anyhow!("passkey is not registered"))?;
        entry.credential.update_credential(&result);
        let user = u.clone();
        self.write_users(&file)?;
        self.throttle.record_success(&pending.user);
        self.issue_session(&user, ua, "passkey_login").await
    }

    /// Issue and register a normal browser/API session for an already
    /// authenticated user. Shared by password and passkey login.
    async fn issue_session(
        &self,
        user: &User,
        ua: Option<&str>,
        verb: &str,
    ) -> Result<serde_json::Value> {
        let cfg = self.cfg.get().await;
        let ttl = cfg.server.token_ttl_minutes.max(1) * 60;
        let jti = uuid::Uuid::new_v4().to_string();
        let token = self.jwt.issue_claims(
            &user.name,
            user.roles.clone(),
            ttl,
            None,
            user.token_version,
            Some(jti.clone()),
            false,
        )?;
        let claims = self.jwt.verify(&token).unwrap();
        {
            let mut book = self.tokens.lock().unwrap();
            let now = chrono::Utc::now();
            book.prune(now);
            book.records.push(TokenRecord {
                jti,
                user: user.name.clone(),
                iat: chrono::DateTime::from_timestamp(claims.iat, 0).unwrap_or(now),
                exp: chrono::DateTime::from_timestamp(claims.exp, 0).unwrap_or(now),
                services: None,
                actions: None,
                ops: None,
                service_creates: None,
                manage_created: false,
                create_domain: None,
                browser_login_denied: false,
                read_other_service_files: false,
                revoked: false,
                kind: "session".into(),
                name: None,
                roles: vec![],
                sv: 0,
                public_key: None,
                revoked_at: None,
                ua: ua.map(|s| s.chars().take(160).collect()),
            });
            if let Err(e) = book.save() {
                tracing::error!("token registry write failed: {e}");
            }
        }
        self.justify(&claims, verb, &user.name);
        let mut user = user.clone();
        // Never let the hash cross into the unprivileged process.
        user.password_hash.clear();
        Ok(serde_json::to_value(AuthResult {
            user,
            token,
            expires_at: claims.exp,
        })?)
    }

    /// Store a short opaque alias for a JWT and return the alias.
    fn insert_short_token(&self, jwt: &str, exp: i64) -> String {
        let mut book = self.short_tokens.lock().unwrap();
        let now = chrono::Utc::now().timestamp();
        book.map.retain(|_, s| s.exp > now);
        let out = loop {
            let s = random_urlsafe(15);
            if !book.map.contains_key(&s) {
                book.map.insert(
                    s.clone(),
                    ShortToken {
                        jwt: jwt.to_string(),
                        exp,
                    },
                );
                break s;
            }
        };
        if let Err(e) = book.save() {
            tracing::error!("short-token map write failed: {e}");
        }
        out
    }

    fn key_bound_scope(rec: &TokenRecord) -> Option<TokenScope> {
        let browser_login = rec.browser_login_denied.then_some(false);
        match (
            &rec.services,
            &rec.actions,
            &rec.ops,
            rec.service_creates,
            rec.manage_created,
            &rec.create_domain,
            browser_login,
            rec.read_other_service_files,
        ) {
            (None, None, None, None, false, None, None, false) => None,
            _ => Some(TokenScope {
                services: rec.services.clone(),
                actions: rec.actions.clone(),
                ops: rec.ops.clone(),
                service_creates: rec.service_creates,
                manage_created: rec.manage_created,
                create_domain: rec.create_domain.clone(),
                browser_login,
                read_other_service_files: rec.read_other_service_files,
            }),
        }
    }

    fn key_bound_record(&self, token_id: &str) -> Result<TokenRecord> {
        let book = self.tokens.lock().unwrap();
        let rec = book
            .records
            .iter()
            .find(|r| r.jti == token_id && r.public_key.is_some())
            .cloned()
            .ok_or_else(|| anyhow!("unknown key-bound token"))?;
        if rec.revoked {
            bail!("token revoked");
        }
        if rec.exp <= chrono::Utc::now() {
            bail!("token expired");
        }
        Ok(rec)
    }

    fn validate_key_bound_user(&self, rec: &TokenRecord) -> Result<User> {
        let file = self.users_file()?;
        let user = file
            .users
            .iter()
            .find(|u| u.name == rec.user)
            .cloned()
            .ok_or_else(|| anyhow!("unknown user"))?;
        if user.token_version != rec.sv {
            bail!("token revoked (password changed)");
        }
        Ok(user)
    }

    async fn do_token_key_challenge(&self, token_id: &str) -> Result<serde_json::Value> {
        let rec = self.key_bound_record(token_id)?;
        self.validate_key_bound_user(&rec)?;
        let mut challenge = vec![0u8; 32];
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut challenge);
        let challenge_id = uuid::Uuid::new_v4().to_string();
        {
            let now = std::time::Instant::now();
            let mut map = self.token_key_challenges.lock().unwrap();
            map.retain(|_, c| now.duration_since(c.created) < TOKEN_KEY_CHALLENGE_TTL);
            if map.len() >= MAX_PENDING_TOKEN_KEY_CHALLENGES
                || map.values().filter(|c| c.token_id == token_id).count()
                    >= MAX_PENDING_CHALLENGES_PER_TOKEN
            {
                bail!("too many pending token key challenges, try again later");
            }
            map.insert(
                challenge_id.clone(),
                PendingTokenKeyChallenge {
                    token_id: token_id.to_string(),
                    challenge: challenge.clone(),
                    created: now,
                },
            );
        }
        Ok(serde_json::json!({
            "challenge_id": challenge_id,
            "challenge": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge),
            "expires_in": TOKEN_KEY_CHALLENGE_TTL.as_secs(),
        }))
    }

    async fn do_token_key_login(
        &self,
        challenge_id: &str,
        signature_b64: &str,
    ) -> Result<serde_json::Value> {
        let pending = {
            let now = std::time::Instant::now();
            let mut map = self.token_key_challenges.lock().unwrap();
            map.retain(|_, c| now.duration_since(c.created) < TOKEN_KEY_CHALLENGE_TTL);
            map.remove(challenge_id)
        }
        .ok_or_else(|| anyhow!("unknown or expired challenge"))?;
        let rec = self.key_bound_record(&pending.token_id)?;
        let public_key = rec
            .public_key
            .as_deref()
            .ok_or_else(|| anyhow!("unknown key-bound token"))?;
        if !verify_token_key_signature(
            public_key,
            &token_key_signing_message(&pending.challenge),
            signature_b64,
        )? {
            bail!("invalid token key signature");
        }
        let fresh = self.validate_key_bound_user(&rec)?;
        let now_ts = chrono::Utc::now().timestamp();
        let remaining = rec.exp.timestamp() - now_ts;
        if remaining <= 0 {
            bail!("token expired");
        }
        // The key-bound grant itself is never bearer-usable. Redeeming a
        // signature mints a short-lived bearer credential carrying exactly the
        // grant's scope.
        let ttl = remaining.min(TOKEN_KEY_SESSION_TTL_SECS);
        let scope = Self::key_bound_scope(&rec);
        // A later demotion must narrow the snapshot: never resurrect a role
        // the user no longer has, even if the grant was minted earlier.
        // `User::has_role` matters here: admins implicitly hold operator
        // (and the other roles), and service-scoped grants deliberately
        // replace their admin role with operator at mint time. Exact-string
        // filtering would drop that operator role on activation.
        let roles: Vec<String> = rec
            .roles
            .iter()
            .filter(|r| fresh.has_role(r))
            .cloned()
            .collect();
        // Crucially, the activated credential carries the grant's original
        // jti. Creation caps and `manage_created` ownership are attributed by
        // token jti; minting a fresh jti on every activation would let a key
        // holder reset its creation count and lose access to services it had
        // just created. It also makes revocation of the key-bound grant apply
        // immediately to every activated credential.
        let jwt = self.jwt.issue_claims(
            &rec.user,
            roles.clone(),
            ttl,
            scope.clone(),
            fresh.token_version,
            Some(rec.jti.clone()),
            true,
        )?;
        let claims = self.jwt.verify(&jwt).unwrap();
        let short = self.insert_short_token(&jwt, claims.exp);
        self.justify(&claims, "token_key_login", &rec.jti);
        Ok(serde_json::json!({
            "token": short,
            "name": rec.user,
            "roles": roles,
            "expires_at": claims.exp,
        }))
    }

    // ------------------------------------------------------------------
    // Crypto ops — the trust root.
    // ------------------------------------------------------------------

    pub async fn crypto(&self, op: CryptoOp) -> Result<serde_json::Value> {
        match op {
            CryptoOp::Authenticate {
                name,
                password,
                ip,
                ua,
            } => {
                self.do_authenticate(&name, &password, ip.as_deref(), ua.as_deref())
                    .await
            }
            CryptoOp::PasskeyRegisterStart {
                token,
                name,
                for_user,
            } => {
                self.do_passkey_register_start(&token, name, for_user.as_deref())
                    .await
            }
            CryptoOp::PasskeyRegisterFinish {
                token,
                ceremony_id,
                credential,
            } => {
                self.do_passkey_register_finish(&token, &ceremony_id, credential)
                    .await
            }
            CryptoOp::PasskeysList { token, for_user } => {
                self.do_passkeys_list(&token, for_user.as_deref()).await
            }
            CryptoOp::PasskeyDelete {
                token,
                credential_id,
                for_user,
            } => {
                self.do_passkey_delete(&token, &credential_id, for_user.as_deref())
                    .await
            }
            CryptoOp::PasskeyLoginStart { name, ip } => {
                self.do_passkey_login_start(&name, ip.as_deref()).await
            }
            CryptoOp::PasskeyLoginFinish {
                ceremony_id,
                credential,
                ip,
                ua,
            } => {
                self.do_passkey_login_finish(&ceremony_id, credential, ip.as_deref(), ua.as_deref())
                    .await
            }
            CryptoOp::TokenKeyChallenge { token_id } => {
                self.do_token_key_challenge(&token_id).await
            }
            CryptoOp::TokenKeyLogin {
                challenge_id,
                signature,
            } => self.do_token_key_login(&challenge_id, &signature).await,
            CryptoOp::Verify { token } => {
                let claims = self
                    .verify_any(&token)
                    .ok_or_else(|| anyhow!("invalid token"))?;
                // The user record is authoritative and read fresh — a
                // deleted/disabled user's token dies immediately.
                let file = self.users_file()?;
                let user = file
                    .users
                    .iter()
                    .find(|u| u.name == claims.sub)
                    .cloned()
                    .ok_or_else(|| anyhow!("unknown user"))?;
                if claims.sv != user.token_version {
                    bail!("token revoked (password changed)");
                }
                self.check_not_revoked(&claims)?;
                let mut user = user;
                user.password_hash.clear();
                // Services stamped with this token's jti — the server
                // grants access to these when the scope asks for it.
                let cfg = self.cfg.get().await;
                let created_services = self.services_created_by(&claims, &cfg);
                Ok(
                    serde_json::json!({"claims": claims, "user": user, "created_services": created_services}),
                )
            }
            CryptoOp::Mint {
                token,
                ttl_minutes,
                services,
                actions,
                ops,
                service_creates,
                manage_created,
                create_domain,
                browser_login,
                read_other_service_files,
                name,
                public_key,
            } => {
                self.do_mint(
                    &token,
                    ttl_minutes,
                    services,
                    actions,
                    ops,
                    service_creates,
                    manage_created,
                    create_domain,
                    browser_login,
                    read_other_service_files,
                    name,
                    public_key,
                )
                .await
            }
            CryptoOp::TokenLogin { token } => self.do_token_login(&token).await,
            CryptoOp::Rotate { token } => {
                let (_claims, _user) = self.unscoped_admin(&token)?;
                self.justify(&_claims, "rotate", "");
                self.jwt.rotate();
                Ok(serde_json::json!(true))
            }
            CryptoOp::VerifyWebhook {
                sig256,
                gitlab_token,
                body,
            } => {
                let cfg = self.cfg.get().await;
                let g = &cfg.gitops;
                Ok(serde_json::json!(crate::gitsync::verify_webhook(
                    &g.webhook_secret,
                    &g.webhook_secret_env,
                    sig256.as_deref(),
                    gitlab_token.as_deref(),
                    &body,
                )))
            }
            CryptoOp::WebhookSync {
                sig256,
                gitlab_token,
                body,
            } => {
                let cfg = self.cfg.get().await;
                let g = &cfg.gitops;
                let ok = crate::gitsync::verify_webhook(
                    &g.webhook_secret,
                    &g.webhook_secret_env,
                    sig256.as_deref(),
                    gitlab_token.as_deref(),
                    &body,
                );
                if !ok {
                    bail!("invalid webhook signature");
                }
                // Replay protection: GitHub deliveries carry no timestamp,
                // so dedupe identical (signature, body) pairs for a window,
                // and rate-limit syncs so a captured/stolen delivery can't
                // keep the host in a git-fetch loop.
                {
                    use sha2::Digest;
                    let digest = hex::encode(sha2::Sha256::digest(&body));
                    let who = sig256
                        .clone()
                        .or_else(|| gitlab_token.clone())
                        .unwrap_or_default();
                    let key = format!("{who}:{digest}");
                    let mut seen = self.webhook_seen.lock().unwrap();
                    seen.retain(|_, t| t.elapsed() < std::time::Duration::from_secs(600));
                    if seen.insert(key, std::time::Instant::now()).is_some() {
                        bail!("duplicate webhook delivery");
                    }
                }
                {
                    let mut last = self.last_webhook_sync.lock().unwrap();
                    if last
                        .map(|t| t.elapsed() < std::time::Duration::from_secs(10))
                        .unwrap_or(false)
                    {
                        bail!("webhook rate limited");
                    }
                    *last = Some(std::time::Instant::now());
                }
                self.justify_internal("webhook", "gitsync", "");
                let gitsync = self.gitsync.clone();
                let cfga = cfg.clone();
                let dir = self.config_dir.clone();
                tokio::spawn(async move {
                    if let Err(e) = gitsync.sync(&cfga, &dir).await {
                        tracing::warn!("gitops webhook sync failed: {e:#}");
                    }
                });
                Ok(serde_json::json!(true))
            }
            CryptoOp::SetPassword {
                token,
                name,
                password,
                current_password,
            } => {
                self.do_set_password(&token, &name, &password, current_password.as_deref())
                    .await
            }
            CryptoOp::UsersList { token } => {
                let (_claims, _user) = self.unscoped_admin(&token)?;
                self.justify(&_claims, "users_list", "");
                let mut file = self.users_file()?;
                for u in &mut file.users {
                    u.password_hash.clear();
                }
                Ok(serde_json::to_value(file.users)?)
            }
            CryptoOp::UserMutate { token, op } => self.do_user_mutate(&token, op).await,
            CryptoOp::TokensList { token } => {
                let (claims, user) = self.token_user(&token)?;
                self.justify(&claims, "tokens_list", "");
                let book = self.tokens.lock().unwrap();
                let now = chrono::Utc::now();
                let mut recs: Vec<TokenRecord> = book
                    .records
                    .iter()
                    .filter(|r| {
                        // keep unexpired records plus recently revoked ones
                        // so the UI can show what was killed
                        r.exp > now || r.revoked
                    })
                    .filter(|r| user.is_admin() || r.user == claims.sub)
                    .cloned()
                    .collect();
                recs.sort_by_key(|r| r.iat);
                Ok(serde_json::to_value(recs)?)
            }
            CryptoOp::RevokeToken { token, jti } => {
                let (claims, user) = self.token_user(&token)?;
                let mut book = self.tokens.lock().unwrap();
                let rec = book
                    .records
                    .iter()
                    .find(|r| r.jti == jti)
                    .ok_or_else(|| anyhow!("token not found"))?;
                // Admins revoke anything; a user may revoke their own
                // tokens but only from an unscoped session — a scoped
                // (already-narrowed) token must not kill sibling tokens.
                let allowed = user.is_admin() || (claims.scope.is_none() && rec.user == claims.sub);
                if !allowed {
                    bail!("cannot revoke this token");
                }
                let slot = book.records.iter_mut().find(|r| r.jti == jti).unwrap();
                slot.revoked = true;
                slot.revoked_at = Some(chrono::Utc::now());
                book.save()?;
                self.justify(&claims, "token_revoke", &jti);
                Ok(serde_json::json!(true))
            }
            CryptoOp::RenameToken { token, jti, name } => {
                let (claims, user) = self.token_user(&token)?;
                let mut book = self.tokens.lock().unwrap();
                let rec = book
                    .records
                    .iter()
                    .find(|r| r.jti == jti)
                    .ok_or_else(|| anyhow!("token not found"))?;
                // Same rule as revoke: admins rename anything; a user may
                // rename their own records but only from an unscoped
                // session — a scoped token must not relabel siblings.
                let allowed = user.is_admin() || (claims.scope.is_none() && rec.user == claims.sub);
                if !allowed {
                    bail!("cannot rename this token");
                }
                let label = name
                    .map(|n| n.trim().chars().take(120).collect::<String>())
                    .filter(|n| !n.is_empty());
                let slot = book.records.iter_mut().find(|r| r.jti == jti).unwrap();
                slot.name = label;
                book.save()?;
                self.justify(&claims, "token_rename", &jti);
                Ok(serde_json::json!(true))
            }
            CryptoOp::SetupNeeded => {
                let file = self.users_file()?;
                Ok(serde_json::json!({ "needed": file.users.is_empty() }))
            }
            CryptoOp::SetupCreate { name, password } => {
                let mut file = self.users_file()?;
                if !file.users.is_empty() {
                    bail!("setup already completed — users exist");
                }
                if name.trim().is_empty() || name.len() > 64 {
                    bail!("invalid user name");
                }
                if password.len() < 8 {
                    bail!("password too short");
                }
                file.users.push(User {
                    name: name.clone(),
                    password_hash: users::hash_password(&self.peppered(&password))?,
                    roles: vec!["admin".to_string()],
                    access: vec![],
                    features: Default::default(),
                    compose_policy: None,
                    token_version: 0,
                    restrictions: Default::default(),
                    passkeys: vec![],
                });
                self.write_users(&file)?;
                self.justify_internal("setup", "user_create", &name);
                Ok(serde_json::json!(true))
            }
        }
    }

    async fn do_authenticate(
        &self,
        name: &str,
        password: &str,
        ip: Option<&str>,
        ua: Option<&str>,
    ) -> Result<serde_json::Value> {
        // Throttle first — the agent owns it, a hostile server can't skip
        // it. Per-username and per-IP buckets: the IP bound stops an
        // attacker rotating across usernames at full speed from one host.
        let ip_key = ip.map(|i| format!("ip:{i}"));
        let locked = self.throttle.is_locked(name)
            || ip_key
                .as_deref()
                .map(|k| self.throttle.is_locked(k))
                .unwrap_or(false);
        let file = self.users_file()?;
        let user = file.users.iter().find(|u| u.name == name);
        // Always one peppered argon2 verify to avoid a timing oracle.
        let ok = match user {
            Some(u) => users::verify_password(&self.peppered(password), &u.password_hash),
            None => users::verify_password(&self.peppered(password), &users::dummy_hash()),
        };
        // Throttle *failed* attempts only: at most 5 guesses per window
        // regardless of outcome, so guessing gains nothing — while a
        // correct password still works and clears the lockout. A hard
        // lockout would let any unauthenticated caller lock every account
        // out with 5 wrong guesses per minute (a trivial DoS).
        if !ok {
            if locked {
                bail!("too many failed attempts, try again later");
            }
            self.throttle.record_failure(name);
            if let Some(k) = &ip_key {
                self.throttle.record_failure(k);
            }
            bail!("invalid credentials");
        }
        self.throttle.record_success(name);
        let user = user.unwrap().clone();
        self.issue_session(&user, ua, "authenticate").await
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_mint(
        &self,
        parent: &str,
        ttl_minutes: Option<i64>,
        services: Option<Vec<String>>,
        actions: Option<Vec<String>>,
        ops: Option<Vec<String>>,
        service_creates: Option<u32>,
        manage_created: bool,
        create_domain: Option<String>,
        browser_login: Option<bool>,
        read_other_service_files: bool,
        name: Option<String>,
        public_key: Option<String>,
    ) -> Result<serde_json::Value> {
        let parent_claims = self
            .verify_any(parent)
            .ok_or_else(|| anyhow!("invalid parent token"))?;
        // The fresh user record is authoritative: a deleted user cannot
        // mint, and roles are intersected so a demoted user's children
        // cannot resurrect the old (wider) role set from stale claims.
        let file = self.users_file()?;
        let fresh = file
            .users
            .iter()
            .find(|u| u.name == parent_claims.sub)
            .ok_or_else(|| anyhow!("unknown user"))?;
        let now = chrono::Utc::now().timestamp();
        let remaining = parent_claims.exp - now;
        if remaining <= 0 {
            bail!("parent token expired");
        }
        let cfg = self.cfg.get().await;
        // Minted tokens may outlive the parent session — that is the point
        // of long-lived agent credentials. Lifetime is capped at 10 years;
        // revocation stays per-jti via the token book.
        let default_min = cfg.server.token_ttl_minutes.max(1);
        let ttl = ttl_minutes
            .unwrap_or(default_min)
            .clamp(1, MAX_MINT_TTL_MINUTES)
            * 60;
        // Intersect with the parent's scope — a child can only narrow.
        // The create_domain child must be the parent's domain or a
        // subdomain of it; an invalid requested domain is rejected.
        let parent_domain = parent_claims
            .scope
            .as_ref()
            .and_then(|s| s.create_domain.as_deref());
        let child_domain = match (parent_domain, create_domain.as_deref()) {
            (Some(p), Some(c)) => {
                let c = crate::auth::normalize_create_domain(c)
                    .ok_or_else(|| anyhow!("invalid create_domain"))?;
                if c != p && !c.ends_with(&format!(".{p}")) {
                    bail!("create_domain '{c}' is outside the parent's '{p}'");
                }
                Some(c)
            }
            (Some(p), None) => Some(p.to_string()),
            (None, Some(c)) => Some(
                crate::auth::normalize_create_domain(c)
                    .ok_or_else(|| anyhow!("invalid create_domain"))?,
            ),
            (None, None) => None,
        };
        // Browser-login permission narrows only: a parent that denied it
        // (`Some(false)`) forces the child off; otherwise the child's own
        // choice applies, defaulting to allowed. Stored as `Some(false)`
        // when denied, `None` when allowed — `Some(true)` is redundant.
        let parent_bl = parent_claims
            .scope
            .as_ref()
            .and_then(|s| s.browser_login)
            .unwrap_or(true);
        let child_bl = browser_login.unwrap_or(true) && parent_bl;
        let scope_bl = if child_bl { None } else { Some(false) };
        let scope = match (
            &parent_claims.scope,
            &services,
            &actions,
            &ops,
            &service_creates,
            manage_created,
            &child_domain,
            &scope_bl,
            read_other_service_files,
        ) {
            (None, None, None, None, None, false, None, None, false) => None,
            _ => Some(TokenScope {
                services: intersect(&parent_claims.scope, |s| &s.services, &services),
                actions: intersect(&parent_claims.scope, |s| &s.actions, &actions),
                ops: intersect(&parent_claims.scope, |s| &s.ops, &ops),
                service_creates: match (
                    parent_claims.scope.as_ref().and_then(|s| s.service_creates),
                    service_creates,
                ) {
                    (Some(p), Some(r)) => Some(p.min(r)),
                    (Some(p), None) => Some(p),
                    (None, r) => r,
                },
                // A scoped parent without the flag cannot pass it on.
                manage_created: manage_created
                    && parent_claims
                        .scope
                        .as_ref()
                        .map(|s| s.manage_created)
                        .unwrap_or(true),
                create_domain: child_domain.clone(),
                browser_login: scope_bl,
                // A scoped parent without the flag cannot pass it on.
                read_other_service_files: read_other_service_files
                    && parent_claims
                        .scope
                        .as_ref()
                        .map(|s| s.read_other_service_files)
                        .unwrap_or(true),
            }),
        };
        let mut roles: Vec<String> = parent_claims
            .roles
            .iter()
            .filter(|r| fresh.roles.contains(r))
            .cloned()
            .collect();
        // A service-scoped token can never be admin — `admin` bypasses
        // service-access rules and would void the scope entirely. But
        // admin *implies* operator, and core service operations (compose
        // actions, unit writes) require the operator role — so an
        // admin-minted service token keeps `operator` on its allowed
        // services. An explicit `actions` scope can still narrow it away.
        if let Some(s) = scope.as_ref().filter(|s| s.services.is_some()) {
            roles.retain(|r| r != "admin");
            // `fresh` (not the possibly-stale parent claims) decides —
            // a demoted admin must not smuggle operator back in. An
            // explicit `actions` list stays fully user-controlled.
            if s.actions.is_none()
                && fresh.roles.iter().any(|r| r == "admin")
                && !roles.iter().any(|r| r == "operator")
            {
                roles.push("operator".to_string());
            }
        }
        // A revoked parent must not mint children.
        self.check_not_revoked(&parent_claims)?;
        let key_normalized = match public_key.as_deref() {
            Some(k) => Some(parse_ssh_public_key(k)?.1),
            None => None,
        };
        let key_auth = key_normalized.is_some();
        let jti = uuid::Uuid::new_v4().to_string();
        let token = self.jwt.issue_claims(
            &parent_claims.sub,
            roles.clone(),
            ttl,
            scope.clone(),
            fresh.token_version,
            Some(jti.clone()),
            false,
        )?;
        let claims = self.jwt.verify(&token).unwrap();
        // Hand out a short opaque token instead of the JWT itself — agents
        // mix up long strings. Key-bound grants deliberately do not hand out
        // any bearer alias: only a fresh public-key challenge signature can
        // derive a short-lived API credential from the registered grant.
        let short = if key_auth {
            String::new()
        } else {
            self.insert_short_token(&token, claims.exp)
        };
        // Register the minted token so it can be listed and revoked.
        {
            let mut book = self.tokens.lock().unwrap();
            let now = chrono::Utc::now();
            book.prune(now);
            book.records.push(TokenRecord {
                jti: jti.clone(),
                user: parent_claims.sub.clone(),
                iat: chrono::DateTime::from_timestamp(claims.iat, 0).unwrap_or(now),
                exp: chrono::DateTime::from_timestamp(claims.exp, 0).unwrap_or(now),
                services: scope.as_ref().and_then(|s| s.services.clone()),
                actions: scope.as_ref().and_then(|s| s.actions.clone()),
                ops: scope.as_ref().and_then(|s| s.ops.clone()),
                service_creates: scope.as_ref().and_then(|s| s.service_creates),
                manage_created: scope.as_ref().map(|s| s.manage_created).unwrap_or(false),
                create_domain: scope.as_ref().and_then(|s| s.create_domain.clone()),
                browser_login_denied: !scope.as_ref().and_then(|s| s.browser_login).unwrap_or(true),
                read_other_service_files: scope
                    .as_ref()
                    .map(|s| s.read_other_service_files)
                    .unwrap_or(false),
                revoked: false,
                kind: if key_auth { "key-token" } else { "token" }.into(),
                name: name
                    .map(|n| n.trim().chars().take(80).collect::<String>())
                    .filter(|n| !n.is_empty()),
                roles: if key_auth { roles.clone() } else { vec![] },
                sv: if key_auth { fresh.token_version } else { 0 },
                public_key: key_normalized.clone(),
                revoked_at: None,
                ua: None,
            });
            if let Err(e) = book.save() {
                tracing::error!("token registry write failed: {e}");
            }
        }
        self.justify(&claims, "mint", &parent_claims.sub);
        Ok(serde_json::json!({
            "token": short,
            "expires_at": claims.exp,
            "jti": jti,
            "token_id": jti.clone(),
            "public_key_auth": key_auth,
        }))
    }

    /// Exchange a presented credential (short token or JWT) for a browser
    /// session. The resolved JWT is returned unchanged, so the session
    /// carries exactly the token's scopes — token-login can narrow use,
    /// never widen it. Tokens minted with `browser_login: false` are
    /// rejected here but keep working as API/MCP bearer credentials.
    async fn do_token_login(&self, token: &str) -> Result<serde_json::Value> {
        let jwt = self.resolve_token(token);
        let (claims, _user) = self.token_user(&jwt)?;
        if claims.scope.as_ref().and_then(|s| s.browser_login) == Some(false) {
            bail!("browser login is not allowed for this token");
        }
        self.justify(&claims, "token_login", &claims.sub);
        Ok(serde_json::json!({
            "token": jwt,
            "name": claims.sub,
            "roles": claims.roles,
            "expires_at": claims.exp,
        }))
    }

    async fn do_set_password(
        &self,
        token: &str,
        name: &str,
        password: &str,
        current: Option<&str>,
    ) -> Result<serde_json::Value> {
        let (claims, caller) = self.justify_token(token, "set_password", name)?;
        // Scoped tokens must not be able to escape their scope.
        if claims.scope.is_some() {
            bail!("scoped tokens cannot change passwords");
        }
        let admin = caller.roles.iter().any(|r| r == "admin");
        if !admin {
            if claims.sub != name {
                bail!("cannot change another user's password");
            }
            let file = self.users_file()?;
            let u = file
                .users
                .iter()
                .find(|u| u.name == name)
                .ok_or_else(|| anyhow!("unknown user"))?;
            let cur = current.ok_or_else(|| anyhow!("current_password required"))?;
            if !users::verify_password(&self.peppered(cur), &u.password_hash) {
                bail!("current password incorrect");
            }
        }
        if password.len() < 8 {
            bail!("password too short");
        }
        let mut file = self.users_file()?;
        let u = file
            .users
            .iter_mut()
            .find(|u| u.name == name)
            .ok_or_else(|| anyhow!("unknown user"))?;
        u.password_hash = users::hash_password(&self.peppered(password))?;
        // Revoke every token issued before this change — including the
        // caller's own, which must re-authenticate with the new password.
        u.token_version = u.token_version.wrapping_add(1);
        self.write_users(&file)?;
        Ok(serde_json::json!(true))
    }

    async fn do_user_mutate(&self, token: &str, op: UserMut) -> Result<serde_json::Value> {
        let (claims, _caller) = self.unscoped_admin(token)?;
        self.justify(&claims, "user_mutate", "");
        let mut file = self.users_file()?;
        match op {
            UserMut::Create {
                name,
                password,
                roles,
                access,
                features,
                compose_policy,
                restrictions,
            } => {
                if file.users.iter().any(|u| u.name == name) {
                    bail!("user exists");
                }
                if password.len() < 8 {
                    bail!("password too short");
                }
                file.users.push(User {
                    name: name.clone(),
                    password_hash: users::hash_password(&self.peppered(&password))?,
                    roles,
                    access,
                    features: features.unwrap_or_default(),
                    compose_policy,
                    token_version: 0,
                    restrictions: restrictions.unwrap_or_default(),
                    passkeys: vec![],
                });
                let mut u = file.users.iter().find(|u| u.name == name).unwrap().clone();
                self.write_users(&file)?;
                u.password_hash.clear();
                Ok(serde_json::to_value(u)?)
            }
            UserMut::Update {
                name,
                roles,
                features,
                compose_policy,
                restrictions,
            } => {
                let u = file
                    .users
                    .iter_mut()
                    .find(|u| u.name == name)
                    .ok_or_else(|| anyhow!("unknown user"))?;
                if let Some(r) = roles {
                    u.roles = r;
                }
                if let Some(f) = features {
                    u.features = f;
                }
                if let Some(cp) = compose_policy {
                    u.compose_policy = cp;
                }
                if let Some(r) = restrictions {
                    u.restrictions = r;
                }
                let mut u = u.clone();
                self.write_users(&file)?;
                u.password_hash.clear();
                Ok(serde_json::to_value(u)?)
            }
            UserMut::Delete { name } => {
                if name == claims.sub {
                    bail!("cannot delete yourself");
                }
                file.users.retain(|u| u.name != name);
                self.write_users(&file)?;
                Ok(serde_json::Value::Null)
            }
            UserMut::SetAccess { name, access } => {
                let u = file
                    .users
                    .iter_mut()
                    .find(|u| u.name == name)
                    .ok_or_else(|| anyhow!("unknown user"))?;
                u.access = access;
                let mut u = u.clone();
                self.write_users(&file)?;
                u.password_hash.clear();
                Ok(serde_json::to_value(u)?)
            }
        }
    }

    // ------------------------------------------------------------------
    // Sync verbs
    // ------------------------------------------------------------------

    pub async fn call(&self, verb: SyncVerb, token: &str) -> Result<serde_json::Value> {
        let cfg = self.cfg.get().await;
        // Defense in depth: re-check authorization against the fresh,
        // scope-applied user — the server's gates alone are not the boundary.
        let pre = self.precheck(&cfg, &verb, token)?;
        match verb {
            SyncVerb::ServicesList => {
                let (claims, mut user) = self.justify_token(token, "services_list", "")?;
                if let Some(scope) = &claims.scope {
                    crate::auth::apply_token_scope(&mut user, scope, cfg.security.default_access);
                    let created = self.services_created_by(&claims, &cfg);
                    crate::auth::grant_created_services(&mut user, &claims, &created);
                }
                let svcs: Vec<_> = svc_ops::discover_services(&cfg)
                    .into_iter()
                    .filter(|s| {
                        crate::permissions::can_access_service(
                            &user,
                            &s.name,
                            cfg.security.default_access,
                        )
                    })
                    .collect();
                Ok(serde_json::to_value(svcs)?)
            }
            SyncVerb::ServiceGet { name } => {
                self.justify_token(token, "service_get", &name)?;
                let svc = svc_ops::get_service(&cfg, &name)?;
                Ok(serde_json::to_value(svc)?)
            }
            SyncVerb::FileNode { service, path } => {
                self.justify_token(token, "file_node", &format!("{service}:{path}"))?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                let node = crate::files::read_node(&svc.dir, &path)?;
                Ok(serde_json::to_value(node)?)
            }
            SyncVerb::FileStat { service, path } => {
                self.justify_token(token, "file_stat", &format!("{service}:{path}"))?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                Ok(serde_json::to_value(crate::files::stat(&svc.dir, &path)?)?)
            }
            SyncVerb::FileWrite {
                service,
                path,
                content,
            } => {
                let (claims, _u) =
                    self.justify_token(token, "file_write", &format!("{service}:{path}"))?;
                if content.len() > MAX_FILE_WRITE {
                    bail!("file too large");
                }
                let svc = svc_ops::get_service(&cfg, &service)?;
                // The compose file carries a policy boundary — a raw file
                // write must enforce the same gates as `ComposeWrite`.
                let abs = crate::files::resolve(&svc.dir, &path)?;
                if Self::is_compose_file(&cfg, &svc, &abs)? {
                    let u = pre
                        .as_ref()
                        .ok_or_else(|| anyhow!("authorization state missing"))?;
                    self.guard_compose_write(&cfg, &svc.dir, &content, u)?;
                    Self::enforce_create_domain(
                        claims
                            .scope
                            .as_ref()
                            .and_then(|s| s.create_domain.as_deref()),
                        &content,
                    )?;
                }
                crate::files::write_file(&svc.dir, &path, &content)?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::FileMkdir { service, path } => {
                self.justify_token(token, "file_mkdir", &format!("{service}:{path}"))?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                crate::files::mkdir(&svc.dir, &path)?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::FileRename { service, from, to } => {
                self.justify_token(token, "file_rename", &format!("{service}:{from}"))?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                // Renaming *onto* the compose file would bypass the
                // policy-checked `FileWrite` gate.
                let to_abs = crate::files::resolve(&svc.dir, &to)?;
                let compose_abs = svc.dir.canonicalize()?.join(&cfg.paths.compose_file);
                if to_abs == compose_abs {
                    bail!("rename onto compose file denied — use the compose endpoint");
                }
                crate::files::rename(&svc.dir, &from, &to)?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::FileCopy { service, from, to } => {
                self.justify_token(token, "file_copy", &format!("{service}:{from}"))?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                // Copying *onto* the compose file would bypass the
                // policy-checked write gate.
                let to_abs = crate::files::resolve(&svc.dir, &to)?;
                if Self::is_compose_file(&cfg, &svc, &to_abs)? {
                    bail!("copy onto compose file denied — use the compose endpoint");
                }
                crate::files::copy(&svc.dir, &from, &to)?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::FileDelete { service, path } => {
                self.justify_token(token, "file_delete", &format!("{service}:{path}"))?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                crate::files::delete(&svc.dir, &path)?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::GitRepos { service } => {
                self.justify_token(token, "git_repos", &service)?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                Ok(serde_json::to_value(
                    crate::gitops::list_repos(&svc.dir).await,
                )?)
            }
            SyncVerb::GitStatus { service, path } => {
                self.justify_token(token, "git_status", &format!("{service}:{path}"))?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                let repo = crate::gitops::resolve_repo(&svc.dir, &path)?;
                Ok(serde_json::to_value(
                    crate::gitops::status(&repo, &svc.dir).await?,
                )?)
            }
            SyncVerb::GitLog { service, path, n } => {
                self.justify_token(token, "git_log", &format!("{service}:{path}"))?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                let repo = crate::gitops::resolve_repo(&svc.dir, &path)?;
                Ok(serde_json::to_value(crate::gitops::log(&repo, n).await?)?)
            }
            SyncVerb::GitBranches { service, path } => {
                self.justify_token(token, "git_branches", &format!("{service}:{path}"))?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                let repo = crate::gitops::resolve_repo(&svc.dir, &path)?;
                Ok(serde_json::to_value(crate::gitops::branches(&repo).await?)?)
            }
            SyncVerb::ExecCancel { execution_id } => {
                self.justify_token(token, "exec_cancel", &execution_id)?;
                crate::exec::request_cancel(&execution_id);
                Ok(serde_json::json!({ "cancelled": true }))
            }
            SyncVerb::GitDiff {
                service,
                path,
                base,
            } => {
                self.justify_token(token, "git_diff", &format!("{service}:{path}"))?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                let repo = crate::gitops::resolve_repo(&svc.dir, &path)?;
                Ok(
                    serde_json::json!({ "diff": crate::gitops::diff(&repo, base.as_deref()).await? }),
                )
            }
            SyncVerb::ProjectContainers { service } => {
                self.justify_token(token, "project_containers", &service)?;
                Ok(serde_json::to_value(
                    self.docker.project_containers(&service).await?,
                )?)
            }
            SyncVerb::ProjectVolumes { service } => {
                self.justify_token(token, "project_volumes", &service)?;
                Ok(serde_json::to_value(
                    self.docker.project_volumes(&service).await?,
                )?)
            }
            SyncVerb::ContainerHealth { id } => {
                self.justify_token(token, "container_health", &id)?;
                // Container ids are arbitrary input here — re-resolve the
                // owning service and check access (unmanaged = admin-only).
                let (_c, u) = self.scoped_user(token, &cfg)?;
                self.authorize_container(&cfg, &u, &id).await?;
                Ok(serde_json::to_value(
                    self.docker.container_health(&id).await?,
                )?)
            }
            SyncVerb::UnitFileRead { service } => {
                self.justify_token(token, "unit_read", &service)?;
                check_unit_name(&service)?;
                let p = crate::systemd::unit_path(&cfg, &service);
                let content = std::fs::read_to_string(&p).ok();
                Ok(serde_json::json!(content))
            }
            SyncVerb::UnitCheck { service } => {
                self.justify_token(token, "unit_check", &service)?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                Ok(serde_json::to_value(
                    crate::systemd::check_unit(&cfg, &self.host, &svc).await,
                )?)
            }
            SyncVerb::UnitState { unit } => {
                self.justify_token(token, "unit_state", &unit)?;
                check_unit_name(&unit)?;
                Ok(serde_json::to_value(
                    crate::systemd::unit_state(&self.host, &unit).await,
                )?)
            }
            SyncVerb::UnitPathExists { unit } => {
                self.justify_token(token, "unit_path_exists", &unit)?;
                check_unit_name(&unit)?;
                let p = crate::systemd::unit_path(&cfg, &unit);
                Ok(serde_json::json!(p.exists()))
            }
            SyncVerb::ListUnits { regex } => {
                self.justify_token(token, "list_units", &regex)?;
                Ok(serde_json::to_value(
                    crate::systemd::list_units_matching(&self.host, &regex).await?,
                )?)
            }
            SyncVerb::Journal {
                unit,
                lines,
                all,
                output,
            } => {
                self.justify_token(token, "journal", &unit)?;
                check_unit_name(&unit)?;
                let lines = if all { None } else { Some(lines.min(10_000)) };
                let output = output.as_deref().unwrap_or("cat");
                Ok(serde_json::to_value(
                    crate::systemd::journal_logs_opts(&self.host, &unit, lines, output).await?,
                )?)
            }
            SyncVerb::NotifierMut { op } => {
                let (_claims, _caller) = self.unscoped_admin(token)?;
                self.justify(&_claims, "notifier_mut", "");
                self.cfg
                    .mutate(move |c| {
                        match op {
                            NotifierMut::Add { notifier } => {
                                let id = notifier.id().to_string();
                                if c.monitoring.notifiers.iter().any(|x| x.id() == id) {
                                    bail!("notifier '{id}' already exists");
                                }
                                c.monitoring.notifiers.push(notifier);
                            }
                            NotifierMut::Update { id, patch } => {
                                let slot = c
                                    .monitoring
                                    .notifiers
                                    .iter_mut()
                                    .find(|x| x.id() == id)
                                    .ok_or_else(|| anyhow!("notifier not found"))?;
                                // Merge against the real stored notifier:
                                // secret fields left empty or "***" keep
                                // their existing values. Done here — the
                                // server only ever sees redacted config.
                                let old_v = serde_json::to_value(&*slot).unwrap_or_default();
                                let mut merged = patch.clone();
                                merge_notifier_secrets(&mut merged, Some(&old_v));
                                let n: crate::config::NotifierConfig =
                                    serde_json::from_value(merged)
                                        .map_err(|e| anyhow!("invalid notifier: {e}"))?;
                                if n.id() != id {
                                    bail!("id cannot be changed");
                                }
                                *slot = n;
                            }
                            NotifierMut::Delete { id } => {
                                let before = c.monitoring.notifiers.len();
                                c.monitoring.notifiers.retain(|x| x.id() != id);
                                if c.monitoring.notifiers.len() == before {
                                    bail!("notifier '{id}' not found");
                                }
                            }
                        }
                        Ok(())
                    })
                    .await?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::SectionsMut { op } => {
                let (_claims, _caller) = self.unscoped_admin(token)?;
                self.justify(&_claims, "sections_mut", "");
                self.cfg
                    .mutate(move |c| {
                        match op {
                            SectionMutOp::Add { section } => {
                                c.sections.push(section);
                            }
                            SectionMutOp::Update { index, section } => {
                                let slot = c
                                    .sections
                                    .get_mut(index)
                                    .ok_or_else(|| anyhow!("section index out of range"))?;
                                *slot = section;
                            }
                            SectionMutOp::Delete { index } => {
                                if index >= c.sections.len() {
                                    bail!("section index out of range");
                                }
                                c.sections.remove(index);
                            }
                            SectionMutOp::AddItem { section, item } => {
                                c.sections
                                    .get_mut(section)
                                    .ok_or_else(|| anyhow!("section index out of range"))?
                                    .items
                                    .push(item);
                            }
                            SectionMutOp::UpdateItem {
                                section,
                                index,
                                item,
                            } => {
                                let slot = c
                                    .sections
                                    .get_mut(section)
                                    .and_then(|s| s.items.get_mut(index))
                                    .ok_or_else(|| anyhow!("item index out of range"))?;
                                *slot = item;
                            }
                            SectionMutOp::DeleteItem { section, index } => {
                                let items = &mut c
                                    .sections
                                    .get_mut(section)
                                    .ok_or_else(|| anyhow!("section index out of range"))?
                                    .items;
                                if index >= items.len() {
                                    bail!("item index out of range");
                                }
                                items.remove(index);
                            }
                        }
                        Ok(())
                    })
                    .await?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::GitOpsPut { cfg: patch } => {
                let (_claims, _caller) = self.unscoped_admin(token)?;
                self.justify(&_claims, "gitops_put", "");
                self.cfg
                    .mutate(move |c| {
                        // Merge secret fields against the stored config —
                        // the server only sees redacted values ("***" or
                        // empty), which mean "keep the existing secret".
                        let old_v = serde_json::to_value(&c.gitops).unwrap_or_default();
                        let mut merged = patch.clone();
                        merge_gitops_secrets(&mut merged, Some(&old_v));
                        c.gitops = serde_json::from_value(merged)
                            .map_err(|e| anyhow!("invalid gitops config: {e}"))?;
                        Ok(())
                    })
                    .await?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::BackupCheck { service } => {
                self.justify_token(token, "backup_check", &service)?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                Ok(serde_json::to_value(
                    crate::backup::check(&cfg, &self.host, &svc).await,
                )?)
            }
            SyncVerb::BackupSnapshots { service } => {
                self.justify_token(token, "backup_snapshots", &service)?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                Ok(serde_json::to_value(
                    crate::backup::snapshots(&cfg, &self.host, &svc, &self.restic_bin(&cfg).await?)
                        .await?,
                )?)
            }
            SyncVerb::BackupLs {
                service,
                snapshot,
                path,
            } => {
                self.justify_token(
                    token,
                    "backup_ls",
                    &format!("{service}:{snapshot}:{}", path.as_deref().unwrap_or("/")),
                )?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                let bin = self.restic_bin(&cfg).await?;
                let script =
                    crate::backup::ls_script(&cfg, &svc, &bin, &snapshot, path.as_deref())?;
                let out = self.host.run("bash", &["-c".into(), script]).await?;
                if !out.success() {
                    bail!("restic ls failed: {}", out.stderr.trim());
                }
                // --json emits ndjson node objects, one per line.
                let entries: Vec<serde_json::Value> = out
                    .stdout
                    .lines()
                    .filter_map(|l| serde_json::from_str(l).ok())
                    .collect();
                Ok(serde_json::to_value(entries)?)
            }
            SyncVerb::MetaWrite { service, meta } => {
                self.justify_token(token, "meta_write", &service)?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                crate::runtime::validate_service_meta_runtime(&cfg, &meta)?;
                svc_ops::save_meta(&svc.dir, &meta)?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::ComposeRead { service } => {
                self.justify_token(token, "compose_read", &service)?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                Ok(serde_json::json!(crate::compose::read_compose(
                    &svc.compose_path
                )?))
            }
            SyncVerb::ComposeWrite { service, content } => {
                let (claims, _u) = self.justify_token(token, "compose_write", &service)?;
                crate::compose::parse_check(&content)?;
                Self::enforce_create_domain(
                    claims
                        .scope
                        .as_ref()
                        .and_then(|s| s.create_domain.as_deref()),
                    &content,
                )?;
                if content.len() > MAX_FILE_WRITE {
                    bail!("compose file too large");
                }
                let svc = svc_ops::get_service(&cfg, &service)?;
                let base = svc.compose_path.parent().map(|p| p.to_path_buf());
                // caller's own policy (put_compose applies this server-side)
                // in addition to the configured floor.
                if let Some(u) = &pre {
                    if let Some(p) = crate::api::services::effective_policy_for_user(&cfg, u) {
                        let violations = crate::policy::validate_compose_in_runtime(
                            &content,
                            &p,
                            base.as_deref(),
                            &crate::runtime::denied_socket_sources(&cfg),
                        );
                        if !violations.is_empty() {
                            let msg = violations
                                .iter()
                                .map(|v| format!("{}: {}", v.path, v.message))
                                .collect::<Vec<_>>()
                                .join("; ");
                            bail!("compose policy violations: {msg}");
                        }
                    }
                }
                self.enforce_policy_floor(&cfg, &content, base.as_deref())?;
                crate::compose::write_compose(&svc.compose_path, &content)?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::MonitoringGet { service } => {
                self.justify_token(token, "monitoring_get", &service)?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                Ok(serde_json::to_value(svc.meta.monitoring)?)
            }
            SyncVerb::MonitoringPut { service, cfg: m } => {
                self.justify_token(token, "monitoring_put", &service)?;
                crate::api::services::validate_monitoring_cfg(&m, &cfg).map_err(|e| anyhow!(e))?;
                let mut svc = svc_ops::get_service(&cfg, &service)?;
                svc.meta.monitoring = Some(m);
                svc_ops::save_meta(&svc.dir, &svc.meta)?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::BackupGet { service } => {
                self.justify_token(token, "backup_get", &service)?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                Ok(serde_json::to_value(svc.meta.backup)?)
            }
            SyncVerb::BackupPut { service, cfg: b } => {
                self.justify_token(token, "backup_put", &service)?;
                // stdin_dumps render unquoted into a root-run script —
                // structural validation + compose-service membership both
                // enforced here, fail closed.
                crate::backup::validate_dumps(&b.stdin_dumps)?;
                if !b.stdin_dumps.is_empty() {
                    let svc0 = svc_ops::get_service(&cfg, &service)?;
                    if let Ok(compose) = crate::compose::read_compose(&svc0.compose_path) {
                        crate::backup::validate_dump_services(&b.stdin_dumps, &compose)?;
                    }
                }
                let mut svc = svc_ops::get_service(&cfg, &service)?;
                svc.meta.backup = Some(b);
                svc_ops::save_meta(&svc.dir, &svc.meta)?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::BackupGlobalGet => {
                let (_claims, _caller) = self.unscoped_admin(token)?;
                self.justify(&_claims, "backup_global_get", "");
                let b = &cfg.backup;
                // repository_base/template and extra_env values may embed
                // credentials — report "***" (never the value) so the UI
                // can show "configured". `repository_base_display` keeps
                // the non-secret shape (scheme/host/path) visible.
                let extra_env: serde_json::Map<String, serde_json::Value> = b
                    .extra_env
                    .iter()
                    .map(|(k, v)| (k.clone(), serde_json::Value::String(backup_secret_view(v))))
                    .collect();
                Ok(serde_json::json!({
                    "enabled": b.enabled,
                    "scheduler": b.scheduler,
                    "on_calendar": b.on_calendar,
                    "excludes": b.excludes,
                    "retention": b.retention,
                    "repository_base": backup_secret_view(&b.repository_base),
                    "repository_base_display": crate::config::strip_url_creds(&b.repository_base),
                    "repository_template": b.repository_template.as_deref().map(backup_secret_view),
                    "restic_binary": b.restic_binary,
                    "extra_env": serde_json::Value::Object(extra_env),
                }))
            }
            SyncVerb::BackupGlobalPut { patch } => {
                let (_claims, _caller) = self.unscoped_admin(token)?;
                self.justify(&_claims, "backup_global_put", "");
                self.cfg
                    .mutate(move |c| {
                        apply_backup_global_patch(&mut c.backup, &patch)?;
                        Ok(())
                    })
                    .await?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::ResolveComposeBin => {
                self.justify_token(token, "resolve_compose_bin", "")?;
                Ok(serde_json::to_value(
                    crate::systemd::resolve_compose_bin(&cfg, &self.host).await?,
                )?)
            }
            SyncVerb::GitSyncStatus => {
                self.justify_token(token, "gitsync_status", "")?;
                Ok(serde_json::to_value(self.gitsync.status().await)?)
            }
            SyncVerb::GitSyncRun => {
                self.justify_token(token, "gitsync_run", "")?;
                self.gitsync.sync(&cfg, &self.config_dir).await?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::GitSyncPush => {
                self.justify_token(token, "gitsync_push", "")?;
                Ok(serde_json::to_value(
                    self.gitsync.push(&cfg, &self.config_dir).await?,
                )?)
            }
            SyncVerb::UnitRender { service } => {
                self.justify_token(token, "unit_render", &service)?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                Ok(serde_json::to_value(
                    crate::systemd::render_unit_for(&cfg, &self.host, &svc).await?,
                )?)
            }
            SyncVerb::MonitorStatusAll => {
                let (claims, mut user) = self.justify_token(token, "monitor_status", "")?;
                if let Some(scope) = &claims.scope {
                    crate::auth::apply_token_scope(&mut user, scope, cfg.security.default_access);
                    let created = self.services_created_by(&claims, &cfg);
                    crate::auth::grant_created_services(&mut user, &claims, &created);
                }
                let m = self.monitor.lock().unwrap().clone();
                match m {
                    Some(m) => {
                        let mut status = m.status().await;
                        if !user.is_admin() {
                            status.retain(|name, _| {
                                crate::permissions::can_access_service(
                                    &user,
                                    name,
                                    cfg.security.default_access,
                                )
                            });
                        }
                        Ok(serde_json::to_value(status)?)
                    }
                    None => Ok(serde_json::json!({})),
                }
            }
            SyncVerb::MonitorEvents => {
                let (claims, mut user) = self.justify_token(token, "monitor_events", "")?;
                if let Some(scope) = &claims.scope {
                    crate::auth::apply_token_scope(&mut user, scope, cfg.security.default_access);
                    let created = self.services_created_by(&claims, &cfg);
                    crate::auth::grant_created_services(&mut user, &claims, &created);
                }
                let m = self.monitor.lock().unwrap().clone();
                match m {
                    Some(m) => {
                        let mut events = m.events().await;
                        if !user.is_admin() {
                            events.retain(|e| {
                                crate::permissions::can_access_service(
                                    &user,
                                    &e.service,
                                    cfg.security.default_access,
                                )
                            });
                        }
                        Ok(serde_json::to_value(events)?)
                    }
                    None => Ok(serde_json::json!([])),
                }
            }
            SyncVerb::NotifyTest { id, message } => {
                let (_claims, _caller) = self.unscoped_admin(token)?;
                self.justify(&_claims, "notify_test", &id);
                // Fires real outbound webhooks to configured targets —
                // admin-only, unscoped tokens only (checked above).
                let n = cfg
                    .monitoring
                    .notifiers
                    .iter()
                    .find(|n| n.id() == id)
                    .cloned()
                    .ok_or_else(|| anyhow!("notifier not found"))?;
                let notif = crate::notify::Notification {
                    title: "[ddm] test".into(),
                    body: message,
                    service: "test".into(),
                    severity: "info".into(),
                };
                crate::notify::send(&n, &notif).await?;
                Ok(serde_json::json!(true))
            }
            SyncVerb::BackupProvision { service } => {
                self.justify_token(token, "backup_provision", &service)?;
                let svc = svc_ops::get_service(&cfg, &service)?;
                let bin = self.restic_bin(&cfg).await?;
                let cfg_dir = self.cfg.dir();
                let steps =
                    crate::backup::provision(&cfg, &self.host, &svc, &bin, &cfg_dir).await?;
                Ok(serde_json::to_value(steps)?)
            }
            SyncVerb::ContainerLogsCollect { id, tail, since } => {
                self.justify_token(token, "container_logs", &id)?;
                let (_c, u) = self.scoped_user(token, &cfg)?;
                self.authorize_container(&cfg, &u, &id).await?;
                use futures::StreamExt;
                let mut stream = self.docker.logs(&id, tail, since, false).await?;
                let mut out = vec![];
                while let Some(l) = stream.next().await {
                    if let Ok(l) = l {
                        out.push(l);
                    }
                }
                Ok(serde_json::to_value(out)?)
            }
            SyncVerb::ComposeSync { service, action } => {
                self.justify_token(token, "compose_sync", &format!("{service} {action}"))?;
                match action.as_str() {
                    "pull" | "up" | "down" | "restart" | "start" | "stop" => {}
                    other => bail!("compose action '{other}' not allowed"),
                }
                let svc = svc_ops::get_service(&cfg, &service)?;
                let compose_cmd = crate::runtime::compose_command(&cfg);
                let mut argv = compose_cmd.iter().skip(1).cloned().collect::<Vec<_>>();
                argv.push("-f".into());
                argv.push(
                    svc.compose_path
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .to_string(),
                );
                argv.push(action);
                let env = crate::runtime::service_compose_env(&cfg, &self.host, &svc.meta).await?;
                let out = tokio::process::Command::new(&compose_cmd[0])
                    .args(&argv)
                    .current_dir(&svc.dir)
                    .envs(env)
                    .output()
                    .await?;
                Ok(serde_json::json!(format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )))
            }
        }
    }

    // ------------------------------------------------------------------
    // File streaming (the bulk data plane — WebDAV PUT/GET)
    // ------------------------------------------------------------------
    //
    // Uploads and downloads are the only ops that move bulk bytes, so they
    // get a two-phase shape instead of the JSON `SyncVerb` channel:
    // authorize, hand back a handle, then stream. Authorization mirrors
    // `precheck`'s `FileWrite`/`FileNode` arms exactly — a second transport
    // must never become a second policy.

    /// Is `abs` the service's compose file? Compose files carry a policy
    /// boundary, so every write path (JSON file API, WebDAV PUT, rename
    /// target) has to recognize them.
    fn is_compose_file(cfg: &AppConfig, svc: &Service, abs: &Path) -> Result<bool> {
        Ok(abs == svc.dir.canonicalize()?.join(&cfg.paths.compose_file))
    }

    /// Enforce `edit_compose` + the caller's compose policy + the configured
    /// floor on a new compose file body. Shared by every write path so they
    /// cannot drift apart. `base_dir` is the directory containing the
    /// compose file (for resolving relative bind sources).
    fn guard_compose_write(
        &self,
        cfg: &AppConfig,
        base_dir: &std::path::Path,
        content: &str,
        user: &User,
    ) -> Result<()> {
        Self::require_feature(user, user.features.edit_compose, "edit_compose")?;
        if let Some(p) = crate::api::services::effective_policy_for_user(cfg, user) {
            let violations = crate::policy::validate_compose_in_runtime(
                content,
                &p,
                Some(base_dir),
                &crate::runtime::denied_socket_sources(cfg),
            );
            if !violations.is_empty() {
                let msg = violations
                    .iter()
                    .map(|v| format!("{}: {}", v.path, v.message))
                    .collect::<Vec<_>>()
                    .join("; ");
                bail!("compose policy violations: {msg}");
            }
        }
        crate::compose::parse_check(content)?;
        self.enforce_policy_floor(cfg, content, Some(base_dir))
    }

    /// Authorize a streaming upload and resolve its target. No payload is
    /// read until this returns, so a denied write never accepts bytes.
    pub async fn file_put_begin(
        &self,
        service: &str,
        path: &str,
        len: u64,
        token: &str,
    ) -> Result<PendingPut> {
        let cfg = self.cfg.get().await;
        let (claims, user) = self.scoped_user(token, &cfg)?;
        self.enforce_ops(token, Some("files"))?;
        if !crate::permissions::can_access_service(&user, service, cfg.security.default_access) {
            bail!("service access denied: {service}");
        }
        Self::require_feature(&user, user.features.edit_files, "edit_files")?;
        if len > cfg.webdav.max_upload_bytes {
            bail!("upload exceeds {} bytes", cfg.webdav.max_upload_bytes);
        }
        let svc = svc_ops::get_service(&cfg, service)?;
        let abs = crate::files::resolve(&svc.dir, path)?;
        if abs == svc.dir.canonicalize()? {
            bail!("refusing to overwrite the service directory itself");
        }
        if abs.is_dir() {
            bail!("'{path}' is a directory");
        }
        // The server's own view of the request is not trusted — record what
        // the agent is about to write, agent-side.
        self.justify(
            &claims,
            "file_put",
            &format!("{service}:{path} ({len} bytes)"),
        );
        Ok(PendingPut {
            svc,
            user,
            service: service.to_string(),
            path: path.to_string(),
            len,
            create_domain: claims.scope.as_ref().and_then(|s| s.create_domain.clone()),
        })
    }

    /// Stream the payload into a sibling temp file and commit it with an
    /// atomic rename. The compose-policy gate runs on the staged bytes
    /// before anything becomes visible under the final name.
    pub async fn file_put_stream(
        &self,
        cfg: &AppConfig,
        pending: PendingPut,
        reader: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> Result<crate::agent::proto::FileMeta> {
        let staged = crate::files::stage_write(
            &pending.svc.dir,
            &pending.path,
            reader,
            cfg.webdav.max_upload_bytes,
        )
        .await?;
        // A short body means the uploader disconnected mid-stream: never
        // commit a truncated file over a good one.
        if staged.written != pending.len {
            staged.abort();
            bail!(
                "incomplete upload: got {} of {} bytes",
                staged.written,
                pending.len
            );
        }
        if Self::is_compose_file(cfg, &pending.svc, &staged.abs)? {
            if staged.written > MAX_FILE_WRITE as u64 {
                staged.abort();
                bail!("compose file too large");
            }
            let content = match tokio::fs::read_to_string(&staged.tmp).await {
                Ok(c) => c,
                Err(e) => {
                    staged.abort();
                    return Err(e.into());
                }
            };
            if let Err(e) = self.guard_compose_write(cfg, &pending.svc.dir, &content, &pending.user)
            {
                staged.abort();
                return Err(e);
            }
            if let Err(e) = Self::enforce_create_domain(pending.create_domain.as_deref(), &content)
            {
                staged.abort();
                return Err(e);
            }
        }
        crate::files::commit_staged(staged)?;
        crate::files::stat(&pending.svc.dir, &pending.path)
    }

    /// Authorize a download and open the requested range. Returns the full
    /// metadata, how many bytes will follow, and the reader. `len == 0`
    /// means "to the end of the file".
    pub async fn file_get_begin(
        &self,
        service: &str,
        path: &str,
        offset: u64,
        len: u64,
        token: &str,
    ) -> Result<(crate::agent::proto::FileMeta, u64, tokio::fs::File)> {
        let cfg = self.cfg.get().await;
        let (claims, _user) = self.justify_service_files_read(&cfg, token, service)?;
        self.enforce_ops(token, Some("read"))?;
        let svc = svc_ops::get_service(&cfg, service)?;
        let meta = crate::files::stat(&svc.dir, path)?;
        if meta.kind != "file" {
            bail!("not a regular file");
        }
        let abs = crate::files::resolve(&svc.dir, path)?;
        let mut f = tokio::fs::File::open(&abs).await?;
        if offset > 0 {
            use tokio::io::AsyncSeekExt;
            f.seek(std::io::SeekFrom::Start(offset)).await?;
        }
        let available = meta.size.saturating_sub(offset);
        let sent = if len == 0 {
            available
        } else {
            len.min(available)
        };
        self.justify(
            &claims,
            "file_get",
            &format!("{service}:{path} [{offset}+{sent}]"),
        );
        Ok((meta, sent, f))
    }

    // ------------------------------------------------------------------
    // Container / volume file transfers
    // ------------------------------------------------------------------

    /// Volume counterpart of [`Self::authorize_container`]: a volume
    /// carrying a compose-project label is authorized like that service;
    /// anything else is admin-only.
    async fn authorize_volume(
        &self,
        cfg: &AppConfig,
        u: &User,
        name: &str,
    ) -> Result<crate::docker::VolumeInfo> {
        if name.is_empty()
            || name.len() > 255
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
            || !name.chars().next().unwrap().is_ascii_alphanumeric()
        {
            bail!("invalid volume name: {name}");
        }
        let info = self
            .docker
            .volume_info(name)
            .await?
            .with_context(|| format!("volume {name} not found"))?;
        match info.project.as_deref() {
            Some(p) if svc_ops::get_service(cfg, p).is_ok() => {
                if crate::permissions::can_access_service(u, p, cfg.security.default_access) {
                    Ok(info)
                } else {
                    bail!("service access denied: {p}")
                }
            }
            _ => {
                Self::require_admin(u)?;
                Ok(info)
            }
        }
    }

    /// Materialize a container/volume path into a payload file and return
    /// it for streaming — same contract as [`Self::file_get_begin`], plus
    /// the temp dir that owns the payload.
    pub async fn tar_get_begin(
        &self,
        service: &str,
        source: &TarSource,
        format: TarFormat,
        token: &str,
    ) -> Result<(
        crate::agent::proto::FileMeta,
        u64,
        tokio::fs::File,
        tempfile::TempDir,
    )> {
        let cfg = self.cfg.get().await;
        let (claims, user) = self.justify_service(&cfg, token, service)?;
        self.enforce_ops(token, Some("read"))?;
        let cap = cfg.webdav.max_upload_bytes;
        let tmp = tempfile::tempdir()?;
        let tar_path = tmp.path().join("payload.tar");
        match source {
            TarSource::Container { id, path } => {
                if !path.starts_with('/') {
                    bail!("container path must be absolute");
                }
                self.authorize_container(&cfg, &user, id).await?;
                let stream = self.docker.container_archive(id, path).await?;
                crate::tarops::spool_stream(stream, &tar_path, cap).await?;
                crate::tarops::ensure_plain_tar(&tar_path)?;
            }
            TarSource::Volume { name, path } => {
                let info = self.authorize_volume(&cfg, &user, name).await?;
                let rel = path.trim_start_matches('/');
                let abs = crate::files::resolve(Path::new(&info.mountpoint), rel)?;
                let md =
                    std::fs::metadata(&abs).with_context(|| format!("{name}:{path} not found"))?;
                let is_root = rel.is_empty();
                if md.is_dir() {
                    crate::tarops::tar_host_path(&abs, &tar_path, is_root)?;
                } else if md.is_file() {
                    crate::tarops::tar_host_path(&abs, &tar_path, false)?;
                } else {
                    bail!("not a regular file or directory");
                }
            }
        }
        // materialize the requested encoding
        let payload_path = match format {
            TarFormat::Tar => tar_path,
            TarFormat::Targz => crate::tarops::gzip_file(&tar_path)?,
            TarFormat::Raw => {
                let p = tmp.path().join("payload.bin");
                crate::tarops::extract_single_file(&tar_path, &p)?;
                p
            }
        };
        let size = std::fs::metadata(&payload_path)?.len();
        let f = tokio::fs::File::open(&payload_path).await?;
        self.justify(
            &claims,
            "tar_get",
            &format!("{service}:{source:?} {format:?} ({size} bytes)"),
        );
        Ok((
            crate::agent::proto::FileMeta {
                kind: "file".into(),
                size,
                mtime: chrono::Utc::now().timestamp(),
            },
            size,
            f,
            tmp,
        ))
    }

    /// Authorize a container/volume upload and resolve its destination —
    /// no payload is read until this returns.
    pub async fn tar_put_begin(
        &self,
        service: &str,
        source: &TarSource,
        format: TarFormat,
        len: u64,
        token: &str,
    ) -> Result<PendingTarPut> {
        let cfg = self.cfg.get().await;
        let (claims, user) = self.scoped_user(token, &cfg)?;
        self.enforce_ops(token, Some("files"))?;
        if !crate::permissions::can_access_service(&user, service, cfg.security.default_access) {
            bail!("service access denied: {service}");
        }
        Self::require_feature(&user, user.features.edit_files, "edit_files")?;
        if len > cfg.webdav.max_upload_bytes {
            bail!("upload exceeds {} bytes", cfg.webdav.max_upload_bytes);
        }
        let dest = match source {
            TarSource::Container { id, path } => {
                if !path.starts_with('/') || path == "/" {
                    bail!("container destination must be an absolute path below /");
                }
                self.authorize_container(&cfg, &user, id).await?;
                TarDest::Container {
                    id: id.clone(),
                    path: path.clone(),
                }
            }
            TarSource::Volume { name, path } => {
                let info = self.authorize_volume(&cfg, &user, name).await?;
                let rel = path.trim_start_matches('/');
                let abs = crate::files::resolve(Path::new(&info.mountpoint), rel)?;
                match format {
                    // tar formats extract into a directory
                    TarFormat::Tar | TarFormat::Targz => TarDest::VolumeDir { dir: abs },
                    // raw writes exactly one file at the resolved path
                    TarFormat::Raw => TarDest::VolumeFile { file: abs },
                }
            }
        };
        self.justify(
            &claims,
            "tar_put",
            &format!("{service}:{source:?} {format:?} ({len} bytes)"),
        );
        Ok(PendingTarPut { format, len, dest })
    }

    /// Consume the upload body and deliver it to the resolved destination.
    pub async fn tar_put_stream(
        &self,
        cfg: &AppConfig,
        pending: PendingTarPut,
        reader: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> Result<crate::agent::proto::FileMeta> {
        let tmp = tempfile::tempdir()?;
        let upload = tmp.path().join("upload.bin");
        let written = crate::tarops::spool_reader(reader, &upload, pending.len).await?;
        if written != pending.len {
            bail!("incomplete upload: got {written} of {} bytes", pending.len);
        }
        // normalize to a plain tar (or keep the raw file for Raw)
        let (tar_file, is_raw) = match pending.format {
            TarFormat::Raw => (upload, true),
            TarFormat::Tar => (upload, false),
            TarFormat::Targz => {
                let plain = tmp.path().join("payload.tar");
                crate::tarops::gunzip_tar(&upload, &plain)?;
                (plain, false)
            }
        };
        match &pending.dest {
            TarDest::Container { id, path } => {
                let to_archive = |f: tokio::fs::File| -> crate::docker::ArchiveStream {
                    let rs = tokio_util::io::ReaderStream::new(f);
                    Box::pin(futures::StreamExt::map(rs, |r| {
                        r.map_err(anyhow::Error::from)
                    }))
                };
                if is_raw {
                    // docker PUT archive always extracts a tar — wrap the
                    // single file so it lands at `path`.
                    let name = path
                        .rsplit('/')
                        .next()
                        .filter(|s| !s.is_empty())
                        .context("container destination has no file name")?;
                    let parent = path
                        .rsplit_once('/')
                        .map(|(p, _)| if p.is_empty() { "/" } else { p })
                        .unwrap_or("/");
                    let wrapped = tmp.path().join("single.tar");
                    crate::tarops::tar_single_file(&tar_file, name, &wrapped)?;
                    let f = tokio::fs::File::open(&wrapped).await?;
                    self.docker
                        .container_extract(id, parent, to_archive(f))
                        .await?;
                } else {
                    let f = tokio::fs::File::open(&tar_file).await?;
                    self.docker
                        .container_extract(id, path, to_archive(f))
                        .await?;
                }
            }
            TarDest::VolumeDir { dir } => {
                std::fs::create_dir_all(dir)?;
                crate::tarops::extract_tar_safe(&tar_file, dir, cfg.webdav.max_upload_bytes)?;
            }
            TarDest::VolumeFile { file } => {
                if let Some(parent) = file.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                // stage + rename so a failed copy never leaves a partial file
                let staged = file.with_extension("ddm-upload-tmp");
                std::fs::copy(&tar_file, &staged)?;
                std::fs::rename(&staged, file)?;
            }
        }
        Ok(crate::agent::proto::FileMeta {
            kind: "archive".into(),
            size: pending.len,
            mtime: chrono::Utc::now().timestamp(),
        })
    }

    // ------------------------------------------------------------------
    // Exec verbs — streamed as ServerMessage frames.
    // ------------------------------------------------------------------

    /// Build the command item for a verb and stream execution frames.
    /// Returns a receiver; the caller registers/forwards frames.
    pub async fn exec(
        self: &Arc<Self>,
        verb: ExecVerb,
        eid: String,
        title: String,
        token: &str,
    ) -> Result<mpsc::Receiver<ServerMessage>> {
        let (claims, _user) = self.justify_token(token, &title, "")?;
        let cfg = self.cfg.get().await;
        // Defense in depth: re-check the verb's authorization against the
        // fresh, scope-applied user before any command is assembled.
        let authorized = self.precheck_exec(&cfg, &verb, token).await?;
        let (tx, rx) = mpsc::channel::<ServerMessage>(256);
        let core = Arc::clone(self);
        tokio::spawn(async move {
            let _ = tx
                .send(ServerMessage::ExecutionStarted {
                    id: eid.clone(),
                    title: title.clone(),
                })
                .await;
            let ok = match core
                .exec_inner(&verb, &cfg, &eid, &tx, &authorized, &claims)
                .await
            {
                Ok(ok) => ok,
                Err(e) => {
                    let _ = tx
                        .send(ServerMessage::LogOutput {
                            id: eid.clone(),
                            text: format!("error: {e:#}\n"),
                            stream: "stderr".into(),
                        })
                        .await;
                    false
                }
            };
            let _ = tx
                .send(ServerMessage::ExecutionFinished {
                    id: eid,
                    success: ok,
                })
                .await;
        });
        Ok(rx)
    }

    async fn exec_inner(
        &self,
        verb: &ExecVerb,
        cfg: &AppConfig,
        eid: &str,
        tx: &mpsc::Sender<ServerMessage>,
        user: &User,
        claims: &Claims,
    ) -> Result<bool> {
        match verb {
            ExecVerb::Compose { service, op } => {
                let svc = svc_ops::get_service(cfg, service)?;
                let item = self.compose_item(cfg, &svc, op).await?;
                Ok(exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await)
            }
            ExecVerb::SectionItem {
                section,
                item,
                params,
            } => {
                let it = cfg
                    .sections
                    .get(*section)
                    .and_then(|s| s.items.get(*item))
                    .cloned()
                    .ok_or_else(|| anyhow!("unknown command item"))?;
                if it.on_host && matches!(cfg.paths.host_exec, crate::config::HostExecKind::Nsenter)
                {
                    let script = it
                        .command_sequence
                        .iter()
                        .map(|c| {
                            let args = exec::build_args(&c.args, params);
                            format!(
                                "cd {} && {} {}",
                                sq(&it.work_dir),
                                c.program,
                                args.iter().map(|a| sq(a)).collect::<Vec<_>>().join(" ")
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(" && ");
                    let wrapped = exec::host_shell_item(
                        &it.title,
                        &script,
                        cfg.paths.host_exec,
                        cfg.paths.nsenter_target,
                    );
                    Ok(exec::run_steps(wrapped, HashMap::new(), tx.clone(), eid.to_string()).await)
                } else {
                    Ok(exec::run_steps(it, params.clone(), tx.clone(), eid.to_string()).await)
                }
            }
            ExecVerb::SystemdCommand { target, command_id } => {
                let item = self.systemd_command_item(cfg, target, command_id).await?;
                Ok(exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await)
            }
            ExecVerb::SystemdRestart { target } => {
                let item = self.systemd_restart_item(cfg, target).await?;
                Ok(exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await)
            }
            ExecVerb::UnitRegen {
                service,
                enable,
                start,
            } => {
                let svc = svc_ops::get_service(cfg, service)?;
                let unit = crate::systemd::render_unit_for(cfg, &self.host, &svc).await?;
                crate::systemd::write_unit(cfg, &self.host, &svc, &unit).await?;
                let uname = format!("{}.service", svc.name);
                let mut script = "systemctl daemon-reload".to_string();
                if *enable {
                    script += &format!(" && systemctl enable {}", sq(&uname));
                }
                if *start {
                    script += &format!(" && systemctl restart {}", sq(&uname));
                }
                let item = host_shell_item_for(
                    cfg,
                    shell_item(&format!("regen unit ({service})"), &script, "."),
                );
                Ok(exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await)
            }
            ExecVerb::UnitWrite {
                service,
                content,
                enable,
                restart,
            } => {
                crate::systemd::validate_unit(content)?;
                let svc = svc_ops::get_service(cfg, service)?;
                crate::systemd::write_unit(cfg, &self.host, &svc, content).await?;
                let uname = format!("{}.service", svc.name);
                let mut script = "systemctl daemon-reload".to_string();
                if *enable {
                    script += &format!(" && systemctl enable {}", sq(&uname));
                }
                if *restart {
                    script += &format!(" && systemctl restart {}", sq(&uname));
                }
                let item = host_shell_item_for(
                    cfg,
                    shell_item(&format!("write unit ({service})"), &script, "."),
                );
                Ok(exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await)
            }
            ExecVerb::GitClone {
                service,
                url,
                path,
                branch,
            } => {
                if !crate::gitops::valid_clone_url(url) {
                    bail!("invalid clone url");
                }
                if crate::gitops::is_local_clone_url(url) && !cfg.security.allow_local_git_clone {
                    bail!("local clone URLs disabled (security.allow_local_git_clone)");
                }
                if let Some(b) = branch {
                    if !crate::gitops::valid_ref(b) {
                        bail!("invalid branch");
                    }
                }
                let svc = svc_ops::get_service(cfg, service)?;
                let script = crate::gitops::clone_script(&svc.dir, url, path, branch.as_deref())?;
                let item = shell_item(
                    &format!("git clone ({service})"),
                    &script,
                    &svc.dir.to_string_lossy(),
                );
                let ok = exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await;
                if ok {
                    // A clone is attacker-controlled content: strip escaping
                    // symlinks and denied privileged filenames.
                    if let Ok(target) = crate::files::resolve(&svc.dir, path) {
                        crate::files::sanitize_clone(&svc.dir, &target);
                    }
                    // A clone into the service root may deliver a compose
                    // file — enforce the caller's policy+restrictions and
                    // the global floor on it.
                    if let Ok(compose) = std::fs::read_to_string(&svc.compose_path) {
                        let base = svc.compose_path.parent().map(|p| p.to_path_buf());
                        if let Some(p) = crate::api::services::effective_policy_for_user(cfg, user)
                        {
                            let violations = crate::policy::validate_compose_in_runtime(
                                &compose,
                                &p,
                                base.as_deref(),
                                &crate::runtime::denied_socket_sources(cfg),
                            );
                            if !violations.is_empty() {
                                let msg = violations
                                    .iter()
                                    .map(|v| format!("{}: {}", v.path, v.message))
                                    .collect::<Vec<_>>()
                                    .join("; ");
                                bail!("compose policy violations: {msg}");
                            }
                        }
                        self.enforce_policy_floor(cfg, &compose, base.as_deref())?;
                    }
                }
                Ok(ok)
            }
            ExecVerb::GitOp {
                service,
                path,
                op,
                git_ref,
            } => {
                let svc = svc_ops::get_service(cfg, service)?;
                let repo = crate::gitops::resolve_repo(&svc.dir, path)?;
                let script = crate::gitops::op_script(op, &repo, git_ref.as_deref())?;
                let item = shell_item(
                    &format!("git {op} ({service})"),
                    &script,
                    &svc.dir.to_string_lossy(),
                );
                Ok(exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await)
            }
            ExecVerb::BackupRun { service } => {
                let svc = svc_ops::get_service(cfg, service)?;
                let script = crate::backup::run_script(&svc);
                let item = host_shell_item_for(
                    cfg,
                    shell_item(&format!("backup run ({service})"), &script, "."),
                );
                Ok(exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await)
            }

            ExecVerb::BackupForget { service } => {
                let svc = svc_ops::get_service(cfg, service)?;
                let bin = self.restic_bin(cfg).await?;
                let script = crate::backup::forget_script(cfg, &svc, &bin);
                let item = host_shell_item_for(
                    cfg,
                    shell_item(&format!("backup forget ({service})"), &script, "."),
                );
                Ok(exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await)
            }
            ExecVerb::BackupRestore {
                service,
                snapshot,
                target_dir,
                include,
            } => {
                if !snapshot
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    bail!("invalid snapshot id");
                }
                let target_ok = svc_ops::valid_rel_path(target_dir)
                    || (Path::new(target_dir).is_absolute() && !target_dir.contains(".."));
                if !target_ok {
                    bail!("invalid target dir");
                }
                let svc = svc_ops::get_service(cfg, service)?;
                let bin = self.restic_bin(cfg).await?;
                let script = crate::backup::restore_script(
                    cfg,
                    &svc,
                    &bin,
                    snapshot,
                    target_dir,
                    include.as_deref().unwrap_or(&[]),
                )?;
                let item = host_shell_item_for(
                    cfg,
                    shell_item(&format!("backup restore ({service})"), &script, "."),
                );
                Ok(exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await)
            }
            ExecVerb::ServiceCreate {
                name,
                compose,
                description,
                template_id,
                created_by,
                create_unit,
                enable,
                start,
            } => {
                crate::compose::parse_check(compose)?;
                Self::enforce_create_domain(
                    claims
                        .scope
                        .as_ref()
                        .and_then(|s| s.create_domain.as_deref()),
                    compose,
                )?;
                // caller's per-user policy + restrictions, then the floor
                if let Some(p) = crate::api::services::effective_policy_for_user(cfg, user) {
                    let base = Path::new(&cfg.paths.services_root).join(name);
                    let violations = crate::policy::validate_compose_in_runtime(
                        compose,
                        &p,
                        Some(&base),
                        &crate::runtime::denied_socket_sources(cfg),
                    );
                    if !violations.is_empty() {
                        let msg = violations
                            .iter()
                            .map(|v| format!("{}: {}", v.path, v.message))
                            .collect::<Vec<_>>()
                            .join("; ");
                        bail!("compose policy violations: {msg}");
                    }
                }
                // prospective service dir — relative binds resolve there
                let base = Path::new(&cfg.paths.services_root).join(name);
                self.enforce_policy_floor(cfg, compose, Some(&base))?;
                // Re-check the token's creation cap against the verified
                // claims — narrows the precheck→exec race.
                self.enforce_service_create_cap(cfg, claims)?;
                let dir = svc_ops::create_service_dir(cfg, name)?;
                crate::compose::write_compose(&dir.join(&cfg.paths.compose_file), compose)?;
                svc_ops::save_meta(
                    &dir,
                    &crate::config::ServiceMeta {
                        description: description.clone(),
                        created_by: Some(created_by.clone()),
                        created_by_token: claims.jti.clone(),
                        template: template_id.clone(),
                        ..Default::default()
                    },
                )?;
                let _ = tx
                    .send(ServerMessage::LogOutput {
                        id: eid.to_string(),
                        text: format!("created {name}\n"),
                        stream: "stdout".into(),
                    })
                    .await;
                if *create_unit {
                    let svc = svc_ops::get_service(cfg, name)?;
                    let unit = crate::systemd::render_unit_for(cfg, &self.host, &svc).await?;
                    crate::systemd::write_unit(cfg, &self.host, &svc, &unit).await?;
                    let uname = format!("{}.service", svc.name);
                    let mut script = "systemctl daemon-reload".to_string();
                    if *enable {
                        script += &format!(" && systemctl enable {}", sq(&uname));
                    }
                    if *start {
                        script += &format!(" && systemctl start {}", sq(&uname));
                    }
                    let item = host_shell_item_for(
                        cfg,
                        shell_item(&format!("unit setup ({name})"), &script, "."),
                    );
                    exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await;
                }
                Ok(true)
            }
            ExecVerb::ServiceDelete {
                name,
                down,
                keep_dir,
            } => {
                let svc = svc_ops::get_service(cfg, name)?;
                let mut script = String::new();
                if *down {
                    let mut argv = crate::runtime::compose_command(cfg);
                    argv.extend([
                        "-f".into(),
                        svc.compose_path
                            .file_name()
                            .unwrap()
                            .to_string_lossy()
                            .to_string(),
                        "down".into(),
                    ]);
                    let env =
                        crate::runtime::service_compose_env(cfg, &self.host, &svc.meta).await?;
                    let compose_line = crate::runtime::shell_command(&argv, &env);
                    // best-effort: an invalid compose file must not block deletion
                    script += &format!(
                        "cd {} && {} || true; ",
                        sq(&svc.dir.to_string_lossy()),
                        compose_line
                    );
                }
                let uname = format!("{}.service", svc.name);
                let unit_path = crate::systemd::unit_path(cfg, name);
                if unit_path.exists() {
                    script += &format!(
                        "systemctl disable --now {} >/dev/null 2>&1; rm -f {}; systemctl daemon-reload; ",
                        sq(&uname),
                        sq(&unit_path.to_string_lossy())
                    );
                }
                if !keep_dir {
                    script += &format!("rm -rf -- {}", sq(&svc.dir.to_string_lossy()));
                }
                let item =
                    host_shell_item_for(cfg, shell_item(&format!("delete ({name})"), &script, "."));
                Ok(exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await)
            }
            ExecVerb::ContainerLogs {
                id,
                tail,
                since,
                follow,
            } => {
                let mut stream = self
                    .docker
                    .logs(id, *tail as usize, *since, *follow)
                    .await?;
                use futures::StreamExt;
                while let Some(line) = stream.next().await {
                    match line {
                        Ok(l) => {
                            let _ = tx
                                .send(ServerMessage::LogOutput {
                                    id: eid.to_string(),
                                    text: format!("{}\n", l.text),
                                    stream: l.stream,
                                })
                                .await;
                        }
                        Err(e) => {
                            let _ = tx
                                .send(ServerMessage::LogOutput {
                                    id: eid.to_string(),
                                    text: format!("log stream error: {e}\n"),
                                    stream: "stderr".into(),
                                })
                                .await;
                            break;
                        }
                    }
                }
                Ok(true)
            }
            ExecVerb::ContainerExec { container, command } => {
                // Authorization ran in precheck_exec (feature + project
                // label -> service access / admin for unmanaged).
                let (mut stream, exec_id) = self.docker.exec_stream(container, command).await?;
                use futures::StreamExt;
                while let Some(line) = stream.next().await {
                    match line {
                        Ok(l) => {
                            let _ = tx
                                .send(ServerMessage::LogOutput {
                                    id: eid.to_string(),
                                    text: l.text,
                                    stream: l.stream,
                                })
                                .await;
                        }
                        Err(e) => {
                            let _ = tx
                                .send(ServerMessage::LogOutput {
                                    id: eid.to_string(),
                                    text: format!("exec stream error: {e}\n"),
                                    stream: "stderr".into(),
                                })
                                .await;
                            return Ok(false);
                        }
                    }
                }
                let code = self.docker.exec_exit_code(&exec_id).await?;
                if code != 0 {
                    let _ = tx
                        .send(ServerMessage::LogOutput {
                            id: eid.to_string(),
                            text: format!("(exited with code {code})\n"),
                            stream: "stderr".into(),
                        })
                        .await;
                }
                Ok(code == 0)
            }
            ExecVerb::JournalFollow { unit, tail } => {
                // Authorization ran in precheck_exec (unit → owning
                // service's access rules, or operator group membership).
                check_unit_name(unit)?;
                let script = format!(
                    "exec journalctl -u {} -n {} -f --no-pager -o short-iso",
                    sq(unit),
                    (*tail).min(10_000)
                );
                let item = host_shell_item_for(
                    cfg,
                    shell_item(&format!("journal follow ({unit})"), &script, "."),
                );
                let def = &item.command_sequence[0];
                let args = crate::exec::build_args(&def.args, &HashMap::new());
                Ok(
                    crate::exec::spawn_and_stream_follow(def, &args, &item.work_dir, eid, tx)
                        .await?,
                )
            }
            ExecVerb::ImageLoad { path } => {
                // Authorization ran in precheck_exec (push_images feature).
                let mut load_argv = crate::runtime::cli_command(cfg);
                load_argv.extend(["load".into(), "-i".into(), path.clone()]);
                let load_cmd = crate::runtime::shell_command(
                    &load_argv,
                    &crate::runtime::cli_environment(cfg),
                );
                let item =
                    host_shell_item_for(cfg, shell_item("runtime image load", &load_cmd, "."));
                Ok(exec::run_steps(item, HashMap::new(), tx.clone(), eid.to_string()).await)
            }
        }
    }

    /// docker compose action as argv (no shell) with work_dir = service dir.
    /// Rootless per-service users get their own socket via DOCKER_HOST.
    async fn compose_item(
        &self,
        cfg: &AppConfig,
        svc: &Service,
        op: &ComposeOp,
    ) -> Result<CommandItem> {
        let compose_file = svc
            .compose_path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        let argv = crate::runtime::compose_command(cfg);
        let prog = argv.first().cloned().unwrap_or_else(|| "docker".into());
        let env = crate::runtime::service_compose_env(cfg, &self.host, &svc.meta).await?;
        let mk = |extra: &[&str]| {
            let mut a = argv.iter().skip(1).cloned().collect::<Vec<_>>();
            a.push("-f".into());
            a.push(compose_file.clone());
            a.extend(extra.iter().map(|s| s.to_string()));
            CommandDefinition {
                program: prog.clone(),
                args: a.iter().map(|s| arg(s)).collect(),
                env: env.clone(),
            }
        };
        let (title, seq) = match op {
            ComposeOp::Pull => ("pull", vec![mk(&["pull"])]),
            ComposeOp::Up => ("up", vec![mk(&["up", "-d"])]),
            ComposeOp::Down => ("down", vec![mk(&["down"])]),
            ComposeOp::Restart => ("restart", vec![mk(&["restart"])]),
            ComposeOp::Start => ("start", vec![mk(&["start"])]),
            ComposeOp::Stop => ("stop", vec![mk(&["stop"])]),
            ComposeOp::Update => (
                "update",
                vec![mk(&["pull"]), mk(&["up", "-d", "--remove-orphans"])],
            ),
            ComposeOp::UpRecreate => ("recreate", vec![mk(&["up", "-d", "--remove-orphans"])]),
            ComposeOp::Enable | ComposeOp::Disable => {
                let op_name = if matches!(op, ComposeOp::Enable) {
                    "enable"
                } else {
                    "disable"
                };
                let uname = format!("{}.service", svc.name);
                let seq = host_wrap(cfg, vec![cmd("systemctl", &[op_name, &uname])]);
                (
                    Box::leak(format!("systemctl {op_name}").into_boxed_str()) as &'static str,
                    seq,
                )
            }
        };
        Ok(CommandItem {
            title: format!("{title} ({})", svc.name),
            description: String::new(),
            work_dir: svc.dir.to_string_lossy().to_string(),
            icon: String::new(),
            parameters: vec![],
            button_label: "Run".into(),
            command_sequence: seq,
            required_role: None,
            on_host: false,
        })
    }

    async fn systemd_command_item(
        &self,
        cfg: &AppConfig,
        target: &SystemdTarget,
        command_id: &str,
    ) -> Result<CommandItem> {
        let groups = &cfg.systemd.groups;
        match target {
            SystemdTarget::Group(gid) => {
                let g = groups
                    .iter()
                    .find(|g| g.id == *gid)
                    .ok_or_else(|| anyhow!("unknown group"))?;
                let cmddef = g
                    .custom_commands
                    .iter()
                    .find(|c| c.id() == command_id)
                    .ok_or_else(|| anyhow!("unknown command id"))?;
                let units = crate::systemd::list_units_matching(&self.host, &g.unit_regex).await?;
                let mut seq = vec![];
                for u in units {
                    seq.extend(self.systemd_cmd_steps(cfg, g, &u.unit, command_id)?);
                }
                let _ = cmddef;
                Ok(CommandItem {
                    title: format!("group command ({gid})"),
                    description: String::new(),
                    work_dir: ".".into(),
                    icon: String::new(),
                    parameters: vec![],
                    button_label: "Run".into(),
                    command_sequence: seq,
                    required_role: None,
                    on_host: true,
                })
            }
            SystemdTarget::Unit(unit) => {
                check_unit_name(unit)?;
                let g = groups
                    .iter()
                    .find(|g| {
                        regex::Regex::new(&g.unit_regex)
                            .map(|r| r.is_match(unit))
                            .unwrap_or(false)
                    })
                    .ok_or_else(|| anyhow!("unit matches no group"))?;
                let seq = self.systemd_cmd_steps(cfg, g, unit, command_id)?;
                Ok(CommandItem {
                    title: format!("unit command ({unit})"),
                    description: String::new(),
                    work_dir: ".".into(),
                    icon: String::new(),
                    parameters: vec![],
                    button_label: "Run".into(),
                    command_sequence: seq,
                    required_role: None,
                    on_host: true,
                })
            }
        }
    }

    /// Build the per-unit steps for a systemd custom command — argv-only.
    fn systemd_cmd_steps(
        &self,
        cfg: &AppConfig,
        g: &crate::config::SystemdGroup,
        unit: &str,
        command_id: &str,
    ) -> Result<Vec<CommandDefinition>> {
        use crate::config::SystemdCommand;
        let cmddef = g
            .custom_commands
            .iter()
            .find(|c| c.id() == command_id)
            .ok_or_else(|| anyhow!("unknown command id"))?;
        check_unit_name(unit)?;
        let service = unit.strip_suffix(".service").unwrap_or(unit);
        let service = service.to_string();
        let work_dir = cmddef
            .work_dir_template()
            .or(g.compose_dir_template.as_deref())
            .unwrap_or(".")
            .replace("{unit}", unit)
            .replace("{service}", &service);
        let subst = |s: &str| s.replace("${unit}", unit).replace("${service}", &service);
        let mut compose_argv = crate::runtime::compose_command(cfg);
        compose_argv.push("pull".into());
        let compose =
            crate::runtime::shell_command(&compose_argv, &crate::runtime::compose_environment(cfg));
        let steps: Vec<CommandDefinition> = match cmddef {
            SystemdCommand::DockerComposePull { .. } => vec![cmd(
                "bash",
                &["-c", &format!("cd {} && {}", sq(&work_dir), compose)],
            )],
            SystemdCommand::DockerComposePullRestart { .. } => vec![
                cmd(
                    "bash",
                    &["-c", &format!("cd {} && {}", sq(&work_dir), compose)],
                ),
                cmd("systemctl", &["restart", unit]),
            ],
            SystemdCommand::Shell { program, args, .. } => {
                let prog = subst(program);
                let argv: Vec<String> = args.iter().map(|a| subst(a)).collect();
                vec![CommandDefinition {
                    program: prog,
                    args: argv.iter().map(|s| arg(s)).collect(),
                    env: HashMap::new(),
                }]
            }
        };
        Ok(host_wrap(cfg, steps))
    }

    async fn systemd_restart_item(
        &self,
        cfg: &AppConfig,
        target: &SystemdTarget,
    ) -> Result<CommandItem> {
        match target {
            SystemdTarget::Unit(unit) => {
                check_unit_name(unit)?;
                Ok(CommandItem {
                    title: format!("restart {unit}"),
                    description: String::new(),
                    work_dir: ".".into(),
                    icon: String::new(),
                    parameters: vec![],
                    button_label: "Run".into(),
                    command_sequence: host_wrap(cfg, vec![cmd("systemctl", &["restart", unit])]),
                    required_role: None,
                    on_host: true,
                })
            }
            SystemdTarget::Group(gid) => {
                let g = cfg
                    .systemd
                    .groups
                    .iter()
                    .find(|g| g.id == *gid)
                    .ok_or_else(|| anyhow!("unknown group"))?;
                let units = crate::systemd::list_units_matching(&self.host, &g.unit_regex).await?;
                let seq: Vec<CommandDefinition> = units
                    .iter()
                    .map(|u| cmd("systemctl", &["restart", &u.unit]))
                    .collect();
                Ok(CommandItem {
                    title: format!("restart group {gid}"),
                    description: String::new(),
                    work_dir: ".".into(),
                    icon: String::new(),
                    parameters: vec![],
                    button_label: "Run".into(),
                    command_sequence: host_wrap(cfg, seq),
                    required_role: None,
                    on_host: true,
                })
            }
        }
    }
}

impl AgentCore {
    /// Compose content floor: the agent always enforces the configured
    /// floor policy (`security.policy_floor`, defaulting to
    /// `security.default_policy`) on compose writes/creates, so a hostile
    /// server cannot skip policy checks entirely. Per-user stricter
    /// policies remain a server-side concern. `base_dir` is the directory
    /// containing the compose file, used to resolve relative bind sources.
    fn enforce_policy_floor(
        &self,
        cfg: &AppConfig,
        compose: &str,
        base_dir: Option<&std::path::Path>,
    ) -> Result<()> {
        let floor = cfg
            .security
            .policy_floor
            .as_deref()
            .unwrap_or(&cfg.security.default_policy);
        if let Some(policy) = crate::api::services::resolve_policy(cfg, Some(floor)) {
            let violations = crate::policy::validate_compose_in_runtime(
                compose,
                &policy,
                base_dir,
                &crate::runtime::denied_socket_sources(cfg),
            );
            if !violations.is_empty() {
                bail!("compose violates default policy: {violations:?}");
            }
        }
        Ok(())
    }

    async fn restic_bin(&self, cfg: &AppConfig) -> Result<String> {
        Ok(match cfg.backup.restic_binary.as_str() {
            "auto" => self
                .host
                .which("restic")
                .await?
                .unwrap_or_else(|| "restic".into()),
            b => b.to_string(),
        })
    }
}

fn intersect<F: Fn(&TokenScope) -> &Option<Vec<String>>>(
    parent: &Option<TokenScope>,
    f: F,
    req: &Option<Vec<String>>,
) -> Option<Vec<String>> {
    match (parent.as_ref().map(f), req) {
        (Some(Some(p)), Some(r)) => Some(p.iter().filter(|s| r.contains(s)).cloned().collect()),
        (Some(Some(p)), None) => Some(p.clone()),
        (None, r) => r.clone(),
        (Some(None), r) => r.clone(),
    }
}

/// Agent-side unit name validation (independent of server checks).
fn check_unit_name(unit: &str) -> Result<()> {
    if unit.is_empty()
        || unit.len() > 256
        || unit.contains("..")
        || unit.starts_with('.')
        || !unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
    {
        bail!("invalid unit name");
    }
    Ok(())
}

/// Secret-bearing notifier fields — on update, values left empty or set to
/// "***" keep the stored value (the UI never sends real secrets back).
const NOTIFIER_SECRET_KEYS: &[&str] = &[
    "url",
    "url_env",
    "bot_token",
    "bot_token_env",
    "username",
    "password",
    "password_env",
    "username_env",
    "headers",
];

/// GitOps secret fields — same "***"/empty-means-keep semantics as
/// notifier secrets.
const GITOPS_SECRET_KEYS: &[&str] = &["token", "webhook_secret"];

/// Value shown for a secret-bearing backup string: "***" when set so the
/// UI can show "configured" without receiving the value (mirrors the
/// notifier/gitops secret convention).
fn backup_secret_view(v: &str) -> String {
    if v.is_empty() {
        String::new()
    } else {
        "***".to_string()
    }
}

/// Validate a plain (non-secret) backup config string: single-line and
/// bounded — values are rendered into a root-executed script.
fn validate_backup_plain(s: &str, key: &str) -> Result<()> {
    if s.len() > 500 || s.contains('\n') || s.contains('\r') {
        bail!("invalid backup.{key}");
    }
    Ok(())
}

/// Secret-bearing string field (`repository_base`): GET reports "***",
/// PUT treats "***" as "keep stored", "" / null as "clear".
fn backup_secret_patch(v: &serde_json::Value, old: &str, key: &str) -> Result<String> {
    match v {
        serde_json::Value::Null => Ok(String::new()),
        serde_json::Value::String(s) if s == "***" => Ok(old.to_string()),
        serde_json::Value::String(s) => {
            validate_backup_plain(s, key)?;
            Ok(s.clone())
        }
        _ => bail!("backup.{key} must be a string"),
    }
}

/// Same as [`backup_secret_patch`] for the optional `repository_template`.
fn backup_secret_patch_opt(
    v: &serde_json::Value,
    old: Option<&str>,
    key: &str,
) -> Result<Option<String>> {
    match v {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(s) if s == "***" => Ok(old.map(str::to_string)),
        serde_json::Value::String(s) => {
            validate_backup_plain(s, key)?;
            if s.is_empty() {
                Ok(None)
            } else {
                Ok(Some(s.clone()))
            }
        }
        _ => bail!("backup.{key} must be a string"),
    }
}

/// Merge `extra_env` from a UI patch: "***" / empty keeps the stored
/// value, null removes the key, anything else sets it.
fn apply_backup_extra_env(
    b: &mut crate::config::BackupConfig,
    v: &serde_json::Value,
) -> Result<()> {
    let obj = v
        .as_object()
        .ok_or_else(|| anyhow!("backup.extra_env must be an object"))?;
    for (k, val) in obj {
        if !crate::backup::valid_env_key(k) {
            bail!("backup.extra_env: invalid key '{k}'");
        }
        match val {
            serde_json::Value::Null => {
                b.extra_env.remove(k);
            }
            serde_json::Value::String(s) if s == "***" || s.is_empty() => {}
            serde_json::Value::String(s) => {
                validate_backup_plain(s, &format!("extra_env.{k}"))?;
                b.extra_env.insert(k.clone(), s.clone());
            }
            _ => bail!("backup.extra_env.{k} must be a string or null"),
        }
    }
    Ok(())
}

/// Apply a UI patch to the global `backup:` config section. Only the
/// whitelisted keys are touched — other fields stay file-managed.
/// Unknown keys fail closed.
fn apply_backup_global_patch(
    b: &mut crate::config::BackupConfig,
    patch: &serde_json::Value,
) -> Result<()> {
    let obj = patch
        .as_object()
        .ok_or_else(|| anyhow!("backup patch must be an object"))?;
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "enabled"
                | "scheduler"
                | "on_calendar"
                | "excludes"
                | "retention"
                | "repository_base"
                | "repository_template"
                | "restic_binary"
                | "extra_env"
        ) {
            bail!("backup patch: unknown key '{key}'");
        }
    }
    if let Some(v) = obj.get("enabled") {
        b.enabled = v
            .as_bool()
            .ok_or_else(|| anyhow!("backup.enabled must be bool"))?;
    }
    if let Some(v) = obj.get("scheduler") {
        b.scheduler = serde_json::from_value(v.clone())
            .map_err(|_| anyhow!("backup.scheduler must be systemd_timer|internal|none"))?;
    }
    if let Some(v) = obj.get("on_calendar") {
        let s = v
            .as_str()
            .ok_or_else(|| anyhow!("backup.on_calendar must be a string"))?;
        if s.is_empty() || s.len() > 100 || s.contains('\n') {
            bail!("invalid on_calendar");
        }
        b.on_calendar = s.to_string();
    }
    if let Some(v) = obj.get("excludes") {
        b.excludes = serde_json::from_value(v.clone())
            .map_err(|_| anyhow!("backup.excludes must be a list of strings"))?;
    }
    if let Some(v) = obj.get("retention") {
        b.retention = if v.is_null() {
            None
        } else {
            Some(
                serde_json::from_value(v.clone())
                    .map_err(|_| anyhow!("invalid retention policy"))?,
            )
        };
    }
    if let Some(v) = obj.get("repository_base") {
        b.repository_base = backup_secret_patch(v, &b.repository_base, "repository_base")?;
    }
    if let Some(v) = obj.get("repository_template") {
        b.repository_template =
            backup_secret_patch_opt(v, b.repository_template.as_deref(), "repository_template")?;
    }
    if let Some(v) = obj.get("restic_binary") {
        let s = v
            .as_str()
            .ok_or_else(|| anyhow!("backup.restic_binary must be a string"))?;
        validate_backup_plain(s, "restic_binary")?;
        b.restic_binary = s.to_string();
    }
    if let Some(v) = obj.get("extra_env") {
        apply_backup_extra_env(b, v)?;
    }
    Ok(())
}

fn merge_gitops_secrets(new: &mut serde_json::Value, old: Option<&serde_json::Value>) {
    let Some(old) = old else { return };
    for key in GITOPS_SECRET_KEYS {
        let keep = match new.get(*key) {
            None | Some(serde_json::Value::Null) => true,
            Some(serde_json::Value::String(s)) => s.is_empty() || s == "***",
            _ => false,
        };
        if keep {
            match old.get(*key) {
                Some(v) if !v.is_null() => {
                    new.as_object_mut()
                        .unwrap()
                        .insert(key.to_string(), v.clone());
                }
                _ => {
                    new.as_object_mut().unwrap().remove(*key);
                }
            }
        }
    }
}

fn merge_notifier_secrets(new: &mut serde_json::Value, old: Option<&serde_json::Value>) {
    let Some(old) = old else { return };
    for key in NOTIFIER_SECRET_KEYS {
        let keep = match new.get(*key) {
            None | Some(serde_json::Value::Null) => true,
            Some(serde_json::Value::String(s)) => s.is_empty() || s == "***",
            _ => false,
        };
        if keep {
            match old.get(*key) {
                Some(v) if !v.is_null() => {
                    new.as_object_mut()
                        .unwrap()
                        .insert(key.to_string(), v.clone());
                }
                _ => {
                    new.as_object_mut().unwrap().remove(*key);
                }
            }
        }
    }
}

/// Operation category for a [`SyncVerb`], used by token `ops` scopes.
/// `None` means the verb is outside the scoped-operation surface.
fn sync_verb_op(v: &SyncVerb) -> Option<&'static str> {
    use SyncVerb::*;
    Some(match v {
        ServicesList
        | ServiceGet { .. }
        | FileNode { .. }
        | FileStat { .. }
        | GitRepos { .. }
        | GitStatus { .. }
        | GitLog { .. }
        | GitBranches { .. }
        | GitDiff { .. }
        | ProjectContainers { .. }
        | ProjectVolumes { .. }
        | ContainerHealth { .. }
        | UnitFileRead { .. }
        | UnitCheck { .. }
        | UnitState { .. }
        | UnitPathExists { .. }
        | ComposeRead { .. }
        | MonitoringGet { .. }
        | BackupGet { .. }
        | BackupCheck { .. }
        | BackupSnapshots { .. }
        | BackupLs { .. }
        | BackupGlobalGet
        | GitSyncStatus
        | UnitRender { .. }
        | MonitorStatusAll
        | MonitorEvents
        | ResolveComposeBin => "read",
        ContainerLogsCollect { .. } => "logs",
        FileWrite { .. }
        | FileMkdir { .. }
        | FileRename { .. }
        | FileCopy { .. }
        | FileDelete { .. } => "files",
        ComposeWrite { .. } | ComposeSync { .. } => "compose",
        MetaWrite { .. } => "meta",
        MonitoringPut { .. } | NotifierMut { .. } | NotifyTest { .. } => "monitoring",
        BackupPut { .. } | BackupGlobalPut { .. } | BackupProvision { .. } => "backup",
        GitOpsPut { .. } | GitSyncRun | GitSyncPush => "git",
        ListUnits { .. } | Journal { .. } => "units",
        SectionsMut { .. } | ExecCancel { .. } => "exec",
    })
}

/// Operation category for an [`ExecVerb`].
fn exec_verb_op(v: &ExecVerb) -> Option<&'static str> {
    use ExecVerb::*;
    Some(match v {
        Compose { .. } => "compose",
        SectionItem { .. } | ContainerExec { .. } => "exec",
        SystemdCommand { .. } | SystemdRestart { .. } | UnitRegen { .. } | UnitWrite { .. } => {
            "units"
        }
        GitClone { .. } | GitOp { .. } => "git",
        BackupRun { .. } | BackupForget { .. } | BackupRestore { .. } => "backup",
        ServiceCreate { .. } | ServiceDelete { .. } => "services",
        ContainerLogs { .. } | JournalFollow { .. } => "logs",
        ImageLoad { .. } => "registry",
    })
}
