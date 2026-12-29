# API reference

All endpoints return `{"success": true, "data": …}` or
`{"success": false, "error": "…"}` with an HTTP error status.

Auth: `POST /api/auth/login` → `{token}`; send as `Authorization: Bearer
<token>`. WebSocket endpoints accept `?token=…` (browsers can't set
headers) — prefer `?ticket=` with a single-use ticket from
`POST /api/auth/ws-ticket` so the JWT never appears in a URL.

## Auth

| Method | Path | Notes |
|---|---|---|
| POST | `/api/auth/login` | `{name, password}` → `{token, name, roles, expires_at}` |
| POST | `/api/auth/passkey/login/start` | `{name}` → `{ceremony_id, options}`; public WebAuthn login start |
| POST | `/api/auth/passkey/login/finish` | `{ceremony_id, credential}` → same shape as password login |
| POST | `/api/auth/passkey/register/start` | `{name?}` → `{ceremony_id, options}` for the authenticated user's new passkey |
| POST | `/api/auth/passkey/register/finish` | `{ceremony_id, credential}` → `{passkeys[]}` |
| GET  | `/api/auth/passkeys` | → `{passkeys[]}` metadata (`id`, `name`, `created_at`) for the authenticated user |
| DELETE | `/api/auth/passkeys/{id}` | delete one own passkey |
| POST | `/api/auth/token-key/challenge` | `{token_id}` → `{challenge_id, challenge, expires_in}` for a public-key-bound token; unauthenticated but the challenge grants nothing |
| POST | `/api/auth/token-key/login` | `{challenge_id, signature}` → `{token, name, roles, expires_at}`; `signature` is base64url/base64 over `b"ddm/token-key-login/v1\0" + challenge` and yields a short-lived (max 1h) credential. Signature bytes are algorithm-native: raw 64-byte Ed25519, raw RSA PKCS#1 v1.5 using SHA-256 or SHA-512, or ASN.1 DER ECDSA using the curve-mandated SHA-2 hash |
| POST | `/api/auth/token-login` | `{token}` → same shape as login — exchanges a minted token (short token or JWT) for a browser session; the resolved JWT keeps all scopes. Tokens minted with `browser_login:false` are rejected (API bearer use unaffected). Unauthenticated |
| GET  | `/api/auth/me` | own profile (roles, features, access, compose_policy) |
| POST | `/api/auth/token` | `{ttl_minutes?, services?[], actions?[], ops?[], service_creates?, manage_created?, create_domain?, browser_login?, read_other_service_files?, name?, public_key?}` → `{token, expires_at, token_id?, public_key_auth?}` — time-limited token (e.g. for MCP); all scopes intersect with the caller's permissions (only narrow). `service_creates` caps how many services the token may create: a number, or `true` for the default of 1. `manage_created: true` lets the token fully access services it created (even outside `services`). `create_domain` (e.g. `"example.com"`) restricts compose writes to hostnames equal to or under that domain — checked on service creation, compose PUT and compose-file uploads. `browser_login:false` forbids exchanging the token for a browser session via `/api/auth/token-login` (default allowed; bearer use unaffected, and a denied parent cannot mint an allowing child). `read_other_service_files:true` (default off) additionally lets the token *read* files and config — file tree/stat/download, compose read, unit read — of services outside its `services` allowlist, still bounded by the user's own access rules; writes, exec, git and monitoring/backup config stay denied, and the file layer's privileged-file denylist (`.git`, `.restic_*`, `meta.yaml`, `backup.sh`) applies unchanged. When `public_key` is an OpenSSH `ssh-ed25519`, `ssh-rsa` (minimum 2048 bits), `ecdsa-sha2-nistp256`/`ecdsa-sha2-nistp384`/`ecdsa-sha2-nistp521`, or FIDO security-key (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`, `sk-ecdsa-sha2-nistp384@openssh.com`) key, no bearer secret is returned (`token` is empty); the response `token_id` identifies a key-bound grant that is activated through `/api/auth/token-key/challenge` + `/api/auth/token-key/login`. Without `actions`, a scoped token keeps the caller's operational features (files, exec, backup, compose, monitoring, units, commands) within its allowed services; `actions` lists capabilities explicitly and can only narrow |
| POST | `/api/auth/logout-all` | admin; rotates JWT secret → all sessions die |
| GET  | `/api/auth/tokens` | registered sessions + minted tokens (admins: all, others: own) |
| PUT  | `/api/auth/tokens/{jti}` | `{name}` — rename a token/session label (admins: any, others: own from unscoped session); empty clears |
| DELETE | `/api/auth/tokens/{jti}` | revoke a token/session |
| POST | `/api/auth/ws-ticket` | → `{ticket, expires_in}` — single-use, 60 s; redeem via `?ticket=` on `/ws/*` |

## Services

| Method | Path | Notes |
|---|---|---|
| GET    | `/api/services` | list with containers, unit + monitor summary (access-filtered) |
| POST   | `/api/services` | create: `{name, compose?|template_id?, vars?, description?, create_unit?, enable?, start?}` |
| GET    | `/api/services/{name}` | detail |
| DELETE | `/api/services/{name}?down=&keep_dir=` | admin; optionally `down`s and removes unit |
| POST   | `/api/services/{name}/actions` | `{action}`: `pull` `up` `down` `restart` `update` `start` `stop` `enable` `disable` → `{execution_id}` |
| GET    | `/api/services/{name}/logs?tail=&since=&grep=&regex=&exclude_regex=&stream=&container=` | filtered snapshot |
| GET    | `/api/services/{name}/journal?unit=&lines=` | `journalctl` snapshot for one of the service's units (default `<name>.service`, last `lines` entries) |
| GET    | `/api/services/{name}/journal/units` | list of journal-accessible units: `<name>.service` + backup `<unit_prefix>-<name>.service`/`.timer` |
| GET    | `/api/services/{name}/journal/download?unit=` | full journal for the unit as a `text/plain` attachment (`<unit>.log`) |
| POST   | `/api/services/{name}/exec` | `{container, command}` — docker exec inside one of the service's containers (`exec_containers` feature or admin) → `{execution_id}` |
| POST   | `/api/containers/{id}/exec` | `{command}` — exec in *any* container (admin only) → `{execution_id}` |

The `journal*` endpoints need only access to the service itself (no
operator role): a user/token may read `journalctl` output for the
service's own unit and its backup units. Operators additionally keep
the group-scoped `/api/systemd/*` surface.

### Compose file

| Method | Path | Notes |
|---|---|---|
| GET | `/api/services/{name}/compose` | `{content, violations[]}` |
| PUT | `/api/services/{name}/compose` | `{content, recreate?}` — validated against caller's policy; violations → 400 |

### systemd unit

| Method | Path | Notes |
|---|---|---|
| GET  | `/api/services/{name}/unit` | `{exists, content, rendered_template, generated}` |
| PUT  | `/api/services/{name}/unit` | `{content, enable?, restart?}` — requires `unit_edit_requires` role or `edit_units` |
| GET  | `/api/services/{name}/unit/check` | `UnitCheckReport`: `exists, enabled, active, in_sync, workdir_ok, issues[{code,message,fixable}]` |
| POST | `/api/services/{name}/unit/regenerate` | `{enable?, start?}` — re-render template + write |

Unit issue codes: `missing`, `not_enabled`, `inactive`, `workdir_mismatch`,
`compose_mismatch`, `content_drift`, `runtime_dep_missing`, `invalid_unit`,
`check_error`.

## Backup

| Method | Path | Notes |
|---|---|---|
| GET  | `/api/services/{name}/backup` | `{enabled_global, repository, config}` |
| PUT  | `/api/services/{name}/backup` | save `ServiceBackupConfig` into `meta.yaml` |
| GET  | `/api/services/{name}/backup/check` | `BackupCheckReport` |
| POST | `/api/services/{name}/backup/provision` | idempotent: password file, backup.sh, timer units, `restic init` |
| POST | `/api/services/{name}/backup/run` | run `backup.sh` now → `{execution_id}` |
| GET  | `/api/services/{name}/backup/snapshots` | `restic snapshots --json` |
| GET  | `/api/services/{name}/backup/ls?snapshot=<id>[&path=<dir>]` | `restic ls --json` — file listing inside a snapshot |
| POST | `/api/services/{name}/backup/forget` | `forget --prune` with configured retention |
| POST | `/api/services/{name}/backup/restore` | `{snapshot, target_dir, include?[]}` — admin or `unrestricted` only; `include` = `restic --include` patterns for selective restore |

## Monitoring

| Method | Path | Notes |
|---|---|---|
| GET | `/api/monitoring/status` | per-service check states (access-filtered) |
| GET | `/api/monitoring/status/{service}` | one service |
| GET | `/api/monitoring/events?service=&limit=` | alert history (max 512 retained) |
| GET | `/api/services/{name}/monitoring` | `{config, state}` |
| PUT | `/api/services/{name}/monitoring` | save `ServiceMonitoringConfig` into `meta.yaml` (regexes validated) |
| POST | `/api/services/{name}/monitoring/test` | container health snapshot |
| GET | `/api/monitoring/notifiers` | admin; secrets redacted to `***` |
| POST | `/api/monitoring/notifiers` | `{type, id, …}` — create (admin); id `^[a-z0-9_-]{1,64}$`, duplicate ids rejected |
| PUT | `/api/monitoring/notifiers/{id}` | update (admin); id immutable; secret fields left empty/`***` keep their current values |
| DELETE | `/api/monitoring/notifiers/{id}` | remove (admin) |
| POST | `/api/monitoring/notifiers/{id}/test` | `{message?}` — sends a test notification |

Notifier bodies are the `monitoring.notifiers[]` YAML entries as JSON. Secret
fields may be given directly (`url`, `bot_token`, `username`, `password`) or
by env indirection (`url_env`, `bot_token_env`, `username_env`,
`password_env`). Writes are persisted to `config.yaml` atomically and take
effect immediately (hot reload).

## Files (per service)

All paths are relative to the service dir; `..`, absolute paths, `.git`
internals, and `.restic_password`/`.restic_inited` are rejected. Writes and
git mutations need the `edit_files` feature or admin.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/services/{name}/files?path=` | dir → `{kind:"dir", entries:[{name,kind,size}]}`; file → `{kind:"file", content, size, truncated}` (512 KiB cap; binary → `{kind:"binary"}`) |
| PUT | `/api/services/{name}/files` | `{path, content}` — atomic write, creates parents |
| POST | `/api/services/{name}/files/mkdir` | `{path}` |
| POST | `/api/services/{name}/files/rename` | `{from, to}` |
| DELETE | `/api/services/{name}/files?path=` | file or dir (recursive); refuses the root |

## Container & volume file transfer

Read/write files inside a container's filesystem or a named Docker volume —
no restart or bind mount needed. Authorization mirrors the service: a
container is checked against its compose project (unmanaged containers are
admin-only), a volume via its `com.docker.compose.project` label (unmanaged
volumes are admin-only). Uploads additionally need the `edit_files` feature;
both directions respect the caller's `ops` scope (`read` for downloads,
`files` for uploads). Payloads are capped at `webdav.max_upload_bytes`.

`format` is `raw` (single file), `tar`, or `targz` (default `targz` for
GET, `raw` for PUT). Container paths are absolute (`/etc/…`); volume paths
are relative to the volume root (`/` or empty = root). A `raw` upload to a
container wraps the file in a tar and extracts it at the destination's
parent; `raw` to a volume writes exactly one file at the resolved path;
`tar`/`targz` extract an archive into the destination directory (safe:
no `..`, absolute paths, or link/device entries).

| Method | Path | Notes |
|---|---|---|
| GET | `/api/services/{name}/containers` | project containers `{id,name,service,state}` |
| GET | `/api/services/{name}/volumes` | project volume names |
| GET | `/api/services/{name}/containers/{cid}/files?path=&format=` | download (attachment; `Content-Disposition` filename) |
| PUT | `/api/services/{name}/containers/{cid}/files?path=&format=` | upload raw body → `{size}` |
| GET | `/api/services/{name}/volumes/{vol}/files?path=&format=` | download |
| PUT | `/api/services/{name}/volumes/{vol}/files?path=&format=` | upload raw body → `{size}` |

## WebDAV (`/dav`)

A standard WebDAV surface over the service directories, for file managers,
IDEs and mountable drives. Off unless `webdav.enabled` is set, and the
caller also needs the `mount_files` feature.

| Method | Path | Notes |
|---|---|---|
| OPTIONS | `/dav` | advertises `DAV: 1, 2` + `Allow:` |
| PROPFIND | `/dav/`, `/dav/{service}/{path}` | Depth 0/1 → 207 Multi-Status; `Depth: infinity` → 403 |
| GET / HEAD | `/dav/{service}/{path}` | `Range` (incl. suffix), `If-None-Match`, `If-Modified-Since`, `ETag`, `Last-Modified` |
| PUT | `/dav/{service}/{path}` | requires `Content-Length`; atomic (temp + fsync + rename); 201 new / 204 replaced |
| MKCOL | `/dav/{service}/{path}` | 409 when the parent collection is missing |
| DELETE | `/dav/{service}/{path}` | recursive for collections; the service root is refused |
| MOVE / COPY | `/dav/{service}/{path}` | `Destination` + `Overwrite: T\|F`; same service only |
| LOCK / UNLOCK | `/dav/{service}/{path}` | exclusive write locks — advisory, in-memory, expiring |

`PROPFIND` on `/dav/` lists exactly the services the caller may access — an
unauthorized service is absent rather than forbidden, so there is no
existence oracle.

Rights: `mount_files` (or admin) to use the surface at all, service access
for reads, `edit_files` for writes, and `edit_compose` + the caller's
compose policy for the compose file. `meta.yaml`, `backup.sh`, `.restic_*`
and `.git` are denied to every method — the same rules the JSON file API
enforces, asserted by a test that both surfaces deny identically.

Authentication is the same JWT as the REST API: `Authorization: Bearer
<jwt>`, or `Authorization: Basic base64(<user>:<jwt>)` for clients that
only speak Basic (most OS file managers).

```bash
# rclone (any OS) — the JWT goes in the password field
rclone config create ddm webdav url=http://host:8080/dav vendor=other \
  user=me pass="$(cat token)"
rclone lsf ddm:

# Linux (davfs2)
echo "http://host:8080/dav/ me <token>" >> /etc/davfs2/secrets
mount -t davfs http://host:8080/dav/ /mnt/ddm

# macOS: Finder → Go → Connect to Server → http://host:8080/dav/
# Windows: Map network drive → http://host:8080/dav/  (needs TLS for Basic)
```

Refused by design: `Depth: infinity` PROPFIND (unbounded walk) and chunked
uploads without `Content-Length` (the agent authorizes on a declared
length). `COPY` always copies the whole tree — the `Depth` header is not
honored for `COPY`. `PUT` creates missing parent directories (like the JSON
file API), while `MKCOL` follows RFC 4918 and requires the parent to exist.

## Git (per service)

Repos are discovered in the service dir and up to 3 levels deep. `path` is
relative to the service dir (""/"." = the dir itself). Mutating ops return
`{execution_id}` — stream output via `WS /ws/executions/{id}`.

| Method | Path | Notes |
|---|---|---|
| GET | `/api/services/{name}/git/repos` | `[{path, branch, remote, dirty}]` |
| GET | `/api/services/{name}/git/status?path=` | `{branch, remote, tracking, changes[]}` |
| GET | `/api/services/{name}/git/log?path=&n=` | up to 200 `hash date author subject` lines |
| GET | `/api/services/{name}/git/branches?path=` | `{current, local[], remote[]}` |
| POST | `/api/services/{name}/git/clone` | `{url, path?, branch?}` → execution |
| POST | `/api/services/{name}/git/action` | `{path, op: pull|fetch|checkout, git_ref?}` → execution |

Git runs inside the container (`git` is in the image); the service dir is
bind-mounted so host-side units see the same files. Refs/URLs are validated
(no `-` prefix, no `..`, no shell metachars).

## Users (admin)

| Method | Path | Notes |
|---|---|---|
| GET/POST   | `/api/users` | list / create `{name, password, roles?, access?, features?, compose_policy?, restrictions?}` |
| GET/PUT/DELETE | `/api/users/{name}` | self may GET itself; PUT body may include `restrictions` |
| PUT | `/api/users/{name}/password` | `{password}` — self or admin |
| PUT | `/api/users/{name}/access` | `[{type: exact|glob|regex, pattern, effect: allow|deny}]` |
| GET | `/api/users/{name}/passkeys` | → `{passkeys[]}` — self or admin |
| POST | `/api/users/{name}/passkeys/register/start` | `{name?}` → `{ceremony_id, options}` — enroll a passkey on that user's account; self or admin |
| POST | `/api/users/{name}/passkeys/register/finish` | `{ceremony_id, credential}` → `{passkeys[]}`; the ceremony is bound to the user it was started for — that user or an admin may finish it |
| DELETE | `/api/users/{name}/passkeys/{id}` | remove one of that user's passkeys — self or admin |

## Host systemd groups

| Method | Path | Notes |
|---|---|---|
| GET  | `/api/systemd/groups` | configured groups + custom commands |
| GET  | `/api/systemd/groups/{group}/status` | `systemctl list-units` filtered by group regex |
| POST | `/api/systemd/groups/{group}/restart` | restart all matching units |
| POST | `/api/systemd/groups/{group}/execute` | `{command_id}` — run a group custom command on all units |
| POST | `/api/systemd/units/{unit}/restart` | |
| POST | `/api/systemd/units/{unit}/execute` | `{command_id}` |
| GET  | `/api/systemd/units/{unit}/logs?lines=` | `journalctl -u` |

Unit names must match a configured group's `unit_regex` — or be the
`<service>.service` unit of a service the caller can access (admins
bypass).

## Generic commands

| Method | Path | Notes |
|---|---|---|
| GET  | `/api/commands` | sections+items the caller may see (role-filtered) |
| POST | `/api/commands/{section}/{item}` | `{params}` → `{execution_id}` |

## Misc

| Method | Path | Notes |
|---|---|---|
| GET | `/api/health` | unauthenticated liveness + non-secret `runtime` capability summary (includes per-rootless-user `users` availability when `runtime.users` is configured) |
| GET | `/api/config` | admin; effective config with secrets redacted |
| GET | `/api/config/status` | last reload `{ok, error, at}` |
| GET | `/api/policy` | caller's effective compose policy |
| GET | `/api/templates` | service templates |
| GET | `/api/audit` | admin; in-memory audit ring |
| GET | `/api/executions` `/api/executions/{id}` | execution history |

## WebSockets

| Path | Description |
|---|---|
| `WS /ws/services/{name}/logs?follow=1&tail=&grep=&regex=&exclude_regex=&stream=&container=` | live filtered log lines as `{container, service, stream, text}` JSON |
| `WS /ws/services/{name}/journal?unit=&tail=` | live `journalctl -f` lines as `{type:"log", unit, stream, text}` JSON; replays the last `tail` entries first |
| `WS /ws/executions/{id}` | execution stream: `{"type":"execution_started"|"log_output"|"execution_finished", "data":{...}}` |
| `WS /ws/execute` | same, plus client may send `{"type":"run","section":i,"item":j,"params":{}}` |
| `WS /ws/events` | monitoring events: `monitor_state`, `alert_fired`, `alert_resolved`, `auto_action`, `config_reloaded` |

## GitOps

| Method | Path | Description |
|---|---|---|
| GET | `/api/gitops/status` | sync status: url, branch, targets, last result, pending count |
| POST | `/api/gitops/sync` | admin: pull + apply now |
| POST | `/api/gitops/push` | admin: commit & push pending local changes (no-op unless `push_changes`) |
| POST | `/api/gitops/webhook` | **public**, secret-verified (GitHub `X-Hub-Signature-256` or GitLab `X-Gitlab-Token`); triggers an async sync |

## MCP (Model Context Protocol)

The server also exposes the entire API surface as MCP tools over streamable
HTTP at `POST/GET /mcp` (rmcp). Authenticate the same way as the REST API:
`Authorization: Bearer <token>` (or `?token=`); unauthenticated requests get
401. Tool calls run the same handlers, so permissions, compose policies and
audit logging are identical.

Tool names mirror the API: `services_list`, `service_get`,
`service_action` (`{name, action}`), `service_get_compose` /
`service_put_compose`, `service_*_unit`, `service_logs`, `service_files` /
`service_write_file` / `service_mkdir` / `service_rename_file` /
`service_delete_file`, `service_git_*`, `service_backup_*`,
`service_*_monitoring` / `monitoring_*` / `notifier_*`, `systemd_*`,
`commands_list` / `command_run`, `container_exec`, `gitops_*`, `user_*` / `users_list`, `me`,
`logout_all`, `config_get` / `config_status`, `effective_policy`,
`templates`, `audit_list`, `executions_list` / `execution_get`, `health`.

Tools that launch long-running work (actions, backups, executes, clones)
return `{"execution_id": "…"}` — poll with `execution_get`. Complex config
bodies (`service_put_backup`, `service_put_monitoring`, `notifier_*`,
`user_*` features/access) accept a `config`/`rules` JSON object with the
same shape as the REST body.
