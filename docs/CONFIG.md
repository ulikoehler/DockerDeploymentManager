# Configuration reference

ddm loads `config.yaml` (default `/etc/ddm/config.yaml`, `--config` to
override). Both `config.yaml` and `users.yaml` are **watched and hot-
reloaded** — invalid reloads are rejected and logged; the previous config
keeps running. Check `GET /api/config/status` for the last reload result.

## config.yaml

### `server`

| key | default | notes |
|---|---|---|
| `listen` | `0.0.0.0:8080` | bind address |
| `jwt_secret_env` | `DDM_JWT_SECRET` | env var holding the JWT secret. If unset a random secret is generated (all sessions die on restart) |
| `token_ttl_minutes` | `720` | JWT lifetime |
| `web_dir` | — | dir with `index.html`+`bundle.js`; omitted → API only |
| `cors_origins` | `[]` | extra allowed origins: enables a CORS layer for the listed origins and is the allowlist for `/ws/*` browser handshakes (same-origin is always allowed; empty = no CORS headers) |

### `webdav`

The WebDAV file surface (`/dav`) — see `docs/API.md`. Off by default: it is
a second write path into the service directories, so enabling it is an
explicit decision. Per-user access is controlled by the `mount_files`
feature (reads), `edit_files` (writes) and the usual service access rules.

```yaml
webdav:
  enabled: false              # serve /dav at all
  max_upload_bytes: 536870912 # largest single PUT
  lock_timeout_secs: 3600     # ceiling for LOCK timeouts
```

### `paths`

| key | default | notes |
|---|---|---|
| `services_root` | `/opt/services` | service dirs inside the container |
| `host_services_root` | `services_root` | same path seen by the host — used in `WorkingDirectory=` and `backup.sh`. Keep identical inside and outside (easiest: mount the same host path at the same container path) |
| `compose_file` | `docker-compose.yml` | preferred compose filename |
| `host_systemd_dir` | `/host/systemd` | bind-mount of the host's `/etc/systemd/system` |
| `host_exec` | `nsenter` | `nsenter` (container) or `local` (bare metal/tests) |
| `nsenter_target` | `1` | host PID for nsenter |

### `docker`

| key | default | notes |
|---|---|---|
| `socket` | `/var/run/docker.sock` | Docker API socket; ignored when `runtime.engine: podman` unless `runtime.socket` is unset and no Podman default applies |
| `compose_command` | `[docker, compose]` | Docker compose invocation; ignored for Podman unless copied into `runtime.compose_command` |

### `runtime`

Container-runtime selection. Docker is the default, so existing configs do
not need this section. Podman is used through its Docker-compatible API
socket; the same container operations (list/inspect/logs/exec/archive) work
for both engines.

| key | default | notes |
|---|---|---|
| `engine` | `docker` | `docker` or `podman` |
| `socket` | Docker: `docker.socket`; Podman rootful: `/run/podman/podman.sock`; rootless: required | API socket used by the container client |
| `compose_command` | Docker: `docker.compose_command`; Podman rootful: `[podman, compose]`; Podman rootless: `[docker-compose]` | argv for compose actions, generated units, backups, and custom compose commands |
| `compose_env` | `{}` | extra environment for compose invocations, generated units, and backup scripts |
| `cli_command` | `[docker]` / Podman rootful `[podman]` / rootless `[docker]` | argv for runtime CLI operations such as registry image load |
| `mode` | `rootful` | `rootful` or `rootless` (rootless currently means socket-mediated Podman) |
| `user` | — | required for `mode: rootless`; the user that owns the rootless socket and generated unit `User=` |
| `systemd_dependency` | Docker `docker.service`; Podman rootful `podman.socket`; rootless none | `Requires=`/`After=` unit for generated services and backup units; `""` omits it |
| `unit_user` / `unit_group` | `root` / Docker `docker`, Podman none (rootless Podman: `user`) | generated unit `User=`/`Group=` overrides; `""` omits the line |
| `users` | `[]` | extra OS users a service may be assigned to via `meta.yaml: runtime_user` (rootless Podman only); each entry is `{user, socket?}` — `socket` defaults to `/run/user/<uid>/podman/podman.sock` derived via `id -u` |

For Podman, `DOCKER_HOST` and `CONTAINER_HOST` are derived from
`runtime.socket` automatically (explicit `compose_env` values win), so
Docker-compatible providers can be used against the Podman socket.

Rootful Podman example:

```yaml
runtime:
  engine: podman
  socket: /run/podman/podman.sock
  compose_command: [podman, compose]   # or [docker, compose] / [docker-compose]
  cli_command: [podman]
  systemd_dependency: podman.socket
```

Rootless Podman example (the socket is the user's `podman system service`
endpoint; generated units run compose as `user`):

```yaml
runtime:
  engine: podman
  mode: rootless
  user: podmanuser
  socket: /run/user/1000/podman/podman.sock
  compose_command: [docker-compose]    # or [docker, compose]
  cli_command: [docker]
  # systemd_dependency: ""             # optional explicit system dependency
```

`mode: rootless` requires `user`, an explicit `socket`, Docker-compatible
`compose_command`/`cli_command` (`docker compose`, `docker-compose`, or
`docker`), and `unit_user` either unset or equal to `user`. A Podman CLI
provider would address rootful storage when run by the root agent, so it is
rejected for rootless mode.

#### Per-service runtime users (rootless Podman)

With `mode: rootless`, individual services can live in a different user's
Podman storage by setting fields in the service's `meta.yaml`:

```yaml
runtime_user: alice          # OS user; must be `runtime.user` or a
                             # `runtime.users` entry — anything else is
                             # rejected (fail closed)
runtime_socket: /run/.../podman.sock   # optional override; must be absolute
                                       # and end in podman.sock/docker.sock
```

DDM then routes that service's compose actions, generated systemd unit
(`User=` + `DOCKER_HOST`), container API calls (logs/exec/archive/volumes),
and backup script at the assigned user's socket. Services without
`runtime_user` use `runtime.user` as before. Provision a user with
`ddm-server runtime-user ensure <name>` (see DEPLOYMENT.md); create the OS
account and subuid/subgid ranges out of band first.

### `logging`

`default_tail` (200), `max_tail` (5000), `history_executions` (200).

### `security`

| key | default | notes |
|---|---|---|
| `default_access` | `deny` | fallback when no access rule matches a user |
| `default_policy` | `strict` | policy for users without `compose_policy` |
| `policy_floor` | `default_policy` | policy every compose write must satisfy, enforced agent-side regardless of the submitting user; `unrestricted` disables the floor |
| `unit_edit_requires` | `admin` | role needed to write raw unit files |
| `policies` | see below | named `ComposePolicy` map |
| `webauthn` | localhost development defaults | passkey relying-party settings; set explicitly for production |

Passkeys use WebAuthn and are bound to the relying-party id and browser
origin. For a production host configure for example:

```yaml
security:
  webauthn:
    rp_id: ddm.example.com          # bare host name, no scheme/port
    rp_name: DDM
    origins:
      - https://ddm.example.com     # exact browser-visible origin(s)
    allow_subdomains: false
    allow_any_port: false
```

With no explicit `origins`, DDM uses `http://localhost:8080` for local
development, or `https://<rp_id>` when only `rp_id` is set. HTTPS is required
except on localhost.

A `ComposePolicy` (all keys optional, strict defaults):

```yaml
deny_privileged: true            # no privileged: true
deny_host_namespaces: true       # no network_mode: host, pid: host, ipc/uts/cgroup host, service:/container: modes
deny_docker_socket: true         # no Docker/Podman socket mounts, incl. runtime.socket
deny_devices: true               # no devices:
deny_root_user: false            # deny `user: root`/`user: "0"`
deny_isolation_overrides: true   # no userns_mode/cgroup_parent/security_opt overrides
cap_add:    { mode: allowlist, list: [] }         # allowlist|denylist
sysctls:    { mode: allowlist, list: [] }
allowed_bind_sources: []         # glob list of host paths; empty = deny all binds
deny_bind_targets: [...]         # glob list of container paths
allowed_port_range: [1024,65535] # published host ports
allowed_registries: []           # image prefix list; empty = any
max_services_per_compose: 20
```

Always rejected regardless of policy: `..` in bind sources, mounting
`.restic_password`, `extends`/`include` outside the service dir.

Relative bind sources (`./data:/path`) are resolved against the directory
containing the compose file before `allowed_bind_sources` matching, exactly
like `docker compose` resolves them at runtime.

The agent additionally enforces `policy_floor` on every compose
write/create — including git clones that deliver a compose file — so a
hostile or buggy server cannot push compose content past it. It defaults
to `default_policy`; point it at a dedicated, more permissive policy (e.g.
`infra`) when you need to manage host-networked or privileged services
like Traefik or Home Assistant while keeping `default_policy` strict for
regular users. Set it to `unrestricted` to disable the floor entirely.

Users opt out of validation with `compose_policy: unrestricted` (explicit,
per-user; logged to the audit log on every save). Note this only skips the
*caller's* policy check — the `policy_floor` still applies.

### `service_templates`

```yaml
- id: hello
  title: Hello world
  description: nginx
  compose_template: /etc/ddm/templates/hello-compose.yml
  create_unit: true
  vars:
    - { name: port, label: HTTP port, required: true, default: "8081" }
```

Template substitutions: `{service}`, `{dir}` (host dir), `${var}` and
`{{var}}` for each declared var.

### `systemd`

| key | default | notes |
|---|---|---|
| `unit_template` | built-in | path to a custom template; placeholders: `{service}` `{dir}` `{compose_file}` `{compose_bin}` `{runtime_dependency}` `{unit_user_line}` `{unit_group_line}` `{compose_env_lines}` |
| `compose_binary` | `auto` | legacy override for generated units: `auto` probes the configured runtime (`docker-compose`/`docker compose` for Docker, `podman compose`/Docker-compatible providers for Podman); or an explicit command |
| `daemon_reload_after_change` | `true` | |
| `groups` | `[]` | see below |

Groups expose host units and custom commands (e.g. "pull + restart"):

```yaml
groups:
  - id: managed
    title: Managed services
    unit_regex: "^web-.*\\.service$"
    custom_commands:
      - type: docker_compose_pull           # or docker_compose_pull_restart | shell
        id: pull
        label: Pull images
        work_dir_template: "/opt/services/{service}"   # {unit} {service} substituted
      - type: shell
        id: reload
        label: Reload
        program: systemctl
        args: ["reload", "${unit}"]
```

### `backup`

See [BACKUP.md](BACKUP.md). Keys: `enabled`, `restic_binary` (`auto` resolves
on host), `repository_base` (+ service name per repo) or
`repository_template` (`{base}`, `{service}`), `password_mode:
per_service_file`, `extra_env`, `excludes`, `retention {keep_*}`, `scheduler:
systemd_timer|internal|none`, `on_calendar`, `unit_prefix`.

### `monitoring`

See [MONITORING.md](MONITORING.md). Keys: `enabled`, `allow_auto_actions`,
`check_interval_secs`, `state_dir`, `defaults {notify, failure_threshold,
cooldown_secs}`, `rules` (global per-matcher log alerts), `notifiers`
(`slack_webhook`/`telegram`/`email`/`webhook`; secrets via `*_env`).

### `sections`

Generic command sections (see example in `config.example.yaml`). Items take
`title`, `description`, `work_dir`, `icon`, `parameters` (`string|boolean|
number` with `required`, `validation_regex`, `default`, `min`, `max`),
`button_label`, `required_role`, `on_host` (default `true`), and
`command_sequence` — a list of `{program, args}` where args are
`{type: value, value: "..."}` (with `${param}` substitution),
`{type: variable, name: p}`, `{type: conditional, variable: b, true_args: [],
false_args: []}` or `{type: optional, flag: --x, variable: p}`.

### `users_file`

Path to `users.yaml`; relative = next to `config.yaml`.

## users.yaml

```yaml
users:
  - name: admin
    password_hash: "$argon2id$v=19$…"
    roles: [admin]
    access: []
    compose_policy: unrestricted
  - name: ci
    password_hash: "$argon2id$v=19$…"
    roles: [operator]
    access:
      - { type: exact, pattern: core, effect: deny }
      - { type: glob, pattern: "web-*", effect: allow }
    features:
      create_services: true
      edit_compose: true
      edit_units: false
      run_commands: true
      manage_backup: false
      manage_monitoring: false
      edit_files: false        # file tree editing + git ops
      exec_containers: false   # docker exec inside the user's services' containers
      mount_files: false       # WebDAV (/dav) access to the service dirs
    compose_policy: strict
    restrictions:                # hard ceiling, all denied by default;
      deny_privileged: true      # set a flag to false to grant that
      deny_host_namespaces: true # exception for this user only
      deny_docker_socket: true
      deny_devices: true
      deny_root_user: true
      deny_isolation_overrides: true
      deny_cap_add: true
      deny_sysctls: true
```

`restrictions` applies to every non-admin user on top of `compose_policy`
— even `unrestricted`. Omit the block to get the secure defaults shown
above; set individual flags to `false` to allow that capability. Admins
are exempt (see docs/SECURITY.md §4).

Passkey enrollment adds a `passkeys:` list to the user entry. Entries contain
a base64url credential `id`, optional display `name`, `created_at` timestamp
and the public WebAuthn credential material/counter state needed for future
assertions. They contain no secret key material and are normally managed only
through `/api/auth/passkeys*` rather than edited by hand. `token_version` is
an internal revocation counter bumped on password changes.

Access rules are evaluated in order; first match wins. No match →
`security.default_access`. Admins bypass access rules and feature flags.

## meta.yaml (per service)

Written by `PUT /api/services/{n}/backup` and `/monitoring`, or by hand:

```yaml
description: …
backup: { enabled: true, paths: [...], excludes: [...], stdin_dumps: [...], schedule_enabled: true }
monitoring:
  health: { kind: docker_healthcheck, interval_secs: 30, notify: [...], actions: [...] }
  log_alerts: [{ id, regex, exclude_regex?, container, notify?, cooldown_secs?, actions? }]
```

## `gitops` — repository sync

| key | default | meaning |
|---|---|---|
| `enabled` | `false` | master switch |
| `url` | — | clone URL (https recommended) |
| `branch` | `main` | tracked branch |
| `token` / `token_env` | — | PAT injected into the https remote URL |
| `interval_secs` | `300` | poll interval; `0` = webhook only |
| `webhook_secret` / `webhook_secret_env` | — | HMAC (GitHub) or token (GitLab) for `POST /api/gitops/webhook`; required for the endpoint to accept anything |
| `push_changes` | `false` | opt-in: commit local target changes back |
| `push_interval_secs` | `60` | how often dirty targets are pushed |
| `commit_name` / `commit_email` | `ddm` / `ddm@localhost` | commit identity |
| `prune` | `false` | delete files missing from the repo (never touches `.git`, `.restic_*`, `*.lock`, `*.tmp`, or the users file in a config target) |
| `targets` | `[]` | `{into: services|config, path: <repo subdir>}` mappings |

See [GITOPS.md](GITOPS.md).
