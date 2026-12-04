# Deployment

ddm is a **single static-ish binary** (`ddm-server`) with the web UI,
REST API, MCP server, and CLI compiled in. The standard install is
**bare-metal**: binary + config files + a systemd unit. It runs with
effective host root by design — it manages host systemd units, container
resources, and the service root — so there is no sandbox to speak of
either way; running it in a privileged container adds complexity without
adding isolation.

## Bare-metal install (standard)

One-liner — fetches the latest release, verifies SHA256, installs:

```bash
curl -fsSL https://raw.githubusercontent.com/ulikoehler/DockerDeploymentManager/main/install.sh | sudo bash
```

Set `DDM_VERSION=vX.Y.Z` to pin a release instead of tracking latest.

Or manually — release tarballs (`ddm-<ver>-linux-<arch>.tar.gz`) are
attached to every `v*` GitHub release and contain `ddm-server`,
`config.yaml`, `ddm.service`, and `install.sh`:

```bash
tar xzf ddm-<ver>-linux-x86_64.tar.gz
cd ddm-<ver>-linux-x86_64
sudo ./install.sh
```

The installer:

- installs the binary to `/opt/ddm/bin/ddm-server`
- writes `/etc/ddm/config.yaml` (bare-metal variant: `host_exec: local`,
  `host_systemd_dir: /etc/systemd/system`), `/etc/ddm/ddm.env` (generated
  `DDM_JWT_SECRET`, mode 0600), and an empty `/etc/ddm/users.yaml`
- installs and enables `ddm.service`

Then create the first admin:

```bash
/opt/ddm/bin/ddm-server --config /etc/ddm/config.yaml \
    user add admin --role admin --generate
```

Manual equivalent (if you build from source):

```bash
cargo build --release -p ddm-server   # web/dist is embedded automatically
install -m755 target/release/ddm-server /opt/ddm/bin/ddm-server
cp deploy/bare-metal/config.yaml /etc/ddm/config.yaml
cp deploy/bare-metal/ddm.service /etc/systemd/system/ddm.service
# Podman rootful hosts may prefer ddm.podman.service instead.
# …then the env/users steps from install.sh
systemctl daemon-reload && systemctl enable --now ddm
```

### host paths (bare metal)

| path | purpose |
|---|---|
| `/opt/services` | service root — compose projects ddm manages |
| `/etc/ddm/config.yaml` | hot-reloaded config |
| `/etc/ddm/users.yaml` | users (argon2 hashes), mode 0600 |
| `/etc/ddm/ddm.env` | `DDM_JWT_SECRET` etc., mode 0600 |
| `/var/lib/ddm` | monitor/exec state |

`paths.host_exec: local` makes ddm run `systemctl`, the configured
container runtime/compose provider, `restic`, `git` etc. directly — they
are host binaries, no nsenter.

## Container image (optional)

For hosts where you prefer a containerized ddm, an image
`ulikoehler/ddm` is published to Docker Hub on every push to `main`
(amd64+arm64) and can also be built locally. Podman can run the same OCI
image; mount the Podman socket shown below instead of Docker's.

```yaml
services:
  ddm:
    image: ulikoehler/ddm:latest   # or build: .
    restart: unless-stopped
    pid: host                  # nsenter -t 1 needs the host PID ns
    privileged: true           # nsenter needs CAP_SYS_ADMIN
    ports: ["8080:8080"]
    environment:
      DDM_JWT_SECRET: change-me
      # SLACK_WEBHOOK_URL: https://hooks.slack.com/…
      # TELEGRAM_BOT_TOKEN: …
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /opt/services:/opt/services    # same path both sides!
      - /etc/systemd/system:/host/systemd    # host unit dir
      - ./data:/etc/ddm                       # config + users
      - ./data-state:/var/lib/ddm             # monitor state
```

### Why each mount

| mount | purpose |
|---|---|
| runtime socket (`docker.sock` or `podman.sock`) | container listing/logs (bollard-compatible API) + compose/CLI provider |
| service root (same path both sides) | compose files + `meta.yaml`; generated units and `backup.sh` reference `WorkingDirectory=`/`cd` paths that must be valid **on the host** |
| `/etc/systemd/system → /host/systemd` | unit files are written here; `systemctl` runs via nsenter on the host |
| `./data` | config.yaml + users.yaml (hot-reloaded) |
| `/var/lib/ddm` | monitor state dir |

If the service dir must have different paths inside/outside, set
`paths.host_services_root` to the host path.

### host_exec modes

- `nsenter` (default): host commands run as
  `nsenter --target 1 --mount --uts --ipc --net -- <cmd>` — host binaries,
  host systemd. Requires `pid: host` + `privileged: true`.
- `local`: commands run directly. Used by bare-metal installs and for
  development.

## Requirements on the host

- Docker **or** Podman, plus a supported compose provider
  (`docker compose`, `docker-compose`, or `podman compose`)
- systemd (for unit management, backup timers, group commands)
- `restic` (only if `backup.enabled` — resolved via `which` on the host)
- git (for git clone/pull features)

## Podman

ddm uses Podman's Docker-compatible API socket, so container
list/inspect/logs/exec/archive operations go through the same client as
Docker. Compose still runs through a provider command; Podman itself does
not implement Compose.

### Rootful Podman (bare metal)

1. Enable the Podman API socket on the host:

   ```bash
   systemctl enable --now podman.socket
   ```

2. Install a compose provider on the host — either Docker Compose
   (`docker compose` or `docker-compose`) or Podman's `podman compose`
   wrapper with `docker-compose`/`podman-compose` underneath.

3. Configure ddm:

   ```yaml
   runtime:
     engine: podman
     socket: /run/podman/podman.sock
     compose_command: [podman, compose]   # or [docker, compose] / [docker-compose]
     cli_command: [podman]
     systemd_dependency: podman.socket
   ```

   Generated service units get `Requires=podman.socket`/`After=podman.socket`
   and no `Group=docker`. `DOCKER_HOST`/`CONTAINER_HOST` are set automatically
   for compose and image-load commands.

### Rootless Podman (bare metal)

Rootless mode is socket-mediated: ddm still runs as root and uses systemd
system units, but generated units run the compose provider as the
configured user and talk to that user's Podman socket.

1. As the service user, enable the user socket/service:

   ```bash
   systemctl --user enable --now podman.socket
   loginctl enable-linger podmanuser   # keep the user manager/socket available
   ```

2. Install `docker-compose` or Docker Compose (`docker compose`) for that
   user/host. Do **not** use `podman`/`podman-compose` here: run as root it
   would address rootful Podman storage instead of the user's socket.

3. Configure ddm:

   ```yaml
   runtime:
     engine: podman
     mode: rootless
     user: podmanuser
     socket: /run/user/1000/podman/podman.sock   # use the user's actual uid
     compose_command: [docker-compose]          # or [docker, compose]
     cli_command: [docker]
     # systemd_dependency: ""                    # optional explicit dependency
   ```

   Generated units get `User=podmanuser`, no docker group, no default
   `Requires=`, and `DOCKER_HOST`/`CONTAINER_HOST` pointing at the user
   socket. Rootless bind mounts still follow the user's subordinate UID
   ranges; ensure service directories are readable by `user` (and writable
   only where the workload needs it).

#### Multiple rootless users (per-service isolation)

Different services can live in different users' Podman storage. Each user
needs the same one-time host setup as above — `ddm-server runtime-user
ensure <name>` performs the linger + `podman.socket` steps idempotently
once the account exists:

```bash
# one-time per user (uid/subuid ownership stays an explicit admin decision)
useradd --system -M -s /usr/sbin/nologin alice
# ensure /etc/subuid + /etc/subgid ranges for alice (useradd may not add them)

# add to config.yaml
runtime:
  users:
    - user: alice
      # socket: /run/user/1001/podman/podman.sock   # optional explicit path

# then provision (linger + systemctl --user enable --now podman.socket)
ddm-server runtime-user ensure alice
ddm-server runtime-user socket alice   # prints the resolved socket path
```

Assign a service by writing `meta.yaml` in its service dir:

```yaml
runtime_user: alice
# runtime_socket: /run/custom/podman.sock   # optional absolute override
```

`runtime_user` must be `runtime.user` or a `runtime.users` entry — anything
else is rejected when the meta is written and again at execution time
(fail closed, since the agent runs as root). DDM routes that service's
compose actions, generated unit (`User=` + per-user `DOCKER_HOST`),
container logs/exec/archive/volumes, and backup script to the user's
socket; `/api/health` reports per-user availability under
`runtime.users`.

Notes:

- In the **containerized** deployment every user socket used must be
  bind-mounted into the ddm container at the same path
  (`/run/user/<uid>/podman/podman.sock`), since compose actions run
  in-container. Host-side paths (units, backup scripts, service delete)
  always use the real host path.
- Registry credentials are per-user (`~/.docker/config.json` or
  `podman login`); `image load`/registry imports still target the primary
  `runtime.socket` only.
- Service directories should be readable by each assigned user; compose
  writes (`.env`, bind sources) need write access where the workload
  requires it.

### Containerized ddm on Podman

Run the same image under Podman and mount the socket at the same path used
in `runtime.socket`:

```yaml
services:
  ddm:
    image: ulikoehler/ddm:latest
    # podman run --pid=host --privileged ...
    volumes:
      - /run/podman/podman.sock:/run/podman/podman.sock   # rootful
      # - /run/user/1000/podman/podman.sock:/run/user/1000/podman/podman.sock  # rootless
      # - /run/user/1001/podman/podman.sock:/run/user/1001/podman/podman.sock  # per-user (repeat per runtime.users entry)
      - /opt/services:/opt/services
      - /etc/systemd/system:/host/systemd
      - ./data:/etc/ddm
      - ./data-state:/var/lib/ddm
```

Use the same `runtime:` config as bare metal. For the container image,
`[docker, compose]` and `[docker]` are convenient providers because the
image already ships the Docker-compatible CLI; `podman` is also installed
for `podman compose`/`CONTAINER_HOST` workflows.

### Runtime smoke test

`GET /api/health` returns a non-secret `runtime` object (`engine`, `mode`,
`available`, `probe`, configured compose/CLI argv, and systemd dependency).
The e2e suite includes `85-runtime-health.mjs`; point it at a Podman-backed
ddm and assert the matrix entry point:

```bash
DDM_URL=http://localhost:8080 DDM_USER=admin DDM_PASS=... \
DDM_EXPECT_RUNTIME=podman DDM_EXPECT_RUNTIME_MODE=rootless \
npm test --prefix e2e
```

For rootful Podman use `DDM_EXPECT_RUNTIME_MODE=rootful` (or omit the mode
assertion). Docker CI runs the same test with `DDM_EXPECT_RUNTIME=docker`.

## Exposing the UI through a reverse proxy

DDM serves plain HTTP and has its own login + JWT sessions, so any
reverse proxy works. WebSocket endpoints (`/ws/*`, log follow, exec
output) need no special handling beyond normal HTTP upgrade support —
Traefik, nginx, and Caddy all proxy them transparently.

### Traefik (file provider, live-reload)

This is the setup running on `localgrid.de` (`ddm.localgrid.de` →
DDM on `:8090`). Traefik runs with `network_mode: host`, so it reaches
the bare-metal DDM via loopback — no extra container or host-gateway
mapping needed.

Drop a file into the watched conf dir (e.g.
`/opt/services/traefik/conf/ddm.toml`); Traefik picks it up within a
second, no restart:

```toml
# DDM — bare-metal on :8090. TLS via the existing cloudflare DNS-01
# wildcard cert (*.localgrid.de).
[http.routers.ddm]
rule = "Host(`ddm.localgrid.de`)"
service = "ddm"
entryPoints = ["websecure"]

[http.routers.ddm.tls]
certresolver = "cloudflare"

[http.services.ddm.loadbalancer]
passHostHeader = true   # DDM's WS Origin check needs the real Host

[[http.services.ddm.loadbalancer.servers]]
url = "http://127.0.0.1:8090"
```

Notes:

- `passHostHeader = true` matters: the WebSocket handlers validate
  `Origin`/`Host`, so the browser-visible hostname must reach DDM.
- If you terminate TLS at the proxy, leave `listen` on plain HTTP —
  do not configure `tls` inside DDM.
- For an extra auth layer in front of the DDM login, attach a
  `basicAuth`/`forwardAuth` middleware to the router — but note DDM
  still requires its own login afterwards.
- If Traefik is NOT host-networked (bridge mode), point the server URL
  at the host gateway instead, e.g. `http://172.17.0.1:8090`, and make
  sure `0.0.0.0:8090` is reachable from the docker bridge (it is, since
  `listen` binds all interfaces — consider a firewall rule if the port
  should not be publicly reachable directly).

### nginx example

```nginx
server {
    listen 443 ssl;
    server_name ddm.example.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8090;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;   # websockets
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

## Upgrades

**Bare metal:** download the new tarball, `systemctl stop ddm`, replace
`/opt/ddm/bin/ddm-server`, `systemctl start ddm`. Config and users live
in `/etc/ddm` and are untouched; new config keys fall back to defaults.

**Docker:** `docker compose pull && docker compose up -d`. The image's
embedded example config is shadowed by the `./data` volume and never
overwritten.
