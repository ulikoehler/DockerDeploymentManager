# Python client & `ddm-client` CLI

## Install

```bash
cd python
pip install -e .          # installs `ddm-client` (and the shorter `ddm` alias)
pip install -e '.[dev]'   # + pytest for tests
```

## Standalone executable

A self-contained executable (no Python installation required on the client)
can be built on Linux with:

```bash
cd python
./build-executable.sh
./dist/ddm-client --help
```

The result is `python/dist/ddm-client`. Tagged releases also publish
`ddm-client-<version>-linux-x86_64` and `-linux-aarch64` executables with
checksums. The executable is architecture- and libc-specific (currently a
dynamically linked glibc Linux binary). It bundles the client and Python
cryptographic bindings, but it does **not** bundle a PKCS#11 token module:
install the module for your hardware (for example `tpm2-pkcs11`) on the
client machine and point the client at its `.so` as shown below.

## CLI

Config via env or flags: `DDM_URL` (default `http://localhost:8080`),
`DDM_USER`, `DDM_PASSWORD`, or `DDM_TOKEN` (skips login).
`--json` for raw JSON output.

For public-key-bound tokens, set `DDM_TOKEN_ID` plus `DDM_TOKEN_KEY` (or use
`--token-id`/`--token-key`) instead of `DDM_TOKEN`; the client signs the
server's one-time challenge with the private key, uses the resulting
short-lived token, and transparently reactivates it before expiry. Ed25519,
RSA (minimum 2048 bits server-side), ECDSA nistp256/nistp384/nistp521 and
FIDO/U2F security keys (`sk-ssh-ed25519@openssh.com`,
`sk-ecdsa-sha2-nistp256/384@openssh.com`) are supported:

```bash
# once: create a dedicated key if needed, then paste id_ddm.pub when minting
ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ddm   # or: ssh-keygen -t ed25519 -f ~/.ssh/id_ddm
DDM_TOKEN_ID=<token-id> DDM_TOKEN_KEY=~/.ssh/id_ddm ddm-client services
```

### Direct PKCS#11 / TPM keys

`DDM_TOKEN_KEY` can also be a PKCS#11 URI. In that mode the executable talks
to the token directly — `ssh-agent` is not required. The private key never
leaves the token:

```bash
# Debian/Ubuntu example; the exact module path is platform-dependent
export DDM_PKCS11_MODULE=/usr/lib/x86_64-linux-gnu/pkcs11/libtpm2_pkcs11.so
export DDM_TOKEN_ID=<token-id>
export DDM_TOKEN_KEY='pkcs11:token=<token-label>;object=<key-label>;type=private'

# asks for the token user PIN interactively, then uses the token key
ddm-client services
```

For non-interactive use set `DDM_PKCS11_PIN` or pass `--pkcs11-pin`. The PIN
is kept in client memory so the short-lived credential can be renewed before
expiry. `--pkcs11-pin prompt` forces an interactive prompt. Alternatively use
`PKCS11_MODULE` or a `module-path` URI query parameter instead of
`--pkcs11-module`/`DDM_PKCS11_MODULE`.

URI path attributes supported by the client are `token`, `serial`, `object`,
`id`, and `type=private`. Percent-encode spaces and punctuation in labels
(RFC 7512 style). `id` is interpreted as hexadecimal when it is valid even
length hex, otherwise as bytes. Token-module-specific environment variables
still apply; for example tpm2-pkcs11 may need `TPM2_PKCS11_STORE` or
`TPM2_PKCS11_TCTI` depending on how the token store was configured.

RSA keys use SHA-256 PKCS#1 v1.5 signatures; ECDSA uses the curve-mandated
SHA-2 hash and is sent to DDM in ASN.1 DER form. EdDSA keys use pure EdDSA;
the server currently accepts Ed25519 public keys. The server additionally
enforces RSA keys of at least 2048 bits.

### FIDO/U2F security keys

OpenSSH security keys (`ssh-keygen -t ed25519-sk` or `ssh-keygen -t ecdsa-sk`,
optionally `-O application=ssh:…`) are supported directly. Paste the `.pub`
file when minting the token and point `DDM_TOKEN_KEY` at the **private** key
file — it contains no private key material, only the credential handle, so it
is safe to copy between machines, but the physical authenticator must be
attached when signing:

```bash
ssh-keygen -t ed25519-sk -f ~/.ssh/id_ddm_sk   # touch the key when prompted
# paste ~/.ssh/id_ddm_sk.pub in the token UI / API, then:
DDM_TOKEN_ID=<token-id> DDM_TOKEN_KEY=~/.ssh/id_ddm_sk ddm-client services
```

The executable talks to the authenticator over CTAP HID itself; neither
`ssh-agent` nor OpenSSH's middleware setup is required. Encrypted key files
are decrypted with `--token-key-password`/`DDM_TOKEN_KEY_PASSWORD` as usual.
If the authenticator has a PIN, pass `--fido-pin`/ `DDM_FIDO_PIN` or use
`--fido-pin prompt` for an interactive prompt (UV-only authenticators such as
biometric keys need no PIN). When several authenticators are attached, the
client probes them for the credential; `--fido-device`/`DDM_FIDO_DEVICE`
(`/dev/hidrawN`) forces a specific one. Plain U2F-only keys work for
`ecdsa-sha2-nistp256` credentials without user verification.

Notes:

* the server verifies the same payload construction OpenSSH uses —
  `SHA256(application) || flags || counter || SHA256(challenge)` — so
  user-presence and user-verification requirements of the credential are
  enforced by the hardware itself.
* `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp384@openssh.com`
  credentials always require a CTAP2 authenticator; CTAP1/U2F fallback only
  exists for `ecdsa-sha2-nistp256`.
* keys generated with a custom `-O application=` string work unchanged; the
  application is embedded in the public key.

### ssh-agent keys

For non-exportable hardware keys already loaded into `ssh-agent`, point
`DDM_TOKEN_KEY` at the public `.pub` file instead of a private key. The
client then asks the agent to sign each one-time challenge; the private key
never leaves the hardware/agent:

```bash
# exact PKCS#11 module path is platform-dependent
ssh-add -s /path/to/tpm2-pkcs11.so
DDM_TOKEN_ID=<token-id> DDM_TOKEN_KEY=~/.ssh/id_ddm.pub ddm-client services
```

```
ddm-client login
ddm-client services
ddm-client status [service]
ddm-client logs <svc> [--follow] [--grep X] [--regex X] [--exclude-regex X]
     [--stream stderr] [--container web] [--since 1700000000] [--tail 500]
ddm-client journal <svc> [units|show|follow|download] [--unit U]
     [--lines N] [--tail N] [-o file]
ddm-client update|pull|up|down|restart|start|stop|enable|disable <svc>
ddm-client create <name> --compose compose.yml | --template <id> [--var k=v]
     [--no-unit] [--no-enable] [--start]
ddm-client delete <svc> [--keep-dir]
ddm-client compose <svc> get | put [file|-] [--recreate]
ddm-client files <svc> ls|cat|write|mkdir|rename|rm [path] [arg]
ddm-client git <svc> repos|status|log|branches|clone|pull|fetch|checkout
     [path] [url|ref] [--branch B] [-n N]
ddm-client unit <svc> get | put [file|-] [--restart] | check | regenerate
ddm-client backup <svc> status|check|provision|run|snapshots|forget|restore
     [--snapshot S] [--target /path]
ddm-client monitor status|events|test [svc]
ddm-client notify list|add|update|remove <id> [--type telegram] [--set k=v]
     [--json-body '{...}']
ddm-client notify-test <id> [--message ...]
ddm-client users list|show|add|remove|passwd|access|roles|policy|features ...
ddm-client commands                              # list sections/items
ddm-client exec <section> <item> [--param k=v]   # run + stream output
ddm-client cexec <svc> <container> <cmd...>      # docker exec, streamed
ddm-client events                                # monitoring events
ddm-client audit                                 # audit ring (admin)
```

Lifecycle commands stream the execution output live and exit with the
execution's status.

## Library

```python
from ddm_client import DdmClient

c = DdmClient("http://localhost:8080")
c.login("admin", "secret")

# or activate a key-bound token (no long-lived bearer secret involved):
# c.activate_token_key("<token-id>", "~/.ssh/id_ddm")  # private key
# c.activate_token_key("<token-id>", "~/.ssh/id_ddm.pub")  # or key in ssh-agent
# c.activate_token_key("<token-id>", "pkcs11:token=tpm;object=ddm;type=private",
#                        pkcs11_module="/usr/lib/x86_64-linux-gnu/pkcs11/libtpm2_pkcs11.so",
#                        pkcs11_pin="…")  # direct PKCS#11/TPM key

for s in c.services():
    print(s["name"], s["running"], "/", s["total"])

# filtered logs snapshot
for line in c.logs("web", tail=500, grep="error", stream="stderr"):
    print(line["text"])

# live follow
import asyncio
async def tail():
    it = await c.follow_logs("web", regex="ERROR")
    async for line in it:
        print(line)
asyncio.run(tail())

# journalctl for the service unit + backup units
c.journal_units("web")                    # ["web.service", "ddm-backup-web.service", "ddm-backup-web.timer"]
print(c.journal("web", lines=100))        # snapshot, cat format
open("web.log", "wb").write(c.journal_download("web", unit="ddm-backup-web.service"))
async def jtail():
    it = await c.follow_journal("web", unit="web.service")
    async for line in it:
        print(line["text"], end="")
asyncio.run(jtail())

# compose round-trip (policy-validated server-side)
comp = c.get_compose("web")
c.put_compose("web", new_content, recreate=True)

# users
c.create_user("ci", "…", roles=["operator"],
              access=[{"type": "glob", "pattern": "web-*", "effect": "allow"}])
c.set_access("ci", [{"type": "exact", "pattern": "core", "effect": "deny"}])

# backup / monitoring / commands
c.backup_run("pg-app")
c.backup_snapshots("pg-app")
r = c.run_command(0, 1, {"all": "true"})
print(r["execution_id"])

# docker exec inside a service's container (exec_containers feature)
r = c.exec_in_container("web", "web-app-1", "ls -la /app")
r = c.exec_in_container("web", "web-app-1", ["sh", "-c", "id"])
print(r["execution_id"])
```

`DdmError` carries `.status` and `.message`. `stream_execution(id)` is an
async iterator of `ServerMessage` dicts (same for `follow_logs`).

### GitOps

```python
c.gitops_status(); c.gitops_sync(); c.gitops_push()
```

```bash
ddm-client gitops status|sync|push
```
