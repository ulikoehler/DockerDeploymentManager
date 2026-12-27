"""DDPM API client.

Usage:
    client = DdmClient("http://host:8080")
    client.login("admin", "secret")
    for svc in client.services(): ...
    for line in client.follow_logs("web", grep="error"): ...
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional
from urllib.parse import unquote

import httpx


class DdmError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _ssh_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _read_ssh_string(buf: bytes, pos: int) -> tuple[bytes, int]:
    if len(buf) - pos < 4:
        raise DdmError(0, "truncated SSH wire data")
    n = struct.unpack(">I", buf[pos:pos + 4])[0]
    pos += 4
    if len(buf) - pos < n:
        raise DdmError(0, "truncated SSH wire data")
    return buf[pos:pos + n], pos + n


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        part = sock.recv(n - len(out))
        if not part:
            raise DdmError(0, "ssh-agent closed the connection")
        out += part
    return out


def _agent_request(sock: socket.socket, payload: bytes) -> bytes:
    sock.sendall(struct.pack(">I", len(payload)) + payload)
    n = struct.unpack(">I", _recv_exact(sock, 4))[0]
    if n > 1024 * 1024:
        raise DdmError(0, "implausibly large ssh-agent response")
    return _recv_exact(sock, n)


def _openssh_public_blob(key_bytes: bytes) -> bytes | None:
    try:
        parts = key_bytes.decode().split()
    except UnicodeDecodeError:
        return None
    if len(parts) < 2:
        return None
    kind = parts[0]
    if kind not in {
        "ssh-ed25519", "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512",
        "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "sk-ecdsa-sha2-nistp384@openssh.com",
    }:
        return None
    try:
        blob = base64.b64decode(parts[1].encode(), validate=True)
        embedded, pos = _read_ssh_string(blob, 0)
    except Exception:
        return None
    # RFC 8332 RSA keys keep "ssh-rsa" inside the key blob even when the
    # signature algorithm is rsa-sha2-256/512.
    expected = "ssh-rsa" if kind.startswith(("ssh-rsa", "rsa-sha2-")) else kind
    if embedded.decode(errors="ignore") != expected:
        return None
    return blob


def _agent_wire_signature_to_ddm(key_blob: bytes, wire: bytes) -> bytes:
    """Convert an SSH-agent signature to DDM's algorithm-native encoding."""
    try:
        from cryptography.hazmat.primitives.asymmetric.utils import (
            encode_dss_signature,
        )

        key_alg, pos = _read_ssh_string(key_blob, 0)
        alg_raw, pos = _read_ssh_string(wire, 0)
        blob, pos = _read_ssh_string(wire, pos)
        key_type = key_alg.decode()
        alg = alg_raw.decode()
        if key_type.startswith("sk-"):
            # Security-key signatures append flags and a uint32 counter after
            # the inner signature object.
            if len(wire) - pos != 5:
                raise ValueError("malformed security-key signature trailer")
        elif pos != len(wire):
            raise ValueError("trailing data")
    except (ValueError, UnicodeDecodeError, DdmError) as e:
        raise DdmError(0, "malformed ssh-agent signature") from e

    if key_type == "ssh-rsa":
        if alg not in {"rsa-sha2-256", "rsa-sha2-512"}:
            raise DdmError(
                0,
                "ssh-agent used a non-SHA-2 RSA signature; enable rsa-sha2 support",
            )
        return blob
    if alg != key_type:
        raise DdmError(0, "ssh-agent signature algorithm does not match the key")
    if key_type == "ssh-ed25519":
        if len(blob) != 64:
            raise DdmError(0, "malformed Ed25519 ssh-agent signature")
        return blob
    if key_type.startswith("ecdsa-sha2-nistp"):
        try:
            r_raw, pos = _read_ssh_string(blob, 0)
            s_raw, pos = _read_ssh_string(blob, pos)
            if pos != len(blob):
                raise ValueError("trailing data")
            # OpenSSH encodes ECDSA r/s as mpints inside the signature blob;
            # DDM uses the ASN.1 DER form emitted by OpenSSL/PKCS#11.
            return encode_dss_signature(
                int.from_bytes(r_raw, "big"), int.from_bytes(s_raw, "big"))
        except (ValueError, DdmError) as e:
            raise DdmError(0, "malformed ECDSA ssh-agent signature") from e
    if key_type.startswith("sk-"):
        # FIDO security-key signatures need the authenticator flags and
        # signature counter in addition to the inner signature. Keep the
        # OpenSSH security-key signature object intact; the server parses and
        # verifies those fields cryptographically.
        return wire
    raise DdmError(0, f"unsupported ssh-agent key type {key_type}")


def _sign_with_ssh_agent(public_key_path: str, message: bytes) -> bytes:
    """Sign with a key held by ssh-agent (including PKCS#11/TPM-backed keys)."""
    agent_path = os.environ.get("SSH_AUTH_SOCK")
    if not agent_path:
        raise DdmError(0, "SSH_AUTH_SOCK is not set for agent-backed token key")
    try:
        key_bytes = open(os.path.expanduser(public_key_path), "rb").read()
    except OSError as e:
        raise DdmError(0, f"cannot read token public key: {e}") from e
    key_blob = _openssh_public_blob(key_bytes)
    if key_blob is None:
        raise DdmError(0, "token key is neither an OpenSSH private key nor a supported public key")

    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(10)
            sock.connect(agent_path)
            response = _agent_request(sock, b"\x0b")  # request identities
            if not response or response[0] != 12:
                raise DdmError(0, "ssh-agent did not return identities")
            if len(response) < 5:
                raise DdmError(0, "truncated ssh-agent identity response")
            count = struct.unpack(">I", response[1:5])[0]
            pos = 5
            found = None
            for _ in range(count):
                blob, pos = _read_ssh_string(response, pos)
                _comment, pos = _read_ssh_string(response, pos)
                if blob == key_blob:
                    found = blob
                    break
            if found is None:
                raise DdmError(0, "token public key was not found in ssh-agent")

            # SSH2_AGENTC_SIGN_REQUEST. Flag 2 asks RSA signers for
            # rsa-sha2-256; it is ignored for Ed25519/ECDSA keys.
            payload = (b"\x0d" + _ssh_string(found) + _ssh_string(message)
                       + struct.pack(">I", 2))
            response = _agent_request(sock, payload)
            if not response:
                raise DdmError(0, "empty ssh-agent sign response")
            if response[0] == 5:
                raise DdmError(0, "ssh-agent refused to sign the token challenge")
            if response[0] != 14:
                raise DdmError(0, "unexpected ssh-agent sign response")
            wire, pos = _read_ssh_string(response, 1)
            if pos != len(response):
                raise DdmError(0, "trailing data in ssh-agent sign response")
            return _agent_wire_signature_to_ddm(found, wire)
    except OSError as e:
        raise DdmError(0, f"cannot use ssh-agent: {e}") from e



_FIDO_USER_PRESENCE_REQUIRED = 0x01
_FIDO_USER_VERIFICATION_REQUIRED = 0x04
_SK_PRIVATE_KEY_TYPES = {
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "sk-ecdsa-sha2-nistp384@openssh.com",
}
_OPENSSH_PRIVATE_START = b"-----BEGIN OPENSSH PRIVATE KEY-----"
_OPENSSH_PRIVATE_END = b"-----END OPENSSH PRIVATE KEY-----"
_OPENSSH_PRIVATE_MAGIC = b"openssh-key-v1\0"


@dataclass(frozen=True)
class OpenSshSkPrivateKey:
    key_type: str
    application: str
    flags: int
    key_handle: bytes


def _read_ssh_u32(buf: bytes, pos: int) -> tuple[int, int]:
    if len(buf) - pos < 4:
        raise DdmError(0, "truncated OpenSSH private key")
    return struct.unpack(">I", buf[pos:pos + 4])[0], pos + 4


def _openssh_private_wire(data: bytes) -> bytes | None:
    start = data.find(_OPENSSH_PRIVATE_START)
    if start < 0:
        return None
    start += len(_OPENSSH_PRIVATE_START)
    end = data.find(_OPENSSH_PRIVATE_END, start)
    if end < 0:
        raise DdmError(0, "truncated OpenSSH private key PEM")
    try:
        wire = base64.b64decode(data[start:end])
    except Exception as e:
        raise DdmError(0, "invalid OpenSSH private key base64") from e
    if not wire.startswith(_OPENSSH_PRIVATE_MAGIC):
        raise DdmError(0, "invalid OpenSSH private key magic")
    return wire[len(_OPENSSH_PRIVATE_MAGIC):]


def _decrypt_openssh_private_block(
        ciphername: bytes, kdfname: bytes, kdfoptions: bytes,
        encrypted: bytes, trailing: bytes,
        password: str | bytes | None) -> bytes:
    if ciphername == b"none" and kdfname == b"none":
        if password:
            raise DdmError(
                0, "token key password was given but the key is not encrypted")
        if trailing:
            raise DdmError(0, "trailing data in OpenSSH private key")
        return encrypted
    if password is None or password == b"" or password == "":
        raise DdmError(0, "FIDO OpenSSH key is encrypted; provide --token-key-password")
    if kdfname != b"bcrypt":
        raise DdmError(0, f"unsupported OpenSSH private key KDF {kdfname!r}")
    try:
        from bcrypt import kdf as bcrypt_kdf
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as e:  # pragma: no cover - dependencies are declared
        raise DdmError(0, "bcrypt and cryptography are required for encrypted OpenSSH keys") from e

    ciphers = {
        b"aes256-ctr": (32, 16, 16, "ctr", 0),
        b"aes256-cbc": (32, 16, 16, "cbc", 0),
        b"aes256-gcm@openssh.com": (32, 12, 16, "gcm", 16),
    }
    if ciphername not in ciphers:
        raise DdmError(0, f"unsupported OpenSSH private key cipher {ciphername!r}")
    key_len, iv_len, block_len, mode_name, tag_len = ciphers[ciphername]
    try:
        salt, pos = _read_ssh_string(kdfoptions, 0)
        rounds, pos = _read_ssh_u32(kdfoptions, pos)
        if pos != len(kdfoptions):
            raise ValueError("trailing KDF data")
    except (DdmError, ValueError) as e:
        raise DdmError(0, "malformed OpenSSH bcrypt KDF options") from e
    # OpenSSH's default is 16 rounds. Bound attacker-supplied values so a
    # malformed local key file cannot turn passphrase entry into a local DoS.
    if rounds < 1 or rounds > 1024:
        raise DdmError(0, "unsupported OpenSSH bcrypt KDF round count")
    if len(encrypted) % block_len:
        raise DdmError(0, "corrupt encrypted OpenSSH private key length")

    pw = password.encode() if isinstance(password, str) else password
    try:
        seed = bcrypt_kdf(pw, salt, key_len + iv_len, rounds, True)
    except ValueError as e:
        raise DdmError(0, "invalid OpenSSH bcrypt KDF parameters") from e
    key, iv = seed[:key_len], seed[key_len:]
    if mode_name == "ctr":
        mode = modes.CTR(iv)
    elif mode_name == "cbc":
        mode = modes.CBC(iv)
    else:
        mode = modes.GCM(iv)
    decryptor = Cipher(algorithms.AES(key), mode).decryptor()
    try:
        plain = decryptor.update(encrypted)
        if mode_name == "gcm":
            if len(trailing) != tag_len:
                raise ValueError("invalid GCM tag length")
            decryptor.finalize_with_tag(trailing)
        else:
            if trailing:
                raise ValueError("trailing data")
            decryptor.finalize()
    except ValueError as e:
        raise DdmError(0, "cannot decrypt OpenSSH private key; wrong password?") from e
    return plain


def _parse_openssh_sk_private_key(
        data: bytes, password: str | bytes | None = None
) -> OpenSshSkPrivateKey | None:
    """Extract FIDO metadata from an OpenSSH security-key private file.

    Security-key files do not contain the private signing key. They contain
    the credential/key handle, relying-party application string, and the
    OpenSSH generation flags needed to invoke the authenticator.
    """
    wire = _openssh_private_wire(data)
    if wire is None:
        return None
    try:
        ciphername, pos = _read_ssh_string(wire, 0)
        kdfname, pos = _read_ssh_string(wire, pos)
        kdfoptions, pos = _read_ssh_string(wire, pos)
        nkeys, pos = _read_ssh_u32(wire, pos)
        if nkeys != 1:
            raise ValueError("only one key supported")
        public_blob, pos = _read_ssh_string(wire, pos)
        public_alg, public_pos = _read_ssh_string(public_blob, 0)
        key_type = public_alg.decode("utf-8")
        if key_type not in _SK_PRIVATE_KEY_TYPES:
            return None
        encrypted, pos = _read_ssh_string(wire, pos)
        plain = _decrypt_openssh_private_block(
            ciphername, kdfname, kdfoptions, encrypted, wire[pos:], password)

        ppos = 0
        ck1, ppos = _read_ssh_u32(plain, ppos)
        ck2, ppos = _read_ssh_u32(plain, ppos)
        if ck1 != ck2:
            raise ValueError("bad checksum")
        private_type_raw, ppos = _read_ssh_string(plain, ppos)
        private_type = private_type_raw.decode("utf-8")
        if private_type != key_type:
            raise ValueError("public/private key type mismatch")

        if key_type == "sk-ssh-ed25519@openssh.com":
            public_key, ppos = _read_ssh_string(plain, ppos)
            if len(public_key) != 32:
                raise ValueError("bad Ed25519 public key length")
        else:
            curve, ppos = _read_ssh_string(plain, ppos)
            point, ppos = _read_ssh_string(plain, ppos)
            expected_curve = (b"nistp256" if key_type.endswith("nistp256@openssh.com")
                              else b"nistp384")
            if curve != expected_curve or not point:
                raise ValueError("bad ECDSA security-key public fields")

        application_raw, ppos = _read_ssh_string(plain, ppos)
        if ppos >= len(plain):
            raise ValueError("missing security-key flags")
        flags = plain[ppos]
        ppos += 1
        key_handle, ppos = _read_ssh_string(plain, ppos)
        _reserved, ppos = _read_ssh_string(plain, ppos)
        _comment, ppos = _read_ssh_string(plain, ppos)
        padding = plain[ppos:]
        if padding != bytes(range(1, len(padding) + 1)):
            raise ValueError("bad padding")
        if not key_handle:
            raise ValueError("empty FIDO key handle")
        application = application_raw.decode("utf-8")
        if not application or "\0" in application:
            raise ValueError("invalid FIDO application string")
        return OpenSshSkPrivateKey(key_type, application, flags, key_handle)
    except DdmError:
        raise
    except (UnicodeDecodeError, ValueError) as e:
        raise DdmError(0, f"cannot parse OpenSSH FIDO private key: {e}") from e


def _ssh_mpint_int(value: int) -> bytes:
    if value <= 0:
        raise DdmError(0, "invalid ECDSA signature scalar")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\0" + raw
    return _ssh_string(raw)


def _fido_wire_signature(
        key_type: str, signature: bytes, flags: int, counter: int) -> bytes:
    if key_type == "sk-ssh-ed25519@openssh.com":
        if len(signature) != 64:
            raise DdmError(0, "FIDO authenticator returned a malformed Ed25519 signature")
        material = signature
    else:
        try:
            from cryptography.hazmat.primitives.asymmetric.utils import (
                decode_dss_signature,
            )
            r, sig_s = decode_dss_signature(signature)
        except ValueError as e:
            raise DdmError(0, "FIDO authenticator returned a malformed ECDSA signature") from e
        material = _ssh_mpint_int(r) + _ssh_mpint_int(sig_s)
    return (_ssh_string(key_type.encode()) + _ssh_string(material)
            + bytes([flags]) + struct.pack(">I", counter))


def _fido_touch_callback():
    prompted = False

    def callback(status):
        nonlocal prompted
        try:
            from fido2.ctap import STATUS
            upneeded = STATUS.UPNEEDED
        except ImportError:  # pragma: no cover
            upneeded = 2
        if status == upneeded and not prompted:
            print("Touch your FIDO security key…", file=sys.stderr)
            prompted = True

    return callback


def _fido_probe_device(device: Any, key: OpenSshSkPrivateKey) -> bool:
    allow = [{"type": "public-key", "id": key.key_handle}]
    try:
        from fido2.ctap2 import Ctap2
        from fido2.ctap import CtapError
        try:
            ctap2 = Ctap2(device)
        except Exception:
            raise ValueError("not CTAP2")
        try:
            ctap2.get_assertion(
                key.application, b"\0" * 32, allow, options={"up": False})
            return True
        except CtapError as e:
            if e.code == CtapError.ERR.NO_CREDENTIALS:
                return False
            # UV/credProtect policy errors prove that the credential was
            # considered before the operation was rejected.
            return e.code in {
                CtapError.ERR.PUAT_REQUIRED, CtapError.ERR.PIN_NOT_SET,
                CtapError.ERR.PIN_INVALID, CtapError.ERR.PIN_AUTH_INVALID,
            }
    except Exception:
        if key_type_is_ctap2_only(key.key_type):
            return False
        try:
            from fido2.ctap1 import APDU, ApduError, Ctap1
            Ctap1(device).authenticate(
                b"\0" * 32, hashlib.sha256(key.application.encode()).digest(),
                key.key_handle, check_only=True)
            return True
        except ApduError as e:
            return e.code == APDU.USE_NOT_SATISFIED
        except Exception:
            return False


def key_type_is_ctap2_only(key_type: str) -> bool:
    return key_type != "sk-ecdsa-sha2-nistp256@openssh.com"


def _fido_select_device(devices: list[Any], key: OpenSshSkPrivateKey) -> Any:
    if len(devices) == 1:
        return devices[0]
    matches = [dev for dev in devices if _fido_probe_device(dev, key)]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise DdmError(
            0,
            "no attached FIDO authenticator contains the OpenSSH credential; "
            "use --fido-device if several authenticators are attached",
        )
    raise DdmError(0, "multiple FIDO authenticators match the credential")


def _sign_with_fido_ctap1(device: Any, key: OpenSshSkPrivateKey,
                          message: bytes) -> bytes:
    if key_type_is_ctap2_only(key.key_type):
        raise DdmError(0, "this FIDO key type requires a CTAP2 authenticator")
    if not key.flags & _FIDO_USER_PRESENCE_REQUIRED:
        raise DdmError(
            0,
            "CTAP1/U2F authenticators cannot make signatures without user presence",
        )
    if key.flags & _FIDO_USER_VERIFICATION_REQUIRED:
        raise DdmError(0, "CTAP1/U2F authenticators cannot perform user verification")
    from fido2.ctap1 import APDU, ApduError, Ctap1

    ctap1 = Ctap1(device)
    app_param = hashlib.sha256(key.application.encode()).digest()
    client_param = hashlib.sha256(message).digest()
    deadline = time.monotonic() + 60
    prompted = False
    while time.monotonic() < deadline:
        try:
            result = ctap1.authenticate(
                client_param, app_param, key.key_handle)
            return _fido_wire_signature(
                key.key_type, result.signature, result.user_presence, result.counter)
        except ApduError as e:
            if e.code != APDU.USE_NOT_SATISFIED:
                raise DdmError(0, "FIDO authenticator rejected the credential") from e
            if not prompted:
                print("Touch your FIDO security key…", file=sys.stderr)
                prompted = True
            time.sleep(0.25)
    raise DdmError(0, "timed out waiting for the FIDO security key")


def _fido_uv_auth(ctap2: Any, key: OpenSshSkPrivateKey,
                  client_data_hash: bytes, pin: str | None) -> tuple[bytes | None, int | None, bool]:
    """Return pin_uv_param, pin_uv_protocol and whether internal UV is used."""
    if pin is not None:
        if not ctap2.info.options.get("clientPin"):
            raise DdmError(0, "FIDO authenticator has no client PIN configured")
        from fido2.ctap2.pin import ClientPin
        client_pin = ClientPin(ctap2)
        token = client_pin.get_pin_token(
            pin, ClientPin.PERMISSION.GET_ASSERTION, key.application)
        return (client_pin.protocol.authenticate(token, client_data_hash),
                client_pin.protocol.VERSION, False)
    if key.flags & _FIDO_USER_VERIFICATION_REQUIRED:
        if ctap2.info.options.get("uv"):
            return None, None, True
        raise DdmError(
            0,
            "this FIDO credential requires user verification; use "
            "--fido-pin prompt or configure authenticator user verification",
        )
    return None, None, False


class _NotCtap2Device(Exception):
    pass


def _sign_with_fido_ctap2(device: Any, key: OpenSshSkPrivateKey,
                          message: bytes, pin: str | None = None) -> bytes:
    from fido2.ctap import CtapError
    from fido2.ctap2 import Ctap2

    try:
        ctap2 = Ctap2(device)
    except Exception as e:
        raise _NotCtap2Device() from e
    client_data_hash = hashlib.sha256(message).digest()
    allow = [{"type": "public-key", "id": key.key_handle}]
    options = {"up": bool(key.flags & _FIDO_USER_PRESENCE_REQUIRED)}
    pin_uv_param, pin_uv_protocol, internal_uv = _fido_uv_auth(
        ctap2, key, client_data_hash, pin)
    if internal_uv:
        options["uv"] = True

    try:
        assertion = ctap2.get_assertion(
            key.application, client_data_hash, allow, options=options,
            pin_uv_param=pin_uv_param, pin_uv_protocol=pin_uv_protocol,
            on_keepalive=_fido_touch_callback())
    except CtapError as e:
        if (e.code == CtapError.ERR.PUAT_REQUIRED and pin is None
                and not internal_uv):
            if ctap2.info.options.get("uv"):
                options["uv"] = True
                assertion = ctap2.get_assertion(
                    key.application, client_data_hash, allow, options=options,
                    on_keepalive=_fido_touch_callback())
            else:
                raise DdmError(
                    0,
                    "the FIDO authenticator requires a PIN for this credential; "
                    "use --fido-pin prompt",
                ) from e
        elif e.code == CtapError.ERR.NO_CREDENTIALS:
            raise DdmError(0, "the selected FIDO authenticator does not contain this credential") from e
        else:
            raise DdmError(0, f"FIDO signing failed: {e}") from e

    auth_data = assertion.auth_data
    if auth_data.rp_id_hash != hashlib.sha256(key.application.encode()).digest():
        raise DdmError(0, "FIDO authenticator signed for the wrong application")
    flags = int(auth_data.flags)
    if flags & 0xc0:
        raise DdmError(0, "FIDO authenticator returned unsupported attestation/extension data")
    return _fido_wire_signature(
        key.key_type, assertion.signature, flags, auth_data.counter)


def _sign_with_fido_openssh(key: OpenSshSkPrivateKey, message: bytes,
                            pin: str | None = None,
                            device_path: str | None = None) -> bytes:
    """Sign directly with the FIDO authenticator referenced by an OpenSSH key."""
    try:
        from fido2.hid import CtapHidDevice, open_device
    except ImportError as e:  # pragma: no cover - dependency is declared
        raise DdmError(0, "python-fido2 is required for FIDO token keys") from e

    devices: list[Any] = []
    try:
        if device_path:
            devices = [open_device(os.path.expanduser(device_path))]
        else:
            devices = list(CtapHidDevice.list_devices())
        if not devices:
            raise DdmError(0, "no FIDO HID authenticator found")
        device = _fido_select_device(devices, key)
        try:
            return _sign_with_fido_ctap2(device, key, message, pin=pin)
        except _NotCtap2Device:
            return _sign_with_fido_ctap1(device, key, message)
    except DdmError:
        raise
    except (OSError, ValueError) as e:
        raise DdmError(0, f"cannot use FIDO authenticator: {e}") from e
    finally:
        for device in devices:
            try:
                device.close()
            except Exception:
                pass


_PKCS11_KEY_TYPES = {"private"}
_PKCS11_PATH_ATTRS = {"token", "serial", "object", "id", "type"}
_PKCS11_QUERY_ATTRS = {"pin-value", "module-path"}

# DER-encoded namedCurve object identifiers. PKCS#11 modules commonly expose
# them on both public and private EC key objects.
_PKCS11_EC_CURVES = {
    bytes.fromhex("06082a8648ce3d030107"): ("nistp256", "SHA256"),
    bytes.fromhex("06052b81040022"): ("nistp384", "SHA384"),
    bytes.fromhex("06052b81040023"): ("nistp521", "SHA512"),
}

# DER DigestInfo prefix for SHA-256. CKM_RSA_PKCS expects this wrapper around
# the digest when the token cannot hash internally with CKM_SHA256_RSA_PKCS.
_SHA256_DIGESTINFO_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420")


def _parse_pkcs11_uri(uri: str) -> tuple[dict[str, str], dict[str, str]]:
    """Parse the RFC 7512 subset needed for selecting a private key."""
    if not uri.lower().startswith("pkcs11:"):
        raise DdmError(0, "PKCS#11 key reference must start with 'pkcs11:'")
    path, _, query = uri[len("pkcs11:"):].partition("?")

    def parse_parts(text: str, separator: str) -> dict[str, str]:
        out = {}
        for part in text.split(separator):
            if not part:
                continue
            name, sep, value = part.partition("=")
            if not sep:
                raise DdmError(0, f"malformed PKCS#11 URI component: {part!r}")
            name = unquote(name)
            if name in out:
                raise DdmError(0, f"duplicate PKCS#11 URI attribute {name!r}")
            out[name] = unquote(value)
        return out

    attrs = parse_parts(path, ";")
    query_attrs = parse_parts(query, "&") if query else {}
    unknown = sorted(set(attrs) - _PKCS11_PATH_ATTRS)
    if unknown:
        raise DdmError(
            0,
            "unsupported PKCS#11 URI attribute(s): " + ", ".join(unknown),
        )
    unknown_query = sorted(set(query_attrs) - _PKCS11_QUERY_ATTRS)
    if unknown_query:
        raise DdmError(
            0,
            "unsupported PKCS#11 URI query attribute(s): "
            + ", ".join(unknown_query),
        )
    key_type = attrs.get("type")
    if key_type is not None and key_type not in _PKCS11_KEY_TYPES:
        raise DdmError(0, "PKCS#11 token-key URI must select type=private")
    return attrs, query_attrs


def _pkcs11_id_bytes(value: str) -> bytes:
    # PKCS#11 object IDs are bytes. Hex is the conventional representation in
    # tools such as softhsm2-util, but plain ASCII labels are also common.
    if len(value) % 2 == 0 and value and all(
            c in "0123456789abcdefABCDEF" for c in value):
        return bytes.fromhex(value)
    return value.encode()


def _pkcs11_serial_matches(token_serial: bytes, wanted: str) -> bool:
    candidates = {wanted.encode()}
    if len(wanted) % 2 == 0 and wanted and all(
            c in "0123456789abcdefABCDEF" for c in wanted):
        candidates.add(bytes.fromhex(wanted))
    return token_serial in candidates


def _pkcs11_select_token(lib: Any, attrs: dict[str, str]) -> Any:
    try:
        tokens = list(lib.get_tokens(token_label=attrs.get("token")))
    except Exception as e:
        raise DdmError(0, f"cannot enumerate PKCS#11 tokens: {e}") from e
    if attrs.get("serial") is not None:
        tokens = [t for t in tokens
                  if _pkcs11_serial_matches(t.serial, attrs["serial"])]
    if not tokens:
        raise DdmError(0, "no PKCS#11 token matches the token-key URI")
    if len(tokens) > 1:
        labels = ", ".join(repr(t.label) for t in tokens[:5])
        raise DdmError(
            0,
            "more than one PKCS#11 token matches; add token=... or serial=... "
            f"(candidates: {labels})",
        )
    return tokens[0]


def _pkcs11_ec_params(session: Any, key: Any, pkcs11: Any) -> bytes | None:
    try:
        return bytes(key[pkcs11.Attribute.EC_PARAMS])
    except Exception:
        pass

    # Some modules omit EC_PARAMS from the private-key object. The matching
    # public key normally has the same CKA_ID and carries the parameters.
    try:
        key_id = key.id
    except Exception:
        key_id = None
    objects = session.get_objects({
        pkcs11.Attribute.CLASS: pkcs11.ObjectClass.PUBLIC_KEY,
        pkcs11.Attribute.KEY_TYPE: pkcs11.KeyType.EC,
    })
    for obj in objects:
        try:
            if key_id is not None and obj.id != key_id:
                continue
            return bytes(obj[pkcs11.Attribute.EC_PARAMS])
        except Exception:
            continue
    return None


def _pkcs11_operation_pin(key: Any, pin: str | None,
                          pkcs11: Any) -> dict[str, str]:
    # Keys with CKA_ALWAYS_AUTHENTICATE (common for policy-backed TPM keys)
    # require the PIN to be reaffirmed for every signature. Passing it for
    # ordinary keys would perform a redundant login and some modules reject
    # that as CKR_USER_ALREADY_LOGGED_IN.
    if pin is None:
        return {}
    try:
        if key[pkcs11.Attribute.ALWAYS_AUTHENTICATE]:
            return {"pin": pin}
    except Exception:
        pass
    return {}


def _pkcs11_sign_rsa(key: Any, message: bytes, pkcs11: Any,
                      pin: str | None = None) -> bytes:
    try:
        return key.sign(message, mechanism=pkcs11.Mechanism.SHA256_RSA_PKCS,
                        **_pkcs11_operation_pin(key, pin, pkcs11))
    except (pkcs11.MechanismInvalid, pkcs11.FunctionNotSupported):
        pass
    digest_info = _SHA256_DIGESTINFO_PREFIX + hashlib.sha256(message).digest()
    return key.sign(digest_info, mechanism=pkcs11.Mechanism.RSA_PKCS,
                    **_pkcs11_operation_pin(key, pin, pkcs11))


def _pkcs11_sign_ecdsa(session: Any, key: Any, message: bytes,
                       pkcs11: Any, pin: str | None = None) -> bytes:
    params = _pkcs11_ec_params(session, key, pkcs11)
    curve = _PKCS11_EC_CURVES.get(params or b"")
    if curve is None:
        raise DdmError(
            0,
            "unsupported or unknown PKCS#11 ECDSA curve; use nistp256, "
            "nistp384, or nistp521",
        )
    _curve_name, hash_name = curve
    hash_mechanism = getattr(pkcs11.Mechanism, f"ECDSA_{hash_name}")
    try:
        raw = key.sign(message, mechanism=hash_mechanism,
                       **_pkcs11_operation_pin(key, pin, pkcs11))
    except (pkcs11.MechanismInvalid, pkcs11.FunctionNotSupported):
        digest = hashlib.new(hash_name.lower(), message).digest()
        raw = key.sign(digest, mechanism=pkcs11.Mechanism.ECDSA,
                       **_pkcs11_operation_pin(key, pin, pkcs11))
    try:
        # PKCS#11 returns ECDSA as fixed-width r || s. DDM uses the ASN.1 DER
        # form used by OpenSSL, OpenSSH private keys, and most crypto APIs.
        from pkcs11.util.ec import encode_ecdsa_signature
        return encode_ecdsa_signature(raw)
    except Exception as e:
        raise DdmError(0, "PKCS#11 token returned a malformed ECDSA signature") from e


def _sign_with_pkcs11(uri: str, message: bytes,
                      module_path: str | None = None,
                      pin: str | bytes | None = None) -> bytes:
    """Sign directly with a private key object in a PKCS#11 token."""
    attrs, query = _parse_pkcs11_uri(uri)
    module_path = (module_path or query.get("module-path")
                   or os.environ.get("DDM_PKCS11_MODULE")
                   or os.environ.get("PKCS11_MODULE"))
    if not module_path:
        raise DdmError(
            0,
            "PKCS#11 token keys require --pkcs11-module, DDM_PKCS11_MODULE, "
            "PKCS11_MODULE, or module-path in the URI",
        )
    if pin is None:
        pin = query.get("pin-value", os.environ.get("DDM_PKCS11_PIN"))
    if pin == "":
        pin = None
    if isinstance(pin, bytes):
        try:
            pin = pin.decode("utf-8")
        except UnicodeDecodeError as e:
            raise DdmError(0, "PKCS#11 PIN bytes must be valid UTF-8") from e

    try:
        import pkcs11
    except ImportError as e:
        raise DdmError(0, "python-pkcs11 is required for PKCS#11 token keys") from e

    try:
        lib = pkcs11.lib(os.path.expanduser(module_path))
        token = _pkcs11_select_token(lib, attrs)
        object_id = (_pkcs11_id_bytes(attrs["id"])
                     if attrs.get("id") is not None else None)
        with token.open(user_pin=pin) as session:
            try:
                key = session.get_key(
                    object_class=pkcs11.ObjectClass.PRIVATE_KEY,
                    label=attrs.get("object"),
                    id=object_id,
                )
            except pkcs11.NoSuchKey as e:
                hint = ("; the token may require a user PIN"
                        if pin is None else "")
                raise DdmError(
                    0,
                    "no PKCS#11 private key matches the URI" + hint,
                ) from e
            except pkcs11.MultipleObjectsReturned as e:
                raise DdmError(
                    0,
                    "more than one PKCS#11 private key matches; add object=... "
                    "or id=... to the URI",
                ) from e

            if key.key_type == pkcs11.KeyType.RSA:
                return _pkcs11_sign_rsa(key, message, pkcs11, pin=pin)
            if key.key_type == pkcs11.KeyType.EC:
                return _pkcs11_sign_ecdsa(session, key, message, pkcs11, pin=pin)
            if key.key_type == pkcs11.KeyType.EC_EDWARDS:
                try:
                    return key.sign(message, mechanism=pkcs11.Mechanism.EDDSA,
                                    **_pkcs11_operation_pin(key, pin, pkcs11))
                except pkcs11.MechanismParamInvalid:
                    # Some PKCS#11 v3 modules require explicit pure-EdDSA
                    # parameters rather than a missing parameter block.
                    return key.sign(message, mechanism=pkcs11.Mechanism.EDDSA,
                                    mechanism_param=(False, None),
                                    **_pkcs11_operation_pin(key, pin, pkcs11))
            raise DdmError(
                0,
                f"unsupported PKCS#11 key type {key.key_type.name}; use RSA, "
                "ECDSA nistp256/384/521, or Ed25519",
            )
    except DdmError:
        raise
    except (pkcs11.PKCS11Error, OSError) as e:
        raise DdmError(0, f"PKCS#11 token-key signing failed: {e}") from e


@dataclass
class _TokenKeyActivation:
    token_id: str
    key_path: str
    password: str | bytes | None
    pkcs11_module: str | None
    pkcs11_pin: str | bytes | None
    fido_pin: str | None
    fido_device: str | None


@dataclass
class DdmClient:
    base_url: str
    token: str = ""
    timeout: float = 30.0
    _token_key_auth: _TokenKeyActivation | None = field(
        default=None, init=False, repr=False)
    _token_key_expires_at: float = field(default=0, init=False, repr=False)
    _token_key_refreshing: bool = field(default=False, init=False, repr=False)

    def __post_init__(self) -> None:
        self.base_url = self.base_url.rstrip("/")
        self._http = httpx.Client(timeout=self.timeout)

    # -- transport -----------------------------------------------------------

    def _refresh_token_key_if_needed(self) -> None:
        """Renew an activated key-bound credential shortly before expiry."""
        if (not self._token_key_auth or self._token_key_refreshing
                or time.time() < self._token_key_expires_at - 30):
            return
        auth = self._token_key_auth
        self._token_key_refreshing = True
        try:
            self.activate_token_key(
                auth.token_id, auth.key_path, auth.password,
                pkcs11_module=auth.pkcs11_module,
                pkcs11_pin=auth.pkcs11_pin,
                fido_pin=auth.fido_pin,
                fido_device=auth.fido_device,
            )
        finally:
            self._token_key_refreshing = False

    def _req(self, method: str, path: str, body: Any = None,
             params: dict | None = None) -> Any:
        self._refresh_token_key_if_needed()
        headers = {}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        clean = {k: v for k, v in (params or {}).items()
                 if v is not None and v != ""}
        r = self._http.request(method, f"{self.base_url}{path}",
                               json=body, params=clean, headers=headers)
        try:
            data = r.json()
        except Exception:
            raise DdmError(r.status_code, f"HTTP {r.status_code}")
        if not r.is_success or data.get("success") is False:
            raise DdmError(r.status_code, data.get("error", f"HTTP {r.status_code}"))
        return data.get("data", data)

    def _ws_url(self, path: str, params: dict | None = None) -> str:
        proto = "wss" if self.base_url.startswith("https") else "ws"
        host = self.base_url.split("://", 1)[1]
        qs = [f"token={self.token}"]
        for k, v in (params or {}).items():
            if v is not None and v != "":
                qs.append(f"{k}={v}")
        return f"{proto}://{host}{path}?{'&'.join(qs)}"

    # -- auth ----------------------------------------------------------------

    def login(self, name: str, password: str) -> dict:
        r = self._req("POST", "/api/auth/login",
                      {"name": name, "password": password})
        self.token = r["token"]
        return r

    def me(self) -> dict:
        return self._req("GET", "/api/auth/me")

    def logout_all(self) -> None:
        self._req("POST", "/api/auth/logout-all")

    def token_key_challenge(self, token_id: str) -> dict:
        """Request a one-time activation challenge for a key-bound token."""
        return self._req("POST", "/api/auth/token-key/challenge",
                         {"token_id": token_id})

    def token_key_login(self, challenge_id: str, signature: str) -> dict:
        """Redeem a signed challenge and store the resulting short-lived token."""
        r = self._req("POST", "/api/auth/token-key/login",
                      {"challenge_id": challenge_id, "signature": signature})
        self.token = r["token"]
        return r

    def activate_token_key(
            self, token_id: str, private_key_path: str,
            password: str | bytes | None = None, *,
            pkcs11_module: str | None = None,
            pkcs11_pin: str | bytes | None = None,
            fido_pin: str | None = None,
            fido_device: str | None = None) -> dict:
        """Activate a public-key-bound token using a private key.

        RSA, ECDSA nistp256/nistp384/nistp521 and Ed25519 keys are
        supported. `private_key_path` can be an OpenSSH private key, an
        OpenSSH public key whose private half is held by ssh-agent, or a
        PKCS#11 URI such as `pkcs11:token=mytoken;object=mykey;type=private`.
        OpenSSH FIDO security-key files (`sk-ecdsa-sha2-nistp256/384` and
        `sk-ssh-ed25519`) are used directly through CTAP when possible; their
        public `.pub` half can also be signed through ssh-agent. PKCS#11
        signing happens inside the token and supports RSA, ECDSA and EdDSA
        mechanisms commonly exposed by TPM/HSM modules.

        `token_id` is the id returned when the token was minted. No reusable
        bearer secret is involved: this method signs the server's one-time
        challenge and stores the resulting short-lived session token. The
        activation parameters are kept in client memory so the credential can
        be renewed automatically shortly before it expires.
        """
        use_pkcs11 = private_key_path.lower().startswith("pkcs11:")
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PrivateKey,
            )
            from cryptography.hazmat.primitives.serialization import (
                load_ssh_private_key,
            )
        except ImportError as e:  # pragma: no cover - dependency is declared
            raise DdmError(0, "cryptography is required for token-key login") from e

        key = None
        fido_key = None
        if not use_pkcs11:
            try:
                key_bytes = open(os.path.expanduser(private_key_path), "rb").read()
            except OSError as e:
                raise DdmError(0, f"cannot read token key: {e}") from e
            pw = password.encode() if isinstance(password, str) else password
            fido_key = _parse_openssh_sk_private_key(key_bytes, password=pw)
            if fido_key is None:
                try:
                    key = load_ssh_private_key(key_bytes, password=pw)
                except (TypeError, ValueError) as e:
                    if _openssh_public_blob(key_bytes) is None:
                        raise DdmError(0, f"cannot load OpenSSH private key: {e}") from e
                    # A .pub file means the private half may live in ssh-agent — the
                    # normal arrangement for non-exportable PKCS#11/TPM-backed keys.
                    key = None
            if key is not None:
                supported = isinstance(key, (Ed25519PrivateKey, rsa.RSAPrivateKey,
                                             ec.EllipticCurvePrivateKey))
                if not supported:
                    raise DdmError(
                        0,
                        "token-key login requires an RSA, ECDSA (nistp256/384/521), "
                        "or Ed25519 private key",
                    )

        ch = self.token_key_challenge(token_id)
        raw = ch["challenge"]
        raw += "=" * ((4 - len(raw) % 4) % 4)
        challenge = base64.urlsafe_b64decode(raw)
        # Domain-separation prefix enforced by the server; clients never sign
        # an attacker-chosen raw message merely because it fits in 32 bytes.
        signed = b"ddm/token-key-login/v1\0" + challenge
        if use_pkcs11:
            signature = _sign_with_pkcs11(
                private_key_path, signed,
                module_path=pkcs11_module, pin=pkcs11_pin,
            )
        elif fido_key is not None:
            signature = _sign_with_fido_openssh(
                fido_key, signed, pin=fido_pin, device_path=fido_device)
        elif key is None:
            signature = _sign_with_ssh_agent(private_key_path, signed)
        elif isinstance(key, Ed25519PrivateKey):
            signature = key.sign(signed)
        elif isinstance(key, rsa.RSAPrivateKey):
            # The server accepts rsa-sha2-256 and rsa-sha2-512; SHA-256 is the
            # widely implemented default for TPM/PKCS#11 signers.
            signature = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
        elif isinstance(key.curve, ec.SECP256R1):
            signature = key.sign(signed, ec.ECDSA(hashes.SHA256()))
        elif isinstance(key.curve, ec.SECP384R1):
            signature = key.sign(signed, ec.ECDSA(hashes.SHA384()))
        elif isinstance(key.curve, ec.SECP521R1):
            signature = key.sign(signed, ec.ECDSA(hashes.SHA512()))
        else:
            raise DdmError(
                0,
                "unsupported ECDSA curve; use nistp256, nistp384, or nistp521",
            )
        sig = base64.urlsafe_b64encode(signature).decode().rstrip("=")
        r = self.token_key_login(ch["challenge_id"], sig)
        # Activated credentials are capped server-side (currently at one
        # hour). Keep the activation material in-process so unattended
        # automation can transparently re-sign a fresh one-time challenge.
        self._token_key_auth = _TokenKeyActivation(
            token_id, private_key_path, password, pkcs11_module, pkcs11_pin,
            fido_pin, fido_device)
        self._token_key_expires_at = float(r.get("expires_at") or 0)
        return r

    # -- services -------------------------------------------------------------

    def services(self) -> list[dict]:
        return self._req("GET", "/api/services")

    def service(self, name: str) -> dict:
        return self._req("GET", f"/api/services/{name}")

    def action(self, name: str, action: str) -> dict:
        """pull|up|down|restart|update|start|stop|enable|disable"""
        return self._req("POST", f"/api/services/{name}/actions",
                         {"action": action})

    def create_service(self, name: str, compose: str | None = None,
                       template_id: str | None = None,
                       vars: dict | None = None, description: str = "",
                       create_unit: bool = True, enable: bool = True,
                       start: bool = False) -> dict:
        body = {
            "name": name, "compose": compose, "template_id": template_id,
            "vars": vars or {}, "description": description,
            "create_unit": create_unit, "enable": enable, "start": start,
        }
        return self._req("POST", "/api/services", body)

    def delete_service(self, name: str, down: bool = True,
                       keep_dir: bool = False) -> None:
        self._req("DELETE", f"/api/services/{name}",
                  params={"down": str(down).lower(),
                          "keep_dir": str(keep_dir).lower()})

    # -- compose / unit -------------------------------------------------------

    def get_compose(self, name: str) -> dict:
        return self._req("GET", f"/api/services/{name}/compose")

    def put_compose(self, name: str, content: str,
                    recreate: bool = False) -> dict:
        return self._req("PUT", f"/api/services/{name}/compose",
                         {"content": content, "recreate": recreate})

    def get_unit(self, name: str) -> dict:
        return self._req("GET", f"/api/services/{name}/unit")

    def put_unit(self, name: str, content: str, restart: bool = False) -> dict:
        return self._req("PUT", f"/api/services/{name}/unit",
                         {"content": content, "restart": restart})

    def check_unit(self, name: str) -> dict:
        return self._req("GET", f"/api/services/{name}/unit/check")

    def regenerate_unit(self, name: str, enable: bool = True,
                        start: bool = False) -> dict:
        return self._req("POST", f"/api/services/{name}/unit/regenerate",
                         {"enable": enable, "start": start})

    # -- logs -----------------------------------------------------------------

    def logs(self, name: str, tail: int | None = None,
             grep: str | None = None, regex: str | None = None,
             exclude_regex: str | None = None, stream: str | None = None,
             container: str | None = None,
             since: int | None = None) -> list[dict]:
        return self._req("GET", f"/api/services/{name}/logs",
                         params={"tail": tail, "grep": grep, "regex": regex,
                                 "exclude_regex": exclude_regex,
                                 "stream": stream, "container": container,
                                 "since": since})

    async def follow_logs(self, name: str, tail: int | None = 200,
                          grep: str | None = None,
                          regex: str | None = None,
                          stream: str | None = None,
                          container: str | None = None) -> "AsyncIteratorShim":
        """Async iterator of log line dicts."""
        import websockets

        url = self._ws_url(f"/ws/services/{name}/logs", {
            "follow": "true", "tail": tail, "grep": grep, "regex": regex,
            "stream": stream, "container": container,
        })
        ws = await websockets.connect(url)
        return _WsIter(ws)

    def journal_units(self, name: str) -> list[str]:
        """journalctl-accessible units: `<name>.service` + backup units."""
        return self._req("GET", f"/api/services/{name}/journal/units")

    def journal(self, name: str, unit: str | None = None,
                lines: int = 200) -> str:
        """journalctl snapshot for one of the service's units."""
        return self._req("GET", f"/api/services/{name}/journal",
                         params={"unit": unit, "lines": lines})

    async def follow_journal(self, name: str, unit: str | None = None,
                             tail: int | None = 200) -> "AsyncIteratorShim":
        """Async iterator of `journalctl -f` line dicts
        ({type, unit, stream, text})."""
        import websockets

        url = self._ws_url(f"/ws/services/{name}/journal",
                           {"unit": unit, "tail": tail})
        ws = await websockets.connect(url)
        return _WsIter(ws)

    def journal_download(self, name: str,
                         unit: str | None = None) -> bytes:
        """Full journal for `unit` as raw bytes (text/plain)."""
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        params = {"unit": unit} if unit else {}
        r = self._http.get(
            f"{self.base_url}/api/services/{name}/journal/download",
            params=params, headers=headers)
        if not r.is_success:
            raise DdmError(r.status_code, f"HTTP {r.status_code}")
        return r.content

    # -- backup ---------------------------------------------------------------

    def get_backup(self, name: str) -> dict:
        return self._req("GET", f"/api/services/{name}/backup")

    def put_backup(self, name: str, config: dict) -> dict:
        return self._req("PUT", f"/api/services/{name}/backup", config)

    def backup_check(self, name: str) -> dict:
        return self._req("GET", f"/api/services/{name}/backup/check")

    def backup_provision(self, name: str) -> list[str]:
        return self._req("POST", f"/api/services/{name}/backup/provision", {})

    def backup_run(self, name: str) -> dict:
        return self._req("POST", f"/api/services/{name}/backup/run", {})

    def backup_snapshots(self, name: str) -> Any:
        return self._req("GET", f"/api/services/{name}/backup/snapshots")

    def backup_forget(self, name: str) -> dict:
        return self._req("POST", f"/api/services/{name}/backup/forget", {})

    def backup_restore(self, name: str, snapshot: str,
                       target_dir: str) -> dict:
        return self._req("POST", f"/api/services/{name}/backup/restore",
                         {"snapshot": snapshot, "target_dir": target_dir})

    # -- files & git ------------------------------------------------------------

    def files(self, name: str, path: str = "") -> dict:
        """Dir listing or file content, depending on what `path` is."""
        return self._req("GET", f"/api/services/{name}/files",
                         params={"path": path})

    def write_file(self, name: str, path: str, content: str) -> None:
        self._req("PUT", f"/api/services/{name}/files",
                  {"path": path, "content": content})

    def mkdir(self, name: str, path: str) -> None:
        self._req("POST", f"/api/services/{name}/files/mkdir",
                  {"path": path})

    def rename_file(self, name: str, from_: str, to: str) -> None:
        self._req("POST", f"/api/services/{name}/files/rename",
                  {"from": from_, "to": to})

    def delete_file(self, name: str, path: str) -> None:
        self._req("DELETE", f"/api/services/{name}/files",
                  params={"path": path})

    def git_repos(self, name: str) -> list[dict]:
        return self._req("GET", f"/api/services/{name}/git/repos")

    def git_status(self, name: str, path: str = "") -> dict:
        return self._req("GET", f"/api/services/{name}/git/status",
                         params={"path": path})

    def git_log(self, name: str, path: str = "", n: int = 30) -> list[str]:
        return self._req("GET", f"/api/services/{name}/git/log",
                         params={"path": path, "n": n})

    def git_branches(self, name: str, path: str = "") -> dict:
        return self._req("GET", f"/api/services/{name}/git/branches",
                         params={"path": path})

    def git_clone(self, name: str, url: str, path: str = "",
                  branch: str | None = None) -> dict:
        return self._req("POST", f"/api/services/{name}/git/clone",
                         {"url": url, "path": path, "branch": branch})

    def git_action(self, name: str, path: str, op: str,
                   git_ref: str | None = None) -> dict:
        """op: pull|fetch|checkout (checkout needs git_ref)."""
        return self._req("POST", f"/api/services/{name}/git/action",
                         {"path": path, "op": op, "git_ref": git_ref})

    # -- monitoring -----------------------------------------------------------

    def get_monitoring(self, name: str) -> dict:
        return self._req("GET", f"/api/services/{name}/monitoring")

    def put_monitoring(self, name: str, config: dict) -> dict:
        return self._req("PUT", f"/api/services/{name}/monitoring", config)

    def monitor_status(self, service: str | None = None) -> Any:
        if service:
            return self._req("GET", f"/api/monitoring/status/{service}")
        return self._req("GET", "/api/monitoring/status")

    def monitor_events(self, service: str | None = None,
                       limit: int = 100) -> list[dict]:
        return self._req("GET", "/api/monitoring/events",
                         params={"service": service, "limit": limit})

    def monitor_test(self, name: str) -> dict:
        return self._req("POST", f"/api/services/{name}/monitoring/test", {})

    def notifiers(self) -> list[dict]:
        return self._req("GET", "/api/monitoring/notifiers")

    def notifier_test(self, id: str, message: str = "ddm test") -> dict:
        return self._req("POST", f"/api/monitoring/notifiers/{id}/test",
                         {"message": message})

    def create_notifier(self, config: dict) -> dict:
        """config e.g. {"type": "telegram", "id": "tg",
                        "bot_token": "...", "chat_id": "..."}"""
        return self._req("POST", "/api/monitoring/notifiers", config)

    def update_notifier(self, id: str, config: dict) -> dict:
        """Update a notifier. Secret fields left empty/"***" keep their
        current values."""
        return self._req("PUT", f"/api/monitoring/notifiers/{id}", config)

    def delete_notifier(self, id: str) -> None:
        self._req("DELETE", f"/api/monitoring/notifiers/{id}")

    # -- gitops ---------------------------------------------------------------

    def gitops_status(self) -> dict:
        return self._req("GET", "/api/gitops/status")

    def gitops_sync(self) -> dict:
        return self._req("POST", "/api/gitops/sync", {})

    def gitops_push(self) -> dict:
        return self._req("POST", "/api/gitops/push", {})

    # -- users ----------------------------------------------------------------

    def users(self) -> list[dict]:
        return self._req("GET", "/api/users")

    def get_user(self, name: str) -> dict:
        return self._req("GET", f"/api/users/{name}")

    def create_user(self, name: str, password: str,
                    roles: list[str] | None = None,
                    access: list[dict] | None = None,
                    features: dict | None = None,
                    compose_policy: str | None = None) -> dict:
        return self._req("POST", "/api/users", {
            "name": name, "password": password,
            "roles": roles or [], "access": access or [],
            "features": features, "compose_policy": compose_policy,
        })

    def update_user(self, name: str, roles: list[str] | None = None,
                    features: dict | None = None,
                    compose_policy: Optional[str] = ...) -> dict:  # type: ignore
        body: dict[str, Any] = {}
        if roles is not None:
            body["roles"] = roles
        if features is not None:
            body["features"] = features
        if compose_policy is not ...:
            body["compose_policy"] = compose_policy
        return self._req("PUT", f"/api/users/{name}", body)

    def delete_user(self, name: str) -> None:
        self._req("DELETE", f"/api/users/{name}")

    def set_password(self, name: str, password: str) -> None:
        self._req("PUT", f"/api/users/{name}/password",
                  {"password": password})

    def set_access(self, name: str, rules: list[dict]) -> None:
        """rules: [{"type": "glob"|"exact"|"regex", "pattern": str,
                    "effect": "allow"|"deny"}]"""
        self._req("PUT", f"/api/users/{name}/access", rules)

    # -- systemd groups + commands --------------------------------------------

    def systemd_groups(self) -> list[dict]:
        return self._req("GET", "/api/systemd/groups")

    def systemd_status(self, group: str) -> list[dict]:
        return self._req("GET", f"/api/systemd/groups/{group}/status")

    def systemd_restart_unit(self, unit: str) -> dict:
        return self._req("POST", f"/api/systemd/units/{unit}/restart")

    def systemd_unit_logs(self, unit: str, lines: int = 200) -> str:
        return self._req("GET", f"/api/systemd/units/{unit}/logs",
                         params={"lines": lines})

    def commands(self) -> list[dict]:
        return self._req("GET", "/api/commands")

    def run_command(self, section: int, item: int,
                    params: dict | None = None) -> dict:
        return self._req("POST", f"/api/commands/{section}/{item}",
                         {"params": params or {}})

    # -- container exec ---------------------------------------------------------

    def exec_in_container(self, name: str, container: str,
                          command: str | list[str]) -> dict:
        """docker exec inside one of `name`'s containers.

        `command` is an argv list (no shell) or a string run via `sh -c`.
        Returns {"execution_id": ...} — follow with stream_execution().
        Requires the exec_containers feature (or admin) and service access.
        """
        return self._req("POST", f"/api/services/{name}/exec",
                         {"container": container, "command": command})

    def exec_container(self, container: str,
                       command: str | list[str]) -> dict:
        """docker exec in any container (admin only)."""
        return self._req("POST", f"/api/containers/{container}/exec",
                         {"command": command})

    # -- misc -----------------------------------------------------------------

    def executions(self) -> list[dict]:
        return self._req("GET", "/api/executions")

    def templates(self) -> list[dict]:
        return self._req("GET", "/api/templates")

    def policy(self) -> dict:
        return self._req("GET", "/api/policy")

    def config_status(self) -> dict:
        return self._req("GET", "/api/config/status")

    def audit(self) -> list[dict]:
        return self._req("GET", "/api/audit")

    async def stream_execution(self, execution_id: str) -> "AsyncIteratorShim":
        import websockets

        url = self._ws_url(f"/ws/executions/{execution_id}")
        ws = await websockets.connect(url)
        return _WsIter(ws)


class _WsIter:
    """Async iterator over JSON WS messages."""

    def __init__(self, ws):
        self._ws = ws

    def __aiter__(self):
        return self

    async def __anext__(self):
        async for raw in self._ws:
            try:
                yield_data = json.loads(raw)
            except json.JSONDecodeError:
                continue
            return yield_data
        raise StopAsyncIteration

    async def aclose(self):
        await self._ws.close()
