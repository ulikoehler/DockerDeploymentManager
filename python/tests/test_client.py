"""Unit tests for ddm_client using httpx.MockTransport."""

import json
import time

import httpx
import pytest

from ddm_client.client import DdmClient, DdmError


def make_client(handler) -> DdmClient:
    c = DdmClient("http://test")
    c._http = httpx.Client(transport=httpx.MockTransport(handler))
    return c


def ok(data):
    return httpx.Response(200, json={"success": True, "data": data})


def test_login_stores_token():
    def h(req: httpx.Request):
        assert req.url.path == "/api/auth/login"
        body = json.loads(req.content)
        assert body == {"name": "a", "password": "b"}
        return ok({"token": "tok123", "name": "a", "roles": ["admin"],
                   "expires_at": 1})
    c = make_client(h)
    r = c.login("a", "b")
    assert r["token"] == "tok123"
    assert c.token == "tok123"


def test_auth_header_sent():
    def h(req: httpx.Request):
        assert req.headers["authorization"] == "Bearer t"
        return ok([])
    c = make_client(h)
    c.token = "t"
    assert c.services() == []


def test_error_raises_ddm_error():
    def h(req):
        return httpx.Response(403, json={"success": False, "error": "forbidden"})
    c = make_client(h)
    with pytest.raises(DdmError) as e:
        c.services()
    assert e.value.status == 403
    assert e.value.message == "forbidden"


def test_action_posts_json():
    def h(req):
        assert req.method == "POST"
        assert req.url.path == "/api/services/web/actions"
        assert json.loads(req.content) == {"action": "restart"}
        return ok({"execution_id": "abc"})
    c = make_client(h)
    assert c.action("web", "restart") == {"execution_id": "abc"}


def test_logs_passes_query_params():
    def h(req):
        q = dict(req.url.params)
        assert q["tail"] == "50"
        assert q["grep"] == "err"
        assert q["stream"] == "stderr"
        return ok([{"text": "x", "stream": "stderr", "service": "web",
                    "container": "c"}])
    c = make_client(h)
    out = c.logs("web", tail=50, grep="err", stream="stderr")
    assert len(out) == 1


def test_create_service_body():
    def h(req):
        body = json.loads(req.content)
        assert body["name"] == "x"
        assert body["compose"].startswith("services:")
        assert body["template_id"] is None
        return ok({"name": "x"})
    c = make_client(h)
    c.create_service("x", compose="services:\n  a:\n    image: alpine\n")


def test_backup_restore_body():
    def h(req):
        body = json.loads(req.content)
        assert body == {"snapshot": "abc123", "target_dir": "/tmp/r"}
        return ok({"execution_id": "e"})
    c = make_client(h)
    c.backup_restore("svc", "abc123", "/tmp/r")


def test_update_user_partial():
    def h(req):
        body = json.loads(req.content)
        assert body == {"compose_policy": "unrestricted"}
        return ok({"name": "u"})
    c = make_client(h)
    c.update_user("u", compose_policy="unrestricted")


def test_set_access_rules_shape():
    def h(req):
        body = json.loads(req.content)
        assert body == [{"type": "glob", "pattern": "web-*", "effect": "allow"}]
        return ok(True)
    c = make_client(h)
    c.set_access("u", [{"type": "glob", "pattern": "web-*", "effect": "allow"}])


def test_ws_url_contains_token():
    c = DdmClient("http://h:1", token="zz")
    url = c._ws_url("/ws/services/x/logs", {"follow": "true", "tail": 10})
    assert url.startswith("ws://h:1/ws/services/x/logs?")
    assert "token=zz" in url
    assert "tail=10" in url


def test_ws_url_https_becomes_wss():
    c = DdmClient("https://h", token="t")
    assert c._ws_url("/ws/events").startswith("wss://h/ws/events")


def test_cli_access_rules():
    from ddm_client.cli import access_rules, kvlist
    rules = access_rules(["glob:web-*", "regex:^x$"], ["exact:core"])
    assert rules == [
        {"type": "exact", "pattern": "core", "effect": "deny"},
        {"type": "glob", "pattern": "web-*", "effect": "allow"},
        {"type": "regex", "pattern": "^x$", "effect": "allow"},
    ]
    assert kvlist(["a=1", "b="]) == {"a": "1", "b": ""}


def test_activate_token_key_signs_challenge(tmp_path):
    import base64
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PrivateFormat, NoEncryption,
    )

    key = Ed25519PrivateKey.generate()
    key_path = tmp_path / "id_ed25519"
    key_path.write_bytes(key.private_bytes(
        Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
    challenge = b"0123456789abcdef0123456789abcdef"
    seen = {}
    counts = {"challenges": 0, "logins": 0}

    def h(req):
        if req.url.path == "/api/services":
            assert req.headers["authorization"] == "Bearer activated-2"
            return ok([])
        body = json.loads(req.content)
        if req.url.path == "/api/auth/token-key/challenge":
            counts["challenges"] += 1
            assert body == {"token_id": "tid"}
            return ok({
                "challenge_id": f"cid{counts['challenges']}",
                "challenge": base64.urlsafe_b64encode(challenge).decode().rstrip("="),
                "expires_in": 120,
            })
        assert req.url.path == "/api/auth/token-key/login"
        counts["logins"] += 1
        seen.update(body)
        # The first credential is already expired; the client must sign a
        # fresh challenge transparently before the next API call.
        exp = 1 if counts["logins"] == 1 else int(time.time()) + 3600
        return ok({
            "token": f"activated-{counts['logins']}",
            "name": "u", "roles": [], "expires_at": exp,
        })

    c = make_client(h)
    r = c.activate_token_key("tid", str(key_path))
    assert r["token"] == "activated-1"
    assert c.token == "activated-1"
    assert seen["challenge_id"] == "cid1"
    sig = base64.urlsafe_b64decode(seen["signature"] + "==")
    key.public_key().verify(sig, b"ddm/token-key-login/v1\0" + challenge)

    assert c.services() == []
    assert counts == {"challenges": 2, "logins": 2}
    assert c.token == "activated-2"


@pytest.mark.parametrize("kind", ["rsa", "nistp256", "nistp384", "nistp521"])
def test_activate_token_key_signs_rsa_and_ecdsa(tmp_path, kind):
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PrivateFormat, NoEncryption,
    )

    if kind == "rsa":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        curve = {
            "nistp256": ec.SECP256R1,
            "nistp384": ec.SECP384R1,
            "nistp521": ec.SECP521R1,
        }[kind]()
        key = ec.generate_private_key(curve)
    key_path = tmp_path / "id_key"
    key_path.write_bytes(key.private_bytes(
        Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))
    challenge = b"0123456789abcdef0123456789abcdef"
    seen = {}

    def h(req):
        body = json.loads(req.content)
        if req.url.path == "/api/auth/token-key/challenge":
            assert body == {"token_id": "tid"}
            return ok({
                "challenge_id": "cid",
                "challenge": base64.urlsafe_b64encode(challenge).decode().rstrip("="),
                "expires_in": 120,
            })
        assert req.url.path == "/api/auth/token-key/login"
        seen.update(body)
        return ok({"token": "activated", "name": "u", "roles": [],
                   "expires_at": int(time.time()) + 3600})

    c = make_client(h)
    assert c.activate_token_key("tid", str(key_path))["token"] == "activated"
    sig = base64.urlsafe_b64decode(seen["signature"] + "==")
    signed = b"ddm/token-key-login/v1\0" + challenge
    if kind == "rsa":
        key.public_key().verify(sig, signed, padding.PKCS1v15(), hashes.SHA256())
    else:
        hash_alg = {
            "nistp256": hashes.SHA256,
            "nistp384": hashes.SHA384,
            "nistp521": hashes.SHA512,
        }[kind]()
        key.public_key().verify(sig, signed, ec.ECDSA(hash_alg))


def test_activate_token_key_rejects_unsupported_key_type(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import dsa
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PrivateFormat, NoEncryption,
    )
    key = dsa.generate_private_key(key_size=1024)
    key_path = tmp_path / "id_dsa"
    key_path.write_bytes(key.private_bytes(
        Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()))

    c = DdmClient("http://test")
    with pytest.raises(DdmError, match="RSA, ECDSA"):
        c.activate_token_key("tid", str(key_path))


def test_activate_token_key_uses_ssh_agent_public_key(tmp_path, monkeypatch):
    import base64
    import socket
    import struct
    import threading
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat,
    )

    def ssh_string(data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + data

    def read_ssh_string(buf: bytes, pos: int) -> tuple[bytes, int]:
        n = struct.unpack(">I", buf[pos:pos + 4])[0]
        pos += 4
        return buf[pos:pos + n], pos + n

    def mpint(value: int) -> bytes:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw and raw[0] & 0x80:
            raw = b"\0" + raw
        return ssh_string(raw)

    def recv_exact(conn: socket.socket, n: int) -> bytes:
        out = b""
        while len(out) < n:
            part = conn.recv(n - len(out))
            if not part:
                raise RuntimeError("client closed agent socket")
            out += part
        return out

    key = ec.generate_private_key(ec.SECP384R1())
    public_line = key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    key_blob = base64.b64decode(public_line.split()[1])
    key_path = tmp_path / "id_ecdsa.pub"
    key_path.write_bytes(public_line)
    agent_path = tmp_path / "agent.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(agent_path))
    listener.listen(1)
    seen = {}

    def serve():
        conn, _ = listener.accept()
        with conn, listener:
            for _ in range(2):
                n = struct.unpack(">I", recv_exact(conn, 4))[0]
                payload = recv_exact(conn, n)
                if payload[0] == 11:
                    answer = (b"\x0c" + struct.pack(">I", 1) + ssh_string(key_blob)
                              + ssh_string(b"tpm test key"))
                elif payload[0] == 13:
                    pos = 1
                    blob, pos = read_ssh_string(payload, pos)
                    data, pos = read_ssh_string(payload, pos)
                    flags = struct.unpack(">I", payload[pos:pos + 4])[0]
                    assert blob == key_blob
                    assert flags == 2
                    seen["message"] = data
                    der = key.sign(data, ec.ECDSA(hashes.SHA384()))
                    r, s = decode_dss_signature(der)
                    inner = mpint(r) + mpint(s)
                    wire = ssh_string(b"ecdsa-sha2-nistp384") + ssh_string(inner)
                    answer = b"\x0e" + ssh_string(wire)
                else:
                    raise RuntimeError(f"unexpected agent request {payload[0]}")
                conn.sendall(struct.pack(">I", len(answer)) + answer)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    monkeypatch.setenv("SSH_AUTH_SOCK", str(agent_path))
    challenge = b"0123456789abcdef0123456789abcdef"
    seen_http = {}

    def h(req):
        body = json.loads(req.content)
        if req.url.path == "/api/auth/token-key/challenge":
            return ok({
                "challenge_id": "cid",
                "challenge": base64.urlsafe_b64encode(challenge).decode().rstrip("="),
                "expires_in": 120,
            })
        assert req.url.path == "/api/auth/token-key/login"
        seen_http.update(body)
        return ok({"token": "activated", "name": "u", "roles": [],
                   "expires_at": int(time.time()) + 3600})

    c = make_client(h)
    assert c.activate_token_key("tid", str(key_path))["token"] == "activated"
    thread.join(timeout=2)
    signed = b"ddm/token-key-login/v1\0" + challenge
    assert seen["message"] == signed
    sig = base64.urlsafe_b64decode(seen_http["signature"] + "==")
    key.public_key().verify(sig, signed, ec.ECDSA(hashes.SHA384()))


def test_pkcs11_uri_parser_subset():
    from ddm_client.client import _parse_pkcs11_uri
    attrs, query = _parse_pkcs11_uri(
        "pkcs11:token=my%20token;object=my%2Fkey;type=private"
        "?module-path=/tmp/module.so&pin-value=1234")
    assert attrs == {
        "token": "my token", "object": "my/key", "type": "private",
    }
    assert query == {"module-path": "/tmp/module.so", "pin-value": "1234"}

    with pytest.raises(DdmError, match="type=private"):
        _parse_pkcs11_uri("pkcs11:object=x;type=public")
    with pytest.raises(DdmError, match="unsupported PKCS#11 URI attribute"):
        _parse_pkcs11_uri("pkcs11:object=x;manufacturer=y")


class _FakePkcs11Token:
    label = "ddmtest"
    serial = b"ddmtest-serial"

    def __init__(self, key):
        self.key = key
        self.opened_with = []

    def open(self, user_pin=None, **_kwargs):
        self.opened_with.append(user_pin)
        return _FakePkcs11Session(self.key)


class _FakePkcs11Session:
    def __init__(self, key):
        self.key = key

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def get_key(self, object_class=None, label=None, id=None):
        import pkcs11
        assert object_class == pkcs11.ObjectClass.PRIVATE_KEY
        if label is not None:
            assert label == self.key.label
        if id is not None:
            assert id == self.key.id
        return self.key

    def get_objects(self, attrs=None):
        return iter(())


class _FakePkcs11Lib:
    def __init__(self, token):
        self.token = token

    def get_tokens(self, token_label=None):
        assert token_label == self.token.label
        return iter((self.token,))


class _FakePkcs11Key:
    id = b"key-id"
    label = "testkey"

    def __init__(self, key_type):
        self.key_type = key_type
        self.calls = []


def test_pkcs11_rsa_falls_back_to_manual_digestinfo(monkeypatch):
    import hashlib
    import pkcs11
    from ddm_client.client import _SHA256_DIGESTINFO_PREFIX, _sign_with_pkcs11

    class RsaKey(_FakePkcs11Key):
        def sign(self, data, mechanism=None, **_kwargs):
            self.calls.append((data, mechanism))
            if mechanism == pkcs11.Mechanism.SHA256_RSA_PKCS:
                raise pkcs11.MechanismInvalid()
            assert mechanism == pkcs11.Mechanism.RSA_PKCS
            return b"rsa-signature"

    key = RsaKey(pkcs11.KeyType.RSA)
    token = _FakePkcs11Token(key)
    monkeypatch.setattr(pkcs11, "lib", lambda _path: _FakePkcs11Lib(token))

    message = b"message to sign"
    out = _sign_with_pkcs11(
        "pkcs11:token=ddmtest;object=testkey;type=private",
        message, module_path="/module.so", pin="1234")
    assert out == b"rsa-signature"
    assert token.opened_with == ["1234"]
    assert key.calls[0] == (message, pkcs11.Mechanism.SHA256_RSA_PKCS)
    expected = _SHA256_DIGESTINFO_PREFIX + hashlib.sha256(message).digest()
    assert key.calls[1] == (expected, pkcs11.Mechanism.RSA_PKCS)


def test_pkcs11_ecdsa_falls_back_and_der_encodes(monkeypatch):
    import pkcs11
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from ddm_client.client import _sign_with_pkcs11

    class EcKey(_FakePkcs11Key):
        def __getitem__(self, attr):
            if attr == pkcs11.Attribute.EC_PARAMS:
                return bytes.fromhex("06052b81040022")  # secp384r1
            raise KeyError(attr)

        def sign(self, data, mechanism=None, **_kwargs):
            self.calls.append((data, mechanism))
            if mechanism == pkcs11.Mechanism.ECDSA_SHA384:
                raise pkcs11.MechanismInvalid()
            assert mechanism == pkcs11.Mechanism.ECDSA
            return (1).to_bytes(48, "big") + (2).to_bytes(48, "big")

    key = EcKey(pkcs11.KeyType.EC)
    token = _FakePkcs11Token(key)
    monkeypatch.setattr(pkcs11, "lib", lambda _path: _FakePkcs11Lib(token))

    message = b"message to sign"
    der = _sign_with_pkcs11(
        "pkcs11:token=ddmtest;object=testkey;type=private",
        message, module_path="/module.so", pin="1234")
    assert decode_dss_signature(der) == (1, 2)
    assert key.calls[0][0] == message
    assert len(key.calls[1][0]) == 48  # SHA-384 digest for nistp384


def test_activate_token_key_uses_direct_pkcs11(monkeypatch):
    import base64
    import ddm_client.client as client_mod

    challenge = b"0123456789abcdef0123456789abcdef"
    calls = []
    seen_http = {}

    def fake_sign(uri, message, module_path=None, pin=None):
        calls.append((uri, message, module_path, pin))
        return b"pkcs11-signature"

    monkeypatch.setattr(client_mod, "_sign_with_pkcs11", fake_sign)

    def h(req):
        body = json.loads(req.content)
        if req.url.path == "/api/auth/token-key/challenge":
            return ok({
                "challenge_id": "cid",
                "challenge": base64.urlsafe_b64encode(challenge).decode().rstrip("="),
                "expires_in": 120,
            })
        assert req.url.path == "/api/auth/token-key/login"
        seen_http.update(body)
        return ok({"token": "activated", "name": "u", "roles": [],
                   "expires_at": int(time.time()) + 3600})

    c = make_client(h)
    uri = "pkcs11:token=ddmtest;object=testkey;type=private"
    r = c.activate_token_key(
        "tid", uri, pkcs11_module="/module.so", pkcs11_pin="1234")
    assert r["token"] == "activated"
    assert calls == [(
        uri, b"ddm/token-key-login/v1\0" + challenge,
        "/module.so", "1234",
    )]
    assert base64.urlsafe_b64decode(seen_http["signature"] + "==") == b"pkcs11-signature"


def _test_ssh_string(data: bytes) -> bytes:
    import struct
    return struct.pack(">I", len(data)) + data


def _test_u32(value: int) -> bytes:
    import struct
    return struct.pack(">I", value)


def _test_sk_private_file(password: bytes | None = None) -> bytes:
    """Build a syntactically valid OpenSSH sk-ed25519 private-key file."""
    import base64
    key_type = b"sk-ssh-ed25519@openssh.com"
    public_key = bytes(range(32))
    application = b"ssh:"
    key_handle = b"test-fido-key-handle"
    flags = 1

    public_blob = (_test_ssh_string(key_type) + _test_ssh_string(public_key)
                   + _test_ssh_string(application))
    secret = _test_u32(0x01020304) + _test_u32(0x01020304)
    secret += _test_ssh_string(key_type)
    secret += _test_ssh_string(public_key)
    secret += _test_ssh_string(application)
    secret += bytes([flags])
    secret += _test_ssh_string(key_handle)
    secret += _test_ssh_string(b"")  # reserved
    secret += _test_ssh_string(b"")  # comment
    block_len = 8 if password is None else 16
    padlen = block_len - (len(secret) % block_len)
    secret += bytes(range(1, padlen + 1))

    if password is None:
        ciphername = b"none"
        kdfname = b"none"
        kdfoptions = b""
        stored_secret = secret
    else:
        from bcrypt import kdf as bcrypt_kdf
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        ciphername = b"aes256-ctr"
        kdfname = b"bcrypt"
        salt = b"0123456789abcdef"
        rounds = 1
        kdfoptions = _test_ssh_string(salt) + _test_u32(rounds)
        seed = bcrypt_kdf(password, salt, 32 + 16, rounds, True)
        encryptor = Cipher(algorithms.AES(seed[:32]), modes.CTR(seed[32:])).encryptor()
        stored_secret = encryptor.update(secret) + encryptor.finalize()

    wire = b"openssh-key-v1\0"
    wire += _test_ssh_string(ciphername)
    wire += _test_ssh_string(kdfname)
    wire += _test_ssh_string(kdfoptions)
    wire += _test_u32(1)
    wire += _test_ssh_string(public_blob)
    wire += _test_ssh_string(stored_secret)
    encoded = base64.b64encode(wire)
    return (b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + encoded
            + b"\n-----END OPENSSH PRIVATE KEY-----\n")


def test_parse_openssh_fido_private_key_unencrypted():
    from ddm_client.client import _parse_openssh_sk_private_key
    key = _parse_openssh_sk_private_key(_test_sk_private_file())
    assert key is not None
    assert key.key_type == "sk-ssh-ed25519@openssh.com"
    assert key.application == "ssh:"
    assert key.flags == 1
    assert key.key_handle == b"test-fido-key-handle"


def test_parse_openssh_fido_private_key_encrypted():
    from ddm_client.client import _parse_openssh_sk_private_key
    data = _test_sk_private_file(password=b"correct horse")
    key = _parse_openssh_sk_private_key(data, password=b"correct horse")
    assert key is not None
    assert key.key_handle == b"test-fido-key-handle"
    with pytest.raises(DdmError):
        _parse_openssh_sk_private_key(data, password=b"wrong")


def test_fido_wire_signature_encodes_openssh_format():
    import struct
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature, encode_dss_signature,
    )
    from ddm_client.client import _fido_wire_signature, _read_ssh_string

    der = encode_dss_signature(0x80, 1)
    wire = _fido_wire_signature(
        "sk-ecdsa-sha2-nistp256@openssh.com", der, 0x05, 42)
    alg, pos = _read_ssh_string(wire, 0)
    material, pos = _read_ssh_string(wire, pos)
    assert alg == b"sk-ecdsa-sha2-nistp256@openssh.com"
    assert wire[pos:] == b"\x05" + struct.pack(">I", 42)
    r_raw, pos = _read_ssh_string(material, 0)
    s_raw, pos = _read_ssh_string(material, pos)
    assert pos == len(material)
    r, s = int.from_bytes(r_raw, "big"), int.from_bytes(s_raw, "big")
    assert (r, s) == decode_dss_signature(der) == (0x80, 1)


def test_agent_wire_signature_passes_fido_signature_object_through():
    from ddm_client.client import _agent_wire_signature_to_ddm

    key_type = b"sk-ssh-ed25519@openssh.com"
    key_blob = (_test_ssh_string(key_type) + _test_ssh_string(bytes(range(32)))
                + _test_ssh_string(b"ssh:"))
    signature = (_test_ssh_string(key_type) + _test_ssh_string(b"x" * 64)
                 + b"\x05\x00\x00\x00\x2a")
    assert _agent_wire_signature_to_ddm(key_blob, signature) == signature


def test_activate_token_key_uses_direct_fido(tmp_path, monkeypatch):
    import base64
    import ddm_client.client as client_mod

    key_path = tmp_path / "id_sk"
    key_path.write_bytes(_test_sk_private_file())
    challenge = b"0123456789abcdef0123456789abcdef"
    calls = []
    seen_http = {}

    def fake_sign(key, message, pin=None, device_path=None):
        calls.append((key, message, pin, device_path))
        return b"fido-wire-signature"

    monkeypatch.setattr(client_mod, "_sign_with_fido_openssh", fake_sign)

    def h(req):
        body = json.loads(req.content)
        if req.url.path == "/api/auth/token-key/challenge":
            return ok({
                "challenge_id": "cid",
                "challenge": base64.urlsafe_b64encode(challenge).decode().rstrip("="),
                "expires_in": 120,
            })
        assert req.url.path == "/api/auth/token-key/login"
        seen_http.update(body)
        return ok({"token": "activated", "name": "u", "roles": [],
                   "expires_at": int(time.time()) + 3600})

    c = make_client(h)
    r = c.activate_token_key(
        "tid", str(key_path), fido_pin="123456", fido_device="/dev/hidraw99")
    assert r["token"] == "activated"
    key, message, pin, device = calls[0]
    assert key.key_handle == b"test-fido-key-handle"
    assert message == b"ddm/token-key-login/v1\0" + challenge
    assert pin == "123456"
    assert device == "/dev/hidraw99"
    assert (base64.urlsafe_b64decode(seen_http["signature"] + "==")
            == b"fido-wire-signature")
