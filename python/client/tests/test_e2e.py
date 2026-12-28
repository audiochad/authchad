"""The client against the real example server. A person with a software passkey approves and revokes the device."""

import hashlib
import json
import os
import socket
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from auth_chad_client import DeviceClient, DeviceDenied, DeviceRevoked, MemoryStore, Poll
from auth_chad_client._proof import b64
from auth_chad_client.httpx import DeviceAuth, HttpxTransport

ROOT = Path(__file__).resolve().parents[3]


def cbor(value: object) -> bytes:
    def head(major: int, n: int) -> bytes:
        if n < 24:
            return bytes([major << 5 | n])
        return bytes([major << 5 | 24, n]) if n < 256 else bytes([major << 5 | 25]) + n.to_bytes(2)

    match value:
        case int():
            return head(0, value) if value >= 0 else head(1, -1 - value)
        case bytes():
            return head(2, len(value)) + value
        case str():
            return head(3, len(value.encode())) + value.encode()
        case dict():
            return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    raise TypeError(type(value))


class Person:
    """Signs up with a passkey in software, as `SoftAuthenticator` in the Rust tests, and has the session cookie."""

    def __init__(self, url: str) -> None:
        self.http = httpx.Client(base_url=url, headers={"Origin": url})
        options = self.call("POST", "/auth/signup/start", {"identifier": "jane", "display_name": "Jane Doe"})
        key = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
        cose = {1: 2, 3: -7, -1: 1, -2: key.x.to_bytes(32), -3: key.y.to_bytes(32)}
        credential = os.urandom(16)
        attested = bytes(16) + len(credential).to_bytes(2) + credential + cbor(cose)
        data = hashlib.sha256(options["rp_id"].encode()).digest() + b"\x45" + bytes(4) + attested
        client_data = {"type": "webauthn.create", "challenge": options["challenge"], "origin": url}
        # The server only keeps the public keys of the recovery key, so the ones of the vectors do.
        recovery = json.loads((ROOT / "rust/client/tests/vectors/client.json").read_text())["recovery_key"]
        self.call(
            "POST",
            "/auth/signup/finish",
            {
                "ceremony": options["ceremony"],
                "credential": {
                    "id": b64(credential),
                    "client_data_json": b64(json.dumps(client_data).encode()),
                    "attestation_object": b64(cbor({"fmt": "none", "attStmt": {}, "authData": data})),
                },
                "recovery_verifier": recovery["verifier"],
                "recovery_verifier_mldsa": recovery["verifier_mldsa"],
            },
        )

    def call(self, method: str, path: str, body: object = None) -> Any:
        got = self.http.request(method, path, json=body)
        assert got.is_success, (path, got.status_code, got.text)
        return got.json() if got.content else None


@pytest.fixture(scope="module")
def url(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    binary = Path(os.environ.get("MINIMAL_BIN", ROOT / "rust/target/debug/example-minimal"))
    assert binary.exists(), "build it first: cargo build -p example-minimal"
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {**os.environ, "MINIMAL_PORT": str(port)}
    server = subprocess.Popen([binary], cwd=tmp_path_factory.mktemp("server"), env=env)
    url = f"http://localhost:{port}"
    try:
        for _ in range(200):
            assert server.poll() is None, "the server stopped"
            try:
                httpx.get(url)
                break
            except httpx.TransportError:
                time.sleep(0.05)
        yield url
    finally:
        server.terminate()
        server.wait()


def test_a_machine_from_the_request_to_the_revocation(url: str) -> None:
    jane = Person(url)
    store = MemoryStore()
    with httpx.Client() as http:
        machine = DeviceClient(url, HttpxTransport(http), store)
        waiting = machine.request_device("render box 1", scope="machine")
        assert machine.poll() is Poll.PENDING
        assert machine.poll() is Poll.SLOW_DOWN

        page = jane.call("GET", f"/auth/device/{waiting.user_code}")
        assert (page["name"], page["scope"]) == ("render box 1", "machine")
        assert page["fingerprint"] == waiting.fingerprint, "the person compares them"
        jane.call("POST", f"/auth/device/{waiting.user_code}/approve", {"machine": True})
        machine.wait()

        # A restart: the token is gone, and the key gives a new one.
        machine = DeviceClient(url, HttpxTransport(http), store)
        assert machine.device_id == waiting.device_id
        auth = DeviceAuth(machine, http)
        got = http.get(f"{url}/secret?page=1", auth=auth)
        assert (got.status_code, got.text) == (200, "a device")

        jane.call("DELETE", f"/auth/devices/{machine.device_id}")
        with pytest.raises(DeviceRevoked):
            http.get(f"{url}/secret", auth=auth)

        denied = DeviceClient(url, HttpxTransport(http), MemoryStore())
        code = denied.request_device("another box").user_code
        jane.call("POST", f"/auth/device/{code}/deny")
        with pytest.raises(DeviceDenied):
            denied.wait()
    jane.http.close()
