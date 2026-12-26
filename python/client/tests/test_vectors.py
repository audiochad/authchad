"""The client against the vectors that the Rust crates generate."""

import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fake import read_jws

from auth_chad_client._proof import assertion, compact, fingerprint, jwk, prove, unb64

ROOT = Path(__file__).resolve().parents[3]
VECTORS: dict[str, Any] = json.loads((ROOT / "rust/client/tests/vectors/client.json").read_text())


def test_the_key_the_proofs_and_the_assertion_match_the_rust_side() -> None:
    v = VECTORS["device_key_ed25519"]
    key = Ed25519PrivateKey.from_private_bytes(unb64(v["seed"]))
    public = compact(jwk(key)).decode()
    x = jwk(key)["x"]
    assert (public, fingerprint(public)) == (v["public_key"], v["fingerprint"])
    for d in v["dpop"]:
        want = read_jws(d["proof"], x)
        made = prove(key, d["method"], v["issuer"] + d["path"], v["now"], want[1]["jti"], d["token"], d["nonce"])
        assert read_jws(made, x) == want
    a = v["assertion"]
    want = read_jws(a["text"], x)
    assert read_jws(assertion(key, a["subject"], a["audience"], v["now"], want[1]["jti"]), x) == want


def test_fingerprints_match_the_rust_side() -> None:
    plain = [f for f in VECTORS["fingerprints"] if f["enc_key"] is None]
    assert plain
    for f in plain:
        assert fingerprint(f["public_key"]) == f["fingerprint"]


@pytest.mark.parametrize("bad", ["-_8=", "-_9", "a", "ab+c", "ab/c", "ab\nc"])
def test_base64url_is_strict(bad: str) -> None:
    assert unb64("-_8") == bytes([251, 255])
    with pytest.raises(ValueError):
        unb64(bad)


def test_the_version_is_the_version_of_the_workspace() -> None:
    import tomllib

    project = tomllib.loads((ROOT / "python/client/pyproject.toml").read_text())["project"]
    workspace = tomllib.loads((ROOT / "rust/Cargo.toml").read_text())["workspace"]["package"]
    assert (project["version"], project["license"]) == (workspace["version"], workspace["license"])
