"""A small authchad server in memory. It checks every proof as the real one does."""

import base64
import hashlib
import json
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from auth_chad_client import DeviceClient, MemoryStore, NetworkError, Response

ORIGIN = "https://api.example.com"


def raw(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def read_jws(text: str, x: str | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """The header and the claims, after a check of the signature with the key `x`, or with the key in the header."""
    head, body, signature = text.split(".")
    header = json.loads(raw(head))
    key = Ed25519PublicKey.from_public_bytes(raw(x or header["jwk"]["x"]))
    key.verify(raw(signature), f"{head}.{body}".encode())
    return header, json.loads(raw(body))


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class Server:
    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.nonce = "nonce-1"
        self.polls: list[str] = []
        """The answers of the next polls: an error code, `down`, or `ok`. The last one repeats."""
        self.approved = False
        self.revoked = False
        self.conflicts = 0
        self.lose_answer = False
        self.tokens: list[str] = []
        self.key = ""
        self.seen: set[str] = set()
        self.sent: list[str] = []
        """All that the client sent, to look for secrets."""

    def client(self, store: MemoryStore) -> DeviceClient:
        return DeviceClient(ORIGIN, self, store, clock=self.clock)

    def check(self, method: str, url: str, headers: Mapping[str, str], token: str | None = None) -> str | None:
        """The code of the refusal, if the proof is not right."""
        header, claims = read_jws(headers["DPoP"])
        parts = urlsplit(url)
        assert (header["typ"], claims["htm"]) == ("dpop+jwt", method)
        assert claims["htu"] == f"{parts.scheme}://{parts.netloc}{parts.path}"
        assert abs(claims["iat"] - self.clock.now) <= 60
        assert claims.get("ath") == (token and _hash(token))
        assert claims["jti"] not in self.seen, "a proof is sent once"
        self.seen.add(claims["jti"])
        self.key = header["jwk"]["x"]
        return None if claims.get("nonce") == self.nonce else "use_dpop_nonce"

    def answer(self, status: int, **body: object) -> Response:
        return Response(status, {"DPoP-Nonce": self.nonce}, json.dumps(body).encode())

    def token(self) -> Response:
        self.tokens.append(f"secret-token-{len(self.tokens) + 1}")
        return self.answer(200, access_token=self.tokens[-1], token_type="DPoP", expires_in=900)

    def send(self, method: str, url: str, headers: Mapping[str, str], body: bytes) -> Response:
        self.sent += [*headers.values(), body.decode()]
        refusal = self.check(method, url, headers)
        if refusal:
            return self.answer(400, error=refusal)
        form = {k: v[0] for k, v in parse_qs(body.decode()).items()}
        if url == f"{ORIGIN}/oauth/device_authorization":
            page = f"{ORIGIN}/device"
            return self.answer(
                200,
                device_code="secret-device-code",
                user_code="BCDF-GHJK",
                verification_uri=page,
                verification_uri_complete=f"{page}?user_code=BCDF-GHJK",
                expires_in=900,
                interval=5,
                device_id="device-1",
            )
        assert url == f"{ORIGIN}/oauth/token"
        if form["grant_type"].endswith(":jwt-bearer"):
            return self.assertion(form["assertion"])
        assert form["device_code"] == "secret-device-code"
        what = self.polls.pop(0) if len(self.polls) > 1 else self.polls[0]
        if what == "down":
            raise NetworkError("down")
        if what != "ok":
            return self.answer(400, error=what)
        self.approved = True
        if self.lose_answer:
            self.polls = ["invalid_grant"]
            raise NetworkError("the answer got lost")
        return self.token()

    def assertion(self, text: str) -> Response:
        _, claims = read_jws(text, self.key)
        assert claims["iss"] == claims["sub"] == "device-1"
        assert claims["aud"] == f"{ORIGIN}/oauth/token"
        assert claims["jti"] not in self.seen
        self.seen.add(claims["jti"])
        if self.conflicts:
            self.conflicts -= 1
            return self.answer(400, error="invalid_grant")
        if self.revoked or not self.approved:
            return self.answer(400, error="invalid_grant")
        return self.token()


def _hash(token: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(token.encode()).digest()).rstrip(b"=").decode()
