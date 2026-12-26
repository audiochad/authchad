import enum
import json
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Protocol
from urllib.parse import urlencode

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ._errors import (
    AlreadyApproved,
    Cancelled,
    DeviceDenied,
    DeviceExpired,
    DeviceRevoked,
    Malformed,
    NetworkError,
    NotApproved,
    Refused,
    WrongOrigin,
)
from ._proof import assertion, b64, compact, fingerprint, jwk, prove, split_url
from ._state import Pending, State, Store

_DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code"
_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
_RENEW_MARGIN = 30
_SLOW_DOWN = 5
_MAX_ANSWER = 64 * 1024


@dataclass(frozen=True)
class Response:
    """An answer. `repr` leaves out the headers and the body, which can have a token."""

    status: int
    headers: Mapping[str, str] = field(repr=False)
    body: bytes = field(repr=False)


class Transport(Protocol):
    """Sends one request to the authchad server. `auth_chad_client.httpx.HttpxTransport` is one for `httpx.Client`.

    It must not follow a redirect, because the request has a proof and an assertion. It raises `NetworkError` when no
    answer came, and must check the server's certificate.
    """

    def send(self, method: str, url: str, headers: Mapping[str, str], body: bytes) -> Response: ...


@dataclass(frozen=True)
class DeviceRequest:
    """A request that waits for a person. Show the code, the address and the fingerprint."""

    user_code: str
    verification_uri: str
    verification_uri_complete: str
    fingerprint: str
    """The person compares it with the one on the approval page."""
    expires_at: float
    """Seconds since the Unix epoch, on this computer's clock."""
    interval: int
    device_id: str


class Poll(enum.Enum):
    PENDING = "pending"
    SLOW_DOWN = "slow_down"
    APPROVED = "approved"


class DeviceClient:
    """One device or machine of one authchad server. Every method is safe to call from several threads.

    `origin` is the server's issuer, for example `https://api.example.com`. `clock` gives the seconds since the Unix
    epoch.
    """

    def __init__(
        self, origin: str, transport: Transport, store: Store, *, clock: Callable[[], float] = time.time
    ) -> None:
        origin = origin.rstrip("/")
        parts = split_url(origin)
        if parts is None or parts[1] != "/" or "?" in origin or "#" in origin:
            raise ValueError("origin must be like https://api.example.com")
        self._origin = origin
        self._parts = parts[0]
        self._transport = transport
        self._store = store
        self._clock = clock
        self._lock = threading.RLock()
        self._nonce: str | None = None
        self._token: tuple[str, float] | None = None
        saved = store.load()
        self._state = None if saved is None else State.decode(saved, origin)

    def __repr__(self) -> str:
        return f"DeviceClient({self._origin!r}, approved={self.approved})"

    @property
    def approved(self) -> bool:
        """A person approved this device. The server can have revoked it since."""
        state = self._state
        return state is not None and state.device_id is not None

    @property
    def device_id(self) -> str | None:
        state = self._state
        return state.device_id if state else None

    @property
    def fingerprint(self) -> str | None:
        """The fingerprint of this device's key. `None` before the first request."""
        state = self._state
        return fingerprint(compact(jwk(state.key)).decode()) if state else None

    @property
    def pending(self) -> DeviceRequest | None:
        """The request that waits for a person, also after a restart. Call `wait` to continue."""
        state = self._state
        return _shown(state) if state else None

    def request_device(self, name: str, *, scope: str = "", data: str = "") -> DeviceRequest:
        """Asks for an approval. It saves the key before it sends the request. It replaces a request that waits."""
        with self._lock:
            state = self._state
            if state and state.device_id:
                raise AlreadyApproved("this device is approved already")
            key = state.key if state else Ed25519PrivateKey.generate()
            state = State(self._origin, key)
            self._keep(state)
            got = self._post(state, "/oauth/device_authorization", {"device_name": name, "scope": scope, "data": data})
            self._keep(replace(state, pending=self._read_pending(_accepted(got))))
            shown = self.pending
            assert shown is not None
            return shown

    def poll(self) -> Poll:
        """Asks once whether the person approved. Wait `interval` seconds between calls, longer after `SLOW_DOWN`."""
        with self._lock:
            state = self._state
            if state and state.device_id:
                return Poll.APPROVED
            if state is None or state.pending is None:
                raise NotApproved("no request waits: call request_device")
            asked = self._clock()
            fields = {"grant_type": _DEVICE_CODE, "device_code": state.pending.device_code}
            got = self._post(state, "/oauth/token", fields)
            if got.status == 200:
                token = _read_token(got, asked)
                self._keep(state.approved(state.pending.device_id))
                self._token = token
                return Poll.APPROVED
            code = _code(got)
            if code == "authorization_pending":
                return Poll.PENDING
            if code == "slow_down" or got.status == 429:
                return Poll.SLOW_DOWN
            if code == "access_denied":
                self._keep(replace(state, pending=None))
                raise DeviceDenied("the person denied the request")
            if code in ("expired_token", "invalid_grant"):
                return self._after_the_end(state, state.pending.device_id)
            raise Refused(got.status, code)

    def _after_the_end(self, state: State, device_id: str) -> Poll:
        """The server has no open request. The approval can be there all the same: an earlier answer got lost, or this
        program was down when the person approved. Then the key already gives tokens."""
        try:
            token = self._grant(state, device_id)
        except DeviceRevoked:
            token = None
        if token is None:
            self._keep(replace(state, pending=None))
            raise DeviceExpired("the request ended without an approval")
        self._keep(state.approved(device_id))
        self._token = token
        return Poll.APPROVED

    def wait(self, *, sleep: Callable[[float], object] = time.sleep) -> None:
        """Polls until the person approves, and raises `DeviceDenied` or `DeviceExpired`.

        `sleep` waits for some seconds. If it returns `True`, `wait` raises `Cancelled`: the `wait` method of a
        `threading.Event` does this, so another thread can stop it. A failed network or a server error does not end the
        wait before the request expires.
        """
        waiting = self.pending
        interval = waiting.interval if waiting else 0
        while True:
            try:
                got = self.poll()
            except (NetworkError, Refused) as e:
                temporary = isinstance(e, NetworkError) or e.status >= 500
                if not temporary or waiting is None or self._clock() >= waiting.expires_at:
                    raise
                got = Poll.SLOW_DOWN
            if got is Poll.APPROVED:
                return
            if got is Poll.SLOW_DOWN:
                interval += _SLOW_DOWN
            if sleep(interval) is True:
                raise Cancelled("the wait was stopped")

    def owns(self, url: str) -> bool:
        """The URL is on the server's origin, so that a token may go there."""
        parts = split_url(url)
        return parts is not None and parts[0] == self._parts

    def headers(self, method: str, url: str) -> dict[str, str]:
        """The `Authorization` and `DPoP` headers of one request to the server's origin. It renews an old token.

        The headers work once, for this method and URL. Do not log them, and do not let the HTTP library follow a
        redirect with them. Another origin raises `WrongOrigin`.
        """
        parts = split_url(url)
        if parts is None or parts[0] != self._parts:
            raise WrongOrigin("this URL is not on the server's origin")
        with self._lock:
            state, token = self._current()
            proof = self._prove(state, method, parts[1], token)
        return {"Authorization": f"DPoP {token}", "DPoP": proof}

    def should_retry(self, sent: Mapping[str, str], response: Response) -> bool:
        """Reads the answer to a request with the headers `sent`. `True`: make new headers and send it again, twice at
        most. It keeps the server's nonce, and replaces a token that the server refused."""
        why = self._read(response)
        if why == "token":
            self._replace_token(sent)
        return why is not None

    def _read(self, response: Response) -> str | None:
        """Keeps the nonce, and says what a second try needs: a new `nonce`, a new `token`, or nothing."""
        self._learn(response)
        if response.status != 401:
            return None
        code = _code(response)
        challenge = _header(response, "www-authenticate") or ""
        if code == "use_dpop_nonce" or 'error="use_dpop_nonce"' in challenge:
            return "nonce"
        return None if code == "step_up_required" else "token"

    def _replace_token(self, sent: Mapping[str, str]) -> None:
        with self._lock:
            # Another thread can have renewed the token since. Then its token is the one to try.
            if self._token and _header_of(sent, "authorization") == f"DPoP {self._token[0]}":
                self._token = None
            self._current()

    def forget(self) -> None:
        """Deletes the key and the state here. It does not revoke the device: a person does that at the server."""
        with self._lock:
            self._store.delete()
            self._state = None
            self._token = None

    def _keep(self, state: State) -> None:
        self._store.save(state.encode())
        self._state = state

    def _current(self) -> tuple[State, str]:
        """The state and a token that still works for a moment. The caller has the lock, so one thread renews."""
        state = self._state
        if state is None or state.device_id is None:
            raise NotApproved("this device is not approved yet")
        if self._token is None or self._token[1] <= self._clock() + _RENEW_MARGIN:
            self._token = None
            self._token = self._grant(state, state.device_id)
        return state, self._token[0]

    def _grant(self, state: State, device_id: str) -> tuple[str, float]:
        # The server also says `invalid_grant` when the device changes in the same moment, for example a rename. So one
        # refusal is not a revocation yet.
        for _ in range(2):
            asked = self._clock()
            signed = assertion(state.key, device_id, f"{self._origin}/oauth/token", int(asked), _jti())
            got = self._post(state, "/oauth/token", {"grant_type": _JWT_BEARER, "assertion": signed})
            if _code(got) != "invalid_grant":
                return _read_token(got, asked)
        raise DeviceRevoked("the server gives this device no more tokens")

    def _prove(self, state: State, method: str, path: str, token: str | None) -> str:
        now = int(self._clock())
        return prove(state.key, method.upper(), f"{self._origin}{path}", now, _jti(), token, self._nonce)

    def _post(self, state: State, path: str, fields: Mapping[str, str]) -> Response:
        body = urlencode(fields).encode()
        for again in (True, False):
            headers = {
                "DPoP": self._prove(state, "POST", path, None),
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            }
            got = self._transport.send("POST", f"{self._origin}{path}", headers, body)
            self._learn(got)
            if not (again and got.status >= 400 and _code(got) == "use_dpop_nonce"):
                break
        return got

    def _learn(self, response: Response) -> None:
        nonce = _header(response, "dpop-nonce")
        if nonce:
            self._nonce = nonce

    def _read_pending(self, body: dict[str, Any]) -> Pending:
        for name in ("verification_uri", "verification_uri_complete"):
            if not _text(body, name).startswith(("https://", "http://")):
                raise Malformed(f"the server's answer has a wrong {name}")
        return Pending(
            device_code=_text(body, "device_code"),
            device_id=_text(body, "device_id"),
            user_code=_text(body, "user_code"),
            verification_uri=_text(body, "verification_uri"),
            verification_uri_complete=_text(body, "verification_uri_complete"),
            expires_at=self._clock() + _seconds(body, "expires_in"),
            interval=_seconds(body, "interval"),
        )


def _shown(state: State) -> DeviceRequest | None:
    p = state.pending
    if p is None:
        return None
    return DeviceRequest(
        user_code=p.user_code,
        verification_uri=p.verification_uri,
        verification_uri_complete=p.verification_uri_complete,
        fingerprint=fingerprint(compact(jwk(state.key)).decode()),
        expires_at=p.expires_at,
        interval=p.interval,
        device_id=p.device_id,
    )


def _jti() -> str:
    return b64(secrets.token_bytes(16))


def _header_of(headers: Mapping[str, str], name: str) -> str | None:
    return next((v for k, v in headers.items() if k.lower() == name), None)


def _header(response: Response, name: str) -> str | None:
    return _header_of(response.headers, name)


def _once(pairs: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, value in pairs:
        if name in out:
            raise ValueError("a member is there twice")
        out[name] = value
    return out


def _object(response: Response) -> dict[str, Any] | None:
    if len(response.body) > _MAX_ANSWER:
        return None
    try:
        got = json.loads(response.body, object_pairs_hook=_once)
    except (ValueError, RecursionError):
        return None
    return got if isinstance(got, dict) else None


def _code(response: Response) -> str:
    code = (_object(response) or {}).get("error") if response.status >= 400 else None
    return code if isinstance(code, str) else ""


def _accepted(response: Response) -> dict[str, Any]:
    if response.status != 200:
        raise Refused(response.status, _code(response))
    got = _object(response)
    if got is None:
        raise Malformed("the server's answer is not a JSON object")
    return got


def _read_token(response: Response, asked: float) -> tuple[str, float]:
    got = _accepted(response)
    token = _text(got, "access_token")
    if not re.fullmatch(r"[\x21-\x7e]+", token):
        raise Malformed("the server's answer has a wrong access_token")
    return token, asked + _seconds(got, "expires_in")


def _text(body: dict[str, Any], name: str) -> str:
    value = body.get(name)
    if not isinstance(value, str) or not value:
        raise Malformed(f"the server's answer has no {name}")
    return value


def _seconds(body: dict[str, Any], name: str) -> int:
    value = body.get(name)
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise Malformed(f"the server's answer has no {name}")
    return value
