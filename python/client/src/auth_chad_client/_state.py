import json
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ._errors import BadState
from ._proof import b64, compact, unb64


class Store(Protocol):
    """Keeps one opaque state for the client. It has the private key: whoever reads it is the device.

    A plain file is a secret that anyone who reads it can copy. On Windows, encrypt the state with DPAPI
    (`CryptProtectData`) before you write it. `save` must be complete when it returns, and must replace the old state in
    one step.
    """

    def load(self) -> bytes | None: ...

    def save(self, state: bytes) -> None: ...

    def delete(self) -> None: ...


class MemoryStore:
    """Keeps the state in memory only: for tests. After a restart the device needs a new approval."""

    def __init__(self) -> None:
        self._state: bytes | None = None

    def load(self) -> bytes | None:
        return self._state

    def save(self, state: bytes) -> None:
        self._state = state

    def delete(self) -> None:
        self._state = None


@dataclass(frozen=True)
class Pending:
    device_code: str = field(repr=False)
    device_id: str
    user_code: str
    verification_uri: str
    verification_uri_complete: str
    expires_at: float
    interval: int


@dataclass(frozen=True)
class State:
    origin: str
    key: Ed25519PrivateKey = field(repr=False)
    device_id: str | None = None
    pending: Pending | None = None

    def encode(self) -> bytes:
        pending = asdict(self.pending) if self.pending else None
        key = b64(self.key.private_bytes_raw())
        return compact({"v": 1, "origin": self.origin, "key": key, "device_id": self.device_id, "pending": pending})

    @classmethod
    def decode(cls, data: bytes, origin: str) -> "State":
        state = cls._decode(data)
        if state is None:
            raise BadState("the stored state is damaged")
        if state.origin != origin:
            raise BadState("the stored state belongs to another server")
        return state

    @classmethod
    def _decode(cls, data: bytes) -> "State | None":
        try:
            raw: dict[str, Any] = json.loads(data)
            if raw["v"] != 1:
                return None
            key = Ed25519PrivateKey.from_private_bytes(unb64(raw["key"]))
            pending = Pending(**raw["pending"]) if raw["pending"] else None
            return cls(raw["origin"], key, raw["device_id"], pending)
        except (KeyError, TypeError, ValueError):
            return None

    def approved(self, device_id: str) -> "State":
        return replace(self, device_id=device_id, pending=None)
