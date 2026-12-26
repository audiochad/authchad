import base64
import binascii
import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ASSERTION_SECS = 300
_DEFAULT_PORTS = {"https": 443, "http": 80}


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    """Strict base64url: no padding, no other characters, no trailing bits (spec 00)."""
    try:
        data = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        data = b""
    if b64(data) != text:
        raise ValueError("not base64url")
    return data


def jwk(key: Ed25519PrivateKey) -> dict[str, str]:
    return {"crv": "Ed25519", "kty": "OKP", "x": b64(key.public_key().public_bytes_raw())}


def fingerprint(public_key: str) -> str:
    """The first 80 bits of SHA-256 over the canonical JWK, as a person compares them (spec 07)."""
    text = hashlib.sha256(public_key.encode()).hexdigest()[:20].upper()
    return "-".join(text[i : i + 4] for i in range(0, 20, 4))


def compact(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode()


def _sign(key: Ed25519PrivateKey, header: dict[str, Any], claims: dict[str, Any]) -> str:
    text = f"{b64(compact({'alg': 'EdDSA', **header}))}.{b64(compact(claims))}"
    return f"{text}.{b64(key.sign(text.encode()))}"


def prove(
    key: Ed25519PrivateKey, method: str, htu: str, now: int, jti: str, token: str | None, nonce: str | None
) -> str:
    """A DPoP proof (RFC 9449, spec 04) of one request. `htu` is the URL without query and fragment."""
    claims: dict[str, Any] = {"jti": jti, "htm": method, "htu": htu, "iat": now}
    if token is not None:
        claims["ath"] = b64(hashlib.sha256(token.encode()).digest())
    if nonce is not None:
        claims["nonce"] = nonce
    return _sign(key, {"typ": "dpop+jwt", "jwk": jwk(key)}, claims)


def assertion(key: Ed25519PrivateKey, device: str, audience: str, now: int, jti: str) -> str:
    """The assertion (RFC 7523, spec 07) that gives a device its access token."""
    claims = {"iss": device, "sub": device, "aud": audience, "iat": now, "exp": now + ASSERTION_SECS, "jti": jti}
    return _sign(key, {"typ": "JWT"}, claims)


def split_url(url: str) -> tuple[tuple[str, str, int], str] | None:
    """The origin and the path of an absolute URL. `None` for a URL that two parsers could read in two ways."""
    if re.search(r"[\s\\\x00-\x1f\x7f]", url):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port or _DEFAULT_PORTS[parts.scheme]
    except (KeyError, ValueError):
        return None
    if not parts.hostname or "@" in parts.netloc:
        return None
    return (parts.scheme, parts.hostname, port), parts.path or "/"
