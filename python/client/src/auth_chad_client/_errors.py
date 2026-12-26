class AuthChadError(Exception):
    """The base of every error of this package. No error has a key, a token or a proof in its text."""


class NetworkError(AuthChadError):
    """The request got no answer. A transport raises it, and `DeviceClient.wait` tries again."""


class Malformed(AuthChadError):
    """The server's answer has an unexpected shape."""


class Refused(AuthChadError):
    """The server refused. `code` is its error code, for example `invalid_scope`. It is empty if the answer has none."""

    def __init__(self, status: int, code: str) -> None:
        hint = (
            " (check the clock of this computer, and that the origin is the issuer)"
            if code == "invalid_dpop_proof"
            else ""
        )
        super().__init__(f"the server refused: {code or 'no code'} ({status}){hint}")
        self.status = status
        self.code = code


class DeviceDenied(AuthChadError):
    """The person denied the request."""


class DeviceExpired(AuthChadError):
    """The request ended before a person approved it. Make a new one."""


class DeviceRevoked(AuthChadError):
    """The server gives this device no more tokens: it was revoked, or the user that a user device acts as was disabled.

    The stored key stays until `DeviceClient.forget`.
    """


class NotApproved(AuthChadError):
    """This device has no approval yet."""


class AlreadyApproved(AuthChadError):
    """This device is approved. Call `DeviceClient.forget` first to make another key."""


class Cancelled(AuthChadError):
    """The `sleep` of `DeviceClient.wait` asked to stop. The request stays, and a later `wait` continues."""


class WrongOrigin(AuthChadError):
    """The URL is not on the server's origin. Nothing was signed or sent."""


class BadState(AuthChadError):
    """The stored state is damaged, or belongs to another server."""
