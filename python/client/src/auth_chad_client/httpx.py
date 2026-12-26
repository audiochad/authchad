"""The parts for `httpx.Client`. They need the extra: `auth-chad-client[httpx]`."""

from collections.abc import AsyncGenerator, Generator, Mapping

import httpx

from ._client import DeviceClient, Response
from ._errors import NetworkError, WrongOrigin

_MARK = "auth_chad_client"


class HttpxTransport:
    """Sends the client's own requests with your `httpx.Client`, without its `auth` and without redirects."""

    def __init__(self, http: httpx.Client) -> None:
        self._http = http

    def send(self, method: str, url: str, headers: Mapping[str, str], body: bytes) -> Response:
        request = self._http.build_request(method, url, headers=headers, content=body)
        failed = ""
        try:
            got = self._http.send(request, auth=None, follow_redirects=False)
        except httpx.HTTPError as e:
            failed = type(e).__name__
        if failed:
            # Outside of `except`: the httpx error holds the request, with its proof and assertion.
            raise NetworkError(f"the network failed: {failed}")
        return Response(got.status_code, got.headers, got.content)


class _Exchange:
    def __init__(self, auth: "DeviceAuth") -> None:
        self.auth = auth
        self.sent: dict[str, str] | None = None


class DeviceAuth(httpx.Auth):
    """Signs the requests of `http` as this device: `http.get(url, auth=auth)`, or `http.auth = auth`.

    httpx follows a redirect without asking its `Auth`, and would send the proof on to another host. So this class adds
    a request hook to `http.event_hooks`, which signs each request by itself. A redirect to another origin gets no token
    and no proof. With another `httpx.Client`, nothing is signed and the call raises `RuntimeError`.

    Make one for each `httpx.Client` and use it for every request, because each one adds its hook.

    A request can be sent up to three times: after a new nonce, and after a new token. A body from a generator cannot be
    sent again: use bytes or a file.
    """

    def __init__(self, device: DeviceClient, http: httpx.Client) -> None:
        self._device = device
        http.event_hooks["request"].append(self._sign)

    def _sign(self, request: httpx.Request) -> None:
        exchange = request.extensions.get(_MARK)
        if not isinstance(exchange, _Exchange) or exchange.auth is not self:
            return
        for name in ("Authorization", "DPoP"):
            request.headers.pop(name, None)
        if self._device.owns(str(request.url)):
            exchange.sent = self._device.headers(request.method, str(request.url))
            request.headers.update(exchange.sent)

    def sync_auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        if not self._device.owns(str(request.url)):
            raise WrongOrigin("this URL is not on the server's origin: send it with auth=None")
        exchange = _Exchange(self)
        request.extensions = {**request.extensions, _MARK: exchange}
        done: set[str] = set()
        while True:
            exchange.sent = None
            response = yield request
            if exchange.sent is None:
                raise RuntimeError("DeviceAuth works only with the httpx.Client that it was made with")
            if not self._device.owns(str(response.request.url)):
                return
            if response.status_code == 401:
                response.read()
            body = response.content if response.status_code == 401 else b""
            why = self._device._read(Response(response.status_code, response.headers, body))
            if why is None or why in done:
                return
            if why == "token":
                self._device._replace_token(exchange.sent)
            done.add(why)

    def async_auth_flow(self, request: httpx.Request) -> AsyncGenerator[httpx.Request, httpx.Response]:
        raise RuntimeError("DeviceAuth works with httpx.Client only, not with httpx.AsyncClient")
