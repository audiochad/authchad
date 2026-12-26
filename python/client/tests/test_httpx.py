from collections.abc import Callable

import httpx
import pytest
from fake import ORIGIN, Clock, Server

from auth_chad_client import DeviceClient, MemoryStore, NetworkError, WrongOrigin
from auth_chad_client.httpx import DeviceAuth, HttpxTransport

Handler = Callable[[httpx.Request], httpx.Response]


def connected(app: Handler, follow_redirects: bool = False) -> tuple[Server, httpx.Client]:
    """An approved device and its `httpx.Client`, on a server that has the OAuth routes and `app`."""
    server = Server(Clock())

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/oauth/"):
            headers = {"DPoP": request.headers["dpop"]}
            got = server.send(request.method, str(request.url), headers, request.content)
            return httpx.Response(got.status, headers=dict(got.headers), content=got.body)
        return app(request)

    http = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=follow_redirects)
    device = DeviceClient(ORIGIN, HttpxTransport(http), MemoryStore(), clock=server.clock)
    device.request_device("render box 1")
    server.polls = ["ok"]
    device.wait()
    http.auth = DeviceAuth(device, http)
    return server, http


def test_a_redirect_takes_no_token_and_no_proof_to_another_origin() -> None:
    hops: list[httpx.Request] = []

    def app(request: httpx.Request) -> httpx.Response:
        hops.append(request)
        if request.url.path == "/file":
            return httpx.Response(302, headers={"location": "/moved"})
        if request.url.path == "/moved":
            return httpx.Response(302, headers={"location": "https://storage.example.net/blob"})
        return httpx.Response(401, headers={"dpop-nonce": "a nonce of another server"})

    server, http = connected(app, follow_redirects=True)
    assert http.get(f"{ORIGIN}/file").status_code == 401
    assert [h.url.host for h in hops] == ["api.example.com", "api.example.com", "storage.example.net"]
    for hop in hops[:2]:
        assert server.check("GET", str(hop.url), {"DPoP": hop.headers["dpop"]}, server.tokens[0]) is None
    assert "dpop" not in hops[2].headers and "authorization" not in hops[2].headers
    assert len(server.tokens) == 1, "a refusal of another server renews nothing"


def test_a_new_nonce_and_a_refused_token_each_send_the_request_once_more() -> None:
    bodies: list[bytes] = []

    def app(request: httpx.Request) -> httpx.Response:
        bodies.append(request.content)
        token = request.headers["authorization"].removeprefix("DPoP ")
        code = server.check("POST", str(request.url), {"DPoP": request.headers["dpop"]}, token)
        if code is None and token == "secret-token-1":
            code = "unauthenticated"
        if code:
            return httpx.Response(401, headers={"dpop-nonce": server.nonce}, json={"error": code})
        return httpx.Response(200)

    server, http = connected(app)
    server.nonce = "nonce-2"
    assert http.post(f"{ORIGIN}/jobs", content=b"done").status_code == 200
    assert bodies == [b"done"] * 3


def test_a_server_that_always_refuses_ends_the_retries() -> None:
    calls: list[httpx.Request] = []

    def app(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(401)

    server, http = connected(app)
    assert http.get(f"{ORIGIN}/jobs").status_code == 401
    assert (len(calls), len(server.tokens)) == (2, 2)


def test_wrong_use_sends_no_token() -> None:
    seen: list[httpx.Request] = []

    def app(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200)

    _, http = connected(app)
    with pytest.raises(WrongOrigin):
        http.get("https://storage.example.net/file")
    assert seen == []
    auth = http.auth
    with httpx.Client(transport=httpx.MockTransport(app)) as other, pytest.raises(RuntimeError):
        other.get(f"{ORIGIN}/jobs", auth=auth)
    assert "authorization" not in seen[0].headers


def test_a_network_error_does_not_hold_the_request() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    with httpx.Client(transport=httpx.MockTransport(down)) as http, pytest.raises(NetworkError) as e:
        HttpxTransport(http).send("POST", f"{ORIGIN}/oauth/token", {}, b"assertion=x")
    assert e.value.__context__ is None and e.value.__cause__ is None
