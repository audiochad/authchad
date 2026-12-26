import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor

import pytest
from fake import ORIGIN, Clock, Server

from auth_chad_client import (
    AlreadyApproved,
    BadState,
    Cancelled,
    DeviceClient,
    DeviceDenied,
    DeviceExpired,
    DeviceRevoked,
    MemoryStore,
    NetworkError,
    NotApproved,
    Poll,
    Refused,
    Response,
    WrongOrigin,
)

JOBS = f"{ORIGIN}/api/jobs?state=new"


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def server(clock: Clock) -> Server:
    return Server(clock)


@pytest.fixture
def store() -> MemoryStore:
    return MemoryStore()


@pytest.fixture
def device(server: Server, store: MemoryStore) -> DeviceClient:
    """An approved device with a token of 900 seconds."""
    client = server.client(store)
    client.request_device("render box 1", scope="machine")
    server.polls = ["ok"]
    client.wait()
    return client


def test_wait_honours_the_interval_slow_down_and_a_network_that_fails(
    server: Server, clock: Clock, store: MemoryStore
) -> None:
    client = server.client(store)
    waiting = client.request_device("render box 1")
    assert (waiting.user_code, waiting.expires_at) == ("BCDF-GHJK", clock.now + 900)
    server.polls = ["authorization_pending", "slow_down", "down", "authorization_pending", "ok"]
    client.wait(sleep=clock.sleep)
    assert clock.slept == [5, 10, 15, 15]
    assert client.approved and client.device_id == "device-1" and client.pending is None
    with pytest.raises(AlreadyApproved):
        client.request_device("again")


def test_a_wait_ends_when_the_request_expires_and_the_network_is_down(
    server: Server, clock: Clock, store: MemoryStore
) -> None:
    client = server.client(store)
    waiting = client.request_device("render box 1")
    server.polls = ["down"]
    with pytest.raises(NetworkError):
        client.wait(sleep=clock.sleep)
    assert clock.now >= waiting.expires_at


@pytest.mark.parametrize(
    ("code", "error"),
    [("access_denied", DeviceDenied), ("expired_token", DeviceExpired), ("invalid_dpop_proof", Refused)],
)
def test_refusals_of_a_request(server: Server, store: MemoryStore, code: str, error: type[Exception]) -> None:
    client = server.client(store)
    client.request_device("render box 1")
    server.polls = [code]
    with pytest.raises(error):
        client.wait()
    assert (client.pending is None) == (error is not Refused), "a request that ended is gone"
    assert not client.approved


def test_another_thread_stops_the_wait(server: Server, store: MemoryStore) -> None:
    client = server.client(store)
    client.request_device("render box 1")
    server.polls = ["authorization_pending"]
    stop = threading.Event()
    timer = threading.Timer(0.05, stop.set)
    timer.start()
    began = time.monotonic()
    with pytest.raises(Cancelled):
        client.wait(sleep=stop.wait)
    timer.join()
    assert time.monotonic() - began < 4, "it did not sleep to the end of the interval"
    assert client.pending is not None


def test_the_key_is_saved_before_the_request_is_sent(server: Server, store: MemoryStore) -> None:
    class Down:
        def send(self, *_: object) -> Response:
            assert store.load() is not None
            raise NetworkError("down")

    client = DeviceClient(ORIGIN, Down(), store, clock=server.clock)
    with pytest.raises(NetworkError):
        client.request_device("render box 1")
    assert server.client(store).request_device("render box 1").fingerprint == client.fingerprint


@pytest.mark.parametrize("ended", ["ok", "expired_token", "invalid_grant"])
def test_a_restart_finds_the_approval(server: Server, store: MemoryStore, ended: str) -> None:
    """Also if the request ended at the server while this program was down."""
    shown = server.client(store).request_device("render box 1")
    server.approved = True
    server.polls = [ended]
    again = server.client(store)
    assert again.pending == shown
    again.wait()
    assert server.client(store).approved


def test_a_lost_answer_of_the_approval_is_no_loss(server: Server, clock: Clock, store: MemoryStore) -> None:
    client = server.client(store)
    client.request_device("render box 1")
    server.polls, server.lose_answer = ["ok"], True
    client.wait(sleep=clock.sleep)
    assert client.approved


def test_a_token_is_kept_and_renewed_before_it_ends(server: Server, clock: Clock, device: DeviceClient) -> None:
    assert device.headers("GET", JOBS)["Authorization"] == "DPoP secret-token-1"
    clock.now += 869
    assert device.headers("GET", JOBS)["Authorization"] == "DPoP secret-token-1"
    clock.now += 1
    headers = device.headers("get", JOBS)
    assert headers["Authorization"] == "DPoP secret-token-2"
    assert server.check("GET", JOBS, headers, "secret-token-2") is None


def test_threads_share_one_renewal(server: Server, clock: Clock, device: DeviceClient) -> None:
    clock.now += 900
    start = threading.Barrier(16)

    def call(_: int) -> dict[str, str]:
        start.wait()
        return device.headers("GET", JOBS)

    with ThreadPoolExecutor(16) as pool:
        sent = list(pool.map(call, range(16)))
    assert server.tokens == ["secret-token-1", "secret-token-2"]
    assert len({h["DPoP"] for h in sent}) == 16
    # All of them get a 401: one renewal is enough.
    refused = Response(401, {}, b'{"error":"unauthenticated"}')
    with ThreadPoolExecutor(16) as pool:
        assert all(pool.map(lambda h: device.should_retry(h, refused), sent))
    assert len(server.tokens) == 3


def test_answers_that_ask_for_a_retry(server: Server, device: DeviceClient) -> None:
    sent = device.headers("GET", JOBS)
    challenge = {"www-authenticate": 'DPoP error="use_dpop_nonce"', "dpop-nonce": "nonce-2"}
    assert device.should_retry(sent, Response(401, challenge, b""))
    server.nonce = "nonce-2"
    assert server.check("GET", JOBS, device.headers("GET", JOBS), server.tokens[-1]) is None
    assert len(server.tokens) == 1, "a new nonce needs no new token"
    assert not device.should_retry(sent, Response(401, {}, b'{"error":"step_up_required"}'))
    assert not device.should_retry(sent, Response(403, {}, b""))


def test_a_revoked_device(server: Server, clock: Clock, store: MemoryStore, device: DeviceClient) -> None:
    clock.now += 900
    server.conflicts = 1
    device.headers("GET", JOBS)  # one `invalid_grant` can be a conflict at the server
    server.revoked = True
    sent = device.headers("GET", JOBS)
    with pytest.raises(DeviceRevoked):
        device.should_retry(sent, Response(401, {}, b""))
    with pytest.raises(DeviceRevoked):
        device.headers("GET", JOBS)
    old = device.fingerprint
    device.forget()
    assert store.load() is None and not device.approved
    with pytest.raises(NotApproved):
        device.headers("GET", JOBS)
    assert device.request_device("render box 1").fingerprint != old, "a new key"


@pytest.mark.parametrize(
    "url",
    [
        "http://api.example.com/x",
        "https://api.example.com:8443/x",
        "https://api.example.com.evil.example/x",
        "https://api.example.com@evil.example/x",
        "https://user@api.example.com/x",
        "https://evil.example\\@api.example.com/x",
        "https://api.example.com\n.evil.example/x",
        "//api.example.com/x",
        "/x",
    ],
)
def test_nothing_is_signed_for_another_origin(device: DeviceClient, url: str) -> None:
    with pytest.raises(WrongOrigin):
        device.headers("GET", url)


def test_a_state_of_another_server_or_a_damaged_one_is_refused(server: Server, store: MemoryStore) -> None:
    server.client(store).request_device("render box 1")
    with pytest.raises(BadState):
        DeviceClient("https://other.example.com", server, store)
    state = store.load()
    assert state is not None
    store.save(state[:-9])
    with pytest.raises(BadState) as e:
        server.client(store)
    assert e.value.__context__ is None, "no parser error that quotes the state"


def test_no_secret_is_in_a_repr_or_an_error(server: Server, store: MemoryStore, device: DeviceClient) -> None:
    state = store.load()
    assert state is not None
    seed = state.split(b'"key":"')[1].split(b'"')[0].decode()
    answer = server.answer(200, access_token="secret-token-9")
    server.revoked = True
    sent = device.headers("GET", JOBS)
    with pytest.raises(DeviceRevoked) as e:
        device.should_retry(sent, Response(401, {}, b""))
    text = "".join(traceback.format_exception(e.value))
    texts = [text, repr(device), repr(answer), repr(device._state), repr(server.client(store).pending)]
    fresh = server.client(MemoryStore())
    texts += [repr(fresh.request_device("x")), repr(fresh._state)]
    for shown in texts:
        assert seed not in shown and "secret-" not in shown and "eyJ" not in shown
    assert not any(seed in part for part in server.sent), "the private key is never sent"


def test_poll_without_a_request(server: Server, store: MemoryStore, device: DeviceClient) -> None:
    assert device.poll() is Poll.APPROVED
    with pytest.raises(NotApproved):
        server.client(MemoryStore()).poll()
