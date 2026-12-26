# auth-chad-client for Python

A client for a program that is a **device** or a **machine** of an [authchad](../../README.md) application. A person approves the program once in a browser. After that, the program gets access tokens with its own key. The person can revoke each program alone.

It needs Python 3.11 or later and `cryptography`. The parts for `httpx.Client` are in the extra `httpx`. There is no async client, no end-to-end encryption and no ML-DSA-44 key.

```sh
pip install "auth-chad-client[httpx] @ git+https://github.com/audiochad/authchad@<tag>#subdirectory=python/client"
```

## Example

A render agent asks for approval as a machine, waits, and then calls the application.

```python
import httpx
from auth_chad_client import DeviceClient
from auth_chad_client.httpx import DeviceAuth, HttpxTransport

http = httpx.Client()
device = DeviceClient("https://api.example.com", HttpxTransport(http), store)  # `store` is yours: see below

if not device.approved:
    waiting = device.pending or device.request_device("render box 1", scope="machine")
    print(f"Open {waiting.verification_uri} and enter {waiting.user_code}")
    print(f"Check that the page shows {waiting.fingerprint}")
    device.wait()

auth = DeviceAuth(device, http)
jobs = http.get("https://api.example.com/api/jobs", auth=auth)
```

`device.pending` continues a request from before a restart. `wait` also finds an approval that came while the program was down. The approval page decides if the program is a user device or a machine ([recipe](../../docs/recipes/devices.md)).

- **Origin:** give the server's issuer exactly as the server has it. A URL on another origin raises `WrongOrigin`. A redirect to another origin gets no token and no proof.
- **Stop the wait:** `device.wait(sleep=event.wait)` with a `threading.Event`. When another thread sets the event, `wait` raises `Cancelled`. The request stays, and a later `wait` continues. A window can call `poll` itself.
- **Threads:** use one `DeviceClient` in all threads. One thread renews the token, and the others wait for it.
- **Clock:** the server refuses a proof when the computer's clock is wrong by more than 60 seconds. The error is `Refused` with the code `invalid_dpop_proof`. A wrong origin gives the same code.

## Store the key

The key is the only credential of the device. The client saves it before it sends the request, so a crash while a person approves loses nothing. You write a store with three methods: `load`, `save` and `delete`. `MemoryStore` is for tests.

**A plain file is a secret that can be copied.** Whoever reads the file is the device, on any computer, until a person revokes it. On Windows, encrypt the state with DPAPI, for example with `pywin32`:

```python
import os
from pathlib import Path

import win32crypt


class DpapiStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> bytes | None:
        if not self.path.exists():
            return None
        return win32crypt.CryptUnprotectData(self.path.read_bytes(), None, None, None, 0)[1]

    def save(self, state: bytes) -> None:
        new = self.path.with_suffix(".new")
        new.write_bytes(win32crypt.CryptProtectData(state, None, None, None, None, 0))
        os.replace(new, self.path)

    def delete(self) -> None:
        self.path.unlink(missing_ok=True)
```

Then only the same Windows account can read the state. Run the approval and the program with the same account. DPAPI does not protect the key from other programs of that account.

## Errors

Every error is an `AuthChadError`. No error text and no `repr` has a key, a token or a proof.

| Error | Meaning | What to do |
|---|---|---|
| `DeviceRevoked` | The device was revoked, or the user of a user device was disabled | Tell the person. `forget()` and a new request make a new key |
| `DeviceDenied` | The person denied the request | Ask the person before a new request |
| `DeviceExpired` | Nobody approved in time | Make a new request |
| `NotApproved` | There is no approval yet | Call `request_device` and `wait` |
| `NetworkError` | No answer came | Try again later |
| `Refused` | Another refusal, with `status` and `code` | Look at the code |
| `BadState` | The stored state is damaged, or is for another server | Delete it and ask for a new approval |

## Without httpx

Write a `Transport`: one method that sends one request and follows no redirect. Then sign your own requests:

```python
for _ in range(3):
    headers = device.headers("GET", url)
    response = send("GET", url, headers)  # your HTTP library, without redirects, as a `Response`
    if not device.should_retry(headers, response):
        break
```

`should_retry` reads the server's nonce and replaces a refused token. Make new headers for each request: the server accepts a proof once.

## Tests

`uv run pytest` and `uv run mypy`. The end-to-end test runs `rust/examples/minimal`: build it with `cargo build -p example-minimal`, or give its path in `MINIMAL_BIN`.
