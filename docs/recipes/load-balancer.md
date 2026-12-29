# Many processes behind a load balancer

A load balancer distributes requests across copies of your app. Each copy checks sessions in the same users’ database.

Alice signs in through one process. Her next request reaches a different process, which can still find her session. In this example, one proxy sits between the browser and each web process. See [the deployment layouts](../guide/scaling.md).

```rust
use std::sync::Arc;
use std::time::Duration;
use auth_chad::Store;
use auth_chad::axum::{Auth, Service, work};

fn setup<S: Store + 'static>(auth: Auth<S>) -> Arc<impl Service> {
    Arc::new(auth.with_proxies(1))   // one load balancer adds the client address to X-Forwarded-For
}

async fn worker<A: Service>(auth: Arc<A>) {
    loop {
        work(auth.as_ref()).await.ok();   // prunes, sends mails that wait, runs the work of places
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn start<A: Service>(auth: Arc<A>) {
    match std::env::var("ROLE").as_deref() {
        Ok("worker") => worker(auth).await,
        Ok("web") => { /* serve the router only */ }
        _ => {
            tokio::spawn(worker(Arc::clone(&auth)));   // one process does both: good for one machine
            /* serve the router */
        }
    }
}
```

The `1` in `with_proxies(1)` counts the trusted proxy that adds the client address. It stays at one even if you add more web processes behind that proxy.

- **Database:** PostgreSQL for more than one machine. Rate limits, single-use marks of key proofs and leases are in it,
  so every process sees them. The [limit of each API key](api-keys.md#limit-the-calls-of-a-key) is not: each process counts in
  its memory, so three processes allow up to three times the number.
- **Worker:** any number of processes can call `work` at once. Each piece of work has a lease (a mail one minute, a place
  5 minutes), so it runs in one place at a time. Work that takes longer, or a crash, can run it twice: `provision` and
  `remove` must be safe to repeat. With Loco: register `auth::Work` and run the task `auth_work` from Loco's scheduler.
- **`with_proxies(n)`:** the number of proxies that add an entry to `X-Forwarded-For`. The address is the entry that the
  outer one added. The processes must be reachable only through the proxies. Without proxies, keep the default 0. A
  request without that entry has no address, and an unauthenticated one is refused with `client_ip_missing`.
- **`with_client_ip_header(name)`:** a proxy that sets one header to the client address, for example `X-Real-IP`, instead
  of `X-Forwarded-For`. The header must have exactly one value. A request without it is refused the same way.
- **Limits:** an IPv6 client counts by its /64 prefix, an IPv4 client by its address.
- **What the load balancer must do:** pass the `Host` header, and add the client address to `X-Forwarded-For`. Sticky
  sessions are not needed.
- **TLS and headers:** offer the hybrid key exchange X25519MLKEM768, so that recorded traffic stays secret against a
  future quantum computer (`auth-chad doctor` warns without it). Pass request headers of 8 KB: a `DPoP` proof of an
  ML-DSA-44 device key is about 6 KB, and the server accepts up to 8,192 bytes.

## Caddy, a path for each tenant

```caddyfile
app.example.com {
	reverse_proxy app1:3000 app2:3000 app3:3000 {
		lb_policy round_robin
		health_uri /healthz
	}
}
```

Caddy passes `Host` and sets `X-Forwarded-For` to the client address: `with_proxies(1)`. `/healthz` is a route of your
application. Tenants are at
`app.example.com/t/acme/` (`Tenancy::Path`). Caddy (2.10 and later) offers X25519MLKEM768 by default and accepts
large headers, so it needs no TLS or header setting.

## Caddy, a host for each tenant

```caddyfile
example.com, *.example.com {
	tls {
		dns cloudflare {env.CLOUDFLARE_API_TOKEN}
	}
	reverse_proxy app1:3000 app2:3000 {
		lb_policy round_robin
		health_uri /healthz
	}
}
```

A wildcard certificate needs a DNS challenge, so Caddy needs the module of your DNS provider (here
`caddy-dns/cloudflare`). Tenants are at `acme.example.com` (`Tenancy::Host { parent: "example.com" }`), and the login
origin is `example.com`.

## nginx

```nginx
upstream app {
    server app1:3000;
    server app2:3000;
}

server {
    listen 443 ssl;
    server_name example.com *.example.com;
    ssl_ecdh_curve X25519MLKEM768:X25519;   # needs nginx built with OpenSSL 3.5 or later
    large_client_header_buffers 4 16k;      # DPoP proofs can reach 8 KB
    location / {
        proxy_pass http://app;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

`$proxy_add_x_forwarded_for` adds the client address at the end: `with_proxies(1)`. X25519MLKEM768 needs nginx with
OpenSSL 3.5 or later; `nginx -V` shows the version. The default header buffer of nginx is 8 KB. A `DPoP` header line
with a proof of 8,192 bytes is larger, so `large_client_header_buffers 4 16k` gives it room.

## Two proxies

A CDN in front of Caddy is two proxies: `with_proxies(2)`. The inner proxy must keep the entry of the outer one. In
Caddy, list the CDN's addresses in `trusted_proxies`, or Caddy replaces the header.

## Other load balancers

An AWS Application Load Balancer adds the client address to `X-Forwarded-For`: `with_proxies(1)`.
