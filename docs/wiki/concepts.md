# Concepts

> **Summary:** the model behind authchad in seven ideas, and the vocabulary that the code and the spec use.\
> **Key terms:** flow, decision, write, commit, Authenticated, tenant, realm, policy, DPoP, ceremony, envelope, X-Wing, ML-DSA, suite, composite verifier, approval without a passkey, action digest.\
> **Related:** [Data](data.md) · [Flows](flows.md) · [Interfaces](interfaces.md) · [spec 01](../../spec/01-model.md)

In these pages, **the library** means an implementation of the spec inside your application; the Rust crates are the
first one. Every account change follows the same pattern: a pure function, called a **flow**, reads the database and
returns a **decision**: the result plus the list of rows to write. The application commits those rows in one
transaction, and only then is the result real. Every request carries a key proof, and the library alone turns a valid
proof into an `Authenticated` value that handlers can use. Configuration can make the rules stricter and has no
setting that weakens them.

## The seven ideas

### 1. Login is proof of a key

A person proves a **passkey**. A program proves a **device key**. A browser session or an app signs every request with
its **session key** (DPoP). A copied database row, log line or token cannot log anyone in.
An application can opt in to sign-in by email link or with another provider, with sessions that are never fresh
([decision 007](../decisions/007-email-links.md), [decision 008](../decisions/008-provider-sign-in.md)).

[How passkeys work](passkeys.md) explains passkeys for every reader. [Keys](keys.md) lists every key and secret, who
holds it and what the server stores.

### 2. A flow decides, the application commits

Each step (signup, login, device approval) is a flow: a function that reads, applies the rules and returns a decision.
A decision has an output and a list of **writes**. The writes are **committed** together in one transaction, and the
output is valid only after that commit succeeds. The application can add its own writes to the same transaction.

```rust
use auth_chad::{Decision, Store};

async fn finish<S: Store, T>(store: &S, decision: Decision<T>) -> Result<T, auth_chad::Error> {
    store.commit(decision.writes).await?; // all or nothing
    Ok(decision.out)                      // valid only after the commit
}
```

### 3. Every write has a condition

Another request can change a row between the read and the commit. Each write therefore states what it expects: "no
row with this key exists", or "the row is still at version 7". If any condition fails, the commit stores nothing and
the request fails with `conflict`. When two requests use the same single-use token, exactly one succeeds.

### 4. Only the library makes a proof

When a request passes the checks, the library creates an **`Authenticated`** value. It records who the caller is, the
tenant, the client level (first-party, connected app or API key), the key, and the last passkey use. Application code
cannot construct one. A handler declares in its signature what it needs, and requests that lack it are rejected before
the handler runs.

```rust
use auth_chad::axum::{FirstParty, FreshLogin, Refused};

async fn notes(who: FirstParty) -> Result<String, Refused> {
    Ok(format!("notes of {}", who.user()?))
}

async fn delete_account(_fresh: FreshLogin<300>) -> &'static str {
    "the passkey was used in the last 5 minutes"
}
```

### 5. Two levels of client

| | First-party | Connected app |
|---|---|---|
| Who | Your own web app, apps, CLIs and machines | Other companies' apps, with the user's consent |
| Token | Bound to a key, or a secure cookie for page loads | Short-lived, one audience, limited scopes |
| May change passkeys, sessions or recovery | Yes, after a fresh login | No |

### 6. Rules only get stricter

One **profile** fixes the algorithms, checks and upper limits. An instance, a tenant and a route can each add a
**policy**. Policies combine, and the strictest value wins. No setting turns a check off.

### 7. All effects come from outside

Time, random bytes, storage, network and mail reach the library through traits. The library writes no logs. It returns
audit **events** as writes in the same commit, so a change cannot be stored without its event. Every flow can be tested
with a fake clock and fake random bytes.

## Where the details are

- The exact model (realms, tenants, users, credentials, proofs, policies): [spec 01](../../spec/01-model.md).
- The contract of a flow (protected reads, writes, single use, effects, audit): [spec 02](../../spec/02-flows.md).
- `Authenticated` and its fields: `rust/formats/core/src/proof.rs`. `Decision` and `Write`:
  `rust/formats/core/src/store.rs`.
- The reasons for the strict rules: [decision 001](../decisions/001-authentication-only.md).

## Glossary

| Term | Meaning | In the code |
|---|---|---|
| **Library** | An implementation of the spec that an application includes in its own code. On these pages it means any implementation; the Rust crates are the first | `auth-chad` crate |
| **Hybrid key exchange** | The TLS key exchange X25519MLKEM768: X25519 and ML-KEM-768 together. A recorded session stays secret while one of the two is unbroken. The doctor and the SMTP sender offer it first, with X25519 as fallback. The doctor warns when the API does not choose it | rustls with `aws-lc-rs` and `prefer-post-quantum` |
| **Happy Eyeballs** | A connection to a host with IPv6 and IPv4 addresses (RFC 8305): the attempts alternate the two families, a new attempt starts each 250 ms or when an attempt fails, and the first full answer wins. In the doctor, an attempt is a TCP connection and a TLS handshake. A slow or broken path of one family does not stop the check | `race` in `auth-chad-doctor` |
| **Realm** | One set of users, one passkey domain (RP ID), one login origin | `Config` |
| **Tenant** | An organization or customer inside a realm. Each session belongs to one tenant. Without tenants, everything is in the root tenant | `Tenant`, `Tenant::ROOT` |
| **Membership** | Permission for a user to enter a tenant, with your own columns such as a role | `Membership`, `Member` |
| **Passkey** | A key on a person's device, checked with WebAuthn | `Passkey` row, `passkey` flow |
| **User verification** | The device checks the person (face, fingerprint, PIN) before it signs. authchad requires it | `require_user_verification` |
| **Synced passkey** | A passkey that a password manager copies to the person's other devices. The backup eligible (BE) flag marks it | `backup_eligible`, `Policy::device_bound_passkeys` |
| **Cross-device login** | Login on a computer with a passkey on a phone, through a QR code and a Bluetooth proximity check | browser and platform |
| **Session key** | The key pair that a client makes for one session and signs DPoP proofs with. The server stores its thumbprint | `jkt` |
| **Master key** | The server's 32-byte secret, outside the database. The ceremony, nonce and link keys are derived from it | `Keys::new` |
| **Device key** | A key that a CLI, app or machine holds. A user device acts as its user; a machine acts as itself | `Device`, `Subject::Machine` |
| **Session** | A lasting login: a cookie for page loads, or a key-bound token | `Session` |
| **Binding** | How a client's session is bound: `cookie`, the server's `HttpOnly` cookie, for a page on the server's origin; or `dpop`, a token and the client's session key, for another origin, a native application or a CLI | `binding` (TypeScript), `Binding` (Rust client) |
| **DPoP** | Demonstration of Proof of Possession: the client signs each request with the session's key, so a stolen token is useless alone | `dpop` crate |
| **Fresh login** | A passkey use within the last few minutes. Risky actions require it. A person without a passkey has none: an action that accepts it takes a proof without a passkey instead (`Confirmed<A>`, approval without a passkey) | `FreshLogin<SECS>`, `step_up_required` |
| **First-party** | Your own clients | `Level::FirstParty`, `FirstParty` |
| **Connected app** | Another company's app that a user allowed | `Level::Connected`, `ConnectedApp` |
| **API key** | A secret for a program that can only send a header. Off by default and discouraged | `ApiKey` |
| **Flow** | A function that decides one step and does no I/O | crates in `rust/flows/` |
| **Decision** | What a flow returns: an output and writes | `Decision { out, writes }` |
| **Write** | A row change with a condition | `Write` |
| **Commit** | Storing a list of writes, all or nothing | `Store::commit` |
| **Ceremony** | A two-request step (start, finish) whose state travels in a sealed token | `ceremony_invalid` |
| **Policy** | Extra requirements; the strictest value wins | `Policy` |
| **Hook** | A point where your application decides or adds its own writes | `Hooks` |
| **Event** | An audit row for each change to an account | `Event` |
| **Outbox** | Work that runs after a commit, such as sending mail, at least once | `Outbox`, `work` |
| **Extra header field** | A header field of a mail that the application adds, such as `List-Unsubscribe` or `Message-ID`. The transport sets the address, subject, date and content fields itself | `Headers`, `Message::with_header` |
| **Place** | The location of a tenant's or user's data when it is outside the users' database | `Place`, `Placement` |
| **PRF output** | A secret that a passkey gives the client during a prompt (WebAuthn PRF extension). With `e2ee` only, it opens the passkey's envelope | `e2ee::prf_input` |
| **Envelope** | An encrypted copy of an end-to-end encryption secret that one passkey (PRF) or the recovery key opens | `Envelope` |
| **Sealed data** | The application's own data, sealed with a key that the client derives from the identity secret for one purpose. Only the user's clients open it | `DataContext`, `seal_data`, `Identity.seal` |
| **Device envelope** | The end-to-end encryption secret sealed with HPKE to the encryption key of one approved user device, with the key's suite | `DeviceEnvelope`, `seal_to_device` |
| **Device encryption key** | The key pair that a user device makes when it needs the identity secret: X-Wing for new devices, X25519 for devices from before. Its public key and suite go with the device request | `enc_key`, `DeviceKey` |
| **Suite (device)** | The HPKE KEM of a device encryption key and its envelope: `xwing` or `x25519`. A reader opens both; a writer makes `xwing` | `DeviceSuite`, `enc_suite` |
| **X-Wing** | A hybrid KEM of ML-KEM-768 (post-quantum) and X25519. An attacker must break both. HPKE KEM ID `0x647a` | `DeviceSuite::XWing` |
| **Harvest now, decrypt later** | Copying encrypted data today to open it once a quantum computer can break its key exchange | THREATS.md |
| **Approval again** | A new device request of an approved user device, with a new encryption key; its approval replaces the device's envelope. It is no new device: the event is `device_approve_again`, and a new-device notice is wrong for it | `device::request_again`, `again` |
| **Recovery key** | A long random key that the person stores, used to regain access. By default every signup makes one (`Policy::recovery_key_required`) | `RecoveryKey` |
| **Verifier** | The public keys that the client derives from the recovery key: Ed25519 and ML-DSA-65. The server stores only these | `RecoveryKey.verifier`, `RecoveryKey.mldsa`, `recovery_signer` |
| **ML-DSA** | The post-quantum signature algorithm of FIPS 204. authchad uses two parameter sets: ML-DSA-44 for device keys, and ML-DSA-65 in the composite verifier of the recovery key | `Algorithm::MlDsa44`, `RecoveryKey.mldsa` |
| **ML-DSA-44** | A post-quantum signature algorithm (FIPS 204), with a 1,312-byte public key and a 2,420-byte signature. authchad accepts it for device keys only; its JWK has `kty` `AKP` | `Algorithm::MlDsa44`, `SigningKey::mldsa44`, `Jwk::device_key` |
| **Device-only algorithm** | A signature algorithm that only device flows accept: a session, a passkey, a connected app or a client key refuses it. ML-DSA-44 is the only one | `Algorithm::device_only`, `Proof::device_only`, `Bind::key` |
| **Composite verifier** | A verifier of two algorithms, ML-DSA-65 and Ed25519. A proof needs both signatures over the same message | `recovery::Verifier`, `MlDsaProof` |
| **Email identity** | An optional mode where the identifier is an email address, with an ASCII lower-case lookup key | `with_email_identity`, `core::email` |
| **Emailed code** | Six digits that prove an address once, for 10 minutes; a wrong code uses its state up | `email` flow, `wrong_code` |
| **Email link** | A mail with a link and a code that signs a person in without a passkey, once, for 10 minutes. Off by default | `EmailLinks`, `email::sign_in` |
| **Session method** | How a person opened a session, in the column `method`: with a passkey, an email link or another provider, or in exchange for a session of an old login. A session without a passkey has its own limits and is never fresh until a passkey is used in it | `Method`, `Authenticated::method` |
| **Carry-over** | A session or a connected app of the login that the application had before, for which the application vouches. It works once for each old one, and the session ends when the old one would have | `with_carry_over`, `CheckedOldSession`, `OldGrant` |
| **Emailed proof** | The code of a second mail, with which a person without a passkey confirms one named action of one session, once. Weaker than a fresh login | `EmailProof`, `Confirmed<A>` |
| **Approval without a passkey** | An emailed proof or a provider proof that approves one new API key or one consent with write scopes, for a person without a passkey, or a recent sign-in by the same methods. Off by default, for each method. An account with a passkey uses it | `approve_access`, `Approval`, `owner::approving` |
| **Recent sign-in** | A session that an email link or a provider with `approve_access` opened at most 5 minutes ago. It approves a new API key and write scopes as a proof does, for an account without a passkey | `owner::signed_in`, `Approval::SignIn`, `SIGN_IN_APPROVES_SECS` |
| **Action digest** | The name of an action with details: the kind (`api_key` or `connect_app`), `_`, and 32 hexadecimal digits of SHA-256 over the kind and the details. A proof of it approves these details only | `proof::action_for`, `api_key_action`, `consent_action`, `device_consent_action` |
| **Details of a mail** | What the code of a confirm mail approves: the key with its scopes, or the app's name and the scopes. The names are untrusted text, and the scopes are never cut | `About`, `Mail::Confirm` |
| **Granted scopes** | The scopes that a person allows a connected app: all that it asked for, or some of them, at least one. The token answer names them | `Choice::Allow`, `Granted` |
| **Provider sign-in** | A login at Apple, Google or another OpenID provider that opens an account without a passkey. Off by default, for each issuer | `ProviderSignIn`, `oidc::sign_in` |
| **Login that waits** | A checked provider login that found no account and waits in its browser or native app for one sign-in by email link, which links it if the person agrees. Named by a hash of issuer and subject. Off by default, for each issuer | `ProviderSignIn::link_by_email`, `oidc::by_email` |
| **External identity** | A person at another provider, named by issuer and subject, never by an address. It is linked to one account | `ExternalIdentity`, `external_credential` |
| **Provider proof** | A new login at a linked provider, with which a person without a passkey and without an address confirms one named action of one session, once | `ProviderProof`, `external-proof` |
| **Private relay address** | An address of Apple that forwards mail to the person, and that the person can turn off | `ClaimedEmail::private_relay` |
| **Login CSRF** | An attack that signs a person in to the attacker's account, so that the person leaves data there | `unconfirmed` |
| **Confirm by press** | An opt-in for email links: the page of a link in another browser shows the masked address of the mail, and one press signs in to it, without the typed address. It accepts login CSRF by a mailed link | `EmailLinks::confirm_by_press`, `email::sign_in::peek` |
| **Account deletion** | One commit that removes the library's rows of an account and the application's rows, after a fresh login and the typed identifier | `account::delete`, `commit_delete` |
| **Hold** | A period after a recovery when old passkeys cannot be removed, so the owner can undo a theft | `hold_until` |
| **Profile** | The fixed set of algorithms and limits of a release | `AC1` in the spec |
| **†** | A proposed value that needs a security review | spec |
