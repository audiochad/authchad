# Glossary

Use this page to match the plain-English terms in the guides to their exact names in Rust and the spec. For example, when a guide talks about saving changes all at once, look up **commit** to find `Store::commit`.

If you're new here, start with [Core principles](principles.md) and [Primitives](primitives.md) first.

## Everyday terms

- **Authentication** checks who made a request. **Authorization** decides whether that person may do what they asked.
- A **credential** is a way to prove access to an account. A passkey is one example.
- A **session** lets an app recognize a signed-in user across requests.
- An **origin** combines the protocol, host and port of a web page. For example, `https://app.example.com` and `https://api.example.com` are different origins.
- A **signature** lets someone with a public key check that the holder of the matching private key signed a particular message.
- A **hash** is a fingerprint computed from data. The server can hash a random token and compare the result with a stored fingerprint.

## Terms in the code

### A–D

| Term | Meaning | In the code |
|---|---|---|
| **Account deletion** | One commit that removes the library's rows of an account and the application's rows, after a fresh login and the typed identifier | `account::delete`, `commit_delete` |
| **Action digest** | The name of an action with details: the kind (`api_key`, `tenant_key`, `owner_key`, `rotate_key`, `renew_key`, `connect_app` or `approve_machine`), `_`, and 32 hexadecimal digits of SHA-256 over the kind and the details. A proof of it approves these details only | `proof::action_for`, `api_key_action`, `tenant_key_action`, `owner_key_action`, `rotate_key_action`, `renew_key_action`, `consent_action`, `device_consent_action`, `machine_action` |
| **API key** | A secret for a program that can only send a header. Off by default and discouraged | `ApiKey` |
| **API key of an owner** | An API key that belongs to an account that only the application knows, and acts as it. The library stores the application's own ID of the account. Off by default | `OwnerKey`, `Subject::Owner`, `OwnerId` |
| **API key of a tenant** | An API key that belongs to an organization and acts as it, not as a person. It stays when the person who made it leaves. Off by default | `TenantKey`, `Subject::Tenant` |
| **Approval again** | A new device request of an approved user device, with a new encryption key; its approval replaces the device's envelope. It is no new device: the event is `device_approve_again`, and a new-device notice is wrong for it | `device::request_again`, `again` |
| **Approval without a passkey** | An emailed proof or a provider proof that approves one new API key, one rotation or renewal of a key, or one consent with write scopes, for a person without a passkey, or a recent sign-in by the same methods. With `with_machine_proofs()` also a machine, never a user device. Off by default, for each method. An account with a passkey uses it | `approve_access`, `Approval`, `owner::approving` |
| **Binding** | How a client's session is bound: `cookie`, the server's `HttpOnly` cookie, for a page on the server's origin; or `dpop`, a token and the client's session key, for another origin, a native application or a CLI | `binding` (TypeScript), `Binding` (Rust client) |
| **CAPTCHA** | A check that a person, and not a bot, sends a request. The application has it from a service; the library only asks for the result | `Hooks::captcha`, `CaptchaFor` |
| **Carry-over** | A session or a connected app of the login that the application had before, for which the application vouches. It works once for each old one, and the session ends when the old one would have | `with_carry_over`, `CheckedOldSession`, `OldGrant` |
| **Ceremony** | A two-request step (start, finish) whose state travels in a sealed token | `ceremony_invalid` |
| **Commit** | Storing a list of writes, all or nothing | `Store::commit` |
| **Composite verifier** | A verifier of two algorithms, ML-DSA-65 and Ed25519. A proof needs both signatures over the same message | `recovery::Verifier`, `MlDsaProof` |
| **Confirm by press** | An opt-in for email links: the page of a link in another browser shows the masked address of the mail, and one press signs in to it, without the typed address. It accepts login CSRF by a mailed link | `EmailLinks::confirm_by_press`, `email::sign_in::peek` |
| **Connected app** | Another company's app that a user allowed | `Level::Connected`, `ConnectedApp` |
| **Cross-device login** | Login on a computer with a passkey on a phone, through a QR code and a Bluetooth proximity check | browser and platform |
| **Decision** | What a flow returns: an output and writes | `Decision { out, writes }` |
| **Dummy hash** | A password hash of a random password with the profile and the current pepper, made at start. A sign-in for an unknown identifier, or an account that cannot sign in with a password, verifies against it, so every refusal takes the time of a wrong password | `Check::DUMMY`, `Argon2id::new` |
| **Details of a mail** | What the code of a confirm mail approves: the key with its scopes, or the app's name and the scopes. The names are untrusted text, and the scopes are never cut | `About`, `Mail::Confirm` |
| **Device token** | After a good sign-in with a password, a sealed value that names the identifier, the account and the change of its password, for 180 days. A sign-in that sends it counts for that device, so a person who fills the count of the identifier blocks only new devices (OWASP "device cookies") | `password::device`, `DeviceToken` |
| **Device encryption key** | The key pair that a user device makes when it needs the identity secret: X-Wing for new devices, X25519 for devices from before. Its public key and suite go with the device request | `enc_key`, `DeviceKey` |
| **Device envelope** | The end-to-end encryption secret sealed with HPKE to the encryption key of one approved user device, with the key's suite | `DeviceEnvelope`, `seal_to_device` |
| **Device key** | A key that a CLI, app or machine holds. A user device acts as its user; a machine acts as itself | `Device`, `Subject::Machine` |
| **Device-only algorithm** | A signature algorithm that only device flows accept: a session, a passkey, a connected app or a client key refuses it. ML-DSA-44 is the only one | `Algorithm::device_only`, `Proof::device_only`, `Bind::key` |
| **DPoP** | Demonstration of Proof of Possession: the client signs each request with the session's key, so a stolen token is useless alone | `dpop` crate |

### E–L

| Term | Meaning | In the code |
|---|---|---|
| **Equal work** | The rule that a refusal does the same reads, writes and hashes for every identifier, so that neither its answer nor its time shows if an account exists | `password::sign_in::start`, `wrong_credentials` |
| **Email identity** | An optional mode where the identifier is an email address, with an ASCII lower-case lookup key | `with_email_identity`, `core::email` |
| **Email link** | A mail with a link and a code that signs a person in without a passkey, once, for 10 minutes. Off by default | `EmailLinks`, `email::sign_in` |
| **Emailed code** | Six digits that prove an address once, for 10 minutes; a wrong code uses its state up | `email` flow, `wrong_code` |
| **Emailed proof** | The code of a second mail, with which a person without a passkey confirms one named action of one session, once. Weaker than a fresh login | `EmailProof`, `Confirmed<A>` |
| **Envelope** | An encrypted copy of an end-to-end encryption secret that one passkey (PRF) or the recovery key opens | `Envelope` |
| **Event** | An audit row for each change to an account | `Event` |
| **External identity** | A person at another provider, named by issuer and subject, never by an address. It is linked to one account | `ExternalIdentity`, `external_credential` |
| **Extra header field** | A header field of a mail that the application adds, such as `List-Unsubscribe` or `Message-ID`. The transport sets the address, subject, date and content fields itself | `Headers`, `Message::with_header` |
| **First-party** | Your own clients | `Level::FirstParty`, `FirstParty` |
| **Flow** | A function that decides one step and does no I/O | crates in `rust/flows/` |
| **Fresh login** | A passkey use within the last few minutes. Risky actions require it. A person without a passkey has none: an action that accepts it takes a proof without a passkey instead (`Confirmed<A>`, approval without a passkey) | `FreshLogin<SECS>`, `step_up_required` |
| **Consent ID** | Names one consent of a person to a connected app. The consent and the grant that it gives have the same one | `ConsentId`, `Granted`, `NewGrant` |
| **Granted scopes** | The scopes that a person allows a connected app: all that it asked for, or some of them, at least one. The token answer names them | `Choice::Allow`, `Granted` |
| **Happy Eyeballs** | A connection to a host with IPv6 and IPv4 addresses (RFC 8305): the attempts alternate the two families, a new attempt starts each 250 ms or when an attempt fails, and the first full answer wins. In the doctor, an attempt is a TCP connection and a TLS handshake. A slow or broken path of one family does not stop the check | `race` in `auth-chad-doctor` |
| **Harvest now, decrypt later** | Copying encrypted data today to open it once a quantum computer can break its key exchange | THREATS.md |
| **Hold** | A period after a recovery when old passkeys cannot be removed, so the owner can undo a theft | `hold_until` |
| **Hook** | A point where your application decides or adds its own writes | `Hooks` |
| **Hybrid key exchange** | The TLS key exchange X25519MLKEM768: X25519 and ML-KEM-768 together. A recorded session stays secret while one of the two is unbroken. The doctor and the SMTP sender offer it first, with X25519 as fallback. The doctor warns when the API does not choose it | rustls with `aws-lc-rs` and `prefer-post-quantum` |
| **Library** | An implementation of the spec that an application includes in its own code. On these pages it means any implementation; the Rust crates are the first | `auth-chad` crate |
| **Login CSRF** | An attack that signs a person in to the attacker's account, so that the person leaves data there | `unconfirmed` |
| **Login that waits** | A checked provider login that found no account and waits in its browser or native app for one sign-in by email link, which links it if the person agrees. Named by a hash of issuer and subject. Off by default, for each issuer | `ProviderSignIn::link_by_email`, `oidc::by_email` |

### M–R

| Term | Meaning | In the code |
|---|---|---|
| **Master key** | The server's 32-byte secret, outside the database. The ceremony, nonce and link keys are derived from it | `Keys::new` |
| **Membership** | Permission for a user to enter a tenant, with your own columns such as a role | `Membership`, `Member` |
| **ML-DSA** | The post-quantum signature algorithm of FIPS 204. authchad uses two parameter sets: ML-DSA-44 for device keys, and ML-DSA-65 in the composite verifier of the recovery key | `Algorithm::MlDsa44`, `RecoveryKey.mldsa` |
| **ML-DSA-44** | A post-quantum signature algorithm (FIPS 204), with a 1,312-byte public key and a 2,420-byte signature. authchad accepts it for device keys only; its JWK has `kty` `AKP` | `Algorithm::MlDsa44`, `SigningKey::mldsa44`, `Jwk::device_key` |
| **Outbox** | Work that runs after a commit, such as sending mail, at least once | `Outbox`, `work` |
| **Passkey** | A key on a person's device, checked with WebAuthn | `Passkey` row, `passkey` flow |
| **Imported hash** | An Argon2 hash of another system, stored without a pepper until the first sign-in rehashes it. A declared sample of each set of parameters keeps the work of a sign-in equal | `password::import`, `imported-argon2`, `with_password_imports` |
| **Imported person** | A person of the application's old login who gets a new account with one commit of server code: the identifier, the password hash, the TOTP secret and the logins at other providers. The application vouches for each part. A second run changes nothing | `import::person`, `CheckedPerson`, `Imported` |
| **Legacy check** | One check of an old Argon2 hash of the application's own login, with exactly one Argon2 for every request | `password::legacy::Legacy` |
| **Password** | An opt-in sign-in method behind the feature `password` and a setting, not recommended. At least 15 code points after NFKC, hashed with Argon2id and a pepper | `PasswordSignIn`, `auth_chad::password` |
| **Password proof** | A password typed again, with which a person without a passkey confirms one named action of one session, once, in the header `password-proof` | `PasswordProof`, `confirm/password` |
| **Second factor** | A second proof after the first one, of another kind: in authchad a TOTP code after a password. A session of a passkey needs none. A session passed one when a passkey opened it, when a password with a code opened it, or after a passkey use in it. The extractor `SecondFactor` accepts only those | `SecondFactor`, `Authenticated::second_factor`, `second_factor_required`, `password_totp` |
| **Second-step state** | After a right password of an account with TOTP, a sealed state for 5 minutes and 3 codes, bound to the client's key or to a page's cookie, that the code turns into a session | `totp::sign_in::Second`, `password::sign_in::CodeNeeded`, `totp_required` |
| **Pepper** | A secret key from the master key that every password hash takes as its Argon2 secret. It is never stored, so a database copy alone cracks no password. Each hash names its pepper, so an older master key still verifies | `Keys::password_pepper`, `with_previous_masters` |
| **Place** | The location of a tenant's or user's data when it is outside the users' database | `Place`, `Placement` |
| **Policy** | Extra requirements; the strictest value wins | `Policy` |
| **PRF output** | A secret that a passkey gives the client during a prompt (WebAuthn PRF extension). With `e2ee` only, it opens the passkey's envelope | `e2ee::prf_input` |
| **Private relay address** | An address of Apple that forwards mail to the person, and that the person can turn off | `ClaimedEmail::private_relay` |
| **Profile** | The fixed set of algorithms and limits of a release | `AC1` in the spec |
| **Provider proof** | A new login at a linked provider, with which a person without a passkey and without an address confirms one named action of one session, once | `ProviderProof`, `external-proof` |
| **Provider sign-in** | A login at Apple, Google or another OpenID provider that opens an account without a passkey. Off by default, for each issuer | `ProviderSignIn`, `oidc::sign_in` |
| **Realm** | One set of users, one passkey domain (RP ID), one login origin | `Config` |
| **Recent sign-in** | A session that an email link or a provider with `approve_access` opened at most 5 minutes ago. It approves a new API key and write scopes as a proof does, for an account without a passkey | `owner::signed_in`, `Approval::SignIn`, `SIGN_IN_APPROVES_SECS` |
| **Recovery key** | A long random key that the person stores, used to regain access. By default every signup makes one (`Policy::recovery_key_required`) | `RecoveryKey` |

### S–Z and symbols

| Term | Meaning | In the code |
|---|---|---|
| **Sealed data** | The application's own data, sealed with a key that the client derives from the identity secret for one purpose. Only the user's clients open it | `DataContext`, `seal_data`, `Identity.seal` |
| **Step (TOTP)** | A window of 30 seconds since the Unix epoch; each has its own code. The server accepts the step of now and one either side, and only after the last accepted step of the account, so a code works once | `totp::step`, `last_step` |
| **Session key** | The key pair that a client makes for one session and signs DPoP proofs with. The server stores its thumbprint | `jkt` |
| **Session method** | How a person opened a session, in the column `method`: with a passkey, an email link, another provider, a password, or a password and a TOTP code, or in exchange for a session of an old login. A session without a passkey has its own limits and is never fresh until a passkey is used in it | `Method`, `Authenticated::method` |
| **Session** | A lasting login: a cookie for page loads, or a key-bound token | `Session` |
| **Suite (device)** | The HPKE KEM of a device encryption key and its envelope: `xwing` or `x25519`. A reader opens both; a writer makes `xwing` | `DeviceSuite`, `enc_suite` |
| **Synced passkey** | A passkey that a password manager copies to the person's other devices. The backup eligible (BE) flag marks it | `backup_eligible`, `Policy::device_bound_passkeys` |
| **TOTP** | A time-based one-time code (RFC 6238): six digits that an authenticator app makes from a shared secret and the time. In authchad an opt-in second factor after a password, never a login alone | `Totp`, `auth_chad::totp`, `Config::with_totp` |
| **Tenant** | An organization or customer inside a realm. Each session belongs to one tenant. Without tenants, everything is in the root tenant | `Tenant`, `Tenant::ROOT` |
| **User verification** | The device checks the person (face, fingerprint, PIN) before it signs. authchad requires it | `require_user_verification` |
| **Verifier** | The public keys that the client derives from the recovery key: Ed25519 and ML-DSA-65. The server stores only these | `RecoveryKey.verifier`, `RecoveryKey.mldsa`, `recovery_signer` |
| **Write** | A row change with a condition | `Write` |
| **X-Wing** | A hybrid KEM of ML-KEM-768 (post-quantum) and X25519. An attacker must break both. HPKE KEM ID `0x647a` | `DeviceSuite::XWing` |
| **†** | A proposed value that needs a security review | spec |
