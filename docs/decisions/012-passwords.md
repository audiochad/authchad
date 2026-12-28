# 012 Passwords, as an opt-in

> **Summary:** why an application may let people sign in with an identifier and a password, behind a crate feature and a setting, and the limits that it then has. Passkeys stay the recommendation. It amends 001, 007 and 008.\
> **Key terms:** password, Argon2id, pepper, dummy hash, equal work, imported hash, legacy check, session method.\
> **Related:** [001](001-authentication-only.md) · [007](007-email-links.md) · [008](008-provider-sign-in.md) · [spec 22](../../spec/22-passwords.md) · [recipe](../recipes/passwords.md) · [Threats](../../THREATS.md)

**Date:** 2026-12-23. **State:** in force. It replaces three lines of [001](001-authentication-only.md): "Passwords" in
"Passwords, SMS codes, TOTP as login" under "Refused", and "Passwords" under "Not now". It also replaces the bullet
"Passwords stay refused" of [007](007-email-links.md) and of [008](008-provider-sign-in.md). SMS codes and TOTP stay
refused. [013](013-totp.md) later amended this for TOTP as a second factor after a password.

## Decided

- **Passwords are a crate feature, off by default.** The feature `password` of `auth-chad` brings in `argon2` and
  `unicode-normalization`. The bundle `axum` does not turn it on, so an application that does not ask for passwords
  compiles no password code.
- **The application turns password sign-in on in its configuration too.** While the setting is off, the routes answer
  `not_found`, a session with the method `password` is refused, and nothing is written. It is never on with end-to-end
  encryption or with a policy that needs device-bound passkeys.
- **One hash: Argon2id** with m=19456 KiB, t=2, p=1, a 16-byte salt and a 32-byte output, in a PHC string. A setting can
  only make it stronger. The `argon2` crate verifies and compares in constant time.
- **A pepper is required.** It is the Argon2 secret, derived from the master key with the label `password-pepper`. It is
  never stored. Each hash names the pepper that made it. An older master key still verifies, and the next good sign-in
  rehashes with the current one.
- **The rules of NIST SP 800-63B-4.** At least 15 code points after NFKC, at most 256. No rules of composition, no forced
  change. Spaces count. The application can refuse more, for example a breached password; the library ships no list.
- **Equal work for every identifier.** A sign-in reads, writes and hashes the same for an unknown identifier, an account
  without a password, a disabled account, an account with a passkey while "with passkey" is off, and a wrong password.
  Each verifies one dummy hash and answers `wrong_credentials`. The tries count before the hash: 30 an hour for a client
  address, 10 an hour for an identifier. A device that signed in before sends a device token, and its tries count for
  the pair of the token and the identifier instead (OWASP "device cookies"). The token is bound to the account and to
  the change time of its password. A password proof counts for its account (10 an hour), apart from the identifier.
- **Every count needs the client address.** Without one the routes answer `backend`: the server is set up wrong.
- **A signup checks and counts before the hash**, so a refused signup costs no hash.
- **Older costs get their own slot** when the server declares them, as imports do.
- **The flow stays pure.** It decides what to verify, the adapter hashes on a blocking thread with a bound of hashes at
  once, and the flow decides with the result.
- **The session has the limits of 007** and is never a fresh login.
- **A new password entry can confirm one named action** for a person without a passkey. It has its own proof type.
- **The first passkey replaces the password**, unless "with passkey" is on for every method without a passkey.
- **The last way in cannot be removed** (`last_sign_in`). A change of the password ends the other password sessions.
- **Hashes of another system can move in**, as Argon2 PHC strings without a pepper. While the table has them, every
  sign-in also runs one dummy of each declared set of parameters. Other schemes are not supported: those people reset
  with an emailed proof.
- **The check of an old password** of the application's own login (`legacy`) runs exactly one Argon2 for every request,
  with the same limits.

## Why

Some applications must keep passwords: their people have them, a device has no passkey support, or a buyer asks for them.
Without them in the library, such an application writes its own password table next to it. That code often answers
faster for an unknown address, stores hashes without a pepper, and has no limit of tries. A strict, opt-in path is safer
than none. It stays weaker than a passkey: a password can be phished, guessed and reused. The application that turns it
on accepts that for its people.

## The choices and what each costs

| Choice | Reason | Cost |
|---|---|---|
| A crate feature and a setting | No dependency and no route for applications that do not want passwords, and no surprise for one that compiles the feature but forgets the setting | Two switches |
| Argon2id with the profile of OWASP | Memory-hard, and RFC 9106. The minimum of OWASP is the profile, so nothing weaker exists | About 19 MiB and tens of milliseconds for each verify |
| A pepper from the master key | A stolen database alone cracks nothing | A lost master key loses every password: those people reset. A new master key needs the old one as a previous key until each person signed in once |
| One dummy hash with the same profile and pepper | An unknown identifier takes the time of a known one | One Argon2id at start |
| One code, `wrong_credentials` | A different answer shows which identifiers exist | The page cannot say "no such account" |
| Counts before the hash, for the address and the identifier | The count is the same for every identifier, and an attacker does not get the hash for free | A person who mistyped ten times waits up to an hour |
| A count of the identifier that frees itself after the hour, with device tokens (OWASP "device cookies") | A lockout until somebody acts lets anyone lock out anyone. The count alone is a lockout that renews each hour: device tokens keep it from the devices that signed in before | Anyone who knows an identifier can block password sign-ins **from new devices** for it, an hour at a time, renewed each hour. Devices that signed in before are not blocked; passkeys and email links are not affected. Slow guessing stays possible: 10 an hour, 87,600 a year for one identifier, and 10 an hour more for each stolen device token |
| A password proof counts for its account, not for the identifier | Only a session of the account fills that count, so nobody outside blocks the owner's proofs. It replaces the earlier rule of one count with sign-in | A thief of a session gets 10 guesses an hour through proofs |
| No client address is a setup error | A count of no address would put every client in one count | A server behind a proxy needs the proxy settings, and one without `ConnectInfo` gets `backend` |
| A bound of hashes at once, and a wait of 5 seconds | Hashing is the cheapest way to make the server busy | Under load, sign-ins answer `rate_limited` |
| A signup answers `taken` for an identifier that exists | The same as a signup with a passkey | Without email identity, the signup shows that an identifier exists. With email identity, only an invite for the address signs up |
| Imports run one dummy of each set of parameters on every sign-in | The work of a sign-in does not show which accounts were imported | Each sign-in is slower while imports remain. A dummy whose parameters differ from a row shows that row, so declare one sample for each set |
| Older costs run one dummy of each declared set on every sign-in | After a raise of the costs, the work does not show which accounts did not sign in since | Each sign-in is slower until the count of older costs is 0. An undeclared set shows its rows by their time |
| Only Argon2 imports | One audited crate, and no other scheme of hashes to keep | Other people reset with an emailed proof |
| No composition rules and no expiry | NIST SP 800-63B-4: they make passwords weaker in practice | None known |

## Rules out

- Passwords on by default, or in the bundle `axum`.
- A hash without a pepper, other than an import until its first sign-in.
- A setting that makes the hash weaker than the profile, or a shorter minimum length than 15.
- A password session that counts as a fresh login, or that a policy of passkey use accepts.
- SMS codes and TOTP as login. [013](013-totp.md) later decided TOTP as an opt-in second factor after a password;
  as a login alone it stays refused.
