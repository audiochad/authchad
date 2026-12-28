# 015 Importing a person of an old login

> **Summary:** why one function makes the account of a person of an old login with every way in, and what bounds it.\
> **Key terms:** imported person, single-use mark, promise of the application.\
> **Related:** [010](010-carry-over.md) · [012](012-passwords.md) · [013](013-totp.md) · [spec 21](../../spec/21-carry-over.md#a-person) · [recipe](../recipes/carry-over.md#1-accounts) · [Threats](../../THREATS.md)

**Date:** 2026-12-26. **State:** in force. Amends [010](010-carry-over.md), which left the accounts to the application.

## Decided

- **One function makes the account with the identifier, the password hash, the TOTP secret and the linked providers**, in one
  commit. Server code only, behind the crate feature `import` and the setting of the carry-over.
- **It only makes accounts.** If an account has the address, the ID or an identity already, the whole person is refused.
- **Once for each old account, for ever.** A mark stays, also after the person changed or deleted the account.

## Why

The parts had functions of their own, but each needed an account that exists. With email identity only an invite made one, so
an application made an invite for each person, used it, and wrote the provider rows itself, without the checks of a flow.

## The choices, and what each costs

| Choice | Reason | Cost |
|---|---|---|
| An own crate | The signup must not bring in Argon2 and SHA-1 | One more crate and feature |
| A mark, and not a comparison with the account | A comparison would bring back what the person removed since | One row in `used` for each person. The application must keep the name of the old account |
| Refuse an account that exists, and do not merge | An old login that shares an address may belong to another person, who would get a way in | Those people sign in and add the rest |
| The provider's last login is at time 0 | No login there was checked now | A company login is needed once more |

## Rules out

- Importing into a tenant, and importing passkeys.
- Hashes that are not Argon2, as in [012](012-passwords.md).
