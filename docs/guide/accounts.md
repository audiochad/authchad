# Account flows

Once basic passkey login works, real apps quickly need rules around who can sign up, how users prove their email, how they get back in after losing a phone, and how they leave.

Every flow in this section is optional or configurable. You turn on only the ones your app actually needs.

## Choose what your app needs

| Goal | Recipe | Notes |
|---|---|---|
| Gate signup to invited users or bootstrap an admin | [Invitations](../recipes/invites.md) | Recommended starting point for private or B2B apps |
| Use email addresses as identifiers | [Verify an email address](../recipes/email-identity.md) | Verifies addresses with a 6-digit code |
| Let people sign in via email link (no passkey) | [Email sign-in](../recipes/email-links.md) | Off by default; trusts the user's mailbox |
| Check a corporate or external provider alongside a passkey | [External identity check](../recipes/external-login.md) | Keeps the passkey as the login proof |
| Let people sign in with Apple or Google (no passkey) | [Apple and Google sign-in](../recipes/provider-sign-in.md) | Off by default; trusts the identity provider |
| Let people sign in with a password (no passkey) | [Passwords](../recipes/passwords.md) | Off by default, a crate feature and a setting; not recommended |
| Set up recovery keys, owner approval or email recovery | [Configure recovery](../recipes/recovery.md) | Recovery keys are on by default |
| Let users export or delete their account | [Export or delete an account](../recipes/delete-account.md) | Deletes your app rows in the same commit |
| Move users off an older auth system | [Migrate existing logins](../recipes/carry-over.md) | Moves people in with their passwords and linked providers, and keeps existing sessions and connected apps working |
| Let support staff inspect a user's view | [Support access](../recipes/view-as.md) | Records who acted in the audit log |

:::warning[Know who you're trusting before turning on opt-in sign-in]
Passkeys are the default because nobody else sits in the middle of a login. Turning on [email sign-in](../recipes/email-links.md) or [Apple and Google sign-in](../recipes/provider-sign-in.md) is convenient, and authchad supports both, but it means whoever controls that mailbox or provider account can open a session. [Passwords](../recipes/passwords.md) are weaker still: they can be phished, guessed and reused, so authchad offers them only as an opt-in feature and does not recommend them. Sessions started without a passkey can't run sensitive actions without an extra check.
:::

## How these flows stay safe

Every recipe here follows the same decide-then-commit rule: the flow checks its preconditions, writes the account change and audit event together, and rolls everything back if another request beat it to the row. If you need your own database tables updated at the same time (like creating a profile on signup or deleting notes on account deletion), pair these recipes with [Save your own rows](../recipes/own-tables.md).
