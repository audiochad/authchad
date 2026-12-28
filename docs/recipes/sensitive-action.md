# Sensitive actions

Some actions shouldn't succeed just because a browser tab was left unlocked. Deleting an account, adding a passkey, or transferring ownership should ask the user to prove their passkey again.

Use `FreshLogin<SECS>` in your Axum handler to require a passkey check within the last `SECS` seconds (up to 900 seconds; anything higher won't compile):

```rust
use auth_chad::axum::FreshLogin;

async fn delete_account(fresh: FreshLogin<300>) -> String {
    format!("{} proved it in the last 5 minutes", fresh.0.user())
}
```

If the user's passkey check is older than 5 minutes, Axum returns `401` with `{"error": "step_up_required"}`. Your frontend catches that, triggers `stepUp`, and retries:

```js
import { stepUp } from "/auth/auth-chad.js";

button.onclick = async () => {
  let res = await fetch("/account", { method: "DELETE" });
  if (res.status === 401 && (await res.json()).error === "step_up_required") {
    await stepUp("delete account");
    res = await fetch("/account", { method: "DELETE" });
  }
};
```

Pass `Fresh<300>` down into your internal Rust functions so no caller can accidentally skip the check:

```rust
use auth_chad::Fresh;

fn transfer(_proof: Fresh<300>, _to: &str) {}
```

## People without a passkey

With [email links](email-links.md) or [sign-in with another provider](provider-sign-in.md), some people have no passkey, and `FreshLogin` always refuses them. Name an action that
a second mail or a new login at the provider can confirm:

```rust
use auth_chad::axum::{Action, Confirmed};

struct CloseShop;

impl Action for CloseShop {
    const NAME: &'static str = "close_shop";
}

async fn close_shop(confirmed: Confirmed<CloseShop, 300>) -> String {
    format!("{} used a passkey in the last 5 minutes, the code of a mail, or a new login at a provider", confirmed.0.user())
}
```

```js
import { confirmByEmail, proofHeaders } from "/auth/auth-chad.js";

const { state } = await confirmByEmail("close_shop");
// the person types the code of the mail
await fetch("/shop/close", { method: "POST", headers: proofHeaders({ state, code }) });
```

Without the script: `POST /auth/confirm/email` with `{"action": "close_shop"}`, then the header
`email-proof: <state>:<code>`. The proof works once, for this action, in this session. An account with a
passkey gets `step_up_required` there: use `stepUp`.

A person who signs in with a provider and has no address uses `confirmWithProvider("apple", "close_shop")`. After the browser
comes back, send `proofHeaders({ external: true })`.

An action with details, such as a new API key or a consent with write scopes, names them in its action:
`actionFor("kind", [detail, ...])` in the browser and `proof::action_for` in Rust. The proof then confirms only these details.
The library does this for keys and consents if `approve_access` is on, see [api-keys](api-keys.md) and
[connected-apps](connected-apps.md#people-without-a-passkey), and for [machines](devices.md#people-without-a-passkey).

This is weaker than a passkey: whoever has the session and the mailbox, or the account at the provider, can do the action. Keep `FreshLogin` for what the
mailbox must not decide. Queue your own notice mail in the commit of the action, see [mail](mail.md).

The proof is checked before your handler runs. The person can add a first passkey between that check and your commit, and
the proof still counts. If the mailbox must not decide the action then, read the passkeys again in the handler, and
require the version of the user in your commit. The first passkey changes that version, so one of the two commits fails:

```rust
use auth_chad::core::row::Field as _;
use auth_chad::core::rows::User;
use auth_chad::{Code, Error, Store, UserId, Write, passkey};

async fn still_without_passkey(store: &impl Store, user: UserId) -> Result<Write, Error> {
    let owner = store.get::<User>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    if !passkey::list(store, user).await?.is_empty() {
        return Err(Code::StepUp.into());
    }
    Ok(owner.require()) // commit it with the writes of the action
}
```
