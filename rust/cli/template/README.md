# @@NAME@@

An axum application with passkey accounts from [authchad](https://github.com/audiochad/auth-chad) @@TAG@@, on
@@DATABASE@@. `auth-chad new` wrote it.

## Run it

1. Make a master key: 32 random bytes, base64url without padding. Keep it out of the repository.

   ```sh
   export AUTH_CHAD_MASTER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
   ```
@@DATABASE_STEP@@
2. Create the tables. This is a deploy step: the server never creates them.

   ```sh
   cargo run -- migrate
   ```

3. Start the server and open <http://localhost:3000>.

   ```sh
   cargo run
   ```

## Before production

- Set `SITE`, `RP_ID` and `NAMESPACE` in `src/main.rs`. Choose `RP_ID` and `NAMESPACE` once: a new `RP_ID` ends every
  passkey, and a new `NAMESPACE` ends stored end-to-end keys.
- Read the master key from a secret store. Keep the same key across restarts and deploys: links in mails (recovery,
  invites) stop working with a new key.
- Run `migrate` in the deploy, before the new version starts.
- Serve the site over HTTPS, then check it: `auth-chad doctor https://app.example.com`.

## Next steps

`auth-chad docs` lists the recipes: protect a route, invites, recovery, devices, your own tables in the same
transaction, and more. `auth-chad docs start` is the first one.
