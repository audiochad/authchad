export const site = process.env.DOCS_SITE || 'http://localhost:4321';
export const base = process.env.DOCS_BASE || '/';

// Path, title and reader's goal. Every section leads with an overview page.
// Specifications and decisions carry their own indexes.
export const groups = {
  'Start here': [
    ['', 'What is authchad?', 'Understand what authchad is, why it exists, and how to use it.'],
    ['principles', 'Core principles', 'The design rules behind owning your own authentication.'],
    ['quickstart', 'Try the example', 'Run a local passkey app in two minutes.'],
  ],
  'Primitives': [
    ['primitives', 'Overview', 'See the building blocks and how they fit together.'],
    ['passkeys', 'Passkeys', 'How a device proves who you are without sending a secret.'],
    ['sessions', 'Sessions', 'How your app recognizes a signed-in user across requests.'],
    ['recovery', 'Recovery', 'How people get back in when they lose a device.'],
    ['delegation', 'Delegation and OAuth', 'Let another app act on a user’s behalf with limited scopes.'],
    ['organizations', 'Organizations and tenants', 'Separate one account from its roles across workspaces.'],
    ['cryptography', 'Keys and cryptography', 'What signatures, encryption and hashes each protect.'],
    ['glossary', 'Glossary', 'Look up a term and its name in Rust.'],
  ],
  'Build an app': [
    ['recipes', 'Overview', 'Pick a recipe and see which crate features you need.'],
    ['recipes/start', 'Axum and SQLite', 'Set up the database, routes and migrations.'],
    ['loco', 'Loco and SeaORM', 'Add authchad to a Loco application.'],
    ['js-client', 'Browser client', 'Call your auth API from TypeScript with cookies or DPoP.'],
    ['recipes/client', 'Rust client', 'Talk to your auth API from a CLI or WebAssembly.'],
    ['recipes/protect-a-route', 'Protect a route', 'Require a signed-in user in an Axum handler.'],
    ['recipes/sensitive-action', 'Sensitive actions', 'Ask for a fresh passkey check before risky changes.'],
    ['recipes/own-tables', 'Save your own rows', 'Commit auth changes and app rows in one transaction.'],
    ['recipes/testing', 'Test a login', 'Test flows with an in-memory store and a fake clock.'],
  ],
  'Account flows': [
    ['accounts', 'Overview', 'How signup, email, social login, recovery and migration fit together.'],
    ['recipes/invites', 'Invitations', 'Control who can sign up and bootstrap admins.'],
    ['recipes/email-identity', 'Verify an email address', 'Use email addresses as identifiers and verify them with codes.'],
    ['recipes/email-links', 'Email sign-in', 'Let people sign in from their inbox when you opt in.'],
    ['recipes/external-login', 'External identity check', 'Verify a company or provider claim alongside a passkey.'],
    ['recipes/provider-sign-in', 'Apple and Google sign-in', 'Let a linked provider sign someone in when you opt in.'],
    ['recipes/passwords', 'Passwords', 'Let people sign in with a password when you must, and move old hashes in.'],
    ['recipes/totp', 'TOTP after a password', 'Ask for a code of an authenticator app after the password, and move old secrets in.'],
    ['recipes/recovery', 'Configure recovery', 'Choose which recovery methods your app accepts.'],
    ['recipes/delete-account', 'Export or delete an account', 'Bundle your own app data into export and deletion.'],
    ['recipes/carry-over', 'Migrate existing logins', 'Move users off an old auth system without kicking them out.'],
    ['recipes/view-as', 'Support access', 'Let support view an account with a clear audit trail.'],
  ],
  'Connect and operate': [
    ['operations', 'Overview', 'Devices, connected apps, encryption, multi-tenancy and scaling.'],
    ['recipes/devices', 'Devices and CLIs', 'Approve a user device or register a machine key.'],
    ['recipes/connected-apps', 'OAuth and MCP', 'Give outside apps scoped access with user consent.'],
    ['recipes/api-keys', 'API keys', 'Support clients that can only send a static header.'],
    ['recipes/e2ee', 'End-to-end encryption', 'Store user data without being able to read it.'],
    ['recipes/mail', 'Send account email', 'Deliver queued account mail over SMTP.'],
    ['recipes/tenants', 'Organizations', 'Keep memberships and sessions scoped to a tenant.'],
    ['scaling', 'Scaling', 'Grow from one SQLite process to many servers and databases.'],
    ['recipes/load-balancer', 'Load balancing', 'Configure trusted proxies and shared state.'],
    ['recipes/directory', 'Database directory', 'Route each tenant or user to its own database.'],
  ],
  'Architecture': [
    ['architecture', 'Overview', 'How the Rust reference implementation is structured under the hood.'],
    ['concepts', 'Flows and decisions', 'Pure flows, conditional writes and transaction boundaries.'],
    ['flows', 'Request flows', 'Trace signup, login, devices, recovery and background work.'],
    ['keys', 'Keys and secrets', 'Every key, who holds it, and what happens if it leaks.'],
    ['data', 'Tables and writes', 'Follow rows through conditional writes and schema upgrades.'],
    ['interfaces', 'Rust interfaces', 'Traits, hooks and extractors for your handlers.'],
    ['map', 'Repository map', 'Find the crate and tests for any part of the codebase.'],
    ['threats', 'Threat model', 'What attackers can do and what authchad assumes.'],
  ],
};
