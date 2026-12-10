# 009 The device flow for connected apps, as an opt-in

> **Summary:** why an application may let the apps of others connect with a code and without a key, how this stays apart from the device flow of its own devices, and what it cannot protect.\
> **Key terms:** RFC 8628, connected app, registered client, user code, code phishing, grant.\
> **Related:** [001](001-authentication-only.md) · [spec 08](../../spec/08-provider.md#apps-without-a-browser) · [spec 07](../../spec/07-devices.md) · [recipe](../recipes/connected-apps.md#apps-without-a-browser) · [Threats](../../THREATS.md#device-flow-of-connected-apps)

**Date:** 2026-12-10. **State:** in force.

## Decided

- **An application can turn on RFC 8628 for connected apps.** While it is off, a request without a key is refused as
  before, the new routes answer `not_found`, and the metadata does not name the flow.
- **The result is the grant of the authorization code flow:** scopes, one audience, a refresh token of one use, reuse
  detection, the list of apps. One function makes the grant for both, and one function checks the proof of the person.
- **The flow of the application's own devices does not change.** It needs a key and gives a first-party token. The two flows
  have other rows, another MAC label, other routes and another page.
- **Only a registered public client can start it.** A first-party client and a client with a metadata document cannot.

## Why

Agents on computers without a browser connect to protocols such as MCP as public clients, with a standard device flow. The
flow of the own devices is wrong for them: it would give the program of somebody else a token that acts as the person.
Without this option, people copy API keys, which is worse: a key has no refresh, and reuse is not seen.

## The choices, and what each costs

| Choice | Reason | Cost |
|---|---|---|
| No client with a metadata document | Its identity is a host name, and the redirect address proves it in the authorization code flow. This flow has no redirect, so an attacker could show the host name of a known app on the real page | Such a client registers for this flow |
| The page gets no redirect address | Anybody can register the address of somebody else. Here it would look like a proof | The page has only a name that the app chose |
| A proof of a key decides which flow a request starts | The own devices always send one, and may also send a `client_id` | An app cannot offer its key at the start. It can do so when it polls |
| A page of its own | The page of the own devices asks to compare a fingerprint, and gives first-party access. One page for both could show the wrong question | The application writes a second page |
| Two rows in `codes`, and no new table | No change of the schema. The poll and the choice change different rows, so they never conflict. Everything that ends the codes of a person also ends a consent that waits | The request is JSON in a column |
| A second use of the device code ends the grant | The rule of authorization codes. An app that lost the answer never has two grants, and a thief of the code is seen | After a lost answer the person consents again |
| A conflict at the poll answers `authorization_pending` | `invalid_grant` would make the app stop, although the person consented | One more poll |
| Without `resource`, the only audience counts | Many clients of RFC 8628 do not send it. With one audience there is nothing to confuse | With several audiences it is required |
| `verification_uri_complete` is in the answer | Agents send a link in a message. Without it, a phisher sends the code too | The person types nothing, so the page must ask to compare the code |
| The metadata names the endpoint only for connected apps | A stranger reads the metadata, and cannot use the flow of the own devices | A device of the application uses the fixed path |

## Refused

| Refused | Reason |
|---|---|
| The table `device_requests` for both flows | Its key columns are required. Empty keys there, and a flag that tells the flows apart, make a mistake give a first-party token |
| The same tokens again for a lost answer | The server stores only hashes, so it would make new tokens for whoever has the code |
| A new grant for a lost answer | The first one would stay in the list, with tokens that nobody or somebody else has |
| A code that the person types back into the app | It stops code phishing, but no standard client can do it |

## Rules out

- A first-party token, or the token of a machine, for a connected app.
- A consent without a click of the person, also if the app was connected before.
- A setting that lets a first-party client, or a client with a metadata document, use this flow without a proof of its
  identity.
