# Threat model

Start with the attacker’s access. A copy of the database exposes different information from an unlocked browser. The tables below describe the protections each case needs and the risks your application still owns.

## Assets

Accounts, sessions, credentials, the link between a person and an account, tenant boundaries, and (with the `e2ee` part)
the users' identity keys.

## Attackers

| Attacker | Can do | Must not be able to | Defence |
|---|---|---|---|
| Phisher with a look-alike page | Show any page, relay messages live | Log in as the user | Passkeys are bound to the RP ID and origin. With [passwords](#passwords) turned on, a typed password is not |
| Thief of a database copy | Read every row | Log in, or call an API | Public keys and hashes only; no reusable secret at rest. With [passwords](#passwords), Argon2id hashes with a pepper that the database does not have |
| Thief of a log | Read metadata | Log in | The library writes no logs; tokens are never in URLs, except single-use links |
| Thief of a first-party token | Replay it | Use it, or renew the session with it when it is expired | DPoP with server nonces |
| Thief of a session cookie | Use it until it ends | Change credentials, stay forever | Short life (longer with [long passkey sessions](#long-passkey-sessions)), hashed, fresh proof for sensitive actions |
| Thief of a connected-app token | Use its scopes at one audience until it ends | Change the account, use another API, renew after reuse | Audience, scope, one-use refresh tokens |
| Thief of an API key | Use its scopes until it ends or the owner ends it | Change the account, reach a first-party route | Off by default, own level, hashed, at most 90 days, last use and address shown, a limit of calls in a minute. A rotation without an overlap ends the leaked secret at once |
| Thief of an API key of a tenant | Use its scopes in that tenant until it ends or a manager revokes it | Act as a person, reach a first-party route or another tenant | As above, with at most 366 days. The key has no user |
| Thief of an API key of an owner, an account that only the application knows | Use its scopes for that account until it ends, a person revokes it, or the application closes the account | Act as a person, reach another account or a first-party route, use a test key as a live one | As above. The label of the prefix must be the one in the row. **Not stopped** by a close of the account that does not commit `owner::end_all`: the library does not know the account |
| Thief of a secret that a rotation replaced | Use it until the overlap ends, at most 30 days | Get the new secret, or work past the overlap | The key keeps its ID, and no key rotates itself. A later rotation never makes the overlap of an older secret longer. A replaced secret rotates no other key, so there is no way back through a second key |
| Thief of an API key that may rotate others | Get a new secret of every other key of the same owner, and so use all their scopes | Rotate a key of another owner or label, renew, make or end a key, continue with this key after its end | **Not stopped** for the other keys of that owner. Off by default; the scope is shown at the approval; each rotation is an event and calls `commit_key_change`. End that key, then rotate the others without an overlap |
| Thief of a session with a passkey used in the last 15 minutes, or with a proof | Rotate a key and read its new secret, or renew it | The same later, or for a key that the application would not let the person make | The approval of a new key, and the same hook. A rotation shows in the list (`created`, `older`) and in the events |
| Person who left a tenant, with a copy of one of its API keys | Use the key as before | Make a new key, or see the list | **Not stopped** by the end of the membership: the key belongs to the tenant. The list shows who made each key and its last use, so that a manager can revoke it |
| Malicious connected app | Ask for consent | Get more than the consent, pose as another app | Verified client identity, exact redirect URIs, consent page. With the [device flow of connected apps](#device-flow-of-connected-apps), it can choose any name |
| Owner of a mailbox | Receive links | Log in silently, remove the owner's passkeys | Delay, notices, cancel, frozen credential removal. With [sign-in by email link](#sign-in-by-email-link), the mailbox opens accounts without a passkey |
| Malicious identity provider | Claim any identity | Log in without the passkey | A claim is no login. With [sign-in with another provider](#sign-in-with-another-provider), that provider opens the accounts without a passkey that are linked to it |
| Tenant administrator | Set rules, remove members | Log in as a member, weaken a rule, see another tenant | Policies tighten only; tenant in every key |
| Network attacker | Read and change traffic | Anything | TLS; `iss` checks (RFC 9207); exact origins |
| Cross-site page | Send requests with cookies | Change state | Origin and `Sec-Fetch-Site` checks, `SameSite` |
| Bot | Send many requests | Lock out users, enumerate accounts at scale | Rate limits; discoverable login needs no identifier. The application can ask for a [CAPTCHA](docs/recipes/captcha.md) before a signup and a mail |
| Collector for a future quantum computer ("harvest now, decrypt later") | Copy device envelopes today, from the database, a backup or token answers, and keep them | Open them later with a quantum computer | New device envelopes use the hybrid KEM X-Wing (ML-KEM-768 and X25519): both must break. An `x25519` envelope from before stays at risk until the device is approved again; the policy's end dates refuse new `x25519` requests and stop returning `x25519` envelopes. Signatures are not at risk this way: a recorded signature cannot be forged later |
| Holder of a quantum computer, with a database copy | Compute an Ed25519 private key from a stored public key | Recover an account with a stored recovery key verifier | The composite verifier (ML-DSA-65 and Ed25519): both signatures must verify. A verifier of Ed25519 only stays open to this until the person types the key once, or the end date of `Config::ed25519_verifier_until` |

## What the design does not protect against

- **Code on the application's own origin.** A script there can act as the user, and can read keys that the page can
  read. The defence is a strict CSP and no third-party code.
- **A compromised user device**, while it is unlocked.
- **A malicious server operator.** The operator can log in anyone, except that the `e2ee` part keeps content keys from
  the operator. A malicious page can still steal those keys when the user unlocks them.
- **A compromised passkey provider.** A synced passkey is as strong as the account that syncs it. A policy can require
  passkeys that do not sync.
- **A user who approves a device that is not theirs.** RFC 8628 can be phished. Who can approve is in
  [Approval of a device](#approval-of-a-device). The approval page shows the device key's
  fingerprint and where the request came from, and the user must compare it. The
  [device flow of connected apps](#device-flow-of-connected-apps) has no fingerprint.
- **Denial of service** beyond rate limits.
- **A quantum computer against a stored `x25519` envelope**, until the device moves to `xwing`, and against the
  classical signature keys (passkeys, device keys, the recovery key verifier) once such a computer exists. See
  [decision 006](docs/decisions/006-hybrid-device-envelope.md).

## Sign-in by email link

Off by default ([spec 19](spec/19-email-links.md), [decision 007](docs/decisions/007-email-links.md)). The application
that turns it on accepts that the mailbox is the credential of an account without a passkey.

| Case | Result |
|---|---|
| A mail scanner opens the link | Nothing: a button posts the token, and another browser also needs the typed address. With `confirm_by_press`, the page may read the masked address when it opens: the peek uses nothing |
| An attacker mails a victim a link of the attacker's account | Refused: the victim's browser has no state for it, and the typed address is another one. **Not stopped with `confirm_by_press`** if the victim presses the button: the victim is signed in to the attacker's account (login CSRF), and data that the victim adds there goes to the attacker. The page shows the attacker's masked address and says to continue only after a request of one's own. A login at another provider that waits is never linked by such a press. The setting is off by default, because the typed address stops this case fully; an application turns it on when one press in any browser matters more to its people |
| Somebody uses the peek of `confirm_by_press` to find accounts or addresses | Nothing: it needs the token of a mail, it answers only the masked address of that mail, and an unknown, used or expired token gets one answer. It writes nothing and has the limit of the sign-in |
| A page of another site posts a token | Refused: the cookie needs an allowed `Origin` |
| Somebody asks for links to find accounts | The same answer, reads and writes for every address; the rest runs after the answer. That work counts every address as one that got a code, so the limits of the other routes show nothing. Every address also takes a place in the counts of an hour for new accounts, so the last place shows nothing |
| Somebody uses up the hour for new accounts | 17 client addresses can ask for 500 links. New people then get no mail until the hour is over. People with an account still get theirs. `per_hour` is a setting |
| Somebody sends unwanted mails through the server | One client address can mail up to 30 addresses in an hour. The count of an hour stops mails to addresses without an account. Mails to accounts have only the limits for one client and one address |
| Somebody fills a mailbox, or blocks an address | 2 mails a minute and 30 a day for one address, also for requests at the same moment. Three clients can reach this and stop new sign-ins to it until the window ends. Sessions and passkeys still work |
| Somebody asks with another spelling of the address, to send the mail elsewhere | The mail goes to the address that the account has |
| Guessing the code | 40 bits, one try for each mail, 5 wrong codes a day for one client and address |
| Two uses of one token at once | One commit succeeds |
| A thief of a database copy | Only hashes of tokens. A mail that waits in the outbox is readable for some seconds, at most some minutes |
| A thief of the link, for example from a forwarded mail | Signs in within 10 minutes if the link was not used. The thief knows the address |
| A phisher who asks for a mail and for the code on a look-alike page | **Not stopped.** The person gives the code away. The link has no such path; a passkey stops it |
| A thief of the mailbox | **Not stopped** for an account without a passkey. While `with_passkey` is off, the first passkey of the owner ends what the thief opened: sessions, connected apps with their refresh tokens, and codes, links and recoveries that wait. After it, the mailbox opens no session. Where recovery by email is on, the thief can start a **new** recovery, with the full wait of 24 hours and the notices, which the owner can cancel |
| `with_passkey` is turned off later | The sessions by email link of accounts with a passkey end at their next renewal, in 5 to 15 minutes. Connected apps stay until the application ends them |
| The option is turned off | Its sessions are refused at once. **Connected apps stay**, and their refresh has no end. The application ends them ([recipe](docs/recipes/email-links.md#turning-it-off)) |
| An older server runs after a rollback | It refuses the schema version, so it does not accept sessions by email link as passkey sessions |
| Somebody makes an account for another person's address first | An account by email link needs the mail. An invite that names an address must go to that address alone, above all with `with_passkey` |
| One address gets two accounts, because an invite has it with capital letters | The account of an invite has the lookup key, and a signup is refused if an account has the address as written. Identifiers from before email identity need the [check](docs/recipes/email-identity.md#identifiers-from-before) |
| A thief of the session | 30 days without use and one year in all; no fresh login. The owner sees the session and can end it. A sensitive action also needs the code of a second mail. The limits of these mails count for the session, so the thief cannot stop the owner in another session with fewer than three sessions |
| A thief of the session asks for a code and waits for the owner to type it | The code works only with the state that the thief has, and the mail names the action. **Not stopped** if the owner gives the code away |
| A proof for one action is used for another, in another session, or twice | Refused: the MAC covers the session and the action, and the first use commits a mark |
| A thief of the mailbox and the session adds a passkey | **Not stopped** for an account without a passkey. The notice goes to the same mailbox. With a passkey, the mailbox alone adds none |
| `approve_access` is on: a thief of the mailbox and the session makes, rotates or renews an API key, or gives an app write scopes | **Not stopped** for an account without a passkey, as for every action that a mail confirms. The proof names the key or the request and the scopes, so it approves nothing else, and the mail shows them, with the name that the app registered as untrusted text. The key and the app are in the lists of the account, and the application can log them with `commit_api_key` and `commit_consent` |
| `approve_access` is on: a thief of a session in the first 5 minutes after its sign-in makes, rotates or renews an API key, or gives an app write scopes, without a code | **Not stopped**, for an account without a passkey. The thief of a session that new usually took it from the browser that signed in, where the next mail code would go to the same person. After 5 minutes, or for a session of another method, a proof is needed again. The key and the app are in the lists of the account |
| A sign-in by mail, a consent or a deletion by mail at the moment of the first passkey | One of the two commits fails, so nothing escapes the end of the others. An action of the application with `Confirmed` needs its own check for this |

## Sign-in with another provider

Off by default, for each provider ([spec 20](spec/20-provider-sign-in.md),
[decision 008](docs/decisions/008-provider-sign-in.md)). The application that turns it on accepts that the provider is the
credential of an account without a passkey.

| Case | Result |
|---|---|
| The provider, or a thief of the account there | **Not stopped** for an account without a passkey. The first passkey of the owner ends what they opened, while "with passkey" is off, and unlinks the identities that they added. The identity that opened the owner's session or proved the action stays linked: **if a thief has that one**, it opens the account again when the application turns "with passkey" on everywhere |
| The next person in a shared browser links a login that still waits there | Every new session in the browser (a passkey, a provider, an email link, a signup, a recovery) and the end of a session clear it, and a link that started in a session works in that session only. "Link by email" keeps it only after `step_up_required`, in the session of the person who proved the mailbox. **Not stopped** if the first person closes the page during a sign-in and nobody signs in or logs out: the login waits for five minutes, or up to 30 minutes for an email link, and links only with the mail that was asked for with it. The application shows the provider's account before the link |
| A person loses the account at the provider | **Not solved** by the library if it is the only way in: the account has no identifier, so recovery by email does not find it. Ask these people to add a passkey or a second provider |
| An attacker makes an account with the address of a victim first | The address finds no account, so the victim gets an own one. An attacker cannot link the victim's identity without the victim's login |
| An address moves to another person (a company, a closed mailbox) | The new owner has another subject, and gets no account. The application must not connect rows by an address that this provider is not authoritative for |
| A provider claims an address that it does not control | `verified_email` is empty. `claimed_email` has it: **not stopped** if the application trusts that |
| Login CSRF: a page sends the victim's browser an answer of the attacker's login | Refused: the `state` is not the one in the cookie of this browser, and the session needs a request of the application's page |
| Mix-up: the answer of one provider goes to another one | Refused: the ceremony has the issuer, each provider has its own redirect URI, and `iss` is checked where it is sent |
| A page of another site posts to the callback of a form post | Refused without the `state`. The route reads no session and opens none. Such a page, or a link to the callback of any provider (`GET`), can make the browser lose a login that waits: the person starts again |
| A thief of the authorization code | Google checks PKCE. Apple's documents do not name PKCE; there the code gives an ID token with the nonce of another login, which is refused |
| A thief of an ID token | Refused: the nonce belongs to one ceremony, in one browser or with one key, and works once |
| A page with a key signs in by a redirect: the ID token is in the address | The client takes it out of the address and the history first. A copy is of no use here: the nonce works once, and only with the key of that page, which cannot be copied. **Not stopped:** a script on the page, or an extension, reads the address, and the person's address and name in the token |
| Login CSRF against such a page: a link has the ID token of an attacker's login | Refused: the `state` is not the one that the client keeps, and the server's nonce belongs to the key of the victim's page |
| A token for another application, or of a native client in the web flow | Refused: the audiences are exact and apart |
| Somebody sends tokens with unknown key IDs | One fetch in a minute for each provider, shared by the requests of that moment. A new key of the provider can wait for a minute. The fetch goes on when the client closes the connection, so nobody can use up the minute |
| A native app sends the authorization code of another person with a deletion | The token is dropped, unless the ID token of the exchange is signed, for the same person and for the same client |
| The provider does not answer | No new logins for that provider after the keys are 24 hours old. Its sessions go on |
| The name of Apple's form has HTML or hidden characters | Control and direction characters and those that show nothing go, and it is cut. **The application escapes it**, as any text |
| Somebody tests if an address has an account | No answer depends on an address. `passkey_required`, `signup_closed` and `taken` go only to the owner of the identity |
| A thief of the session | The limits of a session without a passkey; no fresh login. A sensitive action needs a new login at a linked identity |
| An attacker leaves a login at the provider of their own in a shared browser, so that the next person's sign-in by email link links it and gives the attacker that account ("link by email") | Refused: the request for the mail, the login in the browser and the consent in the sign-in must name the same login. The usual form names none, and a request without it takes the login back. A logout takes it back too. **Not stopped** if the attacker also asks for the mail with that login, and the victim opens it in the same browser within its minutes and agrees to link the account that the page shows. The application shows the provider and the address first |
| A provider session of an attacker is still open in a shared browser: the victim presses "Sign in with Google", the provider gives the attacker's account without a question, and the victim agrees to link it ("link by email") | The sign-in asks the provider for its account chooser (`confirm_prompt`, `prompt=select_account` at Google). Both questions show the provider and its verified address, and `linkWarning` tells the page to warn when it is not the address of the mail, or hidden. **Not stopped** if the victim picks or confirms the attacker's account and agrees despite the warning, and at Apple, which documents no account chooser: with a relay address the victim cannot see whose account it is. The owner gets the notice `identity_changed`; with "with passkey" off, the owner's first passkey unlinks it |
| A phisher who gets the code of a sign-in mail ("link by email") | **Not stopped**, as for the code alone, and the phisher can link a login of their own in the same step: a way in that lasts after the owner ends the session. The owner gets the notice `identity_changed`. With "with passkey" off, the owner's first passkey unlinks it |
| A link by email that is opened in another browser or device | Signs in there, and links nothing. The login waits in the first client until it ends, at most 30 minutes |
| A thief at the open browser of the person | **Not stopped** where the browser is still logged in at the provider: the new login is then one click. Apple and Google have no way to prove that the person typed something. An address with email links, or a passkey, stops this |
| A proof for one action is used for another, in another session, or twice | Refused, as the emailed proof |
| A person removes the only way in | `last_sign_in`. Two unlinks at the same moment: one commit fails |
| An identity is unlinked, or the provider says that the consent is gone | Its sessions end, and no others. **Connected apps stay**, because a grant does not record the method. The person ends them in the list of apps |
| A forged or repeated notification | The signature, the issuer and the audience are checked, and each works once |
| A notification does not arrive | **Not solved.** The sessions stay until their limits. The library does not ask the provider about each session |
| The setting is turned off | Its sessions are refused at once, and its proofs too. Connected apps stay |
| "With passkey" is on for one method and off for another | It counts as off for every provider, so the weaker method cannot go around its own switch |
| A thief of a database copy | No token of a provider, except one that waits for its revocation, encrypted under a key that is not in the database. The rows have the subject, and an address only if the provider is authoritative for it |
| The revocation endpoint does not answer | Mails do not wait for it, and the tokens of other providers wait some seconds. Five tries, then the entry is deleted. **The permission then stays** until the person removes it at the provider |
| A deletion without a new login at the provider | It works, and revokes nothing there. The application tells the person where to remove the permission |

## Approval of a device

**Who can approve now** ([spec 07](spec/07-devices.md#approval)):

| | A person with a passkey | A person without one |
|---|---|---|
| A user device, and an approval again | With a passkey use in the last 15 minutes | Nobody |
| A machine, by default | With a passkey use in the last 15 minutes | Nobody |
| A machine, with `with_machine_proofs()` | With a passkey use in the last 15 minutes | With a proof or a sign-in in the last 5 minutes, by a method with `approve_access` |

The application still decides in `may_approve` and `device_kind`, for every row. The event says which it was: `device_approve`
with a passkey, `device_approve_proof` with a proof, `device_approve_sign_in` with a recent sign-in. So an operator can find
the machines that were approved without a passkey.

With `with_machine_proofs()` on, for an account without a passkey:

| Threat | What happens |
|---|---|
| A thief of the session and the mailbox | **Not stopped.** The thief approves a machine with a key of the thief, for each scope that `may_request_device` and `may_approve` allow this person. It never gets a user device, so it never acts as the person. The machine works until somebody revokes it: it survives a logout everywhere, a new password and the end of the stolen session. It is in the list of devices, with the event `device_approve_proof` or `device_approve_sign_in`. A recovery of the account revokes it, by link, recovery key or owner, if the account had no passkey. A first passkey revokes it too, unless the application has `with_passkey` on for every method. So give a machine few scopes, and send a notice from `commit_approve` |
| A thief of a session in the first 5 minutes after its sign-in | **Not stopped**: the same, without a code, as for an API key and write scopes |
| A thief of the session alone, later | Refused with `step_up_required`. The thief can ask for the mail; it names the program, the code and the fingerprint, and the code works only with the state that the thief has. **Not stopped** if the owner gives the code away |
| A thief of the session and the password, or of the session and the provider account | As with the mailbox, where that method has `approve_access`. TOTP is asked at the sign-in, and not again for a proof with the password, as for a consent |
| A program chooses a name that looks like another one, or like a sentence of the mail | **Not stopped.** The mail and the page say that the program calls itself so. Control and invisible characters are refused in the request. Only the fingerprint names the key |
| A program puts a link, a quote or its own instructions into its name or scope, and the mail carries them to the person | The ready text (`MachineCode::text`) puts both in quotes, escapes quotes, also typographic ones, and breaks up `://` and the dots of addresses, so that a mail program makes no link of them. A scope has at most 200 characters of an OAuth scope, or there is no mail. **Not stopped**: a sentence that misleads, or a telephone number, in the 64 characters of the name. An application with its own text must do the same. The application should refuse scopes that it does not know in `may_request_device`, so that no free text gets there |
| A program puts rights into the `data` of its request that the person does not see | The ready text does not show `data`. An application must not let it widen what the scope says, unless its mail and its page show it (`Machine::data`) |
| Another site frames the approval page and gets a click, in the 5 minutes after a sign-in | An approval needs no code then, only one click. **Not stopped** by the library, which does not serve the page: the application must forbid framing of it (`frame-ancestors 'none'`) |
| A stranger sends the person a code to approve | As for every device: the person must compare the fingerprint. The mail shows it again, but a person who does not compare is **not stopped** |
| A proof for one program approves another, or the same code with another key | Refused: the action is a hash of the code and the fingerprint |
| A proof for a consent, a key or another action | Refused, and the other way too: the kind is in the action |
| Two requests use one proof at the same moment | One gets `conflict` or `ceremony_invalid`, and approves nothing |
| A page asks for a machine where the application makes a user device, or the kind changes after the proof | Refused with `step_up_required`: the server asks `device_kind` at the approval, for every proof, and a proof only makes a machine. It also asks before it sends the mail of an emailed proof. A password proof and a new login at a provider are made without this question, and approve nothing by themselves |
| A first passkey, or a logout everywhere, at the moment of the approval | One of the two commits fails |
| A person adds the first passkey, or recovers the account, while machines of their own run | These machines stop too, because nothing says which ones a thief approved. The person approves them again. `commit_first_passkey` gets them, and `owner::revoked_devices` names them in `commit_recovery` |
| The application forgets the mail with the code | Nobody gets the code, and no error says so. No machine is approved by mail |
| The application turns the option off | A machine stays until somebody revokes it, and a first passkey or a recovery does not revoke it any more. Revoke the machines before that |

## Device flow of connected apps

Off by default ([spec 08](spec/08-provider.md#apps-without-a-browser), [decision 009](docs/decisions/009-app-device-flow.md)).
The application that turns it on accepts that the person is the only check of who gets the tokens.

| Case | Result |
|---|---|
| Code phishing (RFC 8628, section 5.4): an attacker starts the flow, and sends the link or the code to a victim | **Not stopped** if the victim consents. The attacker then has the granted scopes at one audience, until the victim ends the app. Passkeys do not help, because the victim is on the real page. The page shows the code, the scopes and the time, and asks if the person started this. A code lives 15 minutes, and write scopes need a fresh login. The event and the list of apps show the grant |
| The attacker gets more than the scopes | Refused: the token is never first-party, so it changes no credential, session, device or consent |
| An app registers with the name of a known app | **Not stopped**: anybody can register any name. The page says that the name is not verified. Hidden characters are removed from the name |
| An app registers with the redirect address of a known app, so that the page shows its host | The page gets no redirect address |
| An app uses the `client_id` of a known app with a metadata document | Refused: only registered clients can start. In this flow nothing would bind the host name of the document to the app |
| An app uses the `client_id` of another registered app | Possible: a public client has no secret. A registration proves nothing, so nothing is gained |
| An app without a redirect address at the authorization endpoint | Refused: no address matches |
| A first-party client ID in this flow | Refused: `invalid_client` |
| A code of one device flow in the other one | Unknown: other rows, another label of the MAC, other routes and another page |
| Fixation: an attacker connects the victim's app to the attacker's account, so that the app writes the victim's data there | The attacker needs the user code while it waits. Guessing is limited. **Not stopped** if the attacker sees the code and is faster: the victim's page then says `not_found`, and the app works with the wrong account |
| Guessing user codes | 34 bits, 15 minutes, only with a login, 20 wrong codes in an hour for one account, also for guesses at the same moment. With open signup, an attacker can have many accounts; a hit only gives the fixation above |
| Somebody starts many flows | 30 in an hour for one client address, also at the same moment, and the general limit. The rows go after 20 minutes |
| A thief of the device code | Gets the tokens if the thief also knows the `client_id` and polls first after the consent. The poll of the app then ends the grant |
| A thief refreshes at the moment when reuse of the code ends the grant | The end wins. The same for the authorization code, for reuse of a refresh token and for a revocation |
| A lost answer, or two polls at once | One grant. A second use of the code ends it |
| The person ends all sessions after the consent and before the poll, or at the moment of the consent | The consent ends too |
| A thief of the session | Can connect an app for read scopes, as on the consent page. Write scopes need a fresh login, or, where `approve_access` is on, the mailbox or the provider account of a person without a passkey |
| A thief of a database copy | Hashes and MACs only. The address of the request is in the row for at most 15 minutes, if the application keeps addresses |

## Long passkey sessions

Off by default ([spec 04](spec/04-sessions.md#long-passkey-sessions)). The other sign-in methods of such an application open
the same accounts for 30 days without use and one year in all.

| Case | Result |
|---|---|
| A thief of the cookie of a session with a passkey | Has it for as long as one without a passkey, and not for 1 day without use and 7 days in all. No fresh login. The owner sees the session and can end it |
| An account with a passkey has no linked provider, and email links are off | Only its passkey opens it, but its sessions are long too: the setting is for the whole realm |
| A method, its "with passkey" or the policy changes later | The shorter limits apply at once, also to open sessions |

## Carrying over an old login

Off by default for sessions ([spec 21](spec/21-carry-over.md), [decision 010](docs/decisions/010-carry-over.md)). Only the
application's own code can do it, and the library believes what that code says about the old login.

| Case | Result |
|---|---|
| The application names the wrong account, or does not check the old session | **Not stopped.** Whoever can choose the account logs in as anybody. The type `CheckedOldSession` names the promise |
| The application imports a person with an address that the person only typed | **Not stopped.** The owner of the mailbox can open the account, and the person who typed it keeps a password there. The type `CheckedPerson` names the promise |
| An imported person has the address, the ID or a provider login of an account that exists | Refused, also at the same moment. An import never adds a way in to an account |
| The import runs again after the person changed the password, removed a provider or deleted the account | Nothing changes: the mark of the old account never expires. **Not stopped** if the application gives the same old account another name |
| A person deletes a new account before the import of the old one runs | **Not stopped** by the library: no mark names the old account yet, so the import makes an account again. The application deletes the old row with the account |
| An imported provider login satisfies a policy that needs a recent login there | Refused: its last login is at time 0 until the person logs in there |
| An old account was disabled | **Not stopped**: the library cannot see it. The application leaves it out |
| A thief of an old session exchanges it first | **Not stopped**: the thief had the session before. The thief gets a session that is not fresh and ends when the old one would have. The owner is logged out, and sees the session and its event |
| An old session is exchanged twice, or after a logout | Refused by a mark that never expires, also if the application did not delete its row |
| A page of another site starts the exchange with the old cookie | Refused: the cookie needs an allowed `Origin` |
| The old login was weaker, and the person has a passkey now | Refused, unless "with passkey" is on for every method without one |
| The account was disabled or recovered | Refused, also at the same moment |
| A thief of an old cookie or refresh token waits until the account is enabled again, or the recovery is undone | Refused: disabling and recovery write a closed mark for the account, which stays |
| "Log out everywhere" or a first passkey, while old rows wait | Refused: these flows write the closed mark too. **Not stopped** if the setting was off at that moment, or if the application ends everything in its own code without `carry::close` |
| A thief of an old refresh token waits until a suspended member is resumed in a tenant, or joins it again | Refused: suspending and ending a membership write a closed mark for the account in that tenant, which stays |
| A person ends a connected app, and the import runs again, also much later | It stays ended: the mark of the refresh token never expires |
| An old grant was bound to a `DPoP` key | It stays bound if the application gives the thumbprint. **Not stopped** without it: a thief of the refresh token uses it first, and binds the grant to the thief's key |
| An app refreshed at the old server after the copy | The app must connect again. Stop the old token endpoint first |
| A stranger registers a client with the ID of an old one | Not possible: a registration gets a random ID |
| A client had a secret | It is public afterwards. A thief of its refresh token needs no secret. One use and the detection of reuse stay |
| Wrong units of time (milliseconds) | Refused: the end is beyond the limits |

## Passwords

Off by default, behind a crate feature and a setting ([spec 22](spec/22-passwords.md),
[decision 012](docs/decisions/012-passwords.md)). Not recommended: passkeys stay the default. The application that
turns it on accepts that a password is the credential of an account without a passkey.

| Case | Result |
|---|---|
| Online guessing of one account | 10 tries an hour for an identifier, from all client addresses together without a device token of it, counted before the hash. A device token adds 10 tries an hour for its own pair, so a stolen token gives 10 more, until the password changes. A thief of a session gets 10 more an hour through password proofs, which count for the account apart from the identifier, so that nobody outside can block them. **Not stopped** for a weak password over a long time: 87,600 tries a year. The rule of 15 code points and the application's breached-password check make a guess unlikely |
| Somebody blocks the password sign-in of one identifier | **Not stopped** for new devices: anyone who knows an identifier can use up its count, an hour at a time, renewed each hour, and then a sign-in with the password from a device without a device token of it is `rate_limited`. Devices that signed in with the password before send their device token (OWASP "device cookies") and count apart, so they are not blocked. Passkeys and email links are not affected. Password proofs of the owner count for the account and are not blocked |
| A device token outlives its account | A token holds the account and the change time of the password, and counts for its pair only while the lookup finds both. A change of the password, a deletion, a disable and an identifier that another account has now make it count as none |
| No client address | Every count of passwords needs it. Without `ConnectInfo` or the proxy settings, the routes answer `backend` before any write or hash, the same for every identifier |
| Credential stuffing: pairs from other sites | 30 tries an hour for a client address. **Not stopped** for an attacker with many addresses and a password that the person reused. The application's check of breached passwords at signup and change is the defence |
| A thief of a database copy cracks hashes offline | Argon2id with 19 MiB and 2 passes, and a pepper from the master key that is not in the database: without the master key, no guess can be checked. With the master key too, each guess costs one Argon2id. Imported hashes have no pepper until their first sign-in |
| A thief of the master key and a database copy | Can check guesses offline at the cost of Argon2id. Rotate the master key: each hash moves to the new pepper at its next sign-in. The old key stays a previous key until then |
| The time of an answer shows which identifiers exist | The same reads, writes, counts and one Argon2id for an unknown identifier, an account without a password, a disabled account, an account with a passkey while "with passkey" is off, and a wrong password. One code, `wrong_credentials`. The dummy hash has the profile and the pepper. A right password does more work, but then the caller knows the account anyway |
| The time shows which accounts were imported | While the table has imported hashes, every sign-in runs one dummy of each declared set of parameters. **Not stopped** for a row whose parameters match no declared sample: it takes another time. Declare one sample for each set, and count them with `imported_remaining` |
| The time shows which accounts did not sign in since the costs went up | The operator who raises the memory or the passes declares the old costs (`with_previous_costs`) until `older_costs_remaining` is 0. Every sign-in then runs one dummy of each declared set. **Not stopped** for older costs that are not declared: their rows take another time |
| Signup shows that an identifier exists | Without email identity, a signup with a taken identifier answers `taken`, as a signup with a passkey does. **Not stopped**: identifiers are then public names. With email identity, only an invite for the address signs up |
| A phisher with a look-alike page | **Not stopped.** The person types the password there. A passkey stops it. The application accepts this when it turns passwords on |
| Somebody makes the server hash all the time | A bound of hashes at once (by default the processors, at most 8), and a wait of 5 seconds for a turn, then `rate_limited` with `Retry-After: 5`. Counts before the hash, at signup too: a refused signup and the 31st signup of a client address in an hour cost no hash. Each hash takes 19 MiB: 8 at once take 152 MiB, more with imports and older costs |
| A very long password or identifier | More than 256 code points, or an identifier of more than 254 bytes, is `invalid_request` before any read and any hash |
| A thief of a password session | 30 days without use and one year in all; never a fresh login. A sensitive action needs a password proof or another proof of the action. A change of the password ends the other password sessions |
| A thief of a session and of the password adds a passkey | **Not stopped** for an account without a passkey. The first passkey then ends the owner's password and sessions, unless "with passkey" is on |
| A proof for one action is used for another, in another session, or twice | Refused: the seal covers the session and the action, and the first use commits a mark |
| The setting is turned off | Its routes answer `not_found`, and its sessions are refused at once. Connected apps stay until the application ends them |
| The check of an old password (`legacy`) shows which addresses have an old account | One Argon2 for every request, against the stored hash or a dummy of the shape of the sample, with the same counts. **Not stopped** for an old hash with other parameters than the sample |

## TOTP

Off by default, behind a crate feature and a setting, and only after a password ([spec 23](spec/23-totp.md),
[decision 013](docs/decisions/013-totp.md)). Passkeys stay the recommendation: TOTP stops a thief who has only the
password, and adds little against phishing.

| Case | Result |
|---|---|
| A phisher relays the password and the code in real time | **Not stopped.** The person types both into the false page, which sends them on within the 90 seconds of the window. A passkey stops it |
| A phisher keeps a code for later | A code works only in the window of one step either side, and only once: the step of each accepted code becomes the last step, and an older or equal step is refused |
| Two uses of one code at once | The commit replaces the TOTP row at its version, and a conflict is decided again: one opens a session, the other sees the new last step and gets `wrong_totp` |
| A thief of the password, without the device | Gets the second-step state, then guesses codes. Each code counts before its check: 3 for a state, 5 an hour for the account, 30 an hour for a client address. With one step either side, each guess is right for 3 of 1,000,000 values: about 1 chance in 8 in a year of guessing without a stop (43,800 tries). When wrong codes use up a state, or fill the count of the account, the owner gets a mail (at most one an hour): somebody knows the password, so change it. A slow guess that sends only 2 codes for each state fills the count of the account and so warns too. **Not stopped** for a thief who also has the mailbox: an emailed proof removes TOTP |
| Somebody floods the mailbox with warnings | The warning takes a place of one an hour for the account, and only a client with the right password causes it |
| Somebody fills the code count of an account | Only a client that typed the right password gets a state, so the count of the account fills only for a person who has the password |
| The second step shows which accounts exist or have TOTP | A wrong password answers as for every account, with the same reads, writes and hash. The second step exists only after a right password, which proves the account exists anyway. A disabled account, a changed password, a removed TOTP and a new enrolment make the state `ceremony_invalid` |
| A stolen second-step state | It is bound to the key of the client, or for a page to the SHA-256 of a nonce in an `HttpOnly`, `SameSite=Strict` cookie of that browser. It works for 5 minutes, takes 3 codes and is single use. Another client or browser cannot use it: without the cookie it is `ceremony_invalid` |
| An adapter or an application opens a password session for an account with TOTP | The password flow decides: for an account with a confirmed TOTP its finish gives no proof that opens a session, only a value for the second step. `Auth::new` refuses the setting without the crate feature `totp` |
| A thief of a database copy | The secrets are encrypted with XChaCha20-Poly1305 under a key from the master key, which is not in the database. The user ID is in the associated data, so a row moved to another account does not decrypt. Without the master key, the copy gives no secret |
| A thief of the master key and a database copy | Has every secret, and makes codes for any time. Rotate the master key and ask people to enrol again: the rows move to the new key at the next accepted code, but the secrets stay the same |
| A lost device | The person signs in with an email link and removes TOTP with an emailed proof of `remove_totp`, or recovers the account ([spec 06](spec/06-recovery.md)), which deletes the password and its TOTP. A recovery key is no proof of `remove_totp`. There are no recovery codes |
| A thief of a session adds or removes TOTP | Both need a confirmation of the action: a passkey use, or a proof of `set_totp` or `remove_totp`. Both send a notice mail and end the other password sessions |
| An application needs TOTP on admin routes | A session without it has the method `password`, and while `required` is on it is marked `totp_missing`. The extractor `SecondFactor` accepts only a session of `passkey` or `password_totp`, or one with a passkey use since (a step-up), and refuses others with `second_factor_required`. A confirmation of TOTP replaces the caller's password session with a `password_totp` session. **Not stopped** where the application forgets the check: the setting `required` forces nothing |
| The secret in a log or an answer | The server answers it once, at the start of an enrolment, with `Cache-Control: no-store`. It is zeroized in memory after use |

## Weakest links, in order

1. Passwords, where an application turns them on. TOTP after the password raises this link against a thief of the
   password, but not against phishing.
2. Sign-in by email link or with another provider, and sessions of an old login, where an application turns them on.
3. Recovery by email, where an application enables it.
4. Device approval by a careless user, above all with the device flow of connected apps, where an application turns it on.
   With `with_machine_proofs()`, the approval of a machine is as weak as link 1 or 2, and the machine outlives the session.
5. API keys, where an application turns them on. A key of a tenant or of an account of the application lives
   longer than one of a person, and stays when its maker leaves. A person can renew each key without a limit on the count.
6. Session cookies.
7. The passkey provider's account recovery.

A change that adds a weaker link than these needs a change to the thesis first.
