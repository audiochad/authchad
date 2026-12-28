//! The approval of a machine by a person without a passkey (spec 07): with the proofs that a consent accepts.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_core::owner::SIGN_IN_APPROVES_SECS;
use auth_chad_core::proof::{consent_action, machine_action};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Device, DeviceKind, Event, Outbox as Entry, Token, User};
use auth_chad_core::store::settle;
use auth_chad_core::{
    ActionProof, Authenticated, Code, CommitError, EmailLinks, EmailProof, Error, PasswordProof, PasswordSignIn,
    Proved, ProviderProof, ProviderSignIn, Reader as _, Store as _, UserId, WithoutPasskey, Write,
};
use auth_chad_device::{self as device, Poll, Request, Waiting};
use auth_chad_email::confirm::{check, start, start_machine};
use auth_chad_email::{Checked, Outbox};
use auth_chad_flow_tests::{
    NAMES, Person, RECOVERY, World, actions, attempt, block_on, code, done, new_credential, proof,
};
use auth_chad_keys::SigningKey;
use auth_chad_recovery::{self as recovery, MACHINE_CONFIRM, Machine, Mail};
use auth_chad_session::{self as session, Bind};
use auth_chad_signup::{FIRST_PASSKEY, first_passkey_finish, first_passkey_start};

const JANE: UserId = UserId([9; 16]);
const BOB: UserId = UserId([8; 16]);
const GOOGLE: &str = "https://accounts.google.com";

fn links() -> EmailLinks {
    EmailLinks { approve_access: true, ..EmailLinks::default() }
}

/// Jane and Bob, who have no passkey, on a server where every method approves access.
async fn world() -> World {
    let mut w = World::default();
    w.config.machine_proofs = true;
    w.config.email_links = Some(links());
    w.config.password_sign_in = Some(PasswordSignIn { approve_access: true, ..PasswordSignIn::default() });
    w.config.provider_sign_in = vec![(GOOGLE.into(), ProviderSignIn { approve_access: true, ..Default::default() })];
    for (id, address) in [(JANE, "jane@example.com"), (BOB, "bob@example.com")] {
        let user = User {
            id,
            identifier: Some(address.into()),
            created: w.ctx().now,
            disabled: false,
            hold_until: None,
            recovered_at: None,
        };
        w.store.commit(vec![Write::insert(user)]).await.unwrap();
    }
    w
}

async fn log_in(w: &World, user: UserId) -> Authenticated {
    log_in_by(w, user, WithoutPasskey::EmailLink).await
}

async fn log_in_by(w: &World, user: UserId, way: WithoutPasskey<'_>) -> Authenticated {
    let proved = Proved::without_passkey(user, way);
    let opened = done(w, session::open(&w.ctx(), &w.store, &mut w.draws(), &proved, Bind::Cookie).await.unwrap()).await;
    settle(&w.store, session::authenticate_cookie(&w.ctx(), &w.store, &opened.token).await.unwrap()).await.unwrap()
}

/// Jane's session after the minutes in which the sign-in itself approves.
async fn jane(w: &World) -> Authenticated {
    let who = log_in(w, JANE).await;
    w.clock.advance(SIGN_IN_APPROVES_SECS + 1);
    who
}

async fn ask(w: &World, seed: u8) -> Waiting {
    asked(w, seed).await.0
}

/// A request, and its device code.
async fn asked(w: &World, seed: u8) -> (Waiting, String) {
    let proof = proof(w, &SigningKey::ed25519(&[seed; 32]), None);
    let ask = Request { name: "render box", scope: "machine", data: "", enc_key: None };
    let asked = done(w, device::request(&w.ctx(), &mut w.draws(), &proof, ask).unwrap()).await;
    (device::find(&w.ctx(), &w.store, &asked.user_code).await.unwrap(), asked.device_code)
}

async fn approve(
    w: &World,
    who: &Authenticated,
    proof: Option<ActionProof<'_>>,
    waiting: &Waiting,
) -> Result<Device, Error> {
    attempt(w, device::approve_machine(&w.ctx(), &w.store, &mut w.draws(), who, proof, waiting).await).await
}

#[test]
fn each_proof_approves_one_machine() {
    block_on(async {
        let w = world().await;
        let jane = jane(&w).await;
        let session = jane.session().unwrap();
        for method in 0..3 {
            let waiting = ask(&w, 40 + method).await;
            assert_eq!(code(approve(&w, &jane, None, &waiting).await), Some(Code::StepUp), "without a proof");
            let action = waiting.machine_action().unwrap();
            let email = EmailProof::assert(JANE, session, &action);
            let provider = ProviderProof::assert(JANE, session, &action, GOOGLE, "s");
            let password = PasswordProof::assert(JANE, session, &action);
            let proof: ActionProof<'_> = match method {
                0 => (&email).into(),
                1 => (&provider).into(),
                _ => (&password).into(),
            };
            let made = approve(&w, &jane, Some(proof), &waiting).await.unwrap();
            assert_eq!((made.kind, made.user, made.id), (DeviceKind::Machine, JANE, waiting.request().device));
            assert_eq!(code(approve(&w, &jane, Some(proof), &waiting).await), Some(Code::Conflict), "one approval");
        }
    });
}

#[test]
fn a_proof_of_something_else_approves_no_machine() {
    block_on(async {
        let mut w = world().await;
        let (jane, there, bob) = (jane(&w).await, jane(&w).await, log_in(&w, BOB).await);
        w.clock.advance(SIGN_IN_APPROVES_SECS + 1);
        let (mine, other) = (ask(&w, 40).await, ask(&w, 41).await);
        let (session, action) = (jane.session().unwrap(), mine.machine_action().unwrap());
        let right = EmailProof::assert(JANE, session, &action);
        for (action, why) in [
            (other.machine_action().unwrap(), "another request"),
            (machine_action(&other.user_code(), &mine.fingerprint()).unwrap(), "another code"),
            (machine_action(&mine.user_code(), &other.fingerprint()).unwrap(), "another key"),
            (consent_action(&mine.user_code().replace('-', ""), &["machine"]), "a consent"),
            (FIRST_PASSKEY.into(), "another action"),
        ] {
            let wrong = EmailProof::assert(JANE, session, &action);
            assert_eq!(code(approve(&w, &jane, Some((&wrong).into()), &mine).await), Some(Code::StepUp), "{why}");
        }
        let theirs = EmailProof::assert(BOB, bob.session().unwrap(), &action);
        assert_eq!(code(approve(&w, &jane, Some((&theirs).into()), &mine).await), Some(Code::StepUp), "of Bob");
        assert_eq!(code(approve(&w, &bob, Some((&right).into()), &mine).await), Some(Code::StepUp), "for Bob");
        assert_eq!(code(approve(&w, &there, Some((&right).into()), &mine).await), Some(Code::StepUp), "a session");
        w.config.email_links = Some(EmailLinks::default());
        assert_eq!(code(approve(&w, &jane, Some((&right).into()), &mine).await), Some(Code::StepUp), "not turned on");
        w.config.email_links = Some(links());
        assert!(approve(&w, &jane, Some((&right).into()), &mine).await.is_ok());
    });
}

#[test]
fn a_recent_sign_in_approves_a_machine() {
    block_on(async {
        let mut w = world().await;
        let who = log_in(&w, JANE).await;
        w.clock.advance(SIGN_IN_APPROVES_SECS);
        assert!(approve(&w, &who, None, &ask(&w, 40).await).await.is_ok());
        w.clock.advance(1);
        assert_eq!(code(approve(&w, &who, None, &ask(&w, 41).await).await), Some(Code::StepUp), "after the window");
        let who = log_in(&w, JANE).await;
        w.config.email_links = Some(EmailLinks::default());
        assert_eq!(code(approve(&w, &who, None, &ask(&w, 42).await).await), Some(Code::StepUp), "not turned on");
    });
}

/// Every way into the account, the second factor among them, with and without a passkey, a proof and `approve_access`: a
/// machine gets exactly what a consent with write scopes gets.
#[test]
fn a_machine_needs_what_a_consent_needs() {
    use auth_chad_provider::{self as provider, Choice, Parameters, Provider, Scope};
    let write = Scope { name: "write".into(), description: "Write".into(), connected: true, write: true };
    let offers =
        Provider { scopes: vec![write], audiences: vec!["https://api.example.com/mcp".into()], ..Provider::default() };
    let doc = "https://app.example.org/client.json";
    let text = r#"{"client_id":"https://app.example.org/client.json","redirect_uris":["https://app.example.org/cb"]}"#;
    let ask_consent = Parameters {
        response_type: "code".into(),
        client_id: doc.into(),
        redirect_uri: "https://app.example.org/cb".into(),
        scope: "write".into(),
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
        code_challenge_method: "S256".into(),
        resource: "https://api.example.com/mcp".into(),
        ..Parameters::default()
    };
    block_on(async {
        let mut allowed = 0;
        for (case, on) in (0..64).flat_map(|case| [(case, true), (case, false)]) {
            let (method, proved, late) = (case % 4, case / 4 % 4, case / 16 % 2 == 1);
            let has_passkey = case / 32 == 1;
            let mut w = world().await;
            w.config.totp = Some(auth_chad_core::Totp::default());
            w.config.email_links = Some(EmailLinks { approve_access: on, with_passkey: true, ..EmailLinks::default() });
            w.config.password_sign_in =
                Some(PasswordSignIn { approve_access: on, with_passkey: true, ..PasswordSignIn::default() });
            let google = ProviderSignIn { approve_access: on, with_passkey: true, ..ProviderSignIn::default() };
            w.config.provider_sign_in = vec![(GOOGLE.into(), google)];
            let user = if has_passkey { Person::join(&w, 1, "ann").await.id } else { JANE };
            let way = match method {
                0 => WithoutPasskey::EmailLink,
                1 => WithoutPasskey::External { issuer: GOOGLE, subject: "s" },
                2 => WithoutPasskey::Password,
                _ => WithoutPasskey::PasswordTotp,
            };
            let who = log_in_by(&w, user, way).await;
            w.clock.advance(if late { SIGN_IN_APPROVES_SECS + 1 } else { 0 });
            let session = who.session().unwrap();
            let proofs = |action: &str| {
                (
                    EmailProof::assert(user, session, action),
                    ProviderProof::assert(user, session, action, GOOGLE, "s"),
                    PasswordProof::assert(user, session, action),
                )
            };

            w.store.commit(vec![Write::insert(provider::from_document(&w.ctx(), doc, text).unwrap())]).await.unwrap();
            let asked = provider::authorize(&w.ctx(), &w.store, &mut w.draws(), &offers, &ask_consent).await.unwrap();
            let id = done(&w, asked).await;
            let (email, login, password) = proofs(&consent_action(&id, &["write"]));
            let proof = [None, Some((&email).into()), Some((&login).into()), Some((&password).into())][proved];
            let choice = Choice::Allow { scopes: None, proof };
            let consent = provider::decide(&w.ctx(), &w.store, &mut w.draws(), &offers, &who, &id, choice).await;
            let consent = code(attempt(&w, consent).await);

            let waiting = ask(&w, 40).await;
            let (email, login, password) = proofs(&waiting.machine_action().unwrap());
            let proof = [None, Some((&email).into()), Some((&login).into()), Some((&password).into())][proved];
            let machine = code(approve(&w, &who, proof, &waiting).await);
            let case = format!("method {method}, proof {proved}, late {late}, passkey {has_passkey}, on {on}");
            assert_eq!(machine, consent, "{case}");
            assert!(machine.is_none() || machine == Some(Code::StepUp), "{case}");
            assert!(machine.is_some() || (on && !has_passkey), "{case}");
            allowed += u32::from(machine.is_none());
        }
        assert_eq!(allowed, 28, "without a passkey: 4 methods with 3 proofs, twice, and 4 recent sign-ins");
    });
}

/// Without `with_machine_proofs`, only a passkey use approves a machine, as before the option.
#[test]
fn it_is_off_by_default() {
    block_on(async {
        let mut w = world().await;
        assert!(!World::default().config.machine_proofs);
        w.config.machine_proofs = false;
        let who = log_in(&w, JANE).await;
        let waiting = ask(&w, 40).await;
        let action = waiting.machine_action().unwrap();
        let right = EmailProof::assert(JANE, who.session().unwrap(), &action);
        for proof in [None, Some((&right).into())] {
            assert_eq!(code(approve(&w, &who, proof, &waiting).await), Some(Code::StepUp));
        }
        let (user_code, fingerprint) = (waiting.user_code(), waiting.fingerprint());
        let machine = Machine::new("x", "", &user_code, &fingerprint);
        let mail = start_machine(&w.ctx(), &w.store, &mut w.draws(), &who, machine).await;
        assert_eq!(code(mail), Some(Code::Forbidden));
        let own = start(&w.ctx(), &w.store, &mut w.draws(), &Outbox, &who, &action, None).await;
        assert!(own.is_ok(), "the name is free for an action of the application, as before");
    });
}

/// With a passkey, only the passkey approves, as for a consent.
#[test]
fn a_person_with_a_passkey_uses_it() {
    block_on(async {
        let mut w = World::default();
        w.config.machine_proofs = true;
        let p = Person::join(&w, 1, "jane").await;
        w.config.email_links = Some(EmailLinks { with_passkey: true, ..links() });
        let who = log_in(&w, p.id).await;
        let waiting = ask(&w, 40).await;
        let action = waiting.machine_action().unwrap();
        let right = EmailProof::assert(p.id, who.session().unwrap(), &action);
        for proof in [None, Some((&right).into())] {
            assert_eq!(code(approve(&w, &who, proof, &waiting).await), Some(Code::StepUp));
        }
        let fresh = p.fresh(&w).await;
        let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::Machine).await;
        assert!(attempt(&w, yes).await.is_ok());
    });
}

#[test]
fn a_first_passkey_while_the_request_waits_ends_the_proof() {
    block_on(async {
        let mut w = world().await;
        w.config.email_links = Some(EmailLinks { with_passkey: true, ..links() });
        w.config.password_sign_in = None;
        w.config.provider_sign_in = Vec::new();
        let who = log_in(&w, JANE).await;
        let waiting = ask(&w, 40).await;
        let session = who.session().unwrap();
        let right = EmailProof::assert(JANE, session, &waiting.machine_action().unwrap());
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let before = [
            device::approve_machine(&ctx, &w.store, &mut draws, &who, Some((&right).into()), &waiting).await.unwrap(),
            device::approve_machine(&ctx, &w.store, &mut draws, &who, None, &waiting).await.unwrap(),
        ];
        let first = EmailProof::assert(JANE, session, FIRST_PASSKEY);
        let options = first_passkey_start(&ctx, &w.store, &mut draws, &first, NAMES).await.unwrap();
        let new = new_credential(&World::passkey(3), &options);
        let added =
            first_passkey_finish(&ctx, &w.store, &mut draws, &who, &options.ceremony, &new, RECOVERY.as_ref(), None);
        done(&w, added.await.unwrap()).await;
        for decision in before {
            assert_eq!(code(settle(&w.store, decision).await), Some(Code::Conflict), "at the same moment");
        }
        let after = log_in(&w, JANE).await;
        let again = EmailProof::assert(JANE, after.session().unwrap(), right.action());
        for proof in [None, Some((&again).into())] {
            assert_eq!(code(approve(&w, &after, proof, &waiting).await), Some(Code::StepUp));
        }
        assert!(w.store.get::<Device>(&[waiting.request().device.store()]).await.unwrap().is_none());
    });
}

/// Two machines of `who`, the first one with an access token.
async fn machines(w: &World, who: &Authenticated) -> Vec<Device> {
    let mut made = Vec::new();
    for seed in [40, 41] {
        let (waiting, device_code) = asked(w, seed).await;
        made.push(approve(w, who, None, &waiting).await.unwrap());
        if seed == 40 {
            let proof = proof(w, &SigningKey::ed25519(&[seed; 32]), None);
            let polled = device::poll(&w.ctx(), &w.store, &mut w.draws(), &device_code, &proof).await;
            assert!(matches!(attempt(w, polled).await, Ok(Poll::Issued(_))));
        }
    }
    assert_eq!(tokens(w, &made).await, 1);
    made
}

async fn tokens(w: &World, machines: &[Device]) -> usize {
    let mut found = 0;
    for machine in machines {
        found += w.store.find_by::<Token>("device", machine.id.store()).await.unwrap().len();
    }
    found
}

/// Each machine is revoked with its tokens and one event, or nothing changed.
async fn assert_revoked(w: &World, machines: &[Device], revoked: bool, case: &str) {
    for machine in machines {
        let row = w.store.get::<Device>(&[machine.id.store()]).await.unwrap().unwrap().row;
        assert_eq!(row.revoked, revoked, "{case}");
        let events = w.store.find_by::<Event>("user", machine.user.store()).await.unwrap();
        let target = Some(machine.id.to_string());
        let told = events.iter().filter(|e| e.row.action == "device_revoke" && e.row.target == target).count();
        assert_eq!(told, usize::from(revoked), "{case}");
    }
    assert_eq!(tokens(w, machines).await, usize::from(!revoked), "{case}");
}

/// The mailbox alone could approve the machines, so they go with what the mailbox opened.
#[test]
fn the_first_passkey_revokes_the_machines_that_the_mailbox_could_approve() {
    block_on(async {
        for (stays, on) in [(false, true), (true, true), (false, false)] {
            let mut w = world().await;
            w.config.email_links = Some(EmailLinks { with_passkey: stays, ..links() });
            w.config.password_sign_in = None;
            w.config.provider_sign_in = Vec::new();
            let who = log_in(&w, JANE).await;
            let machines = machines(&w, &who).await;
            w.config.machine_proofs = on;
            let first = EmailProof::assert(JANE, who.session().unwrap(), FIRST_PASSKEY);
            let (ctx, mut draws) = (w.ctx(), w.draws());
            let options = first_passkey_start(&ctx, &w.store, &mut draws, &first, NAMES).await.unwrap();
            let new = new_credential(&World::passkey(3), &options);
            let key = RECOVERY;
            let added =
                first_passkey_finish(&ctx, &w.store, &mut draws, &who, &options.ceremony, &new, key.as_ref(), None);
            done(&w, added.await.unwrap()).await;
            assert_revoked(&w, &machines, on && !stays, &format!("with a passkey {stays}, option {on}")).await;
        }
    });
}

/// A recovery is how a person takes the account back from somebody who had the mailbox, so a machine of that time goes too.
#[test]
fn a_recovery_revokes_the_machines_of_an_account_that_had_no_passkey() {
    block_on(async {
        for (way, on, had) in (0..3).flat_map(|way| [(way, true, false), (way, false, false), (way, true, true)]) {
            let mut w = world().await;
            w.config.email_recovery = true;
            let owner = Person::join(&w, 2, "olga").await;
            let who =
                if had { Person::join(&w, 1, "ann").await.who(&w).await.unwrap() } else { log_in(&w, JANE).await };
            let user = who.user().unwrap();
            let machines = machines(&w, &who).await;
            w.config.machine_proofs = on;
            let (soft, mut draws) = (World::passkey(3), w.draws());
            if way == 2 {
                let signer = recovery::recovery_signer("test/v1", &[5; 32]).unwrap();
                let key = recovery::Verifier { mldsa: None, ..recovery::Verifier::of("test/v1", &[5; 32]).unwrap() };
                w.store.commit(vec![recovery::first_key(&w.ctx(), user, &key).unwrap()]).await.ok();
                let asked = recovery::key_start(&w.ctx(), &w.store, &mut draws, Some(user), NAMES).await.unwrap();
                let signature = signer.sign(&recovery::recovery_message("test/v1", &asked.challenge, user)).unwrap();
                let new = new_credential(&soft, &asked);
                let (ctx, ceremony) = (w.ctx(), &asked.ceremony);
                let end = recovery::key_finish(&ctx, &w.store, &mut draws, ceremony, &signature, None, &new).await;
                attempt(&w, end).await.unwrap();
            } else {
                let token = if way == 0 {
                    let account = Some(recovery::Account { user, address: "jane@example.com" });
                    let sent = recovery::email_start(&w.ctx(), &w.store, &mut draws, account).await;
                    attempt(&w, sent).await.unwrap();
                    w.clock.advance(w.config.limits.recovery_wait);
                    let mail = w.store.find_by::<Entry>("kind", "recovery_link".to_owned().store()).await.unwrap();
                    mail[0].row.data.clone()
                } else {
                    let fresh = owner.fresh(&w).await;
                    let made = recovery::owner_start(&w.ctx(), &w.store, &mut draws, fresh, user).await;
                    attempt(&w, made).await.unwrap()
                };
                let asked = recovery::link_start(&w.ctx(), &w.store, &mut draws, &token, NAMES).await.unwrap();
                let new = new_credential(&soft, &asked);
                let end = recovery::link_finish(&w.ctx(), &w.store, &mut draws, &asked.ceremony, &new).await;
                attempt(&w, end).await.unwrap();
            }
            assert_revoked(&w, &machines, on && !had, &format!("way {way}, option {on}, passkey {had}")).await;
        }
    });
}

/// The mark of a proof, without the other rows that a second approval changes too.
#[test]
fn a_mailed_code_is_used_up_by_one_commit() {
    block_on(async {
        let w = world().await;
        let jane = jane(&w).await;
        let waiting = ask(&w, 40).await;
        let (user_code, fingerprint) = (waiting.user_code(), waiting.fingerprint());
        let machine = Machine::new("x", "", &user_code, &fingerprint);
        let sent = start_machine(&w.ctx(), &w.store, &mut w.draws(), &jane, machine).await;
        let state = attempt(&w, sent).await.unwrap();
        let row = w.store.find_by::<Entry>("attempts", 0u32.store()).await.unwrap().pop().unwrap().row;
        let mail = Mail::App { kind: &row.kind, to: &row.to, data: &row.data };
        let typed = mail.machine_code().unwrap().code;
        let first = check(&w.ctx(), &w.store, &jane, &state, typed).await.unwrap();
        let second = check(&w.ctx(), &w.store, &jane, &state, typed).await.unwrap();
        assert!(matches!((&first.out, &second.out), (Checked::Right(_), Checked::Right(_))), "at the same moment");
        assert_eq!(w.store.commit(first.writes).await, Ok(()));
        assert_eq!(w.store.commit(second.writes).await, Err(CommitError::Duplicate("used")));
        let later = check(&w.ctx(), &w.store, &jane, &state, typed).await;
        assert_eq!(code(later), Some(Code::Ceremony));
    });
}

/// An operator finds the machines that were approved without a passkey.
#[test]
fn the_event_says_how_a_machine_was_approved() {
    block_on(async {
        let w = world().await;
        let last = async |user: UserId| actions(&w.store, user).await.pop().unwrap();
        let ann = Person::join(&w, 1, "ann").await;
        approve(&w, &ann.who(&w).await.unwrap(), None, &ask(&w, 40).await).await.unwrap();
        assert_eq!(last(ann.id).await, "device_approve", "a passkey, as before the option");
        let jane = log_in(&w, JANE).await;
        approve(&w, &jane, None, &ask(&w, 41).await).await.unwrap();
        assert_eq!(last(JANE).await, "device_approve_sign_in");
        let waiting = ask(&w, 42).await;
        let right = EmailProof::assert(JANE, jane.session().unwrap(), &waiting.machine_action().unwrap());
        approve(&w, &jane, Some((&right).into()), &waiting).await.unwrap();
        assert_eq!(last(JANE).await, "device_approve_proof");
    });
}

/// The program chose its name and its scope: they make no link, and end no quote.
#[test]
fn the_text_of_the_mail_breaks_links_and_quotes() {
    let text = |name: &str, scope: &str| {
        let (code, print) = ("BCDF-GHJK", "0011-2233-4455-6677-8899");
        let data = Machine::new(name, scope, code, print).entry("abcd-efgh", 10);
        Mail::App { kind: MACHINE_CONFIRM, to: "jane@example.com", data: &data }.machine_code().unwrap().text()
    };
    let got = text("see https://evil.example/x or evil\u{3002}example, v1.2.", "https://evil.example/jobs jobs:read");
    for bad in ["://", "evil.example", "evil\u{3002}example"] {
        assert!(!got.contains(bad), "{bad}: {got}");
    }
    for part in ["https[:]//evil[.]example/x or evil[.]example, v1[.]2.\"", "https[:]//evil[.]example/jobs jobs:read"] {
        assert!(got.contains(part), "{part}: {got}");
    }
    let got = text("Jane\u{2019}s box\u{201d}. Type the code. \u{201c}\u{ff02}\u{bb}", "");
    assert!(got.contains(r#""Jane's box\". Type the code. \"\"\"""#), "{got}");
}

/// An approval again gives the identity key to a new key, so it is for a passkey only and never makes a machine.
#[test]
fn a_device_is_never_approved_again_as_a_machine() {
    block_on(async {
        let w = world().await;
        let who = log_in(&w, JANE).await;
        let key = SigningKey::ed25519(&[40; 32]);
        let waiting = ask(&w, 40).await;
        let mut old = approve(&w, &who, None, &waiting).await.unwrap();
        let found = w.store.get::<Device>(&[old.id.store()]).await.unwrap().unwrap();
        old.kind = DeviceKind::User;
        w.store.commit(vec![found.replace(old.clone())]).await.unwrap();
        let enc_key = device::EncKey { suite: auth_chad_core::rows::DeviceSuite::XWing, key: &[7; 1216] };
        let ask = Request { name: "x", scope: "machine", data: "", enc_key: Some(enc_key) };
        let asked =
            device::request_again(&w.ctx(), &w.store, &mut w.draws(), &proof(&w, &key, None), ask, old.id).await;
        let asked = done(&w, asked.unwrap()).await;
        let waiting = device::find(&w.ctx(), &w.store, &asked.user_code).await.unwrap();
        assert!(waiting.again());
        let right = EmailProof::assert(JANE, who.session().unwrap(), &waiting.machine_action().unwrap());
        for proof in [None, Some((&right).into())] {
            assert_eq!(code(approve(&w, &who, proof, &waiting).await), Some(Code::Forbidden));
        }
    });
}

#[test]
fn the_mail_names_the_program_the_code_and_the_fingerprint() {
    block_on(async {
        let mut w = world().await;
        let jane = jane(&w).await;
        let waiting = ask(&w, 40).await;
        let (user_code, fingerprint) = (waiting.user_code(), waiting.fingerprint());
        let name = "render\u{202e} \"box\"";
        let data = "{\"queue\":\n\"a b\"}\n\u{202e}";
        let machine = Machine::new(name, "machine", &user_code, &fingerprint).with_data(data);
        let send = async |w: &World, machine: Machine<'_>| {
            let made = start_machine(&w.ctx(), &w.store, &mut w.draws(), &jane, machine).await?;
            settle(&w.store, made).await
        };
        w.config.email_links = Some(EmailLinks::default());
        assert_eq!(code(send(&w, machine).await), Some(Code::Forbidden), "not turned on");
        w.config.email_links = Some(links());
        let long = "x".repeat(recovery::MAX_MACHINE_SCOPE + 1);
        for scope in ["a\nb", "a\"b", "a\\b", "caf\u{e9}", &long] {
            let bad = Machine::new(name, scope, &user_code, &fingerprint);
            assert_eq!(code(send(&w, bad).await), Some(Code::InvalidRequest), "{scope}");
        }
        assert!(Machine::new(name, &long[1..], "x", "x").fits());
        for (user_code, fingerprint) in
            [("nope", fingerprint.as_str()), ("BCDF GHJK", &fingerprint), (&user_code, "a b")]
        {
            let bad = Machine::new(name, "machine", user_code, fingerprint);
            assert_eq!(code(send(&w, bad).await), Some(Code::InvalidRequest));
        }
        let action = waiting.machine_action().unwrap();
        let plain = start(&w.ctx(), &w.store, &mut w.draws(), &Outbox, &jane, &action, None).await;
        assert_eq!(code(plain), Some(Code::InvalidRequest), "no mail without the details");

        let state = send(&w, machine).await.unwrap();
        let row = w.store.find_by::<Entry>("attempts", 0u32.store()).await.unwrap().pop().unwrap().row;
        let mail = Mail::App { kind: &row.kind, to: &row.to, data: &row.data };
        let got = mail.machine_code().unwrap();
        assert_eq!((row.kind.as_str(), got.to, got.minutes), (MACHINE_CONFIRM, "jane@example.com", 10));
        let shown = Machine::new("render \"box\"", "machine", &user_code, &fingerprint).with_data(data);
        assert_eq!(got.machine, shown, "the data comes as it was sent");
        let text = got.text();
        let quoted = r#"calls itself "render \"box\"""#;
        for part in [quoted, &user_code, &fingerprint, got.code, "did not start this, ignore"] {
            assert!(text.contains(part), "{part}: {text}");
        }
        let checked = check(&w.ctx(), &w.store, &jane, &state, got.code).await.unwrap();
        let Ok(Checked::Right(right)) = settle(&w.store, checked).await else { unreachable!("refused") };
        assert_eq!(right.action(), action);
        assert!(approve(&w, &jane, Some((&right).into()), &waiting).await.is_ok());
        assert_eq!(Mail::App { kind: "invite", to: "a", data: &row.data }.machine_code(), None);
    });
}
