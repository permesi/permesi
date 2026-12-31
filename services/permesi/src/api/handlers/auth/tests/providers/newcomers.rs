//! People without an account here who come in with Google: who is let in, into what, and what is left
//! after a rule goes away. A refusal never identifies an existing address or stores a new account.

use super::super::webauthn_exchange::Authenticator;
use super::*;
use crate::api::handlers::auth::{
    authority_guard::{AuthorityGuard, Policy},
    providers::entry,
    storage,
};
use crate::oauth::authorization::storage::access_allowed;

pub(super) const ALICE: &str = "200000000000000000001";
pub(super) const BOB: &str = "200000000000000000002";
pub(super) const DONE: &str = "https://permesi.dev/login?provider=done";

pub(super) fn gmail(address: &str) -> Value {
    json!({"email":address,"email_verified":true})
}

pub(super) fn company(address: &str) -> Value {
    json!({"email":address,"email_verified":true,"hd":"company.example"})
}

/// A field of an answer, or `null`.
fn at(answer: &Value, pointer: &str) -> Value {
    answer.pointer(pointer).cloned().unwrap_or_default()
}

impl Lab {
    /// Signs in as `subject` with these claims about the address, without any session before.
    pub(super) async fn enter(&self, subject: &str, about: &Value) -> Result<Landing> {
        let trip = self.leave(LOGIN).await?;
        self.arrive(&trip, subject, about).await
    }

    pub(super) async fn arrive(
        &self,
        trip: &Trip,
        subject: &str,
        about: &Value,
    ) -> Result<Landing> {
        let mut said = claims(trip, subject)?;
        if let (Some(said), Some(about)) = (said.as_object_mut(), about.as_object()) {
            said.extend(about.clone());
        }
        self.google_says(token(&said)).await;
        self.land_as("none", Some(&trip.cookie), &trip.query()?)
            .await
    }

    pub(super) async fn enters(&self, subject: &str, about: &Value) -> Result<(Uuid, String)> {
        let landing = self.enter(subject, about).await?;
        assert_eq!(landing.location, DONE, "{about}");
        let user = sqlx::query_scalar("SELECT user_id FROM user_identities WHERE subject=$1")
            .bind(subject)
            .fetch_one(self.pool())
            .await?;
        Ok((user, landing.session.context("session")?))
    }

    pub(super) async fn stays_out(&self, subject: &str, about: &Value) -> Result<()> {
        self.refused_entry(subject, about, "not_connected").await
    }

    /// A rejected callback must not leave a user or session behind.
    async fn refused_entry(&self, subject: &str, about: &Value, code: &str) -> Result<()> {
        let before = self.count("SELECT count(*) FROM users").await?;
        let sessions = self.count("SELECT count(*) FROM user_sessions").await?;
        self.enter(subject, about).await?.refused("/login", code);
        assert_eq!(self.count("SELECT count(*) FROM users").await?, before);
        assert_eq!(
            self.count("SELECT count(*) FROM user_sessions").await?,
            sessions
        );
        Ok(())
    }

    pub(super) async fn rule(
        &self,
        application: Option<Uuid>,
        kind: &str,
        value: &str,
    ) -> Result<Uuid> {
        Ok(sqlx::query_scalar(
            "INSERT INTO entry_rules (provider,application_id,kind,value) VALUES ('google',$1,$2,$3)
             RETURNING id",
        )
        .bind(application)
        .bind(kind)
        .bind(value)
        .fetch_one(self.pool())
        .await?)
    }

    pub(super) async fn application(&self, name: &str, access: &str) -> Result<Uuid> {
        Ok(sqlx::query_scalar(
            "INSERT INTO applications (name,access,issuer,created_by)
             VALUES ($1,$2,'https://issuer.test',$3) RETURNING id",
        )
        .bind(name)
        .bind(access)
        .bind(self.f.user)
        .fetch_one(self.pool())
        .await?)
    }

    async fn may_use(&self, application: Uuid, user: Uuid) -> Result<bool> {
        Ok(access_allowed(&mut self.pool().begin().await?, application, user).await?)
    }

    async fn lives(&self, session: &str) -> Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM user_sessions WHERE session_hash=$1 AND expires_at>NOW())",
        )
        .bind(hash_session_token(session))
        .fetch_one(self.pool())
        .await?)
    }

    async fn end_lost_entry(&self) -> Result<i64> {
        self.count("SELECT end_lost_entry()").await
    }
}

/// Without a setting nothing changes: Google is not even asked for an address, and one it sends
/// anyway leads nowhere.
#[tokio::test]
async fn newcomers_need_an_operator_who_lets_them_in() -> Result<()> {
    let lab = Lab::new().await?;
    let people = lab.count("SELECT count(*) FROM users").await?;
    let trip = lab.leave(LOGIN).await?;
    assert_eq!(trip.sent("scope")?, "openid");
    lab.arrive(&trip, ALICE, &gmail("alice@gmail.com"))
        .await?
        .refused("/login", "no_new_people");
    assert_eq!(lab.count("SELECT count(*) FROM users").await?, people);

    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let trip = lab.leave(LOGIN).await?;
    assert_eq!(trip.sent("scope")?, "openid email");
    for about in [
        json!({}),
        json!({"email":"alice@gmail.com"}),
        json!({"email":"alice@gmail.com","email_verified":false}),
        gmail("alice@elsewhere.example"),
    ] {
        lab.refused_entry(ALICE, &about, "unverified_address")
            .await?;
    }
    lab.stays_out(ALICE, &company(EMAIL)).await?;

    let (user, session) = lab.enters(ALICE, &gmail("Alice@gmail.com")).await?;
    let (address, bare, never_confirmed): (String, bool, bool) = sqlx::query_as(
        "SELECT u.email::text,u.opaque_registration_record IS NULL,s.local_auth_at IS NULL
         FROM users u JOIN user_sessions s ON s.user_id=u.id WHERE s.session_hash=$1",
    )
    .bind(hash_session_token(&session))
    .fetch_one(lab.pool())
    .await?;
    assert_eq!(address, "alice@gmail.com");
    assert!(bare && never_confirmed);

    // The same person with a new address, and a stranger with the old one.
    let (again, _) = lab.enters(ALICE, &gmail("alice.new@gmail.com")).await?;
    assert_eq!(again, user);
    let (other, _) = lab.enters(BOB, &gmail("alice@gmail.com")).await?;
    assert_ne!(other, user);
    // An address that belongs to somebody here stays theirs.
    lab.stays_out(ALICE, &gmail("alice@gmail.com")).await?;
    // Without an address Google no longer answers for them.
    lab.refused_entry(ALICE, &json!({}), "unverified_address")
        .await
}

/// Runs one sign-in and returns the line that says why it was refused. Another thread, where nobody
/// reads the log, refuses the same sign-in first, as other tests do at any time.
async fn logged_refusal(lab: &Arc<Lab>, subject: &str, about: &Value) -> Result<String> {
    use std::{io, sync::Mutex};
    use tracing::instrument::WithSubscriber as _;
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut log = self.0.lock().map_err(|_| io::ErrorKind::Other)?;
            log.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let log = Log::default();
    let writer = log.clone();
    // While only one subscriber exists, tracing asks the thread that logs an event first whether anybody
    // wants it, and remembers the answer for all threads. With a second one it asks both of them.
    let [subscriber, _second] = [writer.clone(), writer].map(|writer| {
        tracing::Dispatch::new(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        )
    });
    let expected = if about.get("email").is_none() {
        "no_new_people"
    } else {
        "not_connected"
    };
    let (elsewhere, who, said) = (Arc::clone(lab), subject.to_owned(), about.clone());
    tokio::spawn(async move { elsewhere.refused_entry(&who, &said, expected).await }).await??;
    lab.refused_entry(subject, about, expected)
        .with_subscriber(subscriber)
        .await?;
    let written = log.0.lock().map_err(|_| anyhow!("log"))?.clone();
    let written = String::from_utf8(written)?;
    let mut lines = written.lines().filter(|line| line.contains("refused, "));
    let line = lines.next().context("no reason in the log")?.to_owned();
    assert_eq!(lines.next(), None, "more than one reason");
    for private in ["gmail.com", subject] {
        assert!(!written.contains(private), "{written}");
    }
    Ok(line)
}

/// The page never says why somebody can't sign in, so the log has to, and without naming them.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn refused_people_leave_a_reason_in_the_log() -> Result<()> {
    let lab = Arc::new(Lab::new().await?);
    let alice = gmail("alice@gmail.com");
    // Google isn't asked for an address yet, so it sends none.
    let reason = logged_refusal(&lab, ALICE, &json!({})).await?;
    assert!(reason.contains("nobody connected this account"), "{reason}");

    lab.run("UPDATE identity_providers SET new_people='listed'")
        .await?;
    let reason = logged_refusal(&lab, ALICE, &alice).await?;
    assert!(reason.contains("no rule lets this address in"), "{reason}");

    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let (user, _) = lab.enters(ALICE, &alice).await?;
    let reason = logged_refusal(&lab, BOB, &alice).await?;
    assert!(reason.contains("already has an account"), "{reason}");

    sqlx::query("UPDATE users SET status='disabled' WHERE id=$1")
        .bind(user)
        .execute(lab.pool())
        .await?;
    let reason = logged_refusal(&lab, ALICE, &alice).await?;
    assert!(reason.contains("suspended"), "{reason}");
    Ok(())
}

/// Somebody may have registered the address of another person in advance and wait for the mail to be
/// confirmed. Nothing of that is left after the owner's first click.
#[tokio::test]
async fn newcomer_replaces_a_signup_nobody_confirmed() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let waiting: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email,opaque_registration_record) VALUES ('alice@gmail.com','\\x01')
         RETURNING id",
    )
    .fetch_one(lab.pool())
    .await?;
    let (user, _) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    assert_ne!(user, waiting);
    let bare = "SELECT count(*) FROM users WHERE opaque_registration_record IS NULL";
    assert_eq!(lab.count(bare).await?, 1);
    // A signup that would have become the operator is not taken away.
    lab.run(
        "INSERT INTO users (email,opaque_registration_record) VALUES ('bob@gmail.com','\\x01')",
    )
    .await?;
    lab.run(
        "INSERT INTO platform_operators (user_id) SELECT id FROM users WHERE email='bob@gmail.com'",
    )
    .await?;
    lab.stays_out(BOB, &gmail("bob@gmail.com")).await
}

/// Two first clicks at once make one account, and both are signed in.
#[tokio::test]
async fn newcomer_who_clicks_twice_gets_one_account() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let (first, second) = (lab.leave(LOGIN).await?, lab.leave(LOGIN).await?);
    // Both round trips derive their own nonce, so the stand-in answers one after the other, and a
    // lock keeps the first transaction waiting until the second one is there too.
    let mut gate = lab.pool().begin().await?;
    sqlx::query("SELECT FROM identity_providers FOR UPDATE")
        .execute(&mut *gate)
        .await?;
    let release = async {
        super::super::opaque_exchange::wait_for_lock(lab.pool(), "INSERT INTO users").await?;
        gate.commit().await?;
        anyhow::Ok(())
    };
    let about = gmail("alice@gmail.com");
    let both = async {
        let mut said = Vec::new();
        for trip in [&first, &second] {
            let mut claims = claims(trip, ALICE)?;
            if let (Some(claims), Some(about)) = (claims.as_object_mut(), about.as_object()) {
                claims.extend(about.clone());
            }
            said.push(claims);
        }
        lab.google.reset().await;
        for (trip, claims) in [&first, &second].into_iter().zip(&said) {
            Mock::given(method("POST"))
                .and(wiremock::matchers::body_string_contains(format!(
                    "code={}",
                    trip.sent("state")?
                )))
                .respond_with(token(claims))
                .mount(&lab.google)
                .await;
        }
        let query = |trip: &Trip| -> Result<String> {
            Ok(trip.query_with("https%3A%2F%2Faccounts.google.com")?
                + "&code="
                + trip.sent("state")?)
        };
        let (one, two) = (query(&first)?, query(&second)?);
        tokio::try_join!(
            lab.land_as("none", Some(&first.cookie), &one),
            lab.land_as("none", Some(&second.cookie), &two),
        )
    };
    let ((one, two), ()) = tokio::try_join!(both, release)?;
    assert_eq!((one.location.as_str(), two.location.as_str()), (DONE, DONE));
    assert_eq!(lab.count("SELECT count(*) FROM user_origins").await?, 1);
    let bare = "SELECT count(*) FROM users WHERE opaque_registration_record IS NULL";
    assert_eq!(lab.count(bare).await?, 1);
    Ok(())
}

/// "Only alice@gmail.com may use this application."
#[tokio::test]
async fn application_rule_lets_one_address_into_one_application() -> Result<()> {
    let lab = Lab::new().await?;
    let app = lab.application("App", "assigned").await?;
    let other = lab.application("Other", "assigned").await?;
    let open = lab.application("Open", "everyone").await?;
    let rule = lab.rule(Some(app), "address", "alice@gmail.com").await?;
    lab.stays_out(BOB, &gmail("bob@gmail.com")).await?;
    assert_eq!(
        lab.count("SELECT count(*) FROM entry_rules WHERE subject IS NULL")
            .await?,
        1,
        "a refused person never takes a rule"
    );
    let (alice, session) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    assert!(lab.may_use(app, alice).await?);
    assert!(!lab.may_use(other, alice).await?);
    assert!(!lab.may_use(open, alice).await?, "one application only");
    assert!(lab.may_use(open, lab.f.user).await?);

    // The address went to somebody else, who gets neither the account nor the rule.
    lab.run("UPDATE users SET email='moved@gmail.com' WHERE email='alice@gmail.com'")
        .await?;
    lab.stays_out(BOB, &gmail("alice@gmail.com")).await?;
    lab.enters(ALICE, &gmail("alice@gmail.com")).await?;

    // A block of the person wins over the rule, and nothing else lets her in.
    let block = "INSERT INTO application_users (application_id,user_id,status,assigned_by)
                 SELECT id,$1,'blocked',$2 FROM applications WHERE name='App'";
    sqlx::query(block)
        .bind(alice)
        .bind(lab.f.user)
        .execute(lab.pool())
        .await?;
    assert!(!lab.may_use(app, alice).await?);
    lab.stays_out(ALICE, &gmail("alice@gmail.com")).await?;
    assert_eq!(lab.end_lost_entry().await?, 1);
    assert!(!lab.lives(&session).await?);
    assert_eq!(lab.end_lost_entry().await?, 0, "only once");

    // Without the block she is back; without the rule she is not.
    lab.run("DELETE FROM application_users").await?;
    let (_, session) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    assert_eq!(lab.end_lost_entry().await?, 0);
    assert!(lab.lives(&session).await?);
    sqlx::query("DELETE FROM entry_rules WHERE id=$1")
        .bind(rule)
        .execute(lab.pool())
        .await?;
    lab.stays_out(ALICE, &gmail("alice@gmail.com")).await?;
    // The regular cleanup ends what a failed change left.
    lab.run("SELECT cleanup_expired_tokens()").await?;
    assert!(!lab.lives(&session).await?);

    // Somebody an operator allows by name comes in without any rule left.
    sqlx::query(
        "INSERT INTO application_users (application_id,user_id,status,assigned_by) VALUES ($1,$2,'allowed',$3)",
    )
    .bind(other)
    .bind(alice)
    .bind(lab.f.user)
    .execute(lab.pool())
    .await?;
    lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    assert!(lab.may_use(other, alice).await? && !lab.may_use(app, alice).await?);
    Ok(())
}

/// People of a company sign in with it and nothing else, and again after the set time.
#[tokio::test]
async fn company_account_depends_on_the_company() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='listed',company_hours=2")
        .await?;
    lab.rule(None, "domain", "company.example").await?;
    let open = lab.application("Open", "everyone").await?;
    // The company behind the account counts, not what follows the @.
    lab.refused_entry(ALICE, &gmail("alice@company.example"), "unverified_address")
        .await?;
    for about in [
        json!({"email":"alice@company.example","email_verified":true,"hd":"sub.company.example"}),
        json!({"email":"alice@company.example","email_verified":true,"hd":"company.example.org"}),
    ] {
        lab.stays_out(ALICE, &about).await?;
    }
    let (alice, session) = lab.enters(ALICE, &company("alice@company.example")).await?;
    assert!(lab.may_use(open, alice).await?);
    let capped: bool = sqlx::query_scalar(
        "SELECT expires_at BETWEEN NOW()+INTERVAL '119 minutes' AND NOW()+INTERVAL '2 hours'
         FROM user_sessions WHERE user_id=$1",
    )
    .bind(alice)
    .fetch_one(lab.pool())
    .await?;
    assert!(capped);

    // No other way in: no password, and neither a passkey nor another provider signs in.
    assert!(!entry::own_sign_in_allowed(lab.pool(), alice).await?);
    let password = sqlx::query("UPDATE users SET opaque_registration_record='\\x01' WHERE id=$1")
        .bind(alice)
        .execute(lab.pool())
        .await;
    assert!(password.is_err());
    lab.run("UPDATE user_sessions SET local_auth_at=NOW()")
        .await?;
    let callback = callback_with(&lab, &session).await?;
    assert_eq!(callback, StatusCode::CONFLICT);

    // A shorter limit applies to the session she has.
    lab.run("UPDATE identity_providers SET company_hours=1")
        .await?;
    lab.end_lost_entry().await?;
    let shorter = "SELECT count(*) FROM user_sessions s JOIN user_origins USING (user_id)
                   WHERE s.expires_at<=NOW()+INTERVAL '1 hour'";
    assert_eq!(lab.count(shorter).await?, 1);
    // The time is over: applications stop too, until she signs in again.
    lab.run("UPDATE user_origins SET confirmed_at=NOW()-INTERVAL '61 minutes'")
        .await?;
    assert!(!lab.may_use(open, alice).await?);
    lab.end_lost_entry().await?;
    assert!(!lab.lives(&session).await?);
    lab.enters(ALICE, &company("alice@company.example")).await?;
    assert!(lab.may_use(open, alice).await?);
    // She left, and uses the same Google account without the company.
    lab.stays_out(ALICE, &gmail("alice@gmail.com")).await
}

async fn callback_with(lab: &Lab, session: &str) -> Result<StatusCode> {
    let f = &lab.f;
    let answer = call(&f.router, session, &f.admission, "POST", CONNECTION, None).await?;
    Ok(answer.0)
}

/// A personal account that a domain rule meets later keeps out of the application: it may have a
/// passkey that would still work after the person left.
#[tokio::test]
async fn domain_rule_never_applies_to_a_personal_account() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let app = lab.application("App", "assigned").await?;
    let (alice, _) = lab.enters(ALICE, &company("alice@company.example")).await?;
    lab.rule(Some(app), "domain", "company.example").await?;
    assert!(!lab.may_use(app, alice).await?);
    let (bob, _) = lab.enters(BOB, &company("bob@company.example")).await?;
    assert!(lab.may_use(app, bob).await?);
    assert!(entry::own_sign_in_allowed(lab.pool(), alice).await?);
    assert!(!entry::own_sign_in_allowed(lab.pool(), bob).await?);
    // Nobody new may come in any more: Alice is out, whichever way she tries.
    lab.run("UPDATE identity_providers SET new_people='nobody'")
        .await?;
    assert!(!entry::own_sign_in_allowed(lab.pool(), alice).await?);
    lab.stays_out(ALICE, &company("alice@company.example"))
        .await?;
    lab.enters(BOB, &company("bob@company.example")).await?;
    Ok(())
}

/// The first passkey rests on the sign-in a moment ago, in that session only, and nothing else does.
#[tokio::test]
async fn first_passkey_needs_the_session_that_just_began() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    // An address that this instance delivers mail to.
    let about = json!({"email":"alice@example.com","email_verified":true,"hd":"example.com"});
    let (alice, old) = lab.enters(ALICE, &about).await?;
    lab.run("UPDATE user_sessions SET created_at=NOW()-INTERVAL '11 minutes',auth_time=NOW()-INTERVAL '11 minutes' WHERE local_auth_at IS NULL")
        .await?;
    let (_, new) = lab.enters(ALICE, &about).await?;
    let first = |session: String| {
        let pool = lab.pool().clone();
        async move { entry::first_credential_allowed(&pool, alice, &hash_session_token(&session)).await }
    };
    assert!(first(new.clone()).await?);
    assert!(!first(old.clone()).await?, "another session of the account");
    assert!(
        !first(lab.f.token.clone()).await?,
        "somebody else's session"
    );
    let router = service_utils::request_id::with_request_correlation(lab.f.router.clone());
    let ask = async |session: &str, method: &str, path: &str| -> Result<StatusCode> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(COOKIE, format!("__Host-permesi_session={session}"))
            .header("X-Permesi-Zero-Token", &lab.f.admission)
            .header("Origin", "https://permesi.dev")
            .body(Body::empty())?;
        Ok(router.clone().oneshot(request).await?.status())
    };
    let options = "/v1/me/webauthn/register/options";
    assert_eq!(ask(&new, "POST", options).await?, StatusCode::OK);
    assert_eq!(ask(&old, "POST", options).await?, StatusCode::UNAUTHORIZED);
    // Everything else still needs a password or passkey of the account.
    for (method, path) in [("POST", CONNECTION), ("DELETE", CONNECTION)] {
        let status = ask(&new, method, path).await?;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    // Her browser makes it, and she gets a mail, because only Google vouched for her.
    let send = async |path: &str, body: String| -> Result<(StatusCode, Value)> {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header(COOKIE, format!("__Host-permesi_session={new}"))
            .header("X-Permesi-Zero-Token", &lab.f.admission)
            .header("Origin", "https://permesi.dev")
            .header("Content-Type", "application/json")
            .body(Body::from(body))?;
        let response = router.clone().oneshot(request).await?;
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 65536).await?;
        Ok((status, serde_json::from_slice(&body)?))
    };
    let notices = "SELECT count(*) FROM email_outbox WHERE purpose='security_notice'";
    let before = lab.count(notices).await?;
    let (_, start) = send(options, String::new()).await?;
    let key = Authenticator::for_host("permesi.dev")?;
    let answer = key.register(&at(&start, "/challenge"))?;
    let body = json!({"reg_id": at(&start, "/reg_id"), "response": answer});
    let (status, stored) = send("/v1/me/webauthn/register/finish", body.to_string()).await?;
    assert_eq!(
        (status, at(&stored, "/stored")),
        (StatusCode::OK, json!(true))
    );
    assert_eq!(lab.count(notices).await?, before + 1);
    // Once there is one, it confirms the next.
    assert!(!first(new.clone()).await?);
    assert_eq!(ask(&new, "POST", options).await?, StatusCode::UNAUTHORIZED);
    Ok(())
}

/// A provider that somebody connected later vouches for the sign-in, not for a first passkey. Without
/// this it could give itself lasting access while the owner signs in with the first one.
#[tokio::test]
async fn first_passkey_needs_the_provider_the_account_came_from() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    lab.run("INSERT INTO identity_providers (provider,client_id,client_secret,enabled) VALUES ('github','x','vault:v1:y',TRUE)")
        .await?;
    let (alice, _) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    // While she counts as somebody who came with GitHub, Google is the provider connected later.
    lab.run("UPDATE user_origins SET provider='github'").await?;
    lab.run("UPDATE identity_providers SET new_people='anyone' WHERE provider='github'")
        .await?;
    let (_, second) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    upsert_mfa_state(lab.pool(), alice, MfaState::Enabled, None).await?;
    let (_, unfinished) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    lab.run("UPDATE user_origins SET provider='google'").await?;
    let (_, own) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    for (session, allowed) in [(second, false), (unfinished, false), (own, true)] {
        let hash = hash_session_token(&session);
        let first = entry::first_credential_allowed(lab.pool(), alice, &hash).await?;
        assert_eq!(first, allowed);
    }
    Ok(())
}

/// Nobody can take away their own last way in, whatever they removed before.
#[tokio::test]
async fn only_way_in_cannot_be_disconnected() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let (alice, session) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    // A passkey confirmed the session and was removed since.
    lab.run("UPDATE user_sessions SET local_auth_at=NOW()")
        .await?;
    let f = &lab.f;
    let disconnect = || {
        call(
            &f.router,
            &session,
            &f.admission,
            "DELETE",
            CONNECTION,
            None,
        )
    };
    assert_eq!(disconnect().await?.0, StatusCode::CONFLICT);
    // Another connection helps only while operators leave its provider on.
    lab.run("INSERT INTO identity_providers (provider,client_id,client_secret,enabled) VALUES ('github','x','vault:v1:y',FALSE)")
        .await?;
    lab.run("INSERT INTO user_identities (user_id,provider,subject) SELECT user_id,'github','1' FROM user_origins")
        .await?;
    assert_eq!(disconnect().await?.0, StatusCode::CONFLICT);
    let connected = "SELECT count(*) FROM user_identities WHERE provider='google'";
    assert_eq!(lab.count(connected).await?, 1);
    sqlx::query("UPDATE users SET opaque_registration_record='\\x01' WHERE id=$1")
        .bind(alice)
        .execute(lab.pool())
        .await?;
    assert_eq!(disconnect().await?.0, StatusCode::NO_CONTENT);
    assert_eq!(lab.count(connected).await?, 0);
    Ok(())
}

/// A session counts only while the rules allow it, also before anything deleted it.
#[tokio::test]
async fn session_ends_with_the_rule_and_the_time_of_the_company() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='listed',company_hours=2")
        .await?;
    let rule = lab.rule(None, "domain", "company.example").await?;
    let (alice, session) = lab.enters(ALICE, &company("alice@company.example")).await?;
    let f = &lab.f;
    let ask = || call(&f.router, &session, &f.admission, "GET", "/v1/me", None);
    assert_eq!(ask().await?.0, StatusCode::OK);
    lab.run("UPDATE user_origins SET confirmed_at=NOW()-INTERVAL '61 minutes'")
        .await?;
    assert_eq!(ask().await?.0, StatusCode::OK);
    lab.run("UPDATE identity_providers SET company_hours=1")
        .await?;
    assert_eq!(ask().await?.0, StatusCode::UNAUTHORIZED);
    lab.run("UPDATE identity_providers SET company_hours=2")
        .await?;
    assert_eq!(ask().await?.0, StatusCode::OK);
    sqlx::query("DELETE FROM entry_rules WHERE id=$1")
        .bind(rule)
        .execute(lab.pool())
        .await?;
    assert_eq!(ask().await?.0, StatusCode::UNAUTHORIZED);
    // The same for a change that had passed that question before the rule went away.
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, format!("__Host-permesi_session={session}").parse()?);
    let late = AuthorityGuard::acquire(lab.pool(), &headers, alice, Policy::Full, 1000).await;
    assert_eq!(late.err(), Some(StatusCode::UNAUTHORIZED));
    Ok(())
}

/// A passkey stays while the only provider that is connected is turned off.
#[tokio::test]
async fn only_passkey_stays_while_the_provider_is_off() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let (_, session) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    lab.run("UPDATE user_sessions SET local_auth_at=NOW()")
        .await?;
    lab.run("INSERT INTO passkeys (credential_id,user_id,passkey_data) SELECT '\\x01',user_id,'{}' FROM user_origins")
        .await?;
    let f = &lab.f;
    let path = "/v1/me/webauthn/credentials/AQ";
    let router = service_utils::request_id::with_request_correlation(f.router.clone());
    let remove = || call(&router, &session, &f.admission, "DELETE", path, None);
    lab.run("UPDATE identity_providers SET enabled=FALSE")
        .await?;
    assert_eq!(remove().await?.0, StatusCode::CONFLICT);
    assert_eq!(lab.count("SELECT count(*) FROM passkeys").await?, 1);
    lab.run("UPDATE identity_providers SET enabled=TRUE")
        .await?;
    assert_eq!(remove().await?.0, StatusCode::NO_CONTENT);
    Ok(())
}

/// A sign-in locks the account and then the settings. Removing the rule at that moment does not
/// block it, and the session it is about to store never counts.
#[tokio::test]
async fn removing_a_rule_waits_for_a_sign_in_that_is_under_way() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='listed'")
        .await?;
    let body = json!({"value":"alice@gmail.com"});
    let (_, rule) = lab.send("POST", RULES, Some(body)).await?;
    let (alice, _) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    let mut sign_in = lab.pool().begin().await?;
    sqlx::query("SELECT FROM users WHERE id=$1 FOR NO KEY UPDATE")
        .bind(alice)
        .execute(&mut *sign_in)
        .await?;
    let id = at(&rule, "/id");
    let path = format!("{RULES}/{}", id.as_str().context("id")?);
    let finish = async {
        super::super::opaque_exchange::wait_for_lock(lab.pool(), super::lost::HELD).await?;
        sqlx::query("SELECT FROM identity_providers WHERE provider='google' FOR SHARE NOWAIT")
            .execute(&mut *sign_in)
            .await?;
        sqlx::query("INSERT INTO user_sessions (user_id,session_hash,expires_at) VALUES ($1,$2,NOW()+INTERVAL '1 hour')")
            .bind(alice)
            .bind(vec![7_u8; 32])
            .execute(&mut *sign_in)
            .await?;
        sign_in.commit().await?;
        anyhow::Ok(())
    };
    let (removed, finished) = tokio::join!(lab.send("DELETE", &path, None), finish);
    finished?;
    assert_eq!(removed?.0, StatusCode::NO_CONTENT);
    let hers = "SELECT count(*) FROM user_sessions JOIN user_origins USING (user_id)
                WHERE session_allowed(user_id)";
    assert_eq!(lab.count(hers).await?, 0);
    Ok(())
}

/// A sign-in that waits for the second factor ends with the company's time too.
#[tokio::test]
async fn unfinished_company_sign_in_ends_with_the_time_of_the_company() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='listed',company_hours=2")
        .await?;
    lab.rule(None, "domain", "company.example").await?;
    let (alice, _) = lab.enters(ALICE, &company("alice@company.example")).await?;
    lab.run("UPDATE user_origins SET confirmed_at=NOW()-INTERVAL '55 minutes'")
        .await?;
    let limited = "SELECT (SELECT count(*) FROM user_mfa_challenge_sessions)
        +(SELECT count(*) FROM user_mfa_bootstrap_sessions)";
    let begin = async || -> Result<()> {
        storage::insert_mfa_challenge_session(lab.pool(), alice, 900).await?;
        storage::insert_mfa_bootstrap_session(lab.pool(), alice, 900).await?;
        Ok(())
    };
    begin().await?;
    lab.end_lost_entry().await?;
    assert_eq!(lab.count(limited).await?, 2);
    // A shorter time ends them, and new ones are no longer than what is left of it.
    lab.run("UPDATE identity_providers SET company_hours=1")
        .await?;
    lab.end_lost_entry().await?;
    assert_eq!(lab.count(limited).await?, 0);
    begin().await?;
    let capped = "SELECT count(*) FROM (SELECT expires_at FROM user_mfa_challenge_sessions
        UNION ALL SELECT expires_at FROM user_mfa_bootstrap_sessions) s
        WHERE expires_at<=NOW()+INTERVAL '5 minutes'";
    assert_eq!(lab.count(capped).await?, 2);
    Ok(())
}

/// Where a second factor is required, somebody new sets it up after the first click.
#[tokio::test]
async fn newcomer_can_set_up_a_required_second_factor() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let (alice, _) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    upsert_mfa_state(lab.pool(), alice, MfaState::RequiredUnenrolled, None).await?;
    let (_, limited) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    let hash = hash_session_token(&limited);
    assert!(entry::first_credential_allowed(lab.pool(), alice, &hash).await?);
    // With a password of her own, that has to come first.
    sqlx::query("UPDATE users SET opaque_registration_record='\\x01' WHERE id=$1")
        .bind(alice)
        .execute(lab.pool())
        .await?;
    assert!(!entry::first_credential_allowed(lab.pool(), alice, &hash).await?);
    lab.enter(ALICE, &gmail("alice@gmail.com"))
        .await?
        .refused("/login", "password_needed");
    Ok(())
}

const RULES: &str = "/v1/admin/providers/google/rules";

/// The routes: who may change rules, what they accept, and that removing one ends what it gave.
#[tokio::test]
async fn entry_rules_are_for_operators_and_take_effect_at_once() -> Result<()> {
    let lab = Lab::new().await?;
    let app = lab.application("App", "assigned").await?;
    let app_rules = format!("/v1/applications/{app}/rules");
    let alice = json!({"provider":"google","value":"Alice@gmail.com"});
    let (status, rule) = lab.send("POST", &app_rules, Some(alice.clone())).await?;
    assert_eq!(status, StatusCode::OK, "{rule}");
    assert_eq!(at(&rule, "/value"), "alice@gmail.com");
    assert_eq!(
        (at(&rule, "/kind"), at(&rule, "/used")),
        (json!("address"), json!(false))
    );
    let (_, again) = lab.send("POST", &app_rules, Some(alice)).await?;
    assert_eq!(again, rule, "adding it twice changes nothing");
    for (path, body, expected) in [
        (
            app_rules.as_str(),
            json!({"provider":"google","value":EMAIL}),
            "account_exists",
        ),
        (RULES, json!({"value":EMAIL}), "account_exists"),
        (RULES, json!({"value":"@gmail.com"}), "public_domain"),
        (RULES, json!({"value":"alice"}), "invalid_entry_rule"),
        (
            "/v1/admin/providers/github/rules",
            json!({"value":"@company.example"}),
            "provider_confirms_no_addresses",
        ),
    ] {
        let (status, body) = lab.send("POST", path, Some(body)).await?;
        assert!(status.is_client_error());
        assert!(body.to_string().contains(expected), "{expected}: {body}");
    }

    let (person, session) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    let (_, listed) = lab.send("GET", &app_rules, None).await?;
    assert_eq!(at(&listed, "/0/used"), true);
    // She is no operator.
    let f = &lab.f;
    for (method, path, body) in [
        ("GET", app_rules.as_str(), None),
        ("GET", RULES, None),
        ("POST", RULES, Some(json!({"value":"@company.example"}))),
        (
            "POST",
            app_rules.as_str(),
            Some(json!({"provider":"google","value":"bob@gmail.com"})),
        ),
    ] {
        let answer = call(&f.router, &session, &f.admission, method, path, body).await?;
        assert_eq!(answer.0, StatusCode::FORBIDDEN, "{method} {path}");
    }

    // A rule can only be removed where it belongs.
    let id = at(&rule, "/id");
    let id = id.as_str().context("id")?;
    let other = lab.application("Other", "assigned").await?;
    for path in [
        format!("{RULES}/{id}"),
        format!("/v1/applications/{other}/rules/{id}"),
    ] {
        assert_eq!(
            lab.send("DELETE", &path, None).await?.0,
            StatusCode::NOT_FOUND
        );
    }
    assert!(lab.lives(&session).await?);
    let path = format!("{app_rules}/{id}");
    assert_eq!(
        lab.send("DELETE", &path, None).await?.0,
        StatusCode::NO_CONTENT
    );
    assert!(!lab.lives(&session).await?);
    assert!(!lab.may_use(app, person).await?);
    let noted: Vec<String> = sqlx::query_scalar(
        "SELECT action||' '||value FROM entry_rule_audit_log ORDER BY created_at",
    )
    .fetch_all(lab.pool())
    .await?;
    assert_eq!(noted, ["add alice@gmail.com", "remove alice@gmail.com"]);
    Ok(())
}

/// The setting of the provider, and what happens to people when it changes.
#[tokio::test]
async fn provider_setting_decides_who_comes_in() -> Result<()> {
    let lab = Lab::new().await?;
    let set = |entry: Value| {
        let body = json!({"enabled":true,"client_id":CLIENT_ID,"entry":entry});
        lab.send("PUT", SETTINGS, Some(body))
    };
    let (_, stored) = lab.configure(true).await?;
    assert_eq!(
        at(&stored, "/entry"),
        json!({"new_people":"nobody","company_hours":24})
    );
    assert_eq!(
        at(&stored, "/signup"),
        json!({"mode":"public","allowed_domains":[]})
    );
    for wrong in [
        json!({"new_people":"anyone","company_hours":0}),
        json!({"new_people":"anyone","company_hours":721}),
        json!({"new_people":"everybody","company_hours":24}),
        json!({"new_people":"anyone"}),
    ] {
        assert!(set(wrong.clone()).await?.0.is_client_error(), "{wrong}");
    }
    let anyone = json!({"new_people":"anyone","company_hours":12});
    assert_eq!(at(&set(anyone.clone()).await?.1, "/entry"), anyone);
    // Saving without them keeps them.
    assert_eq!(at(&lab.configure(true).await?.1, "/entry"), anyone);
    let (_, session) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    let (_, bobs) = lab.enters(BOB, &gmail("bob@gmail.com")).await?;
    // Alice is on the list before it counts, although she has an account already.
    let body = json!({"value":"alice@gmail.com"});
    assert_eq!(lab.send("POST", RULES, Some(body)).await?.0, StatusCode::OK);
    set(json!({"new_people":"listed","company_hours":12})).await?;
    assert!(!lab.lives(&bobs).await?);
    lab.stays_out(BOB, &gmail("bob@gmail.com")).await?;
    // Nobody has used the entry yet; her next sign-in does.
    assert!(!lab.lives(&session).await?);
    lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    let github = json!({"enabled":true,"client_id":"x","client_secret":"y","entry":{"new_people":"listed","company_hours":12}});
    let (status, _) = lab
        .send("PUT", "/v1/admin/providers/github", Some(github))
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    Ok(())
}

/// The service signs in to the database with few rights; the statements above must be among them.
#[tokio::test]
async fn newcomers_need_no_more_database_rights_than_the_service_has() -> Result<()> {
    let postgres = PostgresContainer::start("bridge").await?;
    postgres.wait_until_ready().await?;
    postgres.bootstrap().await?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&postgres.admin_dsn_for_db("permesi"))
        .await?;
    let operator: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email,opaque_registration_record,status)
         VALUES ('operator@example.test','\\x01','active') RETURNING id",
    )
    .fetch_one(&pool)
    .await?;
    let app: Uuid = sqlx::query_scalar(
        "INSERT INTO applications (name,access,issuer,created_by)
         VALUES ('App','assigned','https://issuer.test',$1) RETURNING id",
    )
    .bind(operator)
    .fetch_one(&pool)
    .await?;
    let revision: Uuid = sqlx::query_scalar(
        "INSERT INTO identity_providers (provider,client_id,client_secret,enabled)
         VALUES ('google','client','vault:v1:x',TRUE) RETURNING revision",
    )
    .fetch_one(&pool)
    .await?;
    entry::exercise(&pool, app, operator, revision).await
}
