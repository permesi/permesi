//! A provider that is open to anyone is no way around the signup form: whoever no operator named needs
//! a signup mode that accepts them, and the human check where one is on. Everybody else is left alone.

use super::{
    newcomers::{ALICE, BOB, DONE, company, gmail},
    *,
};
use crate::api::handlers::auth::{
    human_check::{HumanCheck, Mode},
    registration::Policy,
};
use wiremock::matchers::body_json;

const CAROL: &str = "200000000000000000003";
const DAVE: &str = "200000000000000000004";
const ANYONE: &str = "UPDATE identity_providers SET new_people='anyone'";

#[tokio::test]
async fn stranger_needs_a_signup_mode_that_accepts_the_address() -> Result<()> {
    let mut lab = Lab::new().await?;
    lab.run(ANYONE).await?;
    // She came while signup was open.
    let (alice, _) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;

    lab.restart(|auth| auth.with_signup_policy(Policy::default().closed()))?;
    lab.stays_out(BOB, &gmail("bob@gmail.com")).await?;
    assert_eq!(lab.count("SELECT count(*) FROM user_origins").await?, 1);
    let (again, _) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    assert_eq!(again, alice, "accounts that exist go on signing in");
    // An operator named these: an address, a company, and somebody for one application.
    lab.rule(None, "address", "bob@gmail.com").await?;
    lab.enters(BOB, &gmail("bob@gmail.com")).await?;
    lab.stays_out(CAROL, &company("carol@company.example"))
        .await?;
    lab.rule(None, "domain", "company.example").await?;
    lab.enters(CAROL, &company("carol@company.example")).await?;
    let app = lab.application("App", "assigned").await?;
    lab.stays_out(DAVE, &gmail("dave@gmail.com")).await?;
    lab.rule(Some(app), "address", "dave@gmail.com").await?;
    lab.run("UPDATE applications SET disabled_at=NOW()").await?;
    lab.stays_out(DAVE, &gmail("dave@gmail.com")).await?;
    lab.run("UPDATE applications SET disabled_at=NULL").await?;
    lab.enters(DAVE, &gmail("dave@gmail.com")).await?;

    // Restricted compares whole domains, as the form does.
    lab.restart(|auth| {
        auth.with_signup_policy(Policy::default().restricted(&["partner.example"]))
    })?;
    let hosted =
        |email: &str, domain: &str| json!({"email":email,"email_verified":true,"hd":domain});
    let subject = "200000000000000000005";
    lab.stays_out(subject, &gmail("erin@gmail.com")).await?;
    // The address counts, not the company that manages the account.
    lab.stays_out(subject, &hosted("erin@other.example", "partner.example"))
        .await?;
    lab.stays_out(
        subject,
        &hosted("erin@sub.partner.example", "partner.example"),
    )
    .await?;
    lab.enters(subject, &hosted("erin@partner.example", "partner.example"))
        .await?;
    Ok(())
}

/// The same public signup restrictions for every catalog entry, irrespective of proof source.
pub(super) fn refusals() -> [Policy; 3] {
    [
        Policy::default().closed(),
        Policy::default().restricted(&["other.example"]),
        Policy::default().refusing(&["partner.example"]),
    ]
}

/// Configure the real challenge decision without sending any visitor data.
pub(super) async fn challenge(
    lab: &Lab,
    url: String,
    mode: Mode,
    after: i64,
) -> Result<HumanCheck> {
    let check = HumanCheck::for_tests(url, after)?;
    mode.store(&mut *lab.pool().acquire().await?, lab.f.user)
        .await?;
    check.refresh(lab.pool()).await?;
    Ok(check)
}

/// Google and a stand-in for the provider of the check.
pub(super) struct Checked {
    pub(super) lab: Lab,
    turnstile: MockServer,
}

impl Checked {
    pub(super) async fn new(mode: Mode, automatic_after: i64) -> Result<Self> {
        let mut lab = Lab::new().await?;
        lab.run(ANYONE).await?;
        let turnstile = MockServer::start().await;
        let check = challenge(&lab, turnstile.uri(), mode, automatic_after).await?;
        let limiter = RateLimiter::postgres(
            lab.pool().clone(),
            RateLimitConfig::new(600, 100, 50),
            crate::api::handlers::auth::SubjectKey::derive(&[9; 32])?,
        );
        lab.restart(|auth| {
            auth.with_rate_limiter(limiter)
                .with_human_check(Some(check))
        })?;
        for (token, action) in [("good", "provider"), ("of-the-form", "signup")] {
            Mock::given(method("POST"))
                .and(body_json(json!({"secret":"test-secret","response":token})))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    json!({"success":true,"hostname":"permesi.dev","action":action,"error-codes":[]}),
                ))
                .mount(&turnstile)
                .await;
        }
        Ok(Self { lab, turnstile })
    }

    /// Starts as the page does, and returns the round trip or the reason for none.
    pub(super) async fn start(&self, body: &Value) -> Result<std::result::Result<Trip, String>> {
        let request = Request::builder()
            .method("POST")
            .uri(LOGIN)
            .header(CONTENT_TYPE, "application/json")
            .header("X-Permesi-Zero-Token", fitting_token(LOGIN)?)
            .body(Body::from(body.to_string()))?;
        let response = self.lab.f.router.clone().oneshot(request).await?;
        let status = response.status();
        let cookie = cookie(response.headers(), COOKIE_NAME);
        let body: Value = serde_json::from_slice(&to_bytes(response.into_body(), 65536).await?)?;
        if status == StatusCode::FORBIDDEN {
            assert!(body.pointer("/human_check/site_key").is_some(), "{body}");
            let code = body.pointer("/error/code").and_then(Value::as_str);
            return Ok(Err(code.context("code")?.to_owned()));
        }
        assert_eq!(status, StatusCode::OK);
        let url = url::Url::parse(body.get("url").and_then(Value::as_str).context("url")?)?;
        Ok(Ok(Trip {
            address: String::new(),
            cookie: cookie.context("cookie")?,
            session: "none".into(),
            sent: url.query_pairs().into_owned().collect(),
        }))
    }

    async fn asked(&self) -> usize {
        let requests = self.turnstile.received_requests().await;
        requests.map_or(0, |requests| requests.len())
    }
}

#[tokio::test]
async fn stranger_passes_the_human_check_and_nobody_else_is_asked() -> Result<()> {
    let c = Box::pin(Checked::new(Mode::Always, 0)).await?;
    let people = c.lab.count("SELECT count(*) FROM users").await?;
    let alice = gmail("alice@gmail.com");
    let sent_back = async |trip: &Trip| -> Result<()> {
        let landing = c.lab.arrive(trip, ALICE, &alice).await?;
        landing.refused("/login", "check_needed");
        assert_eq!(c.lab.count("SELECT count(*) FROM users").await?, people);
        Ok(())
    };
    // A token that comes without the question is not looked at, and is worth nothing.
    for unasked in [json!({}), json!({"challenge_token":"good"})] {
        let trip = c.start(&unasked).await?.map_err(|code| anyhow!(code))?;
        sent_back(&trip).await?;
    }
    assert_eq!(c.asked().await, 0);
    for (token, code) in [
        (None, "challenge_required"),
        (Some("of-the-form"), "challenge_failed"),
    ] {
        let refused = c
            .start(&json!({"new_account":true,"challenge_token":token}))
            .await?;
        assert_eq!(refused.err().as_deref(), Some(code));
    }
    let pending = "SELECT count(*) FROM provider_exchanges";
    assert_eq!(
        c.lab.count(pending).await?,
        0,
        "a refused start stores nothing"
    );

    let trip = c
        .start(&json!({"new_account":true,"challenge_token":"good"}))
        .await?
        .map_err(|code| anyhow!(code))?;
    let landing = c.lab.arrive(&trip, ALICE, &alice).await?;
    assert_eq!(landing.location, DONE);
    // The round trip is spent, and with it the check.
    c.lab
        .arrive(&trip, BOB, &gmail("bob@gmail.com"))
        .await?
        .refused("/login", "failed");

    // Somebody with an account, and somebody whom an operator named.
    let asked = c.asked().await;
    c.lab.enters(ALICE, &alice).await?;
    c.lab.rule(None, "address", "bob@gmail.com").await?;
    c.lab.enters(BOB, &gmail("bob@gmail.com")).await?;
    assert_eq!(c.asked().await, asked);
    Ok(())
}

/// Automatic counts strangers together with the signups of their network.
#[tokio::test]
async fn stranger_is_asked_once_the_network_sent_many() -> Result<()> {
    let c = Box::pin(Checked::new(Mode::Automatic, 2)).await?;
    c.lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    c.lab.enters(BOB, &gmail("bob@gmail.com")).await?;
    let trip = c.lab.leave(LOGIN).await?;
    c.lab
        .arrive(&trip, CAROL, &gmail("carol@gmail.com"))
        .await?
        .refused("/login", "check_needed");
    let trip = c
        .start(&json!({"new_account":true,"challenge_token":"good"}))
        .await?
        .map_err(|code| anyhow!(code))?;
    let landing = c
        .lab
        .arrive(&trip, CAROL, &gmail("carol@gmail.com"))
        .await?;
    assert_eq!(landing.location, DONE);
    c.lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    Ok(())
}
