//! People sign in with a server that operators added, through the routes of the browser. The server
//! signs its ID tokens; hostile answers must leave no session, account or connection behind.

use super::*;
use crate::api::handlers::auth::providers::fake::Signer;

const START: &str = "/v1/auth/provider/oidc_acme/login";
const RETURN: &str = "/v1/auth/provider/oidc_acme/callback";
const MINE: &str = "/v1/me/providers/oidc_acme";
const OTHER: &str = "https://other.example.test";
const DONE: &str = "https://permesi.dev/login?provider=done";
const TOKENS: &str = "/token.example.net/token";

fn staff(address: &str) -> Value {
    json!({"email":address,"email_verified":true})
}

impl Lab {
    /// Acme is stored with these changes, and `signer` has its keys from now on.
    async fn with_acme(changes: Value) -> Result<(Self, Signer)> {
        let lab = Self::recent().await?;
        let (status, body) = lab.add(changes).await?;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        Ok((lab, Signer::p256()?))
    }

    /// The server publishes the keys of `signer` and answers the next exchanges with `id_token`.
    async fn answers(&self, issuer: &str, signer: &Signer, id_token: &str) -> Result<()> {
        self.google.reset().await;
        let keys = json!({"keys":[signer.jwk("k")?]});
        Mock::given(method("GET"))
            .and(wiremock::matchers::path(
                format!("{issuer}/keys").replacen("https://", "/", 1),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(keys))
            .mount(&self.google)
            .await;
        Mock::given(method("POST"))
            .and(wiremock::matchers::path(TOKENS))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"access_token":"unused","id_token":id_token})),
            )
            .mount(&self.google)
            .await;
        Ok(())
    }

    async fn returns(&self, trip: &Trip) -> Result<Landing> {
        let query = format!("state={}&code=one-time", trip.sent("state")?);
        self.land_at(RETURN, "none", Some(&trip.cookie), &query)
            .await
    }

    /// Signs in with Acme without any session before.
    async fn come(&self, signer: &Signer, subject: &str, about: Value) -> Result<Landing> {
        let trip = self.leave(START).await?;
        let mut said = said(&trip, subject)?;
        merge(&mut said, about);
        self.answers(ISSUER, signer, &signed(signer, &said)?)
            .await?;
        self.returns(&trip).await
    }

    /// How many accounts, connections and sessions there are.
    async fn kept(&self) -> Result<Vec<i64>> {
        let mut counts = Vec::new();
        for table in [
            "SELECT count(*) FROM users",
            "SELECT count(*) FROM user_identities",
            "SELECT count(*) FROM user_sessions",
        ] {
            counts.push(self.count(table).await?);
        }
        Ok(counts)
    }

    async fn stays_away(&self, landing: &Landing, before: &[i64], error: &str) -> Result<()> {
        landing.refused("/login", error);
        assert_eq!(self.kept().await?, before, "{error}");
        Ok(())
    }
}

fn said(trip: &Trip, subject: &str) -> Result<Value> {
    let now = unix_now();
    Ok(
        json!({"iss":ISSUER,"aud":CLIENT_ID,"sub":subject,"iat":now,"exp":now+300,
        "nonce":trip.sent("nonce")?}),
    )
}

fn signed(signer: &Signer, claims: &Value) -> Result<String> {
    signer.sign("ES256", &json!({"alg":"ES256","kid":"k"}), claims)
}

/// Text without a usable signature: the last part is what `forge` makes of the first two.
fn forged(header: &Value, claims: &Value, forge: impl Fn(&[u8]) -> Vec<u8>) -> String {
    let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let text = format!("{}.{}", part(header), part(claims));
    let signature = URL_SAFE_NO_PAD.encode(forge(text.as_bytes()));
    format!("{text}.{signature}")
}

#[tokio::test]
async fn added_server_connects_and_signs_in() -> Result<()> {
    let (lab, signer) = Lab::with_acme(json!({"domains":[],"entry":null})).await?;
    let (_, list) = lab.send("GET", "/v1/auth/providers", None).await?;
    assert_eq!(
        list.pointer("/providers/0/provider"),
        Some(&json!("oidc_acme"))
    );
    assert_eq!(
        list.pointer("/providers/0/name"),
        Some(&json!("Acme Staff"))
    );
    assert_eq!(
        list.pointer("/providers/0/accepts_new_people"),
        Some(&json!(false))
    );

    // Somebody whom nobody knows here.
    let before = lab.kept().await?;
    let landing = lab.come(&signer, "7", staff("ann@acme.example")).await?;
    lab.stays_away(&landing, &before, "no_new_people").await?;

    let trip = lab.leave(MINE).await?;
    assert_eq!(trip.address, format!("{ISSUER}/auth"));
    assert_eq!(trip.sent("scope")?, "openid");
    assert_eq!(trip.sent("code_challenge_method")?, "S256");
    let id_token = signed(&signer, &said(&trip, "7")?)?;
    lab.answers(ISSUER, &signer, &id_token).await?;
    let query = format!("state={}&code=one-time", trip.sent("state")?);
    let landing = lab
        .land_at(RETURN, &trip.session, Some(&trip.cookie), &query)
        .await?;
    assert_eq!(
        landing.location,
        "https://permesi.dev/account/security?provider=done"
    );
    // The secret went to the confirmed token address, and nowhere else.
    let requests = lab.google.received_requests().await.context("requests")?;
    for request in &requests {
        let holds = request.headers.contains_key("authorization");
        assert_eq!(holds, request.url.path() == TOKENS, "{}", request.url);
    }

    let (_, mine) = lab.send("GET", "/v1/me/providers", None).await?;
    assert_eq!(mine.pointer("/0/name"), Some(&json!("Acme Staff")));
    assert_eq!(mine.pointer("/0/connected"), Some(&json!(true)));
    let landing = lab.come(&signer, "7", json!({})).await?;
    assert_eq!(landing.location, DONE);
    assert!(landing.session.is_some());

    // Turned off, nobody starts, and the connection stays visible and can be ended.
    assert_eq!(
        lab.change(json!({"enabled":false})).await?.0,
        StatusCode::OK
    );
    let (status, _) = lab.send("POST", START, None).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, mine) = lab.send("GET", "/v1/me/providers", None).await?;
    assert_eq!(mine.pointer("/0/enabled"), Some(&json!(false)));
    assert_eq!(
        lab.send("DELETE", MINE, None).await?.0,
        StatusCode::NO_CONTENT
    );
    Ok(())
}

#[tokio::test]
async fn added_server_lets_nobody_in_with_a_hostile_answer() -> Result<()> {
    let (lab, signer) =
        Lab::with_acme(json!({"entry":{"new_people":"anyone","company_hours":24}})).await?;
    let before = lab.kept().await?;
    let stranger = Signer::p256()?;
    let secret = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, SECRET.as_bytes());
    for case in 0..9 {
        let trip = lab.leave(START).await?;
        let mut claims = said(&trip, "7")?;
        merge(&mut claims, staff("ann@acme.example"));
        let changed = |change: Value| {
            let mut claims = claims.clone();
            merge(&mut claims, change);
            signed(&signer, &claims)
        };
        let id_token = match case {
            0 => forged(&json!({"alg":"none"}), &claims, |_| Vec::new()),
            1 => forged(&json!({"alg":"HS256","kid":"k"}), &claims, |text| {
                aws_lc_rs::hmac::sign(&secret, text).as_ref().to_vec()
            }),
            2 => signed(&stranger, &claims)?,
            3 => {
                let header = json!({"alg":"ES256","jwk":stranger.jwk("k")?});
                stranger.sign("ES256", &header, &claims)?
            }
            4 => changed(json!({"iss":OTHER}))?,
            5 => changed(json!({"aud":"another-client"}))?,
            6 => changed(json!({"nonce":"another"}))?,
            7 => changed(json!({"exp":1}))?,
            _ => changed(json!({"sub":null}))?,
        };
        lab.answers(ISSUER, &signer, &id_token).await?;
        let landing = lab.returns(&trip).await?;
        landing.refused("/login", "failed");
        assert_eq!(lab.kept().await?, before, "case {case}");
    }
    Ok(())
}

#[tokio::test]
async fn added_server_answers_only_for_its_domains() -> Result<()> {
    let (lab, signer) =
        Lab::with_acme(json!({"entry":{"new_people":"anyone","company_hours":24}})).await?;
    let before = lab.kept().await?;
    for about in [
        json!({}),
        json!({"email":"ann@acme.example"}),
        json!({"email":"ann@acme.example","email_verified":"true"}),
        json!({"email":"ann@acme.example","email_verified":1}),
        json!({"email":"ann@acme.example","xms_edov":true}),
        staff("ann@sub.acme.example"),
        staff("ann@elsewhere.example"),
        staff("ann@elsewhere.example@acme.example"),
    ] {
        let landing = lab.come(&signer, "7", about).await?;
        lab.stays_away(&landing, &before, "unverified_address")
            .await?;
    }
    // An address that has an account here stays with it.
    lab.run("INSERT INTO users (email,opaque_registration_record,status) VALUES ('own@acme.example','\\x01','active')")
        .await?;
    let before = lab.kept().await?;
    let landing = lab.come(&signer, "7", staff("own@acme.example")).await?;
    lab.stays_away(&landing, &before, "not_connected").await
}

#[tokio::test]
async fn person_of_a_listed_domain_comes_in_and_leaves_with_it() -> Result<()> {
    let (lab, signer) = Lab::with_acme(json!({"initial_rules":["@acme.example"]})).await?;
    let landing = lab.come(&signer, "7", staff("Ann@Acme.example")).await?;
    assert_eq!(landing.location, DONE);
    let kind = "SELECT u.email||' '||o.organization||' '||o.company FROM users u JOIN user_origins o ON o.user_id=u.id";
    assert_eq!(lab.text(kind).await?, "ann@acme.example acme.example true");

    // Somebody is on the way while the domain goes: the round trip belongs to the old settings.
    let trip = lab.leave(START).await?;
    let mut claims = said(&trip, "8")?;
    merge(&mut claims, staff("bob@acme.example"));
    lab.publishes(ISSUER, &document(json!({}))).await;
    let (status, body) = lab.change(json!({"domains":["b.example"]})).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let sessions = "SELECT count(*) FROM user_sessions s JOIN user_origins o USING (user_id)";
    assert_eq!(lab.count(sessions).await?, 0);
    let before = lab.kept().await?;
    lab.answers(ISSUER, &signer, &signed(&signer, &claims)?)
        .await?;
    let landing = lab.returns(&trip).await?;
    lab.stays_away(&landing, &before, "failed").await?;
    let landing = lab.come(&signer, "7", staff("ann@acme.example")).await?;
    lab.stays_away(&landing, &before, "unverified_address")
        .await
}

/// Both servers say "7". Those are two people, and an answer of one is never one of the other.
#[tokio::test]
async fn same_identifier_at_two_servers_is_two_people() -> Result<()> {
    let (lab, signer) = Lab::with_acme(json!({"initial_rules":["@acme.example"]})).await?;
    let landing = lab.come(&signer, "7", staff("ann@acme.example")).await?;
    assert_eq!(landing.location, DONE);
    lab.run(
        "INSERT INTO identity_providers (provider,client_id,client_secret,enabled,address,name,domains,authorization_endpoint,
             token_endpoint,jwks_uri,client_auth,names_issuer,pairwise,discovered_at,new_people)
         SELECT 'oidc_other',client_id,client_secret,TRUE,'https://other.example.test','Other',domains,'https://other.example.test/auth',
             token_endpoint,'https://other.example.test/keys',client_auth,FALSE,FALSE,NOW(),'anyone' FROM identity_providers",
    )
    .await?;
    let before = lab.kept().await?;
    let trip = lab.leave("/v1/auth/provider/oidc_other/login").await?;
    let mut claims = said(&trip, "7")?;
    merge(&mut claims, staff("ann@acme.example"));
    // Started at one, returned to the address of the other. That also ends the round trip.
    lab.answers(ISSUER, &signer, &signed(&signer, &claims)?)
        .await?;
    let asked = lab.calls_to_google().await;
    let landing = lab.returns(&trip).await?;
    lab.stays_away(&landing, &before, "failed").await?;
    assert_eq!(lab.calls_to_google().await, asked, "no code was sent");
    let owner = "SELECT string_agg(provider,' ') FROM user_identities WHERE subject='7'";
    assert_eq!(lab.text(owner).await?, "oidc_acme");

    // A connection of the operator with the same identifier at the other server is theirs alone.
    lab.run("INSERT INTO user_identities (user_id,provider,subject) SELECT user_id,'oidc_other','7' FROM platform_operators LIMIT 1")
        .await?;
    let landing = lab.come(&signer, "7", staff("ann@acme.example")).await?;
    assert_eq!(landing.location, DONE);
    let session = landing.session.context("session")?;
    let person: String = sqlx::query_scalar(
        "SELECT email::text FROM users JOIN user_sessions s ON s.user_id=users.id WHERE s.session_hash=$1",
    )
    .bind(hash_session_token(&session))
    .fetch_one(lab.pool())
    .await?;
    assert_eq!(person, "ann@acme.example");
    Ok(())
}

#[tokio::test]
async fn application_rule_for_an_added_server_opens_only_that_application() -> Result<()> {
    let (lab, signer) =
        Lab::with_acme(json!({"entry":{"new_people":"nobody","company_hours":24}})).await?;
    let application = lab.application("Staff only", "assigned").await?;
    let rules = format!("/v1/applications/{application}/rules");
    let add = async |provider: &str, value: &str| {
        let rule = json!({"provider":provider,"value":value});
        lab.send("POST", &rules, Some(rule)).await
    };
    for (provider, value, expected) in [
        (
            "oidc_acme",
            "@elsewhere.example",
            (400, "domain_not_confirmed"),
        ),
        ("oidc_none", "@acme.example", (409, "provider_not_set_up")),
        ("oidc_acme", "acme", (400, "invalid_entry_rule")),
    ] {
        assert_eq!(code(&add(provider, value).await?), expected, "{value}");
    }
    let answer = add("oidc_acme", "@acme.example").await?;
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let landing = lab.come(&signer, "7", staff("ann@acme.example")).await?;
    assert_eq!(landing.location, DONE);
    let open = "SELECT string_agg(a.name,' ') FROM applications a, user_origins o WHERE application_permits(a.id,o.user_id)";
    assert_eq!(lab.text(open).await?, "Staff only");
    assert_eq!(
        lab.count("SELECT count(*) FROM user_origins WHERE instance_admits(user_id)")
            .await?,
        0
    );
    Ok(())
}

/// Registration with email must not close while the only server that looks open lets nobody in.
#[tokio::test]
async fn added_server_is_a_way_in_only_with_a_domain() -> Result<()> {
    let (lab, _) =
        Lab::with_acme(json!({"entry":{"new_people":"anyone","company_hours":24}})).await?;
    lab.elevate().await?;
    assert!(lab.can_turn_off().await?);
    lab.run("UPDATE identity_providers SET domains='{}'")
        .await?;
    assert!(!lab.can_turn_off().await?);
    let (status, body) = lab.turn(false).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    Ok(())
}
