//! What a sign-in makes of the answers of an added server: hostile ones first. The routes that lead
//! here are still closed, so these tests start behind them.

use super::{
    catalog::{Claim, ClientAuthentication},
    fake::{Fake, ISSUER, Signer},
    settings::Added,
    *,
};
use openbao_client::{OpenBaoTarget, OpenBaoTransport};
use secrecy::SecretString;
use serde_json::{Value, json};
use uuid::Uuid;
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{method, path},
};

const CLIENT_ID: &str = "client";
const SECRET: &str = "a-secret-that-goes-to-one-address";
const CODE: &str = "one-time-code";
const NONCE: &str = "nonce";
const TOKEN: &str = "/token.example.test/token";

fn stored() -> Result<Stored> {
    Ok(Stored {
        provider: Provider::stored("oidc_ab").context("an identifier")?,
        client_id: CLIENT_ID.into(),
        client_secret: "vault:v1:x".into(),
        address: Some(ISSUER.into()),
        enabled: true,
        revision: Uuid::new_v4(),
        new_people: NewPeople::Anyone,
        company_hours: 24,
        added: Some(Added {
            name: "Staff".into(),
            domains: vec!["company.example".into(), "other.example".into()],
            authorization_endpoint: format!("{ISSUER}/auth?theme=dark"),
            token_endpoint: "https://token.example.test/token".into(),
            jwks_uri: "https://keys.example.test/jwks".into(),
            userinfo_endpoint: Some("https://people.example.test/me".into()),
            client_auth: ClientAuthentication::Basic,
            names_issuer: true,
            pairwise: false,
            checked_at: jiff::Timestamp::now().into(),
        }),
    })
}

struct Lab {
    fake: Fake,
    providers: Providers,
    signer: Signer,
    stored: Stored,
}

impl Lab {
    async fn new() -> Result<Self> {
        let fake = Fake::new().await?;
        let transport =
            OpenBaoTransport::from_target("added", OpenBaoTarget::parse("http://127.0.0.1:1/")?)?;
        let globals = GlobalArgs::new("http://127.0.0.1:1".into(), transport);
        Ok(Self {
            providers: Providers::for_tests(globals, fake.server.uri())?,
            fake,
            signer: Signer::rsa()?,
            stored: stored()?,
        })
    }

    /// The server answers the code with this, and `userinfo` when it is asked for the person.
    async fn answers(&self, answer: ResponseTemplate, userinfo: ResponseTemplate) -> Result<()> {
        let keys = json!({"keys":[self.signer.jwk("a")?]});
        self.fake
            .says(vec![
                (
                    "keys.example.test/jwks",
                    ResponseTemplate::new(200).set_body_json(keys),
                ),
                ("people.example.test/me", userinfo),
            ])
            .await;
        Mock::given(method("POST"))
            .and(path(TOKEN))
            .respond_with(answer)
            .mount(&self.fake.server)
            .await;
        Ok(())
    }

    async fn redeem(&self, asks_address: bool) -> Result<Person, RedeemError> {
        let description = self
            .stored
            .description()
            .ok_or(RedeemError::Refused("no description"))?;
        let secret = SecretString::from(SECRET);
        let redemption = Redemption {
            answers: if asks_address {
                &description.answers_for
            } else {
                &AnswersFor::Nobody
            },
            code: CODE,
            client_id: CLIENT_ID,
            client_secret: &secret,
            redirect_uri: "https://issuer.test/v1/auth/provider/oidc_ab/callback",
            verifier: "verifier",
            nonce: NONCE,
        };
        let result = self
            .providers
            .redeem(&description, self.stored.address.as_deref(), &redemption)
            .await;
        if let Err(error) = &result {
            let text = format!("{error:?} {error}");
            for value in [SECRET, CODE, "example.test", "alice"] {
                assert!(!text.contains(value), "{text}");
            }
        }
        result
    }

    /// Signs in with these claims, signed as the server does.
    async fn with(&self, claims: &Value) -> Result<Result<Person, RedeemError>> {
        self.with_userinfo(claims, ResponseTemplate::new(500)).await
    }

    async fn with_userinfo(
        &self,
        claims: &Value,
        userinfo: ResponseTemplate,
    ) -> Result<Result<Person, RedeemError>> {
        let header = json!({"alg":"RS256","kid":"a"});
        let token = self.signer.sign("RS256", &header, claims)?;
        self.answers(tokens(&token), userinfo).await?;
        Ok(self.redeem(true).await)
    }
}

fn tokens(id_token: &str) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .set_body_json(json!({"access_token":"for-the-person","id_token":id_token}))
}

fn claims() -> Value {
    let now = jiff::Timestamp::now().as_second();
    json!({"iss":ISSUER,"sub":"108","aud":CLIENT_ID,"exp":now+300,"iat":now,"nonce":NONCE,
        "email":"alice@company.example","email_verified":true})
}

fn changed(name: &str, value: Value) -> Result<Value> {
    let mut claims = claims();
    let fields = claims.as_object_mut().context("claims")?;
    if value.is_null() {
        fields.remove(name);
    } else {
        fields.insert(name.to_owned(), value);
    }
    Ok(claims)
}

/// Whether nobody came out, and the server was believed but its token refused.
fn refused(result: &Result<Person, RedeemError>) -> bool {
    matches!(result, Err(RedeemError::Refused(_)))
}

#[tokio::test]
async fn added_server_confirms_a_person_with_a_signed_token() -> Result<()> {
    let lab = Lab::new().await?;
    let person = lab.with(&claims()).await??;
    assert_eq!(person.subject, "108");
    let address = person.address.map_err(|failure| anyhow!("{failure:?}"))?;
    assert_eq!(address.email(), "alice@company.example");

    let requests = lab.fake.server.received_requests().await.context("all")?;
    let [exchange, keys] = requests.as_slice() else {
        return Err(anyhow!("{} requests", requests.len()));
    };
    assert_eq!(
        (exchange.url.path(), exchange.method.as_str()),
        (TOKEN, "POST")
    );
    // The secret and the code go to the token address and nowhere else.
    assert!(exchange.headers.contains_key("authorization"));
    let body = String::from_utf8(exchange.body.clone())?;
    assert!(body.contains(CODE) && body.contains("code_verifier=verifier"));
    assert!(!body.contains(SECRET), "it is in the header");
    assert!(!keys.headers.contains_key("authorization"));
    assert_eq!((keys.method.as_str(), keys.body.len()), ("GET", 0));

    let description = lab.stored.description().context("description")?;
    let registration = exchange::Registration {
        description: &description,
        client_id: CLIENT_ID,
        address: lab.stored.address.as_deref(),
        revision: lab.stored.revision,
        with_email: true,
    };
    let url = description
        .authorization_url(&registration, "https://issuer.test/", "s", "n", "c")
        .context("address")?;
    assert!(url.starts_with(&format!("{ISSUER}/auth?theme=dark&response_type=code&")));
    assert!(url.contains("&code_challenge_method=S256&scope=openid+email&nonce=n"));
    // It promised to name itself.
    for (issuer, right) in [
        (Some(ISSUER), true),
        (Some("https://evil.example"), false),
        (None, false),
    ] {
        assert_eq!(description.answers(None, issuer), right, "{issuer:?}");
    }
    Ok(())
}

#[tokio::test]
async fn added_server_is_refused_for_every_wrong_claim() -> Result<()> {
    let lab = Lab::new().await?;
    let now = jiff::Timestamp::now().as_second();
    for (name, value) in [
        ("iss", json!("https://evil.example")),
        ("iss", json!(format!("{ISSUER}/"))),
        ("iss", json!("https://sign-in.example.test/realms/other")),
        ("aud", json!("another-client")),
        ("aud", json!([CLIENT_ID, "another-client"])),
        ("azp", json!("another-client")),
        ("nonce", json!("of-another-trip")),
        ("nonce", json!(null)),
        ("exp", json!(now - 1)),
        ("iat", json!(now - 3600)),
        ("iat", json!(now + 3600)),
        ("sub", json!(null)),
        ("sub", json!("")),
        ("sub", json!("1".repeat(256))),
    ] {
        let label = format!("{name}={value}");
        let result = lab.with(&changed(name, value)?).await?;
        assert!(refused(&result), "{label}: {result:?}");
    }
    Ok(())
}

/// TLS alone is not enough here: the token must carry a signature of the server.
#[tokio::test]
async fn added_server_needs_its_own_signature() -> Result<()> {
    let lab = Lab::new().await?;
    let stranger = Signer::rsa()?;
    let good = json!({"alg":"RS256","kid":"a"});
    let by_stranger = |header: &Value| stranger.sign("RS256", header, &claims());
    let signed = lab.signer.sign("RS256", &good, &claims())?;
    let (payload, signature) = signed.rsplit_once('.').context("a token")?;
    // The claims of somebody else under a signature of the server.
    let other = stranger.sign("RS256", &good, &changed("sub", json!("admin"))?)?;
    let (other, _) = other.rsplit_once('.').context("a token")?;
    for token in [
        by_stranger(&good)?,
        by_stranger(&json!({"alg":"none"}))?,
        by_stranger(&json!({"alg":"HS256","kid":"a"}))?,
        by_stranger(&json!({"alg":"RS256","kid":"unknown"}))?,
        by_stranger(&json!({"alg":"RS256","kid":"a","jwk":stranger.jwk("a")?}))?,
        format!("{payload}."),
        format!("{payload}.AAAA"),
        format!("{other}.{signature}"),
    ] {
        lab.answers(tokens(&token), ResponseTemplate::new(500))
            .await?;
        let result = lab.redeem(true).await;
        assert!(refused(&result), "{token}: {result:?}");
        let asked = lab.fake.asked().await;
        assert!(
            !asked.iter().any(|path| path.starts_with("people")),
            "{asked:?}"
        );
    }
    lab.answers(tokens(&signed), ResponseTemplate::new(500))
        .await?;
    assert!(lab.redeem(true).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn added_server_that_gives_no_usable_answer_signs_nobody_in() -> Result<()> {
    let mut lab = Lab::new().await?;
    let text = |body: String| ResponseTemplate::new(200).set_body_string(body);
    let header = json!({"alg":"RS256","kid":"a"});
    let good = lab.signer.sign("RS256", &header, &claims())?;
    for answer in [
        ResponseTemplate::new(302).insert_header("location", "https://10.0.0.1/"),
        ResponseTemplate::new(307).insert_header("location", "https://evil.example/"),
        ResponseTemplate::new(500).set_body_string(SECRET),
        ResponseTemplate::new(400)
            .set_body_json(json!({"error":"alice","error_description":SECRET})),
        text(" ".repeat(70_000)),
        text("{}".into()),
        tokens(&good).set_delay(Duration::from_secs(2)),
    ] {
        lab.answers(answer, ResponseTemplate::new(500)).await?;
        let result = lab.redeem(true).await;
        assert!(
            matches!(result, Err(RedeemError::Unavailable(_))),
            "{result:?}"
        );
        assert_eq!(lab.fake.asked().await.len(), 1, "nothing is followed");
    }

    // Slow answers in a row don't add up.
    let slow = |answer: ResponseTemplate| answer.set_delay(Duration::from_millis(300));
    let keys = json!({"keys":[lab.signer.jwk("a")?]});
    lab.providers.settings.timeout = Duration::from_millis(250);
    lab.fake
        .says(vec![(
            "keys.example.test/jwks",
            slow(ResponseTemplate::new(200).set_body_json(keys)),
        )])
        .await;
    Mock::given(method("POST"))
        .respond_with(slow(tokens(&good)))
        .mount(&lab.fake.server)
        .await;
    let Err(RedeemError::Unavailable(reason)) = lab.redeem(true).await else {
        return Err(anyhow!("it waited"));
    };
    assert_eq!(reason, "the server took too long");

    // The options of this server may have changed since the address was stored.
    for address in [
        "https://10.0.0.1/token",
        "https://token.example.test:8443/token",
    ] {
        let added = lab.stored.added.as_mut().context("added")?;
        added.token_endpoint = address.into();
        lab.answers(tokens(&good), ResponseTemplate::new(500))
            .await?;
        let result = lab.redeem(true).await;
        assert!(matches!(result, Err(RedeemError::Unavailable(_))));
        assert_eq!(lab.fake.asked().await.len(), 0, "{address}");
    }
    Ok(())
}

/// An address counts with a Boolean proof from the same answer and inside of the entered domains.
#[tokio::test]
async fn added_server_answers_only_for_the_entered_domains() -> Result<()> {
    let lab = Lab::new().await?;
    let email = async |claims: &Value| -> Result<Option<String>> {
        let person = lab.with(claims).await??;
        assert_eq!(person.subject, "108", "the identity never depends on it");
        Ok(person
            .address
            .ok()
            .map(|address| address.email().to_owned()))
    };
    for (address, counts) in [
        ("Alice@Company.Example", true),
        ("alice@other.example", true),
        ("alice@mail.company.example", false),
        ("alice@company.example.evil.example", false),
        ("alice@notcompany.example", false),
        ("alice@gmail.com", false),
        ("alice@evil.example@company.example", false),
        ("company.example", false),
    ] {
        let found = email(&changed("email", json!(address))?).await?;
        assert_eq!(found.is_some(), counts, "{address}");
    }
    for proof in [
        json!(false),
        json!("true"),
        json!(1),
        json!([true]),
        json!(null),
    ] {
        let found = email(&changed("email_verified", proof.clone())?).await?;
        assert_eq!(found, None, "{proof}");
    }
    assert_eq!(email(&changed("email", json!(7))?).await?, None);
    Ok(())
}

/// `UserInfo` is asked only for an address that the token doesn't have at all.
#[tokio::test]
async fn added_server_can_send_the_address_from_userinfo() -> Result<()> {
    let lab = Lab::new().await?;
    let info = |value: Value| ResponseTemplate::new(200).set_body_json(value);
    let good = json!({"sub":"108","email":"alice@company.example","email_verified":true});
    let without = changed("email", json!(null))?;

    let person = lab.with_userinfo(&without, info(good.clone())).await??;
    assert!(person.address.is_ok());
    let requests = lab.fake.server.received_requests().await.context("all")?;
    let last = requests.last().context("a request")?;
    assert_eq!(last.url.path(), "/people.example.test/me");
    let bearer = last.headers.get("authorization").context("a token")?;
    assert_eq!(bearer.to_str()?, "Bearer for-the-person");

    // The proof of one answer never counts for the address of the other.
    let unproven = json!({"sub":"108","email":"alice@company.example"});
    let person = lab.with_userinfo(&without, info(unproven)).await??;
    assert!(person.address.is_err());
    let elsewhere = json!({"sub":"108","email":"alice@evil.example","email_verified":true});
    let person = lab.with_userinfo(&without, info(elsewhere)).await??;
    assert!(person.address.is_err());

    let other = json!({"sub":"109","email":"alice@company.example","email_verified":true});
    let result = lab.with_userinfo(&without, info(other)).await?;
    assert!(refused(&result), "somebody else: {result:?}");
    let away = ResponseTemplate::new(302).insert_header("location", "https://10.0.0.1/");
    assert!(lab.with_userinfo(&without, away).await?.is_err());

    // A token with an address, proven or not, asks nothing more, and connecting never does.
    let unverified = changed("email_verified", json!(false))?;
    let person = lab.with_userinfo(&unverified, info(good)).await??;
    assert!(person.address.is_err());
    assert_eq!(lab.fake.asked().await.len(), 1, "and the keys are known");
    let header = json!({"alg":"RS256","kid":"a"});
    let token = lab.signer.sign("RS256", &header, &without)?;
    lab.answers(tokens(&token), ResponseTemplate::new(500))
        .await?;
    assert!(lab.redeem(false).await?.address.is_err());
    assert_eq!(lab.fake.asked().await.len(), 1);
    Ok(())
}

/// The tenants of Microsoft send another proof, which follows from the issuer.
#[tokio::test]
async fn added_tenant_needs_the_proof_of_the_domain_owner() -> Result<()> {
    let mut lab = Lab::new().await?;
    let tenant = "https://login.microsoftonline.com/11111111-2222-4333-8444-555555555555/v2.0";
    lab.stored.address = Some(tenant.into());
    let mut token = changed("iss", json!(tenant))?;
    assert!(lab.with(&token).await??.address.is_err(), "email_verified");
    for (proof, counts) in [(json!("1"), false), (json!(true), true)] {
        let fields = token.as_object_mut().context("claims")?;
        fields.insert("xms_edov".into(), proof);
        assert_eq!(lab.with(&token).await??.address.is_ok(), counts);
    }

    let proof = |issuer: &str| -> Result<Claim> {
        let mut stored = stored()?;
        stored.address = Some(issuer.into());
        match stored.description().context("facts")?.answers_for {
            AnswersFor::Domains { proof, .. } => Ok(proof),
            _ => Err(anyhow!("no domains")),
        }
    };
    assert_eq!(proof(tenant)?, Claim::DomainOwner);
    for issuer in [
        ISSUER,
        "https://login.microsoftonline.com/common/v2.0",
        "https://login.microsoftonline.com.evil.example/11111111-2222-4333-8444-555555555555/v2.0",
    ] {
        assert_eq!(proof(issuer)?, Claim::Verified, "{issuer}");
    }

    // Without a domain nobody new can come in, and no address is asked for.
    let mut stored = stored()?;
    stored.added.as_mut().context("added")?.domains.clear();
    let description = stored.description().context("facts")?;
    assert!(!description.confirms_addresses() && !description.supports_rules());
    assert_eq!(description.entry_modes().len(), 0);
    assert!(!stored.usable(), "the routes are still closed");
    Ok(())
}
