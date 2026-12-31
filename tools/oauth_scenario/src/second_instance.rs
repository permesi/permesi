//! Check instance isolation over HTTP with native OPAQUE and real OAuth issuance.
//!
//! The Python fixture owns the dependencies and supplies loopback origins over stdin. The same
//! client and delivery capture as the package gate activate the accounts. After the fixture names
//! them operators, this client authorizes a public app and checks each proof on both instances.

use crate::{
    client::{Actor, Admission, Api, PasswordFlow, Suite, text_field},
    error::{Failure, Result, Safe as _, check},
    package_signup::loopback_origin,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use opaque_ke::ClientLogin;
use rand::{SeedableRng as _, rngs::StdRng, rngs::SysRng};
use reqwest::{Method, StatusCode, header};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use test_support::mailpit::MailpitCapture;
use tokio::io::{AsyncBufReadExt as _, BufReader};
use url::{Url, form_urlencoded};
use uuid::Uuid;

#[derive(Deserialize)]
struct Peer {
    api_origin: String,
    genesis_origin: String,
    client_id: Uuid,
    capture_port: u16,
}

/// Compare positive controls and the same admission, session and access proofs on the peer.
pub(crate) async fn run(first: Api) -> Result<()> {
    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let line = input
        .next_line()
        .await
        .safe("Cannot read the second instance inputs.")?
        .ok_or_else(|| Failure::harness("Second instance inputs are missing."))?;
    let peer: Peer = serde_json::from_str(&line).safe("Invalid second instance inputs.")?;
    check(
        !peer.client_id.is_nil(),
        "Second Genesis requires a real client.",
    )?;
    let origin = loopback_origin(&peer.api_origin)?;
    check(
        origin != first.origin,
        "Instance server origins must differ.",
    )?;
    let second = Api::packaged(
        origin.clone(),
        first.client.clone(),
        Admission {
            genesis_origin: loopback_origin(&peer.genesis_origin)?,
            client_id: peer.client_id,
            link_origin: origin,
        },
    );
    let capture = MailpitCapture::connect(peer.capture_port)
        .await
        .safe("Cannot connect to the owned SMTP capture.")?;
    let first_session = signup_and_login(&first, &capture).await?;
    let second_session = signup_and_login(&second, &capture).await?;
    println!(
        "{}",
        json!({"event":"signed_in","users":[first_session.user_id, second_session.user_id]})
    );
    check(
        input
            .next_line()
            .await
            .safe("Cannot read the fixture handshake.")?
            .as_deref()
            == Some("operators-ready"),
        "The fixture did not designate both operators.",
    )?;
    for (api, session, other) in [
        (&first, &first_session, &second),
        (&second, &second_session, &first),
    ] {
        check_admission(api, other).await?;
        let status = other
            .client
            .get(format!("{}/v1/auth/session", other.origin))
            .header(header::COOKIE, session.session_header())
            .send()
            .await
            .safe("Cross-instance session request failed.")?
            .status();
        check(
            status == StatusCode::NO_CONTENT,
            "An instance accepted the other instance's session.",
        )?;
        let token = issue_access_token(session).await?;
        for (destination, expected) in [(api, StatusCode::OK), (other, StatusCode::UNAUTHORIZED)] {
            let status = destination
                .client
                .get(format!("{}/userinfo", destination.origin))
                .bearer_auth(token.expose_secret())
                .send()
                .await
                .safe("UserInfo request failed.")?
                .status();
            check(
                status == expected,
                "An access token did not stay bound to its issuer.",
            )?;
        }
    }
    println!("{}", json!({"event":"isolated"}));
    Ok(())
}

/// Register via Genesis, redeem the SMTP link with its real binding, then complete native login.
async fn signup_and_login(api: &Api, capture: &MailpitCapture) -> Result<Api> {
    let actor = Actor::signup(api, capture).await?;
    let proof = actor.password_proof(api, PasswordFlow::Login).await?;
    api.authenticated_response(&proof.finish(api).await?).await
}

/// Submit the same valid login request with genuine admission to its issuer and to its peer.
async fn check_admission(api: &Api, other: &Api) -> Result<()> {
    let path = "/v1/auth/opaque/login/start";
    let token = api.admission_token(path).await?;
    let mut rng =
        StdRng::try_from_rng(&mut SysRng).safe("Cannot initialize the OPAQUE fixture.")?;
    let start = ClientLogin::<Suite>::start(&mut rng, b"synthetic probe")
        .safe("Cannot create the OPAQUE probe.")?;
    for (destination, expected) in [(other, StatusCode::BAD_REQUEST), (api, StatusCode::OK)] {
        let response = destination
            .client
            .post(format!("{}{path}", destination.origin))
            .header("X-Permesi-Zero-Token", token.expose_secret())
            .json(&json!({
                "email": "probe@example.test",
                "credential_request": STANDARD.encode(start.message.serialize()),
            }))
            .send()
            .await
            .safe("Admission request failed.")?;
        check(
            response.status() == expected,
            "Admission did not stay bound to its issuer.",
        )?;
        if destination.origin == other.origin {
            let refusal: Value = response
                .json()
                .await
                .safe("Cannot read the admission refusal.")?;
            check(
                refusal.pointer("/error/code").and_then(Value::as_str) == Some("invalid_request")
                    && refusal.pointer("/error/message").and_then(Value::as_str)
                        == Some("Invalid token"),
                "The peer failed to reject the foreign admission token.",
            )?;
        }
    }
    Ok(())
}

/// Read one opaque value from the application's script-free consent form.
fn hidden<'a>(form: &'a str, name: &str) -> Result<&'a str> {
    form.split_once(&format!("name=\"{name}\" value=\""))
        .and_then(|(_, rest)| rest.split_once('"').map(|(value, _)| value))
        .ok_or_else(|| Failure::assertion("The authorization page omitted a consent capability."))
}

/// Authorize a fresh public client with real consent and exchange its code for an access token.
async fn issue_access_token(api: &Api) -> Result<SecretString> {
    let callback = format!("{}/instance-test-callback", api.origin);
    let app: Value = api
        .json(
            Method::POST,
            "/v1/applications",
            Some(
                json!({"name":"Instance isolation fixture","access":"everyone","client":{
                    "client_type":"public","redirect_uris":[callback],"scopes":["openid"]
                }}),
            ),
            StatusCode::CREATED,
        )
        .await?;
    let client = text_field(
        app.get("client")
            .ok_or_else(|| Failure::assertion("Application response omitted its public client."))?,
        "client_id",
    )?;
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let code = approve(api, &client, &callback, &challenge).await?;
    let response = api
        .token(
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &client),
                ("code", &code),
                ("redirect_uri", &callback),
                ("code_verifier", &verifier),
            ],
            None,
        )
        .await?;
    check(
        response.status() == StatusCode::OK,
        "Authorization code exchange failed.",
    )?;
    let body: Value = response
        .json()
        .await
        .safe("Cannot decode the issued token.")?;
    Ok(SecretString::from(text_field(&body, "access_token")?))
}

/// Submit the server-issued consent form with both browser and session bindings.
async fn approve(api: &Api, client: &str, callback: &str, challenge: &str) -> Result<String> {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", callback),
            ("scope", "openid"),
            ("state", "instance-test"),
            ("nonce", "instance-test-nonce"),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    let response = api
        .response(Method::GET, &format!("/authorize?{query}"), None)
        .await?;
    check(
        response.status() == StatusCode::OK,
        "Authorization did not show consent.",
    )?;
    let browser = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .ok_or_else(|| Failure::assertion("Authorization omitted the browser cookie."))?
        .to_owned();
    let page = response
        .text()
        .await
        .safe("Cannot read the consent page.")?;
    let form = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("request_id", hidden(&page, "request_id")?),
            ("csrf", hidden(&page, "csrf")?),
            ("decision", "allow"),
        ])
        .finish();
    let response = api
        .client
        .post(format!("{}/authorize/consent", api.origin))
        .header(header::ORIGIN, &api.origin)
        .header(
            header::COOKIE,
            format!("{}; {browser}", api.session_header()),
        )
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .safe("Cannot submit real consent.")?;
    check(
        response.status() == StatusCode::SEE_OTHER,
        "Consent did not return a callback.",
    )?;
    let target = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| Failure::assertion("Consent omitted its redirect."))?;
    let url = Url::parse(target).safe("Invalid test callback.")?;
    check(
        format!("{}{}", url.origin().ascii_serialization(), url.path()) == callback,
        "Consent redirected outside the fixture callback.",
    )?;
    url.query_pairs()
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .ok_or_else(|| Failure::assertion("Consent omitted an authorization code."))
}
