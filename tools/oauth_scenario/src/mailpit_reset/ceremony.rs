//! Anonymous OPAQUE registration from a mailbox capability; no login or signup cookie.

use crate::{
    client::{Actor, Api, Suite, text_field},
    error::{Result, Safe, check},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use opaque_ke::{
    ClientRegistration, ClientRegistrationFinishParameters, Identifiers, RegistrationResponse,
};
use rand::{
    SeedableRng as _,
    rngs::{StdRng, SysRng},
};
use reqwest::{
    Response, StatusCode,
    header::{CACHE_CONTROL, CONTENT_TYPE, SET_COOKIE},
};
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Value, json};

const START: &str = "/v1/auth/opaque/password-reset/start";
const FINISH: &str = "/v1/auth/opaque/password-reset/finish";
// Canonically encoded 32 zero bytes, not an issued capability.
const UNISSUED: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Submit only the token and OPAQUE messages, using the server's canonical identity to
/// finish the client transcript. Neither a nonworking link nor replay may grant authority.
pub(super) async fn replace_password(
    api: &Api,
    token: &SecretString,
    password: SecretString,
) -> Result<Actor> {
    let mut rng = StdRng::try_from_rng(&mut SysRng).safe("Cannot initialize OPAQUE randomness.")?;
    let registration =
        ClientRegistration::<Suite>::start(&mut rng, password.expose_secret().as_bytes())
            .safe("Cannot start reset registration.")?;
    let request = STANDARD.encode(registration.message.serialize());
    refuse(
        api.auth_response(
            START,
            json!({"token":UNISSUED,"registration_request":request}),
        )
        .await?,
    )
    .await?;

    let response = api
        .auth_response(
            START,
            json!({"token":token.expose_secret(),"registration_request":request}),
        )
        .await?;
    check(
        response.status() == StatusCode::OK
            && response
                .headers()
                .get(CACHE_CONTROL)
                .is_some_and(|value| value == "no-store")
            && !response.headers().contains_key(SET_COOKIE),
        "Reset start did not return a private registration transcript.",
    )?;
    let response: Value = response
        .json()
        .await
        .safe("Cannot read reset start transcript.")?;
    let canonical = text_field(&response, "client_identifier")?;
    let bytes = STANDARD
        .decode(text_field(&response, "registration_response")?)
        .safe("Invalid reset registration encoding.")?;
    let response = RegistrationResponse::<Suite>::deserialize(&bytes)
        .safe("Invalid reset registration transcript.")?;
    let ksf = argon2::Argon2::default();
    let finish = registration
        .state
        .finish(
            &mut rng,
            password.expose_secret().as_bytes(),
            response,
            ClientRegistrationFinishParameters::new(
                Identifiers {
                    client: Some(canonical.as_bytes()),
                    server: Some(b"auth.permesi.dev"),
                },
                Some(&ksf),
            ),
        )
        .safe("Cannot finish reset registration.")?;
    let upload = STANDARD.encode(finish.message.serialize());
    refuse(
        api.auth_response(
            FINISH,
            json!({"token":UNISSUED,"registration_record":upload}),
        )
        .await?,
    )
    .await?;
    let body = json!({"token":token.expose_secret(),"registration_record":upload});
    let finished = api.auth_response(FINISH, body.clone()).await?;
    let mut cookies = finished.headers().get_all(SET_COOKIE).iter();
    check(
        finished.status() == StatusCode::NO_CONTENT
            && cookies
                .next()
                .and_then(|value| value.to_str().ok())
                .is_some_and(|cookie| {
                    cookie.starts_with("__Host-permesi_session=;")
                        && cookie.split(';').any(|part| part.trim() == "Max-Age=0")
                })
            && cookies.next().is_none()
            && finished
                .bytes()
                .await
                .safe("Cannot read reset finish response.")?
                .is_empty(),
        "Reset finish must be empty and only clear the session cookie.",
    )?;
    refuse(api.auth_response(FINISH, body).await?).await?;
    Ok(Actor {
        email: canonical,
        password,
    })
}

/// The served router wraps a bare 400 in its generic JSON envelope. Require the
/// exact envelope (no extra fields or identity) and no session cookie in every phase.
async fn refuse(response: Response) -> Result<()> {
    check(
        response.status() == StatusCode::BAD_REQUEST
            && !response.headers().contains_key(SET_COOKIE)
            && response
                .headers()
                .get_all(CONTENT_TYPE)
                .iter()
                .eq(["application/json"]),
        "Unusable reset did not return a JSON 400 without a session cookie.",
    )?;
    let body: Value = response
        .json()
        .await
        .safe("Cannot read rejected reset envelope.")?;
    check(
        body == json!({"error":{"code":"invalid_request","message":"request failed"}}),
        "Unusable reset returned a non-generic rejection envelope.",
    )
}
