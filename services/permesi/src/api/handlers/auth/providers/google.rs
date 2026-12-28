//! Google as an `OpenID` Connect provider: its fixed addresses, the code exchange and the claims.
//!
//! The ID token comes directly from Google's token endpoint over verified TLS. `OpenID` Connect
//! Core 3.1.3.7 (rule 6) allows that connection to stand in for checking the signature, and the
//! keys to check it with would come over the same kind of connection. Every other rule about the
//! claims is applied. An ID token from anywhere else must never be passed to this module.

use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use secrecy::{ExposeSecret, SecretString, zeroize::Zeroizing};
use serde::Deserialize;
use std::time::Duration;

const AUTHORIZATION_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
/// The issuer in Google's discovery document, sent with every response (RFC 9207).
pub(super) const ISSUER: &str = "https://accounts.google.com";
/// Google documents that ID tokens name it with or without the scheme.
const ID_TOKEN_ISSUERS: [&str; 2] = [ISSUER, "accounts.google.com"];
/// Far more than any answer with an ID token.
const MAX_ANSWER_BYTES: usize = 64 * 1024;
/// How far the clocks may differ, and how old a token of this round trip can be.
const CLOCK_SKEW_SECONDS: i64 = 60;
const MAX_TOKEN_AGE_SECONDS: i64 = 10 * 60;
/// The longest identifier Google documents.
const MAX_SUBJECT_BYTES: usize = 255;

/// Why a code did not lead to an identity.
#[derive(Debug, thiserror::Error)]
pub(super) enum RedeemError {
    /// Google refused the code, or its token does not belong to this round trip.
    #[error("{0}")]
    Refused(&'static str),
    /// Google gave no usable answer, or refused this server's registration.
    #[error("{0}")]
    Unavailable(String),
}

/// One code and what has to match it.
pub(super) struct Redemption<'a> {
    pub(super) code: &'a str,
    pub(super) client_id: &'a str,
    pub(super) client_secret: &'a SecretString,
    pub(super) redirect_uri: &'a str,
    pub(super) verifier: &'a str,
    pub(super) nonce: &'a str,
}

pub(super) struct Google {
    client: reqwest::Client,
    token_url: String,
}

#[derive(Deserialize)]
struct Answer {
    id_token: String,
}

#[derive(Deserialize)]
struct Refusal {
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    #[serde(default)]
    azp: Option<String>,
    exp: i64,
    iat: i64,
    nonce: String,
}

impl Google {
    pub(super) fn new(timeout: Duration) -> Result<Self> {
        Ok(Self {
            client: Self::client(timeout, true)?,
            token_url: TOKEN_ENDPOINT.to_owned(),
        })
    }

    #[cfg(test)]
    pub(super) fn for_tests(token_url: String) -> Result<Self> {
        Ok(Self {
            client: Self::client(Duration::from_millis(500), false)?,
            token_url,
        })
    }

    fn client(timeout: Duration, https_only: bool) -> Result<reqwest::Client> {
        reqwest::Client::builder()
            .timeout(timeout)
            .https_only(https_only)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed to build the client for sign-in providers")
    }

    /// The sign-in page. It asks for nothing but the permanent identifier, and always lets the
    /// person choose the Google account.
    pub(super) fn authorization_url(
        client_id: &str,
        redirect_uri: &str,
        state: &str,
        nonce: &str,
        challenge: &str,
    ) -> String {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", "openid")
            .append_pair("state", state)
            .append_pair("nonce", nonce)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("prompt", "select_account")
            .finish();
        format!("{AUTHORIZATION_ENDPOINT}?{query}")
    }

    /// Exchanges the code and returns the permanent identifier of the Google account.
    pub(super) async fn redeem(&self, redemption: &Redemption<'_>) -> Result<String, RedeemError> {
        let token = self.id_token(redemption).await?;
        subject(
            &token,
            redemption.client_id,
            redemption.nonce,
            jiff::Timestamp::now().as_second(),
        )
        .map_err(RedeemError::Refused)
    }

    async fn id_token(&self, redemption: &Redemption<'_>) -> Result<String, RedeemError> {
        let body = Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("grant_type", "authorization_code")
                .append_pair("code", redemption.code)
                .append_pair("client_id", redemption.client_id)
                .append_pair("client_secret", redemption.client_secret.expose_secret())
                .append_pair("redirect_uri", redemption.redirect_uri)
                .append_pair("code_verifier", redemption.verifier)
                .finish(),
        );
        let (status, answer) = self
            .post(body.as_str().to_owned())
            .await
            .map_err(|error| RedeemError::Unavailable(error.to_string()))?;
        if status.is_success() {
            return serde_json::from_slice::<Answer>(&answer)
                .map(|answer| answer.id_token)
                .map_err(|_| RedeemError::Unavailable("the answer has no ID token".to_owned()));
        }
        let refusal = serde_json::from_slice::<Refusal>(&answer)
            .map_or_else(|_| String::new(), |refusal| refusal.error);
        Err(match refusal.as_str() {
            "invalid_grant" => RedeemError::Refused("the code is not valid"),
            "invalid_client" | "unauthorized_client" | "redirect_uri_mismatch" => {
                RedeemError::Unavailable(
                    "Google refuses the client ID, secret or return address".to_owned(),
                )
            }
            _ => RedeemError::Unavailable(format!("HTTP {}", status.as_u16())),
        })
    }

    /// The error holds neither the address nor the body.
    async fn post(&self, body: String) -> Result<(reqwest::StatusCode, Vec<u8>)> {
        let mut response = self
            .client
            .post(&self.token_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(body)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        let status = response.status();
        let mut answer = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            answer.extend_from_slice(&chunk);
            ensure!(answer.len() <= MAX_ANSWER_BYTES, "the answer is too long");
        }
        Ok((status, answer))
    }
}

/// Applies the claim rules of `OpenID` Connect Core 3.1.3.7 to a token that came directly from
/// Google, and returns its `sub`. Only one audience is accepted: this registration.
fn subject(token: &str, client_id: &str, nonce: &str, now: i64) -> Result<String, &'static str> {
    let claims = claims(token).map_err(|_| "the ID token is malformed")?;
    if !ID_TOKEN_ISSUERS.contains(&claims.iss.as_str()) {
        return Err("the ID token has another issuer");
    }
    let intended = match &claims.aud {
        Audience::One(audience) => audience == client_id,
        Audience::Many(audiences) => matches!(audiences.as_slice(), [only] if only == client_id),
    };
    if !intended || claims.azp.as_deref().is_some_and(|azp| azp != client_id) {
        return Err("the ID token is for another client");
    }
    if claims.exp <= now {
        return Err("the ID token has expired");
    }
    if claims.iat > now.saturating_add(CLOCK_SKEW_SECONDS)
        || claims.iat < now.saturating_sub(MAX_TOKEN_AGE_SECONDS)
    {
        return Err("the ID token was issued at another time");
    }
    if claims.nonce != nonce {
        return Err("the ID token belongs to another round trip");
    }
    if claims.sub.is_empty() || claims.sub.len() > MAX_SUBJECT_BYTES || !claims.sub.is_ascii() {
        return Err("the ID token has no usable identifier");
    }
    Ok(claims.sub)
}

fn claims(token: &str) -> Result<Claims> {
    let mut parts = token.split('.');
    let (Some(_), Some(claims), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(anyhow!("not a compact token"));
    };
    Ok(serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const NOW: i64 = 1_800_000_000;

    fn token(claims: &Value) -> String {
        format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims.to_string()))
    }

    fn valid() -> Value {
        json!({"iss":ISSUER,"sub":"108","aud":"client","exp":NOW+3600,"iat":NOW,"nonce":"n"})
    }

    #[test]
    fn id_token_subject_needs_every_claim_to_match() {
        let check = |claims: &Value| subject(&token(claims), "client", "n", NOW);
        assert_eq!(check(&valid()), Ok("108".to_owned()));
        for (name, value) in [
            ("iss", json!("accounts.google.com")),
            ("aud", json!(["client"])),
            ("azp", json!("client")),
            ("iat", json!(NOW + 30)),
        ] {
            let mut claims = valid();
            if let Some(claims) = claims.as_object_mut() {
                claims.insert(name.to_owned(), value);
            }
            assert!(check(&claims).is_ok(), "{claims}");
        }
        for (name, value) in [
            ("iss", json!("https://accounts.google.com/")),
            ("iss", json!("https://evil.example")),
            ("aud", json!("other")),
            ("aud", json!([])),
            ("aud", json!(["client", "other"])),
            ("azp", json!("other")),
            ("exp", json!(NOW)),
            ("iat", json!(NOW + 61)),
            ("iat", json!(NOW - 601)),
            ("nonce", json!("other")),
            ("nonce", json!("")),
            ("sub", json!("")),
            ("sub", json!("1".repeat(256))),
            ("sub", json!("ä")),
        ] {
            let mut claims = valid();
            if let Some(claims) = claims.as_object_mut() {
                claims.insert(name.to_owned(), value);
            }
            assert!(check(&claims).is_err(), "{claims}");
        }
        for name in ["iss", "sub", "aud", "exp", "iat", "nonce"] {
            let mut claims = valid();
            if let Some(claims) = claims.as_object_mut() {
                claims.remove(name);
            }
            assert!(check(&claims).is_err(), "without {name}");
        }
    }

    #[test]
    fn id_token_subject_rejects_malformed_tokens() {
        let complete = token(&valid());
        for value in ["", "a.b", "a.b.c", &format!("{complete}.x"), "e30..c2ln"] {
            assert!(subject(value, "client", "n", NOW).is_err(), "{value}");
        }
    }

    #[test]
    fn google_authorization_url_asks_only_for_the_identifier() -> Result<()> {
        let address =
            Google::authorization_url("client", "https://issuer.test/back", "s", "n", "c");
        let url = url::Url::parse(&address)?;
        assert_eq!(url.origin().ascii_serialization(), ISSUER);
        let query: std::collections::BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(query.get("scope").map(String::as_str), Some("openid"));
        assert_eq!(
            query.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        assert_eq!(
            query.get("redirect_uri").map(String::as_str),
            Some("https://issuer.test/back")
        );
        Ok(())
    }
}
