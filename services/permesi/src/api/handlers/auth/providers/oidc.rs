//! `OpenID` Connect: the code exchange and the claims of the ID token.
//!
//! The ID token comes directly from the provider's token endpoint over verified TLS. `OpenID`
//! Connect Core 3.1.3.7 (rule 6) allows that connection to stand in for checking the signature, and
//! the keys to check it with would come over the same kind of connection. Every other rule about
//! the claims is applied. An ID token from anywhere else must never be passed to this module.

use super::{
    catalog::{AnswersFor, ClientAuthentication, Issuer},
    entry::{Address, Person},
    wire::{Destination, RedeemError, Redemption, Wire},
};
use anyhow::{Result, anyhow};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use secrecy::ExposeSecret;
use serde::Deserialize;
use uuid::Uuid;

/// How far the clocks may differ, and how old a token of this round trip can be.
const CLOCK_SKEW_SECONDS: i64 = 60;
const MAX_TOKEN_AGE_SECONDS: i64 = 10 * 60;
/// The longest identifier `OpenID` Connect allows.
const MAX_SUBJECT_BYTES: usize = 255;

/// Whose ID tokens count.
#[derive(Clone, Copy)]
pub(super) enum ExpectedIssuer<'a> {
    Known(&'a Issuer),
    /// The address operators entered, exactly.
    Entered(&'a str),
}

impl ExpectedIssuer<'_> {
    /// Whether the `iss` of a response (RFC 9207) names this provider.
    pub(super) fn answers(self, issuer: &str) -> bool {
        match self {
            Self::Entered(expected) => issuer == expected,
            Self::Known(Issuer::Is(expected) | Issuer::IsOrBare(expected)) => issuer == *expected,
            Self::Known(Issuer::PerTenant { before, after }) => {
                tenant(issuer, before, after).is_some()
            }
        }
    }

    /// Whether an ID token's `iss` names this provider. With one issuer for each tenant, the token
    /// must also belong to the tenant it names.
    fn signs(self, claims: &Claims) -> bool {
        match self {
            Self::Known(Issuer::IsOrBare(expected)) => {
                claims.iss == *expected || expected.strip_prefix("https://") == Some(&claims.iss)
            }
            Self::Known(Issuer::PerTenant { before, after }) => tenant(&claims.iss, before, after)
                .is_some_and(|tenant| claims.tid.as_deref() == Some(tenant)),
            _ => self.answers(&claims.iss),
        }
    }
}

impl ExpectedIssuer<'_> {
    /// The identifier to store. `sub` is unique within its issuer, so an issuer for each tenant
    /// makes the tenant a part of it.
    fn identifier(self, claims: Claims) -> Option<String> {
        let identifier = match self {
            Self::Known(Issuer::PerTenant { .. }) => format!("{}:{}", claims.tid?, claims.sub),
            _ => claims.sub,
        };
        (identifier.len() <= MAX_SUBJECT_BYTES).then_some(identifier)
    }
}

/// The tenant in an issuer: a UUID in its usual form and nothing else.
fn tenant<'a>(issuer: &'a str, before: &str, after: &str) -> Option<&'a str> {
    let tenant = issuer.strip_prefix(before)?.strip_suffix(after)?;
    (Uuid::try_parse(tenant).ok()?.to_string() == tenant).then_some(tenant)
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
    #[serde(default)]
    tid: Option<String>,
    exp: i64,
    iat: i64,
    nonce: String,
    // Read as any value: a provider that sends something odd here must still be able to sign in
    // people who are connected by their identifier.
    #[serde(default)]
    email: Option<serde_json::Value>,
    #[serde(default)]
    email_verified: Option<serde_json::Value>,
    #[serde(default)]
    hd: Option<serde_json::Value>,
}

/// Exchanges the code and returns whose account it is.
pub(super) async fn redeem(
    wire: &Wire,
    destination: Destination,
    token: &str,
    client: ClientAuthentication,
    (issuer, answers): (ExpectedIssuer<'_>, &AnswersFor),
    redemption: &Redemption<'_>,
) -> Result<Person, RedeemError> {
    let tokens = wire
        .exchange(destination, token, client, redemption)
        .await?;
    let id_token = tokens
        .id_token
        .ok_or_else(|| RedeemError::Unavailable("the answer has no ID token".to_owned()))?;
    person(
        id_token.expose_secret(),
        (issuer, answers),
        redemption.client_id,
        redemption.nonce,
        jiff::Timestamp::now().as_second(),
    )
    .map_err(RedeemError::Refused)
}

/// Applies the claim rules of `OpenID` Connect Core 3.1.3.7 to a token that came directly from
/// the provider, and returns its `sub`, with the address if `answers` covers it. Only one audience
/// is accepted: this registration.
pub(super) fn person(
    token: &str,
    (issuer, answers): (ExpectedIssuer<'_>, &AnswersFor),
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<Person, &'static str> {
    let claims = claims(token).map_err(|_| "the ID token is malformed")?;
    if !issuer.signs(&claims) {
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
    let address = Address::confirmed(
        answers,
        claims.email.as_ref(),
        claims.email_verified.as_ref(),
        claims.hd.as_ref(),
    );
    let subject = issuer
        .identifier(claims)
        .ok_or("the identifier is too long")?;
    Ok(Person { subject, address })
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
    const ISSUER: &str = "https://accounts.google.com";
    const EXPECTED: ExpectedIssuer<'static> = ExpectedIssuer::Known(&Issuer::IsOrBare(ISSUER));

    fn subject(
        token: &str,
        issuer: ExpectedIssuer<'_>,
        client_id: &str,
        nonce: &str,
        now: i64,
    ) -> Result<String, &'static str> {
        person(token, (issuer, &AnswersFor::Nobody), client_id, nonce, now).map(|who| who.subject)
    }

    fn token(claims: &Value) -> String {
        format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims.to_string()))
    }

    fn valid() -> Value {
        json!({"iss":ISSUER,"sub":"108","aud":"client","exp":NOW+3600,"iat":NOW,"nonce":"n"})
    }

    #[test]
    fn id_token_subject_needs_every_claim_to_match() {
        let check = |claims: &Value| subject(&token(claims), EXPECTED, "client", "n", NOW);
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
            assert!(
                subject(value, EXPECTED, "client", "n", NOW).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn tenant_issuer_must_match_the_tenant_of_the_token() {
        const TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
        const OTHER: &str = "11111111-2222-4333-8444-555555555555";
        let issuer = Issuer::PerTenant {
            before: "https://login.example/",
            after: "/v2.0",
        };
        let expected = ExpectedIssuer::Known(&issuer);
        let accepted = |iss: &str, tid: &Value| {
            let mut claims = valid();
            if let Some(claims) = claims.as_object_mut() {
                claims.insert("iss".to_owned(), json!(iss));
                claims.insert("tid".to_owned(), tid.clone());
            }
            subject(&token(&claims), expected, "client", "n", NOW).is_ok()
        };
        let own = format!("https://login.example/{TENANT}/v2.0");
        assert!(accepted(&own, &json!(TENANT)));
        assert!(expected.answers(&own));
        assert!(!accepted(&own, &json!(OTHER)));
        assert!(!accepted(&own, &json!(null)));
        for wrong in [
            "https://login.example//v2.0".to_owned(),
            "https://login.example/common/v2.0".to_owned(),
            format!("https://login.example/{TENANT}"),
            format!("https://login.example/{TENANT}/v2.0/"),
            format!("https://login.example/{}/v2.0", TENANT.to_uppercase()),
            format!("https://evil.example/{TENANT}/v2.0"),
            format!("https://login.example/{TENANT}/x/v2.0"),
        ] {
            assert!(!accepted(&wrong, &json!(TENANT)), "{wrong}");
            assert!(!expected.answers(&wrong), "{wrong}");
        }
    }
}
