//! `OpenID` Connect: the code exchange and the claims of the ID token.
//!
//! The ID token comes directly from the provider's token endpoint over verified TLS. `OpenID`
//! Connect Core 3.1.3.7 (rule 6) allows that connection to stand in for checking the signature, and
//! the built-in providers rely on it. TLS to a server that operators added may end at a proxy of a
//! company, or rest on a private authority, so its signature is checked too, before anything in the
//! token is read. [`Trust`] says which of the two applies. Every other rule about
//! the claims is applied to both. Address evidence comes only from the configured claim or from
//! `UserInfo` at the same issuer after checking the ID token and matching its subject.
//! An ID token from anywhere else must never be passed to this module.

use super::{
    catalog::{AnswersFor, Claim, ClientAuthentication, Issuer, Proof},
    entry::{Address, Person},
    keys::{KeyCache, Source},
    wire::{Destination, RedeemError, Redemption, Wire},
};
use anyhow::{Result, anyhow};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use secrecy::ExposeSecret;
use serde::Deserialize;
use std::{borrow::Cow, time::Instant};
use uuid::Uuid;

/// How far the clocks may differ, and how old a token of this round trip can be.
const CLOCK_SKEW_SECONDS: i64 = 60;
const MAX_TOKEN_AGE_SECONDS: i64 = 10 * 60;
/// The longest identifier `OpenID` Connect allows.
const MAX_SUBJECT_BYTES: usize = 255;

/// What proves that the provider made an ID token.
pub(super) enum Trust<'a> {
    /// The connection it came over. For addresses in the catalog, and the built-in providers whose
    /// server operators enter.
    Connection,
    /// Also a signature by the keys of an added server.
    Signature(&'a KeyCache, Source<'a>),
}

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
pub(super) fn tenant<'a>(issuer: &'a str, before: &str, after: &str) -> Option<&'a str> {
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
    xms_edov: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct UserInfo {
    sub: String,
    email: Option<serde_json::Value>,
    email_verified: Option<serde_json::Value>,
}

/// Exchange the code and validate its ID token first. Only the `UserInfo` address of the same server
/// may receive this exchange's bearer token, and only for its own subject (OIDC Core 5.3.2).
pub(super) async fn redeem(
    wire: &Wire,
    destination: Destination,
    token: &str,
    client: ClientAuthentication,
    (issuer, trust): (ExpectedIssuer<'_>, Trust<'_>),
    redemption: &Redemption<'_>,
) -> Result<Person, RedeemError> {
    let tokens = wire
        .exchange(destination, token, client, redemption)
        .await?;
    let id_token = tokens
        .id_token
        .ok_or_else(|| RedeemError::Unavailable("the answer has no ID token".to_owned()))?;
    if let Trust::Signature(keys, server) = trust {
        let token = id_token.expose_secret();
        keys.verify(wire, &server, token, Instant::now()).await?;
    }
    let answers = redemption.answers;
    let (mut person, has_email) = read(
        id_token.expose_secret(),
        (issuer, answers),
        redemption.client_id,
        redemption.nonce,
        jiff::Timestamp::now().as_second(),
    )
    .map_err(RedeemError::Refused)?;
    let userinfo = match answers {
        AnswersFor::Verified(Proof::UserInfo { path }) => {
            let ExpectedIssuer::Entered(origin) = issuer else {
                return Err(RedeemError::Refused("missing UserInfo issuer"));
            };
            Some(Cow::Owned(format!("{origin}{path}")))
        }
        // The address and its proof always come from the same answer. Microsoft has its proof in the
        // ID token only.
        AnswersFor::Domains {
            proof: Claim::Verified,
            userinfo: Some(address),
            ..
        } if !has_email => Some(Cow::Borrowed(*address)),
        _ => None,
    };
    if let Some(address) = userinfo {
        let access = tokens
            .access_token
            .ok_or(RedeemError::Refused("missing UserInfo access token"))?;
        let info: UserInfo = wire
            .account(Destination::Entered, &address, &access)
            .await?;
        if info.sub != person.subject {
            return Err(RedeemError::Refused(
                "UserInfo subject differs from ID token",
            ));
        }
        person = Person::new(
            person.subject,
            answers,
            Address::confirmed(
                answers,
                info.email.as_ref(),
                info.email_verified.as_ref(),
                None,
            ),
        );
    }
    Ok(person)
}

/// Reads a token without looking at the network, as [`read`] does.
#[cfg(test)]
pub(super) fn person(
    token: &str,
    expected: (ExpectedIssuer<'_>, &AnswersFor<'_>),
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<Person, &'static str> {
    read(token, expected, client_id, nonce, now).map(|(person, _)| person)
}

/// Applies the claim rules of `OpenID` Connect Core 3.1.3.7 to a token that came directly from
/// the provider, and returns its `sub`, with the address if `answers` covers it. Only one audience
/// is accepted: this registration.
///
/// The caller has established where the token comes from: this looks at no signature. It also returns
/// whether the token has an address at all.
fn read(
    token: &str,
    (issuer, answers): (ExpectedIssuer<'_>, &AnswersFor<'_>),
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<(Person, bool), &'static str> {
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
    let printable = |byte| matches!(byte, b' '..=b'~');
    if claims.sub.is_empty()
        || claims.sub.len() > MAX_SUBJECT_BYTES
        || !claims.sub.bytes().all(printable)
    {
        return Err("the ID token has no usable identifier");
    }
    let proof = match answers {
        AnswersFor::Hosted { .. }
        | AnswersFor::Verified(Proof::IdToken)
        | AnswersFor::Domains {
            proof: Claim::Verified,
            ..
        } => claims.email_verified.as_ref(),
        AnswersFor::Verified(Proof::DomainOwner)
        | AnswersFor::Domains {
            proof: Claim::DomainOwner,
            ..
        } => claims.xms_edov.as_ref(),
        _ => None,
    };
    let address = Address::confirmed(answers, claims.email.as_ref(), proof, claims.hd.as_ref());
    let has_email = claims.email.is_some();
    let subject = issuer
        .identifier(claims)
        .ok_or("the identifier is too long")?;
    Ok((Person::new(subject, answers, address), has_email))
}

fn claims(token: &str) -> Result<Claims> {
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(anyhow!("not a compact token"));
    };
    if header.is_empty() || signature.is_empty() {
        return Err(anyhow!("missing token header or signature"));
    }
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
            ("sub", json!("1\0")),
            ("sub", json!("1\n2")),
            ("sub", json!("\u{1b}[31m")),
            ("sub", json!("1\u{7f}")),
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

    /// A different proof source or duplicate verification claim cannot grant entry.
    #[test]
    fn id_token_uses_only_the_configured_evidence() -> Result<()> {
        let mut claims = valid();
        let fields = claims.as_object_mut().ok_or_else(|| anyhow!("claims"))?;
        fields.insert("email".into(), json!("person@partner.example"));
        fields.insert("email_verified".into(), json!(true));
        let accepted = |claims: &Value, proof| {
            let answers = AnswersFor::Verified(proof);
            person(&token(claims), (EXPECTED, &answers), "client", "n", NOW)
                .is_ok_and(|who| who.address.is_ok())
        };
        assert!(accepted(&claims, Proof::IdToken));
        assert!(!accepted(&claims, Proof::UserInfo { path: "/userinfo" }));
        assert!(!accepted(&claims, Proof::DomainOwner));
        for proof in [
            json!("true"),
            json!(false),
            json!(null),
            json!(1),
            json!(true),
        ] {
            claims
                .as_object_mut()
                .ok_or_else(|| anyhow!("claims"))?
                .insert("xms_edov".into(), proof.clone());
            assert_eq!(accepted(&claims, Proof::DomainOwner), proof == json!(true));
        }
        for name in ["xms_edov", "email_verified", "email"] {
            let duplicate = format!(
                r#"{{"{name}":null,{}"#,
                claims.to_string().trim_start_matches('{')
            );
            let compact = format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(duplicate));
            assert!(
                person(
                    &compact,
                    (EXPECTED, &AnswersFor::Verified(Proof::DomainOwner)),
                    "client",
                    "n",
                    NOW
                )
                .is_err()
            );
        }
        assert!(
            serde_json::from_str::<UserInfo>(
                r#"{"sub":"1","email_verified":null,"email_verified":true}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<UserInfo>(r#"{"sub":"1","sub":"2","email_verified":true}"#)
                .is_err()
        );
        Ok(())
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
