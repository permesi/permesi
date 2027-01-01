//! Strict exchange/revocation forms and Basic authentication before database authority checks.
//!
//! Flow Overview: reject duplicates, ambiguous encoding and unsupported authority inputs,
//! ignore unknown extensions, tell which one way of authenticating was used, and retain bearer material in redacted
//! secret types. Application, scope and session claims are never accepted from this form.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{
    HeaderMap,
    header::{AUTHORIZATION, CONTENT_TYPE},
};
use secrecy::{ExposeSecret as _, SecretString};
use service_utils::counters::Series;
use std::collections::BTreeMap;
use uuid::Uuid;

use super::TokenError;
use crate::oauth::{
    client::AuthMethod,
    scope::{MAX_SCOPE_TEXT_BYTES, OAuthScope},
};

/// Disjoint supported grants; bearer values deliberately cannot be formatted or serialized.
#[derive(Clone)]
pub(crate) enum TokenRequest {
    Code(CodeRequest),
    Refresh(RefreshRequest),
}

/// One request to `/token` with who asks. People and machines never share a path behind it.
#[derive(Clone)]
pub(crate) enum Grant {
    Person(TokenRequest, ClientAuthentication),
    Machine(MachineRequest),
}

/// A machine asks for a token for itself. Its secret may still be of any form but a client's.
#[derive(Clone)]
pub(crate) struct MachineRequest {
    pub machine: Uuid,
    pub secret: SecretString,
    /// Refused only after the secret was checked, so that a machine without a right to anything
    /// always gets the same answer.
    pub scopes: Result<Vec<OAuthScope>, TokenError>,
}

/// Exact code/redirect/S256 inputs, independent of refresh-family authority.
#[derive(Clone)]
pub(crate) struct CodeRequest {
    pub code: SecretString,
    pub redirect_uri: String,
    pub verifier: SecretString,
}

/// Refresh scope may only narrow the server-stored family; no application input is accepted.
#[derive(Clone)]
pub(crate) struct RefreshRequest {
    pub token: SecretString,
    pub scopes: Option<Vec<OAuthScope>>,
}

/// A revocation request carries only the presented bearer; the hint grants no authority.
pub(crate) struct RevocationRequest {
    pub token: SecretString,
}

/// Exclusive authentication choice, independent of internal authenticated sessions.
#[derive(Clone)]
pub(crate) enum ClientAuthentication {
    Basic { client: Uuid, secret: SecretString },
    Public(Uuid),
}

impl ClientAuthentication {
    /// Returns only the public registration identifier for keyed rate limiting.
    pub(crate) const fn client_id(&self) -> Uuid {
        match self {
            Self::Basic { client, .. } | Self::Public(client) => *client,
        }
    }

    /// What was presented, to compare with the registered method before any secret is checked.
    pub(crate) const fn method(&self) -> AuthMethod {
        match self {
            Self::Basic { .. } => AuthMethod::ClientSecretBasic,
            Self::Public(_) => AuthMethod::None,
        }
    }
}

/// Starts the secret of every confidential client.
const CLIENT_SECRET_PREFIX: &str = "pcs.";

/// The grant with which a program asks for a token for itself.
const MACHINE_GRANT: &str = "client_credentials";

/// Secrets that were sent in a form, where no client may put them.
pub(crate) static SECRETS_IN_FORM: Series<0> = Series::counter("client_secrets_in_form_total", []);

/// One reading of a `/token` form. The two marks choose only which budget pays for the request.
#[derive(Clone)]
pub(crate) struct ParsedToken {
    /// Asks for a token of a machine. A form that can't be read never counts as one.
    pub machine: bool,
    /// Has a secret or an assertion in the form, so it is refused whatever the value is.
    pub secret_in_form: bool,
    pub result: Result<Grant, TokenError>,
}

/// Parses one bounded form and authentication mechanism, ignoring unrecognized extensions.
/// Duplicate fields, invalid encoding and recognized unsupported authority inputs fail closed.
pub(crate) fn parse(headers: &HeaderMap, body: &[u8]) -> ParsedToken {
    let mut fields = match parse_fields(headers, body) {
        Ok(fields) => fields,
        Err(error) => {
            return ParsedToken {
                machine: false,
                secret_in_form: false,
                result: Err(error),
            };
        }
    };
    ParsedToken {
        machine: fields
            .get("grant_type")
            .is_some_and(|grant| grant == MACHINE_GRANT),
        secret_in_form: in_form(&fields).contains(&true),
        result: take(&mut fields, "grant_type").and_then(|grant| {
            let auth = authentication(headers, &mut fields)?;
            if grant == MACHINE_GRANT {
                return machine_request(&mut fields, auth).map(Grant::Machine);
            }
            Ok(Grant::Person(grant_request(&mut fields, &grant)?, auth))
        }),
    }
}

/// Accepts only a machine by the form of its secret. A client of people can't use this grant, and
/// that needs no lookup.
fn machine_request(
    fields: &mut BTreeMap<String, String>,
    auth: ClientAuthentication,
) -> Result<MachineRequest, TokenError> {
    let foreign = [
        "code",
        "redirect_uri",
        "code_verifier",
        "refresh_token",
        "device_code",
    ];
    if foreign
        .iter()
        .any(|name| fields.get(*name).is_some_and(|value| !value.is_empty()))
    {
        return Err(TokenError::InvalidRequest);
    }
    match auth {
        ClientAuthentication::Basic { client, secret }
            if !secret.expose_secret().starts_with(CLIENT_SECRET_PREFIX) =>
        {
            Ok(MachineRequest {
                machine: client,
                secret,
                scopes: fields
                    .remove("scope")
                    .ok_or(TokenError::InvalidScope)
                    .and_then(|text| scope_list(&text)),
            })
        }
        _ => Err(TokenError::UnauthorizedClient),
    }
}

/// Whether the form has a secret, and whether it has a signed assertion.
fn in_form(fields: &BTreeMap<String, String>) -> [bool; 2] {
    let present = |names: &[&str]| {
        names
            .iter()
            .any(|name| fields.get(*name).is_some_and(|value| !value.is_empty()))
    };
    [
        present(&["client_secret"]),
        present(&["client_assertion", "client_assertion_type"]),
    ]
}

/// Parses RFC 7009 form credentials; an unknown token or hint still yields generic success
/// after current client authentication, while duplicate and ambiguous fields fail closed.
pub(crate) fn parse_revocation(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(RevocationRequest, ClientAuthentication), TokenError> {
    let mut fields = parse_fields(headers, body)?;
    let auth = authentication(headers, &mut fields)?;
    let token = take(&mut fields, "token")?;
    Ok((
        RevocationRequest {
            token: token.into(),
        },
        auth,
    ))
}

/// Applies the same strict encoding rules to exchange and revocation.
fn parse_fields(headers: &HeaderMap, body: &[u8]) -> Result<BTreeMap<String, String>, TokenError> {
    let content = headers.get_all(CONTENT_TYPE).iter().collect::<Vec<_>>();
    if content.len() != 1
        || content
            .first()
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .is_none_or(|s| {
                !s.trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
    {
        return Err(TokenError::InvalidRequest);
    }
    let raw = std::str::from_utf8(body).map_err(|_| TokenError::InvalidRequest)?;
    valid_encoding(raw)?;
    let mut fields = BTreeMap::new();
    for (key, value) in url::form_urlencoded::parse(body) {
        if key.contains('\u{fffd}')
            || value.contains('\u{fffd}')
            || fields
                .insert(key.into_owned(), value.into_owned())
                .is_some()
        {
            return Err(TokenError::InvalidRequest);
        }
    }
    Ok(fields)
}

/// Parses only inputs belonging to the selected grant and rejects mixed authority fields.
fn grant_request(
    fields: &mut BTreeMap<String, String>,
    grant: &str,
) -> Result<TokenRequest, TokenError> {
    match grant {
        "authorization_code" => {
            if ["scope", "refresh_token"]
                .iter()
                .any(|k| fields.get(*k).is_some_and(|v| !v.is_empty()))
            {
                return Err(TokenError::InvalidRequest);
            }
            Ok(TokenRequest::Code(CodeRequest {
                code: take(fields, "code")?.into(),
                // PostgreSQL has no text with a NUL, so it can't compare such an address.
                redirect_uri: take(fields, "redirect_uri")
                    .ok()
                    .filter(|uri| !uri.contains('\0'))
                    .ok_or(TokenError::InvalidRequest)?,
                verifier: take(fields, "code_verifier")?.into(),
            }))
        }
        "refresh_token" => {
            if ["code", "redirect_uri", "code_verifier"]
                .iter()
                .any(|k| fields.get(*k).is_some_and(|v| !v.is_empty()))
            {
                return Err(TokenError::InvalidRequest);
            }
            let scopes = fields
                .remove("scope")
                .map(|text| scope_list(&text))
                .transpose()?;
            Ok(TokenRequest::Refresh(RefreshRequest {
                token: take(fields, "refresh_token")?.into(),
                scopes,
            }))
        }
        _ => Err(TokenError::UnsupportedGrant),
    }
}

/// At most 64 different scopes with single spaces between them.
fn scope_list(text: &str) -> Result<Vec<OAuthScope>, TokenError> {
    if text.is_empty() || text.len() > MAX_SCOPE_TEXT_BYTES {
        return Err(TokenError::InvalidScope);
    }
    OAuthScope::validate_list(text.split(' ').map(str::to_owned).collect())
        .ok()
        .filter(|scopes| scopes.len() <= 64)
        .ok_or(TokenError::InvalidScope)
}

/// Requires a nonempty, single form value; no implicit defaults widen authority.
fn take(fields: &mut BTreeMap<String, String>, key: &str) -> Result<String, TokenError> {
    fields
        .remove(key)
        .filter(|s| !s.is_empty())
        .ok_or(TokenError::InvalidRequest)
}

/// Treats public client IDs as canonical opaque strings, never UUID aliases.
fn client_id(input: &str) -> Result<Uuid, TokenError> {
    let id = Uuid::parse_str(input).map_err(|_| TokenError::InvalidClient)?;
    if id.to_string() != input {
        return Err(TokenError::InvalidClient);
    }
    Ok(id)
}

/// Supports RFC 6749 Basic form-encoded components and public `none` only.
/// A conflicting body identifier or a second way to authenticate is an invalid request. A secret or
/// a signed assertion in the form is no method of any client, so it is refused without a lookup.
fn authentication(
    headers: &HeaderMap,
    fields: &mut BTreeMap<String, String>,
) -> Result<ClientAuthentication, TokenError> {
    let in_form = in_form(fields);
    if let [true, _] = in_form {
        SECRETS_IN_FORM.count([]);
    }
    match in_form.iter().filter(|used| **used).count() {
        0 => {}
        1 if !headers.contains_key(AUTHORIZATION) => return Err(TokenError::InvalidClient),
        _ => return Err(TokenError::InvalidRequest),
    }
    let body_client = fields
        .remove("client_id")
        .filter(|s| !s.is_empty())
        .map(|s| client_id(&s))
        .transpose()?;
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(header) = values.next() else {
        return body_client
            .map(ClientAuthentication::Public)
            .ok_or(TokenError::InvalidClient);
    };
    if values.next().is_some() {
        return Err(TokenError::InvalidRequest);
    }
    let (scheme, value) = header
        .to_str()
        .map_err(|_| TokenError::InvalidClient)?
        .split_once(' ')
        .ok_or(TokenError::InvalidClient)?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return Err(TokenError::InvalidClient);
    }
    // A percent-encoded client ID and secret need under 500 bytes.
    if value.len() > 1024 {
        return Err(TokenError::InvalidClient);
    }
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| TokenError::InvalidClient)?;
    if STANDARD.encode(&bytes) != value {
        return Err(TokenError::InvalidClient);
    }
    let decoded = std::str::from_utf8(&bytes).map_err(|_| TokenError::InvalidClient)?;
    let (name, secret) = decoded.split_once(':').ok_or(TokenError::InvalidClient)?;
    let client = client_id(&component(name)?)?;
    if body_client.is_some_and(|id| id != client) {
        return Err(TokenError::InvalidRequest);
    }
    let secret = component(secret)?;
    if secret.is_empty() {
        return Err(TokenError::InvalidClient);
    }
    Ok(ClientAuthentication::Basic {
        client,
        secret: secret.into(),
    })
}

/// Decodes one Basic component without permitting form separators or lossy UTF-8.
fn component(input: &str) -> Result<String, TokenError> {
    valid_encoding(input).map_err(|_| TokenError::InvalidClient)?;
    if input.contains('&') {
        return Err(TokenError::InvalidClient);
    }
    let form = format!("v={input}");
    let mut pairs = url::form_urlencoded::parse(form.as_bytes());
    let (_, value) = pairs.next().ok_or(TokenError::InvalidClient)?;
    if pairs.next().is_some() || value.contains('\u{fffd}') {
        return Err(TokenError::InvalidClient);
    }
    Ok(value.into_owned())
}

/// Prevents the form decoder from silently accepting malformed percent escapes.
fn valid_encoding(input: &str) -> Result<(), TokenError> {
    let bytes = input.as_bytes();
    for (i, &byte) in bytes.iter().enumerate() {
        if byte == b'%'
            && bytes
                .get(i + 1..i + 3)
                .is_none_or(|v| !v.iter().all(u8::is_ascii_hexdigit))
        {
            return Err(TokenError::InvalidRequest);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    fn parse(
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<(TokenRequest, ClientAuthentication), TokenError> {
        match super::parse(headers, body).result? {
            Grant::Person(request, auth) => Ok((request, auth)),
            Grant::Machine(_) => Err(TokenError::UnsupportedGrant),
        }
    }

    /// Supplies the exact form content type used by token clients.
    fn headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            http::HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        headers
    }

    /// Keeps required inputs valid while testing controlled parser additions.
    fn body(extra: &str) -> String {
        format!(
            "grant_type=authorization_code&code=opaque&redirect_uri=https%3A%2F%2Fc.example%2Fcb&code_verifier=verifier&{extra}"
        )
    }

    #[test]
    fn token_parser_accepts_public_and_form_encoded_basic() {
        let id = "00000000-0000-4000-8000-000000000001";
        let (request, auth) =
            parse(&headers(), body(&format!("client_id={id}")).as_bytes()).unwrap();
        assert_eq!(auth.client_id().to_string(), id);
        let TokenRequest::Code(request) = request else {
            panic!("wrong grant")
        };
        assert_eq!(request.code.expose_secret(), "opaque");
        let mut headers = headers();
        headers.insert(
            AUTHORIZATION,
            format!("Basic {}", STANDARD.encode(format!("{id}:a%3Ab%2B%26c")))
                .parse()
                .unwrap(),
        );
        let (_, auth) = parse(&headers, body("").as_bytes()).unwrap();
        let ClientAuthentication::Basic { secret, .. } = auth else {
            panic!("wrong method")
        };
        assert_eq!(secret.expose_secret(), "a:b+&c");
        // An empty optional body identifier is absent, including with Basic authentication.
        let (_, auth) = parse(&headers, body("client_id=").as_bytes()).unwrap();
        assert_eq!(auth.client_id().to_string(), id);
    }

    /// Revocation reuses strict client authentication but treats a hint as non-authoritative.
    #[test]
    fn revocation_parser_rejects_ambiguous_credentials_and_fields() {
        let id = "00000000-0000-4000-8000-000000000001";
        let (request, auth) = parse_revocation(
            &headers(),
            format!("client_id={id}&token=opaque&token_type_hint=access_token").as_bytes(),
        )
        .unwrap();
        assert_eq!(auth.client_id().to_string(), id);
        assert_eq!(request.token.expose_secret(), "opaque");
        for body in [
            format!("client_id={id}&token=one&token=two"),
            format!("client_id={id}&token=%ZZ"),
            format!("client_id={id}&token="),
        ] {
            assert!(matches!(
                parse_revocation(&headers(), body.as_bytes()),
                Err(TokenError::InvalidRequest)
            ));
        }
        assert!(matches!(
            parse_revocation(&headers(), b"token=opaque"),
            Err(TokenError::InvalidClient)
        ));
    }

    /// A secret or an assertion in the form is another method and not a malformed request; two
    /// methods at once are one.
    #[test]
    fn client_authentication_names_exactly_one_method() {
        let id = "00000000-0000-4000-8000-000000000001";
        let mut basic = headers();
        basic.insert(
            AUTHORIZATION,
            format!("Basic {}", STANDARD.encode(format!("{id}:secret")))
                .parse()
                .unwrap(),
        );
        let outcome = |headers: &HeaderMap, extra: &str| {
            let extra = format!("client_id={id}&{extra}");
            let token = parse(headers, body(&extra).as_bytes()).map(|(_, auth)| auth.method());
            let revocation = format!("token=opaque&{extra}");
            assert_eq!(
                token,
                parse_revocation(headers, revocation.as_bytes()).map(|(_, auth)| auth.method())
            );
            token
        };
        for absent in [
            "",
            "client_secret=&client_assertion=&client_assertion_type=",
        ] {
            assert_eq!(outcome(&headers(), absent), Ok(AuthMethod::None));
            assert_eq!(outcome(&basic, absent), Ok(AuthMethod::ClientSecretBasic));
        }
        for form in [
            "client_secret=other",
            "client_assertion=a.b.c",
            "client_assertion_type=x",
        ] {
            assert_eq!(outcome(&headers(), form), Err(TokenError::InvalidClient));
            assert_eq!(outcome(&basic, form), Err(TokenError::InvalidRequest));
        }
        assert_eq!(
            outcome(&headers(), "client_secret=other&client_assertion=a.b.c"),
            Err(TokenError::InvalidRequest)
        );
    }

    /// Unknown extensions have no authority; RFC 6749 requires ignoring them.
    #[test]
    fn token_parser_ignores_unknown_extensions_without_accepting_duplicates() {
        let id = "00000000-0000-4000-8000-000000000001";
        let (_, auth) = parse(
            &headers(),
            body(&format!(
                "client_id={id}&vendor_extension=ignored&nonce=ignored&resource=ignored&audience=ignored"
            ))
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(auth.client_id().to_string(), id);
        assert!(matches!(
            parse(
                &headers(),
                body(&format!(
                    "client_id={id}&vendor_extension=one&vendor_extension=two"
                ))
                .as_bytes()
            ),
            Err(TokenError::InvalidRequest)
        ));
    }

    #[test]
    fn token_parser_rejects_ambiguous_and_authority_fields() {
        for extra in [
            "code=second",
            "scope=platform%3Aadmin",
            "client_secret=secret",
            "code_verifier=%xy",
            "client_id=%ff",
            "client_id=not-a-client",
        ] {
            assert!(parse(&headers(), body(extra).as_bytes()).is_err());
        }
        let mut headers = headers();
        headers.append(AUTHORIZATION, http::HeaderValue::from_static("Basic bad"));
        headers.append(AUTHORIZATION, http::HeaderValue::from_static("Basic bad"));
        assert!(matches!(
            parse(&headers, body("").as_bytes()),
            Err(TokenError::InvalidRequest)
        ));
    }

    #[test]
    fn token_parser_rejects_conflicting_authentication_and_encoding_aliases() {
        let id = "00000000-0000-4000-8000-000000000001";
        let other = "00000000-0000-4000-8000-000000000002";
        let mut headers = headers();
        headers.insert(
            AUTHORIZATION,
            format!("Basic {}", STANDARD.encode(format!("{id}:secret")))
                .parse()
                .unwrap(),
        );
        assert!(matches!(
            parse(&headers, body(&format!("client_id={other}")).as_bytes()),
            Err(TokenError::InvalidRequest)
        ));
        assert!(matches!(parse(&headers,body("client%5fid=00000000-0000-4000-8000-000000000001&client_id=00000000-0000-4000-8000-000000000001").as_bytes()),Err(TokenError::InvalidRequest)));
        headers.insert(
            AUTHORIZATION,
            format!("Basic {}", STANDARD.encode(format!("{id}:secret%ff")))
                .parse()
                .unwrap(),
        );
        assert!(matches!(
            parse(&headers, body("").as_bytes()),
            Err(TokenError::InvalidClient)
        ));
        headers.remove(AUTHORIZATION);
        assert!(matches!(
            parse(&headers, body("").as_bytes()),
            Err(TokenError::InvalidClient)
        ));
        assert!(matches!(
            parse(
                &headers,
                format!("grant_type=password&client_id={id}").as_bytes()
            ),
            Err(TokenError::UnsupportedGrant)
        ));
        headers.append(
            CONTENT_TYPE,
            http::HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        assert!(matches!(
            parse(&headers, body(&format!("client_id={id}")).as_bytes()),
            Err(TokenError::InvalidRequest)
        ));
    }
    /// Refresh parses a distinct grant, retaining only redacted token and exact optional scopes.
    #[test]
    fn token_parser_refresh_rejects_mixed_grants_and_scope_ambiguity() {
        let base = "grant_type=refresh_token&client_id=00000000-0000-4000-8000-000000000001&refresh_token=opaque";
        assert!(matches!(
            parse(&headers(), base.as_bytes()),
            Ok((TokenRequest::Refresh(_), _))
        ));
        for extra in [
            "scope=",
            "scope=jobs%3Aread+jobs%3Aread",
            "scope=jobs%3Aread++runs%3Aread",
            "code=other",
            "redirect_uri=https%3A%2F%2Fclient.example",
            "code_verifier=verifier",
            "refresh_token=second",
        ] {
            assert!(parse(&headers(), format!("{base}&{extra}").as_bytes()).is_err());
        }
        assert!(
            parse(
                &headers(),
                format!("{base}&scope=openid+offline_access+jobs%3Aread").as_bytes()
            )
            .is_ok()
        );
    }
}
