//! What a server says about itself (`OpenID` Connect Discovery 1.0), read when an operator asks.
//!
//! Flow Overview:
//! 1) An operator enters the address of a server, which is its issuer. Anything but a plain HTTPS
//!    address is refused before a request is sent.
//! 2) This server reads the document below that address and the public keys that it names.
//! 3) The operator sees every address in it and confirms them. [`Found::digest`] ties that to exactly
//!    these values: saving reads the document again and compares.
//!
//! The confirmed addresses are stored. A sign-in never reads the document, so a server can't move
//! its token address, which gets the client secret, without an operator.
//!
//! Security boundary: the answer comes from an address that somebody typed. It is short, never
//! followed to another address, and becomes one of a few fixed results: neither its text nor where a
//! name leads to is told to anybody. Every address in it has to pass the same rules as the entered one.

use super::{
    Description,
    catalog::{ClientAuthentication, Issuer, Server},
    keys::{Algorithm, KeySet, MAX_KEYS_BYTES},
    wire::{FetchError, Wire},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use url::Url;

/// Matches the database constraint for the issuer.
pub(super) const MAX_ISSUER_BYTES: usize = 255;
/// Matches the database constraint for the other addresses.
const MAX_ENDPOINT_BYTES: usize = 1024;
const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
const PATH: &str = "/.well-known/openid-configuration";

/// Parameters of a sign-in that this server sets or that would change where the answer goes. The
/// address of a sign-in page can have others.
const RESERVED: [&str; 12] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "scope",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "prompt",
    "response_mode",
    "request",
    "request_uri",
];

/// Why a server can't be used, as the operator reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(super) enum Refused {
    #[error("the address is not a plain HTTPS address")]
    InvalidAddress,
    #[error("the server gave no answer")]
    Unreachable,
    #[error("the address is not allowed")]
    PrivateAddress,
    #[error("the certificate is not trusted")]
    Certificate,
    #[error("there is no discovery document")]
    NotFound,
    #[error("the answer is no usable discovery document")]
    NotADocument,
    #[error("the document names another issuer")]
    IssuerDiffers,
    #[error("the issuer is for everybody")]
    PlaceholderIssuer,
    #[error("the issuer is this server")]
    OwnIssuer,
    #[error("the provider is built in")]
    CatalogIssuer,
    #[error("the authorization code flow is missing")]
    NoCodeFlow,
    #[error("no signature algorithm fits")]
    NoAlgorithm,
    #[error("no way to authenticate the client fits")]
    NoClientMethod,
    #[error("PKCE with S256 is missing")]
    NoS256,
    #[error("no key is usable")]
    NoKeys,
}

/// How the identifiers of people depend on the client ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Subjects {
    /// They don't, or the server doesn't say so.
    Public,
    /// Another client ID gives everybody another identifier.
    Pairwise,
    /// It depends on the registration there.
    Both,
}

/// The values that this server uses. Everything else in the document is ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(super) struct Found {
    /// Exactly as the server writes it in every ID token.
    pub(super) issuer: String,
    pub(super) authorization_endpoint: String,
    pub(super) token_endpoint: String,
    pub(super) jwks_uri: String,
    pub(super) userinfo_endpoint: Option<String>,
    pub(super) client_auth: ClientAuthentication,
    pub(super) names_issuer: bool,
    pub(super) subjects: Subjects,
}

impl Found {
    /// The same for the same values, and different for any other.
    pub(super) fn digest(&self) -> Result<String, serde_json::Error> {
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(self)?)))
    }
}

#[derive(Deserialize)]
struct Document {
    issuer: String,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    jwks_uri: Option<String>,
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    response_types_supported: Vec<String>,
    #[serde(default)]
    id_token_signing_alg_values_supported: Vec<String>,
    #[serde(default)]
    subject_types_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    code_challenge_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

/// Whether this text can be the issuer of a server: `https://`, a host and an optional path, in the
/// one form that every program reads the same way.
pub(super) fn valid_issuer(text: &str) -> bool {
    if text.len() > MAX_ISSUER_BYTES {
        return false;
    }
    let Some(url) = plain(text) else {
        return false;
    };
    // Reading an address resolves dot segments, a usual port and capital letters in the host. Only
    // the slash behind a host without a path may be missing.
    url.query().is_none()
        && (url.as_str() == text
            || (url.path() == "/" && url.as_str().strip_suffix('/') == Some(text)))
}

/// An HTTPS address without user, fragment or anything that hides a path separator.
fn plain(text: &str) -> Option<Url> {
    let lower = text.to_ascii_lowercase();
    let hidden = ["%2f", "%5c", "%2e", "%00", "\\"];
    if !text.bytes().all(|byte| byte.is_ascii_graphic())
        || hidden.iter().any(|part| lower.contains(part))
    {
        return None;
    }
    Url::parse(text).ok().filter(|url| {
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && !text.contains(['@', '#'])
    })
}

/// The entered address with the host in lower case, which every program reads as the same. The rest
/// stays: a path in capital letters is another one.
fn lower_host(entered: &str) -> String {
    let start = entered.find("://").map_or(0, |found| found + 3);
    let end = entered
        .get(start..)
        .and_then(|rest| rest.find('/'))
        .map_or(entered.len(), |found| start + found);
    let (origin, path) = entered.split_at(end);
    format!("{}{path}", origin.to_ascii_lowercase())
}

/// Microsoft puts everybody's personal account into this one tenant, so it stands for no company.
/// <https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference>
const PERSONAL_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

/// Whether an issuer is a tenant that everybody can have an account in.
fn everybody(issuer: &str) -> bool {
    issuer.to_ascii_lowercase().contains(PERSONAL_TENANT)
}

/// Whether two issuers differ by nothing but the slash at the end.
pub(super) fn same_but_slash(one: &str, other: &str) -> bool {
    let bare = |text| str::strip_suffix(text, '/').unwrap_or(text);
    bare(one) == bare(other)
}

/// Whether the catalog has this server already, with checks of its own.
fn built_in(issuer: &str) -> bool {
    Description::all().iter().any(|known| match &known.server {
        Server::Fixed {
            issuer: Issuer::Is(own) | Issuer::IsOrBare(own),
            ..
        } => same_but_slash(own, issuer),
        // A single tenant can be added: the built-in entry is for all of them.
        Server::Fixed { .. } | Server::Added { .. } => false,
        Server::Operated { usual, .. } => usual.is_some_and(|own| same_but_slash(own, issuer)),
    })
}

/// Reads what the server at `entered` says about itself and checks that this server can use all of
/// it. `own` is the issuer of this server. It stores nothing and authorizes nobody.
pub(super) async fn check(wire: &Wire, own: &str, entered: &str) -> Result<Found, Refused> {
    let entered = &lower_host(entered);
    if !valid_issuer(entered) {
        return Err(Refused::InvalidAddress);
    }
    known_already(own, entered)?;
    if everybody(entered) {
        return Err(Refused::PlaceholderIssuer);
    }
    let address = format!("{}{PATH}", entered.strip_suffix('/').unwrap_or(entered));
    let answer = wire.document(&address, MAX_DOCUMENT_BYTES).await;
    let answer = answer.map_err(|error| match error {
        FetchError::Unreachable | FetchError::Status(500..) => Refused::Unreachable,
        FetchError::PrivateAddress => Refused::PrivateAddress,
        FetchError::Certificate => Refused::Certificate,
        FetchError::Status(404 | 410) => Refused::NotFound,
        FetchError::TooLong | FetchError::Status(_) => Refused::NotADocument,
    })?;
    let document = serde_json::from_slice(&answer.body).map_err(|_| Refused::NotADocument)?;
    let found = usable(wire, own, entered, document)?;
    // Whatever goes wrong here, the operator has to look at the address of the keys.
    let keys = wire.document(&found.jwks_uri, MAX_KEYS_BYTES).await;
    keys.ok()
        .and_then(|keys| KeySet::parse(&keys.body))
        .ok_or(Refused::NoKeys)?;
    Ok(found)
}

fn known_already(own: &str, issuer: &str) -> Result<(), Refused> {
    if same_but_slash(own, issuer) {
        return Err(Refused::OwnIssuer);
    }
    if built_in(issuer) {
        return Err(Refused::CatalogIssuer);
    }
    Ok(())
}

fn usable(wire: &Wire, own: &str, entered: &str, document: Document) -> Result<Found, Refused> {
    let issuer = document.issuer;
    if issuer.contains(['{', '}']) || everybody(&issuer) {
        return Err(Refused::PlaceholderIssuer);
    }
    // Both forms lead to this document, so the server's own is the exact one.
    if !same_but_slash(&issuer, entered) || !valid_issuer(&issuer) {
        return Err(Refused::IssuerDiffers);
    }
    known_already(own, &issuer)?;
    let has = |list: &[String], wanted: &str| list.iter().any(|item| item == wanted);
    if !has(&document.response_types_supported, "code") {
        return Err(Refused::NoCodeFlow);
    }
    if !document
        .id_token_signing_alg_values_supported
        .iter()
        .any(|name| Algorithm::parse(name).is_some())
    {
        return Err(Refused::NoAlgorithm);
    }
    let client_auth = match document.token_endpoint_auth_methods_supported {
        // The default of the specification.
        None => ClientAuthentication::Basic,
        Some(methods) if has(&methods, "client_secret_basic") => ClientAuthentication::Basic,
        Some(methods) if has(&methods, "client_secret_post") => ClientAuthentication::Form,
        Some(_) => return Err(Refused::NoClientMethod),
    };
    if document
        .code_challenge_methods_supported
        .is_some_and(|methods| !has(&methods, "S256"))
    {
        return Err(Refused::NoS256);
    }
    let subjects = match (
        has(&document.subject_types_supported, "public"),
        has(&document.subject_types_supported, "pairwise"),
    ) {
        (true, true) => Subjects::Both,
        (false, true) => Subjects::Pairwise,
        _ => Subjects::Public,
    };
    let required = |address: Option<String>| address.ok_or(Refused::NotADocument);
    let authorization = endpoint(wire, &required(document.authorization_endpoint)?, true)?;
    let token = endpoint(wire, &required(document.token_endpoint)?, false)?;
    let jwks = endpoint(wire, &required(document.jwks_uri)?, false)?;
    let userinfo = document
        .userinfo_endpoint
        .map(|address| endpoint(wire, &address, false))
        .transpose()?;
    Ok(Found {
        issuer,
        authorization_endpoint: authorization,
        token_endpoint: token,
        jwks_uri: jwks,
        userinfo_endpoint: userinfo,
        client_auth,
        names_issuer: document.authorization_response_iss_parameter_supported,
        subjects,
    })
}

/// An address of the document in the form that is stored and used.
fn endpoint(wire: &Wire, text: &str, with_query: bool) -> Result<String, Refused> {
    let url = plain(text).ok_or(Refused::NotADocument)?;
    let query_fits = url.query().is_none()
        || (with_query
            && url
                .query_pairs()
                .all(|(name, _)| !RESERVED.contains(&name.as_ref())));
    if !query_fits || url.as_str().len() > MAX_ENDPOINT_BYTES {
        return Err(Refused::NotADocument);
    }
    if !wire.allows(&url) {
        return Err(Refused::PrivateAddress);
    }
    Ok(url.into())
}

#[cfg(test)]
mod tests;
