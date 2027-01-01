//! Browser authorization adapter using existing sessions and a database state machine.
//!
//! Flow Overview: GET validates and stores the request, then resumes with the existing
//! session or hands an opaque handle to the Web login route. Resume serves minimal
//! consent or issues a code using saved consent. An application can demand a new sign-in, which comes first. POST requires browser binding, the
//! bound full session, and a one-use CSRF capability; form input cannot carry scopes.
//! Redirects use the exact registered string plus encoded protocol parameters only.
//! No submitted URL, code, cookie, nonce, SQL error, or authorization context is logged.

pub(crate) mod provider_hint;
pub(crate) mod sign_in;

use super::auth::{
    AuthConfig, AuthState, Client, RateLimitAction, SessionKind, extract_client_ip,
    hash_session_token,
    session::{authenticate_session, extract_session_token},
};
use crate::oauth::{
    authorization::{
        AuthorizationService, Decision, Error, Outcome, ProtocolError, SessionBinding,
        crypto::SecretValue,
        request::{AuthorizationInput, RequestedScope},
        storage::Started,
    },
    oidc::{Discovery, OAuthState, TokenSecurityMetadata},
    redirect_uri::RedirectUri,
};
use axum::{
    Form, Json,
    extract::{
        Query, State,
        rejection::{FormRejection, QueryRejection},
    },
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{
            CACHE_CONTROL, CONTENT_SECURITY_POLICY, LOCATION, REFERRER_POLICY, SET_COOKIE,
            X_FRAME_OPTIONS,
        },
    },
    response::{Html, IntoResponse, Response},
};
use serde::Deserialize;
use service_utils::api_error::ErrorPage;
use sqlx::PgPool;
use std::{fmt::Write as _, sync::Arc};
use uuid::Uuid;

pub(crate) const BROWSER_COOKIE: &str = "__Host-permesi_oauth";

/// Canonical public JWKS location advertised as `jwks_uri`; `/jwks.json` stays an alias.
pub(crate) const JWKS_PATH: &str = "/.well-known/jwks.json";

#[utoipa::path(get, path="/.well-known/openid-configuration", responses((status=200, description="OpenID Connect Discovery 1.0 metadata for the implemented authorization-code, token and signing capabilities. The nonce claim is in an ID token only if the client sent a nonce, which public clients must do", body=Discovery),(status=429,description="Shared protocol work budget exhausted; retry after the Retry-After delay",headers(("Retry-After"=String,description="Seconds to wait")))), tag="oauth")]
/// Returns static public issuer metadata without database budgets or header-derived identity.
pub(crate) async fn discovery(State(oauth): State<Arc<OAuthState>>) -> Response {
    issuer_metadata(&oauth)
}

#[utoipa::path(get, path="/.well-known/oauth-authorization-server", responses((status=200, description="RFC 8414 authorization server metadata; the same document as OIDC discovery", body=Discovery),(status=429,description="Shared protocol work budget exhausted; retry after the Retry-After delay",headers(("Retry-After"=String,description="Seconds to wait")))), tag="oauth")]
/// Serves RFC 8414 metadata for OAuth clients that do not use the OIDC discovery path.
pub(crate) async fn authorization_server_metadata(
    State(oauth): State<Arc<OAuthState>>,
) -> Response {
    issuer_metadata(&oauth)
}

/// Builds both discovery documents from the configured issuer alone.
/// Request headers never contribute; no database, OpenBao or NATS call is made.
fn issuer_metadata(oauth: &OAuthState) -> Response {
    let issuer = &oauth.config.issuer;
    public_metadata(
        Json(Discovery {
            issuer: issuer.clone(),
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            revocation_endpoint: format!("{issuer}/revoke"),
            introspection_endpoint: format!("{issuer}/introspect"),
            userinfo_endpoint: format!("{issuer}/userinfo"),
            jwks_uri: format!("{issuer}{JWKS_PATH}"),
            scopes_supported: vec!["openid", "profile", "email", "offline_access"],
            claims_supported: vec![
                "sub",
                "iss",
                "aud",
                "exp",
                "iat",
                "auth_time",
                "nonce",
                "at_hash",
                "name",
                "profile",
                "picture",
                "website",
                "email",
                "email_verified",
            ],
            response_types_supported: vec!["code"],
            response_modes_supported: vec!["query"],
            subject_types_supported: vec!["public"],
            id_token_signing_alg_values_supported: vec!["RS256"],
            code_challenge_methods_supported: vec!["S256"],
            grant_types_supported: vec![
                "authorization_code",
                "refresh_token",
                "client_credentials",
            ],
            logout: crate::oauth::oidc::LogoutMetadata {
                backchannel_logout_supported: true,
                backchannel_logout_session_supported: false,
            },
            token_security: TokenSecurityMetadata {
                token_endpoint_auth_methods_supported: vec!["client_secret_basic", "none"],
                revocation_auth_methods: vec!["client_secret_basic", "none"],
                introspection_auth_methods: vec!["client_secret_basic"],
                authorization_response_iss_parameter_supported: true,
            },
            prompt_values_supported: vec!["none", "login", "consent"],
            request_parameter_supported: false,
            request_uri_parameter_supported: false,
            claims_parameter_supported: false,
        })
        .into_response(),
        oauth.config.jwks_cache_ttl,
    )
}

#[utoipa::path(get,path="/.well-known/jwks.json",responses((status=200,description="Retained OpenBao RSA public signing versions (advertised jwks_uri)",body=crate::oauth::oidc::Jwks),(status=429,description="Forced-refresh IP limit or shared protocol work budget exhausted"),(status=503,description="OAuth/key source unavailable")),tag="oauth")]
/// Serves the advertised `jwks_uri`; identical to `/jwks.json`, including refresh limits.
pub(crate) async fn well_known_jwks(
    oauth: State<Arc<OAuthState>>,
    auth: State<Arc<AuthState>>,
    headers: HeaderMap,
) -> Response {
    jwks(oauth, auth, headers).await
}

#[utoipa::path(get,path="/jwks.json",responses((status=200,description="Retained OpenBao RSA public signing versions; compatibility alias of /.well-known/jwks.json",body=crate::oauth::oidc::Jwks),(status=429,description="Forced-refresh IP limit or shared protocol work budget exhausted"),(status=503,description="OAuth/key source unavailable")),tag="oauth")]
/// Publishes cached public OpenBao key versions without using the authentication database.
/// Single-flight refresh and negative caching bound upstream reads; malformed keys fail closed.
pub(crate) async fn jwks(
    State(oauth): State<Arc<OAuthState>>,
    State(auth): State<Arc<AuthState>>,
    headers: HeaderMap,
) -> Response {
    let refresh = requests_jwks_refresh(&headers);
    if refresh
        && let Some(status) =
            oauth_rate_limited(&auth, &headers, RateLimitAction::JwksRefresh).await
    {
        return secured(status.into_response());
    }
    match oauth.jwks_with_max_age(refresh).await {
        Ok((keys, max_age)) => public_metadata(Json(keys).into_response(), max_age),
        Err(_) => secured(StatusCode::SERVICE_UNAVAILABLE.into_response()),
    }
}

/// Parses case-insensitive HTTP cache directives across repeated header fields.
/// Quoted zero is accepted; this selects a refresh, never bypasses its shared budget.
fn requests_jwks_refresh(headers: &HeaderMap) -> bool {
    headers
        .get_all(CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|directive| {
            let directive = directive.trim();
            let (name, value) = directive.split_once('=').unwrap_or((directive, ""));
            name.trim().eq_ignore_ascii_case("no-cache")
                || (name.trim().eq_ignore_ascii_case("max-age")
                    && matches!(value.trim(), "0" | "\"0\""))
        })
}

#[utoipa::path(get,path="/authorize",description="Every client needs PKCE with S256. With openid, a public client must also send a nonce; for a confidential client it is recommended. The registered client type decides.",params(AuthorizationInput),responses((status=200,description="Minimal consent page",body=String,content_type="text/html"),(status=303,description="Validated client redirect or existing Web login",headers(("Location"=String,description="Exact registered redirect with code/state or protocol error, or configured login. A refused parameter is named in error_description, never its value"))),(status=400,description="Page that explains an invalid request without a trusted redirect",body=String,content_type="text/html"),(status=429,description="Shared authorization request rate limit exceeded"),(status=503,description="The database did not answer in time")),tag="oauth")]
/// Persists validated requests before login; raw code plaintext exists only in a client redirect.
pub(crate) async fn authorize(
    State(pool): State<PgPool>,
    State(oauth): State<Arc<OAuthState>>,
    State(auth): State<Arc<AuthState>>,
    headers: HeaderMap,
    input: Result<Query<AuthorizationInput>, QueryRejection>,
) -> Response {
    if let Some(status) = oauth_rate_limited(&auth, &headers, RateLimitAction::Authorize).await {
        return secured(status.into_response());
    }
    let Ok(Query(mut input)) = input else {
        return request_refused();
    };
    let Ok(browser) = browser_token(&headers).map_or_else(SecretValue::generate, Ok) else {
        return secured(StatusCode::INTERNAL_SERVER_ERROR.into_response());
    };
    let service = AuthorizationService {
        pool: &pool,
        config: &oauth.config,
    };
    if auth.providers().is_none() {
        input.provider = None;
    }
    let started = match service.start(input, &browser).await {
        Ok(started) => started,
        Err(error) => return error_response(error, &oauth.config.issuer),
    };
    let mut response = first_advance(&service, &started, &browser, &headers, &auth).await;
    let cookie = format!(
        "{BROWSER_COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={}",
        browser.expose(),
        oauth.config.request_ttl
    );
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(SET_COOKIE, value);
    }
    response
}

/// An opaque request locator is the only browser-visible authorization resume input.
#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in=Query)]
pub(crate) struct ResumeInput {
    #[param(value_type=String, format="uuid")]
    pub request_id: Uuid,
}

#[utoipa::path(get,path="/authorize/resume",params(ResumeInput),responses((status=200,description="Minimal consent page",body=String,content_type="text/html"),(status=303,description="Client or login redirect"),(status=400,description="Page that explains an invalid, expired or browser-mismatched request",body=String,content_type="text/html"),(status=429,description="Shared OAuth rate limit exceeded"),(status=503,description="The database did not answer in time")),tag="oauth")]
/// Resumes stored authority after login/MFA on any replica, requiring the binding cookie.
pub(crate) async fn resume(
    State(pool): State<PgPool>,
    State(oauth): State<Arc<OAuthState>>,
    State(auth): State<Arc<AuthState>>,
    headers: HeaderMap,
    input: Result<Query<ResumeInput>, QueryRejection>,
) -> Response {
    if let Some(status) = oauth_rate_limited(&auth, &headers, RateLimitAction::Authorize).await {
        return secured(status.into_response());
    }
    let (Ok(Query(input)), Some(browser)) = (input, browser_token(&headers)) else {
        return authorization_unavailable();
    };
    let response = advance(
        &AuthorizationService {
            pool: &pool,
            config: &oauth.config,
        },
        input.request_id,
        &browser,
        &headers,
        Decision::Resume,
        &auth,
    )
    .await;
    if response.status() == StatusCode::BAD_REQUEST {
        return authorization_unavailable();
    }
    response
}

/// Consent form accepts only a stored request, CSRF capability and binary decision.
#[derive(Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConsentInput {
    #[schema(value_type=String, format="uuid")]
    request_id: Uuid,
    csrf: String,
    decision: String,
}

#[utoipa::path(post,path="/authorize/consent",request_body(content=ConsentInput,content_type="application/x-www-form-urlencoded"),responses((status=303,description="Validated redirect with code or access_denied"),(status=400,description="Invalid consent form, or a page that explains an expired or mismatched request",content((String="text/html"),(serde_json::Value="application/json"))),(status=429,description="Shared OAuth rate limit exceeded"),(status=503,description="The database did not answer in time")),tag="oauth")]
/// Requires server-generated CSRF plus bound browser/full session; scope additions are rejected.
pub(crate) async fn consent(
    State(pool): State<PgPool>,
    State(oauth): State<Arc<OAuthState>>,
    State(auth): State<Arc<AuthState>>,
    headers: HeaderMap,
    input: Result<Form<ConsentInput>, FormRejection>,
) -> Response {
    let issuer = &oauth.config.issuer;
    if !consent_origin_allowed(&headers, issuer) {
        return direct_invalid();
    }
    if let Some(status) = oauth_rate_limited(&auth, &headers, RateLimitAction::Authorize).await {
        return secured(status.into_response());
    }
    let (Ok(Form(input)), Some(browser)) = (input, browser_token(&headers)) else {
        return direct_invalid();
    };
    let Ok(csrf) = SecretValue::parse(&input.csrf) else {
        return direct_invalid();
    };
    let decision = match input.decision.as_str() {
        "allow" => Decision::Allow(csrf),
        "cancel" => Decision::Cancel(csrf),
        _ => return direct_invalid(),
    };
    let response = advance(
        &AuthorizationService {
            pool: &pool,
            config: &oauth.config,
        },
        input.request_id,
        &browser,
        &headers,
        decision,
        &auth,
    )
    .await;
    if response.status() == StatusCode::BAD_REQUEST {
        return authorization_unavailable();
    }
    response
}

/// Permits issuer-origin consent posts and browser-proven same-origin opaque posts.
/// This checks only origin isolation; browser/session binding and CSRF remain required.
/// Opaque posts require same-origin Fetch Metadata; native consent forms use same-origin
/// referrer policy so browsers without Fetch Metadata can send their actual Origin. Non-browser callers without Origin still require every stored proof.
fn consent_origin_allowed(headers: &HeaderMap, issuer: &str) -> bool {
    match headers.get("origin") {
        None => true,
        Some(origin) => match origin.to_str() {
            Ok(origin) if origin == issuer => true,
            Ok("null") => headers
                .get("sec-fetch-site")
                .is_some_and(|site| site == "same-origin"),
            _ => false,
        },
    }
}

/// Extracts the existing full session without using internal roles as OAuth authority.
async fn session_binding(
    headers: &HeaderMap,
    pool: &PgPool,
) -> Result<Option<SessionBinding>, StatusCode> {
    let session = authenticate_session(headers, pool).await?;
    Ok(session
        .filter(|s| s.kind == SessionKind::Full)
        .and_then(|s| {
            extract_session_token(headers).map(|token| SessionBinding {
                user_id: s.user_id,
                hash: hash_session_token(&token),
                client: Client::of(headers),
            })
        }))
}

/// Advances a new request and counts what became of a demanded sign-in when it arrived.
async fn first_advance(
    service: &AuthorizationService<'_>,
    started: &Started,
    browser: &SecretValue,
    headers: &HeaderMap,
    auth: &AuthState,
) -> Response {
    let result = outcome(
        service,
        started.id,
        browser,
        headers,
        Decision::Resume,
        auth,
    )
    .await;
    if let Some(demand) = started.demand {
        let became = match &result {
            Ok(Ok(Outcome::Login { .. } | Outcome::StillUnmet { .. })) => Some("asked"),
            Ok(Ok(_)) => Some("met_at_once"),
            Ok(Err(error)) if matches!(error.protocol, ProtocolError::LoginRequired) => {
                Some("refused_silent")
            }
            _ => None,
        };
        if let Some(became) = became {
            demand.record(became, started.client_id);
        }
    }
    answer(service, auth, result)
}

/// Adapts domain outcomes of a request that is under way.
async fn advance(
    service: &AuthorizationService<'_>,
    id: Uuid,
    browser: &SecretValue,
    headers: &HeaderMap,
    decision: Decision,
    auth: &AuthState,
) -> Response {
    let result = outcome(service, id, browser, headers, decision, auth).await;
    answer(service, auth, result)
}

/// Advances with a shared budget bound to request and browser digest.
/// A foreign browser cannot exhaust the authentic browser's budget by learning the locator.
/// PostgreSQL remains responsible for verifying every browser/session/consent binding.
async fn outcome(
    service: &AuthorizationService<'_>,
    id: Uuid,
    browser: &SecretValue,
    headers: &HeaderMap,
    decision: Decision,
    auth: &AuthState,
) -> Result<Result<Outcome, Error>, StatusCode> {
    if let Some(status) = request_rate_limited(auth, id, browser).await {
        return Err(status);
    }
    let session = session_binding(headers, service.pool).await?;
    Ok(service
        .advance(id, browser, session.as_ref(), decision)
        .await)
}

fn answer(
    service: &AuthorizationService<'_>,
    auth: &AuthState,
    result: Result<Result<Outcome, Error>, StatusCode>,
) -> Response {
    let issuer = &service.config.issuer;
    let result = match result {
        Ok(result) => result,
        Err(status) => return secured(status.into_response()),
    };
    match result {
        Ok(Outcome::Login {
            request_id,
            expires_at,
            provider_flow,
            sign_in,
        }) => redirect_response(&login_location(
            auth.config(),
            request_id,
            expires_at.to_jiff().as_millisecond(),
            provider_flow,
            sign_in,
        )),
        Ok(Outcome::StillUnmet {
            request_id,
            expires_at,
        }) => still_unmet_page(&login_location(
            auth.config(),
            request_id,
            expires_at.to_jiff().as_millisecond(),
            false,
            true,
        )),
        Ok(Outcome::Consent {
            request_id,
            csrf,
            client,
            application,
            account,
            callback_origin,
            scopes,
        }) => consent_page(&ConsentPage {
            id: request_id,
            csrf: &csrf,
            client: &client,
            application: &application,
            account: &account,
            callback_origin: &callback_origin,
            scopes: &scopes,
        }),
        Ok(Outcome::Redirect {
            redirect,
            code,
            state,
        }) => protocol_redirect(
            &redirect,
            &[Some(("code", code.expose()))],
            state.as_deref(),
            issuer,
        ),
        Ok(Outcome::Denied { redirect, state }) => protocol_redirect(
            &redirect,
            &[Some(("error", "access_denied"))],
            state.as_deref(),
            issuer,
        ),
        Err(error) => error_response(error, issuer),
    }
}

/// Apply the shared per-authorization budget scoped to the browser binding.
async fn request_rate_limited(
    auth: &AuthState,
    id: Uuid,
    browser: &SecretValue,
) -> Option<StatusCode> {
    auth.rate_limiter()
        .check_email(
            &format!("oauth-request/{id}/{}", hex::encode(browser.hash())),
            RateLimitAction::Authorize,
        )
        .await
        .denial_status()
}

/// Extracts a canonical host-only browser-binding cookie, rejecting duplicate occurrences.
fn browser_token(headers: &HeaderMap) -> Option<SecretValue> {
    let cookie = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    let mut values = cookie
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, _)| *name == BROWSER_COOKIE);
    let (_, value) = values.next()?;
    if values.next().is_some() {
        return None;
    }
    SecretValue::parse(value).ok()
}

/// Shows errors directly unless a validated exact redirect was explicitly attached.
fn error_response(error: Error, issuer: &str) -> Response {
    if error.database {
        return secured(StatusCode::SERVICE_UNAVAILABLE.into_response());
    }
    match error.redirect {
        Some(redirect) => protocol_redirect(
            &redirect,
            &[
                Some(("error", error.protocol.as_str())),
                error.description.map(|text| ("error_description", text)),
            ],
            error.state.as_deref(),
            issuer,
        ),
        None => request_refused(),
    }
}

/// Send the pending authorization to the configured frontend origin, never the mail path. The marks
/// only tell the page what to ask the server for.
fn login_location(
    auth: &AuthConfig,
    request_id: Uuid,
    expires_ms: i64,
    provider_flow: bool,
    sign_in: bool,
) -> String {
    let provider = if provider_flow {
        "&oauth_provider=1"
    } else {
        ""
    };
    let sign_in = if sign_in { "&oauth_sign_in=1" } else { "" };
    format!(
        "{}/login?oauth_request={request_id}&oauth_expires={expires_ms}{provider}{sign_in}",
        auth.frontend_origin()
    )
}

/// Builds response parameters without parsing/reserializing the original redirect URI.
/// Original path/query bytes remain exact; the result, unchanged state and RFC 9207 iss are added.
fn protocol_redirect(
    redirect: &RedirectUri,
    result: &[Option<(&str, &str)>],
    state: Option<&str>,
    issuer: &str,
) -> Response {
    redirect_response(&protocol_location(redirect, result, state, issuer))
}

/// The address of [`protocol_redirect`], for a page that leaves by itself.
fn protocol_location(
    redirect: &RedirectUri,
    result: &[Option<(&str, &str)>],
    state: Option<&str>,
    issuer: &str,
) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.extend_pairs(result.iter().flatten());
    query.append_pair("iss", issuer);
    if let Some(state) = state {
        query.append_pair("state", state);
    }
    let separator = if redirect.as_str().contains('?') {
        '&'
    } else {
        '?'
    };
    format!("{}{separator}{}", redirect.as_str(), query.finish())
}

/// Emits a redirect without ever logging the Location header or response body.
fn redirect_response(location: &str) -> Response {
    let Ok(location) = HeaderValue::from_str(location) else {
        return secured(StatusCode::INTERNAL_SERVER_ERROR.into_response());
    };
    secured((StatusCode::SEE_OTHER, [(LOCATION, location)]).into_response())
}

/// Renders stored scopes read-only with fully escaped display text and no script execution.
/// Form navigation is unrestricted by CSP because browsers cannot match IPv6 callbacks;
/// the state machine independently permits only the exact registered redirect URI.
struct ConsentPage<'a> {
    id: Uuid,
    csrf: &'a SecretValue,
    client: &'a str,
    application: &'a str,
    account: &'a str,
    callback_origin: &'a str,
    scopes: &'a [RequestedScope],
}

pub(crate) const BRAND_MARK_SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 4h3a2 2 0 0 1 2 2v14"/><path d="M2 20h3"/><path d="M13 20h9"/><path d="M10 12v.01"/><path d="M13 4.562v16.157a1 1 0 0 1-1.242.97L5 20V5.562a2 2 0 0 1 1.515-1.94l4-1A2 2 0 0 1 13 4.561Z"/></svg>"#;

/// Renders only server-validated identity, callback origin and immutable requested scopes.
fn consent_page(page: &ConsentPage<'_>) -> Response {
    let mut items = String::new();
    for scope in page.scopes {
        let label = match scope.name.as_str() {
            "openid" => "Sign in and identify your account",
            "profile" => "Read your profile",
            "email" => "Read your verified email address",
            "address" => "Read your address",
            "phone" => "Read your phone number",
            "offline_access" => "Maintain access while you are offline",
            _ => {
                if scope.description.is_empty() {
                    &scope.name
                } else {
                    &scope.description
                }
            }
        };
        let _ = write!(items, "<li>{}</li>", escape_html(label));
    }
    let mut response = secured(Html(format!("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Authorize access · Permesi</title><style>body{{font:18px system-ui;max-width:38rem;margin:4rem auto;padding:1rem;color:#0f172a;background:#fff}}.brand{{display:inline-flex;align-items:center;gap:.5rem;font-weight:600;margin-bottom:1.5rem}}button{{cursor:pointer;padding:.7rem 1.2rem;margin:.5rem}}button:hover{{background:#ddd}}button:focus-visible{{outline:3px solid #345}}@media(prefers-color-scheme:dark){{body{{color:#f8fafc;background:#0f172a}}button{{color:#f8fafc;background:#1e293b;border:1px solid #475569}}button:hover{{background:#334155}}}}</style></head><body><div class=\"brand\">{BRAND_MARK_SVG}<span>Permesi</span></div><h1>Authorize access</h1><p>{} / {}</p><p>Signed in as: <strong>{}</strong></p><p>Return to: <strong>{}</strong></p><p>To use another account, cancel, sign out of Permesi, then start again from the application. This request cannot be transferred between accounts.</p><h2>Requesting access to</h2><ul>{items}</ul><form method=\"post\" action=\"/authorize/consent\"><input type=\"hidden\" name=\"request_id\" value=\"{}\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button class=\"cursor-pointer\" name=\"decision\" value=\"allow\">Allow</button><button class=\"cursor-pointer\" name=\"decision\" value=\"cancel\">Cancel</button></form></body></html>", escape_html(page.application), escape_html(page.client), escape_html(page.account), escape_html(page.callback_origin), page.id, page.csrf.expose())).into_response());
    response
        .headers_mut()
        .insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"));
    response
        .headers_mut()
        .insert(REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    response
}

/// Escapes registry/client display text so an administrator cannot inject consent markup.
fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Uses stable direct errors without reflecting request fields or leaking context.
fn direct_invalid() -> Response {
    secured(
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": ProtocolError::InvalidRequest.as_str()})),
        )
            .into_response(),
    )
}

/// Explains an unavailable browser request without reconstructing OAuth authority
/// from a stale locator or sending the user to an unverified application URL.
fn authorization_unavailable() -> Response {
    error_page(
        "Authorization unavailable",
        "This authorization request has expired or is no longer available.",
        "Open the application that requested access and start sign-in again. Do not reuse this page.",
    )
}

/// Explains a request that may not be sent back to an application. It has one sentence for every
/// reason, so nobody learns whether a client exists.
fn request_refused() -> Response {
    error_page(
        "Sign-in can't start",
        "Permesi doesn't know the application that sent you here, the address it wants you to return to isn't registered, or its request is malformed.",
        "Tell the people who run the application. They have to compare its client ID and its redirect address with the registered ones, character by character.",
    )
}

/// Ends a circle: this browser keeps coming back with the same session, which is too old for the
/// application. An outdated copy of the sign-in page does that by itself.
fn still_unmet_page(login: &str) -> Response {
    let advice = format!(
        "Load the sign-in page again, or sign out of Permesi first. <a href=\"{}\">Open the sign-in page</a>",
        escape_html(login)
    );
    message_page(
        StatusCode::OK,
        "Sign in again",
        "The application asks you to sign in again, and that hasn't happened yet.",
        &advice,
    )
}

/// Renders fixed text only: nothing that was submitted may appear on the page. The mark keeps the
/// router from turning it into the JSON of other errors.
fn error_page(title: &'static str, reason: &'static str, advice: &'static str) -> Response {
    let mut page = message_page(StatusCode::BAD_REQUEST, title, reason, advice);
    page.extensions_mut().insert(ErrorPage);
    page
}

/// Renders fixed text, and in `advice` HTML that the caller made safe.
fn message_page(
    status: StatusCode,
    title: &'static str,
    reason: &'static str,
    advice: &str,
) -> Response {
    secured((status, Html(format!("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{title} · Permesi</title><style>body{{font:18px system-ui;max-width:38rem;margin:4rem auto;padding:1rem;color:#0f172a;background:#fff}}.brand{{display:inline-flex;align-items:center;gap:.5rem;font-weight:600;margin-bottom:1.5rem}}a{{color:#1d4ed8;cursor:pointer}}a:hover{{text-decoration-thickness:3px}}a:focus-visible{{outline:3px solid #345}}@media(prefers-color-scheme:dark){{body{{color:#f8fafc;background:#0f172a}}a{{color:#93c5fd}}}}</style></head><body><div class=\"brand\">{BRAND_MARK_SVG}<span>Permesi</span></div><h1>{title}</h1><p>{reason}</p><p>{advice}</p></body></html>"))).into_response())
}

/// Applies shared IP protection before OAuth transactions or OpenBao/cache work.
async fn oauth_rate_limited(
    auth: &AuthState,
    headers: &HeaderMap,
    action: RateLimitAction,
) -> Option<StatusCode> {
    auth.rate_limiter()
        .check_ip(extract_client_ip(headers).as_deref(), action)
        .await
        .denial_status()
}

/// Makes only nonsecret positive discovery/JWKS responses cacheable for the bounded TTL.
fn public_metadata(response: Response, ttl: i64) -> Response {
    let mut response = secured(response);
    if let Ok(value) = HeaderValue::from_str(&format!("public, max-age={ttl}")) {
        response.headers_mut().insert(CACHE_CONTROL, value);
    }
    response
}

/// Prevents caching, referrer/code leakage and framing; consent has no external resources.
fn secured(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"));
    // For browsers that don't know `frame-ancestors`.
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod frontend_tests {
    use super::*;

    #[test]
    fn authorize_frontend_login_location_ignores_mail_prefix() {
        let auth = AuthConfig::new("https://frontend.test:8443/console".to_owned());
        let request_id = Uuid::nil();
        let response = redirect_response(&login_location(&auth, request_id, 100, false, false));

        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response.headers().get(LOCATION),
            Some(&HeaderValue::from_static(
                "https://frontend.test:8443/login?oauth_request=00000000-0000-0000-0000-000000000000&oauth_expires=100",
            ))
        );
    }
}
