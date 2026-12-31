//! Bounded OAuth token adapter; session cookies never authenticate delegated clients.
//!
//! Flow Overview: the router reads a `/token` form once, before it charges any budget, and hands
//! over the [`TokenForm`]. Enforce a complete-request deadline and body limit, parse the strict form /
//! Basic inputs of the other endpoints, apply distinct shared PostgreSQL budgets, and call the transaction-owned
//! exchange, revocation or introspection. Only committed issuance reaches JSON.
//! Every response prevents caching and contains no
//! redirects, SQL/OpenBao diagnostics, submitted secrets or internal authorization details.

use super::auth::{
    AuthState, RateLimitAction, RateLimitConfig, RateLimitDecision, client_subject,
    extract_client_ip,
};
use crate::oauth::{
    client::require_method,
    credentials::{CredentialError, ReaderProof},
    machines::grant,
    oidc::OAuthState,
    tokens::{
        self, TokenError, TokenResponse,
        introspection::{Introspection, introspect as introspect_token},
        request::{self, ClientAuthentication, Grant, MachineRequest, ParsedToken},
    },
};
use axum::{
    Json,
    extract::{Request, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CACHE_CONTROL, CONTENT_TYPE, PRAGMA, RETRY_AFTER, WWW_AUTHENTICATE},
    },
    middleware::Next,
    response::{IntoResponse as _, Response},
};
use secrecy::ExposeSecret as _;
use serde::Serialize;
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use utoipa::ToSchema;

/// What a `/token` request asks for, or why it is refused. It is read exactly once: two readers could
/// take a repeated or encoded `grant_type` for different grants, and charge one and serve the
/// other. Reading it authorizes nothing.
#[derive(Clone)]
pub(crate) struct TokenForm(ParsedToken);

impl TokenForm {
    /// Reads a complete body of at most `limit` bytes.
    pub(crate) fn read(headers: &HeaderMap, body: &[u8], limit: usize) -> Self {
        Self(if body.len() > limit {
            ParsedToken {
                machine: false,
                secret_in_form: false,
                result: Err(TokenError::InvalidRequest),
            }
        } else {
            request::parse(headers, body)
        })
    }

    /// Whether a machine asks for a token for itself. It only chooses the budgets.
    pub(crate) const fn is_machine(&self) -> bool {
        self.0.machine
    }

    /// The refusal of a request with a secret in the form, which needs no lookup.
    pub(crate) fn secret_in_form(&self) -> Option<Response> {
        match self.0.result {
            Err(error) if self.0.secret_in_form => Some(failure(error, false)),
            _ => None,
        }
    }
}

/// OAuth error envelope deliberately excludes submitted values and diagnostic text.
#[derive(Serialize, ToSchema)]
struct TokenFailure {
    error: &'static str,
}

#[utoipa::path(post,path="/token",request_body(content=String,content_type="application/x-www-form-urlencoded",description="grant_type=authorization_code with code, redirect_uri, code_verifier; or grant_type=refresh_token with refresh_token and optional narrowing scope; or grant_type=client_credentials with scope, for machines. Public clients supply client_id; confidential clients and machines use HTTP Basic"),responses((status=200,description="Committed RS256 access token, optional initial OIDC ID token and rotating refresh token after explicit offline consent. A machine gets only the access token",body=TokenResponse),(status=400,description="Invalid request, client, grant, scope or unsupported grant type",body=TokenFailure),(status=401,description="Invalid HTTP Basic client authentication",body=TokenFailure),(status=429,description="A shared budget is used up; Retry-After has the seconds",body=TokenFailure),(status=503,description="Issuer or exchange dependency unavailable",body=TokenFailure)),tag="oauth")]
/// Exchanges S256 codes or single-use refresh tokens, and gives machines tokens for themselves; failures
/// before commit roll back the owned transaction.
pub(crate) async fn token(
    State(pool): State<PgPool>,
    State(oauth): State<Arc<OAuthState>>,
    State(auth): State<Arc<AuthState>>,
    request: Request,
) -> Response {
    let supplied_auth = request
        .headers()
        .contains_key(axum::http::header::AUTHORIZATION);
    let machine = request
        .extensions()
        .get::<TokenForm>()
        .is_some_and(TokenForm::is_machine);
    let address = extract_client_ip(request.headers());
    let result = tokio::time::timeout(
        Duration::from_millis(oauth.config.tokens.timeout_ms),
        handle(&pool, &oauth, &auth, request),
    )
    .await
    .unwrap_or_else(|_| {
        tracing::warn!("A token request reached its deadline before the commit");
        Err(TokenError::Unavailable)
    });
    // Outside the deadline: a commit that was sent can succeed after we stop waiting, and then the
    // token is spent while the application was told to try again.
    let result = match result {
        Ok(Pending::Person(pending)) => pending.commit().await,
        Ok(Pending::Machine(pending)) => match pending.commit().await {
            Ok((response, used)) => {
                used.note(&pool, address.as_deref()).await;
                Ok(response)
            }
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    if machine {
        grant::count(result.as_ref().map(|_| ()).map_err(|error| *error));
    }
    match result {
        Ok(response) => no_cache(Json(response).into_response()),
        Err(error) => failure(error, supplied_auth),
    }
}

#[utoipa::path(post,path="/revoke",request_body(content=String,content_type="application/x-www-form-urlencoded",description="RFC 7009 token plus optional token_type_hint; public clients send client_id and confidential clients use HTTP Basic"),responses((status=200,description="The token no longer counts, or this client never had it"),(status=400,description="Malformed request, or an ID token or the token of a machine, which cannot be revoked here",body=TokenFailure),(status=401,description="Invalid HTTP Basic client authentication",body=TokenFailure),(status=429,description="Shared revocation budget exhausted",body=TokenFailure),(status=503,description="Revocation dependency unavailable",body=TokenFailure)),tag="oauth")]
/// Ends an access token, or a refresh token with its whole family, after current client
/// authentication.
/// Unknown, rotated, expired and already revoked tokens never disclose their status.
pub(crate) async fn revoke(
    State(pool): State<PgPool>,
    State(oauth): State<Arc<OAuthState>>,
    State(auth): State<Arc<AuthState>>,
    request: Request,
) -> Response {
    let supplied_auth = request
        .headers()
        .contains_key(axum::http::header::AUTHORIZATION);
    let result = tokio::time::timeout(
        Duration::from_millis(oauth.config.tokens.timeout_ms),
        handle_revocation(&pool, &oauth, &auth, request),
    )
    .await
    .unwrap_or(Err(TokenError::Unavailable));
    match result {
        Ok(()) => no_cache(StatusCode::OK.into_response()),
        Err(error) => failure(error, supplied_auth),
    }
}

/// The OAuth endpoints for applications' servers, which answer in RFC 6749's error format.
pub(crate) fn answers_in_oauth_format(path: &str) -> bool {
    matches!(path, "/token" | "/revoke" | "/introspect")
}

#[utoipa::path(post,path="/introspect",request_body(content=String,content_type="application/x-www-form-urlencoded",description="RFC 7662 token plus optional token_type_hint; confidential clients only, with HTTP Basic"),responses((status=200,description="Whether this access token of the caller's application still counts now",body=Introspection),(status=400,description="Malformed request or no client authentication",body=TokenFailure),(status=401,description="Invalid HTTP Basic client authentication",body=TokenFailure),(status=429,description="Shared introspection budget exhausted",body=TokenFailure),(status=503,description="No answer possible; treat the token as not active",body=TokenFailure)),tag="oauth")]
/// Tells a confidential client whether an access token of its application still counts.
/// Tokens of other applications, refresh and ID tokens and made-up ones all get the same answer.
pub(crate) async fn introspect(
    State(pool): State<PgPool>,
    State(oauth): State<Arc<OAuthState>>,
    State(auth): State<Arc<AuthState>>,
    request: Request,
) -> Response {
    let supplied_auth = request
        .headers()
        .contains_key(axum::http::header::AUTHORIZATION);
    let result = tokio::time::timeout(
        Duration::from_millis(oauth.config.tokens.timeout_ms),
        handle_introspection(&pool, &oauth, &auth, request),
    )
    .await
    .unwrap_or(Err(TokenError::Unavailable));
    match result {
        Ok(answer) => no_cache(Json(answer).into_response()),
        Err(error) => failure(error, supplied_auth),
    }
}

/// Charges its own budgets, so asking often never takes from token requests or the reverse.
/// Only a secret that this process has not verified before costs a slow hash; those attempts
/// have the smaller budget of the token endpoint.
async fn handle_introspection(
    pool: &PgPool,
    oauth: &OAuthState,
    auth: &AuthState,
    request: Request,
) -> Result<Introspection, TokenError> {
    let (parts, body) = request.into_parts();
    let ip = extract_client_ip(&parts.headers);
    let policy = &oauth.config.tokens;
    let limiter = auth.rate_limiter().configured(RateLimitConfig::new(
        policy.rate_window,
        policy.introspection_attempts,
        policy.introspection_attempts,
    ));
    allowed(
        limiter
            .check_ip(ip.as_deref(), RateLimitAction::Introspection)
            .await,
    )?;
    let body = axum::body::to_bytes(body, policy.max_body_bytes)
        .await
        .map_err(|_| TokenError::InvalidRequest)?;
    let (request, authentication) = request::parse_revocation(&parts.headers, &body)?;
    if !require_method(pool, authentication.client_id(), authentication.method()).await? {
        return Err(TokenError::InvalidClient);
    }
    // An application without a secret has nothing to prove that it is the one asking.
    let ClientAuthentication::Basic { client, secret } = authentication else {
        return Err(TokenError::InvalidClient);
    };
    let proof = oauth
        .credentials
        .reader(pool, client, secret.expose_secret())
        .await
        .map_err(client_error)?;
    let application = match proof {
        ReaderProof::Proved { application } => application,
        ReaderProof::Unproved(candidate) => {
            let limiter = auth.rate_limiter().configured(RateLimitConfig::new(
                policy.rate_window,
                policy.ip_attempts,
                policy.client_ip_attempts,
            ));
            let subject = format!("token-client/{client}/ip/{}", client_subject(ip.as_deref()));
            allowed(
                limiter
                    .check_email(&subject, RateLimitAction::IntrospectionProof)
                    .await,
            )?;
            oauth
                .credentials
                .prove(candidate)
                .await
                .map_err(client_error)?
        }
    };
    introspect_token(pool, oauth, application, &request).await
}

/// Turns a spent budget into its protocol error.
fn allowed(decision: RateLimitDecision) -> Result<(), TokenError> {
    match decision {
        RateLimitDecision::Allowed => Ok(()),
        RateLimitDecision::Limited(seconds) => Err(TokenError::Limited(seconds)),
        RateLimitDecision::Unavailable => Err(TokenError::Unavailable),
    }
}

/// Says only whether the client was refused or could not be checked.
fn client_error(error: CredentialError) -> TokenError {
    match error {
        CredentialError::Unavailable => TokenError::Unavailable,
        CredentialError::Database(error) => error.into(),
        _ => TokenError::InvalidClient,
    }
}

/// Enforces a distinct shared PostgreSQL revocation budget before client proof or lookup.
async fn handle_revocation(
    pool: &PgPool,
    oauth: &OAuthState,
    auth: &AuthState,
    request: Request,
) -> Result<(), TokenError> {
    let (parts, body) = request.into_parts();
    let ip = extract_client_ip(&parts.headers);
    let policy = &oauth.config.tokens;
    let limiter = auth.rate_limiter().configured(RateLimitConfig::new(
        policy.rate_window,
        policy.ip_attempts,
        policy.client_ip_attempts,
    ));
    allowed(
        limiter
            .check_ip(ip.as_deref(), RateLimitAction::TokenRevocation)
            .await,
    )?;
    let body = axum::body::to_bytes(body, oauth.config.tokens.max_body_bytes)
        .await
        .map_err(|_| TokenError::InvalidRequest)?;
    let (request, authentication) = request::parse_revocation(&parts.headers, &body)?;
    allowed(
        limiter
            .check_email(
                &format!(
                    "token-client/{}/ip/{}",
                    authentication.client_id(),
                    client_subject(ip.as_deref())
                ),
                RateLimitAction::TokenRevocation,
            )
            .await,
    )?;
    tokens::revoke_token(pool, oauth, request, authentication).await
}

/// A token that nobody has yet, because its receipt is not committed.
enum Pending<'a> {
    Person(tokens::PendingIssuance<'a>),
    Machine(grant::Pending<'a>),
}

/// Throttles before Argon2 or signing; uses no browser authority. A request that could not be read
/// is charged to its network like every other one. Machines have a budget of their own, so that many
/// agents behind one address don't lock out the people there.
async fn handle<'a>(
    pool: &'a PgPool,
    oauth: &'a OAuthState,
    auth: &AuthState,
    request: Request,
) -> Result<Pending<'a>, TokenError> {
    let (mut parts, body) = request.into_parts();
    let ip = extract_client_ip(&parts.headers);
    let policy = &oauth.config.tokens;
    let limiter = auth.rate_limiter().configured(RateLimitConfig::new(
        policy.rate_window,
        policy.ip_attempts,
        policy.client_ip_attempts,
    ));
    let form = if let Some(form) = parts.extensions.remove::<TokenForm>() {
        form
    } else {
        // The router passes a request without a body on as it is.
        let body = axum::body::to_bytes(body, policy.max_body_bytes)
            .await
            .map_err(|_| TokenError::InvalidRequest)?;
        TokenForm::read(&parts.headers, &body, policy.max_body_bytes)
    };
    if form.is_machine() {
        let limiter = limiter.configured(RateLimitConfig::new(
            policy.rate_window,
            policy.machine_ip_attempts,
            policy.machine_ip_attempts,
        ));
        allowed(
            limiter
                .check_ip(ip.as_deref(), RateLimitAction::MachineToken)
                .await,
        )?;
    } else {
        allowed(
            limiter
                .check_ip(ip.as_deref(), RateLimitAction::TokenExchange)
                .await,
        )?;
    }
    let (request, authentication) = match form.0.result? {
        Grant::Person(request, authentication) => (request, authentication),
        Grant::Machine(request) => {
            return machine_token(pool, oauth, auth, request)
                .await
                .map(Pending::Machine);
        }
    };
    allowed(
        limiter
            .check_email(
                &format!(
                    "token-client/{}/ip/{}",
                    authentication.client_id(),
                    client_subject(ip.as_deref())
                ),
                RateLimitAction::TokenExchange,
            )
            .await,
    )?;
    tokens::exchange(pool, oauth, request, authentication)
        .await
        .map(Pending::Person)
}

/// Issues a token to a machine. Its own budget comes after the proof, so a stranger who knows the
/// ID of a machine can't use it up.
async fn machine_token<'a>(
    pool: &'a PgPool,
    oauth: &OAuthState,
    auth: &AuthState,
    request: MachineRequest,
) -> Result<grant::Pending<'a>, TokenError> {
    let policy = &oauth.config.tokens;
    let proof = grant::prove(pool, request.machine, &request.secret).await?;
    allowed(
        auth.rate_limiter()
            .configured(RateLimitConfig::new(
                policy.rate_window,
                policy.machine_attempts,
                policy.machine_attempts,
            ))
            .check_email(
                &format!("machine/{}", proof.machine()),
                RateLimitAction::MachineTokenClient,
            )
            .await,
    )?;
    grant::sign(pool, oauth, proof, request.scopes?)
        .await?
        .record(pool, oauth)
        .await
}

/// Preserve token protocol and cache headers for rejection at the router boundary.
pub(crate) fn limited_response() -> Response {
    failure(TokenError::Limited(1), false)
}

/// The client's network is banned. Says nothing about the application.
pub(crate) fn denied_response() -> Response {
    failure(TokenError::Denied, false)
}

/// A body the router did not accept: too many at once, or an invalid request.
pub(crate) fn body_refused(status: StatusCode) -> Response {
    if status == StatusCode::TOO_MANY_REQUESTS {
        limited_response()
    } else {
        failure(TokenError::InvalidRequest, false)
    }
}

/// Uses RFC 6749 status/challenge semantics without revealing registration or credential state.
fn failure(error: TokenError, supplied_auth: bool) -> Response {
    let status = match error {
        TokenError::InvalidClient | TokenError::RevokedSecret if supplied_auth => {
            StatusCode::UNAUTHORIZED
        }
        TokenError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        TokenError::Limited(_) => StatusCode::TOO_MANY_REQUESTS,
        TokenError::Denied => StatusCode::FORBIDDEN,
        _ => StatusCode::BAD_REQUEST,
    };
    let mut response = (
        status,
        Json(TokenFailure {
            error: error.as_str(),
        }),
    )
        .into_response();
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static("Basic realm=\"permesi\""),
        );
    }
    if let TokenError::Limited(seconds) = error {
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from(seconds.max(1)));
    }
    no_cache(response)
}

/// Answers the endpoints for applications' servers in the OAuth error format when the server-wide request
/// deadline cut the handler off. That deadline's bare `503` would otherwise become the API
/// envelope, whose `error` member is an object and not the string RFC 6749 requires.
pub(crate) async fn deadline_response(request: Request, next: Next) -> Response {
    let oauth = answers_in_oauth_format(request.uri().path());
    let response = next.run(request).await;
    // The handlers' own errors already have a body type.
    if oauth
        && response.status() == StatusCode::SERVICE_UNAVAILABLE
        && !response.headers().contains_key(CONTENT_TYPE)
    {
        return failure(TokenError::Unavailable, false);
    }
    response
}

/// Applies to the complete token router, including method and extractor failures.
pub(crate) async fn prevent_cache(response: Response) -> Response {
    no_cache(response)
}

/// Every exchange response is non-cacheable and has no navigation target.
fn no_cache(mut response: Response) -> Response {
    let headers: &mut HeaderMap = response.headers_mut();
    headers.insert(
        CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    headers.insert(PRAGMA, axum::http::HeaderValue::from_static("no-cache"));
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    response
}
