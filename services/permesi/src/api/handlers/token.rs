//! Bounded OAuth token adapter; session cookies never authenticate delegated clients.
//!
//! Flow Overview: enforce a complete-request deadline and body limit, parse strict form /
//! Basic inputs, apply distinct shared PostgreSQL budgets, and call the transaction-owned
//! exchange or refresh-family revocation. Only committed issuance reaches JSON.
//! Every response prevents caching and contains no
//! redirects, SQL/OpenBao diagnostics, submitted secrets or internal authorization details.

use super::auth::{AuthState, RateLimitAction, RateLimitConfig, client_subject, extract_client_ip};
use crate::oauth::{
    oidc::OAuthState,
    tokens::{self, TokenError, TokenResponse, request},
};
use axum::{
    Json,
    extract::{Request, State},
    http::{
        HeaderMap, StatusCode,
        header::{CACHE_CONTROL, CONTENT_TYPE, PRAGMA, WWW_AUTHENTICATE},
    },
    middleware::Next,
    response::{IntoResponse as _, Response},
};
use serde::Serialize;
use sqlx::PgPool;
use std::{sync::Arc, time::Duration};
use utoipa::ToSchema;

/// OAuth error envelope deliberately excludes submitted values and diagnostic text.
#[derive(Serialize, ToSchema)]
struct TokenFailure {
    error: &'static str,
}

#[utoipa::path(post,path="/token",request_body(content=String,content_type="application/x-www-form-urlencoded",description="grant_type=authorization_code with code, redirect_uri, code_verifier; or grant_type=refresh_token with refresh_token and optional narrowing scope. Public clients supply client_id; confidential clients use HTTP Basic"),responses((status=200,description="Committed RS256 access token, optional initial OIDC ID token and rotating refresh token after explicit offline consent",body=TokenResponse),(status=400,description="Invalid request, client, grant, scope or unsupported grant type",body=TokenFailure),(status=401,description="Invalid HTTP Basic client authentication",body=TokenFailure),(status=429,description="Shared token exchange budget exhausted",body=TokenFailure),(status=503,description="Issuer or exchange dependency unavailable",body=TokenFailure)),tag="oauth")]
/// Exchanges S256 codes or single-use refresh tokens; failures before commit roll back the owned transaction.
pub(crate) async fn token(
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
        Ok(pending) => pending.commit().await,
        Err(error) => Err(error),
    };
    match result {
        Ok(response) => no_cache(Json(response).into_response()),
        Err(error) => failure(error, supplied_auth),
    }
}

#[utoipa::path(post,path="/revoke",request_body(content=String,content_type="application/x-www-form-urlencoded",description="RFC 7009 token plus optional token_type_hint; public clients send client_id and confidential clients use HTTP Basic"),responses((status=200,description="No revocable refresh token remains for this client"),(status=400,description="Malformed request or issued access/ID token cannot be revoked",body=TokenFailure),(status=401,description="Invalid HTTP Basic client authentication",body=TokenFailure),(status=429,description="Shared revocation budget exhausted",body=TokenFailure),(status=503,description="Revocation dependency unavailable",body=TokenFailure)),tag="oauth")]
/// Revokes only refresh-token families after current client authentication.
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

/// Enforces a distinct shared PostgreSQL revocation budget before client proof or lookup.
async fn handle_revocation(
    pool: &PgPool,
    oauth: &OAuthState,
    auth: &AuthState,
    request: Request,
) -> Result<(), TokenError> {
    if oauth.config.issuer.is_none() {
        return Err(TokenError::Unavailable);
    }
    let (parts, body) = request.into_parts();
    let ip = extract_client_ip(&parts.headers);
    let policy = &oauth.config.tokens;
    let limiter = auth.rate_limiter().configured(RateLimitConfig::new(
        policy.rate_window,
        policy.ip_attempts,
        policy.client_ip_attempts,
    ));
    if let Some(status) = limiter
        .check_ip(ip.as_deref(), RateLimitAction::TokenRevocation)
        .await
        .denial_status()
    {
        return Err(if status == StatusCode::SERVICE_UNAVAILABLE {
            TokenError::Unavailable
        } else {
            TokenError::Limited
        });
    }
    let body = axum::body::to_bytes(body, oauth.config.tokens.max_body_bytes)
        .await
        .map_err(|_| TokenError::InvalidRequest)?;
    let (request, authentication) = request::parse_revocation(&parts.headers, &body)?;
    if let Some(status) = limiter
        .check_email(
            &format!(
                "token-client/{}/ip/{}",
                authentication.client_id(),
                client_subject(ip.as_deref())
            ),
            RateLimitAction::TokenRevocation,
        )
        .await
        .denial_status()
    {
        return Err(if status == StatusCode::SERVICE_UNAVAILABLE {
            TokenError::Unavailable
        } else {
            TokenError::Limited
        });
    }
    tokens::revoke_refresh(pool, oauth, request, authentication).await
}

/// Bounds memory and throttles before Argon2 or signing; uses no browser authority.
async fn handle<'a>(
    pool: &'a PgPool,
    oauth: &'a OAuthState,
    auth: &AuthState,
    request: Request,
) -> Result<tokens::PendingIssuance<'a>, TokenError> {
    if oauth.config.issuer.is_none() {
        return Err(TokenError::Unavailable);
    }
    let (parts, body) = request.into_parts();
    let ip = extract_client_ip(&parts.headers);
    let policy = &oauth.config.tokens;
    let limiter = auth.rate_limiter().configured(RateLimitConfig::new(
        policy.rate_window,
        policy.ip_attempts,
        policy.client_ip_attempts,
    ));
    if let Some(status) = limiter
        .check_ip(ip.as_deref(), RateLimitAction::TokenExchange)
        .await
        .denial_status()
    {
        return Err(if status == StatusCode::SERVICE_UNAVAILABLE {
            TokenError::Unavailable
        } else {
            TokenError::Limited
        });
    }
    let body = axum::body::to_bytes(body, oauth.config.tokens.max_body_bytes)
        .await
        .map_err(|_| TokenError::InvalidRequest)?;
    let (request, authentication) = request::parse(&parts.headers, &body)?;
    if let Some(status) = limiter
        .check_email(
            &format!(
                "token-client/{}/ip/{}",
                authentication.client_id(),
                client_subject(ip.as_deref())
            ),
            RateLimitAction::TokenExchange,
        )
        .await
        .denial_status()
    {
        return Err(if status == StatusCode::SERVICE_UNAVAILABLE {
            TokenError::Unavailable
        } else {
            TokenError::Limited
        });
    }
    tokens::exchange(pool, oauth, request, authentication).await
}

/// Preserve token protocol and cache headers for rejection at the router boundary.
pub(crate) fn limited_response() -> Response {
    failure(TokenError::Limited, false)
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
        TokenError::InvalidClient if supplied_auth => StatusCode::UNAUTHORIZED,
        TokenError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        TokenError::Limited => StatusCode::TOO_MANY_REQUESTS,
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
    no_cache(response)
}

/// Answers `/token` and `/revoke` in the OAuth error format when the server-wide request
/// deadline cut the handler off. That deadline's bare `503` would otherwise become the API
/// envelope, whose `error` member is an object and not the string RFC 6749 requires.
pub(crate) async fn deadline_response(request: Request, next: Next) -> Response {
    let oauth = matches!(request.uri().path(), "/token" | "/revoke");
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
