//! Creating, reading, changing and deleting applications.
//!
//! Creating one saves the application, its first client and that client's secret together, so an
//! operator never has to clean up half of it. Writes run under the mutation deadline: a `503` can
//! mean that the change was saved, so callers look before they repeat it.

use super::{
    credentials::require_trusted_origin,
    require_operator, require_recent_operator, resolve_application, resolve_sensitive_change,
    types::{
        ApplicationPath, ApplicationResponse, CreateApplicationRequest, CreatedApplicationResponse,
        Page, PageQuery, PatchApplicationRequest,
    },
};
use crate::{
    api::{
        handlers::auth::{AuthState, RateLimitAction},
        mutation::MutationPolicy,
    },
    oauth::{
        application::{self, Change},
        client::{ClientConfiguration, ClientType},
        credentials::CredentialError,
        oidc::OAuthState,
        service::Error,
    },
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use sqlx::PgPool;
use std::sync::Arc;

#[utoipa::path(
    post,
    path = "/v1/applications",
    request_body = CreateApplicationRequest,
    responses(
        (status = 201, description = "Application and first client created. A secret is shown only here.", body = CreatedApplicationResponse),
        (status = 400, description = "Invalid name, redirect URI or scope."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required`: the sign-in is too old."),
        (status = 403, description = "Enabled platform operator and trusted origin required."),
        (status = 409, description = "An application with this name exists."),
        (status = 415, description = "JSON content type required."),
        (status = 422, description = "JSON payload deserialization failed, for example without `access`."),
        (status = 429, description = "Too many secrets requested."),
        (status = 503, description = "No issuer is configured, or the deadline passed; look before repeating."),
    ),
    tag = "applications"
)]
/// Creates an application with its first client. A confidential client also gets its secret.
pub(crate) async fn create_application(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
    State(oauth): State<Arc<OAuthState>>,
    State(auth): State<Arc<AuthState>>,
    Json(payload): Json<CreateApplicationRequest>,
) -> Response {
    policy
        .respond(async {
            create(&headers, &pool, policy, &oauth, &auth, payload)
                .await
                .unwrap_or_else(|refused| refused)
        })
        .await
}

/// Validates everything and spends the secret quota before hashing starts.
async fn create(
    headers: &HeaderMap,
    pool: &PgPool,
    policy: MutationPolicy,
    oauth: &OAuthState,
    auth: &AuthState,
    payload: CreateApplicationRequest,
) -> Result<Response, Response> {
    let actor = require_recent_operator(pool, headers).await?;
    require_trusted_origin(headers, auth)?;
    // Without an issuer there is no audience, and no application could sign anybody in.
    let Some(issuer) = oauth.config.issuer.as_deref() else {
        return Err(StatusCode::SERVICE_UNAVAILABLE.into_response());
    };
    let client = payload.client;
    let config = ClientConfiguration::new(
        client.name.as_deref().unwrap_or(&payload.name),
        client.client_type,
        client.redirect_uris,
        client.scopes.unwrap_or_else(|| vec!["openid".to_owned()]),
    )
    .map_err(|error| Error::from(error).into_response())?;
    let secret = match client.client_type {
        ClientType::Public => None,
        ClientType::Confidential => {
            let quota = auth
                .rate_limiter()
                .check_email(
                    &format!("oauth-credential-management/{}/new", actor.user),
                    RateLimitAction::ClientCredentials,
                )
                .await;
            if let Some(status) = quota.denial_status() {
                return Err(status.into_response());
            }
            let prepared = oauth.credentials.prepare().await;
            Some(prepared.map_err(|error: CredentialError| Error::from(error).into_response())?)
        }
    };
    let created = application::create(
        pool,
        policy,
        actor,
        issuer,
        (&payload.name, payload.access),
        config,
        secret,
    )
    .await
    .map_err(IntoResponse::into_response)?;
    let body = CreatedApplicationResponse {
        application: created.application.into(),
        client: created.client.into(),
        credential: created.secret.map(Into::into),
    };
    Ok((StatusCode::CREATED, Json(body)).into_response())
}

#[utoipa::path(
    get,
    path = "/v1/applications",
    params(("after" = Option<String>, Query, format = "uuid", description = "`next_cursor` of the previous page.")),
    responses(
        (status = 200, description = "Up to 50 applications, newest first.", body = Page<ApplicationResponse>),
        (status = 400, description = "Invalid cursor."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 403, description = "Enabled platform operator required."),
    ),
    tag = "applications"
)]
/// Lists the applications of this instance, disabled ones included.
pub(crate) async fn list_applications(
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
    State(pool): State<PgPool>,
) -> Response {
    if let Err(status) = require_operator(&pool, &headers).await {
        return status.into_response();
    }
    match application::list(&pool, query.after).await {
        Ok((items, next)) => Json(Page {
            items: items.into_iter().map(ApplicationResponse::from).collect(),
            next_cursor: next.map(|id| id.to_string()),
        })
        .into_response(),
        Err(error) => error.into_response(),
    }
}

#[utoipa::path(
    get,
    path = "/v1/applications/{app_id}",
    params(("app_id" = String, Path, description = "UUID")),
    responses(
        (status = 200, description = "The application.", body = ApplicationResponse),
        (status = 401, description = "Missing or invalid full session."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application not found."),
    ),
    tag = "applications"
)]
/// Reads one application, also while it is disabled.
pub(crate) async fn get_application(
    Path(path): Path<ApplicationPath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
) -> Response {
    if let Err(status) = require_operator(&pool, &headers).await {
        return status.into_response();
    }
    match application::get(&pool, path.app_id).await {
        Ok(value) => Json(ApplicationResponse::from(value)).into_response(),
        Err(error) => error.into_response(),
    }
}

#[utoipa::path(
    patch,
    path = "/v1/applications/{app_id}",
    request_body = PatchApplicationRequest,
    params(("app_id" = String, Path, description = "UUID")),
    responses(
        (status = 200, description = "The changed application.", body = ApplicationResponse),
        (status = 400, description = "Invalid name, or nothing to change."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required` for `access` and for enabling."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application not found."),
        (status = 409, description = "An application with this name exists."),
        (status = 415, description = "JSON content type required."),
        (status = 422, description = "JSON payload deserialization failed."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "applications"
)]
/// Renames an application, changes who may sign in, disables or enables it. Disabling works
/// without a recent sign-in, because it may be urgent.
pub(crate) async fn patch_application(
    Path(path): Path<ApplicationPath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
    Json(payload): Json<PatchApplicationRequest>,
) -> Response {
    policy
        .respond(async {
            let sensitive = payload.access.is_some() || payload.disabled == Some(false);
            let context = if sensitive {
                resolve_sensitive_change(&pool, &headers, &path).await
            } else {
                resolve_application(&pool, &headers, &path).await
            };
            let context = match context {
                Ok(context) => context,
                Err(refused) => return refused,
            };
            let change = Change {
                name: payload.name,
                access: payload.access,
                disabled: payload.disabled,
            };
            match application::update(&pool, policy, &context, change).await {
                Ok(value) => Json(ApplicationResponse::from(value)).into_response(),
                Err(error) => error.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    delete,
    path = "/v1/applications/{app_id}",
    params(("app_id" = String, Path, description = "UUID")),
    responses(
        (status = 204, description = "Application deleted with its clients, secrets and saved consent."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required`: the sign-in is too old."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application not found."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "applications"
)]
/// Deletes an application for good. Nobody can sign in to it afterwards.
pub(crate) async fn delete_application(
    Path(path): Path<ApplicationPath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
) -> Response {
    policy
        .respond(async {
            let context = match resolve_sensitive_change(&pool, &headers, &path).await {
                Ok(context) => context,
                Err(refused) => return refused,
            };
            match application::delete(&pool, policy, &context).await {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(error) => error.into_response(),
            }
        })
        .await
}
