//! Addresses and companies that may sign in to an application without an account here.
//!
//! The provider confirms who somebody is at the first sign-in; `docs/sign-in-providers.md` explains
//! which providers can. Every change needs a recent sign-in, and removing a rule ends at once what
//! people had through it.

use super::{
    require_operator, resolve_sensitive_change,
    types::{ApplicationPath, ApplicationRulePath},
};
use crate::{
    api::{
        handlers::auth::providers::{Provider, rules::EntryRule},
        mutation::MutationPolicy,
    },
    oauth::application::rules,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sqlx::PgPool;
use utoipa::ToSchema;

/// The wanted address or company, and who confirms it.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewApplicationRule {
    #[schema(value_type = String)]
    provider: Provider,
    /// `alice@example.com`, or `@example.com` for everybody of the company.
    #[schema(max_length = 255)]
    value: String,
}

#[utoipa::path(
    get,
    path = "/v1/applications/{app_id}/rules",
    params(("app_id" = String, Path, description = "UUID")),
    responses(
        (status = 200, description = "Every rule of the application, newest first.", body = [EntryRule]),
        (status = 400, description = "Invalid ID."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application not found."),
    ),
    tag = "applications"
)]
/// Lists the addresses and companies that may sign in without an account.
pub(crate) async fn list_application_rules(
    Path(path): Path<ApplicationPath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
) -> Response {
    if let Err(status) = require_operator(&pool, &headers).await {
        return status.into_response();
    }
    match rules::list(&pool, path.app_id).await {
        Ok(rules) => Json(rules).into_response(),
        Err(error) => error.into_response(),
    }
}

#[utoipa::path(
    post,
    path = "/v1/applications/{app_id}/rules",
    request_body = NewApplicationRule,
    params(("app_id" = String, Path, description = "UUID")),
    responses(
        (status = 200, description = "The stored rule, also if it existed.", body = EntryRule),
        (status = 400, description = "Invalid ID, not an address or domain, a domain where everybody can get an address, a provider that does not support lists, or `domain_not_confirmed`: the added server isn't set up for this domain."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required`: the sign-in is too old."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application not found."),
        (status = 409, description = "`account_exists`: allow the person instead. Otherwise the provider is not set up, or there are too many rules."),
        (status = 415, description = "JSON content type required."),
        (status = 422, description = "JSON payload deserialization failed."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "applications"
)]
/// Lets an address or a company into this application. They may sign in here even if the provider
/// lets nobody else in, but they get no other application.
pub(crate) async fn add_application_rule(
    Path(path): Path<ApplicationPath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
    Json(payload): Json<NewApplicationRule>,
) -> Response {
    policy
        .respond(async {
            let context = match resolve_sensitive_change(&pool, &headers, &path).await {
                Ok(context) => context,
                Err(refused) => return refused,
            };
            let wanted = match rules::read(&pool, payload.provider, &payload.value).await {
                Ok(Ok(wanted)) => wanted,
                Ok(Err(refused)) => return refused.into_response(),
                Err(error) => return error.into_response(),
            };
            match rules::add(&pool, policy, &context, &wanted).await {
                Ok(Ok(rule)) => Json(rule).into_response(),
                Ok(Err(refused)) => refused.into_response(),
                Err(error) => error.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    delete,
    path = "/v1/applications/{app_id}/rules/{rule_id}",
    params(
        ("app_id" = String, Path, description = "UUID"),
        ("rule_id" = String, Path, description = "UUID")
    ),
    responses(
        (status = 204, description = "Removed. Whoever has no other way in is signed out."),
        (status = 400, description = "Invalid ID."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required`: the sign-in is too old."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application or rule not found."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "applications"
)]
/// Removes a rule of this application.
pub(crate) async fn delete_application_rule(
    Path(path): Path<ApplicationRulePath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
) -> Response {
    policy
        .respond(async {
            let context = match resolve_sensitive_change(&pool, &headers, &path.application).await {
                Ok(context) => context,
                Err(refused) => return refused,
            };
            match rules::remove(&pool, policy, &context, path.rule_id).await {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(error) => error.into_response(),
            }
        })
        .await
}
