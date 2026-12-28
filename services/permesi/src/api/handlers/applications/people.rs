//! Who may sign in to an application: the exceptions to its access rule.
//!
//! An entry is `allowed` or `blocked`; without one the rule decides. Every change needs a recent
//! sign-in and ends at once what the person may no longer use.

use super::{
    require_operator, resolve_sensitive_change,
    types::{
        AddPersonRequest, ApplicationPath, ApplicationUserResponse, Page, PageQuery, PersonPath,
        PutPersonRequest,
    },
};
use crate::{api::mutation::MutationPolicy, oauth::application};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use sqlx::PgPool;

#[utoipa::path(
    get,
    path = "/v1/applications/{app_id}/users",
    params(
        ("app_id" = String, Path, description = "UUID"),
        ("after" = Option<String>, Query, format = "uuid", description = "`next_cursor` of the previous page.")
    ),
    responses(
        (status = 200, description = "Up to 50 entries, newest first.", body = Page<ApplicationUserResponse>),
        (status = 400, description = "Invalid cursor."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application not found."),
    ),
    tag = "applications"
)]
/// Lists the people who are allowed or blocked individually. With `everyone`, people without an
/// entry may sign in too and are not listed.
pub(crate) async fn list_application_users(
    Path(path): Path<ApplicationPath>,
    headers: HeaderMap,
    Query(query): Query<PageQuery>,
    State(pool): State<PgPool>,
) -> Response {
    if let Err(status) = require_operator(&pool, &headers).await {
        return status.into_response();
    }
    match application::list_people(&pool, path.app_id, query.after).await {
        Ok((items, next)) => Json(Page {
            items: items
                .into_iter()
                .map(ApplicationUserResponse::from)
                .collect(),
            next_cursor: next.map(|id| id.to_string()),
        })
        .into_response(),
        Err(error) => error.into_response(),
    }
}

#[utoipa::path(
    post,
    path = "/v1/applications/{app_id}/users",
    request_body = AddPersonRequest,
    params(("app_id" = String, Path, description = "UUID")),
    responses(
        (status = 200, description = "The saved entry.", body = ApplicationUserResponse),
        (status = 400, description = "Invalid ID."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required`: the sign-in is too old."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application not found, or no account has this address."),
        (status = 415, description = "JSON content type required."),
        (status = 422, description = "JSON payload deserialization failed."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "applications"
)]
/// Allows or blocks the account with this e-mail address, like the change by account ID. It
/// tells only operators whether an address has an account; they can read the user list anyway.
pub(crate) async fn add_application_user(
    Path(path): Path<ApplicationPath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
    Json(payload): Json<AddPersonRequest>,
) -> Response {
    policy
        .respond(async {
            let context = match resolve_sensitive_change(&pool, &headers, &path).await {
                Ok(context) => context,
                Err(refused) => return refused,
            };
            let saved = async {
                let person = application::find_person(&pool, &payload.email).await?;
                application::put_person(&pool, policy, &context, person, payload.status).await
            };
            match saved.await {
                Ok(person) => Json(ApplicationUserResponse::from(person)).into_response(),
                Err(error) => error.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    put,
    path = "/v1/applications/{app_id}/users/{user_id}",
    request_body = PutPersonRequest,
    params(
        ("app_id" = String, Path, description = "UUID"),
        ("user_id" = String, Path, description = "UUID")
    ),
    responses(
        (status = 200, description = "The saved entry.", body = ApplicationUserResponse),
        (status = 400, description = "Invalid ID."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required`: the sign-in is too old."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application or account not found."),
        (status = 415, description = "JSON content type required."),
        (status = 422, description = "JSON payload deserialization failed."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "applications"
)]
/// Allows or blocks one person. Blocking also ends their sessions with this application's
/// clients; an access token issued before stays valid until it expires.
pub(crate) async fn put_application_user(
    Path(path): Path<PersonPath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
    Json(payload): Json<PutPersonRequest>,
) -> Response {
    policy
        .respond(async {
            let context = match resolve_sensitive_change(&pool, &headers, &path.application).await {
                Ok(context) => context,
                Err(refused) => return refused,
            };
            let saved =
                application::put_person(&pool, policy, &context, path.user_id, payload.status);
            match saved.await {
                Ok(person) => Json(ApplicationUserResponse::from(person)).into_response(),
                Err(error) => error.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    delete,
    path = "/v1/applications/{app_id}/users/{user_id}",
    params(
        ("app_id" = String, Path, description = "UUID"),
        ("user_id" = String, Path, description = "UUID")
    ),
    responses(
        (status = 204, description = "Entry removed; the access rule decides again."),
        (status = 400, description = "Invalid ID."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required`: the sign-in is too old."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application or entry not found."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "applications"
)]
/// Removes an entry. With `everyone`, removing a block gives access back.
pub(crate) async fn delete_application_user(
    Path(path): Path<PersonPath>,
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
            match application::remove_person(&pool, policy, &context, path.user_id).await {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(error) => error.into_response(),
            }
        })
        .await
}
