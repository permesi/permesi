//! Machines of an application: programs that get tokens for themselves.
//!
//! Flow Overview: an enabled platform operator reads and changes them. What gives a machine more,
//! which is adding or starting one, a new secret or another scope, needs a recent sign-in and is
//! refused without one. Stopping, deleting, ending a secret and taking a scope away never wait
//! for a password. Every answer is `no-store`, and a secret is only in the one that creates it.

use super::{
    credentials::{require_trusted_origin, secured},
    require_operator, resolve_application, resolve_sensitive_change,
    types::{
        ApplicationPath, CreateMachineRequest, CreateMachineSecretRequest, CreatedMachineResponse,
        IssuedMachineSecretResponse, MachineDetailResponse, MachinePath, MachineQuery,
        MachineResponse, MachineScopesRequest, MachineSecretPath, MachineState, Page,
        PatchMachineRequest,
    },
};
use crate::{
    api::{
        handlers::auth::{AuthState, RateLimitAction},
        mutation::MutationPolicy,
    },
    oauth::{
        application,
        machines::{
            Error, MaxMachines,
            manage::{self, Change, Scopes},
        },
        service::ApplicationContext,
    },
};
use axum::{
    Json,
    body::to_bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
};
use service_utils::api_error::ApiError;
use sqlx::PgPool;
use std::sync::Arc;

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (code, message) = match self {
            Self::Service(error) => return error.into_response(),
            Self::SharedWithPeople(names) => (
                "scope_shared_with_people",
                format!("People can get this scope too: {}", names.join(", ")),
            ),
            Self::ScopesChanged => (
                "scopes_changed",
                "Somebody changed the permissions meanwhile. Load the machine again.".to_owned(),
            ),
            Self::SecretChanged => (
                "secret_changed",
                "The current secret is another one. Load the machine again.".to_owned(),
            ),
            Self::TwoValidSecrets => (
                "two_valid_secrets",
                "Two secrets are valid. End one first.".to_owned(),
            ),
            Self::Limit => (
                "machine_limit",
                "The application has as many machines as this installation allows. Delete one that is not used any more."
                    .to_owned(),
            ),
            Self::Stopped => (
                "machine_stopped",
                "The machine is stopped. Start it first.".to_owned(),
            ),
        };
        ApiError::new(StatusCode::CONFLICT, code, &message).into_response()
    }
}

/// Keeps every answer out of caches, also those of the extractors. Those are plain text and quote a
/// value that they can't read, so one that may hold a secret, sent in the wrong place, is replaced.
/// Our own refusals are JSON with a fixed code and stay as they are.
pub(crate) async fn finish_response(response: Response) -> Response {
    let status = response.status();
    let text = response
        .headers()
        .get(CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"text/plain"));
    if !(status.is_client_error() && text) {
        return secured(response);
    }
    let (parts, body) = response.into_parts();
    let quoted = match to_bytes(body, 64 * 1024).await {
        Ok(body) if !may_hold_secret(&body) => Some(body),
        _ => None,
    };
    secured(match quoted {
        Some(body) => Response::from_parts(parts, body.into()),
        None => (status, "The request has a value that can't be read.").into_response(),
    })
}

/// The random part of a secret is a run of 43 characters, however the rest of it was written or
/// encoded. An ID has 36.
fn may_hold_secret(text: &[u8]) -> bool {
    text.split(|byte| !(byte.is_ascii_alphanumeric() || b"_-".contains(byte)))
        .any(|run| run.len() >= 43)
}

/// Counts changes of the secrets of one machine by one operator, as for clients. The machine has
/// to exist in this application, so invented IDs make no records.
async fn count_secret_change(
    pool: &PgPool,
    auth: &AuthState,
    context: &ApplicationContext,
    path: &MachinePath,
    action: RateLimitAction,
) -> Result<(), Response> {
    manage::require(pool, context, path.machine_id)
        .await
        .map_err(IntoResponse::into_response)?;
    let subject = format!(
        "machine-credential-management/{}/{}",
        context.user_id, path.machine_id
    );
    match auth
        .rate_limiter()
        .check_email(&subject, action)
        .await
        .refusal()
    {
        None => Ok(()),
        Some(refusal) => Err(refusal.into_response()),
    }
}

#[utoipa::path(
    get,
    path = "/v1/applications/{app_id}/machines",
    params(("app_id" = String, Path, description = "Application UUID"), ("after" = Option<String>, Query, format = "uuid", description = "`next_cursor` of the previous page."), ("q" = Option<String>, Query, description = "Part of the name, or the whole ID of a machine or of one of its secrets. A secret itself is refused."), ("state" = inline(Option<MachineState>), Query, description = "Only machines that are active or stopped. All without it.")),
    responses(
        (status = 200, description = "Up to 50 machines, newest first.", body = Page<MachineResponse>),
        (status = 400, description = "Invalid cursor, search or state."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application not found."),
    ),
    tag = "machines"
)]
/// Lists the machines of an application, stopped ones included unless `state` leaves them out.
pub(crate) async fn list_machines(
    Path(path): Path<ApplicationPath>,
    headers: HeaderMap,
    Query(query): Query<MachineQuery>,
    State(pool): State<PgPool>,
) -> Response {
    let context = match resolve_application(&pool, &headers, &path).await {
        Ok(context) => context,
        Err(refused) => return refused,
    };
    let stopped = query
        .state
        .map(|state| matches!(state, MachineState::Stopped));
    match manage::list(&pool, &context, query.after, query.q.as_deref(), stopped).await {
        Ok((items, next)) => Json(Page {
            items: items.into_iter().map(MachineResponse::from).collect(),
            next_cursor: next.map(|id| id.to_string()),
        })
        .into_response(),
        Err(error) => error.into_response(),
    }
}

#[utoipa::path(
    post,
    path = "/v1/applications/{app_id}/machines",
    request_body = CreateMachineRequest,
    params(("app_id" = String, Path, description = "Application UUID")),
    responses(
        (status = 201, description = "Machine created. Its secret is shown only here.", body = CreatedMachineResponse),
        (status = 400, description = "Invalid name, or a scope that the application does not define."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required`: the sign-in is too old."),
        (status = 403, description = "Enabled platform operator and trusted origin required."),
        (status = 404, description = "Application not found."),
        (status = 409, description = "A machine with this name exists, `machine_limit`: the application has as many machines as this installation allows, or `scope_shared_with_people`: a client has one of the added scopes too and `shared_with_people` is not set."),
        (status = 415, description = "JSON content type required."),
        (status = 422, description = "JSON payload deserialization failed."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "machines"
)]
/// Adds a machine with its first secret.
pub(crate) async fn create_machine(
    Path(path): Path<ApplicationPath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
    State(limit): State<MaxMachines>,
    State(auth): State<Arc<AuthState>>,
    Json(payload): Json<CreateMachineRequest>,
) -> Response {
    policy
        .respond(async {
            let context = match resolve_sensitive_change(&pool, &headers, &path).await {
                Ok(context) => context,
                Err(refused) => return refused,
            };
            if let Err(refused) = require_trusted_origin(&headers, &auth) {
                return refused;
            }
            let scopes = Scopes {
                names: payload.scopes,
                shared_with_people: payload.shared_with_people,
            };
            match manage::create(&pool, policy, limit, &context, &payload.name, scopes).await {
                Ok((machine, secret)) => {
                    let body = CreatedMachineResponse {
                        machine: machine.into(),
                        credential: (secret, None).into(),
                    };
                    (StatusCode::CREATED, Json(body)).into_response()
                }
                Err(error) => error.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    get,
    path = "/v1/applications/{app_id}/machines/{machine_id}",
    params(("app_id" = String, Path, description = "Application UUID"), ("machine_id" = String, Path, description = "Machine UUID")),
    responses(
        (status = 200, description = "The machine, its secrets without their text, and where they were used.", body = MachineDetailResponse),
        (status = 401, description = "Missing or invalid full session."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application or machine not found."),
    ),
    tag = "machines"
)]
/// Reads one machine, also while it is stopped.
pub(crate) async fn get_machine(
    Path(path): Path<MachinePath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
) -> Response {
    let context = match resolve_application(&pool, &headers, &path.application).await {
        Ok(context) => context,
        Err(refused) => return refused,
    };
    match manage::get(&pool, &context, path.machine_id).await {
        Ok((machine, secrets, seen_from)) => Json(MachineDetailResponse {
            machine: machine.into(),
            secrets: secrets.into_iter().map(Into::into).collect(),
            seen_from: seen_from.into_iter().map(Into::into).collect(),
        })
        .into_response(),
        Err(error) => error.into_response(),
    }
}

#[utoipa::path(
    patch,
    path = "/v1/applications/{app_id}/machines/{machine_id}",
    request_body = PatchMachineRequest,
    params(("app_id" = String, Path, description = "Application UUID"), ("machine_id" = String, Path, description = "Machine UUID")),
    responses(
        (status = 200, description = "The changed machine.", body = MachineResponse),
        (status = 400, description = "Invalid name, or nothing to change."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required` for `disabled: false`."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application or machine not found."),
        (status = 409, description = "A machine with this name exists."),
        (status = 415, description = "JSON content type required."),
        (status = 422, description = "JSON payload deserialization failed."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "machines"
)]
/// Renames, stops or starts a machine. Stopping ends all its secrets and may be urgent, so it
/// works without a recent sign-in.
pub(crate) async fn patch_machine(
    Path(path): Path<MachinePath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
    Json(payload): Json<PatchMachineRequest>,
) -> Response {
    policy
        .respond(async {
            let context = if payload.disabled == Some(false) {
                resolve_sensitive_change(&pool, &headers, &path.application).await
            } else {
                resolve_application(&pool, &headers, &path.application).await
            };
            let context = match context {
                Ok(context) => context,
                Err(refused) => return refused,
            };
            let change = Change {
                name: payload.name,
                disabled: payload.disabled,
            };
            match manage::update(&pool, policy, &context, path.machine_id, change).await {
                Ok(machine) => Json(MachineResponse::from(machine)).into_response(),
                Err(error) => error.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    delete,
    path = "/v1/applications/{app_id}/machines/{machine_id}",
    params(("app_id" = String, Path, description = "Application UUID"), ("machine_id" = String, Path, description = "Machine UUID")),
    responses(
        (status = 204, description = "Machine deleted and its secrets ended."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application or machine not found."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "machines"
)]
/// Deletes a machine for good.
pub(crate) async fn delete_machine(
    Path(path): Path<MachinePath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
) -> Response {
    policy
        .respond(async {
            let context = match resolve_application(&pool, &headers, &path.application).await {
                Ok(context) => context,
                Err(refused) => return refused,
            };
            match manage::delete(&pool, policy, &context, path.machine_id).await {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(error) => error.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    put,
    path = "/v1/applications/{app_id}/machines/{machine_id}/scopes",
    request_body = MachineScopesRequest,
    params(("app_id" = String, Path, description = "Application UUID"), ("machine_id" = String, Path, description = "Machine UUID")),
    responses(
        (status = 200, description = "The machine with its new scopes.", body = MachineResponse),
        (status = 400, description = "A scope that the application does not define."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required` when a scope is added."),
        (status = 403, description = "Enabled platform operator required."),
        (status = 404, description = "Application or machine not found."),
        (status = 409, description = "`scopes_changed`: the machine has other scopes than `expected_scopes` says, or `scope_shared_with_people`: a client has one of the added scopes too and `shared_with_people` is not set."),
        (status = 415, description = "JSON content type required."),
        (status = 422, description = "JSON payload deserialization failed."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "machines"
)]
/// Replaces the scopes of a machine. Tokens with a scope that is taken away stop counting.
pub(crate) async fn replace_machine_scopes(
    Path(path): Path<MachinePath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
    Json(payload): Json<MachineScopesRequest>,
) -> Response {
    policy
        .respond(async {
            let actor = match require_operator(&pool, &headers).await {
                Ok((actor, _)) => actor,
                Err(status) => return status.into_response(),
            };
            let application = path.application.app_id;
            if let Err(error) = application::get(&pool, application).await {
                return error.into_response();
            }
            let scopes = Scopes {
                names: payload.scopes,
                shared_with_people: payload.shared_with_people,
            };
            let id = path.machine_id;
            match manage::replace_scopes(
                &pool,
                policy,
                actor,
                application,
                id,
                payload.expected_scopes,
                scopes,
            )
            .await
            {
                Ok(machine) => Json(MachineResponse::from(machine)).into_response(),
                Err(error) => error.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    post,
    path = "/v1/applications/{app_id}/machines/{machine_id}/secrets",
    request_body = CreateMachineSecretRequest,
    params(("app_id" = String, Path, description = "Application UUID"), ("machine_id" = String, Path, description = "Machine UUID")),
    responses(
        (status = 201, description = "The new secret, shown only here, and the end of the one before.", body = IssuedMachineSecretResponse),
        (status = 400, description = "`keep_old_seconds` out of range."),
        (status = 401, description = "Missing or invalid full session, or `reauthentication_required`: the sign-in is too old."),
        (status = 403, description = "Enabled platform operator and trusted origin required."),
        (status = 404, description = "Application or machine not found."),
        (status = 409, description = "`secret_changed`, `two_valid_secrets` or `machine_stopped`."),
        (status = 415, description = "JSON content type required."),
        (status = 422, description = "JSON payload deserialization failed."),
        (status = 429, description = "Too many secrets requested."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "machines"
)]
/// Makes a new secret. The present one stays valid for a while, a day by default.
pub(crate) async fn create_machine_secret(
    Path(path): Path<MachinePath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
    State(auth): State<Arc<AuthState>>,
    Json(payload): Json<CreateMachineSecretRequest>,
) -> Response {
    policy
        .respond(async {
            let context = match resolve_sensitive_change(&pool, &headers, &path.application).await {
                Ok(context) => context,
                Err(refused) => return refused,
            };
            if let Err(refused) = require_trusted_origin(&headers, &auth) {
                return refused;
            }
            let action = RateLimitAction::ClientCredentials;
            if let Err(refused) = count_secret_change(&pool, &auth, &context, &path, action).await {
                return refused;
            }
            let issued = manage::issue_secret(
                &pool,
                policy,
                &context,
                path.machine_id,
                payload.expected_current,
                payload.keep_old_seconds,
            );
            match issued.await {
                Ok(issued) => {
                    let body = IssuedMachineSecretResponse::from(issued);
                    (StatusCode::CREATED, Json(body)).into_response()
                }
                Err(error) => error.into_response(),
            }
        })
        .await
}

#[utoipa::path(
    delete,
    path = "/v1/applications/{app_id}/machines/{machine_id}/secrets/{secret_id}",
    params(("app_id" = String, Path, description = "Application UUID"), ("machine_id" = String, Path, description = "Machine UUID"), ("secret_id" = String, Path, description = "Secret UUID")),
    responses(
        (status = 204, description = "The secret and the tokens made with it no longer count."),
        (status = 401, description = "Missing or invalid full session."),
        (status = 403, description = "Enabled platform operator and trusted origin required."),
        (status = 404, description = "Application, machine or secret not found."),
        (status = 429, description = "Too many changes."),
        (status = 503, description = "The deadline passed; look before repeating."),
    ),
    tag = "machines"
)]
/// Ends a secret at once. Repeating it changes nothing.
pub(crate) async fn end_machine_secret(
    Path(path): Path<MachineSecretPath>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(policy): State<MutationPolicy>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    policy
        .respond(async {
            let context =
                match resolve_application(&pool, &headers, &path.machine.application).await {
                    Ok(context) => context,
                    Err(refused) => return refused,
                };
            if let Err(refused) = require_trusted_origin(&headers, &auth) {
                return refused;
            }
            let action = RateLimitAction::ClientCredentialRevocation;
            let machine = &path.machine;
            if let Err(refused) = count_secret_change(&pool, &auth, &context, machine, action).await
            {
                return refused;
            }
            let (id, secret) = (machine.machine_id, path.secret_id);
            match manage::end_secret(&pool, policy, &context, id, secret).await {
                Ok(()) => StatusCode::NO_CONTENT.into_response(),
                Err(error) => error.into_response(),
            }
        })
        .await
}
