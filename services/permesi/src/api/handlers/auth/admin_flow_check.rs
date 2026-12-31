//! Read-only authentication diagnostics for active platform operators.
//!
//! ## Flow Overview
//! Authorize the full session, charge its operator's local diagnostic allowance,
//! then check the login admission and the two dependencies. The answer contains
//! only fixed results and probe timings. No login or token consumption is attempted.

use super::{
    admin::{AdminState, require_operator},
    zero_token::{LoginAdmission, inspect_login},
};
use crate::api::{
    handlers::AdmissionVerifier,
    traffic::{DependencyProbe, Traffic},
};
use axum::{
    Json,
    body::to_bytes,
    extract::{Request, State},
    http::{StatusCode, header::RETRY_AFTER},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use sqlx::PgPool;
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::Instant;
use utoipa::ToSchema;
use uuid::Uuid;

const WINDOW: Duration = Duration::from_secs(60);
const CHECKS: usize = 3;
const MAX_OPERATORS: usize = 512;

/// Replica-local diagnostic throttle, keyed by verified account rather than by cookie.
pub(super) struct FlowChecks {
    one_at_a_time: Semaphore,
    calls: Mutex<HashMap<Uuid, VecDeque<Instant>>>,
}

impl Default for FlowChecks {
    fn default() -> Self {
        Self {
            one_at_a_time: Semaphore::new(1),
            calls: Mutex::default(),
        }
    }
}

impl fmt::Debug for FlowChecks {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.debug_struct("FlowChecks").finish_non_exhaustive()
    }
}

impl FlowChecks {
    /// Reserve a check for a previously authorized operator. Busy replicas do not
    /// charge the operator. The permit releases on cancellation as well as completion.
    fn enter(&self, user: Uuid) -> Result<SemaphorePermit<'_>, &'static str> {
        let permit = self.one_at_a_time.try_acquire().map_err(|_| "1")?;
        let now = Instant::now();
        let mut calls = self.calls.lock().map_err(|_| "60")?;
        calls.retain(|_, times| {
            times.retain(|at| now.duration_since(*at) < WINDOW);
            !times.is_empty()
        });
        if calls.len() >= MAX_OPERATORS && !calls.contains_key(&user) {
            return Err("60");
        }
        let times = calls.entry(user).or_default();
        if times.len() >= CHECKS {
            return Err("60");
        }
        times.push_back(now);
        Ok(permit)
    }
}

/// The login token and dependency check outcomes, free of credential or account data.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct FlowCheck {
    /// The replica that ran the check, which may be another one than the dashboard shows.
    replica: String,
    token: LoginAdmission,
    database: DependencyProbe,
    openbao: DependencyProbe,
}

/// Checks a login admission and the two dependencies for a live enabled operator.
/// The admission is validated offline, without charging login limits, counting a
/// sign-in or writing to storage. This endpoint does not require elevation.
#[utoipa::path(
    post,
    path = "/v1/auth/admin/flow-check",
    params(("x-permesi-zero-token" = Option<String>, Header, description = "Login admission token")),
    responses(
        (status = 200, description = "Diagnostic results. Cache-Control: no-store.", body = FlowCheck),
        (status = 400, description = "The request body must be empty."),
        (status = 401, description = "Missing, expired or limited session, or inactive account."),
        (status = 403, description = "No enabled operator designation or cross-site request refused."),
        (status = 429, description = "Diagnostic limit reached.", headers(("Retry-After" = String))),
        (status = 503, description = "Authorization storage unavailable."),
    ),
    tag = "auth"
)]
pub(crate) async fn flow_check(
    State(pool): State<PgPool>,
    State(admin): State<Arc<AdminState>>,
    State(admission): State<Arc<AdmissionVerifier>>,
    State(traffic): State<Arc<Traffic>>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let user = match require_operator(&parts.headers, &pool).await {
        Ok(user) => user,
        Err(status) => return status.into_response(),
    };
    if to_bytes(body, 0).await.is_err() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let _permit = match admin.flow_checks.enter(user) {
        Ok(permit) => permit,
        Err(retry) => {
            return (StatusCode::TOO_MANY_REQUESTS, [(RETRY_AFTER, retry)]).into_response();
        }
    };
    let (token, database, openbao) = tokio::join!(
        inspect_login(&parts.headers, &admission),
        traffic.check_database(&pool),
        traffic.check_openbao(admin.openbao_client()),
    );
    let openbao = openbao.map_or(
        DependencyProbe {
            ok: false,
            ms: None,
        },
        |(probe, _)| probe,
    );
    Json(FlowCheck {
        replica: traffic.replica().to_owned(),
        token,
        database,
        openbao,
    })
    .into_response()
}
