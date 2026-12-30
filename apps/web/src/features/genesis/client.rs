//! Browser HTTP probes for Genesis `/health` and `/paserk.json`.
//!
//! Requests omit credentials and custom headers so Genesis's CORS policy accepts them
//! as simple cross-origin `GET` requests. Availability probes never call `/token`.

use super::{
    HealthState, KeysetState, ProbeOutcome, classify_health, classify_keyset, safe_origin,
};
use crate::app_lib::{AppError, RawBaseResponse, get_text_with_base};

/// Queries `GET /health` on Genesis from the operator's browser, returning the
/// classified [`HealthState`] and any `Retry-After` seconds reported by the server.
pub(crate) async fn fetch_health(token_base_url: &str) -> (HealthState, Option<u32>) {
    let Some(origin) = safe_origin(token_base_url) else {
        return (HealthState::Unrecognized { status: None }, None);
    };
    match probe(&origin, "/health").await {
        Some(outcome) => {
            let retry_after = outcome_retry_after(&outcome);
            (classify_health(&outcome), retry_after)
        }
        None => (HealthState::Unrecognized { status: None }, None),
    }
}

/// Queries `GET /paserk.json` on Genesis from the operator's browser, returning the
/// classified [`KeysetState`] and any `Retry-After` seconds reported by the server.
pub(crate) async fn fetch_keyset(token_base_url: &str) -> (KeysetState, Option<u32>) {
    let Some(origin) = safe_origin(token_base_url) else {
        return (KeysetState::Unrecognized, None);
    };
    match probe(&origin, "/paserk.json").await {
        Some(outcome) => {
            let retry_after = outcome_retry_after(&outcome);
            (classify_keyset(&outcome), retry_after)
        }
        None => (KeysetState::Unrecognized, None),
    }
}

const fn outcome_retry_after(outcome: &ProbeOutcome) -> Option<u32> {
    match outcome {
        ProbeOutcome::Answered {
            retry_after_seconds,
            ..
        } => *retry_after_seconds,
        ProbeOutcome::Unreachable { .. } => None,
    }
}

async fn probe(origin: &str, path: &str) -> Option<ProbeOutcome> {
    match get_text_with_base(origin, path).await {
        Ok(RawBaseResponse {
            status,
            retry_after_seconds,
            body,
        }) => Some(ProbeOutcome::Answered {
            status,
            retry_after_seconds,
            body,
        }),
        Err(AppError::Timeout(_)) => Some(ProbeOutcome::Unreachable { timed_out: true }),
        Err(AppError::Network(_)) => Some(ProbeOutcome::Unreachable { timed_out: false }),
        Err(_) => None,
    }
}
