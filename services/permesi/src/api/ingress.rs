//! Reads request bodies before a request may occupy a work slot.
//!
//! Flow Overview: once a route matched, refuse a body that announces too many bytes, admit
//! the client to a separate reading budget, read within a short deadline, and only then pass
//! the complete request on to the work budgets.
//!
//! A work slot stands for database or signing work. If a handler read the body itself, a
//! client sending one byte at a time would hold such a slot for the whole request deadline,
//! and eight of them would stop sign-in for everyone. Slow senders now only compete with
//! each other: reads without a body never wait here, one address gets a small share, and
//! memory is bounded by the number of readers times the body limit.
//!
//! The address comes from the header that `verified_peer` writes after checking the
//! transport. When there is none, as on a Unix socket without a trusted proxy header, only
//! the total applies.

use axum::{
    body::{Body, to_bytes},
    extract::{MatchedPath, Request, State},
    http::{HeaderMap, Method, StatusCode, header::CONTENT_LENGTH},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http_body::Body as _;
use service_utils::api_error::ApiError;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

/// Bodies read at the same time by one process, and by one client address.
const READERS: usize = 128;
const READERS_PER_CLIENT: usize = 16;

/// Reads its own, larger body after checking the session.
const AVATAR_UPLOAD: &str = "/v1/me/avatar";

#[derive(Debug)]
pub(super) struct BodyReaders {
    limit: usize,
    deadline: Duration,
    /// Readers by client; entries disappear with their last reader, so this holds at most
    /// [`READERS`] addresses.
    active: Mutex<HashMap<String, usize>>,
}

/// One admitted reader; dropping it, also on cancellation, gives the place back.
struct Reader<'a> {
    readers: &'a BodyReaders,
    client: String,
}

impl BodyReaders {
    pub(super) fn new(limit: usize, deadline: Duration) -> Self {
        Self {
            limit,
            deadline,
            active: Mutex::new(HashMap::new()),
        }
    }

    fn admit(&self, headers: &HeaderMap) -> Option<Reader<'_>> {
        let client = headers
            .get("x-permesi-client-ip")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let mut active = self.active.lock().ok()?;
        let own = active.get(&client).copied().unwrap_or_default();
        let share = if client.is_empty() {
            READERS
        } else {
            READERS_PER_CLIENT
        };
        if own >= share || active.values().sum::<usize>() >= READERS {
            return None;
        }
        active.insert(client.clone(), own + 1);
        drop(active);
        Some(Reader {
            readers: self,
            client,
        })
    }
}

impl Drop for Reader<'_> {
    fn drop(&mut self) {
        let mut active = self
            .readers
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = active.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                active.remove(&self.client);
            }
        }
    }
}

/// Completes the body of a write request before any work budget is charged.
pub(super) async fn read_body_first(
    State(readers): State<Arc<BodyReaders>>,
    request: Request,
    next: Next,
) -> Response {
    let avatar = request
        .extensions()
        .get::<MatchedPath>()
        .is_some_and(|path| path.as_str() == AVATAR_UPLOAD);
    let writes = matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::PATCH
    );
    if avatar || !writes || request.body().is_end_stream() {
        return next.run(request).await;
    }
    let announced = request
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if announced.is_some_and(|bytes| bytes > readers.limit) {
        return refused(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let (parts, body) = request.into_parts();
    let Some(reader) = readers.admit(&parts.headers) else {
        tracing::debug!("request body reader rejected");
        if matches!(parts.uri.path(), "/token" | "/revoke") {
            return super::handlers::token::limited_response();
        }
        return refused(StatusCode::TOO_MANY_REQUESTS);
    };
    let read = tokio::time::timeout(readers.deadline, to_bytes(body, readers.limit)).await;
    drop(reader);
    match read {
        Ok(Ok(bytes)) => {
            next.run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        Ok(Err(error)) => {
            let error = error.into_inner();
            refused(if error.is::<http_body_util::LengthLimitError>() {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            })
        }
        Err(_) => refused(StatusCode::REQUEST_TIMEOUT),
    }
}

fn refused(status: StatusCode) -> Response {
    let mut response = ApiError::from_status(status).into_response();
    let headers = response.headers_mut();
    headers.insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    if status == StatusCode::TOO_MANY_REQUESTS {
        headers.insert("retry-after", axum::http::HeaderValue::from_static("1"));
    }
    response
}

#[cfg(test)]
mod tests;
