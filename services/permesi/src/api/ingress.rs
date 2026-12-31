//! Reads request bodies before a request may occupy a work slot.
//!
//! Flow Overview: once a route matched, refuse a body that announces too many bytes, admit
//! the client to a separate reading budget, read within a short deadline, and only then pass
//! the complete request on to the work budgets. The form of `/token` is also parsed here, so that
//! the budgets and the handler work with the same reading of it.
//!
//! A work slot stands for database or signing work. If a handler read the body itself, a
//! client sending one byte at a time would hold such a slot for the whole request deadline,
//! and eight of them would stop sign-in for everyone. Slow senders now only compete with
//! each other: reads without a body never wait here, one client network gets a small share, and
//! memory is bounded by the readers and the waiting places of the work budgets, times the body limit.
//!
//! The address comes from the header that `verified_peer` writes after checking the
//! transport. When there is none, as on a Unix socket without a trusted proxy header, only
//! the total applies.

use super::handlers::token::TokenForm;
use axum::{
    body::{Body, to_bytes},
    extract::{MatchedPath, Request, State},
    http::{HeaderMap, StatusCode, header::CONTENT_LENGTH},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http_body::Body as _;
use service_utils::{api_error::ApiError, work_limit::client_site};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

/// Bodies read at the same time by one process for each surface, and by one client address. Fixed, because
/// they bound memory (readers times the body limit) and a complete body is read in
/// milliseconds; the work budgets are what an operator tunes for load.
const READERS: usize = 128;
const READERS_PER_CLIENT: usize = 16;

/// Reads its own, larger body after checking the session.
const AVATAR_UPLOAD: &str = "/v1/me/avatar";
const TOKEN: &str = "/token";

/// Whether the request is for the OAuth endpoints, and whose it is. The two surfaces have
/// separate places, so a flood on one leaves the other working.
type Place = (bool, Option<IpAddr>);

#[derive(Debug)]
pub(super) struct BodyReaders {
    limit: usize,
    /// Most bytes of a `/token` form, which is parsed as soon as it is complete.
    token_form: usize,
    deadline: Duration,
    /// Readers by surface and client; entries disappear with their last reader, so this holds
    /// at most [`READERS`] addresses per surface.
    active: Mutex<HashMap<Place, usize>>,
}

/// One admitted reader; dropping it, also on cancellation, gives the place back.
struct Reader<'a> {
    readers: &'a BodyReaders,
    place: Place,
}

/// The address `verified_peer` established; nothing the caller sent ends up here.
pub(super) fn client_address(headers: &HeaderMap) -> Option<IpAddr> {
    headers
        .get("x-permesi-client-ip")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
}

impl BodyReaders {
    pub(super) fn new(limit: usize, token_form: usize, deadline: Duration) -> Self {
        Self {
            limit,
            token_form,
            deadline,
            active: Mutex::new(HashMap::new()),
        }
    }

    fn admit(&self, protocol: bool, headers: &HeaderMap) -> Option<Reader<'_>> {
        let client = client_address(headers).map(client_site);
        let mut active = self.active.lock().ok()?;
        let place = (protocol, client);
        let own = active.get(&place).copied().unwrap_or_default();
        let total: usize = active
            .iter()
            .filter(|((surface, _), _)| *surface == protocol)
            .map(|(_, count)| count)
            .sum();
        let share = if client.is_none() {
            READERS
        } else {
            READERS_PER_CLIENT
        };
        if own >= share || total >= READERS {
            return None;
        }
        active.insert(place, own + 1);
        drop(active);
        Some(Reader {
            readers: self,
            place,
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
        if let Some(count) = active.get_mut(&self.place) {
            *count -= 1;
            if *count == 0 {
                active.remove(&self.place);
            }
        }
    }
}

/// Completes the body, if the request has one, before any work budget is charged.
pub(super) async fn read_body_first(
    State(readers): State<Arc<BodyReaders>>,
    request: Request,
    next: Next,
) -> Response {
    let oauth = super::handlers::token::answers_in_oauth_format(request.uri().path());
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("", |path| path.as_str());
    let protocol = super::is_protocol_route(route);
    let token = route == TOKEN;
    if route == AVATAR_UPLOAD || request.body().is_end_stream() {
        return next.run(request).await;
    }
    let announced = request
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if announced.is_some_and(|bytes| bytes > readers.limit) {
        return refused(oauth, StatusCode::PAYLOAD_TOO_LARGE);
    }
    let (mut parts, body) = request.into_parts();
    let Some(reader) = readers.admit(protocol, &parts.headers) else {
        tracing::debug!("request body reader rejected");
        return refused(oauth, StatusCode::TOO_MANY_REQUESTS);
    };
    let read = tokio::time::timeout(readers.deadline, to_bytes(body, readers.limit)).await;
    drop(reader);
    match read {
        Ok(Ok(bytes)) if token => {
            let form = TokenForm::read(&parts.headers, &bytes, readers.token_form);
            parts.extensions.insert(form);
            // Nobody can read it a second time and differently.
            next.run(Request::from_parts(parts, Body::empty())).await
        }
        Ok(Ok(bytes)) => {
            next.run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        Ok(Err(error)) => {
            let error = error.into_inner();
            let status = if error.is::<http_body_util::LengthLimitError>() {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::BAD_REQUEST
            };
            refused(oauth, status)
        }
        Err(_) => refused(oauth, StatusCode::REQUEST_TIMEOUT),
    }
}

/// The token endpoints answer in the format RFC 6749 requires, everything else in the API's.
fn refused(oauth: bool, status: StatusCode) -> Response {
    if oauth {
        return super::handlers::token::body_refused(status);
    }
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
