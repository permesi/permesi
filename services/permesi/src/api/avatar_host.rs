//! Splits one listener into a main surface and an image-only surface by requested host.
//!
//! Flow Overview:
//! 1. Read the requested authority from the request target or its single `Host` field.
//! 2. Refuse requests whose authority is missing, repeated, malformed or contradictory.
//! 3. Hand the avatar host to the image-only router and every other host to the main router,
//!    which has no public avatar routes.
//!
//! The authority says which surface a caller wants, never who the caller is: any client can
//! name any host, so each surface keeps all of its own checks. Forwarded host headers are
//! ignored. The choice happens before path matching, so neither surface can reach the
//! other's routes, and a `404` from one is never retried on the other.

use crate::public_identity::avatar_origin::{AvatarOrigin, RequestAuthority};
use axum::{
    Extension, Router,
    extract::Request,
    http::{Method, StatusCode, Version, header},
    response::{IntoResponse, Response},
};
use service_utils::{api_error, request_id};
use tower::ServiceExt;

/// The surface a request asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Surface {
    Main,
    Avatars,
}

/// Serves `avatars` on the avatar origin and `main` on every other host.
///
/// Both routers must be complete, with their own policies, request correlation and
/// metrics; `metrics` counts the requests that reach neither.
pub(super) fn split(
    origin: AvatarOrigin,
    main: Router,
    avatars: Router,
    metrics: &std::sync::Arc<service_utils::http_metrics::HttpMetrics>,
) -> Router {
    let rejected = metrics.observe(request_id::with_request_correlation(
        Router::new().fallback(reject),
    ));
    Router::new().fallback(move |mut request: Request| {
        let router = match select(&origin, &request) {
            Ok(Surface::Main) => main.clone(),
            Ok(Surface::Avatars) => avatars.clone(),
            Err(status) => {
                request.extensions_mut().insert(status);
                rejected.clone()
            }
        };
        async move {
            match router.oneshot(request).await {
                Ok(response) => response,
                Err(never) => match never {},
            }
        }
    })
}

/// Selects a surface, or the status that refuses the request.
fn select(origin: &AvatarOrigin, request: &Request) -> Result<Surface, StatusCode> {
    let authority = requested_authority(request).ok_or(StatusCode::BAD_REQUEST)?;
    if !origin.matches_host(&authority) {
        return Ok(Surface::Main);
    }
    // One spelling per image URL, and never the main surface under an alias of this host.
    if authority.has_root_dot() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !origin.matches_port(&authority) {
        return Err(StatusCode::MISDIRECTED_REQUEST);
    }
    if !matches!(*request.method(), Method::GET | Method::HEAD) {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Surface::Avatars)
}

/// Reads the one authority the client asked for.
///
/// HTTP/1 absolute-form targets take precedence over `Host` (RFC 9112 section 3.2.2). HTTP/2
/// requires `:authority`, and a `Host` field that disagrees with it is malformed (RFC 9113
/// section 8.3.1). HTTP/1.0 requires no `Host` when the target names the authority.
///
/// The target's scheme is ignored: behind a proxy it describes the hop to this process, not
/// the public connection, and it cannot widen what either surface serves.
fn requested_authority(request: &Request) -> Option<RequestAuthority> {
    let mut fields = request.headers().get_all(header::HOST).iter();
    let host = match fields.next() {
        Some(value) => Some(RequestAuthority::parse(value.to_str().ok()?)?),
        None => None,
    };
    if fields.next().is_some() {
        return None;
    }
    let target = match request.uri().authority() {
        Some(authority) => Some(RequestAuthority::parse(authority.as_str())?),
        None => None,
    };
    if request.version() >= Version::HTTP_2 {
        return target.filter(|target| host.as_ref().is_none_or(|host| host == target));
    }
    if request.version() == Version::HTTP_11 && host.is_none() {
        return None;
    }
    target.or(host)
}

async fn reject(Extension(status): Extension<StatusCode>) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        api_error::ApiError::from_status(status),
    )
        .into_response()
}

#[cfg(test)]
mod tests;
