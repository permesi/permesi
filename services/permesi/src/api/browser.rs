//! What a browser may bring to the account API: requests from a trusted page, and only the
//! cookies this host set itself.
//!
//! Flow Overview: drop the unprefixed Permesi cookies on HTTPS deployments, then refuse a
//! changing `/v1` request that a browser says comes from another site.
//!
//! The session cookie is `SameSite=Lax`, which stops other sites but not another host under
//! the same registrable domain, such as a hosted page or a taken-over subdomain. Such a host
//! can post a plain form with the visitor's session, and it can set a parent-domain cookie
//! that Permesi would read as its own. Both checks live here, in front of every route, so a
//! new endpoint doesn't have to remember them.
//!
//! Browsers always send `Origin` with a changing request and scripts can't forge it. A caller
//! without `Origin` and `Sec-Fetch-Site` is not a browser and holds its cookie knowingly.

use axum::{
    extract::{Request, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CACHE_CONTROL, COOKIE, ORIGIN},
    },
    middleware::Next,
    response::{IntoResponse, Response},
};
use service_utils::api_error::ApiError;
use std::sync::Arc;

/// Names issued only on plain-HTTP development setups, where `__Host-` cookies can't exist.
const UNPREFIXED: [&str; 3] = ["permesi_session", "permesi_signup", "permesi_known"];

pub(super) struct Boundary {
    trusted: Vec<String>,
    host_cookies_only: bool,
}

impl Boundary {
    /// `trusted` are the origins that may use the API with credentials.
    pub(super) fn new(trusted: Vec<String>, host_cookies_only: bool) -> Self {
        Self {
            trusted,
            host_cookies_only,
        }
    }

    /// Whether a changing request may proceed: from a trusted page, or not from a browser.
    /// It authorizes no account; the session is checked by the route.
    fn origin_allowed(&self, headers: &HeaderMap) -> bool {
        match headers.get(ORIGIN) {
            Some(origin) => {
                headers.get_all(ORIGIN).iter().count() == 1
                    && self
                        .trusted
                        .iter()
                        .any(|trusted| origin == trusted.as_str())
            }
            None => headers
                .get("sec-fetch-site")
                .is_none_or(|site| site == "same-origin" || site == "none"),
        }
    }
}

/// Applies both rules before any body is read or work slot taken.
pub(super) async fn enforce(
    State(boundary): State<Arc<Boundary>>,
    mut request: Request,
    next: Next,
) -> Response {
    if !request.method().is_safe()
        && request.uri().path().starts_with("/v1/")
        && !boundary.origin_allowed(request.headers())
    {
        return (
            [(CACHE_CONTROL, "no-store")],
            ApiError::from_status(StatusCode::FORBIDDEN),
        )
            .into_response();
    }
    join_cookies(request.headers_mut(), boundary.host_cookies_only);
    next.run(request).await
}

/// HTTP/2 may split cookies over several headers; handlers read one. On HTTPS the
/// unprefixed names are dropped, because another host of the domain could have set them.
fn join_cookies(headers: &mut HeaderMap, host_cookies_only: bool) {
    let kept: Vec<&str> = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
        .filter(|pair| {
            let name = pair.split('=').next().unwrap_or_default().trim();
            !host_cookies_only || !UNPREFIXED.contains(&name)
        })
        .collect();
    let joined = HeaderValue::from_str(&kept.join("; ")).ok();
    headers.remove(COOKIE);
    if let Some(joined) = joined.filter(|value| !value.is_empty()) {
        headers.insert(COOKIE, joined);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use axum::{body::Body, http::Method};
    use tower::ServiceExt;

    #[test]
    fn join_cookies_keeps_only_cookies_this_host_can_have_set() -> Result<()> {
        let mut headers = HeaderMap::new();
        headers.append(COOKIE, "permesi_session=planted; theme=dark".parse()?);
        headers.append(COOKIE, "__Host-permesi_session=own".parse()?);
        let mut plain = headers.clone();
        join_cookies(&mut headers, true);
        assert_eq!(
            headers.get(COOKIE).map(HeaderValue::as_bytes),
            Some(b"theme=dark; __Host-permesi_session=own".as_slice())
        );
        assert_eq!(headers.get_all(COOKIE).iter().count(), 1);
        join_cookies(&mut plain, false);
        assert_eq!(
            plain.get(COOKIE).map(HeaderValue::as_bytes),
            Some(b"permesi_session=planted; theme=dark; __Host-permesi_session=own".as_slice())
        );
        Ok(())
    }

    /// The served router refuses a sibling host's form, before looking at the session.
    #[tokio::test]
    async fn served_router_refuses_changes_from_untrusted_pages() -> Result<()> {
        let pool =
            sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
        let state = crate::api::AppState::for_tests(pool)?;
        let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
        let recovery = "/v1/me/mfa/recovery-codes";
        for (method, uri, header, value, refused) in [
            (
                Method::POST,
                recovery,
                "origin",
                "https://evil.permesi.dev",
                true,
            ),
            (Method::POST, recovery, "origin", "null", true),
            (Method::POST, recovery, "sec-fetch-site", "same-site", true),
            (
                Method::POST,
                recovery,
                "origin",
                "https://permesi.dev",
                false,
            ),
            (
                Method::POST,
                recovery,
                "sec-fetch-site",
                "same-origin",
                false,
            ),
            (Method::POST, recovery, "x-other", "script", false),
            (
                Method::POST,
                "/v1/auth/logout",
                "origin",
                "https://evil.permesi.dev",
                true,
            ),
            (
                Method::GET,
                "/v1/auth/session",
                "origin",
                "https://evil.permesi.dev",
                false,
            ),
            (
                Method::POST,
                "/token",
                "origin",
                "https://app.example",
                false,
            ),
        ] {
            let request = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header(header, value)
                .body(Body::empty())?;
            let response = app.clone().oneshot(request).await?;
            assert_eq!(
                response.status() == StatusCode::FORBIDDEN,
                refused,
                "{uri} {header}: {value}"
            );
        }
        Ok(())
    }
}
