//! HTTP helpers for JSON APIs with consistent timeouts and error handling. Feature
//! clients use these helpers to avoid duplicating request setup and to enforce a
//! predictable timeout policy. The helpers do not store secrets or tokens; they only
//! attach headers or cookies provided by callers.

use super::{
    config::AppConfig,
    errors::{AppError, Challenge, Wait},
};
use gloo_net::http::Request;
use gloo_timers::callback::Timeout;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::to_string;
use web_sys::{AbortController, RequestCache, RequestCredentials, RequestRedirect};

/// Default request timeout (milliseconds) applied to all HTTP helpers.
const DEFAULT_TIMEOUT_MS: u32 = 10_000;
/// Maximum number of error body characters surfaced to the UI.
const MAX_ERROR_CHARS: usize = 200;

/// Fetches public unauthenticated JSON from the configured API origin.
pub async fn get_public_json<T: DeserializeOwned>(path: &str) -> Result<T, AppError> {
    let url = build_url(path);
    let response = send_with_timeout(|signal| {
        Request::get(&url)
            .credentials(RequestCredentials::Omit)
            .abort_signal(Some(signal))
            .build()
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    handle_json_response(response).await
}

/// Uploads raw binary bytes with session cookies and parses a JSON response.
pub async fn put_bytes_with_credentials<T: DeserializeOwned>(
    path: &str,
    content_type: &str,
    bytes: &[u8],
) -> Result<T, AppError> {
    let url = build_url(path);
    let payload = js_sys::Uint8Array::from(bytes);
    let ct = content_type.to_owned();
    let response = send_with_timeout(move |signal| {
        Request::put(&url)
            .header("Content-Type", &ct)
            .credentials(RequestCredentials::Include)
            .abort_signal(Some(signal))
            .body(payload)
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    handle_json_response(response).await
}

/// Fetches JSON with cookies for session-authenticated APIs.
pub async fn get_json_with_credentials<T: DeserializeOwned>(path: &str) -> Result<T, AppError> {
    let url = build_url(path);
    let response = send_with_timeout(|signal| {
        Request::get(&url)
            .credentials(RequestCredentials::Include)
            .abort_signal(Some(signal))
            .build()
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    handle_json_response(response).await
}

/// Fetches session-authenticated JSON while also preserving any `Retry-After` header
/// seconds on non-2xx responses (such as `503` or `429`) for monitor backoff scheduling.
pub(crate) async fn get_json_with_credentials_and_retry_after<T: DeserializeOwned>(
    path: &str,
) -> Result<T, (AppError, Option<u32>)> {
    let url = build_url(path);
    let response = send_with_timeout(|signal| {
        Request::get(&url)
            .credentials(RequestCredentials::Include)
            .abort_signal(Some(signal))
            .build()
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await
    .map_err(|err| (err, None))?;

    let retry_after = asked_to_wait(&response).map(|wait| wait.seconds);
    handle_json_response(response)
        .await
        .map_err(|err| (err, retry_after))
}

/// Fetches JSON from an explicit base URL, used for genesis token calls.
pub async fn get_json_with_base<T: DeserializeOwned>(
    base_url: &str,
    path: &str,
) -> Result<T, AppError> {
    let url = build_url_with_base(base_url, path);
    let response = send_with_timeout(|signal| {
        Request::get(&url)
            .credentials(RequestCredentials::Omit)
            .abort_signal(Some(signal))
            .build()
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    handle_json_response(response).await
}

/// Raw unauthenticated response from an explicit base URL, preserving HTTP status,
/// `Retry-After` seconds, and full body text so structured non-2xx responses (such
/// as Genesis `503` health bodies) can be inspected without truncation.
pub(crate) struct RawBaseResponse {
    pub(crate) status: u16,
    pub(crate) retry_after_seconds: Option<u32>,
    pub(crate) body: String,
}

/// Sends an unauthenticated `GET` to `base_url` without cookies or custom headers. The answer comes
/// from the server itself: never from a cache, and never from another address.
pub(crate) async fn get_text_with_base(
    base_url: &str,
    path: &str,
) -> Result<RawBaseResponse, AppError> {
    let url = build_url_with_base(base_url, path);
    let response = send_with_timeout(|signal| {
        Request::get(&url)
            .credentials(RequestCredentials::Omit)
            .cache(RequestCache::NoStore)
            .redirect(RequestRedirect::Error)
            .abort_signal(Some(signal))
            .build()
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    let status = response.status();
    let retry_after_seconds = response
        .headers()
        .get("Retry-After")
        .and_then(|value| value.trim().parse::<u32>().ok());
    let body = response
        .text()
        .await
        .map_err(|err| map_request_error(&err))?;

    Ok(RawBaseResponse {
        status,
        retry_after_seconds,
        body,
    })
}

/// Posts JSON with custom headers and expects an empty response body.
pub async fn post_json_with_headers<B: Serialize>(
    path: &str,
    body: &B,
    headers: &[(String, String)],
) -> Result<(), AppError> {
    let url = build_url(path);
    let payload = to_string(body)
        .map_err(|err| AppError::Serialization(format!("Failed to encode request: {err}")))?;
    let response = send_with_timeout(move |signal| {
        let mut builder = Request::post(&url)
            .header("Content-Type", "application/json")
            .credentials(RequestCredentials::Omit)
            .abort_signal(Some(signal));

        for (name, value) in headers {
            builder = builder.header(name.as_str(), value.as_str());
        }

        builder
            .body(payload)
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    handle_empty_response(response).await
}

/// Posts JSON with custom headers and parses a JSON response.
pub async fn post_json_with_headers_response<B: Serialize, T: DeserializeOwned>(
    path: &str,
    body: &B,
    headers: &[(String, String)],
) -> Result<T, AppError> {
    let url = build_url(path);
    let payload = to_string(body)
        .map_err(|err| AppError::Serialization(format!("Failed to encode request: {err}")))?;
    let response = send_with_timeout(move |signal| {
        let mut builder = Request::post(&url)
            .header("Content-Type", "application/json")
            .credentials(RequestCredentials::Omit)
            .abort_signal(Some(signal));

        for (name, value) in headers {
            builder = builder.header(name.as_str(), value.as_str());
        }

        builder
            .body(payload)
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    handle_json_response(response).await
}

/// Posts JSON with custom headers and includes cookies for session-based auth.
/// Use this only for calls against the permesi API base where cookies are expected.
pub async fn post_json_with_headers_with_credentials<B: Serialize>(
    path: &str,
    body: &B,
    headers: &[(String, String)],
) -> Result<(), AppError> {
    let url = build_url(path);
    let payload = to_string(body)
        .map_err(|err| AppError::Serialization(format!("Failed to encode request: {err}")))?;
    let response = send_with_timeout(move |signal| {
        let mut builder = Request::post(&url)
            .header("Content-Type", "application/json")
            .credentials(RequestCredentials::Include)
            .abort_signal(Some(signal));

        for (name, value) in headers {
            builder = builder.header(name.as_str(), value.as_str());
        }

        builder
            .body(payload)
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    handle_empty_response(response).await
}

/// Posts JSON with custom headers and cookies, then parses a JSON response.
pub async fn post_json_with_headers_with_credentials_response<B: Serialize, T: DeserializeOwned>(
    path: &str,
    body: &B,
    headers: &[(String, String)],
) -> Result<T, AppError> {
    let url = build_url(path);
    let payload = to_string(body)
        .map_err(|err| AppError::Serialization(format!("Failed to encode request: {err}")))?;
    let response = send_with_timeout(move |signal| {
        let mut builder = Request::post(&url)
            .header("Content-Type", "application/json")
            .credentials(RequestCredentials::Include)
            .abort_signal(Some(signal));

        for (name, value) in headers {
            builder = builder.header(name.as_str(), value.as_str());
        }

        builder
            .body(payload)
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    handle_json_response(response).await
}

/// Patches JSON with session cookies and the shared timeout/error policy.
pub async fn patch_json_with_credentials<B: Serialize, T: DeserializeOwned>(
    path: &str,
    body: &B,
) -> Result<T, AppError> {
    let url = build_url(path);
    let payload = to_string(body)
        .map_err(|err| AppError::Serialization(format!("Failed to encode request: {err}")))?;
    let response = send_with_timeout(move |signal| {
        Request::patch(&url)
            .header("Content-Type", "application/json")
            .credentials(RequestCredentials::Include)
            .abort_signal(Some(signal))
            .body(payload)
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;
    handle_json_response(response).await
}

/// Replaces JSON configuration with session cookies and shared request safeguards.
pub async fn put_json_with_credentials<B: Serialize, T: DeserializeOwned>(
    path: &str,
    body: &B,
) -> Result<T, AppError> {
    let url = build_url(path);
    let payload = to_string(body)
        .map_err(|err| AppError::Serialization(format!("Failed to encode request: {err}")))?;
    let response = send_with_timeout(move |signal| {
        Request::put(&url)
            .header("Content-Type", "application/json")
            .credentials(RequestCredentials::Include)
            .abort_signal(Some(signal))
            .body(payload)
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;
    handle_json_response(response).await
}

/// Posts an empty body with cookies, used to clear a session.
pub async fn post_empty_with_credentials(path: &str) -> Result<(), AppError> {
    let url = build_url(path);
    let response = send_with_timeout(move |signal| {
        Request::post(&url)
            .credentials(RequestCredentials::Include)
            .abort_signal(Some(signal))
            .body("")
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    handle_empty_response(response).await
}

/// Posts an empty body with cookies and custom headers, and reads the answer.
pub async fn post_empty_with_headers_with_credentials_response<T: DeserializeOwned>(
    path: &str,
    headers: &[(String, String)],
) -> Result<T, AppError> {
    let url = build_url(path);
    let response = send_with_timeout(move |signal| {
        let mut builder = Request::post(&url)
            .credentials(RequestCredentials::Include)
            .abort_signal(Some(signal));
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        builder
            .body("")
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    handle_json_response(response).await
}

/// Deletes a resource with custom headers and cookies.
pub async fn delete_json_with_headers_with_credentials(
    path: &str,
    headers: &[(String, String)],
) -> Result<(), AppError> {
    let url = build_url(path);
    let response = send_with_timeout(move |signal| {
        let mut builder = Request::delete(&url)
            .credentials(RequestCredentials::Include)
            .abort_signal(Some(signal));

        for (name, value) in headers {
            builder = builder.header(name.as_str(), value.as_str());
        }

        builder
            .build()
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    handle_empty_response(response).await
}

/// Fetches JSON with cookies and returns `None` on 204 or 401.
pub async fn get_optional_json_with_credentials<T: DeserializeOwned>(
    path: &str,
) -> Result<Option<T>, AppError> {
    let url = build_url(path);
    let response = send_with_timeout(|signal| {
        Request::get(&url)
            .credentials(RequestCredentials::Include)
            .abort_signal(Some(signal))
            .build()
            .map_err(|err| AppError::Serialization(format!("Failed to build request: {err}")))
    })
    .await?;

    handle_optional_json_response(response).await
}

/// Builds a URL from the configured API base URL and the provided path.
fn build_url(path: &str) -> String {
    let config = AppConfig::load();
    build_url_with_base(&config.api_base_url, path)
}

/// Builds a URL from an explicit base URL and the provided path.
fn build_url_with_base(base_url: &str, path: &str) -> String {
    let base = base_url.trim().trim_end_matches('/');
    let path = path.trim();

    if base.is_empty() {
        path.to_string()
    } else {
        format!("{}/{}", base, path.trim_start_matches('/'))
    }
}

/// Maps network errors into user-facing `AppError` variants with timeout detection.
fn map_request_error(err: &gloo_net::Error) -> AppError {
    let message = err.to_string();
    let lowered = message.to_lowercase();

    if lowered.contains("timeout") || lowered.contains("abort") {
        AppError::Timeout("Request timed out. Please try again.".to_string())
    } else {
        AppError::Network(format!("Unable to reach the server: {message}"))
    }
}

/// Sends a request with an abort timeout to avoid hanging UI state.
async fn send_with_timeout(
    build_request: impl FnOnce(&web_sys::AbortSignal) -> Result<gloo_net::http::Request, AppError>,
) -> Result<gloo_net::http::Response, AppError> {
    let controller = AbortController::new()
        .map_err(|_| AppError::Config("Failed to initialize request timeout.".to_string()))?;
    let signal = controller.signal();
    let timeout_controller = controller.clone();
    // It also covers the body, which is read later. After a complete answer it changes nothing.
    Timeout::new(DEFAULT_TIMEOUT_MS, move || timeout_controller.abort()).forget();

    let request = build_request(&signal)?;
    request.send().await.map_err(|err| map_request_error(&err))
}

/// Parses JSON responses and surfaces HTTP errors with sanitized bodies.
async fn handle_json_response<T: DeserializeOwned>(
    response: gloo_net::http::Response,
) -> Result<T, AppError> {
    if response.ok() {
        response
            .json::<T>()
            .await
            .map_err(|err| AppError::Parse(format!("Failed to decode response: {err}")))
    } else {
        let status = response.status();
        let wait = asked_to_wait(&response);
        let body = response.text().await.unwrap_or_default();
        Err(http_error(status, wait, &body))
    }
}

/// Handles empty responses and returns sanitized HTTP errors when needed.
async fn handle_empty_response(response: gloo_net::http::Response) -> Result<(), AppError> {
    if response.ok() {
        Ok(())
    } else {
        let status = response.status();
        let wait = asked_to_wait(&response);
        let body = response.text().await.unwrap_or_default();
        Err(http_error(status, wait, &body))
    }
}

/// Parses optional JSON responses and treats 204/401 as no session.
async fn handle_optional_json_response<T: DeserializeOwned>(
    response: gloo_net::http::Response,
) -> Result<Option<T>, AppError> {
    if response.status() == 204 {
        return Ok(None);
    }
    if response.ok() {
        response
            .json::<T>()
            .await
            .map(Some)
            .map_err(|err| AppError::Parse(format!("Failed to decode response: {err}")))
    } else {
        let status = response.status();
        if status == 401 {
            return Ok(None);
        }
        let wait = asked_to_wait(&response);
        let body = response.text().await.unwrap_or_default();
        Err(http_error(status, wait, &body))
    }
}

/// Reads how long to wait, and whether the refusal is one an operator can lift.
fn asked_to_wait(response: &gloo_net::http::Response) -> Option<Wait> {
    let headers = response.headers();
    parse_wait(
        &headers.get("Retry-After")?,
        headers.has("X-Permesi-Network-Limited"),
    )
}

fn parse_wait(retry_after: &str, raisable: bool) -> Option<Wait> {
    let seconds = retry_after.trim().parse().ok()?;
    Some(Wait { seconds, raisable })
}

/// API error body: `{"error": {"code": "...", "message": "..."}}`, with the widget beside it when
/// the server asks for the human check.
#[derive(Deserialize)]
struct ErrorEnvelope {
    error: ErrorBody,
    #[serde(default)]
    human_check: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct ErrorBody {
    code: String,
    message: String,
}

/// The codes that ask for the human check. The message never decides.
const CHALLENGES: [&str; 2] = ["challenge_required", "challenge_failed"];

/// Build an HTTP error, preferring the API's JSON envelope and falling back to the
/// raw body for responses that do not carry it (proxies, older servers).
/// A `429` that says how long to wait becomes a countdown; one second only means "busy now".
fn http_error(status: u16, wait: Option<Wait>, body: &str) -> AppError {
    if let Some(wait) = wait.filter(|wait| status == 429 && wait.seconds > 1) {
        return AppError::Throttled(wait);
    }
    match serde_json::from_str::<ErrorEnvelope>(body) {
        Ok(ErrorEnvelope { error, human_check }) if CHALLENGES.contains(&error.code.as_str()) => {
            AppError::Challenged(Challenge {
                refused: error.code == "challenge_failed",
                // An unreadable widget must not hide that a check is needed.
                widget: human_check.and_then(|widget| serde_json::from_value(widget).ok()),
            })
        }
        Ok(envelope) => AppError::Http {
            status,
            code: Some(envelope.error.code),
            message: sanitize_body(&envelope.error.message),
        },
        Err(_) => AppError::Http {
            status,
            code: None,
            message: sanitize_body(body),
        },
    }
}

/// Sanitizes HTTP error bodies for user-facing messages by trimming and truncating.
fn sanitize_body(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        "Request failed.".to_string()
    } else {
        trimmed.chars().take(MAX_ERROR_CHARS).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{AppError, Challenge, Wait, http_error, parse_wait};
    use crate::app_lib::errors::ChallengeWidget;

    #[test]
    fn http_error_reads_the_widget_of_a_challenge() {
        let widget = ChallengeWidget::Turnstile {
            site_key: "key".to_owned(),
        };
        for (code, refused) in [("challenge_required", false), ("challenge_failed", true)] {
            let body = format!(
                r#"{{"error":{{"code":"{code}","message":"m"}},"human_check":{{"provider":"turnstile","site_key":"key"}}}}"#
            );
            assert_eq!(
                http_error(403, None, &body).challenge(),
                Some(&Challenge {
                    refused,
                    widget: Some(widget.clone())
                })
            );
        }
        let puzzle = r#"{"error":{"code":"challenge_required","message":"m"},"human_check":{"provider":"proof_of_work","puzzle":"p","parts":16,"bits":16}}"#;
        assert_eq!(
            http_error(403, None, puzzle).challenge(),
            Some(&Challenge {
                refused: false,
                widget: Some(ChallengeWidget::ProofOfWork {
                    puzzle: "p".to_owned(),
                    parts: 16,
                    bits: 16
                })
            })
        );
        for odd in ["7", r#"{"provider":"a newer one"}"#] {
            let odd = format!(
                r#"{{"error":{{"code":"challenge_required","message":"m"}},"human_check":{odd}}}"#
            );
            assert_eq!(
                http_error(403, None, &odd).challenge(),
                Some(&Challenge {
                    refused: false,
                    widget: None
                })
            );
        }
        let other = r#"{"error":{"code":"challenge_unavailable","message":"m"}}"#;
        assert!(http_error(503, None, other).challenge().is_none());
    }

    #[test]
    fn http_error_reads_the_error_envelope() {
        let error = http_error(
            429,
            parse_wait("1", false),
            r#"{"error":{"code":"rate_limited","message":"Rate limited"}}"#,
        );
        assert!(matches!(
            &error,
            AppError::Http { status: 429, code: Some(code), message }
                if code == "rate_limited" && message == "Rate limited"
        ));
        assert_eq!(
            error.to_string(),
            "Too many attempts. Please wait a moment and try again."
        );
    }

    #[test]
    fn http_error_keeps_the_wait_the_server_asked_for() {
        let body = r#"{"error":{"code":"rate_limited","message":"Rate limited"}}"#;
        let error = http_error(429, parse_wait(" 1781 ", true), body);
        assert_eq!(
            error.wait(),
            Some(Wait {
                seconds: 1781,
                raisable: true
            })
        );
        for wait in ["1", "soon", "-5", ""] {
            assert_eq!(http_error(429, parse_wait(wait, true), body).wait(), None);
        }
    }

    #[test]
    fn http_error_falls_back_to_plain_text() {
        let error = http_error(502, parse_wait("30", false), "  Bad Gateway  ");
        assert!(matches!(
            &error,
            AppError::Http { status: 502, code: None, message } if message == "Bad Gateway"
        ));
        assert_eq!(error.to_string(), "Request failed (502): Bad Gateway");
    }
}
