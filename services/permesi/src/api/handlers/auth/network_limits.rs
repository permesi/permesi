//! Networks that went over a limit, and requests to raise it.
//!
//! Flow Overview:
//! 1. The attempt that takes a network over its limit lists it here, once per block, with the
//!    country and provider the trusted proxy reported. Counters hold keyed tags only, so this list
//!    is the one place where a blocked address can be read.
//! 2. The refusal carries [`RAISABLE`], and the console offers to ask for a higher limit.
//!    [`request_higher_limit`] stores that wish for the operators.
//! 3. Operators unblock a network or raise its limit in `admin_network_limits`. The counters read
//!    the raised limit themselves, in `rate_limit`.
//!
//! Security boundary: everybody can reach the request endpoint, and those who do are blocked for a
//! reason. It changes no limit. The network comes from the verified client address, only a network
//! that is blocked now is accepted, and it has one request until cleanup removes that after
//! 30 days. The answer is the same in every case. Addresses are deleted after 30 days and never
//! logged.

use super::{
    rate_limit::RateLimitAction,
    utils::Client,
    zero_token::{require_zero_token, zero_token_error_response},
};
use crate::api::handlers::AdmissionVerifier;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, HeaderName, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sqlx::{PgPool, types::ipnetwork::IpNetwork};
use std::{net::IpAddr, sync::Arc};
use tracing::error;
use utoipa::ToSchema;

/// Marks a refusal of a whole network, whose limit an operator can raise. It depends on the
/// network's attempts alone and says nothing about an account.
pub(crate) const RAISABLE: HeaderName = HeaderName::from_static("x-permesi-network-limited");

/// Enough for a note or a reason, whatever characters it uses.
pub(crate) const MAX_BODY_BYTES: usize = 4 * 1024;
/// Longest note and longest reason, in characters.
pub(super) const MAX_TEXT_CHARS: usize = 200;

/// Asks the operators to raise the limit of the caller's network.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct HigherLimitRequest {
    /// Who is behind the network, in the caller's words. Cut after 200 characters.
    pub note: Option<String>,
}

/// The network an address is counted under: itself for IPv4, `ipv6_prefix` bits for IPv6.
pub(super) fn counted_network(ip: &str, ipv6_prefix: u8) -> Option<IpNetwork> {
    let address = ip.parse::<IpAddr>().ok()?.to_canonical();
    let prefix = if address.is_ipv6() { ipv6_prefix } else { 32 };
    whole_network(IpNetwork::new(address, prefix).ok()?)
}

/// Clears the bits after the prefix, so that one network has one name.
pub(super) fn whole_network(network: IpNetwork) -> Option<IpNetwork> {
    IpNetwork::new(network.network(), network.prefix()).ok()
}

/// Reads `64500` or `AS64500`. Zero is reserved and never a provider.
pub(super) fn as_number(text: &str) -> Option<u32> {
    let text = text.trim();
    let digits = match text.get(..2) {
        Some(prefix) if prefix.eq_ignore_ascii_case("as") => text.get(2..)?,
        _ => text,
    };
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|number| *number > 0)
}

/// Makes one line of text from what somebody typed: no control characters, at most
/// [`MAX_TEXT_CHARS`]. `None` when nothing is left.
pub(super) fn one_line(text: &str) -> Option<String> {
    let words = text
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let short: String = words.chars().take(MAX_TEXT_CHARS).collect();
    let short = short.trim_end();
    (!short.is_empty()).then(|| short.to_owned())
}

/// Lists a network that just went over its limit. The refusal stands whether or not this works,
/// so a failure is only logged.
pub(super) async fn record(
    pool: &PgPool,
    network: IpNetwork,
    action: RateLimitAction,
    client: &Client,
    times: i16,
    seconds: i64,
) {
    let stored = sqlx::query(
        "INSERT INTO network_blocks AS b (network, action, country, asn, times, blocked_until)
         VALUES ($1, $2, $3, $4, GREATEST($5, 1), clock_timestamp() + $6 * INTERVAL '1 second')
         ON CONFLICT (network, action) DO UPDATE SET
            country = COALESCE(EXCLUDED.country, b.country), asn = COALESCE(EXCLUDED.asn, b.asn),
            times = EXCLUDED.times, blocked_at = EXCLUDED.blocked_at,
            blocked_until = EXCLUDED.blocked_until",
    )
    .bind(network)
    .bind(action.as_str())
    .bind(client.country())
    .bind(client.asn())
    .bind(times)
    .bind(seconds)
    .execute(pool)
    .await;
    if stored.is_err() {
        error!(action = action.as_str(), "Failed to list a blocked network");
    }
}

/// Asks the operators to raise the limit of the caller's network. Requires an admission token
/// like the forms around it, and answers 204 whether or not the network is blocked or asked before.
#[utoipa::path(
    post,
    path = "/v1/auth/network-limit-requests",
    request_body = HigherLimitRequest,
    params(
        ("X-Permesi-Zero-Token" = String, Header, description = "Genesis zero token")
    ),
    responses(
        (status = 204, description = "Received. Kept only when the network is blocked now and has no request yet."),
        (status = 400, description = "Missing or invalid zero token, or malformed JSON.", body = String),
        (status = 413, description = "Body too large."),
        (status = 422, description = "Invalid request."),
        (status = 503, description = "Database unavailable."),
    ),
    tag = "auth"
)]
pub async fn request_higher_limit(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(admission): State<Arc<AdmissionVerifier>>,
    Json(request): Json<HigherLimitRequest>,
) -> Response {
    if let Err(err) = require_zero_token(&headers, &admission).await {
        return zero_token_error_response(&err).into_response();
    }
    let client = Client::of(&headers);
    let networks: Vec<IpNetwork> = [64, 48]
        .into_iter()
        .filter_map(|prefix| counted_network(client.ip()?, prefix))
        .collect();
    let stored = sqlx::query(
        "INSERT INTO network_limit_requests (network, country, asn, note)
         SELECT network, country, asn, $2 FROM network_blocks
         WHERE network = ANY($1) AND blocked_until > clock_timestamp()
         ORDER BY masklen(network) DESC, blocked_until DESC LIMIT 1
         ON CONFLICT (network) DO NOTHING",
    )
    .bind(networks)
    .bind(request.note.as_deref().and_then(one_line))
    .execute(&pool)
    .await;
    if stored.is_err() {
        error!("Failed to store a request for a higher limit");
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn as_number_reads_both_spellings_only() {
        for (text, expected) in [
            ("64500", Some(64500)),
            (" AS64500 ", Some(64500)),
            ("as4294967295", Some(u32::MAX)),
            ("AS4294967296", None),
            ("0", None),
            ("AS", None),
            ("+5", None),
            ("AS-5", None),
            ("é5", None),
        ] {
            assert_eq!(as_number(text), expected, "{text}");
        }
    }

    #[test]
    fn one_line_drops_control_characters_and_cuts() {
        assert_eq!(
            one_line(" Our\r\noffice\u{0} \u{1b}[31m ").as_deref(),
            Some("Our office [31m")
        );
        assert_eq!(one_line("\n\t\u{7}"), None);
        assert_eq!(
            one_line(&"é".repeat(500)).map(|text| text.chars().count()),
            Some(MAX_TEXT_CHARS)
        );
    }

    #[test]
    fn counted_network_groups_ipv6_only() {
        let named = |ip, prefix| counted_network(ip, prefix).map(|network| network.to_string());
        assert_eq!(named("192.0.2.9", 64).as_deref(), Some("192.0.2.9/32"));
        assert_eq!(
            named("::ffff:192.0.2.9", 48).as_deref(),
            Some("192.0.2.9/32")
        );
        assert_eq!(
            named("2001:db8:1:2:3::4", 64).as_deref(),
            Some("2001:db8:1:2::/64")
        );
        assert_eq!(
            named("2001:db8:1:2:3::4", 48).as_deref(),
            Some("2001:db8:1::/48")
        );
        assert_eq!(named("unknown", 64), None);
    }
}
