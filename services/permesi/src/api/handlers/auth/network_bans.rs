//! Networks and providers an operator banned: a small firewall inside the service.
//!
//! Flow Overview:
//! 1. An elevated operator bans an address, a range or a provider until a date, in
//!    `admin_network_limits`. [`ban`] and [`lift`] store it together with its history.
//! 2. Every replica keeps the bans in memory and reads them again every [`REFRESH`], so a
//!    request costs no database work. The replica that made the change reads them at once.
//! 3. [`refuse_banned`] answers `403` before a body is read, a work slot is taken or a counter
//!    is charged. A ban therefore wins over a raised limit.
//!
//! Security boundary: the address and AS number are the ones `verified_peer` established, never
//! what the client claims. A client without an address is never banned. Health checks always
//! pass, or one ban could take every replica out of service. When the database cannot be read,
//! the last known bans stay in force until they end. An operator cannot ban their own network or
//! a trusted proxy, and every ban ends by itself.

use super::{AuthState, utils::Client};
use anyhow::Context;
use axum::{
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header::CACHE_CONTROL},
    middleware::Next,
    response::{IntoResponse, Response},
};
use service_utils::{
    api_error::ApiError,
    counters::{Series, TASKS},
};
use sqlx::{PgConnection, PgPool, types::ipnetwork::IpNetwork};
use std::{
    net::IpAddr,
    sync::{Arc, PoisonError, RwLock},
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use tracing::error;
use uuid::Uuid;

/// How long another replica may take to notice a change.
const REFRESH: Duration = Duration::from_secs(5);
/// Every request is compared with every ban, so there is a limit to them.
const MAX_BANS: i64 = 1000;

/// Whom a ban or a raised limit is for: exactly one of a network and an AS number.
pub(super) type Parts = (Option<IpNetwork>, Option<i64>);

/// The bans in force, as this replica last read them.
#[derive(Debug, Default)]
pub(crate) struct NetworkBans(RwLock<Vec<(Parts, Instant)>>);

impl NetworkBans {
    /// Reads the bans again. On failure the known ones stay.
    pub(crate) async fn refresh(&self, pool: &PgPool) -> Result<(), sqlx::Error> {
        let rows: Vec<(Option<IpNetwork>, Option<i64>, f64)> = sqlx::query_as(
            "SELECT network, asn, extract(epoch FROM expires_at - clock_timestamp())::float8
             FROM network_bans WHERE expires_at > clock_timestamp()",
        )
        .fetch_all(pool)
        .await?;
        let now = Instant::now();
        let bans = rows
            .into_iter()
            .map(|(network, asn, seconds)| {
                let left = Duration::try_from_secs_f64(seconds).unwrap_or_default();
                ((network, asn), now + left)
            })
            .collect();
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = bans;
        Ok(())
    }

    /// Whether a ban covers this client now. Decides access for every route but the health
    /// checks; it has no side effects.
    pub(super) fn covers(&self, client: &Client) -> bool {
        let bans = self.0.read().unwrap_or_else(PoisonError::into_inner);
        if bans.is_empty() {
            return false;
        }
        let now = Instant::now();
        bans.iter()
            .any(|(ban, until)| *until > now && matches(*ban, client))
    }
}

/// Whether the network or provider is the client's. A client without an address has neither.
pub(super) fn matches((network, asn): Parts, client: &Client) -> bool {
    let Some(address) = client.ip().and_then(|ip| ip.parse::<IpAddr>().ok()) else {
        return false;
    };
    network.is_some_and(|network| network.contains(address.to_canonical()))
        || (asn.is_some() && asn == client.asn())
}

/// Requests that were refused because their network is banned.
pub(crate) static BANNED_REQUESTS: Series<0> = Series::counter("banned_requests_total", []);

/// Refuses requests from banned networks, on every route but the health checks.
pub(crate) async fn refuse_banned(
    State(auth): State<Arc<AuthState>>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    if matches!(path, "/" | "/live" | "/ready" | "/health")
        || !auth.network_bans().covers(&Client::of(request.headers()))
    {
        return next.run(request).await;
    }
    BANNED_REQUESTS.count([]);
    if crate::api::handlers::token::answers_in_oauth_format(path) {
        return crate::api::handlers::token::denied_response();
    }
    let mut response = ApiError::new(
        StatusCode::FORBIDDEN,
        "network_banned",
        "Requests from your network are not accepted.",
    )
    .into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Reads the bans once, so that no request is served without them, and keeps them fresh.
///
/// # Errors
/// Fails startup when the bans cannot be read.
pub(crate) async fn start(
    pool: &PgPool,
    auth: Arc<AuthState>,
    workers: &CancellationToken,
) -> anyhow::Result<()> {
    auth.network_bans()
        .refresh(pool)
        .await
        .context("Failed to read the banned networks")?;
    TASKS.started("network_bans");
    // Only reads, so nothing has to wait for it at shutdown.
    tokio::spawn(keep_fresh(pool.clone(), auth, workers.child_token()));
    Ok(())
}

/// Keeps this replica's bans up to date until `cancel`. It only reads, so it may be dropped at
/// any point.
async fn keep_fresh(pool: PgPool, auth: Arc<AuthState>, cancel: CancellationToken) {
    let work = async {
        loop {
            tokio::time::sleep(REFRESH).await;
            let read = tokio::time::timeout(REFRESH, auth.network_bans().refresh(&pool)).await;
            if matches!(read, Ok(Ok(()))) {
                TASKS.succeeded("network_bans");
            } else {
                error!("Could not read the banned networks; the known ones stay banned");
            }
        }
    };
    tokio::select! {
        () = cancel.cancelled() => {}
        () = work => {}
    }
}

/// Stores a ban for `days`, replacing one for the same target. Refuses one that covers the
/// operator's own client or a trusted proxy with `409`, because it would lock out the operator
/// or everybody. Authorizes nothing: the caller confirms the elevation on this transaction.
pub(super) async fn ban(
    tx: &mut PgConnection,
    auth: &AuthState,
    actor: (Uuid, &Client),
    target: Parts,
    (days, reason): (i32, &str),
) -> Result<bool, sqlx::Error> {
    let (actor, client) = actor;
    let (network, asn) = target;
    if matches(target, client)
        || network.is_some_and(|network| auth.config().operations().trusts_part_of(network))
    {
        return Ok(false);
    }
    lift(tx, target).await?;
    let stored = sqlx::query(
        "INSERT INTO network_bans (network, asn, reason, created_by, created_at, expires_at)
         SELECT $1, $2, $3, $4, now, now + $5 * INTERVAL '1 day' FROM clock_timestamp() AS now
         WHERE (SELECT count(*) FROM network_bans WHERE expires_at > now) < $6",
    )
    .bind(network)
    .bind(asn)
    .bind(reason)
    .bind(actor)
    .bind(days)
    .bind(MAX_BANS)
    .execute(tx)
    .await?;
    Ok(stored.rows_affected() == 1)
}

/// Ends a ban. Returns how many there were. Same caller duties as [`ban`].
pub(super) async fn lift(tx: &mut PgConnection, (network, asn): Parts) -> Result<u64, sqlx::Error> {
    Ok(
        sqlx::query("DELETE FROM network_bans WHERE network = $1 OR asn = $2")
            .bind(network)
            .bind(asn)
            .execute(tx)
            .await?
            .rows_affected(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ban_matches_only_the_verified_client() -> anyhow::Result<()> {
        let range = (Some("192.0.2.0/24".parse()?), None);
        let v6 = (Some("2001:db8:1:2::/64".parse()?), None);
        let provider = (None, Some(64500));
        for (ban, client, expected) in [
            (range, Client::at("192.0.2.9"), true),
            (range, Client::at("::ffff:192.0.2.9"), true),
            (range, Client::at("192.0.3.9"), false),
            (range, Client::default(), false),
            (v6, Client::at("2001:db8:1:2::9"), true),
            (v6, Client::at("2001:db8:1:3::9"), false),
            (provider, Client::at("192.0.2.9").with_asn(64500), true),
            (provider, Client::at("192.0.2.9").with_asn(64501), false),
            (provider, Client::at("192.0.2.9"), false),
        ] {
            assert_eq!(matches(ban, &client), expected, "{ban:?} {client:?}");
        }
        Ok(())
    }
}
