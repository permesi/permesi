//! Operator view of blocked networks, and the changes an operator can make to their limits.
//!
//! Flow Overview: an elevated operator reads the blocked networks, the requests of people behind
//! them and the limits raised so far. One change at a time then unblocks a network, raises the
//! limit of a network or provider until a date, ends a raised limit early, or closes a request.
//! Raising also unblocks everything it covers. Each change commits together with its history.
//! What a raised limit applies to is described in `rate_limit`.
//!
//! Security boundary: both routes need a live elevation, checked again on the transaction that
//! makes the change. A limit can be raised at most tenfold, for at most a year, for a range no
//! wider than an IPv4 `/16` or an IPv6 `/32`; the database enforces the same bounds.

use super::{
    AuthState,
    admin::require_elevation,
    admin_user_images::{confirm_elevation, unavailable},
    authority_guard::{AuthorityGuard, Policy},
    network_bans,
    network_limits::{as_number, one_line, whole_network},
    principal::require_auth,
    utils::Client,
};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::ipnetwork::IpNetwork};
use std::sync::Arc;
use utoipa::ToSchema;
use uuid::Uuid;

const INVALID: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
/// Rows shown per list; the newest come first.
const LIST_ROWS: i64 = 200;

/// What operators see about network limits.
#[derive(Debug, Serialize, ToSchema)]
pub struct NetworkLimitsResponse {
    /// Networks blocked now, then those whose block ended in the last 30 days; at most 200.
    pub blocked: Vec<BlockedNetwork>,
    /// Open requests, the newest 200.
    pub requests: Vec<LimitRequest>,
    /// Raised limits that have not ended, the newest 200.
    pub raised: Vec<RaisedLimit>,
    /// Bans that have not ended, the newest 200.
    pub banned: Vec<Ban>,
}

/// A network or provider an operator banned.
#[derive(Debug, Serialize, ToSchema)]
pub struct Ban {
    /// A network, or a provider as `AS64500`.
    pub target: String,
    pub reason: String,
    /// Address of that operator. Absent once they deleted their account.
    pub created_by: Option<String>,
    pub created_at: String,
    pub expires_at: String,
}

/// One network that went over the limit of one action.
#[derive(Debug, Serialize, ToSchema)]
pub struct BlockedNetwork {
    /// An IPv4 address, or an IPv6 `/64` or `/48`.
    pub network: String,
    pub country: Option<String>,
    /// AS number of the provider, when the proxy reports it.
    pub asn: Option<i64>,
    pub action: String,
    /// How often in a row, up to 5; longer blocks follow a higher number.
    pub times: i16,
    pub blocked_until: String,
    pub blocked: bool,
}

/// Somebody behind a blocked network asked for a higher limit.
#[derive(Debug, Serialize, ToSchema)]
pub struct LimitRequest {
    pub network: String,
    pub country: Option<String>,
    pub asn: Option<i64>,
    /// Written by an unknown visitor: show it as text and don't trust what it says.
    pub note: Option<String>,
    pub created_at: String,
}

/// A limit an operator raised.
#[derive(Debug, Serialize, ToSchema)]
pub struct RaisedLimit {
    /// A network, or a provider as `AS64500`.
    pub target: String,
    pub factor: i16,
    pub reason: String,
    /// Address of that operator. Absent once they deleted their account.
    pub created_by: Option<String>,
    pub created_at: String,
    pub expires_at: String,
}

/// One change to network limits.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetworkLimitChange {
    /// Multiplies the limit of a network or provider for some days, and unblocks it now. It
    /// replaces an earlier one for the same target.
    Raise {
        /// An address, a range such as `192.0.2.0/24`, or a provider such as `AS64500`.
        target: String,
        #[schema(minimum = 2, maximum = 10)]
        factor: i16,
        #[schema(minimum = 1, maximum = 365)]
        days: i32,
        /// Shown to other operators, at most 200 characters.
        reason: String,
    },
    /// Ends a raised limit before its date.
    Remove { target: String },
    /// Ends the current block of a listed network for one action.
    Unblock { network: String, action: String },
    /// Closes a request without changing a limit.
    Dismiss { network: String },
    /// Refuses every request from a network or provider for some days, on every route but the
    /// health checks. It replaces an earlier ban of the same target. It is refused for the
    /// operator's own network and for a trusted proxy.
    Ban {
        /// An address, a range such as `192.0.2.0/24`, or a provider such as `AS64500`.
        target: String,
        #[schema(minimum = 1, maximum = 365)]
        days: i32,
        /// Shown to other operators, at most 200 characters.
        reason: String,
    },
    /// Ends a ban before its date.
    LiftBan { target: String },
}

/// Whom a raised limit is for.
#[derive(Clone, Copy)]
enum Target {
    Network(IpNetwork),
    Provider(i64),
}

impl Target {
    /// Reads what the operator typed. An IPv6 address stands for its `/64`, which is what gets
    /// counted. `None` for ranges too wide to be one organization.
    fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("as")) {
            return as_number(text).map(|number| Self::Provider(number.into()));
        }
        let network: IpNetwork = text.parse().ok()?;
        let network = match network {
            IpNetwork::V6(v6) if v6.ip().to_ipv4_mapped().is_some() || v6.prefix() < 32 => {
                return None;
            }
            IpNetwork::V6(v6) if v6.prefix() > 64 => IpNetwork::new(v6.ip().into(), 64).ok()?,
            IpNetwork::V4(v4) if v4.prefix() < 16 => return None,
            other => other,
        };
        whole_network(network).map(Self::Network)
    }

    const fn parts(self) -> (Option<IpNetwork>, Option<i64>) {
        match self {
            Self::Network(network) => (Some(network), None),
            Self::Provider(asn) => (None, Some(asn)),
        }
    }
}

/// Reads blocked networks, requests and raised limits. Requires a live operator elevation.
#[utoipa::path(
    get,
    path = "/v1/auth/admin/network-limits",
    responses(
        (status = 200, description = "Blocked networks, requests and raised limits.", body = NetworkLimitsResponse),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "The session holds no current elevation."),
        (status = 503, description = "Database unavailable."),
    ),
    tag = "auth"
)]
pub async fn get_network_limits(headers: HeaderMap, State(pool): State<PgPool>) -> Response {
    async {
        require_elevation(&headers, &pool).await?;
        let mut connection = pool
            .acquire()
            .await
            .map_err(|err| unavailable("read network limits", &err))?;
        let lists = load(&mut connection)
            .await
            .map_err(|err| unavailable("read network limits", &err));
        // Checked after the read, so nothing written after the authority ended is disclosed.
        confirm_elevation(&mut connection, &headers).await?;
        Ok::<_, StatusCode>(Json(lists?))
    }
    .await
    .into_response()
}

/// Makes one change to network limits and returns the new state. Requires a live operator
/// elevation.
#[utoipa::path(
    post,
    path = "/v1/auth/admin/network-limits",
    request_body = NetworkLimitChange,
    responses(
        (status = 200, description = "Changed. Returns the new state.", body = NetworkLimitsResponse),
        (status = 400, description = "Malformed JSON."),
        (status = 401, description = "Missing or invalid session cookie."),
        (status = 403, description = "The session holds no current elevation."),
        (status = 404, description = "No such block, request, raised limit or ban. Nothing changed."),
        (status = 409, description = "The ban would cover the operator's own network or a trusted proxy, or there are 1000 bans. Nothing changed."),
        (status = 413, description = "Body too large."),
        (status = 422, description = "Invalid request, including a range that is too wide."),
        (status = 503, description = "Database unavailable. The change was not made unless only the commit's acknowledgement was lost."),
    ),
    tag = "auth"
)]
pub async fn change_network_limits(
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    Json(request): Json<NetworkLimitChange>,
) -> Response {
    async {
        require_elevation(&headers, &pool).await?;
        let principal = require_auth(&headers, &pool).await?;
        let mut guard = AuthorityGuard::acquire(
            &pool,
            &headers,
            principal.user_id,
            Policy::Full,
            auth.config().opaque_exchange_timeout_ms(),
        )
        .await?;
        let actor = (principal.user_id, &Client::of(&headers));
        apply(guard.connection(), &auth, actor, request).await?;
        let lists = load(guard.connection())
            .await
            .map_err(|err| unavailable("read network limits", &err))?;
        // The changes above may have waited for a lock; the authority must still hold now.
        confirm_elevation(guard.connection(), &headers).await?;
        guard
            .commit()
            .await
            .map_err(|err| unavailable("commit a network limit", &err))?;
        // The other replicas read it within seconds, and this one too if this fails.
        if auth.network_bans().refresh(&pool).await.is_err() {
            tracing::error!("Could not read the banned networks after a change");
        }
        Ok::<_, StatusCode>(Json(lists))
    }
    .await
    .into_response()
}

/// One row of the history, written in the transaction of the change it describes.
struct Event<'a> {
    change: &'static str,
    target: Target,
    action: Option<&'a str>,
    /// The factor if it is a raised limit, the days it lasts, and the reason.
    ends: Option<(Option<i16>, i32, &'a str)>,
}

impl Event<'_> {
    const fn of(change: &'static str, target: Target) -> Self {
        Self {
            change,
            target,
            action: None,
            ends: None,
        }
    }
}

/// Validates and makes the change. Authorizes nothing: the caller confirms the elevation on this
/// transaction before it commits.
async fn apply(
    tx: &mut PgConnection,
    auth: &AuthState,
    (actor, client): (Uuid, &Client),
    request: NetworkLimitChange,
) -> Result<(), StatusCode> {
    let failed = |err: sqlx::Error| unavailable("change a network limit", &err);
    // One change at a time, so that two operators raising the same limit don't collide.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('permesi:network-limits:v1',0))")
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
    let listed = |text: &str| {
        let network: IpNetwork = text.parse().ok()?;
        (whole_network(network) == Some(network)).then_some(network)
    };
    match request {
        NetworkLimitChange::Raise {
            target,
            factor,
            days,
            reason,
        } => {
            let target = Target::parse(&target).ok_or(INVALID)?;
            let reason = one_line(&reason).ok_or(INVALID)?;
            if !(2..=10).contains(&factor) || !(1..=365).contains(&days) {
                return Err(INVALID);
            }
            raise(tx, auth, actor, target, (factor, days, &reason))
                .await
                .map_err(failed)
        }
        NetworkLimitChange::Remove { target } => {
            let target = Target::parse(&target).ok_or(INVALID)?;
            let removed = remove(tx, target).await.map_err(failed)?;
            finish(tx, actor, removed, &Event::of("remove", target)).await
        }
        NetworkLimitChange::Unblock { network, action } => {
            let network = listed(&network).ok_or(INVALID)?;
            auth.rate_limiter()
                .forget_blocks(tx, &[(network, action.clone())])
                .await
                .map_err(failed)?;
            let unblocked = sqlx::query(
                "UPDATE network_blocks SET blocked_until=clock_timestamp()
                 WHERE network=$1 AND action=$2 AND blocked_until > clock_timestamp()",
            )
            .bind(network)
            .bind(&action)
            .execute(&mut *tx)
            .await
            .map_err(failed)?
            .rows_affected();
            let event = Event {
                change: "unblock",
                target: Target::Network(network),
                action: Some(&action),
                ends: None,
            };
            finish(tx, actor, unblocked, &event).await
        }
        NetworkLimitChange::Dismiss { network } => {
            let network = listed(&network).ok_or(INVALID)?;
            let closed = sqlx::query(
                "UPDATE network_limit_requests SET closed_at=clock_timestamp()
                 WHERE network=$1 AND closed_at IS NULL",
            )
            .bind(network)
            .execute(&mut *tx)
            .await
            .map_err(failed)?
            .rows_affected();
            let event = Event::of("dismiss", Target::Network(network));
            finish(tx, actor, closed, &event).await
        }
        NetworkLimitChange::Ban {
            target,
            days,
            reason,
        } => ban(tx, auth, (actor, client), &target, (days, &reason)).await,
        NetworkLimitChange::LiftBan { target } => {
            let target = Target::parse(&target).ok_or(INVALID)?;
            let removed = network_bans::lift(tx, target.parts())
                .await
                .map_err(failed)?;
            finish(tx, actor, removed, &Event::of("lift_ban", target)).await
        }
    }
}

/// Records a change that found its row, and refuses one that did not.
async fn finish(
    tx: &mut PgConnection,
    actor: Uuid,
    changed: u64,
    event: &Event<'_>,
) -> Result<(), StatusCode> {
    if changed == 0 {
        return Err(StatusCode::NOT_FOUND);
    }
    log(tx, actor, event)
        .await
        .map_err(|err| unavailable("record a network limit change", &err))
}

/// Bans a target for some days. The rules for what may be banned are in `network_bans::ban`.
async fn ban(
    tx: &mut PgConnection,
    auth: &AuthState,
    (actor, client): (Uuid, &Client),
    target: &str,
    (days, reason): (i32, &str),
) -> Result<(), StatusCode> {
    let target = Target::parse(target).ok_or(INVALID)?;
    let reason = one_line(reason).ok_or(INVALID)?;
    if !(1..=365).contains(&days) {
        return Err(INVALID);
    }
    let accepted = network_bans::ban(tx, auth, (actor, client), target.parts(), (days, &reason))
        .await
        .map_err(|err| unavailable("ban a network", &err))?;
    if !accepted {
        return Err(StatusCode::CONFLICT);
    }
    let event = Event {
        change: "ban",
        target,
        action: None,
        ends: Some((None, days, &reason)),
    };
    finish(tx, actor, 1, &event).await
}

/// Stores the raised limit, ends the blocks it covers and closes the requests it answers.
async fn raise(
    tx: &mut PgConnection,
    auth: &AuthState,
    actor: Uuid,
    target: Target,
    raised: (i16, i32, &str),
) -> Result<(), sqlx::Error> {
    let (network, asn) = target.parts();
    let (factor, days, reason) = raised;
    remove(tx, target).await?;
    sqlx::query(
        "INSERT INTO network_limits (network, asn, factor, reason, created_by, created_at, expires_at)
         SELECT $1, $2, $3, $4, $5, now, now + $6 * INTERVAL '1 day'
         FROM clock_timestamp() AS now",
    )
    .bind(network)
    .bind(asn)
    .bind(factor)
    .bind(reason)
    .bind(actor)
    .bind(days)
    .execute(&mut *tx)
    .await?;
    let blocks: Vec<(IpNetwork, String)> = sqlx::query_as(
        "SELECT network, action FROM network_blocks
         WHERE (network <<= $1 OR asn = $2) AND blocked_until > clock_timestamp()",
    )
    .bind(network)
    .bind(asn)
    .fetch_all(&mut *tx)
    .await?;
    auth.rate_limiter().forget_blocks(tx, &blocks).await?;
    // Only those: a block decided since then keeps its counter, so it has to stay listed.
    let (networks, actions): (Vec<IpNetwork>, Vec<String>) = blocks.into_iter().unzip();
    sqlx::query(
        "UPDATE network_blocks b SET blocked_until=clock_timestamp()
         FROM unnest($1::inet[],$2::text[]) AS ended(network, action)
         WHERE b.network=ended.network AND b.action=ended.action
           AND b.blocked_until > clock_timestamp()",
    )
    .bind(networks)
    .bind(actions)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE network_limit_requests SET closed_at=clock_timestamp()
         WHERE (network <<= $1 OR asn = $2) AND closed_at IS NULL",
    )
    .bind(network)
    .bind(asn)
    .execute(&mut *tx)
    .await?;
    let event = Event {
        change: "raise",
        target,
        action: None,
        ends: Some((Some(factor), days, reason)),
    };
    log(tx, actor, &event).await
}

async fn remove(tx: &mut PgConnection, target: Target) -> Result<u64, sqlx::Error> {
    let (network, asn) = target.parts();
    Ok(
        sqlx::query("DELETE FROM network_limits WHERE network = $1 OR asn = $2")
            .bind(network)
            .bind(asn)
            .execute(tx)
            .await?
            .rows_affected(),
    )
}

async fn log(tx: &mut PgConnection, actor: Uuid, event: &Event<'_>) -> Result<(), sqlx::Error> {
    let (network, asn) = event.target.parts();
    sqlx::query(
        "INSERT INTO network_limit_events
            (actor_id, change, network, asn, action, factor, reason, ends_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, clock_timestamp() + $8 * INTERVAL '1 day')",
    )
    .bind(actor)
    .bind(event.change)
    .bind(network)
    .bind(asn)
    .bind(event.action)
    .bind(event.ends.and_then(|(factor, ..)| factor))
    .bind(event.ends.map(|(.., reason)| reason))
    .bind(event.ends.map(|(_, days, _)| days))
    .execute(tx)
    .await?;
    Ok(())
}

/// How dates are written in the answer.
const TIME: &str = r#"'YYYY-MM-DD"T"HH24:MI:SS"Z"'"#;

/// Reads the three lists. Authorizes nothing: the caller must confirm the elevation.
async fn load(connection: &mut PgConnection) -> Result<NetworkLimitsResponse, sqlx::Error> {
    let blocked = sqlx::query_as::<
        _,
        (
            String,
            Option<String>,
            Option<i64>,
            String,
            i16,
            String,
            bool,
        ),
    >(sqlx::AssertSqlSafe(format!(
        "SELECT abbrev(network), country, asn, action, times,
            to_char(blocked_until AT TIME ZONE 'UTC', {TIME}) AS blocked_until,
            b.blocked_until > clock_timestamp() AS blocked
         FROM network_blocks b
         ORDER BY b.blocked_until > clock_timestamp() DESC, blocked_at DESC LIMIT $1"
    )))
    .bind(LIST_ROWS)
    .fetch_all(&mut *connection)
    .await?
    .into_iter()
    .map(
        |(network, country, asn, action, times, blocked_until, blocked)| BlockedNetwork {
            network,
            country,
            asn,
            action,
            times,
            blocked_until,
            blocked,
        },
    )
    .collect();
    let requests =
        sqlx::query_as::<_, (String, Option<String>, Option<i64>, Option<String>, String)>(
            sqlx::AssertSqlSafe(format!(
                "SELECT abbrev(network), country, asn, note,
            to_char(r.created_at AT TIME ZONE 'UTC', {TIME}) AS created_at
         FROM network_limit_requests r WHERE closed_at IS NULL
         ORDER BY r.created_at DESC LIMIT $1"
            )),
        )
        .bind(LIST_ROWS)
        .fetch_all(&mut *connection)
        .await?
        .into_iter()
        .map(|(network, country, asn, note, created_at)| LimitRequest {
            network,
            country,
            asn,
            note,
            created_at,
        })
        .collect();
    let raised = sqlx::query_as::<_, (String, i16, String, Option<String>, String, String)>(
        sqlx::AssertSqlSafe(format!(
            "SELECT COALESCE(abbrev(network), 'AS' || asn) AS target, factor, reason,
            u.email AS created_by,
            to_char(l.created_at AT TIME ZONE 'UTC', {TIME}) AS created_at,
            to_char(l.expires_at AT TIME ZONE 'UTC', {TIME}) AS expires_at
         FROM network_limits l LEFT JOIN users u ON u.id = l.created_by
         WHERE l.expires_at > clock_timestamp()
         ORDER BY l.created_at DESC LIMIT $1"
        )),
    )
    .bind(LIST_ROWS)
    .fetch_all(&mut *connection)
    .await?
    .into_iter()
    .map(
        |(target, factor, reason, created_by, created_at, expires_at)| RaisedLimit {
            target,
            factor,
            reason,
            created_by,
            created_at,
            expires_at,
        },
    )
    .collect();
    let banned = banned(connection).await?;
    Ok(NetworkLimitsResponse {
        blocked,
        requests,
        raised,
        banned,
    })
}

async fn banned(connection: &mut PgConnection) -> Result<Vec<Ban>, sqlx::Error> {
    Ok(
        sqlx::query_as::<_, (String, String, Option<String>, String, String)>(sqlx::AssertSqlSafe(
            format!(
                "SELECT COALESCE(abbrev(network), 'AS' || asn) AS target, reason,
            u.email AS created_by,
            to_char(b.created_at AT TIME ZONE 'UTC', {TIME}) AS created_at,
            to_char(b.expires_at AT TIME ZONE 'UTC', {TIME}) AS expires_at
         FROM network_bans b LEFT JOIN users u ON u.id = b.created_by
         WHERE b.expires_at > clock_timestamp()
         ORDER BY b.created_at DESC LIMIT $1"
            ),
        ))
        .bind(LIST_ROWS)
        .fetch_all(connection)
        .await?
        .into_iter()
        .map(|(target, reason, created_by, created_at, expires_at)| Ban {
            target,
            reason,
            created_by,
            created_at,
            expires_at,
        })
        .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::Target;

    #[test]
    fn target_accepts_one_organization_and_nothing_wider() {
        let named = |text| {
            Target::parse(text).map(|target| match target.parts() {
                (Some(network), _) => network.to_string(),
                (_, asn) => format!("AS{}", asn.unwrap_or_default()),
            })
        };
        for (text, expected) in [
            (" 192.0.2.7 ", Some("192.0.2.7/32")),
            ("192.0.2.7/24", Some("192.0.2.0/24")),
            ("10.0.0.0/16", Some("10.0.0.0/16")),
            ("10.0.0.0/15", None),
            ("0.0.0.0/0", None),
            ("2001:db8:1:2::9", Some("2001:db8:1:2::/64")),
            ("2001:db8::/32", Some("2001:db8::/32")),
            ("2001:d00::/31", None),
            ("::ffff:192.0.2.7", None),
            ("as64500", Some("AS64500")),
            ("AS0", None),
            ("64500", None),
            ("example.com", None),
        ] {
            assert_eq!(named(text).as_deref(), expected, "{text}");
        }
    }
}
