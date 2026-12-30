//! Tracks which OpenBao Agent token owns the database lease.
//!
//! OpenBao revokes every lease of a token when that token ends, however much time
//! the lease itself has left. In Agent mode the token belongs to the Agent, so a
//! service that watches only its lease loses its database user without warning:
//! renewing the lease through the Agent's next token still succeeds, but does not
//! change its owner. This happens when the Agent logs in again near its token's max
//! TTL and whenever the Agent restarts, whichever auth method it uses.
//!
//! Flow Overview:
//! 1. [`owned_creds`] reads `auth/token/lookup-self` through the Agent before and
//!    after requesting credentials and starts over if the token changed in between,
//!    so the lease is known to belong to the token it returns. A token about to
//!    expire is waited out; its lease would only cause another restart.
//! 2. [`watch`] repeats the lookup. When the Agent holds another token it reports that at
//!    once, so that [`super::rotate`] can get a lease of the new token while the process
//!    runs. If that does not happen, it requests a restart at a random moment in the second
//!    half of the usable time, so replicas are unlikely to drain together.
//! 3. If the token nears its expiry without a successor, the restart is requested one
//!    margin before that, after a last short look: the Agent may have renewed the token
//!    since the previous one. No time is left to spread these restarts.
//!
//! The Agent removes the token and its accessor from the lookup response, so a token
//! is recognised by its issue and creation times, which renewals leave unchanged.
//! Expiry is counted from when a lookup was sent, independent of clock differences.
//! After a change the old token can no longer be looked up; its last observed expiry
//! is a safe bound because a renewal can only extend it.
//!
//! Security boundary: only a successful lookup is evidence of a new token. Errors,
//! timeouts and refusals keep the last known state, which still ends in a restart
//! before the known expiry. No response body, lease ID or token identity is logged.

use super::renew::{DRAIN_MARGIN, Ending, ShutdownSignal};
use crate::counters::CREDENTIALS;
use anyhow::{Context, Result, anyhow, bail};
use http::{Method, StatusCode};
use openbao_client::{DatabaseCreds, OpenBaoTransport};
use rand::{RngExt, rngs::StdRng};
use serde_json::Value;
use tokio::{
    sync::mpsc,
    time::{Duration, Instant, sleep, sleep_until, timeout_at},
};
use tracing::{debug, info, warn};

const LOOKUP_PATH: &str = "/v1/auth/token/lookup-self";
/// Longest wait between lookups; shorter tokens are looked up more often. The Agent logs in
/// again with about a tenth of the TTL left, twelve minutes of the usual two hours.
const MAX_POLL: Duration = Duration::from_mins(5);
/// Longest wait after a lookup that failed, so one failure does not cost a whole interval.
const RETRY_POLL: Duration = Duration::from_secs(30);
/// Shortest wait between lookups.
const MIN_POLL: Duration = Duration::from_secs(1);
/// Longest wait for one lookup, so a hanging Agent cannot stretch the interval much.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest wait for the last lookup, which uses up at most half of the margin.
const LAST_LOOKUP_TIMEOUT: Duration = Duration::from_millis(500);
/// Credential requests made while the Agent keeps changing tokens.
const FETCH_ATTEMPTS: u32 = 3;
/// Time after the old token's expiry for the Agent to present its successor at startup.
const SUCCESSOR_GRACE: Duration = Duration::from_secs(10);
/// Part of the usable time over which replicas spread their restarts.
const SPREAD_PERCENT: u32 = 80;

/// The Agent token that owns a lease, as far as the Agent reveals it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentToken {
    creation_time: i64,
    /// Absent only for a token that never expires.
    issue_time: Option<String>,
    /// `None` for a token that never expires.
    expiry: Option<Instant>,
    /// Full TTL, which sizes the margin and the lookup interval.
    full: Duration,
}

impl AgentToken {
    /// Read the fields the Agent leaves in a lookup response sent at `requested`.
    fn parse(body: &Value, requested: Instant) -> Result<Self> {
        let field = |name: &str| body.pointer(&format!("/data/{name}"));
        let seconds = |name: &str| {
            field(name)
                .and_then(Value::as_u64)
                .map(Duration::from_secs)
                .ok_or_else(|| anyhow!("OpenBao token lookup returned no {name}"))
        };
        let (ttl, issued) = (seconds("ttl")?, seconds("creation_ttl")?);
        let expires = !(ttl.is_zero() && issued.is_zero());
        let issue_time = field("issue_time")
            .and_then(Value::as_str)
            .filter(|time| !time.is_empty())
            .map(str::to_string);
        if expires && issue_time.is_none() {
            bail!("OpenBao token lookup returned no issue_time");
        }
        let expiry = requested.checked_add(ttl);
        if expiry.is_none() {
            bail!("OpenBao token lookup returned a ttl out of range");
        }
        Ok(Self {
            creation_time: field("creation_time")
                .and_then(Value::as_i64)
                .ok_or_else(|| anyhow!("OpenBao token lookup returned no creation_time"))?,
            issue_time,
            expiry: expiry.filter(|_| expires),
            full: ttl.max(issued),
        })
    }

    /// Whether both lookups describe one token. The issue time tells logins within one
    /// second apart.
    fn is_same(&self, other: &Self) -> bool {
        self.creation_time == other.creation_time && self.issue_time == other.issue_time
    }

    /// Validity kept for the drain and for the half second by which OpenBao may round a
    /// TTL up. The Agent renews with more than a quarter of the TTL left, so a fifth does
    /// not mistake a token awaiting renewal for a dying one.
    fn margin(&self) -> Duration {
        DRAIN_MARGIN.min(self.full / 5)
    }

    /// Wait between lookups, short enough to see a renewal before the margin begins. It is at most
    /// half of the time left, so a token the Agent replaced late is seen before the alert for it.
    fn poll(&self) -> Duration {
        let left = self.expiry.map_or(Duration::MAX, |expiry| {
            expiry.saturating_duration_since(Instant::now())
        });
        (self.full / 20).min(left / 2).clamp(MIN_POLL, MAX_POLL)
    }

    /// Latest moment to request a restart, or `None` for a token that never expires.
    fn restart_by(&self) -> Option<Instant> {
        self.expiry
            .map(|expiry| expiry.checked_sub(self.margin()).unwrap_or(expiry))
    }

    /// Whether the token has more validity than the drain needs.
    fn is_usable(&self) -> bool {
        self.restart_by().is_none_or(|by| by > Instant::now())
    }
}

/// Look up the token the Agent currently uses. Errors name only the operation and status.
async fn lookup(transport: &OpenBaoTransport) -> Result<AgentToken> {
    let requested = Instant::now();
    let response = transport
        .request_json(Method::GET, LOOKUP_PATH, None, None)
        .await
        .context("OpenBao token lookup through the Agent failed")?;
    if response.status == StatusCode::FORBIDDEN {
        bail!(
            "OpenBao refused the Agent token lookup (HTTP 403): its policy must allow \
             \"read\" on auth/token/lookup-self and the token must be valid"
        );
    }
    if !response.status.is_success() {
        bail!("OpenBao token lookup failed (HTTP {})", response.status);
    }
    AgentToken::parse(&response.body, requested)
}

/// Request credentials for `role` and establish which Agent token owns their lease.
///
/// # Errors
/// Fails closed when the token cannot be looked up, no token with enough validity for
/// a drain appears, the credentials are refused, or the token changes or reaches its
/// margin on every attempt. An abandoned lease ends with the token that owns it.
pub(super) async fn owned_creds(
    transport: &OpenBaoTransport,
    role: &str,
) -> Result<(DatabaseCreds, Instant, AgentToken)> {
    for _ in 0..FETCH_ATTEMPTS {
        let before = usable_token(transport).await?;
        let requested = Instant::now();
        let creds = super::database::request_creds(transport, None, role).await?;
        let after = lookup(transport).await?;
        if after.is_same(&before) && after.is_usable() {
            return Ok((creds, requested, after));
        }
        info!("OpenBao Agent token changed or neared its expiry during the request; retrying");
    }
    bail!("no OpenBao Agent token stayed valid long enough while credentials were requested")
}

/// Return the Agent's token once it has more validity than the drain needs. Without
/// this wait, a process restarted inside the margin would have to restart again at once.
async fn usable_token(transport: &OpenBaoTransport) -> Result<AgentToken> {
    let first = lookup(transport).await?;
    if first.is_usable() {
        return Ok(first);
    }
    let deadline = first.expiry.unwrap_or_else(Instant::now) + SUCCESSOR_GRACE;
    info!("OpenBao Agent token is about to expire; waiting for the next one");
    while Instant::now() < deadline {
        sleep(MIN_POLL).await;
        // The dying token is refused until the Agent has logged in again.
        if let Ok(Ok(token)) = timeout_at(deadline, lookup(transport)).await
            && token.is_usable()
        {
            return Ok(token);
        }
    }
    bail!("the OpenBao Agent did not obtain a new token before the old one expired")
}

/// Request a restart before `token`, which owns the database lease, expires.
///
/// Sends one signal and returns: `AgentTokenReplaced` after the Agent changed tokens,
/// or `TokenExhausted` when the expiry comes near without that. Returns silently for a
/// token that never expires, whose leases are not at risk.
pub(super) async fn watch(
    transport: OpenBaoTransport,
    mut token: AgentToken,
    tx: mpsc::UnboundedSender<ShutdownSignal>,
    ending: Ending,
) {
    let mut rng = rand::make_rng::<StdRng>();
    let mut failed = false;
    loop {
        let Some(restart_by) = token.restart_by() else {
            CREDENTIALS.forget(["agent_token"]);
            debug!("OpenBao Agent token does not expire; not watching it");
            return;
        };
        if let Some(expiry) = token.expiry {
            CREDENTIALS.ends("agent_token", expiry);
        }
        let poll = if failed {
            token.poll().min(RETRY_POLL)
        } else {
            token.poll()
        };
        sleep_until(restart_by.min(Instant::now() + poll)).await;
        let last = Instant::now() >= restart_by;
        let attempt_by = if last {
            Instant::now() + LAST_LOOKUP_TIMEOUT.min(token.margin() / 2)
        } else {
            restart_by.min(Instant::now() + LOOKUP_TIMEOUT)
        };
        let answer = timeout_at(attempt_by, lookup(&transport)).await;
        failed = !matches!(answer, Ok(Ok(_)));
        match answer {
            Ok(Ok(seen)) if !seen.is_same(&token) => {
                let wait = spread(
                    restart_by.saturating_duration_since(Instant::now()),
                    rng.random_range(SPREAD_PERCENT / 2..=SPREAD_PERCENT),
                );
                info!(
                    restart_in_seconds = wait.as_secs(),
                    "OpenBao Agent uses a new token; a new database login is needed before the old token ends"
                );
                ending.set_final();
                sleep(wait).await;
                let _ = tx.send(ShutdownSignal::AgentTokenReplaced(token.expiry));
                return;
            }
            Ok(Ok(seen)) => token = seen,
            Ok(Err(e)) => warn!("Could not check the OpenBao Agent token: {e}"),
            Err(_) => warn!("Could not check the OpenBao Agent token: no answer in time"),
        }
        if last && !token.is_usable() {
            warn!("OpenBao Agent token is about to expire; restarting before its leases end");
            let _ = tx.send(ShutdownSignal::TokenExhausted(token.expiry));
            return;
        }
    }
}

/// Wait `percent` of the usable time before draining.
fn spread(usable: Duration, percent: u32) -> Duration {
    usable * percent.min(SPREAD_PERCENT) / 100
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
