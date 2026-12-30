//! Background renewal tasks for OpenBao tokens and database leases.
//!
//! This module keeps the application's access to OpenBao and the database valid
//! by renewing leases before they expire, and turns the two ways a lease can end
//! into an orderly restart while the credentials still work.
//!
//! Flow Overview:
//! 1. `try_renew` determines the connectivity mode (Agent vs Direct).
//! 2. In Direct (TCP) mode, it spawns a task to renew the application's OpenBao token.
//!    In Agent mode the Agent renews its own token, but that token still owns the
//!    database lease and takes it along when it ends. A task therefore watches it and
//!    requests a restart before then, see [`super::agent_token`].
//! 3. In all modes, it spawns a task to renew the dynamic database lease.
//! 4. After a successful renewal the task sleeps for a jittered 45-55% of the
//!    lease, so replicas do not renew in step and an outage may last as long again.
//! 5. A failed renewal is retried with capped exponential backoff for as long as
//!    the current lease leaves time to drain; an OpenBao restart or leader change
//!    in the renewal window is therefore survived instead of stopping every
//!    replica that happened to renew then. When time runs out, a `*RenewalFailed`
//!    signal requests a fail-closed shutdown.
//! 6. OpenBao caps every lease at its max TTL: a renewal then returns less than
//!    a full lease, and that shorter duration is all that is left. The task
//!    recognises the first such renewal and reports it at once, so that
//!    [`super::rotate`] can replace the credentials while the process runs. A full
//!    lease is renewed after about half of its usable time, so the other half is left
//!    for that. A renewal that keeps failing for minutes is reported too: the login
//!    behind the token may have ended, which only a new login can mend. If nothing
//!    replaced them, the task sends a `*Exhausted` signal one drain margin before the
//!    final expiry, so the process restarts (and logs in again) with working
//!    credentials instead of polling a dying lease and draining with revoked ones. The margin is fixed by the full lease, not
//!    by what is left, and no renewal is scheduled inside it.
//! 7. Services may also reuse `ShutdownSignal` for fail-closed runtime probes
//!    (for example database liveness checks).

use crate::{counters::CREDENTIALS, globals::GlobalArgs};
use anyhow::{Result, anyhow};
use openbao_client::OpenBaoTransport;
use rand::{RngExt, rngs::StdRng};
use secrecy::{ExposeSecret, SecretString};
use std::sync::Arc;
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::{Duration, Instant, sleep_until, timeout},
};
use tracing::{debug, error, info, instrument, warn};

/// Validity kept in hand before a lease's final expiry, sized for the HTTP drain,
/// worker stop and pool close that follow a shutdown signal.
pub(super) const DRAIN_MARGIN: Duration = Duration::from_mins(1);
/// Part of the usable time after which a lease is renewed. About half of it stays for an
/// `OpenBao` that does not answer, and the range keeps replicas from renewing in step.
const RENEW_PERCENT: std::ops::Range<u64> = 45..56;
/// Renewal attempts made even when the lease leaves no time to wait.
const MIN_ATTEMPTS: u32 = 3;
/// Ceiling for the doubling retry backoff.
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// How long renewing may fail before a new login is tried. An OpenBao restart or leader
/// change is over sooner, and must not make every replica ask for a new database login.
const PATIENCE: Duration = Duration::from_mins(5);
/// Floor for the wait between renewals, so a near-zero lease cannot spin.
const MIN_RENEW_INTERVAL: Duration = Duration::from_secs(1);
/// OpenBao reports leases in whole seconds; a renewal within this much of the
/// longest lease seen still counts as a full one.
const EXTENSION_TOLERANCE: Duration = Duration::from_secs(1);

/// Reason for triggering a process shutdown from a renewal task or runtime probe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownSignal {
    /// The OpenBao auth token could not be renewed after retrying.
    TokenRenewalFailed(Option<Instant>),
    /// The OpenBao database lease could not be renewed after retrying.
    DbLeaseRenewalFailed(Option<Instant>),
    /// The OpenBao auth token reached its max TTL and is about to expire.
    TokenExhausted(Option<Instant>),
    /// The OpenBao Agent uses a new token; the one that owns the database lease
    /// is no longer renewed and expires at the given time.
    AgentTokenReplaced(Option<Instant>),
    /// The OpenBao database lease reached its max TTL and is about to expire.
    DbLeaseExhausted(Option<Instant>),
    /// A service-level database liveness probe failed and requested shutdown.
    DatabaseHealthcheckFailed,
}

impl ShutdownSignal {
    /// Latest time to leave the HTTP drain so credential-bound cleanup can finish.
    #[must_use]
    pub fn drain_deadline(self, now: Instant) -> Option<Instant> {
        let expiry = match self {
            Self::TokenRenewalFailed(expiry)
            | Self::DbLeaseRenewalFailed(expiry)
            | Self::TokenExhausted(expiry)
            | Self::AgentTokenReplaced(expiry)
            | Self::DbLeaseExhausted(expiry) => expiry,
            Self::DatabaseHealthcheckFailed => return None,
        };
        let cleanup = crate::shutdown::WORKER_STOP_TIMEOUT + crate::database::POOL_CLOSE_TIMEOUT;
        Some(
            expiry
                .and_then(|end| end.checked_sub(cleanup))
                .map_or(now, |end| end.max(now)),
        )
    }

    /// Human-readable reason for logs and shutdown errors.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ShutdownSignal::TokenRenewalFailed(..) => "openbao_token_renewal_failed",
            ShutdownSignal::DbLeaseRenewalFailed(..) => "openbao_db_lease_renewal_failed",
            ShutdownSignal::TokenExhausted(..) => "openbao_token_max_ttl_reached",
            ShutdownSignal::AgentTokenReplaced(..) => "openbao_agent_token_replaced",
            ShutdownSignal::DbLeaseExhausted(..) => "openbao_db_lease_max_ttl_reached",
            ShutdownSignal::DatabaseHealthcheckFailed => "database_healthcheck_failed",
        }
    }

    /// Whether this stop belongs to normal operation and is no failure to alert on.
    ///
    /// Only the restart after the Agent logged in again counts. A token or lease that
    /// runs out can also mean that the Agent or OpenBao is down.
    #[must_use]
    pub const fn is_planned_restart(self) -> bool {
        matches!(self, Self::AgentTokenReplaced(..))
    }
}

impl std::fmt::Display for ShutdownSignal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Shutdown requested: {}", self.as_str())
    }
}

/// A run ended by a signal returns it as its error, so the exit code can tell why.
impl std::error::Error for ShutdownSignal {}

/// Spawn background tasks to keep OpenBao and database leases renewed.
///
/// In Agent mode the Agent renews its own token, so the application only watches the
/// one that owns its database lease. Database renewal is always performed by the
/// application to ensure connection continuity. The services call [`super::rotate::keep`],
/// which also replaces credentials that cannot be renewed any more; this only asks for a restart.
///
/// # Errors
/// Returns an error in Agent mode if `globals` does not hold credentials fetched with
/// [`super::database::database_creds`], because the owner of the lease is then unknown.
#[instrument(skip(globals, tx))]
pub fn try_renew(globals: &GlobalArgs, tx: &mpsc::UnboundedSender<ShutdownSignal>) -> Result<()> {
    spawn_token(globals, tx, &Ending::default())?.detach_all();
    spawn_lease(globals, tx, &Ending::default()).detach_all();
    Ok(())
}

/// Keep the token that owns the database lease alive, or in Agent mode watch it; dropping
/// the set ends that. `ending` learns when the token can no longer be extended or the
/// Agent uses another one.
pub(super) fn spawn_token(
    globals: &GlobalArgs,
    tx: &mpsc::UnboundedSender<ShutdownSignal>,
    ending: &Ending,
) -> Result<JoinSet<()>> {
    let mut task = JoinSet::new();
    if globals.openbao_transport.is_agent_proxy() {
        let owner = globals
            .openbao_agent_token
            .clone()
            .ok_or_else(|| anyhow!("no OpenBao Agent token is known to own the database lease"))?;
        info!("OpenBao agent proxy mode enabled; watching the Agent's token");
        task.spawn(super::agent_token::watch(
            globals.openbao_transport.clone(),
            owner,
            tx.clone(),
            ending.clone(),
        ));
    } else {
        task.spawn(renew_until_shutdown(
            globals.openbao_transport.clone(),
            globals.openbao_token.current(),
            Lease::Token,
            Some(globals.openbao_token_lease_duration)
                .filter(|seconds| *seconds > 0)
                .zip(globals.openbao_token_requested_at)
                .map(|(seconds, requested)| (requested, Duration::from_secs(seconds))),
            tx.clone(),
            ending.clone(),
        ));
    }
    Ok(task)
}

/// Keep the database lease alive; dropping the set ends that. `ending` learns when the
/// lease can no longer be extended.
pub(super) fn spawn_lease(
    globals: &GlobalArgs,
    tx: &mpsc::UnboundedSender<ShutdownSignal>,
    ending: &Ending,
) -> JoinSet<()> {
    let mut task = JoinSet::new();
    task.spawn(renew_until_shutdown(
        globals.openbao_transport.clone(),
        globals.openbao_token.current(),
        Lease::Database {
            lease_id: globals.openbao_db_lease_id.clone(),
            increment: globals.openbao_db_lease_duration,
        },
        globals.openbao_db_requested_at.map(|requested| {
            (
                requested,
                Duration::from_secs(globals.openbao_db_lease_duration),
            )
        }),
        tx.clone(),
        ending.clone(),
    ));
    task
}

/// What a renewal task keeps alive.
enum Lease {
    Token,
    Database { lease_id: String, increment: u64 },
}

impl Lease {
    const fn name(&self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Database { .. } => "DB lease",
        }
    }

    /// The name in the metrics.
    const fn label(&self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Database { .. } => "database_login",
        }
    }

    const fn failed(&self, expiry: Option<Instant>) -> ShutdownSignal {
        match self {
            Self::Token => ShutdownSignal::TokenRenewalFailed(expiry),
            Self::Database { .. } => ShutdownSignal::DbLeaseRenewalFailed(expiry),
        }
    }

    const fn exhausted(&self, expiry: Option<Instant>) -> ShutdownSignal {
        match self {
            Self::Token => ShutdownSignal::TokenExhausted(expiry),
            Self::Database { .. } => ShutdownSignal::DbLeaseExhausted(expiry),
        }
    }

    async fn renew(&self, transport: &OpenBaoTransport, token: Option<&str>) -> Result<u64> {
        match self {
            Self::Token => transport.renew_token(token, None).await,
            Self::Database {
                lease_id,
                increment,
            } => transport.renew_db_lease(token, lease_id, *increment).await,
        }
    }
}

/// What to do after a successful renewal, measured from when it was requested.
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    /// A full lease was granted: renew again after this long.
    RenewAfter(Duration),
    /// The lease is at its max TTL: request shutdown after this long.
    ShutdownAfter(Duration),
}

/// Why credentials have to be replaced, as far as their renewal tasks know.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Reasons {
    /// Nothing can extend them any more.
    is_final: bool,
    /// Renewing has failed for a while. It may still recover.
    token_fails: bool,
    lease_fails: bool,
}

/// Tells [`super::rotate`] whether a set of credentials needs a replacement. Clones share it.
#[derive(Clone, Debug, Default)]
pub(super) struct Ending(Arc<watch::Sender<Reasons>>);

impl Ending {
    /// The credentials end, whatever happens.
    pub(super) fn set_final(&self) {
        self.0.send_modify(|reasons| reasons.is_final = true);
    }

    fn set_failing(&self, lease: &Lease, fails: bool) {
        self.0.send_modify(|reasons| match lease {
            Lease::Token => reasons.token_fails = fails,
            Lease::Database { .. } => reasons.lease_fails = fails,
        });
    }

    /// Wait until a replacement is needed, or with `false` until it no longer is.
    pub(super) async fn needed(&self, needed: bool) {
        let mut reasons = self.0.subscribe();
        // The sender lives in `self`, so this cannot end early.
        let _ = reasons
            .wait_for(|reasons| {
                (reasons.is_final || reasons.token_fails || reasons.lease_fails) == needed
            })
            .await;
    }
}

/// Decide the next step from the lease a renewal returned.
///
/// `full` is the longest lease this task has held. OpenBao grants the role's
/// TTL on every renewal until the max TTL is closer than that, and from then on
/// only what remains. So the first renewal shorter than `full` already fixes the
/// final expiry, and waiting for a later, even shorter one could only wake inside
/// the drain margin. Shutdown is requested one margin before that expiry, at once
/// if less than a margin is left.
///
/// A full lease is renewed after `jitter_percent` of the time it has outside the
/// margin, so the renewal always starts with part of that time left for retries.
fn plan(lease: Duration, full: Duration, jitter_percent: u64) -> Plan {
    let margin = drain_margin(full.max(lease));
    let usable = lease.saturating_sub(margin);
    if lease + EXTENSION_TOLERANCE < full {
        return Plan::ShutdownAfter(usable);
    }
    let wait = Duration::from_secs(usable.as_secs().saturating_mul(jitter_percent) / 100);
    Plan::RenewAfter(wait.max(MIN_RENEW_INTERVAL.min(usable / 2)))
}

/// Validity to keep in hand before expiry for a lease whose full duration is
/// `full`: the drain margin, or half of a lease too short to afford it. It is
/// derived from the full lease so it does not shrink as the lease runs down.
fn drain_margin(full: Duration) -> Duration {
    DRAIN_MARGIN.min(full / 2)
}

/// Retry until the drain margin begins. An unknown expiry allows only the minimum attempts.
fn may_retry(attempt: u32, time_left: Option<Duration>) -> bool {
    time_left.map_or(attempt < MIN_ATTEMPTS, |left| !left.is_zero())
}

/// How long to keep trying before a new login is worth its cost: a quarter of the time that
/// is left when that is less than [`PATIENCE`], so there is room for the new login.
fn patience(time_left: Option<Duration>) -> Duration {
    time_left.map_or(PATIENCE, |left| PATIENCE.min(left / 4))
}

/// Keep one lease renewed until it fails for good or reaches its max TTL, then
/// send the matching shutdown signal and stop.
///
/// `initial` is the lease the credential was issued with, when known. Every
/// deadline is measured from the moment a renewal was requested, so a slow
/// response never makes the lease look longer than it is.
async fn renew_until_shutdown(
    transport: OpenBaoTransport,
    token: SecretString,
    lease: Lease,
    initial: Option<(Instant, Duration)>,
    tx: mpsc::UnboundedSender<ShutdownSignal>,
    ending: Ending,
) {
    let mut rng = rand::make_rng::<StdRng>();
    // An empty token means Agent mode: the Agent injects its own.
    let token = Some(token.expose_secret()).filter(|token| !token.is_empty());
    let name = lease.name();
    // Longest lease held so far; the issued lease only sizes the margin until
    // the first renewal reports what a full one is.
    let mut full = Duration::ZERO;
    let issued = initial.map_or(Duration::ZERO, |(_, lease)| lease);
    // When the current lease runs out, once that is known.
    let mut expiry = initial.and_then(|(requested, lease)| requested.checked_add(lease));
    let note = |expiry: Option<Instant>| {
        if let Some(expiry) = expiry {
            CREDENTIALS.ends(lease.label(), expiry);
        }
    };
    note(expiry);
    // Fresh credentials need no renewal yet. An Agent may have answered from its cache with a
    // lease that is older than it says, so its first renewal finds out what is left.
    if let Some((requested, lease)) = initial.filter(|_| token.is_some())
        && let Plan::RenewAfter(wait) = plan(lease, lease, rng.random_range(RENEW_PERCENT))
    {
        sleep_until(requested + wait).await;
    }

    loop {
        let mut attempt = 1;
        let mut backoff = Duration::from_secs(1);
        // Set by the first failure: when to stop hoping that OpenBao recovers.
        let mut replace_at = None;
        let (requested, granted) = loop {
            let requested = Instant::now();
            // What the lease can still spend on renewal before its drain margin.
            let budget = expiry.map(|expiry| {
                expiry
                    .saturating_duration_since(requested)
                    .saturating_sub(drain_margin(full.max(issued)))
            });
            // Preserve the available margin even for short, known leases. The transport gives up
            // after 30 s, so one slow answer does not use up a longer budget.
            let result = match budget {
                Some(budget) if budget.is_zero() => Err(anyhow!("lease reached the drain margin")),
                Some(budget) => match timeout(budget, lease.renew(&transport, token)).await {
                    Ok(result) => result,
                    Err(_) => Err(anyhow!("no answer before the drain margin")),
                },
                None => lease.renew(&transport, token).await,
            };
            match result {
                Ok(0) => {
                    let _ = tx.send(lease.exhausted(Some(requested)));
                    return;
                }
                Ok(seconds) => break (requested, Duration::from_secs(seconds)),
                Err(e) => {
                    let time_left = budget.map(|budget| budget.saturating_sub(requested.elapsed()));
                    if !may_retry(attempt, time_left) {
                        error!(attempts = attempt, "Failed to renew {name}: {e}");
                        let _ = tx.send(lease.failed(expiry));
                        return;
                    }
                    // The last attempt is due when the margin begins, not one long pause before.
                    let pause = time_left.map_or(backoff, |left| backoff.min(left));
                    warn!(
                        attempt,
                        retry_in_seconds = pause.as_secs(),
                        "Failed to renew {name}: {e}"
                    );
                    let now = Instant::now();
                    let replace_at = *replace_at.get_or_insert_with(|| now + patience(time_left));
                    if replace_at <= now + pause {
                        sleep_until(replace_at).await;
                        ending.set_failing(&lease, true);
                    }
                    sleep_until(now + pause).await;
                    attempt += 1;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        };

        ending.set_failing(&lease, false);
        full = full.max(granted);
        expiry = requested.checked_add(granted);
        note(expiry);

        match plan(granted, full, rng.random_range(RENEW_PERCENT)) {
            Plan::RenewAfter(wait) => {
                info!(
                    lease_duration = granted.as_secs(),
                    next_renew_seconds = wait.as_secs(),
                    "OpenBao {name} renewed"
                );
                debug!("Will renew {name} in {} seconds", wait.as_secs());
                sleep_until(requested + wait).await;
            }
            Plan::ShutdownAfter(wait) => {
                info!(
                    remaining_seconds = granted.as_secs(),
                    restart_in_seconds = wait.as_secs(),
                    "OpenBao {name} reached its max TTL; new credentials are needed before it expires"
                );
                ending.set_final();
                sleep_until(requested + wait).await;
                let _ = tx.send(lease.exhausted(expiry));
                return;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        DRAIN_MARGIN, Ending, Lease, PATIENCE, Plan, ShutdownSignal, may_retry, patience, plan,
        try_renew,
    };
    use crate::globals::GlobalArgs;
    use anyhow::{Result, bail};
    use openbao_client::{OpenBaoTarget, OpenBaoTransport};
    use secrecy::SecretString;
    use serde_json::json;
    use std::net::TcpListener;
    use tokio::{
        sync::mpsc,
        time::{Duration, timeout},
    };
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const DB_LEASE_DURATION_SECONDS: u64 = 2;
    const DB_LEASE_ID: &str = "lease-1";

    fn can_bind_localhost() -> bool {
        TcpListener::bind("127.0.0.1:0").is_ok()
    }

    fn create_global_args(url: &str) -> GlobalArgs {
        let target = OpenBaoTarget::parse(url).unwrap();
        let transport = OpenBaoTransport::from_target("test", target).unwrap();
        GlobalArgs::new(url.to_string(), transport)
    }

    async fn wait_for_shutdown(
        rx: &mut mpsc::UnboundedReceiver<ShutdownSignal>,
    ) -> Result<ShutdownSignal> {
        match timeout(Duration::from_secs(15), rx.recv()).await {
            Ok(Some(signal)) => Ok(signal),
            Ok(None) => bail!("shutdown channel disconnected unexpectedly"),
            Err(_) => bail!("expected shutdown signal after 3 failed renew attempts"),
        }
    }

    #[tokio::test]
    async fn try_renew_token_failure_triggers_shutdown() -> Result<()> {
        if !can_bind_localhost() {
            eprintln!("Skipping test: cannot bind localhost");
            return Ok(());
        }
        let server = MockServer::start().await;
        let token = SecretString::from("openbao-token".to_string());

        Mock::given(method("POST"))
            .and(path("/v1/auth/token/renew-self"))
            .and(header("X-Vault-Token", "openbao-token"))
            .and(body_json(json!({ "increment": 0 })))
            .respond_with(ResponseTemplate::new(500).set_body_json(json!({
                "errors": ["boom"]
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/sys/leases/renew"))
            .and(header("X-Vault-Token", "openbao-token"))
            .and(body_json(json!({
                "increment": DB_LEASE_DURATION_SECONDS,
                "lease_id": DB_LEASE_ID
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "lease_duration": DB_LEASE_DURATION_SECONDS
            })))
            .mount(&server)
            .await;

        let mut globals = create_global_args(&server.uri());
        globals.set_token(token);
        globals.openbao_db_lease_id = DB_LEASE_ID.to_string();
        globals.openbao_db_lease_duration = DB_LEASE_DURATION_SECONDS;
        globals.openbao_db_requested_at = Some(tokio::time::Instant::now());

        let (tx, mut rx) = mpsc::unbounded_channel();
        try_renew(&globals, &tx)?;

        let signal = wait_for_shutdown(&mut rx).await?;
        if !matches!(signal, ShutdownSignal::TokenRenewalFailed(..)) {
            bail!("expected token renewal failure, got {signal:?}");
        }

        let Some(requests) = server.received_requests().await else {
            bail!("wiremock request recording is disabled");
        };

        let token_renew_requests = requests
            .iter()
            .filter(|request| request.url.path() == "/v1/auth/token/renew-self")
            .count();
        if token_renew_requests != 3 {
            bail!("expected 3 token renew attempts, got {token_renew_requests}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn try_renew_db_lease_failure_triggers_shutdown() -> Result<()> {
        if !can_bind_localhost() {
            eprintln!("Skipping test: cannot bind localhost");
            return Ok(());
        }
        let server = MockServer::start().await;
        let token = SecretString::from("openbao-token".to_string());

        Mock::given(method("POST"))
            .and(path("/v1/auth/token/renew-self"))
            .and(header("X-Vault-Token", "openbao-token"))
            .and(body_json(json!({ "increment": 0 })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "auth": { "lease_duration": DB_LEASE_DURATION_SECONDS }
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/sys/leases/renew"))
            .and(header("X-Vault-Token", "openbao-token"))
            .and(body_json(json!({
                "increment": DB_LEASE_DURATION_SECONDS,
                "lease_id": DB_LEASE_ID
            })))
            .respond_with(ResponseTemplate::new(500).set_body_json(json!({
                "errors": ["boom"]
            })))
            .mount(&server)
            .await;

        let mut globals = create_global_args(&server.uri());
        globals.set_token(token);
        globals.openbao_db_lease_id = DB_LEASE_ID.to_string();
        globals.openbao_db_lease_duration = DB_LEASE_DURATION_SECONDS;
        let issued_at = tokio::time::Instant::now();
        globals.openbao_db_requested_at = Some(issued_at);

        let (tx, mut rx) = mpsc::unbounded_channel();
        try_renew(&globals, &tx)?;

        let signal = wait_for_shutdown(&mut rx).await?;
        assert_eq!(
            signal,
            ShutdownSignal::DbLeaseRenewalFailed(Some(
                issued_at + Duration::from_secs(DB_LEASE_DURATION_SECONDS)
            ))
        );

        let Some(requests) = server.received_requests().await else {
            bail!("wiremock request recording is disabled");
        };

        let lease_renew_requests = requests
            .iter()
            .filter(|request| request.url.path() == "/v1/sys/leases/renew")
            .count();
        if lease_renew_requests != 1 {
            bail!(
                "expected one attempt within the short DB lease budget, got {lease_renew_requests}"
            );
        }
        Ok(())
    }

    const HOUR: Duration = Duration::from_hours(1);

    #[test]
    fn plan_renews_a_full_lease_at_the_jittered_fraction_of_its_usable_time() {
        // 59 of the 60 minutes are usable; 80% of that is 2832 s.
        assert_eq!(
            plan(HOUR, HOUR, 80),
            Plan::RenewAfter(Duration::from_secs(2832))
        );
        // The first renewal defines what a full lease is.
        assert_eq!(
            plan(HOUR, Duration::ZERO, 70),
            Plan::RenewAfter(Duration::from_secs(2478))
        );
        // Whole-second rounding is not a shortened lease.
        assert!(matches!(
            plan(Duration::from_secs(3599), HOUR, 80),
            Plan::RenewAfter(_)
        ));
    }

    #[test]
    fn plan_treats_the_first_shortened_lease_as_the_final_one() {
        // Review trace: an hour-long lease renewed 406 s before max TTL. Renewing
        // again at 89% would have woken 45 s before expiry, inside the margin.
        assert_eq!(
            plan(Duration::from_secs(406), HOUR, 89),
            Plan::ShutdownAfter(Duration::from_secs(346))
        );
        assert_eq!(
            plan(Duration::from_mins(15), HOUR, 80),
            Plan::ShutdownAfter(Duration::from_mins(14))
        );
    }

    #[test]
    fn plan_requests_shutdown_at_once_inside_the_drain_margin() {
        // The margin comes from the full lease; it does not halve with what is left.
        assert_eq!(
            plan(Duration::from_secs(45), HOUR, 80),
            Plan::ShutdownAfter(Duration::ZERO)
        );
        assert_eq!(
            plan(Duration::ZERO, HOUR, 80),
            Plan::ShutdownAfter(Duration::ZERO)
        );
    }

    #[test]
    fn plan_always_leaves_retry_time_before_the_drain_margin() {
        // Second review trace: leases of 2 to 23 minutes used to wake exactly at
        // the margin, so the first failed attempt already spent it.
        for (minutes, jitter) in [(2, 89), (5, 89), (12, 89), (15, 89), (60, 89)] {
            let lease = Duration::from_mins(minutes);
            let wait = match plan(lease, lease, jitter) {
                Plan::RenewAfter(wait) => wait,
                Plan::ShutdownAfter(_) => Duration::MAX,
            };
            // `None` when the renewal would wake inside the margin (or not at all).
            let budget = lease
                .checked_sub(wait)
                .and_then(|left| left.checked_sub(DRAIN_MARGIN));
            assert!(
                budget.is_some_and(|budget| budget >= Duration::from_secs(6)),
                "{minutes} min lease wakes with {budget:?} before the margin"
            );
        }
        // A lease too short for the margin keeps half of itself.
        let short = Duration::from_secs(20);
        assert_eq!(
            plan(short, short, 89),
            Plan::RenewAfter(Duration::from_secs(8))
        );
    }

    #[test]
    fn plan_wakes_before_the_drain_margin_even_for_a_one_second_lease() {
        // A fixed one-second floor would wake after the available renewal window.
        let second = Duration::from_secs(1);
        assert_eq!(
            plan(second, second, 70),
            Plan::RenewAfter(Duration::from_millis(250))
        );
    }

    #[tokio::test]
    async fn ending_forgets_a_failure_that_is_over_but_not_a_final_reason() {
        let waits = |ending: &Ending, needed| {
            let ending = ending.clone();
            async move { timeout(Duration::from_millis(50), ending.needed(needed)).await }
        };
        let database = Lease::Database {
            lease_id: DB_LEASE_ID.to_string(),
            increment: 1,
        };
        let ending = Ending::default();
        assert!(waits(&ending, true).await.is_err());
        ending.set_failing(&Lease::Token, true);
        ending.set_failing(&database, true);
        ending.set_failing(&Lease::Token, false);
        assert!(waits(&ending, true).await.is_ok(), "the lease still fails");
        ending.set_failing(&database, false);
        assert!(waits(&ending, false).await.is_ok());
        ending.set_final();
        ending.set_failing(&database, false);
        assert!(waits(&ending, true).await.is_ok());
    }

    #[test]
    fn patience_outlasts_a_short_outage_and_leaves_room_for_a_new_login() {
        assert_eq!(patience(Some(Duration::from_mins(59))), PATIENCE);
        assert_eq!(patience(None), PATIENCE);
        assert_eq!(
            patience(Some(Duration::from_secs(8))),
            Duration::from_secs(2)
        );
    }

    #[test]
    fn retries_last_until_the_margin_when_expiry_is_known() {
        assert!(may_retry(2, None));
        assert!(!may_retry(3, None));
        assert!(!may_retry(1, Some(Duration::ZERO)));
        assert!(may_retry(40, Some(Duration::from_millis(1))));
    }

    #[tokio::test]
    async fn try_renew_capped_token_requests_shutdown_before_expiry() -> Result<()> {
        if !can_bind_localhost() {
            eprintln!("Skipping test: cannot bind localhost");
            return Ok(());
        }
        let server = MockServer::start().await;

        // The first renewal grants a full lease; every later one returns only
        // the second that is left, as OpenBao does at max TTL.
        Mock::given(method("POST"))
            .and(path("/v1/auth/token/renew-self"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "auth": { "lease_duration": 3 }
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/token/renew-self"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "auth": { "lease_duration": 1 }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/sys/leases/renew"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "lease_duration": 3600
            })))
            .mount(&server)
            .await;

        let mut globals = create_global_args(&server.uri());
        globals.set_token(SecretString::from("openbao-token".to_string()));
        globals.openbao_db_lease_id = DB_LEASE_ID.to_string();
        globals.openbao_db_lease_duration = 3600;

        let (tx, mut rx) = mpsc::unbounded_channel();
        try_renew(&globals, &tx)?;

        let signal = wait_for_shutdown(&mut rx).await?;
        if !matches!(signal, ShutdownSignal::TokenExhausted(..)) {
            bail!("expected token exhaustion, got {signal:?}");
        }

        let Some(requests) = server.received_requests().await else {
            bail!("wiremock request recording is disabled");
        };
        let token_renew_requests = requests
            .iter()
            .filter(|request| request.url.path() == "/v1/auth/token/renew-self")
            .count();
        if token_renew_requests != 2 {
            bail!("a capped lease must not be polled; got {token_renew_requests} renewals");
        }
        Ok(())
    }
}
