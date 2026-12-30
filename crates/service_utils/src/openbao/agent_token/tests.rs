use super::{
    AgentToken, LOOKUP_TIMEOUT, MAX_POLL, MIN_POLL, RETRY_POLL, SPREAD_PERCENT, lookup, spread,
    watch,
};
use crate::{
    globals::GlobalArgs,
    openbao::{
        database::database_creds,
        renew::{Ending, ShutdownSignal, try_renew},
    },
};
use anyhow::{Context, Result};
use axum::{
    Json, Router,
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
};
use openbao_client::{OpenBaoTarget, OpenBaoTransport};
use serde_json::json;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::{
    net::UnixListener,
    sync::mpsc,
    time::{Duration, Instant, sleep, timeout},
};

/// An Agent whose token and availability a test controls.
struct Fake {
    /// Serial number of the current login; it determines the issue time.
    login: u32,
    /// Change to the next token once this many more credentials were issued.
    relogin_after_creds: Option<u32>,
    relogin_on_every_creds: bool,
    /// Seconds the token has left once the next credentials were issued.
    dying_after_creds: Option<u64>,
    expires: Instant,
    full: u64,
    lookup_status: StatusCode,
    lookup_delay: Duration,
    issued: Vec<u32>,
}

impl Fake {
    fn log_in(&mut self, ttl: u64) {
        self.login += 1;
        self.full = ttl;
        self.expires = Instant::now() + Duration::from_secs(ttl);
    }
}

struct Agent {
    state: Arc<Mutex<Fake>>,
    socket: PathBuf,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

async fn answer(state: Arc<Mutex<Fake>>, uri: Uri) -> Response {
    match uri.path() {
        "/v1/auth/token/lookup-self" => {
            let delay = state.lock().unwrap().lookup_delay;
            sleep(delay).await;
            let fake = state.lock().unwrap();
            if fake.lookup_status != StatusCode::OK {
                return (
                    fake.lookup_status,
                    Json(json!({"errors": ["remote detail"]})),
                )
                    .into_response();
            }
            // As the Agent does, without the token or its accessor. The creation time is
            // the same for all logins: only the issue time tells quick ones apart.
            Json(json!({"data": {
                "ttl": fake.expires.saturating_duration_since(Instant::now()).as_secs(),
                "creation_ttl": fake.full,
                "creation_time": 1_800_000_000,
                "issue_time": format!("2027-01-15T08:00:00.{:09}Z", fake.login),
                "explicit_max_ttl": 0
            }}))
            .into_response()
        }
        "/v1/sys/leases/renew" => Json(json!({"lease_duration": 3600})).into_response(),
        "/v1/database/creds/service" => {
            let mut fake = state.lock().unwrap();
            let owner = fake.login;
            fake.issued.push(owner);
            let due = fake.relogin_after_creds == Some(1);
            fake.relogin_after_creds = fake.relogin_after_creds.map(|left| left.saturating_sub(1));
            if due || fake.relogin_on_every_creds {
                fake.log_in(3600);
            }
            if let Some(left) = fake.dying_after_creds.take() {
                fake.expires = Instant::now() + Duration::from_secs(left);
            }
            Json(json!({
                "lease_id": format!("database/creds/service/{owner}"),
                "lease_duration": 3600,
                "data": {"username": format!("user-{owner}"), "password": "password"}
            }))
            .into_response()
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

impl Agent {
    fn start(ttl: u64, remaining: u64) -> Result<(Self, GlobalArgs)> {
        let socket = std::env::temp_dir().join(format!("agent-{}.sock", uuid::Uuid::new_v4()));
        let state = Arc::new(Mutex::new(Fake {
            login: 1,
            relogin_after_creds: None,
            relogin_on_every_creds: false,
            dying_after_creds: None,
            expires: Instant::now() + Duration::from_secs(remaining),
            full: ttl,
            lookup_status: StatusCode::OK,
            lookup_delay: Duration::ZERO,
            issued: Vec::new(),
        }));
        let listener = UnixListener::bind(&socket)?;
        let app = Router::new().fallback({
            let state = Arc::clone(&state);
            move |uri: Uri| answer(Arc::clone(&state), uri)
        });
        tokio::spawn(async move { axum::serve(listener, app).await });
        let url = format!("unix://{}", socket.display());
        let transport = OpenBaoTransport::from_target("test", OpenBaoTarget::parse(&url)?)?;
        Ok((Self { state, socket }, GlobalArgs::new(url, transport)))
    }

    fn state(&self) -> MutexGuard<'_, Fake> {
        self.state.lock().unwrap()
    }
}

async fn signal(rx: &mut mpsc::UnboundedReceiver<ShutdownSignal>) -> Result<ShutdownSignal> {
    timeout(Duration::from_secs(15), rx.recv())
        .await
        .context("no shutdown signal")?
        .context("renewal tasks ended without a signal")
}

fn token(remaining: u64, full: u64) -> AgentToken {
    AgentToken {
        creation_time: 1,
        issue_time: Some("a".to_string()),
        expiry: Some(Instant::now() + Duration::from_secs(remaining)),
        full: Duration::from_secs(full),
    }
}

#[tokio::test]
async fn database_creds_records_the_agent_token_that_owns_the_lease() -> Result<()> {
    let (agent, mut globals) = Agent::start(3600, 3600)?;
    database_creds(&mut globals, "service").await?;
    assert_eq!(agent.state().issued, [1]);
    let owner = globals.openbao_agent_token.context("no owner recorded")?;
    assert!(owner.issue_time.is_some_and(|time| time.ends_with("001Z")));
    Ok(())
}

#[tokio::test]
async fn database_creds_fetches_again_when_the_agent_token_changes() -> Result<()> {
    let (agent, mut globals) = Agent::start(3600, 3600)?;
    agent.state().relogin_after_creds = Some(1);
    database_creds(&mut globals, "service").await?;
    assert_eq!(agent.state().issued, [1, 2]);
    assert_eq!(globals.openbao_db_username, "user-2");
    Ok(())
}

#[tokio::test]
async fn database_creds_gives_up_when_the_agent_token_keeps_changing() -> Result<()> {
    let (agent, mut globals) = Agent::start(3600, 3600)?;
    agent.state().relogin_on_every_creds = true;
    assert!(database_creds(&mut globals, "service").await.is_err());
    assert_eq!(agent.state().issued, [1, 2, 3]);
    assert_eq!(globals.openbao_db_username, "");
    Ok(())
}

#[tokio::test]
async fn database_creds_refused_lookup_fails_before_creating_a_lease() -> Result<()> {
    let (agent, mut globals) = Agent::start(3600, 3600)?;
    agent.state().lookup_status = StatusCode::FORBIDDEN;
    let error = database_creds(&mut globals, "service").await.unwrap_err();
    let shown = format!("{error:#}");
    assert!(shown.contains("auth/token/lookup-self"), "{shown}");
    assert!(!shown.contains("remote detail"), "{shown}");
    assert_eq!(agent.state().issued, [0; 0]);
    Ok(())
}

/// A process restarted inside the margin must not take a lease it has to give up at once.
#[tokio::test]
async fn database_creds_waits_for_the_successor_of_a_dying_token() -> Result<()> {
    let (agent, mut globals) = Agent::start(30, 4)?;
    let state = Arc::clone(&agent.state);
    tokio::spawn(async move {
        sleep(Duration::from_secs(2)).await;
        state.lock().unwrap().log_in(30);
    });
    database_creds(&mut globals, "service").await?;
    assert_eq!(agent.state().issued, [2]);
    Ok(())
}

/// The token can also reach the margin while the credentials are requested.
#[tokio::test]
async fn database_creds_replaces_a_lease_whose_token_reached_the_margin() -> Result<()> {
    let (agent, mut globals) = Agent::start(30, 30)?;
    agent.state().dying_after_creds = Some(4);
    let state = Arc::clone(&agent.state);
    tokio::spawn(async move {
        sleep(Duration::from_secs(2)).await;
        state.lock().unwrap().log_in(30);
    });
    database_creds(&mut globals, "service").await?;
    assert_eq!(agent.state().issued, [1, 2]);
    assert_eq!(globals.openbao_db_username, "user-2");
    Ok(())
}

#[tokio::test]
async fn try_renew_requires_a_known_lease_owner_in_agent_mode() -> Result<()> {
    let (_agent, globals) = Agent::start(3600, 3600)?;
    let (tx, _rx) = mpsc::unbounded_channel();
    assert!(try_renew(&globals, &tx).is_err());
    Ok(())
}

#[tokio::test]
async fn watch_requests_restart_while_the_replaced_token_is_valid() -> Result<()> {
    let (agent, mut globals) = Agent::start(10, 10)?;
    database_creds(&mut globals, "service").await?;
    let (tx, mut rx) = mpsc::unbounded_channel();
    try_renew(&globals, &tx)?;
    let old_expiry = agent.state().expires;
    agent.state().log_in(3600);

    let ShutdownSignal::AgentTokenReplaced(Some(expiry)) = signal(&mut rx).await? else {
        anyhow::bail!("expected a replaced Agent token");
    };
    // The reported expiry is the old token's, and the drain still fits before it.
    assert!(expiry <= old_expiry);
    assert!(Instant::now() + Duration::from_secs(1) < old_expiry);
    Ok(())
}

/// A failing or hanging Agent is no evidence of a new token: the service keeps running
/// until the last known expiry comes near.
#[tokio::test]
async fn watch_acts_on_the_known_expiry_while_the_agent_is_unavailable() -> Result<()> {
    for (status, delay) in [
        (StatusCode::BAD_GATEWAY, Duration::ZERO),
        (StatusCode::FORBIDDEN, Duration::ZERO),
        (StatusCode::OK, Duration::from_mins(1)),
    ] {
        let (agent, mut globals) = Agent::start(5, 5)?;
        database_creds(&mut globals, "service").await?;
        {
            let mut fake = agent.state();
            fake.log_in(3600);
            (fake.lookup_status, fake.lookup_delay) = (status, delay);
        }
        let started = Instant::now();
        let (tx, mut rx) = mpsc::unbounded_channel();
        try_renew(&globals, &tx)?;
        assert!(matches!(
            signal(&mut rx).await?,
            ShutdownSignal::TokenExhausted(Some(_))
        ));
        // Lookups report whole seconds, so a 5 s token counts as 4 to 5 s, less 1 s margin.
        let elapsed = started.elapsed();
        assert!(
            elapsed > Duration::from_millis(2500),
            "{status}: {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(5), "{status}: {elapsed:?}");
    }
    Ok(())
}

/// An Agent that comes back with the same, renewed token needs no restart.
#[tokio::test]
async fn watch_follows_renewals_through_a_short_outage() -> Result<()> {
    let (agent, mut globals) = Agent::start(5, 5)?;
    database_creds(&mut globals, "service").await?;
    let (tx, mut rx) = mpsc::unbounded_channel();
    try_renew(&globals, &tx)?;
    agent.state().lookup_status = StatusCode::BAD_GATEWAY;
    sleep(Duration::from_millis(1500)).await;
    {
        let mut fake = agent.state();
        fake.lookup_status = StatusCode::OK;
        fake.expires = Instant::now() + Duration::from_mins(1);
    }
    assert!(timeout(Duration::from_secs(6), rx.recv()).await.is_err());
    Ok(())
}

/// The Agent renewed the token after the previous lookup and right before the margin.
#[tokio::test]
async fn watch_looks_once_more_before_it_gives_a_token_up() -> Result<()> {
    let (_agent, globals) = Agent::start(60, 60)?;
    let mut seen = lookup(&globals.openbao_transport).await?;
    seen.expiry = Some(Instant::now() + seen.margin() + Duration::from_millis(200));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let watching = tokio::spawn(watch(
        globals.openbao_transport.clone(),
        seen,
        tx,
        Ending::default(),
    ));
    assert!(timeout(Duration::from_secs(2), rx.recv()).await.is_err());
    watching.abort();
    Ok(())
}

/// The last look must not outlive a token whose whole margin is shorter than its timeout.
#[tokio::test]
async fn watch_gives_a_short_token_up_before_it_expires() -> Result<()> {
    let (agent, globals) = Agent::start(2, 2)?;
    let mut seen = lookup(&globals.openbao_transport).await?;
    agent.state.lock().unwrap().lookup_delay = Duration::from_secs(5);
    let expiry = Instant::now() + seen.margin();
    seen.expiry = Some(expiry);
    let (tx, mut rx) = mpsc::unbounded_channel();
    tokio::spawn(watch(
        globals.openbao_transport.clone(),
        seen,
        tx,
        Ending::default(),
    ));
    let signal = timeout(Duration::from_secs(2), rx.recv()).await?;
    assert!(matches!(signal, Some(ShutdownSignal::TokenExhausted(_))));
    assert!(
        Instant::now() < expiry,
        "gave the token up after it expired"
    );
    Ok(())
}

#[tokio::test]
async fn token_that_never_expires_is_not_watched() -> Result<()> {
    let body = json!({"data": {"ttl": 0, "creation_ttl": 0, "creation_time": 1}});
    let token = AgentToken::parse(&body, Instant::now())?;
    assert_eq!(token.restart_by(), None);
    let expired = json!({"data": {
        "ttl": 0, "creation_ttl": 60, "creation_time": 1, "issue_time": "a"
    }});
    assert!(
        AgentToken::parse(&expired, Instant::now())?
            .restart_by()
            .is_some()
    );
    assert!(AgentToken::parse(&json!({"data": {"ttl": 5}}), Instant::now()).is_err());
    Ok(())
}

/// Neither may silently weaken the identity check or turn off the watch.
#[tokio::test]
async fn expiring_token_needs_an_issue_time_and_a_representable_ttl() {
    let parse = |ttl: u64, issue_time: serde_json::Value| {
        let body = json!({"data": {
            "ttl": ttl, "creation_ttl": 60, "creation_time": 1, "issue_time": issue_time
        }});
        AgentToken::parse(&body, Instant::now())
    };
    assert!(parse(60, json!("2027-01-15T08:00:00.1Z")).is_ok());
    for malformed in [json!(null), json!(7), json!("")] {
        assert!(parse(60, malformed.clone()).is_err(), "{malformed}");
    }
    assert!(parse(u64::MAX, json!("2027-01-15T08:00:00.1Z")).is_err());
}

#[test]
fn token_identity_ignores_renewals() {
    let first = token(10, 60);
    assert!(first.is_same(&token(60, 60)));
    let other = |creation_time, issue_time: Option<&str>| AgentToken {
        creation_time,
        issue_time: issue_time.map(str::to_string),
        ..first.clone()
    };
    assert!(!first.is_same(&other(1, None)));
    assert!(!first.is_same(&other(1, Some("b"))));
    assert!(!first.is_same(&other(2, None)));
}

#[test]
fn margin_and_interval_follow_the_token_ttl() {
    let production = token(7200, 7200);
    assert_eq!(production.margin(), Duration::from_mins(1));
    assert_eq!(production.poll(), Duration::from_mins(5));
    // The Agent renews a token with at least (1 - 0.2) / 3 of its TTL left. A lookup must
    // still see that renewal before the margin begins, or a healthy token looks dying.
    for full in [30, 60, 120, 300, 600, 900, 3600, 7200] {
        let token = token(full, full);
        assert!(
            token.margin() + token.poll() < token.full * 4 / 15,
            "{full}"
        );
    }
    // It logs in again with about a tenth left. From one hour on, that covers a lookup just
    // before, one that fails, the next one, and a minute to get a new database login.
    for full in [3600, 7200] {
        let token = token(full, full);
        let seen = token.poll() + LOOKUP_TIMEOUT + RETRY_POLL + LOOKUP_TIMEOUT;
        assert!(
            token.margin() + seen + Duration::from_mins(1) < token.full / 10,
            "{full}"
        );
    }
}

#[test]
fn spread_restarts_across_the_usable_time_only() {
    let usable = Duration::from_secs(100);
    assert_eq!(spread(usable, 0), Duration::ZERO);
    assert_eq!(spread(usable, 40), Duration::from_secs(40));
    assert_eq!(spread(usable, SPREAD_PERCENT), Duration::from_secs(80));
    assert_eq!(spread(usable, 100), Duration::from_secs(80));
    assert_eq!(spread(Duration::ZERO, 80), Duration::ZERO);
}

/// The Agent replaces a token with 5 to 10% of its time left. Whoever looked just before must
/// look again before the alert at 150 seconds.
#[tokio::test(start_paused = true)]
async fn poll_sees_a_late_replacement_before_the_alert() {
    let token = |left: u64| AgentToken {
        creation_time: 0,
        issue_time: None,
        expiry: Some(Instant::now() + Duration::from_secs(left)),
        full: Duration::from_hours(2),
    };
    assert_eq!(token(7200).poll(), MAX_POLL);
    for left in 361..=720 {
        assert!(
            token(left).poll() <= Duration::from_secs(left - 180),
            "{left}"
        );
    }
    assert_eq!(token(0).poll(), MIN_POLL);
}
