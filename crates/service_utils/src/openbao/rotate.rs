//! Replaces OpenBao credentials while the service runs.
//!
//! OpenBao extends a token and a database lease only up to a maximum age, 24 hours with
//! the `OpenTofu` module of this repository. Renewing cannot go past it; only a new login can.
//! This module gets one in time, so that the service does not have to restart for it.
//!
//! Flow Overview:
//! 1. [`keep`] starts the renewal tasks of [`super::renew`] and waits until one reports
//!    that a credential can no longer be extended, that renewing it keeps failing, or that
//!    the Agent uses another token. `OpenBao` checks the pod's original token again when it
//!    renews a Kubernetes login, so that can fail before the maximum age is reached.
//! 2. It logs in again as the service did at startup ([`Login`]) and requests a new
//!    database login with the new token. In Agent mode the Agent has logged in already, and
//!    an `AppRole` token is kept, because its secret ID works only once.
//! 3. The new login has to connect to the database before anything is switched. Then the
//!    pool uses it for new connections and every holder of the token gets the new one.
//!    Running requests finish on the old login, which stays valid until OpenBao ends it.
//! 4. The renewal tasks of the old credentials end, and new ones start.
//!
//! A failure is retried with increasing pauses while the old credentials last. Credentials
//! that were issued already are used for the next attempt, so a database that is down does not
//! collect new logins, and the attempts end when renewing the old ones works again. After that
//! the renewal tasks request the restart they always did, so the service never runs on with
//! credentials that OpenBao is about to end. An `AppRole` token with a maximum age always
//! ends that way.

use super::renew::{Ending, ShutdownSignal, spawn_lease, spawn_token};
use crate::{database::Logins, globals::GlobalArgs};
use anyhow::{Context, Result, ensure};
use openbao_client::kubernetes::{KubernetesAuth, kubernetes_login};
use rand::RngExt;
use sqlx::PgPool;
use tokio::{
    sync::mpsc,
    time::{Duration, Instant, sleep, timeout},
};
use tracing::{info, warn};

/// Longest time for one attempt, which may wait for an unreachable OpenBao or database.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const MAX_PAUSE: Duration = Duration::from_mins(2);
/// How long new credentials that do not work yet are tried again before others are requested,
/// unless half of their validity is over sooner.
const CANDIDATE_LIFETIME: Duration = Duration::from_mins(10);

/// How the service can log in to OpenBao again.
#[derive(Clone, Debug)]
pub enum Login {
    /// The OpenBao Agent logs in and adds its token to every request.
    Agent,
    /// Kubernetes login with the token file of the pod, which is read again each time.
    Kubernetes {
        config: KubernetesAuth,
        user_agent: &'static str,
    },
    /// `AppRole` with a secret ID or wrapped token that works only once. The token of that
    /// login has to last, so its role needs a renewal period instead of a maximum age.
    AppRole,
}

/// What [`keep`] needs besides the credentials to replace them.
#[derive(Clone, Debug)]
pub struct Rotation {
    pub login: Login,
    /// Role of the database secrets engine, such as `genesis`.
    pub database_role: &'static str,
    pub pool: PgPool,
    /// The handle `pool` was connected with.
    pub logins: Logins,
}

/// Keep the credentials in `globals` valid for as long as the service runs, and send a
/// signal on `tx` when only a restart can still do that.
///
/// # Errors
/// Returns an error in Agent mode if the token that owns the database lease is unknown.
pub fn keep(
    globals: &GlobalArgs,
    tx: mpsc::UnboundedSender<ShutdownSignal>,
    rotation: Rotation,
) -> Result<()> {
    let keeps_token = matches!(rotation.login, Login::AppRole);
    let mut globals = globals.clone();
    // Fresh for every set of credentials: news about the old ones must not count any more.
    let (signals, mut received) = mpsc::unbounded_channel();
    let mut ending = Ending::default();
    let mut lease = spawn_lease(&globals, &signals, &ending);
    // Nothing can follow an AppRole token, so its end goes straight to the restart.
    let mut token = if keeps_token {
        spawn_token(&globals, &tx, &Ending::default())?
    } else {
        spawn_token(&globals, &signals, &ending)?
    };
    tokio::spawn(async move {
        loop {
            globals = tokio::select! {
                biased;
                signal = received.recv() => {
                    if let Some(signal) = signal {
                        let _ = tx.send(signal);
                    }
                    // Whatever is still valid is kept for the drain.
                    token.detach_all();
                    lease.detach_all();
                    return;
                }
                next = replacement(&globals, &rotation, &ending) => next,
            };
            let (signals, next) = mpsc::unbounded_channel();
            received = next;
            ending = Ending::default();
            // Assigning drops the old tasks, which ends them.
            lease = spawn_lease(&globals, &signals, &ending);
            if !keeps_token {
                token = match spawn_token(&globals, &signals, &ending) {
                    Ok(token) => token,
                    Err(error) => {
                        warn!("Could not watch the new OpenBao credentials: {error}");
                        let _ = tx.send(ShutdownSignal::DbLeaseRenewalFailed(None));
                        return;
                    }
                };
            }
        }
    });
    Ok(())
}

/// Wait until the credentials need a replacement, and return it once it is in use. The caller
/// drops this when time runs out.
async fn replacement(globals: &GlobalArgs, rotation: &Rotation, ending: &Ending) -> GlobalArgs {
    loop {
        ending.needed(true).await;
        tokio::select! {
            biased;
            next = replace_until_done(globals, rotation) => return next,
            () = ending.needed(false) => {
                info!("Renewing the OpenBao credentials works again; no new ones are needed");
            }
        }
    }
}

async fn replace_until_done(globals: &GlobalArgs, rotation: &Rotation) -> GlobalArgs {
    let mut pause = FIRST_PAUSE;
    let mut candidate = Candidate::new(globals);
    loop {
        if candidate.is_stale() {
            candidate = Candidate::new(globals);
        }
        // Replicas share the cause of the failure, but should not try again together.
        let wait = pause.mul_f64(rand::rng().random_range(0.5..=1.0));
        match timeout(ATTEMPT_TIMEOUT, replace(globals, rotation, &mut candidate)).await {
            Ok(Ok(())) => {
                info!("OpenBao credentials replaced while running");
                return candidate.globals;
            }
            Ok(Err(error)) => warn!(
                retry_in_seconds = wait.as_secs(),
                "Could not replace the OpenBao credentials: {error:#}"
            ),
            Err(_) => warn!(
                retry_in_seconds = wait.as_secs(),
                "Could not replace the OpenBao credentials: no answer in time"
            ),
        }
        sleep(wait).await;
        pause = (pause * 2).min(MAX_PAUSE);
    }
}

/// New credentials that are not in use yet, and how far they got.
struct Candidate {
    globals: GlobalArgs,
    started: Instant,
    has_token: bool,
    has_database_login: bool,
}

impl Candidate {
    fn new(current: &GlobalArgs) -> Self {
        Self {
            globals: current.clone(),
            started: Instant::now(),
            has_token: false,
            has_database_login: false,
        }
    }

    /// Whether to start over: a login that is used only now has to last a while.
    fn is_stale(&self) -> bool {
        let age = self.started.elapsed();
        let used_up = |has: bool, seconds: u64| has && age > Duration::from_secs(seconds) / 2;
        age > CANDIDATE_LIFETIME
            || used_up(self.has_token, self.globals.openbao_token_lease_duration)
            || used_up(
                self.has_database_login,
                self.globals.openbao_db_lease_duration,
            )
    }
}

/// Complete `next`, and only then switch to it.
async fn replace(globals: &GlobalArgs, rotation: &Rotation, next: &mut Candidate) -> Result<()> {
    if let Login::Kubernetes { config, user_agent } = &rotation.login
        && !next.has_token
    {
        let requested = Instant::now();
        let (token, lease) = kubernetes_login(user_agent, &globals.openbao_url, config)
            .await
            .context("OpenBao login failed")?;
        // A handle of its own until everything worked; the shared one follows below.
        next.globals.set_token(token);
        next.globals.set_token_lease(lease, requested);
        next.has_token = true;
    }
    if !next.has_database_login {
        super::database::database_creds(&mut next.globals, rotation.database_role)
            .await
            .context("no new database login")?;
        // An Agent that caches leases may answer with the login that is about to end.
        ensure!(
            next.globals.openbao_db_username != globals.openbao_db_username,
            "OpenBao returned the current database login again"
        );
        next.has_database_login = true;
    }
    rotation
        .logins
        .replace(
            &rotation.pool,
            &next.globals.openbao_db_username,
            &next.globals.openbao_db_password,
        )
        .await?;
    globals
        .openbao_token
        .replace(next.globals.openbao_token.current());
    next.globals.openbao_token = globals.openbao_token.clone();
    Ok(())
}
