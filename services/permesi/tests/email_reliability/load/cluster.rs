//! Two real candidate replicas on one shared PostgreSQL, each with its own loopback relay.
//!
//! The topology is the existing served fixture, used unchanged: this module only
//! starts it twice and pairs every replica with a relay address. An address with a
//! sink bound is an available relay; the same address left unbound is an outage
//! that the candidate observes as refused connections, and restoring it binds the
//! very address the replica was configured with.

use super::relay::{Closed, Sink};
use crate::fixture::{Fixture, ServeOptions, Served, loopback_address};
use anyhow::{Context, Result, anyhow};
use std::{net::SocketAddr, sync::Arc};
use test_support::postgres::PostgresConfig;
use tokio::{
    sync::Barrier,
    time::{Duration, timeout},
};

pub(super) const REPLICAS: usize = 2;
/// Explicit candidate pool size, so the connection bound under test is configured, not assumed.
pub(super) const POOL_MAX: u32 = 10;
/// One loopback client without a trusted-proxy header shares the candidate's "unknown" IP bucket,
/// whose default of 100 attempts per 10 minutes throttled a first run at about 50 signups
/// (start and finish are both counted). The limiter is not under test, so this fixture sets
/// both per-IP and per-account attempts high enough for the whole workload; every other
/// authentication setting stays at the candidate's default.
pub(super) const RATE_LIMIT_ATTEMPTS: i64 = 10_000;
const FIXTURE_BUDGET: Duration = Duration::from_mins(3);

pub(super) struct Cluster {
    pub(super) fixture: Fixture,
    pub(super) apps: Arc<Vec<Served>>,
    addresses: [SocketAddr; REPLICAS],
    sinks: Vec<Sink>,
}

impl Cluster {
    /// Starts owned dependencies and both replicas with every relay down, closing the
    /// dependencies if either replica fails. Replicas start healthy: SMTP never gates readiness.
    pub(super) async fn start() -> Result<Self> {
        let fixture = timeout(
            FIXTURE_BUDGET,
            Fixture::with_database(PostgresConfig::new().with_statement_stats()),
        )
        .await
        .context("Owned fixture startup exceeded its budget")??;
        match assemble(&fixture).await {
            Ok((apps, addresses)) => Ok(Self {
                fixture,
                apps: Arc::new(apps),
                addresses,
                sinks: Vec::new(),
            }),
            Err(error) => Box::pin(fixture.close()).await.and(Err(error)),
        }
    }

    /// Binds every configured relay address; replicas see the same endpoint come back.
    pub(super) async fn restore(&mut self, first_connections: Option<Arc<Barrier>>) -> Result<()> {
        for address in self.addresses {
            self.sinks
                .push(Sink::bind(address, first_connections.clone()).await?);
        }
        Ok(())
    }

    /// Closes every relay and returns what each accepted while it was up.
    pub(super) async fn close_relays(&mut self) -> Vec<Closed> {
        let mut closed = Vec::new();
        for sink in self.sinks.drain(..) {
            closed.push(sink.close().await);
        }
        closed
    }

    /// Reaps every replica, then the dependencies; the first failure is returned.
    pub(super) async fn stop(self) -> Result<()> {
        let stopped = match Arc::try_unwrap(self.apps) {
            Ok(apps) => {
                let mut stopped = Ok(());
                for app in apps {
                    stopped = stopped.and(app.stop().await);
                }
                stopped
            }
            Err(_) => Err(anyhow!("An observer still held the replicas at shutdown")),
        };
        drop(self.sinks);
        Box::pin(self.fixture.close()).await.and(stopped)
    }
}

async fn assemble(fixture: &Fixture) -> Result<(Vec<Served>, [SocketAddr; REPLICAS])> {
    let addresses = [loopback_address()?, loopback_address()?];
    let options = ServeOptions {
        max_connections: Some(POOL_MAX),
        rate_limit_attempts: Some(RATE_LIMIT_ATTEMPTS),
        capture_pool_wait: true,
        ..ServeOptions::default()
    };
    let mut apps = Vec::new();
    for address in addresses {
        apps.push(fixture.serve_with(address, options).await?);
    }
    Ok((apps, addresses))
}
