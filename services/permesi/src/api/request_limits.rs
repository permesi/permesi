//! Per-replica request budgets and their operator-managed overrides.
//!
//! ## Flow Overview
//! Start with the deployment's configuration, then read the latest committed event
//! before serving. Each replica polls for newer revisions. An elevated operator
//! can append a revision in a transaction that verifies the session after taking
//! the settings lock. Publication happens after commit, in increasing revision order.
//!
//! Only the public and protocol token buckets change. Their concurrency permits
//! stay in place. A small fixed sign-in budget is available when a reduced public
//! budget refuses an authentication request. The audit actor stays in PostgreSQL.

use anyhow::{Context, Result};
use jiff_sqlx::Timestamp;
use serde::{Deserialize, Serialize};
use service_utils::{
    counters::TASKS,
    work_limit::{Budget, Limits},
};
use sqlx::{PgConnection, PgPool};
use std::{
    num::NonZeroU32,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use tracing::warn;
use utoipa::ToSchema;
use uuid::Uuid;

/// Fixed override bounds, also enforced by the database.
const MIN: i32 = 64;
const MAX: i32 = 1024;
const REFRESH: Duration = Duration::from_secs(3);
const SIGN_IN_RESERVE: u32 = 8;
const TASK: &str = "request_limits";
type StoredEvent = (i64, Option<i32>, Option<i32>, Timestamp);

/// Both requested rates in requests per second. Each field must be supplied.
/// Null restores that replica's deployment setting, which may be outside the override range.
#[derive(Debug, Clone, Copy, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequestLimitsChange {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required = true)]
    public: Option<i32>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    #[schema(required = true)]
    protocol: Option<i32>,
}

impl RequestLimitsChange {
    /// Validate both override rates before touching a transaction or work budget.
    pub(crate) fn in_range(self) -> bool {
        [self.public, self.protocol]
            .into_iter()
            .flatten()
            .all(|rate| (MIN..=MAX).contains(&rate))
    }
}

/// A surface's configured, requested and applied rate, with its allowed override range.
#[derive(Debug, Serialize, ToSchema)]
struct RequestRate {
    default: u32,
    #[schema(required = true)]
    requested: Option<u32>,
    effective: u32,
    min: i32,
    max: i32,
}

impl RequestRate {
    /// Resolve the deployment setting and the last accepted value on this replica.
    fn new(default: u32, requested: Option<NonZeroU32>) -> Self {
        let requested = requested.map(NonZeroU32::get);
        Self {
            default,
            requested,
            effective: requested.unwrap_or(default),
            min: MIN,
            max: MAX,
        }
    }
}

/// Effective limits and time of the most recent applied operator change.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct RequestLimitsStatus {
    public: RequestRate,
    protocol: RequestRate,
    #[schema(required = true)]
    changed_at: Option<String>,
}

/// One validated revision and its rates, with zero representing the server settings.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct LimitsEvent {
    id: i64,
    public: Option<NonZeroU32>,
    protocol: Option<NonZeroU32>,
    changed_at: Option<Timestamp>,
}

impl LimitsEvent {
    /// Recheck both stored values before allowing this revision onto a replica.
    fn from_row((id, public, protocol, changed_at): StoredEvent) -> Option<Self> {
        let change = RequestLimitsChange { public, protocol };
        change.in_range().then(|| Self {
            id,
            public: public
                .and_then(|rate| u32::try_from(rate).ok())
                .and_then(NonZeroU32::new),
            protocol: protocol
                .and_then(|rate| u32::try_from(rate).ok())
                .and_then(NonZeroU32::new),
            changed_at: Some(changed_at),
        })
    }

    /// Serialize writers across replicas. The handler must recheck elevation after this wait.
    pub(crate) async fn lock(tx: &mut PgConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('permesi:request-limits:v1',0))",
        )
        .execute(tx)
        .await?;
        Ok(())
    }

    /// Append the change under the writer lock and the caller's verified elevation.
    /// This method grants nothing on its own, and the event is effective only after commit.
    pub(crate) async fn store(
        tx: &mut PgConnection,
        actor: Uuid,
        change: RequestLimitsChange,
    ) -> Result<Self> {
        let row = sqlx::query_as(
            "INSERT INTO request_limit_events (actor_id, public_rate, protocol_rate)
             VALUES ($1, $2, $3) RETURNING id, public_rate, protocol_rate, created_at",
        )
        .bind(actor)
        .bind(change.public)
        .bind(change.protocol)
        .fetch_one(tx)
        .await?;
        Self::from_row(row).context("invalid stored request limit event")
    }
}

/// The live budgets and latest committed revision observed by this replica.
#[derive(Debug)]
pub(crate) struct RequestLimits {
    pub(super) public: Budget,
    pub(super) protocol: Budget,
    pub(super) sign_in: Budget,
    defaults: (Limits, Limits),
    applied: Mutex<LimitsEvent>,
}

impl RequestLimits {
    /// Initialize the tunable budgets and a small fallback for completing sign-in. The fallback
    /// uses at most one simultaneous request and respects smaller deployment rate and burst settings.
    pub(super) fn new(public: Limits, protocol: Limits) -> Result<Arc<Self>> {
        let sign_in = Limits::new(
            public.rate().min(SIGN_IN_RESERVE),
            public.burst().min(SIGN_IN_RESERVE),
            1,
        )?;
        Ok(Arc::new(Self {
            public: Budget::new(public),
            protocol: Budget::new(protocol),
            sign_in: Budget::new(sign_in),
            defaults: (public, protocol),
            applied: Mutex::default(),
        }))
    }

    /// Publish a committed, valid revision. A delayed poll or response cannot undo a newer event.
    pub(crate) fn publish(&self, event: LimitsEvent) {
        let mut applied = self.applied.lock().unwrap_or_else(PoisonError::into_inner);
        if event.id > applied.id {
            self.public.set_rate(event.public);
            self.protocol.set_rate(event.protocol);
            *applied = event;
        }
    }

    /// Read both active rates together. This response carries no operator identifier or email.
    pub(crate) fn status(&self) -> RequestLimitsStatus {
        let applied = *self.applied.lock().unwrap_or_else(PoisonError::into_inner);
        RequestLimitsStatus {
            public: RequestRate::new(self.defaults.0.rate(), applied.public),
            protocol: RequestRate::new(self.defaults.1.rate(), applied.protocol),
            changed_at: applied.changed_at.map(super::timestamp::rfc3339),
        }
    }

    /// Read the newest stored revision. Outages and invalid values leave the known limit in effect.
    pub(super) async fn refresh(&self, pool: &PgPool) -> Result<()> {
        let row = sqlx::query_as(
            "SELECT id, public_rate, protocol_rate, created_at FROM request_limit_events
             ORDER BY id DESC LIMIT 1",
        )
        .fetch_optional(pool)
        .await?;
        if let Some(row) = row {
            if let Some(event) = LimitsEvent::from_row(row) {
                self.publish(event);
            } else {
                warn!("Stored request limits are out of range; the known limits stay");
            }
        }
        Ok(())
    }

    /// Apply a stored event before listening. Other replicas follow every few seconds
    /// and retain their last valid policy if a refresh fails.
    pub(super) async fn start(
        self: Arc<Self>,
        pool: &PgPool,
        workers: &CancellationToken,
    ) -> Result<()> {
        self.refresh(pool)
            .await
            .context("Failed to read the stored request limits")?;
        let (pool, stop) = (pool.clone(), workers.child_token());
        TASKS.succeeded(TASK);
        tokio::spawn(async move {
            let work = async {
                loop {
                    tokio::time::sleep(REFRESH).await;
                    let read = tokio::time::timeout(REFRESH, self.refresh(&pool)).await;
                    if matches!(read, Ok(Ok(()))) {
                        TASKS.succeeded(TASK);
                    } else {
                        warn!("Could not read the request limits; the known limits stay");
                    }
                }
            };
            tokio::select! {
                () = stop.cancelled() => {}
                () = work => {}
            }
        });
        Ok(())
    }
}
