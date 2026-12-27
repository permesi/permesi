//! Private, fixed-cardinality email telemetry. It holds no message or provider metadata.
//!
//! Flow Overview: committed outbox transitions and observed SMTP attempts feed local series.
//! An independent, cancellable monitor publishes a short-lived database aggregate. The HTTP
//! router only renders local state; it must be served separately from the public IAM router.

use super::payload::Purpose;
use axum::{Router, extract::State, http::header, response::IntoResponse, routing::get};
use sqlx::{PgPool, Row};
use std::{
    fmt::{self, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;

const PERIOD: Duration = Duration::from_secs(15);
const BUDGET_MS: u64 = 250;
const BUDGET: Duration = Duration::from_millis(BUDGET_MS);
const NOT_TESTED: u8 = 0;
const HEALTHY: u8 = 1;
const DEGRADED: u8 = 2;
const BUCKETS: [(Duration, &str); 8] = [
    (Duration::from_millis(10), "0.01"),
    (Duration::from_millis(100), "0.1"),
    (Duration::from_secs(1), "1"),
    (Duration::from_secs(5), "5"),
    (Duration::from_secs(15), "15"),
    (Duration::from_secs(60), "60"),
    (Duration::from_secs(300), "300"),
    (Duration::from_mins(30), "1800"),
];

/// Durable effects are counted only after confirmed commit. Local failures are not SMTP attempts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event {
    Enqueued,
    DurableAccepted,
    PermanentFailure,
    RetryScheduled,
    Expired,
    Cancelled,
    LeaseRecovered,
    LocalFailure,
}

/// Outcome of an actual submission invocation, before attempting its database acknowledgement.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttemptOutcome {
    Accepted,
    Transient,
    UnknownScopeRejection,
    Permanent,
    Ambiguous,
    Operational,
    Authentication,
    Tls,
    Interrupted,
}

const EVENTS: [(Event, &str); 8] = [
    (Event::Enqueued, "enqueued"),
    (Event::DurableAccepted, "durable_accepted"),
    (Event::RetryScheduled, "retry_scheduled"),
    (Event::PermanentFailure, "permanent_failure"),
    (Event::Expired, "expired"),
    (Event::Cancelled, "cancelled"),
    (Event::LeaseRecovered, "lease_recovered"),
    (Event::LocalFailure, "local_failure"),
];
const OUTCOMES: [(AttemptOutcome, &str); 9] = [
    (AttemptOutcome::Accepted, "accepted"),
    (AttemptOutcome::Transient, "transient"),
    (
        AttemptOutcome::UnknownScopeRejection,
        "unknown_scope_rejection",
    ),
    (AttemptOutcome::Permanent, "permanent_rejection"),
    (AttemptOutcome::Ambiguous, "ambiguous"),
    (AttemptOutcome::Authentication, "authentication_failure"),
    (AttemptOutcome::Tls, "tls_failure"),
    (AttemptOutcome::Operational, "operational"),
    (AttemptOutcome::Interrupted, "interrupted"),
];

/// Nonnegative durations measured at submission entry and exit, not at durable acknowledgement.
#[derive(Clone, Copy)]
pub(crate) struct AttemptTiming {
    pub(crate) age_at_start: Duration,
    pub(crate) elapsed: Duration,
}

#[derive(Clone, Copy, Default)]
struct Histogram {
    buckets: [u64; BUCKETS.len()],
    count: u64,
    sum: Duration,
}

impl Histogram {
    /// Record cumulative buckets together so each individual scrape is a coherent histogram.
    fn observe(&mut self, elapsed: Duration) {
        self.count = self.count.saturating_add(1);
        self.sum = self.sum.saturating_add(elapsed);
        for ((bound, _), count) in BUCKETS.iter().zip(&mut self.buckets) {
            *count = count.saturating_add(u64::from(elapsed <= *bound));
        }
    }

    /// Write a complete fixed histogram for one purpose.
    fn render(self, out: &mut String, name: &str, purpose: Purpose) -> fmt::Result {
        let purpose = purpose.name();
        for (le, count) in BUCKETS
            .iter()
            .map(|(_, label)| *label)
            .zip(self.buckets)
            .chain([("+Inf", self.count)])
        {
            writeln!(
                out,
                "{name}_bucket{{purpose=\"{purpose}\",le=\"{le}\"}} {count}"
            )?;
        }
        writeln!(out, "{name}_count{{purpose=\"{purpose}\"}} {}", self.count)?;
        writeln!(
            out,
            "{name}_sum{{purpose=\"{purpose}\"}} {}",
            self.sum.as_secs_f64()
        )
    }
}

#[derive(Default)]
struct Timing {
    elapsed: Histogram,
    queue_wait: Histogram,
    time_to_positive: Histogram,
}

type HistogramSelector = (&'static str, fn(&Timing) -> Histogram);

#[derive(Default)]
struct Series {
    events: [AtomicU64; EVENTS.len()],
    attempts: [AtomicU64; OUTCOMES.len()],
    timing: Mutex<Timing>,
    heartbeat: AtomicU64,
}

#[derive(Clone, Copy)]
struct Queue {
    retained: i64,
    retained_capacity: i32,
    pending: i64,
    oldest: f64,
    live_leases: i64,
    expired_leases: i64,
}

/// One shared handle per replica, independent of public dependency readiness.
#[derive(Default)]
pub(crate) struct EmailMetrics {
    verification: Series,
    reset: Series,
    relay: AtomicU8,
    queue: watch::Sender<Option<(Instant, Queue)>>,
}

impl fmt::Debug for EmailMetrics {
    /// Identify the metrics handle without exposing its observations.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailMetrics").finish_non_exhaustive()
    }
}

impl EmailMetrics {
    /// Resolve the closed set of purpose series without a dynamic label map.
    const fn series(&self, purpose: Purpose) -> &Series {
        match purpose {
            Purpose::Verification => &self.verification,
            Purpose::PasswordReset => &self.reset,
        }
    }

    /// Add a single transition or a committed, purpose-specific maintenance tally.
    pub(crate) fn record(&self, purpose: Purpose, event: Event, count: u64) {
        if let Some((_, counter)) = EVENTS
            .iter()
            .zip(&self.series(purpose).events)
            .find(|((key, _), _)| *key == event)
        {
            counter.fetch_add(count, Relaxed);
        }
    }

    /// Capture actual relay activity; interruption and local processing failures are not observations.
    pub(crate) fn attempt(&self, purpose: Purpose, outcome: AttemptOutcome, sample: AttemptTiming) {
        let series = self.series(purpose);
        if let Some((_, counter)) = OUTCOMES
            .iter()
            .zip(&series.attempts)
            .find(|((key, _), _)| *key == outcome)
        {
            counter.fetch_add(1, Relaxed);
        }
        let mut timing = series
            .timing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        timing.elapsed.observe(sample.elapsed);
        timing.queue_wait.observe(sample.age_at_start);
        match outcome {
            AttemptOutcome::Accepted => {
                timing
                    .time_to_positive
                    .observe(sample.age_at_start.saturating_add(sample.elapsed));
                self.relay.store(HEALTHY, Relaxed);
            }
            AttemptOutcome::Permanent
            | AttemptOutcome::Transient
            | AttemptOutcome::UnknownScopeRejection
            | AttemptOutcome::Ambiguous
            | AttemptOutcome::Tls
            | AttemptOutcome::Authentication
            | AttemptOutcome::Operational => self.relay.store(DEGRADED, Relaxed),
            AttemptOutcome::Interrupted => {}
        }
    }

    /// Mark progress of one sender even during idle polling or relay failures.
    pub(crate) fn heartbeat(&self, purpose: Purpose) {
        if let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) {
            self.series(purpose).heartbeat.store(now.as_secs(), Relaxed);
        }
    }

    /// Mount only on the dedicated, validated private listener; this route never accesses SQL.
    pub(crate) fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/metrics", get(scrape))
            .with_state(Arc::clone(self))
    }

    /// Sample immediately and then once per period. Failure invalidates the preceding result.
    pub(crate) async fn monitor(&self, pool: &PgPool, cancel: &CancellationToken) {
        let mut clock = tokio::time::interval(PERIOD);
        clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let observation = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                observation = async {
                    clock.tick().await;
                    let started = Instant::now();
                    match tokio::time::timeout(BUDGET, read_queue(pool)).await {
                        Ok(Ok(queue)) => Some((started, queue)),
                        Ok(Err(_)) | Err(_) => None,
                    }
                } => observation,
            };
            let _previous = self.queue.send_replace(observation);
        }
        let _previous = self.queue.send_replace(None);
    }

    /// Render fixed labels and aggregates only. No stale queue sample is exported as a zero.
    fn render(&self, out: &mut String) -> fmt::Result {
        writeln!(out, "# TYPE permesi_email_events_total counter")?;
        for purpose in [Purpose::Verification, Purpose::PasswordReset] {
            for ((_, label), counter) in EVENTS.iter().zip(&self.series(purpose).events) {
                writeln!(
                    out,
                    "permesi_email_events_total{{purpose=\"{}\",event=\"{label}\"}} {}",
                    purpose.name(),
                    counter.load(Relaxed)
                )?;
            }
        }
        writeln!(out, "# TYPE permesi_email_attempts_total counter")?;
        for purpose in [Purpose::Verification, Purpose::PasswordReset] {
            for ((_, label), counter) in OUTCOMES.iter().zip(&self.series(purpose).attempts) {
                writeln!(
                    out,
                    "permesi_email_attempts_total{{purpose=\"{}\",outcome=\"{label}\"}} {}",
                    purpose.name(),
                    counter.load(Relaxed)
                )?;
            }
        }
        let histograms: [HistogramSelector; 3] = [
            ("permesi_email_attempt_seconds", |t| t.elapsed),
            ("permesi_email_queue_wait_seconds", |t: &Timing| {
                t.queue_wait
            }),
            ("permesi_email_time_to_positive_seconds", |t: &Timing| {
                t.time_to_positive
            }),
        ];
        for (name, select) in histograms {
            writeln!(out, "# TYPE {name} histogram")?;
            for purpose in [Purpose::Verification, Purpose::PasswordReset] {
                let histogram = select(
                    &self
                        .series(purpose)
                        .timing
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner),
                );
                histogram.render(out, name, purpose)?;
            }
        }
        let status = self.relay.load(Relaxed);
        writeln!(out, "# TYPE permesi_email_relay_state gauge")?;
        for (name, code) in [
            ("not_tested", NOT_TESTED),
            ("healthy", HEALTHY),
            ("degraded", DEGRADED),
        ] {
            writeln!(
                out,
                "permesi_email_relay_state{{state=\"{name}\"}} {}",
                u8::from(status == code)
            )?;
        }
        gauge(
            out,
            "worker_heartbeat_timestamp_seconds",
            // The sender that is behind, so that a stuck one shows. Zero until both have started.
            [Purpose::Verification, Purpose::PasswordReset]
                .map(|purpose| self.series(purpose).heartbeat.load(Relaxed))
                .into_iter()
                .min()
                .unwrap_or_default(),
        )?;
        let fresh = (*self.queue.borrow()).filter(|(at, _)| at.elapsed() < PERIOD + BUDGET);
        gauge(out, "queue_snapshot_stale", u8::from(fresh.is_none()))?;
        if let Some((_, q)) = fresh {
            gauge(out, "retained_depth", q.retained)?;
            gauge(out, "retained_capacity", q.retained_capacity)?;
            gauge(out, "pending_depth", q.pending)?;
            gauge(out, "oldest_pending_seconds", q.oldest)?;
            gauge(out, "live_leases", q.live_leases)?;
            gauge(out, "expired_leases", q.expired_leases)?;
        }
        Ok(())
    }
}

/// Read shared counts at one DB-clock instant. Both SQL execution and pool wait are bounded.
async fn read_queue(pool: &PgPool) -> anyhow::Result<Queue> {
    let mut tx =
        crate::api::handlers::auth::operations::begin(pool, i64::try_from(BUDGET_MS)?).await?;
    let row = sqlx::query(
        "SELECT (SELECT count(*) FROM public.email_outbox) AS retained,
         (SELECT retained_cap FROM public.email_outbox_policy WHERE singleton) AS retained_capacity,
         count(*) AS pending,
         CASE WHEN isfinite(min(created_at)) IS FALSE THEN NULL
              ELSE greatest(0, extract(epoch FROM statement_timestamp() - min(created_at)))::float8 END AS oldest,
         count(*) FILTER (WHERE claim_expires_at > statement_timestamp()) AS live_leases,
         count(*) FILTER (WHERE claim_expires_at <= statement_timestamp()) AS expired_leases
         FROM public.email_outbox WHERE status = 'pending'",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Queue {
        retained: row.try_get("retained")?,
        retained_capacity: row.try_get("retained_capacity")?,
        pending: row.try_get("pending")?,
        oldest: row.try_get("oldest")?,
        live_leases: row.try_get("live_leases")?,
        expired_leases: row.try_get("expired_leases")?,
    })
}

/// Write one unlabelled gauge family.
fn gauge(out: &mut String, name: &str, value: impl fmt::Display) -> fmt::Result {
    writeln!(
        out,
        "# TYPE permesi_email_{name} gauge\npermesi_email_{name} {value}"
    )
}

/// Render Prometheus 0.0.4 text using exclusively process-local state.
async fn scrape(State(metrics): State<Arc<EmailMetrics>>) -> impl IntoResponse {
    let mut body = String::with_capacity(8192);
    match metrics.render(&mut body) {
        Ok(()) => (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response(),
        Err(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
