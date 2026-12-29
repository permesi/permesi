//! Shutdown triggers shared by the Permesi services.
//!
//! A service stops for one of two reasons. Either the platform asks it to stop
//! (SIGTERM from Kubernetes or systemd, SIGINT from a terminal), or it fails
//! closed because an OpenBao renewal or database probe sent a [`ShutdownSignal`].
//! Both start the same bounded drain so in-flight requests can finish, but they
//! end differently: a platform-requested stop is a clean exit, while a
//! fail-closed stop is reported as an error so the supervisor restarts the
//! process with fresh credentials.
//!
//! Without these handlers SIGTERM uses the default disposition and kills the
//! process immediately: requests in flight are cut off, a Unix socket file is
//! left behind, and batched telemetry is never flushed.
//!
//! Installing the handlers also means a later signal no longer kills the process, so
//! the drain has to end by itself. It ends when the last connection closes, when the
//! configured drain time is over, or as soon as a second signal arrives
//! ([`drain_ended`]): an operator who asks twice gets the stop without waiting. At
//! that point the requests still in a handler are abandoned ([`Cutoff`]), so no work
//! runs on into the steps that follow.
//!
//! ## How long a stop takes
//! After the drain come three bounded steps: up to 4 s for background workers
//! ([`WORKER_STOP_TIMEOUT`]), up to 4 s to close the database pool, and, in a build
//! that exports traces, the flush of the telemetry exporter, which its own timeouts
//! limit to about 5 s. With the default 20 s drain that is about 28 s without
//! telemetry export and about 33 s with it, so the supervisor's grace period should be
//! the drain plus 15 s or more; the Helm charts' 60 s covers drains up to 45 s. These are the bounds of each
//! step, not of the process: blocking work a dropped handler had already started runs
//! to its end, and the runtime waits for it before the process exits. A second signal
//! shortens only the drain: the steps after it are short, release what the process
//! holds, and always run. The drain is limited to 50 s so it and the steps after it end
//! within the 60 s of validity a lease keeps once its renewal has given up.

use crate::openbao::renew::ShutdownSignal;
use axum::{
    Router,
    extract::Request,
    http::{HeaderValue, StatusCode, header::CACHE_CONTROL},
    middleware::Next,
    response::IntoResponse,
};
use std::time::Duration;
use tokio::{sync::mpsc::UnboundedReceiver, time::Instant};
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

/// Longest wait for a cancelled background worker after the drain.
pub const WORKER_STOP_TIMEOUT: Duration = Duration::from_secs(4);

/// Ends the requests that are still in a handler when the drain is over.
///
/// Stopping the listener does not stop the handlers: the server's connection tasks
/// outlive the future that accepted them, so a request that entered before the drain
/// limit could finish after the service had returned from serving, alongside the
/// worker and pool shutdown. [`Cutoff::guard`] puts every request of a router under
/// one switch, and [`Cutoff::cut`] drops the handlers still running, which rolls back
/// their open transactions, and answers their callers with `503`.
#[derive(Clone, Debug, Default)]
pub struct Cutoff(CancellationToken);

impl Cutoff {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Put every request to `router` under this cutoff. Apply it outermost, so nothing
    /// of a request keeps running once it is cut.
    pub fn guard<S>(&self, router: Router<S>) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        let cutoff = self.0.clone();
        router.layer(axum::middleware::from_fn(
            move |request: Request, next: Next| {
                let cutoff = cutoff.clone();
                async move {
                    // The cutoff is checked first, so a handler that happens to be ready
                    // when it fires does not run to completion after it.
                    tokio::select! {
                        biased;
                        () = cutoff.cancelled() => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            [(CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                        )
                            .into_response(),
                        response = next.run(request) => response,
                    }
                }
            },
        ))
    }

    /// Abandon every request still in a handler, and any that arrives afterwards.
    pub fn cut(&self) {
        self.0.cancel();
    }
}

/// Stop waiting for connections at the configured limit, a credential deadline,
/// or the next OS signal. A renewal failure during an OS drain may shorten it.
///
/// Call it once the drain has begun. The signal that started the drain was consumed by
/// [`requested`], so any signal seen here is a further one.
pub async fn drain_ended(
    limit: Duration,
    signals: &mut UnboundedReceiver<ShutdownSignal>,
    mut reason: Option<ShutdownSignal>,
) -> Option<ShutdownSignal> {
    let now = Instant::now();
    let mut deadline = now + limit;
    if let Some(lease) = reason.and_then(|signal| signal.drain_deadline(now)) {
        deadline = deadline.min(lease);
    }
    let os = os_signal();
    tokio::pin!(os);
    let mut receiving = true;
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => {
                warn!("Graceful drain deadline reached; closing remaining connections");
                return reason;
            }
            () = &mut os => {
                warn!("Shutdown signalled again; closing remaining connections now");
                return reason;
            }
            signal = signals.recv(), if receiving => {
                if let Some(signal) = signal {
                    if let Some(lease) = signal.drain_deadline(Instant::now()) {
                        deadline = deadline.min(lease);
                    }
                    reason.get_or_insert(signal);
                } else {
                    receiving = false;
                }
            }
        }
    }
}

/// Wait until the process should stop and report why.
///
/// Returns the fail-closed signal when one arrived, or `None` when the operating
/// system requested the stop. If every signal sender is dropped, only OS signals
/// can end the wait; a closed channel is never treated as a request to stop.
pub async fn requested(signals: &mut UnboundedReceiver<ShutdownSignal>) -> Option<ShutdownSignal> {
    let fail_closed = async {
        match signals.recv().await {
            Some(signal) => signal,
            None => std::future::pending().await,
        }
    };

    tokio::select! {
        signal = fail_closed => {
            info!(reason = signal.as_str(), "Gracefully shutting down");
            Some(signal)
        }
        () = os_signal() => {
            info!("Shutdown requested by the operating system; draining connections");
            None
        }
    }
}

/// Resolve when the process receives SIGINT or SIGTERM.
///
/// If one handler cannot be installed the failure is logged and only the other
/// signal can stop the process, instead of shutting down immediately.
pub async fn os_signal() {
    let interrupt = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            error!(error = %err, "failed to listen for SIGINT");
            std::future::pending::<()>().await;
        }
    };

    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                let _ = signal.recv().await;
            }
            Err(err) => {
                error!(error = %err, "failed to listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };

    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
}

/// Wait for a cancelled worker to finish, and abort it after
/// [`WORKER_STOP_TIMEOUT`].
///
/// Dropping the handle would only detach the task, which then ran on while the pool
/// was being closed: an SMTP send could complete and its acknowledgement fail. The
/// task is aborted at its next await point instead, and this waits until it has
/// stopped. Its open transaction rolls back, so claimed outbox rows stay pending and
/// are retried by the next process; a message whose send was interrupted can be
/// delivered again, as delivery is at least once.
pub async fn stop_worker(name: &str, mut worker: tokio::task::JoinHandle<()>) {
    match tokio::time::timeout(WORKER_STOP_TIMEOUT, &mut worker).await {
        Ok(Ok(())) => tracing::debug!(worker = name, "background worker stopped"),
        Ok(Err(err)) => tracing::warn!(worker = name, error = %err, "background worker failed"),
        Err(_) => {
            tracing::warn!(
                worker = name,
                "background worker did not stop in time; aborting it"
            );
            worker.abort();
            let _ = worker.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ShutdownSignal, drain_ended, requested};
    use tokio::{
        sync::mpsc,
        time::{Duration, timeout},
    };

    /// Once the cutoff has fired, no request runs to completion, not even one whose
    /// handler is ready at once. Without priority for the cutoff, about half of them did.
    #[tokio::test]
    async fn a_cut_request_never_completes_even_when_its_handler_is_ready() -> anyhow::Result<()> {
        use axum::{Router, body::Body, http::Request, http::StatusCode, routing::get};
        use tower::ServiceExt;
        let cutoff = super::Cutoff::new();
        let app = cutoff.guard(Router::new().route("/ready", get(|| async { "done" })));
        let before = app
            .clone()
            .oneshot(Request::get("/ready").body(Body::empty())?)
            .await?;
        assert_eq!(before.status(), StatusCode::OK);
        cutoff.cut();
        for _ in 0..128 {
            let after = app
                .clone()
                .oneshot(Request::get("/ready").body(Body::empty())?)
                .await?;
            assert_eq!(after.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(
                after
                    .headers()
                    .get("cache-control")
                    .and_then(|value| value.to_str().ok()),
                Some("no-store")
            );
        }
        Ok(())
    }

    /// Tests that listen for OS signals share the process: a SIGTERM sent by one
    /// reaches every listener, so they must not overlap.
    static OS_SIGNAL_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn requested_returns_fail_closed_signal() {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let _ = tx.send(ShutdownSignal::DbLeaseRenewalFailed(None));

        let signal = timeout(Duration::from_secs(1), requested(&mut rx)).await;
        assert_eq!(
            signal.ok(),
            Some(Some(ShutdownSignal::DbLeaseRenewalFailed(None)))
        );
    }

    /// Deliver SIGTERM to this test process. Callers must hold a SIGTERM
    /// listener first so the default disposition cannot kill the test binary.
    fn send_sigterm_to_self() -> std::io::Result<()> {
        let status = std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other("kill -TERM failed"))
        }
    }

    #[tokio::test]
    async fn requested_returns_none_on_sigterm() -> std::io::Result<()> {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let _guard = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let (_tx, mut rx) = mpsc::unbounded_channel::<ShutdownSignal>();

        let waiter = tokio::spawn(async move { requested(&mut rx).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        send_sigterm_to_self()?;

        let signal = timeout(Duration::from_secs(2), waiter).await;
        assert!(
            matches!(signal, Ok(Ok(None))),
            "SIGTERM must end the wait with None"
        );
        Ok(())
    }

    /// With no further signal the drain lasts exactly as long as configured.
    #[tokio::test(start_paused = true)]
    async fn drain_ends_at_its_limit() {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let started = tokio::time::Instant::now();
        let (_tx, mut rx) = mpsc::unbounded_channel();
        drain_ended(Duration::from_secs(20), &mut rx, None).await;
        assert_eq!(started.elapsed(), Duration::from_secs(20));
    }

    /// A short lease must leave room for worker and pool cleanup.
    #[tokio::test(start_paused = true)]
    async fn short_lease_caps_http_drain() {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let (_tx, mut rx) = mpsc::unbounded_channel();
        let started = tokio::time::Instant::now();
        let signal = ShutdownSignal::TokenExhausted(Some(started + Duration::from_secs(13)));
        assert_eq!(
            drain_ended(Duration::from_secs(50), &mut rx, Some(signal)).await,
            Some(signal)
        );
        assert_eq!(started.elapsed(), Duration::from_secs(5));
    }

    /// A lease failure arriving after an OS stop still shortens the same drain.
    #[tokio::test(start_paused = true)]
    async fn later_lease_failure_shortens_os_drain() -> anyhow::Result<()> {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let (tx, mut rx) = mpsc::unbounded_channel();
        let started = tokio::time::Instant::now();
        let signal = ShutdownSignal::DbLeaseRenewalFailed(Some(started + Duration::from_secs(14)));
        let notify = async {
            tokio::time::sleep(Duration::from_secs(2)).await;
            tx.send(signal)?;
            Ok::<(), anyhow::Error>(())
        };
        let (notification, reason) =
            tokio::join!(notify, drain_ended(Duration::from_secs(50), &mut rx, None));
        notification?;
        assert_eq!(reason, Some(signal));
        assert_eq!(started.elapsed(), Duration::from_secs(6));
        Ok(())
    }

    /// The regression: once the handlers are installed a second SIGTERM used to be
    /// swallowed, and the process kept draining for the full limit.
    #[tokio::test]
    async fn drain_ends_at_once_when_signalled_again() -> std::io::Result<()> {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let _guard = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let (_tx, mut rx) = mpsc::unbounded_channel::<ShutdownSignal>();

        // The first signal starts the shutdown.
        let waiter = tokio::spawn(async move { requested(&mut rx).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        send_sigterm_to_self()?;
        assert!(matches!(
            timeout(Duration::from_secs(2), waiter).await,
            Ok(Ok(None))
        ));

        // The drain would last a minute; the second signal ends it.
        let started = std::time::Instant::now();
        let drain = tokio::spawn(async move {
            let (_tx, mut rx) = mpsc::unbounded_channel();
            drain_ended(Duration::from_mins(1), &mut rx, None).await
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!drain.is_finished(), "the drain ended without a signal");
        send_sigterm_to_self()?;
        assert!(timeout(Duration::from_secs(2), drain).await.is_ok());
        assert!(started.elapsed() < Duration::from_secs(5));
        Ok(())
    }

    #[tokio::test]
    async fn requested_ignores_closed_channel() {
        let _serial = OS_SIGNAL_TESTS.lock().await;
        let (tx, mut rx) = mpsc::unbounded_channel::<ShutdownSignal>();
        drop(tx);

        let waited = timeout(Duration::from_millis(100), requested(&mut rx)).await;
        assert!(
            waited.is_err(),
            "a closed channel must not trigger shutdown"
        );
    }
}
