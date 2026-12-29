//! Dedicated, opt-in email metrics listener. Only validated loopback sockets
//! can reach the scrape router; the IAM listener never mounts it.
//!
//! After startup, a successful bind enables the local scrape server and its
//! database monitor. Either a serve failure or IAM shutdown stops both, before
//! the shared pool closes; telemetry errors do not affect IAM.

use super::email::metrics::EmailMetrics;
use service_utils::{database, shutdown};
use sqlx::PgPool;
use std::{future::Future, net::SocketAddr, sync::Arc};
use tokio::{net::TcpListener, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use tracing::error;

/// A literal loopback address with an explicitly assigned TCP port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EmailMetricsAddr(SocketAddr);

#[derive(Debug, thiserror::Error)]
#[error("--email-metrics-addr must use a literal loopback IP and a nonzero port")]
pub(crate) struct InvalidEmailMetricsAddr;

impl TryFrom<SocketAddr> for EmailMetricsAddr {
    type Error = InvalidEmailMetricsAddr;

    /// Reject addresses outside loopback and kernel-selected ephemeral ports.
    fn try_from(addr: SocketAddr) -> Result<Self, Self::Error> {
        if addr.ip().is_loopback() && addr.port() != 0 {
            Ok(Self(addr))
        } else {
            Err(InvalidEmailMetricsAddr)
        }
    }
}

/// Owns the optional telemetry endpoint alongside IAM and the email worker.
pub(super) struct Listener<'a> {
    addr: Option<EmailMetricsAddr>,
    pool: &'a PgPool,
    metrics: &'a Arc<EmailMetrics>,
}

impl<'a> Listener<'a> {
    pub(super) const fn new(
        addr: Option<EmailMetricsAddr>,
        pool: &'a PgPool,
        metrics: &'a Arc<EmailMetrics>,
    ) -> Self {
        Self {
            addr,
            pool,
            metrics,
        }
    }

    /// Run both listeners without detaching telemetry; stop all background workers and the
    /// metrics monitor within the bounded shutdown timeout before closing the pool, and
    /// return only the result of the IAM listener.
    pub(super) async fn serve_alongside(
        self,
        iam: impl Future<Output = anyhow::Result<()>>,
        stop: CancellationToken,
        email_worker: JoinHandle<()>,
        avatar_worker: Option<JoinHandle<()>>,
        others: super::Workers,
    ) -> anyhow::Result<()> {
        let [first, second] = others;
        let (served, ()) = tokio::join!(
            biased;
            async {
                let result = iam.await;
                stop.cancel();
                tokio::join!(
                    shutdown::stop_worker("email outbox", email_worker),
                    shutdown::stop_worker(first.0, first.1),
                    shutdown::stop_worker(second.0, second.1),
                    async {
                        if let Some(worker) = avatar_worker {
                            shutdown::stop_worker("avatar cleanup", worker).await;
                        }
                    },
                );
                result
            },
            async {
                if let Some(addr) = self.addr
                    && !stop.is_cancelled()
                    && self.run(addr, &stop).await.is_err()
                {
                    error!("Email metrics listener unavailable");
                }
            },
        );
        database::close(self.pool).await;
        served
    }

    /// Run the listener and sampler as scoped futures, with a bounded connection drain.
    async fn run(&self, addr: EmailMetricsAddr, stop: &CancellationToken) -> std::io::Result<()> {
        let listener = TcpListener::bind(addr.0).await?.into_std()?;
        if stop.is_cancelled() {
            return Ok(());
        }
        let handle = axum_server::Handle::new();
        let server = axum_server::from_tcp(listener)?
            .first_request_timeout(shutdown::WORKER_STOP_TIMEOUT)
            .handle(handle.clone());
        let monitor_stop = stop.child_token();
        let (result, ()) = tokio::join!(
            async {
                let serving = server.serve(self.metrics.router().into_make_service());
                tokio::pin!(serving);
                let result = tokio::select! {
                    biased;
                    () = stop.cancelled() => {
                        handle.graceful_shutdown(Some(shutdown::WORKER_STOP_TIMEOUT));
                        serving.await
                    }
                    result = &mut serving => result,
                };
                monitor_stop.cancel();
                result
            },
            self.metrics.monitor(self.pool, &monitor_stop),
        );
        result
    }
}
