//! What this replica reports to Prometheus, and the lifetime of the listener that serves it.
//!
//! Flow Overview:
//! 1. The served router counts requests, the mail worker counts deliveries, and sign-ins, providers,
//!    network bans and background tasks count in statics beside their code, all in memory.
//! 2. With an address configured, [`service_utils::metrics_listener`] serves both on a listener of
//!    its own. A monitor samples the mail queue meanwhile; reading the metrics sends no SQL.
//! 3. The listener ends with IAM and before the pool closes. If it fails, IAM goes on without it.
//!
//! Security boundary: the IAM listener never serves the metrics, and labels are fixed names only.

use super::{
    email::metrics::EmailMetrics,
    handlers::auth::{
        activity::SIGN_INS,
        network_bans::BANNED_REQUESTS,
        providers::{ADDED_LABEL, KEY_REFRESHES, Provider, login::PROVIDER_FAILURES},
    },
};
use crate::oauth::{
    authorization::sign_in::{self, Demand, SIGN_IN_DEMANDS},
    machines::grant::{MACHINE_TOKENS, RESULTS},
    tokens::request::SECRETS_IN_FORM,
};
use service_utils::{
    counters, database,
    http_metrics::HttpMetrics,
    metrics_listener::{self, MetricsAddr, Render},
    shutdown,
};
use sqlx::PgPool;
use std::{future::Future, sync::Arc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Owns the optional metrics endpoint alongside IAM and the background workers.
pub(super) struct Listener<'a> {
    addr: Option<MetricsAddr>,
    pool: &'a PgPool,
    email: &'a Arc<EmailMetrics>,
    requests: Arc<HttpMetrics>,
}

impl<'a> Listener<'a> {
    pub(super) const fn new(
        addr: Option<MetricsAddr>,
        pool: &'a PgPool,
        email: &'a Arc<EmailMetrics>,
        requests: Arc<HttpMetrics>,
    ) -> Self {
        Self {
            addr,
            pool,
            email,
            requests,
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
        let [first, second, traffic] = others;
        let (served, ()) = tokio::join!(
            biased;
            async {
                let result = iam.await;
                stop.cancel();
                tokio::join!(
                    shutdown::stop_worker("email outbox", email_worker),
                    shutdown::stop_worker(first.0, first.1),
                    shutdown::stop_worker(second.0, second.1),
                    shutdown::stop_worker(traffic.0, traffic.1),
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
                {
                    self.run(addr, &stop).await;
                }
            },
        );
        database::close(self.pool).await;
        served
    }

    /// Serve until `stop`, and sample the mail queue only as long as somebody can read it.
    async fn run(&self, addr: MetricsAddr, stop: &CancellationToken) {
        BANNED_REQUESTS.expect([]);
        SECRETS_IN_FORM.expect([]);
        for result in RESULTS {
            MACHINE_TOKENS.expect([result]);
        }
        for demand in Demand::ALL {
            for result in sign_in::RESULTS {
                SIGN_IN_DEMANDS.expect([demand.as_str(), result]);
            }
        }
        for result in ["started", "success", "second_factor_required"] {
            SIGN_INS.expect(["password", result]);
        }
        for provider in Provider::all() {
            PROVIDER_FAILURES.expect([provider.label()]);
        }
        if Provider::added_ready() {
            PROVIDER_FAILURES.expect([ADDED_LABEL]);
            for result in ["ok", "failed"] {
                KEY_REFRESHES.expect([result]);
            }
        }
        let sampling = stop.child_token();
        tokio::join!(
            async {
                metrics_listener::serve(addr, self.render(), stop.child_token()).await;
                sampling.cancel();
            },
            self.email.monitor(self.pool, &sampling),
        );
    }

    fn render(&self) -> Render {
        let (requests, email) = (Arc::clone(&self.requests), Arc::clone(self.email));
        let pool = self.pool.clone();
        Arc::new(move |out| {
            requests.render(out)?;
            metrics_listener::render_pool(out, "permesi", &pool)?;
            service_utils::work_limit::REQUEST_WAITS.render(out, "permesi")?;
            counters::render_openbao(out, "permesi")?;
            counters::TASKS.render(out, "permesi")?;
            SIGN_INS.render(out, "permesi")?;
            PROVIDER_FAILURES.render(out, "permesi")?;
            KEY_REFRESHES.render(out, "permesi")?;
            BANNED_REQUESTS.render(out, "permesi")?;
            SECRETS_IN_FORM.render(out, "permesi")?;
            MACHINE_TOKENS.render(out, "permesi")?;
            SIGN_IN_DEMANDS.render(out, "permesi")?;
            email.render(out)
        })
    }
}
