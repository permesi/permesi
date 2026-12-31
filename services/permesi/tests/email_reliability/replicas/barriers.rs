//! Observes real socket and SQL lifecycle boundaries in the private sandbox.
//!
//! Flow Overview: pin a live claim at RCPT or DATA, observe worker completion
//! without faking SMTP input, then let the database clock govern reclaiming.

use super::super::{
    delivery::{Delivery, observe},
    fixture::{Fixture, Served},
    peer::Relay,
};
use super::STEP;
use anyhow::{Context, Result, ensure};
use sqlx::{Postgres, Transaction};
use std::net::Ipv4Addr;
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpStream},
    time::{Duration, interval, timeout},
};

pub(super) struct ClaimGate<'a> {
    pub(super) relay: Relay,
    pub(super) claimed: Delivery,
    pub(super) email: &'a str,
}

impl<'a> ClaimGate<'a> {
    /// Requires the candidate's actual recipient and the committed, live, original claim.
    pub(super) async fn open(
        fixture: &Fixture,
        listener: &TcpListener,
        job: (&'a str, &Delivery),
    ) -> Result<Self> {
        let (email, original) = job;
        let relay = timeout(STEP, Relay::await_rcpt(listener, email))
            .await
            .context("Candidate did not reach controlled RCPT")??;
        let claimed = observe(&fixture.pool, email).await?;
        claimed.assert_held(
            original,
            claimed.claim.context("Missing durable SMTP claim")?,
        )?;
        Ok(Self {
            relay,
            claimed,
            email,
        })
    }

    /// Reads terminated DATA without replying, validating the actual stable wire Message-ID.
    pub(super) async fn data(&mut self) -> Result<String> {
        let wire = timeout(STEP, self.relay.receive_data())
            .await
            .context("No complete SMTP DATA")??;
        let headers = wire
            .split_once("\r\n\r\n")
            .context("SMTP DATA has no headers")?
            .0;
        let ids = headers.lines().filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("Message-ID")
                .then_some(value.trim())
        });
        ensure!(
            ids.eq([self.claimed.message_id.as_str()]),
            "Wire Message-ID changed"
        );
        Ok(wire)
    }

    /// Releases final 250 only after Mailpit positively accepts these same bytes.
    pub(super) async fn positive(&mut self, fixture: &Fixture, wire: &str) -> Result<()> {
        timeout(STEP, self.relay.acknowledge(fixture.mail.smtp_port(), wire))
            .await
            .context("Owned Mailpit/final positive reply exceeded budget")??;
        Ok(())
    }
}

/// Proves the sole candidate connection remains usable and no transaction locks the row.
pub(super) async fn idle_database(fixture: &Fixture, app: &Served, email: &str) -> Result<()> {
    app.healthy().await?;
    let lock_available = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM email_outbox WHERE to_email=$1 FOR UPDATE NOWAIT",
    )
    .bind(email)
    .fetch_one(&fixture.pool)
    .await
    .map_err(|_| anyhow::anyhow!("SMTP held a database row lock"))?;
    ensure!(lock_available, "Missing authoritative row during SMTP");
    Ok(())
}

pub(super) struct AckLock {
    tx: Transaction<'static, Postgres>,
    blocker: i32,
}

impl AckLock {
    /// Acquires only the original job's row lock after DATA, before sending final 250.
    pub(super) async fn acquire(fixture: &Fixture, email: &str) -> Result<Self> {
        let mut tx = fixture.pool.begin().await?;
        let blocker = sqlx::query_scalar(
            "SELECT pg_backend_pid() FROM email_outbox WHERE to_email=$1 FOR UPDATE NOWAIT",
        )
        .bind(email)
        .fetch_one(&mut *tx)
        .await
        .map_err(|_| anyhow::anyhow!("Cannot fence candidate completion"))?;
        Ok(Self { tx, blocker })
    }

    /// Fences any completion before PostgreSQL evaluates the lease predicate, including a stale CAS.
    pub(super) async fn fence_statement(fixture: &Fixture) -> Result<Self> {
        let mut tx = fixture.pool.begin().await?;
        // An idle worker looks for mail and may write at this very moment. That passes at once, and
        // the reply this fences is only released afterwards.
        sqlx::query("SET LOCAL lock_timeout='500ms'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("LOCK TABLE email_outbox IN SHARE MODE")
            .execute(&mut *tx)
            .await
            .map_err(|_| anyhow::anyhow!("Cannot fence stale CAS evaluation"))?;
        let blocker = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await?;
        Ok(Self { tx, blocker })
    }

    /// Observes a real candidate transaction blocked inside its CAS. The time is only for a slow
    /// build to get there; what counts is that exactly this statement waits for the fence.
    pub(super) async fn wait_for_completion(&self, fixture: &Fixture) -> Result<i32> {
        timeout(Duration::from_secs(10), async {
            let mut ticks = interval(Duration::from_millis(15));
            loop {
                ticks.tick().await;
                let blocked = sqlx::query_scalar(
                    "SELECT pid FROM pg_stat_activity
                     WHERE datname=current_database() AND state='active'
                       AND $1=ANY(pg_blocking_pids(pid))
                       AND query ~ '^UPDATE email_outbox SET status[[:space:]]*=[[:space:]]*CASE[[:space:]]'",
                )
                .bind(self.blocker)
                .fetch_optional(&fixture.pool)
                .await
                .map_err(|_| anyhow::anyhow!("Cannot observe blocked candidate completion"))?;
                if let Some(pid) = blocked {
                    return Ok(pid);
                }
            }
        })
        .await
        .context("Candidate never entered the fenced SQL completion after final 250")?
    }

    /// Releasing the SQL fence cannot complete a killed client.
    pub(super) async fn release(self) -> Result<()> {
        self.tx.rollback().await?;
        Ok(())
    }
}

/// Observes the live origin after the worker's negative CAS has cleared, but not retired, its lease.
pub(super) async fn wait_for_negative(
    fixture: &Fixture,
    job: (&str, &Delivery),
    failed: &Delivery,
) -> Result<Delivery> {
    let (email, original) = job;
    timeout(STEP, async {
        let mut ticks = interval(Duration::from_millis(20));
        loop {
            ticks.tick().await;
            let current = observe(&fixture.pool, email).await?;
            current.assert_same(original)?;
            ensure!(
                current.is_pending() && current.attempts == failed.attempts,
                "Ambiguous SMTP reply lost authority or prematurely retried"
            );
            if current.claim.is_none() {
                return Ok(current);
            }
            current.assert_held(
                original,
                failed.claim.context("Missing failed attempt lease")?,
            )?;
        }
    })
    .await
    .context("Candidate did not complete the ambiguous SMTP attempt")?
}

/// Accepts the real candidate bytes at Mailpit without sending any DATA reply to the candidate.
pub(super) async fn copy_without_reply(fixture: &Fixture, email: &str, wire: &str) -> Result<()> {
    timeout(STEP, async {
        let mut sink = BufReader::new(
            TcpStream::connect((Ipv4Addr::LOCALHOST, fixture.mail.smtp_port())).await?,
        );
        let recipient = format!("RCPT TO:<{email}>\r\n");
        for (code, next) in [
            ("220", "EHLO fixture\r\n"),
            ("250", "MAIL FROM:<fixture@permesi.test>\r\n"),
            ("250", recipient.as_str()),
            ("250", "DATA\r\n"),
            ("354", wire),
        ] {
            sink_reply(&mut sink, code).await?;
            sink.get_mut().write_all(next.as_bytes()).await?;
        }
        sink.get_mut().write_all(b".\r\n").await?;
        sink_reply(&mut sink, "250").await
    })
    .await
    .context("Owned SMTP sink did not finish accepting DATA")?
}

/// Parses an owned sink reply without reporting wire text.
async fn sink_reply(sink: &mut BufReader<TcpStream>, expected: &str) -> Result<()> {
    loop {
        let mut reply = String::new();
        sink.read_line(&mut reply).await?;
        match reply
            .strip_prefix(expected)
            .and_then(|tail| tail.as_bytes().first())
        {
            Some(b' ') => return Ok(()),
            Some(b'-') => (),
            _ => anyhow::bail!("Unexpected owned SMTP sink reply"),
        }
    }
}
