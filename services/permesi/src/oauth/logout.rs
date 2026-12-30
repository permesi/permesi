//! Tells applications that somebody's access ended, so that they end their own sessions too
//! (`OpenID` Connect Back-Channel Logout 1.0).
//!
//! Flow Overview:
//! 1. The transaction that ends the access writes a message for each client that registered an
//!    address. Database triggers do it, so no way of ending access can forget it.
//! 2. A worker in every server claims messages that are due, signs a token for each and posts it.
//!    No transaction is open meanwhile, and nobody who ends access waits for an application.
//! 3. A confirmed message is deleted. Any other is tried again, less and less often, for a day. A
//!    claim ends by itself, so another server continues when one dies.
//!
//! An application may get a message twice, and one that cannot be reached for a day misses it.
//! `/introspect` stays the way to be sure.
//!
//! Security boundary: an operator chose the address, so requests use the guarded client of
//! [`outbound`]. A token is only good for its client and for two minutes. It names the person by the
//! permanent account ID, which the client already has, and says nothing about the reason. Logs name
//! the client and never the person or the token.

use super::{ValidationError, client::ClientType, oidc::OAuthState, redirect_uri::RedirectUri};
use crate::outbound;
use anyhow::{Context, Result, ensure};
use secrecy::ExposeSecret;
use serde::Serialize;
use service_utils::counters::TASKS;
use sqlx::{FromRow, PgPool, Row as _, postgres::PgRow};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{error, warn};
use uuid::Uuid;

const POLL_INTERVAL: Duration = Duration::from_secs(3);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Longer than signing and delivering a batch can take.
const CLAIM_SECONDS: i32 = 60;
/// How many messages one server delivers at the same time.
const BATCH: usize = 16;
/// How many of them go to one client. The next ones follow when these are done, so a slow
/// application holds up only itself.
const PER_CLIENT: i64 = 4;
/// The specification recommends at most two minutes.
const TOKEN_SECONDS: i64 = 120;

/// Checks the address an operator enters: HTTPS without userinfo or fragment, and by default a name
/// on the usual port. Where the name leads to is checked with every connection.
pub(crate) fn validate_uri(
    value: String,
    private_addresses: bool,
) -> Result<String, ValidationError> {
    const INVALID: ValidationError = ValidationError(
        "The sign-out address must be an HTTPS URL with a public host name, without port, userinfo or fragment.",
    );
    RedirectUri::parse(value.clone(), ClientType::Confidential).map_err(|_| INVALID)?;
    let url = url::Url::parse(&value).map_err(|_| INVALID)?;
    if private_addresses || outbound::named_origin(&url) {
        Ok(value)
    } else {
        Err(INVALID)
    }
}

/// Everything a delivery needs. It has no user interface and authorizes nobody.
pub(crate) struct Courier {
    pool: PgPool,
    oauth: Arc<OAuthState>,
    http: reqwest::Client,
    /// Replaces `https://` in tests.
    #[cfg(test)]
    stand_in: Option<String>,
}

struct Message {
    id: Uuid,
    /// Counts claims, so a server that lost its claim cannot change the message.
    attempts: i32,
    subject: Uuid,
    client: Uuid,
    address: String,
    now: i64,
}

impl FromRow<'_, PgRow> for Message {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            attempts: row.try_get("attempts")?,
            subject: row.try_get("subject")?,
            client: row.try_get("client")?,
            address: row.try_get("address")?,
            now: row.try_get("now")?,
        })
    }
}

#[derive(Serialize)]
struct LogoutClaims<'a> {
    iss: &'a str,
    sub: Uuid,
    aud: Uuid,
    iat: i64,
    exp: i64,
    jti: Uuid,
    events: Events,
}

/// The member that makes the token a logout token; its value is an empty object.
#[derive(Default, Serialize)]
struct Events {
    #[serde(rename = "http://schemas.openid.net/event/backchannel-logout")]
    logout: Empty,
}

#[derive(Default, Serialize)]
struct Empty {}

impl Courier {
    pub(crate) fn new(pool: PgPool, oauth: Arc<OAuthState>) -> Result<Self> {
        let private = oauth.config.logout_private_addresses;
        Ok(Self {
            pool,
            oauth,
            http: outbound::client_for_entered(REQUEST_TIMEOUT, private)
                .build()
                .context("sign-out client")?,
            #[cfg(test)]
            stand_in: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_tests(
        pool: PgPool,
        oauth: Arc<OAuthState>,
        stand_in: String,
    ) -> Result<Self> {
        Self::for_tests_with_timeout(pool, oauth, stand_in, Duration::from_millis(500))
    }

    #[cfg(test)]
    pub(crate) fn for_tests_with_timeout(
        pool: PgPool,
        oauth: Arc<OAuthState>,
        stand_in: String,
        timeout: Duration,
    ) -> Result<Self> {
        let http = outbound::client(timeout).https_only(false);
        Ok(Self {
            pool,
            oauth,
            http: http.build()?,
            stand_in: Some(stand_in),
        })
    }

    /// Delivers until told to stop. A claimed message that is cut off comes back by itself.
    pub(crate) fn spawn(self, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        TASKS.started("sign_out_messages");
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(POLL_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let courier = Arc::new(self);
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    _ = interval.tick() => {}
                }
                tokio::select! {
                    () = cancel.cancelled() => break,
                    () = courier.deliver_all() => {}
                }
            }
        })
    }

    async fn deliver_all(self: &Arc<Self>) {
        if let Err(error) = self.expire().await {
            error!("Could not delete old sign-out messages: {error}");
        }
        if let Err(error) = self.deliver_due().await {
            error!("Could not deliver sign-out messages: {error:#}");
        }
    }

    /// Delivers everything that is due and returns how much that was. A free place goes to the
    /// next message at once, so nobody waits for an application that does not answer. Messages
    /// that cannot be signed wait until their claim ends.
    pub(crate) async fn deliver_due(self: &Arc<Self>) -> Result<usize> {
        let mut deliveries = JoinSet::new();
        // Clients with messages under way, and how many.
        let mut busy: HashMap<Uuid, usize> = HashMap::new();
        let mut size = 0;
        loop {
            let claimed = self
                .claim(BATCH.saturating_sub(deliveries.len()), &busy)
                .await?;
            if !claimed.is_empty() {
                size += claimed.len();
                let key = Arc::new(self.oauth.signing_key().await?);
                for message in claimed {
                    *busy.entry(message.client).or_default() += 1;
                    let (courier, key) = (Arc::clone(self), Arc::clone(&key));
                    deliveries.spawn(async move { courier.attempt(&key, &message).await });
                }
            }
            // Here and not at the end, which many messages can put off for long.
            TASKS.succeeded("sign_out_messages");
            // The next claim can find something new only when a client has all its places back.
            loop {
                let Some(finished) = deliveries.join_next().await else {
                    return Ok(size);
                };
                let client = finished.context("sign-out delivery")??;
                let left = busy.get(&client).map_or(0, |count| count.saturating_sub(1));
                if left == 0 {
                    busy.remove(&client);
                    break;
                }
                busy.insert(client, left);
            }
        }
    }

    /// Tries one message, notes the result and returns its client.
    async fn attempt(
        &self,
        key: &super::oidc::SigningKey,
        message: &Message,
    ) -> Result<Uuid, sqlx::Error> {
        let delivered = self.deliver(key, message).await;
        if let Err(error) = &delivered {
            warn!(client_id = %message.client, attempt = message.attempts,
                "A sign-out message was not accepted: {error:#}");
        }
        self.finish(message, delivered.is_ok()).await?;
        Ok(message.client)
    }

    /// Takes messages that are due, a few for each client in a random order of clients. Several
    /// messages about the same person for the same client become one. Clients that are `busy` with
    /// earlier ones are left out.
    async fn claim(
        &self,
        places: usize,
        busy: &HashMap<Uuid, usize>,
    ) -> Result<Vec<Message>, sqlx::Error> {
        let busy: Vec<Uuid> = busy.keys().copied().collect();
        let mut tx = service_utils::database::begin(&self.pool).await?;
        let mut claimed: Vec<Message> = sqlx::query_as(
            "WITH due AS MATERIALIZED (
                 SELECT m.id, c.client_id AS client, c.backchannel_logout_uri AS address
                 FROM (SELECT id, client_id, backchannel_logout_uri FROM oauth_clients
                     WHERE backchannel_logout_uri IS NOT NULL AND client_id <> ALL($4)
                     ORDER BY random()) c
                 CROSS JOIN LATERAL (SELECT q.id FROM oauth_logout_messages q
                     WHERE q.client_id = c.id AND q.next_attempt_at <= statement_timestamp()
                     ORDER BY q.next_attempt_at, q.id LIMIT $2 FOR UPDATE SKIP LOCKED) m
                 LIMIT $1)
             UPDATE oauth_logout_messages q SET attempts = q.attempts + 1,
                 next_attempt_at = clock_timestamp() + make_interval(secs => $3)
             FROM due WHERE q.id = due.id
             RETURNING q.id, q.attempts, q.subject, due.client, due.address,
                 floor(EXTRACT(EPOCH FROM clock_timestamp()))::bigint AS now",
        )
        .bind(i64::try_from(places).unwrap_or(i64::MAX))
        .bind(PER_CLIENT)
        .bind(f64::from(CLAIM_SECONDS))
        .bind(&busy)
        .fetch_all(&mut *tx)
        .await?;
        if !claimed.is_empty() {
            let ids: Vec<Uuid> = claimed.iter().map(|message| message.id).collect();
            // Each of these was committed before this claim, so the claimed message covers it. The
            // newest stays, because its day to be delivered ends last.
            let covered: Vec<Uuid> = sqlx::query_scalar(
                "DELETE FROM oauth_logout_messages WHERE id IN (
                     SELECT q.id FROM oauth_logout_messages q
                     JOIN oauth_logout_messages k ON k.client_id = q.client_id
                         AND k.subject = q.subject
                         AND (q.created_at, q.id) < (k.created_at, k.id)
                     WHERE k.id = ANY($1)
                     FOR UPDATE OF q SKIP LOCKED) RETURNING id",
            )
            .bind(&ids)
            .fetch_all(&mut *tx)
            .await?;
            claimed.retain(|message| !covered.contains(&message.id));
        }
        tx.commit().await?;
        Ok(claimed)
    }

    async fn deliver(&self, key: &super::oidc::SigningKey, message: &Message) -> Result<()> {
        // The option may have changed since the address was stored.
        validate_uri(
            message.address.clone(),
            self.oauth.config.logout_private_addresses,
        )
        .map_err(|_| anyhow::anyhow!("the sign-out address is not allowed"))?;
        let token = self
            .oauth
            .sign_jwt(
                key,
                "logout+jwt",
                &LogoutClaims {
                    iss: &self.oauth.config.issuer,
                    sub: message.subject,
                    aud: message.client,
                    iat: message.now,
                    exp: message.now + TOKEN_SECONDS,
                    // A new one each time: an application that remembers IDs may have refused the
                    // last attempt halfway.
                    jti: Uuid::new_v4(),
                    events: Events::default(),
                },
            )
            .await?;
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("logout_token", token.expose_secret())
            .finish();
        let response = self
            .http
            .post(self.address(&message.address))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        // The body is not read. 204 is what some frameworks make of an empty 200.
        let status = response.status().as_u16();
        ensure!(matches!(status, 200 | 204), "HTTP {status}");
        Ok(())
    }

    /// Deletes a delivered message, or plans the next attempt: after 10 seconds, and then twice as
    /// long each time up to an hour.
    async fn finish(&self, message: &Message, delivered: bool) -> Result<(), sqlx::Error> {
        let query = if delivered {
            "DELETE FROM oauth_logout_messages WHERE id = $1 AND attempts = $2"
        } else {
            "UPDATE oauth_logout_messages SET next_attempt_at = clock_timestamp()
                 + make_interval(secs => LEAST(3600, 10 * power(2, LEAST(attempts, 12) - 1)))
             WHERE id = $1 AND attempts = $2"
        };
        sqlx::query(query)
            .bind(message.id)
            .bind(message.attempts)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Gives up on messages that are a day old. By then every token they were about has expired.
    async fn expire(&self) -> Result<(), sqlx::Error> {
        let missed: Vec<(Option<Uuid>, i64)> = sqlx::query_as(
            "WITH old AS (DELETE FROM oauth_logout_messages WHERE id IN (
                 SELECT id FROM oauth_logout_messages
                 WHERE created_at < statement_timestamp() - INTERVAL '1 day'
                 LIMIT 1000 FOR UPDATE SKIP LOCKED) RETURNING client_id)
             SELECT c.client_id, count(*) FROM old LEFT JOIN oauth_clients c ON c.id = old.client_id
             GROUP BY c.client_id",
        )
        .fetch_all(&self.pool)
        .await?;
        for (client, messages) in missed {
            warn!(client_id = ?client, messages, "An application missed sign-out messages");
        }
        Ok(())
    }

    #[cfg(not(test))]
    fn address(&self, address: &str) -> String {
        let _ = self;
        address.to_owned()
    }

    #[cfg(test)]
    fn address(&self, address: &str) -> String {
        self.stand_in.as_ref().map_or_else(
            || address.to_owned(),
            |stand_in| address.replacen("https://", &format!("{stand_in}/"), 1),
        )
    }
}
