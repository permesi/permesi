//! Shared rate limiting for unauthenticated authentication flows.
//!
//! Production checks use `PostgreSQL` so limits are enforced consistently across
//! replicas, and any storage failure fails closed. Tests can use the explicit
//! no-op backend where throttling is outside the behavior under test.
//!
//! Subjects (client IPs and normalized emails) are stored only as HMAC-SHA256
//! tags under a [`SubjectKey`] derived from an OpenBao-held server secret. A plain
//! hash would not protect them: the IPv4 space and likely email addresses are
//! small enough to enumerate, so anyone reading `auth_rate_limits` could recover
//! who attempted to log in. The key is identical on every replica, so counters
//! stay shared, and it never leaves process memory.
//!
//! A network that goes over its limit again and again waits longer each time, so a script left
//! running overnight gets little done. The first block ends with the window. The next ones last
//! 3, 6, 12 and then 24 windows, up to a configured longest block. A day without going over
//! starts again from the first. Asking during a block neither extends it nor writes anything,
//! so one impatient person can't lock out a shared office. Only networks are treated this way:
//! anyone can name somebody else's account, and a growing block on it would keep the owner out.
//!
//! An operator can raise the limits of a network or a provider for a while, see `network_limits`.
//! That multiplies the network's attempts for the same actions whose blocks grow, and nothing
//! else: password guesses on one account, mails per day and the OAuth endpoints keep their limits.

use super::{known_browser::Budget, network_limits, registration::MailQuota, utils::Client};
use axum::{
    http::{HeaderValue, StatusCode, header::RETRY_AFTER},
    response::{IntoResponse, Response},
};
use hmac::{Hmac, KeyInit, Mac};
use service_utils::work_limit::{client_network, client_site};
use sha2::Sha256;
use sqlx::{PgPool, types::ipnetwork::IpNetwork};
use std::{fmt, net::IpAddr};
use tracing::error;

#[derive(Clone, Copy, Debug)]
pub enum RateLimitAction {
    Reauthenticate,
    PasskeyLogin,
    ProviderLogin,
    WebauthnEnrollment,
    MfaVerification,
    Signup,
    Login,
    VerifyEmail,
    ResendVerification,
    PasswordResetRequest,
    PasswordResetStart,
    PasswordResetFinish,
    MfaRecovery,
    Authorize,
    TokenExchange,
    /// Token requests of machines from one network.
    MachineToken,
    /// Token requests of one machine, counted after it proved itself.
    MachineTokenClient,
    TokenRevocation,
    Introspection,
    IntrospectionProof,
    UserInfo,
    JwksRefresh,
    ClientCredentials,
    ClientCredentialRevocation,
    AvatarUpload,
    /// An operator lets this server read another one.
    ProviderCheck,
}

impl RateLimitAction {
    /// Whether repeated abuse blocks the network for longer. This covers what a stranger can
    /// start as often as they like. What needs a live challenge or a mailed link is not here: a
    /// long block caused by a neighbour could outlast it and strand somebody halfway.
    /// Applications exchanging tokens send all their users from one address, and signed-in
    /// people prove who they are.
    const fn grows(self) -> bool {
        matches!(
            self,
            Self::Signup
                | Self::Login
                | Self::PasskeyLogin
                | Self::ProviderLogin
                | Self::ResendVerification
                | Self::PasswordResetRequest
        )
    }

    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Reauthenticate => "reauthenticate",
            Self::PasskeyLogin => "passkey_login",
            Self::ProviderLogin => "provider_login",
            Self::WebauthnEnrollment => "webauthn_enrollment",
            Self::MfaVerification => "mfa_verification",
            Self::Signup => "signup",
            Self::Login => "login",
            Self::VerifyEmail => "verify_email",
            Self::ResendVerification => "resend_verification",
            Self::PasswordResetRequest => "password_reset_request",
            Self::PasswordResetStart => "password_reset_start",
            Self::PasswordResetFinish => "password_reset_finish",
            Self::MfaRecovery => "mfa_recovery",
            Self::Authorize => "authorize",
            Self::TokenExchange => "token_exchange",
            Self::MachineToken => "machine_token",
            Self::MachineTokenClient => "machine_token_client",
            Self::TokenRevocation => "token_revocation",
            Self::Introspection => "introspection",
            Self::IntrospectionProof => "introspection_proof",
            Self::UserInfo => "userinfo",
            Self::JwksRefresh => "jwks_refresh",
            Self::AvatarUpload => "avatar_upload",
            Self::ProviderCheck => "provider_check",
            Self::ClientCredentials => "client_credentials_management",
            Self::ClientCredentialRevocation => "client_credentials_revocation",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum RateLimitDecision {
    Allowed,
    /// Over the limit, with the seconds until the caller may try again.
    Limited(i64),
    Unavailable,
}

/// Compares the outcome only, never the time left.
impl PartialEq for RateLimitDecision {
    fn eq(&self, other: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }
}

impl Eq for RateLimitDecision {}

/// A refused attempt as the caller sees it. The time left counts attempts, not accounts: it is
/// the same whether or not the address they named is registered.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Refusal {
    status: StatusCode,
    retry_after: Option<i64>,
    /// The whole network is over its limit, which an operator can raise.
    raisable: bool,
}

impl Refusal {
    pub(crate) const UNAVAILABLE: Self = Self {
        status: StatusCode::SERVICE_UNAVAILABLE,
        retry_after: None,
        raisable: false,
    };

    pub(super) const fn limited(seconds: i64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            retry_after: Some(seconds),
            raisable: false,
        }
    }

    /// Whether a limit refused the attempt, and not a failing dependency.
    pub(super) const fn is_limit(self) -> bool {
        self.retry_after.is_some()
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let mut response = (self.status, "Rate limited").into_response();
        if let Some(seconds) = self.retry_after {
            response
                .headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(seconds.max(1)));
        }
        if self.raisable {
            response
                .headers_mut()
                .insert(network_limits::RAISABLE, HeaderValue::from_static("1"));
        }
        response
    }
}

impl RateLimitDecision {
    /// Replaces the time left by the longest it can be.
    const fn without_time(self, window_seconds: i64) -> Self {
        match self {
            Self::Limited(_) => Self::Limited(window_seconds),
            other => other,
        }
    }

    /// Every non-allowed result denies admission; dependency failure is distinct from abuse.
    pub(crate) const fn denial_status(self) -> Option<axum::http::StatusCode> {
        match self {
            Self::Allowed => None,
            Self::Limited(_) => Some(axum::http::StatusCode::TOO_MANY_REQUESTS),
            Self::Unavailable => Some(axum::http::StatusCode::SERVICE_UNAVAILABLE),
        }
    }

    /// As `denial_status`, as a response that says when to try again.
    pub(crate) const fn refusal(self) -> Option<Refusal> {
        match self {
            Self::Allowed => None,
            Self::Limited(seconds) => Some(Refusal::limited(seconds)),
            Self::Unavailable => Some(Refusal::UNAVAILABLE),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RateLimitConfig {
    window_seconds: i64,
    ip_attempts: i64,
    account_attempts: i64,
    account_total: i64,
    longest_block: i64,
}

impl RateLimitConfig {
    #[must_use]
    pub const fn new(window_seconds: i64, ip_attempts: i64, account_attempts: i64) -> Self {
        Self {
            window_seconds,
            ip_attempts,
            account_attempts,
            account_total: account_attempts,
            longest_block: 0,
        }
    }

    /// Lets blocks of a network grow up to this many seconds. Without it every block ends with
    /// the window.
    #[must_use]
    pub const fn with_longest_block(mut self, seconds: i64) -> Self {
        self.longest_block = seconds;
        self
    }

    /// Password guesses against one account from all networks together. Without it the total
    /// equals the limit of a single network.
    #[must_use]
    pub const fn with_account_total(mut self, account_total: i64) -> Self {
        self.account_total = account_total;
        self
    }
}

type HmacSha256 = Hmac<Sha256>;

/// Domain label that separates the rate-limit key from the secret's primary use.
const SUBJECT_KEY_LABEL: &[u8] = b"permesi/auth-rate-limit/subject-key/v1";

/// Secret key for rate-limit subject tags; its `Debug` output is redacted.
#[derive(Clone)]
pub struct SubjectKey([u8; 32]);

impl SubjectKey {
    /// Derive the key as `HMAC-SHA256(secret, label)`, so it is independent of any
    /// other use of `secret` (the OPAQUE server seed in production).
    ///
    /// # Errors
    /// Returns an error if the HMAC key cannot be initialized.
    pub fn derive(secret: &[u8]) -> anyhow::Result<Self> {
        mac(secret, SUBJECT_KEY_LABEL)
            .map(Self)
            .ok_or_else(|| anyhow::anyhow!("failed to derive the rate-limit subject key"))
    }

    /// Keyed tag stored in place of the raw subject.
    pub(crate) fn tag(&self, subject: &str) -> Option<[u8; 32]> {
        mac(&self.0, subject.as_bytes())
    }
}

impl fmt::Debug for SubjectKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SubjectKey(<redacted>)")
    }
}

/// `HMAC-SHA256(key, message)`; HMAC accepts any key length, so `None` is not expected.
fn mac(key: &[u8], message: &[u8]) -> Option<[u8; 32]> {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key).ok()?;
    mac.update(message);
    Some(mac.finalize().into_bytes().into())
}

#[derive(Clone, Debug)]
enum Backend {
    #[cfg(test)]
    Noop,
    Postgres {
        pool: PgPool,
        config: RateLimitConfig,
        key: SubjectKey,
    },
}

/// Rate limiter used by authentication handlers.
///
/// The `PostgreSQL` backend atomically increments fixed-window counters and
/// treats database failures as limited so an outage cannot disable protection.
#[derive(Clone, Debug)]
pub struct RateLimiter {
    backend: Backend,
}

impl RateLimiter {
    /// Reuses the verified subject key/shared storage with an independent protocol policy.
    /// This grants no authority and does not alter login or other action budgets.
    pub(crate) fn configured(&self, policy: RateLimitConfig) -> Self {
        let backend = match &self.backend {
            #[cfg(test)]
            Backend::Noop => Backend::Noop,
            Backend::Postgres { pool, key, .. } => Backend::Postgres {
                pool: pool.clone(),
                key: key.clone(),
                config: policy,
            },
        };
        Self { backend }
    }

    const fn window_seconds(&self) -> i64 {
        match &self.backend {
            #[cfg(test)]
            Backend::Noop => 1,
            Backend::Postgres { config, .. } => config.window_seconds,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub const fn noop() -> Self {
        Self {
            backend: Backend::Noop,
        }
    }

    /// Build the shared `PostgreSQL` limiter; subjects are tagged with `key`.
    #[must_use]
    pub fn postgres(pool: PgPool, config: RateLimitConfig, key: SubjectKey) -> Self {
        Self {
            backend: Backend::Postgres { pool, config, key },
        }
    }

    /// Count an IP attempt for an action and return whether it may proceed.
    /// An IPv6 `/64` counts as one client, because its owner can use every address in it. The
    /// `/48` around it gets ten times as much: one customer can hold all its 65,536 networks.
    ///
    /// A missing client IP shares a sentinel bucket rather than bypassing the
    /// IP limit. Deployments must still sanitize forwarding headers at the
    /// trusted reverse-proxy boundary.
    pub async fn check_ip(&self, ip: Option<&str>, action: RateLimitAction) -> RateLimitDecision {
        self.count_client(&Client::from_ip(ip), action).await
    }

    /// As [`Self::check_ip`], for the actions a stranger can automate. A network that goes over
    /// its limit is listed for the operators with the country and provider the proxy reported,
    /// and the refusal says that they can raise it.
    pub(crate) async fn check_client(
        &self,
        client: &Client,
        action: RateLimitAction,
    ) -> Option<Refusal> {
        let mut refused = self.count_client(client, action).await.refusal()?;
        refused.raisable = refused.is_limit() && action.grows() && client.ip().is_some();
        Some(refused)
    }

    async fn count_client(&self, client: &Client, action: RateLimitAction) -> RateLimitDecision {
        let ip = client.ip();
        let own = self
            .check_network(client, 64, &client_subject(ip), action, |config| {
                config.ip_attempts
            })
            .await;
        let ipv6 = ip
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .is_some_and(|address| address.to_canonical().is_ipv6());
        if own != RateLimitDecision::Allowed || !ipv6 {
            return own;
        }
        let site = format!("site:{}", subject(ip, client_site));
        self.check_network(client, 48, &site, action, |config| {
            config.ip_attempts.saturating_mul(10)
        })
        .await
    }

    /// Counts one attempt of a network, whose blocks may grow. Clients without an address share
    /// one bucket, so theirs never do.
    async fn check_network(
        &self,
        client: &Client,
        ipv6_prefix: u8,
        subject: &str,
        action: RateLimitAction,
        limit: impl FnOnce(RateLimitConfig) -> i64,
    ) -> RateLimitDecision {
        let network = client
            .ip()
            .filter(|_| action.grows())
            .and_then(|ip| network_limits::counted_network(ip, ipv6_prefix));
        self.check_growing("ip", subject, action, limit, network.map(|n| (n, client)))
            .await
    }

    /// Whether this client's network sent at most `most` requests of these kinds in their current
    /// windows, all kinds together. The `/48` around an IPv6 client may have sent ten times as
    /// many, as in [`Self::check_ip`]. It counts nothing itself.
    pub(super) async fn sent_at_most(
        &self,
        client: &Client,
        actions: &[RateLimitAction],
        most: i64,
    ) -> anyhow::Result<bool> {
        let (pool, key) = match &self.backend {
            #[cfg(test)]
            Backend::Noop => return Ok(true),
            Backend::Postgres { pool, key, .. } => (pool, key),
        };
        let site = format!("site:{}", subject(client.ip(), client_site));
        let tag = |subject: &str| {
            key.tag(subject)
                .ok_or_else(|| anyhow::anyhow!("rate-limit subject tag failed"))
        };
        let actions: Vec<&str> = actions.iter().map(|action| action.as_str()).collect();
        Ok(sqlx::query_scalar(
            "SELECT COALESCE(sum(attempts) FILTER (WHERE subject_hash=$1),0) <= $4
                AND COALESCE(sum(attempts) FILTER (WHERE subject_hash=$2),0) <= $4 * 10
             FROM auth_rate_limits WHERE dimension='ip' AND subject_hash IN ($1,$2)
                AND action=ANY($3) AND expires_at > clock_timestamp()",
        )
        .bind(tag(&client_subject(client.ip()))?.as_slice())
        .bind(tag(&site)?.as_slice())
        .bind(actions)
        .bind(most)
        .fetch_one(pool)
        .await?)
    }

    /// Ends the current block of one listed network for one action, as part of the operator's
    /// transaction, and forgets how often it was blocked before. Call it before touching
    /// `network_blocks`: an attempt that goes over the limit locks the two in that order.
    pub(super) async fn forget_blocks(
        &self,
        tx: &mut sqlx::PgConnection,
        blocks: &[(IpNetwork, String)],
    ) -> Result<(), sqlx::Error> {
        let key = match &self.backend {
            #[cfg(test)]
            Backend::Noop => return Ok(()),
            Backend::Postgres { key, .. } => key,
        };
        let (tags, actions): (Vec<Vec<u8>>, Vec<&str>) = blocks
            .iter()
            .filter_map(|(network, action)| {
                let tag = key.tag(&listed_subject(*network))?;
                Some((tag.to_vec(), action.as_str()))
            })
            .unzip();
        sqlx::query(
            "DELETE FROM auth_rate_limits r USING unnest($1::bytea[],$2::text[]) AS b(tag, action)
             WHERE r.dimension='ip' AND r.subject_hash=b.tag AND r.action=b.action",
        )
        .bind(tags)
        .bind(actions)
        .execute(tx)
        .await?;
        Ok(())
    }

    /// Count a normalized account identifier attempt for an action.
    pub async fn check_email(&self, email: &str, action: RateLimitAction) -> RateLimitDecision {
        self.check("account", email, action, |config| config.account_attempts)
            .await
    }

    /// Count one evaluation of an account's OPRF key, worth one password guess, and return the
    /// share that paid for it. Every endpoint that evaluates the key draws on these budgets, so
    /// they cannot be combined into extra guesses.
    ///
    /// Each network and each known browser has its own share, so a stranger who names somebody's
    /// account uses up the stranger's share and not the owner's. The total bounds guessing from
    /// many networks. It is charged only after the share allowed the attempt: otherwise one
    /// network could spend it.
    pub(crate) async fn admit_password_guess(
        &self,
        budgets: Vec<Budget>,
    ) -> Result<String, Refusal> {
        let mut wait: Option<i64> = None;
        for budget in budgets {
            let mut decision = self
                .check("ip", &budget.share, RateLimitAction::Login, |config| {
                    config.account_attempts
                })
                .await;
            if decision == RateLimitDecision::Allowed {
                // Others charge the total too, so when it frees up would tell a stranger when
                // somebody last tried. The answer is a whole window instead.
                decision = self
                    .check("account", &budget.total, RateLimitAction::Login, |config| {
                        config.account_total
                    })
                    .await
                    .without_time(self.window_seconds());
            }
            match decision {
                RateLimitDecision::Allowed => return Ok(budget.share),
                RateLimitDecision::Limited(seconds) => {
                    wait = Some(wait.map_or(seconds, |least| least.min(seconds)));
                }
                RateLimitDecision::Unavailable => return Err(Refusal::UNAVAILABLE),
            }
        }
        Err(Refusal::limited(wait.unwrap_or(1)))
    }

    /// Count one verification mail against the day's quota of the client's network and of the
    /// mailbox. Without it a few networks could fill the outbox and stop everybody's signup, or
    /// bury one mailbox. It is charged before the account is looked up, so the answer says
    /// nothing about the address. An IPv6 client counts by its `/48`: over a day, somebody who
    /// has one could otherwise use every `/64` in it.
    pub(super) async fn admit_signup_mail(
        &self,
        client: Option<&str>,
        mailbox: &str,
        quota: MailQuota,
    ) -> RateLimitDecision {
        let network = format!("signup-mail:{}", subject(client, client_site));
        let mailbox = format!("signup-mail:{mailbox}");
        self.admit_mail(RateLimitAction::Signup, &network, &mailbox, quota)
            .await
    }

    /// Count one password reset request against the day's quota of the client's network, and of
    /// that network for this mailbox. There is no total per mailbox: strangers could use it up
    /// and keep the owner from recovering the account. What reaches one mailbox from many networks
    /// is bounded instead by the rule that a working link is not replaced.
    pub(super) async fn admit_reset_mail(
        &self,
        client: Option<&str>,
        mailbox: &str,
        quota: MailQuota,
    ) -> RateLimitDecision {
        let network = format!("reset-mail:{}", subject(client, client_site));
        let mailbox = format!("{network}:{mailbox}");
        self.admit_mail(
            RateLimitAction::PasswordResetRequest,
            &network,
            &mailbox,
            quota,
        )
        .await
    }

    /// Charge the network first, so that a refused one leaves the mailbox budget alone.
    async fn admit_mail(
        &self,
        action: RateLimitAction,
        network: &str,
        mailbox: &str,
        quota: MailQuota,
    ) -> RateLimitDecision {
        let daily = self.configured(RateLimitConfig::new(86_400, quota.network, quota.mailbox));
        match daily
            .check("ip", network, action, |config| config.ip_attempts)
            .await
        {
            RateLimitDecision::Allowed => daily.check_email(mailbox, action).await,
            refused => refused,
        }
    }

    async fn check(
        &self,
        dimension: &'static str,
        subject: &str,
        action: RateLimitAction,
        limit: impl FnOnce(RateLimitConfig) -> i64,
    ) -> RateLimitDecision {
        self.check_growing(dimension, subject, action, limit, None)
            .await
    }

    async fn check_growing(
        &self,
        dimension: &'static str,
        subject: &str,
        action: RateLimitAction,
        limit: impl FnOnce(RateLimitConfig) -> i64,
        network: Option<(IpNetwork, &Client)>,
    ) -> RateLimitDecision {
        let (pool, config, key) = match &self.backend {
            #[cfg(test)]
            Backend::Noop => return RateLimitDecision::Allowed,
            Backend::Postgres { pool, config, key } => (pool, config, key),
        };

        let Some(subject_hash) = key.tag(subject) else {
            error!(dimension, "rate-limit subject tag failed; failing closed");
            return RateLimitDecision::Unavailable;
        };
        let limit = limit(*config);
        let longest = if network.is_some() {
            config.longest_block
        } else {
            0
        };
        // One statement counts and lists the block, so there is never one without the other.
        let counted: Result<Option<(bool, i64)>, _> = sqlx::query_as(COUNT_ATTEMPT)
            .bind(dimension)
            .bind(subject_hash.as_slice())
            .bind(action.as_str())
            .bind(config.window_seconds)
            .bind(limit)
            .bind(longest)
            .bind(network.map(|(network, _)| network))
            .bind(network.and_then(|(_, client)| client.asn()))
            .bind(network.and_then(|(_, client)| client.country()))
            .fetch_optional(pool)
            .await;
        let decision = match counted {
            Ok(Some((true, _))) => Ok(RateLimitDecision::Allowed),
            Ok(Some((false, seconds))) => Ok(RateLimitDecision::Limited(seconds)),
            // Already over the limit, so nothing was counted. A new statement also sees a block
            // that was decided while this attempt waited for it.
            Ok(None) => sqlx::query_scalar(TIME_LEFT)
                .bind(dimension)
                .bind(subject_hash.as_slice())
                .bind(action.as_str())
                .bind(limit)
                .bind(network.map(|(network, _)| network))
                .bind(network.and_then(|(_, client)| client.asn()))
                .fetch_optional(pool)
                .await
                .map(|seconds| RateLimitDecision::Limited(seconds.unwrap_or(1))),
            Err(error) => Err(error),
        };
        decision.unwrap_or_else(|_| {
            error!(
                dimension,
                action = action.as_str(),
                "authentication rate-limit check failed closed"
            );
            RateLimitDecision::Unavailable
        })
    }
}

/// The seconds until a refused subject may try again. A window that somebody opened since the
/// block ended is not the one that refused the attempt, so it finds no row.
const TIME_LEFT: &str = r"
    SELECT ceil(extract(epoch FROM r.expires_at - clock_timestamp()))::bigint
    FROM auth_rate_limits r
    WHERE r.dimension = $1 AND r.subject_hash = $2 AND r.action = $3
        AND r.expires_at > clock_timestamp()
        AND r.attempts > LEAST($4::bigint, 900000000000000000) * COALESCE((
            SELECT max(factor) FROM network_limits
            WHERE $5::inet IS NOT NULL AND expires_at > clock_timestamp()
                AND (network >>= $5::inet OR asn = $6::bigint)
        ), 1)
";

/// Counts one attempt and returns whether it is allowed, with the seconds left. The attempt that
/// goes over the limit decides how long the block lasts; `blocked_until` remembers it for a day
/// and the network is listed for the operators, always in this order: the counter, then the
/// list. While the subject stays over the limit nothing is written and no row comes back.
///
/// `$7` and `$8` are the network and provider an operator may have raised the limit for. It is
/// looked up here so that every replica counts against the same number from the next attempt on.
/// When a raised limit ends, a count can already be past the normal one: the next attempt is then
/// the one that goes over.
const COUNT_ATTEMPT: &str = r"
    WITH allowed AS (
        -- The product must fit: ten times the largest number here does.
        SELECT LEAST($5::bigint, 900000000000000000) * COALESCE((
            SELECT max(factor) FROM network_limits
            WHERE $7::inet IS NOT NULL AND expires_at > clock_timestamp()
                AND (network >>= $7::inet OR asn = $8::bigint)
        ), 1) AS most
    ), counted AS (
    INSERT INTO auth_rate_limits AS r (dimension, subject_hash, action, attempts, expires_at)
    VALUES ($1, $2, $3, 1, clock_timestamp() + ($4 * INTERVAL '1 second'))
    ON CONFLICT (dimension, subject_hash, action) DO UPDATE
    SET (attempts, expires_at, strikes, blocked_until) = (
        SELECT
            CASE WHEN counted.ended THEN 1 ELSE r.attempts + 1 END,
            CASE WHEN counted.ended THEN clock_timestamp() + ($4 * INTERVAL '1 second') ELSE step.until END,
            CASE WHEN step.blocks THEN counted.strike ELSE r.strikes END,
            CASE WHEN step.blocks THEN step.until ELSE r.blocked_until END
        FROM (SELECT
            r.expires_at <= clock_timestamp() AS ended,
            r.expires_at > clock_timestamp() AND $6 > 0 AND r.attempts >= (SELECT most FROM allowed) AS crosses,
            CASE WHEN r.blocked_until > clock_timestamp() - INTERVAL '1 day'
                THEN LEAST(r.strikes + 1, 5) ELSE 1 END AS strike
        ) counted,
        LATERAL (SELECT counted.crosses AS blocks, CASE WHEN counted.crosses
            THEN GREATEST(r.expires_at, clock_timestamp()
                + LEAST($4 * (ARRAY[0, 3, 6, 12, 24])[counted.strike], $6) * INTERVAL '1 second')
            ELSE r.expires_at END AS until
        ) step
    )
    WHERE r.expires_at <= clock_timestamp() OR r.attempts <= (SELECT most FROM allowed)
        OR ($6 > 0 AND r.blocked_until IS DISTINCT FROM r.expires_at)
    RETURNING attempts <= (SELECT most FROM allowed) AS passes, expires_at, strikes
    ), listed AS (
        INSERT INTO network_blocks AS b (network, action, country, asn, times, blocked_until)
        SELECT $7::inet, $3, $9, $8::bigint, GREATEST(strikes, 1), expires_at
        FROM counted WHERE $7::inet IS NOT NULL AND NOT passes
        ON CONFLICT (network, action) DO UPDATE SET
            country = COALESCE(EXCLUDED.country, b.country), asn = COALESCE(EXCLUDED.asn, b.asn),
            times = EXCLUDED.times, blocked_at = EXCLUDED.blocked_at,
            blocked_until = EXCLUDED.blocked_until
    )
    SELECT passes, ceil(extract(epoch FROM expires_at - clock_timestamp()))::bigint FROM counted
";

/// The name a client address is counted under, alone or as part of a longer subject.
pub(crate) fn client_subject(ip: Option<&str>) -> String {
    subject(ip, client_network)
}

/// The name a listed network is counted under; see `RateLimiter::check_ip`.
fn listed_subject(network: IpNetwork) -> String {
    match network {
        IpNetwork::V6(site) if site.prefix() == 48 => format!("site:{}", site.network()),
        other => other.network().to_string(),
    }
}

fn subject(ip: Option<&str>, group: fn(IpAddr) -> IpAddr) -> String {
    let ip = ip.unwrap_or("unknown");
    ip.parse()
        .map_or_else(|_| ip.to_owned(), |address| group(address).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_subject_counts_an_ipv6_network_as_one_client() {
        let subject = super::client_subject(Some("2001:db8:0:1::1"));
        assert_eq!(subject, super::client_subject(Some("2001:db8:0:1:ffff::2")));
        assert_ne!(subject, super::client_subject(Some("2001:db8:0:2::1")));
        assert_eq!(super::client_subject(None), "unknown");
    }

    #[tokio::test]
    async fn noop_rate_limiter_allows() {
        let limiter = RateLimiter::noop();
        assert_eq!(
            limiter.check_ip(None, RateLimitAction::Signup).await,
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter
                .check_email("user@example.com", RateLimitAction::Login)
                .await,
            RateLimitDecision::Allowed
        );
    }

    #[tokio::test]
    async fn postgres_rate_limiter_fails_closed_when_unavailable() -> anyhow::Result<()> {
        let pool =
            sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
        pool.close().await;
        let limiter = RateLimiter::postgres(
            pool,
            RateLimitConfig::new(60, 10, 5),
            SubjectKey::derive(b"test secret")?,
        );

        assert_eq!(
            limiter
                .check_email("user@example.com", RateLimitAction::Login)
                .await,
            RateLimitDecision::Unavailable
        );
        Ok(())
    }

    #[test]
    fn subject_tags_are_keyed_and_not_plain_hashes() -> anyhow::Result<()> {
        use sha2::Digest;
        let key = SubjectKey::derive(&[7u8; 32])?;
        let tag = key.tag("user@example.com");

        assert!(tag.is_some());
        assert_eq!(tag, key.tag("user@example.com"));
        assert_ne!(tag, SubjectKey::derive(&[8u8; 32])?.tag("user@example.com"));
        assert_ne!(
            tag.map(|tag| tag.to_vec()),
            Some(Sha256::digest(b"user@example.com").to_vec())
        );
        assert_eq!(format!("{key:?}"), "SubjectKey(<redacted>)");
        Ok(())
    }
}
