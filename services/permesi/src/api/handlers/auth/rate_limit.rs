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

use super::{known_browser::Budget, registration::MailQuota};
use axum::http::StatusCode;
use hmac::{Hmac, KeyInit, Mac};
use service_utils::work_limit::{client_network, client_site};
use sha2::Sha256;
use sqlx::PgPool;
use std::{fmt, net::IpAddr};
use tracing::error;

#[derive(Clone, Copy, Debug)]
pub enum RateLimitAction {
    Reauthenticate,
    PasskeyLogin,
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
    TokenRevocation,
    UserInfo,
    JwksRefresh,
    ClientCredentials,
    ClientCredentialRevocation,
    AvatarUpload,
}

impl RateLimitAction {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Reauthenticate => "reauthenticate",
            Self::PasskeyLogin => "passkey_login",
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
            Self::TokenRevocation => "token_revocation",
            Self::UserInfo => "userinfo",
            Self::JwksRefresh => "jwks_refresh",
            Self::AvatarUpload => "avatar_upload",
            Self::ClientCredentials => "client_credentials_management",
            Self::ClientCredentialRevocation => "client_credentials_revocation",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    Limited,
    Unavailable,
}

impl RateLimitDecision {
    /// Every non-allowed result denies admission; dependency failure is distinct from abuse.
    pub(crate) const fn denial_status(self) -> Option<axum::http::StatusCode> {
        match self {
            Self::Allowed => None,
            Self::Limited => Some(axum::http::StatusCode::TOO_MANY_REQUESTS),
            Self::Unavailable => Some(axum::http::StatusCode::SERVICE_UNAVAILABLE),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RateLimitConfig {
    window_seconds: i64,
    ip_attempts: i64,
    account_attempts: i64,
    account_total: i64,
}

impl RateLimitConfig {
    #[must_use]
    pub const fn new(window_seconds: i64, ip_attempts: i64, account_attempts: i64) -> Self {
        Self {
            window_seconds,
            ip_attempts,
            account_attempts,
            account_total: account_attempts,
        }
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
        let own = self
            .check("ip", &client_subject(ip), action, |config| {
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
        self.check("ip", &site, action, |config| {
            config.ip_attempts.saturating_mul(10)
        })
        .await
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
    ) -> Result<String, StatusCode> {
        for budget in budgets {
            let mut decision = self
                .check("ip", &budget.share, RateLimitAction::Login, |config| {
                    config.account_attempts
                })
                .await;
            if decision == RateLimitDecision::Allowed {
                decision = self
                    .check("account", &budget.total, RateLimitAction::Login, |config| {
                        config.account_total
                    })
                    .await;
            }
            match decision {
                RateLimitDecision::Allowed => return Ok(budget.share),
                RateLimitDecision::Limited => {}
                RateLimitDecision::Unavailable => return Err(StatusCode::SERVICE_UNAVAILABLE),
            }
        }
        Err(StatusCode::TOO_MANY_REQUESTS)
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
        let (pool, config, key) = match &self.backend {
            #[cfg(test)]
            Backend::Noop => return RateLimitDecision::Allowed,
            Backend::Postgres { pool, config, key } => (pool, config, key),
        };

        let Some(subject_hash) = key.tag(subject) else {
            error!(dimension, "rate-limit subject tag failed; failing closed");
            return RateLimitDecision::Unavailable;
        };
        let query = r"
            INSERT INTO auth_rate_limits (
                dimension, subject_hash, action, attempts, expires_at
            )
            VALUES (
                $1, $2, $3, 1, clock_timestamp() + ($4 * INTERVAL '1 second')
            )
            ON CONFLICT (dimension, subject_hash, action) DO UPDATE
            SET attempts = CASE
                    WHEN auth_rate_limits.expires_at <= clock_timestamp() THEN 1
                    ELSE auth_rate_limits.attempts + 1
                END,
                expires_at = CASE
                    WHEN auth_rate_limits.expires_at <= clock_timestamp()
                    THEN clock_timestamp() + ($4 * INTERVAL '1 second')
                    ELSE auth_rate_limits.expires_at
                END
            WHERE auth_rate_limits.expires_at <= clock_timestamp()
                OR auth_rate_limits.attempts <= $5
            RETURNING attempts
        ";

        let limit = limit(*config);
        if let Ok(attempts) = sqlx::query_scalar::<_, i64>(query)
            .bind(dimension)
            .bind(subject_hash.as_slice())
            .bind(action.as_str())
            .bind(config.window_seconds)
            .bind(limit)
            .fetch_optional(pool)
            .await
        {
            // No row: the subject was already over the limit, so nothing was written.
            attempts.map_or(RateLimitDecision::Limited, |attempts| {
                decision_for_attempts(attempts, limit)
            })
        } else {
            error!(
                dimension,
                action = action.as_str(),
                "authentication rate-limit check failed closed"
            );
            RateLimitDecision::Unavailable
        }
    }
}

/// The name a client address is counted under, alone or as part of a longer subject.
pub(crate) fn client_subject(ip: Option<&str>) -> String {
    subject(ip, client_network)
}

fn subject(ip: Option<&str>, group: fn(IpAddr) -> IpAddr) -> String {
    let ip = ip.unwrap_or("unknown");
    ip.parse()
        .map_or_else(|_| ip.to_owned(), |address| group(address).to_string())
}

const fn decision_for_attempts(attempts: i64, limit: i64) -> RateLimitDecision {
    if attempts <= limit {
        RateLimitDecision::Allowed
    } else {
        RateLimitDecision::Limited
    }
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

    #[test]
    fn attempt_after_limit_is_rejected() {
        assert_eq!(decision_for_attempts(10, 10), RateLimitDecision::Allowed);
        assert_eq!(decision_for_attempts(11, 10), RateLimitDecision::Limited);
    }
}
