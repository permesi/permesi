use clap::{
    Arg, ArgMatches, Command,
    builder::{StringValueParser, TypedValueParser},
};
use url::Url;

pub const ARG_FRONTEND_BASE_URL: &str = "frontend-base-url";
pub const ARG_CORS_ALLOWED_ORIGINS: &str = "cors-allowed-origins";
pub const ARG_EMAIL_TOKEN_TTL: &str = "email-token-ttl-seconds";
pub const ARG_EMAIL_RESEND_COOLDOWN: &str = "email-resend-cooldown-seconds";
pub const ARG_SESSION_TTL: &str = "session-ttl-seconds";
/// A browser left behind somewhere must not stay signed in for longer than this.
pub(crate) const MAX_SESSION_TTL: i64 = 30 * 24 * 60 * 60;
pub const ARG_MAX_SESSIONS: &str = "max-sessions-per-account";
/// Generous for one person, and far below what a script would pile up.
pub const DEFAULT_MAX_SESSIONS: i64 = 50;
pub const ARG_KNOWN_BROWSER_TTL: &str = "auth-known-browser-ttl-seconds";

pub const ARG_EMAIL_OUTBOX_POLL: &str = "email-outbox-poll-seconds";
pub const ARG_EMAIL_OUTBOX_BATCH: &str = "email-outbox-batch-size";
pub const ARG_EMAIL_OUTBOX_BACKOFF_BASE: &str = "email-outbox-backoff-base-seconds";
pub const ARG_EMAIL_OUTBOX_BACKOFF_MAX: &str = "email-outbox-backoff-max-seconds";

pub const ARG_OPAQUE_SERVER_ID: &str = "opaque-server-id";
pub const ARG_OPAQUE_LOGIN_TTL: &str = "opaque-login-ttl-seconds";
pub const ARG_OPAQUE_EXCHANGE_TIMEOUT: &str = "opaque-exchange-timeout-ms";
pub const ARG_AUTH_MAX_PENDING_STATES: &str = "auth-max-pending-states";

pub const ARG_AUTH_RATE_LIMIT_WINDOW: &str = "auth-rate-limit-window-seconds";
pub const ARG_AUTH_RATE_LIMIT_IP_ATTEMPTS: &str = "auth-rate-limit-ip-attempts";
pub const ARG_AUTH_RATE_LIMIT_ACCOUNT_ATTEMPTS: &str = "auth-rate-limit-account-attempts";
pub const ARG_AUTH_RATE_LIMIT_ACCOUNT_TOTAL: &str = "auth-rate-limit-account-total";
pub const ARG_AUTH_RATE_LIMIT_LONGEST_BLOCK: &str = "auth-rate-limit-longest-block-seconds";
/// Without an explicit total, this many networks can each use their full share of an account.
pub const NETWORKS_PER_ACCOUNT: i64 = 5;

pub const ARG_PLATFORM_ADMIN_TTL: &str = "platform-admin-ttl-seconds";
/// Accepted operator elevation lifetimes: at least a second, at most 13 hours.
pub const PLATFORM_ADMIN_TTL_RANGE: std::ops::RangeInclusive<i64> = 1..=46_800;
pub const ARG_PLATFORM_RECENT_AUTH: &str = "platform-recent-auth-seconds";

/// Trusted frontend origin and the separately validated base for email links.
#[derive(Debug, Clone)]
pub struct FrontendUrls {
    mail_base: String,
    origin: String,
    host: String,
}

impl FrontendUrls {
    /// Validate the raw prefix before URL parsing could normalize it away.
    pub(crate) fn parse(value: String) -> anyhow::Result<Self> {
        const ORIGIN_ERROR: &str = "frontend base must start with an exact canonical HTTPS origin";
        // The longest route carries a 32-byte token encoded as 43 unpadded base64url bytes.
        const MAX_BASE_BYTES: usize =
            crate::api::email::payload::MAX_LINK_BYTES - "/reset-password#token=".len() - 43;
        anyhow::ensure!(
            value.len() <= MAX_BASE_BYTES,
            "frontend base exceeds mail link capacity"
        );
        let authority_and_path = value
            .strip_prefix("https://")
            .ok_or_else(|| anyhow::anyhow!(ORIGIN_ERROR))?;
        let mut authority = authority_and_path;
        if let Some((raw_authority, path)) = authority_and_path.split_once('/') {
            anyhow::ensure!(
                path.split('/').all(|segment| {
                    !matches!(segment, "" | "." | "..")
                        && segment
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
                }),
                "frontend base path must have nonempty unreserved segments without a trailing slash"
            );
            authority = raw_authority;
        }
        let parsed = Url::parse(&format!("https://{authority}"))
            .map_err(|_| anyhow::anyhow!(ORIGIN_ERROR))?;
        let origin = parsed.origin().ascii_serialization();
        anyhow::ensure!(
            origin.strip_prefix("https://") == Some(authority),
            ORIGIN_ERROR
        );
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!(ORIGIN_ERROR))?;
        Ok(Self {
            mail_base: value,
            origin,
            host: host.to_owned(),
        })
    }

    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) fn mail_base(&self) -> &str {
        &self.mail_base
    }
}

#[derive(Debug, Clone)]
pub struct EmailOutboxOptions {
    pub poll_seconds: u64,
    pub batch_size: usize,
    pub backoff_base_seconds: u64,
    pub backoff_max_seconds: u64,
}

#[derive(Debug, Clone)]
pub struct OpaqueOptions {
    pub server_id: String,
    pub login_ttl_seconds: u64,
    pub exchange_timeout_ms: i64,
}

#[derive(Debug, Clone)]
pub struct RateLimitOptions {
    pub window_seconds: i64,
    pub ip_attempts: i64,
    pub account_attempts: i64,
    /// Unset means [`NETWORKS_PER_ACCOUNT`] times `account_attempts`.
    pub account_total: Option<i64>,
    pub longest_block: i64,
}

#[derive(Debug, Clone)]
pub struct AdminOptions {
    pub ttl_seconds: i64,
    pub recent_auth_seconds: i64,
}

#[derive(Debug, Clone)]
pub struct Options {
    pub frontend_urls: FrontendUrls,
    pub cors_allowed_origins: Vec<String>,
    pub email_token_ttl_seconds: i64,
    pub email_resend_cooldown_seconds: i64,
    pub session_ttl_seconds: i64,
    pub max_sessions: i64,
    pub known_browser_ttl_seconds: i64,
    pub email_outbox: EmailOutboxOptions,
    pub opaque: OpaqueOptions,
    pub max_pending_states: u64,
    pub rate_limit: RateLimitOptions,
    pub admin: AdminOptions,
}

impl Options {
    /// Require compatible cooldown, TTL and retry windows across the independently parsed flags.
    pub(crate) fn check_mail_bounds(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.email_resend_cooldown_seconds < self.email_token_ttl_seconds
                && self.email_outbox.backoff_base_seconds <= self.email_outbox.backoff_max_seconds
                && (1..=100).contains(&self.email_outbox.batch_size),
            "invalid email cooldown, backoff or batch policy"
        );
        Ok(())
    }
    /// Parse auth arguments from matches.
    ///
    /// # Errors
    /// Returns an error if the dispatch matches do not contain a validated frontend base.
    pub fn parse(matches: &ArgMatches) -> anyhow::Result<Self> {
        let frontend_urls = matches
            .try_get_one::<FrontendUrls>(ARG_FRONTEND_BASE_URL)?
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!("missing required argument: --{ARG_FRONTEND_BASE_URL}")
            })?;

        let cors_allowed_origins: Vec<String> = matches
            .get_one::<String>(ARG_CORS_ALLOWED_ORIGINS)
            .map_or_else(Vec::new, |s| {
                s.split(',')
                    .map(|o| o.trim().to_string())
                    .filter(|o| !o.is_empty())
                    .collect()
            });

        Ok(Self {
            frontend_urls,
            cors_allowed_origins,
            email_token_ttl_seconds: matches
                .get_one::<i64>(ARG_EMAIL_TOKEN_TTL)
                .copied()
                .unwrap_or(1800),
            email_resend_cooldown_seconds: matches
                .get_one::<i64>(ARG_EMAIL_RESEND_COOLDOWN)
                .copied()
                .unwrap_or(60),
            session_ttl_seconds: matches
                .get_one::<i64>(ARG_SESSION_TTL)
                .copied()
                .unwrap_or(604_800),
            max_sessions: matches
                .get_one::<i64>(ARG_MAX_SESSIONS)
                .copied()
                .unwrap_or(DEFAULT_MAX_SESSIONS),
            known_browser_ttl_seconds: matches
                .get_one::<i64>(ARG_KNOWN_BROWSER_TTL)
                .copied()
                .unwrap_or(7_776_000),
            email_outbox: EmailOutboxOptions {
                poll_seconds: matches
                    .get_one::<u64>(ARG_EMAIL_OUTBOX_POLL)
                    .copied()
                    .unwrap_or(5),
                batch_size: matches
                    .get_one::<usize>(ARG_EMAIL_OUTBOX_BATCH)
                    .copied()
                    .unwrap_or(10),
                backoff_base_seconds: matches
                    .get_one::<u64>(ARG_EMAIL_OUTBOX_BACKOFF_BASE)
                    .copied()
                    .unwrap_or(5),
                backoff_max_seconds: matches
                    .get_one::<u64>(ARG_EMAIL_OUTBOX_BACKOFF_MAX)
                    .copied()
                    .unwrap_or(300),
            },
            opaque: OpaqueOptions {
                server_id: matches
                    .get_one::<String>(ARG_OPAQUE_SERVER_ID)
                    .cloned()
                    .ok_or_else(|| {
                        anyhow::anyhow!("missing required argument: --{ARG_OPAQUE_SERVER_ID}")
                    })?,
                login_ttl_seconds: matches
                    .get_one::<u64>(ARG_OPAQUE_LOGIN_TTL)
                    .copied()
                    .unwrap_or(300),
                exchange_timeout_ms: matches
                    .get_one::<i64>(ARG_OPAQUE_EXCHANGE_TIMEOUT)
                    .copied()
                    .ok_or_else(|| anyhow::anyhow!("missing required OPAQUE exchange timeout"))?,
            },
            max_pending_states: matches
                .get_one::<u64>(ARG_AUTH_MAX_PENDING_STATES)
                .copied()
                .unwrap_or(10_000),
            rate_limit: rate_limit_options(matches),
            admin: AdminOptions {
                ttl_seconds: matches
                    .get_one::<i64>(ARG_PLATFORM_ADMIN_TTL)
                    .copied()
                    .unwrap_or(43200),
                recent_auth_seconds: matches
                    .get_one::<i64>(ARG_PLATFORM_RECENT_AUTH)
                    .copied()
                    .unwrap_or(3600),
            },
        })
    }
}

#[must_use]
pub fn with_args(command: Command) -> Command {
    let command = super::with_registration_args(command);
    let command = super::with_operations_args(command);
    let command = super::with_webauthn_args(command);
    let command = with_auth_email_args(command);
    let command = with_auth_outbox_args(command);
    let command = with_auth_opaque_args(command);
    let command = with_auth_rate_limit_args(command);
    let command = with_mfa_args(command);
    with_admin_args(command)
}

/// MFA policy. Only the literal `true` or `false` is accepted, so a typo fails
/// startup instead of silently leaving MFA optional.
fn with_mfa_args(command: Command) -> Command {
    command.arg(
        Arg::new("mfa-required")
            .long("mfa-required")
            .env("PERMESI_MFA_REQUIRED")
            .help("Require every new session to enroll or pass MFA")
            .default_value("false")
            .action(clap::ArgAction::Set)
            .value_parser(clap::value_parser!(bool)),
    )
}

fn with_auth_email_args(command: Command) -> Command {
    command
        .arg(
            Arg::new(ARG_FRONTEND_BASE_URL)
                .long(ARG_FRONTEND_BASE_URL)
                .help("Exact HTTPS frontend origin with an optional slash-separated mail-link prefix (unreserved characters, no trailing slash)")
                .env("PERMESI_FRONTEND_BASE_URL")
                .required(true)
                .value_parser(StringValueParser::new().try_map(FrontendUrls::parse)),
        )
        .arg(
            Arg::new(ARG_CORS_ALLOWED_ORIGINS)
                .long(ARG_CORS_ALLOWED_ORIGINS)
                .help("Comma-separated list of additional CORS allowed origins (frontend-base-url is always included)")
                .env("PERMESI_CORS_ALLOWED_ORIGINS"),
        )
        .arg(
            Arg::new(ARG_EMAIL_TOKEN_TTL)
                .long(ARG_EMAIL_TOKEN_TTL)
                .help("Email verification token TTL in seconds")
                .env("PERMESI_EMAIL_TOKEN_TTL_SECONDS")
                .default_value("1800")
                .value_parser(clap::value_parser!(i64).range(60..=86400)),
        )
        .arg(
            Arg::new(ARG_EMAIL_RESEND_COOLDOWN)
                .long(ARG_EMAIL_RESEND_COOLDOWN)
                .help("Cooldown before resending verification emails")
                .env("PERMESI_EMAIL_RESEND_COOLDOWN_SECONDS")
                .default_value("60")
                .value_parser(clap::value_parser!(i64).range(1..=3600)),
        )
        .arg(
            Arg::new(ARG_SESSION_TTL)
                .long(ARG_SESSION_TTL)
                .help("How long a sign-in lasts in seconds, at most 30 days")
                .env("PERMESI_SESSION_TTL_SECONDS")
                .default_value("604800")
                .value_parser(clap::value_parser!(i64).range(60..=MAX_SESSION_TTL)),
        )
        .arg(
            Arg::new(ARG_MAX_SESSIONS)
                .long(ARG_MAX_SESSIONS)
                .help("Browsers an account can be signed in with at once (1-1000); one more signs out the one unused for longest")
                .env("PERMESI_MAX_SESSIONS_PER_ACCOUNT")
                .default_value("50")
                .value_parser(clap::value_parser!(i64).range(1..=1000)),
        )
        .arg(
            Arg::new(ARG_KNOWN_BROWSER_TTL)
                .long(ARG_KNOWN_BROWSER_TTL)
                .help("Seconds a browser that signed in keeps its own password attempts for that account (at most 400 days, the longest browsers store a cookie)")
                .env("PERMESI_AUTH_KNOWN_BROWSER_TTL_SECONDS")
                .default_value("7776000")
                .value_parser(clap::value_parser!(i64).range(1..=34_560_000)),
        )
}

fn with_auth_outbox_args(command: Command) -> Command {
    command
        .arg(
            Arg::new(ARG_EMAIL_OUTBOX_POLL)
                .long(ARG_EMAIL_OUTBOX_POLL)
                .help("Email outbox poll interval in seconds")
                .env("PERMESI_EMAIL_OUTBOX_POLL_SECONDS")
                .default_value("5")
                .value_parser(clap::value_parser!(u64).range(1..=30)),
        )
        .arg(
            Arg::new(ARG_EMAIL_OUTBOX_BATCH)
                .long(ARG_EMAIL_OUTBOX_BATCH)
                .help("Email outbox batch size per poll")
                .env("PERMESI_EMAIL_OUTBOX_BATCH_SIZE")
                .default_value("10")
                .value_parser(clap::value_parser!(usize)),
        )
        .arg(
            Arg::new(ARG_EMAIL_OUTBOX_BACKOFF_BASE)
                .long(ARG_EMAIL_OUTBOX_BACKOFF_BASE)
                .help("Base delay for email outbox retry backoff")
                .env("PERMESI_EMAIL_OUTBOX_BACKOFF_BASE_SECONDS")
                .default_value("5")
                .value_parser(clap::value_parser!(u64).range(1..=60)),
        )
        .arg(
            Arg::new(ARG_EMAIL_OUTBOX_BACKOFF_MAX)
                .long(ARG_EMAIL_OUTBOX_BACKOFF_MAX)
                .help("Max delay for email outbox retry backoff")
                .env("PERMESI_EMAIL_OUTBOX_BACKOFF_MAX_SECONDS")
                .default_value("300")
                .value_parser(clap::value_parser!(u64).range(1..=300)),
        )
}

fn with_auth_opaque_args(command: Command) -> Command {
    command
        .arg(
            Arg::new(ARG_OPAQUE_SERVER_ID)
                .long(ARG_OPAQUE_SERVER_ID)
                .help("OPAQUE server identifier, by convention the host of the issuer. Bound into every password: a change invalidates them all")
                .env("PERMESI_OPAQUE_SERVER_ID")
                .required(true)
                .value_parser(super::admission::token_identifier),
        )
        .arg(
            Arg::new(ARG_OPAQUE_LOGIN_TTL)
                .long(ARG_OPAQUE_LOGIN_TTL)
                .help("TTL for shared OPAQUE exchange storage (1-3600 seconds)")
                .env("PERMESI_OPAQUE_LOGIN_TTL_SECONDS")
                .default_value("300")
                .value_parser(clap::value_parser!(u64).range(1..=3600)),
        )
        .arg(
            Arg::new(ARG_AUTH_MAX_PENDING_STATES)
                .long(ARG_AUTH_MAX_PENDING_STATES)
                .help("Additional per-purpose cluster-wide ceiling for pending OPAQUE and WebAuthn exchanges")
                .env("PERMESI_AUTH_MAX_PENDING_STATES")
                .default_value("10000")
                .value_parser(clap::value_parser!(u64).range(1..)),
        )
        .arg(
            Arg::new(ARG_OPAQUE_EXCHANGE_TIMEOUT)
                .long(ARG_OPAQUE_EXCHANGE_TIMEOUT)
                .help("Deadline for each lock and statement of an authentication exchange, and for issuing a session as a whole (1-10000 milliseconds)")
                .env("PERMESI_OPAQUE_EXCHANGE_TIMEOUT_MS")
                .default_value("1000")
                .value_parser(clap::value_parser!(i64).range(1..=10000)),
        )
}

fn rate_limit_options(matches: &ArgMatches) -> RateLimitOptions {
    RateLimitOptions {
        window_seconds: matches
            .get_one::<i64>(ARG_AUTH_RATE_LIMIT_WINDOW)
            .copied()
            .unwrap_or(600),
        ip_attempts: matches
            .get_one::<i64>(ARG_AUTH_RATE_LIMIT_IP_ATTEMPTS)
            .copied()
            .unwrap_or(100),
        account_attempts: matches
            .get_one::<i64>(ARG_AUTH_RATE_LIMIT_ACCOUNT_ATTEMPTS)
            .copied()
            .unwrap_or(10),
        account_total: matches
            .get_one::<i64>(ARG_AUTH_RATE_LIMIT_ACCOUNT_TOTAL)
            .copied(),
        longest_block: matches
            .get_one::<i64>(ARG_AUTH_RATE_LIMIT_LONGEST_BLOCK)
            .copied()
            .unwrap_or(14_400),
    }
}

fn with_auth_rate_limit_args(command: Command) -> Command {
    command
        .arg(
            Arg::new(ARG_AUTH_RATE_LIMIT_WINDOW)
                .long(ARG_AUTH_RATE_LIMIT_WINDOW)
                .help("Authentication rate-limit fixed-window duration in seconds")
                .env("PERMESI_AUTH_RATE_LIMIT_WINDOW_SECONDS")
                .default_value("600")
                .value_parser(clap::value_parser!(i64).range(1..)),
        )
        .arg(
            Arg::new(ARG_AUTH_RATE_LIMIT_IP_ATTEMPTS)
                .long(ARG_AUTH_RATE_LIMIT_IP_ATTEMPTS)
                .help("Maximum authentication attempts per IP and action per window")
                .env("PERMESI_AUTH_RATE_LIMIT_IP_ATTEMPTS")
                .default_value("100")
                .value_parser(clap::value_parser!(i64).range(1..)),
        )
        .arg(
            Arg::new(ARG_AUTH_RATE_LIMIT_ACCOUNT_ATTEMPTS)
                .long(ARG_AUTH_RATE_LIMIT_ACCOUNT_ATTEMPTS)
                .help("Maximum authentication attempts per account and action per window; for passwords, per account and network")
                .env("PERMESI_AUTH_RATE_LIMIT_ACCOUNT_ATTEMPTS")
                .default_value("10")
                .value_parser(clap::value_parser!(i64).range(1..)),
        )
        .arg(
            Arg::new(ARG_AUTH_RATE_LIMIT_ACCOUNT_TOTAL)
                .long(ARG_AUTH_RATE_LIMIT_ACCOUNT_TOTAL)
                .help("Maximum password attempts per account and window from all networks together [default: five times the limit for one network]")
                .env("PERMESI_AUTH_RATE_LIMIT_ACCOUNT_TOTAL")
                .value_parser(clap::value_parser!(i64).range(1..)),
        )
        .arg(
            Arg::new(ARG_AUTH_RATE_LIMIT_LONGEST_BLOCK)
                .long(ARG_AUTH_RATE_LIMIT_LONGEST_BLOCK)
                .help("Longest block in seconds for a network that keeps going over its limit (up to one day); the window's length or less keeps every block as long as the window")
                .env("PERMESI_AUTH_RATE_LIMIT_LONGEST_BLOCK_SECONDS")
                .default_value("14400")
                .value_parser(clap::value_parser!(i64).range(1..=86_400)),
        )
}

fn with_admin_args(command: Command) -> Command {
    command
        .arg(
            Arg::new(ARG_PLATFORM_ADMIN_TTL)
                .long(ARG_PLATFORM_ADMIN_TTL)
                .help("Longest operator elevation in seconds (1-46800); the session and the OpenBao token can end it sooner")
                .env("PLATFORM_ADMIN_TTL_SECONDS")
                .default_value("43200")
                .value_parser(clap::value_parser!(i64).range(PLATFORM_ADMIN_TTL_RANGE)),
        )
        .arg(
            Arg::new(ARG_PLATFORM_RECENT_AUTH)
                .long(ARG_PLATFORM_RECENT_AUTH)
                .help("Maximum session age for bootstrap in seconds")
                .env("PLATFORM_RECENT_AUTH_SECONDS")
                .default_value("3600")
                .value_parser(clap::value_parser!(i64)),
        )
}

#[cfg(test)]
mod tests {
    /// Lock/statement waits have positive bounded defaults and cannot be disabled by configuration.
    /// The arguments without the two that name the instance, which these tests are not about.
    fn command() -> clap::Command {
        super::with_args(clap::Command::new("test"))
            .mut_arg(super::ARG_FRONTEND_BASE_URL, |arg| arg.required(false))
            .mut_arg(super::ARG_OPAQUE_SERVER_ID, |arg| arg.required(false))
    }

    #[test]
    fn mfa_required_accepts_only_literal_booleans() {
        let parse = |value: &str| {
            super::with_mfa_args(Command::new("test")).try_get_matches_from([
                "test",
                "--mfa-required",
                value,
            ])
        };
        for (value, expected) in [("true", true), ("false", false)] {
            let matches = parse(value);
            assert_eq!(
                matches
                    .ok()
                    .and_then(|matches| matches.get_one::<bool>("mfa-required").copied()),
                Some(expected)
            );
        }
        // Values the old environment parser silently read as "not required".
        for value in ["True", "on", "enabled", "1", "yes", ""] {
            assert!(parse(value).is_err(), "{value:?} must be rejected");
        }
        let defaulted = super::with_mfa_args(Command::new("test")).try_get_matches_from(["test"]);
        assert_eq!(
            defaulted
                .ok()
                .and_then(|matches| matches.get_one::<bool>("mfa-required").copied()),
            Some(false)
        );
    }

    #[test]
    fn opaque_exchange_deadline_parser_enforces_bounds_and_default() -> anyhow::Result<()> {
        temp_env::with_var(
            "PERMESI_OPAQUE_EXCHANGE_TIMEOUT_MS",
            None::<&str>,
            || -> anyhow::Result<()> {
                for value in ["-1", "0", "10001", "9223372036854775807"] {
                    assert!(
                        command()
                            .try_get_matches_from(["test", "--opaque-exchange-timeout-ms", value])
                            .is_err()
                    );
                }
                for value in ["1", "1000", "10000"] {
                    assert!(
                        command()
                            .try_get_matches_from(["test", "--opaque-exchange-timeout-ms", value])
                            .is_ok()
                    );
                }
                let defaults = command().try_get_matches_from(["test"])?;
                assert_eq!(
                    defaults
                        .get_one::<i64>(super::ARG_OPAQUE_EXCHANGE_TIMEOUT)
                        .copied(),
                    Some(crate::cli::commands::DEFAULT_OPAQUE_EXCHANGE_TIMEOUT_MS)
                );
                Ok(())
            },
        )
    }

    /// The elevation lifetime used to accept any integer: zero and negative values made
    /// every elevation fail with `500`, and values above 13 hours were issued and then
    /// rejected on first use. Both now fail at startup.
    #[test]
    fn platform_admin_ttl_parser_enforces_bounds_and_default() -> anyhow::Result<()> {
        temp_env::with_var(
            "PLATFORM_ADMIN_TTL_SECONDS",
            None::<&str>,
            || -> anyhow::Result<()> {
                let parse = |value: &str| {
                    command().try_get_matches_from(["test", "--platform-admin-ttl-seconds", value])
                };
                for value in ["-1", "0", "46801", "9223372036854775807", "", "12h"] {
                    assert!(parse(value).is_err(), "{value:?} must be rejected");
                }
                for value in ["1", "43200", "46800"] {
                    assert!(parse(value).is_ok(), "{value:?} must be accepted");
                }
                let defaults = command().try_get_matches_from(["test"])?;
                assert_eq!(
                    defaults
                        .get_one::<i64>(super::ARG_PLATFORM_ADMIN_TTL)
                        .copied(),
                    Some(43_200)
                );
                Ok(())
            },
        )
    }

    /// Invalid lifetimes fail before startup; one-second and one-hour boundaries are supported.
    #[test]
    fn opaque_exchange_ttl_parser_enforces_short_positive_lifetime() {
        for value in ["0", "3601", "18446744073709551615"] {
            assert!(
                command()
                    .try_get_matches_from(["test", "--opaque-login-ttl-seconds", value])
                    .is_err()
            );
        }
        for value in ["1", "300", "3600"] {
            assert!(
                command()
                    .try_get_matches_from(["test", "--opaque-login-ttl-seconds", value])
                    .is_ok()
            );
        }
    }
    use super::*;
    use clap::Command;

    #[test]
    fn test_auth_args_presence() {
        let cmd = with_args(Command::new("test"));

        let expected_args = [
            ARG_FRONTEND_BASE_URL,
            ARG_EMAIL_TOKEN_TTL,
            ARG_EMAIL_RESEND_COOLDOWN,
            ARG_SESSION_TTL,
            ARG_MAX_SESSIONS,
            ARG_EMAIL_OUTBOX_POLL,
            ARG_EMAIL_OUTBOX_BATCH,
            ARG_EMAIL_OUTBOX_BACKOFF_BASE,
            ARG_EMAIL_OUTBOX_BACKOFF_MAX,
            ARG_OPAQUE_SERVER_ID,
            ARG_OPAQUE_LOGIN_TTL,
            ARG_OPAQUE_EXCHANGE_TIMEOUT,
            ARG_AUTH_MAX_PENDING_STATES,
            ARG_AUTH_RATE_LIMIT_WINDOW,
            ARG_AUTH_RATE_LIMIT_IP_ATTEMPTS,
            ARG_AUTH_RATE_LIMIT_ACCOUNT_ATTEMPTS,
            ARG_PLATFORM_ADMIN_TTL,
            ARG_PLATFORM_RECENT_AUTH,
        ];

        for arg in expected_args {
            assert!(
                cmd.get_arguments().any(|a| a.get_id() == arg),
                "Missing expected argument: {arg}"
            );
        }
    }
}
