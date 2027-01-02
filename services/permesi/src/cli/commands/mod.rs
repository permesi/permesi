pub mod admission;
pub mod auth;
pub mod database;
pub mod http;
pub mod logging;
pub mod openbao;
pub mod operator_link;
pub mod tls;

/// Whole-operation persistence deadline for signup, verification and resend.
pub(crate) const DEFAULT_REGISTRATION_TIMEOUT_MS: i64 = 1000;
pub(crate) const DEFAULT_SIGNUP_MAILS_PER_NETWORK: i64 = 200;
pub(crate) const DEFAULT_SIGNUP_MAILS_PER_MAILBOX: i64 = 20;

/// Configure the explicit reset opt-in and its bounded lifetime and cooldown.
fn with_password_reset_args(command: Command) -> Command {
    command
        .arg(
            Arg::new("password-reset-enabled")
                .long("password-reset-enabled")
                .env("PERMESI_PASSWORD_RESET_ENABLED")
                .default_value("false")
                .num_args(0..=1)
                .default_missing_value("true")
                .value_parser(clap::value_parser!(bool)),
        )
        .arg(
            Arg::new("password-reset-ttl-seconds")
                .long("password-reset-ttl-seconds")
                .env("PERMESI_PASSWORD_RESET_TTL_SECONDS")
                .default_value("900")
                .value_parser(clap::value_parser!(i64).range(60..=3600)),
        )
        .arg(
            Arg::new("password-reset-cooldown-seconds")
                .long("password-reset-cooldown-seconds")
                .env("PERMESI_PASSWORD_RESET_COOLDOWN_SECONDS")
                .default_value("60")
                .value_parser(clap::value_parser!(i64).range(1..=600)),
        )
}

/// Daily ceilings for the mail that signups, resends and password resets may cause.
fn with_mail_quota_args(mut command: Command) -> Command {
    for (name, env, default, help) in [
        (
            "signup-mails-per-network-day",
            "PERMESI_SIGNUP_MAILS_PER_NETWORK_DAY",
            "200",
            "Signups and resends one client network may cause per day",
        ),
        (
            "signup-mails-per-mailbox-day",
            "PERMESI_SIGNUP_MAILS_PER_MAILBOX_DAY",
            "20",
            "Signups and resends accepted for one mailbox per day",
        ),
        (
            "password-reset-mails-per-network-day",
            "PERMESI_PASSWORD_RESET_MAILS_PER_NETWORK_DAY",
            "200",
            "Password reset requests one client network may make per day",
        ),
        (
            "password-reset-mails-per-mailbox-day",
            "PERMESI_PASSWORD_RESET_MAILS_PER_MAILBOX_DAY",
            "10",
            "Password reset requests one client network may make for one mailbox per day",
        ),
    ] {
        command = command.arg(
            Arg::new(name)
                .long(name)
                .env(env)
                .help(help)
                .default_value(default)
                .value_parser(clap::value_parser!(i64).range(1..=1_000_000)),
        );
    }
    command
}

/// Defines signup admission and explicit outbox/SMTP delivery without runtime environment reads.
pub(crate) fn with_registration_args(mut command: clap::Command) -> clap::Command {
    use clap::{Arg, ArgAction};
    command = command.arg(
        Arg::new("signup-mode")
            .long("signup-mode")
            .env("PERMESI_SIGNUP_MODE")
            .default_value("public")
            .value_parser(["public", "restricted", "closed"]),
    );
    for (name, env) in [
        ("signup-allowed-domain", "PERMESI_SIGNUP_ALLOWED_DOMAINS"),
        (
            "signup-development-domain",
            "PERMESI_SIGNUP_DEVELOPMENT_DOMAINS",
        ),
        ("signup-refused-domain", "PERMESI_SIGNUP_REFUSED_DOMAINS"),
    ] {
        command = command.arg(
            Arg::new(name)
                .long(name)
                .env(env)
                .action(ArgAction::Append)
                .value_delimiter(',')
                .value_parser(crate::api::handlers::auth::registration::parse_domain),
        );
    }
    for (name, env) in [
        ("smtp-host", "PERMESI_SMTP_HOST"),
        ("smtp-from", "PERMESI_SMTP_FROM"),
        ("smtp-ca-pem-file", "PERMESI_SMTP_CA_PEM_FILE"),
    ] {
        command = command.arg(Arg::new(name).long(name).env(env).hide_env_values(true));
    }
    with_password_reset_args(with_mail_quota_args(command))
        .args(metrics_args())
        .arg(
            Arg::new("smtp-allow-local-plaintext")
                .long("smtp-allow-local-plaintext")
                .env("PERMESI_SMTP_ALLOW_LOCAL_PLAINTEXT")
                .default_value("false")
                .value_parser(clap::value_parser!(bool)),
        )
        .arg(
            Arg::new("email-outbox-pending-cap")
                .long("email-outbox-pending-cap")
                .env("PERMESI_EMAIL_OUTBOX_PENDING_CAP")
                .default_value("10000")
                .value_parser(clap::value_parser!(i32).range(2..=20000)),
        )
        .arg(
            Arg::new("email-outbox-retained-cap")
                .long("email-outbox-retained-cap")
                .env("PERMESI_EMAIL_OUTBOX_RETAINED_CAP")
                .default_value("20000")
                .value_parser(clap::value_parser!(i32).range(2..=20000)),
        )
        .arg(
            Arg::new("smtp-port")
                .long("smtp-port")
                .env("PERMESI_SMTP_PORT")
                .value_parser(clap::value_parser!(u16).range(1..)),
        )
        .arg(
            Arg::new("smtp-tls")
                .long("smtp-tls")
                .env("PERMESI_SMTP_TLS")
                .value_parser(["implicit", "starttls", "none"]),
        )
        .arg(
            Arg::new("smtp-credential-source")
                .long("smtp-credential-source")
                .env("PERMESI_SMTP_CREDENTIAL_SOURCE")
                .default_value("none")
                .value_parser(["none", "openbao"]),
        )
        .arg(
            Arg::new("smtp-timeout-seconds")
                .long("smtp-timeout-seconds")
                .env("PERMESI_SMTP_TIMEOUT_SECONDS")
                .default_value("10")
                .value_parser(clap::value_parser!(u64).range(1..=300)),
        )
        .arg(
            Arg::new("email-lease-seconds")
                .long("email-lease-seconds")
                .env("PERMESI_EMAIL_LEASE_SECONDS")
                .default_value("60")
                .value_parser(clap::value_parser!(i64).range(5..=600)),
        )
        .arg(
            Arg::new("auth-registration-timeout-ms")
                .long("auth-registration-timeout-ms")
                .env("PERMESI_AUTH_REGISTRATION_TIMEOUT_MS")
                .default_value("1000")
                .value_parser(clap::value_parser!(i64).range(1..=10000)),
        )
        .args(human_check_args())
        .args(provider_args())
}

/// The optional check against scripts. It exists only with a site key or a difficulty.
fn human_check_args() -> [Arg; 4] {
    [
        Arg::new("turnstile-site-key")
            .long("turnstile-site-key")
            .env("PERMESI_TURNSTILE_SITE_KEY")
            .help("Public site key of a Cloudflare Turnstile widget for signup, resend and password reset; its secret is read from the KV v2 record turnstile in OpenBao (off when unset)"),
        Arg::new("proof-of-work-difficulty")
            .long("proof-of-work-difficulty")
            .env("PERMESI_PROOF_OF_WORK_DIFFICULTY")
            .value_parser(clap::value_parser!(u8).range(16..=24))
            .help("Instead of Turnstile, let the browser solve a puzzle: the binary logarithm of the hashes it takes on average, so one more doubles the time (16..=24, off when unset)"),
        Arg::new("turnstile-timeout-seconds")
            .long("turnstile-timeout-seconds")
            .env("PERMESI_TURNSTILE_TIMEOUT_SECONDS")
            .default_value("5")
            .value_parser(clap::value_parser!(u64).range(1..=10))
            .help("How long to wait for Turnstile to verify a token (1..=10)"),
        Arg::new("turnstile-automatic-after")
            .long("turnstile-automatic-after")
            .env("PERMESI_TURNSTILE_AUTOMATIC_AFTER")
            .default_value("6")
            .value_parser(clap::value_parser!(i64).range(0..=10_000))
            .help("In automatic mode, with Turnstile or puzzles, requests for signup, resend and password reset that one network may send per rate-limit window before the check is needed; a signup is two requests"),
    ]
}

pub(crate) const DEFAULT_PROVIDER_TIMEOUT_SECONDS: u64 = 5;
pub(crate) const DEFAULT_PROVIDER_LOGIN_TTL_SECONDS: i64 = 600;

/// Limits for signing in with an outside provider. Operators enter the provider itself.
fn provider_args() -> [Arg; 5] {
    [
        Arg::new("provider-timeout-seconds")
            .long("provider-timeout-seconds")
            .env("PERMESI_PROVIDER_TIMEOUT_SECONDS")
            .default_value("5")
            .value_parser(clap::value_parser!(u64).range(1..=10))
            .help("How long to wait for a sign-in provider such as Google to answer (1..=10)"),
        Arg::new("provider-login-ttl-seconds")
            .long("provider-login-ttl-seconds")
            .env("PERMESI_PROVIDER_LOGIN_TTL_SECONDS")
            .default_value("600")
            .value_parser(clap::value_parser!(i64).range(60..=3600))
            .help("How long somebody may take at a sign-in provider before they have to start again (60..=3600)"),
        Arg::new("provider-private-addresses")
            .long("provider-private-addresses")
            .env("PERMESI_PROVIDER_PRIVATE_ADDRESSES")
            .action(clap::ArgAction::SetTrue)
            .help("Let the address of a sign-in provider that operators enter lead anywhere, also to this machine. Operators can then make this server connect to every HTTPS service it reaches. Prefer --provider-private-host"),
        Arg::new("provider-private-host")
            .long("provider-private-host")
            .env("PERMESI_PROVIDER_PRIVATE_HOSTS")
            .value_name("HOST[:PORT]")
            .value_delimiter(',')
            .action(clap::ArgAction::Append)
            .value_parser(clap::value_parser!(crate::outbound::PrivateHost))
            .help("Exact name of a sign-in server in a private network that operators may enter, with its port unless it is 443. Repeat it or separate several with commas"),
        Arg::new("provider-ca-file")
            .long("provider-ca-file")
            .env("PERMESI_PROVIDER_CA_FILE")
            .value_name("FILE")
            .value_parser(clap::value_parser!(std::path::PathBuf))
            .help("PEM file with certificate authorities to trust beside the usual ones, only for the sign-in servers whose address operators enter"),
    ]
}

/// Offer a private listener for Prometheus without enabling it by default. The name of 0.7.2 is
/// still recognized, so that dispatch can say what replaced it.
fn metrics_args() -> [Arg; 2] {
    [
        Arg::new("metrics-addr")
            .long("metrics-addr")
            .env("PERMESI_METRICS_ADDR")
            .value_name("IP:PORT")
            .value_parser(clap::value_parser!(std::net::SocketAddr))
            .help("Serve metrics for Prometheus on this separate address (off when unset). It has no TLS and no login: never publish it"),
        Arg::new("email-metrics-addr")
            .long("email-metrics-addr")
            .env("PERMESI_EMAIL_METRICS_ADDR")
            .num_args(0..=1)
            .default_missing_value("set")
            .hide(true),
    ]
}

/// Default per-lock/per-statement deadline for shared OPAQUE exchange transactions.
pub(crate) const DEFAULT_OPAQUE_EXCHANGE_TIMEOUT_MS: i64 = 1000;

/// Deadline of the same transactions in tests, the longest that the arguments accept. Many tests hold
/// one of them while they look for the request that waits for it, which takes longer than the default
/// on a busy machine. A test about a deadline sets its own.
#[cfg(test)]
pub(crate) const PATIENT_TIMEOUT_MS: i64 = 10_000;

/// Default fair-share ceiling for each keyed subject in a pending authentication purpose.
/// Cloudflare's name, as in Genesis. Any proxy that knows the country can set another one.
pub(crate) const DEFAULT_CLIENT_COUNTRY_HEADER: &str = "cf-ipcountry";
pub const DEFAULT_AUTH_SUBJECT_LIMIT: i64 = 16;
pub const DEFAULT_AUTH_LOGIN_LIMIT: i64 = 10000;
pub const DEFAULT_AUTH_REAUTH_LIMIT: i64 = 1000;
pub const DEFAULT_AUTH_REGISTRATION_LIMIT: i64 = 1000;
pub const DEFAULT_AUTH_MFA_LIMIT: i64 = 1000;
pub const DEFAULT_MFA_CHALLENGE_MAX_ATTEMPTS: i32 = 5;

/// Defines every authentication admission/trusted-edge runtime option in clap.
pub(crate) fn with_operations_args(mut command: clap::Command) -> clap::Command {
    for (name, env, default) in [
        (
            "auth-pending-subject-limit",
            "PERMESI_AUTH_PENDING_SUBJECT_LIMIT",
            "16",
        ),
        (
            "auth-pending-login-limit",
            "PERMESI_AUTH_PENDING_LOGIN_LIMIT",
            "10000",
        ),
        (
            "auth-pending-reauth-limit",
            "PERMESI_AUTH_PENDING_REAUTH_LIMIT",
            "1000",
        ),
        (
            "auth-pending-registration-limit",
            "PERMESI_AUTH_PENDING_REGISTRATION_LIMIT",
            "1000",
        ),
        (
            "auth-pending-mfa-limit",
            "PERMESI_AUTH_PENDING_MFA_LIMIT",
            "1000",
        ),
    ] {
        command = command.arg(
            clap::Arg::new(name)
                .long(name)
                .env(env)
                .default_value(default)
                .value_parser(clap::value_parser!(i64).range(1..=1_000_000)),
        );
    }
    command
        .arg(
            clap::Arg::new("activity-retention-days")
                .long("activity-retention-days")
                .env("PERMESI_ACTIVITY_RETENTION_DAYS")
                .default_value("90")
                .value_parser(clap::value_parser!(i32).range(30..=365))
                .help("Days sign-in activity and its IP addresses are kept before deletion (30..=365)"),
        )
        .arg(
            clap::Arg::new("mfa-challenge-max-attempts")
                .long("mfa-challenge-max-attempts")
                .env("PERMESI_MFA_CHALLENGE_MAX_ATTEMPTS")
                .default_value("5")
                .value_parser(clap::value_parser!(i32).range(1..=20))
                .help("Failed factor proofs allowed per MFA login challenge"),
        )
        .arg(
            clap::Arg::new("auth-trusted-proxy")
                .long("auth-trusted-proxy")
                .env("PERMESI_AUTH_TRUSTED_PROXIES")
                .value_delimiter(',')
                .action(clap::ArgAction::Append)
                .value_parser(service_utils::trusted_proxy::range)
                .help("Explicit trusted proxy CIDRs; edge must overwrite X-Real-IP"),
        )
        .arg(
            clap::Arg::new("auth-client-country-header")
                .long("auth-client-country-header")
                .env("PERMESI_COUNTRY_HEADER")
                .default_value(DEFAULT_CLIENT_COUNTRY_HEADER)
                .value_parser(|value: &str| {
                    value
                        .trim()
                        .parse::<axum::http::HeaderName>()
                        .map(|name| name.to_string())
                        .map_err(|_| "not a valid HTTP header name")
                })
                .help("Header a trusted proxy sets to the client's two-character country code"),
        )
        .arg(
            clap::Arg::new("auth-client-asn-header")
                .long("auth-client-asn-header")
                .env("PERMESI_ASN_HEADER")
                .value_parser(|value: &str| {
                    value
                        .trim()
                        .parse::<axum::http::HeaderName>()
                        .map(|name| name.to_string())
                        .map_err(|_| "not a valid HTTP header name")
                })
                .help("Header a trusted proxy sets to the AS number of the client's provider; unset, it is not used"),
        )
        .arg(
            clap::Arg::new("auth-trust-unix-proxy")
                .long("auth-trust-unix-proxy")
                .env("PERMESI_AUTH_TRUST_UNIX_PROXY")
                .action(clap::ArgAction::SetTrue)
                .help("Trust X-Real-IP from the restricted same-host Unix proxy"),
        )
}

pub(crate) fn with_webauthn_args(command: clap::Command) -> clap::Command {
    use clap::{Arg, ArgAction};
    command
        .arg(
            Arg::new("passkeys-rp-id")
                .long("passkeys-rp-id")
                .env("PERMESI_PASSKEYS_RP_ID"),
        )
        .arg(
            Arg::new("passkeys-rp-name")
                .long("passkeys-rp-name")
                .env("PERMESI_PASSKEYS_RP_NAME")
                .default_value("Permesi"),
        )
        .arg(
            Arg::new("passkeys-allowed-origins")
                .long("passkeys-allowed-origins")
                .env("PERMESI_PASSKEYS_ALLOWED_ORIGINS"),
        )
        .arg(
            Arg::new("passkeys-challenge-ttl-seconds")
                .long("passkeys-challenge-ttl-seconds")
                .env("PERMESI_PASSKEYS_CHALLENGE_TTL_SECONDS")
                .default_value("300")
                .value_parser(clap::value_parser!(u64).range(1..=3600)),
        )
        .arg(
            Arg::new("passkeys-preview-mode")
                .long("passkeys-preview-mode")
                .env("PERMESI_PASSKEYS_PREVIEW_MODE")
                .default_value("false")
                .action(ArgAction::Set)
                .value_parser(clap::value_parser!(bool)),
        )
}

use clap::{
    Arg, ColorChoice, Command,
    builder::styling::{AnsiColor, Effects, Styles},
};

#[cfg(test)]
use self::openbao::{ARG_OPENBAO_KV_MOUNT, ARG_OPENBAO_KV_PATH, ARG_OPENBAO_TRANSIT_MOUNT};
#[cfg(test)]
use self::openbao::{ARG_OPENBAO_ROLE_ID, ARG_OPENBAO_SECRET_ID, ARG_OPENBAO_URL};

/// Validate auth-mode requirements without attempting login or falling back.
///
/// # Errors
/// Rejects incompatible transport/credential settings and missing mode requirements.
pub fn validate(matches: &clap::ArgMatches) -> Result<(), String> {
    crate::cli::dispatch::openbao_auth(matches)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Define opt-in native login settings; auto preserves the existing auth selection.
fn with_native_openbao_args(command: Command) -> Command {
    command
        .arg(Arg::new("openbao-auth-method").long("openbao-auth-method")
            .env("PERMESI_OPENBAO_AUTH_METHOD").default_value("auto")
            .value_parser(["auto", "approle", "kubernetes"])
            .help("OpenBao auth: auto selects Agent for sockets and AppRole for TCP; explicit methods require TCP"))
        .arg(Arg::new("openbao-kubernetes-auth-mount").long("openbao-kubernetes-auth-mount")
            .env("PERMESI_OPENBAO_KUBERNETES_AUTH_MOUNT").default_value("kubernetes")
            .value_parser(openbao_client::kubernetes::validate_auth_mount)
            .help("Relative Kubernetes auth mount, without /v1/auth/ (Kubernetes mode only)"))
        .arg(Arg::new("openbao-kubernetes-role").long("openbao-kubernetes-role")
            .env("PERMESI_OPENBAO_KUBERNETES_ROLE")
            .value_parser(clap::builder::NonEmptyStringValueParser::new())
            .help("OpenBao Kubernetes role (required only for Kubernetes mode)"))
        .arg(Arg::new("openbao-kubernetes-token-path").long("openbao-kubernetes-token-path")
            .env("PERMESI_OPENBAO_KUBERNETES_TOKEN_PATH")
            .default_value("/var/run/secrets/kubernetes.io/serviceaccount/token")
            .value_parser(clap::builder::NonEmptyStringValueParser::new())
            .help("JWT file read at login; prefer an audience-scoped projected token"))
}

#[must_use]
pub fn new() -> Command {
    let styles = Styles::styled()
        .header(AnsiColor::Yellow.on_default() | Effects::BOLD)
        .usage(AnsiColor::Green.on_default() | Effects::BOLD)
        .literal(AnsiColor::Blue.on_default() | Effects::BOLD)
        .placeholder(AnsiColor::Green.on_default());

    let long_version: &'static str = Box::leak(
        format!("{} - {}", env!("CARGO_PKG_VERSION"), crate::GIT_COMMIT_HASH).into_boxed_str(),
    );

    let command = Command::new("permesi")
        .about("Identity and Access Management")
        .version(env!("CARGO_PKG_VERSION"))
        .long_version(long_version)
        .color(ColorChoice::Auto)
        .styles(styles)
        .arg(
            Arg::new("socket-path")
                .long("socket-path")
                .help("Bind to Unix domain socket instead of TCP port")
                .env("PERMESI_SOCKET_PATH")
                .conflicts_with_all(["port", "listen-addr", tls::ARG_TLS_PEM_BUNDLE]),
        )
        .arg(
            Arg::new("port")
                .short('p')
                .long("port")
                .help("Port to listen on, on every address unless --listen-addr names one")
                .default_value("8080")
                .env("PERMESI_PORT")
                .value_parser(clap::value_parser!(u16)),
        )
        .arg(
            Arg::new("listen-addr")
                .long("listen-addr")
                .env("PERMESI_LISTEN_ADDR")
                .value_name("IP")
                .value_parser(clap::value_parser!(std::net::IpAddr))
                .help("Listen only on this address of the host, such as 127.0.0.1 behind a proxy on the same server (every address when unset)"),
        )
        .arg(
            Arg::new("dsn")
                .short('d')
                .long("dsn")
                .help("Database connection string")
                .long_help(
                    "Database connection string. Username/password are injected from OpenBao DB creds, so they are not required in the DSN.",
                )
                .env("PERMESI_DSN")
                .hide_env_values(true)
                .required(true),
        );

    let command = oauth_args(command);
    let mut command = admission::with_args(command);
    for (name, env, default) in [
        (
            "admission-refresh-seconds",
            "PERMESI_ADMISSION_REFRESH_SECONDS",
            "15",
        ),
        (
            "admission-max-age-seconds",
            "PERMESI_ADMISSION_MAX_AGE_SECONDS",
            "60",
        ),
    ] {
        command = command.arg(
            clap::Arg::new(name)
                .long(name)
                .env(env)
                .default_value(default)
                .value_parser(clap::value_parser!(u64).range(1..=60)),
        );
    }
    let command = tls::with_args(command);
    let command = openbao::with_args(command);
    let command = with_native_openbao_args(command);
    let command = auth::with_args(command);
    let command = work_limit_args(command);
    let command = database::with_args(command);
    let command = public_identity_args(command);
    let command = http::with_args(command);
    // A subcommand needs none of the server's settings.
    logging::with_args(command)
        .subcommand(operator_link::command())
        .subcommand_negates_reqs(true)
}

fn work_limit_args(mut command: Command) -> Command {
    for (name, env, default) in [
        (
            "public-requests-per-second",
            "PERMESI_PUBLIC_REQUESTS_PER_SECOND",
            "128",
        ),
        ("public-burst", "PERMESI_PUBLIC_BURST", "128"),
        ("public-max-in-flight", "PERMESI_PUBLIC_MAX_IN_FLIGHT", "8"),
        (
            "protocol-requests-per-second",
            "PERMESI_PROTOCOL_REQUESTS_PER_SECOND",
            "128",
        ),
        ("protocol-burst", "PERMESI_PROTOCOL_BURST", "128"),
        (
            "protocol-max-in-flight",
            "PERMESI_PROTOCOL_MAX_IN_FLIGHT",
            "8",
        ),
    ] {
        command = command.arg(
            clap::Arg::new(name)
                .long(name)
                .env(env)
                .default_value(default)
                .value_parser(clap::value_parser!(u32).range(1..=65535)),
        );
    }
    command
        .arg(
            clap::Arg::new("request-wait-milliseconds")
                .long("request-wait-milliseconds")
                .env("PERMESI_REQUEST_WAIT_MILLISECONDS")
                .help("Longest a request waits for a place when as many as allowed are being answered; 0 refuses it at once")
                .default_value("200")
                .value_parser(clap::value_parser!(u64).range(0..=500)),
        )
        .arg(
            clap::Arg::new("request-wait-places")
                .long("request-wait-places")
                .env("PERMESI_REQUEST_WAIT_PLACES")
                .help("Requests that may wait at the same time, for each budget; one client gets a quarter")
                .default_value("32")
                .value_parser(clap::value_parser!(u32).range(4..=256)),
        )
}

/// Defines public identity and universal avatar storage options; dispatch revalidates every bound.
fn public_identity_args(command: Command) -> Command {
    command
        .arg(
            Arg::new("public-base-url")
                .long("public-base-url")
                .env("PERMESI_PUBLIC_BASE_URL")
                .help("Public origin for avatar, profile.json and vCard URLs (defaults to --oidc-issuer); profile pages always use the frontend origin"),
        )
        .arg(
            Arg::new("avatar-base-url")
                .long("avatar-base-url")
                .env("PERMESI_AVATAR_BASE_URL")
                .help("Dedicated HTTPS origin that serves only public avatar images, such as https://avatars.example.com; its hostname must not serve anything else, and public avatars stop being served on every other host (defaults to the public base URL without a split)")
                .value_parser(crate::public_identity::avatar_origin::AvatarOrigin::parse),
        )
        .arg(
            Arg::new("avatar-s3-endpoint")
                .long("avatar-s3-endpoint")
                .env("PERMESI_AVATAR_S3_ENDPOINT")
                .help("S3-compatible endpoint URL for avatar binaries (omit all S3 flags to disable avatar uploads)"),
        )
        .arg(
            Arg::new("avatar-s3-bucket")
                .long("avatar-s3-bucket")
                .env("PERMESI_AVATAR_S3_BUCKET")
                .help("Private unversioned S3 bucket name for avatar variants"),
        )
        .arg(
            Arg::new("avatar-s3-region")
                .long("avatar-s3-region")
                .env("PERMESI_AVATAR_S3_REGION")
                .default_value("us-east-1")
                .help("S3 signing region (default: us-east-1)"),
        )
        .arg(
            Arg::new("avatar-s3-credential-source")
                .long("avatar-s3-credential-source")
                .env("PERMESI_AVATAR_S3_CREDENTIAL_SOURCE")
                .default_value("options")
                .value_parser(["options", "openbao"])
                .help("Where the S3 key pair comes from: the two options below, or the KV v2 record avatar-s3 in OpenBao"),
        )
        .arg(
            Arg::new("avatar-s3-access-key-id")
                .long("avatar-s3-access-key-id")
                .env("PERMESI_AVATAR_S3_ACCESS_KEY_ID")
                .hide_env_values(true)
                .help("S3 access key ID for avatar storage"),
        )
        .arg(
            Arg::new("avatar-s3-secret-access-key")
                .long("avatar-s3-secret-access-key")
                .env("PERMESI_AVATAR_S3_SECRET_ACCESS_KEY")
                .hide_env_values(true)
                .help("S3 secret access key for avatar storage"),
        )
        .arg(
            Arg::new("avatar-s3-force-path-style")
                .long("avatar-s3-force-path-style")
                .env("PERMESI_AVATAR_S3_FORCE_PATH_STYLE")
                .default_value("false")
                .value_parser(clap::value_parser!(bool))
                .help("Use path-style S3 bucket URLs (required for RustFS, MinIO, and loopback endpoints)"),
        )
        .arg(
            Arg::new("avatar-s3-timeout-seconds")
                .long("avatar-s3-timeout-seconds")
                .env("PERMESI_AVATAR_S3_TIMEOUT_SECONDS")
                .default_value("10")
                .value_parser(clap::value_parser!(u64).range(1..=60))
                .help("Per-request S3 timeout in seconds for avatar operations (1..=60)"),
        )
        .arg(
            Arg::new("avatar-max-upload-bytes")
                .long("avatar-max-upload-bytes")
                .env("PERMESI_AVATAR_MAX_UPLOAD_BYTES")
                .default_value("2097152")
                .value_parser(clap::value_parser!(u64).range(65_536..=5_242_880))
                .help("Maximum avatar upload size in bytes (65536..=5242880)"),
        )
        .arg(
            Arg::new("username-quarantine-days")
                .long("username-quarantine-days")
                .env("PERMESI_USERNAME_QUARANTINE_DAYS")
                .default_value("90")
                .value_parser(clap::value_parser!(i64).range(0..=365))
                .help("Days a changed public username stays quarantined from claim by another account"),
        )
        .arg(
            Arg::new("removed-avatar-retention-days")
                .long("removed-avatar-retention-days")
                .env("PERMESI_REMOVED_AVATAR_RETENTION_DAYS")
                .default_value("30")
                .value_parser(clap::value_parser!(i64).range(0..=365))
                .help("Days the files of an avatar removed by an operator are kept, unserved, before deletion (0..=365)"),
        )
}

/// Defines opt-in OAuth runtime policy; dispatch independently validates every value.
fn oauth_args(command: Command) -> Command {
    oauth_secret_args(oauth_machine_args(oauth_request_args(command)))
        .arg(
            Arg::new("oidc-issuer")
                .long("oidc-issuer")
                .env("PERMESI_OIDC_ISSUER")
                .required(true)
                .value_parser(crate::oauth::config::parse_issuer)
                .help("Exact HTTPS origin of this service, used as the OAuth and OIDC issuer"),
        )
        .arg(
            Arg::new("oidc-signing-key")
                .long("oidc-signing-key")
                .env("PERMESI_OIDC_SIGNING_KEY")
                .default_value("oidc-signing")
                .value_parser(crate::oauth::config::parse_key_name)
                .help("OpenBao transit RSA-2048 key; rotation and retirement are operator-managed"),
        )
        .arg(
            Arg::new("oauth-code-ttl-seconds")
                .long("oauth-code-ttl-seconds")
                .env("PERMESI_OAUTH_CODE_TTL_SECONDS")
                .default_value("120")
                .value_parser(clap::value_parser!(i64).range(1..=300)),
        )
        .arg(
            Arg::new("oauth-access-token-ttl-seconds")
                .long("oauth-access-token-ttl-seconds")
                .env("PERMESI_OAUTH_ACCESS_TOKEN_TTL_SECONDS")
                .default_value("300")
                .value_parser(clap::value_parser!(i64).range(1..=3600)),
        )
        .arg(
            Arg::new("oauth-refresh-absolute-ttl-seconds")
                .long("oauth-refresh-absolute-ttl-seconds")
                .env("PERMESI_OAUTH_REFRESH_ABSOLUTE_TTL_SECONDS")
                .default_value("2592000")
                .value_parser(clap::value_parser!(i64).range(1..=7_776_000))
                .help("Non-extending refresh family lifetime, at most 90 days"),
        )
        .arg(
            Arg::new("oauth-refresh-idle-ttl-seconds")
                .long("oauth-refresh-idle-ttl-seconds")
                .env("PERMESI_OAUTH_REFRESH_IDLE_TTL_SECONDS")
                .default_value("604800")
                .value_parser(clap::value_parser!(i64).range(1..=7_776_000))
                .help("Single refresh token idle lifetime, bounded by family lifetime"),
        )
}

/// Bounds of one token, authorization or application request.
fn oauth_request_args(command: Command) -> Command {
    command
        .arg(
            Arg::new("oauth-token-rate-window-seconds")
                .long("oauth-token-rate-window-seconds")
                .env("PERMESI_OAUTH_TOKEN_RATE_WINDOW_SECONDS")
                .default_value("60")
                .value_parser(clap::value_parser!(i64).range(1..=3600))
                .help("Shared token rate window (1-3600 seconds)"),
        )
        .arg(
            Arg::new("oauth-token-rate-ip-attempts")
                .long("oauth-token-rate-ip-attempts")
                .env("PERMESI_OAUTH_TOKEN_RATE_IP_ATTEMPTS")
                .default_value("120")
                .value_parser(clap::value_parser!(i64).range(1..=100_000))
                .help("Token requests per IP per shared window"),
        )
        .arg(
            Arg::new("oauth-token-rate-client-ip-attempts")
                .long("oauth-token-rate-client-ip-attempts")
                .env("PERMESI_OAUTH_TOKEN_RATE_CLIENT_IP_ATTEMPTS")
                .default_value("30")
                .value_parser(clap::value_parser!(i64).range(1..=100_000))
                .help("Token requests per client/IP pair per shared window"),
        )
        .arg(
            Arg::new("logout-private-addresses")
                .long("logout-private-addresses")
                .env("PERMESI_LOGOUT_PRIVATE_ADDRESSES")
                .action(clap::ArgAction::SetTrue)
                .help("Let the sign-out address of an application lead into a private network. Operators can then make this server connect to HTTPS services there"),
        )
        .arg(
            Arg::new("oauth-introspection-rate-attempts")
                .long("oauth-introspection-rate-attempts")
                .env("PERMESI_OAUTH_INTROSPECTION_RATE_ATTEMPTS")
                .default_value("6000")
                .value_parser(clap::value_parser!(i64).range(1..=1_000_000))
                .help("Token introspections per IP per shared window"),
        )
        .arg(
            Arg::new("oidc-id-token-ttl-seconds")
                .long("oidc-id-token-ttl-seconds")
                .env("PERMESI_OIDC_ID_TOKEN_TTL_SECONDS")
                .default_value("300")
                .value_parser(clap::value_parser!(i64).range(1..=3600)),
        )
        .arg(
            Arg::new("oauth-token-timeout-ms")
                .long("oauth-token-timeout-ms")
                .env("PERMESI_OAUTH_TOKEN_TIMEOUT_MS")
                .default_value("5000")
                .value_parser(clap::value_parser!(u64).range(1..=30000)),
        )
        .arg(
            Arg::new("oauth-token-max-body-bytes")
                .long("oauth-token-max-body-bytes")
                .env("PERMESI_OAUTH_TOKEN_MAX_BODY_BYTES")
                .default_value("8192")
                .value_parser(clap::value_parser!(u32).range(1024..=65536)),
        )
        .arg(
            Arg::new("oauth-request-ttl-seconds")
                .long("oauth-request-ttl-seconds")
                .env("PERMESI_OAUTH_REQUEST_TTL_SECONDS")
                .default_value("600")
                .value_parser(clap::value_parser!(i64).range(1..=1800)),
        )
        .arg(
            Arg::new("oauth-lock-timeout-ms")
                .long("oauth-lock-timeout-ms")
                .env("PERMESI_OAUTH_LOCK_TIMEOUT_MS")
                .default_value("1000")
                .value_parser(clap::value_parser!(i64).range(1..=10_000)),
        )
        .arg(
            Arg::new("application-lock-timeout-ms")
                .long("application-lock-timeout-ms")
                .env("PERMESI_APPLICATION_LOCK_TIMEOUT_MS")
                .default_value("1000")
                .value_parser(clap::value_parser!(i64).range(1..=10_000))
                .help("Maximum lock wait when an application is changed (milliseconds)"),
        )
        .arg(
            Arg::new("application-change-timeout-ms")
                .long("application-change-timeout-ms")
                .env("PERMESI_APPLICATION_CHANGE_TIMEOUT_MS")
                .default_value("5000")
                .value_parser(clap::value_parser!(u64).range(1..=30_000))
                .help(
                    "Handler budget of an application change after input extraction (milliseconds)",
                ),
        )
}

/// Machines and the tokens that they ask for themselves.
fn oauth_machine_args(command: Command) -> Command {
    command
        .arg(
            Arg::new("oauth-machine-token-rate-ip-attempts")
                .long("oauth-machine-token-rate-ip-attempts")
                .env("PERMESI_OAUTH_MACHINE_TOKEN_RATE_IP_ATTEMPTS")
                .default_value("1200")
                .value_parser(clap::value_parser!(i64).range(1..=1_000_000))
                .help("Token requests of machines per IP per shared window"),
        )
        .arg(
            Arg::new("oauth-machine-token-rate-attempts")
                .long("oauth-machine-token-rate-attempts")
                .env("PERMESI_OAUTH_MACHINE_TOKEN_RATE_ATTEMPTS")
                .default_value("60")
                .value_parser(clap::value_parser!(i64).range(1..=100_000))
                .help("Token requests of one machine per shared window, after it proved itself"),
        )
        .arg(
            Arg::new("oauth-machine-token-ttl-seconds")
                .long("oauth-machine-token-ttl-seconds")
                .env("PERMESI_OAUTH_MACHINE_TOKEN_TTL_SECONDS")
                .default_value("300")
                .value_parser(clap::value_parser!(i64).range(60..=900))
                .help("Longest life of a machine token (60-900 seconds), each up to a fifth less"),
        )
        .arg(
            Arg::new("max-machines-per-application")
                .long("max-machines-per-application")
                .env("PERMESI_MAX_MACHINES_PER_APPLICATION")
                .default_value("5000")
                .value_parser(
                    clap::value_parser!(i64)
                        .range(1..=crate::oauth::machines::MaxMachines::HIGHEST),
                )
                .help("Machines that one application may have, stopped ones included (1-25000)"),
        )
}

/// Client secret hashing and the published signing keys.
fn oauth_secret_args(command: Command) -> Command {
    command
        .arg(
            Arg::new("oauth-client-secret-grace-seconds")
                .long("oauth-client-secret-grace-seconds")
                .env("PERMESI_OAUTH_CLIENT_SECRET_GRACE_SECONDS")
                .default_value("900")
                .value_parser(clap::value_parser!(i64).range(1..=3600)),
        )
        .arg(
            Arg::new("oauth-client-secret-memory-kib")
                .long("oauth-client-secret-memory-kib")
                .env("PERMESI_OAUTH_CLIENT_SECRET_MEMORY_KIB")
                .default_value("19456")
                .value_parser(clap::value_parser!(u32).range(19456..=65536)),
        )
        .arg(
            Arg::new("oauth-client-secret-iterations")
                .long("oauth-client-secret-iterations")
                .env("PERMESI_OAUTH_CLIENT_SECRET_ITERATIONS")
                .default_value("2")
                .value_parser(clap::value_parser!(u32).range(2..=6)),
        )
        .arg(
            Arg::new("oauth-client-secret-parallelism")
                .long("oauth-client-secret-parallelism")
                .env("PERMESI_OAUTH_CLIENT_SECRET_PARALLELISM")
                .default_value("1")
                .value_parser(clap::value_parser!(u32).range(1..=4)),
        )
        .arg(
            Arg::new("oauth-client-secret-hash-workers")
                .long("oauth-client-secret-hash-workers")
                .env("PERMESI_OAUTH_CLIENT_SECRET_HASH_WORKERS")
                .default_value("2")
                .value_parser(clap::value_parser!(u32).range(1..=8)),
        )
        .arg(
            Arg::new("oidc-jwks-cache-ttl-seconds")
                .long("oidc-jwks-cache-ttl-seconds")
                .env("PERMESI_OIDC_JWKS_CACHE_TTL_SECONDS")
                .default_value("30")
                .value_parser(clap::value_parser!(i64).range(1..=300)),
        )
        .arg(
            Arg::new("oidc-signing-key-delay-seconds")
                .long("oidc-signing-key-delay-seconds")
                .env("PERMESI_OIDC_SIGNING_KEY_DELAY_SECONDS")
                .default_value("900")
                .value_parser(clap::value_parser!(i64).range(1..=86_400))
                .help("How long a new signing key is published before it signs, so that gateways know it (at least the JWKS cache time)"),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--help` prints the current value of an environment-backed argument unless the
    /// argument hides it, and these five hold a credential or an address that can carry one.
    #[test]
    fn help_shows_no_value_of_a_credential_bearing_argument() {
        let command = new();
        for name in [
            "dsn",
            "openbao-url",
            "openbao-role-id",
            "openbao-secret-id",
            "openbao-wrapped-token",
            "avatar-s3-access-key-id",
            "avatar-s3-secret-access-key",
        ] {
            let argument = command
                .get_arguments()
                .find(|argument| argument.get_id() == name);
            assert!(
                argument.is_some_and(clap::Arg::is_hide_env_values_set),
                "{name} would print its environment value in --help"
            );
        }
    }

    #[test]
    fn test_new() {
        let command = new();

        assert_eq!(command.get_name(), "permesi");
        assert_eq!(
            command.get_about().map(ToString::to_string),
            Some("Identity and Access Management".to_string())
        );
        assert_eq!(
            command.get_version().map(ToString::to_string),
            Some(env!("CARGO_PKG_VERSION").to_string())
        );
    }

    #[test]
    fn test_check_port_and_dsn() {
        let command = new();
        let matches = command.get_matches_from(vec![
            "permesi",
            "--port",
            "8080",
            "--frontend-base-url=https://permesi.dev",
            "--opaque-server-id=auth.permesi.dev",
            "--oidc-issuer=https://auth.permesi.dev",
            "--admission-issuer=https://genesis.permesi.dev",
            "--dsn",
            "postgres://user:password@localhost:5432/permesi",
            "--tls-pem-bundle",
            "/tmp/permesi-bundle.pem",
            "--openbao-url",
            "https://openbao.tld:8200",
            "--openbao-role-id",
            "role-id",
            "--openbao-secret-id",
            "secret-id",
        ]);

        assert_eq!(matches.get_one::<u16>("port").copied(), Some(8080));
        assert_eq!(
            matches.get_one::<String>("dsn").cloned(),
            Some("postgres://user:password@localhost:5432/permesi".to_string())
        );
        assert_eq!(
            matches.get_one::<String>(ARG_OPENBAO_URL).cloned(),
            Some("https://openbao.tld:8200".to_string())
        );
        assert_eq!(
            matches.get_one::<String>(ARG_OPENBAO_ROLE_ID).cloned(),
            Some("role-id".to_string())
        );
        assert_eq!(
            matches.get_one::<String>(ARG_OPENBAO_SECRET_ID).cloned(),
            Some("secret-id".to_string())
        );
    }

    /// A guessed name would let one instance accept what was made for another.
    #[test]
    fn instance_names_are_required_and_the_missing_one_is_named() {
        let command = new().mut_args(|arg| arg.env(None::<&str>));
        let arguments = [
            "permesi",
            "--frontend-base-url=https://example.test",
            "--opaque-server-id=auth.example.test",
            "--oidc-issuer=https://auth.example.test",
            "--admission-issuer=https://genesis.example.test",
            "--dsn=postgres://localhost/app",
            "--socket-path=/tmp/permesi.sock",
            "--openbao-url=/tmp/openbao.sock",
        ];
        assert!(command.clone().try_get_matches_from(arguments).is_ok());
        for name in [
            "--frontend-base-url",
            "--opaque-server-id",
            "--oidc-issuer",
            "--admission-issuer",
        ] {
            let rest = arguments
                .iter()
                .filter(|argument| !argument.starts_with(name));
            let error = command
                .clone()
                .try_get_matches_from(rest)
                .err()
                .map(|error| (error.kind(), error.to_string()));
            assert!(
                error.as_ref().is_some_and(|(kind, message)| {
                    *kind == clap::error::ErrorKind::MissingRequiredArgument
                        && message.contains(name)
                }),
                "{name}: {error:?}"
            );
        }
    }

    #[test]
    fn test_check_env() {
        temp_env::with_vars(
            [
                ("PERMESI_FRONTEND_BASE_URL", Some("https://permesi.dev")),
                ("PERMESI_OPAQUE_SERVER_ID", Some("auth.permesi.dev")),
                ("PERMESI_OIDC_ISSUER", Some("https://auth.permesi.dev")),
                ("PERMESI_ADMISSION_ISS", Some("https://genesis.permesi.dev")),
                ("PERMESI_TLS_PEM_BUNDLE", Some("/tmp/permesi-bundle.pem")),
                ("PERMESI_OPENBAO_URL", Some("https://openbao.tld:8200")),
                ("PERMESI_OPENBAO_ROLE_ID", Some("role_id")),
                ("PERMESI_OPENBAO_SECRET_ID", Some("secret_id")),
                ("PERMESI_PORT", Some("443")),
                (
                    "PERMESI_DSN",
                    Some("postgres://user:password@localhost:5432/permesi"),
                ),
                ("PERMESI_LOG_LEVEL", Some("info")),
                ("PERMESI_OPENBAO_KV_MOUNT", Some("secret/custom")),
                ("PERMESI_OPENBAO_KV_PATH", Some("config/custom")),
                ("PERMESI_OPENBAO_TRANSIT_MOUNT", Some("transit/custom")),
            ],
            || {
                let command = new();
                let matches = command.get_matches_from(vec!["permesi"]);
                assert_eq!(matches.get_one::<u16>("port").copied(), Some(443));
                assert_eq!(
                    matches.get_one::<String>("dsn").cloned(),
                    Some("postgres://user:password@localhost:5432/permesi".to_string())
                );
                assert_eq!(
                    matches.get_one::<String>(ARG_OPENBAO_URL).cloned(),
                    Some("https://openbao.tld:8200".to_string())
                );
                assert_eq!(
                    matches.get_one::<u8>(logging::ARG_VERBOSITY).copied(),
                    Some(2)
                );
                assert_eq!(
                    matches
                        .get_one::<String>(ARG_OPENBAO_KV_MOUNT)
                        .map(String::as_str),
                    Some("secret/custom")
                );
                assert_eq!(
                    matches
                        .get_one::<String>(ARG_OPENBAO_KV_PATH)
                        .map(String::as_str),
                    Some("config/custom")
                );
                assert_eq!(
                    matches
                        .get_one::<String>(ARG_OPENBAO_TRANSIT_MOUNT)
                        .map(String::as_str),
                    Some("transit/custom")
                );
            },
        );
    }

    #[test]
    fn test_openbao_mount_defaults() {
        temp_env::with_vars(
            [
                ("PERMESI_OPENBAO_KV_MOUNT", None::<&str>),
                ("PERMESI_OPENBAO_KV_PATH", None::<&str>),
                ("PERMESI_OPENBAO_TRANSIT_MOUNT", None::<&str>),
            ],
            || {
                let command = new();
                let matches = command.get_matches_from(vec![
                    "permesi",
                    "--frontend-base-url=https://permesi.dev",
                    "--opaque-server-id=auth.permesi.dev",
                    "--oidc-issuer=https://auth.permesi.dev",
                    "--admission-issuer=https://genesis.permesi.dev",
                    "--dsn",
                    "postgres://user:password@localhost:5432/permesi",
                    "--tls-pem-bundle",
                    "/tmp/permesi-bundle.pem",
                    "--openbao-url",
                    "https://openbao.tld:8200",
                    "--openbao-role-id",
                    "role-id",
                    "--openbao-secret-id",
                    "secret-id",
                ]);

                assert_eq!(
                    matches
                        .get_one::<String>(ARG_OPENBAO_KV_MOUNT)
                        .map(String::as_str),
                    Some("secret/permesi")
                );
                assert_eq!(
                    matches
                        .get_one::<String>(ARG_OPENBAO_KV_PATH)
                        .map(String::as_str),
                    Some("config")
                );
                assert_eq!(
                    matches
                        .get_one::<String>(ARG_OPENBAO_TRANSIT_MOUNT)
                        .map(String::as_str),
                    Some("transit/permesi")
                );
            },
        );
    }

    #[test]
    fn test_check_log_level_env() {
        // loop cover all possible value_parse
        let levels = ["error", "warn", "info", "debug", "trace"];
        for (index, &level) in levels.iter().enumerate() {
            temp_env::with_vars(
                [
                    ("PERMESI_LOG_LEVEL", Some(level)),
                    ("PERMESI_FRONTEND_BASE_URL", Some("https://permesi.dev")),
                    ("PERMESI_OPAQUE_SERVER_ID", Some("auth.permesi.dev")),
                    ("PERMESI_OIDC_ISSUER", Some("https://auth.permesi.dev")),
                    ("PERMESI_ADMISSION_ISS", Some("https://genesis.permesi.dev")),
                    ("PERMESI_TLS_PEM_BUNDLE", Some("/tmp/permesi-bundle.pem")),
                    ("PERMESI_OPENBAO_URL", Some("http://openbao.tld:8200")),
                    ("PERMESI_OPENBAO_ROLE_ID", Some("role_id")),
                    ("PERMESI_OPENBAO_SECRET_ID", Some("secret_id")),
                    (
                        "PERMESI_DSN",
                        Some("postgres://user:password@localhost:5432/permesi"),
                    ),
                ],
                || {
                    let command = new();
                    let matches = command.get_matches_from(vec!["permesi"]);
                    assert_eq!(
                        matches.get_one::<u8>(logging::ARG_VERBOSITY).copied(),
                        u8::try_from(index).ok()
                    );
                },
            );
        }
    }

    #[test]
    fn test_check_log_level_verbosity() {
        // loop cover all possible value_parse
        let levels = ["error", "warn", "info", "debug", "trace"];
        for (index, _) in levels.iter().enumerate() {
            temp_env::with_vars([("PERMESI_LOG_LEVEL", None::<String>)], || {
                let mut args = vec![
                    "permesi".to_string(),
                    "--frontend-base-url=https://permesi.dev".to_string(),
                    "--opaque-server-id=auth.permesi.dev".to_string(),
                    "--oidc-issuer=https://auth.permesi.dev".to_string(),
                    "--admission-issuer=https://genesis.permesi.dev".to_string(),
                    "--dsn".to_string(),
                    "postgres://user:password@localhost:5432/permesi".to_string(),
                    "--tls-pem-bundle".to_string(),
                    "/tmp/permesi-bundle.pem".to_string(),
                    "--openbao-url".to_string(),
                    "https://openbao.tld:8200".to_string(),
                    "--openbao-role-id".to_string(),
                    "role_id".to_string(),
                    "--openbao-secret-id".to_string(),
                    "secret_id".to_string(),
                ];

                // Add the appropriate number of "-v" flags based on the index
                if index > 0 {
                    let v = format!("-{}", "v".repeat(index));
                    args.push(v);
                }

                let command = new();

                let matches = command.get_matches_from(args);

                assert_eq!(
                    matches.get_one::<u8>(logging::ARG_VERBOSITY).copied(),
                    u8::try_from(index).ok()
                );
            });
        }
    }

    #[test]
    fn test_removed_args_fail() {
        let command = new();
        // openbao-addr should be rejected
        let result = command.clone().try_get_matches_from(vec![
            "permesi",
            "--frontend-base-url=https://permesi.dev",
            "--opaque-server-id=auth.permesi.dev",
            "--oidc-issuer=https://auth.permesi.dev",
            "--admission-issuer=https://genesis.permesi.dev",
            "--dsn",
            "postgres://localhost",
            "--openbao-addr",
            "http://addr",
        ]);
        assert_eq!(
            result.map_err(|e| e.kind()),
            Err(clap::error::ErrorKind::UnknownArgument)
        );

        // openbao-policy should be rejected
        let result = command.try_get_matches_from(vec![
            "permesi",
            "--frontend-base-url=https://permesi.dev",
            "--opaque-server-id=auth.permesi.dev",
            "--oidc-issuer=https://auth.permesi.dev",
            "--admission-issuer=https://genesis.permesi.dev",
            "--dsn",
            "postgres://localhost",
            "--openbao-policy",
            "policy",
        ]);
        assert_eq!(
            result.map_err(|e| e.kind()),
            Err(clap::error::ErrorKind::UnknownArgument)
        );
    }

    // Helper to clear env vars for TCP validation tests
    fn with_cleared_openbao_env<F, R>(f: F) -> R
    where
        F: FnOnce() -> R,
    {
        temp_env::with_vars(
            [
                ("PERMESI_OPENBAO_ROLE_ID", None::<&str>),
                ("PERMESI_OPENBAO_SECRET_ID", None::<&str>),
                ("PERMESI_OPENBAO_WRAPPED_TOKEN", None::<&str>),
            ],
            f,
        )
    }

    #[test]
    fn test_validate_tcp_missing_role() -> Result<(), Box<dyn std::error::Error>> {
        with_cleared_openbao_env(|| {
            let command = new();
            // 1. TCP mode (http) missing role-id
            let matches = command.try_get_matches_from(vec![
                "permesi",
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn",
                "postgres://",
                "--tls-pem-bundle",
                "bundle",
                "--openbao-url",
                "http://openbao:8200",
            ])?;
            assert!(validate(&matches).is_err(), "Should fail missing role-id");
            Ok(())
        })
    }

    #[test]
    fn test_validate_tcp_missing_secret() -> Result<(), Box<dyn std::error::Error>> {
        with_cleared_openbao_env(|| {
            let command = new();
            // 2. TCP mode (https) missing secret-id/wrapped-token
            let matches = command.try_get_matches_from(vec![
                "permesi",
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn",
                "postgres://",
                "--tls-pem-bundle",
                "bundle",
                "--openbao-url",
                "https://openbao:8200",
                "--openbao-role-id",
                "role",
            ])?;
            assert!(
                validate(&matches).is_err(),
                "Should fail missing secret-id/wrapped-token"
            );
            Ok(())
        })
    }

    #[test]
    fn test_validate_tcp_valid() -> Result<(), Box<dyn std::error::Error>> {
        with_cleared_openbao_env(|| {
            let command = new();
            // 3. TCP mode (http) valid
            let matches = command.try_get_matches_from(vec![
                "permesi",
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn",
                "postgres://",
                "--tls-pem-bundle",
                "bundle",
                "--openbao-url",
                "http://openbao:8200",
                "--openbao-role-id",
                "role",
                "--openbao-secret-id",
                "secret",
            ])?;
            assert!(
                validate(&matches).is_ok(),
                "Should pass with valid TCP args"
            );
            Ok(())
        })
    }

    #[test]
    fn test_validate_agent_unix() -> Result<(), Box<dyn std::error::Error>> {
        with_cleared_openbao_env(|| {
            let command = new();
            // 4. Agent mode (unix socket) valid without auth
            let matches = command.try_get_matches_from(vec![
                "permesi",
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn",
                "postgres://",
                "--tls-pem-bundle",
                "bundle",
                "--openbao-url",
                "unix:///tmp/agent.sock",
            ])?;
            assert!(validate(&matches).is_ok(), "Should pass with unix socket");
            Ok(())
        })
    }

    #[test]
    fn test_validate_agent_path() -> Result<(), Box<dyn std::error::Error>> {
        with_cleared_openbao_env(|| {
            let command = new();
            // 5. Agent mode (path) valid without auth
            let matches = command.try_get_matches_from(vec![
                "permesi",
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn",
                "postgres://",
                "--tls-pem-bundle",
                "bundle",
                "--openbao-url",
                "/tmp/agent.sock",
            ])?;
            assert!(validate(&matches).is_ok(), "Should pass with socket path");
            Ok(())
        })
    }

    #[test]
    fn test_socket_conflicts() {
        let command = new();

        // Conflict: socket-path AND port
        let result = command.clone().try_get_matches_from(vec![
            "permesi",
            "--frontend-base-url=https://permesi.dev",
            "--opaque-server-id=auth.permesi.dev",
            "--oidc-issuer=https://auth.permesi.dev",
            "--admission-issuer=https://genesis.permesi.dev",
            "--dsn",
            "postgres://",
            "--socket-path",
            "/tmp/permesi.sock",
            "--port",
            "9090",
        ]);
        assert_eq!(
            result.map_err(|e| e.kind()),
            Err(clap::error::ErrorKind::ArgumentConflict)
        );

        // Conflict: socket-path AND tls-pem-bundle
        let result = command.try_get_matches_from(vec![
            "permesi",
            "--frontend-base-url=https://permesi.dev",
            "--opaque-server-id=auth.permesi.dev",
            "--oidc-issuer=https://auth.permesi.dev",
            "--admission-issuer=https://genesis.permesi.dev",
            "--dsn",
            "postgres://",
            "--socket-path",
            "/tmp/permesi.sock",
            "--tls-pem-bundle",
            "/tmp/bundle.pem",
        ]);
        assert_eq!(
            result.map_err(|e| e.kind()),
            Err(clap::error::ErrorKind::ArgumentConflict)
        );
    }

    #[test]
    fn webauthn_cli_rejects_invalid_ttl_and_preview_policy() {
        for (flag, value) in [
            ("--passkeys-challenge-ttl-seconds", "0"),
            ("--passkeys-challenge-ttl-seconds", "3601"),
            ("--passkeys-preview-mode", "yes"),
        ] {
            assert!(
                super::with_webauthn_args(Command::new("test"))
                    .try_get_matches_from(["test", flag, value])
                    .is_err()
            );
        }
    }

    #[test]
    fn webauthn_cli_preserves_explicit_rp_origin_and_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        let matches = super::with_webauthn_args(Command::new("test")).try_get_matches_from([
            "test",
            "--passkeys-rp-id",
            "example.com",
            "--passkeys-rp-name",
            "Example",
            "--passkeys-allowed-origins",
            "https://example.com:8443",
            "--passkeys-challenge-ttl-seconds",
            "60",
            "--passkeys-preview-mode",
            "false",
        ])?;
        assert_eq!(
            matches
                .get_one::<String>("passkeys-rp-id")
                .map(String::as_str),
            Some("example.com")
        );
        assert_eq!(
            matches
                .get_one::<String>("passkeys-allowed-origins")
                .map(String::as_str),
            Some("https://example.com:8443")
        );
        assert_eq!(
            matches.get_one::<u64>("passkeys-challenge-ttl-seconds"),
            Some(&60)
        );
        assert_eq!(
            matches.get_one::<bool>("passkeys-preview-mode"),
            Some(&false)
        );
        Ok(())
    }
}
