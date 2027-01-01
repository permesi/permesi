//! Command-line argument dispatch and server initialization.
//!
//! This module parses validated CLI arguments and maps them to the appropriate
//! action, such as starting the API server with its full configuration state.

use crate::cli::actions::{Action, server::Args};
use crate::cli::commands::{admission, auth, database, openbao, operator_link, tls};
use anyhow::{Context, Result, anyhow};

#[cfg(test)]
mod native_tests;

/// The validated address of the metrics listener. The setting it replaced stops the start, because
/// ignoring it would end somebody's monitoring without a word.
fn metrics_addr(
    matches: &clap::ArgMatches,
) -> Result<Option<service_utils::metrics_listener::MetricsAddr>> {
    anyhow::ensure!(
        matches
            .get_one::<String>("email-metrics-addr")
            .is_none_or(String::is_empty),
        "--email-metrics-addr (PERMESI_EMAIL_METRICS_ADDR) is now --metrics-addr (PERMESI_METRICS_ADDR), which also serves the email metrics: rename it"
    );
    Ok(matches
        .get_one::<std::net::SocketAddr>("metrics-addr")
        .copied()
        .map(service_utils::metrics_listener::MetricsAddr::try_from)
        .transpose()?)
}

/// Validate the complete reset policy even if disabled; only explicit opt-in grants a window.
fn password_reset_policy(
    matches: &clap::ArgMatches,
) -> Result<Option<crate::api::handlers::auth::ResetWindow>> {
    let ttl = *matches
        .get_one::<i64>("password-reset-ttl-seconds")
        .context("missing reset TTL")?;
    let cooldown = *matches
        .get_one::<i64>("password-reset-cooldown-seconds")
        .context("missing reset cooldown")?;
    anyhow::ensure!(
        (60..=3600).contains(&ttl) && (1..=600).contains(&cooldown) && cooldown < ttl,
        "invalid password reset cooldown or TTL"
    );
    let quota = crate::api::handlers::auth::registration::MailQuota::from_matches(
        matches,
        "password-reset-mails-per-network-day",
        "password-reset-mails-per-mailbox-day",
    )?;
    Ok(matches.get_flag("password-reset-enabled").then_some(
        crate::api::handlers::auth::ResetWindow {
            ttl,
            cooldown,
            quota,
        },
    ))
}

/// Normalize an OpenBao mount path received from CLI/env.
///
/// Mounts are stored without leading/trailing slashes and must not be empty
/// after normalization.
fn normalize_openbao_mount(arg: &str, value: &str) -> Result<String> {
    let normalized = value.trim_matches('/').to_string();
    if normalized.is_empty() {
        return Err(anyhow!("invalid argument: --{arg} must not be empty"));
    }
    if normalized.chars().any(char::is_whitespace) {
        return Err(anyhow!(
            "invalid argument: --{arg} must not contain whitespace"
        ));
    }
    Ok(normalized)
}

/// Accepts a sign-in lifetime between a minute and the documented maximum.
fn session_ttl(seconds: i64) -> Result<i64> {
    anyhow::ensure!(
        (60..=auth::MAX_SESSION_TTL).contains(&seconds),
        "invalid sign-in lifetime"
    );
    Ok(seconds)
}

fn require_positive(arg: &str, value: i64) -> Result<i64> {
    if value > 0 {
        Ok(value)
    } else {
        Err(anyhow!(
            "invalid argument: --{arg} must be greater than zero"
        ))
    }
}

/// Resolves trusted RP/origin defaults and revalidates clap-defined `WebAuthn` policy.
fn passkey_config(
    matches: &clap::ArgMatches,
    options: &auth::Options,
) -> Result<crate::webauthn::PasskeyConfig> {
    // Revalidate clap settings and resolve implicit RP/origin defaults from trusted auth configuration.
    let base_auth =
        crate::api::handlers::auth::AuthConfig::from_frontend(options.frontend_urls.clone())
            .with_cors_allowed_origins(options.cors_allowed_origins.clone());
    crate::webauthn::PasskeyConfig::new(
        matches
            .get_one::<String>("passkeys-rp-id")
            .cloned()
            .unwrap_or_else(|| base_auth.webauthn_rp_id().to_owned()),
        matches
            .get_one::<String>("passkeys-rp-name")
            .cloned()
            .context("missing passkey RP name")?,
        matches
            .get_one::<String>("passkeys-allowed-origins")
            .map_or_else(
                || base_auth.webauthn_allowed_origins(),
                |s| Ok(s.split(',').map(|v| v.trim().to_owned()).collect()),
            )?,
        std::time::Duration::from_secs(
            *matches
                .get_one::<u64>("passkeys-challenge-ttl-seconds")
                .context("missing passkey TTL")?,
        ),
        *matches
            .get_one::<bool>("passkeys-preview-mode")
            .context("missing passkey preview policy")?,
    )
}

/// Reads the clap-validated MFA requirement; an unparseable value never reaches here.
fn mfa_required(matches: &clap::ArgMatches) -> Result<bool> {
    matches
        .get_one::<bool>("mfa-required")
        .copied()
        .context("missing MFA requirement policy")
}

/// Revalidates the budgets and deadline ordering of application changes after clap parsing.
fn application_change_policy(
    matches: &clap::ArgMatches,
) -> Result<crate::api::mutation::MutationPolicy> {
    crate::api::mutation::MutationPolicy::new(
        *matches
            .get_one::<i64>("application-lock-timeout-ms")
            .context("missing application lock timeout")?,
        *matches
            .get_one::<u64>("application-change-timeout-ms")
            .context("missing application mutation timeout")?,
    )
}

/// Checks the number again, because matches made by a program can bypass the range of clap.
fn max_machines(matches: &clap::ArgMatches) -> Result<crate::oauth::machines::MaxMachines> {
    crate::oauth::machines::MaxMachines::new(
        *matches
            .get_one::<i64>("max-machines-per-application")
            .context("missing limit of machines")?,
    )
}

/// Rechecks the challenge budget after clap so programmatic matches cannot bypass bounds.
fn mfa_challenge_limit(matches: &clap::ArgMatches) -> Result<i32> {
    let limit = *matches
        .get_one::<i32>("mfa-challenge-max-attempts")
        .context("missing MFA challenge attempt limit")?;
    if !(1..=20).contains(&limit) {
        return Err(anyhow!("invalid MFA challenge attempt limit"));
    }
    Ok(limit)
}

/// Revalidates how long sign-in activity is kept; the database enforces the same limits.
fn activity_retention(
    matches: &clap::ArgMatches,
) -> Result<crate::api::handlers::auth::activity::Retention> {
    crate::api::handlers::auth::activity::Retention::from_days(
        *matches
            .get_one::<i32>("activity-retention-days")
            .context("missing activity-retention-days")?,
    )
}

/// Revalidates pending-state capacity against both process and PostgreSQL integer bounds.
fn pending_state_limit(value: u64) -> Result<usize> {
    let auth_max_pending_states = usize::try_from(value)
        .context("--auth-max-pending-states exceeds this platform's capacity")?;
    if auth_max_pending_states == 0 {
        return Err(anyhow!(
            "invalid argument: --{} must be greater than zero",
            auth::ARG_AUTH_MAX_PENDING_STATES
        ));
    }
    i64::try_from(auth_max_pending_states)
        .context("--auth-max-pending-states exceeds PostgreSQL capacity")?;
    Ok(auth_max_pending_states)
}

/// Revalidate auth selection at dispatch; Kubernetes settings never activate fallback.
/// Auto sockets retain Agent behavior, including ignored `AppRole` arguments.
pub(crate) fn openbao_auth(
    matches: &clap::ArgMatches,
) -> Result<Option<openbao_client::kubernetes::KubernetesAuth>> {
    let url = matches
        .get_one::<String>("openbao-url")
        .context("missing --openbao-url")?;
    let target = openbao_client::OpenBaoTarget::parse(url)?;
    let method = matches
        .get_one::<String>("openbao-auth-method")
        .context("missing --openbao-auth-method")?;
    let role_id = matches.get_one::<String>("openbao-role-id");
    let secret_id = matches.get_one::<String>("openbao-secret-id");
    let wrapped = matches.get_one::<String>("openbao-wrapped-token");
    let mount = matches
        .get_one::<String>("openbao-kubernetes-auth-mount")
        .context("missing Kubernetes auth mount")?;
    openbao_client::kubernetes::validate_auth_mount(mount).map_err(|e| anyhow!(e))?;
    let role = matches.get_one::<String>("openbao-kubernetes-role");
    let token_path = matches
        .get_one::<String>("openbao-kubernetes-token-path")
        .context("missing Kubernetes token path")?;
    if token_path.trim().is_empty() {
        return Err(anyhow!("--openbao-kubernetes-token-path must not be empty"));
    }
    if !matches!(method.as_str(), "auto" | "approle" | "kubernetes") {
        return Err(anyhow!("invalid --openbao-auth-method"));
    }
    if method != "auto" && !target.is_tcp() {
        return Err(anyhow!(
            "explicit --openbao-auth-method requires a TCP OpenBao URL"
        ));
    }
    if method == "kubernetes" {
        if role_id.is_some() || secret_id.is_some() || wrapped.is_some() {
            return Err(anyhow!(
                "AppRole credentials are forbidden with --openbao-auth-method kubernetes"
            ));
        }
        let role = role
            .filter(|r| !r.trim().is_empty())
            .context("--openbao-kubernetes-role is required for Kubernetes authentication")?;
        openbao_client::kubernetes::kubernetes_login_url(url, mount)?;
        return Ok(Some(openbao_client::kubernetes::KubernetesAuth {
            mount: mount.clone(),
            role: role.clone(),
            token_path: token_path.into(),
        }));
    }
    if role.is_some()
        || [
            "openbao-kubernetes-auth-mount",
            "openbao-kubernetes-token-path",
        ]
        .iter()
        .any(|arg| {
            matches
                .value_source(arg)
                .is_some_and(|source| source != clap::parser::ValueSource::DefaultValue)
        })
    {
        return Err(anyhow!(
            "Kubernetes settings require --openbao-auth-method kubernetes"
        ));
    }
    if target.is_tcp() {
        if role_id.is_none_or(|r| r.trim().is_empty()) {
            return Err(anyhow!(
                "--openbao-role-id is required for AppRole TCP mode"
            ));
        }
        if secret_id.is_some() && wrapped.is_some() {
            return Err(anyhow!(
                "--openbao-secret-id conflicts with --openbao-wrapped-token"
            ));
        }
        if secret_id.or(wrapped).is_none_or(|s| s.trim().is_empty()) {
            return Err(anyhow!(
                "--openbao-secret-id or --openbao-wrapped-token is required for AppRole TCP mode"
            ));
        }
    }
    Ok(None)
}

/// Construct the service budget from clap-validated limits and recheck every bound.
fn work_limits(
    matches: &clap::ArgMatches,
    group: &str,
) -> anyhow::Result<service_utils::work_limit::Limits> {
    let value = |suffix| {
        matches
            .get_one::<u32>(&format!("{group}-{suffix}"))
            .copied()
            .ok_or_else(|| anyhow::anyhow!("missing work limit"))
    };
    let wait = matches
        .get_one::<u64>("request-wait-milliseconds")
        .copied()
        .context("missing --request-wait-milliseconds")?;
    let places = matches
        .get_one::<u32>("request-wait-places")
        .copied()
        .context("missing --request-wait-places")?;
    service_utils::work_limit::Limits::new(
        value("requests-per-second")?,
        value("burst")?,
        value("max-in-flight")?,
    )?
    .with_waiting(std::time::Duration::from_millis(wait), places)
}

/// Recheck the clock-skew allowance on admission tokens: it only moves the earliest
/// acceptable issue time, and stays far below the 60 second minimum token lifetime.
fn admission_iat_leeway(matches: &clap::ArgMatches) -> Result<i64> {
    let leeway = *matches
        .get_one::<i64>("admission-iat-leeway-seconds")
        .context("missing admission issue-time leeway")?;
    anyhow::ensure!(
        (0..=admission_token::MAX_IAT_LEEWAY_SECONDS).contains(&leeway),
        "admission issue-time leeway must be between 0 and 30 seconds"
    );
    Ok(leeway)
}

/// Recheck the refresh interval against the maximum withdrawal window at startup.
fn admission_timing(
    matches: &clap::ArgMatches,
) -> Result<(std::time::Duration, std::time::Duration)> {
    let refresh = *matches
        .get_one::<u64>("admission-refresh-seconds")
        .context("missing admission refresh interval")?;
    let max_age = *matches
        .get_one::<u64>("admission-max-age-seconds")
        .context("missing admission maximum age")?;
    anyhow::ensure!(
        refresh > 0 && refresh < max_age && max_age <= 60,
        "admission refresh must precede the maximum age of at most 60 seconds"
    );
    Ok((
        std::time::Duration::from_secs(refresh),
        std::time::Duration::from_secs(max_age),
    ))
}

/// Recheck the timeout and lifetime of persisted OPAQUE exchanges before dispatch.
fn validate_opaque_limits(auth_opts: &auth::Options) -> Result<()> {
    if !(1..=3600).contains(&auth_opts.opaque.login_ttl_seconds) {
        return Err(anyhow!(
            "invalid argument: --{} must be between 1 and 3600",
            auth::ARG_OPAQUE_LOGIN_TTL
        ));
    }
    if !(1..=10_000).contains(&auth_opts.opaque.exchange_timeout_ms) {
        return Err(anyhow!(
            "invalid argument: --{} must be between 1 and 10000",
            auth::ARG_OPAQUE_EXCHANGE_TIMEOUT
        ));
    }
    Ok(())
}

/// Rechecks the operator elevation lifetime after clap. Outside the range every
/// elevation would be refused, so the server does not start with such a value.
fn admin_ttl(value: i64) -> Result<i64> {
    if auth::PLATFORM_ADMIN_TTL_RANGE.contains(&value) {
        Ok(value)
    } else {
        Err(anyhow!(
            "invalid argument: --{} must be between {} and {}",
            auth::ARG_PLATFORM_ADMIN_TTL,
            auth::PLATFORM_ADMIN_TTL_RANGE.start(),
            auth::PLATFORM_ADMIN_TTL_RANGE.end()
        ))
    }
}

/// Refuse a clear-text OpenBao address unless the host is loopback or the operator opted
/// in, and say so on every start when the opt-in is what let the address through.
fn require_encrypted_openbao(
    matches: &clap::ArgMatches,
    target: &openbao_client::OpenBaoTarget,
) -> Result<()> {
    // One decision admits the address and decides the notice, so the two cannot
    // disagree when a name resolves differently from one look to the next.
    if target.relies_on_insecure_http(matches.get_flag("openbao-allow-insecure-http"))? {
        // Error level is the default verbosity; this must show on every start.
        tracing::error!(
            "OpenBao is reached over plain http: tokens and secrets cross the network in \
             clear text (--openbao-allow-insecure-http)"
        );
    }
    Ok(())
}

/// The HTTP deadlines, checked against the token endpoint's own. That endpoint answers
/// a slow exchange in the OAuth error format when its deadline passes; a request timeout
/// at or below that deadline would cut the request off first, with the generic answer.
fn http_limits(
    matches: &clap::ArgMatches,
    oauth: &crate::oauth::config::OAuthConfig,
) -> Result<service_utils::http_limits::HttpLimits> {
    let http = crate::cli::commands::http::parse(matches)?;
    anyhow::ensure!(
        http.request_timeout() > std::time::Duration::from_millis(oauth.tokens.timeout_ms),
        "--request-timeout-seconds must be longer than --oauth-token-timeout-ms"
    );
    Ok(http)
}

/// Where uploaded avatars go, decided before OpenBao is reachable.
enum AvatarStorage {
    Disabled,
    Ready(crate::public_identity::s3::S3Config),
    /// The key pair is read from OpenBao at startup; both secrets are still empty here.
    AwaitingCredentials(crate::public_identity::s3::S3Config),
}

/// Revalidates the optional avatar bucket settings and the source of its key pair.
///
/// Naming any setting requires the complete set. With OpenBao as the source, a leftover key
/// option is refused rather than ignored, so it is always clear which pair is in use.
fn avatar_storage(matches: &clap::ArgMatches) -> Result<AvatarStorage> {
    let non_empty_arg = |name: &str| -> Option<String> {
        matches
            .get_one::<String>(name)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let endpoint = non_empty_arg("avatar-s3-endpoint");
    let bucket = non_empty_arg("avatar-s3-bucket");
    let access_key_id = non_empty_arg("avatar-s3-access-key-id");
    let secret_access_key = non_empty_arg("avatar-s3-secret-access-key");
    let from_openbao = match matches
        .get_one::<String>("avatar-s3-credential-source")
        .map(String::as_str)
    {
        Some("options") => false,
        Some("openbao") => true,
        _ => anyhow::bail!("invalid --avatar-s3-credential-source"),
    };

    let any_key_configured = access_key_id.is_some() || secret_access_key.is_some();
    if endpoint.is_none() && bucket.is_none() && !any_key_configured && !from_openbao {
        return Ok(AvatarStorage::Disabled);
    }
    let endpoint = endpoint
        .context("--avatar-s3-endpoint is required when S3 avatar storage is configured")?;
    let bucket =
        bucket.context("--avatar-s3-bucket is required when S3 avatar storage is configured")?;
    let (access_key_id, secret_access_key) = if from_openbao {
        anyhow::ensure!(
            !any_key_configured,
            "--avatar-s3-credential-source=openbao cannot be combined with --avatar-s3-access-key-id or --avatar-s3-secret-access-key"
        );
        (String::new(), String::new())
    } else {
        (
            access_key_id.context(
                "--avatar-s3-access-key-id is required when S3 avatar storage is configured",
            )?,
            secret_access_key.context(
                "--avatar-s3-secret-access-key is required when S3 avatar storage is configured",
            )?,
        )
    };
    let region = matches
        .get_one::<String>("avatar-s3-region")
        .cloned()
        .context("missing --avatar-s3-region")?;
    let force_path_style = *matches
        .get_one::<bool>("avatar-s3-force-path-style")
        .context("missing --avatar-s3-force-path-style")?;
    let timeout_secs = *matches
        .get_one::<u64>("avatar-s3-timeout-seconds")
        .context("missing --avatar-s3-timeout-seconds")?;
    let s3 = crate::public_identity::s3_config(
        endpoint,
        bucket,
        region,
        secrecy::SecretString::from(access_key_id),
        secrecy::SecretString::from(secret_access_key),
        force_path_style,
        std::time::Duration::from_secs(timeout_secs),
    );
    Ok(if from_openbao {
        AvatarStorage::AwaitingCredentials(s3)
    } else {
        AvatarStorage::Ready(s3)
    })
}

/// Revalidates public identity URLs, upload limits, and the optional avatar origin and bucket.
///
/// Defaults `--public-base-url` to the OAuth issuer (which serves `/a/*`,
/// `profile.json`, and `vcard` on split static-frontend deployments). Profile pages
/// (`/{public_id}`) always use the frontend origin, the only one that serves them. Operators
/// who proxy those paths on the root platform domain pass `--public-base-url` explicitly.
fn public_identity_config(
    matches: &clap::ArgMatches,
    auth_opts: &auth::Options,
    oauth: &crate::oauth::config::OAuthConfig,
) -> Result<std::sync::Arc<crate::public_identity::PublicIdentityConfig>> {
    let base_url = matches
        .get_one::<String>("public-base-url")
        .unwrap_or(&oauth.issuer);
    let max_upload = usize::try_from(
        *matches
            .get_one::<u64>("avatar-max-upload-bytes")
            .context("missing avatar-max-upload-bytes")?,
    )
    .context("avatar-max-upload-bytes exceeds platform usize")?;
    let quarantine_days = *matches
        .get_one::<i64>("username-quarantine-days")
        .context("missing username-quarantine-days")?;

    let config = crate::public_identity::PublicIdentityConfig::disabled(
        base_url,
        auth_opts.frontend_urls.origin(),
        max_upload,
        quarantine_days,
    )?
    .with_removed_avatar_retention(
        *matches
            .get_one::<i64>("removed-avatar-retention-days")
            .context("missing removed-avatar-retention-days")?,
    )?;
    let config = match avatar_storage(matches)? {
        AvatarStorage::Disabled => config,
        AvatarStorage::Ready(s3) => config.with_s3(&s3)?,
        AvatarStorage::AwaitingCredentials(s3) => config.with_pending_s3(s3)?,
    };
    let avatar_origin =
        matches.get_one::<crate::public_identity::avatar_origin::AvatarOrigin>("avatar-base-url");
    let config = match avatar_origin {
        Some(origin) => {
            // The issuer can differ from --public-base-url, and losing it would hide login.
            anyhow::ensure!(
                !origin.shares_host_with(&oauth.issuer),
                "--avatar-base-url needs its own hostname, but --oidc-issuer uses it too"
            );
            config.with_avatar_origin(origin.clone())?
        }
        None => config,
    };
    Ok(std::sync::Arc::new(config))
}

/// Returns the window, the limits per address and per account, and the account total. The total
/// may not be lower than one network's share, or that network could block the account for all.
fn validate_rate_limits(auth_opts: &auth::Options) -> Result<(i64, i64, i64, i64)> {
    let limits = &auth_opts.rate_limit;
    let attempts = require_positive(
        auth::ARG_AUTH_RATE_LIMIT_ACCOUNT_ATTEMPTS,
        limits.account_attempts,
    )?;
    let total = limits
        .account_total
        .unwrap_or_else(|| attempts.saturating_mul(auth::NETWORKS_PER_ACCOUNT));
    anyhow::ensure!(
        total >= attempts,
        "--{} must not be lower than --{}",
        auth::ARG_AUTH_RATE_LIMIT_ACCOUNT_TOTAL,
        auth::ARG_AUTH_RATE_LIMIT_ACCOUNT_ATTEMPTS
    );
    require_positive(
        auth::ARG_AUTH_RATE_LIMIT_LONGEST_BLOCK,
        limits.longest_block,
    )?;
    Ok((
        require_positive(auth::ARG_AUTH_RATE_LIMIT_WINDOW, limits.window_seconds)?,
        require_positive(auth::ARG_AUTH_RATE_LIMIT_IP_ATTEMPTS, limits.ip_attempts)?,
        attempts,
        total,
    ))
}

/// The checked OpenBao address, with the namespace of a second instance if one is set.
fn openbao_target(matches: &clap::ArgMatches, url: &str) -> Result<openbao_client::OpenBaoTarget> {
    let target = openbao_client::OpenBaoTarget::parse(url)
        .context("invalid PERMESI_OPENBAO_URL")?
        .in_namespace(
            matches
                .get_one::<String>(openbao::ARG_OPENBAO_NAMESPACE)
                .map(String::as_str),
        )
        .context("invalid PERMESI_OPENBAO_NAMESPACE")?;
    require_encrypted_openbao(matches, &target)?;
    Ok(target)
}

/// Revalidates the settings of `permesi operator-link`.
fn operator_link(matches: &clap::ArgMatches) -> Result<Action> {
    let text = |name: &str| matches.get_one::<String>(name).context("missing argument");
    let valid_hours = *matches
        .get_one::<i32>(operator_link::ARG_VALID_HOURS)
        .context("missing --valid-hours")?;
    anyhow::ensure!((1..=168).contains(&valid_hours), "invalid --valid-hours");
    let frontend = matches
        .get_one::<auth::FrontendUrls>(operator_link::ARG_FRONTEND)
        .context("missing --frontend-base-url")?;
    Ok(Action::OperatorLink(Box::new(
        crate::cli::actions::operator_link::Args {
            database: database::connection_target(matches, text(operator_link::ARG_DSN)?)?,
            email: operator_link::address(text(operator_link::ARG_EMAIL)?)
                .map_err(|err| anyhow!(err))?,
            valid_hours,
            frontend: frontend.origin().to_owned(),
        },
    )))
}

/// Map validated CLI matches to an action: the server, unless a subcommand was given.
///
/// # Errors
/// Returns an error if required arguments are missing or inconsistent.
pub fn handler(matches: &clap::ArgMatches) -> Result<Action> {
    if let Some((operator_link::NAME, matches)) = matches.subcommand() {
        operator_link(matches)
    } else {
        server(matches)
    }
}

/// The address and port of the HTTPS listener, checked again after clap.
fn listen_addr(matches: &clap::ArgMatches) -> Result<service_utils::tls::ListenAddr> {
    service_utils::tls::ListenAddr::new(
        matches.get_one::<std::net::IpAddr>("listen-addr").copied(),
        matches.get_one::<u16>("port").copied().unwrap_or(8080),
    )
}

/// Collects and revalidates the server's settings.
fn server(matches: &clap::ArgMatches) -> Result<Action> {
    let dsn = matches
        .get_one::<String>("dsn")
        .cloned()
        .context("missing required argument: --dsn")?;

    let openbao_kubernetes = openbao_auth(matches)?;

    let openbao_opts = openbao::Options::parse(matches)?;
    let openbao_kv_mount =
        normalize_openbao_mount(openbao::ARG_OPENBAO_KV_MOUNT, &openbao_opts.kv_mount)?;
    let openbao_transit_mount = normalize_openbao_mount(
        openbao::ARG_OPENBAO_TRANSIT_MOUNT,
        &openbao_opts.transit_mount,
    )?;
    let openbao_target = openbao_target(matches, &openbao_opts.url)?;

    let admission_opts = admission::Options::parse(matches)?;
    let auth_opts = auth::Options::parse(matches)?;
    validate_opaque_limits(&auth_opts)?;
    let auth_max_pending_states = pending_state_limit(auth_opts.max_pending_states)?;
    let (window, ip_attempts, account_attempts, account_total) = validate_rate_limits(&auth_opts)?;
    let passkeys = passkey_config(matches, &auth_opts)?;
    let mfa_challenge_max_attempts = mfa_challenge_limit(matches)?;
    let tls_opts = tls::Options::parse(matches)?;

    let db_pool = database::parse(matches)?;
    let database = database::connection_target(matches, &dsn)?;
    let oauth = crate::oauth::config::OAuthConfig::from_matches(matches)?;
    let http = http_limits(matches, &oauth)?;
    let application_changes = application_change_policy(matches)?;
    let public_identity = public_identity_config(matches, &auth_opts, &oauth)?;

    let registration = crate::api::handlers::auth::registration::Policy::from_matches(matches)?;
    auth_opts.check_mail_bounds()?;
    let email_delivery = crate::api::email::DeliveryConfig::from_matches(matches)?;
    let (admission_refresh, admission_max_age) = admission_timing(matches)?;
    let admission_iat_leeway = admission_iat_leeway(matches)?;
    Ok(Action::Server(Box::new(Args {
        public_limits: work_limits(matches, "public")?,
        protocol_limits: work_limits(matches, "protocol")?,

        registration,
        human_check: crate::api::handlers::auth::human_check::Settings::from_matches(matches)?,
        providers: crate::api::handlers::auth::providers::Settings::from_matches(matches)?,
        email_delivery,
        metrics_addr: metrics_addr(matches)?,
        listen: listen_addr(matches)?,
        socket_path: matches.get_one::<String>("socket-path").cloned(),
        dsn,
        database,
        db_pool,
        http,
        oauth,
        application_changes,
        max_machines: max_machines(matches)?,
        public_identity,
        openbao_url: openbao_opts.url,
        openbao_target,
        openbao_kubernetes,
        openbao_role_id: openbao_opts.role_id,
        openbao_secret_id: openbao_opts.secret_id,
        openbao_wrapped_token: openbao_opts.wrapped_token,
        admission_refresh,
        admission_max_age,
        admission_iat_leeway,
        admission_issuer: admission_opts.issuer,
        admission_audience: admission_opts.audience,
        tls_pem_bundle: tls_opts.map(|o| o.pem_bundle),
        frontend_urls: auth_opts.frontend_urls,
        cors_allowed_origins: auth_opts.cors_allowed_origins,
        email_token_ttl_seconds: auth_opts.email_token_ttl_seconds,
        email_resend_cooldown_seconds: auth_opts.email_resend_cooldown_seconds,
        password_reset: password_reset_policy(matches)?,
        session_ttl_seconds: session_ttl(auth_opts.session_ttl_seconds)?,
        max_sessions: require_positive(auth::ARG_MAX_SESSIONS, auth_opts.max_sessions)?,
        known_browser_ttl_seconds: require_positive(
            auth::ARG_KNOWN_BROWSER_TTL,
            auth_opts.known_browser_ttl_seconds,
        )?,
        email_outbox_poll_seconds: auth_opts.email_outbox.poll_seconds,
        email_outbox_batch_size: auth_opts.email_outbox.batch_size,
        email_outbox_backoff_base_seconds: auth_opts.email_outbox.backoff_base_seconds,
        email_outbox_backoff_max_seconds: auth_opts.email_outbox.backoff_max_seconds,
        passkeys,
        activity_retention: activity_retention(matches)?,
        mfa_challenge_max_attempts,
        mfa_required: mfa_required(matches)?,
        opaque_server_id: auth_opts.opaque.server_id,
        opaque_login_ttl_seconds: auth_opts.opaque.login_ttl_seconds,
        opaque_exchange_timeout_ms: auth_opts.opaque.exchange_timeout_ms,
        auth_max_pending_states,
        auth_operations: crate::api::handlers::auth::operations::OperationsConfig::from_matches(
            matches,
        )?,
        auth_rate_limit_window_seconds: window,
        auth_rate_limit_ip_attempts: ip_attempts,
        auth_rate_limit_account_attempts: account_attempts,
        auth_rate_limit_account_total: account_total,
        auth_rate_limit_longest_block: auth_opts.rate_limit.longest_block,
        platform_admin_ttl_seconds: admin_ttl(auth_opts.admin.ttl_seconds)?,
        platform_recent_auth_seconds: auth_opts.admin.recent_auth_seconds,
        openbao_kv_mount,
        openbao_kv_path: openbao_opts.kv_path,
        openbao_transit_mount,
    })))
}

#[cfg(test)]
fn smtp_fixture_command() -> clap::Command {
    crate::cli::commands::new()
        .mut_arg("smtp-host", |a| {
            a.env(None::<&str>).default_value("127.0.0.1")
        })
        .mut_arg("smtp-port", |a| a.env(None::<&str>).default_value("465"))
        .mut_arg("smtp-from", |a| {
            a.env(None::<&str>).default_value("fixture@permesi.test")
        })
        .mut_arg("smtp-tls", |a| {
            a.env(None::<&str>).default_value("implicit")
        })
        .mut_arg("smtp-credential-source", |a| a.env(None::<&str>))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The link command needs none of the server's settings, and refuses what cannot work.
    #[test]
    fn operator_link_needs_only_its_own_settings() -> Result<()> {
        let parse = |options: &[&str]| -> Result<Action> {
            let base = [
                "permesi",
                "operator-link",
                "--dsn=postgres://maker:secret@localhost/permesi",
                "--frontend-base-url=https://permesi.dev",
            ];
            let matches = smtp_fixture_command()
                .mut_args(|arg| arg.env(None::<&str>))
                .try_get_matches_from(base.iter().chain(options).copied())?;
            handler(&matches)
        };
        let action = parse(&["--email= Alice@Example.com "])?;
        assert!(!format!("{action:?}").contains("secret"));
        let Action::OperatorLink(args) = action else {
            anyhow::bail!("not the link command");
        };
        assert_eq!(
            (
                args.email.as_str(),
                args.valid_hours,
                args.frontend.as_str()
            ),
            ("alice@example.com", 24, "https://permesi.dev")
        );
        for refused in [
            &[][..],
            &["--email=nobody"],
            &["--email=alice@example.com", "--valid-hours=0"],
            &["--email=alice@example.com", "--valid-hours=169"],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
        Ok(())
    }

    /// The human check has one provider, and a puzzle is neither free nor endless.
    #[test]
    fn human_check_has_one_provider_and_bounded_puzzles() -> Result<()> {
        let configured = |options: &[&str]| -> Result<bool> {
            let base = [
                "permesi",
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn=postgres://localhost/app",
                "--socket-path=/tmp/permesi-dispatch-only.sock",
                "--openbao-url=/tmp/permesi-dispatch-only-agent.sock",
            ];
            let matches = smtp_fixture_command()
                .mut_args(|arg| arg.env(None::<&str>))
                .try_get_matches_from(base.iter().chain(options).copied())?;
            let Action::Server(args) = handler(&matches)? else {
                anyhow::bail!("not a server action");
            };
            Ok(args.human_check.is_some())
        };
        assert!(!configured(&[])?);
        for accepted in [
            "--turnstile-site-key=0x4AAA",
            "--proof-of-work-difficulty=16",
            "--proof-of-work-difficulty=24",
        ] {
            assert!(configured(&[accepted])?, "{accepted}");
        }
        for refused in ["15", "25", "-1", "hard"] {
            let option = format!("--proof-of-work-difficulty={refused}");
            assert!(configured(&[&option]).is_err(), "{refused}");
        }
        let both = configured(&[
            "--turnstile-site-key=0x4AAA",
            "--proof-of-work-difficulty=20",
        ]);
        assert!(both.is_err_and(|error| error.to_string().contains("not both")));
        Ok(())
    }

    /// Opening a private network needs exact hosts, and an unusable file must stop the start.
    #[test]
    fn provider_options_name_exact_hosts_and_usable_authorities() -> Result<()> {
        let configured = |options: &[String]| -> Result<String> {
            let base = [
                "permesi",
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn=postgres://localhost/app",
                "--socket-path=/tmp/permesi-dispatch-only.sock",
                "--openbao-url=/tmp/permesi-dispatch-only-agent.sock",
            ]
            .map(str::to_owned);
            let matches = smtp_fixture_command()
                .mut_args(|arg| arg.env(None::<&str>))
                .try_get_matches_from(base.iter().chain(options))?;
            let Action::Server(args) = handler(&matches)? else {
                anyhow::bail!("not a server action");
            };
            Ok(format!("{:?}", args.providers))
        };
        let host = |value: &str| format!("--provider-private-host={value}");
        let everything = "--provider-private-addresses".to_owned();
        assert!(configured(&[])?.contains("Public([])"));
        assert!(configured(std::slice::from_ref(&everything))?.contains("Anywhere"));
        let listed = configured(&[
            host("a.corp.example:8443,b.corp.example"),
            host("c.example"),
        ])?;
        for expected in ["8443", "b.corp.example", "c.example"] {
            assert!(listed.contains(expected), "{listed}");
        }
        for refused in [
            "",
            "*.corp.example",
            "10.0.0.1",
            "a.example,",
            "https://a.example",
        ] {
            assert!(configured(&[host(refused)]).is_err(), "{refused}");
        }
        let too_many = vec!["a.example"; 65].join(",");
        assert!(configured(&[host(&too_many)]).is_err());
        assert!(configured(&[everything, host("a.example")]).is_err());

        let name = format!("permesi-authority-{}.pem", uuid::Uuid::new_v4());
        let file = std::env::temp_dir().join(name);
        let option = [format!("--provider-ca-file={}", file.display())];
        assert!(configured(&option).is_err(), "a missing file");
        let key = rcgen::KeyPair::generate()?;
        let authority = rcgen::CertificateParams::new(Vec::new())?.self_signed(&key)?;
        let block = |content: &str| {
            format!("-----BEGIN CERTIFICATE-----\n{content}\n-----END CERTIFICATE-----\n")
        };
        for (content, usable) in [
            (String::new(), false),
            (key.serialize_pem(), false),
            (block("AAAA"), false),
            (block("%"), false),
            (authority.pem() + &block("AAAA"), false),
            (authority.pem() + &" ".repeat(1024 * 1024), false),
            (authority.pem(), true),
            (authority.pem().repeat(2), true),
        ] {
            std::fs::write(&file, &content)?;
            let start = content.get(..content.len().min(80)).unwrap_or_default();
            assert_eq!(configured(&option).is_ok(), usable, "{start}");
        }
        std::fs::remove_file(&file)?;
        Ok(())
    }

    /// An installation that raised the limit of one network before the total existed must still
    /// start, and a total below that limit must not.
    #[test]
    fn account_total_follows_the_network_limit_unless_set() -> Result<()> {
        let started = |options: &[&str]| -> Result<(i64, i64)> {
            let base = [
                "permesi",
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn",
                "postgres://localhost/app",
                "--socket-path",
                "/tmp/permesi-dispatch-only.sock",
                "--openbao-url",
                "/tmp/permesi-dispatch-only-agent.sock",
            ];
            let matches = smtp_fixture_command()
                .mut_args(|arg| arg.env(None::<&str>))
                .try_get_matches_from(base.iter().chain(options).copied())?;
            let Action::Server(args) = handler(&matches)? else {
                anyhow::bail!("not a server action");
            };
            Ok((
                args.auth_rate_limit_account_attempts,
                args.auth_rate_limit_account_total,
            ))
        };
        let attempts = "--auth-rate-limit-account-attempts";
        let total = "--auth-rate-limit-account-total";
        assert_eq!(started(&[])?, (10, 50));
        assert_eq!(started(&[attempts, "1000"])?, (1000, 5000));
        assert_eq!(started(&[attempts, "20", total, "20"])?, (20, 20));
        assert!(started(&[attempts, "20", total, "19"]).is_err());
        Ok(())
    }

    #[test]
    fn metrics_are_opt_in_and_the_old_setting_names_the_new_one() -> Result<()> {
        let command = smtp_fixture_command().mut_args(|arg| arg.env(None::<&str>));
        let start = |extra: &[&str]| -> Result<Option<_>> {
            let base = [
                "permesi",
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn=postgres://localhost/app",
                "--socket-path=/tmp/permesi-dispatch-only.sock",
                "--openbao-url=/tmp/permesi-dispatch-only-agent.sock",
            ];
            let matches = command
                .clone()
                .try_get_matches_from(base.iter().chain(extra))?;
            let Action::Server(args) = handler(&matches)? else {
                anyhow::bail!("not a server action");
            };
            Ok(args.metrics_addr)
        };
        assert_eq!(start(&[])?, None);
        for address in ["127.0.0.1:9899", "[::1]:9900", "0.0.0.0:9899"] {
            let expected = service_utils::metrics_listener::MetricsAddr::try_from(
                address.parse::<std::net::SocketAddr>()?,
            )?;
            assert_eq!(start(&["--metrics-addr", address])?, Some(expected));
        }
        for refused in ["127.0.0.1:0", "localhost:9899", ""] {
            assert!(start(&["--metrics-addr", refused]).is_err(), "{refused}");
        }
        for old in [
            &["--email-metrics-addr"][..],
            &["--email-metrics-addr", "127.0.0.1:9899"],
        ] {
            let refusal = start(old).err().map(|error| error.to_string());
            assert!(refusal.is_some_and(|text| text.contains("PERMESI_METRICS_ADDR")));
        }
        Ok(())
    }

    #[test]
    fn listen_address_is_optional_and_checked() -> Result<()> {
        let command = smtp_fixture_command().mut_args(|arg| arg.env(None::<&str>));
        let start = |extra: &[&str]| -> Result<String> {
            let base = [
                "permesi",
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn=postgres://localhost/app",
                "--openbao-url=/tmp/permesi-dispatch-only-agent.sock",
            ];
            let matches = command
                .clone()
                .try_get_matches_from(base.iter().chain(extra))?;
            let Action::Server(args) = handler(&matches)? else {
                anyhow::bail!("not a server action");
            };
            Ok(args.listen.to_string())
        };
        let tcp = ["--tls-pem-bundle=bundle", "--port=8001", "--listen-addr"];
        assert_eq!(start(&tcp[..2])?, "8001");
        for (address, shown) in [("127.0.0.1", "127.0.0.1:8001"), ("::1", "[::1]:8001")] {
            assert_eq!(start(&[&tcp[..], &[address]].concat())?, shown);
        }
        for refused in ["", "localhost", "127.0.0.1:8001", "224.0.0.1"] {
            assert!(
                start(&[&tcp[..], &[refused]].concat()).is_err(),
                "{refused}"
            );
        }
        assert!(
            start(&["--socket-path=/tmp/x.sock", "--listen-addr=127.0.0.1"]).is_err(),
            "a Unix socket has no address"
        );
        Ok(())
    }

    /// Operators cannot combine the workload's SMTP credentials with even valid local plaintext.
    #[test]
    fn smtp_credentials_require_tls_in_dispatch() -> Result<()> {
        let base = [
            "permesi",
            "--frontend-base-url=https://permesi.dev",
            "--opaque-server-id=auth.permesi.dev",
            "--oidc-issuer=https://auth.permesi.dev",
            "--admission-issuer=https://genesis.permesi.dev",
            "--dsn",
            "postgres://localhost/app",
            "--tls-pem-bundle",
            "bundle",
            "--openbao-url",
            "https://openbao:8200",
            "--openbao-role-id",
            "role",
            "--openbao-secret-id",
            "secret",
            "--signup-mode",
            "restricted",
            "--signup-allowed-domain",
            "permesi.test",
            "--signup-development-domain",
            "permesi.test",
            "--smtp-allow-local-plaintext",
            "true",
        ];
        let command = smtp_fixture_command();
        let default = command
            .clone()
            .try_get_matches_from(base.into_iter().chain(["--smtp-tls", "none"]))?;
        assert_eq!(
            default
                .get_one::<String>("smtp-credential-source")
                .map(String::as_str),
            Some("none")
        );
        handler(&default)?;

        for tls in ["implicit", "starttls", "none"] {
            let matches = command
                .clone()
                .try_get_matches_from(base.into_iter().chain([
                    "--smtp-tls",
                    tls,
                    "--smtp-credential-source",
                    "openbao",
                ]))?;
            if tls == "none" {
                let result = handler(&matches);
                assert!(
                    matches!(result, Err(error) if error.to_string() == "SMTP credentials require TLS")
                );
            } else {
                handler(&matches)?;
            }
        }
        assert!(
            command
                .try_get_matches_from(base.into_iter().chain(["--smtp-credential-source", "env"]))
                .is_err()
        );
        Ok(())
    }

    /// With a request timeout at or below the token endpoint's deadline the generic
    /// timeout answered first, without the OAuth error format or its cache headers.
    #[test]
    fn request_timeout_must_exceed_the_token_endpoint_deadline() {
        let start = |extra: &[&str]| {
            let matches = smtp_fixture_command().try_get_matches_from(
                [
                    "permesi",
                    "--tls-pem-bundle",
                    "bundle",
                    "--openbao-role-id",
                    "role",
                    "--openbao-secret-id",
                    "secret",
                    "--openbao-url",
                    "https://openbao.internal:8200",
                    "--frontend-base-url=https://permesi.dev",
                    "--opaque-server-id=auth.permesi.dev",
                    "--oidc-issuer=https://auth.permesi.dev",
                    "--admission-issuer=https://genesis.permesi.dev",
                    "--dsn",
                    "postgres://localhost/app",
                ]
                .into_iter()
                .chain(extra.iter().copied()),
            );
            matches
                .map_err(|error| error.kind().to_string())
                .and_then(|matches| handler(&matches).map(|_| ()).map_err(|e| format!("{e:#}")))
        };
        temp_env::with_vars_unset(
            [
                "PERMESI_SOCKET_PATH",
                "PERMESI_REQUEST_TIMEOUT_SECONDS",
                "PGHOST",
                "PGHOSTADDR",
                "PGSSLMODE",
            ],
            || {
                assert_eq!(start(&[]), Ok(()));
                assert_eq!(
                    start(&[
                        "--request-timeout-seconds",
                        "6",
                        "--header-read-timeout-seconds",
                        "5"
                    ]),
                    Ok(())
                );
                for refused in [
                    &[
                        "--request-timeout-seconds",
                        "5",
                        "--header-read-timeout-seconds",
                        "5",
                    ][..],
                    &[
                        "--request-timeout-seconds",
                        "1",
                        "--header-read-timeout-seconds",
                        "1",
                    ],
                    &[
                        "--oauth-token-timeout-ms",
                        "30000",
                        "--request-timeout-seconds",
                        "30",
                    ],
                ] {
                    let error = start(refused).err().unwrap_or_default();
                    assert!(
                        error.contains("--oauth-token-timeout-ms"),
                        "{refused:?}: {error}"
                    );
                }
            },
        );
    }

    /// Dispatch repeats clap's bound, so a value that reaches it another way still cannot
    /// start a server on which no elevation would ever succeed.
    #[test]
    fn admin_ttl_is_rechecked_after_clap() {
        for value in [i64::MIN, -1, 0, 46_801, i64::MAX] {
            let refused = admin_ttl(value).map_err(|error| error.to_string());
            assert_eq!(
                refused,
                Err(
                    "invalid argument: --platform-admin-ttl-seconds must be between 1 and 46800"
                        .to_string()
                ),
                "{value}"
            );
        }
        for value in [1, 43_200, 46_800] {
            assert_eq!(admin_ttl(value).ok(), Some(value));
        }
    }

    /// Collects what is logged at the service's default level while a closure runs.
    fn logged_at_default_level(run: impl FnOnce()) -> anyhow::Result<String> {
        // ERROR is what the service logs when no verbosity is asked for.
        let recording = test_support::logs::Recording::new(|sink| {
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::ERROR)
                .with_ansi(false)
                .with_writer(move || sink.clone())
                .finish()
        });
        tracing::dispatcher::with_default(&recording.subscriber(), || {
            run();
            tracing::error!("the recording works");
        });
        let logged = recording.text("the recording works")?;
        Ok(logged
            .lines()
            .filter(|line| !line.contains("the recording works"))
            .collect())
    }

    /// An opt-out that is in effect is announced on every start, and it has to be seen.
    /// The notices were logged as warnings, which the default level drops, so a service
    /// started without `-v` said nothing. An opt-out that changes nothing stays silent.
    #[test]
    fn effective_transport_opt_outs_are_announced_at_the_default_log_level() -> anyhow::Result<()> {
        const OPENBAO_NOTICE: &str = "--openbao-allow-insecure-http";
        const DATABASE_NOTICE: &str = "--db-allow-unverified-tls";
        let start = |openbao: &str, dsn: &str| {
            let matches = smtp_fixture_command().try_get_matches_from([
                "permesi",
                "--tls-pem-bundle",
                "bundle",
                "--openbao-role-id",
                "role",
                "--openbao-secret-id",
                "role-secret",
                "--openbao-url",
                openbao,
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn",
                dsn,
                "--openbao-allow-insecure-http",
                "--db-allow-unverified-tls",
            ]);
            assert!(matches.is_ok_and(|matches| handler(&matches).is_ok()));
        };
        temp_env::with_vars_unset(
            ["PERMESI_SOCKET_PATH", "PGHOST", "PGHOSTADDR", "PGSSLMODE"],
            || -> anyhow::Result<()> {
                let logged = logged_at_default_level(|| {
                    start(
                        "http://openbao.internal:8200",
                        "postgres://app:dsn-secret@db.internal/app",
                    );
                })?;
                assert!(logged.contains(OPENBAO_NOTICE), "{logged}");
                assert!(logged.contains(DATABASE_NOTICE), "{logged}");
                // Neither notice names an address or a credential.
                for private in ["dsn-secret", "role-secret", "internal"] {
                    assert!(!logged.contains(private), "{logged}");
                }

                // The same flags with connections that never needed them.
                let logged = logged_at_default_level(|| {
                    start(
                        "https://openbao.internal:8200",
                        "postgres://db.internal/app?sslmode=verify-full",
                    );
                    start("http://127.0.0.1:8200", "postgres://127.0.0.1/app");
                })?;
                assert_eq!(logged, "");
                Ok(())
            },
        )
    }

    /// Startup refuses an OpenBao address that would carry tokens in clear text and a
    /// DSN whose connection nobody verifies, unless the host is local or the operator
    /// opted in by name. Both used to be accepted silently.
    #[test]
    fn startup_refuses_clear_text_openbao_and_unverified_database_connections() {
        fn start(openbao: &str, dsn: &str, extra: &[&str]) -> Result<(), String> {
            let matches = smtp_fixture_command()
                .try_get_matches_from(
                    [
                        "permesi",
                        "--tls-pem-bundle",
                        "bundle",
                        "--openbao-role-id",
                        "role",
                        "--openbao-secret-id",
                        "secret",
                        "--openbao-url",
                        openbao,
                        "--frontend-base-url=https://permesi.dev",
                        "--opaque-server-id=auth.permesi.dev",
                        "--oidc-issuer=https://auth.permesi.dev",
                        "--admission-issuer=https://genesis.permesi.dev",
                        "--dsn",
                        dsn,
                    ]
                    .into_iter()
                    .chain(extra.iter().copied()),
                )
                .map_err(|error| error.kind().to_string())?;
            handler(&matches)
                .map(|_| ())
                .map_err(|error| format!("{error:#}"))
        }
        const TLS_OPENBAO: &str = "https://openbao.internal:8200";
        const PLAIN_OPENBAO: &str = "http://openbao.internal:8200";
        const VERIFIED_DSN: &str = "postgres://db.internal/app?sslmode=verify-full";
        const UNVERIFIED_DSN: &str = "postgres://app:dsn-secret@db.internal/app";

        temp_env::with_vars_unset(
            [
                "PERMESI_OPENBAO_ALLOW_INSECURE_HTTP",
                "PERMESI_DB_ALLOW_UNVERIFIED_TLS",
                "PERMESI_SOCKET_PATH",
                "PGHOST",
                "PGSSLMODE",
            ],
            || {
                assert_eq!(start(TLS_OPENBAO, VERIFIED_DSN, &[]), Ok(()));
                // Nothing leaves the machine on loopback.
                assert_eq!(
                    start("http://127.0.0.1:8200", "postgres://localhost/app", &[]),
                    Ok(())
                );

                let refused = start(PLAIN_OPENBAO, VERIFIED_DSN, &[])
                    .err()
                    .unwrap_or_default();
                assert!(refused.contains("plain http"), "{refused}");
                assert_eq!(
                    start(
                        PLAIN_OPENBAO,
                        VERIFIED_DSN,
                        &["--openbao-allow-insecure-http"]
                    ),
                    Ok(())
                );

                let refused = start(TLS_OPENBAO, UNVERIFIED_DSN, &[])
                    .err()
                    .unwrap_or_default();
                assert!(refused.contains("verify-full"), "{refused}");
                assert!(!refused.contains("dsn-secret"), "{refused}");
                assert_eq!(
                    start(TLS_OPENBAO, UNVERIFIED_DSN, &["--db-allow-unverified-tls"]),
                    Ok(())
                );

                // One opt-in does not cover the other.
                assert!(
                    start(
                        PLAIN_OPENBAO,
                        UNVERIFIED_DSN,
                        &["--db-allow-unverified-tls"]
                    )
                    .is_err()
                );
                assert!(
                    start(
                        PLAIN_OPENBAO,
                        UNVERIFIED_DSN,
                        &["--openbao-allow-insecure-http"]
                    )
                    .is_err()
                );
            },
        );
    }

    #[test]
    fn mfa_challenge_limit_rejects_out_of_range_clap_and_programmatic_values() -> Result<()> {
        let base = [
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
            "--openbao-secret-id",
            "secret",
        ];
        for value in ["0", "21"] {
            assert!(
                smtp_fixture_command()
                    .try_get_matches_from(
                        base.into_iter()
                            .chain(["--mfa-challenge-max-attempts", value])
                    )
                    .is_err()
            );
            let matches = smtp_fixture_command()
                .mut_arg("mfa-challenge-max-attempts", |arg| {
                    arg.value_parser(clap::value_parser!(i32))
                })
                .try_get_matches_from(
                    base.into_iter()
                        .chain(["--mfa-challenge-max-attempts", value]),
                )?;
            assert!(mfa_challenge_limit(&matches).is_err());
        }
        Ok(())
    }

    /// The clock-skew allowance defaults to five seconds and is bounded by clap and again
    /// by dispatch, and the value dispatch hands to the server is the one that was given.
    #[test]
    fn admission_iat_leeway_defaults_and_rejects_out_of_range_values() -> Result<()> {
        temp_env::with_vars(
            [("PERMESI_ADMISSION_IAT_LEEWAY_SECONDS", None::<&str>)],
            || {
                let base = [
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
                    "--openbao-secret-id",
                    "secret",
                ];
                let dispatched = |matches: &clap::ArgMatches| -> Result<i64> {
                    let Action::Server(args) = handler(matches)? else {
                        anyhow::bail!("not a server action");
                    };
                    Ok(args.admission_iat_leeway)
                };
                let matches = smtp_fixture_command().try_get_matches_from(base)?;
                assert_eq!(admission_iat_leeway(&matches)?, 5);
                assert_eq!(dispatched(&matches)?, 5);
                for (value, expected) in [("0", 0), ("7", 7), ("30", 30)] {
                    let matches = smtp_fixture_command().try_get_matches_from(
                        base.into_iter()
                            .chain(["--admission-iat-leeway-seconds", value]),
                    )?;
                    assert_eq!(admission_iat_leeway(&matches)?, expected);
                    assert_eq!(dispatched(&matches)?, expected);
                }
                for value in ["-1", "31", "60", "abc"] {
                    assert!(
                        smtp_fixture_command()
                            .try_get_matches_from(
                                base.into_iter()
                                    .chain(["--admission-iat-leeway-seconds", value])
                            )
                            .is_err(),
                        "{value}"
                    );
                }
                for value in ["-1", "31"] {
                    let matches = smtp_fixture_command()
                        .mut_arg("admission-iat-leeway-seconds", |arg| {
                            arg.value_parser(clap::value_parser!(i64))
                                .allow_negative_numbers(true)
                        })
                        .try_get_matches_from(
                            base.into_iter()
                                .chain(["--admission-iat-leeway-seconds", value]),
                        )?;
                    assert!(admission_iat_leeway(&matches).is_err(), "{value}");
                    assert!(handler(&matches).is_err(), "{value}");
                }
                Ok(())
            },
        )
    }

    /// Clap bounds and dispatch revalidation must both reject invalid operator budgets.
    #[test]
    fn application_mutation_budgets_are_validated_by_clap_and_dispatch() -> Result<()> {
        temp_env::with_vars(
            [
                ("PERMESI_APPLICATION_LOCK_TIMEOUT_MS", None::<&str>),
                ("PERMESI_APPLICATION_CHANGE_TIMEOUT_MS", None::<&str>),
            ],
            || {
                let base = [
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
                    "--openbao-secret-id",
                    "secret",
                ];
                for (lock, total) in [
                    ("0", "5000"),
                    ("10001", "30000"),
                    ("1", "0"),
                    ("1", "30001"),
                ] {
                    let args = base.into_iter().chain([
                        "--application-lock-timeout-ms",
                        lock,
                        "--application-change-timeout-ms",
                        total,
                    ]);
                    assert!(smtp_fixture_command().try_get_matches_from(args).is_err());
                    // Programmatic matches can bypass clap's range validators; dispatch cannot.
                    let matches = smtp_fixture_command()
                        .mut_arg("application-lock-timeout-ms", |arg| {
                            arg.value_parser(clap::value_parser!(i64))
                        })
                        .mut_arg("application-change-timeout-ms", |arg| {
                            arg.value_parser(clap::value_parser!(u64))
                        })
                        .try_get_matches_from(base.into_iter().chain([
                            "--application-lock-timeout-ms",
                            lock,
                            "--application-change-timeout-ms",
                            total,
                        ]))?;
                    assert!(handler(&matches).is_err());
                }
                let matches =
                    smtp_fixture_command().try_get_matches_from(base.into_iter().chain([
                        "--application-lock-timeout-ms",
                        "1000",
                        "--application-change-timeout-ms",
                        "999",
                    ]))?;
                assert!(handler(&matches).is_err());
                let matches = smtp_fixture_command().try_get_matches_from(base)?;
                assert!(handler(&matches).is_ok());
                Ok(())
            },
        )
    }

    #[test]
    fn machine_limit_is_validated_by_clap_and_dispatch() -> Result<()> {
        const LIMIT: &str = "max-machines-per-application";
        let base = [
            "permesi",
            "--frontend-base-url=https://permesi.dev",
            "--opaque-server-id=auth.permesi.dev",
            "--oidc-issuer=https://auth.permesi.dev",
            "--admission-issuer=https://genesis.permesi.dev",
            "--dsn=postgres://localhost/permesi",
            "--socket-path=/tmp/permesi-dispatch-only.sock",
            "--openbao-url=/tmp/permesi-dispatch-only-agent.sock",
        ];
        let command = || smtp_fixture_command().mut_args(|arg| arg.env(None::<&str>));
        let unbounded =
            || command().mut_arg(LIMIT, |arg| arg.value_parser(clap::value_parser!(i64)));
        for (value, valid) in [
            (None, true),
            (Some("1"), true),
            (Some("25000"), true),
            (Some("0"), false),
            (Some("-1"), false),
            (Some("25001"), false),
        ] {
            let option = value.map(|value| format!("--{LIMIT}={value}"));
            let args = base
                .into_iter()
                .map(str::to_owned)
                .chain(option)
                .collect::<Vec<_>>();
            assert_eq!(
                command().try_get_matches_from(&args).is_ok(),
                valid,
                "{value:?}"
            );
            let matches = unbounded().try_get_matches_from(&args)?;
            assert_eq!(handler(&matches).is_ok(), valid, "{value:?}");
        }
        Ok(())
    }

    #[test]
    fn openbao_mounts_are_normalized_in_dispatch() {
        let command = smtp_fixture_command();
        let matches = command.get_matches_from(vec![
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
            "--openbao-secret-id",
            "secret",
            "--openbao-kv-mount",
            "/secret/permesi/",
            "--openbao-transit-mount",
            "/transit/permesi/",
        ]);

        let action = handler(&matches);
        assert!(action.is_ok(), "dispatch should succeed");
        if let Ok(Action::Server(args)) = action {
            assert_eq!(args.openbao_kv_mount, "secret/permesi");
            assert_eq!(args.openbao_transit_mount, "transit/permesi");
        }
    }

    #[test]
    fn empty_transit_mount_is_rejected() {
        let command = smtp_fixture_command();
        let matches = command.get_matches_from(vec![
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
            "--openbao-secret-id",
            "secret",
            "--openbao-transit-mount",
            "///",
        ]);

        let result = handler(&matches);
        assert!(result.is_err(), "expected validation error");
        if let Err(err) = result {
            assert!(err.to_string().contains("--openbao-transit-mount"));
        }
    }

    #[test]
    fn public_identity_dispatch_validates_base_url_and_limits() -> Result<()> {
        let command = smtp_fixture_command().mut_args(|arg| arg.env(None::<&str>));
        let base = [
            "permesi",
            "--frontend-base-url=https://example.com",
            "--opaque-server-id=auth.permesi.dev",
            "--oidc-issuer=https://auth.example.com",
            "--admission-issuer=https://genesis.permesi.dev",
            "--dsn",
            "postgres://localhost/app",
            "--socket-path",
            "/tmp/permesi-public-identity.sock",
            "--openbao-url",
            "/tmp/permesi-public-identity-agent.sock",
        ];

        // Default (no S3 flags) disables avatar uploads while keeping public profiles active.
        let matches = command.clone().try_get_matches_from(base)?;
        let Action::Server(args) = handler(&matches)? else {
            anyhow::bail!("not a server action");
        };
        assert_eq!(
            args.public_identity.public_base_url,
            "https://auth.example.com"
        );
        assert!(matches!(
            *args.public_identity.avatar_store,
            crate::public_identity::AvatarStore::Disabled
        ));

        // Explicit --public-base-url normalizes trailing slashes and rejects paths/queries.
        let matches = command.clone().try_get_matches_from(
            base.into_iter()
                .chain(["--public-base-url", "https://permesi.com/"]),
        )?;
        let Action::Server(args) = handler(&matches)? else {
            anyhow::bail!("not a server action");
        };
        assert_eq!(args.public_identity.public_base_url, "https://permesi.com");

        // On split deployments machine URLs use the issuer and profile pages the frontend.
        let matches = command
            .clone()
            .try_get_matches_from(base.into_iter().chain([]))?;
        let Action::Server(args) = handler(&matches)? else {
            anyhow::bail!("not a server action");
        };
        assert_eq!(
            args.public_identity.profile_json_url(uuid::Uuid::nil()),
            "https://auth.example.com/00000000-0000-0000-0000-000000000000/profile.json"
        );
        assert_eq!(
            args.public_identity.profile_url("alice"),
            "https://example.com/alice"
        );

        let bad_base = command.clone().try_get_matches_from(
            base.into_iter()
                .chain(["--public-base-url", "https://permesi.com/subpath"]),
        )?;
        assert!(handler(&bad_base).is_err());

        // Out-of-bounds upload limit and quarantine days are rejected by clap.
        assert!(
            command
                .clone()
                .try_get_matches_from(
                    base.into_iter()
                        .chain(["--avatar-max-upload-bytes", "1024"])
                )
                .is_err()
        );
        for flag in [
            "--username-quarantine-days",
            "--removed-avatar-retention-days",
            "--activity-retention-days",
        ] {
            assert!(
                command
                    .clone()
                    .try_get_matches_from(base.into_iter().chain([flag, "400"]))
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn public_identity_dispatch_requires_a_dedicated_avatar_hostname() -> Result<()> {
        let command = smtp_fixture_command().mut_args(|arg| arg.env(None::<&str>));
        let base = [
            "permesi",
            "--frontend-base-url=https://example.com",
            "--opaque-server-id=auth.permesi.dev",
            "--oidc-issuer=https://auth.example.com",
            "--admission-issuer=https://genesis.permesi.dev",
            "--dsn",
            "postgres://localhost/app",
            "--socket-path",
            "/tmp/permesi-public-identity.sock",
            "--openbao-url",
            "/tmp/permesi-public-identity-agent.sock",
        ];
        // A dedicated avatar origin moves only the images, and never shares a hostname.
        let split = |avatar: &'static str| {
            let matches = command
                .clone()
                .try_get_matches_from(base.into_iter().chain([
                    "--public-base-url",
                    "https://public.example.com",
                    "--avatar-base-url",
                    avatar,
                ]))?;
            let Action::Server(args) = handler(&matches)? else {
                anyhow::bail!("not a server action");
            };
            anyhow::Ok(args.public_identity)
        };
        let identity = split("https://avatars.example.net")?;
        assert_eq!(
            identity.stable_avatar_url(uuid::Uuid::nil(), 128),
            "https://avatars.example.net/a/00000000-0000-0000-0000-000000000000?s=128"
        );
        assert_eq!(
            identity.profile_json_url(uuid::Uuid::nil()),
            "https://public.example.com/00000000-0000-0000-0000-000000000000/profile.json"
        );
        for collision in [
            "https://auth.example.com",
            "https://example.com:8443",
            "https://public.example.com",
            "https://avatars.example.net/path",
            "http://avatars.example.net",
        ] {
            assert!(split(collision).is_err(), "{collision}");
        }
        Ok(())
    }

    #[test]
    fn public_identity_dispatch_validates_s3_avatar_storage() -> Result<()> {
        temp_env::with_vars(
            [
                ("AWS_ACCESS_KEY_ID", None::<&str>),
                ("AWS_SECRET_ACCESS_KEY", None::<&str>),
            ],
            || {
                let command = smtp_fixture_command().mut_args(|arg| arg.env(None::<&str>));
                let base = [
                    "permesi",
                    "--frontend-base-url=https://example.com",
                    "--opaque-server-id=auth.permesi.dev",
                    "--oidc-issuer=https://auth.example.com",
                    "--admission-issuer=https://genesis.permesi.dev",
                    "--dsn",
                    "postgres://localhost/app",
                    "--socket-path",
                    "/tmp/permesi-public-identity.sock",
                    "--openbao-url",
                    "/tmp/permesi-public-identity-agent.sock",
                ];

                // Blank S3 env/CLI values count as unset (disabled), not partial configuration.
                let blank_s3 = command
                    .clone()
                    .try_get_matches_from(base.into_iter().chain([
                        "--avatar-s3-endpoint",
                        "   ",
                        "--avatar-s3-bucket",
                        "",
                    ]))?;
                let Action::Server(args) = handler(&blank_s3)? else {
                    anyhow::bail!("not a server action");
                };
                assert!(matches!(
                    *args.public_identity.avatar_store,
                    crate::public_identity::AvatarStore::Disabled
                ));

                // Partial S3 configuration fails fast.
                let partial_s3 = command.clone().try_get_matches_from(
                    base.into_iter().chain(["--avatar-s3-bucket", "avatars"]),
                )?;
                assert!(handler(&partial_s3).is_err());

                // Remote plain HTTP is refused.
                let insecure_s3 = command
                    .clone()
                    .try_get_matches_from(base.into_iter().chain([
                        "--avatar-s3-endpoint",
                        "http://s3.example.com",
                        "--avatar-s3-bucket",
                        "avatars",
                        "--avatar-s3-access-key-id",
                        "ak",
                        "--avatar-s3-secret-access-key",
                        "sk",
                        "--avatar-s3-force-path-style",
                        "true",
                    ]))?;
                assert!(handler(&insecure_s3).is_err());

                let valid_s3 = command
                    .clone()
                    .try_get_matches_from(base.into_iter().chain([
                        "--avatar-s3-endpoint",
                        "https://s3.example.com",
                        "--avatar-s3-bucket",
                        "avatars",
                        "--avatar-s3-region",
                        "us-east-1",
                        "--avatar-s3-access-key-id",
                        "ak",
                        "--avatar-s3-secret-access-key",
                        "sk",
                        "--avatar-s3-force-path-style",
                        "true",
                        "--avatar-s3-timeout-seconds",
                        "12",
                    ]))?;
                let Action::Server(args) = handler(&valid_s3)? else {
                    anyhow::bail!("not a server action");
                };
                assert!(matches!(
                    *args.public_identity.avatar_store,
                    crate::public_identity::AvatarStore::S3(_)
                ));
                Ok(())
            },
        )
    }

    /// OpenBao supplies the key pair later; every other setting is still checked up front.
    #[test]
    fn public_identity_dispatch_defers_only_the_avatar_keys_to_openbao() -> Result<()> {
        let command = smtp_fixture_command().mut_args(|arg| arg.env(None::<&str>));
        let parse = |extra: &[&str]| {
            let base = [
                "permesi",
                "--frontend-base-url=https://example.com",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.example.com",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn",
                "postgres://localhost/app",
                "--socket-path",
                "/tmp/permesi-public-identity.sock",
                "--openbao-url",
                "/tmp/permesi-public-identity-agent.sock",
                "--avatar-s3-credential-source",
                "openbao",
            ];
            let matches = command
                .clone()
                .try_get_matches_from(base.into_iter().chain(extra.iter().copied()))?;
            let Action::Server(args) = handler(&matches)? else {
                anyhow::bail!("not a server action");
            };
            anyhow::Ok(args.public_identity)
        };
        let bucket = [
            "--avatar-s3-endpoint",
            "https://s3.example.com",
            "--avatar-s3-bucket",
            "avatars",
        ];

        // Uploads stay off until the credentials have been read.
        let identity = parse(&bucket)?;
        assert!(matches!(
            *identity.avatar_store,
            crate::public_identity::AvatarStore::Disabled
        ));
        assert!(format!("{identity:?}").contains("credentials_pending: true"));

        assert!(parse(&[]).is_err());
        assert!(parse(&bucket[..2]).is_err());
        for extra in [
            ["--avatar-s3-access-key-id", "ak"],
            ["--avatar-s3-secret-access-key", "sk"],
            ["--avatar-s3-region", "not a region"],
        ] {
            assert!(
                parse(&[&bucket[..], &extra[..]].concat()).is_err(),
                "{extra:?}"
            );
        }
        assert!(
            parse(&[
                "--avatar-s3-endpoint",
                "http://s3.example.com",
                "--avatar-s3-bucket",
                "avatars"
            ])
            .is_err()
        );
        Ok(())
    }

    /// Every budget takes both waiting settings, and zero switches the wait off.
    #[test]
    fn request_wait_settings_reach_the_budgets_and_are_bounded() -> Result<()> {
        use service_utils::work_limit::Limits;
        let parse = |options: &[&str]| {
            let base = [
                "permesi",
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn=postgres://localhost/app",
                "--socket-path=/tmp/permesi-dispatch-only.sock",
                "--openbao-url=/tmp/permesi-dispatch-only-agent.sock",
            ];
            smtp_fixture_command()
                .mut_args(|arg| arg.env(None::<&str>))
                .try_get_matches_from(base.iter().chain(options).copied())
        };
        let wait = "--request-wait-milliseconds";
        let places = "--request-wait-places";
        for (options, millis, count) in [
            (vec![], 200, 32),
            (vec![wait, "500", places, "4"], 500, 4),
            (vec![wait, "0"], 0, 32),
        ] {
            let matches = parse(&options)?;
            for group in ["public", "protocol"] {
                let limits = work_limits(&matches, group)?;
                let expected = Limits::new(limits.rate(), limits.burst(), 8)?
                    .with_waiting(std::time::Duration::from_millis(millis), count)?;
                assert_eq!(limits, expected, "{group} {options:?}");
            }
        }
        for refused in [[wait, "501"], [wait, "-1"], [places, "3"], [places, "257"]] {
            assert!(parse(&refused).is_err(), "{refused:?}");
        }
        Ok(())
    }
}
