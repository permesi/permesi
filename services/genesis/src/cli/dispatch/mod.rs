use crate::cli::actions::{Action, server::Args};
use anyhow::{Context, Result, anyhow};

#[cfg(test)]
mod native_tests;

const ARG_OPENBAO_TRANSIT_MOUNT: &str = "openbao-transit-mount";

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

/// The issuer and audience written into every admission token, rechecked after clap: an
/// empty or padded value would produce tokens Permesi can never accept.
fn admission_identity(matches: &clap::ArgMatches) -> Result<(String, String)> {
    let value = |name: &str| {
        let value = matches
            .get_one::<String>(name)
            .cloned()
            .with_context(|| format!("missing required argument: --{name}"))?;
        anyhow::ensure!(
            !value.is_empty() && value.trim() == value,
            "--{name} must not be empty or padded with whitespace"
        );
        // The value is written into every token and shown at startup; a line break in
        // it would also forge a log line.
        anyhow::ensure!(
            !value.chars().any(char::is_control),
            "--{name} must not contain control characters"
        );
        Ok(value)
    };
    Ok((value("admission-issuer")?, value("admission-audience")?))
}

/// Which peers may supply forwarded client metadata. Trusting the Unix socket peer is
/// refused without a Unix socket: on TCP it would name no peer and silently do nothing.
fn request_metadata(matches: &clap::ArgMatches) -> Result<crate::api::peer::RequestMetadataPolicy> {
    let header = |name: &str| {
        matches
            .get_one::<String>(name)
            .with_context(|| format!("missing required argument: --{name}"))
    };
    let trust_unix_proxy = matches.get_flag("trust-unix-proxy");
    anyhow::ensure!(
        !trust_unix_proxy || matches.get_one::<String>("socket-path").is_some(),
        "--trust-unix-proxy requires --socket-path"
    );
    let trusted_proxies: Vec<sqlx::types::ipnetwork::IpNetwork> = matches
        .get_many("trusted-proxy")
        .map_or_else(Vec::new, |ranges| ranges.copied().collect());
    // Rechecked after clap: a range of every address trusts every caller.
    anyhow::ensure!(
        trusted_proxies.iter().all(|range| range.prefix() > 0),
        "--trusted-proxy must not cover every address"
    );
    crate::api::peer::RequestMetadataPolicy::new(
        header("client-ip-header")?,
        header("client-country-header")?,
        trusted_proxies,
        trust_unix_proxy,
    )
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

/// # Errors
/// Returns an error if required arguments are missing or inconsistent.
pub fn handler(matches: &clap::ArgMatches) -> Result<Action> {
    let listen = service_utils::tls::ListenAddr::new(
        matches.get_one::<std::net::IpAddr>("listen-addr").copied(),
        matches.get_one::<u16>("port").copied().unwrap_or(8080),
    )?;
    let dsn = matches
        .get_one::<String>("dsn")
        .cloned()
        .context("missing required argument: --dsn")?;

    let openbao_url = matches
        .get_one::<String>("openbao-url")
        .cloned()
        .context("missing required argument: --openbao-url")?;
    let openbao_target = crate::openbao::OpenBaoTarget::parse(&openbao_url)
        .context("invalid GENESIS_OPENBAO_URL")?
        .in_namespace(
            matches
                .get_one::<String>("openbao-namespace")
                .map(String::as_str),
        )
        .context("invalid GENESIS_OPENBAO_NAMESPACE")?;
    require_encrypted_openbao(matches, &openbao_target)?;

    let openbao_kubernetes = openbao_auth(matches)?;

    let openbao_role_id = matches.get_one::<String>("openbao-role-id").cloned();
    let openbao_secret_id = matches.get_one::<String>("openbao-secret-id").cloned();
    let openbao_wrapped_token = matches.get_one::<String>("openbao-wrapped-token").cloned();
    let openbao_transit_mount = matches
        .get_one::<String>(ARG_OPENBAO_TRANSIT_MOUNT)
        .cloned()
        .context("missing required argument: --openbao-transit-mount")?;
    let openbao_transit_mount =
        normalize_openbao_mount(ARG_OPENBAO_TRANSIT_MOUNT, &openbao_transit_mount)?;
    let tls_pem_bundle = crate::cli::commands::tls::parse(matches)?;
    let socket_path = matches.get_one::<String>("socket-path").cloned();

    let db_pool = crate::cli::commands::database::parse(matches)?;
    let database = crate::cli::commands::database::connection_target(matches, &dsn)?;
    let http = crate::cli::commands::http::parse(matches)?;

    let signing_version = matches
        .get_one::<u32>("admission-signing-version")
        .copied()
        .filter(|version| *version > 0)
        .context("expected a positive admission signing version")?;
    let (admission_issuer, admission_audience) = admission_identity(matches)?;
    let metrics_addr = matches
        .get_one::<std::net::SocketAddr>("metrics-addr")
        .copied()
        .map(service_utils::metrics_listener::MetricsAddr::try_from)
        .transpose()?;
    Ok(Action::Server(Args {
        metrics_addr,
        signing_version,
        admission_issuer,
        admission_audience,
        metadata: request_metadata(matches)?,
        public_limits: work_limits(matches, "public")?,

        listen,
        socket_path,
        dsn,
        database,
        db_pool,
        http,
        openbao_url,
        openbao_target,
        openbao_kubernetes,
        openbao_role_id,
        openbao_secret_id,
        openbao_wrapped_token,
        openbao_transit_mount,
        tls_pem_bundle,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let matches = crate::cli::commands::new().try_get_matches_from([
                "genesis",
                "--tls-pem-bundle",
                "bundle",
                "--openbao-role-id",
                "role",
                "--openbao-secret-id",
                "role-secret",
                "--openbao-url",
                openbao,
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn",
                dsn,
                "--openbao-allow-insecure-http",
                "--db-allow-unverified-tls",
            ]);
            assert!(matches.is_ok_and(|matches| handler(&matches).is_ok()));
        };
        temp_env::with_vars_unset(
            ["GENESIS_SOCKET_PATH", "PGHOST", "PGHOSTADDR", "PGSSLMODE"],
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
            let matches = crate::cli::commands::new()
                .try_get_matches_from(
                    [
                        "genesis",
                        "--tls-pem-bundle",
                        "bundle",
                        "--openbao-role-id",
                        "role",
                        "--openbao-secret-id",
                        "secret",
                        "--openbao-url",
                        openbao,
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
                "GENESIS_OPENBAO_ALLOW_INSECURE_HTTP",
                "GENESIS_DB_ALLOW_UNVERIFIED_TLS",
                "GENESIS_SOCKET_PATH",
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
    fn transit_mount_is_normalized_in_dispatch() {
        let command = crate::cli::commands::new();
        let matches = command.get_matches_from(vec![
            "genesis",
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
            "/transit/genesis/",
        ]);

        let action = handler(&matches);
        assert!(action.is_ok(), "dispatch should succeed");
        if let Ok(Action::Server(args)) = action {
            assert_eq!(args.openbao_transit_mount, "transit/genesis");
        }
    }

    const BASE: [&str; 11] = [
        "genesis",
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

    /// Fills in the required issuer only where the test gives none, by flag or environment.
    fn dispatch(extra: &[&str]) -> anyhow::Result<Args> {
        let given = extra.contains(&"--admission-issuer")
            || std::env::var_os("GENESIS_ADMISSION_ISS").is_some();
        let issuer = (!given).then_some("--admission-issuer=https://genesis.permesi.dev");
        let matches = crate::cli::commands::new()
            .try_get_matches_from(BASE.iter().chain(&issuer).chain(extra))
            .map_err(|error| anyhow::anyhow!("{}", error.kind()))?;
        let Action::Server(args) = handler(&matches)?;
        Ok(args)
    }

    /// The four settings Genesis used to read from the environment at request time are
    /// CLI configuration now: defaults, overrides and refusals all happen at startup.
    #[test]
    fn admission_identity_and_client_metadata_are_cli_settings() -> anyhow::Result<()> {
        temp_env::with_vars(
            [
                ("GENESIS_ADMISSION_ISS", None::<&str>),
                ("GENESIS_ADMISSION_AUD", None),
                ("GENESIS_IP_HEADER", None),
                ("GENESIS_COUNTRY_HEADER", None),
                ("GENESIS_TRUSTED_PROXIES", None),
                ("GENESIS_TRUST_UNIX_PROXY", None),
                ("GENESIS_SOCKET_PATH", None),
            ],
            || {
                let defaults = dispatch(&[])?;
                assert_eq!(defaults.admission_issuer, "https://genesis.permesi.dev");
                assert_eq!(defaults.admission_audience, "permesi");
                assert_eq!(
                    defaults.metadata.summary(),
                    "address=cf-connecting-ip country=cf-ipcountry trusted_proxies=none trust_unix_proxy=false"
                );

                let set = dispatch(&[
                    "--admission-issuer",
                    "https://genesis.example.test",
                    "--admission-audience",
                    "core",
                    "--client-ip-header",
                    "X-Real-IP",
                    "--client-country-header",
                    "X-Country",
                    "--trusted-proxy",
                    "192.0.2.0/24,2001:db8::/32",
                ])?;
                assert_eq!(set.admission_issuer, "https://genesis.example.test");
                assert_eq!(set.admission_audience, "core");
                assert_eq!(
                    set.metadata.summary(),
                    "address=x-real-ip country=x-country trusted_proxies=192.0.2.0/24,2001:db8::/32 trust_unix_proxy=false"
                );

                for refused in [
                    &["--admission-issuer", ""][..],
                    &["--admission-audience", " permesi"],
                    &["--client-ip-header", "bad name"],
                    &["--client-country-header", ""],
                    &["--trusted-proxy", "attacker.example"],
                    &["--trusted-proxy", "192.0.2.0/33"],
                    // A range of every address would trust every caller again.
                    &["--trusted-proxy", "0.0.0.0/0"],
                    &["--trusted-proxy", "::/0"],
                    &["--trusted-proxy", "10.0.0.0/8,198.51.100.7/0"],
                    // Written into every token and shown at startup.
                    &["--admission-issuer", "https://genesis.test\nforged line"],
                    &["--admission-audience", "permesi\u{7}"],
                    // Meaningless on a TCP listener, so it is not accepted there.
                    &["--trust-unix-proxy"],
                ] {
                    assert!(dispatch(refused).is_err(), "{refused:?}");
                }
                anyhow::Ok(())
            },
        )?;

        // The environment names operators already use keep working.
        temp_env::with_vars(
            [
                ("GENESIS_ADMISSION_ISS", Some("https://edge.example.test")),
                ("GENESIS_ADMISSION_AUD", Some("iam")),
                ("GENESIS_IP_HEADER", Some("X-Client-IP")),
                ("GENESIS_COUNTRY_HEADER", Some("X-Client-Country")),
                ("GENESIS_TRUSTED_PROXIES", Some("10.0.0.0/8")),
                ("GENESIS_TRUST_UNIX_PROXY", None),
                ("GENESIS_SOCKET_PATH", None),
            ],
            || {
                let args = dispatch(&[])?;
                assert_eq!(args.admission_issuer, "https://edge.example.test");
                assert_eq!(args.admission_audience, "iam");
                assert_eq!(
                    args.metadata.summary(),
                    "address=x-client-ip country=x-client-country trusted_proxies=10.0.0.0/8 trust_unix_proxy=false"
                );
                anyhow::Ok(())
            },
        )
    }

    #[test]
    fn unix_proxy_trust_is_accepted_with_a_unix_socket() -> anyhow::Result<()> {
        // A developer shell can export the TCP listener's settings, which conflict with
        // a Unix socket; the test supplies everything it needs itself.
        temp_env::with_vars_unset(
            [
                "GENESIS_TLS_PEM_BUNDLE",
                "GENESIS_PORT",
                "GENESIS_OPENBAO_ROLE_ID",
                "GENESIS_OPENBAO_SECRET_ID",
                "GENESIS_OPENBAO_WRAPPED_TOKEN",
                "GENESIS_OPENBAO_AUTH_METHOD",
            ],
            || {
                let matches = crate::cli::commands::new().try_get_matches_from([
                    "genesis",
                    "--admission-issuer=https://genesis.permesi.dev",
                    "--dsn",
                    "postgres://",
                    "--socket-path",
                    "/run/genesis/genesis.sock",
                    "--openbao-url",
                    "/run/openbao/agent.sock",
                    "--trust-unix-proxy",
                ])?;
                let Action::Server(args) = handler(&matches)?;
                assert!(args.metadata.summary().ends_with("trust_unix_proxy=true"));
                Ok(())
            },
        )
    }

    #[test]
    fn metrics_are_off_unless_an_address_is_given() {
        let start = |extra: &[&str]| {
            let base = [
                "genesis",
                "--tls-pem-bundle=bundle",
                "--openbao-role-id=role",
                "--openbao-secret-id=role-secret",
                "--openbao-url=https://openbao.internal:8200",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn=postgres://localhost/app",
            ];
            crate::cli::commands::new()
                .mut_args(|arg| arg.env(None::<&str>))
                .try_get_matches_from(base.iter().chain(extra))
                .map_err(|error| error.to_string())
                .and_then(|matches| handler(&matches).map_err(|error| error.to_string()))
                .map(|Action::Server(args)| args.metrics_addr.is_some())
        };
        assert_eq!(start(&[]), Ok(false));
        assert_eq!(start(&["--metrics-addr=127.0.0.1:9899"]), Ok(true));
        assert_eq!(start(&["--metrics-addr=0.0.0.0:9899"]), Ok(true));
        assert!(start(&["--metrics-addr=127.0.0.1:0"]).is_err());
        assert!(start(&["--metrics-addr=localhost:9899"]).is_err());
    }

    #[test]
    fn listen_address_is_optional_and_checked() {
        let start = |extra: &[&str]| {
            let base = [
                "genesis",
                "--openbao-url=/run/genesis/agent.sock",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn=postgres://localhost/app",
                "--port=8000",
            ];
            crate::cli::commands::new()
                .mut_args(|arg| arg.env(None::<&str>))
                .try_get_matches_from(base.iter().chain(extra))
                .map_err(|error| error.to_string())
                .and_then(|matches| handler(&matches).map_err(|error| error.to_string()))
                .map(|Action::Server(args)| args.listen.to_string())
        };
        let bundle = "--tls-pem-bundle=bundle";
        assert_eq!(start(&[bundle]), Ok("8000".to_owned()));
        for (address, shown) in [("127.0.0.1", "127.0.0.1:8000"), ("::1", "[::1]:8000")] {
            assert_eq!(
                start(&[bundle, "--listen-addr", address]),
                Ok(shown.to_owned())
            );
        }
        for refused in ["", "localhost", "127.0.0.1:8000", "224.0.0.1"] {
            assert!(
                start(&[bundle, "--listen-addr", refused]).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn empty_transit_mount_is_rejected() {
        let command = crate::cli::commands::new();
        let matches = command.get_matches_from(vec![
            "genesis",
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

    /// Every budget takes both waiting settings, and zero switches the wait off.
    #[test]
    fn request_wait_settings_reach_the_budgets_and_are_bounded() -> Result<()> {
        use service_utils::work_limit::Limits;
        let parse = |options: &[&str]| {
            let base = [
                "genesis",
                "--admission-issuer=https://genesis.permesi.dev",
                "--dsn=postgres://localhost/app",
                "--socket-path=/tmp/genesis-dispatch-only.sock",
                "--openbao-url=/tmp/genesis-dispatch-only-agent.sock",
            ];
            crate::cli::commands::new()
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
            let limits = work_limits(&matches, "public")?;
            let expected = Limits::new(limits.rate(), limits.burst(), 8)?
                .with_waiting(std::time::Duration::from_millis(millis), count)?;
            assert_eq!(limits, expected, "{options:?}");
        }
        for refused in [[wait, "501"], [wait, "-1"], [places, "3"], [places, "257"]] {
            assert!(parse(&refused).is_err(), "{refused:?}");
        }
        Ok(())
    }
}
