//! Exercises the deployment's transport environment in a dedicated test process.
//! Invalid settings stay private to this binary while other CLI tests run in parallel.

use permesi::cli::{commands, dispatch::handler};

/// The charts always set both opt-out variables, to `false` unless the operator
/// asked for the opt-out, so that a shared `ConfigMap` cannot switch one on. A
/// variable that is present must therefore be read by its value: `false` keeps the
/// refusal, and only `true` waives it. Anything else stops the service.
#[test]
fn opt_out_variables_are_read_by_value_not_by_presence() {
    let start = || {
        commands::new()
            .mut_args(|arg| match arg.get_id().as_str() {
                "openbao-allow-insecure-http" | "db-allow-unverified-tls" => arg,
                _ => arg.env(None::<&str>),
            })
            .try_get_matches_from([
                "permesi",
                "--tls-pem-bundle",
                "bundle",
                "--openbao-role-id",
                "role",
                "--openbao-secret-id",
                "role-secret",
                "--openbao-url",
                "http://openbao.internal:8200",
                "--smtp-host",
                "127.0.0.1",
                "--smtp-port",
                "465",
                "--smtp-from",
                "fixture@permesi.test",
                "--smtp-tls",
                "implicit",
                "--dsn",
                "postgres://db.internal/app",
            ])
            .map_err(|error| error.kind().to_string())
            .and_then(|matches| handler(&matches).map(|_| ()).map_err(|e| format!("{e:#}")))
    };
    let with = |openbao: Option<&str>, database: Option<&str>| {
        temp_env::with_vars(
            [
                ("PERMESI_OPENBAO_ALLOW_INSECURE_HTTP", openbao),
                ("PERMESI_DB_ALLOW_UNVERIFIED_TLS", database),
                ("PGHOST", None),
                ("PGHOSTADDR", None),
                ("PGSSLMODE", None),
            ],
            start,
        )
    };
    let plain = with(Some("false"), Some("true")).err().unwrap_or_default();
    assert!(plain.contains("plain http"), "{plain}");
    let unverified = with(Some("true"), Some("false")).err().unwrap_or_default();
    assert!(unverified.contains("verify-full"), "{unverified}");
    assert!(with(Some("false"), Some("false")).is_err());
    assert_eq!(with(Some("true"), Some("true")), Ok(()));
    let invalid = Err(clap::error::ErrorKind::InvalidValue.to_string());
    for value in ["yes", "1", "on", ""] {
        assert_eq!(with(Some(value), Some("true")), invalid);
        assert_eq!(with(Some("true"), Some(value)), invalid);
    }
}
