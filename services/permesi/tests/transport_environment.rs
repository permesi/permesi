//! Exercises the deployment's transport environment in a dedicated test process.
//! Invalid settings stay private to this binary while other CLI tests run in parallel.

use permesi::cli::{commands, dispatch::handler};
use std::process::{Command, Output};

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
                "--frontend-base-url=https://permesi.dev",
                "--opaque-server-id=auth.permesi.dev",
                "--oidc-issuer=https://auth.permesi.dev",
                "--admission-issuer=https://genesis.permesi.dev",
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

/// A TCP listener needs a certificate, and only a Unix socket does without: nothing serves plain
/// HTTP because the setting was forgotten or is empty.
#[test]
fn tcp_listener_needs_a_certificate() {
    let start = |transport: &[&str]| {
        let fixed = [
            "permesi",
            "--openbao-url=unix:///run/openbao/agent.sock",
            "--frontend-base-url=https://permesi.dev",
            "--opaque-server-id=auth.permesi.dev",
            "--oidc-issuer=https://auth.permesi.dev",
            "--admission-issuer=https://genesis.permesi.dev",
            "--dsn=postgres://app@localhost/app",
            "--smtp-host=127.0.0.1",
            "--smtp-port=465",
            "--smtp-from=fixture@permesi.test",
            "--smtp-tls=implicit",
        ];
        let matches = commands::new()
            .mut_args(|arg| arg.env(None::<&str>))
            .try_get_matches_from(fixed.iter().chain(transport));
        temp_env::with_vars_unset(["PGHOST", "PGHOSTADDR", "PGSSLMODE"], || {
            matches
                .map_err(|error| error.to_string())
                .and_then(|matches| handler(&matches).map(|_| ()).map_err(|e| format!("{e:#}")))
        })
    };
    assert_eq!(start(&["--tls-pem-bundle=bundle"]), Ok(()));
    assert_eq!(start(&["--socket-path=/run/permesi.sock"]), Ok(()));
    for missing in [
        &[][..],
        &["--port=8443"],
        &["--tls-pem-bundle="],
        &["--tls-pem-bundle= "],
    ] {
        let refused = start(missing).err().unwrap_or_default();
        assert!(
            refused.contains("--tls-pem-bundle"),
            "{missing:?}: {refused}"
        );
    }
}

/// Runs the real binary with a configuration it refuses after logging has started. The
/// two opt-outs log their notices first, so a run has both ordinary events and a failure.
fn refused_run(log_format: Option<&str>, environment: &[(&str, &str)]) -> std::io::Result<Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permesi"));
    command.env_clear().args([
        "--tls-pem-bundle",
        "/nonexistent/bundle.pem",
        "--openbao-role-id",
        "role",
        "--openbao-secret-id",
        "role-secret",
        "--openbao-url",
        "http://openbao.invalid:8200",
        "--openbao-allow-insecure-http",
        "--frontend-base-url=https://permesi.dev",
        "--opaque-server-id=auth.permesi.dev",
        "--oidc-issuer=https://auth.permesi.dev",
        "--admission-issuer=https://genesis.permesi.dev",
        "--dsn",
        "postgres://app:dsn-secret@db.invalid/app",
        "--db-allow-unverified-tls",
        "--smtp-host",
        "127.0.0.1",
        "--smtp-port",
        "465",
        "--smtp-from",
        "fixture@permesi.test",
        "--smtp-tls",
        "implicit",
    ]);
    // A coverage build writes its profile where this says, or into the source tree.
    if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
        command.env("LLVM_PROFILE_FILE", profile);
    }
    command.envs(environment.iter().copied());
    if let Some(format) = log_format {
        command.env("PERMESI_LOG_FORMAT", format);
    }
    command.output()
}

/// A collector reads line by line, so every line must stand alone, including the error
/// that stops the service. Neither format may repeat a credential.
#[test]
fn json_log_format_covers_startup_and_the_final_error() -> anyhow::Result<()> {
    let json = refused_run(Some("json"), &[])?;
    let lines = String::from_utf8(json.stdout)?;
    let events = lines
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(json.status.code(), Some(1), "{lines}");
    assert!(json.stderr.is_empty(), "{lines}");
    assert!(events.len() > 1, "{lines}");
    let last = events
        .last()
        .and_then(|event| event.pointer("/fields/message"));
    assert_eq!(
        last,
        Some(&serde_json::json!("service stopped with an error"))
    );

    let pretty = refused_run(None, &[])?;
    assert_eq!(pretty.status.code(), Some(1));
    let printed = String::from_utf8(pretty.stderr)?;
    assert!(printed.starts_with("Error: "), "{printed}");

    for output in [lines, printed, String::from_utf8(pretty.stdout)?] {
        assert!(!output.contains("secret@"), "{output}");
        assert!(!output.contains("role-secret"), "{output}");
    }

    let unknown = refused_run(Some("text"), &[])?;
    assert_eq!(unknown.status.code(), Some(2));
    let printed = String::from_utf8(unknown.stderr)?;
    assert!(printed.contains("pretty, json"), "{printed}");
    Ok(())
}

/// The reason a service stopped is written even when the filter drops every event, and
/// when setting up trace export fails before anything can be logged.
#[test]
fn json_log_format_always_reports_the_final_error() -> anyhow::Result<()> {
    let mut environments = vec![(1, vec![("RUST_LOG", "off")])];
    if cfg!(feature = "telemetry") {
        // A wrong setting, unlike an OpenBao that cannot be reached.
        environments.push((
            2,
            vec![
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:1"),
                ("OTEL_EXPORTER_OTLP_HEADERS", "sample-bin=not-base64!"),
            ],
        ));
    }
    for (status, environment) in environments {
        let output = refused_run(Some("json"), &environment)?;
        assert_eq!(output.status.code(), Some(status), "{environment:?}");
        let printed = String::from_utf8(output.stdout)?;
        assert_eq!(printed.lines().count(), 1, "{environment:?}: {printed}");
        let event: serde_json::Value = serde_json::from_str(&printed)?;
        assert_eq!(event.get("level"), Some(&serde_json::json!("ERROR")));
        assert!(
            event.get("timestamp").is_some_and(|value| value != ""),
            "{printed}"
        );
        assert!(event.pointer("/fields/error").is_some(), "{printed}");
    }
    Ok(())
}

/// A file that a setting names can arrive later, from a mount or an `OpenBao` Agent. Until it is there
/// and complete, the service ends like in an outage, and says which setting waits for it.
#[test]
fn a_file_that_is_not_there_yet_does_not_end_the_retries() -> anyhow::Result<()> {
    let directory = std::env::temp_dir().join(format!("permesi-ca-{}", std::process::id()));
    std::fs::create_dir_all(&directory)?;
    let file = directory.join("ca.pem");
    let path = file.to_str().unwrap_or_default();
    let printed = |environment: &[(&str, &str)], status| -> anyhow::Result<String> {
        let run = refused_run(None, environment)?;
        let printed = String::from_utf8([run.stdout, run.stderr].concat())?;
        assert_eq!(run.status.code(), Some(status), "{printed}");
        Ok(printed)
    };
    for (variable, option) in [
        ("PERMESI_SMTP_CA_PEM_FILE", "--smtp-ca-pem-file"),
        ("PERMESI_PROVIDER_CA_FILE", "--provider-ca-file"),
    ] {
        let _ = std::fs::remove_file(&file);
        assert!(printed(&[(variable, path)], 1)?.contains(option));
        std::fs::write(&file, "-----BEGIN CERTIFICATE-----\nMIIB")?;
        assert!(printed(&[(variable, path)], 1)?.contains(option));
        // With the file the start goes on, up to the OpenBao that nobody can reach.
        std::fs::write(
            &file,
            rcgen::generate_simple_self_signed(vec!["ca.test".into()])?
                .cert
                .pem(),
        )?;
        assert!(!printed(&[(variable, path)], 1)?.contains(option));
    }
    std::fs::remove_dir_all(&directory)?;
    Ok(())
}

/// A supervisor stops after a wrong setting and tries again after everything else. The command line
/// refuses the first value, the check behind it the second. `OpenBao` cannot be found in the last run.
#[test]
fn wrong_settings_have_an_exit_status_of_their_own() -> anyhow::Result<()> {
    for format in [None, Some("json")] {
        for refused in ["localhost", "224.0.0.1"] {
            let run = refused_run(format, &[("PERMESI_LISTEN_ADDR", refused)])?;
            let printed = [run.stdout, run.stderr].concat();
            let printed = String::from_utf8(printed)?;
            assert_eq!(run.status.code(), Some(2), "{printed}");
            assert!(printed.contains("--listen-addr"), "{printed}");
        }
        assert_eq!(refused_run(format, &[])?.status.code(), Some(1));
    }
    Ok(())
}
