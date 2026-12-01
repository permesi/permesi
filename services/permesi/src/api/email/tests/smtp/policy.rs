//! Dispatch policy and deadline admissibility.
use super::*;

/// Invalid policy fails startup; credentials remain redacted even when config debugging is enabled.
#[test]
fn smtp_configuration_requires_explicit_secure_delivery() -> Result<()> {
    let parse = |args: &[&str]| -> Result<DeliveryConfig> {
        let matches = crate::cli::commands::with_registration_args(clap::Command::new("test"))
            .mut_args(|arg| arg.env(None::<&str>))
            .try_get_matches_from(args)?;
        DeliveryConfig::from_matches(&matches)
    };
    let base = [
        "test",
        "--smtp-host",
        "localhost",
        "--smtp-from",
        "Permesi <accounts@permesi.test>",
        "--smtp-port",
        "465",
    ];
    for (extra, rule) in [
        (vec!["--smtp-tls", "none"], "invalid SMTP TLS policy"),
        (
            vec!["--smtp-tls", "implicit", "--smtp-ca-pem-file", "/dev/null"],
            "invalid SMTP CA",
        ),
        (
            vec![
                "--smtp-tls",
                "implicit",
                "--smtp-timeout-seconds",
                "60",
                "--email-lease-seconds",
                "10",
            ],
            "invalid email operation deadlines",
        ),
    ] {
        let args = [&base[..], &extra[..]].concat();
        let error = parse(&args).err().context("rule must reject the input")?;
        assert!(format!("{error:#}").contains(rule), "{error:#}");
    }
    assert!(settings(465, "implicit").is_ok());
    for retired in [
        "--email-delivery",
        "--email-outbox-max-attempts",
        "--smtp-username",
        "--smtp-password",
    ] {
        let parser = crate::cli::commands::auth::with_args(clap::Command::new("test"))
            .mut_args(|arg| arg.env(None::<&str>));
        assert_eq!(
            parser
                .try_get_matches_from(["test", retired, "1"])
                .err()
                .context("retired flag accepted")?
                .kind(),
            clap::error::ErrorKind::UnknownArgument
        );
    }
    Ok(())
}

/// The whole-send budget must fit even when both database phases consume their deadlines.
#[test]
fn smtp_deadline_leaves_two_db_operations_and_a_scheduling_margin() -> Result<()> {
    let parse = |send: &str, lease: &str| {
        crate::cli::commands::with_registration_args(clap::Command::new("test"))
            .mut_args(|arg| arg.env(None::<&str>))
            .try_get_matches_from([
                "test",
                "--smtp-host",
                "localhost",
                "--smtp-from",
                "sender@fixture.test",
                "--smtp-port",
                "465",
                "--smtp-tls",
                "implicit",
                "--smtp-timeout-seconds",
                send,
                "--email-lease-seconds",
                lease,
                "--auth-registration-timeout-ms",
                "1000",
            ])
    };
    for (send, lease, admissible) in [
        ("1", "5", true),
        ("10", "13", false),
        ("10", "14", true),
        ("120", "120", false),
        ("300", "304", true),
    ] {
        let parsed = parse(send, lease)
            .map_err(anyhow::Error::from)
            .and_then(|args| DeliveryConfig::from_matches(&args));
        match parsed {
            Ok(_) => assert!(admissible, "send={send}, lease={lease}"),
            Err(error) => {
                assert!(!admissible, "send={send}, lease={lease}");
                assert!(
                    format!("{error:#}").contains("invalid email operation deadlines"),
                    "{error:#}"
                );
            }
        }
    }
    // 301 is rejected by the clap range before the deadline rule; a sufficient lease isolates that.
    let range = parse("301", "600")
        .err()
        .context("301 must be rejected by the CLI range")?;
    assert_eq!(range.kind(), clap::error::ErrorKind::ValueValidation);
    let rendered = range.to_string();
    assert!(
        rendered.contains("--smtp-timeout-seconds") && rendered.contains("1..=300"),
        "{rendered}"
    );
    Ok(())
}
