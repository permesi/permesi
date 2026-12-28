use super::*;

/// Ignore ambient service env so parallel configuration tests remain isolated. The names of the
/// instance are filled in only where `extra` has none: a repeated flag would be refused itself.
fn matches(url: &str, extra: &[&str]) -> Result<clap::ArgMatches> {
    let mut args = vec![
        "permesi",
        "--opaque-server-id=auth.permesi.dev",
        "--admission-issuer=https://genesis.permesi.dev",
        "--dsn",
        "postgres://",
        "--socket-path",
        "/tmp/native-config.sock",
        "--openbao-url",
        url,
    ];
    for (name, value) in [
        ("--frontend-base-url", "https://permesi.dev"),
        ("--oidc-issuer", "https://auth.permesi.dev"),
    ] {
        if !extra.contains(&name) {
            args.extend([name, value]);
        }
    }
    args.extend_from_slice(extra);
    Ok(smtp_fixture_command()
        .mut_args(|arg| arg.env(None::<&str>))
        .try_get_matches_from(args)?)
}

#[test]
fn frontend_prefix_dispatches_with_oidc_and_origin_only_passkeys() -> Result<()> {
    for base in [
        "https://frontend.test:8443",
        "https://frontend.test:8443/console",
    ] {
        let parsed = matches(
            "/tmp/openbao.sock",
            &[
                "--oidc-issuer",
                "https://issuer.test",
                "--frontend-base-url",
                base,
            ],
        )?;
        let Action::Server(args) = handler(&parsed)? else {
            anyhow::bail!("not a server action");
        };
        assert_eq!(args.oauth.issuer, "https://issuer.test");
        assert_eq!(args.passkeys.rp_id(), "frontend.test");
        assert_eq!(
            args.passkeys.allowed_origins(),
            ["https://frontend.test:8443"]
        );
    }
    Ok(())
}

#[test]
fn frontend_base_rejects_noncanonical_origin_and_raw_path() -> Result<()> {
    matches(
        "/tmp/openbao.sock",
        &["--frontend-base-url", "https://frontend.test/console"],
    )?;
    let origin = "https://frontend.test/";
    let base_limit =
        crate::api::email::payload::MAX_LINK_BYTES - "/reset-password#token=".len() - 43;
    let longest_base = format!("{origin}{}", "a".repeat(base_limit - origin.len()));
    matches("/tmp/openbao.sock", &["--frontend-base-url", &longest_base])?;
    let oversize = format!("{longest_base}b");
    for (case, base) in [
        ("cannot seal a reset link", oversize.as_str()),
        ("scheme", "http://frontend.test/console"),
        ("authority case", "https://Frontend.test/console"),
        ("explicit default port", "https://frontend.test:443/console"),
        ("userinfo", "https://user@frontend.test/console"),
        ("empty userinfo", "https://@frontend.test/console"),
        ("root slash", "https://frontend.test/"),
        ("trailing slash", "https://frontend.test/console/"),
        (
            "empty internal segment",
            "https://frontend.test/console//mail",
        ),
        ("dot segment", "https://frontend.test/console/./mail"),
        ("parent segment", "https://frontend.test/console/../mail"),
        ("percent encoding", "https://frontend.test/console/%61"),
        ("encoded dot", "https://frontend.test/console/%2e"),
        ("backslash", "https://frontend.test/console\\mail"),
        ("non-ASCII", "https://frontend.test/console/café"),
        (
            "control removed by URL parsing",
            "https://frontend.test/console/a\tb",
        ),
        ("query", "https://frontend.test/console?x"),
        ("fragment", "https://frontend.test/console#x"),
    ] {
        let Err(failure) = matches("/tmp/openbao.sock", &["--frontend-base-url", base]) else {
            anyhow::bail!("{case}: invalid frontend base was accepted");
        };
        let failure = failure.downcast::<clap::Error>()?;
        assert_eq!(
            failure.kind(),
            clap::error::ErrorKind::ValueValidation,
            "{case}"
        );
    }
    Ok(())
}

#[test]
fn native_auth_auto_preserves_socket_and_approle_modes() -> Result<()> {
    for url in ["/tmp/openbao.sock", "unix:///tmp/openbao.sock"] {
        assert!(openbao_auth(&matches(url, &[])?)?.is_none());
        assert!(
            openbao_auth(&matches(
                url,
                &[
                    "--openbao-role-id",
                    "ignored",
                    "--openbao-secret-id",
                    "ignored"
                ]
            )?)?
            .is_none()
        );
    }
    for method in ["auto", "approle"] {
        assert!(
            openbao_auth(&matches(
                "https://openbao.example",
                &[
                    "--openbao-auth-method",
                    method,
                    "--openbao-role-id",
                    "role",
                    "--openbao-secret-id",
                    "secret"
                ]
            )?)?
            .is_none()
        );
        assert!(
            openbao_auth(&matches(
                "https://openbao.example",
                &[
                    "--openbao-auth-method",
                    method,
                    "--openbao-role-id",
                    "role",
                    "--openbao-wrapped-token",
                    "wrapped"
                ]
            )?)?
            .is_none()
        );
        assert!(
            openbao_auth(&matches(
                "https://openbao.example",
                &["--openbao-auth-method", method, "--openbao-role-id", "role"]
            )?)
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn native_auth_dispatches_projected_token_without_approle() -> Result<()> {
    let parsed = matches(
        "https://openbao.example:8200",
        &[
            "--openbao-auth-method",
            "kubernetes",
            "--openbao-kubernetes-role",
            "permesi",
            "--openbao-kubernetes-auth-mount",
            "cluster/k8s",
            "--openbao-kubernetes-token-path",
            "/run/projected/jwt",
        ],
    )?;
    let Action::Server(args) = handler(&parsed)? else {
        anyhow::bail!("not a server action");
    };
    let config = args
        .openbao_kubernetes
        .context("missing Kubernetes login config")?;
    assert_eq!(config.mount, "cluster/k8s");
    assert_eq!(config.role, "permesi");
    assert_eq!(
        config.token_path,
        std::path::PathBuf::from("/run/projected/jwt")
    );
    assert!(args.openbao_role_id.is_none());
    assert!(args.openbao_secret_id.is_none());
    assert!(args.openbao_wrapped_token.is_none());
    Ok(())
}

#[test]
fn native_auth_rejects_missing_role_and_incompatible_credentials() -> Result<()> {
    assert!(
        openbao_auth(&matches(
            "https://openbao.example",
            &["--openbao-auth-method", "kubernetes"]
        )?)
        .is_err()
    );
    for credential in [
        "--openbao-role-id",
        "--openbao-secret-id",
        "--openbao-wrapped-token",
    ] {
        let error = openbao_auth(&matches(
            "https://openbao.example",
            &[
                "--openbao-auth-method",
                "kubernetes",
                "--openbao-kubernetes-role",
                "workload",
                credential,
                "secret",
            ],
        )?)
        .err()
        .context("accepted AppRole credential")?;
        assert!(
            error
                .to_string()
                .contains("AppRole credentials are forbidden")
        );
    }
    for method in ["approle", "kubernetes"] {
        let error = openbao_auth(&matches(
            "unix:///tmp/openbao.sock",
            &["--openbao-auth-method", method],
        )?)
        .err()
        .context("accepted explicit auth over Agent")?;
        assert!(error.to_string().contains("requires a TCP"));
    }
    Ok(())
}

#[test]
fn native_auth_rejects_implicit_activation_and_invalid_mounts() -> Result<()> {
    for setting in [
        "--openbao-kubernetes-role",
        "--openbao-kubernetes-auth-mount",
        "--openbao-kubernetes-token-path",
    ] {
        let error = openbao_auth(&matches("/tmp/openbao.sock", &[setting, "value"])?)
            .err()
            .context("silently ignored Kubernetes setting")?;
        assert!(
            error
                .to_string()
                .contains("require --openbao-auth-method kubernetes")
        );
    }
    for mount in ["", "../k8s", "/v1/auth/kubernetes", "k8s?query", "k8s/"] {
        assert!(
            matches(
                "https://openbao.example",
                &[
                    "--openbao-auth-method",
                    "kubernetes",
                    "--openbao-kubernetes-role",
                    "workload",
                    "--openbao-kubernetes-auth-mount",
                    mount
                ]
            )
            .is_err()
        );
    }
    for origin in [
        "https://openbao.example/v1/auth/approle/login",
        "https://openbao.example/?query",
    ] {
        assert!(
            openbao_auth(&matches(
                origin,
                &[
                    "--openbao-auth-method",
                    "kubernetes",
                    "--openbao-kubernetes-role",
                    "workload"
                ]
            )?)
            .is_err()
        );
    }
    Ok(())
}

/// Only an Agent logs in to a namespace. Accepting the setting elsewhere, or a name that is
/// none, would send requests to the namespace of another instance.
#[test]
fn openbao_namespace_reaches_the_agent_connection_only() -> Result<()> {
    let start = |url: &str, namespace: &str| -> Result<String> {
        let Action::Server(args) = handler(&matches(
            url,
            &[
                "--openbao-namespace",
                namespace,
                "--openbao-role-id",
                "role",
                "--openbao-secret-id",
                "secret",
            ],
        )?)?
        else {
            anyhow::bail!("not a server action");
        };
        Ok(format!("{:?}", args.openbao_target))
    };
    assert!(start("/tmp/openbao.sock", "shop")?.contains("Some(\"shop\")"));
    assert!(start("/tmp/openbao.sock", "")?.contains("None"));
    for (url, namespace) in [
        ("https://openbao.example", "shop"),
        ("/tmp/openbao.sock", "../shop"),
    ] {
        assert!(start(url, namespace).is_err(), "{url} {namespace}");
    }
    Ok(())
}
