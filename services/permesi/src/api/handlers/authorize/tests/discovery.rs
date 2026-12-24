//! Discovery and authorization-server metadata: issuer-derived URLs, advertised
//! capabilities, public access, and independence from request headers and the frontend.

use super::*;
use crate::oauth::{config::OAuthConfig, oidc::OAuthState};
use axum::http::header::CACHE_CONTROL;
use openbao_client::{OpenBaoTarget, OpenBaoTransport};

const METADATA_PATHS: [&str; 2] = [
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
];

/// Builds OAuth state whose OpenBao target is unroutable, so any key read would fail.
fn oauth_state(issuer: Option<&str>) -> Result<Arc<OAuthState>> {
    let target = "https://127.0.0.1:9";
    let transport = OpenBaoTransport::from_target("discovery", OpenBaoTarget::parse(target)?)?;
    let globals = crate::cli::globals::GlobalArgs::new(target.into(), transport);
    let mut config = OAuthConfig::disabled();
    config.issuer = issuer.map(str::to_owned);
    config.audience = issuer.map(|_| "jobs-api".to_owned());
    Ok(Arc::new(OAuthState::new(config, &globals)))
}

/// Serializes one handler response into status, headers and JSON.
async fn document(response: Response) -> Result<(StatusCode, HeaderMap, Value)> {
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 65536).await?;
    let json = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body)?
    };
    Ok((status, headers, json))
}

#[tokio::test]
async fn discovery_documents_derive_every_url_from_a_custom_issuer() -> Result<()> {
    for issuer in [
        "https://auth.permesi.dev",
        "https://id.example.org:8443",
        "https://[::1]:8443",
    ] {
        let oauth = oauth_state(Some(issuer))?;
        let (status, headers, oidc) = document(discovery(State(oauth.clone())).await).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(CONTENT_TYPE).context("content type")?,
            "application/json"
        );
        assert_eq!(
            headers.get(CACHE_CONTROL).context("cache policy")?,
            "public, max-age=30"
        );
        let (status, _, rfc8414) =
            document(authorization_server_metadata(State(oauth)).await).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(oidc, rfc8414, "{issuer}");
        assert_eq!(oidc["issuer"], issuer);
        for (member, path) in [
            ("authorization_endpoint", "/authorize"),
            ("token_endpoint", "/token"),
            ("revocation_endpoint", "/revoke"),
            ("userinfo_endpoint", "/userinfo"),
            ("jwks_uri", "/.well-known/jwks.json"),
        ] {
            assert_eq!(oidc[member], format!("{issuer}{path}"), "{member}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn discovery_contains_required_members_and_only_implemented_capabilities() -> Result<()> {
    let (_, _, metadata) =
        document(discovery(State(oauth_state(Some("https://auth.permesi.dev"))?)).await).await?;
    // OIDC Discovery 1.0 section 3 and RFC 8414 section 2 required members.
    for member in [
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "response_types_supported",
        "subject_types_supported",
        "id_token_signing_alg_values_supported",
    ] {
        assert!(metadata.get(member).is_some(), "{member}");
    }
    assert_eq!(metadata["response_types_supported"], json!(["code"]));
    assert_eq!(metadata["response_modes_supported"], json!(["query"]));
    assert_eq!(
        metadata["grant_types_supported"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(
        metadata["code_challenge_methods_supported"],
        json!(["S256"])
    );
    assert_eq!(
        metadata["id_token_signing_alg_values_supported"],
        json!(["RS256"])
    );
    assert_eq!(
        metadata["token_endpoint_auth_methods_supported"],
        json!(["client_secret_basic", "none"])
    );
    // address and phone are accepted scope names but release no claims.
    assert_eq!(
        metadata["scopes_supported"],
        json!(["openid", "profile", "email", "offline_access"])
    );
    // The union of ID token and UserInfo claims; nothing else is ever released.
    assert_eq!(
        metadata["claims_supported"],
        json!([
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "auth_time",
            "nonce",
            "at_hash",
            "name",
            "preferred_username",
            "profile",
            "picture",
            "website",
            "email",
            "email_verified"
        ])
    );
    assert_eq!(metadata["request_parameter_supported"], false);
    assert_eq!(metadata["request_uri_parameter_supported"], false);
    assert_eq!(metadata["claims_parameter_supported"], false);
    for unimplemented in [
        "end_session_endpoint",
        "introspection_endpoint",
        "registration_endpoint",
        "device_authorization_endpoint",
        "pushed_authorization_request_endpoint",
        "check_session_iframe",
    ] {
        assert!(metadata.get(unimplemented).is_none(), "{unimplemented}");
    }
    Ok(())
}

#[tokio::test]
async fn discovery_without_issuer_is_unavailable_and_uncacheable() -> Result<()> {
    let oauth = oauth_state(None)?;
    for response in [
        discovery(State(oauth.clone())).await,
        authorization_server_metadata(State(oauth)).await,
    ] {
        let (status, headers, _) = document(response).await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            headers.get(CACHE_CONTROL).context("cache policy")?,
            "no-store"
        );
    }
    Ok(())
}

/// The production router serves both documents without credentials; spoofed host
/// headers never change the issuer, and no frontend is involved.
#[tokio::test]
async fn discovery_routes_are_public_and_ignore_request_host_headers() -> Result<()> {
    let f = Fixture::new().await?;
    for path in METADATA_PATHS {
        let response = f
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("host", "attacker.test")
                    .header("x-forwarded-host", "attacker.test")
                    .header("forwarded", "host=attacker.test;proto=https")
                    .body(Body::empty())?,
            )
            .await?;
        let (status, headers, metadata) = document(response).await?;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(
            headers.get(CONTENT_TYPE).context("content type")?,
            "application/json"
        );
        assert!(headers.get(SET_COOKIE).is_none());
        assert_eq!(metadata["issuer"], "https://issuer.test");
        assert!(!metadata.to_string().contains("attacker.test"), "{path}");
    }
    let disabled = crate::api::router()
        .split_for_parts()
        .0
        .with_state(AppState::for_tests(f.pool.clone())?);
    for path in METADATA_PATHS
        .into_iter()
        .chain(["/.well-known/jwks.json", "/jwks.json"])
    {
        assert_eq!(
            f.call(&disabled, "GET", path, None, None, None)
                .await?
                .status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{path}"
        );
    }
    Ok(())
}
