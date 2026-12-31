//! RFC 7662 answers after everything that can end access, through the real router and `OpenBao`.
//!
//! "Not active" is also what a broken setup would answer, so each case asks about the same token
//! before and after the change.
use super::*;

/// A confidential client: the API of an application, which asks about tokens.
pub(super) struct Api {
    pub(super) client: Uuid,
    secret: Uuid,
    pub(super) basic: String,
}

impl Api {
    pub(super) async fn new(t: &TokenFixture, application: Uuid, name: &str) -> Result<Self> {
        let client = Uuid::new_v4();
        sqlx::query("INSERT INTO oauth_clients(application_id,client_id,name,client_type) VALUES($1,$2,$3,'confidential')")
            .bind(application).bind(client).bind(name).execute(&t.f.pool).await?;
        let known: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM platform_operators WHERE user_id=$1)")
                .bind(t.f.user)
                .fetch_one(&t.f.pool)
                .await?;
        if !known {
            t.f.operator(t.f.user).await?;
        }
        let context = crate::oauth::service::ApplicationContext::resolved(application, t.f.user);
        let issued =
            t.f.state
                .oauth
                .credentials
                .issue(&t.f.pool, &context, client, None)
                .await?;
        let basic = format!(
            "Basic {}",
            STANDARD.encode(format!("{client}:{}", issued.client_secret.expose_secret()))
        );
        Ok(Self {
            client,
            secret: issued.credential.id,
            basic,
        })
    }

    pub(super) async fn ask(&self, router: &Router, token: &str) -> Result<Value> {
        let (status, answer) = post(
            router,
            "/introspect",
            &[("token", token)],
            Some(&self.basic),
        )
        .await?;
        ensure!(status == StatusCode::OK, "introspection answered {status}");
        Ok(answer)
    }

    /// The bare refusal; anything more would describe a token to somebody without a right to it.
    async fn refuses(&self, router: &Router, token: &str) -> Result<()> {
        assert_eq!(self.ask(router, token).await?, json!({"active": false}));
        Ok(())
    }

    async fn accepts(&self, router: &Router, token: &str) -> Result<()> {
        assert_eq!(self.ask(router, token).await?["active"], true);
        Ok(())
    }
}

pub(super) async fn post(
    router: &Router,
    path: &str,
    fields: &[(&str, &str)],
    basic: Option<&str>,
) -> Result<(StatusCode, Value)> {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.extend_pairs(fields.iter().copied());
    let mut request = Request::builder()
        .method("POST")
        .uri(path)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(value) = basic {
        request = request.header("authorization", value);
    }
    let response = router
        .clone()
        .oneshot(request.body(Body::from(form.finish()))?)
        .await?;
    let status = response.status();
    ensure!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .is_some_and(|v| v == "no-store"),
        "an answer about a token may be cached"
    );
    let body = to_bytes(response.into_body(), 65536).await?;
    Ok((
        status,
        if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body)?
        },
    ))
}

fn text<'a>(issued: &'a Value, name: &str) -> Result<&'a str> {
    issued[name].as_str().with_context(|| format!("no {name}"))
}

/// The other tests here switch the limiter off. This one counts in the database, with the rights
/// that the running service has.
#[tokio::test]
async fn introspection_answers_and_counts_with_the_shared_limiter() -> Result<()> {
    use crate::api::handlers::auth::{
        AuthState, OpaqueState, RateLimitConfig, RateLimiter, SubjectKey, mfa::MfaConfig,
    };
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let issued = refresh::issue(&t).await?;
    let access = text(&issued, "access_token")?;
    let mut state = runtime_state(&t.f).await?;
    let mut oauth = (*state.oauth).clone();
    oauth.config.tokens.introspection_attempts = 2;
    state.oauth = Arc::new(oauth);
    state.auth = Arc::new(AuthState::new(
        state.auth.config().clone(),
        OpaqueState::from_seed([1; 32], "test".into(), Duration::from_secs(30), 10),
        Arc::new(RateLimiter::postgres(
            state.pool.clone(),
            RateLimitConfig::new(60, 10, 10),
            SubjectKey::derive(&[9; 32])?,
        )),
        MfaConfig::new(),
    ));
    let service = router(&state);
    api.accepts(&service, access).await?;
    api.accepts(&service, access).await?;
    let (status, _) = post(
        &service,
        "/introspect",
        &[("token", access)],
        Some(&api.basic),
    )
    .await?;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}

#[tokio::test]
async fn introspection_describes_only_access_tokens_of_the_callers_application() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let issued = refresh::issue(&t).await?;
    let access = text(&issued, "access_token")?;
    let answer = api.ask(&t.f.router, access).await?;
    let claims = claims_of(access)?;
    assert_eq!(answer["active"], true);
    assert_eq!(answer["token_type"], "Bearer");
    for name in [
        "iss",
        "sub",
        "aud",
        "client_id",
        "scope",
        "iat",
        "exp",
        "jti",
        "principal_kind",
    ] {
        assert_eq!(answer[name], claims[name], "{name}");
    }
    assert_eq!(answer.as_object().context("object")?.len(), 11);
    // The runtime role of the service can do the same.
    api.accepts(&runtime_router(&t.f).await?, access).await?;

    for other in [
        text(&issued, "refresh_token")?,
        text(&issued, "id_token")?,
        "made-up",
        &access[1..],
    ] {
        api.refuses(&t.f.router, other).await?;
    }
    let application: Uuid = sqlx::query_scalar(
        "INSERT INTO applications(name,issuer,access,created_by) SELECT 'Other',issuer,'everyone',created_by FROM applications LIMIT 1 RETURNING id",
    )
    .fetch_one(&t.f.pool)
    .await?;
    let stranger = Api::new(&t, application, "Stranger").await?;
    stranger.refuses(&t.f.router, access).await?;
    api.accepts(&t.f.router, access).await
}

/// The payload of a token this test just received.
pub(super) fn claims_of(token: &str) -> Result<Value> {
    let payload = token.split('.').nth(1).context("payload")?;
    Ok(serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?)
}

#[tokio::test]
async fn introspection_needs_a_current_secret_of_a_confidential_client() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let issued = refresh::issue(&t).await?;
    let access = text(&issued, "access_token")?;
    let public = t.f.client.to_string();
    let (status, error) = post(
        &t.f.router,
        "/introspect",
        &[("token", access), ("client_id", &public)],
        None,
    )
    .await?;
    assert_eq!(
        (status, error),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_client"}))
    );

    // The secret is remembered after its first use, so what follows must not depend on that.
    api.accepts(&t.f.router, access).await?;
    api.accepts(&t.f.router, access).await?;
    let mut wrong = String::from_utf8(STANDARD.decode(&api.basic[6..])?)?;
    let last = wrong.pop().context("secret")?;
    // The last character of 32 bytes in base64url carries two unused bits; stay canonical.
    wrong.push(if last == 'A' { 'E' } else { 'A' });
    let refused = (StatusCode::UNAUTHORIZED, json!({"error": "invalid_client"}));
    for basic in [
        format!("Basic {}", STANDARD.encode(&wrong)),
        "Basic bad".to_owned(),
    ] {
        let answer = post(
            &t.f.router,
            "/introspect",
            &[("token", access)],
            Some(&basic),
        )
        .await?;
        assert_eq!(answer, refused);
    }
    sqlx::query("UPDATE oauth_clients SET disabled_at=clock_timestamp() WHERE client_id=$1")
        .bind(api.client)
        .execute(&t.f.pool)
        .await?;
    let presented = [("token", access)];
    let ask = || post(&t.f.router, "/introspect", &presented, Some(&api.basic));
    assert_eq!(ask().await?, refused);
    sqlx::query("UPDATE oauth_clients SET disabled_at=NULL WHERE client_id=$1")
        .bind(api.client)
        .execute(&t.f.pool)
        .await?;
    api.accepts(&t.f.router, access).await?;
    sqlx::query("UPDATE oauth_client_secrets SET revoked_at=clock_timestamp() WHERE id=$1")
        .bind(api.secret)
        .execute(&t.f.pool)
        .await?;
    assert_eq!(ask().await?, refused);
    Ok(())
}

/// Every change that ends access, as the smallest statement that makes it.
#[tokio::test]
async fn introspection_and_userinfo_end_with_the_access() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let replica = refresh::replica(&t).await?;
    let user = t.f.user;
    for (event, change, undo) in [
        (
            "blocked for the application",
            "INSERT INTO application_users(application_id,user_id,status,assigned_by) SELECT id,$1,'blocked',$1 FROM applications WHERE audience=$2",
            "DELETE FROM application_users WHERE user_id=$1 AND $2<>''",
        ),
        (
            "application disabled",
            "UPDATE applications SET disabled_at=clock_timestamp() WHERE audience=$2 AND $1::uuid IS NOT NULL",
            "UPDATE applications SET disabled_at=NULL WHERE audience=$2 AND $1::uuid IS NOT NULL",
        ),
        (
            "password changed",
            "UPDATE users SET authorization_revision=uuidv4() WHERE id=$1 AND $2<>''",
            "",
        ),
        (
            "account suspended",
            "UPDATE users SET status='disabled' WHERE id=$1 AND $2<>''",
            "UPDATE users SET status='active' WHERE id=$1 AND $2<>''",
        ),
        (
            "consent withdrawn",
            "UPDATE oauth_grants SET revoked_at=clock_timestamp() WHERE user_id=$1 AND revoked_at IS NULL AND $2<>''",
            "",
        ),
        (
            "scope deleted",
            "DELETE FROM oauth_scopes WHERE name='runs:read' AND $1::uuid IS NOT NULL AND $2<>''",
            "",
        ),
    ] {
        let issued = refresh::issue(&t).await?;
        let access = text(&issued, "access_token")?;
        api.accepts(&replica, access).await?;
        assert_eq!(
            userinfo_status(&replica, access).await?,
            StatusCode::OK,
            "before: {event}"
        );
        sqlx::query(change)
            .bind(user)
            .bind(&t.f.audience)
            .execute(&t.f.pool)
            .await?;
        if event != "application disabled" {
            // A disabled application answers nothing; its own client is refused.
            assert_eq!(
                api.ask(&replica, access).await?,
                json!({"active": false}),
                "{event}"
            );
        }
        assert_eq!(
            userinfo_status(&replica, access).await?,
            StatusCode::UNAUTHORIZED,
            "{event}"
        );
        if !undo.is_empty() {
            sqlx::query(undo)
                .bind(user)
                .bind(&t.f.audience)
                .execute(&t.f.pool)
                .await?;
        }
    }
    Ok(())
}

/// On its own, because nobody is left to sign in again.
#[tokio::test]
async fn introspection_and_userinfo_end_with_the_account() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let replica = refresh::replica(&t).await?;
    let issued = refresh::issue(&t).await?;
    let access = text(&issued, "access_token")?;
    api.accepts(&replica, access).await?;
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(t.f.user)
        .execute(&t.f.pool)
        .await?;
    api.refuses(&replica, access).await?;
    assert_eq!(
        userinfo_status(&replica, access).await?,
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

pub(super) async fn userinfo_status(router: &Router, access: &str) -> Result<StatusCode> {
    let bearer = format!("Bearer {access}");
    Ok(
        userinfo::call_userinfo(router, "GET", "/userinfo", Some(&bearer), "")
            .await?
            .0,
    )
}

#[tokio::test]
async fn revocation_ends_access_tokens_and_what_came_from_a_family() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let router = &runtime_router(&t.f).await?;
    let client = t.f.client.to_string();
    let issued = refresh::issue(&t).await?;
    let (first, root) = (
        text(&issued, "access_token")?,
        text(&issued, "refresh_token")?,
    );
    let (status, rotated) = refresh::refresh(router, t.f.client, root, None).await?;
    assert_eq!(status, StatusCode::OK);
    let (second, successor) = (
        text(&rotated, "access_token")?,
        text(&rotated, "refresh_token")?,
    );

    // Another client of the application cannot end it, and cannot tell that it exists.
    let (status, body) = post(router, "/revoke", &[("token", first)], Some(&api.basic)).await?;
    assert_eq!((status, body), (StatusCode::OK, Value::Null));
    api.accepts(router, first).await?;
    for _ in 0..2 {
        let (status, body) = post(
            router,
            "/revoke",
            &[("token", first), ("client_id", &client)],
            None,
        )
        .await?;
        assert_eq!((status, body), (StatusCode::OK, Value::Null));
    }
    api.refuses(router, first).await?;
    assert_eq!(
        userinfo_status(router, first).await?,
        StatusCode::UNAUTHORIZED
    );
    api.accepts(router, second).await?;
    let (status, error) = post(
        router,
        "/revoke",
        &[
            ("token", text(&issued, "id_token")?),
            ("client_id", &client),
        ],
        None,
    )
    .await?;
    assert_eq!(
        (status, error),
        (
            StatusCode::BAD_REQUEST,
            json!({"error": "unsupported_token_type"})
        )
    );

    let (status, _) = post(
        router,
        "/revoke",
        &[("token", successor), ("client_id", &client)],
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    api.refuses(router, second).await?;

    // A refresh token used twice ends the access token of the first use, too.
    let issued = refresh::issue(&t).await?;
    let root = text(&issued, "refresh_token")?;
    let (_, rotated) = refresh::refresh(router, t.f.client, root, None).await?;
    let (first, second) = (
        text(&issued, "access_token")?,
        text(&rotated, "access_token")?,
    );
    api.accepts(router, first).await?;
    api.accepts(router, second).await?;
    let (status, _) = refresh::refresh(router, t.f.client, root, None).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    api.refuses(router, first).await?;
    api.refuses(router, second).await
}

/// RFC 6749 section 4.1.2: a code used twice should end the tokens of its first use.
#[tokio::test]
async fn code_reuse_ends_the_access_token_without_a_refresh_family() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let code = t.f.issue().await?;
    let client = t.f.client.to_string();
    let (status, issued) = exchange(
        &t.f.router,
        &fields(&code, &client, REDIRECT, VERIFIER),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    ensure!(
        issued.get("refresh_token").is_none(),
        "this code gives no refresh token"
    );
    let access = text(&issued, "access_token")?;
    // Somebody who found only the code cannot end anything.
    let guess = "x".repeat(43);
    let (status, _) =
        exchange(&t.f.router, &fields(&code, &client, REDIRECT, &guess), None).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    api.accepts(&t.f.router, access).await?;
    let (status, _) = exchange(
        &t.f.router,
        &fields(&code, &client, REDIRECT, VERIFIER),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    api.refuses(&t.f.router, access).await
}

/// Questions must not use up the few places for slow hashes that sign-ins need.
#[tokio::test]
async fn introspection_of_a_known_client_needs_no_hash_worker() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let issued = refresh::issue(&t).await?;
    let access = text(&issued, "access_token")?;
    api.accepts(&t.f.router, access).await?;
    let _busy = t.f.state.oauth.credentials.saturate_for_test()?;
    let asks = (0..50).map(|_| api.accepts(&t.f.router, access));
    for ask in asks {
        ask.await?;
    }
    Ok(())
}
