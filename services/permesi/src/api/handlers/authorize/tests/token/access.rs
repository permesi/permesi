//! Tokens belong to one application: another one refuses them, and losing access to one leaves
//! the others alone.

use super::*;

/// Adds a second application with its own public client that offers the same scopes.
async fn second_application(f: &Fixture) -> Result<(Uuid, String, Uuid, Uuid)> {
    let (application, audience): (Uuid, String) = sqlx::query_as(
        "INSERT INTO applications (name,access,issuer,created_by)
         VALUES ('Second','everyone','https://issuer.test',$1) RETURNING id,audience",
    )
    .bind(f.user)
    .fetch_one(&f.pool)
    .await?;
    sqlx::query("INSERT INTO oauth_scopes (application_id,name,kind) VALUES ($1,'jobs:read','application'),($1,'runs:read','application')")
        .bind(application)
        .execute(&f.pool)
        .await?;
    let (internal, client): (Uuid, Uuid) = sqlx::query_as("INSERT INTO oauth_clients (application_id,name,client_type) VALUES ($1,'Second client','public') RETURNING id,client_id")
        .bind(application)
        .fetch_one(&f.pool)
        .await?;
    sqlx::query("INSERT INTO oauth_client_redirect_uris (client_id,redirect_uri) VALUES ($1,$2)")
        .bind(internal)
        .bind(REDIRECT)
        .execute(&f.pool)
        .await?;
    sqlx::query("INSERT INTO oauth_client_scopes (client_id,application_id,scope_id) SELECT $1,application_id,id FROM oauth_scopes WHERE application_id=$2")
        .bind(internal)
        .bind(application)
        .execute(&f.pool)
        .await?;
    Ok((application, audience, client, internal))
}

fn text<'a>(tokens: &'a Value, name: &str) -> Result<&'a str> {
    tokens[name].as_str().context("missing token")
}

#[tokio::test]
async fn tokens_of_one_application_are_refused_by_another() -> Result<()> {
    let mut t = TokenFixture::new().await?;
    let first_client = t.f.client;
    let first_audience = t.f.audience.clone();
    let first = refresh::issue(&t).await?;
    let (application, audience, client, internal) = second_application(&t.f).await?;
    assert_ne!(audience, first_audience);
    let first_application = t.f.application;
    t.f.application = application;
    t.f.audience = audience.clone();
    t.f.client = client;
    t.f.client_internal = internal;
    let second = refresh::issue(&t).await?;

    let now = jiff::Timestamp::now().as_second();
    let oauth = &t.f.state.oauth;
    for (tokens, own, foreign) in [
        (&first, &first_audience, &audience),
        (&second, &audience, &first_audience),
    ] {
        let access = text(tokens, "access_token")?;
        assert!(
            oauth
                .verify_access_token::<crate::oauth::oidc::AccessClaims>(access, own, now)
                .await
                .is_ok()
        );
        assert!(
            oauth
                .verify_access_token::<crate::oauth::oidc::AccessClaims>(access, foreign, now)
                .await
                .is_err()
        );
    }
    // The same person has the same ID in both.
    let keys = serde_json::to_value(oauth.jwks().await?)?;
    let subjects = [&first, &second].map(|tokens| {
        verify(text(tokens, "access_token")?, &keys, "at+jwt").map(|claims| claims["sub"].clone())
    });
    let [one, two] = subjects;
    assert_eq!(one?, two?);

    // A refresh token of one application is worth nothing at a client of the other.
    let (status, _) =
        refresh::refresh(&t.f.router, client, text(&first, "refresh_token")?, None).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Blocking in the first application ends that one only, on every replica.
    let operator: Uuid = sqlx::query_scalar("INSERT INTO users (email,opaque_registration_record,status) VALUES ('operator@authorization.test','x','active') RETURNING id")
        .fetch_one(&t.f.pool)
        .await?;
    t.f.operator(operator).await?;
    let context = crate::oauth::service::ApplicationContext::resolved(first_application, operator);
    let policy = crate::api::mutation::MutationPolicy::for_tests();
    crate::oauth::application::put_person(
        &t.f.pool,
        policy,
        &context,
        t.f.user,
        crate::oauth::application::PersonStatus::Blocked,
    )
    .await
    .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    let families: Vec<(Uuid, Option<String>)> = sqlx::query_as(
        "SELECT application_id,revocation_reason FROM oauth_refresh_families ORDER BY issued_at",
    )
    .fetch_all(&t.f.pool)
    .await?;
    assert_eq!(
        families,
        [
            (first_application, Some("authority".to_owned())),
            (application, None)
        ]
    );
    let replica = refresh::replica(&t).await?;
    for (tokens, client, userinfo, refreshed) in [
        (
            &first,
            first_client,
            StatusCode::UNAUTHORIZED,
            StatusCode::BAD_REQUEST,
        ),
        (&second, client, StatusCode::OK, StatusCode::OK),
    ] {
        let bearer = format!("Bearer {}", text(tokens, "access_token")?);
        let answer =
            userinfo::call_userinfo(&replica, "GET", "/userinfo", Some(&bearer), "").await?;
        assert_eq!(answer.0, userinfo);
        let token = text(tokens, "refresh_token")?;
        let answer = refresh::refresh(&replica, client, token, None).await?;
        assert_eq!(answer.0, refreshed);
    }
    Ok(())
}
