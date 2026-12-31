//! Tokens of machines: what `/introspect`, `/revoke` and `UserInfo` answer about one.
use super::{
    introspection::{Api, post},
    *,
};

/// A machine of the fixture's application that may write metrics, and one valid secret of it.
struct Machine {
    id: Uuid,
    secret: Uuid,
}

impl Machine {
    async fn new(t: &TokenFixture) -> Result<Self> {
        sqlx::query(
            "INSERT INTO oauth_scopes (application_id,name,kind)
             SELECT $1,n,'application' FROM unnest(ARRAY['metrics:read','metrics:write']) n
             ON CONFLICT DO NOTHING",
        )
        .bind(t.f.application)
        .execute(&t.f.pool)
        .await?;
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO application_machines (application_id,name) VALUES ($1,'collector '||uuidv4())
             RETURNING id",
        )
        .bind(t.f.application)
        .fetch_one(&t.f.pool)
        .await?;
        sqlx::query(
            "INSERT INTO application_machine_scopes (machine_id,application_id,scope_id)
             SELECT $1,application_id,id FROM oauth_scopes
             WHERE application_id=$2 AND name IN ('metrics:read','metrics:write')",
        )
        .bind(id)
        .bind(t.f.application)
        .execute(&t.f.pool)
        .await?;
        let secret = Uuid::new_v4();
        sqlx::query("INSERT INTO application_machine_secrets (id,machine_id,secret_hash) VALUES ($1,$2,sha256($1::text::bytea))")
            .bind(secret).bind(id).execute(&t.f.pool).await?;
        Ok(Self { id, secret })
    }

    /// The claims of a good token, valid for five minutes.
    fn claims(&self, t: &TokenFixture) -> Value {
        let now = jiff::Timestamp::now().as_second();
        json!({
            "iss": t.f.state.oauth.config.issuer, "sub": format!("machine_{}", self.id),
            "aud": t.f.audience, "iat": now - 1, "exp": now + 299, "jti": Uuid::new_v4(),
            "client_id": self.id, "scope": "metrics:write", "principal_kind": "machine",
            "application_id": t.f.application,
        })
    }

    /// Signs `claims` and stores a receipt that says what `receipt` says.
    async fn token(&self, t: &TokenFixture, claims: &Value, receipt: &Value) -> Result<String> {
        let oauth = &t.f.state.oauth;
        let key = oauth.signing_key().await?;
        let token = oauth.sign_jwt(&key, "at+jwt", claims).await?;
        let token = token.expose_secret().to_owned();
        sqlx::query(
            "INSERT INTO application_machine_tokens (access_jti,token_hash,machine_id,application_id,
                 secret_id,issuer,audience,scope_names,issued_at,expires_at)
             VALUES (($1::json->>'jti')::uuid,$2,$3,$4,$5,$1::json->>'iss',$1::json->>'aud',
                 string_to_array($1::json->>'scope',' '),to_timestamp(($1::json->>'iat')::bigint),
                 to_timestamp(($1::json->>'exp')::bigint))",
        )
        .bind(receipt.to_string())
        .bind(Sha256::digest(token.as_bytes()).to_vec())
        .bind(self.id)
        .bind(t.f.application)
        .bind(self.secret)
        .execute(&t.f.pool)
        .await?;
        Ok(token)
    }
}

async fn active(api: &Api, router: &Router, token: &str) -> Result<bool> {
    let answer = api.ask(router, token).await?;
    if answer == json!({"active": false}) {
        return Ok(false);
    }
    assert_eq!(answer["active"], true);
    Ok(true)
}

#[tokio::test]
async fn introspection_describes_a_machine_and_no_person() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let machine = Machine::new(&t).await?;
    let claims = machine.claims(&t);
    let token = machine.token(&t, &claims, &claims).await?;
    // The service runs with fewer rights than the owner of the tables.
    for service in [t.f.router.clone(), runtime_router(&t.f).await?] {
        let answer = api.ask(&service, &token).await?;
        let mut expected = claims.clone();
        let fields = expected.as_object_mut().context("object")?;
        fields.remove("application_id");
        fields.insert("active".into(), json!(true));
        fields.insert("token_type".into(), json!("Bearer"));
        assert_eq!(answer, expected);
    }
    let other: Uuid = sqlx::query_scalar(
        "INSERT INTO applications(name,issuer,access,created_by) SELECT 'Other',issuer,'everyone',created_by FROM applications LIMIT 1 RETURNING id",
    )
    .fetch_one(&t.f.pool)
    .await?;
    let stranger = Api::new(&t, other, "Stranger").await?;
    assert!(!active(&stranger, &t.f.router, &token).await?);

    let bearer = format!("Bearer {token}");
    let request = Request::get("/userinfo")
        .header("authorization", &bearer)
        .body(Body::empty())?;
    let response = t.f.router.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    ensure!(
        response
            .headers()
            .get("www-authenticate")
            .context("no challenge")?
            .to_str()?
            .contains("invalid_token")
    );
    Ok(())
}

/// Each change ends the token at once, and only the change does: undoing it brings it back.
#[tokio::test]
async fn introspection_follows_what_a_machine_token_depends_on() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let machine = Machine::new(&t).await?;
    let claims = machine.claims(&t);
    let token = machine.token(&t, &claims, &claims).await?;
    let asker = &api;
    for (name, change, undo) in [
        (
            "stopped",
            "UPDATE application_machines SET disabled_at=now() WHERE id=$1",
            "UPDATE application_machines SET disabled_at=NULL WHERE id=$1",
        ),
        (
            "another permission taken away",
            "DELETE FROM application_machine_scopes WHERE machine_id=$1
                 AND scope_id=(SELECT id FROM oauth_scopes WHERE name='metrics:read')",
            "",
        ),
        (
            "its permission taken away",
            "DELETE FROM application_machine_scopes WHERE machine_id=$1",
            "INSERT INTO application_machine_scopes (machine_id,application_id,scope_id)
                 SELECT $1,application_id,id FROM oauth_scopes WHERE name='metrics:write'",
        ),
    ] {
        ensure!(active(asker, &t.f.router, &token).await?, "before {name}");
        sqlx::query(sqlx::AssertSqlSafe(change))
            .bind(machine.id)
            .execute(&t.f.pool)
            .await?;
        assert_eq!(
            active(asker, &t.f.router, &token).await?,
            undo.is_empty(),
            "{name}"
        );
        if !undo.is_empty() {
            sqlx::query(sqlx::AssertSqlSafe(undo))
                .bind(machine.id)
                .execute(&t.f.pool)
                .await?;
        }
    }
    // The time of a secret that runs out ends no token; ending the secret does, also afterwards.
    sqlx::query("UPDATE application_machine_secrets SET expires_at=clock_timestamp() WHERE id=$1")
        .bind(machine.secret)
        .execute(&t.f.pool)
        .await?;
    assert!(active(asker, &t.f.router, &token).await?);
    sqlx::query("UPDATE application_machine_secrets SET revoked_at=clock_timestamp() WHERE id=$1")
        .bind(machine.secret)
        .execute(&t.f.pool)
        .await?;
    assert!(!active(asker, &t.f.router, &token).await?);
    Ok(())
}

/// The signature alone is not enough: every claim has to be the one of the receipt.
#[tokio::test]
async fn introspection_refuses_machine_claims_that_differ_from_the_receipt() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let machine = Machine::new(&t).await?;
    let good = machine.claims(&t);
    let token = machine.token(&t, &good, &good).await?;
    assert!(active(&api, &t.f.router, &token).await?);
    for (claim, value) in [
        ("iss", json!("https://other.example")),
        ("sub", json!(machine.id)),
        ("sub", json!(format!("machine_{}", Uuid::new_v4()))),
        ("aud", json!("https://other.example/apps/x")),
        ("client_id", json!(Uuid::new_v4())),
        ("application_id", json!(Uuid::new_v4())),
        ("jti", json!(Uuid::new_v4())),
        ("scope", json!("metrics:write metrics:read")),
        ("principal_kind", json!("user")),
        ("grant_id", json!(Uuid::new_v4())),
        ("exp", json!(good["exp"].as_i64().context("exp")? + 1)),
        ("iat", json!(good["iat"].as_i64().context("iat")? - 1)),
    ] {
        let mut receipt = good.clone();
        receipt["jti"] = json!(Uuid::new_v4());
        let mut claims = receipt.clone();
        claims[claim] = value;
        let token = machine.token(&t, &claims, &receipt).await?;
        ensure!(!active(&api, &t.f.router, &token).await?, "{claim} differs");
    }
    Ok(())
}

/// "Done" would be a lie: the token goes on working, because only an operator can end a machine.
#[tokio::test]
async fn revocation_says_that_it_cannot_end_a_machine_token() -> Result<()> {
    let t = TokenFixture::new().await?;
    let api = Api::new(&t, t.f.application, "API").await?;
    let other: Uuid = sqlx::query_scalar(
        "INSERT INTO applications(name,issuer,access,created_by) SELECT 'Other',issuer,'everyone',created_by FROM applications LIMIT 1 RETURNING id",
    )
    .fetch_one(&t.f.pool)
    .await?;
    let stranger = Api::new(&t, other, "Stranger").await?;
    let machine = Machine::new(&t).await?;
    let claims = machine.claims(&t);
    let token = machine.token(&t, &claims, &claims).await?;
    let public = t.f.client.to_string();
    let unsupported = (
        StatusCode::BAD_REQUEST,
        json!({"error": "unsupported_token_type"}),
    );
    for (router, form, basic, expected) in [
        (
            &t.f.router,
            vec![("token", token.as_str())],
            Some(api.basic.as_str()),
            &unsupported,
        ),
        (
            &runtime_router(&t.f).await?,
            vec![("token", token.as_str())],
            Some(api.basic.as_str()),
            &unsupported,
        ),
        (
            &t.f.router,
            vec![("token", token.as_str()), ("client_id", public.as_str())],
            None,
            &unsupported,
        ),
        (
            &t.f.router,
            vec![("token", token.as_str())],
            Some(stranger.basic.as_str()),
            &(StatusCode::OK, Value::Null),
        ),
    ] {
        assert_eq!(&post(router, "/revoke", &form, basic).await?, expected);
    }
    assert!(active(&api, &t.f.router, &token).await?);

    // Nobody learns here that the machine was stopped.
    let form = [("token", token.as_str())];
    sqlx::query("UPDATE application_machines SET disabled_at=now() WHERE id=$1")
        .bind(machine.id)
        .execute(&t.f.pool)
        .await?;
    assert!(!active(&api, &t.f.router, &token).await?);
    let stopped = post(&t.f.router, "/revoke", &form, Some(&api.basic)).await?;
    assert_eq!(stopped, unsupported);
    sqlx::query(
        "UPDATE application_machine_tokens
         SET issued_at=now()-INTERVAL '5 minutes', expires_at=now()-INTERVAL '1 second'",
    )
    .execute(&t.f.pool)
    .await?;
    let expired = post(&t.f.router, "/revoke", &form, Some(&api.basic)).await?;
    assert_eq!(expired, (StatusCode::OK, Value::Null));
    Ok(())
}
