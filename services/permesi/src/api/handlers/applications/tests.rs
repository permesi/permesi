//! Real-Postgres tests through the production `OpenAPI` router and session extraction.
//!
//! No container runtime means an explicit skip; schema and container failures otherwise fail.
//! Assertions cover who may manage, application binding,
//! rollback, lifecycle, serialization, and database constraints independently of HTTP validation.

use anyhow::{Context, Result};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{
        Request, StatusCode,
        header::{CONTENT_TYPE, COOKIE},
    },
};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tokio::time::{Duration, sleep, timeout};
use tower::ServiceExt;
use uuid::Uuid;

use crate::{api::AppState, oauth::client::load_active_client};
use database::{TestDb, insert_active_user, insert_session};

const ISSUER: &str = "https://issuer.example";

struct Fixture {
    db: TestDb,
    router: Router,
    base: String,
    owner: Uuid,
    token: String,
    application: Uuid,
}

/// Uses the real scope API and database to verify convention validation and compatibility.
#[tokio::test]
async fn oauth_application_scopes_require_resource_action_and_preserve_namespace_rules()
-> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    for name in [
        "jobs:read",
        "runs:execute",
        "runs:cancel",
        "deployments:approve",
        "members:invite",
    ] {
        let (status, scope) = f
            .call(
                "POST",
                "/scopes",
                &f.token,
                Some(json!({"name":name,"description":"Delegated operation"})),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{name}: {scope}");
        assert_eq!(scope.get("name").and_then(Value::as_str), Some(name));
        assert_eq!(
            scope.get("kind").and_then(Value::as_str),
            Some("application")
        );
        assert!(scope.get("resource").is_none());
        assert!(scope.get("action").is_none());
        let saved: String = sqlx::query_scalar("SELECT name FROM oauth_scopes WHERE id=$1")
            .bind(id(&scope, "id")?)
            .fetch_one(&f.db.pool)
            .await?;
        assert_eq!(saved, name);
    }
    for name in [
        "jobs",
        "custom.scope+value",
        "urn:example:scope",
        ":read",
        "jobs:",
        "jobs::read",
        "openid",
        "PROFILE",
        "email",
        "address",
        "phone",
        "offline_access",
        "users:invite",
        "Users:write",
        "PLATFORM:manage",
        "jobs:read all",
        "jobs:\\read",
    ] {
        let (status, _) = f
            .call("POST", "/scopes", &f.token, Some(json!({"name":name})))
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}");
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oauth_scopes WHERE application_id=$1 AND kind='application'",
    )
    .bind(f.application)
    .fetch_one(&f.db.pool)
    .await?;
    assert_eq!(count, 5, "Rejected names must not be persisted");
    Ok(())
}

/// Previously configured names stay visible but must be explicitly removed on replacement.
#[tokio::test]
async fn oauth_scope_assignment_rejects_unsupported_names_until_explicitly_removed() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    // An older installation may still have opaque rows. New assignment must fail
    // before replacing the allow-list or revoking any authority.
    sqlx::query("INSERT INTO oauth_scopes (application_id,name,kind) VALUES ($1,'old.opaque','application')")
        .bind(f.application).execute(&f.db.pool).await?;
    let client = f.client("format-check").await?;
    let suffix = format!("/clients/{}/scopes", id(&client, "client_id")?);
    assert_eq!(
        f.call(
            "PUT",
            &suffix,
            &f.token,
            Some(json!({"expected_scopes":["openid"],"scopes":["old.opaque"]}))
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        f.call("GET", &suffix, &f.token, None).await?.1,
        json!(["openid"])
    );
    sqlx::query("INSERT INTO oauth_client_scopes (client_id,application_id,scope_id) SELECT $1,application_id,id FROM oauth_scopes WHERE application_id=$2 AND name='old.opaque'")
        .bind(id(&client,"id")?).bind(f.application).execute(&f.db.pool).await?;
    assert_eq!(
        f.call(
            "PUT",
            &suffix,
            &f.token,
            Some(
                json!({"expected_scopes":["openid","old.opaque"],"scopes":["openid","old.opaque"]})
            )
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        f.call("GET", &suffix, &f.token, None).await?.1,
        json!(["old.opaque", "openid"])
    );
    assert_eq!(
        f.call(
            "PUT",
            &suffix,
            &f.token,
            Some(json!({"expected_scopes":["openid","old.opaque"],"scopes":["openid"]}))
        )
        .await?
        .0,
        StatusCode::OK
    );
    assert_eq!(
        f.call("GET", &suffix, &f.token, None).await?.1,
        json!(["openid"])
    );
    Ok(())
}

impl Fixture {
    /// Creates an application, an operator and a real full session; routes are the production routes.
    async fn new() -> Result<Option<Self>> {
        let Some(db) = TestDb::new().await? else {
            return Ok(None);
        };
        let owner = insert_active_user(&db.pool, "oauth-owner@example.com").await?;
        let token = insert_session(&db.pool, owner).await?;
        make_operator(&db.pool, owner).await?;
        let application = insert_application(&db.pool, owner, "Application").await?;
        let (router, _) = crate::api::router().split_for_parts();
        let router = router.with_state(state(&db.pool)?);
        Ok(Some(Self {
            db,
            router,
            owner,
            token,
            application,
            base: format!("/v1/applications/{application}"),
        }))
    }

    /// Sends a session-authenticated request and decodes a response without logging cookies.
    async fn call(
        &self,
        method: &str,
        suffix: &str,
        token: &str,
        payload: Option<Value>,
    ) -> Result<(StatusCode, Value)> {
        request(
            &self.router,
            method,
            &format!("{}{suffix}", self.base),
            token,
            payload,
        )
        .await
    }

    /// Registers one confidential client with an HTTPS redirect and protocol allow-list.
    async fn client(&self, name: &str) -> Result<Value> {
        let (status, client) = self
            .call(
                "POST",
                "/clients",
                &self.token,
                Some(json!({
                    "name": name, "client_type": "confidential",
                    "redirect_uris": ["https://example.com/callback"], "scopes": ["openid"],
                })),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{client}");
        Ok(client)
    }
}

/// Application state with an issuer, which creating applications needs.
fn state(pool: &PgPool) -> Result<AppState> {
    let mut state = AppState::for_tests(pool.clone())?;
    std::sync::Arc::make_mut(&mut state.oauth).config.issuer = ISSUER.to_owned();
    Ok(state)
}

/// Makes an account an enabled platform operator, as the bootstrap does.
async fn make_operator(pool: &PgPool, user: Uuid) -> Result<()> {
    sqlx::query("INSERT INTO platform_operators (user_id) VALUES ($1)")
        .bind(user)
        .execute(pool)
        .await?;
    Ok(())
}

/// Saves an application that everyone may sign in to.
async fn insert_application(pool: &PgPool, operator: Uuid, name: &str) -> Result<Uuid> {
    Ok(sqlx::query_scalar(
        "INSERT INTO applications (name,access,issuer,created_by)
         VALUES ($1,'everyone',$2,$3) RETURNING id",
    )
    .bind(name)
    .bind(ISSUER)
    .bind(operator)
    .fetch_one(pool)
    .await?)
}

/// Saves consent of one person for one client, given by its internal ID.
async fn insert_grant(pool: &PgPool, user: Uuid, client: Uuid) -> Result<Uuid> {
    Ok(sqlx::query_scalar(
        "INSERT INTO oauth_grants (user_id,client_id,application_id,audience)
         SELECT $1,c.id,a.id,a.audience FROM oauth_clients c
         JOIN applications a ON a.id=c.application_id WHERE c.id=$2 RETURNING id",
    )
    .bind(user)
    .bind(client)
    .fetch_one(pool)
    .await?)
}

/// Executes one router request; non-JSON error bodies are retained as test evidence.
async fn request(
    router: &Router,
    method: &str,
    path: &str,
    token: &str,
    payload: Option<Value>,
) -> Result<(StatusCode, Value)> {
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(COOKIE, format!("__Host-permesi_session={token}"))
                .header(CONTENT_TYPE, "application/json")
                .body(payload.map_or_else(Body::empty, |value| Body::from(value.to_string())))?,
        )
        .await?;
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await?;
    let value = serde_json::from_slice(&body)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&body).into_owned()));
    Ok((status, value))
}

/// Reads a UUID response field with a useful assertion failure.
fn id(value: &Value, field: &str) -> Result<Uuid> {
    Ok(Uuid::parse_str(
        value
            .get(field)
            .and_then(Value::as_str)
            .context("missing UUID")?,
    )?)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn applications_are_managed_by_enabled_operators_only() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = f.client("initial").await?;
    let client_id = id(&client, "client_id")?;
    let mutations = [
        (
            "POST",
            "/clients".to_owned(),
            Some(json!({"name":"forbidden","client_type":"public"})),
        ),
        (
            "PATCH",
            format!("/clients/{client_id}"),
            Some(json!({"name":"forbidden"})),
        ),
        ("DELETE", format!("/clients/{client_id}"), None),
        (
            "PUT",
            format!("/clients/{client_id}/redirect-uris"),
            Some(json!({"redirect_uris":[]})),
        ),
        (
            "PUT",
            format!("/clients/{client_id}/scopes"),
            Some(json!({"scopes":[]})),
        ),
        (
            "POST",
            "/scopes".to_owned(),
            Some(json!({"name":"jobs:read"})),
        ),
        (
            "PATCH",
            format!("/scopes/{}", Uuid::new_v4()),
            Some(json!({"description":"forbidden"})),
        ),
        ("DELETE", format!("/scopes/{}", Uuid::new_v4()), None),
        ("PATCH", String::new(), Some(json!({"access":"everyone"}))),
        ("DELETE", String::new(), None),
        (
            "POST",
            "/machines".to_owned(),
            Some(json!({"name":"forbidden","scopes":[]})),
        ),
        (
            "PATCH",
            format!("/machines/{}", Uuid::new_v4()),
            Some(json!({"disabled":true})),
        ),
        (
            "PUT",
            format!("/machines/{}/scopes", Uuid::new_v4()),
            Some(json!({"scopes":[]})),
        ),
        (
            "POST",
            format!("/machines/{}/secrets", Uuid::new_v4()),
            Some(json!({})),
        ),
        (
            "DELETE",
            format!("/machines/{0}/secrets/{0}", Uuid::new_v4()),
            None,
        ),
        ("DELETE", format!("/machines/{}", Uuid::new_v4()), None),
        (
            "PUT",
            format!("/users/{}", f.owner),
            Some(json!({"status":"allowed"})),
        ),
        ("DELETE", format!("/users/{}", f.owner), None),
    ];
    let reads = [
        String::new(),
        "/users".to_owned(),
        "/connections".to_owned(),
        "/clients".to_owned(),
        format!("/clients/{client_id}"),
        format!("/clients/{client_id}/redirect-uris"),
        format!("/clients/{client_id}/scopes"),
        format!("/clients/{client_id}/secrets"),
        "/scopes".to_owned(),
        "/machines".to_owned(),
        format!("/machines/{}", machines::insert(&f, "collector").await?),
    ];
    let before = authority::configuration(&f.db.pool).await?;
    // Global roles do not count, and neither does an operator who was disabled.
    for account in ["nobody", "owner", "admin", "editor", "member", "disabled"] {
        let user = insert_active_user(&f.db.pool, &format!("{account}@example.com")).await?;
        let token = insert_session(&f.db.pool, user).await?;
        match account {
            "nobody" => {}
            "disabled" => {
                make_operator(&f.db.pool, user).await?;
                sqlx::query("UPDATE platform_operators SET enabled=false WHERE user_id=$1")
                    .bind(user)
                    .execute(&f.db.pool)
                    .await?;
            }
            role => {
                sqlx::query("INSERT INTO user_roles (user_id,role) VALUES ($1,$2)")
                    .bind(user)
                    .bind(role)
                    .execute(&f.db.pool)
                    .await?;
            }
        }
        for (method, suffix, payload) in &mutations {
            assert_eq!(
                f.call(method, suffix, &token, payload.clone()).await?.0,
                StatusCode::FORBIDDEN,
                "{account} {method} {suffix}"
            );
        }
        for suffix in &reads {
            assert_eq!(
                f.call("GET", suffix, &token, None).await?.0,
                StatusCode::FORBIDDEN,
                "{account} GET {suffix}"
            );
        }
        // An ordinary account cannot tell an existing application from an unknown one.
        let unknown = format!("/v1/applications/{}", Uuid::new_v4());
        let connected = format!("/v1/users/{user}/applications");
        for path in ["/v1/applications", unknown.as_str(), connected.as_str()] {
            assert_eq!(
                request(&f.router, "GET", path, &token, None).await?.0,
                StatusCode::FORBIDDEN
            );
        }
    }
    assert_eq!(authority::configuration(&f.db.pool).await?, before);
    // Another operator manages what the first one created.
    let colleague = insert_active_user(&f.db.pool, "colleague@example.com").await?;
    make_operator(&f.db.pool, colleague).await?;
    let token = insert_session(&f.db.pool, colleague).await?;
    for suffix in &reads {
        assert_eq!(
            f.call("GET", suffix, &token, None).await?.0,
            StatusCode::OK,
            "{suffix}"
        );
    }
    let path = format!("/clients/{client_id}");
    let renamed = Some(json!({"name":"renamed"}));
    assert_eq!(
        f.call("PATCH", &path, &token, renamed).await?.0,
        StatusCode::OK
    );
    assert_eq!(
        f.call("GET", "/clients", "", None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    sqlx::query("DELETE FROM user_sessions WHERE user_id = $1")
        .bind(f.owner)
        .execute(&f.db.pool)
        .await?;
    let hash = crate::api::handlers::auth::hash_session_token(&f.token);
    sqlx::query("INSERT INTO user_mfa_challenge_sessions (user_id, session_hash, expires_at) VALUES ($1,$2,NOW()+INTERVAL '1 hour')")
        .bind(f.owner).bind(hash).execute(&f.db.pool).await?;
    assert_eq!(
        f.call("GET", "/clients", &f.token, None).await?.0,
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}

#[tokio::test]
async fn oauth_clients_and_scope_edges_cannot_cross_applications() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = f.client("application-client").await?;
    let other_app = insert_application(&f.db.pool, f.owner, "Other").await?;
    let other_base = format!("/v1/applications/{other_app}");
    let suffix = format!("/clients/{}", id(&client, "client_id")?);
    assert_eq!(
        request(
            &f.router,
            "GET",
            &format!("{other_base}{suffix}"),
            &f.token,
            None
        )
        .await?
        .0,
        StatusCode::NOT_FOUND
    );
    let scope: Uuid = sqlx::query_scalar("INSERT INTO oauth_scopes (application_id,name,kind) VALUES ($1,'other:read','application') RETURNING id")
        .bind(other_app).fetch_one(&f.db.pool).await?;
    let edge = sqlx::query(
        "INSERT INTO oauth_client_scopes (client_id,application_id,scope_id) VALUES ($1,$2,$3)",
    )
    .bind(id(&client, "id")?)
    .bind(f.application)
    .bind(scope)
    .execute(&f.db.pool)
    .await;
    assert!(
        edge.is_err(),
        "database must reject cross-application scope edge"
    );
    assert_eq!(
        f.call(
            "PUT",
            &format!("{suffix}/scopes"),
            &f.token,
            Some(json!({"expected_scopes":["openid"],"scopes":["other:read"]}))
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    // Neither another application nor another audience can be written into a saved consent.
    for (application, audience) in [(other_app, other_app), (f.application, other_app)] {
        let grant = sqlx::query(
            "INSERT INTO oauth_grants (user_id,client_id,application_id,audience)
             SELECT $1,$2,$3,audience FROM applications WHERE id=$4",
        )
        .bind(f.owner)
        .bind(id(&client, "id")?)
        .bind(application)
        .bind(audience)
        .execute(&f.db.pool)
        .await;
        assert!(grant.is_err());
    }
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oauth_configuration_validates_and_rolls_back_allow_lists() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let (status, scope) = f
        .call(
            "POST",
            "/scopes",
            &f.token,
            Some(json!({"name":"jobs:read","description":"Read jobs"})),
        )
        .await?;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        f.call(
            "POST",
            "/scopes",
            &f.token,
            Some(json!({"name":"jobs:read"}))
        )
        .await?
        .0,
        StatusCode::CONFLICT
    );
    for name in [
        "openid",
        "OpenID",
        "profile",
        "email",
        "offline_access",
        "platform:admin",
        "users:write",
        "jobs read",
    ] {
        assert_eq!(
            f.call("POST", "/scopes", &f.token, Some(json!({"name":name})))
                .await?
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    let client = f.client("configuration").await?;
    let suffix = format!("/clients/{}", id(&client, "client_id")?);
    for scopes in [
        vec!["missing"],
        vec!["openid", "openid"],
        vec!["jobs:read", "missing"],
    ] {
        assert_eq!(
            f.call(
                "PUT",
                &format!("{suffix}/scopes"),
                &f.token,
                Some(json!({"expected_scopes":["openid"],"scopes":scopes}))
            )
            .await?
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            f.call("GET", &format!("{suffix}/scopes"), &f.token, None)
                .await?
                .1,
            json!(["openid"])
        );
    }
    assert_eq!(
        f.call(
            "PUT",
            &format!("{suffix}/scopes"),
            &f.token,
            Some(json!({"expected_scopes":["openid"],"scopes":["openid","jobs:read"]}))
        )
        .await?
        .0,
        StatusCode::OK
    );
    for uris in [
        vec!["https://example.com/*"],
        vec!["https://example.com/cb#fragment"],
        vec!["https://example.com/cb", "https://example.com/cb"],
        vec!["http://127.0.0.1:8080/cb"],
    ] {
        assert_eq!(
            f.call(
                "PUT",
                &format!("{suffix}/redirect-uris"),
                &f.token,
                Some(json!({"redirect_uris":uris}))
            )
            .await?
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            f.call("GET", &format!("{suffix}/redirect-uris"), &f.token, None)
                .await?
                .1,
            json!(["https://example.com/callback"])
        );
    }
    let protocol: Uuid = sqlx::query_scalar(
        "SELECT id FROM oauth_scopes WHERE application_id = $1 AND name = 'openid'",
    )
    .bind(f.application)
    .fetch_one(&f.db.pool)
    .await?;
    for (method, payload) in [
        ("PATCH", Some(json!({"description":"hijacked"}))),
        ("DELETE", None),
    ] {
        assert_eq!(
            f.call(method, &format!("/scopes/{protocol}"), &f.token, payload)
                .await?
                .0,
            StatusCode::NOT_FOUND
        );
    }
    let scope_id = id(&scope, "id")?;
    assert_eq!(
        f.call(
            "PATCH",
            &format!("/scopes/{scope_id}"),
            &f.token,
            Some(json!({"description":"Updated"}))
        )
        .await?
        .0,
        StatusCode::OK
    );
    assert_eq!(
        f.call("DELETE", &format!("/scopes/{scope_id}"), &f.token, None)
            .await?
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        f.call("GET", &format!("{suffix}/scopes"), &f.token, None)
            .await?
            .1,
        json!(["openid"])
    );
    assert_eq!(
        f.call(
            "POST",
            "/scopes",
            &f.token,
            Some(json!({"name":"jobs:read"}))
        )
        .await?
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        f.call("GET", &format!("{suffix}/scopes"), &f.token, None)
            .await?
            .1,
        json!(["openid"])
    );
    for payload in [
        json!({"name":"injected","client_type":"public","application_id":f.application}),
        json!({"name":"injected","client_type":"public","secret_hash":"anything"}),
    ] {
        assert_eq!(
            f.call("POST", "/clients", &f.token, Some(payload)).await?.0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    assert_eq!(
        f.call(
            "POST",
            "/clients",
            &f.token,
            Some(json!({"name":"rolled-back","client_type":"public","scopes":["missing"]}))
        )
        .await?
        .0,
        StatusCode::BAD_REQUEST
    );
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM oauth_clients WHERE name = 'rolled-back'")
            .fetch_one(&f.db.pool)
            .await?;
    assert_eq!(count, 0);
    Ok(())
}

#[tokio::test]
async fn oauth_lifecycle_revokes_authority_and_never_serializes_credentials() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = f.client("lifecycle").await?;
    let public_id = id(&client, "client_id")?;
    let internal_id = id(&client, "id")?;
    assert_ne!(public_id, internal_id);
    let suffix = format!("/clients/{public_id}");
    let hash = "$argon2id$v=19$m=65536,t=3,p=1$test-only-hash";
    sqlx::query("INSERT INTO oauth_client_secrets (client_id,secret_hash) VALUES ($1,$2)")
        .bind(internal_id)
        .bind(hash)
        .execute(&f.db.pool)
        .await?;
    let grant = insert_grant(&f.db.pool, f.owner, internal_id).await?;
    let protocol: Uuid =
        sqlx::query_scalar("SELECT id FROM oauth_scopes WHERE application_id=$1 AND name='openid'")
            .bind(f.application)
            .fetch_one(&f.db.pool)
            .await?;
    sqlx::query("INSERT INTO oauth_grant_scopes (grant_id,client_id,application_id,scope_id) VALUES ($1,$2,$3,$4)")
        .bind(grant).bind(internal_id).bind(f.application).bind(protocol).execute(&f.db.pool).await?;
    for route in ["/clients", suffix.as_str()] {
        let (_, response) = f.call("GET", route, &f.token, None).await?;
        let serialized = response.to_string();
        for forbidden in [
            hash,
            "secret_hash",
            "client_secret",
            "revoked_at",
            "deleted_at",
        ] {
            assert!(!serialized.contains(forbidden));
        }
    }
    assert!(
        load_active_client(&f.db.pool, public_id)
            .await?
            .context("active client")?
            .is_active()
    );
    assert_eq!(
        f.call("PATCH", &suffix, &f.token, Some(json!({"disabled":true})))
            .await?
            .0,
        StatusCode::OK
    );
    assert!(load_active_client(&f.db.pool, public_id).await?.is_none());
    let row = sqlx::query("SELECT g.revoked_at IS NOT NULL AS grant_revoked, s.revoked_at IS NOT NULL AS secret_revoked FROM oauth_grants g JOIN oauth_client_secrets s ON s.client_id=g.client_id WHERE g.id=$1")
        .bind(grant).fetch_one(&f.db.pool).await?;
    assert!(row.get::<bool, _>("grant_revoked") && row.get::<bool, _>("secret_revoked"));
    assert_eq!(
        crate::api::handlers::auth::activity::fixtures::recorded(
            &f.db.pool,
            f.owner,
            "app_access_revoked"
        )
        .await?,
        ["success operator x1 - app"]
    );
    assert_eq!(
        f.call("PATCH", &suffix, &f.token, Some(json!({"disabled":false})))
            .await?
            .0,
        StatusCode::OK
    );
    assert!(load_active_client(&f.db.pool, public_id).await?.is_some());
    assert_eq!(
        f.call("DELETE", &suffix, &f.token, None).await?.0,
        StatusCode::NO_CONTENT
    );
    assert!(load_active_client(&f.db.pool, public_id).await?.is_none());
    assert_eq!(
        f.call("GET", &suffix, &f.token, None).await?.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        f.call("GET", "/clients", &f.token, None).await?.1,
        json!({"items": [], "next_cursor": null})
    );
    Ok(())
}

#[tokio::test]
async fn oauth_clients_require_an_active_application_and_database_constraints() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = f.client("lifecycle").await?;
    let public_id = id(&client, "client_id")?;
    for (disabled, visible) in [(true, StatusCode::OK), (false, StatusCode::OK)] {
        let answer = f
            .call("PATCH", "", &f.token, Some(json!({"disabled":disabled})))
            .await?;
        assert_eq!(answer.0, StatusCode::OK);
        // Operators still see it while nobody can use its clients.
        assert_eq!(f.call("GET", "/clients", &f.token, None).await?.0, visible);
        assert_eq!(
            load_active_client(&f.db.pool, public_id).await?.is_some(),
            !disabled
        );
    }
    let duplicate = sqlx::query("INSERT INTO oauth_client_redirect_uris (client_id,redirect_uri) VALUES ($1,'https://example.com/callback')")
        .bind(id(&client,"id")?).execute(&f.db.pool).await;
    assert!(duplicate.is_err());
    let duplicate = sqlx::query(
        "INSERT INTO oauth_scopes (application_id,name,kind) VALUES ($1,'openid','protocol')",
    )
    .bind(f.application)
    .execute(&f.db.pool)
    .await;
    assert!(duplicate.is_err());
    let redefine = sqlx::query(
        "INSERT INTO oauth_scopes (application_id,name,kind) VALUES ($1,'OpenID','application')",
    )
    .bind(f.application)
    .execute(&f.db.pool)
    .await;
    assert!(redefine.is_err());
    // A valid but unconfigured scope cannot enter a grant through direct SQL.
    let scope: Uuid = sqlx::query_scalar("INSERT INTO oauth_scopes (application_id,name,kind) VALUES ($1,'jobs:read','application') RETURNING id")
        .bind(f.application).fetch_one(&f.db.pool).await?;
    let grant = insert_grant(&f.db.pool, f.owner, id(&client, "id")?).await?;
    let edge = sqlx::query("INSERT INTO oauth_grant_scopes (grant_id,client_id,application_id,scope_id) VALUES ($1,$2,$3,$4)")
        .bind(grant).bind(id(&client,"id")?).bind(f.application).bind(scope).execute(&f.db.pool).await;
    assert!(edge.is_err());
    Ok(())
}

#[tokio::test]
async fn oauth_schema_reapplication_preserves_configuration() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = f.client("preserved").await?;
    let mut connection = f.db.pool.acquire().await?;
    test_support::sql::execute_script(
        &mut connection,
        "02_permesi.sql",
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../db/sql/02_permesi.sql"
        )),
    )
    .await?;
    let suffix = format!("/clients/{}/scopes", id(&client, "client_id")?);
    assert_eq!(
        f.call("GET", &suffix, &f.token, None).await?.1,
        json!(["openid"])
    );
    assert!(
        load_active_client(&f.db.pool, id(&client, "client_id")?)
            .await?
            .is_some()
    );
    Ok(())
}

#[tokio::test]
async fn oauth_allow_list_changes_revoke_consent_and_remove_grant_scope_edges() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = f.client("consent").await?;
    let internal_id = id(&client, "id")?;
    let grant = insert_grant(&f.db.pool, f.owner, internal_id).await?;
    let scope: Uuid =
        sqlx::query_scalar("SELECT id FROM oauth_scopes WHERE application_id=$1 AND name='openid'")
            .bind(f.application)
            .fetch_one(&f.db.pool)
            .await?;
    sqlx::query("INSERT INTO oauth_grant_scopes (grant_id,client_id,application_id,scope_id) VALUES ($1,$2,$3,$4)")
        .bind(grant).bind(internal_id).bind(f.application).bind(scope).execute(&f.db.pool).await?;
    let suffix = format!("/clients/{}/scopes", id(&client, "client_id")?);
    assert_eq!(
        f.call(
            "PUT",
            &suffix,
            &f.token,
            Some(json!({"expected_scopes":["openid"],"scopes":[]}))
        )
        .await?
        .0,
        StatusCode::OK
    );
    let revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM oauth_grants WHERE id=$1")
            .bind(grant)
            .fetch_one(&f.db.pool)
            .await?;
    assert!(revoked);
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM oauth_grant_scopes WHERE grant_id=$1")
            .bind(grant)
            .fetch_one(&f.db.pool)
            .await?;
    assert_eq!(count, 0);
    Ok(())
}

#[tokio::test]
async fn oauth_grant_insert_rechecks_client_after_concurrent_disable() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = f.client("grant-race").await?;
    assert_grant_race_rejected(
        &f,
        id(&client, "id")?,
        "UPDATE oauth_clients SET disabled_at=NOW() WHERE id=$1",
        id(&client, "id")?,
        true,
    )
    .await
}

/// Holds a lifecycle mutation until the grant waits or finishes, then requires rejection.
async fn assert_grant_race_rejected(
    f: &Fixture,
    client_id: Uuid,
    mutation: &'static str,
    target: Uuid,
    client_lock: bool,
) -> Result<()> {
    let mut disable = f.db.pool.begin().await?;
    let disable_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *disable)
        .await?;
    // Match the service's row lock, consent revocation, and lifecycle update.
    if client_lock {
        sqlx::query("SELECT id FROM oauth_clients WHERE id=$1 FOR UPDATE")
            .bind(client_id)
            .fetch_one(&mut *disable)
            .await?;
    }
    sqlx::query(
        "UPDATE oauth_grants SET revoked_at=NOW() WHERE client_id=$1 AND revoked_at IS NULL",
    )
    .bind(client_id)
    .execute(&mut *disable)
    .await?;
    sqlx::query(mutation)
        .bind(target)
        .execute(&mut *disable)
        .await?;
    let mut grant_connection = f.db.pool.acquire().await?;
    let grant_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *grant_connection)
        .await?;
    let (user, application) = (f.owner, f.application);
    let insert = tokio::spawn(async move {
        sqlx::query(
            "INSERT INTO oauth_grants (user_id,client_id,application_id,audience)
             VALUES ($1,$2,$3,'https://issuer.example/apps/'||$3::text)",
        )
        .bind(user)
        .bind(client_id)
        .bind(application)
        .execute(&mut *grant_connection)
        .await
    });
    // Wait for a real lock dependency instead of relying on scheduling or fixed delays.
    timeout(crate::api::handlers::auth::OBSERVED_WITHIN, async {
        loop {
            let blocked: bool = sqlx::query_scalar("SELECT $2 = ANY(pg_blocking_pids($1))")
                .bind(grant_pid)
                .bind(disable_pid)
                .fetch_one(&f.db.pool)
                .await?;
            if blocked || insert.is_finished() {
                return Ok::<(), sqlx::Error>(());
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await??;
    disable.commit().await?;
    let result = insert.await?;
    assert!(
        result.is_err(),
        "grant must not commit after the person lost access"
    );
    let error = result.err().context("grant should fail")?;
    assert_eq!(
        error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .as_deref(),
        Some("23514")
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oauth_grants WHERE client_id=$1 AND revoked_at IS NULL",
    )
    .bind(client_id)
    .fetch_one(&f.db.pool)
    .await?;
    assert_eq!(count, 0);
    Ok(())
}

#[tokio::test]
async fn oauth_grant_insert_rechecks_access_after_every_concurrent_loss() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = f.client("access-race").await?;
    let application = f.application;
    for (mutation, restore, target) in [
        (
            "WITH a AS (SELECT id FROM applications WHERE id=$1 FOR NO KEY UPDATE)
             INSERT INTO application_users (application_id,user_id,status,assigned_by)
             SELECT a.id,o.user_id,'blocked',o.user_id FROM a, platform_operators o",
            "DELETE FROM application_users WHERE application_id=$1",
            application,
        ),
        (
            "UPDATE applications SET access='assigned' WHERE id=$1",
            "UPDATE applications SET access='everyone' WHERE id=$1",
            application,
        ),
        (
            "UPDATE applications SET disabled_at=NOW() WHERE id=$1",
            "UPDATE applications SET disabled_at=NULL WHERE id=$1",
            application,
        ),
        (
            "UPDATE users SET status='disabled' WHERE id=$1",
            "UPDATE users SET status='active' WHERE id=$1",
            f.owner,
        ),
    ] {
        assert_grant_race_rejected(&f, id(&client, "id")?, mutation, target, false).await?;
        sqlx::query(restore)
            .bind(target)
            .execute(&f.db.pool)
            .await?;
    }
    // Control: with everything restored the same insert succeeds.
    insert_grant(&f.db.pool, f.owner, id(&client, "id")?).await?;
    Ok(())
}

#[tokio::test]
async fn oauth_grant_revocation_is_permanent_and_succeeds_after_access_was_lost() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let client = f.client("permanent-revocation").await?;
    let grant = insert_grant(&f.db.pool, f.owner, id(&client, "id")?).await?;
    sqlx::query("UPDATE applications SET access='assigned' WHERE id=$1")
        .bind(f.application)
        .execute(&f.db.pool)
        .await?;
    sqlx::query("UPDATE oauth_grants SET revoked_at=NOW() WHERE id=$1")
        .bind(grant)
        .execute(&f.db.pool)
        .await?;
    sqlx::query("UPDATE oauth_clients SET disabled_at=NOW() WHERE id=$1")
        .bind(id(&client, "id")?)
        .execute(&f.db.pool)
        .await?;
    let result = sqlx::query("UPDATE oauth_grants SET revoked_at=NULL WHERE id=$1")
        .bind(grant)
        .execute(&f.db.pool)
        .await;
    assert!(result.is_err(), "revoked consent must never be restored");
    Ok(())
}

/// Two operators saw the same scopes. The second list would give back what the first one took away,
/// so it changes nothing and revokes nobody's consent, also when it only takes something away.
#[tokio::test]
async fn client_scopes_from_an_outdated_page_change_nothing() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    sqlx::query("INSERT INTO oauth_scopes (application_id,name,kind) SELECT $1,unnest(ARRAY['jobs:read','jobs:write']),'application'")
        .bind(f.application)
        .execute(&f.db.pool)
        .await?;
    let client = f.client("shared").await?;
    let path = format!("/clients/{}/scopes", id(&client, "client_id")?);
    let put = async |body: Value| f.call("PUT", &path, &f.token, Some(body)).await;
    let both = json!({"expected_scopes":["openid"],"scopes":["openid","jobs:read"]});
    assert_eq!(put(both).await?.0, StatusCode::OK);
    let seen = ["openid", "jobs:read"];
    let first = json!({"expected_scopes":["jobs:read","openid"],"scopes":["openid"]});
    assert_eq!(put(first).await?, (StatusCode::OK, json!(["openid"])));
    insert_grant(&f.db.pool, f.owner, id(&client, "id")?).await?;
    let before = authority::configuration(&f.db.pool).await?;
    for body in [
        json!({"expected_scopes":seen,"scopes":["openid","jobs:read","jobs:write"]}),
        json!({"expected_scopes":seen,"scopes":[]}),
        json!({"expected_scopes":[],"scopes":["openid"]}),
        json!({"scopes":["openid","jobs:write"]}),
    ] {
        let (status, answer) = put(body.clone()).await?;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(
            answer.pointer("/error/code"),
            Some(&json!("scopes_changed")),
            "{answer}"
        );
    }
    assert_eq!(authority::configuration(&f.db.pool).await?, before);
    let revoked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM oauth_grants WHERE revoked_at IS NOT NULL")
            .fetch_one(&f.db.pool)
            .await?;
    assert_eq!(revoked, 0);
    // Without any scope there is nothing to expect.
    let none = json!({"expected_scopes":["openid"],"scopes":[]});
    assert_eq!(put(none).await?.0, StatusCode::OK);
    let again = json!({"scopes":["openid"]});
    assert_eq!(put(again).await?.0, StatusCode::OK);
    Ok(())
}

/// Saves `jobs:read` again, while somebody deletes that permission and makes another one with the
/// same name. `edges` is the table with the permissions of the client or machine. A view in its place
/// holds the save in the middle of its first look at them.
async fn save_while_a_scope_is_replaced(
    f: &Fixture,
    edges: &str,
    path: &str,
    expected: &[&str],
) -> Result<(StatusCode, Value)> {
    const GATE: i64 = 46;
    let pool = &f.db.pool;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION gate() RETURNS boolean LANGUAGE plpgsql VOLATILE AS
             'BEGIN PERFORM pg_advisory_xact_lock_shared({GATE}); RETURN true; END';
         ALTER TABLE {edges} RENAME TO held;
         CREATE VIEW {edges} AS SELECT * FROM held WHERE gate();"
    )))
    .execute(pool)
    .await?;
    let mut gate = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(GATE)
        .execute(&mut *gate)
        .await?;
    let body = json!({"expected_scopes":expected,"scopes":["jobs:read"]});
    let save = f.call("PUT", path, &f.token, Some(body));
    let replace = async {
        let waits = "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype='advisory'
             AND objid=$1::bigint::oid AND NOT granted)";
        let waiting = async {
            while !sqlx::query_scalar::<_, bool>(waits)
                .bind(GATE)
                .fetch_one(pool)
                .await?
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<_, sqlx::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .context("the save did not reach the gate")??;
        // The statements of the registry.
        for statement in [
            "DELETE FROM oauth_scopes WHERE application_id=$1 AND name='jobs:read'",
            "INSERT INTO oauth_scopes (application_id,name,kind) VALUES ($1,'jobs:read','application')",
        ] {
            sqlx::query(statement)
                .bind(f.application)
                .execute(pool)
                .await?;
        }
        Ok(gate.commit().await?)
    };
    let (answer, ()) = tokio::try_join!(save, replace)?;
    let given: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM held h JOIN oauth_scopes s ON s.id=h.scope_id WHERE s.name='jobs:read'",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(given, 0, "nobody assigned the new permission: {answer:?}");
    Ok(answer)
}

#[tokio::test]
async fn client_scopes_never_get_a_new_scope_with_an_old_name() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    sqlx::query(
        "INSERT INTO oauth_scopes (application_id,name,kind) VALUES ($1,'jobs:read','application')",
    )
    .bind(f.application)
    .execute(&f.db.pool)
    .await?;
    let client = f.client("website").await?;
    let path = format!("/clients/{}/scopes", id(&client, "client_id")?);
    let both = ["openid", "jobs:read"];
    let first = json!({"expected_scopes":["openid"],"scopes":both});
    let (status, _) = f.call("PUT", &path, &f.token, Some(first)).await?;
    assert_eq!(status, StatusCode::OK);
    let (status, answer) =
        save_while_a_scope_is_replaced(&f, "oauth_client_scopes", &path, &both).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(
        answer.pointer("/error/code"),
        Some(&json!("scopes_changed"))
    );
    Ok(())
}

#[tokio::test]
async fn oauth_scope_replacement_and_scope_deletion_do_not_deadlock() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let scope: Uuid = sqlx::query_scalar(
        "INSERT INTO oauth_scopes (application_id,name,kind) VALUES ($1,'jobs:read','application') RETURNING id",
    ).bind(f.application).fetch_one(&f.db.pool).await?;
    let client = f.client("scope-lock-order").await?;
    let client_id = id(&client, "id")?;
    sqlx::query(
        "INSERT INTO oauth_client_scopes (client_id,application_id,scope_id) VALUES ($1,$2,$3)",
    )
    .bind(client_id)
    .bind(f.application)
    .bind(scope)
    .execute(&f.db.pool)
    .await?;
    let mut delete = f.db.pool.begin().await?;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *delete)
        .await?;
    sqlx::query("SELECT id FROM oauth_scopes WHERE id=$1 FOR UPDATE")
        .bind(scope)
        .fetch_one(&mut *delete)
        .await?;
    let router = f.router.clone();
    let path = format!("{}/clients/{}/scopes", f.base, id(&client, "client_id")?);
    let token = f.token.clone();
    let replace = tokio::spawn(async move {
        request(
            &router,
            "PUT",
            &path,
            &token,
            Some(json!({"expected_scopes":["openid","jobs:read"],"scopes":["jobs:read"]})),
        )
        .await
    });
    timeout(crate::api::handlers::auth::OBSERVED_WITHIN, async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND $1 = ANY(pg_blocking_pids(pid)))",
            ).bind(pid).fetch_one(&f.db.pool).await?;
            if blocked { return Ok::<(), sqlx::Error>(()) }
            sleep(Duration::from_millis(5)).await;
        }
    }).await??;
    // With the old order, replacement has already locked the scope edge, producing a cycle.
    sqlx::query("DELETE FROM oauth_scopes WHERE id=$1")
        .bind(scope)
        .execute(&mut *delete)
        .await?;
    delete.commit().await?;
    let (status, _) = replace.await??;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "the client has lost the deleted scope, without a deadlock/500"
    );
    Ok(())
}

#[tokio::test]
async fn oauth_management_json_rejections_match_documented_status_codes() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    for (body, content_type, expected) in [
        ("{", true, StatusCode::BAD_REQUEST),
        (
            r#"{"name":"client","client_type":123}"#,
            true,
            StatusCode::BAD_REQUEST,
        ),
        (
            r#"{"name":123,"client_type":"public"}"#,
            true,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            r#"{"name":"client","client_type":"public","unknown":true}"#,
            true,
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            r#"{"name":"client","client_type":"public"}"#,
            false,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
    ] {
        let mut request = Request::builder()
            .method("POST")
            .uri(format!("{}/clients", f.base))
            .header(COOKIE, format!("__Host-permesi_session={}", f.token));
        if content_type {
            request = request.header(CONTENT_TYPE, "application/json");
        }
        let response = f
            .router
            .clone()
            .oneshot(request.body(Body::from(body))?)
            .await?;
        assert_eq!(response.status(), expected, "{body}");
    }
    Ok(())
}

mod access;
mod authority;
mod bounds;
mod browser;
mod connections;
mod credentials;
pub(in crate::api) mod database;
mod lifecycle;
mod machines;
mod mutation_deadlines;

/// Disabling a client that many people use still finishes, and records each of them.
#[tokio::test]
async fn oauth_client_disable_records_every_affected_account() -> Result<()> {
    let f = Fixture::new().await?.context("requires PostgreSQL")?;
    let client = f.client("popular").await?;
    sqlx::query(
        "INSERT INTO users(email,opaque_registration_record,status)
         SELECT 'person'||n||'@example.test','fixture','active' FROM generate_series(1,3000) n",
    )
    .execute(&f.db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO oauth_grants (user_id,client_id,application_id,audience)
         SELECT u.id,$1,a.id,a.audience FROM users u, applications a
         WHERE a.id=$2 AND u.email LIKE 'person%'",
    )
    .bind(id(&client, "id")?)
    .bind(f.application)
    .execute(&f.db.pool)
    .await?;
    let path = format!("/clients/{}", id(&client, "client_id")?);
    let started = std::time::Instant::now();
    let disabled = f
        .call("PATCH", &path, &f.token, Some(json!({"disabled":true})))
        .await?;
    println!("disabled for 3000 accounts in {:?}", started.elapsed());
    assert_eq!(disabled.0, StatusCode::OK);
    let (live, recorded): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM oauth_grants WHERE revoked_at IS NULL),
                (SELECT COUNT(DISTINCT user_id) FROM sign_in_activity
                 WHERE kind='app_access_revoked' AND method='operator')",
    )
    .fetch_one(&f.db.pool)
    .await?;
    assert_eq!((live, recorded), (0, 3000));
    Ok(())
}
