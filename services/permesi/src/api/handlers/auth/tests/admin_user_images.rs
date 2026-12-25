//! Authorization and audit of the platform-wide user image switch, on the real routes.

use super::{
    admin_elevation::{Fixture, elevate, logout, operator, send, user},
    *,
};
use crate::api::handlers::auth::storage;
use serde_json::Value;

const SWITCH: &str = "/v1/auth/admin/user-images";

async fn read(router: &Router, cookie: Option<&str>) -> Result<(StatusCode, Value)> {
    let mut request = Request::builder().uri(SWITCH);
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, format!("permesi_session={cookie}"));
    }
    send(router, request.body(Body::empty())?).await
}

async fn put(router: &Router, cookie: Option<&str>, body: Value) -> Result<(StatusCode, Value)> {
    let mut request = Request::builder()
        .method("PUT")
        .uri(SWITCH)
        .header(CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(COOKIE, format!("permesi_session={cookie}"));
    }
    send(router, request.body(Body::from(body.to_string()))?).await
}

async fn events(pool: &PgPool) -> Result<Vec<(Uuid, bool)>> {
    Ok(
        sqlx::query_as("SELECT actor_id, enabled FROM user_image_switch_events ORDER BY id")
            .fetch_all(pool)
            .await?,
    )
}

#[tokio::test]
async fn user_image_switch_requires_a_live_elevation_and_records_each_change() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let pool = &f.db.pool;
    let router = f.replica(3600)?;
    let (actor, cookie) = operator(pool).await?;
    let ordinary = user(pool).await?;
    let ordinary = storage::insert_session(pool, ordinary, 3600).await?;
    let off = json!({"enabled": false});

    for (caller, expected) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some(ordinary.as_str()), StatusCode::FORBIDDEN),
        (Some(cookie.as_str()), StatusCode::FORBIDDEN),
    ] {
        assert_eq!(read(&router, caller).await?.0, expected);
        assert_eq!(put(&router, caller, off.clone()).await?.0, expected);
    }
    assert_eq!(events(pool).await?, [] as [(Uuid, bool); 0]);

    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    assert_eq!(
        read(&router, Some(&cookie)).await?,
        (StatusCode::OK, json!({"enabled": true}))
    );
    assert_eq!(
        put(
            &router,
            Some(&cookie),
            json!({"enabled": false, "actor_id": Uuid::new_v4()})
        )
        .await?
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(events(pool).await?, [] as [(Uuid, bool); 0]);

    // Repeating a state succeeds without a second event; another replica sees the change.
    for _ in 0..2 {
        assert_eq!(
            put(&router, Some(&cookie), off.clone()).await?,
            (StatusCode::OK, off.clone())
        );
    }
    assert_eq!(read(&f.replica(3600)?, Some(&cookie)).await?.1, off);
    assert_eq!(events(pool).await?, [(actor, false)]);

    // A designation change or logout ends the authority to turn images back on.
    let on = json!({"enabled": true});
    sqlx::query("UPDATE platform_operators SET token_revision=uuidv4() WHERE user_id=$1")
        .bind(actor)
        .execute(pool)
        .await?;
    assert_eq!(
        put(&router, Some(&cookie), on.clone()).await?.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    assert_eq!(
        put(&router, Some(&cookie), on.clone()).await?.0,
        StatusCode::OK
    );
    assert_eq!(events(pool).await?, [(actor, false), (actor, true)]);
    logout(&router, &cookie).await?;
    assert_eq!(
        put(&router, Some(&cookie), off).await?.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(events(pool).await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn user_image_switch_refuses_when_its_state_cannot_be_read() -> Result<()> {
    let f = Fixture::new().await?;
    f.openbao_token(3600, Duration::ZERO).await;
    let router = f.replica(3600)?;
    let (_, cookie) = operator(&f.db.pool).await?;
    assert_eq!(elevate(&router, &cookie).await?.0, StatusCode::OK);
    sqlx::query("DROP TABLE user_image_switch_events")
        .execute(&f.db.pool)
        .await?;
    assert_eq!(
        read(&router, Some(&cookie)).await?.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        put(&router, Some(&cookie), json!({"enabled": false}))
            .await?
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    Ok(())
}
