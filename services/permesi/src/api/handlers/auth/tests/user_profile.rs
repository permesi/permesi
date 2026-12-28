//! Operators change the name of another account over the real router.

use super::{
    admin_elevation::{Fixture, operator, send, user},
    *,
};
use serde_json::Value;

/// The answer replaces what the page shows, so a missing role would look like a lost role.
#[tokio::test]
async fn changing_a_name_keeps_showing_the_role() -> Result<()> {
    let f = Fixture::new().await?;
    let (_, app) = f.served_state()?;
    let pool = &f.db.pool;
    let (_, cookie) = operator(pool).await?;
    let other = user(pool).await?;
    let role: String = sqlx::query_scalar(
        "INSERT INTO user_roles(user_id,role) SELECT $1,min(name) FROM roles RETURNING role",
    )
    .bind(other)
    .fetch_one(pool)
    .await?;
    let rename = Request::builder()
        .method("PATCH")
        .uri(format!("/v1/users/{other}"))
        .header(COOKIE, format!("__Host-permesi_session={cookie}"))
        .header("origin", "https://permesi.dev")
        .header("content-type", "application/json")
        .body(Body::from(json!({"display_name":"Alice"}).to_string()))?;
    let (status, body) = send(&app, rename).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.get("display_name"), Some(&json!("Alice")));
    assert_eq!(body.get("role").and_then(Value::as_str), Some(&*role));
    Ok(())
}
