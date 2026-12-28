//! Public keys on profiles, through the router as it is served.

use super::{create_active_user_with_session, database, profile_payload};
use crate::api::AppState;
use anyhow::{Context as _, Result};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::sync::Arc;
use tower::ServiceExt as _;
use uuid::Uuid;

const SSH: &str = include_str!("../../../../public_identity/test_keys/ed25519.pub");
const OTHER_SSH: &str = include_str!("../../../../public_identity/test_keys/ecdsa256.pub");
const PGP: &str = include_str!("../../../../public_identity/test_keys/alice_with_picture.asc");
const KEYS: &str = "/v1/me/public-keys";
const VISIBILITY: &str = "/v1/me/public-keys/visibility";

struct Answer {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Answer {
    /// Text at a JSON pointer of the body.
    fn text(&self, pointer: &str) -> Result<String> {
        let body: Value = serde_json::from_str(&self.body)?;
        let text = body.pointer(pointer).and_then(Value::as_str);
        Ok(text.with_context(|| pointer.to_owned())?.to_owned())
    }
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&Value>,
) -> Result<Answer> {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let body = match body {
        Some(value) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(value)?)
        }
        None => Body::empty(),
    };
    let response = app.clone().oneshot(request.body(body)?).await?;
    let (status, headers) = (response.status(), response.headers().clone());
    let body = String::from_utf8(to_bytes(response.into_body(), 1024 * 1024).await?.to_vec())?;
    Ok(Answer {
        status,
        headers,
        body,
    })
}

fn served(pool: &PgPool) -> Result<(Router, AppState)> {
    let state = AppState::for_tests(pool.clone())?;
    let (router, _) = crate::api::router().split_for_parts();
    Ok((router.with_state(state.clone()), state))
}

/// An account with the public username `alice` and nothing published but its page.
async fn alice(app: &Router, pool: &PgPool) -> Result<(Uuid, String, String)> {
    let (user, cookie) =
        create_active_user_with_session(pool, "alice@example.com", "Alice").await?;
    let saved = send(
        app,
        "PUT",
        "/v1/me/public-profile",
        Some(&cookie),
        Some(&profile_payload("alice", true, false)),
    )
    .await?;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    let public_id = saved.text("/public_id")?;
    Ok((user, cookie, public_id))
}

/// A key file without its comment.
fn bare(key: &str) -> &str {
    key.trim().trim_end_matches(" alice@laptop")
}

async fn add(app: &Router, cookie: &str, key: &str) -> Result<Answer> {
    send(
        app,
        "POST",
        KEYS,
        Some(cookie),
        Some(&json!({ "key": key })),
    )
    .await
}

async fn show(app: &Router, cookie: &str, ssh: &str, gpg: &str) -> Result<Answer> {
    let wanted = json!({ "ssh": ssh, "gpg": gpg });
    send(app, "PUT", VISIBILITY, Some(cookie), Some(&wanted)).await
}

async fn status(app: &Router, path: &str) -> Result<StatusCode> {
    Ok(send(app, "GET", path, None, None).await?.status)
}

#[tokio::test]
async fn keys_are_public_only_after_their_own_switch() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let (app, _) = served(&pool)?;
    let (_, cookie, id) = alice(&app, &pool).await?;
    let (ssh, gpg) = (format!("/{id}.keys"), format!("/{id}.gpg"));

    for key in [SSH, OTHER_SSH, PGP] {
        let added = add(&app, &cookie, key).await?;
        assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
    }
    let missing = send(&app, "GET", "/nobody-here.keys", None, None).await?;
    for path in [ssh.as_str(), gpg.as_str(), "/alice.keys", "/alice.gpg"] {
        let hidden = send(&app, "GET", path, None, None).await?;
        assert_eq!(hidden.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(
            (hidden.body, hidden.headers),
            (missing.body.clone(), missing.headers.clone())
        );
    }

    // One kind says nothing about the other.
    assert_eq!(
        show(&app, &cookie, "public", "private").await?.status,
        StatusCode::OK
    );
    assert_eq!(status(&app, &gpg).await?, StatusCode::NOT_FOUND);
    let list = send(&app, "GET", &ssh, None, None).await?;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.body, format!("{}\n{}\n", bare(SSH), bare(OTHER_SSH)));
    let value = |name: &str| list.headers.get(name).and_then(|value| value.to_str().ok());
    assert_eq!(value("content-type"), Some("text/plain; charset=utf-8"));
    assert_eq!(value("x-content-type-options"), Some("nosniff"));
    assert_eq!(
        value("content-security-policy"),
        Some("default-src 'none'; sandbox")
    );
    assert_eq!(
        value("cache-control"),
        Some("public, max-age=60, must-revalidate")
    );
    assert!(value("set-cookie").is_none());

    assert_eq!(
        show(&app, &cookie, "public", "public").await?.status,
        StatusCode::OK
    );
    let block = send(&app, "GET", "/Alice.gpg", None, None).await?;
    assert!(
        block
            .body
            .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    );

    // The page, the account and each switch close the address again.
    for (close, open) in [
        (
            "UPDATE user_public_profiles SET profile_public=FALSE",
            "UPDATE user_public_profiles SET profile_public=TRUE",
        ),
        (
            "UPDATE users SET status='disabled'",
            "UPDATE users SET status='active'",
        ),
    ] {
        sqlx::query(close).execute(&pool).await?;
        assert_eq!(status(&app, &ssh).await?, StatusCode::NOT_FOUND, "{close}");
        assert_eq!(
            status(&app, "/alice.gpg").await?,
            StatusCode::NOT_FOUND,
            "{close}"
        );
        sqlx::query(open).execute(&pool).await?;
        assert_eq!(status(&app, &ssh).await?, StatusCode::OK);
    }
    Ok(())
}

/// The settings page saves what it was shown, unchanged, before the first key of a new account.
#[tokio::test]
async fn first_key_needs_only_the_unchanged_settings_saved() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let (app, _) = served(&pool)?;
    let (_, cookie) = create_active_user_with_session(&pool, "alice@example.com", "Alice").await?;
    let profile = "/v1/me/public-profile";
    assert_eq!(add(&app, &cookie, SSH).await?.status, StatusCode::CONFLICT);
    let list = send(&app, "GET", KEYS, Some(&cookie), None).await?;
    let list: Value = serde_json::from_str(&list.body)?;
    assert_eq!(list.get("ssh"), Some(&Value::Null));

    let shown = send(&app, "GET", profile, Some(&cookie), None).await?;
    let shown: Value = serde_json::from_str(&shown.body)?;
    let mut unchanged = serde_json::Map::new();
    for name in [
        "username",
        "profile_public",
        "avatar_public",
        "headline",
        "bio",
        "location",
        "website_url",
        "links",
        "visibility",
    ] {
        let value = shown.get(name).context(name)?.clone();
        unchanged.insert(name.to_owned(), value);
    }
    let version = shown.get("profile_version").context("version")?.clone();
    unchanged.insert("expected_version".to_owned(), version);
    let saved = send(
        &app,
        "PUT",
        profile,
        Some(&cookie),
        Some(&Value::Object(unchanged)),
    )
    .await?;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    let id = saved.text("/public_id")?;

    let added = add(&app, &cookie, SSH).await?;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.body);
    assert_eq!(added.text("/ssh/visibility")?, "private");
    for path in [format!("/{id}.keys"), format!("/{id}/profile.json")] {
        assert_eq!(status(&app, &path).await?, StatusCode::NOT_FOUND, "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn owners_see_and_remove_only_their_own_keys() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let (app, _) = served(&pool)?;
    let (user, cookie, id) = alice(&app, &pool).await?;
    let ssh = format!("/{id}.keys");
    for key in [SSH, OTHER_SSH, PGP] {
        assert_eq!(add(&app, &cookie, key).await?.status, StatusCode::CREATED);
    }
    for gpg in ["private", "public"] {
        assert_eq!(
            show(&app, &cookie, "public", gpg).await?.status,
            StatusCode::OK
        );
    }
    let own = send(&app, "GET", KEYS, Some(&cookie), None).await?;
    assert!(own.text("/ssh/url")?.ends_with(&ssh));
    assert!(own.text("/ssh/username_url")?.ends_with("/alice.keys"));
    assert_eq!(
        own.text("/keys/2/identities/0")?,
        "Alice Example <alice@example.com>"
    );

    let first = own.text("/keys/0/id")?;
    let remove = format!("{KEYS}/{first}");
    let (_, stranger) = create_active_user_with_session(&pool, "bob@example.com", "Bob").await?;
    for (cookie, expected) in [
        (&stranger, StatusCode::NOT_FOUND),
        (&cookie, StatusCode::NO_CONTENT),
    ] {
        let removed = send(&app, "DELETE", &remove, Some(cookie), None).await?;
        assert_eq!(removed.status, expected);
    }
    assert_eq!(
        send(&app, "GET", &ssh, None, None).await?.body,
        format!("{}\n", bare(OTHER_SSH))
    );
    let history: Vec<(String, String)> = sqlx::query_as(
        "SELECT action,kind FROM public_key_audit_log WHERE user_id=$1 ORDER BY created_at",
    )
    .bind(user)
    .fetch_all(&pool)
    .await?;
    let expected = [
        ("add", "ssh"),
        ("add", "ssh"),
        ("add", "gpg"),
        ("publish", "ssh"),
        ("publish", "gpg"),
        ("remove", "ssh"),
    ];
    assert_eq!(
        history,
        expected.map(|(action, kind)| (action.to_owned(), kind.to_owned()))
    );
    Ok(())
}

#[tokio::test]
async fn an_old_sign_in_can_remove_and_hide_keys_but_not_add_or_publish() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let (app, _) = served(&pool)?;
    let (_, cookie, id) = alice(&app, &pool).await?;
    assert_eq!(add(&app, &cookie, SSH).await?.status, StatusCode::CREATED);
    assert_eq!(
        show(&app, &cookie, "public", "private").await?.status,
        StatusCode::OK
    );
    sqlx::query("UPDATE user_sessions SET created_at=NOW()-INTERVAL '2 hours',last_seen_at=NOW(),auth_time=NOW()-INTERVAL '2 hours', local_auth_at=NOW()-INTERVAL '2 hours'")
        .execute(&pool)
        .await?;

    for refused in [
        add(&app, &cookie, OTHER_SSH).await?,
        show(&app, &cookie, "public", "public").await?,
    ] {
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        assert_eq!(refused.text("/error/code")?, "reauthentication_required");
    }
    for (method, path) in [("GET", KEYS), ("POST", KEYS), ("PUT", VISIBILITY)] {
        let body = match path {
            VISIBILITY => json!({"ssh":"public","gpg":"public"}),
            _ => json!({"key":OTHER_SSH}),
        };
        let body = (method != "GET").then_some(&body);
        let anonymous = send(&app, method, path, None, body).await?;
        assert_eq!(
            anonymous.status,
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
    }
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_public_keys")
        .fetch_one(&pool)
        .await?;
    assert_eq!(stored, 1);

    assert_eq!(
        show(&app, &cookie, "private", "private").await?.status,
        StatusCode::OK
    );
    assert_eq!(
        status(&app, &format!("/{id}.keys")).await?,
        StatusCode::NOT_FOUND
    );
    let own = send(&app, "GET", KEYS, Some(&cookie), None).await?;
    let remove = format!("{KEYS}/{}", own.text("/keys/0/id")?);
    let removed = send(&app, "DELETE", &remove, Some(&cookie), None).await?;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    Ok(())
}

#[tokio::test]
async fn a_name_leads_to_no_keys_after_its_holder_gave_it_up() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let (app, _) = served(&pool)?;
    let (_, cookie, id) = alice(&app, &pool).await?;
    assert_eq!(add(&app, &cookie, SSH).await?.status, StatusCode::CREATED);
    assert_eq!(
        show(&app, &cookie, "public", "private").await?.status,
        StatusCode::OK
    );
    assert_eq!(status(&app, "/alice.keys").await?, StatusCode::OK);

    let renamed = profile_payload("alice-moved", true, false);
    let saved = send(
        &app,
        "PUT",
        "/v1/me/public-profile",
        Some(&cookie),
        Some(&renamed),
    )
    .await?;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
    assert_eq!(status(&app, "/alice.keys").await?, StatusCode::NOT_FOUND);
    assert_eq!(status(&app, "/alice-moved.keys").await?, StatusCode::OK);

    // Nobody can take the name while it is held back, so nobody can answer in its place.
    let (_, bob) = create_active_user_with_session(&pool, "bob@example.com", "Bob").await?;
    let claim = profile_payload("alice", true, false);
    let refused = send(
        &app,
        "PUT",
        "/v1/me/public-profile",
        Some(&bob),
        Some(&claim),
    )
    .await?;
    assert_eq!(refused.status, StatusCode::CONFLICT);

    // A name an operator took back.
    sqlx::query("UPDATE user_public_profiles SET username=NULL WHERE username='alice-moved'")
        .execute(&pool)
        .await?;
    assert_eq!(
        status(&app, "/alice-moved.keys").await?,
        StatusCode::NOT_FOUND
    );
    assert_eq!(status(&app, &format!("/{id}.keys")).await?, StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn key_additions_are_checked_and_limited() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let (app, _) = served(&pool)?;
    let (_, without_profile) =
        create_active_user_with_session(&pool, "bob@example.com", "Bob").await?;
    assert_eq!(
        add(&app, &without_profile, SSH).await?.status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        show(&app, &without_profile, "public", "public")
            .await?
            .status,
        StatusCode::CONFLICT
    );

    let (user, cookie, _) = alice(&app, &pool).await?;
    let private =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nc2VjcmV0\n-----END OPENSSH PRIVATE KEY-----";
    let refused = add(&app, &cookie, private).await?;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.body.contains("private key") && !refused.body.contains("c2VjcmV0"));

    assert_eq!(add(&app, &cookie, SSH).await?.status, StatusCode::CREATED);
    assert_eq!(add(&app, &cookie, SSH).await?.status, StatusCode::CONFLICT);
    sqlx::query(
        "INSERT INTO user_public_keys (user_id,kind,algorithm,fingerprint,body)
         SELECT $1,'ssh','ssh-ed25519','test-'||n,'x' FROM generate_series(1,18) n",
    )
    .bind(user)
    .execute(&pool)
    .await?;
    // Two at once for the last place.
    let ecdsa = include_str!("../../../../public_identity/test_keys/ecdsa384.pub");
    let (one, two) = tokio::join!(add(&app, &cookie, OTHER_SSH), add(&app, &cookie, ecdsa));
    let mut both = [one?.status, two?.status];
    both.sort_unstable();
    assert_eq!(both, [StatusCode::CREATED, StatusCode::CONFLICT]);

    sqlx::query("DELETE FROM user_public_keys")
        .execute(&pool)
        .await?;
    sqlx::query(
        "INSERT INTO public_key_audit_log (user_id,action,kind) SELECT $1,'add','ssh' FROM generate_series(1,98)",
    )
    .bind(user)
    .execute(&pool)
    .await?;
    assert_eq!(
        add(&app, &cookie, SSH).await?.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        show(&app, &cookie, "public", "private").await?.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    Ok(())
}

/// The route takes whole path segments, so it must not change what other paths answer.
#[tokio::test]
async fn other_one_segment_paths_stay_not_found() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let (app, state) = served(&pool)?;
    for (method, path) in [
        ("GET", "/nothing"),
        ("POST", "/nothing"),
        ("DELETE", "/alice.keys"),
        ("GET", "/.keys"),
        ("GET", "/a%2Fb.keys"),
        ("GET", "/wp-login.php"),
    ] {
        let answer = send(&app, method, path, None, None).await?;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    // Routes with a fixed name win.
    assert_eq!(status(&app, "/live").await?, StatusCode::OK);

    // Key files do not use up the places for signing in, and a full sign-in budget does not
    // stop them.
    let app = crate::api::build_router(&state, crate::api::test_http_limits()?)?;
    let get = async |path: &str| -> Result<StatusCode> {
        let mut request = Request::get(path).body(Body::empty())?;
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 4000));
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
        Ok(app.clone().oneshot(request).await?.status())
    };
    let budget = Arc::clone(&state.public_identity_budget);
    let mut held = Vec::new();
    while let Some(place) = budget.enter() {
        held.push(place);
    }
    assert_eq!(
        get("/nobody-here.keys").await?,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_ne!(
        get("/v1/auth/session").await?,
        StatusCode::TOO_MANY_REQUESTS
    );
    Ok(())
}
