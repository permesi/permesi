//! Machines through the management API: what they may get, how secrets change, and what ends them.

use super::*;
use crate::oauth::machines::MaxMachines;
use sha2::{Digest, Sha256};

const AGED: &str = "UPDATE user_sessions SET auth_time=now()-interval '11 minutes',
    local_auth_at=now()-interval '11 minutes', created_at=now()-interval '11 minutes'";

/// A machine as the API created it.
struct Made {
    id: Uuid,
    secret: Uuid,
    text: String,
    path: String,
}

impl Fixture {
    async fn scope(&self, name: &str) -> Result<Uuid> {
        let body = json!({"name": name});
        let (status, scope) = self
            .call("POST", "/scopes", &self.token, Some(body))
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{scope}");
        id(&scope, "id")
    }

    async fn machine(&self, name: &str, scopes: &[&str]) -> Result<Made> {
        let body = json!({"name": name, "scopes": scopes});
        let (status, made) = self
            .call("POST", "/machines", &self.token, Some(body))
            .await?;
        assert_eq!(status, StatusCode::CREATED, "{made}");
        let id = id(made.get("machine").context("machine")?, "id")?;
        let (secret, text) = issued(made.get("credential").context("credential")?)?;
        Ok(Made {
            id,
            secret,
            text,
            path: format!("/machines/{id}"),
        })
    }

    /// Calls as the operator and returns the status with the error code, if there is one.
    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<(StatusCode, String)> {
        let (status, answer) = self.call(method, path, &self.token, body).await?;
        let code = answer.pointer("/error/code").and_then(Value::as_str);
        Ok((status, code.unwrap_or_default().to_owned()))
    }

    /// Audit actions about one target, in order.
    async fn history(&self, target: Uuid) -> Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT action FROM application_audit_log WHERE target_id=$1 AND actor_id=$2
             AND application_id=$3 ORDER BY created_at",
        )
        .bind(target)
        .bind(self.owner)
        .bind(self.application)
        .fetch_all(&self.db.pool)
        .await?)
    }

    async fn valid_secrets(&self, machine: Uuid) -> Result<Vec<Uuid>> {
        Ok(sqlx::query_scalar(
            "SELECT id FROM application_machine_secrets WHERE machine_id=$1 AND revoked_at IS NULL
             AND (expires_at IS NULL OR expires_at>now()) ORDER BY created_at",
        )
        .bind(machine)
        .fetch_all(&self.db.pool)
        .await?)
    }

    /// Lets the time of a secret run out, which the service itself can't do.
    async fn run_out(&self, secret: Uuid) -> Result<()> {
        sqlx::query(
            "UPDATE application_machine_secrets SET expires_at=clock_timestamp() WHERE id=$1",
        )
        .bind(secret)
        .execute(&self.db.pool)
        .await?;
        Ok(())
    }
}

/// Saves a machine without a secret.
pub(super) async fn insert(f: &Fixture, name: &str) -> Result<Uuid> {
    Ok(sqlx::query_scalar(
        "INSERT INTO application_machines (application_id,name) VALUES ($1,$2) RETURNING id",
    )
    .bind(f.application)
    .bind(name)
    .fetch_one(&f.db.pool)
    .await?)
}

/// ID and text of a secret from the one answer that shows it.
fn issued(value: &Value) -> Result<(Uuid, String)> {
    Ok((
        id(value.get("credential").context("record")?, "id")?,
        credentials::raw(value)?.to_owned(),
    ))
}

#[tokio::test]
async fn machine_creation_shows_the_secret_once_and_stores_its_digest() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    f.scope("metrics:write").await?;
    let made = f.machine("collector", &["metrics:write"]).await?;
    assert!(made.text.starts_with(&format!("pms.{}.", made.secret)));
    let stored: Vec<u8> = sqlx::query_scalar(
        "SELECT secret_hash FROM application_machine_secrets WHERE id=$1 AND machine_id=$2",
    )
    .bind(made.secret)
    .bind(made.id)
    .fetch_one(&f.db.pool)
    .await?;
    assert_eq!(stored, Sha256::digest(made.text.as_bytes()).to_vec());
    for path in ["/machines", &made.path] {
        let response = f
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("{}{path}", f.base))
                    .header(COOKIE, format!("__Host-permesi_session={}", f.token))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("cache-control"),
            Some(&"no-store".parse()?)
        );
        let body = String::from_utf8(to_bytes(response.into_body(), usize::MAX).await?.to_vec())?;
        assert!(body.contains("metrics:write"));
        assert!(!body.contains("pms.") && !body.contains("hash"), "{body}");
    }
    assert_eq!(f.history(made.id).await?, ["machine_create"]);
    assert_eq!(f.history(made.secret).await?, ["machine_secret_create"]);
    // It is no client and no person for the lists of either.
    let (_, clients) = f.call("GET", "/clients", &f.token, None).await?;
    assert_eq!(clients.pointer("/items"), Some(&json!([])));
    let (_, users) = request(&f.router, "GET", "/v1/users", &f.token, None).await?;
    assert!(!users.to_string().contains(&made.id.to_string()));
    Ok(())
}

#[tokio::test]
async fn machine_creation_refuses_what_a_machine_cannot_have_and_leaves_nothing() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    f.scope("metrics:write").await?;
    f.machine("taken", &[]).await?;
    let foreign = insert_application(&f.db.pool, f.owner, "Foreign").await?;
    sqlx::query("INSERT INTO oauth_scopes (application_id,name,kind) VALUES ($1,'foreign:read','application')")
        .bind(foreign)
        .execute(&f.db.pool)
        .await?;
    let before = authority::configuration(&f.db.pool).await?;
    for (body, expected) in [
        (json!({"name":"x","scopes":["openid"]}), 400),
        (json!({"name":"x","scopes":["offline_access"]}), 400),
        (json!({"name":"x","scopes":["foreign:read"]}), 400),
        (json!({"name":"x","scopes":["missing:read"]}), 400),
        (
            json!({"name":"x","scopes":["metrics:write","metrics:write"]}),
            400,
        ),
        (json!({"name":"  ","scopes":[]}), 400),
        (json!({"name":"taken","scopes":[]}), 409),
        (json!({"name":"x"}), 422),
        (json!({"name":"x","scopes":[],"id":Uuid::new_v4()}), 422),
        (json!({"name":"x","scopes":[],"auth_method":"none"}), 422),
    ] {
        let label = body.to_string();
        let (status, _) = f.send("POST", "/machines", Some(body)).await?;
        assert_eq!(status.as_u16(), expected, "{label}");
    }
    assert_eq!(authority::configuration(&f.db.pool).await?, before);
    Ok(())
}

/// The console warns before the operator chooses, so the list says who can get a scope. Stopped
/// machines and disabled clients count, deleted ones don't.
#[tokio::test]
async fn scope_list_says_whether_clients_and_machines_have_it() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    for name in ["both:read", "one:read", "none:read"] {
        f.scope(name).await?;
    }
    let other = f.scope("edited:read").await?;
    let client = id(&f.client("website").await?, "client_id")?;
    let client = format!("/clients/{client}");
    let allow = json!({"expected_scopes":["openid"],"scopes":["both:read","edited:read"]});
    let (status, _) = f
        .send("PUT", &format!("{client}/scopes"), Some(allow))
        .await?;
    assert_eq!(status, StatusCode::OK);
    let body = json!({"name":"agent","scopes":["both:read","one:read"],"shared_with_people":true});
    let (status, made) = f.call("POST", "/machines", &f.token, Some(body)).await?;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let machine = format!(
        "/machines/{}",
        id(made.get("machine").context("machine")?, "id")?
    );

    let used = async || -> Result<Vec<(String, bool, bool)>> {
        let (_, list) = f.call("GET", "/scopes", &f.token, None).await?;
        let flag = |scope: &Value, name: &str| scope.get(name).and_then(Value::as_bool);
        list.as_array()
            .context("list")?
            .iter()
            .filter(|scope| scope.get("kind") == Some(&json!("application")))
            .map(|scope| {
                Ok((
                    scope
                        .get("name")
                        .and_then(Value::as_str)
                        .context("name")?
                        .to_owned(),
                    flag(scope, "used_by_clients").context("clients")?,
                    flag(scope, "used_by_machines").context("machines")?,
                ))
            })
            .collect()
    };
    let expected = |both: (bool, bool), one: bool, edited: bool| {
        vec![
            ("both:read".to_owned(), both.0, both.1),
            ("edited:read".to_owned(), edited, false),
            ("none:read".to_owned(), false, false),
            ("one:read".to_owned(), false, one),
        ]
    };
    assert_eq!(used().await?, expected((true, true), true, true));

    // A scope with the same name in another application, where nobody has it.
    let neighbour = insert_application(&f.db.pool, f.owner, "Other").await?;
    let scopes = format!("/v1/applications/{neighbour}/scopes");
    let body = json!({"name":"both:read","description":"x"});
    let (status, added) = request(&f.router, "POST", &scopes, &f.token, Some(body)).await?;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    let (_, list) = request(&f.router, "GET", &scopes, &f.token, None).await?;
    for scope in list.as_array().context("list")? {
        for field in ["used_by_clients", "used_by_machines"] {
            assert_eq!(scope.get(field), Some(&json!(false)), "{scope}");
        }
    }

    let (_, edited) = f
        .call(
            "PATCH",
            &format!("/scopes/{other}"),
            &f.token,
            Some(json!({"description":"x"})),
        )
        .await?;
    assert_eq!(
        edited.get("used_by_clients"),
        Some(&json!(true)),
        "{edited}"
    );

    for path in [&machine, &client] {
        let off = f
            .send("PATCH", path, Some(json!({"disabled":true})))
            .await?;
        assert_eq!(off.0, StatusCode::OK);
    }
    assert_eq!(used().await?, expected((true, true), true, true));
    assert_eq!(
        f.send("DELETE", &machine, None).await?.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(used().await?, expected((true, false), false, true));
    assert_eq!(
        f.send("DELETE", &client, None).await?.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(used().await?, expected((false, false), false, false));
    Ok(())
}

/// An API that looks only at the scope takes a machine for a person, so the operator has to say
/// that this is meant. It is asked for added scopes only.
#[tokio::test]
async fn machine_scope_that_people_can_get_needs_the_confirmation() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    f.scope("shared:read").await?;
    f.scope("own:write").await?;
    let client = id(&f.client("website").await?, "client_id")?;
    let allow = json!({"expected_scopes":["openid"],"scopes":["openid","shared:read"]});
    let path = format!("/clients/{client}/scopes");
    assert_eq!(f.send("PUT", &path, Some(allow)).await?.0, StatusCode::OK);

    let conflict = (StatusCode::CONFLICT, "scope_shared_with_people".to_owned());
    let body = json!({"name":"mixed","scopes":["shared:read","own:write"]});
    assert_eq!(f.send("POST", "/machines", Some(body)).await?, conflict);
    let made = f.machine("mixed", &["own:write"]).await?;
    let scopes = format!("{}/scopes", made.path);
    let both = json!({"expected_scopes":["own:write"],"scopes":["shared:read","own:write"]});
    assert_eq!(f.send("PUT", &scopes, Some(both)).await?, conflict);
    let confirmed = json!({"expected_scopes":["own:write"],"scopes":["shared:read","own:write"],"shared_with_people":true});
    assert_eq!(
        f.send("PUT", &scopes, Some(confirmed)).await?.0,
        StatusCode::OK
    );
    // Taking the other one away asks nothing, although the shared one stays.
    let fewer = json!({"expected_scopes":["own:write","shared:read"],"scopes":["shared:read"]});
    let (status, answer) = f.call("PUT", &scopes, &f.token, Some(fewer)).await?;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer.get("scopes"), Some(&json!(["shared:read"])));
    // And adding it again beside the shared one, which it already has, neither.
    let again = json!({"expected_scopes":["shared:read"],"scopes":["shared:read","own:write"]});
    assert_eq!(f.send("PUT", &scopes, Some(again)).await?.0, StatusCode::OK);
    // A deleted client can't give the scope to anybody any more.
    let removed = f
        .send("DELETE", &format!("/clients/{client}"), None)
        .await?;
    assert_eq!(removed.0, StatusCode::NO_CONTENT);
    f.machine("later", &["shared:read"]).await?;
    Ok(())
}

/// Two operators saw the same permissions. The second list would give back what the first one
/// took away, so it changes nothing, also when it only takes something away.
#[tokio::test]
async fn machine_scopes_from_an_outdated_page_change_nothing() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    for name in ["rules:read", "metrics:write", "rules:write"] {
        f.scope(name).await?;
    }
    let made = f
        .machine("collector", &["rules:read", "metrics:write"])
        .await?;
    let path = format!("{}/scopes", made.path);
    let seen = ["metrics:write", "rules:read"];
    let first = json!({"expected_scopes":seen,"scopes":["metrics:write"]});
    assert_eq!(f.send("PUT", &path, Some(first)).await?.0, StatusCode::OK);
    let before = authority::configuration(&f.db.pool).await?;
    let changed = (StatusCode::CONFLICT, "scopes_changed".to_owned());
    for body in [
        json!({"expected_scopes":seen,"scopes":["metrics:write","rules:read","rules:write"]}),
        json!({"expected_scopes":seen,"scopes":[]}),
        json!({"expected_scopes":["rules:read"],"scopes":[]}),
        json!({"scopes":["metrics:write","rules:write"]}),
    ] {
        let answer = f.send("PUT", &path, Some(body.clone())).await?;
        assert_eq!(answer, changed, "{body}");
    }
    assert_eq!(authority::configuration(&f.db.pool).await?, before);
    Ok(())
}

#[tokio::test]
async fn machine_scopes_never_get_a_new_scope_with_an_old_name() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    for name in ["jobs:read", "jobs:write"] {
        f.scope(name).await?;
    }
    let both = ["jobs:read", "jobs:write"];
    let path = format!("{}/scopes", f.machine("collector", &both).await?.path);
    let (status, answer) =
        save_while_a_scope_is_replaced(&f, "application_machine_scopes", &path, &both).await?;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    assert_eq!(
        answer.pointer("/error/code"),
        Some(&json!("scopes_changed"))
    );
    Ok(())
}

/// An old sign-in can't give a machine anything, but can take everything away.
#[tokio::test]
async fn machine_changes_that_give_access_need_a_recent_sign_in() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    f.scope("metrics:read").await?;
    f.scope("metrics:write").await?;
    let made = f
        .machine("collector", &["metrics:read", "metrics:write"])
        .await?;
    let stopped = f.machine("stopped", &[]).await?;
    let stop = json!({"disabled":true});
    let (status, _) = f.send("PATCH", &stopped.path, Some(stop.clone())).await?;
    assert_eq!(status, StatusCode::OK);
    sqlx::query(AGED).execute(&f.db.pool).await?;
    let before = authority::configuration(&f.db.pool).await?;
    let (scopes, secrets) = (
        format!("{}/scopes", made.path),
        format!("{}/secrets", made.path),
    );
    for (method, path, body) in [
        ("POST", "/machines", json!({"name":"new","scopes":[]})),
        ("PATCH", &stopped.path, json!({"disabled":false})),
        ("POST", &secrets, json!({"expected_current":made.secret})),
        (
            "PUT",
            &format!("{}/scopes", stopped.path),
            json!({"scopes":["metrics:read"]}),
        ),
    ] {
        assert_eq!(
            f.send(method, path, Some(body)).await?,
            (
                StatusCode::UNAUTHORIZED,
                "reauthentication_required".to_owned()
            ),
            "{method} {path}"
        );
    }
    assert_eq!(authority::configuration(&f.db.pool).await?, before);
    let secret = format!("{secrets}/{}", made.secret);
    for (method, path, body, expected) in [
        (
            "PUT",
            &scopes,
            Some(
                json!({"expected_scopes":["metrics:read","metrics:write"],"scopes":["metrics:read"]}),
            ),
            StatusCode::OK,
        ),
        (
            "PATCH",
            &made.path,
            Some(json!({"name":"renamed"})),
            StatusCode::OK,
        ),
        ("DELETE", &secret, None, StatusCode::NO_CONTENT),
        ("PATCH", &made.path, Some(stop), StatusCode::OK),
        ("DELETE", &made.path, None, StatusCode::NO_CONTENT),
    ] {
        let (status, code) = f.send(method, path, body).await?;
        assert_eq!(status, expected, "{method} {path} {code}");
    }
    assert_eq!(
        f.history(made.id).await?,
        [
            "machine_create",
            "machine_scopes",
            "machine_rename",
            "machine_stop",
            "machine_delete"
        ]
    );
    Ok(())
}

/// A sign-in that grows too old while the change waits for its locks gives nothing either.
#[tokio::test]
async fn machine_changes_recheck_the_sign_in_after_their_locks() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    f.scope("metrics:read").await?;
    let made = f.machine("collector", &[]).await?;
    let stopped = f.machine("stopped", &[]).await?;
    let stop = Some(json!({"disabled":true}));
    f.send("PATCH", &stopped.path, stop).await?;
    let before = authority::configuration(&f.db.pool).await?;
    for (method, path, body) in [
        (
            "POST",
            "/machines".to_owned(),
            json!({"name":"new","scopes":[]}),
        ),
        ("PATCH", stopped.path, json!({"disabled":false})),
        (
            "POST",
            format!("{}/secrets", made.path),
            json!({"expected_current":made.secret}),
        ),
        (
            "PUT",
            format!("{}/scopes", made.path),
            json!({"scopes":["metrics:read"]}),
        ),
    ] {
        let mut barrier = f.db.pool.begin().await?;
        sqlx::query("SELECT id FROM applications WHERE id=$1 FOR UPDATE")
            .bind(f.application)
            .execute(&mut *barrier)
            .await?;
        let change = async {
            lifecycle::wait_for_waiters(&f.db.pool, 1).await?;
            sqlx::query(AGED).execute(&f.db.pool).await?;
            barrier.commit().await?;
            anyhow::Ok(())
        };
        let (answer, aged) = tokio::join!(f.send(method, &path, Some(body)), change);
        aged?;
        assert_eq!(answer?.1, "reauthentication_required", "{method} {path}");
        sqlx::query("UPDATE user_sessions SET auth_time=now(), local_auth_at=now()")
            .execute(&f.db.pool)
            .await?;
    }
    assert_eq!(authority::configuration(&f.db.pool).await?, before);
    Ok(())
}

#[tokio::test]
async fn machine_secret_rotation_keeps_the_old_one_for_the_asked_time() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    let made = f.machine("collector", &[]).await?;
    let secrets = format!("{}/secrets", made.path);
    let changed = (StatusCode::CONFLICT, "secret_changed".to_owned());
    let range = (StatusCode::BAD_REQUEST, String::new());
    for (body, expected) in [
        (json!({}), &changed),
        (json!({"expected_current":Uuid::new_v4()}), &changed),
        (
            json!({"expected_current":made.secret,"keep_old_seconds":899}),
            &range,
        ),
        (
            json!({"expected_current":made.secret,"keep_old_seconds":604_801}),
            &range,
        ),
    ] {
        let label = body.to_string();
        let answer = f.send("POST", &secrets, Some(body)).await?;
        assert_eq!(&answer, expected, "{label}");
        // These count as changes of the secrets too.
        sqlx::query("DELETE FROM auth_rate_limits")
            .execute(&f.db.pool)
            .await?;
    }
    assert_eq!(f.valid_secrets(made.id).await?, [made.secret]);
    let body = json!({"expected_current":made.secret});
    let (status, answer) = f.call("POST", &secrets, &f.token, Some(body)).await?;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let (second, text) = issued(&answer)?;
    assert_ne!(text, made.text);
    assert_eq!(
        answer.pointer("/previous/id"),
        Some(&json!(made.secret.to_string()))
    );
    assert_eq!(f.valid_secrets(made.id).await?, [made.secret, second]);
    let day: bool = sqlx::query_scalar(
        "SELECT expires_at-now() BETWEEN interval '23:59' AND interval '24:00'
         FROM application_machine_secrets WHERE id=$1",
    )
    .bind(made.secret)
    .fetch_one(&f.db.pool)
    .await?;
    assert!(day);
    // Never three.
    let body = json!({"expected_current":second,"keep_old_seconds":900});
    assert_eq!(
        f.send("POST", &secrets, Some(body.clone())).await?,
        (StatusCode::CONFLICT, "two_valid_secrets".to_owned())
    );
    f.run_out(made.secret).await?;
    let (status, _) = f.send("POST", &secrets, Some(body)).await?;
    assert_eq!(status, StatusCode::CREATED);
    // The run-out one can still be ended by hand, once.
    let old = format!("{secrets}/{}", made.secret);
    for _ in 0..2 {
        let (status, _) = f.send("DELETE", &old, None).await?;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    assert_eq!(
        f.history(made.secret).await?,
        ["machine_secret_create", "machine_secret_revoke"]
    );
    Ok(())
}

/// Both saw the same current secret. Only one of them may replace it.
#[tokio::test]
async fn machine_secret_rotation_twice_at_once_makes_one_secret() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    let made = f.machine("collector", &[]).await?;
    let secrets = format!("{}/secrets", made.path);
    let body = || Some(json!({"expected_current":made.secret}));
    let (first, second) = tokio::join!(
        f.send("POST", &secrets, body()),
        f.send("POST", &secrets, body())
    );
    let mut codes = [first?.0.as_u16(), second?.0.as_u16()];
    codes.sort_unstable();
    assert_eq!(codes, [201, 409]);
    assert_eq!(f.valid_secrets(made.id).await?.len(), 2);
    Ok(())
}

/// Starting again must not bring an old secret back, and also not the tokens of one that had
/// only run out. Each change is kept in the history, a repeated one is not.
#[tokio::test]
async fn machine_stop_ends_every_secret_and_start_needs_a_new_one() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    let made = f.machine("collector", &[]).await?;
    let secrets = format!("{}/secrets", made.path);
    let body = json!({"expected_current":made.secret});
    let (_, answer) = f.call("POST", &secrets, &f.token, Some(body)).await?;
    issued(&answer)?;
    f.run_out(made.secret).await?;
    let (stop, start) = (json!({"disabled":true}), json!({"disabled":false}));
    for change in [&stop, &stop, &start, &start, &stop] {
        let (status, _) = f.send("PATCH", &made.path, Some(change.clone())).await?;
        assert_eq!(status, StatusCode::OK);
        let open: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM application_machine_secrets WHERE revoked_at IS NULL",
        )
        .fetch_one(&f.db.pool)
        .await?;
        assert_eq!(open, 0, "{change}");
    }
    assert_eq!(
        f.history(made.id).await?,
        [
            "machine_create",
            "machine_stop",
            "machine_start",
            "machine_stop"
        ]
    );
    assert_eq!(
        f.send("POST", &secrets, Some(json!({}))).await?,
        (StatusCode::CONFLICT, "machine_stopped".to_owned())
    );
    f.send("PATCH", &made.path, Some(start)).await?;
    let (status, _) = f.send("POST", &secrets, Some(json!({}))).await?;
    assert_eq!(status, StatusCode::CREATED);
    Ok(())
}

/// A request for the present state is no change.
#[tokio::test]
async fn machine_requests_without_a_change_write_nothing() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    f.scope("metrics:read").await?;
    let made = f.machine("collector", &["metrics:read"]).await?;
    let before = authority::configuration(&f.db.pool).await?;
    let scopes = format!("{}/scopes", made.path);
    for (method, path, body, expected) in [
        (
            "PATCH",
            &made.path,
            json!({"name":"collector","disabled":false}),
            200,
        ),
        ("PATCH", &made.path, json!({}), 400),
        (
            "PUT",
            &scopes,
            json!({"expected_scopes":["metrics:read"],"scopes":["metrics:read"]}),
            200,
        ),
    ] {
        let (status, _) = f.send(method, path, Some(body)).await?;
        assert_eq!(status.as_u16(), expected);
    }
    assert_eq!(authority::configuration(&f.db.pool).await?, before);
    Ok(())
}

/// Every ID counts only inside its own application, and a secret only for its own machine.
#[tokio::test]
async fn machine_ids_of_another_application_or_machine_are_not_found() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    let made = f.machine("collector", &[]).await?;
    let neighbour = f.machine("neighbour", &[]).await?;
    let other = insert_application(&f.db.pool, f.owner, "Other").await?;
    let before = authority::configuration(&f.db.pool).await?;
    let base = format!("/v1/applications/{other}{}", made.path);
    let current = json!({"expected_current":made.secret});
    for (method, path, body) in [
        ("GET", base.clone(), None),
        ("PATCH", base.clone(), Some(json!({"disabled":true}))),
        ("PUT", format!("{base}/scopes"), Some(json!({"scopes":[]}))),
        ("POST", format!("{base}/secrets"), Some(current)),
        ("DELETE", format!("{base}/secrets/{}", made.secret), None),
        ("DELETE", base.clone(), None),
        (
            "DELETE",
            format!("{}{}/secrets/{}", f.base, neighbour.path, made.secret),
            None,
        ),
    ] {
        let (status, _) = request(&f.router, method, &path, &f.token, body).await?;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    assert_eq!(authority::configuration(&f.db.pool).await?, before);
    let quota: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_rate_limits WHERE action='client_credentials_management'",
    )
    .fetch_one(&f.db.pool)
    .await?;
    assert_eq!(quota, 0);
    Ok(())
}

#[tokio::test]
async fn application_deletion_ends_its_machines_and_their_secrets_only() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    let made = f.machine("collector", &[]).await?;
    let other = insert_application(&f.db.pool, f.owner, "Other").await?;
    let kept = format!("/v1/applications/{other}/machines");
    let body = json!({"name":"kept","scopes":[]});
    let (status, _) = request(&f.router, "POST", &kept, &f.token, Some(body)).await?;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(f.send("DELETE", "", None).await?.0, StatusCode::NO_CONTENT);
    let state: Vec<(bool, bool, bool)> = sqlx::query_as(
        "SELECT m.id=$1, m.deleted_at IS NOT NULL AND m.disabled_at IS NOT NULL, s.revoked_at IS NOT NULL
         FROM application_machines m JOIN application_machine_secrets s ON s.machine_id=m.id ORDER BY 1",
    )
    .bind(made.id)
    .fetch_all(&f.db.pool)
    .await?;
    assert_eq!(state, [(false, false, false), (true, true, true)]);
    Ok(())
}

/// A leaked secret names its ID, and that is all somebody should paste into a search.
#[tokio::test]
async fn machine_search_finds_ids_and_refuses_a_whole_secret() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    let made = f.machine("Edge collector 100%", &[]).await?;
    f.machine("monitor", &[]).await?;
    let gone = f.machine("collector gone", &[]).await?;
    f.send("DELETE", &gone.path, None).await?;
    for (query, found) in [
        ("COLLECTOR".to_owned(), 1),
        ("100%25".to_owned(), 1),
        ("%25".to_owned(), 1),
        ("_".to_owned(), 0),
        (made.id.to_string(), 1),
        (made.secret.to_string(), 1),
        (gone.secret.to_string(), 0),
        (Uuid::new_v4().to_string(), 0),
        (String::new(), 2),
    ] {
        let path = format!("/machines?q={query}");
        let (status, page) = f.call("GET", &path, &f.token, None).await?;
        assert_eq!(status, StatusCode::OK, "{query}");
        let items = page.get("items").and_then(Value::as_array);
        assert_eq!(items.map(Vec::len), Some(found), "{query}");
    }
    for query in [made.text.as_str(), "a%00b"] {
        let path = format!("/machines?q={query}");
        let (status, answer) = f.call("GET", &path, &f.token, None).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!answer.to_string().contains("pms."));
    }
    Ok(())
}

/// Stopped machines lie between active ones here, so a page that is filtered too late is short.
#[tokio::test]
async fn machine_list_filters_by_state_before_it_makes_pages() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    sqlx::query(
        "INSERT INTO application_machines (application_id,name,created_at,disabled_at)
         SELECT $1,'agent-'||n,now()-n*interval '1 second',CASE WHEN n%2=0 THEN now() END
         FROM generate_series(1,102) n",
    )
    .bind(f.application)
    .execute(&f.db.pool)
    .await?;
    for (state, stopped) in [("active", false), ("stopped", true)] {
        let mut path = format!("/machines?state={state}");
        for count in [50, 1] {
            let (status, page) = f.call("GET", &path, &f.token, None).await?;
            assert_eq!(status, StatusCode::OK, "{page}");
            let items = page
                .get("items")
                .and_then(Value::as_array)
                .context("items")?;
            assert_eq!(items.len(), count, "{state}");
            for item in items {
                assert_eq!(
                    item.get("disabled_at").is_some_and(|at| !at.is_null()),
                    stopped,
                    "{item}"
                );
            }
            if count == 50 {
                let next = id(&page, "next_cursor")?;
                path = format!("/machines?state={state}&after={next}");
            }
        }
    }
    let (_, page) = f
        .call("GET", "/machines?state=stopped&q=agent-7", &f.token, None)
        .await?;
    let items = page.get("items").and_then(Value::as_array);
    assert_eq!(items.map(Vec::len), Some(5), "70, 72, 74, 76 and 78");
    let (status, _) = f
        .call("GET", "/machines?state=deleted", &f.token, None)
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn machine_list_continues_after_fifty() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    sqlx::query(
        "INSERT INTO application_machines (application_id,name,created_at)
         SELECT $1,'agent-'||n,now()-n*interval '1 second' FROM generate_series(1,51) n",
    )
    .bind(f.application)
    .execute(&f.db.pool)
    .await?;
    let (_, first) = f.call("GET", "/machines?q=agent", &f.token, None).await?;
    let items = first.get("items").and_then(Value::as_array);
    assert_eq!(items.map(Vec::len), Some(50));
    let cursor = id(&first, "next_cursor")?;
    let path = format!("/machines?q=agent&after={cursor}");
    let (_, last) = f.call("GET", &path, &f.token, None).await?;
    assert_eq!(last.pointer("/items/0/name"), Some(&json!("agent-51")));
    assert_eq!(last.get("next_cursor"), Some(&Value::Null));
    let path = format!("/machines?after={}", Uuid::new_v4());
    assert_eq!(f.send("GET", &path, None).await?.0, StatusCode::BAD_REQUEST);
    Ok(())
}

/// Machines beside the ones that a test makes through the API, each with two valid secrets.
async fn fill(f: &Fixture, count: i64) -> Result<()> {
    sqlx::query(
        "WITH made AS (INSERT INTO application_machines (application_id,name)
             SELECT $1,'fill '||n FROM generate_series(1,$2) n RETURNING id)
         INSERT INTO application_machine_secrets (machine_id,secret_hash)
             SELECT id,sha256(id::text::bytea) FROM made",
    )
    .bind(f.application)
    .bind(count)
    .execute(&f.db.pool)
    .await?;
    sqlx::query(
        "UPDATE application_machine_secrets SET expires_at=clock_timestamp()+interval '1 day'
         WHERE machine_id IN (SELECT id FROM application_machines WHERE name LIKE 'fill %')",
    )
    .execute(&f.db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO application_machine_secrets (machine_id,secret_hash)
         SELECT machine_id,sha256(('2'||machine_id)::bytea) FROM application_machine_secrets s
         JOIN application_machines m ON m.id=s.machine_id WHERE m.name LIKE 'fill %'",
    )
    .execute(&f.db.pool)
    .await?;
    Ok(())
}

/// The same installation after a restart with another limit.
fn with_limit(mut f: Fixture, machines: i64) -> Result<Fixture> {
    let mut state = state(&f.db.pool)?;
    state.max_machines = MaxMachines::new(machines)?;
    let (router, _) = crate::api::router().split_for_parts();
    f.router = router.with_state(state);
    Ok(f)
}

#[tokio::test]
async fn machine_limit_below_what_exists_only_refuses_new_ones() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    let mut made = Vec::new();
    for name in ["one", "two", "three"] {
        made.push(f.machine(name, &[]).await?);
    }
    let f = with_limit(f, 2)?;
    let add = || f.send("POST", "/machines", Some(json!({"name":"new","scopes":[]})));
    let working = "SELECT count(*) FROM application_machines m JOIN application_machine_secrets s ON s.machine_id=m.id
         WHERE m.disabled_at IS NULL AND m.deleted_at IS NULL AND s.revoked_at IS NULL";
    for (machine, left, expected) in [
        (None, 3, StatusCode::CONFLICT),
        (made.first(), 2, StatusCode::CONFLICT),
        (made.get(1), 1, StatusCode::CREATED),
    ] {
        if let Some(machine) = machine {
            f.send("DELETE", &machine.path, None).await?;
        }
        let count: i64 = sqlx::query_scalar(working).fetch_one(&f.db.pool).await?;
        assert_eq!(count, left);
        assert_eq!(add().await?.0, expected, "{left} machines are left");
    }
    // The answer has no number that could be wrong.
    let body = json!({"name":"newer","scopes":[]});
    let (_, answer) = f.call("POST", "/machines", &f.token, Some(body)).await?;
    assert_eq!(answer.pointer("/error/code"), Some(&json!("machine_limit")));
    assert!(!answer.to_string().contains(|c: char| c.is_ascii_digit()));
    Ok(())
}

#[tokio::test]
async fn machine_limit_holds_for_simultaneous_requests_of_one_application() -> Result<()> {
    let f = with_limit(Fixture::new().await?.context("PostgreSQL is required")?, 3)?;
    fill(&f, 2).await?;
    // Reading goes on and adding waits, so both have counted before one of them adds its machine.
    let mut barrier = f.db.pool.begin().await?;
    sqlx::query("LOCK TABLE application_machines IN SHARE MODE")
        .execute(&mut *barrier)
        .await?;
    let release = async {
        lifecycle::wait_for_waiters(&f.db.pool, 2).await?;
        barrier.commit().await?;
        anyhow::Ok(())
    };
    let add = |name| f.send("POST", "/machines", Some(json!({"name":name,"scopes":[]})));
    let (first, second, released) = tokio::join!(add("one"), add("two"), release);
    released?;
    let mut answers = [first?, second?];
    answers.sort();
    let limit = (StatusCode::CONFLICT, "machine_limit".to_owned());
    assert_eq!(
        answers,
        [(StatusCode::CREATED, String::new()), limit.clone()]
    );

    // A stopped machine keeps its place, a deleted one gives it back.
    let id: Uuid = sqlx::query_scalar("SELECT id FROM application_machines WHERE name='fill 1'")
        .fetch_one(&f.db.pool)
        .await?;
    let path = format!("/machines/{id}");
    f.send("PATCH", &path, Some(json!({"disabled":true})))
        .await?;
    assert_eq!(add("three").await?, limit);
    assert_eq!(
        f.send("DELETE", &path, None).await?.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(add("three").await?.0, StatusCode::CREATED);
    assert_eq!(add("four").await?, limit);

    let other = insert_application(&f.db.pool, f.owner, "Other").await?;
    let (status, _) = request(
        &f.router,
        "POST",
        &format!("/v1/applications/{other}/machines"),
        &f.token,
        Some(json!({"name":"four","scopes":[]})),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);
    Ok(())
}

/// The largest application that a setting allows still goes in one transaction, within half of the
/// default deadline of five seconds.
#[tokio::test]
async fn application_with_all_its_machines_is_deleted_in_time() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    fill(&f, MaxMachines::HIGHEST).await?;
    let started = std::time::Instant::now();
    let (status, _) = request(&f.router, "DELETE", &f.base, &f.token, None).await?;
    let took = started.elapsed();
    println!("25,000 machines with 50,000 secrets were deleted in {took:?}");
    assert_eq!(status, StatusCode::NO_CONTENT);
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM application_machines WHERE deleted_at IS NULL)
             +(SELECT count(*) FROM application_machine_secrets WHERE revoked_at IS NULL)",
    )
    .fetch_one(&f.db.pool)
    .await?;
    assert_eq!(left, 0);
    assert!(took < std::time::Duration::from_millis(2_500), "{took:?}");
    Ok(())
}

#[tokio::test]
async fn machine_renames_from_an_old_session_do_not_fill_the_history() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    let made = f.machine("collector", &[]).await?;
    sqlx::query(AGED).execute(&f.db.pool).await?;
    for name in ["a", "b", "a", "b", "collector"] {
        let (status, _) = f
            .send("PATCH", &made.path, Some(json!({"name":name})))
            .await?;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(
        f.history(made.id).await?,
        ["machine_create", "machine_rename"]
    );
    Ok(())
}

/// The framework quotes what it can't read. A secret must not come back that way.
#[tokio::test]
async fn machine_answers_never_quote_a_secret_from_the_wrong_place() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL is required")?;
    let made = f.machine("collector", &[]).await?;
    let mut field = serde_json::Map::new();
    field.insert(made.text.clone(), json!(1));
    let secret = &made.text;
    let random = secret.rsplit('.').next().context("random part")?;
    for (method, path, body) in [
        ("GET", format!("/machines/{secret}"), None),
        // Written or encoded in other ways, and the random part alone.
        (
            "GET",
            format!("/machines/{}", secret.replace("pms.", "PMS.")),
            None,
        ),
        ("GET", format!("/machines/{random}"), None),
        (
            "GET",
            format!("/machines/{}", secret.replace("pms.", "pms.%20")),
            None,
        ),
        (
            "GET",
            format!("/machines/{}", secret.replace('.', "%252E")),
            None,
        ),
        ("DELETE", format!("{}/secrets/{secret}", made.path), None),
        ("GET", format!("/machines?after={secret}"), None),
        ("PATCH", made.path.clone(), Some(Value::Object(field))),
        ("PATCH", made.path.clone(), Some(json!({"disabled":secret}))),
        (
            "POST",
            format!("{}/secrets", made.path),
            Some(json!({"expected_current":secret})),
        ),
        (
            "PUT",
            format!("{}/scopes", made.path),
            Some(json!({"scopes":[secret]})),
        ),
    ] {
        let request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", f.base))
            .header(COOKIE, format!("__Host-permesi_session={}", f.token))
            .header("origin", "https://permesi.dev")
            .header("content-type", "application/json")
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))?;
        let response = f.router.clone().oneshot(request).await?;
        assert!(response.status().is_client_error(), "{method} {path}");
        assert_eq!(
            response.headers().get("cache-control"),
            Some(&"no-store".parse()?)
        );
        let text = String::from_utf8(to_bytes(response.into_body(), usize::MAX).await?.to_vec())?;
        assert!(
            !text.is_empty() && !text.to_lowercase().contains("pms.") && !text.contains(random),
            "{method}: {text}"
        );
    }
    // An ordinary mistake is still explained, also with an ID in it.
    let id = Uuid::new_v4();
    let request = Request::builder()
        .uri(format!("{}/machines/{id}x", f.base))
        .header(COOKIE, format!("__Host-permesi_session={}", f.token))
        .body(Body::empty())?;
    let response = f.router.clone().oneshot(request).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let text = to_bytes(response.into_body(), usize::MAX).await?;
    assert!(String::from_utf8(text.to_vec())?.contains(&id.to_string()));
    Ok(())
}
