//! Who may read which sign-in activity, through the production router and policies.
use super::*;

const PLATFORM: &str = "/v1/admin/activity";
const MINE: &str = "/v1/me/activity";

/// Adds one record `minutes` ago and returns its ID.
pub(super) async fn record(
    f: &Fixture,
    user: Option<Uuid>,
    app: Option<&Tree>,
    outcome: &str,
    minutes: i32,
) -> Result<String> {
    let (kind, method) = match app {
        Some(_) => ("app_sign_in", "existing_session"),
        None => ("login", "password"),
    };
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO sign_in_activity
            (kind,outcome,method,user_id,organization_id,application_id,ip_address,
             bucket_start,bucket_key,created_at,last_at)
         SELECT $1,$2,$3,$4,$5,$6,'203.0.113.5',
            CASE WHEN $2 IN ('failed','incomplete') THEN at END,
            CASE WHEN $2 IN ('failed','incomplete') THEN 'x' END,at,at
         FROM (SELECT clock_timestamp()-make_interval(mins=>$7) AS at) t RETURNING id",
    )
    .bind(kind)
    .bind(outcome)
    .bind(method)
    .bind(user)
    .bind(app.map(|tree| tree.org))
    .bind(app.map(|tree| tree.application))
    .bind(minutes)
    .fetch_one(&f.db.pool)
    .await?;
    Ok(id.to_string())
}

/// Reads one page and returns its IDs and cursor.
async fn read(f: &Fixture, token: &str, path: &str) -> Result<(Vec<String>, Option<String>)> {
    let (status, body) = request(&f.router, token, "GET", path, None).await?;
    ensure!(status == StatusCode::OK, "{path}: {status}");
    let text = |value: &Value, name| value.get(name)?.as_str().map(str::to_owned);
    let ids = body
        .get("items")
        .and_then(Value::as_array)
        .context("items")?
        .iter()
        .filter_map(|item| text(item, "id"))
        .collect();
    Ok((ids, text(&body, "next_cursor")))
}

async fn status(f: &Fixture, token: &str, path: &str) -> Result<StatusCode> {
    Ok(request(&f.router, token, "GET", path, None).await?.0)
}

#[tokio::test]
async fn activity_shows_accounts_only_their_own_records() -> Result<()> {
    let f = Fixture::new().await?;
    let own = record(&f, Some(f.ordinary), None, "failed", 3).await?;
    let app = record(&f, Some(f.ordinary), Some(&f.own), "success", 2).await?;
    let other = record(&f, Some(f.operator), None, "success", 1).await?;
    record(&f, None, None, "incomplete", 1).await?;
    let cleared = record(&f, Some(f.ordinary), None, "incomplete", 1).await?;
    sqlx::query("UPDATE sign_in_activity SET attempts=0 WHERE id=$1::uuid")
        .bind(&cleared)
        .execute(&f.db.pool)
        .await?;

    let (ids, next) = read(&f, &f.ordinary_token, MINE).await?;
    assert_eq!(ids, [app, own]);
    assert_eq!(next, None);
    let (_, body) = request(&f.router, &f.ordinary_token, "GET", MINE, None).await?;
    let first = |path| body.pointer(&format!("/items/0/{path}"));
    assert_eq!(first("ip_address"), Some(&json!("203.0.113.5")));
    assert_eq!(first("application/name"), Some(&json!("Application")));
    assert_eq!(first("account"), None);

    // Even an operator's own list holds only that operator.
    assert_eq!(
        read(&f, &f.token, MINE).await?.0,
        std::slice::from_ref(&other)
    );
    // Nobody can ask for another account, or learn that a record exists.
    let foreign_account = format!("{MINE}?account={}", f.operator);
    let foreign_cursor = format!("{MINE}?after={other}");
    let unknown_cursor = format!("{MINE}?after={}", Uuid::new_v4());
    for path in [foreign_account, foreign_cursor, unknown_cursor] {
        assert_eq!(
            status(&f, &f.ordinary_token, &path).await?,
            StatusCode::BAD_REQUEST,
            "{path}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn activity_of_the_platform_needs_an_enabled_operator_and_a_full_session() -> Result<()> {
    let f = Fixture::new().await?;
    record(&f, Some(f.ordinary), None, "success", 1).await?;
    assert_eq!(status(&f, &f.token, PLATFORM).await?, StatusCode::OK);
    // Owning an organization or managing users is not enough.
    sqlx::query("INSERT INTO user_roles(user_id,role) VALUES($1,'admin')")
        .bind(f.ordinary)
        .execute(&f.db.pool)
        .await?;
    assert_eq!(
        status(&f, &f.ordinary_token, PLATFORM).await?,
        StatusCode::FORBIDDEN
    );
    // A login that still needs its second factor reads nothing, even with a stored hash.
    let limited = ["mfa_setup_", "mfa_challenge_"].map(|kind| format!("{kind}{}", Uuid::new_v4()));
    for token in &limited {
        sqlx::query(
            "INSERT INTO user_sessions(user_id,session_hash,expires_at)
             VALUES($1,$2,NOW()+INTERVAL '1 hour')",
        )
        .bind(f.operator)
        .bind(crate::api::handlers::auth::hash_session_token(token))
        .execute(&f.db.pool)
        .await?;
    }
    for token in ["", "invalid"]
        .into_iter()
        .chain(limited.iter().map(String::as_str))
    {
        for path in [PLATFORM, MINE, "/v1/orgs/operator-owned/activity"] {
            assert_eq!(status(&f, token, path).await?, StatusCode::UNAUTHORIZED);
        }
    }
    sqlx::query("UPDATE platform_operators SET enabled=FALSE WHERE user_id=$1")
        .bind(f.operator)
        .execute(&f.db.pool)
        .await?;
    assert_eq!(status(&f, &f.token, PLATFORM).await?, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn activity_of_an_organization_is_limited_to_sign_ins_to_its_own_applications() -> Result<()>
{
    let f = Fixture::new().await?;
    // The same person signs in to both organizations' apps and to Permesi itself.
    let mine = record(&f, Some(f.ordinary), Some(&f.own), "success", 5).await?;
    let foreign = record(&f, Some(f.ordinary), Some(&f.foreign), "success", 4).await?;
    let login = record(&f, Some(f.ordinary), None, "success", 3).await?;
    let revoked: Uuid = sqlx::query_scalar(
        "INSERT INTO sign_in_activity (kind,outcome,method,user_id,organization_id,application_id)
         VALUES ('app_access_revoked','success','user',$1,$2,$3) RETURNING id",
    )
    .bind(f.ordinary)
    .bind(f.own.org)
    .bind(f.own.application)
    .fetch_one(&f.db.pool)
    .await?;
    let own = format!("/v1/orgs/{}/activity", f.own.slug);
    let other = format!("/v1/orgs/{}/activity", f.foreign.slug);
    assert_eq!(read(&f, &f.token, &own).await?.0, [mine]);
    assert_eq!(
        read(&f, &f.ordinary_token, &other).await?.0,
        std::slice::from_ref(&foreign)
    );

    // Filters narrow the list; they never reach outside the organization.
    for filter in [
        format!("application={}", f.foreign.application),
        format!("account={}", f.operator),
        "outcome=failed".to_owned(),
    ] {
        let (ids, _) = read(&f, &f.token, &format!("{own}?{filter}")).await?;
        assert_eq!(ids, [""; 0], "{filter}");
    }
    for hidden in [foreign, login, revoked.to_string()] {
        assert_eq!(
            status(&f, &f.token, &format!("{own}?after={hidden}")).await?,
            StatusCode::BAD_REQUEST
        );
    }
    // It says which account and when, not from where.
    let (_, body) = request(&f.router, &f.token, "GET", &own, None).await?;
    assert_eq!(
        body.pointer("/items/0/account/id"),
        Some(&json!(f.ordinary))
    );
    assert_eq!(body.pointer("/items/0/ip_address"), None);
    ensure!(!body.to_string().contains("203.0.113.5"), "address shown");
    Ok(())
}

/// Approves `scopes` for the ordinary user in the operator-owned application.
async fn approve(f: &Fixture, scopes: &[&str]) -> Result<Uuid> {
    insert_membership(f).await?;
    let grant = sqlx::query_scalar(
        "WITH client AS (
            INSERT INTO oauth_clients(application_id,name,client_type)
            VALUES($1,'Client','public') RETURNING id)
         INSERT INTO oauth_grants(user_id,client_id,application_id,organization_id)
         SELECT $2,id,$1,$3 FROM client RETURNING id",
    )
    .bind(f.own.application)
    .bind(f.ordinary)
    .bind(f.own.org)
    .fetch_one(&f.db.pool)
    .await?;
    for statement in [
        "INSERT INTO oauth_scopes(application_id,name,kind)
         SELECT application_id,unnest($2::text[]),'protocol' FROM oauth_grants WHERE id=$1
         ON CONFLICT DO NOTHING",
        "INSERT INTO oauth_client_scopes(client_id,application_id,scope_id)
         SELECT g.client_id,g.application_id,s.id FROM oauth_grants g
         JOIN oauth_scopes s USING(application_id) WHERE g.id=$1 AND s.name=ANY($2)",
        "INSERT INTO oauth_grant_scopes(grant_id,client_id,application_id,scope_id)
         SELECT g.id,g.client_id,g.application_id,s.id FROM oauth_grants g
         JOIN oauth_scopes s USING(application_id) WHERE g.id=$1 AND s.name=ANY($2)",
    ] {
        sqlx::query(statement)
            .bind(grant)
            .bind(scopes)
            .execute(&f.db.pool)
            .await?;
    }
    Ok(grant)
}

async fn insert_membership(f: &Fixture) -> Result<()> {
    sqlx::query("INSERT INTO org_memberships(org_id,user_id,status) VALUES($1,$2,'active')")
        .bind(f.own.org)
        .bind(f.ordinary)
        .execute(&f.db.pool)
        .await?;
    Ok(())
}

/// Reads the account of the newest sign-in as the operator-owned organization sees it.
async fn seen_account(f: &Fixture) -> Result<Value> {
    let own = format!("/v1/orgs/{}/activity", f.own.slug);
    let (_, body) = request(&f.router, &f.token, "GET", &own, None).await?;
    body.pointer("/items/0/account").cloned().context("account")
}

#[tokio::test]
async fn activity_shows_organizations_an_email_only_while_it_is_shared_with_the_app() -> Result<()>
{
    let f = Fixture::new().await?;
    record(&f, Some(f.ordinary), Some(&f.own), "success", 1).await?;
    let hidden = json!({"id":f.ordinary});
    let shared = json!({"id":f.ordinary,"email":"owner@inspection.test"});
    assert_eq!(seen_account(&f).await?, hidden, "no approval");
    let grant = approve(&f, &["openid", "email"]).await?;
    assert_eq!(seen_account(&f).await?, shared);
    // Whatever stops the application from reading the email hides it here too.
    for (stop, resume) in [
        (
            "UPDATE oauth_clients SET disabled_at=NOW() WHERE id=(SELECT client_id FROM oauth_grants WHERE id=$1)",
            "UPDATE oauth_clients SET disabled_at=NULL WHERE id=(SELECT client_id FROM oauth_grants WHERE id=$1)",
        ),
        (
            "UPDATE org_memberships m SET status='suspended' FROM oauth_grants g WHERE g.id=$1 AND m.org_id=g.organization_id AND m.user_id=g.user_id",
            "UPDATE org_memberships m SET status='active' FROM oauth_grants g WHERE g.id=$1 AND m.org_id=g.organization_id AND m.user_id=g.user_id",
        ),
        (
            "UPDATE users SET status='disabled' WHERE id=(SELECT user_id FROM oauth_grants WHERE id=$1)",
            "UPDATE users SET status='active' WHERE id=(SELECT user_id FROM oauth_grants WHERE id=$1)",
        ),
    ] {
        sqlx::query(stop).bind(grant).execute(&f.db.pool).await?;
        assert_eq!(seen_account(&f).await?, hidden, "{stop}");
        sqlx::query(resume).bind(grant).execute(&f.db.pool).await?;
        assert_eq!(seen_account(&f).await?, shared, "{resume}");
    }
    // Sharing it with one application says nothing about the organization's others.
    let sibling: Uuid = sqlx::query_scalar(
        "INSERT INTO applications(environment_id,name) VALUES($1,'Sibling') RETURNING id",
    )
    .bind(f.own.environment)
    .fetch_one(&f.db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO sign_in_activity(kind,outcome,method,user_id,organization_id,application_id)
         VALUES('app_sign_in','success','new_session',$1,$2,$3)",
    )
    .bind(f.ordinary)
    .bind(f.own.org)
    .bind(sibling)
    .execute(&f.db.pool)
    .await?;
    assert_eq!(seen_account(&f).await?, hidden, "another application");
    sqlx::query("DELETE FROM sign_in_activity WHERE application_id=$1")
        .bind(sibling)
        .execute(&f.db.pool)
        .await?;
    sqlx::query("UPDATE oauth_grants SET revoked_at=NOW() WHERE id=$1")
        .bind(grant)
        .execute(&f.db.pool)
        .await?;
    assert_eq!(seen_account(&f).await?, hidden, "revoked approval");
    // Operators already see every account's email.
    let (_, body) = request(&f.router, &f.token, "GET", PLATFORM, None).await?;
    assert_eq!(body.pointer("/items/0/account"), Some(&shared));
    Ok(())
}

#[tokio::test]
async fn activity_hides_an_email_that_an_approval_leaves_out() -> Result<()> {
    let f = Fixture::new().await?;
    record(&f, Some(f.ordinary), Some(&f.own), "success", 1).await?;
    approve(&f, &["openid", "profile"]).await?;
    assert_eq!(seen_account(&f).await?, json!({"id":f.ordinary}));
    Ok(())
}

#[tokio::test]
async fn activity_of_an_organization_needs_a_current_owner_or_admin() -> Result<()> {
    let f = Fixture::new().await?;
    let own = format!("/v1/orgs/{}/activity", f.own.slug);
    let foreign = format!("/v1/orgs/{}/activity", f.foreign.slug);
    // A platform operator who is not a member gets no exception.
    assert_eq!(status(&f, &f.token, &foreign).await?, StatusCode::NOT_FOUND);
    assert_eq!(
        status(&f, &f.ordinary_token, &own).await?,
        StatusCode::NOT_FOUND
    );
    for role in ["member", "admin"] {
        sqlx::query("INSERT INTO org_roles(org_id,name) VALUES($1,$2)")
            .bind(f.own.org)
            .bind(role)
            .execute(&f.db.pool)
            .await?;
    }
    insert_member_role(&f.db.pool, f.own.org, f.ordinary, "member").await?;
    assert_eq!(
        status(&f, &f.ordinary_token, &own).await?,
        StatusCode::NOT_FOUND
    );
    sqlx::query("INSERT INTO org_member_roles(org_id,user_id,role_name) VALUES($1,$2,'admin')")
        .bind(f.own.org)
        .bind(f.ordinary)
        .execute(&f.db.pool)
        .await?;
    assert_eq!(status(&f, &f.ordinary_token, &own).await?, StatusCode::OK);
    sqlx::query("UPDATE org_memberships SET status='suspended' WHERE org_id=$1 AND user_id=$2")
        .bind(f.own.org)
        .bind(f.ordinary)
        .execute(&f.db.pool)
        .await?;
    assert_eq!(
        status(&f, &f.ordinary_token, &own).await?,
        StatusCode::NOT_FOUND
    );
    Ok(())
}

#[tokio::test]
async fn activity_filters_by_account_application_outcome_and_day() -> Result<()> {
    let f = Fixture::new().await?;
    let day = 24 * 60;
    let old = record(&f, Some(f.ordinary), None, "failed", 10 * day).await?;
    let app = record(&f, Some(f.ordinary), Some(&f.own), "success", 5 * day).await?;
    let new = record(&f, Some(f.operator), None, "success", 1).await?;
    let unknown = record(&f, None, None, "failed", 5 * day + 1).await?;
    let (from, to): (String, String) = sqlx::query_as(
        "SELECT to_char((min(created_at)) AT TIME ZONE 'UTC','YYYY-MM-DD'),
                to_char((max(created_at)) AT TIME ZONE 'UTC','YYYY-MM-DD')
         FROM sign_in_activity WHERE kind='app_sign_in' OR user_id IS NULL",
    )
    .fetch_one(&f.db.pool)
    .await?;
    for (filter, expected) in [
        (String::new(), vec![&new, &app, &unknown, &old]),
        (format!("account={}", f.ordinary), vec![&app, &old]),
        (format!("application={}", f.own.application), vec![&app]),
        ("outcome=failed".to_owned(), vec![&unknown, &old]),
        (format!("from={from}"), vec![&new, &app, &unknown]),
        (format!("to={to}"), vec![&app, &unknown, &old]),
        (format!("from={from}&to={to}"), vec![&app, &unknown]),
        (
            format!("account={}&outcome=success&to={to}", f.ordinary),
            vec![&app],
        ),
    ] {
        let (ids, _) = read(&f, &f.token, &format!("{PLATFORM}?{filter}")).await?;
        assert_eq!(ids.iter().collect::<Vec<_>>(), expected, "{filter}");
    }
    for invalid in [
        "account=someone%40example.test",
        "outcome=anything",
        "from=yesterday",
        "to=2026-02-30",
        "to=9999-12-31",
        "after=1",
        "limit=100000",
    ] {
        assert_eq!(
            status(&f, &f.token, &format!("{PLATFORM}?{invalid}")).await?,
            StatusCode::BAD_REQUEST,
            "{invalid}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn activity_pages_neither_repeat_nor_skip_while_records_change() -> Result<()> {
    let f = Fixture::new().await?;
    // Many records share one timestamp, so the ID has to break ties.
    sqlx::query(
        "INSERT INTO sign_in_activity
            (kind,outcome,method,user_id,bucket_start,bucket_key,created_at,last_at)
         SELECT 'login','failed','totp',$1,at,n::text,at,at FROM generate_series(1,120) n,
            LATERAL (SELECT date_trunc('hour',now())-make_interval(mins=>1+n/40) AS at) t",
    )
    .bind(f.ordinary)
    .execute(&f.db.pool)
    .await?;
    let mut seen = Vec::new();
    let mut path = MINE.to_owned();
    for expected in [50, 50, 20] {
        let (ids, next) = read(&f, &f.ordinary_token, &path).await?;
        assert_eq!(ids.len(), expected);
        seen.extend(ids);
        // Meanwhile a new login arrives and every counter moves.
        record(&f, Some(f.ordinary), None, "success", 0).await?;
        sqlx::query(
            "UPDATE sign_in_activity SET attempts=attempts+1,last_at=clock_timestamp()
             WHERE bucket_start IS NOT NULL",
        )
        .execute(&f.db.pool)
        .await?;
        match next {
            Some(cursor) => path = format!("{MINE}?after={cursor}"),
            None => assert_eq!(expected, 20),
        }
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 120);
    Ok(())
}

#[tokio::test]
async fn activity_cursor_survives_its_record_being_cleared() -> Result<()> {
    let f = Fixture::new().await?;
    let older = record(&f, Some(f.ordinary), None, "success", 2).await?;
    let anchor = record(&f, Some(f.ordinary), None, "incomplete", 1).await?;
    // The password behind the last shown attempt turned out to be right.
    sqlx::query("UPDATE sign_in_activity SET attempts=0 WHERE id=$1::uuid")
        .bind(&anchor)
        .execute(&f.db.pool)
        .await?;
    let next = format!("{MINE}?after={anchor}");
    assert_eq!(read(&f, &f.ordinary_token, &next).await?.0, [older]);
    Ok(())
}

#[tokio::test]
async fn activity_responses_are_never_cached() -> Result<()> {
    let f = Fixture::new().await?;
    let own = format!("/v1/orgs/{}/activity", f.own.slug);
    let malformed = format!("{PLATFORM}?after=1");
    for (method, path) in [
        ("GET", MINE),
        ("GET", PLATFORM),
        ("GET", own.as_str()),
        ("GET", malformed.as_str()),
        ("POST", PLATFORM),
    ] {
        let response = f
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(COOKIE, format!("__Host-permesi_session={}", f.token))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(
            response
                .headers()
                .get("cache-control")
                .and_then(|value| value.to_str().ok()),
            Some("no-store"),
            "{method} {path}"
        );
    }
    Ok(())
}
