use super::*;
use anyhow::{Context as _, Result, ensure};
use sqlx::postgres::PgPoolOptions;
use test_support::{postgres::PostgresContainer, runtime};

const SCOPE_PLATFORM_ADMIN: &str = "platform:admin";

fn principal(scope: &str) -> Principal {
    Principal {
        session_id: Uuid::new_v4(),
        user_id: Uuid::new_v4(),
        email: "operator@example.com".to_owned(),
        scopes: vec![scope.to_owned()],
        session_local_auth_unix: None,
    }
}

struct Fixture {
    _postgres: PostgresContainer,
    admin: PgPool,
    /// Signed in with the rights of the running service.
    pool: PgPool,
}

impl Fixture {
    async fn new() -> Result<Self> {
        runtime::ensure_container_runtime()?;
        let postgres = PostgresContainer::start("bridge").await?;
        postgres.wait_until_ready().await?;
        postgres.bootstrap().await?;
        let admin = PgPoolOptions::new()
            .max_connections(1)
            .connect(&postgres.admin_dsn_for_db("permesi"))
            .await?;
        let name = format!("search_test_{}", Uuid::new_v4().simple());
        let password = Uuid::new_v4().simple().to_string();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE {name} LOGIN PASSWORD '{password}'; GRANT permesi_runtime TO {name};"
        )))
        .execute(&admin)
        .await?;
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&format!(
                "postgres://{name}:{password}@127.0.0.1:{}/permesi?sslmode=disable",
                postgres.host_port()
            ))
            .await?;
        Ok(Self {
            _postgres: postgres,
            admin,
            pool,
        })
    }

    /// `login` is a day of January 2026, or nothing for an account without a recorded one.
    async fn person(&self, email: &str, name: Option<&str>, login: Option<i32>) -> Result<Uuid> {
        Ok(sqlx::query_scalar(
            "INSERT INTO users(email,opaque_registration_record,status,display_name,last_login_at)
             VALUES($1,'\\x01','active',$2,TIMESTAMPTZ '2026-01-01 10:20:30.123456Z'+($3-1)*INTERVAL '1 day')
             RETURNING id",
        )
        .bind(email)
        .bind(name)
        .bind(login)
        .fetch_one(&self.admin)
        .await?)
    }

    async fn sign_in(&self, user: Uuid) -> Result<()> {
        sqlx::query("UPDATE users SET last_login_at=clock_timestamp() WHERE id=$1")
            .bind(user)
            .execute(&self.admin)
            .await?;
        Ok(())
    }

    async fn search(
        &self,
        scope: &str,
        request: UserSearchRequest,
    ) -> std::result::Result<UserSearchPage, ServiceError> {
        search_for_principal(&self.pool, &principal(scope), &request).await
    }

    async fn found(&self, search: &str) -> Result<(Vec<String>, i64)> {
        let request = UserSearchRequest {
            search: Some(search.to_owned()),
            ..Default::default()
        };
        let page = self
            .search(SCOPE_PLATFORM_ADMIN, request)
            .await
            .map_err(|error| anyhow::anyhow!("{error:?}"))?;
        let emails = page.users.into_iter().map(|user| user.email).collect();
        Ok((emails, page.total))
    }
}

fn next(order: Option<UserOrder>, after: Option<String>) -> UserSearchRequest {
    UserSearchRequest {
        search: None,
        order,
        after,
    }
}

#[test]
fn position_survives_a_round_trip_and_refuses_anything_else() -> Result<()> {
    let id = Uuid::new_v4();
    let at = Some(jiff::Timestamp::from_microsecond(1_767_262_830_123_456)?);
    for (order, at) in [
        (UserOrder::LastLogin, at),
        (UserOrder::LastLogin, None),
        (UserOrder::Newest, at),
    ] {
        let position = Position { order, at, id };
        assert_eq!(Position::parse(&position.encode()), Some(position));
    }
    for wrong in [
        String::new(),
        id.to_string(),
        format!("newest..{id}"),
        format!("name.1.{id}"),
        format!("login.x.{id}"),
        format!("login.{}.{id}", i64::MAX),
        format!("login.1.{id}.2"),
        "login.1.".to_owned(),
    ] {
        assert_eq!(Position::parse(&wrong), None, "{wrong}");
    }
    Ok(())
}

#[tokio::test]
async fn search_users_requires_a_session() -> Result<()> {
    let pool = PgPoolOptions::new().connect_lazy("postgres://postgres@localhost/postgres")?;
    let response = search_users(
        HeaderMap::new(),
        State(pool),
        Ok(Json(UserSearchRequest::default())),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}

/// Providers, logins and their order are for operators. A wrong search is refused for both.
#[tokio::test]
async fn sign_ins_and_their_order_are_only_for_principals_that_inspect_activity() -> Result<()> {
    let fixture = Fixture::new().await?;
    let quiet = fixture.person("quiet@example.com", None, None).await?;
    let old = fixture.person("old@example.com", None, None).await?;
    let active = fixture.person("active@example.com", None, Some(3)).await?;
    sqlx::query(
        "UPDATE users SET created_at=TIMESTAMPTZ '2025-01-01', last_login_tracking_since=TIMESTAMPTZ '2025-06-01' WHERE id=$1",
    )
    .bind(old)
    .execute(&fixture.admin)
    .await?;
    sqlx::raw_sql(
        "INSERT INTO identity_providers(provider,client_id,client_secret,enabled)
         VALUES('google','one','vault:v1:x',true),('github','two','vault:v1:x',false)",
    )
    .execute(&fixture.admin)
    .await?;
    for (user, provider, day) in [
        (active, "github", 2),
        (active, "google", 1),
        (old, "github", 1),
    ] {
        sqlx::query(
            "INSERT INTO user_identities(user_id,provider,subject,created_at)
             VALUES($1,$2,'secret-subject-'||$1::text,TIMESTAMPTZ '2026-01-01'+$3*INTERVAL '1 day')",
        )
        .bind(user)
        .bind(provider)
        .bind(day)
        .execute(&fixture.admin)
        .await?;
    }

    let page = fixture
        .search(SCOPE_PLATFORM_ADMIN, UserSearchRequest::default())
        .await
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    assert_eq!((page.order, page.total), (UserOrder::LastLogin, 3));
    assert!(!serde_json::to_string(&page)?.contains("secret-subject"));
    let first = page.users.first().context("expected a user")?;
    assert_eq!(first.email, "active@example.com");
    let of = |id: Uuid| {
        page.users
            .iter()
            .find(|user| user.id == id.to_string())
            .and_then(|user| user.sign_in.as_ref())
            .context("expected the sign-ins")
    };
    let names = |id| {
        of(id).map(|sign_in| {
            let names = sign_in.providers.iter();
            names.map(|linked| linked.name.as_str()).collect::<Vec<_>>()
        })
    };
    assert_eq!(names(active)?, ["Google", "GitHub"]);
    assert_eq!(names(old)?, ["GitHub"]);
    assert_eq!(names(quiet)?, [] as [&str; 0]);
    assert_eq!(
        of(active)?.last_login_at.as_deref(),
        Some("2026-01-03T10:20:30Z")
    );
    assert!(of(quiet)?.last_login_at.is_none() && of(quiet)?.login_tracking_complete);
    assert!(of(old)?.last_login_at.is_none() && !of(old)?.login_tracking_complete);

    let page = fixture
        .search("users:write", UserSearchRequest::default())
        .await
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    assert_eq!((page.order, page.total), (UserOrder::Newest, 3));
    assert!(page.users.iter().all(|user| user.sign_in.is_none()));
    let json = serde_json::to_string(&page)?;
    assert!(
        !json.contains("sign_in") && !json.contains("last_login_at"),
        "{json}"
    );

    let wanted = || next(Some(UserOrder::LastLogin), None);
    assert!(matches!(
        fixture.search("users:write", wanted()).await,
        Err(ServiceError::Forbidden)
    ));
    // A cursor of that order gives it away no more than the order does.
    let cursor = next(None, Some(format!("login..{quiet}")));
    assert!(matches!(
        fixture.search("users:write", cursor).await,
        Err(ServiceError::BadRequest(_))
    ));
    assert!(matches!(
        fixture
            .search("profile", UserSearchRequest::default())
            .await,
        Err(ServiceError::Forbidden)
    ));
    for search in ["a".repeat(256), "a\0b".to_owned()] {
        let request = UserSearchRequest {
            search: Some(search),
            ..Default::default()
        };
        assert!(matches!(
            fixture.search(SCOPE_PLATFORM_ADMIN, request).await,
            Err(ServiceError::BadRequest(_))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn search_takes_its_text_literally_and_ignores_case() -> Result<()> {
    let fixture = Fixture::new().await?;
    fixture
        .person("ann_lee@example.com", Some("Ann Lee"), None)
        .await?;
    fixture
        .person("annxlee@example.com", Some("100% Ännchen"), None)
        .await?;
    fixture.person("bob@example.net", None, None).await?;
    for (search, expected, total) in [
        ("ANN_", vec!["ann_lee@example.com"], 1),
        ("%", vec!["annxlee@example.com"], 1),
        ("ännchen", vec!["annxlee@example.com"], 1),
        ("ann lee", vec!["ann_lee@example.com"], 1),
        ("  bob@  ", vec!["bob@example.net"], 1),
        ("\\", vec![], 0),
        ("' OR ''='", vec![], 0),
    ] {
        let (emails, matches) = fixture.found(search).await?;
        assert_eq!(
            (emails, matches),
            (expected.iter().map(ToString::to_string).collect(), total),
            "{search}"
        );
    }
    assert_eq!(fixture.found("").await?.1, 3);
    Ok(())
}

/// People sign in, arrive and leave while an operator pages. It ends, shows nobody twice, keeps
/// its order, and misses only people who signed in meanwhile and are on top now.
#[tokio::test]
async fn pages_by_last_login_end_and_repeat_nobody_while_people_sign_in() -> Result<()> {
    let fixture = Fixture::new().await?;
    // Many share one time, and the last 40 never signed in.
    sqlx::query(
        "INSERT INTO users(email,opaque_registration_record,status,created_at,last_login_at)
         SELECT 'page-'||n||'@example.com','\\x01','active',TIMESTAMPTZ '2025-01-01'+(n%7)*INTERVAL '1 day',
                CASE WHEN n<=80 THEN TIMESTAMPTZ '2026-01-01'+(n/40)*INTERVAL '1 day' END
         FROM generate_series(1,120) n",
    )
    .execute(&fixture.admin)
    .await?;
    let expected: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM users ORDER BY last_login_at DESC NULLS LAST, id DESC")
            .fetch_all(&fixture.admin)
            .await?;

    let (mut seen, mut sizes, mut after, mut moved) = (Vec::new(), Vec::new(), None, Vec::new());
    loop {
        ensure!(sizes.len() < 5, "the traversal must end");
        let page = fixture
            .search(SCOPE_PLATFORM_ADMIN, next(None, after))
            .await
            .map_err(|error| anyhow::anyhow!("{error:?}"))?;
        assert_eq!(page.total, 120);
        sizes.push(page.users.len());
        for user in &page.users {
            seen.push(Uuid::parse_str(&user.id)?);
        }
        if sizes.len() == 1 {
            // The account that ends the page, one shown before it, and one still to come.
            let last = *seen.last().context("expected a user")?;
            let shown = *seen.first().context("expected a user")?;
            let waiting = *expected.get(110).context("expected a user")?;
            for user in [last, shown, waiting] {
                fixture.sign_in(user).await?;
            }
            moved.push(waiting);
        }
        let Some(cursor) = page.next_cursor else {
            break;
        };
        after = Some(cursor);
    }
    assert_eq!(sizes, [50, 50, 19]);
    let left: Vec<Uuid> = expected
        .into_iter()
        .filter(|user| !moved.contains(user))
        .collect();
    assert_eq!(seen, left);

    // The account that ended a page is gone, and the next page still follows.
    let first = fixture
        .search(SCOPE_PLATFORM_ADMIN, next(Some(UserOrder::Newest), None))
        .await
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    let order: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM users ORDER BY created_at DESC, id DESC")
            .fetch_all(&fixture.admin)
            .await?;
    sqlx::query("DELETE FROM users WHERE id=$1")
        .bind(order.get(49).context("expected a user")?)
        .execute(&fixture.admin)
        .await?;
    let second = fixture
        .search(
            SCOPE_PLATFORM_ADMIN,
            next(Some(UserOrder::Newest), first.next_cursor),
        )
        .await
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    assert_eq!(second.total, 119);
    let ids: Vec<String> = second.users.into_iter().map(|user| user.id).collect();
    let wanted: Vec<String> = order
        .iter()
        .skip(50)
        .take(50)
        .map(ToString::to_string)
        .collect();
    assert_eq!(ids, wanted);
    Ok(())
}

/// The pages of a large table come from the indexes, not from sorting every account.
#[tokio::test]
async fn both_orders_have_an_index() -> Result<()> {
    let fixture = Fixture::new().await?;
    sqlx::raw_sql(
        "INSERT INTO users(email,opaque_registration_record,status,created_at,last_login_at)
         SELECT 'many-'||n||'@example.com','\\x01','active',TIMESTAMPTZ '2025-01-01'+n*INTERVAL '1 minute',
                CASE WHEN n%3>0 THEN TIMESTAMPTZ '2026-01-01'+n*INTERVAL '1 second' END
         FROM generate_series(1,20000) n;
         ANALYZE users;",
    )
    .execute(&fixture.admin)
    .await?;
    for (key, index) in [
        (
            "COALESCE(last_login_at, '-infinity')",
            "idx_users_last_login",
        ),
        ("created_at", "idx_users_created"),
    ] {
        let plan: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "EXPLAIN SELECT id FROM users WHERE ({key}, id) < (TIMESTAMPTZ '2026-01-01 02:00Z', '{}'::uuid)
             ORDER BY {key} DESC, id DESC LIMIT 51",
            Uuid::new_v4()
        )))
        .fetch_all(&fixture.admin)
        .await?;
        let plan = plan.join("\n");
        assert!(
            plan.contains(index) && plan.contains("Index Cond"),
            "{plan}"
        );
    }
    Ok(())
}
