//! A further Permesi and Genesis instance on the `PostgreSQL` cluster of the first one.
//!
//! Flow Overview: run the shipped bootstrap once without a name and once with one, log in as
//! members of each runtime role, and check that neither reaches the other's databases. Then
//! try the names and leftovers that must stop a bootstrap before it creates anything.

use anyhow::{Context, Result, ensure};
use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};
use test_support::postgres::PostgresContainer;

async fn cluster() -> Result<(PostgresContainer, PgConnection)> {
    let postgres = PostgresContainer::start("bridge").await?;
    postgres.wait_until_ready().await?;
    postgres.bootstrap().await?;
    let admin = PgConnection::connect(&postgres.admin_dsn_for_db("postgres")).await?;
    Ok((postgres, admin))
}

async fn login(
    postgres: &PostgresContainer,
    user: &str,
    password: &str,
    database: &str,
) -> Result<PgConnection> {
    Ok(PgConnection::connect_with(
        &PgConnectOptions::new()
            .host("127.0.0.1")
            .port(postgres.host_port())
            .username(user)
            .password(password)
            .database(database),
    )
    .await?)
}

/// Everything about the first instance that a second bootstrap could change.
async fn first_instance(admin: &mut PgConnection) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT format('%s %s %s %s', datname, datacl, datconnlimit, datdba::regrole) FROM pg_database
            WHERE datname IN ('permesi','genesis')
         UNION ALL SELECT format('%s in %s %s', member::regrole, roleid::regrole, admin_option)
            FROM pg_auth_members WHERE member::regrole::text IN ('openbao_permesi','openbao_genesis')
                OR roleid::regrole::text IN ('permesi_runtime','genesis_runtime')
         ORDER BY 1",
    )
    .fetch_all(admin)
    .await?)
}

#[tokio::test]
async fn second_instance_shares_the_cluster_and_nothing_else() -> Result<()> {
    let (postgres, mut admin) = cluster().await?;
    let before = first_instance(&mut admin).await?;
    // Twice: an interrupted bootstrap is run again.
    postgres.bootstrap_instance("shop").await?;
    postgres.bootstrap_instance("shop").await?;
    ensure!(
        first_instance(&mut admin).await? == before,
        "the first instance changed"
    );

    let databases = ["permesi", "genesis", "shop_permesi", "shop_genesis"];
    for own in databases {
        let user = format!("login_{own}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE {user} LOGIN PASSWORD 'fixture'; GRANT {own}_runtime TO {user}"
        )))
        .execute(&mut admin)
        .await?;
        for database in databases {
            let reached = login(&postgres, &user, "fixture", database).await;
            if database == own {
                let table = if own.ends_with("permesi") {
                    "users"
                } else {
                    "clients"
                };
                sqlx::query(sqlx::AssertSqlSafe(format!("SELECT id FROM {table}")))
                    .execute(&mut reached?)
                    .await?;
            } else {
                let code = reached
                    .err()
                    .with_context(|| format!("{user} reached {database}"))?
                    .downcast::<sqlx::Error>()?
                    .as_database_error()
                    .and_then(|error| error.code().map(std::borrow::Cow::into_owned));
                ensure!(
                    code.as_deref() == Some("42501"),
                    "{user} on {database}: {code:?}"
                );
            }
        }
    }
    Ok(())
}

/// The tables never go to a role that somebody else holds. The login of an upgrade may hold it.
#[tokio::test]
async fn separate_owner_refuses_a_role_that_somebody_else_holds() -> Result<()> {
    let (postgres, mut admin) = cluster().await?;
    postgres.bootstrap_instance("shop").await?;
    let (permesi, genesis) = postgres.bootstrap_owner_passwords();
    let mut other = login(&postgres, "openbao_genesis", genesis, "postgres").await?;
    sqlx::raw_sql("CREATE ROLE shop_permesi_schema_owner NOLOGIN")
        .execute(&mut other)
        .await?;
    let owner = "openbao_shop_permesi";
    for (user, password) in [(postgres.user(), postgres.password()), (owner, permesi)] {
        let (status, messages) = postgres
            .run_script("separate_owner.sql", "shop_permesi", user, password)
            .await?;
        ensure!(
            status != 0
                && messages.contains("Somebody else holds")
                && messages.contains("REVOKE shop_permesi_schema_owner FROM <holder> CASCADE"),
            "{user}: {messages}"
        );
    }
    let mut manager = login(&postgres, owner, permesi, "shop_permesi").await?;
    let kept: String = sqlx::query_scalar(
        "SELECT relowner::regrole::text FROM pg_class WHERE oid = 'public.users'::regclass",
    )
    .fetch_one(&mut manager)
    .await?;
    assert_eq!(kept, owner);

    sqlx::raw_sql("DROP ROLE shop_permesi_schema_owner")
        .execute(&mut admin)
        .await?;
    for _ in 0..2 {
        let (status, messages) = postgres
            .run_script("separate_owner.sql", "shop_permesi", owner, permesi)
            .await?;
        ensure!(status == 0, "{messages}");
        // The statements of openbao/contrib/opentofu/upgrade.tf. Such a login may still be there.
        sqlx::raw_sql(
            "DROP ROLE IF EXISTS shop_upgrade;
             CREATE ROLE shop_upgrade LOGIN PASSWORD 'fixture' CONNECTION LIMIT 2;
             GRANT shop_permesi_schema_owner TO shop_upgrade WITH INHERIT TRUE, SET TRUE;",
        )
        .execute(&mut manager)
        .await?;
    }
    let (status, messages) = postgres
        .run_script(
            "separate_owner.sql",
            "shop_permesi",
            postgres.user(),
            postgres.password(),
        )
        .await?;
    ensure!(status == 0, "{messages}");
    postgres.bootstrap_instance("shop").await
}

/// Only `separate_owner.sql` gives the tables to another role, and then the bootstrap keeps it.
#[tokio::test]
async fn bootstrap_keeps_the_owner_of_the_tables() -> Result<()> {
    let (postgres, mut admin) = cluster().await?;
    postgres.bootstrap_instance("shop").await?;
    // A role that only has the name, for example from an installation that was removed.
    sqlx::raw_sql("CREATE ROLE permesi_schema_owner NOLOGIN")
        .execute(&mut admin)
        .await?;
    let (password, _) = postgres.bootstrap_owner_passwords();
    let owner = "openbao_shop_permesi";
    let (status, messages) = postgres
        .run_script("separate_owner.sql", "shop_permesi", owner, password)
        .await?;
    ensure!(status == 0, "{messages}");
    postgres.bootstrap().await?;
    postgres.bootstrap_instance("shop").await?;
    for (database, expected) in [
        ("permesi", "openbao_permesi"),
        ("shop_permesi", "shop_permesi_schema_owner"),
    ] {
        let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db(database)).await?;
        let found: String = sqlx::query_scalar(
            "SELECT relowner::regrole::text FROM pg_class WHERE oid = 'public.users'::regclass",
        )
        .fetch_one(&mut admin)
        .await?;
        assert_eq!(found, expected, "{database}");
    }
    Ok(())
}

/// The code `PostgreSQL` refuses a statement with.
async fn refusal(session: &mut PgConnection, statement: &'static str) -> Result<String> {
    sqlx::raw_sql(statement)
        .execute(session)
        .await
        .err()
        .with_context(|| format!("{statement} was allowed"))?
        .as_database_error()
        .and_then(|error| error.code().map(std::borrow::Cow::into_owned))
        .context("the server gave no code")
}

/// Give both services of both instances the cleanup role and one login each, as OpenBao does.
async fn add_cleanup_logins(
    postgres: &PostgresContainer,
    permesi: &str,
    genesis: &str,
) -> Result<()> {
    for prefix in ["", "shop_"] {
        for (service, password) in [("permesi", permesi), ("genesis", genesis)] {
            let database = format!("{prefix}{service}");
            let owner = format!("openbao_{database}");
            for _ in 0..2 {
                let (status, messages) = postgres
                    .run_script("cleanup_role.sql", &database, &owner, password)
                    .await?;
                ensure!(status == 0, "{messages}");
            }
            // The statements of openbao/contrib/opentofu/cleanup.tf, run where OpenBao runs them.
            let connection = if service == "genesis" {
                "postgres"
            } else {
                &database
            };
            let mut manager = login(postgres, &owner, password, connection).await?;
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "CREATE ROLE {database}_job WITH LOGIN PASSWORD 'fixture' VALID UNTIL 'infinity' CONNECTION LIMIT 1;
                 GRANT {database}_cleanup TO {database}_job WITH INHERIT TRUE, SET FALSE;"
            )))
            .execute(&mut manager)
            .await?;
        }
    }
    Ok(())
}

/// Without `pg_cron` a scheduler gets a login with the role of `cleanup_role.sql`. It runs the one
/// function of its service, in its own instance, and nothing else.
#[tokio::test]
async fn cleanup_login_calls_its_function_and_nothing_else() -> Result<()> {
    let (postgres, _admin) = cluster().await?;
    postgres.bootstrap_instance("shop").await?;
    let (permesi, genesis) = postgres.bootstrap_owner_passwords();
    add_cleanup_logins(&postgres, permesi, genesis).await?;
    // The bootstrap accepts the roles and their logins, and keeps what they may do.
    postgres.bootstrap().await?;
    postgres.bootstrap_instance("shop").await?;

    for prefix in ["", "shop_"] {
        let mut owner = login(
            &postgres,
            &format!("openbao_{prefix}genesis"),
            genesis,
            &format!("{prefix}genesis"),
        )
        .await?;
        let mut job = login(
            &postgres,
            &format!("{prefix}genesis_job"),
            "fixture",
            &format!("{prefix}genesis"),
        )
        .await?;
        let days = "SELECT count(*) FROM pg_inherits WHERE inhparent = 'public.tokens'::regclass";
        let before: i64 = sqlx::query_scalar(days).fetch_one(&mut owner).await?;
        sqlx::raw_sql("SELECT public.daily_cleanup()")
            .execute(&mut job)
            .await?;
        let after: i64 = sqlx::query_scalar(days).fetch_one(&mut owner).await?;
        ensure!(after >= 3 && after >= before, "{before} then {after} days");
        for statement in [
            "SELECT public.genesis_tokens_rollover(7, 2)",
            "SELECT id FROM public.tokens",
            "INSERT INTO public.clients (name) VALUES ('x')",
            "SELECT revision FROM public.schema_revisions",
            "DROP TABLE public.tokens_default",
            "CREATE TABLE public.mine ()",
            "SET ROLE genesis_runtime",
        ] {
            assert_eq!(refusal(&mut job, statement).await?, "42501", "{statement}");
        }

        let mut owner = login(
            &postgres,
            &format!("openbao_{prefix}permesi"),
            permesi,
            &format!("{prefix}permesi"),
        )
        .await?;
        sqlx::raw_sql(
            "INSERT INTO users (email, opaque_registration_record, created_at)
                VALUES ('abandoned@example.com', '\\x00', now() - interval '40 days')",
        )
        .execute(&mut owner)
        .await?;
        let mut job = login(
            &postgres,
            &format!("{prefix}permesi_job"),
            "fixture",
            &format!("{prefix}permesi"),
        )
        .await?;
        sqlx::raw_sql("SELECT public.daily_cleanup()")
            .execute(&mut job)
            .await?;
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
            .fetch_one(&mut owner)
            .await?;
        assert_eq!(left, 0, "the abandoned account is still there");
        for statement in [
            "SELECT public.cleanup_expired_tokens()",
            "SELECT id FROM public.users",
            "DELETE FROM public.user_sessions",
            "SELECT public.sign_everybody_out(NULL)",
            "SELECT public.create_operator_link(NULL, NULL, NULL)",
            "SELECT public.maintain_email_outbox()",
            "CREATE TEMPORARY TABLE mine ()",
            "SET ROLE permesi_runtime",
        ] {
            assert_eq!(refusal(&mut job, statement).await?, "42501", "{statement}");
        }
        for other in ["postgres", "genesis", "shop_genesis"] {
            ensure!(
                login(&postgres, &format!("{prefix}permesi_job"), "fixture", other)
                    .await
                    .is_err(),
                "a cleanup login reached {other}"
            );
        }
    }
    Ok(())
}

/// The cleanup role belongs to one service of one instance. A role of that name that somebody else
/// holds, or that may do something else already, is not taken over.
#[tokio::test]
async fn cleanup_role_refuses_what_somebody_else_holds() -> Result<()> {
    let (postgres, mut admin) = cluster().await?;
    postgres.bootstrap_instance("shop").await?;
    let (permesi, genesis) = postgres.bootstrap_owner_passwords();
    let mut other = login(&postgres, "openbao_genesis", genesis, "postgres").await?;
    sqlx::raw_sql("CREATE ROLE shop_permesi_cleanup NOLOGIN")
        .execute(&mut other)
        .await?;
    let owner = "openbao_shop_permesi";
    for (user, password) in [(postgres.user(), postgres.password()), (owner, permesi)] {
        let (status, messages) = postgres
            .run_script("cleanup_role.sql", "shop_permesi", user, password)
            .await?;
        ensure!(
            status != 0 && messages.contains("Somebody else holds"),
            "{user}: {messages}"
        );
    }
    // The bootstrap refuses it too, if an administrator passed the role on.
    sqlx::raw_sql("GRANT shop_permesi_cleanup TO openbao_shop_permesi WITH ADMIN TRUE")
        .execute(&mut admin)
        .await?;
    ensure!(postgres.bootstrap_instance("shop").await.is_err());
    sqlx::raw_sql("DROP ROLE shop_permesi_cleanup")
        .execute(&mut admin)
        .await?;

    // Rights elsewhere, on another object, or more than needed on the right one.
    for (database, right) in [
        ("permesi", "SELECT ON public.users"),
        ("shop_permesi", "INSERT ON public.users"),
        ("shop_permesi", "CREATE ON DATABASE shop_permesi"),
        ("shop_permesi", "CREATE ON SCHEMA public"),
        ("postgres", "CONNECT ON DATABASE shop_genesis"),
    ] {
        let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db(database)).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE shop_permesi_cleanup NOLOGIN; GRANT {right} TO shop_permesi_cleanup"
        )))
        .execute(&mut admin)
        .await?;
        let (status, messages) = postgres
            .run_script("cleanup_role.sql", "shop_permesi", owner, permesi)
            .await?;
        ensure!(
            status != 0 && messages.contains("already has other rights"),
            "{right}: {messages}"
        );
        sqlx::raw_sql("DROP OWNED BY shop_permesi_cleanup; DROP ROLE shop_permesi_cleanup")
            .execute(&mut admin)
            .await?;
    }
    let (status, messages) = postgres
        .run_script("cleanup_role.sql", "shop_permesi", owner, permesi)
        .await?;
    ensure!(status == 0, "{messages}");
    postgres.bootstrap_instance("shop").await
}

/// Before `cleanup_role.sql` existed, OpenBao could make an ordinary login with this name.
#[tokio::test]
async fn bootstrap_accepts_a_service_login_named_cleanup() -> Result<()> {
    let (postgres, _admin) = cluster().await?;
    let (permesi, _) = postgres.bootstrap_owner_passwords();
    let mut manager = login(&postgres, "openbao_permesi", permesi, "permesi").await?;
    sqlx::raw_sql(
        "CREATE ROLE permesi_cleanup LOGIN PASSWORD 'fixture'; GRANT permesi_runtime TO permesi_cleanup",
    )
    .execute(&mut manager)
    .await?;
    postgres.bootstrap().await
}

/// A run that finds another one at work is a failed run, also after the tables changed their owner.
#[tokio::test]
async fn daily_cleanup_fails_while_another_one_runs() -> Result<()> {
    let (postgres, _admin) = cluster().await?;
    postgres.bootstrap_instance("shop").await?;
    let (permesi, genesis) = postgres.bootstrap_owner_passwords();
    let (status, messages) = postgres
        .run_script("separate_owner.sql", "permesi", "openbao_permesi", permesi)
        .await?;
    ensure!(status == 0, "{messages}");
    add_cleanup_logins(&postgres, permesi, genesis).await?;
    let mut job = login(&postgres, "permesi_job", "fixture", "permesi").await?;
    let daily = "SELECT public.daily_cleanup()";
    sqlx::raw_sql(daily).execute(&mut job).await?;

    let mut owner = login(&postgres, "openbao_genesis", genesis, "genesis").await?;
    let mut job = login(&postgres, "genesis_job", "fixture", "genesis").await?;
    let lock = "SELECT pg_advisory_lock(hashtext('genesis_tokens_rollover'))";
    sqlx::raw_sql(lock).execute(&mut owner).await?;
    assert_eq!(refusal(&mut job, daily).await?, "55P03");
    sqlx::raw_sql("SELECT pg_advisory_unlock_all()")
        .execute(&mut owner)
        .await?;
    sqlx::raw_sql(daily).execute(&mut job).await?;
    let runtime: bool = sqlx::query_scalar(
        "SELECT has_function_privilege('genesis_runtime', 'public.daily_cleanup()', 'EXECUTE')",
    )
    .fetch_one(&mut owner)
    .await?;
    ensure!(!runtime, "the running service may start the cleanup");
    Ok(())
}

/// How an owner's attempt to end every session of `user` ends.
async fn terminate(owner: &mut PgConnection, user: &str) -> Result<bool> {
    let ended = sqlx::query_scalar::<_, bool>(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1",
    )
    .bind(user)
    .fetch_all(owner)
    .await;
    match ended {
        Ok(ended) => Ok(!ended.is_empty() && ended.iter().all(|ended| *ended)),
        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some("42501") => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// `OpenBao` revokes a login by ending its sessions and dropping it. An owner can do that to the
/// logins it created and to nothing else of the cluster.
#[tokio::test]
async fn an_owner_ends_only_the_sessions_of_its_own_instance() -> Result<()> {
    let (postgres, _admin) = cluster().await?;
    postgres.bootstrap_instance("shop").await?;
    let (password, _) = postgres.bootstrap_owner_passwords();
    let mut first = login(&postgres, "openbao_permesi", password, "postgres").await?;
    let mut shop = login(&postgres, "openbao_shop_permesi", password, "postgres").await?;
    for (owner, prefix) in [(&mut first, ""), (&mut shop, "shop_")] {
        // The statements of openbao/contrib/opentofu/databases.tf.
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE {prefix}lease WITH LOGIN PASSWORD 'fixture' VALID UNTIL 'infinity';
             GRANT {prefix}permesi_runtime TO {prefix}lease;"
        )))
        .execute(&mut *owner)
        .await?;
    }
    let mut first_session = login(&postgres, "lease", "fixture", "permesi").await?;
    let mut shop_session = login(&postgres, "shop_lease", "fixture", "shop_permesi").await?;

    // Neither the other instance nor the administrator.
    for foreign in ["shop_lease", "openbao_shop_permesi", postgres.user()] {
        ensure!(!terminate(&mut first, foreign).await?, "ended {foreign}");
    }
    ensure!(!terminate(&mut shop, "lease").await?, "ended the first");
    for session in [&mut first_session, &mut shop_session] {
        sqlx::query("SELECT 1").execute(session).await?;
    }
    // Inheriting the rights of a login does not allow becoming it.
    let become_it = sqlx::raw_sql("SET ROLE lease").execute(&mut first).await;
    ensure!(become_it.is_err(), "the owner became a service login");

    ensure!(terminate(&mut first, "lease").await?, "own session kept");
    let ended = sqlx::query("SELECT 1").execute(&mut first_session).await;
    ensure!(ended.is_err(), "the revoked session still works");
    sqlx::raw_sql("REVOKE permesi_runtime FROM lease; DROP ROLE lease")
        .execute(&mut first)
        .await?;
    sqlx::query("SELECT 1").execute(&mut shop_session).await?;
    // Leases of a running service do not stop a repeated bootstrap.
    postgres.bootstrap_instance("shop").await?;
    Ok(())
}

/// An instance that uses up its connections must leave the others alone, and may not raise its
/// own limit through the credentials its service has.
#[tokio::test]
async fn a_full_instance_leaves_the_other_one_working() -> Result<()> {
    let (postgres, mut admin) = cluster().await?;
    postgres.bootstrap_instance("shop").await?;
    let limits: Vec<(String, i32)> = sqlx::query_as(
        "SELECT datname::text, datconnlimit FROM pg_database WHERE datname ~ '(permesi|genesis)$' ORDER BY 1",
    )
    .fetch_all(&mut admin)
    .await?;
    let expected = [
        ("genesis", 32),
        ("permesi", 48),
        ("shop_genesis", 32),
        ("shop_permesi", 48),
    ];
    ensure!(
        limits == expected.map(|(name, limit)| (name.to_owned(), limit)),
        "{limits:?}"
    );
    sqlx::raw_sql(
        "ALTER DATABASE shop_permesi CONNECTION LIMIT 3;
         CREATE ROLE first_login LOGIN PASSWORD 'fixture'; GRANT permesi_runtime TO first_login;
         CREATE ROLE shop_login LOGIN PASSWORD 'fixture'; GRANT shop_permesi_runtime TO shop_login",
    )
    .execute(&mut admin)
    .await?;
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(login(&postgres, "shop_login", "fixture", "shop_permesi").await?);
    }
    let refused = login(&postgres, "shop_login", "fixture", "shop_permesi")
        .await
        .err()
        .context("the limit did not hold")?
        .downcast::<sqlx::Error>()?;
    let code = refused
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::code);
    ensure!(code.as_deref() == Some("53300"), "{refused}");
    let raised = sqlx::raw_sql("ALTER DATABASE shop_permesi CONNECTION LIMIT -1")
        .execute(held.first_mut().context("session")?)
        .await;
    ensure!(raised.is_err(), "a service login raised its limit");
    let mut other = login(&postgres, "first_login", "fixture", "permesi").await?;
    sqlx::query("SELECT count(*) FROM users")
        .execute(&mut other)
        .await?;
    Ok(())
}

/// The schema grants access to the runtime role the database is named after. In a renamed
/// database that would be the first instance's, so it is refused and nothing is granted.
#[tokio::test]
async fn schema_never_grants_one_instance_to_the_runtime_of_another() -> Result<()> {
    let (postgres, mut admin) = cluster().await?;
    postgres.bootstrap_instance("shop").await?;
    sqlx::query("ALTER DATABASE shop_permesi RENAME TO restored")
        .execute(&mut admin)
        .await?;
    // The first table the schema would create.
    sqlx::raw_sql("DROP TABLE schema_revisions")
        .execute(&mut PgConnection::connect(&postgres.admin_dsn_for_db("restored")).await?)
        .await?;
    let (password, _) = postgres.bootstrap_owner_passwords();
    let (_, said) = postgres
        .run_script(
            "02_permesi.sql",
            "restored",
            "openbao_shop_permesi",
            password,
        )
        .await?;
    ensure!(said.contains("does not belong to the instance"), "{said}");
    let tables: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class WHERE relname = 'schema_revisions' AND relkind = 'r'",
    )
    .fetch_one(&mut PgConnection::connect(&postgres.admin_dsn_for_db("restored")).await?)
    .await?;
    ensure!(tables == 0, "the refused schema left tables behind");
    // A copy restored without its owner says nothing about whose it is.
    sqlx::raw_sql("REASSIGN OWNED BY openbao_shop_permesi TO postgres")
        .execute(&mut PgConnection::connect(&postgres.admin_dsn_for_db("restored")).await?)
        .await?;
    let (code, said) = postgres
        .run_script(
            "upgrade_permesi.sql",
            "restored",
            postgres.user(),
            postgres.password(),
        )
        .await?;
    ensure!(
        code == 3 && said.contains("does not belong to the instance"),
        "{said}"
    );
    let reachable: bool =
        sqlx::query_scalar("SELECT has_database_privilege('permesi_runtime','restored','CONNECT')")
            .fetch_one(&mut admin)
            .await?;
    ensure!(!reachable, "the first instance can connect");
    Ok(())
}

/// An extension that another role installed is not the owner's to change. Trying it anyway would
/// print a warning for every column, among which one that matters is lost.
#[tokio::test]
async fn upgrade_is_quiet_when_another_role_installed_an_extension() -> Result<()> {
    let (postgres, _admin) = cluster().await?;
    let (permesi, genesis) = postgres.bootstrap_owner_passwords();
    for (database, password) in [("permesi", permesi), ("genesis", genesis)] {
        let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db(database)).await?;
        sqlx::raw_sql("CREATE EXTENSION pg_stat_statements")
            .execute(&mut admin)
            .await?;
        // Rights that somebody gave by hand on a table of the schema still go away.
        let table = if database == "permesi" {
            "users"
        } else {
            "clients"
        };
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "GRANT TRUNCATE ON {table} TO PUBLIC"
        )))
        .execute(&mut admin)
        .await?;
        let owner = format!("openbao_{database}");
        let upgrade = format!("upgrade_{database}.sql");
        let (code, said) = postgres
            .run_script(&upgrade, database, &owner, password)
            .await?;
        ensure!(code == 0 && !said.contains("WARNING"), "{database}: {said}");
        let open: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT has_table_privilege('{database}_runtime','{table}','TRUNCATE')"
        )))
        .fetch_one(&mut admin)
        .await?;
        ensure!(!open, "{database}: a stray right survived");
    }
    Ok(())
}

/// Installations from before instances had names may call the owner of `permesi` anything, but
/// not the owner of another instance.
#[tokio::test]
async fn upgrade_accepts_a_renamed_owner_of_the_first_instance_only() -> Result<()> {
    let (postgres, mut admin) = cluster().await?;
    let (password, _) = postgres.bootstrap_owner_passwords();
    for (from, to, code) in [
        ("openbao_permesi", "my_owner", 0),
        ("my_owner", "openbao_shop_permesi", 3),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER ROLE {from} RENAME TO {to}"
        )))
        .execute(&mut admin)
        .await?;
        let (found, said) = postgres.upgrade_permesi(to, password).await?;
        ensure!(found == code, "{to}: {said}");
    }
    Ok(())
}

#[tokio::test]
async fn bootstrap_refuses_unsafe_and_taken_names_before_it_creates_anything() -> Result<()> {
    let (postgres, mut admin) = cluster().await?;
    sqlx::raw_sql("CREATE DATABASE taken_genesis")
        .execute(&mut admin)
        .await?;
    sqlx::raw_sql("CREATE ROLE openbao_draft_permesi LOGIN CREATEROLE")
        .execute(&mut admin)
        .await?;
    sqlx::raw_sql("CREATE DATABASE draft_permesi OWNER openbao_draft_permesi")
        .execute(&mut admin)
        .await?;
    sqlx::raw_sql("CREATE ROLE openbao_held_permesi LOGIN CREATEROLE; CREATE ROLE a_group; GRANT a_group TO openbao_held_permesi")
        .execute(&mut admin)
        .await?;
    sqlx::raw_sql("CREATE DATABASE held_permesi OWNER openbao_held_permesi")
        .execute(&mut admin)
        .await?;
    sqlx::raw_sql(
        "CREATE ROLE used_permesi_runtime; CREATE ROLE somebody LOGIN;
         GRANT used_permesi_runtime TO somebody;
         CREATE ROLE openbao_strong_permesi LOGIN CREATEROLE CREATEDB;
         CREATE ROLE openbao_inside_genesis LOGIN CREATEROLE; GRANT somebody TO openbao_inside_genesis;
         CREATE ROLE draft_permesi_runtime; GRANT somebody TO draft_permesi_runtime;
         CREATE ROLE owning_permesi_runtime; GRANT CONNECT ON DATABASE genesis TO owning_permesi_runtime",
    )
    .execute(&mut admin)
    .await?;
    let objects = "SELECT rolname::text FROM pg_roles UNION ALL SELECT datname::text FROM pg_database ORDER BY 1";
    let before: Vec<String> = sqlx::query_scalar(objects).fetch_all(&mut admin).await?;
    for name in [
        "pg",
        "permesi",
        "genesis",
        "openbao",
        "root",
        "a_b",
        "Shop",
        "1shop",
        "shop-1",
        "a'b",
        "seventeenletters1",
        "taken",
        "used",
        "default",
        "strong",
        "owning",
        "inside",
        "draft",
        "held",
    ] {
        ensure!(
            postgres.bootstrap_instance(name).await.is_err(),
            "{name} was accepted"
        );
    }
    let after: Vec<String> = sqlx::query_scalar(objects).fetch_all(&mut admin).await?;
    ensure!(before == after, "a refused bootstrap created something");
    Ok(())
}

/// The way from 0.6 to 0.7.0 in SETUP.md: the Permesi database is replaced by an empty one that
/// its owner gets at once, for the first instance and for a named one. Genesis keeps its data.
#[tokio::test]
async fn an_emptied_permesi_database_is_set_up_again() -> Result<()> {
    let (postgres, mut admin) = cluster().await?;
    postgres.bootstrap_instance("shop").await?;
    for prefix in ["", "shop_"] {
        let mut permesi =
            PgConnection::connect(&postgres.admin_dsn_for_db(&format!("{prefix}permesi"))).await?;
        let mut genesis =
            PgConnection::connect(&postgres.admin_dsn_for_db(&format!("{prefix}genesis"))).await?;
        sqlx::query("DROP TABLE application_users")
            .execute(&mut permesi)
            .await?;
        sqlx::query("INSERT INTO clients (name, is_reserved) VALUES ('Permesi web', false)")
            .execute(&mut genesis)
            .await?;
        let bootstrap = async || {
            if prefix.is_empty() {
                postgres.bootstrap().await
            } else {
                postgres.bootstrap_instance("shop").await
            }
        };
        ensure!(bootstrap().await.is_err(), "0.6 cannot be taken over");
        for statement in [
            format!("DROP DATABASE {prefix}permesi WITH (FORCE)"),
            format!("CREATE DATABASE {prefix}permesi OWNER openbao_{prefix}permesi"),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(statement))
                .execute(&mut admin)
                .await?;
        }
        bootstrap().await?;
        let mut permesi =
            PgConnection::connect(&postgres.admin_dsn_for_db(&format!("{prefix}permesi"))).await?;
        let users: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM users WHERE to_regclass('application_users') IS NOT NULL",
        )
        .fetch_one(&mut permesi)
        .await?;
        let web: i64 =
            sqlx::query_scalar("SELECT count(*) FROM clients WHERE name = 'Permesi web'")
                .fetch_one(&mut genesis)
                .await?;
        ensure!((users, web) == (0, 1), "{prefix}: {users} {web}");
    }
    Ok(())
}
