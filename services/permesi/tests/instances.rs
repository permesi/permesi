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
