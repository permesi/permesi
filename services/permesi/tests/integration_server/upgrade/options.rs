//! The options of the two upgrades, and what they say when something else uses the tables.

use super::{
    CONTENT, GENESIS_OWNER, OWNER, definitions, dsn_of, genesis_target, history, releases, target,
    used,
};
use anyhow::{Context, Result, ensure};
use sqlx::{Connection, PgConnection};
use test_support::{TestNetwork, postgres::PostgresContainer};

/// One of the two databases with its upgrade.
struct Database<'a> {
    postgres: &'a PostgresContainer,
    name: &'static str,
    owner: &'static str,
    password: &'a str,
    admin: PgConnection,
}

/// Everything that an upgrade could change in a database.
type Contents = (Vec<String>, String, (Vec<String>, Vec<String>));

impl<'a> Database<'a> {
    async fn open(
        postgres: &'a PostgresContainer,
        name: &'static str,
        owner: &'static str,
        password: &'a str,
    ) -> Result<Self> {
        let admin = PgConnection::connect(&postgres.admin_dsn_for_db(name)).await?;
        Ok(Self {
            postgres,
            name,
            owner,
            password,
            admin,
        })
    }

    async fn contents(&mut self) -> Result<Contents> {
        Ok((
            definitions(&mut self.admin).await?,
            sqlx::query_scalar(CONTENT)
                .fetch_one(&mut self.admin)
                .await?,
            history(&mut self.admin).await?,
        ))
    }

    /// Runs the upgrade with these options, which has to end like this and to change nothing.
    async fn changes_nothing(
        &mut self,
        options: &[&str],
        status: i64,
        expected: &str,
    ) -> Result<String> {
        let before = self.contents().await?;
        let file = format!("upgrade_{}.sql", self.name);
        let (ended, output, messages) = self
            .postgres
            .run_script_with(options, &file, self.name, self.owner, self.password)
            .await?;
        let said = format!("{output}{messages}");
        ensure!(
            ended == status && said.contains(expected),
            "{} {options:?} ended with {ended}, without {expected:?}: {said}",
            self.name
        );
        ensure!(
            self.contents().await? == before,
            "{} {options:?} changed something",
            self.name
        );
        Ok(said)
    }
}

#[tokio::test]
async fn upgrade_trial_reports_and_changes_nothing() -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade-trial");
    let release = releases::oldest()?;
    let postgres = used(network.name(), release, "https://issuer.example").await?;
    let (permesi, genesis) = postgres.bootstrap_owner_passwords();
    let mut permesi = Database::open(&postgres, "permesi", OWNER, permesi).await?;
    let mut genesis = Database::open(&postgres, "genesis", GENESIS_OWNER, genesis).await?;

    let steps = format!("from revision {} to {}", release.revision, target()?);
    let said = permesi.changes_nothing(&["trial=on"], 0, &steps).await?;
    for part in [
        "New tables: application_machine",
        "user_sessions.from_origin",
        "user_sessions.proved_at",
        "This was a trial",
    ] {
        ensure!(said.contains(part), "{part} is missing: {said}");
    }
    let steps = format!("from revision none to {}", genesis_target()?);
    genesis.changes_nothing(&["trial=on"], 0, &steps).await?;

    for database in [&mut permesi, &mut genesis] {
        // A word that nobody understands must not start a real upgrade.
        database
            .changes_nothing(&["trial=perhaps"], 3, "invalid input syntax")
            .await?;
        database
            .changes_nothing(&["time_limit=soon"], 3, "transaction_timeout")
            .await?;
        database
            .changes_nothing(&["time_limit=1ms"], 2, "due to transaction timeout")
            .await?;
    }

    // While the service runs, a trial takes no lock that it would notice.
    for (database, service) in [(&mut permesi, "Permesi"), (&mut genesis, "Genesis")] {
        let (name, login) = (database.name, format!("replica_{}", database.name));
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE {login} LOGIN PASSWORD 'synthetic' IN ROLE {name}_runtime"
        )))
        .execute(&mut database.admin)
        .await?;
        let mut replica =
            PgConnection::connect(&dsn_of(&postgres, name, &login, "synthetic")).await?;
        let mut reading = replica.begin().await?;
        sqlx::query("SELECT FROM schema_revisions")
            .execute(&mut *reading)
            .await
            .ok();
        database
            .changes_nothing(&["trial=on"], 0, &format!("{service} is connected, so"))
            .await?;
        database
            .changes_nothing(&[], 3, "stop every replica first")
            .await?;
    }
    Ok(())
}

#[tokio::test]
async fn upgrade_names_who_uses_a_table() -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade-blocked");
    let postgres = used(
        network.name(),
        releases::newest()?,
        "https://issuer.example",
    )
    .await?;
    let (permesi, genesis) = postgres.bootstrap_owner_passwords();
    // Here the sequences of every table exist already, and a trial must not move them either.
    for (name, owner, password) in [
        ("permesi", OWNER, permesi),
        ("genesis", GENESIS_OWNER, genesis),
    ] {
        Database::open(&postgres, name, owner, password)
            .await?
            .changes_nothing(&["trial=on"], 0, "This was a trial")
            .await?;
    }
    for (name, owner, password, table) in [
        ("permesi", OWNER, permesi, "user_sessions"),
        ("genesis", GENESIS_OWNER, genesis, "tokens"),
    ] {
        let mut database = Database::open(&postgres, name, owner, password).await?;
        let mut other = PgConnection::connect(&format!(
            "{}&application_name=nightly-backup",
            postgres.admin_dsn_for_db(name)
        ))
        .await?;
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut other)
            .await?;
        let who = format!("process {pid} of postgres (nightly-backup)");
        for (lock, says) in [
            (
                format!("LOCK TABLE {table} IN ACCESS SHARE MODE"),
                format!("The table {table} is in use by {who}"),
            ),
            (
                format!(
                    "SELECT pg_advisory_xact_lock(hashtext('{name}-schema-bootstrap')::bigint)"
                ),
                format!("Another upgrade works on this database: {who}"),
            ),
        ] {
            let mut held = other.begin().await?;
            sqlx::raw_sql(sqlx::AssertSqlSafe(lock))
                .execute(&mut *held)
                .await?;
            let said = database
                .changes_nothing(&[], 3, &says)
                .await
                .context("a lock is held")?;
            ensure!(!said.contains("SELECT pg_advisory"), "{said}");
            held.rollback().await?;
        }
    }
    Ok(())
}

/// The cleanup would delete these sessions. `slow` holds up the final check, which adds such accounts.
const TRAPS: &str = "
INSERT INTO user_sessions (user_id, session_hash, created_at, expires_at)
    SELECT id, sha256('expired'), now() - INTERVAL '60 days', now() - INTERVAL '30 days' FROM users LIMIT 1;
CREATE FUNCTION touched() RETURNS trigger LANGUAGE plpgsql AS
    'BEGIN RAISE EXCEPTION ''a real row was deleted''; END';
CREATE TRIGGER touched BEFORE DELETE ON user_sessions FOR EACH ROW
    WHEN (OLD.session_hash = sha256('expired')) EXECUTE FUNCTION touched();
CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN PERFORM pg_sleep(60); RETURN NEW; END';
CREATE TRIGGER slow BEFORE INSERT ON users FOR EACH ROW
    WHEN (NEW.email LIKE 'containment-schema-%') EXECUTE FUNCTION slow()";

/// Everything was changed already when the time is up. Without the delay the same upgrade works, and
/// its final check leaves the operator's expired rows to the daily cleanup.
#[tokio::test]
async fn upgrade_at_its_time_limit_leaves_nothing_behind() -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade-limit");
    let release = releases::oldest()?;
    let postgres = used(network.name(), release, "https://issuer.example").await?;
    let (password, _) = postgres.bootstrap_owner_passwords();
    let mut database = Database::open(&postgres, "permesi", OWNER, password).await?;
    sqlx::raw_sql(TRAPS).execute(&mut database.admin).await?;
    let said = database
        .changes_nothing(&["time_limit=15s"], 2, "due to transaction timeout")
        .await?;
    ensure!(
        said.contains("verify_permesi.sql"),
        "the time ended before the final check: {said}"
    );

    sqlx::raw_sql("DROP TRIGGER slow ON users")
        .execute(&mut database.admin)
        .await?;
    let (status, messages) = postgres.upgrade_permesi(OWNER, password).await?;
    ensure!(status == 0, "{messages}");
    sqlx::raw_sql("DROP TRIGGER touched ON user_sessions")
        .execute(&mut database.admin)
        .await?;
    // Outside of an upgrade the check runs the real cleanup, here on the upgraded tables.
    let (status, messages) = postgres
        .run_script("verify_permesi.sql", "permesi", OWNER, password)
        .await?;
    ensure!(status == 0, "{messages}");
    Ok(())
}
