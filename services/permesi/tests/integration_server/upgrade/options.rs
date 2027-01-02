//! The trials and options of the two upgrades, and what they say when something else uses the tables.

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
        let file = format!("upgrade_{}.sql", self.name);
        self.runs(&file, options, status, expected).await
    }

    /// The same for the trial of the upgrade.
    async fn tries(&mut self, options: &[&str], status: i64, expected: &str) -> Result<String> {
        let file = format!("try_upgrade_{}.sql", self.name);
        self.runs(&file, options, status, expected).await
    }

    async fn runs(
        &mut self,
        file: &str,
        options: &[&str],
        status: i64,
        expected: &str,
    ) -> Result<String> {
        let before = self.contents().await?;
        let (ended, output, messages) = self
            .postgres
            .run_script_with(options, file, self.name, self.owner, self.password)
            .await?;
        let said = format!("{output}{messages}");
        ensure!(
            ended == status && said.contains(expected),
            "{file} {options:?} ended with {ended}, without {expected:?}: {said}"
        );
        ensure!(
            self.contents().await? == before,
            "{file} {options:?} changed something"
        );
        Ok(said)
    }
}

const FULL: &str = "THIS WAS A FULL TRIAL";
const FIRST_CHECKS: &str = "ONLY THE FIRST CHECKS RAN";

#[tokio::test]
async fn upgrade_trial_reports_and_changes_nothing() -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade-trial");
    let release = releases::oldest()?;
    let postgres = used(network.name(), release, "https://issuer.example").await?;
    let (permesi, genesis) = postgres.bootstrap_owner_passwords();
    let mut permesi = Database::open(&postgres, "permesi", OWNER, permesi).await?;
    let mut genesis = Database::open(&postgres, "genesis", GENESIS_OWNER, genesis).await?;

    let steps = format!("from revision {} to {}", release.revision, target()?);
    let said = permesi.tries(&["offline=yes"], 0, &steps).await?;
    for part in [
        "New tables: application_machine",
        "user_sessions.from_origin",
        "user_sessions.proved_at",
        FULL,
    ] {
        ensure!(said.contains(part), "{part} is missing: {said}");
    }
    let steps = format!("from revision none to {}", genesis_target()?);
    let said = genesis.tries(&["offline=yes"], 0, &steps).await?;
    ensure!(said.contains(FULL), "{said}");

    for database in [&mut permesi, &mut genesis] {
        // Whoever asks the real upgrade for a trial must not get an upgrade.
        database
            .changes_nothing(&["trial=on"], 3, "There is no option trial")
            .await?;
        database
            .changes_nothing(&["offline=yes"], 3, "belongs to a trial")
            .await?;
        database
            .changes_nothing(&["time_limit=soon"], 3, "transaction_timeout")
            .await?;
        database
            .changes_nothing(&["time_limit=1ms"], 2, "due to transaction timeout")
            .await?;
        // A trial that fails may not look like one that worked.
        database
            .tries(
                &["offline=yes", "time_limit=1ms"],
                2,
                "due to transaction timeout",
            )
            .await?;
    }
    Ok(())
}

/// Without the exact option a trial stays away from the tables, whether the service is connected or not.
#[tokio::test]
async fn upgrade_trial_makes_only_the_first_checks_by_default() -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade-first-checks");
    let release = releases::oldest()?;
    let postgres = used(network.name(), release, "https://issuer.example").await?;
    let (permesi, genesis) = postgres.bootstrap_owner_passwords();
    for (name, owner, password, table) in [
        ("permesi", OWNER, permesi, "users"),
        ("genesis", GENESIS_OWNER, genesis, "tokens"),
    ] {
        let mut database = Database::open(&postgres, name, owner, password).await?;
        // The service writes, seen here as somebody who isn't the service.
        let mut other = PgConnection::connect(&postgres.admin_dsn_for_db(name)).await?;
        let mut writing = other.begin().await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "LOCK TABLE {table} IN ROW EXCLUSIVE MODE"
        )))
        .execute(&mut *writing)
        .await?;
        for options in [
            &[][..],
            &["ofline=yes"],
            &["offline=ja"],
            &["offline=YES"],
            &["offline="],
            &["trail=on"],
        ] {
            let said = database.tries(options, 0, FIRST_CHECKS).await?;
            ensure!(!said.contains(FULL), "{said}");
        }
        database
            .tries(&["offline=yes"], 3, &format!("The table {table} is in use"))
            .await?;
        writing.rollback().await?;

        let login = format!("replica_{name}");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE {login} LOGIN PASSWORD 'synthetic' IN ROLE {name}_runtime"
        )))
        .execute(&mut database.admin)
        .await?;
        let _replica = PgConnection::connect(&dsn_of(&postgres, name, &login, "synthetic")).await?;
        database.tries(&[], 0, FIRST_CHECKS).await?;
        database
            .tries(&["offline=yes"], 3, "stop every replica first")
            .await?;
    }
    Ok(())
}

/// Tables with names that mean something to a pattern, to SQL or to `psql`.
const ODD_TABLES: &str = r#"
SET ROLE openbao_permesi;
CREATE TABLE "["();
CREATE TABLE "users("();
CREATE TABLE "public.users"();
CREATE TABLE "a ""b"" 'c'"();
CREATE TABLE "back\slash\"();
CREATE TABLE "%I $$ :mode"();
CREATE TABLE "line
permesi-upgrade: service-connected"();
CREATE SEQUENCE "odd ""[.\";
RESET ROLE"#;

#[tokio::test]
async fn upgrade_keeps_tables_with_odd_names() -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade-odd-names");
    let release = releases::oldest()?;
    let postgres = used(network.name(), release, "https://issuer.example").await?;
    let (password, _) = postgres.bootstrap_owner_passwords();
    let mut database = Database::open(&postgres, "permesi", OWNER, password).await?;
    sqlx::raw_sql(ODD_TABLES)
        .execute(&mut database.admin)
        .await?;
    database.tries(&["offline=yes"], 0, FULL).await?;

    let (status, messages) = postgres.upgrade_permesi(OWNER, password).await?;
    ensure!(status == 0, "{messages}");
    let kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename ~ '[^a-z0-9_]'",
    )
    .fetch_one(&mut database.admin)
    .await?;
    ensure!(kept == 7, "{kept} of the added tables are left");
    Ok(())
}

/// A program that repeats the upgrade finds one whole line, which no name can imitate.
#[tokio::test]
async fn upgrade_says_in_one_line_that_the_service_is_connected() -> Result<()> {
    const SIGNAL: &str = "permesi-upgrade: service-connected";
    let network = TestNetwork::new("permesi-upgrade-signal");
    let postgres = used(
        network.name(),
        releases::newest()?,
        "https://issuer.example",
    )
    .await?;
    let (password, genesis) = postgres.bootstrap_owner_passwords();
    let mut database = Database::open(&postgres, "permesi", OWNER, password).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET ROLE openbao_permesi; CREATE TABLE \"a\n{SIGNAL}\nb\"(); RESET ROLE"
    )))
    .execute(&mut database.admin)
    .await?;
    let mut other = PgConnection::connect(&format!(
        "{}&application_name=x%0A{}%0Ay",
        postgres.admin_dsn_for_db("permesi"),
        SIGNAL.replace(' ', "%20")
    ))
    .await?;
    let mut held = other.begin().await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "LOCK TABLE \"a\n{SIGNAL}\nb\" IN ACCESS SHARE MODE"
    )))
    .execute(&mut *held)
    .await?;
    let said = database.changes_nothing(&[], 3, "is in use by").await?;
    ensure!(!said.lines().any(|line| line == SIGNAL), "{said}");
    ensure!(said.contains("\\x0a"), "the names are not escaped: {said}");
    held.rollback().await?;

    let mut genesis = Database::open(&postgres, "genesis", GENESIS_OWNER, genesis).await?;
    for database in [&mut database, &mut genesis] {
        let (name, login) = (database.name, format!("replica_{}", database.name));
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "CREATE ROLE {login} LOGIN PASSWORD 'synthetic' IN ROLE {name}_runtime"
        )))
        .execute(&mut database.admin)
        .await?;
        let _replica = PgConnection::connect(&dsn_of(&postgres, name, &login, "synthetic")).await?;
        let said = database
            .changes_nothing(&[], 3, "stop every replica first")
            .await?;
        let signal = format!("{name}-upgrade: service-connected");
        ensure!(said.lines().any(|line| line == signal), "{said}");
    }
    Ok(())
}

/// Sequences that the checks of an upgrade move, because every new account takes a number.
const ADDED_SEQUENCES: &str = "
CREATE SCHEMA audit;
CREATE SEQUENCE audit.theirs;
CREATE SEQUENCE audit.ours;
ALTER SEQUENCE audit.ours OWNER TO openbao_permesi;
GRANT USAGE ON SCHEMA audit TO PUBLIC;
GRANT ALL ON SEQUENCE audit.theirs TO PUBLIC;
ALTER TABLE users ADD theirs BIGINT DEFAULT nextval('audit.theirs'),
    ADD ours BIGINT DEFAULT nextval('audit.ours')";

async fn added_sequences(admin: &mut PgConnection) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT concat_ws(' ', sequencename, last_value) FROM pg_sequences
         WHERE schemaname = 'audit' ORDER BY 1",
    )
    .fetch_all(admin)
    .await?)
}

#[tokio::test]
async fn upgrade_trial_refuses_sequences_that_it_cannot_set_back() -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade-sequences");
    let release = releases::oldest()?;
    let postgres = used(network.name(), release, "https://issuer.example").await?;
    let (password, _) = postgres.bootstrap_owner_passwords();
    let mut database = Database::open(&postgres, "permesi", OWNER, password).await?;
    sqlx::raw_sql(ADDED_SEQUENCES)
        .execute(&mut database.admin)
        .await?;
    let before = added_sequences(&mut database.admin).await?;

    let refusal = "could move sequences that it cannot set back: audit.theirs. On";
    database.tries(&["offline=yes"], 3, refusal).await?;
    database.tries(&[], 0, FIRST_CHECKS).await?;
    sqlx::raw_sql("ALTER SEQUENCE audit.theirs OWNER TO openbao_permesi")
        .execute(&mut database.admin)
        .await?;
    database.tries(&["offline=yes"], 0, FULL).await?;
    ensure!(
        added_sequences(&mut database.admin).await? == before,
        "a trial moved a sequence"
    );

    // They are no reason to refuse the real upgrade.
    sqlx::raw_sql("ALTER SEQUENCE audit.theirs OWNER TO postgres")
        .execute(&mut database.admin)
        .await?;
    let (status, messages) = postgres.upgrade_permesi(OWNER, password).await?;
    ensure!(status == 0, "{messages}");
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
            .tries(&["offline=yes"], 0, FULL)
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

/// The cleanup would delete this session and this mail. `slow` holds up the final check, which adds such accounts.
const TRAPS: &str = "
INSERT INTO user_sessions (user_id, session_hash, created_at, expires_at)
    SELECT id, sha256('expired'), now() - INTERVAL '60 days', now() - INTERVAL '30 days' FROM users LIMIT 1;
CREATE FUNCTION touched() RETURNS trigger LANGUAGE plpgsql AS
    'BEGIN RAISE EXCEPTION ''a real row was deleted''; END';
CREATE TRIGGER touched BEFORE DELETE ON user_sessions FOR EACH ROW
    WHEN (OLD.session_hash = sha256('expired')) EXECUTE FUNCTION touched();
SET session_replication_role = replica;
INSERT INTO email_outbox (id, to_email, purpose, user_id, user_revision, deliver_by, message_id,
        status, outcome, created_at, terminal_at)
    SELECT uuidv4(), 'old@example.com', 'verify_email', id, uuidv4(), now() - INTERVAL '9 days', '<old@example.com>',
        'failed', 'expired', now() - INTERVAL '10 days', now() - INTERVAL '9 days' FROM users LIMIT 1;
SET session_replication_role = origin;
CREATE TRIGGER touched BEFORE DELETE ON email_outbox FOR EACH ROW
    WHEN (OLD.message_id = '<old@example.com>') EXECUTE FUNCTION touched();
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
    sqlx::raw_sql("DROP TRIGGER touched ON user_sessions; DROP TRIGGER touched ON email_outbox")
        .execute(&mut database.admin)
        .await?;
    // Outside of an upgrade the check runs the real cleanup, here on the upgraded tables.
    let (status, messages) = postgres
        .run_script("verify_permesi.sql", "permesi", OWNER, password)
        .await?;
    ensure!(status == 0, "{messages}");
    Ok(())
}

/// What the scripts use inside, and settings of `psql` that change how a script runs.
const FROM_OUTSIDE: [&str; 17] = [
    "trial_run=on",
    "trial=on",
    "offline=yes",
    "upgrade_mode=trial",
    "mode=first checks",
    "first_checks=on",
    "connected=on",
    "report=x",
    "verify_inside=1",
    "catalog_only=1",
    "AUTOCOMMIT=off",
    "ON_ERROR_STOP=off",
    "ON_ERROR_ROLLBACK=on",
    "SINGLELINE=on",
    "SINGLESTEP=on",
    "FETCH_COUNT=1",
    "ECHO_HIDDEN=noexec",
];

/// With a variable from the command line or a `psqlrc` the upgrade works or fails, and never only
/// says that it worked. The trial never upgrades.
#[tokio::test]
async fn upgrade_ignores_or_refuses_variables_from_outside() -> Result<()> {
    let network = TestNetwork::new("permesi-upgrade-outside");
    let release = releases::oldest()?;
    let postgres = used(network.name(), release, "https://issuer.example").await?;
    let (permesi, genesis) = postgres.bootstrap_owner_passwords();
    let mut server = PgConnection::connect(&postgres.admin_dsn_for_db("postgres")).await?;
    for (name, owner, password, target) in [
        ("permesi", OWNER, permesi, target()?),
        ("genesis", GENESIS_OWNER, genesis, genesis_target()?),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER DATABASE {name} RENAME TO {name}_old"
        )))
        .execute(&mut server)
        .await?;
        for variable in FROM_OUTSIDE {
            for statement in [
                format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"),
                format!("CREATE DATABASE {name} OWNER {owner} TEMPLATE {name}_old"),
            ] {
                sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
                    .execute(&mut server)
                    .await?;
            }
            let run = async |file: String| {
                postgres
                    .run_script_with(&[variable], &file, name, owner, password)
                    .await
            };
            let mut admin = PgConnection::connect(&postgres.admin_dsn_for_db(name)).await?;
            let before = definitions(&mut admin).await?;
            run(format!("try_upgrade_{name}.sql")).await?;
            ensure!(
                definitions(&mut admin).await? == before,
                "a trial with {variable} changed {name}"
            );
            let (status, output, messages) = run(format!("upgrade_{name}.sql")).await?;
            let done = definitions(&mut admin).await? != before
                && history(&mut admin)
                    .await?
                    .0
                    .iter()
                    .any(|revision| revision.starts_with(&format!("{target} ")));
            let refused = ["trial=on", "offline=yes"].contains(&variable);
            ensure!(
                done != refused
                    && (status == 0) == done
                    && output.contains("is up to date") == done,
                "{name} with {variable}: upgraded {done}, exit code {status}: {output}{messages}"
            );
            admin.close().await?;
        }
        // The shared part alone does nothing.
        let (status, _, messages) = postgres
            .run_script_with(
                &[],
                &format!("upgrade_{name}_body.sql"),
                name,
                owner,
                password,
            )
            .await?;
        ensure!(
            status == 3 && messages.contains("This file is only a part"),
            "{messages}"
        );
    }
    Ok(())
}
