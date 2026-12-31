//! Many people who lose their access at once: every portion counts for itself, and together they do
//! what the cleanup does in one transaction.

use super::super::opaque_exchange::wait_for_lock;
use super::*;
use crate::api::handlers::auth::providers::{
    lost,
    rules::{end_lost_entry, sign_out_lost},
};
use sqlx::AssertSqlSafe;

/// The statement of the service, which first waits for the accounts of its portion.
pub(super) const HELD: &str = "FROM end_lost_entry($1,$2)";

/// More than two portions.
const CROWD: i64 = 2 * lost::PEOPLE + 100;
const SESSIONS: &str = "SELECT count(*) FROM user_sessions";

/// Google lets in `@company.example`, and one application is for everybody.
const INSTANCE: &str = "
    INSERT INTO identity_providers (provider,client_id,client_secret,enabled,new_people,company_hours)
        VALUES ('google','client','vault:v1:x',TRUE,'listed',2);
    INSERT INTO entry_rules (provider,kind,value) VALUES ('google','domain','company.example');
    INSERT INTO applications (name,access,issuer,created_by) VALUES
        ('Open','everyone','https://issuer.test',uuidv4()),('Own','assigned','https://issuer.test',uuidv4());
    INSERT INTO oauth_clients (application_id,name,client_type,backchannel_logout_uri)
        SELECT id,name,'public','https://app.test/logout' FROM applications;";

async fn count(pool: &PgPool, query: &'static str) -> Result<i64> {
    Ok(sqlx::query_scalar(query).fetch_one(pool).await?)
}

/// `people` accounts of a company that no rule names, each with a session.
async fn crowd(pool: &PgPool, people: i64) -> Result<()> {
    sqlx::raw_sql(AssertSqlSafe(format!(
        "{INSTANCE}
         INSERT INTO users (email,status) SELECT n||'@lost.example','active' FROM generate_series(1,{people}) n;
         INSERT INTO user_origins (user_id,provider,subject,address,organization,company)
             SELECT id,'google',email,email,'lost.example',TRUE FROM users;
         INSERT INTO user_sessions (user_id,session_hash,expires_at)
             SELECT id,sha256(uuid_send(id)),NOW()+INTERVAL '1 hour' FROM users"
    )))
    .execute(pool)
    .await?;
    Ok(())
}

/// The caller of [`end_lost_entry`] stops waiting after a second, and the rest goes on without it.
async fn everybody_is_out(pool: &PgPool) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), async {
        while count(pool, SESSIONS).await? > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        anyhow::Ok(())
    })
    .await
    .context("sessions are left")?
}

/// Everything that ending access changes, except times that differ between two runs.
async fn state(connection: &mut PgConnection) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT concat_ws(' ','session',user_id,expires_at) FROM user_sessions
         UNION ALL SELECT concat_ws(' ','bootstrap',user_id,expires_at) FROM user_mfa_bootstrap_sessions
         UNION ALL SELECT concat_ws(' ','challenge',user_id,expires_at) FROM user_mfa_challenge_sessions
         UNION ALL SELECT concat_ws(' ','consent',id) FROM oauth_grants WHERE revoked_at IS NULL
         UNION ALL SELECT concat_ws(' ','family',id,revocation_reason) FROM oauth_refresh_families
         UNION ALL SELECT concat_ws(' ','message',client_id,subject) FROM oauth_logout_messages
         UNION ALL SELECT concat_ws(' ','activity',user_id,kind,outcome,method) FROM sign_in_activity
         UNION ALL SELECT concat_ws(' ','signed out',u.id) FROM users u JOIN before b USING (id)
             WHERE u.authorization_revision<>b.authorization_revision
         ORDER BY 1",
    )
    .fetch_all(connection)
    .await?)
}

/// The nightly cleanup does everything at once and the service one portion after the other.
#[tokio::test]
async fn portions_end_what_the_nightly_cleanup_ends() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    // Seven kinds of people, more than fit into one portion. The triggers would not let sessions and
    // consents exist that a later change of the rules leaves behind.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "{INSTANCE}
         CREATE TABLE crowd AS SELECT uuidv4() AS id,n%7 AS kind,n FROM generate_series(1,{}) n;
         INSERT INTO users (id,email,status) SELECT id,n||'@somewhere.example','active' FROM crowd;
         INSERT INTO user_origins (user_id,provider,subject,address,organization,company,confirmed_at)
             SELECT id,'google',n,n||'@somewhere.example',
                 CASE WHEN kind IN (0,3,4,5) THEN 'company.example' ELSE 'lost.example' END,kind<>2,
                 NOW()-CASE kind WHEN 4 THEN INTERVAL '3 hours' ELSE INTERVAL '10 minutes' END FROM crowd;
         -- 5 may not use the open application, 6 comes in only with an application of their own.
         INSERT INTO application_users (application_id,user_id,status,assigned_by)
             SELECT a.id,c.id,CASE c.kind WHEN 5 THEN 'blocked' ELSE 'allowed' END,c.id
             FROM crowd c JOIN applications a ON (c.kind,a.name) IN ((5,'Open'),(6,'Own'));
         SET session_replication_role=replica;
         -- 1 has no session, 2 only unfinished sign-ins, and those of 3 last too long.
         INSERT INTO user_sessions (user_id,session_hash,expires_at)
             SELECT id,sha256(uuid_send(id)),NOW()+CASE kind WHEN 3 THEN INTERVAL '9 hours' ELSE INTERVAL '1 hour' END
             FROM crowd WHERE kind NOT IN (1,2);
         INSERT INTO user_mfa_bootstrap_sessions (user_id,session_hash,expires_at)
             SELECT id,sha256(uuid_send(id)),NOW()+CASE kind WHEN 3 THEN INTERVAL '9 hours' ELSE INTERVAL '1 hour' END
             FROM crowd WHERE kind IN (0,2,3);
         INSERT INTO user_mfa_challenge_sessions (user_id,session_hash,expires_at)
             SELECT user_id,session_hash,expires_at FROM user_mfa_bootstrap_sessions;
         INSERT INTO oauth_grants (user_id,client_id,application_id,audience)
             SELECT c.id,o.id,a.id,a.audience FROM crowd c,oauth_clients o JOIN applications a ON a.id=o.application_id;
         INSERT INTO oauth_refresh_families (source_code_hash,client_id,application_id,user_id,grant_id,
                 authorization_revision,scope_ids,scope_names,issuer,audience,auth_time,issued_at,expires_at,idle_ttl_seconds)
             SELECT sha256(uuid_send(id)),client_id,application_id,user_id,id,uuidv4(),ARRAY[uuidv4(),uuidv4()],
                 ARRAY['openid','offline_access'],'https://issuer.test',audience,NOW(),NOW(),NOW()+INTERVAL '1 day',60
             FROM oauth_grants;
         RESET session_replication_role;
         CREATE TABLE before AS SELECT id,authorization_revision FROM users",
        lost::PEOPLE + 100
    )))
    .execute(&db.pool)
    .await?;

    let mut tx = db.pool.begin().await?;
    let untouched = state(&mut tx).await?;
    tx.rollback().await?;
    let mut tx = db.pool.begin().await?;
    let people: i64 = sqlx::query_scalar("SELECT end_lost_entry()")
        .fetch_one(&mut *tx)
        .await?;
    let expected = state(&mut tx).await?;
    tx.rollback().await?;

    let mut tx = db.pool.begin().await?;
    let (mut after, mut ended, mut portions) = (Uuid::nil(), 0, 0);
    while let Some(portion) = lost::end_next(&mut tx, after).await? {
        assert!(portion.last > after);
        after = portion.last;
        ended += i64::try_from(portion.people)?;
        portions += 1;
    }
    let actual = state(&mut tx).await?;
    assert_eq!((ended, portions), (people, 2));
    assert!(people > 0 && untouched != expected);
    for kind in ["session", "bootstrap", "challenge", "consent", "message"] {
        assert!(expected.iter().any(|line| line.starts_with(kind)), "{kind}");
    }
    let different = expected.iter().zip(&actual).find(|(one, two)| one != two);
    assert_eq!(different, None);
    assert_eq!(expected.len(), actual.len());
    Ok(())
}

/// One account that somebody else holds keeps only its own portion waiting.
#[tokio::test]
async fn portions_before_a_locked_account_are_already_done() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    crowd(&db.pool, CROWD).await?;
    let mut holder = db.pool.begin().await?;
    sqlx::query("SELECT FROM users ORDER BY id DESC LIMIT 1 FOR UPDATE")
        .execute(&mut *holder)
        .await?;
    let meanwhile = async {
        wait_for_lock(&db.pool, HELD).await?;
        assert_eq!(count(&db.pool, SESSIONS).await?, CROWD - 2 * lost::PEOPLE);
        holder.commit().await?;
        anyhow::Ok(())
    };
    let ((), done) = tokio::join!(end_lost_entry(&db.pool), meanwhile);
    done?;
    everybody_is_out(&db.pool).await
}

/// Replicas that do it at the same time wait for each other and note every person once.
#[tokio::test]
async fn replicas_can_end_access_at_the_same_time() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    crowd(&db.pool, CROWD).await?;
    tokio::join!(
        end_lost_entry(&db.pool),
        end_lost_entry(&db.pool),
        end_lost_entry(&db.pool)
    );
    everybody_is_out(&db.pool).await?;
    let noted = "SELECT count(*) FROM sign_in_activity WHERE kind='session_ended'";
    assert_eq!(count(&db.pool, noted).await?, CROWD);
    Ok(())
}

/// A portion is tried three times. What earlier ones did stays, and nothing is tried for ever.
#[tokio::test]
async fn failing_portion_is_tried_again_but_not_for_ever() -> Result<()> {
    for (failures, left) in [(2, 0), (i64::MAX, CROWD - 2 * lost::PEOPLE)] {
        let db = TestDb::new().await?.context("PostgreSQL")?;
        crowd(&db.pool, CROWD).await?;
        // The sequence counts also what is rolled back.
        sqlx::raw_sql(AssertSqlSafe(format!(
            "CREATE SEQUENCE tries;
             CREATE FUNCTION fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                 IF nextval('tries')<={failures} THEN RAISE EXCEPTION 'no'; END IF;
                 RETURN NEW;
             END $$;
             DO $$ BEGIN EXECUTE format('CREATE TRIGGER fail BEFORE UPDATE ON users FOR EACH ROW
                 WHEN (OLD.id=%L) EXECUTE FUNCTION fail()',(SELECT id FROM users ORDER BY id DESC LIMIT 1));
             END $$"
        )))
        .execute(&db.pool)
        .await?;
        assert_eq!(sign_out_lost(&db.pool).await, u64::try_from(CROWD - left)?);
        assert_eq!(count(&db.pool, SESSIONS).await?, left);
        let tries = "SELECT last_value FROM tries";
        assert_eq!(count(&db.pool, tries).await?, 3);
    }
    Ok(())
}

/// The first portion after a restore or a large import runs before PostgreSQL has statistics. It must
/// still ask the rules only about its own people.
#[tokio::test]
async fn portion_asks_the_rules_only_about_its_own_people() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL")?;
    sqlx::raw_sql(
        "ALTER TABLE user_origins SET (autovacuum_enabled=false);
         ALTER TABLE oauth_grants SET (autovacuum_enabled=false);
         ALTER TABLE oauth_refresh_families SET (autovacuum_enabled=false)",
    )
    .execute(&db.pool)
    .await?;
    crowd(&db.pool, CROWD).await?;
    // The triggers would not let anybody have these.
    sqlx::raw_sql(
        "BEGIN; SET LOCAL session_replication_role=replica;
         INSERT INTO oauth_grants (user_id,client_id,application_id,audience)
             SELECT u.id,o.id,a.id,a.audience FROM users u,oauth_clients o JOIN applications a ON a.id=o.application_id;
         INSERT INTO oauth_refresh_families (source_code_hash,client_id,application_id,user_id,grant_id,
                 authorization_revision,scope_ids,scope_names,issuer,audience,auth_time,issued_at,expires_at,idle_ttl_seconds)
             SELECT sha256(uuid_send(id)),client_id,application_id,user_id,id,uuidv4(),ARRAY[uuidv4(),uuidv4()],
                 ARRAY['openid','offline_access'],'https://issuer.test',audience,NOW(),NOW(),NOW()+INTERVAL '1 day',60
             FROM oauth_grants;
         COMMIT",
    )
    .execute(&db.pool)
    .await?;
    let mut tx = db.pool.begin().await?;
    sqlx::query("SET LOCAL track_functions='all'")
        .execute(&mut *tx)
        .await?;
    let portion = lost::end_next(&mut tx, Uuid::nil()).await?;
    assert!(portion.is_some_and(|portion| portion.people == lost::PEOPLE.unsigned_abs()));
    let asked: i64 = sqlx::query_scalar(
        "SELECT pg_stat_get_xact_function_calls('application_permits(uuid,uuid)'::regprocedure)",
    )
    .fetch_one(&mut *tx)
    .await?;
    // Two applications, each with a consent and a family.
    assert_eq!(asked, 4 * lost::PEOPLE);
    Ok(())
}
