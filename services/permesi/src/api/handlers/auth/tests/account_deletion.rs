//! People delete their own account over the real router.

use super::{
    application_deletion::{EMAIL, Fixture, call},
    *,
};
use axum::http::header::SET_COOKIE;

/// Gives the account something in every table that says who a person is or what they did.
const TRACES: &str = r"
    UPDATE users SET display_name='Alice', email_verified_at=NOW() WHERE id=$USER;
    INSERT INTO user_public_profiles(user_id,username,profile_public) VALUES($USER,'alice-gone',TRUE);
    INSERT INTO user_avatars(user_id,storage_key_prefix,byte_size_64,byte_size_128,byte_size_256,byte_size_512,sha256_etag)
        VALUES($USER,'avatars/'||uuidv4()||'/'||uuidv4(),1,1,1,1,repeat('a',64));
    INSERT INTO email_outbox(id,to_email,purpose,user_id,user_revision,deliver_by,message_id,status,terminal_at,outcome)
        SELECT uuidv4(),email,'password_reset',id,uuidv4(),NOW(),'<gone@permesi.test>','sent',NOW(),'smtp_accepted'
        FROM users WHERE id=$USER;
    INSERT INTO platform_operator_audit_log(actor_id,target_id,action,reason) VALUES($USER,$USER,'bootstrap','administrative');
    INSERT INTO user_lifecycle_audit_log(actor_id,target_id,action,reason,previous_status,new_status,outcome)
        SELECT $USER,id,'suspend','administrative','active','disabled','changed' FROM users WHERE id<>$USER;
    INSERT INTO network_limits(asn,factor,reason,created_by,expires_at) VALUES(64500,2,'conference',$USER,NOW()+INTERVAL '1 day');
    INSERT INTO network_bans(asn,reason,created_by,expires_at) VALUES(64501,'abuse',$USER,NOW()+INTERVAL '1 day');
    INSERT INTO human_check_events(actor_id,mode) VALUES($USER,'always');
    INSERT INTO email_registration_events(actor_id,enabled) VALUES($USER,TRUE);
    INSERT INTO user_image_switch_events(actor_id,enabled) VALUES($USER,TRUE);
    INSERT INTO passkeys(credential_id,user_id,label,passkey_data) VALUES('\x01',$USER,'alice phone','{}');
    INSERT INTO identity_providers(provider,client_id,client_secret,enabled) VALUES('google','id','vault:v1:x',TRUE);
    INSERT INTO user_identities(user_id,provider,subject) VALUES($USER,'google','alice-at-google');
    INSERT INTO oauth_clients(application_id,name,client_type)
        SELECT id,'Reports','public' FROM applications WHERE created_by=$USER;
    INSERT INTO oauth_grants(user_id,client_id,application_id,audience)
        SELECT $USER,c.id,a.id,a.audience FROM oauth_clients c JOIN applications a ON a.id=c.application_id;
";

/// Every column of the schema that still holds `value`, as `table.column`.
async fn places(pool: &PgPool, value: &str) -> Result<Vec<String>> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT relname::text FROM pg_class WHERE relnamespace='public'::regnamespace
            AND relkind='r' ORDER BY relname",
    )
    .fetch_all(pool)
    .await?;
    let mut found = Vec::new();
    for table in tables {
        let holds: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT DISTINCT '{table}.'||field.key FROM {table} row
                CROSS JOIN LATERAL jsonb_each_text(to_jsonb(row)) field
             WHERE field.value ILIKE '%'||$1||'%' ORDER BY 1"
        )))
        .bind(value)
        .fetch_all(pool)
        .await?;
        found.extend(holds);
    }
    Ok(found)
}

/// Nothing says who the person was afterwards; what stays carries an ID that leads to nobody.
#[tokio::test]
async fn account_deletion_leaves_nothing_that_names_the_person() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL")?;
    let pool = &f.db.pool;
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        TRACES.replace("$USER", &format!("'{}'", f.user)),
    ))
    .execute(pool)
    .await?;
    let (status, body) = call(&f.router, &f.token, &f.admission, "DELETE", "/v1/me", None).await?;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "an old sign-in was enough"
    );
    assert_eq!(
        body.pointer("/error/code")
            .and_then(serde_json::Value::as_str),
        Some("reauthentication_required")
    );
    assert_ne!(places(pool, EMAIL).await?, Vec::<String>::new());

    assert_eq!(f.confirm().await?, StatusCode::NO_CONTENT);
    let reply = f
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/me")
                .header(COOKIE, format!("__Host-permesi_session={}", f.token))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(reply.status(), StatusCode::NO_CONTENT);
    let cookie = reply.headers().get(SET_COOKIE).context("cookie")?;
    assert!(cookie.to_str()?.contains("Max-Age=0"), "{cookie:?}");

    assert_eq!(places(pool, EMAIL).await?, Vec::<String>::new());
    assert_eq!(
        places(pool, "alice").await?,
        ["username_reservations.username"]
    );
    assert_eq!(
        places(pool, &f.user.to_string()).await?,
        [
            "applications.created_by",
            "email_registration_events.actor_id",
            "human_check_events.actor_id",
            "platform_operator_audit_log.actor_id",
            "platform_operator_audit_log.target_id",
            "user_deletion_audit_log.actor_id",
            "user_deletion_audit_log.target_id",
            "user_image_switch_events.actor_id",
            "user_lifecycle_audit_log.actor_id",
        ]
    );
    let files: i64 = sqlx::query_scalar("SELECT count(*) FROM avatar_storage_deletions")
        .fetch_one(pool)
        .await?;
    assert_eq!(files, 4, "the image files are not queued for deletion");
    let (status, _) = call(&f.router, &f.token, &f.admission, "DELETE", "/v1/me", None).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The same address starts from nothing.
    let again = insert_active_user(pool, EMAIL).await?;
    assert_ne!(again, f.user);
    Ok(())
}

/// Somebody has to be able to run the instance. The refusal changes nothing.
#[tokio::test]
async fn account_deletion_refuses_the_last_operator() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL")?;
    assert_eq!(f.confirm().await?, StatusCode::NO_CONTENT);
    let delete = || call(&f.router, &f.token, &f.admission, "DELETE", "/v1/me", None);
    let others = "UPDATE users SET status='disabled' WHERE id<>$1";
    sqlx::query(others).bind(f.user).execute(&f.db.pool).await?;
    let (status, body) = delete().await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        body.pointer("/error/code")
            .and_then(serde_json::Value::as_str),
        Some("last_operator")
    );
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM users WHERE id=$1)
            -(SELECT count(*) FROM user_deletion_audit_log)",
    )
    .bind(f.user)
    .fetch_one(&f.db.pool)
    .await?;
    assert_eq!(left, 1);
    // Without the role there is nothing to protect.
    sqlx::query("DELETE FROM platform_operators WHERE user_id=$1")
        .bind(f.user)
        .execute(&f.db.pool)
        .await?;
    assert_eq!(delete().await?.0, StatusCode::NO_CONTENT);
    Ok(())
}

/// History about a deleted account goes a year after the event; everybody else's stays.
#[tokio::test]
async fn account_deletion_history_is_forgotten_after_a_year() -> Result<()> {
    let f = Fixture::new().await?.context("PostgreSQL")?;
    let pool = &f.db.pool;
    let gone = Uuid::new_v4();
    for (target, age) in [(gone, "2 years"), (gone, "1 day"), (f.user, "2 years")] {
        sqlx::query(
            "INSERT INTO user_lifecycle_audit_log(actor_id,target_id,action,reason,previous_status,new_status,outcome,created_at)
             VALUES(uuidv4(),$1,'suspend','administrative','active','disabled','changed',NOW()-$2::interval)",
        )
        .bind(target)
        .bind(age)
        .execute(pool)
        .await?;
    }
    sqlx::query("SELECT cleanup_expired_tokens()")
        .execute(pool)
        .await?;
    let left: Vec<Uuid> = sqlx::query_scalar(
        "SELECT target_id FROM user_lifecycle_audit_log ORDER BY created_at DESC",
    )
    .fetch_all(pool)
    .await?;
    assert_eq!(left, [gone, f.user]);
    Ok(())
}
