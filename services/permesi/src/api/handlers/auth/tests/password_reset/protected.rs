//! Independent synthetic established factors and unfinished enrollment bindings.
//! Compare full rows in memory, never emit hashes, passwords, identifiers or timestamps.
use super::*;

/// Model existing account data independently from pending sessions and enrollment.
pub(super) async fn seed(f: &Fixture) -> Result<String> {
    let cookie = super::super::super::storage::insert_session(&f.db.pool, f.user, 600).await?;
    let mut tx = f.db.pool.begin().await?;
    for q in [
        "WITH org AS (INSERT INTO organizations(slug,name,created_by) VALUES('owned','Owned',$1) RETURNING id)
         INSERT INTO org_memberships(org_id,user_id,status) SELECT id,$1,'active' FROM org",
        "INSERT INTO user_roles(user_id,role) VALUES($1,'member') ON CONFLICT(user_id) DO UPDATE SET role='member'",
        "INSERT INTO user_mfa_state(user_id,state,recovery_batch_id) VALUES($1,'enabled',uuidv4())",
        "INSERT INTO user_mfa_recovery_codes(user_id,batch_id,code_hash) SELECT user_id,recovery_batch_id,'fixture' FROM user_mfa_state WHERE user_id=$1",
        "INSERT INTO security_keys(credential_id,user_id,label,public_key) VALUES(sha256('key'::bytea),$1,'fixture','key')",
        "INSERT INTO passkeys(credential_id,user_id,passkey_data) VALUES(sha256('passkey'::bytea),$1,'key')",
        "WITH dek AS (INSERT INTO totp_deks(dek_id,status,wrapped_dek) VALUES(uuidv4(),'active','fixture') RETURNING dek_id)
         INSERT INTO totp_credentials(user_id,dek_id,seed_ciphertext,confirmed_at)
         SELECT $1,dek_id,'seed',c FROM dek CROSS JOIN (VALUES(now()),(NULL::timestamptz)) AS dates(c)",
        "INSERT INTO user_mfa_bootstrap_sessions(user_id,session_hash,expires_at) VALUES($1,sha256('bootstrap'::bytea),now()+interval '10 minutes')",
        "INSERT INTO user_mfa_challenge_sessions(user_id,session_hash,expires_at) VALUES($1,sha256('challenge'::bytea),now()+interval '10 minutes')",
        "INSERT INTO webauthn_exchanges(id_hash,purpose,origin,rp_id,user_id,session_hash,sealed_state,created_at,expires_at)
         SELECT sha256('exchange'::bytea),'passkey_registration','https://permesi.test','permesi.test',$1,session_hash,decode(repeat('01',40),'hex'),now(),now()+interval '5 minutes'
         FROM user_sessions WHERE user_id=$1",
    ] {sqlx::query(q).bind(f.user).execute(&mut *tx).await?;}
    tx.commit().await?;
    refresh(f).await?;
    Ok(cookie)
}

/// Establish a real refresh family through the schema's consent/code checks; never disable triggers.
async fn refresh(f: &Fixture) -> Result<()> {
    let mut tx = f.db.pool.begin().await?;
    let client:Uuid=sqlx::query_scalar("WITH p AS (INSERT INTO projects(org_id,slug,name) SELECT org_id,'reset-test','Test' FROM org_memberships WHERE user_id=$1 RETURNING id),
        e AS (INSERT INTO environments(project_id,slug,name) SELECT id,'local','Local' FROM p RETURNING id),
        a AS (INSERT INTO applications(environment_id,name) SELECT id,'Test' FROM e RETURNING id)
        INSERT INTO oauth_clients(application_id,name,client_type) SELECT id,'Test','public' FROM a RETURNING id").bind(f.user).fetch_one(&mut *tx).await?;
    sqlx::query("INSERT INTO oauth_client_redirect_uris(client_id,redirect_uri) VALUES($1,'https://client.example/callback')").bind(client).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO oauth_grants(user_id,client_id,application_id,organization_id)
        SELECT $2,c.id,c.application_id,m.org_id FROM oauth_clients c JOIN org_memberships m ON m.user_id=$2 WHERE c.id=$1").bind(client).bind(f.user).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO oauth_authorization_requests(client_id,application_id,organization_id,user_id,session_hash,redirect_uri,scope_ids,scope_names,code_challenge,prompt,nonce,issuer,audience,browser_hash,expires_at)
        SELECT g.client_id,g.application_id,g.organization_id,g.user_id,s.session_hash,'https://client.example/callback',
        ARRAY[o.id,a.id],ARRAY['openid','offline_access'],repeat('A',43),'consent','fixture','https://issuer.example','resource',sha256('browser'::bytea),now()+interval '5 minutes'
        FROM oauth_grants g JOIN oauth_scopes o ON o.application_id=g.application_id AND o.name='openid'
        JOIN oauth_scopes a ON a.application_id=g.application_id AND a.name='offline_access' JOIN user_sessions s ON s.user_id=g.user_id
        WHERE g.client_id=$1").bind(client).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO oauth_authorization_codes(code_hash,request_id,grant_id,client_id,application_id,organization_id,user_id,redirect_uri,scope_ids,scope_names,code_challenge,nonce,issuer,audience,auth_time,expires_at)
        SELECT sha256('code'::bytea),r.id,g.id,r.client_id,r.application_id,r.organization_id,r.user_id,r.redirect_uri,r.scope_ids,r.scope_names,r.code_challenge,r.nonce,r.issuer,r.audience,now(),now()+interval '2 minutes'
        FROM oauth_authorization_requests r JOIN oauth_grants g ON g.client_id=r.client_id WHERE r.client_id=$1").bind(client).execute(&mut *tx).await?;
    sqlx::query(
        "UPDATE oauth_authorization_codes SET consumed_at=clock_timestamp() WHERE client_id=$1",
    )
    .bind(client)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO oauth_refresh_families(source_code_hash,client_id,application_id,organization_id,user_id,grant_id,authorization_revision,scope_ids,scope_names,issuer,audience,auth_time,issued_at,expires_at,idle_ttl_seconds)
        SELECT code_hash,client_id,application_id,organization_id,user_id,grant_id,authorization_revision,scope_ids,scope_names,issuer,audience,auth_time,clock_timestamp(),now()+interval '7 days',3600 FROM oauth_authorization_codes WHERE client_id=$1").bind(client).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

/// The disjoint snapshots include row identity, timestamps, factor material and session bindings.
async fn rows(f: &Fixture, queries: &[&'static str]) -> Result<Vec<Vec<String>>> {
    let mut result = Vec::new();
    for &query in queries {
        result.push(
            sqlx::query_scalar(query)
                .bind(f.user)
                .fetch_all(&f.db.pool)
                .await?,
        );
    }
    Ok(result)
}
pub(super) async fn enrolled(f: &Fixture) -> Result<Vec<Vec<String>>> {
    rows(f,&[
        "SELECT to_jsonb(t)::text FROM totp_credentials t WHERE user_id=$1 AND confirmed_at IS NOT NULL",
        "SELECT to_jsonb(t)::text FROM user_mfa_state t WHERE user_id=$1",
        "SELECT to_jsonb(t)::text FROM user_mfa_recovery_codes t WHERE user_id=$1 ORDER BY id",
        "SELECT to_jsonb(t)::text FROM security_keys t WHERE user_id=$1",
        "SELECT to_jsonb(t)::text FROM passkeys t WHERE user_id=$1",
        "SELECT to_jsonb(t)::text FROM org_memberships t WHERE user_id=$1",
        "SELECT to_jsonb(t)::text FROM user_roles t WHERE user_id=$1",
    ]).await
}
pub(super) async fn pending(f: &Fixture) -> Result<Vec<Vec<String>>> {
    rows(
        f,
        &[
            "SELECT to_jsonb(t)::text FROM totp_credentials t WHERE user_id=$1 AND confirmed_at IS NULL",
            "SELECT to_jsonb(t)::text FROM webauthn_exchanges t WHERE user_id=$1",
            "SELECT to_jsonb(t)::text FROM user_sessions t WHERE user_id=$1 ORDER BY id",
            "SELECT to_jsonb(t)::text FROM user_mfa_bootstrap_sessions t WHERE user_id=$1",
            "SELECT to_jsonb(t)::text FROM user_mfa_challenge_sessions t WHERE user_id=$1",
            "SELECT to_jsonb(t)::text FROM opaque_exchanges t WHERE user_id=$1 ORDER BY id_hash",
        ],
    )
    .await
}
pub(super) async fn snapshot(f: &Fixture) -> Result<Vec<Vec<String>>> {
    let mut all = enrolled(f).await?;
    all.extend(pending(f).await?);
    all.extend(
        rows(
            f,
            &[
                "SELECT to_jsonb(t)::text FROM users t WHERE id=$1",
                "SELECT to_jsonb(t)::text FROM oauth_refresh_families t WHERE user_id=$1",
                "SELECT to_jsonb(t)::text FROM password_reset_tokens t WHERE user_id=$1 ORDER BY id",
                "SELECT to_jsonb(t)::text FROM email_outbox t WHERE user_id=$1 ORDER BY id",
            ],
        )
        .await?,
    );
    Ok(all)
}
