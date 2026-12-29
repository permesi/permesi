//! Admitted HTTP recovery on owned accounts. Obtain the token only from the production sender;
//! check the next ordinary login and the persisted state, not just the finish status.
use super::{
    opaque_exchange::{post, post_from, proof},
    *,
};
use crate::api::handlers::auth::{ResetWindow, registration::MailQuota, session_kind::SessionKind};
use serde_json::Value;
mod lockout;
mod protected;
mod rejection;
mod retirement;
mod work;
const REQUEST: &str = "/v1/auth/opaque/password-reset/request";
const START: &str = "/v1/auth/opaque/password-reset/start";
const FINISH: &str = "/v1/auth/opaque/password-reset/finish";
const EMAIL: &str = "owner@example.test";

struct Fixture {
    db: TestDb,
    router: Router,
    signer: ed25519_dalek::SigningKey,
    kid: String,
    user: Uuid,
    old: Vec<u8>,
}
impl Fixture {
    /// Use a real shared limiter and a verified OPAQUE registration. No session authorizes reset.
    async fn new(seed: [u8; 32]) -> Result<Self> {
        let db = TestDb::new().await?.context("reset requires PostgreSQL")?;
        Self::from_db(db, seed).await
    }

    /// The request-work oracle supplies a single database session so its counters are attributable.
    async fn from_db(db: TestDb, seed: [u8; 32]) -> Result<Self> {
        Self::with_limits(db, seed, RateLimitConfig::new(600, 100, 50), true).await
    }

    async fn with_limits(
        db: TestDb,
        seed: [u8; 32],
        limits: RateLimitConfig,
        mfa_required: bool,
    ) -> Result<Self> {
        let quota = MailQuota {
            network: 1000,
            mailbox: 1000,
        };
        Self::with_quota(db, seed, limits, mfa_required, quota).await
    }

    async fn with_quota(
        db: TestDb,
        seed: [u8; 32],
        limits: RateLimitConfig,
        mfa_required: bool,
        quota: MailQuota,
    ) -> Result<Self> {
        let mut config = auth_config();
        let mut registration = super::super::registration::Policy::development();
        registration.timeout_ms = 10_000;
        config = config.with_registration(registration);
        config.password_reset = Some(ResetWindow {
            ttl: 900,
            cooldown: 60,
            quota,
        });
        let state = AuthState::new(
            config,
            OpaqueState::from_seed(seed, "auth.permesi.dev".into(), Duration::from_mins(5), 100),
            Arc::new(RateLimiter::postgres(
                db.pool.clone(),
                limits,
                super::super::rate_limit::SubjectKey::derive(&seed)?,
            )),
            MfaConfig::new().with_required(mfa_required),
        );
        let (admission, signer, kid) = test_admission_context()?;
        let zero = issue_zero_token(&signer, &kid)?;
        let router = opaque_router(Arc::new(state), admission, db.pool.clone());
        let old = test_password();
        let cookie = run_opaque_signup(&router, EMAIL, &old, &zero, [13; 32]).await?;
        let verify = latest_verification_token(&db.pool, EMAIL).await?;
        assert_eq!(
            open_verification_link(&router, &verify, &zero, Some(&cookie))
                .await?
                .status(),
            StatusCode::NO_CONTENT
        );
        let user = lookup_user_id(&db.pool, EMAIL).await?;
        Ok(Self {
            db,
            router,
            signer,
            kid,
            user,
            old,
        })
    }
    /// A new admission token: asking for a mail uses one up.
    fn zero(&self) -> Result<String> {
        issue_zero_token(&self.signer, &self.kid)
    }
    /// Lets the links issued so far run out, so that the next request sends a new one.
    async fn expire_links(&self) -> Result<()> {
        sqlx::query(
            "UPDATE password_reset_tokens SET created_at=now()-interval '20 minutes',
                 expires_at=now()-interval '5 minutes'",
        )
        .execute(&self.db.pool)
        .await?;
        Ok(())
    }
    async fn call(&self, path: &str, payload: Value) -> Result<axum::response::Response> {
        post(&self.router, path, payload, &self.zero()?, None).await
    }
    async fn call_from(&self, path: &str, payload: Value) -> Result<axum::response::Response> {
        let ip = Some("203.0.113.5");
        post_from(&self.router, path, payload, &self.zero()?, None, ip).await
    }
    /// Obtain exactly the original opaque fragment from Mailpit, never SQL.
    async fn token(&self) -> Result<String> {
        assert_eq!(
            self.call(REQUEST, json!({"email":" OWNER@example.TEST "}))
                .await?
                .status(),
            StatusCode::NO_CONTENT
        );
        let (message_id,hash,sealed):(String,Vec<u8>,Vec<u8>)=sqlx::query_as("SELECT e.message_id,t.token_hash,e.sealed_payload FROM email_outbox e JOIN password_reset_tokens t ON t.id=e.reset_id AND t.user_revision=e.user_revision WHERE e.user_id=$1 AND e.status='pending'")
            .bind(self.user).fetch_one(&self.db.pool).await?;
        let token =
            crate::api::email::fixtures::captured_link(&self.db.pool, EMAIL, Some(&message_id))
                .await?;
        assert!(
            hash_verification_token(&token) == hash
                && !sealed.windows(token.len()).any(|w| w == token.as_bytes())
        );
        Ok(token)
    }
    /// Client relies on the authorized no-store response for both the OPRF and its identifier.
    async fn upload(&self, token: &str, password: &[u8]) -> Result<String> {
        let mut rng = rand::rngs::StdRng::try_from_rng(&mut rand::rngs::SysRng)?;
        let client = ClientRegistration::<OpaqueSuite>::start(&mut rng, password)?;
        let resp=self.call(START,json!({"token":token,"registration_request":STANDARD.encode(client.message.serialize())})).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .context("cache policy")?,
            "no-store"
        );
        assert!(!resp.headers().contains_key(SET_COOKIE));
        let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 2048).await?)?;
        let identifier = body
            .get("client_identifier")
            .and_then(Value::as_str)
            .context("client identifier")?;
        anyhow::ensure!(identifier == EMAIL, "unexpected reset client identifier");
        let msg = RegistrationResponse::<OpaqueSuite>::deserialize(
            &STANDARD.decode(
                body.get("registration_response")
                    .and_then(Value::as_str)
                    .context("registration")?,
            )?,
        )?;
        let finish = client.state.finish(
            &mut rng,
            password,
            msg,
            ClientRegistrationFinishParameters::new(
                identifiers(identifier.as_bytes(), b"auth.permesi.dev"),
                Some(&argon2::Argon2::default()),
            ),
        )?;
        Ok(STANDARD.encode(finish.message.serialize()))
    }
}

/// Read the OPAQUE seed from a real scoped OpenBao KV reader, not an invented protocol key.
async fn bao_seed() -> Result<[u8; 32]> {
    use test_support::openbao::OpenBaoContainer;
    let bao = OpenBaoContainer::start("bridge").await?;
    bao.write_kv_v2("secret","config",json!({"opaque_server_seed":STANDARD.encode(rand::random::<[u8;32]>()),"mfa_recovery_pepper":STANDARD.encode(rand::random::<[u8;32]>())})).await?;
    bao.write_policy(
        "reset-reader",
        r#"path "secret/data/config" { capabilities = ["read"] }"#,
    )
    .await?;
    let url = bao.base_url();
    let transport = openbao_client::OpenBaoTransport::from_target(
        "reset-fixture",
        openbao_client::OpenBaoTarget::parse(url)?,
    )?;
    let mut globals = crate::cli::globals::GlobalArgs::new(url.into(), transport);
    globals.set_token(bao.create_token(&["reset-reader"], "5m").await?.into());
    let secrets = crate::openbao::kv::read_config_secrets(&globals, "secret", "config").await?;
    bao.remove().await?;
    Ok(secrets.opaque_server_seed)
}

#[tokio::test]
async fn captured_reset_rotates_password_without_granting_a_session_or_removing_mfa() -> Result<()>
{
    let f = Fixture::new(bao_seed().await?).await?;
    let token = f.token().await?;
    let password = test_password();
    let upload = f.upload(&token, &password).await?;
    let original_session = protected::seed(&f).await?;
    let old_proof = proof(&f.router, EMAIL, &f.old, &f.zero()?, None).await?;
    let enrolled = protected::enrolled(&f).await?;
    assert!(enrolled.iter().all(|rows| !rows.is_empty()));
    let before = protected::pending(&f).await?;
    assert!(before.iter().all(|rows| !rows.is_empty()));
    let body = json!({"token":token,"registration_record":upload});
    let response = retirement::competing_finishes(&f, &body).await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(
        response
            .headers()
            .get(SET_COOKIE)
            .context("cookie clear")?
            .to_str()?
            .contains("Max-Age=0")
    );
    anyhow::ensure!(
        protected::enrolled(&f).await? == enrolled,
        "reset changed enrolled factors or account bindings"
    );
    assert!(sqlx::query_scalar::<_,bool>("SELECT revoked_at IS NOT NULL AND revocation_reason='password' FROM oauth_refresh_families WHERE user_id=$1").bind(f.user).fetch_one(&f.db.pool).await?);
    assert!(protected::pending(&f).await?.iter().all(Vec::is_empty));
    assert!(
        super::super::storage::lookup_full_session(
            &f.db.pool,
            &hash_session_token(&original_session)
        )
        .await?
        .is_none()
    );
    assert_eq!(
        f.call(FINISH, body).await?.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        f.call("/v1/auth/opaque/login/finish", old_proof.payload())
            .await?
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        crate::api::handlers::auth::activity::fixtures::recorded(
            &f.db.pool,
            f.user,
            "password_reset"
        )
        .await?,
        ["success email_link x1 203.0.113.5"]
    );
    let old = proof(&f.router, EMAIL, &f.old, &f.zero()?, None)
        .await
        .err()
        .context("old password authenticated")?;
    assert!(matches!(
        old.downcast_ref::<ProtocolError>(),
        Some(ProtocolError::InvalidLoginError)
    ));
    let fresh = proof(&f.router, EMAIL, &password, &f.zero()?, None).await?;
    let login = f
        .call("/v1/auth/opaque/login/finish", fresh.payload())
        .await?;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = extract_session_cookie_token(
        login
            .headers()
            .get(SET_COOKIE)
            .context("challenge")?
            .to_str()?,
    )
    .context("cookie")?;
    assert_eq!(SessionKind::from_token(&cookie), SessionKind::MfaChallenge);
    assert!(
        super::super::storage::lookup_mfa_challenge_session(
            &f.db.pool,
            &hash_session_token(&cookie)
        )
        .await?
        .is_some()
    );
    Ok(())
}

/// Somebody who lost access to their provider sets a first password with the mailed link.
#[tokio::test]
async fn reset_sets_the_first_password_of_an_account_without_one() -> Result<()> {
    let f = Fixture::new([7; 32]).await?;
    sqlx::query("UPDATE users SET opaque_registration_record=NULL WHERE id=$1")
        .bind(f.user)
        .execute(&f.db.pool)
        .await?;
    let token = f.token().await?;
    let password = test_password();
    let upload = f.upload(&token, &password).await?;
    let body = json!({"token":token,"registration_record":upload});
    assert_eq!(f.call(FINISH, body).await?.status(), StatusCode::NO_CONTENT);
    let fresh = proof(&f.router, EMAIL, &password, &f.zero()?, None).await?;
    let login = f
        .call("/v1/auth/opaque/login/finish", fresh.payload())
        .await?;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    Ok(())
}

/// The record waits only briefly for a lock, so it cannot use up the reset's own deadline.
#[tokio::test]
async fn password_reset_succeeds_while_its_record_is_blocked() -> Result<()> {
    let f = Fixture::new([5; 32]).await?;
    let token = f.token().await?;
    let upload = f.upload(&token, &test_password()).await?;
    let mut locker = f.db.pool.begin().await?;
    sqlx::query("LOCK TABLE sign_in_activity IN SHARE MODE")
        .execute(&mut *locker)
        .await?;
    let body = json!({"token":token,"registration_record":upload});
    let response = f.call(FINISH, body).await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    locker.rollback().await?;
    let consumed: bool =
        sqlx::query_scalar("SELECT consumed_at IS NOT NULL FROM password_reset_tokens")
            .fetch_one(&f.db.pool)
            .await?;
    assert!(consumed);
    Ok(())
}

/// A proven password is recorded even though a second factor is still missing, and the
/// counter other logins need stays free until everything else is done.
#[tokio::test]
async fn password_login_records_the_missing_second_factor_and_clears_its_attempt_last() -> Result<()>
{
    let f = Fixture::new([6; 32]).await?;
    sqlx::query("DELETE FROM sign_in_activity")
        .execute(&f.db.pool)
        .await?;
    super::super::mfa::storage::upsert_mfa_state(
        &f.db.pool,
        f.user,
        super::super::mfa::MfaState::Enabled,
        None,
    )
    .await?;
    let proof = proof(&f.router, EMAIL, &f.old, &f.zero()?, None).await?;
    let mut blocker = f.db.pool.begin().await?;
    sqlx::query("LOCK TABLE user_mfa_challenge_sessions IN SHARE MODE")
        .execute(&mut *blocker)
        .await?;
    let finish = f.call_from("/v1/auth/opaque/login/finish", proof.payload());
    let release = async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted
                    AND relation='user_mfa_challenge_sessions'::regclass)",
            )
            .fetch_one(&f.db.pool)
            .await?;
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let free = sqlx::query("SELECT 1 FROM sign_in_activity FOR UPDATE NOWAIT")
            .execute(&mut *blocker)
            .await;
        blocker.rollback().await?;
        anyhow::Ok(free.is_ok())
    };
    let (response, free) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(finish, release)
    })
    .await?;
    assert_eq!(response?.status(), StatusCode::NO_CONTENT);
    assert!(
        free?,
        "a login held the shared attempt counter while it waited"
    );
    assert_eq!(
        crate::api::handlers::auth::activity::fixtures::recorded(&f.db.pool, f.user, "login")
            .await?,
        ["second_factor_required password x1 203.0.113.5"]
    );
    Ok(())
}
