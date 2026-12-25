//! Admitted HTTP recovery on owned accounts. Obtain the token only from the production sender;
//! check the next ordinary login and the persisted state, not just the finish status.
use super::{
    opaque_exchange::{post, proof},
    *,
};
use crate::api::handlers::auth::{ResetWindow, session_kind::SessionKind};
use serde_json::Value;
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
    zero: String,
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
        let mut config = auth_config();
        let mut registration = super::super::registration::Policy::development();
        registration.timeout_ms = 10_000;
        config = config.with_registration(registration);
        config.password_reset = Some(ResetWindow {
            ttl: 900,
            cooldown: 60,
        });
        let state = AuthState::new(
            config,
            OpaqueState::from_seed(seed, "auth.permesi.dev".into(), Duration::from_mins(5), 100),
            Arc::new(RateLimiter::postgres(
                db.pool.clone(),
                RateLimitConfig::new(600, 100, 50),
                super::super::rate_limit::SubjectKey::derive(&seed)?,
            )),
            MfaConfig::new().with_required(true),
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
            zero,
            user,
            old,
        })
    }
    async fn call(&self, path: &str, payload: Value) -> Result<axum::response::Response> {
        post(&self.router, path, payload, &self.zero, None).await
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
    let old_proof = proof(&f.router, EMAIL, &f.old, &f.zero, None).await?;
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
    let resets: Vec<(String, bool)> = sqlx::query_as(
        "SELECT method,user_id=$1 FROM sign_in_activity WHERE kind='password_reset'",
    )
    .bind(f.user)
    .fetch_all(&f.db.pool)
    .await?;
    assert_eq!(resets, vec![("email_link".to_owned(), true)]);
    let old = proof(&f.router, EMAIL, &f.old, &f.zero, None)
        .await
        .err()
        .context("old password authenticated")?;
    assert!(matches!(
        old.downcast_ref::<ProtocolError>(),
        Some(ProtocolError::InvalidLoginError)
    ));
    let fresh = proof(&f.router, EMAIL, &password, &f.zero, None).await?;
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
