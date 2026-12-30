//! One admission token pays for one mail, on the real routes and tables.
//!
//! Each step that sends mail is called with the same token again, one after the other and at the
//! same time. A repeated token has to look like an invalid one, send nothing and leave the
//! allowance of the mailbox alone, whether or not the address has an account.

use super::{super::zero_token::forget_expired, *};
use fixture::{Step, World};

/// Every step refuses a second use like an invalid token, for known and unknown addresses.
#[tokio::test]
async fn a_token_that_was_used_changes_nothing() -> Result<()> {
    for step in Step::ALL {
        let world = World::new().await?;
        let token = world.token(step.purpose())?;
        assert_eq!(
            world.call(step, "pending@example.com", &token).await?,
            step.accepted(),
            "{step:?}"
        );
        let before = world.state().await?;
        for address in [
            "pending@example.com",
            "other@example.com",
            "nobody@example.com",
        ] {
            assert_eq!(
                world.call(step, address, &token).await?,
                step.refused(),
                "{step:?} {address}"
            );
        }
        assert_eq!(
            world.state().await?,
            before,
            "{step:?}: a repeated token changed something"
        );
        assert_eq!(
            world
                .call(step, "other@example.com", &world.token(step.purpose())?)
                .await?,
            step.accepted(),
            "{step:?}: a new token works"
        );
    }
    Ok(())
}

/// Two replicas share only the database. Of many requests at once, one gets the token.
#[tokio::test]
async fn a_token_works_once_when_it_arrives_twice_at_once() -> Result<()> {
    let world = World::new().await?;
    let token = world.token(AdmissionPurpose::Signup)?;
    let addresses: Vec<String> = (0..6).map(|n| format!("person{n}@example.com")).collect();
    let mut calls = tokio::task::JoinSet::new();
    for address in addresses {
        calls.spawn(world.send(Step::Signup, &address, &token)?);
    }
    let answers: Vec<StatusCode> = calls.join_all().await.into_iter().collect::<Result<_>>()?;
    let accepted = answers
        .iter()
        .filter(|&&status| status == StatusCode::CREATED)
        .count();
    assert_eq!(accepted, 1, "{answers:?}");
    let created: i64 =
        sqlx::query_scalar("SELECT count(*) FROM users WHERE email::text LIKE 'person%'")
            .fetch_one(&world.db.pool)
            .await?;
    assert_eq!(created, 1);
    Ok(())
}

/// The token pays for what was stored. If nothing was, it can be used again.
#[tokio::test]
async fn a_failed_transaction_gives_the_token_back() -> Result<()> {
    let world = World::new().await?;
    let token = world.token(AdmissionPurpose::Signup)?;
    let block = "ALTER TABLE email_outbox ADD CONSTRAINT closed CHECK (false) NOT VALID";
    sqlx::query(block).execute(&world.db.pool).await?;
    let address = "new@example.com";
    let failed = world.call(Step::Signup, address, &token).await?;
    assert_eq!(failed, StatusCode::SERVICE_UNAVAILABLE);
    sqlx::query("ALTER TABLE email_outbox DROP CONSTRAINT closed")
        .execute(&world.db.pool)
        .await?;
    assert_eq!(
        world.call(Step::Signup, address, &token).await?,
        StatusCode::CREATED
    );
    Ok(())
}

/// Without an answer from the database no step goes on.
#[tokio::test]
async fn a_token_is_refused_when_nobody_can_say_whether_it_was_used() -> Result<()> {
    let world = World::new().await?;
    sqlx::query("ALTER TABLE spent_admissions RENAME TO away")
        .execute(&world.db.pool)
        .await?;
    let before = world.mails().await?;
    for step in Step::ALL {
        let answer = world
            .call(step, "pending@example.com", &world.token(step.purpose())?)
            .await?;
        assert_eq!(answer, StatusCode::SERVICE_UNAVAILABLE, "{step:?}");
    }
    assert_eq!(world.mails().await?, before);
    Ok(())
}

/// The ID stays as long as the token could be used, and an expired one can't be stored any more.
#[tokio::test]
async fn used_tokens_are_forgotten_only_after_they_expired() -> Result<()> {
    let world = World::new().await?;
    let pool = &world.db.pool;
    let mut connection = pool.acquire().await?;
    sqlx::query("DELETE FROM spent_admissions")
        .execute(pool)
        .await?;
    assert!(Admission::fresh().spend(&mut connection).await?);
    assert!(!Admission::expired().spend(&mut connection).await?);
    assert_eq!(forget_expired(pool).await?, 0);
    let age = "UPDATE spent_admissions SET expires_at=clock_timestamp()";
    sqlx::query(age).execute(pool).await?;
    assert_eq!(forget_expired(pool).await?, 1);
    assert!(Admission::fresh().spend(&mut connection).await?);
    sqlx::query(age).execute(pool).await?;
    sqlx::query("SELECT cleanup_expired_tokens()")
        .execute(pool)
        .await?;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM spent_admissions")
        .fetch_one(pool)
        .await?;
    assert_eq!(left, 0, "the daily job deletes them too");
    Ok(())
}

/// The service holds only the rights of `permesi_runtime`, which may delete these rows but not
/// change or lock them. The other tests connect as the owner of the database.
#[tokio::test]
async fn used_tokens_are_forgotten_with_the_rights_of_the_service() -> Result<()> {
    runtime::ensure_container_runtime()?;
    let postgres = PostgresContainer::start("bridge").await?;
    postgres.wait_until_ready().await?;
    postgres.bootstrap().await?;
    let service = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET ROLE permesi_runtime")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect(&postgres.admin_dsn_for_db("permesi"))
        .await?;
    sqlx::query(
        "INSERT INTO spent_admissions (id,expires_at) VALUES
         (uuidv4(),clock_timestamp()-interval '1 minute'),
         (uuidv4(),clock_timestamp()+interval '1 minute')",
    )
    .execute(&service)
    .await?;
    assert_eq!(forget_expired(&service).await?, 1);
    assert_eq!(forget_expired(&service).await?, 0, "one is still valid");
    Ok(())
}

/// Signing in has a single-use exchange of its own, so its token may come again.
#[tokio::test]
async fn signing_in_does_not_use_the_token_up() -> Result<()> {
    let world = World::new().await?;
    let token = world.token(AdmissionPurpose::Login)?;
    let before = world.state().await?;
    for _ in 0..2 {
        assert_eq!(world.start_login(&token).await?, StatusCode::OK);
    }
    // The last entry lists the used tokens.
    assert_eq!(world.state().await?.last(), before.last());
    Ok(())
}

/// The three steps on one replica, with one pending account to ask about.
mod fixture {
    use super::*;
    use crate::api::handlers::auth::{
        ResetWindow,
        rate_limit::SubjectKey,
        registration::{MailQuota, Policy},
    };

    #[derive(Clone, Copy, Debug)]
    pub(super) enum Step {
        Signup,
        Resend,
        Reset,
    }

    impl Step {
        pub(super) const ALL: [Self; 3] = [Self::Signup, Self::Resend, Self::Reset];

        pub(super) const fn accepted(self) -> StatusCode {
            match self {
                Self::Signup => StatusCode::CREATED,
                Self::Resend | Self::Reset => StatusCode::NO_CONTENT,
            }
        }

        pub(super) const fn purpose(self) -> AdmissionPurpose {
            match self {
                Self::Signup | Self::Resend => AdmissionPurpose::Signup,
                Self::Reset => AdmissionPurpose::Reset,
            }
        }

        /// What an invalid token gets there.
        pub(super) const fn refused(self) -> StatusCode {
            match self {
                Self::Signup => StatusCode::BAD_REQUEST,
                Self::Resend => StatusCode::NO_CONTENT,
                Self::Reset => StatusCode::FORBIDDEN,
            }
        }
    }

    pub(super) struct World {
        pub(super) db: TestDb,
        router: Router,
        signer: ed25519_dalek::SigningKey,
        kid: String,
        record: String,
    }

    impl World {
        pub(super) async fn new() -> Result<Self> {
            let db = TestDb::new().await?.context("PostgreSQL is required")?;
            let mut config = auth_config().with_registration(Policy::development());
            config.password_reset = Some(ResetWindow {
                ttl: 900,
                cooldown: 60,
                quota: MailQuota {
                    network: 1000,
                    mailbox: 1000,
                },
            });
            let limits = RateLimitConfig::new(600, 100, 50);
            let key = SubjectKey::derive(&[7; 32])?;
            let state = AuthState::new(
                config,
                OpaqueState::from_seed(
                    [7; 32],
                    "auth.permesi.dev".into(),
                    Duration::from_mins(5),
                    100,
                ),
                Arc::new(RateLimiter::postgres(db.pool.clone(), limits, key)),
                MfaConfig::new(),
            );
            let (admission, signer, kid) = test_admission_context()?;
            let router = opaque_router(Arc::new(state), admission, db.pool.clone());
            let world = Self {
                db,
                router,
                signer,
                kid,
                record: STANDARD.encode(opaque_test_record()?),
            };
            let zero = world.token(AdmissionPurpose::Signup)?;
            run_opaque_signup(
                &world.router,
                "pending@example.com",
                &test_password(),
                &zero,
                [9; 32],
            )
            .await?;
            Ok(world)
        }

        /// A request of its own, so that several can run at once.
        pub(super) fn send(
            &self,
            step: Step,
            address: &str,
            token: &str,
        ) -> Result<impl Future<Output = Result<StatusCode>> + use<>> {
            let (path, body) = match step {
                Step::Signup => (
                    "/v1/auth/opaque/signup/finish",
                    json!({"email": address, "registration_record": self.record}),
                ),
                Step::Resend => ("/v1/auth/resend-verification", json!({"email": address})),
                Step::Reset => (
                    "/v1/auth/opaque/password-reset/request",
                    json!({"email": address}),
                ),
            };
            let request = Request::builder()
                .method("POST")
                .uri(path)
                .header(CONTENT_TYPE, "application/json")
                .header("X-Permesi-Zero-Token", token)
                .body(Body::from(body.to_string()))?;
            let router = self.router.clone();
            Ok(async move { Ok(router.oneshot(request).await?.status()) })
        }

        pub(super) async fn call(
            &self,
            step: Step,
            address: &str,
            token: &str,
        ) -> Result<StatusCode> {
            self.send(step, address, token)?.await
        }

        pub(super) async fn start_login(&self, token: &str) -> Result<StatusCode> {
            let mut rng = ChaCha20Rng::from_seed([3; 32]);
            let login = ClientLogin::<OpaqueSuite>::start(&mut rng, b"some password")?;
            let body = json!({"email": "pending@example.com",
                "credential_request": STANDARD.encode(login.message.serialize())});
            let path = "/v1/auth/opaque/login/start";
            Ok(opaque_exchange::post(&self.router, path, body, token, None)
                .await?
                .status())
        }

        pub(super) async fn mails(&self) -> Result<i64> {
            Ok(sqlx::query_scalar("SELECT count(*) FROM email_outbox")
                .fetch_one(&self.db.pool)
                .await?)
        }

        /// Everything a repeated token must leave alone: accounts, links, mails and allowances of
        /// mailboxes. Its network is charged, as for any other request.
        pub(super) async fn state(&self) -> Result<Vec<Option<String>>> {
            let mut found = Vec::new();
            for table in [
                "users",
                "email_outbox",
                "email_verification_tokens",
                "password_reset_tokens",
                "auth_rate_limits WHERE dimension='account'",
                "spent_admissions",
            ] {
                let rows = format!(
                    "SELECT string_agg(t::text, ',' ORDER BY t::text) FROM (SELECT * FROM {table}) t"
                );
                found.push(
                    sqlx::query_scalar(sqlx::AssertSqlSafe(rows))
                        .fetch_one(&self.db.pool)
                        .await?,
                );
            }
            Ok(found)
        }

        pub(super) fn token(&self, purpose: AdmissionPurpose) -> Result<String> {
            issue_zero_token(&self.signer, &self.kid, purpose)
        }
    }
}
