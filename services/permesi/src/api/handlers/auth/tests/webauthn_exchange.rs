//! Real PostgreSQL and cryptographic authenticator proofs across independent replicas.
//! The test authenticator signs challenges with a fresh RSA key; no proof verifier is mocked.

use super::*;
use crate::webauthn::exchange::{Binding, ExchangeStore, Purpose};
use crate::webauthn::{PasskeyConfig, PasskeyService, SecurityKeyService};
use rsa::{Pkcs1v15Sign, PrivateKey, traits::PublicKeyParts};
use serde_cbor_2::Value as Cbor;
use serde_json::Value;
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential, WebauthnError};

const ORIGIN: &str = "https://example.com";

/// Actual success/replay/capacity/outage events have fixed dimensions and disclose no state/subject.
#[tokio::test]
async fn webauthn_outcome_tracing_excludes_protocol_state_and_subjects() -> Result<()> {
    use tracing::instrument::WithSubscriber;
    use tracing_subscriber::layer::SubscriberExt as _;
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let mut policy = super::super::operations::OperationsConfig::defaults();
    policy.subject_limit = 1;
    let store = ExchangeStore::new(
        db.pool.clone(),
        &[1; 32],
        "example.com".into(),
        300,
        1,
        1000,
    )?
    .with_policy(policy);
    let recording = test_support::logs::Recording::new(|sink| {
        let json_sink = sink.clone();
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish()
            .with(service_utils::logging::fmt_layer(
                service_utils::logging::LogFormat::Json,
                move || json_sink.clone(),
            ))
    });
    let subscriber = recording.subscriber();
    let binding = || Binding {
        purpose: Purpose::PasskeyLogin,
        origin: ORIGIN,
        user: None,
        session: None,
    };
    let id = store
        .put_for_subject(
            binding(),
            &json!({"challenge":"private-state-sentinel"}),
            "sensitive-subject-sentinel",
        )
        .with_subscriber(subscriber.clone())
        .await?;
    assert!(
        store
            .put_for_subject(binding(), &json!({}), "sensitive-subject-sentinel")
            .with_subscriber(subscriber.clone())
            .await
            .is_err()
    );
    store
        .take::<Value>(id, binding())
        .with_subscriber(subscriber.clone())
        .await?;
    assert!(
        store
            .take::<Value>(id, binding())
            .with_subscriber(subscriber.clone())
            .await
            .is_err()
    );
    db.pool.close().await;
    assert!(
        store
            .put_for_subject(binding(), &json!({}), "sensitive-subject-sentinel")
            .with_subscriber(subscriber)
            .await
            .is_err()
    );
    let logs = recording.text("authentication exchange outcome")?;
    for value in [
        "authentication exchange outcome",
        r#""fields":{"#,
        "elapsed_ms",
        "success",
        "invalid",
        "capacity",
        "unavailable",
    ] {
        assert!(logs.contains(value));
    }
    for value in [
        "private-state-sentinel",
        "sensitive-subject-sentinel",
        id.to_string().as_str(),
        ORIGIN,
    ] {
        assert!(!logs.contains(value));
    }
    Ok(())
}

/// One abusive subject cannot occupy a whole flow; another flow has its own ceiling.
#[tokio::test]
async fn webauthn_pending_quotas_are_fair_shared_and_flow_separated() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let mut policy = super::super::operations::OperationsConfig::defaults();
    policy.subject_limit = 1;
    policy.login_limit = 2;
    let a = ExchangeStore::new(
        db.pool.clone(),
        &[1; 32],
        "example.com".into(),
        300,
        100,
        1000,
    )?
    .with_policy(policy.clone());
    let b = ExchangeStore::new(
        db.pool.clone(),
        &[1; 32],
        "example.com".into(),
        300,
        100,
        1000,
    )?
    .with_policy(policy);
    let binding = || Binding {
        purpose: Purpose::PasskeyLogin,
        origin: ORIGIN,
        user: None,
        session: None,
    };
    let id = a
        .put_for_subject(binding(), &json!({}), "anonymous:192.0.2.1")
        .await?;
    let error = b
        .put_for_subject(binding(), &json!({}), "anonymous:192.0.2.1")
        .await;
    assert!(matches!(
        error
            .as_ref()
            .err()
            .and_then(|e| e.downcast_ref::<crate::webauthn::exchange::ExchangeError>()),
        Some(crate::webauthn::exchange::ExchangeError::Capacity)
    ));
    let second = b
        .put_for_subject(binding(), &json!({}), "anonymous:192.0.2.2")
        .await?;
    // Both places are taken: the oldest ceremony gives way, not the new one.
    a.put_for_subject(binding(), &json!({}), "anonymous:192.0.2.3")
        .await?;
    assert!(a.take::<Value>(id, binding()).await.is_err());
    let user = insert_test_user(&db.pool).await?;
    b.put(
        Binding {
            purpose: Purpose::SecurityKeyRegistration,
            origin: ORIGIN,
            user: Some(user),
            session: Some(&[1; 32]),
        },
        &json!({}),
    )
    .await?;
    b.take::<Value>(second, binding()).await?;
    // A ceremony bound to a user is refused instead, so that nobody loses one halfway.
    let bound = ExchangeStore::new(
        db.pool.clone(),
        &[1; 32],
        "example.com".into(),
        300,
        1,
        1000,
    )?;
    let mfa = || Binding {
        purpose: Purpose::SecurityKeyAuthentication,
        origin: ORIGIN,
        user: Some(user),
        session: Some(&[1; 32]),
    };
    let started = bound.put(mfa(), &json!({})).await?;
    let refused = bound
        .put(mfa(), &json!({}))
        .await
        .err()
        .context("refusal")?;
    assert!(matches!(
        refused.downcast_ref::<crate::webauthn::exchange::ExchangeError>(),
        Some(crate::webauthn::exchange::ExchangeError::Capacity)
    ));
    bound.take::<Value>(started, mfa()).await?;
    b.put_for_subject(binding(), &json!({}), "anonymous:192.0.2.1")
        .await?;
    let tags: Vec<Vec<u8>> = sqlx::query_scalar("SELECT subject_tag FROM webauthn_exchanges")
        .fetch_all(&db.pool)
        .await?;
    assert!(
        tags.iter()
            .all(|tag| tag.len() == 32 && tag != Sha256::digest(b"anonymous:192.0.2.1").as_slice())
    );
    Ok(())
}

/// A place that opened by itself costs nobody else their passkey sign-in.
#[tokio::test]
async fn passkey_login_that_finishes_in_time_saves_the_next_oldest() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let pool = db.pool.clone();
    let store = ExchangeStore::new(pool, &[1; 32], "example.com".into(), 300, 2, 1000)?;
    let binding = || Binding {
        purpose: Purpose::PasskeyLogin,
        origin: ORIGIN,
        user: None,
        session: None,
    };
    store.put(binding(), &json!({})).await?;
    let second = store.put(binding(), &json!({})).await?;
    opaque_exchange::finish_oldest_during_next_start(&db.pool, "webauthn_exchanges").await?;
    store.put(binding(), &json!({})).await?;
    store.take::<Value>(second, binding()).await?;
    Ok(())
}

/// The passkey sign-in that finishes while a new one needs its place: the ceiling holds.
#[tokio::test]
async fn passkey_login_ceiling_is_exact_while_the_oldest_finishes() -> Result<()> {
    for commits in [true, false] {
        let db = TestDb::new().await?.context("PostgreSQL is required")?;
        let pool = db.pool.clone();
        let store = ExchangeStore::new(pool, &[1; 32], "example.com".into(), 300, 2, 5000)?;
        let binding = || Binding {
            purpose: Purpose::PasskeyLogin,
            origin: ORIGIN,
            user: None,
            session: None,
        };
        store.put(binding(), &json!({})).await?;
        let second = store.put(binding(), &json!({})).await?;
        let mut finish = db.pool.begin().await?;
        sqlx::query(
            "DELETE FROM webauthn_exchanges WHERE id_hash=
                 (SELECT id_hash FROM webauthn_exchanges ORDER BY expires_at LIMIT 1)",
        )
        .execute(&mut *finish)
        .await?;
        let state = json!({});
        let (started, finished) = tokio::join!(store.put(binding(), &state), async {
            opaque_exchange::wait_for_lock(&db.pool, "DELETE FROM webauthn_exchanges").await?;
            if commits {
                finish.commit().await?;
            } else {
                finish.rollback().await?;
            }
            anyhow::Ok(())
        });
        finished?;
        for survivor in [second, started?] {
            store.take::<Value>(survivor, binding()).await?;
        }
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM webauthn_exchanges")
            .fetch_one(&db.pool)
            .await?;
        assert_eq!(left, 0, "commits: {commits}");
    }
    Ok(())
}

/// As for passwords: a start that waits for an account holds none of its expired ceremonies.
#[tokio::test]
async fn webauthn_start_locks_the_account_before_expired_rows() -> Result<()> {
    let db = TestDb::new().await?.context("PostgreSQL is required")?;
    let pool = db.pool.clone();
    let store = ExchangeStore::new(pool, &[1; 32], "example.com".into(), 300, 10, 5000)?;
    let user = insert_test_user(&db.pool).await?;
    let binding = || Binding {
        purpose: Purpose::SecurityKeyAuthentication,
        origin: ORIGIN,
        user: Some(user),
        session: Some(&[1; 32]),
    };
    store.put(binding(), &json!({})).await?;
    sqlx::query(
        "UPDATE webauthn_exchanges SET created_at=created_at-INTERVAL '10 minutes',
             expires_at=expires_at-INTERVAL '10 minutes'",
    )
    .execute(&db.pool)
    .await?;
    let mut deletion = db.pool.begin().await?;
    sqlx::query("SELECT FROM users FOR UPDATE")
        .execute(&mut *deletion)
        .await?;
    let state = json!({});
    let (started, checked) = tokio::join!(store.put(binding(), &state), async {
        opaque_exchange::wait_for_lock(&db.pool, "INSERT INTO webauthn_exchanges").await?;
        let expired = sqlx::query("SELECT FROM webauthn_exchanges FOR UPDATE NOWAIT")
            .execute(&mut *deletion)
            .await;
        deletion.rollback().await?;
        anyhow::Ok(expired?.rows_affected())
    });
    assert_eq!(checked?, 1, "the start held the expired ceremony");
    store.take::<Value>(started?, binding()).await?;
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM webauthn_exchanges")
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(left, 0, "the expired ceremony is gone afterwards");
    Ok(())
}

/// Concurrent starts from an abusive subject never oversubscribe its shared quota.
#[tokio::test]
async fn webauthn_pending_contention_preserves_fairness_and_bounded_pool_waits() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let mut policy = super::super::operations::OperationsConfig::defaults();
    policy.subject_limit = 1;
    let store = Arc::new(
        ExchangeStore::new(
            db.pool.clone(),
            &[1; 32],
            "example.com".into(),
            300,
            100,
            1000,
        )?
        .with_policy(policy),
    );
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..12 {
        let store = store.clone();
        requests.spawn(async move {
            store
                .put_for_subject(
                    Binding {
                        purpose: Purpose::PasskeyLogin,
                        origin: ORIGIN,
                        user: None,
                        session: None,
                    },
                    &json!({}),
                    "anonymous:192.0.2.1",
                )
                .await
        });
    }
    let mut winners = 0;
    while let Some(result) = requests.join_next().await {
        match result? {
            Ok(_) => winners += 1,
            Err(error) => assert!(matches!(
                error.downcast_ref::<crate::webauthn::exchange::ExchangeError>(),
                Some(crate::webauthn::exchange::ExchangeError::Capacity)
            )),
        }
    }
    assert_eq!(winners, 1);
    store
        .put_for_subject(
            Binding {
                purpose: Purpose::PasskeyLogin,
                origin: ORIGIN,
                user: None,
                session: None,
            },
            &json!({}),
            "anonymous:192.0.2.2",
        )
        .await?;
    let single = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(db.pool.connect_options().as_ref().clone())
        .await?;
    let reserved = single.acquire().await?;
    let started = std::time::Instant::now();
    assert!(super::super::operations::begin(&single, 100).await.is_err());
    assert!(started.elapsed() < Duration::from_secs(1));
    drop(reserved);
    super::super::operations::begin(&single, 1000)
        .await?
        .commit()
        .await?;
    Ok(())
}

/// Dependency outages stay distinct from missing proofs and from capacity rejection.
#[tokio::test]
async fn webauthn_dependency_errors_are_503_and_capacity_has_retry_after() -> Result<()> {
    let pool = sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
    pool.close().await;
    let service = passkeys(pool.clone(), 300, 100)?;
    assert!(matches!(
        service.consume_authentication(Uuid::new_v4(), ORIGIN).await,
        Err(crate::webauthn::PasskeyAuthenticationError::Unavailable)
    ));
    let error = service
        .auth_begin_for_ip(ORIGIN, Some("192.0.2.1"))
        .await
        .err()
        .context("closed store must fail")?;
    let response = crate::webauthn::exchange::error_response(&error);
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let response = crate::webauthn::exchange::error_response(
        &crate::webauthn::exchange::ExchangeError::Capacity.into(),
    );
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    Ok(())
}

/// A minimal test-only authenticator with real RSA signatures and UV/UP assertions.
pub(super) struct Authenticator {
    key: PrivateKey,
    pub(super) id: Vec<u8>,
    counter: u32,
    host: &'static str,
    /// Whether it says that it verified the person, by a PIN or a fingerprint.
    pub(super) verifies: bool,
}

impl Authenticator {
    fn new() -> Result<Self> {
        Self::for_host("example.com")
    }

    pub(super) fn for_host(host: &'static str) -> Result<Self> {
        Ok(Self {
            key: PrivateKey::new(&mut rand::rngs::SysRng, 2048)?,
            id: Uuid::new_v4().as_bytes().to_vec(),
            counter: 0,
            host,
            verifies: true,
        })
    }

    /// Encodes browser client data without borrowing authority from the service state.
    fn client_data(&self, challenge: &Value, kind: &str) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(
            &json!({"type":kind,"challenge":challenge.pointer("/publicKey/challenge").context("challenge field")?,"origin":format!("https://{}", self.host),"crossOrigin":false}),
        )?)
    }

    pub(super) fn register(
        &self,
        challenge: &impl serde::Serialize,
    ) -> Result<RegisterPublicKeyCredential> {
        let challenge = serde_json::to_value(challenge)?;
        let public = self.key.to_public_key();
        let cose = Cbor::Map(std::collections::BTreeMap::from([
            (Cbor::Integer(1), Cbor::Integer(3)),
            (Cbor::Integer(3), Cbor::Integer(-257)),
            (Cbor::Integer(-1), Cbor::Bytes(public.n_bytes().into_vec())),
            (Cbor::Integer(-2), Cbor::Bytes(public.e_bytes().into_vec())),
        ]));
        let mut data = Sha256::digest(self.host).to_vec();
        data.push(0x45); // user presence, verification, and attested credential data
        data.extend(0u32.to_be_bytes());
        data.extend([0; 16]);
        data.extend(u16::try_from(self.id.len())?.to_be_bytes());
        data.extend(&self.id);
        data.extend(serde_cbor_2::to_vec(&cose)?);
        let attest = Cbor::Map(std::collections::BTreeMap::from([
            (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
            (Cbor::Text("authData".into()), Cbor::Bytes(data)),
            (
                Cbor::Text("attStmt".into()),
                Cbor::Map(std::collections::BTreeMap::new()),
            ),
        ]));
        Ok(serde_json::from_value(
            json!({"id":URL_SAFE_NO_PAD.encode(&self.id),"rawId":URL_SAFE_NO_PAD.encode(&self.id),"type":"public-key","response":{"attestationObject":URL_SAFE_NO_PAD.encode(serde_cbor_2::to_vec(&attest)?),"clientDataJSON":URL_SAFE_NO_PAD.encode(self.client_data(&challenge,"webauthn.create")?)}}),
        )?)
    }

    pub(super) fn authenticate(
        &mut self,
        challenge: &impl serde::Serialize,
        user: Uuid,
    ) -> Result<PublicKeyCredential> {
        self.counter += 1;
        let client = self.client_data(&serde_json::to_value(challenge)?, "webauthn.get")?;
        let mut data = Sha256::digest(self.host).to_vec();
        data.push(if self.verifies { 0x05 } else { 0x01 });
        data.extend(self.counter.to_be_bytes());
        let mut signed = data.clone();
        signed.extend(Sha256::digest(&client));
        let signature = self
            .key
            .sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(&signed))?;
        Ok(serde_json::from_value(
            json!({"id":URL_SAFE_NO_PAD.encode(&self.id),"rawId":URL_SAFE_NO_PAD.encode(&self.id),"type":"public-key","response":{"authenticatorData":URL_SAFE_NO_PAD.encode(data),"clientDataJSON":URL_SAFE_NO_PAD.encode(client),"signature":URL_SAFE_NO_PAD.encode(signature),"userHandle":URL_SAFE_NO_PAD.encode(user.as_bytes())}}),
        )?)
    }
}

fn passkeys(pool: PgPool, ttl: u64, maximum: usize) -> Result<PasskeyService> {
    PasskeyService::new(
        PasskeyConfig::new(
            "example.com".into(),
            "Permesi".into(),
            vec![ORIGIN.into()],
            Duration::from_secs(ttl),
            false,
        )?,
        maximum,
        pool,
        &[1; 32],
        1000,
    )
}

async fn insert_test_user(pool: &PgPool) -> Result<Uuid> {
    Ok(sqlx::query_scalar("INSERT INTO users (email,opaque_registration_record,status) VALUES ($1,$2,'active') RETURNING id").bind(format!("{}@example.com",Uuid::new_v4())).bind(vec![0u8;32]).fetch_one(pool).await?)
}

#[tokio::test]
async fn webauthn_passkey_registration_and_login_survive_replica_restart() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = insert_test_user(&db.pool).await?;
    let a = passkeys(db.pool.clone(), 300, 100)?;
    let mut authenticator = Authenticator::new()?;
    let (id, challenge) = a
        .register_begin(user, "user@example.com", "User", vec![1; 32], ORIGIN)
        .await?;
    let proof = authenticator.register(&challenge)?;
    drop(a);
    let b = passkeys(db.pool.clone(), 300, 100)?;
    let key = b
        .register_finish(id, user, &[1; 32], ORIGIN, proof.clone())
        .await
        .map_err(|_| anyhow!("registration failed"))?;
    assert!(
        b.register_finish(id, user, &[1; 32], ORIGIN, proof)
            .await
            .is_err()
    );
    let (id, challenge) = b.auth_begin(ORIGIN).await?;
    assert!(challenge.public_key.allow_credentials.is_empty());
    let proof = authenticator.authenticate(&challenge, user)?;
    drop(b);
    let c = passkeys(db.pool.clone(), 300, 100)?;
    let verified = c
        .auth_finish(id, ORIGIN, proof.clone(), &key)
        .await
        .map_err(|_| anyhow!("authentication failed"))?;
    assert_eq!(verified.cred_id().as_slice(), authenticator.id);
    assert!(c.auth_finish(id, ORIGIN, proof, &key).await.is_err());
    Ok(())
}

/// An authenticator would replace its passkey and leave a dead one here, so it is told which ones
/// the account has. Another account's passkeys are not mentioned.
#[tokio::test]
async fn webauthn_passkey_registration_names_the_passkeys_the_account_has() -> Result<()> {
    use crate::webauthn::PasskeyRepo;
    let db = TestDb::new().await?.context("PostgreSQL")?;
    let (user, other) = (
        insert_test_user(&db.pool).await?,
        insert_test_user(&db.pool).await?,
    );
    PasskeyRepo::create_passkey(&db.pool, user, &[7; 16], b"{}", None).await?;
    PasskeyRepo::create_passkey(&db.pool, other, &[8; 16], b"{}", None).await?;
    let (_, challenge) = passkeys(db.pool.clone(), 300, 100)?
        .register_begin(user, "user@example.com", "User", vec![1; 32], ORIGIN)
        .await?;
    let excluded: Vec<Vec<u8>> = challenge
        .public_key
        .exclude_credentials
        .unwrap_or_default()
        .into_iter()
        .map(|credential| credential.id.clone())
        .collect();
    assert_eq!(excluded, [vec![7; 16]]);
    Ok(())
}

/// The single-credential API rejects a substituted ID and consumes the challenge before retry.
#[tokio::test]
async fn webauthn_passkey_login_rejects_mismatched_credential_and_consumes_state() -> Result<()> {
    use crate::webauthn::{PasskeyAuthenticationError, serialize_passkey};
    let db = TestDb::new()
        .await?
        .context("WebAuthn credential matching requires a container runtime")?;
    let user = insert_test_user(&db.pool).await?;
    let service = passkeys(db.pool.clone(), 300, 100)?;
    let mut authenticator = Authenticator::new()?;
    let (id, challenge) = service
        .register_begin(user, "user@example.com", "User", vec![1; 32], ORIGIN)
        .await?;
    let key = service
        .register_finish(
            id,
            user,
            &[1; 32],
            ORIGIN,
            authenticator.register(&challenge)?,
        )
        .await
        .map_err(|_| anyhow!("registration failed"))?;
    let stored = serialize_passkey(&key)?;
    let (id, challenge) = service.auth_begin(ORIGIN).await?;
    let proof = authenticator.authenticate(&challenge, user)?;
    let mut substituted = proof.clone();
    substituted.raw_id = vec![0; 32];
    assert!(matches!(
        service.auth_finish(id, ORIGIN, substituted, &key).await,
        Err(PasskeyAuthenticationError::Webauthn(
            WebauthnError::CredentialNotFound
        ))
    ));
    assert!(matches!(
        service.auth_finish(id, ORIGIN, proof, &key).await,
        Err(PasskeyAuthenticationError::NotFound)
    ));
    assert_eq!(serialize_passkey(&key)?, stored);
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_sessions WHERE user_id=$1")
        .bind(user)
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(sessions, 0);
    Ok(())
}

#[tokio::test]
async fn webauthn_security_key_ceremonies_are_shared_and_session_bound() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = insert_test_user(&db.pool).await?;
    let a = SecurityKeyService::new(
        db.pool.clone(),
        "example.com",
        &[ORIGIN.into()],
        &[1; 32],
        300,
        100,
        1000,
    )?;
    let b = SecurityKeyService::new(
        db.pool.clone(),
        "example.com",
        &[ORIGIN.into()],
        &[1; 32],
        300,
        100,
        1000,
    )?;
    let mut authenticator = Authenticator::new()?;
    let (challenge, id) = a
        .register_begin(user, "user@example.com", ORIGIN, &[1; 32])
        .await?;
    let proof = authenticator.register(&challenge)?;
    b.register_finish(id, ORIGIN, proof.clone(), user, "Key", &[1; 32])
        .await?;
    assert!(
        a.register_finish(id, ORIGIN, proof, user, "Key", &[1; 32])
            .await
            .is_err()
    );
    let (challenge, id) = a.auth_begin(user, ORIGIN, &[2; 32]).await?;
    let proof = authenticator.authenticate(&challenge, user)?;
    assert_eq!(
        b.auth_finish(id, ORIGIN, proof.clone(), user, &[2; 32])
            .await?
            .user,
        user
    );
    assert!(
        a.auth_finish(id, ORIGIN, proof, user, &[2; 32])
            .await
            .is_err()
    );
    let (challenge, id) = a.auth_begin(user, ORIGIN, &[2; 32]).await?;
    let proof = authenticator.authenticate(&challenge, user)?;
    assert!(
        b.auth_finish(id, ORIGIN, proof.clone(), user, &[3; 32])
            .await
            .is_err()
    );
    assert!(
        a.auth_finish(id, ORIGIN, proof, user, &[2; 32])
            .await
            .is_err()
    );
    let (challenge, id) = a.auth_begin(user, ORIGIN, &[2; 32]).await?;
    let proof = authenticator.authenticate(&challenge, user)?;
    // A credential replaced after challenge creation cannot validate the saved old key.
    sqlx::query("UPDATE security_keys SET public_key=$1 WHERE user_id=$2")
        .bind(b"{}".as_slice())
        .bind(user)
        .execute(&db.pool)
        .await?;
    assert!(
        b.auth_finish(id, ORIGIN, proof.clone(), user, &[2; 32])
            .await
            .is_err()
    );
    assert!(
        a.auth_finish(id, ORIGIN, proof, user, &[2; 32])
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn webauthn_store_rejects_all_binding_changes_and_persists_only_sealed_hashes() -> Result<()>
{
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = insert_test_user(&db.pool).await?;
    let other = insert_test_user(&db.pool).await?;
    let store = ExchangeStore::new(
        db.pool.clone(),
        &[1; 32],
        "example.com".into(),
        300,
        100,
        1000,
    )?;
    for change in 0..7 {
        let id = store
            .put(
                Binding {
                    purpose: Purpose::PasskeyRegistration,
                    origin: ORIGIN,
                    user: Some(user),
                    session: Some(&[1; 32]),
                },
                &json!({"proof":"private-test-transcript"}),
            )
            .await?;
        let row = sqlx::query("SELECT id_hash,sealed_state FROM webauthn_exchanges")
            .fetch_one(&db.pool)
            .await?;
        assert_eq!(
            row.get::<Vec<u8>, _>("id_hash"),
            Sha256::digest(id.as_bytes()).as_slice()
        );
        assert!(
            !row.get::<Vec<u8>, _>("sealed_state")
                .windows(23)
                .any(|w| w == b"private-test-transcript")
        );
        let changed = Binding {
            purpose: if change == 0 {
                Purpose::SecurityKeyRegistration
            } else {
                Purpose::PasskeyRegistration
            },
            origin: if change == 1 {
                "https://other.example.com"
            } else {
                ORIGIN
            },
            user: Some(if change == 2 { other } else { user }),
            session: Some(if change == 3 { &[2; 32] } else { &[1; 32] }),
        };
        let changed_store = ExchangeStore::new(
            db.pool.clone(),
            if change == 4 { &[2; 32] } else { &[1; 32] },
            if change == 5 {
                "other.example.com"
            } else {
                "example.com"
            }
            .into(),
            300,
            100,
            1000,
        )?;
        if change == 6 {
            sqlx::query("UPDATE webauthn_exchanges SET expires_at=expires_at+INTERVAL '1 second'")
                .execute(&db.pool)
                .await?;
        }
        assert!(changed_store.take::<Value>(id, changed).await.is_err());
        assert!(
            store
                .take::<Value>(
                    id,
                    Binding {
                        purpose: Purpose::PasskeyRegistration,
                        origin: ORIGIN,
                        user: Some(user),
                        session: Some(&[1; 32])
                    }
                )
                .await
                .is_err()
        );
    }
    Ok(())
}

#[tokio::test]
async fn webauthn_store_expiry_capacity_and_concurrent_consumption_are_global() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let a = ExchangeStore::new(db.pool.clone(), &[1; 32], "example.com".into(), 1, 1, 1000)?;
    let b = ExchangeStore::new(db.pool.clone(), &[1; 32], "example.com".into(), 1, 1, 1000)?;
    let bind = || Binding {
        purpose: Purpose::PasskeyLogin,
        origin: ORIGIN,
        user: None,
        session: None,
    };
    let displaced = a.put(bind(), &json!({})).await?;
    let id = b.put(bind(), &json!({"challenge":"private"})).await?;
    assert!(a.take::<Value>(displaced, bind()).await.is_err());
    let (first, second) = tokio::join!(a.take::<Value>(id, bind()), b.take::<Value>(id, bind()));
    assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
    let id = b.put(bind(), &json!({})).await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(a.take::<Value>(id, bind()).await.is_err());
    assert!(a.put(bind(), &json!({})).await.is_ok());
    Ok(())
}

/// Runs real handler issuance, including credential locks/audit FKs and limited MFA authority.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn webauthn_http_login_commits_authority_and_rejects_replay_or_disabled_user() -> Result<()> {
    use crate::api::{
        handlers::auth::{passkeys, principal::require_auth, storage},
        state::AppState,
    };
    use crate::webauthn::{PasskeyRepo, serialize_passkey};
    use service_utils::request_id::with_request_correlation;
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = insert_test_user(&db.pool).await?;
    let a = self::passkeys(db.pool.clone(), 300, 100)?;
    let mut authenticator = Authenticator::new()?;
    let (id, challenge) = a
        .register_begin(user, "user@example.com", "User", vec![1; 32], ORIGIN)
        .await?;
    let key = a
        .register_finish(
            id,
            user,
            &[1; 32],
            ORIGIN,
            authenticator.register(&challenge)?,
        )
        .await
        .map_err(|_| anyhow!("registration"))?;
    PasskeyRepo::create_passkey(
        &db.pool,
        user,
        &authenticator.id,
        &serialize_passkey(&key)?,
        None,
    )
    .await?;
    let (admission, signer, kid) = test_admission_context()?;
    let zero = issue_zero_token(&signer, &kid, AdmissionPurpose::Login)?;
    let single = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(1))
        .connect_with(db.pool.connect_options().as_ref().clone())
        .await?;
    let state = AppState {
        admission,
        passkeys: Arc::new(self::passkeys(single.clone(), 300, 100)?),
        ..AppState::for_tests(single)?
    };
    let router = with_request_correlation(
        Router::new()
            .route("/finish", post(passkeys::passkey_login_finish))
            .with_state(state),
    );
    let (id, challenge) = a.auth_begin(ORIGIN).await?;
    let proof = authenticator.authenticate(&challenge, user)?;
    let body = serde_json::to_vec(&json!({"auth_id":id,"response":proof}))?;
    let old = super::insert_session(&db.pool, user).await?;
    only_with_deadline(&db.pool, "user_sessions").await?;
    let request = || {
        Request::builder()
            .method("POST")
            .uri("/finish")
            .header(COOKIE, format!("__Host-permesi_session={old}"))
            .header(CONTENT_TYPE, "application/json")
            .header("Origin", ORIGIN)
            .header("x-permesi-client-ip", "203.0.113.5")
            .header("X-Permesi-Zero-Token", &zero)
            .body(Body::from(body.clone()))
    };
    let response =
        tokio::time::timeout(Duration::from_secs(5), router.clone().oneshot(request()?)).await??;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let (sessions, replaced): (i64, bool) = sqlx::query_as(
        "SELECT count(*), bool_and(session_hash<>$2 AND proved_at=auth_time) FROM user_sessions WHERE user_id=$1",
    )
    .bind(user)
    .bind(super::hash_session_token(&old))
    .fetch_one(&db.pool)
    .await?;
    assert!(
        sessions == 1 && replaced,
        "one new session, proved just now"
    );
    let recorded: jiff_sqlx::Timestamp =
        sqlx::query_scalar("SELECT last_login_at FROM users WHERE id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?;
    let cookie = response
        .headers()
        .get(SET_COOKIE)
        .context("cookie")?
        .to_str()?;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        COOKIE,
        cookie.split(';').next().context("cookie pair")?.parse()?,
    );
    assert_eq!(
        require_auth(&headers, &db.pool)
            .await
            .map_err(|_| anyhow!("session"))?
            .user_id,
        user
    );
    assert_eq!(
        router.clone().oneshot(request()?).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM passkey_audit_log WHERE user_id=$1 AND action='verify_success'"
        )
        .bind(user)
        .fetch_one(&db.pool)
        .await?,
        1
    );

    // A challenge session never becomes a full session merely by existing.
    let challenge_token = storage::insert_mfa_challenge_session(&db.pool, user, 300).await?;
    headers.insert(
        COOKIE,
        format!("__Host-permesi_session={challenge_token}").parse()?,
    );
    assert!(require_auth(&headers, &db.pool).await.is_err());
    let (id, challenge) = a.auth_begin(ORIGIN).await?;
    let proof = authenticator.authenticate(&challenge, user)?;
    sqlx::query("UPDATE users SET status='disabled' WHERE id=$1")
        .bind(user)
        .execute(&db.pool)
        .await?;
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/finish")
                .header(CONTENT_TYPE, "application/json")
                .header("Origin", ORIGIN)
                .header("x-permesi-client-ip", "203.0.113.5")
                .header("X-Permesi-Zero-Token", &zero)
                .body(Body::from(serde_json::to_vec(
                    &json!({"auth_id":id,"response":proof}),
                )?))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(SET_COOKIE).is_none());
    assert_eq!(
        sqlx::query_scalar::<_, jiff_sqlx::Timestamp>(
            "SELECT last_login_at FROM users WHERE id=$1"
        )
        .bind(user)
        .fetch_one(&db.pool)
        .await?,
        recorded
    );
    assert_eq!(
        crate::api::handlers::auth::activity::fixtures::recorded(&db.pool, user, "login").await?,
        [
            "failed passkey x1 203.0.113.5",
            "success passkey x1 203.0.113.5"
        ]
    );
    Ok(())
}

/// A real verified proof must not publish credential usage or sessions when MFA storage is unavailable.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn webauthn_http_passkey_mfa_storage_failure_returns_unavailable_and_rolls_back() -> Result<()>
{
    use crate::api::{handlers::auth::passkeys, state::AppState};
    use crate::webauthn::{PasskeyRepo, serialize_passkey};
    use service_utils::request_id::with_request_correlation;
    let db = TestDb::new()
        .await?
        .context("Passkey HTTP regression requires PostgreSQL")?;
    let user = insert_test_user(&db.pool).await?;
    let service = self::passkeys(db.pool.clone(), 300, 100)?;
    let mut authenticator = Authenticator::new()?;
    let (id, challenge) = service
        .register_begin(user, "user@example.com", "User", vec![1; 32], ORIGIN)
        .await?;
    let key = service
        .register_finish(
            id,
            user,
            &[1; 32],
            ORIGIN,
            authenticator.register(&challenge)?,
        )
        .await
        .map_err(|_| anyhow!("registration"))?;
    let before = serialize_passkey(&key)?;
    PasskeyRepo::create_passkey(&db.pool, user, &authenticator.id, &before, None).await?;
    let (admission, signer, kid) = test_admission_context()?;
    let zero = issue_zero_token(&signer, &kid, AdmissionPurpose::Login)?;
    let router = with_request_correlation(
        Router::new()
            .route("/finish", post(passkeys::passkey_login_finish))
            .with_state(AppState {
                admission,
                passkeys: Arc::new(self::passkeys(db.pool.clone(), 300, 100)?),
                ..AppState::for_tests(db.pool.clone())?
            }),
    );
    let (id, challenge) = service.auth_begin(ORIGIN).await?;
    let proof = authenticator.authenticate(&challenge, user)?;
    sqlx::query("ALTER TABLE user_mfa_state RENAME TO unavailable_mfa_state")
        .execute(&db.pool)
        .await?;
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/finish")
                .header(CONTENT_TYPE, "application/json")
                .header("Origin", ORIGIN)
                .header("X-Permesi-Zero-Token", &zero)
                .body(Body::from(serde_json::to_vec(
                    &json!({"auth_id":id,"response":proof}),
                )?))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(!response.headers().contains_key(SET_COOKIE));
    let body = to_bytes(response.into_body(), 4096).await?;
    assert!(!String::from_utf8_lossy(&body).contains("user_mfa_state"));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_sessions WHERE user_id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?,
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM passkey_audit_log WHERE user_id=$1 AND action='verify_success'"
        )
        .bind(user)
        .fetch_one(&db.pool)
        .await?,
        0
    );
    let after: Vec<u8> = sqlx::query_scalar("SELECT passkey_data FROM passkeys WHERE user_id=$1")
        .bind(user)
        .fetch_one(&db.pool)
        .await?;
    assert!(
        after == before,
        "Failed issuance committed credential usage"
    );
    sqlx::query("ALTER TABLE unavailable_mfa_state RENAME TO user_mfa_state")
        .execute(&db.pool)
        .await?;
    super::super::mfa::storage::upsert_mfa_state(
        &db.pool,
        user,
        super::super::mfa::MfaState::Enabled,
        None,
    )
    .await?;
    let (id, challenge) = service.auth_begin(ORIGIN).await?;
    let proof = authenticator.authenticate(&challenge, user)?;
    let response = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/finish")
                .header(CONTENT_TYPE, "application/json")
                .header("Origin", ORIGIN)
                .header("X-Permesi-Zero-Token", &zero)
                .body(Body::from(serde_json::to_vec(
                    &json!({"auth_id":id,"response":proof}),
                )?))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.headers().contains_key(SET_COOKIE));
    assert_eq!(
        crate::api::handlers::auth::activity::fixtures::recorded(&db.pool, user, "login").await?,
        ["second_factor_required passkey x1 -"]
    );
    Ok(())
}

#[tokio::test]
async fn webauthn_current_security_key_counter_never_regresses() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = insert_test_user(&db.pool).await?;
    let id = vec![7u8; 32];
    crate::webauthn::SecurityKeyRepo::create_key(&db.pool, user, &id, b"{}", "test", 0).await?;
    crate::webauthn::SecurityKeyRepo::update_key_usage(&db.pool, &id, 2).await?;
    assert!(
        crate::webauthn::SecurityKeyRepo::update_key_usage(&db.pool, &id, 1)
            .await
            .is_err()
    );
    assert!(
        crate::webauthn::SecurityKeyRepo::update_key_usage(&db.pool, &id, 2)
            .await
            .is_err()
    );
    assert!(
        crate::webauthn::SecurityKeyRepo::update_key_usage(&db.pool, &id, 0)
            .await
            .is_err()
    );
    let (a, b) = tokio::join!(
        crate::webauthn::SecurityKeyRepo::update_key_usage(&db.pool, &id, 3),
        crate::webauthn::SecurityKeyRepo::update_key_usage(&db.pool, &id, 3)
    );
    assert_eq!(usize::from(a.is_ok()) + usize::from(b.is_ok()), 1);
    Ok(())
}

/// Runs the repository's transactional schema smoke script before and after reapplication.
#[tokio::test]
async fn webauthn_schema_reapplication_preserves_runtime_backstops() -> Result<()> {
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let mut connection = db.pool.acquire().await?;
    sqlx::query("CREATE ROLE permesi_runtime NOLOGIN")
        .execute(&mut *connection)
        .await?;
    test_support::sql::execute_script(&mut connection, "02_permesi.sql", PERMESI_SCHEMA_SQL)
        .await?;
    let verify = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../db/sql/verify_permesi.sql"
    ));
    test_support::sql::execute_script(&mut connection, "verify_permesi.sql", verify).await?;
    // Reproduce the broad development bootstrap before the restrictive grants reapply.
    sqlx::query("GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO permesi_runtime")
        .execute(&mut *connection)
        .await?;
    test_support::sql::execute_script(&mut connection, "02_permesi.sql", PERMESI_SCHEMA_SQL)
        .await?;
    test_support::sql::execute_script(&mut connection, "verify_permesi.sql", verify).await?;
    Ok(())
}

/// Malformed hardware-key finish requests spend the same durable login challenge budget.
#[tokio::test]
async fn webauthn_malformed_finish_exhausts_shared_challenge() -> Result<()> {
    use crate::api::{
        handlers::auth::{mfa::webauthn, storage},
        state::AppState,
    };
    let db = TestDb::new()
        .await?
        .context("WebAuthn challenge regression requires a container runtime")?;
    let user = insert_test_user(&db.pool).await?;
    let token = storage::insert_mfa_challenge_session(&db.pool, user, 300).await?;
    let hash = hash_session_token(&token);
    sqlx::query("UPDATE user_mfa_challenge_sessions SET max_attempts=1 WHERE session_hash=$1")
        .bind(&hash)
        .execute(&db.pool)
        .await?;
    let service = Arc::new(SecurityKeyService::new(
        db.pool.clone(),
        "example.com",
        &[ORIGIN.into()],
        &[1; 32],
        300,
        100,
        1000,
    )?);
    let app = Router::new()
        .route("/authenticate", post(webauthn::authenticate_finish))
        .with_state(AppState {
            security_keys: service,
            ..AppState::for_tests(db.pool.clone())?
        });
    let request = || {
        Request::builder()
            .method("POST")
            .uri("/authenticate")
            .header(COOKIE, format!("__Host-permesi_session={token}"))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
    };
    let terminal = app.clone().oneshot(request()?).await?;
    assert_eq!(terminal.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(terminal.headers().get(SET_COOKIE).is_none());
    let body = to_bytes(terminal.into_body(), usize::MAX).await?;
    let envelope: serde_json::Value = serde_json::from_slice(&body)?;
    assert_eq!(
        envelope
            .pointer("/error/code")
            .and_then(serde_json::Value::as_str),
        Some("mfa_challenge_exhausted")
    );
    assert_eq!(
        app.oneshot(request()?).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let attempts: i32 = sqlx::query_scalar(
        "SELECT failed_attempts FROM user_mfa_challenge_sessions WHERE session_hash=$1",
    )
    .bind(&hash)
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(attempts, 1);
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_sessions WHERE user_id=$1")
        .bind(user)
        .fetch_one(&db.pool)
        .await?;
    assert_eq!(sessions, 0);
    Ok(())
}

/// The served router caps the session-bound `WebAuthn` finish bodies at 32 KiB, but only
/// after the session check: callers without a session still get 401, and an oversized
/// MFA proof spends a challenge attempt like any other malformed proof.
#[tokio::test]
async fn webauthn_finish_body_cap_applies_after_session_checks() -> Result<()> {
    use crate::api::{
        handlers::{MAX_WEBAUTHN_JSON_BYTES, auth::storage},
        state::AppState,
    };
    let db = TestDb::new()
        .await?
        .context("WebAuthn body cap regression requires a container runtime")?;
    let challenged = insert_test_user(&db.pool).await?;
    let challenge = storage::insert_mfa_challenge_session(&db.pool, challenged, 300).await?;
    let enrolling = insert_test_user(&db.pool).await?;
    super::super::mfa::storage::upsert_mfa_state(
        &db.pool,
        enrolling,
        super::super::mfa::MfaState::RequiredUnenrolled,
        None,
    )
    .await?;
    let bootstrap = storage::insert_mfa_bootstrap_session(&db.pool, enrolling, 300).await?;
    let full_user = insert_test_user(&db.pool).await?;
    let full = storage::insert_session(&db.pool, full_user, 300).await?;
    let app = crate::api::build_router(
        &AppState::for_tests(db.pool.clone())?,
        crate::api::test_http_limits()?,
    )?;

    let padding = "A".repeat(MAX_WEBAUTHN_JSON_BYTES);
    let oversized = serde_json::to_vec(&json!({
        "auth_id": Uuid::new_v4(),
        "reg_id": Uuid::new_v4(),
        "label": "key",
        "response": {"id": padding},
    }))?;
    let post = |path: &str, session: Option<&str>| {
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header("Origin", "https://permesi.dev")
            .header(CONTENT_TYPE, "application/json");
        if let Some(token) = session {
            request = request.header(COOKIE, format!("__Host-permesi_session={token}"));
        }
        request.body(Body::from(oversized.clone()))
    };
    let routes = [
        (
            "/v1/auth/mfa/webauthn/authenticate/finish",
            challenge.as_str(),
        ),
        ("/v1/auth/mfa/webauthn/register/finish", bootstrap.as_str()),
        ("/v1/me/webauthn/register/finish", full.as_str()),
    ];
    for (path, session) in routes {
        let anonymous = app.clone().oneshot(post(path, None)?).await?;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED, "{path}");
        let authenticated = app.clone().oneshot(post(path, Some(session))?).await?;
        assert_eq!(
            authenticated.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "{path}"
        );
    }

    let attempts: i32 = sqlx::query_scalar(
        "SELECT failed_attempts FROM user_mfa_challenge_sessions WHERE session_hash=$1",
    )
    .bind(hash_session_token(&challenge))
    .fetch_one(&db.pool)
    .await?;
    assert_eq!(attempts, 1);
    Ok(())
}

/// Every key and passkey is loaded for a ceremony, so their number and labels are limited.
#[tokio::test]
async fn webauthn_enrollment_refuses_long_labels_and_full_accounts() -> Result<()> {
    use crate::api::{handlers::auth::storage, state::AppState};
    use crate::webauthn::{MAX_CREDENTIALS, PasskeyRepo, SecurityKeyRepo};
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = insert_test_user(&db.pool).await?;
    let session = storage::insert_session(&db.pool, user, 300).await?;
    let app = crate::api::build_router(
        &AppState::for_tests(db.pool.clone())?,
        crate::api::test_http_limits()?,
    )?;
    let post = async |path: &str, body: serde_json::Value| -> Result<StatusCode> {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header("Origin", "https://permesi.dev")
            .header(CONTENT_TYPE, "application/json")
            .header(COOKIE, format!("__Host-permesi_session={session}"))
            .body(Body::from(body.to_string()))?;
        Ok(app.clone().oneshot(request).await?.status())
    };
    let finish = "/v1/auth/mfa/webauthn/register/finish";
    let labelled =
        |label: String| json!({"reg_id": Uuid::new_v4(), "label": label, "response": {}});
    assert_eq!(
        post(finish, labelled("a".repeat(256))).await?,
        StatusCode::BAD_REQUEST
    );

    let start = "/v1/auth/mfa/webauthn/register/start";
    assert_ne!(post(start, json!({})).await?, StatusCode::CONFLICT);
    for n in 0..MAX_CREDENTIALS {
        assert!(!SecurityKeyRepo::is_full(&db.pool, user).await?);
        assert!(!PasskeyRepo::is_full(&db.pool, user).await?);
        let id = Sha256::digest(n.to_be_bytes()).to_vec();
        SecurityKeyRepo::create_key(&db.pool, user, &id, b"{}", "key", 0).await?;
        PasskeyRepo::create_passkey(&db.pool, user, &id, b"{}", None).await?;
    }
    assert!(PasskeyRepo::is_full(&db.pool, user).await?);
    assert_eq!(post(start, json!({})).await?, StatusCode::CONFLICT);
    let removed = Sha256::digest(0_i64.to_be_bytes());
    SecurityKeyRepo::delete_key(&db.pool, user, &removed).await?;
    assert_ne!(post(start, json!({})).await?, StatusCode::CONFLICT);
    Ok(())
}

/// Enrollment and challenge elevation replace exact limited cookies on a different replica.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn webauthn_http_mfa_elevation_is_single_session_and_rotation_safe() -> Result<()> {
    use crate::api::{
        handlers::auth::{mfa::webauthn, principal::require_auth, storage},
        state::AppState,
    };
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let user = insert_test_user(&db.pool).await?;
    let single = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(1))
        .connect_with(db.pool.connect_options().as_ref().clone())
        .await?;
    let a = SecurityKeyService::new(
        db.pool.clone(),
        "example.com",
        &[ORIGIN.into()],
        &[1; 32],
        300,
        100,
        1000,
    )?;
    let b = Arc::new(SecurityKeyService::new(
        single.clone(),
        "example.com",
        &[ORIGIN.into()],
        &[1; 32],
        300,
        100,
        1000,
    )?);
    let app = Router::new()
        .route("/register", post(webauthn::register_finish))
        .route("/authenticate", post(webauthn::authenticate_finish))
        .route(
            "/key/{credential_id}",
            axum::routing::delete(webauthn::delete_key),
        )
        .with_state(AppState {
            security_keys: b,
            ..AppState::for_tests(single.clone())?
        });
    super::super::mfa::storage::upsert_mfa_state(
        &db.pool,
        user,
        super::super::mfa::MfaState::RequiredUnenrolled,
        None,
    )
    .await?;
    only_with_deadline(&db.pool, "user_sessions").await?;
    let bootstrap = storage::insert_mfa_bootstrap_session(&db.pool, user, 300).await?;
    let stale = storage::insert_mfa_bootstrap_session(&db.pool, user, 300).await?;
    let (stale_challenge, stale_id) = a
        .register_begin(
            user,
            "user@example.com",
            ORIGIN,
            &hash_session_token(&stale),
        )
        .await?;
    let (challenge, id) = a
        .register_begin(
            user,
            "user@example.com",
            ORIGIN,
            &hash_session_token(&bootstrap),
        )
        .await?;
    let mut authenticator = Authenticator::new()?;
    let response = app.clone().oneshot(Request::builder().method("POST").uri("/register").header("Origin",ORIGIN).header(COOKIE,format!("__Host-permesi_session={bootstrap}")).header(CONTENT_TYPE,"application/json").body(Body::from(serde_json::to_vec(&json!({"reg_id":id,"label":"test","response":authenticator.register(&challenge)?}))?))?).await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        COOKIE,
        response
            .headers()
            .get(SET_COOKIE)
            .context("replacement cookie")?
            .to_str()?
            .split(';')
            .next()
            .context("cookie pair")?
            .parse()?,
    );
    assert_eq!(
        require_auth(&headers, &db.pool)
            .await
            .map_err(|_| anyhow!("full authority"))?
            .user_id,
        user
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM user_mfa_bootstrap_sessions WHERE user_id=$1"
        )
        .bind(user)
        .fetch_one(&db.pool)
        .await?,
        0
    );
    let attacker = Authenticator::new()?;
    let stale_response = app.clone().oneshot(Request::builder().method("POST").uri("/register")
        .header("Origin", ORIGIN).header(COOKIE,format!("__Host-permesi_session={stale}"))
        .header(CONTENT_TYPE,"application/json").body(Body::from(serde_json::to_vec(&json!({"reg_id":stale_id,"label":"attacker","response":attacker.register(&stale_challenge)?}))?))?).await?;
    assert_eq!(stale_response.status(), StatusCode::UNAUTHORIZED);
    assert!(stale_response.headers().get(SET_COOKIE).is_none());
    let credential: Vec<u8> =
        sqlx::query_scalar("SELECT credential_id FROM security_keys WHERE user_id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?;
    let stale_delete = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/key/{}", hex::encode(credential)))
                .header(COOKIE, format!("__Host-permesi_session={stale}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(stale_delete.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM security_keys WHERE user_id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?,
        1
    );
    let limited = storage::insert_mfa_challenge_session(&db.pool, user, 300).await?;
    let (challenge, id) = a
        .auth_begin(user, ORIGIN, &hash_session_token(&limited))
        .await?;
    let proof = authenticator.authenticate(&challenge, user)?;
    let body = serde_json::to_vec(&json!({"auth_id":id,"response":proof}))?;
    let request = || {
        Request::builder()
            .method("POST")
            .uri("/authenticate")
            .header("Origin", ORIGIN)
            .header(COOKIE, format!("__Host-permesi_session={limited}"))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(body.clone()))
    };
    // After a provider the key is the first proof, and it is checked before the session's transaction.
    sqlx::raw_sql(
        "UPDATE user_sessions SET proved_at=NULL;
         UPDATE user_mfa_challenge_sessions SET local_auth=FALSE,proved_at=NULL",
    )
    .execute(&db.pool)
    .await?;
    let key = async { Ok(app.clone().oneshot(request()?).await?) };
    let (response, before) = last_moment_before(&single, "user_sessions", key).await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.headers().get(SET_COOKIE).is_some());
    let proved: jiff_sqlx::Timestamp =
        sqlx::query_scalar("SELECT max(proved_at) FROM user_sessions")
            .fetch_one(&db.pool)
            .await?;
    assert!(proved.to_jiff() < before.to_jiff());
    assert_eq!(
        app.clone().oneshot(request()?).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let limited = storage::insert_mfa_challenge_session(&db.pool, user, 300).await?;
    let (challenge, id) = a
        .auth_begin(user, ORIGIN, &hash_session_token(&limited))
        .await?;
    let proof = authenticator.authenticate(&challenge, user)?;
    storage::rotate_password_and_clear_sessions(&db.pool, user, &[3; 32]).await?;
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/authenticate")
                .header("Origin", ORIGIN)
                .header(COOKIE, format!("__Host-permesi_session={limited}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(
                    &json!({"auth_id":id,"response":proof}),
                )?))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(SET_COOKIE).is_none());
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_sessions WHERE user_id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?,
        0
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM security_keys WHERE user_id=$1")
            .bind(user)
            .fetch_one(&db.pool)
            .await?,
        1
    );
    Ok(())
}

/// Replaced/deleted keys and stale counters are proof rejections, never dependency outages.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn webauthn_http_rejected_current_key_proofs_are_400_without_session_authority() -> Result<()>
{
    use crate::api::{
        handlers::auth::{mfa::webauthn, storage},
        state::AppState,
    };
    let db = TestDb::new()
        .await?
        .context("key rejection integration requires a container runtime")?;
    let service = Arc::new(SecurityKeyService::new(
        db.pool.clone(),
        "example.com",
        &[ORIGIN.into()],
        &[1; 32],
        300,
        100,
        1000,
    )?);
    let app = Router::new()
        .route("/authenticate", post(webauthn::authenticate_finish))
        .with_state(AppState {
            security_keys: service.clone(),
            ..AppState::for_tests(db.pool.clone())?
        });
    for mutation in ["replacement", "deleted", "counter", "valid"] {
        let user = insert_test_user(&db.pool).await?;
        let mut authenticator = Authenticator::new()?;
        let (challenge, id) = service
            .register_begin(user, "user@example.com", ORIGIN, &[1; 32])
            .await?;
        service
            .register_finish(
                id,
                ORIGIN,
                authenticator.register(&challenge)?,
                user,
                "Key",
                &[1; 32],
            )
            .await?;
        super::super::mfa::storage::upsert_mfa_state(
            &db.pool,
            user,
            super::super::mfa::MfaState::Enabled,
            None,
        )
        .await?;
        let token = storage::insert_mfa_challenge_session(&db.pool, user, 300).await?;
        let (challenge, id) = service
            .auth_begin(user, ORIGIN, &hash_session_token(&token))
            .await?;
        let proof = authenticator.authenticate(&challenge, user)?;
        let mutation = match mutation {
            "replacement" => {
                Some("UPDATE security_keys SET public_key=decode('00','hex') WHERE user_id=$1")
            }
            "deleted" => Some("DELETE FROM security_keys WHERE user_id=$1"),
            "counter" => Some("UPDATE security_keys SET sign_count=100 WHERE user_id=$1"),
            _ => None,
        };
        if let Some(query) = mutation {
            sqlx::query(query).bind(user).execute(&db.pool).await?;
        }
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/authenticate")
                    .header("Origin", ORIGIN)
                    .header("x-permesi-client-ip", "203.0.113.5")
                    .header(COOKIE, format!("__Host-permesi_session={token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(
                        &json!({"auth_id":id,"response":proof}),
                    )?))?,
            )
            .await?;
        assert_eq!(
            response.status(),
            if mutation.is_some() {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::NO_CONTENT
            }
        );
        assert_eq!(
            response.headers().get(SET_COOKIE).is_some(),
            mutation.is_none()
        );
        let outcome = if mutation.is_some() {
            "failed"
        } else {
            "success"
        };
        assert_eq!(
            crate::api::handlers::auth::activity::fixtures::recorded(&db.pool, user, "login")
                .await?,
            [format!("{outcome} security_key x1 203.0.113.5")]
        );
        if mutation.is_some() {
            assert_eq!(
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_sessions WHERE user_id=$1")
                    .bind(user)
                    .fetch_one(&db.pool)
                    .await?,
                0
            );
            assert_eq!(
                sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM user_mfa_challenge_sessions WHERE user_id=$1"
                )
                .bind(user)
                .fetch_one(&db.pool)
                .await?,
                1
            );
        }
    }
    Ok(())
}

/// K valid concurrent finishes on K pooled connections never need a second checkout while locked.
#[tokio::test]
async fn webauthn_http_concurrent_logins_do_not_starve_the_issuance_pool() -> Result<()> {
    use crate::api::{handlers::auth::passkeys, state::AppState};
    use crate::webauthn::{PasskeyRepo, serialize_passkey};
    let Some(db) = TestDb::new().await? else {
        return Ok(());
    };
    let a = self::passkeys(db.pool.clone(), 300, 100)?;
    let (admission, signer, kid) = test_admission_context()?;
    let zero = issue_zero_token(&signer, &kid, AdmissionPurpose::Login)?;
    let pool = PgPoolOptions::new()
        .max_connections(3)
        .acquire_timeout(Duration::from_secs(1))
        .connect_with(db.pool.connect_options().as_ref().clone())
        .await?;
    let app = service_utils::request_id::with_request_correlation(
        Router::new()
            .route("/finish", post(passkeys::passkey_login_finish))
            .with_state(AppState {
                admission,
                passkeys: Arc::new(self::passkeys(pool.clone(), 300, 100)?),
                ..AppState::for_tests(pool)?
            }),
    );
    let mut tasks = Vec::new();
    for _ in 0..3 {
        let user = insert_test_user(&db.pool).await?;
        let mut authenticator = Authenticator::new()?;
        let (id, options) = a
            .register_begin(user, "test@example.com", "Test", vec![1; 32], ORIGIN)
            .await?;
        let key = a
            .register_finish(
                id,
                user,
                &[1; 32],
                ORIGIN,
                authenticator.register(&options)?,
            )
            .await
            .map_err(|_| anyhow!("registration"))?;
        PasskeyRepo::create_passkey(
            &db.pool,
            user,
            &authenticator.id,
            &serialize_passkey(&key)?,
            None,
        )
        .await?;
        let (id, options) = a.auth_begin(ORIGIN).await?;
        let proof = authenticator.authenticate(&options, user)?;
        let request = Request::builder()
            .method("POST")
            .uri("/finish")
            .header(CONTENT_TYPE, "application/json")
            .header("Origin", ORIGIN)
            .header("X-Permesi-Zero-Token", &zero)
            .body(Body::from(serde_json::to_vec(
                &json!({"auth_id":id,"response":proof}),
            )?))?;
        tasks.push((app.clone(), request));
    }
    let handles: Vec<_> = tasks
        .into_iter()
        .map(|(app, request)| tokio::spawn(app.oneshot(request)))
        .collect();
    for handle in handles {
        let response = tokio::time::timeout(Duration::from_secs(5), handle).await???;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(response.headers().get(SET_COOKIE).is_some());
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM user_sessions")
            .fetch_one(&db.pool)
            .await?,
        3
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM webauthn_exchanges WHERE purpose='passkey_login'"
        )
        .fetch_one(&db.pool)
        .await?,
        0
    );
    Ok(())
}

/// An anonymous assertion consumed before suspension cannot issue authority after recovery.
#[tokio::test]
async fn webauthn_http_login_cutoff_rechecks_consumed_proof_after_identity_wait() -> Result<()> {
    use crate::api::{handlers::auth::passkeys, state::AppState};
    use crate::webauthn::{PasskeyRepo, serialize_passkey};
    use service_utils::request_id::with_request_correlation;
    let db = TestDb::new()
        .await?
        .context("Containment regression requires PostgreSQL")?;
    let user = insert_test_user(&db.pool).await?;
    let service = self::passkeys(db.pool.clone(), 300, 100)?;
    let mut authenticator = Authenticator::new()?;
    let (id, challenge) = service
        .register_begin(user, "user@example.com", "User", vec![1; 32], ORIGIN)
        .await?;
    let key = service
        .register_finish(
            id,
            user,
            &[1; 32],
            ORIGIN,
            authenticator.register(&challenge)?,
        )
        .await
        .map_err(|_| anyhow!("registration"))?;
    PasskeyRepo::create_passkey(
        &db.pool,
        user,
        &authenticator.id,
        &serialize_passkey(&key)?,
        None,
    )
    .await?;
    let (admission, signer, kid) = test_admission_context()?;
    let zero = issue_zero_token(&signer, &kid, AdmissionPurpose::Login)?;
    let state = AppState {
        admission,
        passkeys: Arc::new(service),
        ..AppState::for_tests(db.pool.clone())?
    };
    let (id, challenge) = state.passkeys.auth_begin(ORIGIN).await?;
    let proof = authenticator.authenticate(&challenge, user)?;
    let router = with_request_correlation(
        Router::new()
            .route("/finish", post(passkeys::passkey_login_finish))
            .with_state(state),
    );
    let mut blocker = db.pool.begin().await?;
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR NO KEY UPDATE")
        .bind(user)
        .execute(&mut *blocker)
        .await?;
    let task = tokio::spawn(async move {
        router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/finish")
                    .header(CONTENT_TYPE, "application/json")
                    .header("Origin", ORIGIN)
                    .header("X-Permesi-Zero-Token", zero)
                    .body(Body::from(serde_json::to_vec(
                        &json!({"auth_id":id,"response":proof}),
                    )?))?,
            )
            .await
            .map_err(anyhow::Error::from)
    });
    tokio::time::timeout(crate::api::handlers::auth::OBSERVED_WITHIN,async {
        loop {
            let waiting: bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE 'SELECT status::text FROM users WHERE id=$1 AND authentication_not_before%')").fetch_one(&db.pool).await?;
            if waiting {return Ok::<_,anyhow::Error>(());}
            tokio::task::yield_now().await;
        }
    }).await.context("Passkey login did not consume proof before identity lock")??;
    for status in ["disabled", "active"] {
        sqlx::query("UPDATE users SET status=$2::user_status WHERE id=$1")
            .bind(user)
            .bind(status)
            .execute(&mut *blocker)
            .await?;
    }
    blocker.commit().await?;
    let reply = task.await??;
    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    assert!(!reply.headers().contains_key(SET_COOKIE));
    let authority: (i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM user_sessions WHERE user_id=$1),(SELECT count(*) FROM passkey_audit_log WHERE user_id=$1 AND action='verify_success')")
        .bind(user).fetch_one(&db.pool).await?;
    assert_eq!(authority, (0, 0));
    Ok(())
}
