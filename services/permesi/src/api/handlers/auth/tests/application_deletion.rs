//! Step-up regressions for deleting an application, using real OPAQUE proofs, sessions and PostgreSQL.
//! The ignored browser test runs explicitly in the normal web-browser recipe.

#![allow(clippy::too_many_lines, clippy::too_many_arguments)]

use super::*;
use crate::api::{AppState, handlers::AdmissionVerifier};
use admission_token::{
    AdmissionTokenClaims, AdmissionTokenFooter, PaserkKey, PaserkKeySet, build_token,
    encode_signing_input,
};
use ed25519_dalek::Signer;
use serde_json::Value;

pub(super) const EMAIL: &str = "owner@deletion-browser.test";

/// Owns an actual password registration, stale full session, and an application of this operator.
pub(super) struct Fixture {
    pub(super) db: TestDb,
    pub(super) state: AppState,
    pub(super) router: Router,
    pub(super) token: String,
    other_token: String,
    password: String,
    pub(super) user: Uuid,
    application: Uuid,
    pub(super) admission: String,
}

impl Fixture {
    /// Installs compatible OPAQUE registration material and a signed admission verifier fixture.
    pub(super) async fn new() -> Result<Option<Self>> {
        let Some(db) = TestDb::new().await? else {
            return Ok(None);
        };
        let password = Uuid::new_v4().to_string();
        let mut state = AppState::for_tests(db.pool.clone())?;
        Arc::make_mut(&mut state.oauth).config.issuer = "https://issuer.test".into();
        let mut rng = rand::rngs::StdRng::try_from_rng(&mut rand::rngs::SysRng)?;
        let start = ClientRegistration::<OpaqueSuite>::start(&mut rng, password.as_bytes())?;
        let response = ServerRegistration::<OpaqueSuite>::start(
            state.auth.opaque().server_setup(),
            start.message,
            EMAIL.as_bytes(),
        )?;
        let ksf = argon2::Argon2::default();
        let finish = start.state.finish(
            &mut rng,
            password.as_bytes(),
            response.message,
            ClientRegistrationFinishParameters::new(
                identifiers(EMAIL.as_bytes(), b"auth.permesi.dev"),
                Some(&ksf),
            ),
        )?;
        let record = ServerRegistration::finish(finish.message);
        let user = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id,email,opaque_registration_record,status) VALUES ($1,$2,$3,'active')")
            .bind(user).bind(EMAIL).bind(record.serialize().to_vec()).execute(&db.pool).await?;
        let token = generate_session_token()?;
        sqlx::query("INSERT INTO user_sessions (user_id,session_hash,created_at,auth_time,local_auth_at,expires_at) VALUES ($1,$2,NOW()-INTERVAL '20 minutes',NOW()-INTERVAL '20 minutes',NOW()-INTERVAL '20 minutes',NOW()+INTERVAL '1 hour')")
            .bind(user).bind(hash_session_token(&token)).execute(&db.pool).await?;
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let key = PaserkKey::from_ed25519_public_key_bytes(&signing.verifying_key().to_bytes())?;
        state.admission = Arc::new(AdmissionVerifier::new(
            PaserkKeySet {
                version: "v4".to_owned(),
                purpose: "public".to_owned(),
                active_kid: key.kid.clone(),
                keys: vec![key.clone()],
            },
            "https://genesis.test".to_owned(),
            "permesi".to_owned(),
        ));
        let now = unix_now();
        let input = encode_signing_input(
            &AdmissionTokenClaims {
                iss: "https://genesis.test".to_owned(),
                aud: "permesi".to_owned(),
                iat: admission_token::rfc3339_from_unix(now)?,
                exp: admission_token::rfc3339_from_unix(now + 120)?,
                jti: Uuid::new_v4().to_string(),
                sub: None,
                purpose: None,
                action: "admission".to_owned(),
            },
            &AdmissionTokenFooter { kid: key.kid },
        )?;
        let admission = build_token(
            &input.payload,
            &input.footer,
            &signing.sign(&input.pre_auth).to_bytes(),
        );
        let router = router(&state);
        let application = sqlx::query_scalar(
            "INSERT INTO applications (name,access,issuer,created_by)
             VALUES ('Deletion browser','everyone','https://issuer.test',$1) RETURNING id",
        )
        .bind(user)
        .fetch_one(&db.pool)
        .await?;
        let other = Uuid::new_v4();
        sqlx::query("INSERT INTO users (id,email,opaque_registration_record,status) VALUES ($1,'other@deletion-browser.test',$2,'active')")
            .bind(other).bind(record.serialize().to_vec()).execute(&db.pool).await?;
        for operator in [user, other] {
            sqlx::query("INSERT INTO platform_operators (user_id) VALUES ($1)")
                .bind(operator)
                .execute(&db.pool)
                .await?;
        }
        let other_token = generate_session_token()?;
        sqlx::query("INSERT INTO user_sessions (user_id,session_hash,expires_at) VALUES ($1,$2,NOW()+INTERVAL '1 hour')").bind(other).bind(hash_session_token(&other_token)).execute(&db.pool).await?;
        Ok(Some(Self {
            db,
            state,
            router,
            token,
            other_token,
            password,
            user,
            application,
            admission,
        }))
    }

    pub(super) fn path(&self) -> String {
        format!("/v1/applications/{}", self.application)
    }

    async fn deleted(&self) -> Result<bool> {
        Ok(
            sqlx::query_scalar("SELECT deleted_at IS NOT NULL FROM applications WHERE id=$1")
                .bind(self.application)
                .fetch_one(&self.db.pool)
                .await?,
        )
    }

    /// Captures server authentication time without exposing session hashes or passwords.
    async fn auth_time(&self) -> Result<i64> {
        Ok(sqlx::query_scalar(
            "SELECT EXTRACT(EPOCH FROM auth_time)::bigint FROM user_sessions WHERE session_hash=$1",
        )
        .bind(hash_session_token(&self.token))
        .fetch_one(&self.db.pool)
        .await?)
    }

    /// Runs the real start/finish transcript; wrong passwords cannot generate a valid finalization.
    async fn transcript(&self, password: &str) -> Result<Option<Value>> {
        let mut rng = rand::rngs::StdRng::try_from_rng(&mut rand::rngs::SysRng)?;
        let start = ClientLogin::<OpaqueSuite>::start(&mut rng, password.as_bytes())?;
        let response = call(
            &self.router,
            &self.token,
            &self.admission,
            "POST",
            "/v1/auth/opaque/reauth/start",
            Some(json!({"credential_request":STANDARD.encode(start.message.serialize())})),
        )
        .await?;
        assert_eq!(response.0, StatusCode::OK);
        let credential = CredentialResponse::<OpaqueSuite>::deserialize(
            &STANDARD.decode(
                response
                    .1
                    .get("credential_response")
                    .and_then(Value::as_str)
                    .context("credential response")?,
            )?,
        )?;
        let ksf = argon2::Argon2::default();
        let finish = start.state.finish(
            &mut rng,
            password.as_bytes(),
            credential,
            ClientLoginFinishParameters::new(
                None,
                identifiers(EMAIL.as_bytes(), b"auth.permesi.dev"),
                Some(&ksf),
            ),
        );
        let Ok(finish) = finish else {
            return Ok(None);
        };
        Ok(Some(
            json!({"login_id":response.1.get("login_id").context("login id")?,"credential_finalization":STANDARD.encode(finish.message.serialize())}),
        ))
    }

    /// Enters the password again in the session of `token`.
    pub(super) async fn confirm(&self) -> Result<StatusCode> {
        let payload = self.transcript(&self.password).await?;
        let path = "/v1/auth/opaque/reauth/finish";
        let (status, _) = call(
            &self.router,
            &self.token,
            &self.admission,
            "POST",
            path,
            Some(payload.context("right password")?),
        )
        .await?;
        Ok(status)
    }

    /// Whether `password` is right. Another account must not be able to use the proof.
    async fn proof(&self, password: &str) -> Result<bool> {
        let Some(payload) = self.transcript(password).await? else {
            return Ok(false);
        };
        assert_eq!(
            call(
                &self.router,
                &self.other_token,
                &self.admission,
                "POST",
                "/v1/auth/opaque/reauth/finish",
                Some(payload.clone())
            )
            .await?
            .0,
            StatusCode::UNAUTHORIZED
        );
        // A foreign-session attempt consumes the single-use exchange; restart the valid proof.
        Ok(true)
    }
}

/// Executes a production handler without recording cookies, transcripts or secrets in logs.
/// The production routes on `state`.
pub(super) fn router(state: &AppState) -> Router {
    service_utils::api_error::with_error_envelope(
        crate::api::router()
            .split_for_parts()
            .0
            .with_state(state.clone()),
    )
}

pub(super) async fn call(
    router: &Router,
    token: &str,
    admission: &str,
    method: &str,
    path: &str,
    payload: Option<Value>,
) -> Result<(StatusCode, Value)> {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(COOKIE, format!("__Host-permesi_session={token}"))
        .header("X-Permesi-Zero-Token", admission);
    let body = if let Some(payload) = payload {
        request = request.header(CONTENT_TYPE, "application/json");
        Body::from(payload.to_string())
    } else {
        Body::empty()
    };
    let response = router.clone().oneshot(request.body(body)?).await?;
    let status = response.status();
    let body = to_bytes(response.into_body(), 65536).await?;
    Ok((
        status,
        if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body)?
        },
    ))
}

/// Password success refreshes only the session; replay and wrong-account proofs cannot authorize deletion.
#[tokio::test]
async fn application_deletion_requires_real_proof_and_a_separate_request() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let before = f.auth_time().await?;
    let blocked = call(&f.router, &f.token, &f.admission, "DELETE", &f.path(), None).await?;
    assert_eq!(blocked.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        blocked
            .1
            .get("error")
            .and_then(|e| e.get("code"))
            .context("error code")?,
        "reauthentication_required"
    );
    assert!(!f.proof("wrong-password").await?);
    assert_eq!(f.auth_time().await?, before);
    assert!(f.proof(&f.password).await?);
    assert_eq!(
        f.auth_time().await?,
        before,
        "Foreign-session proof must not refresh the operator"
    );
    let payload = f.transcript(&f.password).await?.context("right password")?;
    assert_eq!(
        call(
            &f.router,
            &f.token,
            &f.admission,
            "POST",
            "/v1/auth/opaque/reauth/finish",
            Some(payload.clone())
        )
        .await?
        .0,
        StatusCode::NO_CONTENT
    );
    assert!(f.auth_time().await? > before);
    assert_eq!(
        call(
            &f.router,
            &f.token,
            &f.admission,
            "POST",
            "/v1/auth/opaque/reauth/finish",
            Some(payload)
        )
        .await?
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        !f.deleted().await?,
        "Reauthentication alone must never delete"
    );
    assert_eq!(
        call(&f.router, &f.token, &f.admission, "DELETE", &f.path(), None)
            .await?
            .0,
        StatusCode::NO_CONTENT
    );
    Ok(())
}

/// Loopback-only fixture controls simulate independent authority changes against real PostgreSQL.
#[derive(Clone)]
struct Control {
    pool: PgPool,
    user: Uuid,
    application: Uuid,
}

/// Mutates only the isolated test database; this handler is never part of the production router.
async fn control(
    axum::extract::State(c): axum::extract::State<Control>,
    axum::Json(value): axum::Json<Value>,
) -> Result<axum::Json<Value>, StatusCode> {
    let result: Result<Value> = async {
        match value.get("action").and_then(Value::as_str) {
            Some("stale") => {
                sqlx::query("UPDATE user_sessions SET created_at=NOW()-INTERVAL '20 minutes',auth_time=NOW()-INTERVAL '20 minutes', local_auth_at=NOW()-INTERVAL '20 minutes' WHERE user_id=$1").bind(c.user).execute(&c.pool).await?;
            }
            Some("operator_lost") => {
                sqlx::query("UPDATE platform_operators SET enabled=false WHERE user_id=$1").bind(c.user).execute(&c.pool).await?;
            }
            Some("operator") => {
                sqlx::query("UPDATE platform_operators SET enabled=true WHERE user_id=$1").bind(c.user).execute(&c.pool).await?;
            }
            Some("status") => {}
            _ => anyhow::bail!("Unknown fixture control"),
        }
        let active: bool = sqlx::query_scalar("SELECT deleted_at IS NULL FROM applications WHERE id=$1").bind(c.application).fetch_one(&c.pool).await?;
        let auth_time: i64 = sqlx::query_scalar("SELECT EXTRACT(EPOCH FROM auth_time)::bigint FROM user_sessions WHERE user_id=$1 LIMIT 1").bind(c.user).fetch_one(&c.pool).await?;
        Ok(json!({"active":active,"auth_time":auth_time}))
    }.await;
    result
        .map(axum::Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

/// Runs the compiled CSR console against real OPAQUE, PostgreSQL and signed admission verification.
#[tokio::test]
#[ignore = "requires Chromium, Node and built WASM; run just web-test-browser"]
async fn application_deletion_browser_real_opaque_and_postgres() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        anyhow::bail!("Browser fixture requires a container runtime");
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let admission = f.admission.clone();
    let fixture = Router::new()
        .route("/test/control", post(control))
        .with_state(Control {
            pool: f.db.pool.clone(),
            user: f.user,
            application: f.application,
        })
        .route(
            "/test/admission",
            get(move || {
                let admission = admission.clone();
                async move { axum::Json(json!({"token":admission})) }
            }),
        );
    let app = service_utils::api_error::with_error_envelope(
        crate::api::router()
            .split_for_parts()
            .0
            .with_state(f.state.clone()),
    )
    .merge(fixture);
    let stop = tokio_util::sync::CancellationToken::new();
    let signal = stop.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(signal.cancelled_owned())
            .await
    });
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = tokio::process::Command::new("node")
        .arg(root.join("apps/web/tests/application_deletion.mjs"))
        .env("PERMESI_DELETION_TEST_API", origin)
        .env(
            "PERMESI_DELETION_TEST_APPLICATION",
            f.application.to_string(),
        )
        .env("PERMESI_DELETION_TEST_SESSION", &f.token)
        .env("PERMESI_DELETION_TEST_OTHER_SESSION", &f.other_token)
        .env("PERMESI_DELETION_TEST_PASSWORD", &f.password)
        .kill_on_drop(true)
        .output();
    let result = tokio::time::timeout(Duration::from_secs(100), output).await;
    stop.cancel();
    server.await??;
    let output = result??;
    anyhow::ensure!(
        output.status.success(),
        "Browser test failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    anyhow::ensure!(
        String::from_utf8_lossy(&output.stdout).contains("browser passed"),
        "Browser completion marker missing"
    );
    assert!(f.deleted().await?, "The confirmed application must be gone");
    let ended: (Option<Uuid>, i64) =
        sqlx::query_as("SELECT actor_id,(SELECT count(*) FROM user_sessions) FROM sign_out_events")
            .fetch_one(&f.db.pool)
            .await?;
    assert_eq!(
        ended,
        (Some(f.user), 0),
        "Everybody must be signed out once"
    );
    Ok(())
}
