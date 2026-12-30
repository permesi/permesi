//! Check that committed auth transactions report the durable outbox ID, not a second ID.

use super::*;
use crate::api::{email::metrics::EmailMetrics, handlers::auth::ResetWindow};
use service_utils::request_id::{REQUEST_ID_HEADER, with_request_correlation};
use std::{cell::RefCell, future::Future, io, sync::OnceLock};
use tracing::instrument::WithSubscriber;

// Each Tokio test is current-thread; reuse one dispatcher without sharing its captured output.
thread_local! {
    static LOG: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}
static SUBSCRIBERS: OnceLock<[tracing::Dispatch; 2]> = OnceLock::new();
struct Output;

impl io::Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        LOG.with_borrow_mut(|log| log.write(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

async fn observe<T>(action: impl Future<Output = Result<T>>) -> Result<(T, Vec<String>)> {
    // While only one subscriber exists, tracing asks the thread that logs an event first whether
    // anybody wants it, and remembers the answer. The setup of either test logs the event outside
    // the capture. With a second subscriber it asks both, on every thread.
    let [subscriber, _] = SUBSCRIBERS.get_or_init(|| {
        let subscribers = [(); 2].map(|()| {
            tracing::Dispatch::new(
                tracing_subscriber::fmt()
                    .without_time()
                    .with_ansi(false)
                    .with_writer(|| Output)
                    .finish(),
            )
        });
        tracing::callsite::rebuild_interest_cache();
        subscribers
    });
    let result = action.with_subscriber(subscriber.clone()).await;
    let logs = LOG.with_borrow_mut(std::mem::take);
    let events = std::str::from_utf8(&logs)?
        .lines()
        .filter(|line| line.contains("email job enqueued"))
        .map(str::to_owned)
        .collect();
    Ok((result?, events))
}

fn check_event(events: &[String], id: Uuid, cancelled: u64) -> Result<&str> {
    let [event] = events else {
        anyhow::bail!("expected exactly one enqueue event, got {}", events.len());
    };
    for expected in [format!("job_id={id}"), format!("cancelled={cancelled}")] {
        assert!(
            event.split_whitespace().any(|field| field == expected),
            "enqueue event lacks the persisted job ID or committed cancellation count"
        );
    }
    Ok(event)
}

type Jobs = Vec<(Uuid, bool)>;

async fn jobs(pool: &PgPool, purpose: &str) -> Result<Jobs> {
    Ok(sqlx::query_as(
        "SELECT id, outcome IS NOT DISTINCT FROM 'cancelled' FROM email_outbox
         WHERE purpose::text=$1 ORDER BY id",
    )
    .bind(purpose)
    .fetch_all(pool)
    .await?)
}

fn replacement_id(jobs: &Jobs, original: Uuid) -> Result<Uuid> {
    assert_eq!(jobs.len(), 2);
    assert!(jobs.contains(&(original, true)));
    jobs.iter()
        .find_map(|&(id, retired)| (!retired).then_some(id))
        .context("replacement job missing")
}

async fn counters(metrics: &Arc<EmailMetrics>) -> Result<Vec<String>> {
    let response = metrics
        .router()
        .oneshot(Request::builder().uri("/metrics").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 32_768).await?;
    Ok(std::str::from_utf8(&body)?
        .lines()
        .filter(|line| line.starts_with("permesi_email_events_total{"))
        .map(str::to_owned)
        .collect())
}

fn check_counters(counters: &[String], purpose: &str, enqueued: u64, cancelled: u64) {
    for (event, count) in [("enqueued", enqueued), ("cancelled", cancelled)] {
        let expected = format!(
            "permesi_email_events_total{{purpose=\"{purpose}\",event=\"{event}\"}} {count}"
        );
        assert!(
            counters.contains(&expected),
            "missing {purpose}/{event}={count}"
        );
    }
}

#[tokio::test]
async fn verification_producer_links_only_committed_signup_and_resend_jobs() -> Result<()> {
    const PURPOSE: &str = "verify_email";
    const EMAIL: &str = "enqueue@example.test";
    let db = TestDb::with_connections(5).await?;
    let pool = &db.pool;
    let metrics = Arc::new(EmailMetrics::default());
    let mut config = auth_config();
    config.email_metrics = Some(Arc::clone(&metrics));
    let record = opaque_test_record()?;
    let signup = || insert_user_and_verification(pool, EMAIL, &record, &config, Admission::fresh());

    let (outcome, events) = observe(signup()).await?;
    assert!(matches!(outcome, SignupOutcome::Pending(_)));
    let [(original, false)] = jobs(pool, PURPOSE).await?[..] else {
        anyhow::bail!("expected one live verification job");
    };
    check_event(&events, original, 0)?;
    check_counters(&counters(&metrics).await?, PURPOSE, 1, 0);

    let (outcome, events) = observe(signup()).await?;
    assert!(matches!(outcome, SignupOutcome::Pending(_)));
    let replaced = jobs(pool, PURPOSE).await?;
    check_event(&events, replacement_id(&replaced, original)?, 1)?;
    let after_replacement = counters(&metrics).await?;
    check_counters(&after_replacement, PURPOSE, 2, 1);

    for (recipient, expected) in [
        (EMAIL, ResendOutcome::Cooldown),
        ("absent@example.test", ResendOutcome::Noop),
    ] {
        let (outcome, events) = observe(enqueue_resend_verification(
            pool,
            recipient,
            &config,
            Admission::fresh(),
        ))
        .await?;
        assert!(matches!(
            (outcome, expected),
            (ResendOutcome::Cooldown, ResendOutcome::Cooldown)
                | (ResendOutcome::Noop, ResendOutcome::Noop)
        ));
        assert_eq!(events, [] as [String; 0]);
        assert_eq!(jobs(pool, PURPOSE).await?, replaced);
        assert_eq!(counters(&metrics).await?, after_replacement);
    }

    sqlx::query("UPDATE email_verification_tokens SET created_at=created_at-interval '1 day'")
        .execute(pool)
        .await?;
    let (outcome, events) = observe(enqueue_resend_verification(
        pool,
        EMAIL,
        &config,
        Admission::fresh(),
    ))
    .await?;
    assert!(matches!(outcome, ResendOutcome::Queued));
    let resent = jobs(pool, PURPOSE).await?;
    assert_eq!(resent.len(), 3);
    assert!(replaced.iter().all(|job| resent.contains(job)));
    let (new, retired) = resent
        .iter()
        .find(|job| !replaced.contains(job))
        .context("resend job missing")?;
    assert!(!retired);
    check_event(&events, *new, 0)?;
    let after_resend = counters(&metrics).await?;
    check_counters(&after_resend, PURPOSE, 3, 1);

    let mut broken = config.clone();
    broken.mail_writer = None;
    let (failed, events) = observe(async {
        Ok(
            insert_user_and_verification(pool, EMAIL, &record, &broken, Admission::fresh())
                .await
                .is_err(),
        )
    })
    .await?;
    assert!(failed && events.is_empty());
    assert_eq!(
        jobs(pool, PURPOSE).await?,
        resent,
        "replacement cancellation must roll back"
    );
    assert_eq!(counters(&metrics).await?, after_resend);
    Ok(())
}

fn reset_router(
    pool: &PgPool,
    config: AuthConfig,
) -> Result<(Router, impl Fn() -> Result<String>)> {
    let state = Arc::new(AuthState::new(
        config,
        binding_state(),
        Arc::new(RateLimiter::postgres(
            pool.clone(),
            RateLimitConfig::new(600, 100, 50),
            super::super::rate_limit::SubjectKey::derive(&[0; 32])?,
        )),
        MfaConfig::new(),
    ));
    let (admission, signer, kid) = test_admission_context()?;
    let app = opaque_router(state, admission, pool.clone());
    Ok((with_request_correlation(app), move || {
        issue_zero_token(&signer, &kid, AdmissionPurpose::Reset)
    }))
}

async fn reset_request(
    app: &Router,
    admission: &str,
    email: &str,
) -> Result<axum::response::Response> {
    let request = Request::post("/v1/auth/opaque/password-reset/request")
        .header(CONTENT_TYPE, "application/json")
        .header("X-Permesi-Zero-Token", admission)
        .header(REQUEST_ID_HEADER, "client-chosen-probe")
        .body(Body::from(json!({"email": email}).to_string()))?;
    Ok(app.clone().oneshot(request).await?)
}

#[tokio::test]
async fn reset_producer_links_committed_jobs_to_the_issued_request_id() -> Result<()> {
    const PURPOSE: &str = "password_reset";
    const EMAIL: &str = "recover@example.test";
    let db = TestDb::with_connections(5).await?;
    let pool = &db.pool;
    let metrics = Arc::new(EmailMetrics::default());
    let mut config = auth_config();
    insert_user_and_verification(
        pool,
        EMAIL,
        &opaque_test_record()?,
        &config,
        Admission::fresh(),
    )
    .await?;
    sqlx::query("UPDATE users SET status='active',email_verified_at=now() WHERE email=$1")
        .bind(EMAIL)
        .execute(pool)
        .await?;
    config.email_metrics = Some(Arc::clone(&metrics));
    config.password_reset = Some(ResetWindow {
        ttl: 900,
        cooldown: 60,
        quota: crate::api::handlers::auth::registration::MailQuota {
            network: 100,
            mailbox: 100,
        },
    });
    let (app, admission) = reset_router(pool, config.clone())?;
    let (response, events) = observe(reset_request(&app, &admission()?, EMAIL)).await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let [(original, false)] = jobs(pool, PURPOSE).await?[..] else {
        anyhow::bail!("expected one live reset job");
    };
    let enqueue = check_event(&events, original, 0)?;
    let issued = response
        .headers()
        .get(REQUEST_ID_HEADER)
        .context("missing issued ID")?
        .to_str()?;
    let (span, event) = enqueue
        .split_once("email job enqueued")
        .context("missing enqueue event")?;
    let expected = format!("request_id={issued}");
    assert!(
        span.contains("http.request{") && span.split_whitespace().any(|field| field == expected)
    );
    assert_ne!(issued, "client-chosen-probe");
    assert!(!event.contains("client-chosen-probe"));
    let after_request = counters(&metrics).await?;
    check_counters(&after_request, PURPOSE, 1, 0);

    for email in [EMAIL, "absent@example.test"] {
        let (response, events) = observe(reset_request(&app, &admission()?, email)).await?;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(events, [] as [String; 0]);
        assert_eq!(jobs(pool, PURPOSE).await?, [(original, false)]);
        assert_eq!(counters(&metrics).await?, after_request);
    }

    let age_resets = || {
        sqlx::query(
            "UPDATE password_reset_tokens SET created_at=created_at-interval '1 day',
                 expires_at=expires_at-interval '1 day'",
        )
        .execute(pool)
    };
    age_resets().await?;
    let (response, events) = observe(reset_request(&app, &admission()?, EMAIL)).await?;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let replaced = jobs(pool, PURPOSE).await?;
    check_event(&events, replacement_id(&replaced, original)?, 1)?;
    let after_replacement = counters(&metrics).await?;
    check_counters(&after_replacement, PURPOSE, 2, 1);

    age_resets().await?;
    config.mail_writer = None;
    let (app, admission) = reset_router(pool, config)?;
    let (response, events) = observe(reset_request(&app, &admission()?, EMAIL)).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(events, [] as [String; 0]);
    assert_eq!(
        jobs(pool, PURPOSE).await?,
        replaced,
        "reset cancellation must roll back"
    );
    assert_eq!(counters(&metrics).await?, after_replacement);
    Ok(())
}
