//! A worker may not send a claim snapshot after the associated metadata changes.
use super::*;

/// A valid envelope does not authenticate as a different canonical purpose, even when
/// recipient, verifier, key, expiry and Message-ID all remain identical.
#[test]
fn sealed_link_requires_its_original_purpose() -> Result<()> {
    use payload::{Identity, KeyRing, Purpose};
    let keys = KeyRing::fixture();
    let mut identity = Identity {
        purpose: Purpose::PasswordReset,
        id: Uuid::new_v4(),
        user: Uuid::new_v4(),
        revision: Uuid::new_v4(),
        verifier: Uuid::new_v4(),
        recipient: "recipient@example.test".into(),
        deadline_us: 1_800_000_000_000_000,
        message_id: "<fixture@permesi.test>".into(),
    };
    let link = "https://permesi.test/reset-password#token=fixture";
    let (kid, sealed) = keys.seal(&identity, link)?;
    anyhow::ensure!(
        keys.open(&identity, kid, &sealed)? == link,
        "opening the original envelope changed its link"
    );
    identity.purpose = Purpose::Verification;
    assert!(keys.open(&identity, kid, &sealed).is_err());
    Ok(())
}

#[tokio::test]
async fn a_different_live_verifier_cannot_authorize_an_old_snapshot() -> Result<()> {
    let (_db, pool) = database().await?;
    enqueue(&pool).await?;
    let cfg = fixtures::delivery(1)?;
    let c = storage::claim(&pool, &cfg, payload::Purpose::Verification)
        .await?
        .context("claim")?;
    sqlx::query("WITH sibling AS (INSERT INTO email_verification_tokens(user_id,token_hash,expires_at) SELECT user_id,sha256(uuidv4()::text::bytea),expires_at FROM email_verification_tokens WHERE id=$1 RETURNING id) UPDATE email_outbox SET verification_id=sibling.id FROM sibling WHERE email_outbox.id=$2")
        .bind(c.identity.verifier).bind(c.identity.id).execute(&pool).await?;
    assert_eq!(
        storage::preflight(&pool, &cfg, &c).await?,
        storage::Preflight::NotReady,
        "preflight authorized an old sealed snapshot using a different live verifier"
    );
    Ok(())
}

#[tokio::test]
async fn claim_reports_db_age_and_distinguishes_expired_lease_from_retry() -> Result<()> {
    let (_db, pool) = database().await?;
    enqueue(&pool).await?;
    let cfg = fixtures::delivery(1)?;
    sqlx::query("UPDATE email_outbox SET created_at=now()-interval '45 seconds',attempts=100")
        .execute(&pool)
        .await?;
    let first = storage::claim(&pool, &cfg, payload::Purpose::Verification)
        .await?
        .context("unowned retry")?;
    assert_eq!(first.attempts, 101);
    assert!(!first.recovered);
    assert!(first.queue_age >= Duration::from_secs(45));
    assert!(
        storage::claim(&pool, &cfg, payload::Purpose::Verification)
            .await?
            .is_none()
    );

    sqlx::query("UPDATE email_outbox SET claim_expires_at=now()-interval '1 second'")
        .execute(&pool)
        .await?;
    let recovered = storage::claim(&pool, &cfg, payload::Purpose::Verification)
        .await?
        .context("expired lease")?;
    assert!(recovered.recovered);
    assert!(recovered.queue_age >= first.queue_age);
    assert!(recovered.claimed_at >= first.claimed_at);
    Ok(())
}

/// Reject incomplete/malformed key material before a workload can enqueue or claim.
#[test]
fn malformed_key_records_cannot_establish_a_writer() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::json;
    let key = STANDARD.encode([0u8; 32]);
    for bad in [
        json!({}),
        json!({"active_kid":"other","keys":{"a":key}}),
        json!({"active_kid":"a","keys":{"a":"x"}}),
        json!({"active_kid":"a","keys":{"a":STANDARD.encode([0;31])}}),
        json!({"active_kid":"invalid/key","keys":{"invalid/key":key}}),
    ] {
        assert!(payload::KeyRing::parse(&bad).is_err());
    }
    assert!(payload::KeyRing::parse(&json!({"active_kid":"a","keys":{"a":key}})).is_ok());
}
/// A plaintext capture exception requires all four safeguards even for apparently local names.
#[test]
fn local_capture_requires_a_literal_loopback_exact_sandbox_and_explicit_opt_in() {
    let parse = |host: &str, allow: &str, domain: &str| -> Result<DeliveryConfig> {
        let mut args = vec![
            "test",
            "--smtp-host",
            host,
            "--smtp-from",
            "sender@fixture.test",
            "--smtp-port",
            "1025",
            "--smtp-tls",
            "none",
            "--smtp-allow-local-plaintext",
            allow,
        ];
        if !domain.is_empty() {
            args.extend(["--signup-development-domain", domain]);
        }
        let m = crate::cli::commands::with_registration_args(clap::Command::new("test"))
            .mut_args(|a| a.env(None::<&str>))
            .try_get_matches_from(args)?;
        DeliveryConfig::from_matches(&m)
    };
    for (host, allow, domain) in [
        ("localhost", "true", "example.test"),
        ("192.0.2.1", "true", "example.test"),
        ("127.0.0.1", "false", "example.test"),
        ("127.0.0.1", "true", ""),
        ("127.0.0.1", "true", "permesi.dev"),
    ] {
        assert!(parse(host, allow, domain).is_err());
    }
    for host in ["127.0.0.1", "::1"] {
        let cfg = parse(host, "true", "example.test");
        assert!(cfg.is_ok_and(|c| {
            c.permits_recipient(payload::Purpose::PasswordReset, "a@example.test")
                && !c.permits_recipient(payload::Purpose::PasswordReset, "a@sub.example.test")
                && !c.permits_recipient(payload::Purpose::PasswordReset, "a@permesi.dev")
        }));
    }
}

/// Mail queued while registration was open does not leave after it was closed or restricted,
/// because the link in it could not be used; a password reset is no registration.
#[tokio::test]
async fn queued_confirmation_follows_the_registration_policy_of_the_worker() -> Result<()> {
    let (_db, pool) = database().await?;
    let worker = |policy: &[&str]| -> Result<DeliveryConfig> {
        let mut args = vec![
            "test",
            "--smtp-host",
            "127.0.0.1",
            "--smtp-port",
            "1",
            "--smtp-from",
            "sender@permesi.test",
            "--smtp-tls",
            "none",
            "--smtp-allow-local-plaintext",
            "true",
            "--signup-development-domain",
            "example.test,permesi.test",
        ];
        args.extend(policy);
        let matches = crate::cli::commands::with_registration_args(clap::Command::new("test"))
            .mut_args(|a| a.env(None::<&str>))
            .try_get_matches_from(args)?;
        DeliveryConfig::from_matches(&matches)
    };
    let restricted = |domain| {
        [
            "--signup-mode",
            "restricted",
            "--signup-allowed-domain",
            domain,
        ]
    };
    for (policy, expected) in [
        (
            &["--signup-mode", "closed"][..],
            storage::Preflight::RetiredCancelled,
        ),
        (
            &restricted("permesi.test"),
            storage::Preflight::RetiredCancelled,
        ),
        (&restricted("example.test"), storage::Preflight::Ready),
        (&[], storage::Preflight::Ready),
    ] {
        enqueue(&pool).await?;
        let worker = worker(policy)?;
        let claim = storage::claim(&pool, &worker, payload::Purpose::Verification)
            .await?
            .context("claim")?;
        assert_eq!(
            storage::preflight(&pool, &worker, &claim).await?,
            expected,
            "{policy:?}"
        );
        assert!(worker.permits_recipient(payload::Purpose::PasswordReset, "a@example.test"));
        sqlx::raw_sql("DELETE FROM email_outbox; DELETE FROM users")
            .execute(&pool)
            .await?;
    }
    // Turned off by an operator, the same confirmation is cancelled without a restart.
    enqueue(&pool).await?;
    let worker = worker(&[])?;
    let claim = storage::claim(&pool, &worker, payload::Purpose::Verification)
        .await?
        .context("claim")?;
    sqlx::query("INSERT INTO email_registration_events(actor_id,enabled) VALUES(uuidv4(),FALSE)")
        .execute(&pool)
        .await?;
    assert_eq!(
        storage::preflight(&pool, &worker, &claim).await?,
        storage::Preflight::RetiredCancelled
    );
    Ok(())
}
