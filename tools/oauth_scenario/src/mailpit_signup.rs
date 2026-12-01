//! Browser-free email fixtures and signup through Genesis, Permesi and private capture.
//!
//! Flow Overview: hold the owned queue's scheduling while checking the committed row,
//! release normal delivery, then verify and replay using only the captured capability.

use crate::{
    cli::Options,
    client::{Actor, Api},
    error::{Failure, Result, Safe as _, check},
    infrastructure::Infrastructure,
    runtime::{Runtime, interrupted},
};
use reqwest::StatusCode;
use std::{path::Path, time::Duration};
use uuid::Uuid;

/// Runs exactly one counted case with the same service and failure cleanup as OAuth scenarios.
pub async fn run(options: &Options) -> Result<()> {
    let (Some(permesi), Some(genesis)) = (&options.permesi_bin, &options.genesis_bin) else {
        return Err(Failure::harness(
            "The Mailpit gate requires explicit candidate binaries.",
        ));
    };
    let permesi = permesi
        .canonicalize()
        .safe("Missing candidate Permesi binary.")?;
    let genesis = genesis
        .canonicalize()
        .safe("Missing candidate Genesis binary.")?;
    std::fs::create_dir_all(&options.report_dir).safe("Cannot create ownership directory.")?;
    let mut runtime = Runtime::new(format!("{}-1", Uuid::new_v4().simple())).await?;
    runtime.ownership(&options.report_dir, 1)?;
    let result = tokio::select! {
        result = tokio::time::timeout(
            Duration::from_secs(options.timeout_seconds),
            runtime.mailpit_auth(options, [Path::new(&permesi), Path::new(&genesis)]),
        ) => result.safe("Mailpit auth deadline exceeded.").and_then(std::convert::identity),
        () = interrupted() => Err(Failure::harness("Mailpit auth interrupted.")),
    };
    let cleanup = runtime.mailpit_cleanup(options).await;
    if let Some(error) = cleanup.into_iter().next() {
        return Err(error);
    }
    result?;
    let verdict = if options.mailpit.reset {
        "mailpit_reset: selected=1 passed=1 replicas=1 reset_mail=1 finish=204 unusable=400 replay=400 former_sessions=2 old_password=rejected new_password=mfa_challenge cleanup=true"
    } else if options.mailpit.resend {
        "mailpit_resend: selected=1 passed=1 replicas=2 race_enqueues=1 capture=2 wrong_browser=409 original_browser=204 replay=400 erased=1 capacity_503=4 login=ok cleanup=true"
    } else {
        "mailpit_signup: selected=1 passed=1 wrong_browser=409 original_browser=204 replay=400 cleanup=true"
    };
    println!("{verdict}");
    Ok(())
}

/// Holds only delivery timing in the disposable database until a test releases an exact job.
pub async fn hold_delivery(infra: &Infrastructure) -> Result<()> {
    sqlx::raw_sql(
        "CREATE FUNCTION fixture_hold_mail() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN NEW.next_attempt_at := clock_timestamp() + interval '5 minutes'; RETURN NEW; END
         $$;
         CREATE TRIGGER fixture_hold_mail BEFORE INSERT ON email_outbox FOR EACH ROW
         EXECUTE FUNCTION fixture_hold_mail()",
    )
    .execute(&infra.pool)
    .await
    .safe("Cannot hold fixture delivery schedule.")?;
    Ok(())
}

/// Checks the committed pending/verifier/intent relationship and exact replay state.
pub async fn assert_signup(api: &Api, infra: &Infrastructure) -> Result<()> {
    hold_delivery(infra).await?;
    let (actor, binding) = Actor::register(api).await?;
    let row: (Uuid, Uuid, bool) = sqlx::query_as(
        "SELECT e.id, v.id,
            u.status='pending_verification' AND u.email_verified_at IS NULL
            AND v.consumed_at IS NULL AND octet_length(v.token_hash)=32
            AND e.purpose='verify_email' AND e.to_email=u.email
            AND e.status='pending' AND e.sealed_payload IS NOT NULL AND e.key_id IS NOT NULL
            AND e.deliver_by=v.expires_at
         FROM users u JOIN email_verification_tokens v ON v.user_id=u.id
         JOIN email_outbox e ON e.verification_id=v.id AND e.user_id=u.id
         WHERE u.email=$1",
    )
    .bind(&actor.email)
    .fetch_one(&infra.pool)
    .await
    .safe("Pending signup did not persist its verifier and sealed intent together.")?;
    check(
        row.2,
        "Pending account, hash or sealed intent invariant failed.",
    )?;
    release_delivery(infra, row.0).await?;
    let verification = actor
        .capture_verification(api, &infra.mail, binding)
        .await?;
    let matches: bool =
        sqlx::query_scalar("SELECT token_hash=$2 FROM email_verification_tokens WHERE id=$1")
            .bind(row.1)
            .bind(verification.token_hash())
            .fetch_one(&infra.pool)
            .await
            .safe("Cannot compare mailed capability digest.")?;
    check(
        matches,
        "Captured capability did not match the committed verifier.",
    )?;

    let wrong_browser = verification.open_elsewhere(api).await?;
    check(
        wrong_browser.status() == StatusCode::CONFLICT,
        "Wrong browser did not receive 409.",
    )?;
    let pending = verification_state(infra, row.1).await?;
    check(
        pending.0 == "pending_verification" && pending.1.is_none() && pending.2.is_none(),
        "Wrong browser changed verification state.",
    )?;
    check(
        verification.open(api).await?.status() == StatusCode::NO_CONTENT,
        "Registering browser did not receive 204.",
    )?;
    let active = verification_state(infra, row.1).await?;
    check(
        active.0 == "active" && active.1.is_some() && active.2.is_some(),
        "Successful verification did not activate and consume.",
    )?;
    check(
        verification.open(api).await?.status() == StatusCode::BAD_REQUEST,
        "Replay did not receive 400.",
    )?;
    check(
        active == verification_state(infra, row.1).await?,
        "Replay changed protected state.",
    )
}

/// Reads timestamps as text only to compare unchanged state after denied requests.
pub async fn verification_state(
    infra: &Infrastructure,
    verifier: Uuid,
) -> Result<(String, Option<String>, Option<String>)> {
    sqlx::query_as(
        "SELECT u.status::text, u.email_verified_at::text, v.consumed_at::text
         FROM users u JOIN email_verification_tokens v ON v.user_id=u.id WHERE v.id=$1",
    )
    .bind(verifier)
    .fetch_one(&infra.pool)
    .await
    .safe("Cannot inspect verification state.")
}

/// Releases one independently identified pending intent without touching sibling mail.
pub async fn release_delivery(infra: &Infrastructure, id: Uuid) -> Result<()> {
    let result = sqlx::query(
        "UPDATE email_outbox SET next_attempt_at=clock_timestamp() WHERE id=$1 AND status='pending'",
    )
    .bind(id)
    .execute(&infra.pool)
    .await
    .safe("Cannot release the fixture delivery schedule.")?;
    check(
        result.rows_affected() == 1,
        "Expected exactly one pending job.",
    )
}
