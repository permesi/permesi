//! Exercises resend admission, sealed delivery and original-browser activation on owned services.
//!
//! Flow Overview: hold delivery, send the original, prove cooldown and then race
//! eligible requests on distinct replicas. Deliver only the raced job, then
//! redeem the original and inspect the remaining pending sibling's retirement.

mod capacity;

use crate::{
    client::{Actor, Api},
    error::{Result, Safe, check},
    gateway::Gateway,
    infrastructure::Infrastructure,
    mailpit_signup::{hold_delivery, release_delivery, verification_state},
};
use reqwest::{Response, StatusCode, header::SET_COOKIE};
use secrecy::ExposeSecret as _;
use serde_json::json;
use std::time::Duration;
use test_support::mailpit::CapturedMessage;
use tokio::sync::Barrier;
use uuid::Uuid;

const RESEND: &str = "/v1/auth/resend-verification";

#[derive(PartialEq, Eq)]
struct Intent {
    job: Uuid,
    verifier: Uuid,
    sealed: bool,
}

/// Runs the resend ceremony and validates its generic admission surface at capacity.
pub async fn assert_resend(api: &Api, gateway: &Gateway, infra: &Infrastructure) -> Result<()> {
    hold_delivery(infra).await?;
    let (actor, binding) = Actor::register(api).await?;
    let signup_intents = pending_intents(infra, &actor, Uuid::nil()).await?;
    let [signup] = signup_intents.as_slice() else {
        return check(false, "Signup must produce exactly one sealed job.");
    };
    check(signup.sealed, "Signup did not seal the pending job.")?;
    release_delivery(infra, signup.job).await?;
    let captured = infra
        .mail
        .wait_for_message(&actor.email)
        .await
        .safe("Original mail missing.")?;
    let original = actor.verification_from_capture(api, &captured, binding.clone())?;
    assert_mail_digest(infra, signup, original.token_hash()).await?;

    quiet(resend(api, &actor.email).await?, StatusCode::NO_CONTENT).await?;
    check(
        pending_intents(infra, &actor, signup.job).await?.is_empty(),
        "Cooldown queued new mail.",
    )?;
    allow_resend(infra, &actor).await?;
    quiet(resend(api, &actor.email).await?, StatusCode::NO_CONTENT).await?;
    let before_race = pending_intents(infra, &actor, signup.job).await?;
    let [held] = before_race.as_slice() else {
        return Err(crate::error::Failure::assertion(
            "Eligible resend did not commit exactly one job.",
        ));
    };
    check(held.sealed, "Eligible resend did not seal its job.")?;
    allow_resend(infra, &actor).await?;
    race_resend(api, gateway, &actor.email).await?;
    let after_race = pending_intents(infra, &actor, signup.job).await?;
    let eligible = raced_intent(held, &after_race)?;
    release_delivery(infra, eligible.job).await?;
    let second = wait_for_second_message(infra, &actor.email, &captured.id).await?;
    let resent = actor.verification_from_capture(api, &second, binding)?;
    assert_mail_digest(infra, eligible, resent.token_hash()).await?;

    let pending = verification_state(infra, eligible.verifier).await?;
    check(
        api.auth_response("/v1/auth/verify-email", json!({"token":"invalid"}))
            .await?
            .status()
            == StatusCode::BAD_REQUEST
            && verification_state(infra, eligible.verifier).await? == pending,
        "Invalid verification changed protected state.",
    )?;
    check(
        resent.open_elsewhere(api).await?.status() == StatusCode::CONFLICT
            && pending.0 == "pending_verification"
            && pending.1.is_none()
            && pending.2.is_none()
            && verification_state(infra, eligible.verifier).await? == pending,
        "A different browser did not get 409 without changing authority.",
    )?;
    check(
        original.open(api).await?.status() == StatusCode::NO_CONTENT,
        "The original still-live sibling did not activate in its registering browser.",
    )?;
    let active = verification_state(infra, eligible.verifier).await?;
    check(
        active.0 == "active"
            && active.1.is_some()
            && active.2.is_some()
            && original.open(api).await?.status() == StatusCode::BAD_REQUEST
            && resent.open(api).await?.status() == StatusCode::BAD_REQUEST
            && verification_state(infra, eligible.verifier).await? == active,
        "Activation did not retire the siblings or deny subsequent replay.",
    )?;
    assert_erased(infra, held).await?;
    capacity::assert_uniform(api, infra, &actor).await
}

/// Joins pending jobs to their exact verifiers; an already released signup job is excluded.
async fn pending_intents(
    infra: &Infrastructure,
    actor: &Actor,
    exclude: Uuid,
) -> Result<Vec<Intent>> {
    let rows = sqlx::query_as::<_, (Uuid, Uuid, bool)>(
        "SELECT mail.id AS job, cap.id AS verifier,
                mail.key_id IS NOT NULL AND mail.sealed_payload IS NOT NULL
                    AND mail.deliver_by=cap.expires_at AND cap.consumed_at IS NULL AS sealed
         FROM users u JOIN email_verification_tokens cap ON cap.user_id=u.id
         JOIN email_outbox mail ON mail.user_id=u.id AND mail.verification_id=cap.id
         WHERE u.email=$1 AND mail.status='pending' AND mail.id<>$2",
    )
    .bind(&actor.email)
    .bind(exclude)
    .fetch_all(&infra.pool)
    .await
    .safe("Cannot inspect fixture verification intents.")?;
    Ok(rows
        .into_iter()
        .map(|(job, verifier, sealed)| Intent {
            job,
            verifier,
            sealed,
        })
        .collect())
}

/// Requires preservation of every older intent and a single new sealed verification job.
fn raced_intent<'a>(held: &Intent, after: &'a [Intent]) -> Result<&'a Intent> {
    match after {
        [a, b] if a == held && b.sealed && a.verifier != b.verifier => Ok(b),
        [a, b] if b == held && a.sealed && a.verifier != b.verifier => Ok(a),
        _ => Err(crate::error::Failure::assertion(
            "Expected one new sealed job from the replica race.",
        )),
    }
}

/// Ages only the cooldown timestamps, never the authority lifetime or the application clocks.
async fn allow_resend(infra: &Infrastructure, actor: &Actor) -> Result<()> {
    sqlx::query(
        "UPDATE email_verification_tokens SET created_at=clock_timestamp()-interval '2 hours'
                 WHERE user_id=(SELECT id FROM users WHERE email=$1)",
    )
    .bind(&actor.email)
    .execute(&infra.pool)
    .await
    .safe("Cannot age fixture cooldown.")?;
    Ok(())
}

/// Runs two independently admitted requests starting at the same barrier on distinct sockets.
async fn race_resend(api: &Api, gateway: &Gateway, email: &str) -> Result<()> {
    let start = Barrier::new(2);
    let start = &start;
    let on_replica = |index| async move {
        let client = gateway.replica_client(index)?;
        let admission = api.admission_token(RESEND).await?;
        start.wait().await;
        client
            .post(format!("http://localhost{RESEND}"))
            .header("X-Permesi-Zero-Token", admission.expose_secret())
            .json(&json!({"email": email}))
            .send()
            .await
            .safe("Replica resend HTTP request failed.")
    };
    let (first, second) = tokio::try_join!(on_replica(0), on_replica(1))?;
    quiet(first, StatusCode::NO_CONTENT).await?;
    quiet(second, StatusCode::NO_CONTENT).await
}

/// Waits for one new capture, rather than assuming Mailpit search order.
pub(crate) async fn wait_for_second_message(
    infra: &Infrastructure,
    email: &str,
    original: &str,
) -> Result<CapturedMessage> {
    tokio::time::timeout(Duration::from_secs(25), async {
        let mut poll = tokio::time::interval(Duration::from_millis(200));
        loop {
            poll.tick().await;
            let messages = infra
                .mail
                .messages_to(email)
                .await
                .safe("Cannot inspect private mail count.")?;
            match messages.as_slice() {
                [first, second] if first.id == original => {
                    return infra
                        .mail
                        .message(&second.id)
                        .await
                        .safe("Cannot open the second captured message.");
                }
                [first, second] if second.id == original => {
                    return infra
                        .mail
                        .message(&first.id)
                        .await
                        .safe("Cannot open the second captured message.");
                }
                [only] if only.id == original => {}
                _ => {
                    return Err(crate::error::Failure::assertion(
                        "Unexpected private capture count.",
                    ));
                }
            }
        }
    })
    .await
    .safe("Second message did not arrive before the capture deadline.")?
}

/// Compares the captured proof to the committed hash without exposing either value.
async fn assert_mail_digest(
    infra: &Infrastructure,
    intent: &Intent,
    digest: Vec<u8>,
) -> Result<()> {
    let matches: bool =
        sqlx::query_scalar("SELECT token_hash=$2 FROM email_verification_tokens WHERE id=$1")
            .bind(intent.verifier)
            .bind(digest)
            .fetch_one(&infra.pool)
            .await
            .safe("Cannot inspect committed verifier digest.")?;
    check(
        matches,
        "Captured mail did not match the exact committed verifier.",
    )
}

/// Checks immediate terminal erasure and pending-slot release on the exact held job.
async fn assert_erased(infra: &Infrastructure, intent: &Intent) -> Result<()> {
    let erased: bool = sqlx::query_scalar(
        "SELECT mail.status='failed' AND mail.outcome='cancelled' AND mail.terminal_at IS NOT NULL
           AND mail.sealed_payload IS NULL AND mail.verification_id IS NULL AND mail.key_id IS NULL
           AND mail.claim_id IS NULL AND mail.claim_expires_at IS NULL AND cap.consumed_at IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM email_outbox_slot WHERE kind='pending' AND holder=mail.id)
         FROM email_outbox mail CROSS JOIN email_verification_tokens cap WHERE mail.id=$1 AND cap.id=$2",
    ).bind(intent.job).bind(intent.verifier).fetch_one(&infra.pool).await.safe("Cannot inspect terminal retirement.")?;
    check(
        erased,
        "Activation did not erase and release the exact held sibling job.",
    )
}

/// Requests a normal, admitted resend via the public route.
async fn resend(api: &Api, email: &str) -> Result<Response> {
    api.auth_response(RESEND, json!({"email":email})).await
}

/// Asserts the existing body contract and no cookie on every admitted resend response.
async fn quiet(response: Response, status: StatusCode) -> Result<()> {
    check(
        response.status() == status && !response.headers().contains_key(SET_COOKIE),
        "Resend returned a non-opaque status or cookie.",
    )?;
    if status == StatusCode::NO_CONTENT {
        return check(
            response
                .bytes()
                .await
                .safe("Cannot inspect resend response shape.")?
                .is_empty(),
            "Admitted resend returned a body.",
        );
    }
    let body: serde_json::Value = response
        .json()
        .await
        .safe("Cannot read the generic resend error envelope.")?;
    check(
        body == json!({"error":{"code":"dependency_unavailable","message":"a required service is unavailable"}}),
        "Capacity refusal returned a non-generic body.",
    )
}
