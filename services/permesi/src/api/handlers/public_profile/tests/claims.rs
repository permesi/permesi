//! Two people claiming the same free username at the same moment.

use super::super::profile_storage::{UsernameTransition, transition_username};
use super::{Result, Uuid, database};
use anyhow::ensure;
use std::time::Duration;

/// While one claim is open, a second one for the same name must wait and then lose. Otherwise
/// the second could take and release the name in between, and the first would end up with a name
/// that is on hold for somebody else.
#[tokio::test]
async fn username_claim_waits_for_an_open_claim_of_the_same_name() -> Result<()> {
    let (_postgres, pool) = database().await?;
    let mut ids = Vec::new();
    for email in ["alice@example.test", "bob@example.test"] {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (email, opaque_registration_record, status, email_verified_at)
             VALUES ($1, '\\x00', 'active', NOW()) RETURNING id",
        )
        .bind(email)
        .fetch_one(&pool)
        .await?;
        sqlx::query("INSERT INTO user_public_profiles (user_id) VALUES ($1)")
            .bind(id)
            .execute(&pool)
            .await?;
        ids.push(id);
    }
    let [alice, bob] = ids[..] else {
        anyhow::bail!("expected two accounts");
    };

    let mut first = pool.begin().await?;
    ensure!(matches!(
        transition_username(&mut first, alice, None, Some("shared-name"), 90).await?,
        UsernameTransition::Ok
    ));

    let rival_pool = pool.clone();
    let mut rival = tokio::spawn(async move {
        let mut second = rival_pool.begin().await?;
        let outcome = transition_username(&mut second, bob, None, Some("shared-name"), 90).await?;
        Ok::<_, sqlx::Error>(matches!(outcome, UsernameTransition::Taken))
    });
    ensure!(
        tokio::time::timeout(Duration::from_secs(1), &mut rival)
            .await
            .is_err(),
        "the second claim did not wait for the first"
    );

    // Another name must not wait for this one.
    let mut other = pool.begin().await?;
    let free = tokio::time::timeout(
        Duration::from_secs(5),
        transition_username(&mut other, bob, None, Some("other-name"), 90),
    )
    .await??;
    ensure!(matches!(free, UsernameTransition::Ok));
    other.rollback().await?;

    sqlx::query("UPDATE user_public_profiles SET username = 'shared-name' WHERE user_id = $1")
        .bind(alice)
        .execute(&mut *first)
        .await?;
    first.commit().await?;
    ensure!(rival.await??, "the second claim must find the name taken");
    Ok(())
}
