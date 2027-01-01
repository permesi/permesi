//! Sign-ins that meet a change of the provider or of its rules in the same browser.

use super::newcomers::{ALICE, DONE, gmail};
use super::*;
use crate::api::handlers::auth::{
    authority_guard::{AuthorityGuard, Policy},
    providers::rules::{self, Wanted},
};
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
enum Change {
    Rule,
    ApplicationRule,
    Settings,
}

impl Lab {
    /// Changes something as an operator whose session is locked already, once somebody waits for it.
    async fn change_when_waited_for(
        &self,
        mut guard: AuthorityGuard,
        change: Change,
        application: Uuid,
        address: &str,
    ) -> Result<()> {
        let waiting = async {
            while self.count("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'").await? == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            anyhow::Ok(())
        };
        tokio::time::timeout(Duration::from_secs(10), waiting).await??;
        let connection = guard.connection();
        let application = match change {
            Change::Settings => {
                sqlx::query("SELECT FROM identity_providers FOR UPDATE")
                    .execute(&mut *connection)
                    .await?;
                return Ok(guard.commit().await?);
            }
            Change::Rule => None,
            Change::ApplicationRule => Some(application),
        };
        let google = Provider::find("google").context("Google")?;
        let wanted = Wanted::read(&mut *connection, google, address).await?;
        let wanted = wanted.map_err(|refused| anyhow::anyhow!("{refused:?}"))?;
        let added = rules::add(connection, application, self.f.user, &wanted).await?;
        added.map_err(|refused| anyhow::anyhow!("{refused:?}"))?;
        Ok(guard.commit().await?)
    }
}

/// An operator changes something and signs in again in the same browser. The change holds the session
/// and needs the provider, the sign-in needs both and ends the session. Neither may fail for it.
#[tokio::test]
async fn provider_sign_in_and_a_change_under_the_session_it_ends_both_succeed() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let application = lab.application("App", "assigned").await?;
    lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    let mut people = 0;
    let mut refused = Vec::new();
    for change in [Change::Rule, Change::ApplicationRule, Change::Settings] {
        for newcomer in [false, true] {
            people += 1;
            let label = format!("{change:?}, newcomer: {newcomer}");
            let old = insert_session(lab.pool(), lab.f.user).await?;
            let trip = lab.leave(LOGIN).await?;
            let (subject, email) = if newcomer {
                (
                    format!("{ALICE}{people}"),
                    format!("person{people}@gmail.com"),
                )
            } else {
                (ALICE.to_owned(), "alice@gmail.com".to_owned())
            };
            let mut said = claims(&trip, &subject)?;
            if let (Some(said), Some(about)) = (said.as_object_mut(), gmail(&email).as_object()) {
                said.extend(about.clone());
            }
            lab.google_says(token(&said)).await;
            let mut headers = HeaderMap::new();
            headers.insert(COOKIE, format!("__Host-permesi_session={old}").parse()?);
            let guard =
                AuthorityGuard::acquire(lab.pool(), &headers, lab.f.user, Policy::Full, 3000)
                    .await
                    .map_err(|status| anyhow::anyhow!("{status}"))?;
            let query = trip.query()?;
            let address = format!("rule{people}@gmail.com");
            let (landing, changed) = tokio::join!(
                lab.land_as(&old, Some(&trip.cookie), &query),
                lab.change_when_waited_for(guard, change, application, &address)
            );
            changed.with_context(|| label.clone())?;
            let landing = landing?;
            let kept: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT FROM user_sessions WHERE session_hash=$1)",
            )
            .bind(hash_session_token(&old))
            .fetch_one(lab.pool())
            .await?;
            if landing.location != DONE || landing.session.is_none() || kept {
                refused.push(label);
            }
        }
    }
    assert_eq!(refused, Vec::<String>::new());
    assert_eq!(lab.count("SELECT count(*) FROM entry_rules").await?, 4);
    Ok(())
}
