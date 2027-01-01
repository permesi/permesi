//! Sign-ins that meet a change of the provider or of its rules in the same browser.

use super::newcomers::{ALICE, BOB, DONE, gmail};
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

impl Lab {
    /// Returns once `many` connections wait for a lock.
    async fn waiting(&self, many: i64) -> Result<()> {
        let waiting = async {
            while self.count("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'").await? < many {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            anyhow::Ok(())
        };
        tokio::time::timeout(Duration::from_secs(10), waiting).await?
    }

    async fn exists(&self, session: &str) -> Result<bool> {
        Ok(
            sqlx::query_scalar("SELECT EXISTS(SELECT FROM user_sessions WHERE session_hash=$1)")
                .bind(hash_session_token(session))
                .fetch_one(self.pool())
                .await?,
        )
    }

    /// Alice and Bob sign in at once, each in a browser that shows `sessions` of the other one. Both
    /// have come as far as the settings of the provider before either can go on.
    async fn swap(&self, addresses: [&str; 2], sessions: &[String; 2]) -> Result<[Landing; 2]> {
        self.google.reset().await;
        let mut trips = Vec::new();
        for (subject, address) in [ALICE, BOB].into_iter().zip(addresses) {
            let trip = self.leave(LOGIN).await?;
            let mut said = claims(&trip, subject)?;
            if let (Some(said), Some(about)) = (said.as_object_mut(), gmail(address).as_object()) {
                said.extend(about.clone());
            }
            let code = format!("code={subject}");
            Mock::given(method("POST"))
                .and(wiremock::matchers::body_string_contains(code.as_str()))
                .respond_with(token(&said))
                .mount(&self.google)
                .await;
            let query = trip.query()?.replace("code=one-time", &code);
            trips.push((trip.cookie, query));
        }
        let [(alice, alices), (bob, bobs)] = trips.as_slice() else {
            anyhow::bail!("two trips");
        };
        let [of_alice, of_bob] = sessions;
        let mut settings = self.pool().begin().await?;
        sqlx::query("SELECT FROM identity_providers FOR UPDATE")
            .execute(&mut *settings)
            .await?;
        let (first, second, released) = tokio::join!(
            self.land_as(of_bob, Some(alice), alices),
            self.land_as(of_alice, Some(bob), bobs),
            async {
                self.waiting(2).await?;
                anyhow::Ok(settings.rollback().await?)
            }
        );
        released?;
        Ok([first?, second?])
    }
}

/// Two people change places at two browsers, and neither sign-in may wait for the other one.
async fn both_change_places(addresses: [&str; 2], required_mfa: bool) -> Result<Lab> {
    let mut lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let (_, alice) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    let (_, bob) = lab.enters(BOB, &gmail("bob@gmail.com")).await?;
    if required_mfa {
        lab.restart(AuthState::with_required_mfa)?;
    }
    let sessions = [alice, bob];
    for (landing, old) in lab.swap(addresses, &sessions).await?.iter().zip(&sessions) {
        assert_eq!(landing.location, DONE);
        assert!(landing.session.is_some() && !lab.exists(old).await?);
    }
    // Both learn that their old session ended, if need be a moment later.
    let recorded = async {
        while lab
            .count(
                "SELECT count(DISTINCT user_id) FROM sign_in_activity WHERE kind='session_ended'",
            )
            .await?
            < 2
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        anyhow::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(10), recorded).await??;
    Ok(lab)
}

const FULL_SESSIONS: &str =
    "SELECT count(*) FROM user_sessions WHERE user_id IN (SELECT user_id FROM user_origins)";

#[tokio::test]
async fn provider_sign_ins_change_places_while_both_addresses_change() -> Result<()> {
    let lab = Box::pin(both_change_places(
        ["alice.new@gmail.com", "bob.new@gmail.com"],
        false,
    ))
    .await?;
    let moved = "SELECT count(*) FROM users WHERE email LIKE '%.new@gmail.com'";
    assert_eq!(lab.count(moved).await?, 2);
    assert_eq!(lab.count(FULL_SESSIONS).await?, 2);
    Ok(())
}

/// Whoever has to set up a second factor loses all their full sessions.
#[tokio::test]
async fn provider_sign_ins_change_places_while_a_second_factor_becomes_required() -> Result<()> {
    let lab = Box::pin(both_change_places(
        ["alice@gmail.com", "bob@gmail.com"],
        true,
    ))
    .await?;
    assert_eq!(lab.count(FULL_SESSIONS).await?, 0);
    Ok(())
}

/// A sign-in that isn't complete yet ends nothing, so it doesn't wait for the old session either.
#[tokio::test]
async fn provider_sign_in_without_its_second_factor_leaves_the_old_session_alone() -> Result<()> {
    let mut lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    lab.restart(AuthState::with_required_mfa)?;
    let old = insert_session(lab.pool(), lab.f.user).await?;
    let mut busy = lab.pool().begin().await?;
    sqlx::query("SELECT FROM user_sessions WHERE session_hash=$1 FOR SHARE")
        .bind(hash_session_token(&old))
        .execute(&mut *busy)
        .await?;
    for (subject, address) in [(ALICE, "alice@gmail.com"), (BOB, "bob@gmail.com")] {
        let trip = lab.leave(LOGIN).await?;
        let mut said = claims(&trip, subject)?;
        if let (Some(said), Some(about)) = (said.as_object_mut(), gmail(address).as_object()) {
            said.extend(about.clone());
        }
        lab.google_says(token(&said)).await;
        let landing = lab
            .land_as(&old, Some(&trip.cookie), &trip.query()?)
            .await?;
        assert_eq!(landing.location, DONE, "{address}");
    }
    busy.rollback().await?;
    assert!(lab.exists(&old).await?);
    let remembered =
        "SELECT count(*) FROM user_mfa_bootstrap_sessions WHERE replaces_hash IS NOT NULL";
    assert_eq!(lab.count(remembered).await?, 2);
    Ok(())
}

/// The same through the route: it holds the operator's session and then needs the provider, while
/// somebody signs in over that session.
#[tokio::test]
async fn application_rule_route_and_a_sign_in_over_its_session_both_succeed() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let rules = format!(
        "/v1/applications/{}/rules",
        lab.application("App", "assigned").await?
    );
    lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    let trip = lab.leave(LOGIN).await?;
    let mut said = claims(&trip, ALICE)?;
    if let (Some(said), Some(about)) = (said.as_object_mut(), gmail("alice@gmail.com").as_object())
    {
        said.extend(about.clone());
    }
    lab.google_says(token(&said)).await;
    // Another request reads with the same session. It keeps the sign-in waiting, but not the route.
    let mut busy = lab.pool().begin().await?;
    sqlx::query("SELECT FROM user_sessions WHERE session_hash=$1 FOR SHARE")
        .bind(hash_session_token(&lab.f.token))
        .execute(&mut *busy)
        .await?;
    let query = trip.query()?;
    let (landing, added) = tokio::join!(lab.land(Some(&trip.cookie), &query), async {
        lab.waiting(1).await?;
        let wanted = json!({"provider":"google","value":"carol@gmail.com"});
        let mut adding = std::pin::pin!(lab.send("POST", &rules, Some(wanted)));
        tokio::select! {
            added = &mut adding => {
                busy.rollback().await?;
                added
            }
            waiting = lab.waiting(2) => {
                waiting?;
                busy.rollback().await?;
                adding.await
            }
        }
    });
    let (status, body) = added?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(landing?.location, DONE);
    assert!(!lab.exists(&lab.f.token).await?);
    assert_eq!(lab.count("SELECT count(*) FROM entry_rules").await?, 1);
    Ok(())
}

impl Lab {
    /// `subject` signs in, with this address by now, in a browser that shows the session `old`.
    async fn lands_over(&self, old: &str, subject: &str, address: &str) -> Result<Landing> {
        let trip = self.leave(LOGIN).await?;
        let mut said = claims(&trip, subject)?;
        if let (Some(said), Some(about)) = (said.as_object_mut(), gmail(address).as_object()) {
            said.extend(about.clone());
        }
        self.google_says(token(&said)).await;
        self.land_as(old, Some(&trip.cookie), &trip.query()?).await
    }
}

/// The new address belongs to somebody else, who is deleting that account right now. The sign-in would
/// hold a session of theirs and wait for the account.
#[tokio::test]
async fn provider_sign_in_does_not_wait_for_the_account_that_has_its_new_address() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    let owner = insert_active_user(lab.pool(), "owner@gmail.com").await?;
    let old = insert_session(lab.pool(), owner).await?;
    let mut deletion = lab.pool().begin().await?;
    sqlx::query("SELECT FROM users WHERE id=$1 FOR UPDATE")
        .bind(owner)
        .execute(&mut *deletion)
        .await?;
    lab.lands_over(&old, ALICE, "owner@gmail.com")
        .await?
        .refused("/login", "not_connected");
    deletion.rollback().await?;
    assert!(lab.exists(&old).await?);
    Ok(())
}

/// An unconfirmed signup gives way to the new address. It has the lower ID here, so whoever holds it
/// can still get the other account and every session.
#[tokio::test]
async fn provider_sign_in_locks_an_unconfirmed_signup_before_a_session() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let (alice, _) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    lab.run("INSERT INTO users (id,email,status,opaque_registration_record) VALUES ('00000000-0000-0000-0000-000000000000','new@gmail.com','pending_verification','\\x01')")
        .await?;
    let old = insert_session(lab.pool(), lab.f.user).await?;
    let mut busy = lab.pool().begin().await?;
    sqlx::query("SELECT FROM users WHERE email='new@gmail.com' FOR UPDATE")
        .execute(&mut *busy)
        .await?;
    let (landing, free) = tokio::join!(lab.lands_over(&old, ALICE, "new@gmail.com"), async {
        lab.waiting(1).await?;
        for table in ["users", "user_sessions"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT FROM {table} FOR UPDATE NOWAIT"
            )))
            .execute(&mut *busy)
            .await
            .context(table)?;
        }
        anyhow::Ok(busy.rollback().await?)
    });
    free?;
    assert_eq!(landing?.location, DONE);
    assert!(!lab.exists(&old).await?);
    let owner: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email='new@gmail.com'")
        .fetch_one(lab.pool())
        .await?;
    assert_eq!(owner, alice);
    Ok(())
}

/// A signup for the new address that appears after the accounts are locked came too late for its turn:
/// the sign-in holds a session by then, so it gives up at once instead of waiting.
#[tokio::test]
async fn provider_sign_in_does_not_wait_for_a_signup_that_appears_late() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    let (alice, _) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
    let old = insert_session(lab.pool(), lab.f.user).await?;
    let mut busy = lab.pool().begin().await?;
    sqlx::query("SELECT FROM users WHERE id=$1 FOR UPDATE")
        .bind(alice)
        .execute(&mut *busy)
        .await?;
    let mut signup = lab.pool().begin().await?;
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *signup)
        .await?;
    let waits = "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))";
    let (landing, waited) = tokio::join!(lab.lands_over(&old, ALICE, "new@gmail.com"), async {
        lab.waiting(1).await?;
        lab.run("INSERT INTO users (email,status,opaque_registration_record) VALUES ('new@gmail.com','pending_verification','\\x01')")
            .await?;
        sqlx::query("SELECT FROM users WHERE email='new@gmail.com' FOR UPDATE")
            .execute(&mut *signup)
            .await?;
        busy.rollback().await?;
        for _ in 0..60 {
            if sqlx::query_scalar::<_, bool>(waits)
                .bind(holder)
                .fetch_one(lab.pool())
                .await?
            {
                return Ok(true);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        anyhow::Ok(false)
    });
    landing?.refused("/login", "unavailable");
    assert!(!waited?);
    signup.rollback().await?;
    assert!(lab.exists(&old).await?);
    Ok(())
}

/// Removing a provider holds it and then deletes its round trips, so a start that waits for the
/// provider must not hold any of those yet.
#[tokio::test]
async fn provider_start_waits_for_the_provider_before_it_deletes_round_trips() -> Result<()> {
    let lab = Lab::new().await?;
    lab.leave(LOGIN).await?;
    lab.run("UPDATE provider_exchanges SET created_at=NOW()-INTERVAL '10 minutes',expires_at=NOW()-INTERVAL '5 minutes'")
        .await?;
    let mut removal = lab.pool().begin().await?;
    sqlx::query("SELECT FROM identity_providers FOR UPDATE")
        .execute(&mut *removal)
        .await?;
    let (left, free) = tokio::join!(lab.leave(LOGIN), async {
        lab.waiting(1).await?;
        sqlx::query("SELECT FROM provider_exchanges FOR UPDATE NOWAIT")
            .execute(&mut *removal)
            .await?;
        anyhow::Ok(removal.rollback().await?)
    });
    free?;
    left?;
    assert_eq!(
        lab.count("SELECT count(*) FROM provider_exchanges").await?,
        1
    );
    Ok(())
}

/// The account with the new address changes right after the sign-in saw an unconfirmed signup there:
/// another one takes its place and is being confirmed, or it is confirmed itself. Whoever confirmed
/// the address keeps the account and the address.
#[tokio::test]
async fn provider_sign_in_never_deletes_an_account_that_was_just_confirmed() -> Result<()> {
    for replaced in [true, false] {
        let lab = Lab::new().await?;
        lab.run("UPDATE identity_providers SET new_people='anyone'")
            .await?;
        let (alice, _) = lab.enters(ALICE, &gmail("alice@gmail.com")).await?;
        let old = insert_session(lab.pool(), lab.f.user).await?;
        sqlx::raw_sql(super::super::SLOW_OPERATORS)
            .execute(lab.pool())
            .await?;
        let mut busy = lab.pool().begin().await?;
        sqlx::query("SELECT FROM users WHERE id=$1 FOR UPDATE")
            .bind(alice)
            .execute(&mut *busy)
            .await?;
        let mut turn = lab.pool().begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(114)")
            .execute(&mut *turn)
            .await?;
        let signup = "INSERT INTO users (email,status,opaque_registration_record)
            VALUES ('new@gmail.com','pending_verification','\\x01') RETURNING id";
        let landing = lab.lands_over(&old, ALICE, "new@gmail.com");
        tokio::pin!(landing);
        let meanwhile = async {
            lab.waiting(1).await?;
            let mut keeps: Uuid = sqlx::query_scalar(signup).fetch_one(lab.pool()).await?;
            busy.rollback().await?;
            // The sign-in saw this signup and waits for its turn.
            while lab.count("SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND objid=114 AND NOT granted").await? == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if replaced {
                lab.run("DELETE FROM users WHERE email='new@gmail.com'")
                    .await?;
                keeps = sqlx::query_scalar(signup).fetch_one(lab.pool()).await?;
            }
            let mut link = lab.pool().begin().await?;
            sqlx::query("UPDATE users SET status='active',email_verified_at=NOW() WHERE id=$1")
                .bind(keeps)
                .execute(&mut *link)
                .await?;
            if !replaced {
                link.commit().await?;
                turn.rollback().await?;
                return anyhow::Ok((keeps, None));
            }
            turn.rollback().await?;
            Ok((keeps, Some(link)))
        };
        let (keeps, link) = tokio::select! {
            landing = &mut landing => anyhow::bail!("too early at {}", landing?.location),
            meanwhile = meanwhile => meanwhile?,
        };
        let landing = if let Some(link) = link {
            // Either the sign-in gives up without a wait, or it waits for the one being confirmed.
            tokio::select! {
                landing = &mut landing => { link.commit().await?; landing? }
                waiting = lab.waiting(1) => { waiting?; link.commit().await?; landing.await? }
            }
        } else {
            landing.await?
        };
        let kept: Option<(Uuid, String)> =
            sqlx::query_as("SELECT id,status::text FROM users WHERE email='new@gmail.com'")
                .fetch_optional(lab.pool())
                .await?;
        assert_eq!(kept, Some((keeps, "active".to_owned())), "{replaced}");
        landing.refused("/login", "unavailable");
        assert!(lab.exists(&old).await?);
    }
    Ok(())
}
