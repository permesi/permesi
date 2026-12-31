//! The operators' switch for registration with an email address: it turns off only while a provider
//! lets somebody new in, and only an elevated operator may use it.

use super::*;
use crate::api::handlers::auth::registration::Policy;

const SWITCH: &str = "/v1/auth/admin/email-registration";
const PUBLIC: &str = "/v1/auth/settings";

impl Lab {
    pub(super) async fn elevate(&self) -> Result<()> {
        self.run(
            "INSERT INTO platform_operator_elevations (session_id,operator_revision,expires_at)
             SELECT s.id,o.token_revision,NOW()+INTERVAL '5 minutes'
             FROM user_sessions s JOIN platform_operators o ON o.user_id=s.user_id
             ON CONFLICT (session_id) DO UPDATE SET expires_at=EXCLUDED.expires_at",
        )
        .await
    }

    pub(super) async fn turn(&self, enabled: bool) -> Result<(StatusCode, Value)> {
        self.send("PUT", SWITCH, Some(json!({ "enabled": enabled })))
            .await
    }

    /// Whether the console may offer to turn it off.
    pub(super) async fn can_turn_off(&self) -> Result<bool> {
        let (status, body) = self.send("GET", SWITCH, None).await?;
        assert_eq!(status, StatusCode::OK, "{body}");
        let open = body
            .get("provider_accepts_new_people")
            .and_then(Value::as_bool)
            .context("provider_accepts_new_people")?;
        assert_eq!(open, self.provider_for_new_people().await?);
        Ok(open)
    }

    /// Whether the sign-up page may offer a provider to somebody new, as anybody can read it.
    async fn provider_for_new_people(&self) -> Result<bool> {
        let (_, body) = self.send("GET", "/v1/auth/providers", None).await?;
        let list = body.pointer("/providers").and_then(Value::as_array);
        Ok(list
            .context("providers")?
            .iter()
            .any(|provider| provider.get("accepts_new_people") == Some(&json!(true))))
    }

    async fn offered(&self) -> Result<bool> {
        let (_, body) = self.send("GET", PUBLIC, None).await?;
        body.get("email_registration_enabled")
            .and_then(Value::as_bool)
            .context("email_registration_enabled")
    }

    async fn changes(&self) -> Result<Vec<(Uuid, bool)>> {
        Ok(
            sqlx::query_as("SELECT actor_id,enabled FROM email_registration_events ORDER BY id")
                .fetch_all(self.pool())
                .await?,
        )
    }
}

#[tokio::test]
async fn email_registration_switch_needs_an_elevated_operator_and_records_changes() -> Result<()> {
    let lab = Lab::new().await?;
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    // A recent password is not enough, as for the other switches of the dashboard.
    assert_eq!(lab.turn(false).await?.0, StatusCode::FORBIDDEN);
    assert_eq!(
        lab.send("GET", SWITCH, None).await?.0,
        StatusCode::FORBIDDEN
    );
    lab.elevate().await?;
    let named = json!({"enabled":false,"actor_id":Uuid::new_v4()});
    assert_eq!(
        lab.send("PUT", SWITCH, Some(named)).await?.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(lab.changes().await?, [] as [(Uuid, bool); 0]);
    assert!(lab.offered().await?);

    // Repeating a state succeeds without a second event.
    for _ in 0..2 {
        let (status, body) = lab.turn(false).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!({"enabled":false,"provider_accepts_new_people":true,
                "signup":{"mode":"public","allowed_domains":[]}})
        );
    }
    assert!(!lab.offered().await?);
    assert_eq!(lab.changes().await?, [(lab.f.user, false)]);

    lab.run("UPDATE platform_operators SET token_revision=uuidv4()")
        .await?;
    assert_eq!(lab.turn(true).await?.0, StatusCode::FORBIDDEN);
    assert_eq!(lab.changes().await?.len(), 1);
    Ok(())
}

/// Turning it off by mistake must not close the instance, but it never opens again by itself.
#[tokio::test]
async fn email_registration_turns_off_only_while_a_provider_lets_somebody_new_in() -> Result<()> {
    let mut lab = Lab::new().await?;
    lab.elevate().await?;
    let app = lab.application("App", "assigned").await?;
    // Google is on, but nobody new may come in with it.
    assert!(!lab.can_turn_off().await?);
    let (status, body) = lab.turn(false).await?;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.to_string().contains("no_provider_for_new_people"));
    assert_eq!(lab.changes().await?, [] as [(Uuid, bool); 0]);

    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    assert!(lab.can_turn_off().await?);
    lab.run("UPDATE identity_providers SET enabled=FALSE")
        .await?;
    assert!(!lab.can_turn_off().await?, "the provider is off");
    // A list lets in whom it names, and an empty one nobody.
    lab.run("UPDATE identity_providers SET enabled=TRUE,new_people='listed'")
        .await?;
    assert!(!lab.can_turn_off().await?);
    let rule = lab.rule(None, "domain", "company.example").await?;
    assert!(lab.can_turn_off().await?);
    lab.run("UPDATE identity_providers SET new_people='nobody'")
        .await?;
    assert!(!lab.can_turn_off().await?, "the list is not in use");
    // An application names people as well, while it is in use.
    lab.rule(Some(app), "address", "alice@gmail.com").await?;
    assert!(lab.can_turn_off().await?);
    lab.run("UPDATE applications SET disabled_at=NOW()").await?;
    assert!(!lab.can_turn_off().await?, "the application is paused");

    // With signup closed by the server's options, a provider open to anyone lets in no stranger.
    lab.run("UPDATE identity_providers SET new_people='anyone'")
        .await?;
    sqlx::query("DELETE FROM entry_rules WHERE id=$1")
        .bind(rule)
        .execute(lab.pool())
        .await?;
    lab.restart(|auth| auth.with_signup_policy(Policy::default().closed()))?;
    assert!(!lab.can_turn_off().await?);
    assert!(
        !lab.offered().await?,
        "the options already refuse everybody"
    );
    lab.restart(|auth| auth.with_signup_policy(Policy::default()))?;
    assert_eq!(lab.turn(false).await?.0, StatusCode::OK);

    // The last provider goes away later: the switch stays off, and turning it on always works.
    lab.run("UPDATE identity_providers SET enabled=FALSE")
        .await?;
    assert!(!lab.offered().await?);
    assert!(!lab.can_turn_off().await?);
    assert_eq!(
        lab.turn(false).await?.0,
        StatusCode::OK,
        "it is off already"
    );
    assert_eq!(lab.turn(true).await?.0, StatusCode::OK);
    assert!(lab.offered().await?);
    Ok(())
}
