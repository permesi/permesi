//! Current-role regressions for every tenant and OAuth management mutation.
//!
//! Held row locks place a request after its first authority check, so losing authority
//! there is deterministic. Separate pools and router state model replicas. Every refused
//! operation is later accepted for a restored owner, which proves that the request was valid.

#![allow(clippy::too_many_lines)]

use super::*;
use sqlx::postgres::PgPoolOptions;

const ORG: &str = "/v1/orgs/oauth-org";
const PROJECT: &str = "/v1/orgs/oauth-org/projects/project";
const ENV: &str = "/v1/orgs/oauth-org/projects/project/envs/prod";

struct Operation {
    method: &'static str,
    path: String,
    payload: Option<Value>,
    accepted: StatusCode,
}

/// Builds one request and the status a current owner receives for it.
fn operation(
    method: &'static str,
    path: String,
    payload: Option<Value>,
    accepted: StatusCode,
) -> Operation {
    Operation {
        method,
        path,
        payload,
        accepted,
    }
}

/// Ways an account loses authority, each with the statement that restores it.
#[derive(Clone, Copy, Debug)]
enum Loss {
    Demoted,
    Suspended,
    Disabled,
}

impl Loss {
    const ALL: [Self; 3] = [Self::Demoted, Self::Suspended, Self::Disabled];

    const fn sql(self) -> (&'static str, &'static str) {
        match self {
            Self::Demoted => (
                "UPDATE org_member_roles SET role_name='readonly' WHERE org_id=$1 AND user_id=$2",
                "UPDATE org_member_roles SET role_name='owner' WHERE org_id=$1 AND user_id=$2",
            ),
            Self::Suspended => (
                "UPDATE org_memberships SET status='suspended' WHERE org_id=$1 AND user_id=$2",
                "UPDATE org_memberships SET status='active' WHERE org_id=$1 AND user_id=$2",
            ),
            Self::Disabled => (
                "UPDATE users SET status='disabled' WHERE $1::uuid IS NOT NULL AND id=$2",
                "UPDATE users SET status='active' WHERE $1::uuid IS NOT NULL AND id=$2",
            ),
        }
    }
}

/// Existing configuration that edits, deletions and credential operations target.
struct Targets {
    client: Uuid,
    spare: Uuid,
    scope: Uuid,
    secret: Uuid,
}

impl Targets {
    async fn new(f: &Fixture) -> Result<Self> {
        let client = id(&f.client("Target").await?, "client_id")?;
        let spare = id(&f.client("Without secret").await?, "client_id")?;
        let (status, scope) = f
            .call(
                "POST",
                "/scopes",
                &f.token,
                Some(json!({"name":"jobs:read"})),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED);
        let (status, secret) = f
            .call(
                "POST",
                &format!("/clients/{client}/secrets"),
                &f.token,
                Some(json!({})),
            )
            .await?;
        assert_eq!(status, StatusCode::CREATED);
        Ok(Self {
            client,
            spare,
            scope: id(&scope, "id")?,
            secret: id(secret.get("credential").context("credential")?, "id")?,
        })
    }

    /// Creation and editing operations, ordered so that an owner can run them in sequence.
    fn edits(&self, f: &Fixture) -> Vec<Operation> {
        let client = format!("{}/clients/{}", f.base, self.client);
        let scope = format!("{}/scopes/{}", f.base, self.scope);
        vec![
            operation(
                "PATCH",
                ORG.into(),
                Some(json!({"name":"Renamed"})),
                StatusCode::OK,
            ),
            operation(
                "POST",
                format!("{ORG}/projects"),
                Some(json!({"name":"Added","slug":"added"})),
                StatusCode::CREATED,
            ),
            operation(
                "POST",
                format!("{PROJECT}/envs"),
                Some(json!({"name":"Added","slug":"added","tier":"non_production"})),
                StatusCode::CREATED,
            ),
            operation(
                "POST",
                format!("{ENV}/apps"),
                Some(json!({"name":"Added"})),
                StatusCode::CREATED,
            ),
            operation(
                "POST",
                format!("{}/clients", f.base),
                Some(json!({"name":"Added","client_type":"public"})),
                StatusCode::CREATED,
            ),
            operation(
                "PATCH",
                client.clone(),
                Some(json!({"name":"Renamed"})),
                StatusCode::OK,
            ),
            operation(
                "PUT",
                format!("{client}/redirect-uris"),
                Some(json!({"redirect_uris":["https://example.com/changed"]})),
                StatusCode::OK,
            ),
            operation(
                "PUT",
                format!("{client}/scopes"),
                Some(json!({"scopes":["openid","jobs:read"]})),
                StatusCode::OK,
            ),
            operation(
                "POST",
                format!("{}/scopes", f.base),
                Some(json!({"name":"runs:read"})),
                StatusCode::CREATED,
            ),
            operation(
                "PATCH",
                scope.clone(),
                Some(json!({"description":"Changed"})),
                StatusCode::OK,
            ),
            operation("DELETE", scope, None, StatusCode::NO_CONTENT),
            operation("DELETE", client, None, StatusCode::NO_CONTENT),
        ]
    }

    /// Adds credential operations and hierarchy deletions. An authorized deletion still
    /// conflicts because its target has children, so it distinguishes 409 from the refusal.
    fn all(&self, f: &Fixture) -> Vec<Operation> {
        let secrets = format!("{}/clients/{}/secrets", f.base, self.client);
        let mut operations = vec![
            operation(
                "POST",
                format!("{}/clients/{}/secrets", f.base, self.spare),
                Some(json!({})),
                StatusCode::CREATED,
            ),
            operation(
                "POST",
                format!("{secrets}/rotate"),
                Some(json!({"current_secret_id":self.secret})),
                StatusCode::CREATED,
            ),
            operation(
                "DELETE",
                format!("{secrets}/{}", self.secret),
                None,
                StatusCode::NO_CONTENT,
            ),
        ];
        operations.extend(self.edits(f));
        operations.extend(
            [f.base.trim_end_matches("/oauth"), ENV, PROJECT, ORG]
                .map(|path| operation("DELETE", path.to_owned(), None, StatusCode::CONFLICT)),
        );
        operations
    }
}

/// Captures hierarchy and OAuth configuration, never credential hashes.
pub(super) async fn configuration(pool: &PgPool) -> Result<String> {
    Ok(sqlx::query_scalar(
        "SELECT jsonb_build_array(
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM organizations t),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM projects t),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM environments t),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM applications t),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM oauth_clients t),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM oauth_scopes t),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY client_id,redirect_uri) FROM oauth_client_redirect_uris t),
            (SELECT jsonb_agg(to_jsonb(t) ORDER BY client_id,scope_id) FROM oauth_client_scopes t),
            (SELECT jsonb_agg(jsonb_build_array(id,client_id,expires_at,revoked_at) ORDER BY id) FROM oauth_client_secrets))::text",
    )
    .fetch_one(pool)
    .await?)
}

/// Runs every operation as the restored owner and requires its documented success status.
async fn assert_accepted(router: &Router, token: &str, operations: Vec<Operation>) -> Result<()> {
    for item in operations {
        let (status, body) = request(router, item.method, &item.path, token, item.payload).await?;
        assert_eq!(
            status, item.accepted,
            "{} {}: {body}",
            item.method, item.path
        );
    }
    Ok(())
}

/// Authority lost between the first check and the write must win over the waiting request.
async fn authority_loss_during_mutation(loss: Loss) -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let targets = Targets::new(&f).await?;
    let (remove, restore) = loss.sql();
    let mut failures = Vec::new();
    for item in targets.edits(&f) {
        let before = configuration(&f.db.pool).await?;
        // Hold every row a writer may wait on, so the test does not depend on lock order.
        let mut barrier = f.db.pool.begin().await?;
        for (sql, target) in [
            ("SELECT id FROM organizations WHERE id=$1 FOR UPDATE", f.org),
            (
                "SELECT id FROM oauth_clients WHERE client_id=$1 FOR UPDATE",
                targets.client,
            ),
            (
                "SELECT id FROM oauth_scopes WHERE id=$1 FOR UPDATE",
                targets.scope,
            ),
        ] {
            sqlx::query(sql).bind(target).execute(&mut *barrier).await?;
        }
        let label = format!("{} {}", item.method, item.path);
        let (router, token) = (f.router.clone(), f.token.clone());
        let mutation = tokio::spawn(async move {
            request(&router, item.method, &item.path, &token, item.payload).await
        });
        lifecycle::wait_for_waiters(&f.db.pool, 1)
            .await
            .with_context(|| label.clone())?;
        let changed = sqlx::query(remove)
            .bind(f.org)
            .bind(f.owner)
            .execute(&mut *barrier)
            .await?;
        assert_eq!(changed.rows_affected(), 1);
        barrier.commit().await?;
        let (status, _) = timeout(Duration::from_secs(5), mutation).await???;
        let unchanged = configuration(&f.db.pool).await? == before;
        if status != StatusCode::NOT_FOUND || !unchanged {
            failures.push(format!("{label}: {status}, unchanged={unchanged}"));
        }
        sqlx::query(restore)
            .bind(f.org)
            .bind(f.owner)
            .execute(&f.db.pool)
            .await?;
    }
    assert!(
        failures.is_empty(),
        "{loss:?} account completed mutations:\n{}",
        failures.join("\n")
    );
    assert_accepted(&f.router, &f.token, targets.edits(&f)).await
}

#[tokio::test]
async fn management_mutations_recheck_role_after_waiting() -> Result<()> {
    authority_loss_during_mutation(Loss::Demoted).await
}

#[tokio::test]
async fn management_mutations_recheck_membership_after_waiting() -> Result<()> {
    authority_loss_during_mutation(Loss::Suspended).await
}

#[tokio::test]
async fn management_mutations_recheck_active_user_after_waiting() -> Result<()> {
    authority_loss_during_mutation(Loss::Disabled).await
}

/// Creates independent router state over its own pool, sharing only PostgreSQL.
async fn replica(f: &Fixture) -> Result<(Router, PgPool)> {
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect_with(f.db.pool.connect_options().as_ref().clone())
        .await?;
    let router = crate::api::router()
        .split_for_parts()
        .0
        .with_state(AppState::for_tests(pool.clone())?);
    Ok((router, pool))
}

/// Authority removed through one replica applies to the next request on every other replica.
#[tokio::test]
async fn management_authority_changes_apply_across_replicas() -> Result<()> {
    let Some(f) = Fixture::new().await? else {
        return Ok(());
    };
    let targets = Targets::new(&f).await?;
    let (_, writer) = replica(&f).await?;
    let mut others = Vec::new();
    for _ in 0..2 {
        others.push(replica(&f).await?);
    }
    for loss in Loss::ALL {
        // Every replica has already served this owner before the change.
        for (router, _) in &others {
            assert_eq!(
                request(router, "GET", ORG, &f.token, None).await?.0,
                StatusCode::OK
            );
        }
        let before = configuration(&f.db.pool).await?;
        let (remove, restore) = loss.sql();
        sqlx::query(remove)
            .bind(f.org)
            .bind(f.owner)
            .execute(&writer)
            .await?;
        // A disabled account has no valid session; the others only lose this tenant.
        let refused = match loss {
            Loss::Disabled => StatusCode::UNAUTHORIZED,
            Loss::Demoted | Loss::Suspended => StatusCode::NOT_FOUND,
        };
        for (router, _) in &others {
            for item in targets.all(&f) {
                let (status, _) =
                    request(router, item.method, &item.path, &f.token, item.payload).await?;
                assert_eq!(status, refused, "{loss:?} {} {}", item.method, item.path);
            }
        }
        assert_eq!(configuration(&f.db.pool).await?, before, "{loss:?}");
        sqlx::query(restore)
            .bind(f.org)
            .bind(f.owner)
            .execute(&writer)
            .await?;
    }
    let (router, _) = others.first().context("replica")?;
    assert_accepted(router, &f.token, targets.all(&f)).await
}
