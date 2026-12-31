//! Transaction-owned code exchange, refresh rotation and client revocation, independent of sessions.
//!
//! Flow Overview: the HTTP adapter bounds/parses/throttles the request, this service
//! authenticates its client in an owned PostgreSQL transaction, redeems the exact
//! S256 code, signs access/optional ID tokens through OpenBao, records hashes only,
//! and commits once before exposing tokens. Failures before commit roll back the
//! code and receipt. An interrupted commit can leave a consumed code without a response;
//! retries still cannot issue twice. A second redemption with the code's own redirect and
//! verifier revokes the refresh family of the first. Authentication proofs cannot escape into a different transaction.
//! The same client proof can revoke only its own hash-matched refresh lineage under
//! client, user and family locks. JWTs carry delegated authority for one application; they never
//! authenticate Permesi sessions. Whoever checks only their signature accepts them until they
//! expire; `introspection` answers whether one still counts.

mod claims;
pub(crate) mod introspection;
mod refresh;
pub(crate) mod request;
mod storage;

use crate::api::handlers::auth::Client;
use crate::api::handlers::auth::activity;
use anyhow::{Context, Result, ensure};
use clap::ArgMatches;
use secrecy::ExposeSecret as _;
use sqlx::{Connection as _, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::{
    authorization::{
        redemption::{RedeemedCode, RedemptionError, RedemptionInput, redeem_authorization_code},
        storage::lock_client,
    },
    client::{AuthMethod, require_method},
    credentials::CredentialError,
    oidc::OAuthState,
};
pub(crate) use claims::{PRINCIPAL_MACHINE, PRINCIPAL_USER, TokenResponse};
use request::{ClientAuthentication, CodeRequest, RevocationRequest, TokenRequest};

/// Dispatch-validated token lifetimes and complete-request resource limits.
#[derive(Clone, Debug)]
pub struct TokenConfig {
    pub(crate) rate_window: i64,
    pub(crate) ip_attempts: i64,
    pub(crate) client_ip_attempts: i64,
    pub(crate) introspection_attempts: i64,
    pub(crate) machine_ip_attempts: i64,
    pub(crate) machine_attempts: i64,
    /// The longest a token of a machine lives; each one is up to a fifth shorter.
    pub(crate) machine_ttl: i64,
    pub(crate) access_ttl: i64,
    pub(crate) id_ttl: i64,
    pub(crate) refresh_absolute_ttl: i64,
    pub(crate) refresh_idle_ttl: i64,
    pub(crate) timeout_ms: u64,
    pub(crate) max_body_bytes: usize,
}

impl TokenConfig {
    /// Reads only clap-defined values and rechecks bounds before constructing state.
    pub(crate) fn from_matches(matches: &ArgMatches) -> Result<Self> {
        let policy = Self {
            rate_window: *matches
                .get_one::<i64>("oauth-token-rate-window-seconds")
                .context("missing token rate window")?,
            ip_attempts: *matches
                .get_one::<i64>("oauth-token-rate-ip-attempts")
                .context("missing token IP budget")?,
            client_ip_attempts: *matches
                .get_one::<i64>("oauth-token-rate-client-ip-attempts")
                .context("missing token client/IP budget")?,
            introspection_attempts: *matches
                .get_one::<i64>("oauth-introspection-rate-attempts")
                .context("missing introspection budget")?,
            machine_ip_attempts: *matches
                .get_one::<i64>("oauth-machine-token-rate-ip-attempts")
                .context("missing machine token IP budget")?,
            machine_attempts: *matches
                .get_one::<i64>("oauth-machine-token-rate-attempts")
                .context("missing machine token budget")?,
            machine_ttl: *matches
                .get_one::<i64>("oauth-machine-token-ttl-seconds")
                .context("missing machine token lifetime")?,
            access_ttl: *matches
                .get_one::<i64>("oauth-access-token-ttl-seconds")
                .context("missing access TTL")?,
            id_ttl: *matches
                .get_one::<i64>("oidc-id-token-ttl-seconds")
                .context("missing ID TTL")?,
            refresh_absolute_ttl: *matches
                .get_one::<i64>("oauth-refresh-absolute-ttl-seconds")
                .context("missing refresh absolute TTL")?,
            refresh_idle_ttl: *matches
                .get_one::<i64>("oauth-refresh-idle-ttl-seconds")
                .context("missing refresh idle TTL")?,
            timeout_ms: *matches
                .get_one::<u64>("oauth-token-timeout-ms")
                .context("missing token deadline")?,
            max_body_bytes: usize::try_from(
                *matches
                    .get_one::<u32>("oauth-token-max-body-bytes")
                    .context("missing token body bound")?,
            )?,
        };
        ensure!(
            (1..=3600).contains(&policy.rate_window)
                && (1..=100_000).contains(&policy.ip_attempts)
                && (1..=100_000).contains(&policy.client_ip_attempts)
                && (1..=1_000_000).contains(&policy.introspection_attempts)
                && (1..=1_000_000).contains(&policy.machine_ip_attempts)
                && (1..=100_000).contains(&policy.machine_attempts)
                && (60..=900).contains(&policy.machine_ttl)
                && (1..=3600).contains(&policy.access_ttl)
                && (1..=3600).contains(&policy.id_ttl)
                && (1..=7_776_000).contains(&policy.refresh_absolute_ttl)
                && (1..=policy.refresh_absolute_ttl).contains(&policy.refresh_idle_ttl)
                && (1..=30000).contains(&policy.timeout_ms)
                && (1024..=65536).contains(&policy.max_body_bytes),
            "invalid token policy"
        );
        Ok(policy)
    }

    /// Mirrors inert test policy; production defaults are exclusively clap-defined.
    #[cfg(test)]
    pub(crate) const fn for_tests() -> Self {
        Self {
            rate_window: 60,
            ip_attempts: 120,
            client_ip_attempts: 30,
            introspection_attempts: 6000,
            machine_ip_attempts: 1200,
            machine_attempts: 60,
            machine_ttl: 300,
            access_ttl: 300,
            id_ttl: 300,
            refresh_absolute_ttl: 2_592_000,
            refresh_idle_ttl: 604_800,
            timeout_ms: 5000,
            max_body_bytes: 8192,
        }
    }
}

/// Protocol-only errors; SQL, OpenBao and supplied authentication values are discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TokenError {
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    InvalidScope,
    UnsupportedGrant,
    UnsupportedTokenType,
    /// Not a client that may use this grant, whatever its secret is.
    UnauthorizedClient,
    /// The right secret of a machine, but it was ended. The caller sees [`Self::InvalidClient`].
    RevokedSecret,
    Unavailable,
    /// Over a budget, with the seconds until the next try.
    Limited(i64),
    /// Not accepted from this network, whoever the application is.
    Denied,
}

impl TokenError {
    /// Emits registered protocol tokens without submitted identifiers or descriptions.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient | Self::RevokedSecret => "invalid_client",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidScope => "invalid_scope",
            Self::UnsupportedGrant => "unsupported_grant_type",
            Self::UnsupportedTokenType => "unsupported_token_type",
            Self::Unavailable | Self::Limited(_) => "temporarily_unavailable",
            Self::Denied => "access_denied",
        }
    }
}

impl From<sqlx::Error> for TokenError {
    /// Storage failures fail closed. The log gets the kind of failure only: a full error could
    /// reveal parameters.
    fn from(error: sqlx::Error) -> Self {
        let database = error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code);
        let sqlstate = database.as_deref().unwrap_or("none");
        tracing::warn!(sqlstate, "The database did not finish a token request");
        Self::Unavailable
    }
}

/// Owns the SAME transaction from current client authentication through committed issuance.
/// Private fields and construction prevent detached or caller-substituted client proofs.
struct AuthenticatedExchange<'a> {
    tx: Transaction<'a, Postgres>,
    client: Uuid,
    application: Uuid,
}

impl<'a> AuthenticatedExchange<'a> {
    /// Authenticates confidential Basic credentials or verifies an active public registration.
    /// Session cookies and browser-supplied application/role values are never authority inputs.
    async fn authenticate(
        pool: &'a PgPool,
        oauth: &OAuthState,
        auth: ClientAuthentication,
    ) -> std::result::Result<Self, TokenError> {
        let mut tx = service_utils::database::begin(pool).await?;
        super::locking::deadline(&mut tx, oauth.config.lock_timeout_ms).await?;
        if !require_method(&mut *tx, auth.client_id(), auth.method()).await? {
            return Err(TokenError::InvalidClient);
        }
        let (client, application) = match auth {
            ClientAuthentication::Basic { client, secret } => {
                let proof = oauth
                    .credentials
                    .authenticate(&mut tx, client, secret.expose_secret())
                    .await
                    .map_err(|error| match error {
                        CredentialError::Unavailable | CredentialError::Database(_) => {
                            TokenError::Unavailable
                        }
                        _ => TokenError::InvalidClient,
                    })?;
                (proof.client_id(), proof.application_id())
            }
            ClientAuthentication::Public(client) => {
                let context = lock_client(&mut tx, client).await.map_err(|error| {
                    if error.database {
                        TokenError::Unavailable
                    } else {
                        TokenError::InvalidClient
                    }
                })?;
                if context.auth_method != Some(AuthMethod::None) {
                    return Err(TokenError::InvalidClient);
                }
                (client, context.application_id)
            }
        };
        Ok(Self {
            tx,
            client,
            application,
        })
    }

    /// Redeems only this authenticated client and its server-resolved application in the owned transaction.
    async fn redeem(
        &mut self,
        oauth: &OAuthState,
        request: &CodeRequest,
    ) -> std::result::Result<RedeemedCode, TokenError> {
        let code = redeem_authorization_code(
            &mut self.tx,
            &oauth.config,
            RedemptionInput {
                code: request.code.expose_secret(),
                client_id: self.client,
                redirect_uri: &request.redirect_uri,
                code_verifier: request.verifier.expose_secret(),
            },
        )
        .await
        .map_err(|error| match error {
            RedemptionError::Refused => TokenError::InvalidGrant,
            RedemptionError::Unavailable => TokenError::Unavailable,
        })?;
        if code.client_id != self.client || code.application_id != self.application {
            return Err(TokenError::InvalidGrant);
        }
        Ok(code)
    }
}

/// Signs and commits a single-use exchange before returning any bearer material.
/// Signing/receipt failure drops the owned transaction and preserves code usability.
/// An interrupted COMMIT may have succeeded; a retry fails closed instead of duplicating issuance.
/// So the caller commits outside its own deadline: that must not be what interrupts it.
pub(crate) async fn exchange<'a>(
    pool: &'a PgPool,
    oauth: &'a OAuthState,
    request: TokenRequest,
    auth: ClientAuthentication,
) -> std::result::Result<PendingIssuance<'a>, TokenError> {
    let slot = oauth
        .try_exchange_slot(pool)
        .ok_or(TokenError::Unavailable)?;
    let signing_key = oauth
        .signing_key()
        .await
        .map_err(|_| TokenError::Unavailable)?;
    let mut guard = AuthenticatedExchange::authenticate(pool, oauth, auth).await?;
    let issued = match request {
        TokenRequest::Code(request) => {
            let code = match guard.redeem(oauth, &request).await {
                Err(TokenError::InvalidGrant) => {
                    if refresh::revoke_reused_code(&mut guard.tx, guard.client, &request).await? {
                        guard.tx.commit().await?;
                    }
                    return Err(TokenError::InvalidGrant);
                }
                redeemed => redeemed?,
            };
            let mut issued = claims::issue(oauth, &signing_key, &mut guard.tx, &code, true).await?;
            if code.scopes.iter().any(|s| s.as_str() == "offline_access") {
                issued.response.refresh_token =
                    Some(refresh::create(&mut guard.tx, oauth, &request).await?);
            }
            storage::record(&mut guard.tx, &request, &issued).await?;
            issued
        }
        TokenRequest::Refresh(request) => {
            let outcome = refresh::rotate(&mut guard.tx, oauth, guard.client, &request).await?;
            let refresh::Outcome::Ready { code, replacement } = outcome else {
                guard.tx.commit().await?;
                return Err(TokenError::InvalidGrant);
            };
            let mut issued =
                claims::issue(oauth, &signing_key, &mut guard.tx, &code, false).await?;
            issued.response.refresh_token = Some(replacement);
            storage::record_refresh(&mut guard.tx, &request, &issued).await?;
            issued
        }
    };
    refresh::check_output(&mut guard.tx, &issued.response).await?;
    Ok(PendingIssuance {
        tx: guard.tx,
        response: issued.response,
        _slot: slot,
    })
}

/// Signed but uncommitted issuance. Dropping it rolls back; only `commit` exposes the bearers.
pub(crate) struct PendingIssuance<'a> {
    tx: Transaction<'a, Postgres>,
    response: TokenResponse,
    _slot: tokio::sync::SemaphorePermit<'a>,
}

impl PendingIssuance<'_> {
    pub(crate) async fn commit(self) -> std::result::Result<TokenResponse, TokenError> {
        self.tx.commit().await?;
        Ok(self.response)
    }
}

/// Authenticates the client and commits the end of one access token or a whole refresh family.
/// Unknown or already revoked bearers produce the same success as a live bearer.
pub(crate) async fn revoke_token(
    pool: &PgPool,
    oauth: &OAuthState,
    request: RevocationRequest,
    auth: ClientAuthentication,
) -> std::result::Result<(), TokenError> {
    let mut guard = AuthenticatedExchange::authenticate(pool, oauth, auth).await?;
    refresh::revoke_presented(&mut guard.tx, guard.client, guard.application, &request).await?;
    guard.tx.commit().await?;
    Ok(())
}

/// User lifecycle transitions that revoke every existing refresh family.
///
/// All but `Suspension` carry the authorization revision they replaced, which tells the access
/// tokens this change ends from those an earlier change already ended.
#[derive(Clone, Copy)]
pub(crate) enum UserRevocation {
    Password(Uuid),
    Recovery(Uuid),
    /// The person signed out everywhere.
    SignOut(Uuid, activity::Cause),
    Suspension,
}

/// Tells whether an application still held a valid access token from before this change. Only the
/// activity record depends on it, so it takes at most a tenth of the caller's deadline and an
/// error means "no". Rolling back the savepoint restores the caller's own timeouts.
async fn holds_live_access(
    connection: &mut sqlx::PgConnection,
    user: Uuid,
    replaced: Uuid,
) -> bool {
    let found = async {
        let mut savepoint = connection.begin().await?;
        sqlx::query(
            // Also ends a wait for a lock, so no separate lock limit is needed.
            "SELECT set_config('statement_timeout',
                CASE WHEN ms>0 THEN GREATEST(1,LEAST(150,floor(ms/10))) ELSE 150 END::text||'ms',TRUE)
             FROM (SELECT EXTRACT(EPOCH FROM
                current_setting('statement_timeout')::interval)*1000 AS ms) t",
        )
        .execute(&mut *savepoint)
        .await?;
        let live: Result<bool, sqlx::Error> = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM oauth_token_issuances i
             JOIN oauth_grants g ON g.id=i.grant_id AND g.revoked_at IS NULL
             WHERE i.user_id=$1 AND i.authorization_revision=$2
               AND i.access_expires_at>statement_timestamp())",
        )
        .bind(user)
        .bind(replaced)
        .fetch_one(&mut *savepoint)
        .await;
        savepoint.rollback().await?;
        live
    };
    found.await.unwrap_or_else(|_| {
        tracing::error!("Could not check which application access an account change ended");
        false
    })
}

/// The most refresh families that one change marks as ended. The mark is a record: a family also
/// needs its saved consent and the account's authorization revision, and the change that ends
/// one of these ends all families at once. The limit keeps the time that change takes
/// independent of the number of families. Unmarked ones stay unusable and are deleted after
/// they expire.
pub(crate) const MARKED_FAMILIES: i64 = 10_000;

/// Retires reset capabilities and refresh families on the caller's identity-locked transaction.
/// Returns the pending reset emails cancelled, which callers count only after commit.
pub(crate) async fn revoke_user_authority(
    connection: &mut sqlx::PgConnection,
    user: Uuid,
    cause: UserRevocation,
    client: &Client,
) -> Result<u64, sqlx::Error> {
    let (reason, recorded) = match cause {
        UserRevocation::Password(_) => ("password", activity::Cause::PasswordChange),
        UserRevocation::Recovery(_) => ("recovery", activity::Cause::RecoveryCode),
        UserRevocation::SignOut(_, by) => ("sign_out", by),
        UserRevocation::Suspension => ("suspension", activity::Cause::Operator),
    };
    let cancelled = crate::api::email::producer::retire_reset(connection, user).await?;
    let ended_live_family: bool = sqlx::query_scalar("WITH live AS MATERIALIZED (SELECT id FROM oauth_refresh_families WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp() ORDER BY id LIMIT $3 FOR UPDATE), ended AS (UPDATE oauth_refresh_families SET revoked_at=clock_timestamp(),revocation_reason=$2 WHERE id IN (SELECT id FROM live) RETURNING id) SELECT EXISTS(SELECT 1 FROM ended)")
        .bind(user).bind(reason).bind(MARKED_FAMILIES).fetch_one(&mut *connection).await?;
    let ends_access =
        match cause {
            // Suspension also ends saved consent, which exists without any token.
            UserRevocation::Suspension => sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM oauth_grants WHERE user_id=$1 AND revoked_at IS NULL)",
            )
            .bind(user)
            .fetch_one(&mut *connection)
            .await?,
            // An application without `offline_access` holds an access token and no refresh token.
            UserRevocation::Password(replaced)
            | UserRevocation::Recovery(replaced)
            | UserRevocation::SignOut(replaced, _) => {
                holds_live_access(connection, user, replaced).await
            }
        };
    if ends_access || ended_live_family {
        activity::app_access_revoked(connection, user, recorded, None, client).await;
    }
    Ok(cancelled)
}
