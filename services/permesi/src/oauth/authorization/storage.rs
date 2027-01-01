//! Short transactions serialize consent, request completion, and client configuration.
//!
//! Shared client locks precede request/grant/code locks, allowing independent users
//! while excluding configuration writes. Grant insertion handles unique-index races;
//! configured lock waits are bounded. Shared application, user,
//! session, registry and allow-list locks prevent lifecycle changes during issuance.
//! Request handles and browser cookies alone authorize nothing; full sessions and
//! current access to the application are independently required before consent or code issuance.

use crate::api::handlers::auth::Client;
use jiff_sqlx::Timestamp;
use sqlx::{PgPool, Postgres, Row, Transaction, postgres::PgRow};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::{
    Error, ProtocolError,
    crypto::SecretValue,
    provider_hint::{self, RequestHint},
    request::{AuthorizationInput, RequestedScope, ValidatedRequest, lacks_required_nonce},
    sign_in::{self, Demand, StoredDemand},
};
use crate::api::handlers::auth::activity;
use crate::oauth::{
    client::{AuthMethod, ClientType},
    config::OAuthConfig,
    redirect_uri::RedirectUri,
};

/// Active client and application resolved from PostgreSQL, never a browser-selected resource.
pub(crate) struct ClientContext {
    pub id: Uuid,
    /// What the client calls itself in a request.
    pub public_id: Uuid,
    pub application_id: Uuid,
    /// Audience of every access token for this application.
    pub audience: String,
    pub client_type: ClientType,
    /// `None` for a method this version does not know, which no request can match.
    pub auth_method: Option<AuthMethod>,
    pub client_name: String,
    pub application_name: String,
}

/// Existing full session identity and its hash; the transaction rechecks active state.
pub(crate) struct SessionBinding {
    pub user_id: Uuid,
    pub hash: Vec<u8>,
    /// Trusted client address, only for the activity record.
    pub client: Client,
}

/// Explicit user action; only Allow adds the exact request to saved consent.
pub(crate) enum Decision {
    Resume,
    Allow(SecretValue),
    Cancel(SecretValue),
}

/// Results expose presentation metadata or protocol responses, never raw persisted authority.
pub(crate) enum Outcome {
    Login {
        request_id: Uuid,
        expires_at: Timestamp,
        provider_flow: bool,
        /// The application demands a new sign-in, which the sign-in page explains.
        sign_in: bool,
    },
    /// The same session keeps coming back without meeting the demand, so no redirect follows.
    StillUnmet {
        request_id: Uuid,
        expires_at: Timestamp,
    },
    Consent {
        request_id: Uuid,
        csrf: SecretValue,
        client: String,
        application: String,
        account: String,
        callback_origin: String,
        scopes: Vec<RequestedScope>,
    },
    Redirect {
        redirect: RedirectUri,
        code: SecretValue,
        state: Option<String>,
    },
    Denied {
        redirect: RedirectUri,
        state: Option<String>,
    },
}

/// Stateless service instances share only PostgreSQL and explicit deployment policy.
pub(crate) struct AuthorizationService<'a> {
    pub pool: &'a PgPool,
    pub config: &'a OAuthConfig,
}

/// Persisted authority snapshot. Raw browser cookies, CSRF tokens and codes are absent.
pub(super) struct RequestRecord {
    pub id: Uuid,
    pub public_id: Uuid,
    pub client_id: Uuid,
    pub application_id: Uuid,
    pub audience: String,
    pub redirect: String,
    pub scope_ids: Vec<Uuid>,
    pub scope_names: Vec<String>,
    pub state: Option<String>,
    pub challenge: String,
    pub nonce: Option<String>,
    pub prompt: String,
    pub user_id: Option<Uuid>,
    pub session_hash: Option<Vec<u8>>,
    pub csrf_hash: Option<Vec<u8>>,
    pub expires_at: Timestamp,
    pub(super) hint: RequestHint,
    pub(super) demand: StoredDemand,
}

/// A stored request and what it demands, for the metric.
pub(crate) struct Started {
    pub id: Uuid,
    pub client_id: Uuid,
    pub demand: Option<Demand>,
}

/// What a locked full session says about its person.
pub(super) struct LockedSession {
    pub auth_time: Timestamp,
    /// See `user_sessions.proved_at`. Missing if nothing was proved here or nobody knows when.
    pub proved_at: Option<Timestamp>,
    pub email: String,
}

impl RequestRecord {
    /// Decodes only reviewed binding fields after browser/expiry/issuer filtering.
    fn decode(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            public_id: row.try_get("public_id")?,
            client_id: row.try_get("client_id")?,
            application_id: row.try_get("application_id")?,
            audience: row.try_get("audience")?,
            redirect: row.try_get("redirect_uri")?,
            scope_ids: row.try_get("scope_ids")?,
            scope_names: row.try_get("scope_names")?,
            state: row.try_get("state")?,
            challenge: row.try_get("code_challenge")?,
            nonce: row.try_get("nonce")?,
            prompt: row.try_get("prompt")?,
            user_id: row.try_get("user_id")?,
            session_hash: row.try_get("session_hash")?,
            csrf_hash: row.try_get("csrf_hash")?,
            expires_at: row.try_get("expires_at")?,
            hint: RequestHint::decode(row)?,
            demand: StoredDemand::decode(row)?,
        })
    }
}

impl AuthorizationService<'_> {
    /// Validates and persists an immutable request snapshot before login, excluding raw
    /// browser capability material. Database time controls expiration on every replica.
    pub(crate) async fn start(
        &self,
        input: AuthorizationInput,
        browser: &SecretValue,
    ) -> Result<Started, Error> {
        let mut tx = service_utils::database::begin(self.pool).await?;
        set_lock_timeout(&mut tx, self.config).await?;
        let request = input.validate(&mut tx).await?;
        let id = self.persist_request(&mut tx, &request, browser).await?;
        tx.commit().await?;
        Ok(Started {
            id,
            client_id: request.context.public_id,
            demand: request.max_age.map(|seconds| {
                if seconds == 0 {
                    Demand::Login
                } else {
                    Demand::MaxAge
                }
            }),
        })
    }

    /// Persists only validated redirect/scope/PKCE inputs with configured TTL. A demanded age becomes
    /// a point in time by the clock that also dates every proof.
    async fn persist_request(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        request: &ValidatedRequest,
        browser: &SecretValue,
    ) -> Result<Uuid, Error> {
        let ids: Vec<_> = request.scopes.iter().map(|s| s.id).collect();
        let names: Vec<_> = request.scopes.iter().map(|s| s.name.as_str()).collect();
        let provider = provider_hint::enabled(tx, request.provider).await?;
        Ok(sqlx::query_scalar("INSERT INTO oauth_authorization_requests (client_id,application_id,redirect_uri,scope_ids,scope_names,code_challenge,state,nonce,prompt,issuer,audience,browser_hash,expires_at,provider_hint,min_proved_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,statement_timestamp()+($13::bigint * INTERVAL '1 second'),$14,statement_timestamp()-($15::bigint * INTERVAL '1 second')) RETURNING id")
            .bind(request.context.id).bind(request.context.application_id).bind(request.redirect.as_str())
            .bind(ids).bind(names).bind(request.challenge.as_str()).bind(&request.state).bind(&request.nonce).bind(request.prompt)
            .bind(&self.config.issuer).bind(&request.context.audience).bind(browser.hash()).bind(self.config.request_ttl)
            .bind(provider.as_ref().map(crate::api::handlers::auth::providers::Provider::id))
            .bind(request.max_age)
            .fetch_one(&mut **tx).await?)
    }

    /// Resumes under current lifecycle and session locks. Browser input can only select
    /// an opaque request and Allow/Cancel; it cannot submit or enlarge the stored scopes.
    pub(crate) async fn advance(
        &self,
        id: Uuid,
        browser: &SecretValue,
        session: Option<&SessionBinding>,
        decision: Decision,
    ) -> Result<Outcome, Error> {
        let mut tx = service_utils::database::begin(self.pool).await?;
        set_lock_timeout(&mut tx, self.config).await?;
        let (request, context, redirect) = self.lock_bound_request(&mut tx, id, browser).await?;
        let result = self
            .advance_locked(&mut tx, &request, &context, session, decision, &redirect)
            .await
            .map_err(|err| err.with_redirect(redirect, request.state.clone()))?;
        tx.commit().await?;
        Ok(result)
    }

    /// Lock an open request and recheck its live client registration and exact redirect.
    /// This is shared by normal advancement and the provider choice. It grants no account access.
    pub(super) async fn lock_bound_request(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        browser: &SecretValue,
    ) -> Result<(RequestRecord, ClientContext, RedirectUri), Error> {
        let initial = self.load_request(tx, id, browser, false).await?;
        let context = lock_client(tx, initial.public_id).await?;
        let request = self.load_request(tx, id, browser, true).await?;
        let redirect = RedirectUri::parse(request.redirect.clone(), context.client_type)
            .map_err(|_| Error::protocol(ProtocolError::InvalidRequest))?;
        if request.client_id != context.id
            || request.application_id != context.application_id
            || request.audience != context.audience
            || lacks_required_nonce(
                context.client_type,
                request.scope_names.iter().any(|name| name == "openid"),
                request.nonce.as_deref(),
            )
            || !registered_redirect(tx, &context, redirect.as_str()).await?
        {
            return Err(Error::protocol(ProtocolError::InvalidRequest));
        }
        Ok((request, context, redirect))
    }

    /// Filters request handles with browser binding and database clock before decoding. With `lock` it
    /// does so after the row was locked, so a request that expired during the wait is refused.
    async fn load_request(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        browser: &SecretValue,
        lock: bool,
    ) -> Result<RequestRecord, Error> {
        if lock {
            sqlx::query("SELECT FROM oauth_authorization_requests WHERE id=$1 AND browser_hash=$2 FOR UPDATE")
                .bind(id)
                .bind(browser.hash())
                .execute(&mut **tx)
                .await?;
        }
        let row = sqlx::query("SELECT r.*, c.client_id AS public_id FROM oauth_authorization_requests r JOIN oauth_clients c ON c.id=r.client_id WHERE r.id=$1 AND r.browser_hash=$2 AND r.completed_at IS NULL AND r.expires_at>clock_timestamp() AND r.issuer=$3")
            .bind(id)
            .bind(browser.hash())
            .bind(&self.config.issuer)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(|| Error::protocol(ProtocolError::InvalidRequest))?;
        Ok(RequestRecord::decode(&row)?)
    }

    /// Rechecks registry snapshots and session and access before considering
    /// saved consent. Existing consent only skips UI when it covers every requested ID.
    async fn advance_locked(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        request: &RequestRecord,
        context: &ClientContext,
        session: Option<&SessionBinding>,
        decision: Decision,
        redirect: &RedirectUri,
    ) -> Result<Outcome, Error> {
        let scopes = current_scopes(
            tx,
            context.id,
            context.application_id,
            &request.scope_ids,
            &request.scope_names,
        )
        .await?;
        if let Some(outcome) =
            provider_hint::before_advance(tx, request, session, &decision).await?
        {
            return Ok(outcome);
        }
        let Some(session) = session else {
            if !matches!(decision, Decision::Resume) {
                return Err(Error::protocol(ProtocolError::AccessDenied));
            }
            return if request.prompt == "none" {
                Err(Error::protocol(ProtocolError::LoginRequired))
            } else {
                Ok(Outcome::Login {
                    request_id: request.id,
                    expires_at: request.expires_at,
                    provider_flow: false,
                    sign_in: request.demand.kind().is_some(),
                })
            };
        };
        let locked = lock_session(tx, session).await?;
        if request.user_id.is_some_and(|id| id != session.user_id)
            || request
                .session_hash
                .as_ref()
                .is_some_and(|hash| !bool::from(hash.ct_eq(&session.hash)))
        {
            return Err(Error::protocol(ProtocolError::AccessDenied));
        }
        // Before the access rule: the next person may have access where this one doesn't. Whoever
        // cancels needs no new sign-in for that.
        if !request.demand.is_met(&locked) && !matches!(decision, Decision::Cancel(_)) {
            return ask_again(tx, request, session, &decision).await;
        }
        if !access_allowed(tx, context.application_id, session.user_id).await? {
            return Err(Error::protocol(ProtocolError::AccessDenied));
        }
        bind_session(tx, request.id, session).await?;
        match &decision {
            Decision::Allow(csrf) | Decision::Cancel(csrf) => {
                if request.user_id.is_none()
                    || !request
                        .csrf_hash
                        .as_ref()
                        .is_some_and(|hash| bool::from(hash.ct_eq(&csrf.hash())))
                {
                    return Err(Error::protocol(ProtocolError::AccessDenied));
                }
            }
            Decision::Resume => {}
        }
        if matches!(decision, Decision::Cancel(_)) {
            complete_request(tx, request.id).await?;
            // Commit cancellation before returning the protocol error to prevent replay.
            return Ok(Outcome::Denied {
                redirect: redirect.clone(),
                state: request.state.clone(),
            });
        }
        let grant = active_grant(tx, request, session.user_id).await?;
        let covered = match grant {
            Some(id) => grant_covers(tx, id, &request.scope_ids).await?,
            None => false,
        };
        if matches!(decision, Decision::Resume) && (!covered || request.prompt == "consent") {
            if request.prompt == "none" {
                return Err(Error::protocol(ProtocolError::ConsentRequired));
            }
            let csrf = SecretValue::generate()?;
            sqlx::query("UPDATE oauth_authorization_requests SET user_id=$2,session_hash=$3,csrf_hash=$4 WHERE id=$1")
                .bind(request.id).bind(session.user_id).bind(&session.hash).bind(csrf.hash()).execute(&mut **tx).await?;
            return Ok(Outcome::Consent {
                request_id: request.id,
                csrf,
                client: context.client_name.clone(),
                application: context.application_name.clone(),
                account: locked.email,
                callback_origin: url::Url::parse(redirect.as_str())
                    .map_err(|_| Error::protocol(ProtocolError::InvalidRequest))?
                    .origin()
                    .ascii_serialization(),
                scopes,
            });
        }
        let grant_id = if matches!(decision, Decision::Allow(_)) {
            save_grant(tx, request, session.user_id, grant).await?
        } else {
            grant.ok_or_else(|| Error::protocol(ProtocolError::ConsentRequired))?
        };
        self.issue_code(tx, request, session, grant_id, &locked, redirect)
            .await
    }

    /// Completes the one-use request and inserts only a code hash and the sign-in record in the
    /// same transaction.
    async fn issue_code(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        request: &RequestRecord,
        session: &SessionBinding,
        grant_id: Uuid,
        locked: &LockedSession,
        redirect: &RedirectUri,
    ) -> Result<Outcome, Error> {
        let user_id = session.user_id;
        let code = SecretValue::generate()?;
        sqlx::query("INSERT INTO oauth_authorization_codes (code_hash,request_id,grant_id,client_id,application_id,user_id,redirect_uri,scope_ids,scope_names,code_challenge,nonce,issuer,audience,auth_time,expires_at,proved_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,statement_timestamp()+($15::bigint * INTERVAL '1 second'),$16)")
            .bind(code.hash()).bind(request.id).bind(grant_id).bind(request.client_id).bind(request.application_id).bind(user_id).bind(&request.redirect).bind(&request.scope_ids).bind(&request.scope_names).bind(&request.challenge).bind(&request.nonce).bind(&self.config.issuer).bind(&request.audience).bind(locked.auth_time).bind(self.config.code_ttl).bind(locked.proved_at)
            .execute(&mut **tx).await.map_err(refused_code)?;
        activity::app_signed_in(
            tx,
            user_id,
            request.application_id,
            request.id,
            locked.auth_time,
            &session.client,
        )
        .await?;
        complete_request(tx, request.id).await?;
        Ok(Outcome::Redirect {
            redirect: redirect.clone(),
            code,
            state: request.state.clone(),
        })
    }
}

/// Leads to a new sign-in without binding the session that is too old. A request that is bound already,
/// by a version that didn't know the demand, can't get another session any more.
async fn ask_again(
    tx: &mut Transaction<'_, Postgres>,
    request: &RequestRecord,
    session: &SessionBinding,
    decision: &Decision,
) -> Result<Outcome, Error> {
    if request.prompt == "none" || request.user_id.is_some() {
        return Err(Error::protocol(ProtocolError::LoginRequired));
    }
    if !matches!(decision, Decision::Resume) {
        return Err(Error::protocol(ProtocolError::AccessDenied));
    }
    Ok(if sign_in::may_ask_again(tx, request.id, session).await? {
        Outcome::Login {
            request_id: request.id,
            expires_at: request.expires_at,
            provider_flow: false,
            sign_in: true,
        }
    } else {
        Outcome::StillUnmet {
            request_id: request.id,
            expires_at: request.expires_at,
        }
    })
}

/// The database refused a code because its session proves no sign-in that is recent enough. That is an
/// answer for the application and no failure.
fn refused_code(error: sqlx::Error) -> Error {
    let unproved = error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::constraint)
        == Some("oauth_code_proved_at");
    if unproved {
        tracing::error!("The database refused a code for a session without a recent sign-in");
        return Error::protocol(ProtocolError::LoginRequired);
    }
    error.into()
}

/// Locks an active application, then its active client, against management changes. Each lock is
/// a statement of its own, so a later read of the access rule sees what it waited for.
/// This proves registration only: neither access nor delegated scope authority.
pub(crate) async fn lock_client(
    tx: &mut Transaction<'_, Postgres>,
    public_id: Uuid,
) -> Result<ClientContext, Error> {
    let unknown = || Error::protocol(ProtocolError::InvalidRequest);
    crate::oauth::locking::client(tx, public_id, false).await?;
    // A client never moves to another application, so this needs no lock.
    let application_id: Uuid =
        sqlx::query_scalar("SELECT application_id FROM oauth_clients WHERE client_id=$1")
            .bind(public_id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(unknown)?;
    let (application_name, audience): (String, String) = sqlx::query_as(
        "SELECT name,audience FROM applications
         WHERE id=$1 AND disabled_at IS NULL AND deleted_at IS NULL FOR SHARE",
    )
    .bind(application_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(unknown)?;
    let (id, client_type, auth_method, client_name): (Uuid, String, String, String) = sqlx::query_as(
        "SELECT id,client_type,auth_method,name FROM oauth_clients WHERE client_id=$1 AND application_id=$2
         AND disabled_at IS NULL AND deleted_at IS NULL FOR SHARE",
    )
    .bind(public_id)
    .bind(application_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(unknown)?;
    let client_type = match client_type.as_str() {
        "public" => ClientType::Public,
        "confidential" => ClientType::Confidential,
        _ => return Err(unknown()),
    };
    Ok(ClientContext {
        id,
        public_id,
        application_id,
        audience,
        client_type,
        auth_method: AuthMethod::parse(&auth_method),
        client_name,
        application_name,
    })
}

/// Whether this person may sign in to the application now. Decides access only, never scopes.
/// The caller must hold the application (see [`lock_client`]) and the user row from earlier
/// statements and keep both until commit; otherwise the answer can already be outdated.
pub(crate) async fn access_allowed(
    tx: &mut Transaction<'_, Postgres>,
    application: Uuid,
    user: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT application_access_allowed($1,$2)")
        .bind(application)
        .bind(user)
        .fetch_one(&mut **tx)
        .await
}

/// Authorizes a redirect only by exact bytes in this locked client's registration.
pub(super) async fn registered_redirect(
    tx: &mut Transaction<'_, Postgres>,
    context: &ClientContext,
    redirect: &str,
) -> Result<bool, Error> {
    Ok(sqlx::query_scalar::<_, String>("SELECT redirect_uri FROM oauth_client_redirect_uris WHERE client_id=$1 AND redirect_uri=$2 FOR SHARE")
        .bind(context.id).bind(redirect).fetch_optional(&mut **tx).await?.is_some())
}

/// Rechecks all scope IDs/names and locks registry and client edges against removal.
/// This verifies configured authority only; consent and access are separate checks.
pub(crate) async fn current_scopes(
    tx: &mut Transaction<'_, Postgres>,
    client_id: Uuid,
    application_id: Uuid,
    ids: &[Uuid],
    names: &[String],
) -> Result<Vec<RequestedScope>, Error> {
    let rows = sqlx::query("SELECT s.id,s.name,s.description FROM oauth_scopes s JOIN oauth_client_scopes cs ON cs.scope_id=s.id AND cs.application_id=s.application_id WHERE cs.client_id=$1 AND s.application_id=$2 AND s.id=ANY($3) ORDER BY s.id FOR SHARE OF s,cs")
        .bind(client_id).bind(application_id).bind(ids).fetch_all(&mut **tx).await?;
    if rows.len() != ids.len() || ids.len() != names.len() {
        return Err(Error::protocol(ProtocolError::InvalidScope));
    }
    let mut result = Vec::new();
    for (id, name) in ids.iter().zip(names) {
        let row = rows
            .iter()
            .find(|r| {
                r.try_get::<Uuid, _>("id").is_ok_and(|v| v == *id)
                    && r.try_get::<String, _>("name").is_ok_and(|v| v == *name)
            })
            .ok_or_else(|| Error::protocol(ProtocolError::InvalidScope))?;
        result.push(RequestedScope {
            id: *id,
            name: name.clone(),
            description: row.try_get("description")?,
        });
    }
    Ok(result)
}

/// Accepts only a live full session of an active account and holds both rows. It says who is
/// asking; whether they may use the application is [`access_allowed`]. The account comes first, as
/// everywhere else: a sign-in or a change that ends its sessions locks it before them. The expiry is
/// read in a statement of its own, because PostgreSQL doesn't look at the clock again after a lock wait.
pub(super) async fn lock_session(
    tx: &mut Transaction<'_, Postgres>,
    session: &SessionBinding,
) -> Result<LockedSession, Error> {
    sqlx::query("SELECT FROM users WHERE id=$1 FOR SHARE")
        .bind(session.user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("SELECT FROM user_sessions WHERE session_hash=$1 AND user_id=$2 FOR SHARE")
        .bind(&session.hash)
        .bind(session.user_id)
        .execute(&mut **tx)
        .await?;
    let (auth_time, proved_at, email) = sqlx::query_as("SELECT s.auth_time,s.proved_at,u.email::text FROM user_sessions s JOIN users u ON u.id=s.user_id WHERE s.session_hash=$1 AND s.user_id=$2 AND s.expires_at>clock_timestamp() AND u.status='active' AND session_allowed(u.id)")
        .bind(&session.hash).bind(session.user_id).fetch_optional(&mut **tx).await?.ok_or_else(|| Error::protocol(ProtocolError::AccessDenied))?;
    Ok(LockedSession {
        auth_time,
        proved_at,
        email,
    })
}

/// Locks current consent in the exact user/client/application/audience context.
async fn active_grant(
    tx: &mut Transaction<'_, Postgres>,
    request: &RequestRecord,
    user: Uuid,
) -> Result<Option<Uuid>, Error> {
    Ok(sqlx::query_scalar("SELECT id FROM oauth_grants WHERE client_id=$1 AND application_id=$2 AND audience=$3 AND user_id=$4 AND revoked_at IS NULL FOR UPDATE")
        .bind(request.client_id).bind(request.application_id).bind(&request.audience).bind(user).fetch_optional(&mut **tx).await?)
}

/// Authorizes skipping consent only when the locked saved grant covers every requested
/// registry ID. This is a server-side upper-bound intersection, never a browser flag.
pub(crate) async fn grant_covers(
    tx: &mut Transaction<'_, Postgres>,
    grant: Uuid,
    scopes: &[Uuid],
) -> Result<bool, Error> {
    let rows = sqlx::query_scalar::<_, Uuid>(
        "SELECT scope_id FROM oauth_grant_scopes WHERE grant_id=$1 AND scope_id=ANY($2) FOR SHARE",
    )
    .bind(grant)
    .bind(scopes)
    .fetch_all(&mut **tx)
    .await?;
    Ok(rows.len() == scopes.len())
}

/// Records explicit consent for exactly the stored request, preserving prior consent
/// as a superset without adding any of that prior authority to the newly issued code.
async fn save_grant(
    tx: &mut Transaction<'_, Postgres>,
    request: &RequestRecord,
    user: Uuid,
    existing: Option<Uuid>,
) -> Result<Uuid, Error> {
    let grant = if let Some(id) = existing {
        id
    } else {
        let inserted = sqlx::query_scalar("INSERT INTO oauth_grants (user_id,client_id,application_id,audience) VALUES ($1,$2,$3,$4) ON CONFLICT (user_id,client_id,audience) WHERE revoked_at IS NULL DO NOTHING RETURNING id")
                .bind(user).bind(request.client_id).bind(request.application_id).bind(&request.audience).fetch_optional(&mut **tx).await?;
        match inserted {
            Some(id) => id,
            None => active_grant(tx, request, user)
                .await?
                .ok_or_else(|| Error::protocol(ProtocolError::AccessDenied))?,
        }
    };
    sqlx::query("INSERT INTO oauth_grant_scopes (grant_id,client_id,application_id,scope_id) SELECT $1,$2,$3,scope FROM unnest($4::uuid[]) scope ORDER BY scope ON CONFLICT DO NOTHING")
        .bind(grant).bind(request.client_id).bind(request.application_id).bind(&request.scope_ids).execute(&mut **tx).await?;
    Ok(grant)
}

/// Bounds lock attempts and complete statements independently of pool acquisition; applies only to this
/// transaction and never changes authorization predicates or transaction isolation.
pub(super) async fn set_lock_timeout(
    tx: &mut Transaction<'_, Postgres>,
    config: &OAuthConfig,
) -> Result<(), Error> {
    crate::oauth::locking::deadline(tx, config.lock_timeout_ms).await?;
    Ok(())
}

/// Irreversibly completes one unexpired request while its row lock is held.
pub(super) async fn complete_request(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
) -> Result<(), Error> {
    let updated = sqlx::query("UPDATE oauth_authorization_requests SET completed_at=clock_timestamp() WHERE id=$1 AND completed_at IS NULL AND expires_at>clock_timestamp()")
        .bind(id).execute(&mut **tx).await?;
    if updated.rows_affected() != 1 {
        return Err(Error::protocol(ProtocolError::InvalidRequest));
    }
    Ok(())
}

/// Binds the first successful full session permanently, including when saved consent skips UI.
pub(super) async fn bind_session(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    session: &SessionBinding,
) -> Result<(), Error> {
    sqlx::query("UPDATE oauth_authorization_requests SET user_id=$2,session_hash=$3 WHERE id=$1")
        .bind(id)
        .bind(session.user_id)
        .bind(&session.hash)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
