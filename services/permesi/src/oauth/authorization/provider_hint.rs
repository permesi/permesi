//! Single-use sign-in preferences on browser-bound authorization requests.
//!
//! ## Flow Overview
//! Authorization pauses before binding a full session or looking up a grant. A
//! choice read issues a CSRF proof scoped to the current browser and full session,
//! or to the absence of one. Under the request lock, Continue binds that session,
//! Dismiss retires the preference, and a provider start retires it in the same
//! transaction as its exchange. Normal authorization independently checks access,
//! consent and the session after sign-in and MFA.
//!
//! An application can want a provider and a new sign-in at once. A session that doesn't meet the demand
//! can't be continued with, so the preference is dropped and the sign-in page offers every way.

use super::{
    AuthorizationService, Decision, Error, Outcome, ProtocolError, SessionBinding,
    crypto::SecretValue,
    storage::{RequestRecord, bind_session, lock_session, set_lock_timeout},
};
use crate::api::handlers::auth::providers::Provider;
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Row, Transaction, postgres::PgRow};
use subtle::ConstantTimeEq;
use utoipa::ToSchema;
use uuid::Uuid;

/// Persisted preference and its request-specific, hash-only decision binding.
pub(super) struct RequestHint {
    provider: Option<Provider>,
    used: bool,
    csrf_hash: Option<Vec<u8>>,
    choice_session: Option<Vec<u8>>,
}

impl RequestHint {
    /// Resolve stored text against the catalog before it can influence a sign-in.
    pub(super) fn decode(row: &PgRow) -> Result<Self, sqlx::Error> {
        let provider: Option<String> = row.try_get("provider_hint")?;
        Ok(Self {
            provider: provider.as_deref().and_then(Provider::find),
            used: row.try_get("provider_hint_used")?,
            csrf_hash: row.try_get("provider_choice_csrf_hash")?,
            choice_session: row.try_get("provider_choice_session_hash")?,
        })
    }

    /// Tell automatic resume to wait for a fresh session if the person selected
    /// provider sign-in while holding this exact full session.
    fn awaits_sign_in(&self, session: Option<&SessionBinding>) -> bool {
        self.used
            && session.is_some_and(|session| {
                self.choice_session
                    .as_ref()
                    .is_some_and(|old| bool::from(old.ct_eq(&session.hash)))
            })
    }
}

/// Session classification for choice requests. A limited session can finish its
/// existing MFA flow, and cannot continue or start a new hinted provider flow.
pub(crate) enum ChoiceSession {
    Anonymous,
    Limited,
    Full(SessionBinding),
}

impl ChoiceSession {
    fn full(&self) -> Option<&SessionBinding> {
        match self {
            Self::Full(session) => Some(session),
            Self::Anonymous | Self::Limited => None,
        }
    }
}

/// Presentation states returned only after the request and browser binding are
/// verified. Provider names and account display data come from server records.
#[derive(Serialize, ToSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum ProviderChoice {
    Normal,
    SignIn,
    Start {
        provider: String,
        csrf: String,
    },
    Choose {
        provider: String,
        account: String,
        csrf: String,
    },
}

/// A browser can continue with the shown full session or abandon the hint.
#[derive(Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ChoiceDecision {
    Continue,
    Dismiss,
}

/// Distinguishes a stale decision from an untrusted locator without redirecting either.
#[derive(Clone, Copy)]
pub(crate) enum ChoiceError {
    Invalid,
    Conflict,
    Unavailable,
}

impl From<Error> for ChoiceError {
    fn from(error: Error) -> Self {
        if error.database {
            Self::Unavailable
        } else {
            Self::Invalid
        }
    }
}

impl From<sqlx::Error> for ChoiceError {
    fn from(error: sqlx::Error) -> Self {
        Self::from(Error::from(error))
    }
}

/// Whether a validated provider selection can proceed to the existing exchange.
pub(crate) enum ProviderStart {
    Ready,
    Disabled,
}

/// Recheck the catalog ID against enabled settings. Hold the row when enabled so
/// the start transaction cannot race a disable between checking and redirect creation.
pub(super) async fn enabled(
    tx: &mut Transaction<'_, Postgres>,
    provider: Option<Provider>,
) -> Result<Option<Provider>, sqlx::Error> {
    let Some(provider) = provider else {
        return Ok(None);
    };
    let current: Option<bool> = sqlx::query_scalar(
        "SELECT enabled FROM identity_providers WHERE provider=$1 AND enabled FOR SHARE",
    )
    .bind(provider.id())
    .fetch_optional(&mut **tx)
    .await?;
    Ok(current.map(|_| provider))
}

/// Intercept normal completion only while a known preference is pending, or
/// while the same full session is still present after switching to provider login.
pub(super) async fn before_advance(
    tx: &mut Transaction<'_, Postgres>,
    request: &RequestRecord,
    session: Option<&SessionBinding>,
    decision: &Decision,
) -> Result<Option<Outcome>, Error> {
    if !request.hint.used
        && request.hint.provider.is_some()
        && request.demand.kind().is_some()
        && let Some(session) = session
        && !request.demand.is_met(&lock_session(tx, session).await?)
    {
        retire(tx, request.id, None).await?;
        return Ok(None);
    }
    let pause = match (request.hint.used, request.hint.provider) {
        (true, _) => request.hint.awaits_sign_in(session),
        (false, None) => false,
        (false, Some(provider)) => {
            let pending = enabled(tx, Some(provider)).await?.is_some();
            if !pending {
                retire(tx, request.id, None).await?;
            }
            pending
        }
    };
    if !pause {
        return Ok(None);
    }
    if !matches!(decision, Decision::Resume) {
        return Err(Error::protocol(ProtocolError::AccessDenied));
    }
    Ok(Some(Outcome::Login {
        request_id: request.id,
        expires_at: request.expires_at,
        provider_flow: true,
        sign_in: request.demand.kind().is_some(),
    }))
}

impl AuthorizationService<'_> {
    /// Read presentation state with an exact browser binding and a live request.
    /// Only a live full session can contribute the displayed account.
    pub(crate) async fn provider_choice(
        &self,
        id: Uuid,
        browser: &SecretValue,
        session: &ChoiceSession,
    ) -> Result<ProviderChoice, ChoiceError> {
        let mut tx = service_utils::database::begin(self.pool).await?;
        set_lock_timeout(&mut tx, self.config).await?;
        let (request, _, _) = self.lock_bound_request(&mut tx, id, browser).await?;
        let result = if request.hint.used {
            if request.hint.awaits_sign_in(session.full()) {
                ProviderChoice::SignIn
            } else {
                ProviderChoice::Normal
            }
        } else if request.hint.provider.is_some() {
            pending_choice(&mut tx, &request, session).await?
        } else {
            ProviderChoice::Normal
        };
        tx.commit().await?;
        Ok(result)
    }

    /// Consume a current decision. Continuing permanently binds the chosen full session
    /// for the usual authorization flow and grants no access or consent.
    pub(crate) async fn finish_provider_choice(
        &self,
        id: Uuid,
        browser: &SecretValue,
        session: &ChoiceSession,
        csrf: &SecretValue,
        decision: ChoiceDecision,
    ) -> Result<(), ChoiceError> {
        let mut tx = service_utils::database::begin(self.pool).await?;
        set_lock_timeout(&mut tx, self.config).await?;
        let (request, _, _) = self.lock_bound_request(&mut tx, id, browser).await?;
        let (_, full) = check_choice(&mut tx, &request, session, csrf).await?;
        let previous = match decision {
            ChoiceDecision::Continue => {
                let full = full.ok_or(ChoiceError::Conflict)?;
                let locked = lock_session(&mut tx, full)
                    .await
                    .map_err(|error| session_error(&error))?;
                // Binding is for good, so a session that is too old must not get there.
                if !request.demand.is_met(&locked) {
                    return Err(ChoiceError::Conflict);
                }
                bind_session(&mut tx, id, full).await?;
                None
            }
            ChoiceDecision::Dismiss => full.map(|session| session.hash.as_slice()),
        };
        retire(&mut tx, id, previous).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Claim the matching preference on the caller's provider-start transaction.
    /// Only the real provider login handler decides whether to create an exchange.
    pub(crate) async fn claim_provider_choice(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        browser: &SecretValue,
        session: &ChoiceSession,
        csrf: &SecretValue,
        chosen: Provider,
    ) -> Result<ProviderStart, ChoiceError> {
        let (request, _, _) = self.lock_bound_request(tx, id, browser).await?;
        let (provider, full) = check_choice(tx, &request, session, csrf).await?;
        if provider != chosen {
            return Err(ChoiceError::Conflict);
        }
        let enabled = enabled(tx, Some(provider)).await?.is_some();
        retire(tx, id, full.map(|session| session.hash.as_slice())).await?;
        Ok(if enabled {
            ProviderStart::Ready
        } else {
            ProviderStart::Disabled
        })
    }
}

/// Issue a new choice proof for the exact current session state. The MFA page can
/// finish its existing ceremony before the browser asks for a choice again.
async fn pending_choice(
    tx: &mut Transaction<'_, Postgres>,
    request: &RequestRecord,
    session: &ChoiceSession,
) -> Result<ProviderChoice, ChoiceError> {
    let full = session.full();
    let account = if let Some(full) = full {
        let locked = lock_session(tx, full)
            .await
            .map_err(|error| session_error(&error))?;
        if !request.demand.is_met(&locked) {
            retire(tx, request.id, None).await?;
            return Ok(ProviderChoice::Normal);
        }
        Some(locked.email)
    } else {
        None
    };
    let Some(provider) = enabled(tx, request.hint.provider).await? else {
        retire(tx, request.id, None).await?;
        return Ok(ProviderChoice::Normal);
    };
    if matches!(session, ChoiceSession::Limited) {
        return Ok(ProviderChoice::SignIn);
    }
    let csrf = SecretValue::generate().map_err(|_| ChoiceError::Unavailable)?;
    let updated = sqlx::query(
        "UPDATE oauth_authorization_requests SET provider_choice_csrf_hash=$2,
         provider_choice_session_hash=$3 WHERE id=$1 AND expires_at>clock_timestamp()",
    )
    .bind(request.id)
    .bind(csrf.hash())
    .bind(full.map(|full| full.hash.as_slice()))
    .execute(&mut **tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ChoiceError::Invalid);
    }
    let csrf = csrf.expose().to_owned();
    let provider = provider.id().to_owned();
    Ok(if let Some(account) = account {
        ProviderChoice::Choose {
            provider,
            account,
            csrf,
        }
    } else {
        ProviderChoice::Start { provider, csrf }
    })
}

/// Prove the server-rendered decision nonce and exact session state. A stale
/// or replaced full session cannot pick an account or start a hinted exchange.
async fn check_choice<'a>(
    tx: &mut Transaction<'_, Postgres>,
    request: &RequestRecord,
    session: &'a ChoiceSession,
    csrf: &SecretValue,
) -> Result<(Provider, Option<&'a SessionBinding>), ChoiceError> {
    let hint = &request.hint;
    let provider = hint
        .provider
        .filter(|_| !hint.used)
        .ok_or(ChoiceError::Conflict)?;
    let full = session.full();
    let same_session = match (&hint.choice_session, session) {
        (None, ChoiceSession::Anonymous) => true,
        (Some(hash), ChoiceSession::Full(full)) => bool::from(hash.ct_eq(&full.hash)),
        _ => false,
    };
    if !same_session
        || request.user_id.is_some()
        || !hint
            .csrf_hash
            .as_ref()
            .is_some_and(|hash| bool::from(hash.ct_eq(&csrf.hash())))
    {
        return Err(ChoiceError::Conflict);
    }
    if let Some(full) = full {
        lock_session(tx, full)
            .await
            .map_err(|error| session_error(&error))?;
    }
    Ok((provider, full))
}

/// Mark one pending preference as used. A retained hash suppresses reuse of an
/// old session after the person opted for sign-in instead of Continue.
async fn retire(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    previous: Option<&[u8]>,
) -> Result<(), Error> {
    let result = sqlx::query(
        "UPDATE oauth_authorization_requests
         SET provider_hint_used=true,provider_choice_csrf_hash=NULL,provider_choice_session_hash=$2
         WHERE id=$1 AND NOT provider_hint_used AND expires_at>clock_timestamp()",
    )
    .bind(id)
    .bind(previous)
    .execute(&mut **tx)
    .await?;
    if result.rows_affected() == 1 {
        Ok(())
    } else {
        Err(Error::protocol(ProtocolError::InvalidRequest))
    }
}

/// A session lost while the request was being handled is a stale choice.
fn session_error(error: &Error) -> ChoiceError {
    if error.database {
        ChoiceError::Unavailable
    } else {
        ChoiceError::Conflict
    }
}
