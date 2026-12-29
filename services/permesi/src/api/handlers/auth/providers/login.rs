//! The public part: which providers there are, starting to sign in, and the way back.
//!
//! The provider sends the browser to one return address for signing in and for connecting; the
//! consumed round trip decides which of the two it is. The browser always ends on a page of the
//! console, never on an address from the request.

use super::{
    super::{
        AuthState, Client, RateLimitAction,
        activity::{self, Attempt, Unsuccessful},
        mfa::{self, MfaState},
        operations, passkeys,
        storage::FirstFactor,
        zero_token::{require_zero_token, zero_token_error_response},
    },
    Failure, Provider, ProviderRedirect, Providers, back_to, connect,
    entry::{self, Created, Person},
    exchange::{self, Pending, Purpose, Registration, StartError, Starter},
    settings::{self, Stored},
    started, unavailable,
    wire::{RedeemError, Redemption},
};
use crate::api::handlers::AdmissionVerifier;
use axum::{
    Json,
    extract::{Path, RawQuery, State},
    http::{
        HeaderMap, StatusCode,
        header::{CACHE_CONTROL, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use std::{borrow::Cow, collections::HashMap, sync::Arc};
use tracing::{error, info, warn};
use utoipa::ToSchema;
use uuid::Uuid;

/// Providers that people can use here.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ProviderList {
    providers: Vec<AvailableProvider>,
}

/// One button of the sign-in page.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AvailableProvider {
    #[schema(value_type = String)]
    provider: Provider,
    name: &'static str,
    /// An SVG image as a `data:` address.
    icon: String,
}

/// Lists the providers operators enabled. The answer is the same for everybody.
#[utoipa::path(get, path = "/v1/auth/providers",
    responses((status = 200, description = "Enabled providers.", body = ProviderList),
        (status = 503, description = "Database unavailable.")),
    tag = "auth")]
pub(crate) async fn list_providers(
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    let mut list = Vec::new();
    if auth.providers().is_some() {
        for provider in Provider::all() {
            match Stored::enabled(&pool, provider).await {
                Ok(Some(_)) => list.push(AvailableProvider {
                    provider,
                    name: provider.name(),
                    icon: provider.icon(),
                }),
                Ok(None) => {}
                Err(error) => {
                    error!("Failed to list the sign-in providers: {error}");
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
            }
        }
    }
    (
        [(CACHE_CONTROL, "no-store")],
        Json(ProviderList { providers: list }),
    )
        .into_response()
}

/// Starts to sign in. The page then opens the returned address.
#[utoipa::path(post, path = "/v1/auth/provider/{provider}/login",
    params(("provider" = String, Path, description = "The provider."),
        ("X-Permesi-Zero-Token" = String, Header, description = "Genesis zero token")),
    responses((status = 200, description = "Address of the provider's sign-in page.", body = ProviderRedirect),
        (status = 400, description = "Invalid admission token."),
        (status = 404, description = "This provider is not enabled."),
        (status = 429, description = "Rate limited."),
        (status = 503, description = "Database unavailable.")),
    tag = "auth")]
pub(crate) async fn start_login(
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    State(admission): State<Arc<AdmissionVerifier>>,
) -> Response {
    let client = Client::of(&headers);
    if let Some(refused) = auth
        .rate_limiter()
        .check_client(&client, RateLimitAction::ProviderLogin)
        .await
    {
        return refused.into_response();
    }
    if let Err(err) = require_zero_token(&headers, &admission).await {
        return zero_token_error_response(&err).into_response();
    }
    let Some(providers) = auth.providers() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let result = async {
        let timeout = auth.config().opaque_exchange_timeout_ms();
        let mut tx = operations::begin(&pool, timeout).await?;
        let Some(stored) = Stored::enabled(&mut *tx, provider).await? else {
            return Ok(None);
        };
        let with_email = settings::admits_people(&mut *tx, provider).await?;
        let round_trip = exchange::start(
            &mut tx,
            providers,
            auth.config(),
            provider,
            &Registration {
                client_id: &stored.client_id,
                address: stored.address.as_deref(),
                revision: stored.revision,
                with_email,
            },
            &Starter::Anyone(&client),
        )
        .await?;
        tx.commit().await?;
        Ok(Some(round_trip))
    }
    .await;
    match result {
        Ok(Some(round_trip)) => started(round_trip),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => start_refused(&error),
    }
}

/// Answers a round trip that could not start.
pub(super) fn start_refused(error: &StartError) -> Response {
    match error {
        StartError::Capacity => operations::failure(
            StatusCode::TOO_MANY_REQUESTS,
            "Authentication capacity exhausted".to_owned(),
        ),
        StartError::Unavailable(error) => {
            error!("Failed to start a round trip to a sign-in provider: {error}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

/// The parameters that count. Others, such as `scope`, are ignored.
struct Answer {
    state: String,
    /// Who says it sent this (RFC 9207). It is compared before `result` is believed.
    issuer: Option<String>,
    result: Result<String, Failure>,
}

impl Answer {
    /// Refuses repeated parameters.
    fn parse(query: &str) -> Result<Self, Failure> {
        let mut values = HashMap::new();
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
            if values.insert(name, value).is_some() {
                return Err(Failure::Failed);
            }
        }
        let state = values.remove("state").ok_or(Failure::Failed)?;
        let result = match (values.remove("code"), values.remove("error")) {
            (Some(code), None) if !code.is_empty() => Ok(code.into_owned()),
            (None, Some(error)) if error == "access_denied" => Err(Failure::Cancelled),
            _ => Err(Failure::Failed),
        };
        Ok(Self {
            state: state.into_owned(),
            issuer: values.remove("iss").map(Cow::into_owned),
            result,
        })
    }
}

/// Where the provider returns to. It always answers with a redirect to the console, and the page
/// there reads the result from `provider` or `provider_error`.
#[utoipa::path(get, path = "/v1/auth/provider/{provider}/callback",
    params(("provider" = String, Path, description = "The provider."),
        ("state" = Option<String>, Query, description = "Set by this server when the round trip started."),
        ("code" = Option<String>, Query, description = "One-time code of the provider."),
        ("error" = Option<String>, Query, description = "Why the provider sent no code."),
        ("iss" = Option<String>, Query, description = "Issuer of the response (RFC 9207).")),
    responses((status = 303, description = "Back to the sign-in or security page. Signing in sets the session cookie."),
        (status = 404, description = "This server has no sign-in providers.")),
    tag = "auth")]
pub(crate) async fn provider_callback(
    Path(provider): Path<Provider>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
) -> Response {
    let Some(providers) = auth.providers() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let client = Client::of(&headers);
    // Before counting: any website can send its visitors here, but without the cookie of a round
    // trip. Those visits must not use up the limit of the visitor's network.
    let Some(browser) = exchange::Browser::presented(&headers, auth.config()) else {
        return back_to(auth.config(), Purpose::Login, Err(Failure::Failed));
    };
    if auth
        .rate_limiter()
        .check_client(&client, RateLimitAction::ProviderLogin)
        .await
        .is_some()
    {
        return back_to(auth.config(), Purpose::Login, Err(Failure::Unavailable));
    }
    let visit = Visit {
        pool: &pool,
        auth: &auth,
        providers,
        provider,
        headers: &headers,
        client: &client,
    };
    let (answer, pending) = match visit
        .accept(query.as_deref().unwrap_or_default(), &browser)
        .await
    {
        Ok(accepted) => accepted,
        Err(failure) => return back_to(auth.config(), Purpose::Login, Err(failure)),
    };
    let purpose = pending.purpose;
    match visit.finish(answer, pending).await {
        Ok(session) => {
            let mut response = back_to(auth.config(), purpose, Ok(()));
            // Appended one by one: extending would replace the cookie that is being dropped.
            for cookie in session.get_all(SET_COOKIE) {
                response.headers_mut().append(SET_COOKIE, cookie.clone());
            }
            response
        }
        Err(failure) => back_to(auth.config(), purpose, Err(failure)),
    }
}

/// One return of a browser.
pub(super) struct Visit<'a> {
    pub(super) pool: &'a PgPool,
    pub(super) auth: &'a AuthState,
    pub(super) providers: &'a Providers,
    pub(super) provider: Provider,
    pub(super) headers: &'a HeaderMap,
    pub(super) client: &'a Client,
}

impl Visit<'_> {
    /// Consumes the round trip. Until this succeeds nothing in the request is believed.
    async fn accept(
        &self,
        query: &str,
        browser: &exchange::Browser,
    ) -> Result<(Answer, Pending), Failure> {
        let answer = Answer::parse(query)?;
        let timeout = self.auth.config().opaque_exchange_timeout_ms();
        let pending =
            exchange::take(self.pool, timeout, self.provider, &answer.state, browser).await?;
        Ok((answer, pending))
    }

    /// Returns the cookies of the new session, or none after connecting.
    async fn finish(&self, answer: Answer, pending: Pending) -> Result<HeaderMap, Failure> {
        let person = self.redeem(answer, &pending).await?;
        match pending.purpose {
            Purpose::Login => self.sign_in(&person, &pending).await,
            Purpose::Connect => {
                connect::store(self, &person.subject, &pending).await?;
                Ok(HeaderMap::new())
            }
        }
    }

    /// Checks who answered, and exchanges the code outside of any transaction.
    async fn redeem(&self, answer: Answer, pending: &Pending) -> Result<Person, Failure> {
        let stored = Stored::enabled(self.pool, self.provider)
            .await
            .map_err(|error| unavailable("read the settings", &error))?
            .filter(|stored| stored.revision == pending.revision)
            .ok_or(Failure::Failed)?;
        let address = stored.address.as_deref();
        if !self.provider.answers(address, answer.issuer.as_deref()) {
            return Err(Failure::Failed);
        }
        let code = answer.result?;
        let secret = settings::unseal(&self.providers.globals, self.provider, &stored)
            .await
            .map_err(|error| unavailable("read the client secret", &error))?;
        let browser = exchange::Browser::presented(self.headers, self.auth.config())
            .ok_or(Failure::Failed)?;
        let derived =
            |value: anyhow::Result<String>| value.map_err(|error| unavailable("derive", &error));
        let redemption = Redemption {
            code: &code,
            client_id: &stored.client_id,
            client_secret: &secret,
            redirect_uri: &self.providers.redirect_uri(self.provider),
            verifier: &derived(browser.verifier())?,
            nonce: &derived(browser.nonce())?,
        };
        let redeemed = self
            .providers
            .redeem(self.provider, address, &redemption)
            .await;
        redeemed.map_err(|error| match error {
            RedeemError::Refused(reason) => {
                warn!(
                    provider = self.provider.id(),
                    "Sign-in provider: refused, {reason}"
                );
                Failure::Failed
            }
            RedeemError::Unavailable(reason) => unavailable("exchange the code", &reason),
        })
    }

    /// Issues a session, or the limited one that leads to the second factor.
    async fn sign_in(&self, person: &Person, pending: &Pending) -> Result<HeaderMap, Failure> {
        self.limit_newcomers(person).await?;
        let mut attributed = None;
        let locked = self.lock_account(person, pending, &mut attributed).await;
        let (user, first, tx) = match locked {
            Ok(locked) => locked,
            Err(failure) => {
                if matches!(failure, Failure::NotConnected | Failure::PasswordNeeded) {
                    self.record_refusal(attributed).await;
                }
                return Err(failure);
            }
        };
        let attempt = Attempt::new(self.provider.method(), self.client);
        let response = passkeys::issue_session_for_user(self.auth, user, tx, attempt, first).await;
        if response.status() == StatusCode::NO_CONTENT {
            Ok(response.into_parts().0.headers)
        } else {
            Err(Failure::Unavailable)
        }
    }

    /// Counts somebody unknown like a signup of their network. It only applies to addresses that
    /// could enter, which are not even asked for while an operator lets nobody in this way.
    async fn limit_newcomers(&self, person: &Person) -> Result<(), Failure> {
        if person.address.is_none() {
            return Ok(());
        }
        let known = entry::owner(self.pool, self.provider, &person.subject).await?;
        let limiter = self.auth.rate_limiter();
        if known.is_none()
            && limiter
                .check_client(self.client, RateLimitAction::Signup)
                .await
                .is_some()
        {
            return Err(Failure::Unavailable);
        }
        Ok(())
    }

    /// Refuses without telling the browser why. The log says it, without naming anybody.
    fn refused(&self, reason: &str) -> Failure {
        info!(
            provider = self.provider.id(),
            "Sign-in provider: refused, {reason}"
        );
        Failure::NotConnected
    }

    /// Finds the account, or creates it for somebody who may enter, and leaves it locked.
    async fn lock_account(
        &self,
        person: &Person,
        pending: &Pending,
        attributed: &mut Option<Uuid>,
    ) -> Result<(Uuid, FirstFactor, Transaction<'static, Postgres>), Failure> {
        let timeout = self.auth.config().opaque_exchange_timeout_ms();
        let mut tx = operations::begin(self.pool, timeout)
            .await
            .map_err(|error| unavailable("sign in", &error))?;
        let mut owner = entry::owner(&mut *tx, self.provider, &person.subject).await?;
        if owner.is_none() {
            let Some(address) = &person.address else {
                return Err(self.refused("nobody connected this account"));
            };
            let policy = self.auth.config().registration();
            let subject = &person.subject;
            let revision = pending.revision;
            match entry::create(&mut tx, policy, self.provider, subject, address, revision).await? {
                Created::Account(user) => {
                    if !entry::admitted(&mut tx, user).await? {
                        return Err(self.refused("no rule lets this address in"));
                    }
                    return Ok((user, FirstFactor::Origin, tx));
                }
                // Two first clicks at once: the other one may have created it.
                Created::Exists => {
                    owner = entry::owner(&mut *tx, self.provider, subject).await?;
                }
            }
        }
        let owner =
            owner.ok_or_else(|| self.refused("the address has an account or is refused"))?;
        let first = self
            .lock_owner(&mut tx, owner, person, pending, attributed)
            .await?;
        Ok((owner, first, tx))
    }

    /// Locks the account first, then the connection and the settings, as every change of them
    /// does. A round trip from before a suspension or containment of the account is refused.
    async fn lock_owner(
        &self,
        tx: &mut Transaction<'static, Postgres>,
        owner: Uuid,
        person: &Person,
        pending: &Pending,
        attributed: &mut Option<Uuid>,
    ) -> Result<FirstFactor, Failure> {
        let storage = |error: &dyn std::fmt::Display| unavailable("sign in", error);
        // The cutoff is `-infinity` for most accounts, which only PostgreSQL can compare.
        let usable: Option<bool> = sqlx::query_scalar(
            "SELECT status='active' AND authentication_not_before<$2
             FROM users WHERE id=$1 FOR NO KEY UPDATE",
        )
        .bind(owner)
        .bind(pending.created_at)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|error| storage(&error))?;
        let still_connected = sqlx::query(
            "UPDATE user_identities SET last_used_at=clock_timestamp()
             WHERE provider=$1 AND subject=$2 AND user_id=$3",
        )
        .bind(self.provider.id())
        .bind(&person.subject)
        .bind(owner)
        .execute(&mut **tx)
        .await
        .map_err(|error| storage(&error))?
        .rows_affected()
            == 1;
        if !still_connected {
            return Err(Failure::NotConnected);
        }
        *attributed = Some(owner);
        if usable != Some(true) {
            return Err(Failure::NotConnected);
        }
        settings::hold(tx, self.provider, pending.revision).await?;
        let came_this_way = entry::came_with(&mut **tx, owner, self.provider, &person.subject)
            .await
            .map_err(|error| storage(&error))?;
        let allowed = if came_this_way {
            let Some(address) = &person.address else {
                return Err(self.refused("the provider confirms no address any more"));
            };
            let policy = self.auth.config().registration();
            entry::confirm(tx, policy, owner, address).await? && entry::admitted(tx, owner).await?
        } else {
            entry::own_sign_in_allowed(&mut **tx, owner)
                .await
                .map_err(|error| storage(&error))?
        };
        if !allowed {
            return Err(self.refused("nothing lets this person in any more"));
        }
        // Whoever sets up the second factor decides who can sign in from then on. That must be
        // somebody with the account's own password or passkey, so no session is issued or ended.
        // An account that has neither exists only through this provider.
        let mfa = mfa::resolve_login_mfa_state_on(tx, owner, self.auth.mfa())
            .await
            .map_err(|error| storage(&error))?;
        if mfa == MfaState::RequiredUnenrolled
            && !(came_this_way
                && entry::has_no_credential(&mut **tx, owner)
                    .await
                    .map_err(|error| storage(&error))?)
        {
            return Err(Failure::PasswordNeeded);
        }
        Ok(if came_this_way {
            FirstFactor::Origin
        } else {
            FirstFactor::External
        })
    }

    /// Counts a refused sign-in after its transaction ended. A failure to count is only logged.
    async fn record_refusal(&self, user: Option<Uuid>) {
        let attempt = Attempt::new(self.provider.method(), self.client);
        let recorded = async {
            let timeout = self.auth.config().opaque_exchange_timeout_ms();
            let mut tx = operations::begin(self.pool, timeout).await?;
            activity::count_unsuccessful(&mut tx, user, attempt, Unsuccessful::Failed).await?;
            tx.commit().await?;
            anyhow::Ok(())
        };
        if recorded.await.is_err() {
            error!("Could not record a refused sign-in with a provider");
        }
    }
}
