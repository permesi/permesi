//! The public part: which providers there are, starting to sign in, and the way back.
//!
//! The provider sends the browser to one return address for signing in and for connecting; the
//! consumed round trip decides which of the two it is. The browser always ends on a page of the
//! console, never on an address from the request. Address proof is opt-in for login only.
//! Missing proof cannot create an account or renew an origin, but a connection uses only identity.

use super::{
    super::{
        AuthState, Client, RateLimitAction,
        activity::{self, Attempt, Unsuccessful},
        human_check::{ChallengeEnvelope, Passed, Purpose as Check},
        mfa::{self, MfaState},
        operations, passkeys,
        storage::{FirstFactor, Replaced, SignIn},
        zero_token::{require_zero_token, zero_token_error_response},
    },
    Failure, Provider, ProviderRedirect, Providers, back_to,
    catalog::{AnswersFor, Claim, Description, Proof},
    connect,
    entry::{self, Address, Created, Person},
    exchange::{self, Pending, Purpose, Registration, StartError, Starter},
    settings::{self, Stored},
    started, unavailable,
    wire::{RedeemError, Redemption},
};
use crate::{
    api::handlers::{AdmissionVerifier, authorize::provider_hint::HintStart},
    oauth::{authorization::provider_hint::ProviderStart, oidc::OAuthState},
};
use admission_token::AdmissionPurpose;
use axum::{
    Json,
    extract::{Path, RawQuery, State},
    http::{
        HeaderMap, StatusCode,
        header::{CACHE_CONTROL, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use service_utils::counters::Series;
use sqlx::{PgPool, Postgres, Transaction};
use std::{borrow::Cow, collections::HashMap, sync::Arc};
use tracing::{error, warn};
use utoipa::ToSchema;
use uuid::Uuid;

/// Sign-ins that ended because the provider gave no usable answer, by provider.
pub(crate) static PROVIDER_FAILURES: Series<1> =
    Series::counter("provider_failures_total", ["provider"]);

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
    name: String,
    /// An SVG image as a `data:` address.
    icon: String,
    /// Whether somebody without an account here can come in with it, at least somebody whom an
    /// operator named. Each sign-in is still decided on its own.
    accepts_new_people: bool,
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
    if let Some(providers) = auth.providers() {
        let strangers = auth.config().registration().takes_signups();
        let open = async {
            let mut connection = pool.acquire().await?;
            providers
                .open_to_new_people(&mut connection, strangers)
                .await
        };
        let open = match open.await {
            Ok(open) => open,
            Err(error) => {
                error!("Failed to read which sign-in providers accept new people: {error}");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        };
        let all = match Stored::all(&pool).await {
            Ok(all) => all,
            Err(error) => {
                error!("Failed to list the sign-in providers: {error}");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        };
        for stored in all.iter().filter(|stored| stored.usable()) {
            let Some(description) = stored.description() else {
                continue;
            };
            list.push(AvailableProvider {
                provider: stored.provider,
                name: description.name.to_owned(),
                icon: description.icon(),
                accepts_new_people: open.contains(&stored.provider),
            });
        }
    }
    (
        [(CACHE_CONTROL, "no-store")],
        Json(ProviderList { providers: list }),
    )
        .into_response()
}

/// What a page can say when it starts to sign in. A plain sign-in needs none of it.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(default)]
pub(crate) struct ProviderLogin {
    /// The visitor came back with `check_needed`: ask for the human check now, if it is needed.
    new_account: bool,
    /// Token of the human check, after this route answered `challenge_required`.
    challenge_token: Option<String>,
    /// Browser-bound authorization locator for an automatic or explicitly chosen provider.
    #[schema(value_type = Option<String>, format = "uuid")]
    oauth_request: Option<Uuid>,
    /// Current authorization provider-choice proof; required when the locator is supplied.
    oauth_csrf: Option<String>,
}

/// Starts to sign in. The page then opens the returned address.
#[utoipa::path(post, path = "/v1/auth/provider/{provider}/login",
    params(("provider" = String, Path, description = "The provider."),
        ("X-Permesi-Zero-Token" = String, Header, description = "Admission token of Genesis, requested with `purpose=login`.")),
    request_body(content = Option<ProviderLogin>),
    responses((status = 200, description = "Address of the provider's sign-in page.", body = ProviderRedirect),
        (status = 400, description = "Invalid admission token."),
        (status = 403, description = "Somebody new has to pass the human check first.", body = ChallengeEnvelope),
        (status = 404, description = "This provider is not enabled."),
        (status = 409, description = "The authorization provider choice is stale or already used."),
        (status = 429, description = "Rate limited."),
        (status = 503, description = "Database or human check unavailable.")),
    tag = "auth")]
pub(crate) async fn start_login(
    Path(provider): Path<Provider>,
    headers: HeaderMap,
    State(pool): State<PgPool>,
    State(auth): State<Arc<AuthState>>,
    State(admission): State<Arc<AdmissionVerifier>>,
    State(oauth): State<Arc<OAuthState>>,
    body: Option<Json<ProviderLogin>>,
) -> Response {
    let client = Client::of(&headers);
    if let Some(refused) = auth
        .rate_limiter()
        .check_client(&client, RateLimitAction::ProviderLogin)
        .await
    {
        return refused.into_response();
    }
    if let Err(err) = require_zero_token(&headers, &admission, AdmissionPurpose::Login).await {
        return zero_token_error_response(&err).into_response();
    }
    let Some(providers) = auth.providers() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Json(wanted) = body.unwrap_or_default();
    let hint = match (wanted.oauth_request, wanted.oauth_csrf.as_deref()) {
        (Some(id), Some(csrf)) => {
            match HintStart::prepare(&pool, &auth, &headers, id, csrf).await {
                Ok(hint) => Some(hint),
                Err(status) => return status.into_response(),
            }
        }
        (None, None) => None,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let human = if wanted.new_account {
        let token = wanted.challenge_token.as_deref();
        match auth.require_human(&client, Check::Provider, token).await {
            // Without a verified token the return asks again: by then it may be needed.
            Ok(passed) => passed == Passed::Verified,
            Err(refused) => return refused.into_response(),
        }
    } else {
        false
    };
    let start = LoginStart {
        provider,
        auth: &auth,
        providers,
        client: &client,
        human,
        hint,
    };
    match start.open(&pool, &oauth).await {
        Ok(Some(round_trip)) => started(round_trip),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(LoginStartError::Choice(status)) => status.into_response(),
        Err(LoginStartError::Exchange(error)) => start_refused(&error),
    }
}

/// Existing provider start inputs plus an optional, verified authorization request locator.
struct LoginStart<'a> {
    provider: Provider,
    auth: &'a AuthState,
    providers: &'a Providers,
    client: &'a Client,
    human: bool,
    hint: Option<HintStart>,
}

enum LoginStartError {
    Choice(StatusCode),
    Exchange(StartError),
}

impl From<StartError> for LoginStartError {
    fn from(error: StartError) -> Self {
        Self::Exchange(error)
    }
}

impl LoginStart<'_> {
    /// Consume a matching hint and create the same exchange as ordinary provider sign-in.
    /// Both writes commit together. A disabled provider retires the hint without an exchange.
    async fn open(
        self,
        pool: &PgPool,
        oauth: &OAuthState,
    ) -> Result<Option<exchange::Started>, LoginStartError> {
        let config = self.auth.config();
        let mut tx = operations::begin(pool, config.opaque_exchange_timeout_ms())
            .await
            .map_err(StartError::from)?;
        if let Some(hint) = self.hint
            && matches!(
                hint.claim(&mut tx, pool, &oauth.config, self.provider)
                    .await
                    .map_err(LoginStartError::Choice)?,
                ProviderStart::Disabled
            )
        {
            tx.commit().await.map_err(StartError::from)?;
            return Ok(None);
        }
        let stored = Stored::enabled(&mut *tx, self.provider)
            .await
            .map_err(StartError::from)?;
        let Some((stored, description)) = stored
            .as_ref()
            .and_then(|stored| Some((stored, stored.description()?)))
        else {
            return Ok(None);
        };
        let with_email = settings::admits_people(&mut *tx, &description)
            .await
            .map_err(StartError::from)?;
        let round_trip = exchange::start(
            &mut tx,
            self.providers,
            config,
            self.provider,
            &Registration {
                description: &description,
                client_id: &stored.client_id,
                address: stored.address.as_deref(),
                revision: stored.revision,
                with_email,
            },
            &Starter::Anyone {
                client: self.client,
                human: self.human,
            },
        )
        .await?;
        tx.commit().await.map_err(StartError::from)?;
        Ok(Some(round_trip))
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
/// there reads the result from `provider` or `provider_error`. Entry can return `no_new_people`,
/// `unverified_address`, `check_needed` or `not_connected`. An address conflict stays private.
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

/// What the human check says about a stranger.
#[derive(Clone, Copy, Debug)]
enum Checked {
    /// They passed it, or nobody asks them.
    Fine,
    Missing,
    /// It could not be found out whether they have to pass it.
    Unknown,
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
        // Read once: a change after this has another revision, which ends the round trip.
        let stored = Stored::enabled(self.pool, self.provider)
            .await
            .map_err(|error| unavailable("read the settings", &error))?
            .filter(|stored| stored.revision == pending.revision)
            .ok_or(Failure::Failed)?;
        let description = stored.description().ok_or(Failure::Failed)?;
        let person = self
            .redeem(answer, &pending, (&stored, &description))
            .await?;
        match pending.purpose {
            Purpose::Login => self.sign_in(&description, &person, &pending).await,
            Purpose::Connect => {
                connect::store(self, &description, &person.subject, &pending).await?;
                Ok(HeaderMap::new())
            }
        }
    }

    /// Checks who answered and exchanges the code outside any transaction. Check the purpose
    /// and current policy again before accepting unsolicited email or requesting any extra data.
    async fn redeem(
        &self,
        answer: Answer,
        pending: &Pending,
        (stored, description): (&Stored, &Description<'_>),
    ) -> Result<Person, Failure> {
        let address = stored.address.as_deref();
        if !description.answers(address, answer.issuer.as_deref()) {
            return Err(Failure::Failed);
        }
        let code = answer.result?;
        let secret = settings::unseal(&self.providers.globals, self.provider, stored)
            .await
            .map_err(|error| unavailable("read the client secret", &error))?;
        let browser = exchange::Browser::presented(self.headers, self.auth.config())
            .ok_or(Failure::Failed)?;
        let derived =
            |value: anyhow::Result<String>| value.map_err(|error| unavailable("derive", &error));
        let with_email = matches!(pending.purpose, Purpose::Login)
            && settings::admits_people(self.pool, description)
                .await
                .map_err(|error| unavailable("read provider entry settings", &error))?;
        let redemption = Redemption {
            answers: if with_email {
                &description.answers_for
            } else {
                &AnswersFor::Nobody
            },
            code: &code,
            client_id: &stored.client_id,
            client_secret: &secret,
            redirect_uri: &self.providers.redirect_uri(self.provider),
            verifier: &derived(browser.verifier())?,
            nonce: &derived(browser.nonce())?,
        };
        let redeemed = self
            .providers
            .redeem(description, address, &redemption)
            .await;
        redeemed.map_err(|error| match error {
            RedeemError::Refused(reason) => {
                warn!(
                    provider = self.provider.id(),
                    "Sign-in provider: refused, {reason}"
                );
                Failure::Failed
            }
            RedeemError::Unavailable(reason) => {
                PROVIDER_FAILURES.count([self.provider.label()]);
                unavailable("exchange the code", &reason)
            }
        })
    }

    /// Issues a session, or the limited one that leads to the second factor.
    async fn sign_in(
        &self,
        description: &Description<'_>,
        person: &Person,
        pending: &Pending,
    ) -> Result<HeaderMap, Failure> {
        let checked = self.limit_newcomers(person, pending).await?;
        let mut attributed = None;
        let locked = self
            .lock_account(description, person, pending, checked, &mut attributed)
            .await;
        let (user, sign_in, tx) = match locked {
            Ok(locked) => locked,
            Err(failure) => {
                if matches!(
                    failure,
                    Failure::NotConnected
                        | Failure::NoNewPeople
                        | Failure::Unverified
                        | Failure::PasswordNeeded
                ) {
                    self.record_refusal(attributed).await;
                }
                return Err(failure);
            }
        };
        let attempt = Attempt::new(self.provider.method(), self.client);
        let response =
            passkeys::issue_session_for_user(self.auth, self.pool, user, tx, attempt, sign_in)
                .await;
        if response.status() == StatusCode::NO_CONTENT {
            Ok(response.into_parts().0.headers)
        } else {
            Err(Failure::Unavailable)
        }
    }

    /// Counts somebody unknown like a signup of their network, and says whether a stranger may get an
    /// account without the human check. It only applies to addresses that could enter, which are not
    /// even asked for while an operator lets nobody in this way.
    async fn limit_newcomers(
        &self,
        person: &Person,
        pending: &Pending,
    ) -> Result<Checked, Failure> {
        let known = entry::owner(self.pool, self.provider, &person.subject).await?;
        if person.address.is_err() || known.is_some() {
            return Ok(Checked::Missing);
        }
        let limiter = self.auth.rate_limiter();
        if limiter
            .check_client(self.client, RateLimitAction::Signup)
            .await
            .is_some()
        {
            return Err(Failure::Unavailable);
        }
        if pending.human {
            return Ok(Checked::Fine);
        }
        // Decided before the transaction, which must not wait for a second connection. An outage
        // only matters for a stranger: who has a rule or an account comes in without the check.
        let asked = self
            .auth
            .require_human(self.client, Check::Provider, None)
            .await;
        Ok(match asked {
            Ok(_) => Checked::Fine,
            Err(refused) if refused.wants_check() => Checked::Missing,
            Err(_) => Checked::Unknown,
        })
    }

    fn refused(&self, reason: &str) -> Failure {
        super::refused(self.provider, reason)
    }

    /// Refuse missing proof without disclosing any address or local account information.
    fn required_address<'a>(
        &self,
        description: &Description<'_>,
        person: &'a Person,
    ) -> Result<&'a Address, Failure> {
        person.address.as_ref().map_err(|failure| {
            let reason = match (failure, &description.answers_for) {
                (Failure::NoNewPeople, _) => "nobody connected this account and new entry is off",
                (_, AnswersFor::Verified(Proof::DomainOwner)) => {
                    "a usable email with xms_edov=true is required"
                }
                (
                    _,
                    AnswersFor::Domains {
                        proof: Claim::DomainOwner,
                        ..
                    },
                ) => "an email in the entered domains with xms_edov=true is required",
                (_, AnswersFor::Domains { .. }) => {
                    "an email in the entered domains with email_verified=true is required"
                }
                _ => "the provider confirmed no usable email address",
            };
            tracing::info!(
                provider = self.provider.id(),
                "Sign-in provider: refused, {reason}"
            );
            *failure
        })
    }

    /// Finds the account, or creates it for somebody who may enter, and leaves it locked, with the
    /// session of this browser if the sign-in ends it.
    async fn lock_account(
        &self,
        description: &Description<'_>,
        person: &Person,
        pending: &Pending,
        checked: Checked,
        attributed: &mut Option<Uuid>,
    ) -> Result<(Uuid, SignIn, Transaction<'static, Postgres>), Failure> {
        let timeout = self.auth.config().opaque_exchange_timeout_ms();
        let mut tx = operations::begin_issuance(self.pool, timeout)
            .await
            .map_err(|error| unavailable("sign in", &error))?;
        let mut owner = entry::owner(&mut *tx, self.provider, &person.subject).await?;
        if owner.is_none() {
            let address = self.required_address(description, person)?;
            let policy = self.auth.config().registration();
            let subject = &person.subject;
            let revision = pending.revision;
            let mut replaced = Replaced::read(&mut tx, self.headers)
                .await
                .map_err(|error| unavailable("sign in", &error))?;
            // Somebody new has no second factor yet, and has to set it up first where it is required.
            let complete = !self.auth.mfa().required();
            match entry::create(
                &mut tx,
                policy,
                self.provider,
                subject,
                address,
                revision,
                complete.then_some(&mut replaced),
            )
            .await?
            {
                Created::Account(user) => {
                    if !entry::admitted(&mut tx, user, description).await? {
                        return Err(self.refused("no rule lets this address in"));
                    }
                    if !entry::named(&mut tx, user, description).await? {
                        self.accept_stranger(address, checked)?;
                    }
                    return Ok((
                        user,
                        SignIn::begun(FirstFactor::Origin).ending(replaced),
                        tx,
                    ));
                }
                // Two first clicks at once: the other one may have created it.
                Created::RefusedDomain => {
                    return Err(self.refused("the domain of the address is refused here"));
                }
                Created::Exists => {
                    owner = entry::owner(&mut *tx, self.provider, subject).await?;
                }
            }
        }
        let owner = owner.ok_or_else(|| {
            self.refused(
                "the address already has an account, which must connect the provider first",
            )
        })?;
        let sign_in = self
            .lock_owner(description, &mut tx, owner, person, pending, attributed)
            .await?;
        Ok((owner, sign_in, tx))
    }

    /// Authorizes a new account that no operator asked for: as the signup form would, by the signup
    /// mode first and then by the human check. A refused caller rolls the account back.
    fn accept_stranger(&self, address: &Address, checked: Checked) -> Result<(), Failure> {
        let policy = self.auth.config().registration();
        if !policy.accepts_stranger_from_provider(address.email()) {
            return Err(self.refused("the signup mode accepts nobody with this address"));
        }
        match checked {
            Checked::Fine => Ok(()),
            Checked::Missing => Err(Failure::CheckNeeded),
            Checked::Unknown => Err(Failure::Unavailable),
        }
    }

    /// Locks the account first, then the connection, the session that this sign-in ends and the
    /// settings, as every change of them does. A sign-in that still needs the second factor ends no
    /// session yet and only remembers it. A round trip from before a suspension or containment of
    /// the account is refused.
    async fn lock_owner(
        &self,
        description: &Description<'_>,
        tx: &mut Transaction<'static, Postgres>,
        owner: Uuid,
        person: &Person,
        pending: &Pending,
        attributed: &mut Option<Uuid>,
    ) -> Result<SignIn, Failure> {
        let storage = |error: &dyn std::fmt::Display| unavailable("sign in", error);
        if let Ok(address) = &person.address {
            entry::prepare(tx, self.provider, &person.subject, owner, address).await?;
        }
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
            return Err(self.refused("the account was disconnected meanwhile"));
        }
        *attributed = Some(owner);
        if usable != Some(true) {
            return Err(self.refused("the account is suspended, or was contained meanwhile"));
        }
        let mfa = mfa::resolve_login_mfa_state_on(tx, owner, self.auth.mfa())
            .await
            .map_err(|error| storage(&error))?;
        let mut replaced = Replaced::read(tx, self.headers)
            .await
            .map_err(|error| storage(&error))?;
        if mfa == MfaState::Disabled {
            replaced.lock(tx).await.map_err(|error| storage(&error))?;
        }
        settings::hold(tx, self.provider, pending.revision).await?;
        let came_this_way = entry::came_with(&mut **tx, owner, self.provider, &person.subject)
            .await
            .map_err(|error| storage(&error))?;
        let allowed = if came_this_way {
            let address = self.required_address(description, person)?;
            let policy = self.auth.config().registration();
            entry::confirm(tx, policy, owner, address).await?
                && entry::admitted(tx, owner, description).await?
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
        if mfa == MfaState::RequiredUnenrolled
            && !(came_this_way
                && entry::has_no_credential(&mut **tx, owner)
                    .await
                    .map_err(|error| storage(&error))?)
        {
            return Err(Failure::PasswordNeeded);
        }
        let first = if came_this_way {
            FirstFactor::Origin
        } else {
            FirstFactor::External
        };
        Ok(SignIn::begun(first).ending(replaced))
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
