//! A new sign-in that an application asks for with `prompt=login` or `max_age`.
//!
//! ## Flow Overview
//! 1. `/authorize` turns both parameters into one fixed point in time, `min_proved_at`, by the
//!    database clock. It is stored with the request and can't change.
//! 2. Every step towards a code compares it with `proved_at` of the full session. Until the session
//!    meets it, nothing is bound and the person gets the sign-in page; `prompt=none` gets an error.
//! 3. The sign-in page reads here what to say, and can send the person back without a sign-in.
//! 4. The trigger on `oauth_authorization_codes` makes the same comparison once more with the rows
//!    themselves, so a code never depends on this module alone.
//!
//! The point is fixed when the request arrives. Counting back from "now" instead would send somebody
//! who reads the consent page for longer than `max_age` to sign in again, for ever.
//!
//! Security boundary: the browser only knows the request and its cookie. What an account lacks is told
//! only to a browser with a full session of it, and a session of unknown age meets no demand.

use super::{
    AuthorizationService, Error, ProtocolError, SessionBinding,
    crypto::SecretValue,
    storage::{LockedSession, complete_request, lock_session, set_lock_timeout},
};
use crate::{api::handlers::auth::providers::Provider, oauth::redirect_uri::RedirectUri};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff_sqlx::Timestamp;
use serde::Serialize;
use service_utils::counters::Series;
use sha2::{Digest as _, Sha256};
use sqlx::{Postgres, Row as _, Transaction, postgres::PgRow};
use subtle::ConstantTimeEq as _;
use utoipa::ToSchema;
use uuid::Uuid;

/// No session lives longer, so a larger `max_age` demands nothing more.
const LONGEST_MAX_AGE: i64 = 30 * 24 * 60 * 60;
/// How often the same session may come back before the server stops redirecting.
const MAX_RETURNS: i16 = 3;

/// Requests that demand a new sign-in, by what became of them when they arrived, and how many people
/// went back without one.
pub(crate) static SIGN_IN_DEMANDS: Series<2> =
    Series::counter("oauth_sign_in_demands_total", ["demand", "result"]);

/// Every value of the label `result`.
pub(crate) const RESULTS: [&str; 4] = ["met_at_once", "asked", "declined", "refused_silent"];

/// Which parameter decided. `max_age=0` means the same as `prompt=login`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Demand {
    Login,
    MaxAge,
}

impl Demand {
    pub(crate) const ALL: [Self; 2] = [Self::Login, Self::MaxAge];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::MaxAge => "max_age",
        }
    }

    /// Counts a request and leaves its client in the log, which the metric can't name.
    pub(crate) fn record(self, result: &'static str, client: Uuid) {
        SIGN_IN_DEMANDS.count([self.as_str(), result]);
        tracing::info!(client_id = %client, demand = self.as_str(), result, "New sign-in demanded");
    }
}

/// The values of `prompt`: what is stored, and whether it demands a new sign-in.
pub(super) struct Prompt {
    pub stored: &'static str,
    pub login: bool,
}

impl Prompt {
    /// Reads the list. `none` stands alone, and an unknown or repeated value is refused, so that no
    /// application believes something happened that didn't.
    pub(super) fn parse(value: Option<&str>) -> Result<Self, Error> {
        let (stored, login) = match value {
            None => ("default", false),
            Some("none") => ("none", false),
            Some("consent") => ("consent", false),
            Some("login") => ("default", true),
            Some("login consent" | "consent login") => ("consent", true),
            Some(_) => {
                return Err(Error::refused(
                    ProtocolError::InvalidRequest,
                    "prompt must be none, or login, consent or both",
                ));
            }
        };
        Ok(Self { stored, login })
    }
}

/// Reads `max_age`: up to 10 digits and nothing else. `parse` alone would accept a sign.
pub(super) fn parse_max_age(value: Option<&str>) -> Result<Option<i64>, Error> {
    value
        .map(|digits| {
            Some(digits)
                .filter(|digits| {
                    (1..=10).contains(&digits.len())
                        && digits.bytes().all(|byte| byte.is_ascii_digit())
                })
                .and_then(|digits| digits.parse::<i64>().ok())
                .map(|seconds| seconds.min(LONGEST_MAX_AGE))
                .ok_or_else(|| {
                    Error::refused(
                        ProtocolError::InvalidRequest,
                        "max_age must be a number of seconds with at most 10 digits",
                    )
                })
        })
        .transpose()
}

/// The demand that is stored with a request, and how often a session came back without meeting it.
pub(super) struct StoredDemand {
    min_proved_at: Option<Timestamp>,
    demand: Option<Demand>,
}

impl StoredDemand {
    pub(super) fn decode(row: &PgRow) -> Result<Self, sqlx::Error> {
        let min_proved_at: Option<Timestamp> = row.try_get("min_proved_at")?;
        let created_at: Timestamp = row.try_get("created_at")?;
        Ok(Self {
            demand: min_proved_at.map(|at| {
                if at == created_at {
                    Demand::Login
                } else {
                    Demand::MaxAge
                }
            }),
            min_proved_at,
        })
    }

    pub(super) const fn kind(&self) -> Option<Demand> {
        self.demand
    }

    /// Authorizes a full session for this request as far as its age counts: without a demand every
    /// one, otherwise only one with a proof at the demanded time or later. A session of unknown age
    /// never does. Access, consent and the binding are checked elsewhere.
    pub(super) fn is_met(&self, session: &LockedSession) -> bool {
        self.min_proved_at
            .is_none_or(|demanded| session.proved_at.is_some_and(|proved| proved >= demanded))
    }
}

/// Counts that this session came back without meeting the demand, and says whether another redirect
/// makes sense. An old copy of the web application resumes by itself, for ever.
pub(super) async fn may_ask_again(
    tx: &mut Transaction<'_, Postgres>,
    request: Uuid,
    session: &SessionBinding,
) -> Result<bool, Error> {
    let returns: i16 = sqlx::query_scalar(
        "UPDATE oauth_authorization_requests
         SET unmet_count=CASE WHEN unmet_session_hash=$2 THEN LEAST(unmet_count+1,$3) ELSE 1 END,
             unmet_session_hash=$2
         WHERE id=$1 RETURNING unmet_count",
    )
    .bind(request)
    .bind(&session.hash)
    .bind(MAX_RETURNS)
    .fetch_one(&mut **tx)
    .await?;
    Ok(returns < MAX_RETURNS)
}

/// What the sign-in page shows for an authorization that waits in this browser. `proof` lets this
/// browser go back to the application without signing in.
#[derive(Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum PendingSignIn {
    /// Nothing special is asked for, or the present session meets it: go on as usual.
    Normal,
    /// A sign-in is needed. `signed_in` says whether this browser has a full session.
    SignIn {
        application: String,
        demand: Demand,
        signed_in: bool,
        /// A provider confirmed the present session, which says nothing about when.
        provider_only: bool,
        /// Its name, if it is known.
        provider: Option<String>,
        proof: String,
    },
    /// The account has nothing yet that it could prove itself with here.
    CreatePasskey {
        application: String,
        provider: Option<String>,
        proof: String,
    },
    /// The company's provider alone decides about this account, and it can't confirm this yet.
    Company { application: String, proof: String },
}

/// What an account needs before it can prove anything here.
enum Lack {
    Nothing,
    /// It has no password, passkey or second factor.
    Credential,
    /// It has no second factor, and only the company's provider signs it in. A passkey of such an
    /// account only confirms changes.
    Company,
}

/// What a full session and its account have to offer.
struct Means {
    lack: Lack,
    provider_only: bool,
    provider: Option<String>,
}

impl AuthorizationService<'_> {
    /// Says what the sign-in page has to show. Needs the browser that started the request. Only a live
    /// full session can learn what its own account lacks.
    pub(crate) async fn pending_sign_in(
        &self,
        id: Uuid,
        browser: &SecretValue,
        session: Option<&SessionBinding>,
    ) -> Result<PendingSignIn, Error> {
        let mut tx = service_utils::database::begin(self.pool).await?;
        set_lock_timeout(&mut tx, self.config).await?;
        let (request, context, _) = self.lock_bound_request(&mut tx, id, browser).await?;
        let Some(demand) = request.demand.kind() else {
            return Ok(PendingSignIn::Normal);
        };
        let mut means = None;
        if let Some(session) = session {
            match lock_session(&mut tx, session).await {
                Ok(locked) if request.demand.is_met(&locked) => return Ok(PendingSignIn::Normal),
                Ok(_) => means = Some(load_means(&mut tx, session).await?),
                Err(error) if error.database => return Err(error),
                // It ended just now, so nobody is signed in any more.
                Err(_) => {}
            }
        }
        let application = context.application_name;
        let proof = decline_proof(id, browser);
        Ok(match means {
            Some(Means {
                lack: Lack::Company,
                ..
            }) => PendingSignIn::Company { application, proof },
            Some(Means {
                lack: Lack::Credential,
                provider,
                ..
            }) => PendingSignIn::CreatePasskey {
                application,
                provider,
                proof,
            },
            means => PendingSignIn::SignIn {
                application,
                demand,
                signed_in: means.is_some(),
                provider_only: means.as_ref().is_some_and(|means| means.provider_only),
                provider: means.and_then(|means| means.provider),
                proof,
            },
        })
    }

    /// Ends a request that demands a new sign-in, because the person goes back without one. Only the
    /// browser that started it can, once, and only until a session is bound: then the consent page has
    /// its own way back. Returns where the application gets `login_required`.
    pub(crate) async fn decline_sign_in(
        &self,
        id: Uuid,
        browser: &SecretValue,
        proof: &str,
    ) -> Result<(RedirectUri, Option<String>), Error> {
        let mut tx = service_utils::database::begin(self.pool).await?;
        set_lock_timeout(&mut tx, self.config).await?;
        let (request, _, redirect) = self.lock_bound_request(&mut tx, id, browser).await?;
        let expected = decline_proof(id, browser);
        let Some(demand) = request.demand.kind().filter(|_| {
            request.user_id.is_none() && bool::from(expected.as_bytes().ct_eq(proof.as_bytes()))
        }) else {
            return Err(Error::protocol(ProtocolError::InvalidRequest));
        };
        complete_request(&mut tx, id).await?;
        tx.commit().await?;
        demand.record("declined", request.public_id);
        Ok((redirect, request.state))
    }
}

/// Lets a page of this browser decline this request and nothing else. It is derived from the cookie
/// that scripts can't read, so that two tabs have the same and nothing has to be stored; the completed
/// request makes it worthless.
fn decline_proof(id: Uuid, browser: &SecretValue) -> String {
    let mut digest = Sha256::new();
    digest.update(b"permesi decline sign-in\0");
    digest.update(browser.expose().as_bytes());
    digest.update(id.as_bytes());
    URL_SAFE_NO_PAD.encode(digest.finalize())
}

/// Reads what the account of a locked session can sign in with. It only helps the page to offer what
/// can work; every sign-in is checked on its own.
async fn load_means(
    tx: &mut Transaction<'_, Postgres>,
    session: &SessionBinding,
) -> Result<Means, Error> {
    let row = sqlx::query(
        "SELECT COALESCE(o.company,false) AS company,
                EXISTS(SELECT FROM user_mfa_state WHERE user_id=u.id AND state='enabled') AS second_factor,
                u.opaque_registration_record IS NOT NULL
                    OR EXISTS(SELECT FROM passkeys WHERE user_id=u.id) AS own_credential,
                s.proved_at IS NULL AND s.local_auth_at IS NULL AS provider_only,
                CASE WHEN s.from_origin THEN o.provider END AS provider, p.name AS provider_name
         FROM user_sessions s JOIN users u ON u.id=s.user_id
         LEFT JOIN user_origins o ON o.user_id=u.id
         LEFT JOIN identity_providers p ON p.provider=o.provider
         WHERE s.session_hash=$1 AND s.user_id=$2",
    )
    .bind(&session.hash)
    .bind(session.user_id)
    .fetch_one(&mut **tx)
    .await?;
    let provider: Option<String> = row.try_get("provider")?;
    let entered: Option<String> = row.try_get("provider_name")?;
    Ok(Means {
        lack: if row.try_get("second_factor")? {
            Lack::Nothing
        } else if row.try_get("company")? {
            Lack::Company
        } else if row.try_get("own_credential")? {
            Lack::Nothing
        } else {
            Lack::Credential
        },
        provider_only: row.try_get("provider_only")?,
        provider: provider.and_then(|id| {
            Provider::find(&id)
                .and_then(Provider::catalog_name)
                .map(str::to_owned)
                .or(entered)
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_accepts_only_known_lists() {
        for (value, expected) in [
            (None, Some(("default", false))),
            (Some("none"), Some(("none", false))),
            (Some("consent"), Some(("consent", false))),
            (Some("login"), Some(("default", true))),
            (Some("login consent"), Some(("consent", true))),
            (Some("consent login"), Some(("consent", true))),
            (Some(""), None),
            (Some(" login"), None),
            (Some("login  consent"), None),
            (Some("login login"), None),
            (Some("none login"), None),
            (Some("consent none"), None),
            (Some("select_account"), None),
            (Some("login select_account"), None),
            (Some("LOGIN"), None),
        ] {
            let parsed = Prompt::parse(value).ok();
            let parsed = parsed.map(|prompt| (prompt.stored, prompt.login));
            assert_eq!(parsed, expected, "{value:?}");
        }
    }

    #[test]
    fn max_age_accepts_only_up_to_ten_digits() {
        for (value, expected) in [
            (None, Some(None)),
            (Some("0"), Some(Some(0))),
            (Some("1"), Some(Some(1))),
            (Some("0060"), Some(Some(60))),
            (Some("2592000"), Some(Some(LONGEST_MAX_AGE))),
            (Some("2592001"), Some(Some(LONGEST_MAX_AGE))),
            (Some("9999999999"), Some(Some(LONGEST_MAX_AGE))),
            (Some("10000000000"), None),
            (Some("-1"), None),
            (Some("+5"), None),
            (Some("1.5"), None),
            (Some("1e3"), None),
            (Some(" 5"), None),
            (Some("٣"), None),
            (Some(""), None),
            (Some("null"), None),
        ] {
            assert_eq!(parse_max_age(value).ok(), expected, "{value:?}");
        }
    }

    #[test]
    fn decline_proof_belongs_to_one_browser_and_request() -> anyhow::Result<()> {
        let (browser, other) = (SecretValue::generate()?, SecretValue::generate()?);
        let id = Uuid::new_v4();
        let proof = decline_proof(id, &browser);
        assert_eq!(proof, decline_proof(id, &browser));
        assert_ne!(proof, decline_proof(id, &other));
        assert_ne!(proof, decline_proof(Uuid::new_v4(), &browser));
        assert!(!proof.contains(browser.expose()));
        Ok(())
    }
}
