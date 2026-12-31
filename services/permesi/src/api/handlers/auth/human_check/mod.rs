//! Optional check that a person, not a script, asks for the mails anyone can cause: signup,
//! resending the verification link and requesting a password reset. A new account through a sign-in
//! provider that is open to anyone needs it too. Signing in to an account never does.
//!
//! Flow Overview:
//! 1. The deployment chooses the provider: it sets a site key and stores the secret in OpenBao
//!    for [`turnstile`], or sets a difficulty for [`proof_of_work`], which needs nobody else.
//!    Without either this module does nothing.
//! 2. An elevated operator chooses the [`Mode`] in `admin_human_check`. Every replica reads it
//!    again every [`REFRESH`]; the one that made the change reads it at once.
//! 3. A request that needs the check and brings no token is refused with `challenge_required`
//!    and what the page has to show. Only then does the page load the provider's script or solve
//!    the puzzle, and sends the request again with the token, which is verified here.
//! 4. An accepted signup start returns a ticket for its email address. Signup finish needs that
//!    ticket, so finish cannot be used without a start that passed.
//! 5. A sign-in provider tells only at the end whether somebody is new. A stranger who still needs
//!    the check is sent back to the sign-in page, passes it there and goes to the provider again.
//!    The new round trip remembers that, see `providers::exchange`.
//!
//! Security boundary: whether a check is needed depends on the caller's network and the mode,
//! never on the address or an account, and the forms ask before an account is looked up. In
//! automatic mode only the network that causes the requests is asked; there is no trigger for
//! the whole service, because a stranger could set it off on purpose. A provider that cannot be
//! reached refuses these requests; it never lets them through. The check comes after the
//! network's limit and the admission token, so a refused caller costs no request to the
//! provider, and before the limits of an account.

pub(super) mod proof_of_work;
mod turnstile;

use super::{AuthState, rate_limit::RateLimitAction, utils::Client};
use anyhow::{Context, Result, ensure};
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use clap::ArgMatches;
use proof_of_work::ProofOfWork;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use service_utils::{api_error::ErrorBody, counters::TASKS};
use sqlx::{PgConnection, PgPool};
use std::{
    ops::RangeInclusive,
    sync::{PoisonError, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::error;
use utoipa::ToSchema;
use uuid::Uuid;

/// How long another replica may take to notice a changed mode.
const REFRESH: Duration = Duration::from_secs(5);
/// Accepted difficulties. Below, a puzzle stops nobody; above, old phones need minutes.
const DIFFICULTIES: RangeInclusive<u8> = 16..=24;
/// Time between signup start and finish; the browser only stretches the password in between.
const TICKET_SECONDS: u64 = 10 * 60;
/// Requests that cause a mail, counted together for one network.
const COUNTED: [RateLimitAction; 3] = [
    RateLimitAction::Signup,
    RateLimitAction::ResendVerification,
    RateLimitAction::PasswordResetRequest,
];

/// When the check is needed. A deployment that sets one up starts in automatic mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Nobody is asked.
    Off,
    /// Only a network that has already sent several of these requests is asked.
    #[default]
    Automatic,
    /// Everybody is asked.
    Always,
}

impl Mode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Automatic => "automatic",
            Self::Always => "always",
        }
    }

    fn parse(name: &str) -> Result<Self> {
        [Self::Off, Self::Automatic, Self::Always]
            .into_iter()
            .find(|mode| mode.as_str() == name)
            .context("unknown human check mode")
    }

    /// Reads the current mode: the newest event, or automatic before the first one.
    pub(super) async fn read(pool: &PgPool) -> Result<Self> {
        let newest: Option<String> =
            sqlx::query_scalar("SELECT mode FROM human_check_events ORDER BY id DESC LIMIT 1")
                .fetch_optional(pool)
                .await?;
        newest.map_or(Ok(Self::default()), |name| Self::parse(&name))
    }

    /// Lets one operator change the mode at a time; the second then sees what the first chose.
    /// Verify the elevation after this wait, because it can expire meanwhile.
    pub(super) async fn lock(tx: &mut PgConnection) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('permesi:human-check:v1',0))")
            .execute(tx)
            .await?;
        Ok(())
    }

    /// Appends the event that sets this mode. Authorizes nothing: the caller must hold
    /// [`Self::lock`] and have verified the operator's elevation since, on this transaction.
    pub(super) async fn store(self, tx: &mut PgConnection, actor: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO human_check_events (actor_id, mode) SELECT $1, $2
             WHERE (SELECT mode FROM human_check_events ORDER BY id DESC LIMIT 1) IS DISTINCT FROM $2",
        )
        .bind(actor)
        .bind(self.as_str())
        .execute(tx)
        .await?;
        Ok(())
    }
}

/// What the visitor wants to do. A token is only good for the form it was solved on.
#[derive(Clone, Copy, Debug)]
pub(super) enum Purpose {
    Signup,
    Resend,
    Reset,
    /// A new account through a sign-in provider.
    Provider,
}

impl Purpose {
    /// The name the page gives the provider and the provider reports back.
    const fn action(self) -> &'static str {
        match self {
            Self::Signup => "signup",
            Self::Resend => "resend",
            Self::Reset => "reset",
            Self::Provider => "provider",
        }
    }
}

/// Why a request was not accepted. None of these says anything about an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refused {
    /// The caller has to pass the check first.
    Required,
    /// The provider did not accept the token: false, expired, used or for another page.
    Failed,
    /// The provider gave no usable answer.
    Unavailable,
}

/// Why a request may go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Passed {
    /// Nobody had to be asked. A token that came along was not looked at.
    NotAsked,
    /// The provider accepted the token.
    Verified,
}

/// A refused request, with the widget the page has to show when solving it helps.
#[derive(Debug)]
pub(super) struct Refusal {
    reason: Refused,
    widget: Option<PublicSettings>,
}

/// The usual error envelope, plus the widget after `challenge_required` and `challenge_failed`.
#[derive(Serialize, ToSchema)]
pub(crate) struct ChallengeEnvelope {
    error: ErrorBody,
    /// Load the provider's script only when this is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    human_check: Option<PublicSettings>,
}

impl Refusal {
    /// Whether passing the check would help, unlike when nobody can say.
    pub(super) fn wants_check(&self) -> bool {
        self.reason != Refused::Unavailable
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let (status, code, message) = match self.reason {
            Refused::Required => (
                StatusCode::FORBIDDEN,
                "challenge_required",
                "Confirm that you are human to continue.",
            ),
            Refused::Failed => (
                StatusCode::FORBIDDEN,
                "challenge_failed",
                "The check was not accepted. Please try it again.",
            ),
            Refused::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "challenge_unavailable",
                "The check is not available right now. Please try again in a moment.",
            ),
        };
        let error = ErrorBody {
            code: code.to_owned(),
            message: message.to_owned(),
        };
        let human_check = self.widget;
        (status, Json(ChallengeEnvelope { error, human_check })).into_response()
    }
}

/// Deployment settings, revalidated at dispatch.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    automatic_after: i64,
    kind: Kind,
}

/// The chosen provider and what only that one needs.
#[derive(Clone, Debug)]
enum Kind {
    Turnstile {
        site_key: String,
        /// Arrives at startup.
        secret: Option<SecretString>,
        timeout: Duration,
        /// How many tokens one replica verifies at the same time.
        at_once: usize,
    },
    ProofOfWork {
        difficulty: u8,
    },
}

impl Settings {
    /// Revalidates the options. Without a site key or a difficulty there is no check at all, and
    /// nobody can mean both.
    pub(crate) fn from_matches(matches: &ArgMatches) -> Result<Option<Self>> {
        let site_key = matches
            .get_one::<String>("turnstile-site-key")
            .map(|key| key.trim())
            .filter(|key| !key.is_empty());
        let kind = match (site_key, matches.get_one::<u8>("proof-of-work-difficulty")) {
            (None, None) => return Ok(None),
            (Some(site_key), None) => Self::turnstile(matches, site_key)?,
            (None, Some(&difficulty)) => {
                ensure!(
                    DIFFICULTIES.contains(&difficulty),
                    "invalid --proof-of-work-difficulty"
                );
                Kind::ProofOfWork { difficulty }
            }
            (Some(_), Some(_)) => anyhow::bail!(
                "set either --turnstile-site-key or --proof-of-work-difficulty, not both"
            ),
        };
        let automatic_after = *matches
            .get_one::<i64>("turnstile-automatic-after")
            .context("missing --turnstile-automatic-after")?;
        ensure!(
            (0..=10_000).contains(&automatic_after),
            "invalid --turnstile-automatic-after"
        );
        Ok(Some(Self {
            automatic_after,
            kind,
        }))
    }

    fn turnstile(matches: &ArgMatches, site_key: &str) -> Result<Kind> {
        ensure!(
            site_key.len() <= 100
                && site_key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
            "invalid --turnstile-site-key"
        );
        let seconds = *matches
            .get_one::<u64>("turnstile-timeout-seconds")
            .context("missing --turnstile-timeout-seconds")?;
        ensure!(
            (1..=10).contains(&seconds),
            "invalid --turnstile-timeout-seconds"
        );
        // Signing in shares the public work slots, so a slow provider may hold only half of them.
        let slots = *matches
            .get_one::<u32>("public-max-in-flight")
            .context("missing --public-max-in-flight")?;
        Ok(Kind::Turnstile {
            at_once: usize::try_from(slots / 2)?.max(1),
            site_key: site_key.to_owned(),
            secret: None,
            timeout: Duration::from_secs(seconds),
        })
    }

    /// Reads the secret of a provider that has one, from the dedicated record with the workload's
    /// own identity.
    pub(crate) async fn load_secret(
        &mut self,
        globals: &crate::cli::globals::GlobalArgs,
        mount: &str,
    ) -> Result<()> {
        if let Kind::Turnstile { secret, .. } = &mut self.kind {
            *secret = Some(crate::openbao::kv::read_turnstile_secret(globals, mount).await?);
        }
        Ok(())
    }
}

/// Whoever decides whether a token is good.
enum Provider {
    Turnstile {
        turnstile: turnstile::Turnstile,
        site_key: String,
        places: Semaphore,
    },
    ProofOfWork(ProofOfWork),
}

/// The configured check with the mode this replica last read.
pub(crate) struct HumanCheck {
    provider: Provider,
    automatic_after: i64,
    mode: RwLock<Mode>,
}

/// What a page needs to show the check.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub(crate) enum PublicSettings {
    /// The page shows the widget of Cloudflare.
    Turnstile { site_key: String },
    /// The page solves the puzzle: for each part, from zero on, an unsigned 64-bit number such that
    /// SHA-256 over the text of the puzzle, the part as one byte and the number as eight bytes, the
    /// highest first, starts with `bits` zero bits. The token is the puzzle, a dot, and the
    /// numbers in order as unpadded base64url.
    ProofOfWork { puzzle: String, parts: u8, bits: u8 },
}

impl HumanCheck {
    /// Builds the check from complete settings. Tokens of Turnstile count only for the pages at
    /// `origins`; solved puzzles are remembered in `pool`.
    pub(crate) fn new(settings: &Settings, origins: &[String], pool: &PgPool) -> Result<Self> {
        let provider = match &settings.kind {
            Kind::Turnstile {
                site_key,
                secret,
                timeout,
                at_once,
            } => {
                let secret = secret
                    .clone()
                    .context("the Turnstile secret was not loaded")?;
                // Every visitor who is asked receives the site key.
                ensure!(
                    secret.expose_secret() != site_key,
                    "--turnstile-site-key holds the secret key: set the public site key there"
                );
                Provider::Turnstile {
                    turnstile: turnstile::Turnstile::new(secret, origins, *timeout)?,
                    site_key: site_key.clone(),
                    places: Semaphore::new(*at_once),
                }
            }
            Kind::ProofOfWork { difficulty } => {
                Provider::ProofOfWork(ProofOfWork::new(*difficulty, pool.clone()))
            }
        };
        Ok(Self {
            provider,
            automatic_after: settings.automatic_after,
            mode: RwLock::default(),
        })
    }

    /// A check against a stand-in for the provider.
    #[cfg(test)]
    pub(crate) fn for_tests(url: String, automatic_after: i64) -> Result<Self> {
        let timeout = Duration::from_millis(500);
        let origins = ["https://permesi.dev".to_owned()];
        let mut turnstile =
            turnstile::Turnstile::new("test-secret".to_owned().into(), &origins, timeout)?;
        turnstile.set_url(url);
        Ok(Self {
            provider: Provider::Turnstile {
                turnstile,
                site_key: "test-site-key".to_owned(),
                places: Semaphore::new(2),
            },
            automatic_after,
            mode: RwLock::default(),
        })
    }

    /// A check with puzzles that take a test no time.
    #[cfg(test)]
    pub(crate) fn easy_puzzles(pool: &PgPool) -> Self {
        Self {
            provider: Provider::ProofOfWork(ProofOfWork::new(8, pool.clone())),
            automatic_after: 0,
            mode: RwLock::default(),
        }
    }

    pub(super) fn mode(&self) -> Mode {
        *self.mode.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) const fn automatic_after(&self) -> i64 {
        self.automatic_after
    }

    /// The provider as operators see it.
    pub(super) const fn provider(&self) -> ProviderName {
        match self.provider {
            Provider::Turnstile { .. } => ProviderName::Turnstile,
            Provider::ProofOfWork(_) => ProviderName::ProofOfWork,
        }
    }

    /// What helps after a refusal: the widget, or a new puzzle for the same form.
    fn refusal(&self, auth: &AuthState, purpose: Purpose, reason: Refused) -> Refusal {
        let widget = match (&self.provider, reason) {
            (_, Refused::Unavailable) => None,
            (Provider::Turnstile { site_key, .. }, _) => Some(PublicSettings::Turnstile {
                site_key: site_key.clone(),
            }),
            (Provider::ProofOfWork(work), _) => {
                match work.puzzle(auth.opaque(), purpose.action()) {
                    Ok(puzzle) => Some(PublicSettings::ProofOfWork {
                        puzzle,
                        parts: proof_of_work::PARTS,
                        bits: work.bits(),
                    }),
                    Err(error) => {
                        error!("Could not make a puzzle: {error}");
                        return Refusal {
                            reason: Refused::Unavailable,
                            widget: None,
                        };
                    }
                }
            }
        };
        Refusal { reason, widget }
    }

    /// Reads the mode again. On failure the known one stays.
    pub(super) async fn refresh(&self, pool: &PgPool) -> Result<()> {
        let mode = Mode::read(pool).await?;
        *self.mode.write().unwrap_or_else(PoisonError::into_inner) = mode;
        Ok(())
    }

    /// Checks a token. While too many others wait for an outside provider it refuses at once.
    async fn verify(&self, auth: &AuthState, token: &str, purpose: Purpose) -> Result<(), Refused> {
        match &self.provider {
            Provider::Turnstile {
                turnstile, places, ..
            } => {
                let _place = places.try_acquire().map_err(|_| Refused::Unavailable)?;
                turnstile.verify(token, purpose.action()).await
            }
            Provider::ProofOfWork(work) => work.verify(auth, token, purpose.action()).await,
        }
    }
}

/// Which provider this deployment uses.
#[derive(Clone, Copy, Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProviderName {
    Turnstile,
    ProofOfWork,
}

impl AuthState {
    /// Refuses a request that needs the check and did not pass it. Call it after the network's
    /// limit counted this request and the admission token was verified, and before anything that
    /// depends on the address.
    pub(super) async fn require_human(
        &self,
        client: &Client,
        purpose: Purpose,
        token: Option<&str>,
    ) -> Result<Passed, Refusal> {
        let Some(check) = self.human_check() else {
            return Ok(Passed::NotAsked);
        };
        self.passes(check, client, purpose, token)
            .await
            .map_err(|reason| check.refusal(self, purpose, reason))
    }

    async fn passes(
        &self,
        check: &HumanCheck,
        client: &Client,
        purpose: Purpose,
        token: Option<&str>,
    ) -> Result<Passed, Refused> {
        match check.mode() {
            Mode::Off => return Ok(Passed::NotAsked),
            Mode::Automatic => {
                let within = self
                    .rate_limiter()
                    .sent_at_most(client, &COUNTED, check.automatic_after)
                    .await
                    .map_err(|_| {
                        error!("Could not count recent requests for the human check");
                        Refused::Unavailable
                    })?;
                if within {
                    return Ok(Passed::NotAsked);
                }
            }
            Mode::Always => {}
        }
        match token.map(str::trim).filter(|token| !token.is_empty()) {
            Some(token) => check
                .verify(self, token, purpose)
                .await
                .map(|()| Passed::Verified),
            None => Err(Refused::Required),
        }
    }

    /// Ticket that proves to signup finish that a start for `email` was accepted. Every replica
    /// accepts it for ten minutes. `None` without a configured check.
    pub(super) fn signup_ticket(&self, email: &str) -> Result<Option<String>> {
        if self.human_check().is_none() {
            return Ok(None);
        }
        let expires = now()
            .context("system clock")?
            .saturating_add(TICKET_SECONDS);
        self.opaque().signup_ticket(email, expires).map(Some)
    }

    /// Refuses a signup finish without the ticket of an accepted start for the same address.
    pub(super) fn require_signup_ticket(
        &self,
        email: &str,
        ticket: Option<&str>,
    ) -> Result<(), Refusal> {
        let Some(check) = self.human_check().filter(|check| check.mode() != Mode::Off) else {
            return Ok(());
        };
        let valid = ticket
            .zip(now())
            .is_some_and(|(ticket, now)| self.opaque().accepts_signup_ticket(email, ticket, now));
        if valid {
            Ok(())
        } else {
            Err(check.refusal(self, Purpose::Signup, Refused::Required))
        }
    }
}

fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs())
}

/// Reads the mode once, so that no request is served with a guessed one, and keeps it fresh.
///
/// # Errors
/// Fails startup when the mode cannot be read.
pub(crate) async fn start(
    pool: &PgPool,
    auth: std::sync::Arc<AuthState>,
    workers: &CancellationToken,
) -> Result<()> {
    let Some(check) = auth.human_check() else {
        return Ok(());
    };
    check
        .refresh(pool)
        .await
        .context("Failed to read the human check mode")?;
    let (pool, cancel) = (pool.clone(), workers.child_token());
    TASKS.started("human_check_mode");
    // Only reads, so nothing has to wait for it at shutdown.
    tokio::spawn(async move {
        let work = async {
            loop {
                tokio::time::sleep(REFRESH).await;
                let Some(check) = auth.human_check() else {
                    return;
                };
                let read = tokio::time::timeout(REFRESH, check.refresh(&pool)).await;
                if matches!(read, Ok(Ok(()))) {
                    TASKS.succeeded("human_check_mode");
                } else {
                    error!("Could not read the human check mode; the known one stays");
                }
            }
        };
        tokio::select! {
            () = cancel.cancelled() => {}
            () = work => {}
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{HumanCheck, Kind, Settings};
    use std::time::Duration;

    #[tokio::test]
    async fn human_check_refuses_the_secret_as_site_key() -> anyhow::Result<()> {
        // Never connected: nothing is stored here.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")?;
        let check = |site_key: &str| {
            let kind = Kind::Turnstile {
                site_key: site_key.to_owned(),
                secret: Some("0x-the-secret".to_owned().into()),
                timeout: Duration::from_secs(1),
                at_once: 1,
            };
            let settings = Settings {
                automatic_after: 6,
                kind,
            };
            HumanCheck::new(&settings, &["https://permesi.dev".to_owned()], &pool)
        };
        assert!(check("0x-the-site-key").is_ok());
        let refused = check("0x-the-secret").err().map(|error| error.to_string());
        assert!(refused.is_some_and(|text| !text.contains("0x-the-secret")));
        Ok(())
    }
}
