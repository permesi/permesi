//! One round trip to a provider: a database row that every replica can consume once, and a cookie
//! that ties it to the browser that started it.
//!
//! The cookie holds 32 random bytes. The PKCE verifier and the nonce are derived from them, so the
//! row needs only hashes and a copy of the database cannot complete a round trip. The state is a
//! second random value that travels through the provider. Both are needed to consume the row,
//! which happens in one statement before the code is used.

use super::{
    super::{AuthConfig, Client, SubjectKey, operations, rate_limit::client_subject},
    Failure, Provider, Providers,
    catalog::Description,
    unavailable,
};
use anyhow::{Context, Result};
use axum::http::{
    HeaderMap, HeaderValue,
    header::{COOKIE, InvalidHeaderValue},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use jiff_sqlx::Timestamp;
use secrecy::{ExposeSecret, SecretBox};
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const COOKIE_NAME: &str = "permesi_provider";
const HOST_COOKIE_NAME: &str = "__Host-permesi_provider";

/// What the round trip is for. The browser cannot choose it on return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Purpose {
    Login,
    Connect,
}

impl Purpose {
    const fn name(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Connect => "connect",
        }
    }
}

/// The random value in the cookie.
pub(super) struct Browser(SecretBox<[u8; 32]>);

impl Browser {
    fn generate() -> Result<Self> {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes)?;
        Ok(Self(SecretBox::new(Box::new(bytes))))
    }

    /// Reads the cookie. Two of them, or anything but 32 bytes, count as none.
    pub(super) fn presented(headers: &HeaderMap, config: &AuthConfig) -> Option<Self> {
        let mut values = headers
            .get_all(COOKIE)
            .iter()
            .filter_map(|header| header.to_str().ok())
            .flat_map(|header| header.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter(|(name, _)| *name == cookie_name(config));
        let (_, value) = values.next()?;
        if values.next().is_some() {
            return None;
        }
        let bytes: [u8; 32] = URL_SAFE_NO_PAD.decode(value).ok()?.try_into().ok()?;
        Some(Self(SecretBox::new(Box::new(bytes))))
    }

    fn hash(&self) -> Vec<u8> {
        Sha256::digest(self.0.expose_secret()).to_vec()
    }

    /// A value nobody can compute without the cookie, different for each label.
    fn derive(&self, label: &[u8]) -> Result<String> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.0.expose_secret())
            .context("cannot derive a round trip value")?;
        mac.update(label);
        Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
    }

    /// The PKCE verifier (RFC 7636): 43 characters that only this server sees.
    pub(super) fn verifier(&self) -> Result<String> {
        self.derive(b"permesi/provider/pkce/v1")
    }

    pub(super) fn nonce(&self) -> Result<String> {
        self.derive(b"permesi/provider/nonce/v1")
    }

    fn cookie(
        &self,
        config: &AuthConfig,
        ttl_seconds: i64,
    ) -> Result<HeaderValue, InvalidHeaderValue> {
        let value = URL_SAFE_NO_PAD.encode(self.0.expose_secret());
        cookie(config, &value, ttl_seconds)
    }
}

/// Same rule as for the session cookie: another host of the domain can't set the prefixed name.
fn cookie_name(config: &AuthConfig) -> &'static str {
    if config.session_cookie_secure() {
        HOST_COOKIE_NAME
    } else {
        COOKIE_NAME
    }
}

/// `Lax` lets the browser send it when the provider navigates back, and on nothing else that
/// another site starts.
fn cookie(
    config: &AuthConfig,
    value: &str,
    ttl_seconds: i64,
) -> Result<HeaderValue, InvalidHeaderValue> {
    let secure = if config.session_cookie_secure() {
        "; Secure"
    } else {
        ""
    };
    HeaderValue::from_str(&format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl_seconds}{secure}",
        cookie_name(config)
    ))
}

pub(super) fn clear_cookie(config: &AuthConfig) -> Result<HeaderValue, InvalidHeaderValue> {
    cookie(config, "", 0)
}

/// What the browser needs to go to the provider.
pub(super) struct Started {
    pub(super) url: String,
    pub(super) cookie: HeaderValue,
}

/// Who starts the round trip.
pub(super) enum Starter<'a> {
    Anyone {
        client: &'a Client,
        /// Whether they just showed that they are human.
        human: bool,
    },
    /// A person whose session was just checked and is locked on this connection.
    Person { user: Uuid, session_hash: &'a [u8] },
}

/// The provider's settings when the round trip started. Any change since then ends it.
pub(super) struct Registration<'a> {
    pub(super) description: &'a Description<'a>,
    pub(super) client_id: &'a str,
    /// The server, for a provider whose address operators enter.
    pub(super) address: Option<&'a str>,
    pub(super) revision: Uuid,
    /// Whether the provider is asked for the address of the person too.
    pub(super) with_email: bool,
}

/// Why a round trip could not start.
pub(super) enum StartError {
    Capacity,
    Unavailable(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for StartError {
    fn from(error: E) -> Self {
        Self::Unavailable(error.into())
    }
}

/// Stores a round trip on the caller's transaction.
///
/// When too many sign-ins are pending the oldest one goes, as for passkeys: refusing would let a
/// stranger keep everybody out. One network can hold only its share. A person has one pending
/// connection; starting again replaces it.
pub(super) async fn start(
    connection: &mut PgConnection,
    providers: &Providers,
    config: &AuthConfig,
    provider: Provider,
    registration: &Registration<'_>,
    starter: &Starter<'_>,
) -> Result<Started, StartError> {
    let limits = config.operations();
    let (purpose, user, session_hash, human, tag) = match starter {
        Starter::Anyone { client, human } => {
            let network = client_subject(client.ip());
            let tag = format!("provider:ip:{network}");
            (Purpose::Login, None, None, *human, tag)
        }
        Starter::Person { user, session_hash } => (
            Purpose::Connect,
            Some(*user),
            Some(*session_hash),
            false,
            format!("provider:user:{user}"),
        ),
    };
    let tag = subject_tag(&providers.subject_key, &tag)?;
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('permesi:provider-exchanges:v1',0))",
    )
    .execute(&mut *connection)
    .await?;
    // The insert below needs the provider. Whoever removes it holds it and then deletes its rows.
    sqlx::query("SELECT FROM identity_providers WHERE provider=$1 FOR KEY SHARE")
        .bind(provider.id())
        .execute(&mut *connection)
        .await?;
    sqlx::query("DELETE FROM provider_exchanges WHERE expires_at<=clock_timestamp() OR user_id=$1")
        .bind(user)
        .execute(&mut *connection)
        .await?;
    if purpose == Purpose::Login {
        let (pending, own): (i64, i64) = sqlx::query_as(
            "SELECT count(*), count(*) FILTER (WHERE subject_tag=$1)
             FROM provider_exchanges WHERE purpose='login'",
        )
        .bind(tag.as_slice())
        .fetch_one(&mut *connection)
        .await?;
        if own >= limits.subject_limit {
            return Err(StartError::Capacity);
        }
        sqlx::query(
            "DELETE FROM provider_exchanges WHERE state_hash IN (
                 SELECT state_hash FROM provider_exchanges WHERE purpose='login'
                 ORDER BY expires_at LIMIT GREATEST(0,$1))",
        )
        .bind(pending.saturating_add(1).saturating_sub(limits.login_limit))
        .execute(&mut *connection)
        .await?;
    }
    let browser = Browser::generate()?;
    let mut state = [0; 32];
    getrandom::fill(&mut state)?;
    let ttl = providers.settings.ttl_seconds;
    sqlx::query(
        "INSERT INTO provider_exchanges
            (state_hash,browser_hash,provider,revision,purpose,user_id,session_hash,subject_tag,
             human,created_at,expires_at)
         SELECT $1,$2,$3,$4,$5,$6,$7,$8,$10,started,started+$9*INTERVAL '1 second'
         FROM clock_timestamp() AS started",
    )
    .bind(Sha256::digest(state).to_vec())
    .bind(browser.hash())
    .bind(provider.id())
    .bind(registration.revision)
    .bind(purpose.name())
    .bind(user)
    .bind(session_hash)
    .bind(tag.as_slice())
    .bind(ttl)
    .bind(human)
    .execute(&mut *connection)
    .await?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(browser.verifier()?));
    let url = registration
        .description
        .authorization_url(
            registration,
            &providers.redirect_uri(provider),
            &URL_SAFE_NO_PAD.encode(state),
            &browser.nonce()?,
            &challenge,
        )
        .context("the server address is missing")?;
    Ok(Started {
        url,
        cookie: browser.cookie(config, ttl)?,
    })
}

fn subject_tag(key: &SubjectKey, subject: &str) -> Result<[u8; 32]> {
    key.tag(subject).context("the subject key is unusable")
}

/// A consumed round trip. Everything in it was decided by the server when it started.
pub(super) struct Pending {
    pub(super) purpose: Purpose,
    pub(super) revision: Uuid,
    pub(super) created_at: Timestamp,
    /// The account and the session that asked to connect.
    pub(super) person: Option<(Uuid, Vec<u8>)>,
    /// Whether this browser passed the human check right before it left.
    pub(super) human: bool,
}

/// Purpose, revision, creation time, person, session, human check, and whether it is still valid.
type Row = (
    String,
    Uuid,
    Timestamp,
    Option<Uuid>,
    Option<Vec<u8>>,
    bool,
    bool,
);

/// Consumes the round trip that `state` and the browser's cookie name together, and commits that
/// before the caller uses it, so no answer can be used twice. A wrong cookie consumes nothing.
pub(super) async fn take(
    pool: &PgPool,
    timeout_ms: i64,
    provider: Provider,
    state: &str,
    browser: &Browser,
) -> Result<Pending, Failure> {
    let state = URL_SAFE_NO_PAD.decode(state).map_err(|_| Failure::Failed)?;
    let row = async {
        let mut tx = operations::begin(pool, timeout_ms).await?;
        let row: Option<Row> = sqlx::query_as(
            "DELETE FROM provider_exchanges
             WHERE state_hash=$1 AND browser_hash=$2 AND provider=$3
             RETURNING purpose,revision,created_at,user_id,session_hash,human,
                 expires_at>clock_timestamp() AS live",
        )
        .bind(Sha256::digest(&state).to_vec())
        .bind(browser.hash())
        .bind(provider.id())
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        anyhow::Ok(row)
    }
    .await
    .map_err(|error| unavailable("read a round trip", &error))?;
    let (purpose, revision, created_at, user, session_hash, human, live) =
        row.ok_or(Failure::Failed)?;
    if !live {
        return Err(Failure::Failed);
    }
    let purpose = if purpose == Purpose::Connect.name() {
        Purpose::Connect
    } else {
        Purpose::Login
    };
    Ok(Pending {
        purpose,
        revision,
        created_at,
        person: user.zip(session_hash),
        human,
    })
}
