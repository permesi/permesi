//! Browsers that already completed a sign-in, and what their password attempts count against.
//!
//! Each network has its own share of an account's password attempts, but an attacker with many
//! networks can still use up the total and keep the owner out. A browser that has signed in to
//! the account before therefore gets a budget no stranger can reach.
//!
//! Flow Overview:
//! 1) Whenever a full session is issued, after any second factor, the browser also gets a
//!    cookie with a random ID, an expiry and a mark of the current password, authenticated
//!    together with the account's email. It holds one such token for each of the last few
//!    accounts used in that browser.
//! 2) A password start checks the cookie. A genuine, live token for the submitted email, made
//!    under the current password, selects the browser's own budget. Anything else (absent,
//!    expired, forged, outdated, or for another account) silently takes the ordinary path. The
//!    database is asked only about a genuine token, so neither answer nor timing tells anybody
//!    else whether an account exists.
//! 3) The next sign-in renews the expiry and keeps the ID, and logout leaves the cookie alone.
//!    Changing the password ends every token made before; only the browser that made the change
//!    gets a new one. A reset proves the mailbox only and gives none.
//!
//! The cookie is no credential: it signs nobody in and skips neither password nor second
//! factor. A stolen one buys a thief the few guesses per window that a new network gives anyway.
//! Tokens are not stored, so all known browsers of an account share a second total: somebody
//! who has the password could otherwise collect cookies and multiply their guesses. A browser
//! whose own budget is used up falls back to the ordinary one, so knowing it never hurts.
//!
//! That budget also stays open while the browser's network is blocked: colleagues behind one
//! address keep signing in while somebody there runs a script.

use super::{
    rate_limit::{RateLimitAction, Refusal, client_subject},
    state::AuthState,
    utils::Client,
};
use anyhow::{Context, Result};
use axum::http::{HeaderMap, HeaderValue, header::COOKIE};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

const COOKIE_NAME: &str = "permesi_known";
const HOST_COOKIE_NAME: &str = "__Host-permesi_known";
/// Accounts one browser is remembered for; the oldest is forgotten first.
const MAX_ACCOUNTS: usize = 5;
const ID_BYTES: usize = 16;
const EXPIRY_END: usize = ID_BYTES + 8;
const SIGNED_BYTES: usize = EXPIRY_END + 16;
/// Random ID, expiry in Unix seconds, mark of the password, and the tag over these and the email.
const TOKEN_BYTES: usize = SIGNED_BYTES + 32;

/// What a password attempt on an account counts against. Subjects contain a space and an email
/// never does, so no chosen email can name another client's budget.
pub(crate) struct Budget {
    /// This client's own share, also used to count its unfinished sign-ins.
    pub(super) share: String,
    /// Everybody who has to share a total with this client.
    pub(super) total: String,
    /// Belongs to a recognized browser rather than to its network.
    pub(super) browser: bool,
}

/// What a password attempt got from its network's limit.
pub(crate) enum Entry {
    Open,
    /// The network is blocked, but this browser signed in to the account before. It may go on
    /// with its own budget, so that somebody abusing a shared address can't keep it out.
    Recognized(Refusal),
}

/// Counts the attempt for the client's network. A blocked one gets through only with a genuine
/// cookie for this email, which costs no query to check.
pub(crate) async fn enter(
    auth: &AuthState,
    email: &str,
    client: &Client,
) -> Result<Entry, Refusal> {
    match auth
        .rate_limiter()
        .check_client(client, RateLimitAction::Login)
        .await
    {
        None => Ok(Entry::Open),
        Some(refused) if refused.is_limit() && genuine(auth, email, client).is_some() => {
            Ok(Entry::Recognized(refused))
        }
        Some(refused) => Err(refused),
    }
}

/// Counts one password guess on `email` and returns the share that paid for it. From a blocked
/// network only the browser's own budget pays, and only while its cookie matches the password.
pub(crate) async fn admit(
    pool: &PgPool,
    auth: &AuthState,
    email: &str,
    client: &Client,
    entry: Entry,
) -> Result<String, Refusal> {
    let mut budgets = budgets(pool, auth, email, client).await;
    if let Entry::Recognized(refused) = entry {
        budgets.retain(|budget| budget.browser);
        if budgets.is_empty() {
            return Err(refused);
        }
    }
    auth.rate_limiter().admit_password_guess(budgets).await
}

/// The budgets this client may use for `email`, the best one first. A storage failure while
/// checking the cookie only costs the caller the extra budget.
pub(crate) async fn budgets(
    pool: &PgPool,
    auth: &AuthState,
    email: &str,
    client: &Client,
) -> Vec<Budget> {
    let ordinary = Budget {
        share: format!("{} {email}", client_subject(client.ip())),
        total: email.to_owned(),
        browser: false,
    };
    let Some(token) = genuine(auth, email, client) else {
        return vec![ordinary];
    };
    let record: Option<Option<Vec<u8>>> =
        sqlx::query_scalar("SELECT opaque_registration_record FROM users WHERE email=$1")
            .bind(email)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    let current = record.flatten().is_some_and(|record| {
        auth.opaque()
            .password_mark(&record)
            .is_ok_and(|mark| token.get(EXPIRY_END..SIGNED_BYTES) == Some(mark.as_slice()))
    });
    if !current {
        return vec![ordinary];
    }
    let id = URL_SAFE_NO_PAD.encode(token.get(..ID_BYTES).unwrap_or_default());
    let own = Budget {
        share: format!("browser:{id} {email}"),
        total: format!("browsers {email}"),
        browser: true,
    };
    vec![own, ordinary]
}

/// Builds the cookie that remembers this browser for `user`. Call only where a full session is
/// issued or its password is changed, on that transaction, so a half-finished sign-in is never
/// remembered. Send it after the session cookie: simple clients read only the first one.
/// An account without a password gets none, because there is nothing to guess.
pub(super) async fn remember(
    connection: &mut PgConnection,
    auth: &AuthState,
    client: &Client,
    user: Uuid,
) -> Result<Option<HeaderValue>> {
    let (email, record): (String, Option<Vec<u8>>) =
        sqlx::query_as("SELECT email::text,opaque_registration_record FROM users WHERE id=$1")
            .bind(user)
            .fetch_one(connection)
            .await?;
    record
        .map(|record| cookie(auth, client, &email, &record))
        .transpose()
}

fn cookie(auth: &AuthState, client: &Client, email: &str, record: &[u8]) -> Result<HeaderValue> {
    let config = auth.config();
    let ttl = config.known_browser_ttl_seconds();
    let mark = auth.opaque().password_mark(record)?;
    let mut id = [0u8; ID_BYTES];
    getrandom::fill(&mut id).map_err(|_| anyhow::anyhow!("no randomness"))?;
    let mut kept = Vec::new();
    for token in client.known_browser().into_iter().flat_map(tokens) {
        if !is_genuine(auth, email, &token) {
            if live(&token) {
                kept.push(token);
            }
        } else if token.get(EXPIRY_END..SIGNED_BYTES) == Some(mark.as_slice()) {
            // Keeping the ID keeps the budget: signing in again never hands out a fresh one.
            id.copy_from_slice(token.get(..ID_BYTES).context("token length")?);
        }
    }
    let expires = jiff::Timestamp::now()
        .as_second()
        .checked_add(ttl)
        .context("known browser lifetime overflow")?;
    let mut token = [id.as_slice(), &expires.to_be_bytes(), &mark].concat();
    token.extend(auth.opaque().known_browser_tag(&token, email)?);
    kept.push(token);
    let first = kept.len().saturating_sub(MAX_ACCOUNTS);
    let value: Vec<String> = kept
        .iter()
        .skip(first)
        .map(|token| URL_SAFE_NO_PAD.encode(token))
        .collect();
    let secure = config.session_cookie_secure();
    let name = if secure {
        HOST_COOKIE_NAME
    } else {
        COOKIE_NAME
    };
    let flag = if secure { "; Secure" } else { "" };
    Ok(HeaderValue::from_str(&format!(
        "{name}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl}{flag}",
        value.join(".")
    ))?)
}

/// The cookie as the browser sent it. The browser boundary has already dropped the unprefixed
/// name where the prefixed one is issued.
pub(super) fn presented(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            matches!(name, COOKIE_NAME | HOST_COOKIE_NAME).then_some(value)
        })
}

/// Well-formed tokens, never more than the server issues, so a long cookie costs nothing.
fn tokens(cookie: &str) -> impl Iterator<Item = Vec<u8>> {
    cookie
        .split('.')
        .take(MAX_ACCOUNTS)
        .filter_map(|token| URL_SAFE_NO_PAD.decode(token).ok())
        .filter(|token| token.len() == TOKEN_BYTES)
}

fn live(token: &[u8]) -> bool {
    token
        .get(ID_BYTES..EXPIRY_END)
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .is_some_and(|bytes| i64::from_be_bytes(bytes) > jiff::Timestamp::now().as_second())
}

/// The live token this server issued for exactly this email, if the browser holds one. Whether
/// the password has changed since is a separate question for the database.
fn genuine(auth: &AuthState, email: &str, client: &Client) -> Option<Vec<u8>> {
    tokens(client.known_browser()?).find(|token| is_genuine(auth, email, token))
}

/// Compared in constant time.
fn is_genuine(auth: &AuthState, email: &str, token: &[u8]) -> bool {
    token
        .split_at_checked(SIGNED_BYTES)
        .is_some_and(|(signed, tag)| auth.opaque().is_known_browser_tag(signed, email, tag))
        && live(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handlers::auth::tests::auth_state;

    const RECORD: &[u8] = b"registration record";

    fn returning(value: &HeaderValue) -> Result<Client> {
        let pair = value.to_str()?.split(';').next().context("pair")?;
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, format!("theme=dark; {pair}").parse()?);
        Ok(Client::of(&headers))
    }

    fn id(auth: &AuthState, email: &str, client: &Client) -> Option<Vec<u8>> {
        genuine(auth, email, client).map(|token| token.into_iter().take(ID_BYTES).collect())
    }

    #[test]
    fn a_browser_is_known_only_for_its_own_accounts_and_keeps_its_id() -> Result<()> {
        let auth = auth_state();
        let (a, b) = ("a@x.test", "b@x.test");
        let first = returning(&cookie(&auth, &Client::default(), a, RECORD)?)?;
        assert!(id(&auth, a, &first).is_some());
        assert_eq!(id(&auth, b, &first), None);
        // A second account in the same browser keeps the first one, and signing in again
        // keeps the budget instead of handing out a new one.
        let both = returning(&cookie(&auth, &first, b, RECORD)?)?;
        let again = returning(&cookie(&auth, &both, a, RECORD)?)?;
        assert_eq!(id(&auth, a, &first), id(&auth, a, &again));
        assert_eq!(id(&auth, b, &both), id(&auth, b, &again));
        // Another browser has another budget, and so has this one after a password change.
        let other = returning(&cookie(&auth, &Client::default(), a, RECORD)?)?;
        assert_ne!(id(&auth, a, &first), id(&auth, a, &other));
        let changed = returning(&cookie(&auth, &again, a, b"new record")?)?;
        assert_ne!(id(&auth, a, &again), id(&auth, a, &changed));
        assert!(id(&auth, a, &changed).is_some());
        Ok(())
    }

    #[test]
    fn forged_expired_and_malformed_cookies_are_ignored() -> Result<()> {
        let auth = auth_state();
        let email = "a@x.test";
        let issue = |expires: i64| -> Result<Vec<u8>> {
            let mark = [9u8; SIGNED_BYTES - EXPIRY_END];
            let mut token = [[7u8; ID_BYTES].as_slice(), &expires.to_be_bytes(), &mark].concat();
            token.extend(auth.opaque().known_browser_tag(&token, email)?);
            Ok(token)
        };
        let now = jiff::Timestamp::now().as_second();
        let known = |token: &[u8]| -> Result<bool> {
            let value = format!("{HOST_COOKIE_NAME}={}", URL_SAFE_NO_PAD.encode(token));
            Ok(genuine(&auth, email, &returning(&value.parse()?)?).is_some())
        };
        let valid = issue(now + 60)?;
        assert!(known(&valid)?);
        assert!(!known(&issue(now - 1)?)?);
        // No byte of ID, expiry, password mark or tag can be changed.
        for index in 0..valid.len() {
            let mut forged = valid.clone();
            if let Some(byte) = forged.get_mut(index) {
                *byte ^= 1;
            }
            assert!(!known(&forged)?, "byte {index}");
        }
        for value in ["A".repeat(4096), ".....".to_owned(), String::new()] {
            let header = HeaderValue::from_str(&format!("{HOST_COOKIE_NAME}={value}"))?;
            assert!(genuine(&auth, email, &returning(&header)?).is_none());
        }
        Ok(())
    }

    #[test]
    fn the_cookie_is_protected_and_keeps_only_the_latest_accounts() -> Result<()> {
        let auth = auth_state();
        let mut client = Client::default();
        let mut text = String::new();
        for index in 0..7 {
            let header = cookie(&auth, &client, &format!("user{index}@x.test"), RECORD)?;
            header.to_str()?.clone_into(&mut text);
            client = returning(&header)?;
        }
        assert!(text.starts_with("__Host-permesi_known="));
        assert!(text.contains("; HttpOnly; SameSite=Lax; ") && text.ends_with("; Secure"));
        assert!(genuine(&auth, "user1@x.test", &client).is_none());
        for index in 2..7 {
            assert!(genuine(&auth, &format!("user{index}@x.test"), &client).is_some());
        }
        let value = text.split(['=', ';']).nth(1).context("value")?;
        assert!(!format!("{client:?}").contains(value));
        Ok(())
    }
}
