//! Browsers that already completed a sign-in, and what their password attempts count against.
//!
//! Each network has its own share of an account's password attempts, but an attacker with many
//! networks can still use up the total and keep the owner out. A browser that has signed in to
//! the account before therefore gets a budget no stranger can reach.
//!
//! Flow Overview:
//! 1) Whenever a full session is issued, after any second factor, the browser also gets a
//!    cookie with a random ID and an expiry, authenticated together with the account's email.
//!    It holds one such token for each of the last few accounts used in that browser.
//! 2) A password start checks the cookie before any lookup. A token for the submitted email
//!    selects the browser's own budget. Anything else (absent, expired, forged, or for another
//!    account) silently takes the ordinary path, so the answer reveals nothing about either.
//! 3) The next sign-in renews the expiry and keeps the ID, and logout leaves the cookie alone.
//!
//! The cookie is no credential: it signs nobody in and skips neither password nor second
//! factor. A stolen one buys a thief the few guesses per window that a new network gives anyway.
//! Nothing is stored for it, so all known browsers of an account share a second total: somebody
//! who once had the password could otherwise collect cookies and multiply their guesses.

use super::{rate_limit::client_subject, state::AuthState, utils::Client};
use anyhow::{Context, Result};
use axum::http::{HeaderMap, HeaderValue, header::COOKIE};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sqlx::PgConnection;
use uuid::Uuid;

const COOKIE_NAME: &str = "permesi_known";
const HOST_COOKIE_NAME: &str = "__Host-permesi_known";
/// Accounts one browser is remembered for; the oldest is forgotten first.
const MAX_ACCOUNTS: usize = 5;
const ID_BYTES: usize = 16;
/// Random ID, expiry in Unix seconds, and the tag over both and the email.
const TOKEN_BYTES: usize = ID_BYTES + 8 + 32;

/// Whose budget a password attempt on an account counts against. Subjects contain a space and
/// an email never does, so no chosen email can name another client's budget.
pub(crate) struct Guesser {
    /// This client's own share, also used to count its unfinished sign-ins.
    pub(super) share: String,
    /// Everybody who has to share a total with this client.
    pub(super) total: String,
}

/// Decides the budget from the verified address and the cookie alone, without a lookup.
pub(crate) fn guesser(auth: &AuthState, email: &str, client: &Client) -> Guesser {
    let known = client
        .known_browser()
        .and_then(|cookie| tokens(cookie).find_map(|token| recognize(auth, email, &token)));
    match known {
        Some(id) => Guesser {
            share: format!("browser:{} {email}", URL_SAFE_NO_PAD.encode(id)),
            total: format!("browsers {email}"),
        },
        None => Guesser {
            share: format!("{} {email}", client_subject(client.ip())),
            total: email.to_owned(),
        },
    }
}

/// Builds the cookie that remembers this browser for `user`. Call only where a full session is
/// issued, on its transaction, so a half-finished sign-in is never remembered. Send it after
/// the session cookie: simple clients read only the first one.
pub(super) async fn remember(
    connection: &mut PgConnection,
    auth: &AuthState,
    client: &Client,
    user: Uuid,
) -> Result<HeaderValue> {
    let email: String = sqlx::query_scalar("SELECT email::text FROM users WHERE id=$1")
        .bind(user)
        .fetch_one(connection)
        .await?;
    cookie(auth, client, &email)
}

fn cookie(auth: &AuthState, client: &Client, email: &str) -> Result<HeaderValue> {
    let config = auth.config();
    let ttl = config.known_browser_ttl_seconds();
    let mut id = None;
    let mut kept = Vec::new();
    for token in client.known_browser().into_iter().flat_map(tokens) {
        // Keeping the ID keeps the budget: signing in again never hands out a fresh one.
        match recognize(auth, email, &token) {
            Some(known) => id = Some(known),
            None if live(&token) => kept.push(token),
            None => {}
        }
    }
    let id = if let Some(id) = id {
        id
    } else {
        let mut fresh = [0u8; ID_BYTES];
        getrandom::fill(&mut fresh).map_err(|_| anyhow::anyhow!("no randomness"))?;
        fresh
    };
    let expires = jiff::Timestamp::now()
        .as_second()
        .checked_add(ttl)
        .context("known browser lifetime overflow")?;
    let mut token = [id.as_slice(), &expires.to_be_bytes()].concat();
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
        .get(ID_BYTES..ID_BYTES + 8)
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .is_some_and(|bytes| i64::from_be_bytes(bytes) > jiff::Timestamp::now().as_second())
}

/// The browser's ID if this server issued the token for exactly this email and it is still
/// live. Compared in constant time.
fn recognize(auth: &AuthState, email: &str, token: &[u8]) -> Option<[u8; ID_BYTES]> {
    let (signed, tag) = token.split_at_checked(ID_BYTES + 8)?;
    let genuine = auth.opaque().is_known_browser_tag(signed, email, tag);
    (genuine && live(token))
        .then(|| signed.get(..ID_BYTES)?.try_into().ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handlers::auth::tests::auth_state;

    fn returning(value: &HeaderValue) -> Result<Client> {
        let pair = value.to_str()?.split(';').next().context("pair")?;
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, format!("theme=dark; {pair}").parse()?);
        headers.insert("x-permesi-client-ip", "203.0.113.9".parse()?);
        Ok(Client::of(&headers))
    }

    fn share(auth: &AuthState, email: &str, client: &Client) -> String {
        guesser(auth, email, client).share
    }

    #[test]
    fn a_known_browser_has_its_own_budget_only_for_its_own_accounts() -> Result<()> {
        let auth = auth_state();
        let network = "203.0.113.9/32 b@x.test";
        let first = returning(&cookie(&auth, &Client::default(), "a@x.test")?)?;
        assert!(share(&auth, "a@x.test", &first).starts_with("browser:"));
        let stranger = Client::at("203.0.113.9");
        assert_eq!(
            share(&auth, "b@x.test", &first),
            share(&auth, "b@x.test", &stranger)
        );
        assert_ne!(network, share(&auth, "a@x.test", &first));
        assert_eq!(guesser(&auth, "b@x.test", &first).total, "b@x.test");
        assert_eq!(
            guesser(&auth, "a@x.test", &first).total,
            "browsers a@x.test"
        );

        // A second account in the same browser keeps the first one, and signing in again
        // keeps the budget instead of handing out a new one.
        let both = returning(&cookie(&auth, &first, "b@x.test")?)?;
        let again = returning(&cookie(&auth, &both, "a@x.test")?)?;
        assert_eq!(
            share(&auth, "a@x.test", &first),
            share(&auth, "a@x.test", &again)
        );
        assert!(share(&auth, "b@x.test", &again).starts_with("browser:"));
        // Another browser of the same account has another budget under the same total.
        let other = returning(&cookie(&auth, &Client::default(), "a@x.test")?)?;
        assert_ne!(
            share(&auth, "a@x.test", &first),
            share(&auth, "a@x.test", &other)
        );
        Ok(())
    }

    #[test]
    fn forged_expired_and_malformed_cookies_count_as_a_stranger() -> Result<()> {
        let auth = auth_state();
        let email = "a@x.test";
        let stranger = share(&auth, email, &Client::at("203.0.113.9"));
        let expired = {
            let past = jiff::Timestamp::now().as_second() - 1;
            let mut token = [[7u8; ID_BYTES].as_slice(), &past.to_be_bytes()].concat();
            token.extend(auth.opaque().known_browser_tag(&token, email)?);
            token
        };
        // The same token with a later expiry, but the old tag.
        let mut extended = expired.clone();
        if let Some(byte) = extended.get_mut(ID_BYTES + 4) {
            *byte = 0xff;
        }
        for value in [
            URL_SAFE_NO_PAD.encode(&expired),
            URL_SAFE_NO_PAD.encode(&extended),
            URL_SAFE_NO_PAD.encode([0u8; TOKEN_BYTES]),
            "A".repeat(4096),
            ".....".to_owned(),
            String::new(),
        ] {
            let header = HeaderValue::from_str(&format!("{HOST_COOKIE_NAME}={value}"))?;
            assert_eq!(
                share(&auth, email, &returning(&header)?),
                stranger,
                "{value}"
            );
        }
        Ok(())
    }

    #[test]
    fn the_cookie_is_protected_and_keeps_only_the_latest_accounts() -> Result<()> {
        let auth = auth_state();
        let mut client = Client::default();
        let mut text = String::new();
        for index in 0..7 {
            let header = cookie(&auth, &client, &format!("user{index}@x.test"))?;
            header.to_str()?.clone_into(&mut text);
            client = returning(&header)?;
        }
        assert!(text.starts_with("__Host-permesi_known="));
        assert!(text.contains("; HttpOnly; SameSite=Lax; ") && text.ends_with("; Secure"));
        assert!(!share(&auth, "user1@x.test", &client).starts_with("browser:"));
        for index in 2..7 {
            assert!(share(&auth, &format!("user{index}@x.test"), &client).starts_with("browser:"));
        }
        assert!(!format!("{client:?}").contains(text.split(['=', ';']).nth(1).context("value")?));
        Ok(())
    }
}
