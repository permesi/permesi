//! Signing in with an account at an outside provider, today Google.
//!
//! An operator enters the registration of this instance at the provider. A person who already has
//! an account connects it to theirs while signed in, and can use it to sign in from then on. It
//! never creates an account and never matches one by email address: whoever controls an address
//! at the provider would otherwise take over the account that uses the same one here.
//!
//! Flow Overview:
//! 1) `login` or `connect` starts a round trip: one row in `provider_exchanges`, a cookie for this
//!    browser, and the address at the provider the browser goes to (`OpenID` Connect
//!    authorization code flow with PKCE).
//! 2) The provider sends the browser to `callback`. Cookie, state and issuer have to match the
//!    row, which is consumed before anything else happens.
//! 3) The server exchanges the code for an ID token and validates its claims.
//! 4) One transaction locks the account, the connection and the provider's settings, and issues
//!    the session or stores the connection.
//!
//! Security boundary: the provider confirms the first factor only. A second factor of this account
//! is still asked for, and the session never counts as a recent sign-in, so taking over the
//! outside account is not enough to change a password, a factor or an application. The browser
//! learns nothing but one of a few fixed results.

pub(crate) mod admin;
pub(crate) mod connect;
mod exchange;
mod google;
pub(crate) mod login;
mod settings;

use crate::cli::globals::GlobalArgs;
use anyhow::{Context, Result, ensure};
use axum::{
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CACHE_CONTROL, LOCATION, REFERRER_POLICY, SET_COOKIE},
    },
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use utoipa::ToSchema;

/// A supported provider. Its name is part of addresses and stored rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Provider {
    Google,
}

impl Provider {
    pub(super) const ALL: [Self; 1] = [Self::Google];

    /// Stable value in the database.
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Google => "google",
        }
    }

    const fn method(self) -> super::activity::Method {
        match self {
            Self::Google => super::activity::Method::Google,
        }
    }
}

/// Limits of a round trip, validated by the command line and again here.
#[derive(Clone, Copy, Debug)]
pub struct Settings {
    timeout: Duration,
    ttl_seconds: i64,
}

impl Settings {
    /// Reads and validates the limits.
    pub(crate) fn from_matches(matches: &clap::ArgMatches) -> Result<Self> {
        let timeout = matches
            .get_one::<u64>("provider-timeout-seconds")
            .context("--provider-timeout-seconds is missing")?;
        let ttl = matches
            .get_one::<i64>("provider-login-ttl-seconds")
            .context("--provider-login-ttl-seconds is missing")?;
        Self::new(*timeout, *ttl)
    }

    fn new(timeout_seconds: u64, ttl_seconds: i64) -> Result<Self> {
        ensure!(
            (1..=10).contains(&timeout_seconds) && (60..=3600).contains(&ttl_seconds),
            "invalid limits for signing in with a provider"
        );
        Ok(Self {
            timeout: Duration::from_secs(timeout_seconds),
            ttl_seconds,
        })
    }

    /// The defaults of the command line.
    pub(crate) const fn defaults() -> Self {
        Self {
            timeout: Duration::from_secs(crate::cli::commands::DEFAULT_PROVIDER_TIMEOUT_SECONDS),
            ttl_seconds: crate::cli::commands::DEFAULT_PROVIDER_LOGIN_TTL_SECONDS,
        }
    }
}

/// What every replica needs to talk to the providers. It holds no provider secret.
pub(crate) struct Providers {
    issuer: String,
    settings: Settings,
    google: google::Google,
    globals: GlobalArgs,
    subject_key: super::SubjectKey,
}

impl Providers {
    /// `issuer` is the validated HTTPS origin of this instance, where the provider returns to.
    pub(crate) fn new(
        issuer: String,
        settings: Settings,
        globals: GlobalArgs,
        subject_key: super::SubjectKey,
    ) -> Result<Self> {
        Ok(Self {
            issuer,
            google: google::Google::new(settings.timeout)?,
            settings,
            globals,
            subject_key,
        })
    }

    /// Talks to a stand-in for Google at `token_url`.
    #[cfg(test)]
    pub(crate) fn for_tests(globals: GlobalArgs, token_url: String) -> Result<Self> {
        let mut providers = Self::new(
            "https://issuer.test".to_owned(),
            Settings::new(1, 600)?,
            globals,
            super::SubjectKey::derive(&[9; 32])?,
        )?;
        providers.google = google::Google::for_tests(token_url)?;
        Ok(providers)
    }

    /// The return address that has to be registered at the provider, character by character.
    fn redirect_uri(&self, provider: Provider) -> String {
        format!(
            "{}/v1/auth/provider/{}/callback",
            self.issuer,
            provider.name()
        )
    }
}

/// Where the browser goes next.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ProviderRedirect {
    /// Address of the provider's sign-in page.
    url: String,
}

/// Sends the address and the cookie that binds the round trip to this browser.
fn started(started: exchange::Started) -> Response {
    let mut response = axum::Json(ProviderRedirect { url: started.url }).into_response();
    response.headers_mut().insert(SET_COOKIE, started.cookie);
    private(response)
}

/// The result of a round trip, as the page reads it from its address. A stranger learns from none
/// of them whether an account exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    /// The person declined at the provider.
    Cancelled,
    /// Nobody can sign in with this outside account.
    NotConnected,
    /// Another account here already uses it.
    Taken,
    /// The password is needed again before connecting.
    Reauthenticate,
    /// The account must set up a second factor first, which needs its own password or passkey.
    PasswordNeeded,
    /// The round trip is not valid, or no longer.
    Failed,
    /// The provider, `OpenBao` or the database did not answer, or a limit was reached.
    Unavailable,
}

impl Failure {
    const fn code(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::NotConnected => "not_connected",
            Self::Taken => "taken",
            Self::Reauthenticate => "reauthenticate",
            Self::PasswordNeeded => "password_needed",
            Self::Failed => "failed",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Keeps a dependency's error out of the browser; its cause was logged without values.
fn unavailable(step: &str, error: &dyn std::fmt::Display) -> Failure {
    tracing::error!("Sign-in provider: failed to {step}: {error}");
    Failure::Unavailable
}

/// Sends the browser back to one of the two fixed pages and drops the round trip's cookie.
fn back_to(
    config: &super::AuthConfig,
    purpose: exchange::Purpose,
    result: Result<(), Failure>,
) -> Response {
    let page = match purpose {
        exchange::Purpose::Login => "/login",
        exchange::Purpose::Connect => "/account/security",
    };
    let query = match result {
        Ok(()) => "provider=done".to_owned(),
        Err(failure) => format!("provider_error={}", failure.code()),
    };
    let location = format!("{}{page}?{query}", config.frontend_origin());
    let Ok(location) = HeaderValue::from_str(&location) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert(LOCATION, location);
    if let Ok(cookie) = exchange::clear_cookie(config) {
        headers.append(SET_COOKIE, cookie);
    }
    private((StatusCode::SEE_OTHER, headers).into_response())
}

/// Codes and states must stay out of caches and of the `Referer` header.
fn private(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}
