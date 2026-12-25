//! Self-service password recovery: asking for a reset link and using one.
//!
//! Both pages are public and render the same for signed-in and signed-out browsers,
//! because a signed-in user who forgot the password cannot use the change form, which
//! asks for the current one. Neither page signs anyone in: a successful reset ends at
//! the ordinary sign-in, which still asks for the account's second factor.
//!
//! The pages never say whether an address has an account. Asking for a link shows one
//! acknowledgement for every accepted request, and failures use fixed copy instead of
//! server text, so nothing on screen can be read as an answer about a specific account.
//! Each page exposes its coarse state as `data-state` on its root element; the values
//! name the step only and carry no account or token data.
//!
//! Password reset is a server setting. When it is off, sign-in does not link here and
//! `/forgot-password` says so instead of acknowledging a request nobody will answer.
//!
//! Flow Overview: `/forgot-password` posts the typed address once per press and
//! acknowledges. The mailed link opens `/reset-password` with its token in the URL
//! fragment; that page moves the token into memory, removes the fragment and sends
//! nothing until the user confirms a new password.

mod forgot;
mod new_password;
mod reset;

pub(crate) use forgot::ForgotPasswordPage;
pub(crate) use reset::ResetPasswordPage;

use crate::{app_lib::AppError, features::auth::client};
use leptos::prelude::*;

/// Whether this server offers password reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResetOffer {
    /// The server has not answered yet.
    Checking,
    /// Offered, or the server predates the setting and may offer it.
    Available,
    /// The setting could not be read, so neither offering nor refusing would be honest.
    Unknown,
    /// The server says password reset is switched off.
    Off,
}

/// Reads the server's setting for the calling component, and again when the returned
/// callback runs. Sign-in never waits for it.
pub(crate) fn use_reset_offer() -> (Signal<ResetOffer>, Callback<()>) {
    let settings = LocalResource::new(client::auth_settings);
    let offer = Signal::derive(move || match settings.get() {
        None => ResetOffer::Checking,
        Some(Ok(settings)) if settings.password_reset_enabled => ResetOffer::Available,
        Some(Ok(_)) => ResetOffer::Off,
        Some(Err(AppError::Http { status: 404, .. })) => ResetOffer::Available,
        Some(Err(_)) => ResetOffer::Unknown,
    });
    (offer, Callback::new(move |()| settings.refetch()))
}

/// Page title shared by both recovery pages.
const HEADING: &str = "text-2xl font-semibold text-gray-900 dark:text-white";
/// Supporting sentence under the title.
const LEAD: &str = "mt-2 text-sm text-gray-600 dark:text-gray-300";
/// Visible label above a recovery form field.
const LABEL: &str = "block mb-2 text-sm font-medium text-gray-900 dark:text-white";
/// Text input shared by both recovery forms. The border and placeholder are dark enough
/// to read against the field and the page in both themes. Keyboard focus is an explicit
/// outline, not a shadow ring, so it replaces the browser's default colour and is still
/// drawn when the system forces its own colours.
const INPUT: &str = "bg-gray-50 border border-gray-500 text-gray-900 text-sm rounded-lg placeholder-gray-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 block w-full p-2.5 dark:bg-gray-700 dark:border-gray-400 dark:placeholder-gray-300 dark:text-white dark:focus-visible:outline-blue-400";
/// Standalone text link; the vertical padding gives it a touch-sized target.
const TEXT_LINK: &str = "inline-block cursor-pointer rounded py-3 text-sm font-medium text-blue-600 hover:text-blue-800 hover:underline focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-blue-400 dark:hover:text-blue-300";
