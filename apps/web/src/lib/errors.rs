//! Shared error type for frontend network and config failures. It keeps error
//! handling consistent across features without exposing sensitive payloads, and
//! the enum stays lightweight for reactive UI state.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Uniform error type surfaced by API helpers and route actions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AppError {
    Config(String),
    Network(String),
    Timeout(String),
    /// Non-success HTTP response. `code` is the API's stable error code when the
    /// body was the JSON error envelope; branch on it rather than on `message`.
    Http {
        status: u16,
        code: Option<String>,
        message: String,
    },
    /// The server refuses attempts for a while.
    Throttled(Wait),
    /// The visitor has to pass the human check first.
    Challenged(Challenge),
    Parse(String),
    Serialization(String),
}

/// The human check the server asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    /// The server did not accept the token it got.
    pub refused: bool,
    pub widget: Option<ChallengeWidget>,
}

/// What the page has to show so that it gets a token the server accepts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum ChallengeWidget {
    /// The widget of Cloudflare.
    Turnstile { site_key: String },
    /// A puzzle that the browser solves by itself.
    ProofOfWork { puzzle: String, parts: u8, bits: u8 },
}

/// How long the server refuses attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wait {
    pub seconds: u32,
    /// The caller's whole network is over its limit, which an operator can raise.
    pub raisable: bool,
}

impl fmt::Display for AppError {
    /// Formats user-facing error strings for alerts and logs.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::Config(message) => write!(formatter, "Config error: {message}"),
            AppError::Network(message) => write!(formatter, "Network error: {message}"),
            AppError::Timeout(message) => write!(formatter, "Timeout: {message}"),
            // Branch on the stable API code, never on message text.
            AppError::Http {
                code: Some(code), ..
            } if code == "rate_limited" => {
                formatter.write_str("Too many attempts. Please wait a moment and try again.")
            }
            AppError::Http {
                status, message, ..
            } => {
                write!(formatter, "Request failed ({status}): {message}")
            }
            AppError::Throttled(Wait { seconds, .. }) => write!(
                formatter,
                "Too many attempts. Try again in {}.",
                countdown(f64::from(*seconds))
            ),
            AppError::Challenged(_) => {
                formatter.write_str("Confirm that you are human to continue.")
            }
            AppError::Parse(message) => write!(formatter, "Response error: {message}"),
            AppError::Serialization(message) => {
                write!(formatter, "Request error: {message}")
            }
        }
    }
}

impl AppError {
    /// What the server asked to wait. Forms keep their buttons disabled meanwhile.
    #[must_use]
    pub fn wait(&self) -> Option<Wait> {
        match self {
            Self::Throttled(wait) => Some(*wait),
            _ => None,
        }
    }

    /// The human check the visitor has to pass first.
    #[must_use]
    pub fn challenge(&self) -> Option<&Challenge> {
        match self {
            Self::Challenged(challenge) => Some(challenge),
            _ => None,
        }
    }

    /// Says what a visitor can do when a signup was not accepted.
    #[must_use]
    pub fn signup_message(&self) -> String {
        match self {
            Self::Config(message) => message.clone(),
            Self::Http {
                code: Some(code), ..
            } if code == "challenge_unavailable" => {
                "The check that you are human is not available right now. Please try again in a moment."
                    .to_owned()
            }
            Self::Http { status: 403, .. } => {
                "Signup is closed on this server, or not open for this email address.".to_owned()
            }
            // The limit can be the day's, so "in a moment" would send people into it again.
            Self::Http { status: 429, .. } => {
                "Too many signups for this address or from your network. Please try again later, or from another network."
                    .to_owned()
            }
            Self::Http {
                status: 500..=599, ..
            } => {
                "Signup is not available right now. Please try again later.".to_owned()
            }
            _ => self.to_string(),
        }
    }

    /// Returns a human-friendly message for personal account surfaces, hiding raw HTTP
    /// status codes, proxy HTML, and internal server failure details while preserving
    /// actionable validation feedback from 4xx responses.
    #[must_use]
    pub fn friendly_message(&self, fallback: &str) -> String {
        match self {
            Self::Http { status: 401, .. } => {
                "Your session expired. Please sign in again.".to_owned()
            }
            Self::Http {
                code: Some(code), ..
            } if code == "avatar_uploads_blocked" => {
                "Photo uploads are blocked for this account.".to_owned()
            }
            Self::Http {
                code: Some(code), ..
            } if code == "avatar_image_blocked" => {
                "This photo can't be used here. Please choose a different one.".to_owned()
            }
            Self::Http { status: 403, .. } => {
                "You do not have permission to perform this action.".to_owned()
            }
            Self::Http {
                status: 429,
                message,
                ..
            } => clean_client_message(message).unwrap_or_else(|| {
                "Too many attempts. Please wait a moment and try again.".to_owned()
            }),
            Self::Http {
                code: Some(code), ..
            } if code == "avatar_storage_unavailable" => {
                "Avatar uploads are currently unavailable. You can still configure and publish your public profile.".to_owned()
            }
            Self::Http {
                code: Some(code), ..
            } if code == "user_images_disabled" => {
                "Photos are turned off on this server right now. Please try again later.".to_owned()
            }
            Self::Http {
                code: Some(code), ..
            } if code == "rate_limited" => {
                "Too many attempts. Please wait a moment and try again.".to_owned()
            }
            Self::Http {
                status: 400..=499,
                message,
                ..
            } => clean_client_message(message).unwrap_or_else(|| fallback.to_owned()),
            Self::Timeout(_) => {
                "The request took too long. Check your connection and try again.".to_owned()
            }
            Self::Network(_) => {
                "Unable to reach Permesi right now. Check your connection and try again.".to_owned()
            }
            Self::Throttled(_) | Self::Challenged(_) => self.to_string(),
            Self::Http { .. } | Self::Config(_) | Self::Parse(_) | Self::Serialization(_) => {
                fallback.to_owned()
            }
        }
    }
}

/// Remaining seconds as `29:41`, or `3:29:41` from an hour on.
#[must_use]
pub fn countdown(seconds: f64) -> String {
    let (hours, rest) = ((seconds / 3600.0).floor(), seconds % 3600.0);
    let (minutes, seconds) = ((rest / 60.0).floor(), (rest % 60.0).floor());
    if hours > 0.0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes}:{seconds:02}")
    }
}

fn clean_client_message(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('<')
        || trimmed.starts_with('{')
        || trimmed.eq_ignore_ascii_case("Request failed.")
        || trimmed.eq_ignore_ascii_case("Internal server error.")
    {
        return None;
    }
    Some(trimmed.to_owned())
}

impl std::error::Error for AppError {}

#[cfg(test)]
mod tests {
    use super::AppError;

    #[test]
    fn countdown_reads_like_a_clock() {
        for (seconds, expected) in [
            (0, "0:00"),
            (9, "0:09"),
            (1781, "29:41"),
            (3600, "1:00:00"),
            (14_400 - 1, "3:59:59"),
        ] {
            assert_eq!(super::countdown(f64::from(seconds)), expected);
        }
        let wait = super::Wait {
            seconds: 1781,
            raisable: true,
        };
        let error = AppError::Throttled(wait);
        assert_eq!(error.wait(), Some(wait));
        for message in [error.signup_message(), error.friendly_message("fallback")] {
            assert_eq!(message, "Too many attempts. Try again in 29:41.");
        }
    }

    #[test]
    fn signup_message_says_what_a_person_can_do() {
        for (status, expected) in [
            (403, "not open for this email address"),
            (429, "another network"),
            (502, "not available right now"),
            (503, "not available right now"),
        ] {
            for code in [None, Some("rate_limited".to_owned())] {
                let message = AppError::Http {
                    status,
                    code,
                    message: "Rate limited".to_owned(),
                }
                .signup_message();
                assert!(message.contains(expected), "{status}: {message}");
                assert!(!message.contains("Rate limited"), "{status}: {message}");
            }
        }
    }

    #[test]
    fn friendly_message_hides_raw_5xx_and_network_errors_while_keeping_4xx_validation() {
        let server_err = AppError::Http {
            status: 500,
            code: Some("internal_error".to_owned()),
            message: "Internal server error.".to_owned(),
        };
        assert_eq!(
            server_err.friendly_message("Could not load settings."),
            "Could not load settings."
        );
        assert!(
            !server_err
                .friendly_message("Could not load settings.")
                .contains("500")
        );

        let validation_err = AppError::Http {
            status: 409,
            code: None,
            message: "That username is unavailable. Choose another handle.".to_owned(),
        };
        assert_eq!(
            validation_err.friendly_message("Could not save."),
            "That username is unavailable. Choose another handle."
        );

        let html_err = AppError::Http {
            status: 400,
            code: None,
            message: "<html><body>Bad Request</body></html>".to_owned(),
        };
        assert_eq!(
            html_err.friendly_message("Could not save."),
            "Could not save."
        );

        let timeout = AppError::Timeout("aborted".to_owned());
        assert!(timeout.friendly_message("Fallback").contains("try again"));

        let rename_cooldown = AppError::Http {
            status: 429,
            code: Some("rate_limited".to_owned()),
            message: "You can change your username once every 24 hours.".to_owned(),
        };
        assert_eq!(
            rename_cooldown.friendly_message("Fallback"),
            "You can change your username once every 24 hours."
        );

        let generic_rate_limit = AppError::Http {
            status: 429,
            code: Some("rate_limited".to_owned()),
            message: "Request failed.".to_owned(),
        };
        assert_eq!(
            generic_rate_limit.friendly_message("Fallback"),
            "Too many attempts. Please wait a moment and try again."
        );

        let storage_disabled = AppError::Http {
            status: 503,
            code: Some("avatar_storage_unavailable".to_owned()),
            message: "Avatar uploads are unavailable because object storage is not configured."
                .to_owned(),
        };
        assert!(
            storage_disabled
                .friendly_message("Fallback")
                .contains("still configure and publish your public profile")
        );
    }
}
