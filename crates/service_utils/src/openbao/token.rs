//! The service's own OpenBao token, shared by everything that calls OpenBao.
//!
//! A login issues a token with a maximum age. When the service logs in again while it
//! runs, every part of it has to use the new token from then on, so all of them hold this
//! handle instead of a copy of the text. It is empty in Agent mode, where the Agent adds
//! its own token.

use secrecy::{ExposeSecret, SecretString};
use std::sync::{Arc, PoisonError, RwLock};

/// A handle on the current token; clones share it. `Debug` never shows the token.
#[derive(Clone, Default)]
pub struct ServiceToken(Arc<RwLock<SecretString>>);

impl ServiceToken {
    /// The token to send now. Read it again for every request instead of keeping it.
    #[must_use]
    pub fn current(&self) -> SecretString {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether there is no token of its own, as in Agent mode.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.current().expose_secret().is_empty()
    }

    /// Give every holder of this handle another token.
    pub(crate) fn replace(&self, token: SecretString) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = token;
    }
}

impl From<SecretString> for ServiceToken {
    fn from(token: SecretString) -> Self {
        Self(Arc::new(RwLock::new(token)))
    }
}

impl std::fmt::Debug for ServiceToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ServiceToken(***)")
    }
}
