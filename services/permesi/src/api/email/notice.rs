//! What a security notice says.
//!
//! A notice tells the owner of an account that something about its security changed, so that they
//! can react when it was not them. It proves nothing: it has no token, and its link only opens the
//! security settings, where they sign in as usual. The queue keeps the notice sealed, as text in
//! front of that link.

use anyhow::{Context, Result, bail};
use std::borrow::Cow;

/// A change that the owner of the account shall hear about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Notice {
    /// One of their passkeys opens the admin pages from now on.
    PasskeyTrusted,
    /// One of their passkeys no longer opens the admin pages.
    PasskeyUntrusted,
    /// An account without a password got its first passkey, on the word of its provider alone.
    PasskeyAdded,
    /// They, or somebody in their session, can now sign in with this provider.
    ProviderConnected(Cow<'static, str>),
    ProviderDisconnected(Cow<'static, str>),
}

/// The words of one mail around its link.
pub(super) struct Text {
    pub subject: String,
    /// Stands before the link, for mails that report something.
    pub intro: Option<String>,
    pub action: &'static str,
    pub closing: &'static str,
}

impl Notice {
    /// The text the queue seals. Names come from the server's own list of providers.
    pub(crate) fn with_link(&self, link: &str) -> String {
        let (kind, name) = match self {
            Self::PasskeyTrusted => ("passkey_trusted", ""),
            Self::PasskeyUntrusted => ("passkey_untrusted", ""),
            Self::PasskeyAdded => ("passkey_added", ""),
            Self::ProviderConnected(name) => ("provider_connected", name.as_ref()),
            Self::ProviderDisconnected(name) => ("provider_disconnected", name.as_ref()),
        };
        format!("{kind}\n{name}\n{link}")
    }

    /// Splits an opened text into the notice and its link.
    ///
    /// # Errors
    /// Returns an error for a text that no version of [`Notice::with_link`] made.
    pub(super) fn open(sealed: &str) -> Result<(Self, &str)> {
        let mut lines = sealed.splitn(3, '\n');
        let mut next = || lines.next().context("invalid security notice");
        let (kind, name, link) = (next()?, next()?, next()?);
        let name = || Cow::Owned(name.to_owned());
        let notice = match kind {
            "passkey_trusted" => Self::PasskeyTrusted,
            "passkey_untrusted" => Self::PasskeyUntrusted,
            "passkey_added" => Self::PasskeyAdded,
            "provider_connected" => Self::ProviderConnected(name()),
            "provider_disconnected" => Self::ProviderDisconnected(name()),
            _ => bail!("invalid security notice"),
        };
        Ok((notice, link))
    }

    pub(super) fn text(&self) -> Text {
        let (subject, intro) = match self {
            Self::PasskeyTrusted => (
                "A passkey now opens the Permesi admin pages".to_owned(),
                "One of the passkeys of your Permesi account now opens the admin pages.".to_owned(),
            ),
            Self::PasskeyUntrusted => (
                "A passkey no longer opens the Permesi admin pages".to_owned(),
                "One of the passkeys of your Permesi account no longer opens the admin pages. It still signs you in.".to_owned(),
            ),
            Self::PasskeyAdded => (
                "Your Permesi account has its first passkey".to_owned(),
                "A passkey was added to your Permesi account. It can confirm changes to your account from now on.".to_owned(),
            ),
            Self::ProviderConnected(name) => (
                format!("{name} was connected to your Permesi account"),
                format!("You can now sign in to your Permesi account with {name}."),
            ),
            Self::ProviderDisconnected(name) => (
                format!("{name} was disconnected from your Permesi account"),
                format!("You can no longer sign in to your Permesi account with {name}."),
            ),
        };
        Text {
            subject,
            intro: Some(intro),
            action: "Check your security settings",
            closing: match self {
                Self::PasskeyAdded => {
                    "If this was not you, remove the passkey and sign out everywhere."
                }
                _ => "If this was not you, change your password and sign out everywhere.",
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Notice;
    use anyhow::Result;

    #[test]
    fn notice_survives_the_queue_and_refuses_other_texts() -> Result<()> {
        let link = "https://frontend.test/account/security";
        for notice in [
            Notice::PasskeyTrusted,
            Notice::PasskeyUntrusted,
            Notice::PasskeyAdded,
            Notice::ProviderConnected("Google".into()),
            Notice::ProviderDisconnected("Google".into()),
        ] {
            let sealed = notice.with_link(link);
            assert_eq!(Notice::open(&sealed)?, (notice, link));
        }
        for wrong in ["", link, "unknown\n\nhttps://frontend.test"] {
            assert!(Notice::open(wrong).is_err(), "{wrong:?}");
        }
        Ok(())
    }
}
