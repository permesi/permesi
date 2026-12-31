//! The outside providers people can sign in with: one file and one icon for each.
//!
//! To add one, copy the file of a similar provider, put its icon beside it, and add its name to the
//! [`catalog!`] list below. Nothing else knows a provider by name: the sign-in page, the security
//! page, the operators' list with its instructions, the activity records and the API all read this
//! list, and the tests at the end and in `auth/tests/providers.rs` run every entry through a complete
//! sign-in and every refusal.
//!
//! An entry holds facts and no code, so it cannot weaken a check. The rules are in `oidc.rs`,
//! `user_endpoint.rs` and `wire.rs`. A provider that needs something they don't do gets it there,
//! as an option that says what it means for security. Names and addresses come from the provider's
//! own documentation; never change the issuer of an entry that is in use, because people are
//! connected by an identifier that only this issuer guarantees.
//!
//! Flow Overview:
//! 1. Ask for identity alone on connections and when no entry decision needs email.
//! 2. Read proof only from the selected source for that identity. A verified address may
//!    support public signup. Only a host can also vouch for a listed address or company.

use serde::Serialize;
use uuid::Uuid;

/// Declares the modules and collects their entries, in the order people see them.
macro_rules! catalog {
    ($($module:ident),+ $(,)?) => {
        $(mod $module;)+
        static ALL: &[Description<'static>] = &[$($module::PROVIDER),+];
    };
}

catalog!(google, microsoft, github, gitlab, discord, permesi);

/// One provider. The catalog writes these facts in the code; for an added server they come from its
/// row, so the checks are the same.
#[derive(Clone, Copy)]
pub(super) struct Description<'a> {
    /// Part of addresses and stored rows; it never changes. Lowercase letters, digits and `_`.
    pub(super) id: &'a str,
    /// The name people know.
    pub(super) name: &'a str,
    /// What it is and whom it is for, in a sentence or two for operators.
    pub(super) summary: &'static str,
    /// How to register this server there, one action for each step. The page shows the return
    /// address and the fields for the client ID and secret beside it.
    pub(super) setup: &'static [&'static str],
    /// Where the registration starts. None when every server has its own.
    pub(super) console: Option<&'static str>,
    /// The file beside the entry: a square SVG that looks right on white.
    pub(super) icon: &'static str,
    pub(super) server: Server<'a>,
    pub(super) identity: Identity,
    /// Whether every answer names its issuer (RFC 9207). Only with `true` is a missing one refused;
    /// a wrong one always is.
    pub(super) names_issuer: bool,
    /// Whether the provider documents `prompt=select_account`, which always lets the person choose
    /// the account instead of silently taking the one they used last.
    pub(super) choose_account: bool,
    /// Only people with such an address can come in without registering here first.
    pub(super) answers_for: AnswersFor<'a>,
}

/// The most an address can authorize. Use `Nobody` when no proof was requested.
#[derive(Clone, Copy)]
pub(super) enum AnswersFor<'a> {
    Nobody,
    /// The provider checked the address. It can never establish membership or satisfy a rule.
    Verified(Proof),
    /// Its own domains, and those of companies whose accounts it manages: it names the company in the
    /// claim `hd`.
    Hosted {
        own: &'static [&'static str],
    },
    /// The domains that operators entered for an added server, exactly these. An address in one of
    /// them belongs to the company behind the server.
    Domains {
        domains: &'a [String],
        proof: Claim,
        /// Asked only if the ID token has no address at all.
        userinfo: Option<&'a str>,
    },
}

/// The claim that has to be `true` beside the address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Claim {
    /// `email_verified`.
    Verified,
    /// `xms_edov`, from the tenants of Microsoft: their address alone proves nothing.
    DomainOwner,
}

/// Which evidence must accompany the address for an unlisted, personal signup.
#[derive(Clone, Copy)]
pub(super) enum Proof {
    /// A signed ID token with a true `email_verified` claim.
    IdToken,
    /// The ID token must attest to the email domain owner with `xms_edov`.
    DomainOwner,
    /// Fetch `email_verified` from this issuer path and bind the reply to the ID token subject.
    UserInfo { path: &'static str },
    /// The account endpoint itself supplies both `email` and `verified`.
    Account,
    /// Only the verified primary mailbox from this list counts. Exclude privacy aliases.
    Primary {
        endpoint: &'static str,
        excluded_domain: &'static str,
    },
}

/// Where the provider is.
#[derive(Clone, Copy)]
pub(super) enum Server<'a> {
    /// The same addresses for everybody.
    Fixed {
        issuer: Issuer,
        authorize: &'static str,
        token: &'static str,
    },
    /// Operators enter the address of the server, which is also its issuer.
    Operated {
        /// Filled in at first, for software that also has a well-known public server.
        usual: Option<&'static str>,
        authorize_path: &'static str,
        token_path: &'static str,
    },
    /// Everything as an operator confirmed it. Its ID tokens need a signature by the keys at `keys`.
    Added {
        issuer: &'a str,
        authorize: &'a str,
        token: &'a str,
        keys: &'a str,
        /// Changes with every setting, and drops the keys that were read before.
        revision: Uuid,
    },
}

/// Who signs the provider's statements.
#[derive(Clone, Copy)]
pub(super) enum Issuer {
    Is(&'static str),
    /// Named with or without its scheme in ID tokens, as Google documents.
    IsOrBare(&'static str),
    /// Every customer has an issuer of its own: `before`, the `tid` claim, `after`. An identifier
    /// is only unique within one of them, so the tenant is stored in front of it.
    PerTenant {
        before: &'static str,
        after: &'static str,
    },
}

/// How the provider says who signed in.
#[derive(Clone, Copy)]
pub(super) enum Identity {
    /// `OpenID` Connect: an ID token beside the access token.
    IdToken { client: ClientAuthentication },
    /// Plain OAuth: an address that describes the owner of an access token, with the permanent
    /// identifier in the field `id`.
    UserEndpoint {
        address: &'static str,
        /// The least that lets the address answer.
        scope: Option<&'static str>,
        /// Full scope to request when the address can affect entry.
        email_scope: &'static str,
        id: IdForm,
    },
}

/// How the client ID and secret travel to the token endpoint (RFC 6749, section 2.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(super) enum ClientAuthentication {
    #[serde(rename = "post")]
    Form,
    #[serde(rename = "basic")]
    Basic,
}

impl ClientAuthentication {
    /// The value in the database.
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Form => "post",
            Self::Basic => "basic",
        }
    }
}

/// How the field `id` looks. Anything else is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IdForm {
    /// A positive JSON integer.
    Number,
    /// A string of digits.
    Digits,
}

impl Description<'static> {
    pub(super) const fn all() -> &'static [Self] {
        ALL
    }
}

impl Description<'_> {
    /// Whether operators enter the address of the server.
    pub(super) const fn asks_address(&self) -> bool {
        matches!(self.server, Server::Operated { .. })
    }

    /// The address to offer before one is stored.
    pub(super) const fn usual_address(&self) -> Option<&'static str> {
        match self.server {
            Server::Operated { usual, .. } => usual,
            Server::Fixed { .. } | Server::Added { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests;
