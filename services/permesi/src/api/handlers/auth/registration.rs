//! Signup-only admission policy; existing account identities and login remain unchanged.
//!
//! Flow Overview: dispatch validates registration mode and exact domain lists. Both
//! OPAQUE endpoints and transactional insertion apply this policy independently. It is the outer
//! limit: an operator can only narrow it further, with the switch in `email_registration`.
//! Domain eligibility is not mailbox verification, application access or user consent.

use anyhow::{Context, Result, ensure};
use clap::ArgMatches;
use serde::Serialize;
use utoipa::ToSchema;

/// Who may sign up here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SignupMode)]
enum Mode {
    /// Everybody.
    Public,
    /// Only addresses of the allowed domains.
    Restricted,
    /// Nobody.
    Closed,
}

/// The signup setting of this server, for operators only.
#[derive(Clone, Debug, Serialize, ToSchema)]
pub(crate) struct SignupRule {
    mode: Mode,
    /// The domains whose addresses may sign up while the mode is `restricted`.
    allowed_domains: Vec<String>,
}

/// Server-owned signup admission; browser fields cannot override any policy decision.
#[derive(Clone, Debug)]
pub struct Policy {
    mode: Mode,
    allowed: Vec<String>,
    development: Vec<String>,
    refused: Vec<String>,
    pub(crate) timeout_ms: i64,
    pub(super) mail_quota: MailQuota,
}

/// Mails of one kind per day that one client network may cause and that may go to one mailbox.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MailQuota {
    pub(crate) network: i64,
    pub(crate) mailbox: i64,
}

impl MailQuota {
    /// Revalidates one pair of daily limits from the CLI.
    pub(crate) fn from_matches(matches: &ArgMatches, network: &str, mailbox: &str) -> Result<Self> {
        let limit = |name| -> Result<i64> {
            let value = *matches.get_one::<i64>(name).context("missing mail quota")?;
            ensure!((1..=1_000_000).contains(&value), "invalid mail quota");
            Ok(value)
        };
        Ok(Self {
            network: limit(network)?,
            mailbox: limit(mailbox)?,
        })
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: Mode::Public,
            allowed: Vec::new(),
            development: Vec::new(),
            refused: Vec::new(),
            timeout_ms: crate::cli::commands::DEFAULT_REGISTRATION_TIMEOUT_MS,
            mail_quota: MailQuota {
                network: crate::cli::commands::DEFAULT_SIGNUP_MAILS_PER_NETWORK,
                mailbox: crate::cli::commands::DEFAULT_SIGNUP_MAILS_PER_MAILBOX,
            },
        }
    }
}

impl Policy {
    /// Revalidates CLI policy, requiring explicit restricted lists and outbox-only exceptions.
    pub(crate) fn from_matches(matches: &ArgMatches) -> Result<Self> {
        let mode = match matches.get_one::<String>("signup-mode").map(String::as_str) {
            Some("public") => Mode::Public,
            Some("restricted") => Mode::Restricted,
            Some("closed") => Mode::Closed,
            _ => anyhow::bail!("invalid signup mode"),
        };
        let list = |name| -> Result<Vec<String>> {
            matches
                .get_many::<String>(name)
                .into_iter()
                .flatten()
                .map(|s| parse_domain(s).map_err(anyhow::Error::msg))
                .collect()
        };
        let allowed = list("signup-allowed-domain")?;
        let development = list("signup-development-domain")?;
        ensure!(
            mode != Mode::Restricted || !allowed.is_empty(),
            "restricted signup requires allowed domains"
        );
        ensure!(
            mode == Mode::Restricted || allowed.is_empty(),
            "allowed domains require restricted signup"
        );
        ensure!(
            development.iter().all(|v| reserved(v)),
            "development exceptions must be reserved domains"
        );
        let refused = list("signup-refused-domain")?;
        ensure!(
            !allowed
                .iter()
                .chain(&development)
                .any(|domain| within(domain, &refused)),
            "a domain cannot be both accepted and refused for signup"
        );
        let timeout_ms = *matches
            .get_one::<i64>("auth-registration-timeout-ms")
            .context("missing registration deadline")?;
        ensure!(
            (1..=10000).contains(&timeout_ms),
            "invalid registration deadline"
        );
        let mail_quota = MailQuota::from_matches(
            matches,
            "signup-mails-per-network-day",
            "signup-mails-per-mailbox-day",
        )?;
        Ok(Self {
            mode,
            allowed,
            development,
            refused,
            timeout_ms,
            mail_quota,
        })
    }

    /// Authorizes only new registration, including the confirmation of one that is still pending;
    /// never authentication, application access or delegated scopes. A refused domain covers its
    /// subdomains; accounts that are already active there keep signing in and resetting.
    pub(crate) fn permits(&self, email: &str) -> bool {
        self.mode != Mode::Closed
            && self.delivery_domain(email).is_some_and(|domain| {
                (self.mode == Mode::Public || self.allowed.contains(&domain))
                    && !within(&domain, &self.refused)
            })
    }

    /// Whether the server's options let anybody at all register with an email address. An operator can
    /// still have turned it off, see [`super::email_registration`].
    pub(crate) fn takes_signups(&self) -> bool {
        self.mode != Mode::Closed
    }

    /// Whether an address that a sign-in provider confirmed can be used here at all: refused domains
    /// can't. No mail has to reach the address. A new account for somebody whom no operator named also
    /// needs [`Self::accepts_stranger_from_provider`].
    pub(crate) fn accepts_from_provider(&self, email: &str) -> bool {
        email
            .rsplit_once('@')
            .and_then(|(_, domain)| parse_domain(domain).ok())
            .is_some_and(|domain| !within(&domain, &self.refused))
    }

    /// Authorizes a new account for somebody whom no operator named, only because a sign-in provider is
    /// open to anyone: the signup mode decides as it does for the form, so that a provider is no way
    /// around it. Whether a mail can reach the address does not matter, unlike in [`Self::permits`].
    pub(crate) fn accepts_stranger_from_provider(&self, email: &str) -> bool {
        self.accepts_from_provider(email)
            && match self.mode {
                Mode::Public => true,
                Mode::Restricted => email
                    .rsplit_once('@')
                    .and_then(|(_, domain)| parse_domain(domain).ok())
                    .is_some_and(|domain| self.allowed.contains(&domain)),
                Mode::Closed => false,
            }
    }

    /// Returns the canonical DNS domain of an address the SMTP transport can deliver to.
    /// Capture accepts only explicitly configured development domains. Production excludes
    /// reserved namespaces. Existing-account recovery is independent of new-signup mode.
    pub(crate) fn delivery_domain(&self, email: &str) -> Option<String> {
        if email.len() > 255 || !super::utils::valid_email(email) {
            return None;
        }
        let mailbox = email.parse::<lettre::Address>().ok()?;
        let domain = parse_domain(mailbox.domain()).ok()?;
        let allowed = if self.development.is_empty() {
            !reserved(&domain)
        } else {
            self.development.contains(&domain)
        };
        allowed.then_some(domain)
    }
    /// What decides about new people whom no operator named. It authorizes nothing.
    pub(crate) fn signup_rule(&self) -> SignupRule {
        SignupRule {
            mode: self.mode,
            allowed_domains: self.allowed.clone(),
        }
    }

    pub(crate) fn sandbox(&self) -> bool {
        !self.development.is_empty()
    }

    /// Explicit local-test policy; production construction never installs exceptions implicitly.
    #[cfg(test)]
    pub(crate) fn development() -> Self {
        Self {
            development: vec![
                "example.com".into(),
                "example.test".into(),
                "test.example".into(),
            ],
            ..Self::default()
        }
    }

    /// The same policy after an operator closed registration.
    #[cfg(test)]
    pub(crate) fn closed(self) -> Self {
        Self {
            mode: Mode::Closed,
            ..self
        }
    }

    /// The same policy after an operator restricted registration to these domains.
    #[cfg(test)]
    pub(crate) fn restricted(self, domains: &[&str]) -> Self {
        Self {
            mode: Mode::Restricted,
            allowed: domains.iter().map(|&domain| domain.into()).collect(),
            ..self
        }
    }

    /// The same policy after an operator refused these domains.
    #[cfg(test)]
    pub(crate) fn refusing(self, domains: &[&str]) -> Self {
        Self {
            refused: domains.iter().map(|&domain| domain.into()).collect(),
            ..self
        }
    }
}

/// Parses a DNS domain without silently accepting URL, literal-address or trailing-dot forms.
/// ASCII A-labels support international domains without changing OPAQUE identity normalization.
pub(crate) fn parse_domain(value: &str) -> Result<String, String> {
    let domain = value.to_ascii_lowercase();
    if domain.len() > 253
        || !domain.contains('.')
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || v == b'-')
        })
        || domain.parse::<std::net::IpAddr>().is_ok()
    {
        return Err("invalid signup email domain".into());
    }
    Ok(domain)
}

/// Whether `domain` is one of `parents` or below one. It compares whole labels, so a lookalike
/// such as `notexample.com` is not below `example.com`.
fn within(domain: &str, parents: &[impl AsRef<str>]) -> bool {
    parents.iter().any(|parent| {
        domain
            .strip_suffix(parent.as_ref())
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
    })
}

/// Classifies only reserved namespaces.
fn reserved(domain: &str) -> bool {
    const NAMESPACES: [&str; 8] = [
        "example.com",
        "example.net",
        "example.org",
        "example",
        "test",
        "invalid",
        "localhost",
        "local",
    ];
    within(domain, &NAMESPACES)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signup_policy_rejects_reserved_domains_and_label_bypasses() {
        let policy = Policy::default();
        for email in [
            "a@example.com",
            "a@sub.example.com",
            "a@example.net",
            "a@sub.example.org",
            "a@example.test",
            "a@domain.invalid",
            "a@EXAMPLE.COM",
            "a@example.com.",
            "a@-example.com",
            "a@127.0.0.1",
            "a@x..com",
        ] {
            assert!(!policy.permits(email), "{email}");
        }
        for email in [
            "a@notexample.com",
            "a@example.com.attacker.tld",
            "a@permesi.dev",
            "a@xn--bcher-kva.de",
        ] {
            assert!(policy.permits(email), "{email}");
        }
    }
}

/// Bounds the complete SQL phase; pre-commit cancellation rolls back, while lost commit acknowledgements remain ambiguous.
pub(super) async fn bounded<T>(
    timeout_ms: i64,
    operation: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(
        std::time::Duration::from_millis(u64::try_from(timeout_ms)?),
        operation,
    )
    .await
    .context("registration persistence deadline exceeded")?
}

#[cfg(test)]
mod configuration_tests {
    use super::*;
    /// Every mode/exception is dispatch-validated and domain matching never grants application access.
    #[test]
    fn registration_policy_modes_and_development_exceptions_are_explicit() -> Result<()> {
        let parse = |args: &[&str]| -> Result<Policy> {
            let matches = crate::cli::commands::with_registration_args(clap::Command::new("test"))
                .mut_args(|arg| arg.env(None::<&str>))
                .try_get_matches_from(args)?;
            Policy::from_matches(&matches)
        };
        let closed = parse(&["test", "--signup-mode", "closed"])?;
        assert!(!closed.permits("a@permesi.dev"));
        assert!(parse(&["test", "--signup-mode", "restricted"]).is_err());
        let restricted = parse(&[
            "test",
            "--signup-mode",
            "restricted",
            "--signup-allowed-domain",
            "permesi.dev",
        ])?;
        assert!(restricted.permits("a@permesi.dev"));
        assert!(!restricted.permits("a@sub.permesi.dev"));
        assert!(!restricted.permits("a@permesi.dev.attacker.tld"));
        assert!(parse(&["test", "--signup-development-domain", "permesi.dev"]).is_err());
        let development = parse(&["test", "--signup-development-domain", "example.com"])?;
        assert!(development.permits("a@example.com"));
        assert!(!development.permits("a@sub.example.com"));
        Ok(())
    }

    /// Refusing a domain stops registration there and nothing else.
    #[test]
    fn refused_domains_stop_signup_but_not_recovery() -> Result<()> {
        let parse = |args: &[&str]| -> Result<Policy> {
            let matches = crate::cli::commands::with_registration_args(clap::Command::new("test"))
                .mut_args(|arg| arg.env(None::<&str>))
                .try_get_matches_from(args)?;
            Policy::from_matches(&matches)
        };
        let policy = parse(&["test", "--signup-refused-domain", "Throwaway.dev,other.dev"])?;
        for refused in ["a@throwaway.dev", "a@MX.throwaway.dev", "a@other.dev"] {
            assert!(!policy.permits(refused), "{refused}");
            assert!(policy.delivery_domain(refused).is_some(), "{refused}");
        }
        for accepted in [
            "a@notthrowaway.dev",
            "a@throwaway.dev.permesi.dev",
            "a@dev.io",
        ] {
            assert!(policy.permits(accepted), "{accepted}");
        }
        assert!(parse(&["test", "--signup-refused-domain", "https://x.dev"]).is_err());
        for accepted in [
            [
                "--signup-mode=restricted",
                "--signup-allowed-domain=a.b.dev",
            ],
            ["--signup-mode=public", "--signup-development-domain=a.test"],
        ] {
            for (refused, conflicts) in [("b.dev,test", true), ("x.a.b.dev,x.a.test", false)] {
                let args = [
                    "test",
                    accepted[0],
                    accepted[1],
                    "--signup-refused-domain",
                    refused,
                ];
                assert_eq!(parse(&args).is_err(), conflicts, "{args:?}");
            }
        }
        Ok(())
    }
}
