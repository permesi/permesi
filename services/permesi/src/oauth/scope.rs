//! OAuth scope tokens and protocol semantics, isolated from internal Principal capabilities.
//!
//! Scope names follow RFC 6749 scope-token syntax and remain case sensitive; no
//! whitespace trimming or lowercasing can silently change delegated authority.
//! Each application registry includes immutable protocol entries and API entries.
//! Registration alone never grants authority: request validation requires both the
//! configured client allow-list and independently verified access.
//! Application scopes conventionally name a resource and an arbitrary action with
//! one colon. This convention is required for application tokens; protocol tokens never acquire
//! resource/action semantics. Only the original token is persisted or authorized.

use jiff_sqlx::Timestamp;
use sqlx::{Row, postgres::PgRow};
use std::collections::HashSet;
use uuid::Uuid;

use super::{MAX_CLIENT_ENTRIES, ValidationError};

/// Longest scope text of one request. The text goes into the access token, which is refused
/// above 8 KiB after base64 adds a third.
pub(crate) const MAX_SCOPE_TEXT_BYTES: usize = 4096;

pub(crate) const PROTOCOL_SCOPES: [&str; 6] = [
    "openid",
    "profile",
    "email",
    "address",
    "phone",
    "offline_access",
];

/// A delegated OAuth scope token. There is no conversion from Principal permissions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OAuthScope(String);

impl OAuthScope {
    /// Parses one case-sensitive RFC 6749 token, without normalization.
    ///
    /// # Errors
    /// Rejects empty/oversized values, non-ASCII, spaces, controls, quotes, and backslashes.
    pub fn parse(value: String) -> Result<Self, ValidationError> {
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|byte| matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
        {
            return Err(ValidationError("Invalid OAuth scope name."));
        }
        Ok(Self(value))
    }

    /// Parses an application-defined token, reserving OIDC protocol names and the
    /// Permesi internal capability namespace to prevent misleading configurations.
    ///
    /// # Errors
    /// Rejects reserved names, invalid token syntax, and anything outside resource:action.
    /// No semantic action vocabulary is imposed.
    pub fn application(value: String) -> Result<Self, ValidationError> {
        ApplicationScope::parse(value).map(|scope| scope.0)
    }

    /// Returns the exact token for registry lookups and protocol serialization.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Validates a scope allow-list, rejecting duplicates instead of silently deduplicating.
    /// Bounded because every entry is written separately while the client is locked.
    pub(crate) fn validate_list(values: Vec<String>) -> Result<Vec<Self>, ValidationError> {
        if values.len() > MAX_CLIENT_ENTRIES {
            return Err(ValidationError("At most 100 OAuth scopes are allowed."));
        }
        let mut unique = HashSet::new();
        let mut result = Vec::new();
        for value in values {
            let scope = Self::parse(value)?;
            if !unique.insert(scope.clone()) {
                return Err(ValidationError("Duplicate OAuth scope."));
            }
            result.push(scope);
        }
        Ok(result)
    }
}

/// Application-defined authority requiring exactly one resource and one action.
/// The exact OAuth token is canonical; derived parts are never separate DB fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationScope(OAuthScope);

/// Borrowed semantics of a conventional application scope, never a protocol scope.
#[derive(Debug, PartialEq, Eq)]
pub struct ApplicationScopeParts<'a> {
    pub resource: &'a str,
    pub action: &'a str,
}

impl ApplicationScope {
    /// Validates OAuth syntax and namespaces without rewriting delegated authority.
    /// Requires exactly one colon and two nonempty parts; actions are application-defined.
    ///
    /// # Errors
    /// Rejects unsafe tokens, reserved protocol/internal names, and malformed resource:action.
    pub fn parse(value: String) -> Result<Self, ValidationError> {
        let scope = OAuthScope::parse(value)?;
        let lower = scope.0.to_ascii_lowercase();
        if PROTOCOL_SCOPES.contains(&lower.as_str())
            || lower.starts_with("platform:")
            || lower.starts_with("users:")
        {
            return Err(ValidationError("Scope name is reserved."));
        }
        if scope.0.matches(':').count() != 1 || scope.0.split(':').any(str::is_empty) {
            return Err(ValidationError(
                "Application scopes must use resource:action with one nonempty resource and action.",
            ));
        }
        Ok(Self(scope))
    }

    /// Constructs the recommended single-colon token with an application-specific action.
    /// Neither part is trimmed, normalized, or interpreted as an internal permission.
    ///
    /// # Errors
    /// Rejects empty/colon-containing parts and unsafe or reserved resulting tokens.
    pub fn from_parts(resource: &str, action: &str) -> Result<Self, ValidationError> {
        if resource.is_empty()
            || action.is_empty()
            || resource.contains(':')
            || action.contains(':')
        {
            return Err(ValidationError("Use one resource and one action."));
        }
        Self::parse(format!("{resource}:{action}"))
    }

    /// Returns the validated resource/action parts, preserving exact token case.
    #[must_use]
    pub fn parts(&self) -> Option<ApplicationScopeParts<'_>> {
        let (resource, action) = self.as_str().split_once(':')?;
        Some(ApplicationScopeParts { resource, action })
    }

    /// Returns the sole persisted and wire-format value, unchanged from the request.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Credential-free scope registry record, distinct from HTTP payloads.
#[derive(Debug)]
pub(crate) struct ScopeRecord {
    pub id: Uuid,
    pub application_id: Uuid,
    pub name: String,
    pub description: String,
    pub kind: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    /// A living client has it, so people can get it.
    pub used_by_clients: bool,
    /// A living machine has it.
    pub used_by_machines: bool,
}

impl sqlx::FromRow<'_, PgRow> for ScopeRecord {
    /// Decodes registry fields explicitly without adding SQL macro dependencies.
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            application_id: row.try_get("application_id")?,
            name: row.try_get("name")?,
            description: row.try_get("description")?,
            kind: row.try_get("kind")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            used_by_clients: row.try_get("used_by_clients")?,
            used_by_machines: row.try_get("used_by_machines")?,
        })
    }
}
/// Authorizes requested delegation only when every token appears in BOTH trusted
/// server-side lists: client configuration and user authorization for the
/// application. OIDC claim/consent policy must further restrict protocol scopes.
/// Caller-supplied claims and Principal.scopes must never populate these lists.
///
/// # Errors
/// Rejects duplicate, unconfigured, or unauthorized requested tokens; never widens a request.
pub fn validate_requested_scopes(
    requested: &[OAuthScope],
    client_allowed: &[OAuthScope],
    user_authorized: &[OAuthScope],
) -> Result<(), ValidationError> {
    let mut seen = HashSet::new();
    for scope in requested {
        if !seen.insert(scope)
            || !client_allowed.contains(scope)
            || !user_authorized.contains(scope)
        {
            return Err(ValidationError("Requested OAuth scope is not authorized."));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_scope_validates_token_syntax_and_reserved_names() {
        for name in [
            "",
            "jobs read",
            " jobs:read",
            "jobs:read ",
            "foo\\bar",
            "foo\"bar",
            "é",
            "x\n",
        ] {
            assert!(OAuthScope::parse(name.into()).is_err(), "{name}");
        }
        for name in [
            "openid",
            "OpenID",
            "profile",
            "email",
            "address",
            "phone",
            "offline_access",
            "platform:admin",
            "users:write",
            "users:delete",
            "users:assign-role",
        ] {
            assert!(OAuthScope::application(name.into()).is_err(), "{name}");
        }
        assert!(OAuthScope::application("jobs:read".into()).is_ok());
        assert!(OAuthScope::application("custom.scope+value".into()).is_err());
    }

    #[test]
    fn oauth_scope_preserves_case_and_rejects_duplicates() -> Result<(), ValidationError> {
        assert_ne!(
            OAuthScope::parse("jobs:read".into())?,
            OAuthScope::parse("Jobs:read".into())?
        );
        assert!(OAuthScope::validate_list(vec!["jobs:read".into(), "jobs:read".into()]).is_err());
        Ok(())
    }

    #[test]
    fn oauth_application_scope_rejects_empty_resource_or_action() {
        for name in [":read", "jobs:", "jobs::read", "urn:example:"] {
            assert!(OAuthScope::application(name.into()).is_err(), "{name}");
        }
    }

    #[test]
    fn application_scope_parts_preserve_tokens_and_arbitrary_actions() -> Result<(), ValidationError>
    {
        for (resource, action) in [
            ("jobs", "read"),
            ("jobs", "write"),
            ("runs", "execute"),
            ("runs", "cancel"),
            ("deployments", "approve"),
            ("members", "invite"),
            ("Jobs", "Custom+Action"),
        ] {
            let scope = ApplicationScope::from_parts(resource, action)?;
            assert_eq!(scope.as_str(), format!("{resource}:{action}"));
            assert_eq!(
                scope.parts(),
                Some(ApplicationScopeParts { resource, action })
            );
        }
        for name in ["jobs", "custom.scope+value", "urn:example:scope"] {
            assert!(ApplicationScope::parse(name.into()).is_err(), "{name}");
        }
        for (resource, action) in [
            ("", "read"),
            ("jobs", ""),
            ("jobs:sub", "read"),
            ("jobs", "read:all"),
            ("jobs", " read"),
        ] {
            assert!(ApplicationScope::from_parts(resource, action).is_err());
        }
        assert!(ApplicationScope::from_parts("x", &"r".repeat(126)).is_ok());
        assert!(ApplicationScope::from_parts("x", &"r".repeat(127)).is_err());
        for name in [
            "users:invite",
            "USERS:invite",
            "platform:manage",
            "OpenID",
            "profile",
            "offline_access",
        ] {
            assert!(ApplicationScope::parse(name.into()).is_err(), "{name}");
        }
        Ok(())
    }

    #[test]
    fn oauth_scope_requests_require_client_and_user_authorization() -> Result<(), ValidationError> {
        let read = OAuthScope::parse("jobs:read".into())?;
        let write = OAuthScope::parse("jobs:write".into())?;
        assert!(
            validate_requested_scopes(
                std::slice::from_ref(&write),
                std::slice::from_ref(&read),
                std::slice::from_ref(&write)
            )
            .is_err()
        );
        assert!(
            validate_requested_scopes(
                std::slice::from_ref(&write),
                std::slice::from_ref(&write),
                std::slice::from_ref(&read)
            )
            .is_err()
        );
        assert!(
            validate_requested_scopes(
                &[read.clone(), read.clone()],
                std::slice::from_ref(&read),
                std::slice::from_ref(&read)
            )
            .is_err()
        );
        validate_requested_scopes(
            std::slice::from_ref(&read),
            std::slice::from_ref(&read),
            std::slice::from_ref(&read),
        )?;
        Ok(())
    }
}
