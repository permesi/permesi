//! Pure navigation context, route-alias matching, and breadcrumb helpers shared
//! between the browser UI and native host tests.
//!
//! Permesi separates two navigation contexts for the same authenticated person:
//! - **Personal Account** (`/account*` and legacy `/console/dashboard`, `/console/me*`)
//! - **Developer Console** (`/console/orgs*`, `/console/admin*`, `/console/users*`)
//!
//! All helpers here control presentation only; backend APIs remain authoritative
//! for authentication, tenant membership, and operator permissions.

/// Top-level workspace context shown in the sidebar and header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavigationContext {
    PersonalAccount,
    DeveloperConsole,
}

impl NavigationContext {
    /// Classifies an internal pathname into the Personal Account or Developer Console context.
    #[must_use]
    pub fn from_path(path: &str) -> Self {
        let normalized = path.trim_end_matches('/');
        if normalized == "/console/orgs"
            || normalized.starts_with("/console/orgs/")
            || normalized == "/console/admin"
            || normalized.starts_with("/console/admin/")
            || normalized == "/console/users"
            || normalized.starts_with("/console/users/")
        {
            Self::DeveloperConsole
        } else {
            Self::PersonalAccount
        }
    }
}

/// Identifies each personal account section across both `/account/*` and legacy `/console/*` aliases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonalSection {
    Overview,
    PersonalInfo,
    PublicProfile,
    Security,
    ConnectedApps,
    DataPrivacy,
}

impl PersonalSection {
    /// Resolves the active personal account section for any canonical or legacy route path.
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        match path.trim_end_matches('/') {
            "/account" | "/console/dashboard" => Some(Self::Overview),
            "/account/profile" | "/console/me" => Some(Self::PersonalInfo),
            "/account/public" => Some(Self::PublicProfile),
            "/account/security" | "/console/me/security" => Some(Self::Security),
            "/account/apps" | "/console/me/connected-apps" => Some(Self::ConnectedApps),
            "/account/privacy" => Some(Self::DataPrivacy),
            _ => None,
        }
    }
}

/// Reports whether a root path segment is shaped like a username, ignoring case.
///
/// Mirrors the backend's lookup rules to tell a possible profile from an unknown page.
/// The backend alone decides whether the profile exists.
#[must_use]
pub fn is_profile_handle(segment: &str) -> bool {
    (3..=32).contains(&segment.len())
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !segment.starts_with('-')
        && !segment.ends_with('-')
        && !segment.contains("--")
}

/// Reports whether a root path segment is shaped like a public ID (a hyphenated UUID), which
/// is longer than any username.
#[must_use]
pub fn is_public_id(segment: &str) -> bool {
    segment.len() == 36
        && segment.bytes().enumerate().all(|(index, b)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// Maps well-known OIDC protocol scopes to plain-English descriptions matching
/// the claims Permesi actually releases from `/userinfo` and token issuance.
/// Application-specific scopes return `None` so callers can display the exact token clearly.
#[must_use]
pub fn human_scope_label(scope: &str) -> Option<(&'static str, &'static str)> {
    match scope {
        "openid" => Some((
            "Sign in with Permesi",
            "Confirms your identity with an OpenID Connect ID token",
        )),
        "profile" => Some((
            "Display name",
            "Your display name, if set (locale is not shared)",
        )),
        "email" => Some((
            "Email address",
            "Your account email address and verification status",
        )),
        "address" => Some((
            "Mailing address",
            "Requested by the app; Permesi does not store or share mailing addresses",
        )),
        "phone" => Some((
            "Phone number",
            "Requested by the app; Permesi does not store or share phone numbers",
        )),
        "offline_access" => Some((
            "Stay signed in",
            "Refresh access without asking you to sign in again",
        )),
        _ => None,
    }
}

/// Computes readable header breadcrumb segments for personal, developer, admin, and public routes.
#[must_use]
pub fn header_breadcrumbs(path: &str) -> Vec<String> {
    let trimmed = path.trim_end_matches('/');
    match trimmed {
        "" | "/" => return vec!["Account".to_owned()],
        "/account" => return vec!["Account".to_owned(), "Overview".to_owned()],
        "/account/profile" | "/console/me" => {
            return vec!["Account".to_owned(), "Personal info".to_owned()];
        }
        "/account/public" => {
            return vec!["Account".to_owned(), "Public profile".to_owned()];
        }
        "/account/security" | "/console/me/security" => {
            return vec!["Account".to_owned(), "Security".to_owned()];
        }
        "/account/apps" | "/console/me/connected-apps" => {
            return vec!["Account".to_owned(), "Connected apps".to_owned()];
        }
        "/account/privacy" => return vec!["Account".to_owned(), "Data & privacy".to_owned()],
        "/console/dashboard" => return vec!["Dashboard".to_owned()],
        "/console/orgs" => {
            return vec!["Developer Console".to_owned(), "Organizations".to_owned()];
        }
        "/console/users" => return vec!["Admin".to_owned(), "Global Users".to_owned()],
        "/console/admin" => return vec!["Admin".to_owned()],
        "/console/admin/activity" => {
            return vec!["Admin".to_owned(), "Sign-in activity".to_owned()];
        }
        "/console/admin/claim" => return vec!["Admin".to_owned(), "Claim".to_owned()],
        "/console/admin/orgs" => {
            return vec!["Admin".to_owned(), "Global Organizations".to_owned()];
        }
        "/login" => return vec!["Sign In".to_owned()],
        "/signup" => return vec!["Create Account".to_owned()],
        "/verify-email" => return vec!["Verify Email".to_owned()],
        "/health" => return vec!["Health".to_owned()],
        _ => {}
    }

    let relative = trimmed.strip_prefix("/console").unwrap_or(trimmed);

    if !matches!(trimmed, "/console" | "/forgot-password" | "/reset-password")
        && let Some(profile) = trimmed.strip_prefix('/')
    {
        if is_public_id(profile) {
            return vec!["Public profile".to_owned()];
        }
        if is_profile_handle(profile) {
            return vec!["Public profile".to_owned(), format!("@{profile}")];
        }
    }

    if let Some(rest) = relative.strip_prefix("/orgs/")
        && !rest.is_empty()
    {
        let mut segments = vec!["Developer Console".to_owned()];
        segments.extend(tenant_breadcrumbs("Organizations", rest));
        return segments;
    }

    if let Some(rest) = relative.strip_prefix("/admin/orgs/")
        && !rest.is_empty()
    {
        let mut segments = vec!["Admin".to_owned()];
        segments.extend(tenant_breadcrumbs("Global Organizations", rest));
        return segments;
    }

    if let Some(rest) = relative.strip_prefix("/users/")
        && !rest.is_empty()
    {
        return vec!["Admin".to_owned(), "Users".to_owned(), "User".to_owned()];
    }

    relative
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(title_case_segment)
        .collect()
}

/// Parses organization/project/environment/application/OAuth path segments into readable labels.
fn tenant_breadcrumbs(root: &str, rest: &str) -> Vec<String> {
    let mut segments = vec![root.to_owned()];
    let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
    if let Some(org_slug) = parts.first() {
        segments.push((*org_slug).to_owned());
    }
    if parts.get(1) == Some(&"activity") {
        segments.push("Sign-in activity".to_owned());
    }
    if parts.get(1) == Some(&"projects")
        && let Some(project_slug) = parts.get(2)
    {
        segments.push((*project_slug).to_owned());
    }
    if parts.get(3) == Some(&"envs")
        && let Some(env_slug) = parts.get(4)
    {
        segments.push((*env_slug).to_owned());
    }
    if parts.get(5) == Some(&"apps") && parts.get(6).is_some() {
        segments.push("Application".to_owned());
        if parts.get(7) == Some(&"oauth") {
            segments.push("OAuth".to_owned());
            match parts.get(8).copied() {
                Some("clients") => {
                    segments.push("Clients".to_owned());
                    if parts.get(9).is_some() {
                        segments.push("Client".to_owned());
                    }
                }
                Some("scopes") => segments.push("Scopes".to_owned()),
                Some(other) => segments.push(title_case_segment(other)),
                None => {}
            }
        }
    }
    segments
}

/// Converts a hyphenated URL segment into space-separated title case.
fn title_case_segment(segment: &str) -> String {
    segment
        .split('-')
        .filter(|s| !s.is_empty())
        .map(|s| {
            let mut chars = s.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_handles_are_told_apart_from_other_paths() {
        for handle in ["alice", "Alice", "bob", "ada-lovelace-42"] {
            assert!(is_profile_handle(handle), "{handle}");
        }
        for other in [
            "",
            "ab",
            "-alice",
            "alice-",
            "al--ice",
            "favicon.ico",
            "a/b",
            "//evil.example",
            "al\u{0456}ce",
        ] {
            assert!(!is_profile_handle(other), "{other}");
        }
        assert!(!is_profile_handle(&"a".repeat(33)));
        assert_eq!(
            header_breadcrumbs("/alice"),
            ["Public profile".to_owned(), "@alice".to_owned()]
        );
        let id = "3f2b8c1e-5d47-4a90-b6e2-9c81d7f04a55";
        assert!(is_public_id(id) && !is_profile_handle(id));
        assert_eq!(header_breadcrumbs(&format!("/{id}")), ["Public profile"]);
        for other in [
            "alice",
            &id.replace('-', ""),
            &id.replace('3', "g"),
            &"a".repeat(36),
        ] {
            assert!(!is_public_id(other), "{other}");
        }
        assert_eq!(header_breadcrumbs("/forgot-password"), ["Forgot Password"]);
    }

    #[test]
    fn navigation_context_separates_personal_account_from_developer_console() {
        for personal in [
            "/account",
            "/account/profile",
            "/account/security",
            "/account/apps",
            "/account/privacy",
            "/console/dashboard",
            "/console/me",
            "/console/me/security",
            "/console/me/connected-apps",
        ] {
            assert_eq!(
                NavigationContext::from_path(personal),
                NavigationContext::PersonalAccount,
                "{personal}"
            );
        }

        for developer in [
            "/console/orgs",
            "/console/orgs/oauth-how",
            "/console/orgs/oauth-how/projects/oauth-how/envs/prod/apps/abc/oauth/clients/def",
            "/console/admin",
            "/console/admin/orgs",
            "/console/users",
            "/console/users/123",
        ] {
            assert_eq!(
                NavigationContext::from_path(developer),
                NavigationContext::DeveloperConsole,
                "{developer}"
            );
        }
    }

    #[test]
    fn personal_sections_match_canonical_and_legacy_routes() {
        assert_eq!(
            PersonalSection::from_path("/account"),
            Some(PersonalSection::Overview)
        );
        assert_eq!(
            PersonalSection::from_path("/console/dashboard"),
            Some(PersonalSection::Overview)
        );
        assert_eq!(
            PersonalSection::from_path("/account/profile"),
            Some(PersonalSection::PersonalInfo)
        );
        assert_eq!(
            PersonalSection::from_path("/console/me"),
            Some(PersonalSection::PersonalInfo)
        );
        assert_eq!(
            PersonalSection::from_path("/account/security"),
            Some(PersonalSection::Security)
        );
        assert_eq!(
            PersonalSection::from_path("/console/me/security"),
            Some(PersonalSection::Security)
        );
        assert_eq!(
            PersonalSection::from_path("/account/apps"),
            Some(PersonalSection::ConnectedApps)
        );
        assert_eq!(
            PersonalSection::from_path("/console/me/connected-apps"),
            Some(PersonalSection::ConnectedApps)
        );
        assert_eq!(
            PersonalSection::from_path("/account/public"),
            Some(PersonalSection::PublicProfile)
        );
        assert_eq!(
            PersonalSection::from_path("/account/privacy"),
            Some(PersonalSection::DataPrivacy)
        );
        assert_eq!(PersonalSection::from_path("/console/orgs"), None);
    }

    #[test]
    fn header_breadcrumbs_reflect_personal_and_developer_hierarchies() {
        assert_eq!(header_breadcrumbs("/account"), ["Account", "Overview"]);
        assert_eq!(header_breadcrumbs("/console/dashboard"), ["Dashboard"]);
        assert_eq!(
            header_breadcrumbs("/account/privacy"),
            ["Account", "Data & privacy"]
        );
        assert_eq!(
            header_breadcrumbs(
                "/console/orgs/oauth-how/projects/oauth-how/envs/prod/apps/app-id/oauth/clients/client-id"
            ),
            [
                "Developer Console",
                "Organizations",
                "oauth-how",
                "oauth-how",
                "prod",
                "Application",
                "OAuth",
                "Clients",
                "Client",
            ]
        );
    }

    #[test]
    fn human_scope_label_explains_standard_oidc_scopes_and_preserves_custom_scopes()
    -> Result<(), &'static str> {
        let (openid_title, openid_desc) =
            human_scope_label("openid").ok_or("missing openid label")?;
        assert_eq!(openid_title, "Sign in with Permesi");
        assert!(openid_desc.contains("ID token"));

        let (profile_title, profile_desc) =
            human_scope_label("profile").ok_or("missing profile label")?;
        assert_eq!(profile_title, "Display name");
        assert!(profile_desc.contains("locale is not shared"));

        let (_, email_desc) = human_scope_label("email").ok_or("missing email label")?;
        assert!(email_desc.contains("verification status"));

        let (_, address_desc) = human_scope_label("address").ok_or("missing address label")?;
        assert!(address_desc.contains("does not store or share"));

        let (_, phone_desc) = human_scope_label("phone").ok_or("missing phone label")?;
        assert!(phone_desc.contains("does not store or share"));

        assert!(human_scope_label("offline_access").is_some());
        assert!(human_scope_label("jobs:read").is_none());
        Ok(())
    }
}
