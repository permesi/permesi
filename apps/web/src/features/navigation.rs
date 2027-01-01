//! Pure navigation context, route matching, and breadcrumb helpers shared
//! between the browser UI and native host tests.
//!
//! Permesi separates two navigation contexts for the same authenticated person:
//! - **Personal Account** (`/account*`)
//! - **Administration** (`/console/applications*`, `/console/admin*`, `/console/users*`, `/console/providers*`)
//!
//! All helpers here control presentation only; backend APIs remain authoritative
//! for authentication and operator permissions.

/// Personal account or administration context for the sidebar and header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavigationContext {
    PersonalAccount,
    Administration,
}

impl NavigationContext {
    /// Classifies an internal pathname into the Personal Account or Administration context.
    #[must_use]
    pub fn from_path(path: &str) -> Self {
        let normalized = path.trim_end_matches('/');
        if normalized == "/console/applications"
            || normalized.starts_with("/console/applications/")
            || normalized == "/console/admin"
            || normalized.starts_with("/console/admin/")
            || normalized == "/console/users"
            || normalized.starts_with("/console/users/")
            || normalized == "/console/providers"
            || normalized.starts_with("/console/providers/")
        {
            Self::Administration
        } else {
            Self::PersonalAccount
        }
    }
}

/// Identifies each personal account section under `/account`.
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
    /// Resolves the active personal account section of a path.
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        match path.trim_end_matches('/') {
            "/account" => Some(Self::Overview),
            "/account/profile" => Some(Self::PersonalInfo),
            "/account/public" => Some(Self::PublicProfile),
            "/account/security" => Some(Self::Security),
            "/account/apps" => Some(Self::ConnectedApps),
            "/account/privacy" => Some(Self::DataPrivacy),
            _ => None,
        }
    }
}

/// Reports whether a page shows people without the side navigation a link back to their account:
/// every account section except the overview itself, and the administration pages, which they reach
/// to set up the first operator.
#[must_use]
pub fn leads_back_to_account(path: &str) -> bool {
    match PersonalSection::from_path(path) {
        Some(section) => section != PersonalSection::Overview,
        None => NavigationContext::from_path(path) == NavigationContext::Administration,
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
            "Name and public profile",
            "Your display name, and the page, picture and website that you made public (locale is not shared)",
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

/// Computes readable header breadcrumb segments for account, admin, and public routes.
#[must_use]
pub fn header_breadcrumbs(path: &str) -> Vec<String> {
    let trimmed = path.trim_end_matches('/');
    match trimmed {
        "" | "/" => return vec!["Account".to_owned()],
        "/account" => return vec!["Account".to_owned(), "Overview".to_owned()],
        "/account/profile" => {
            return vec!["Account".to_owned(), "Personal info".to_owned()];
        }
        "/account/public" => {
            return vec!["Account".to_owned(), "Public profile".to_owned()];
        }
        "/account/security" => {
            return vec!["Account".to_owned(), "Security".to_owned()];
        }
        "/account/apps" => {
            return vec!["Account".to_owned(), "Connected apps".to_owned()];
        }
        "/account/privacy" => return vec!["Account".to_owned(), "Data & privacy".to_owned()],
        "/console/applications" => return vec!["Admin".to_owned(), "Applications".to_owned()],
        "/console/users" => return vec!["Admin".to_owned(), "Users".to_owned()],
        "/console/providers" => {
            return vec!["Admin".to_owned(), "Sign-in providers".to_owned()];
        }
        "/console/admin" => return vec!["Admin".to_owned()],
        "/console/admin/activity" => {
            return vec!["Admin".to_owned(), "Sign-in activity".to_owned()];
        }
        "/console/admin/traffic" => {
            return vec!["Admin".to_owned(), "Traffic & limits".to_owned()];
        }
        "/console/admin/claim" => return vec!["Admin".to_owned(), "Claim".to_owned()],
        "/login" => return vec!["Sign In".to_owned()],
        "/signup" => return vec!["Create Account".to_owned()],
        "/verify-email" => return vec!["Verify Email".to_owned()],
        "/health" => return vec!["Health".to_owned()],
        _ => {}
    }

    let relative = trimmed.strip_prefix("/console").unwrap_or(trimmed);

    if !matches!(
        trimmed,
        "/console" | "/forgot-password" | "/reset-password" | "/operator"
    ) && let Some(profile) = trimmed.strip_prefix('/')
    {
        if is_public_id(profile) {
            return vec!["Public profile".to_owned()];
        }
        if is_profile_handle(profile) {
            return vec!["Public profile".to_owned(), format!("@{profile}")];
        }
    }

    if let Some(rest) = relative.strip_prefix("/applications/")
        && !rest.is_empty()
    {
        return application_breadcrumbs(rest);
    }

    if let Some(rest) = relative.strip_prefix("/users/")
        && !rest.is_empty()
    {
        return vec!["Admin".to_owned(), "Users".to_owned(), "User".to_owned()];
    }

    if let Some(rest) = relative.strip_prefix("/providers/")
        && !rest.is_empty()
    {
        let page = if rest == "new" {
            "Add a server"
        } else {
            "Edit server"
        };
        return ["Admin", "Sign-in providers", page]
            .map(str::to_owned)
            .to_vec();
    }

    relative
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(title_case_segment)
        .collect()
}

/// Names the pages of one application, without showing identifiers.
fn application_breadcrumbs(rest: &str) -> Vec<String> {
    let mut segments = vec!["Admin", "Applications"];
    let mut parts = rest.split('/').filter(|part| !part.is_empty());
    if parts.next() == Some("new") {
        segments.push("Create");
    } else {
        segments.push("Application");
        match parts.next() {
            Some("people") => segments.push("Who can sign in"),
            Some("clients") => {
                segments.push("Clients");
                if parts.next().is_some() {
                    segments.push("Client");
                }
            }
            Some("machines") => {
                segments.push("Machines");
                if parts.next().is_some() {
                    segments.push("Machine");
                }
            }
            Some("scopes") => segments.push("Scopes"),
            _ => {}
        }
    }
    segments.into_iter().map(str::to_owned).collect()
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
    fn leads_back_to_account_from_inner_pages_only() {
        for path in [
            "/account/profile",
            "/account/security/",
            "/console/admin/claim",
        ] {
            assert!(super::leads_back_to_account(path), "{path}");
        }
        for path in ["/account", "/account/", "/", "/alice", "/health"] {
            assert!(!super::leads_back_to_account(path), "{path}");
        }
    }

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
    fn navigation_context_separates_personal_account_from_administration() {
        for personal in [
            "/account",
            "/account/profile",
            "/account/security",
            "/account/apps",
            "/account/privacy",
        ] {
            assert_eq!(
                NavigationContext::from_path(personal),
                NavigationContext::PersonalAccount,
                "{personal}"
            );
        }

        for administration in [
            "/console/applications",
            "/console/applications/new",
            "/console/applications/abc/clients/def",
            "/console/admin",
            "/console/users",
            "/console/users/123",
            "/console/providers/new",
            "/console/providers/oidc_linden",
        ] {
            assert_eq!(
                NavigationContext::from_path(administration),
                NavigationContext::Administration,
                "{administration}"
            );
        }
    }

    #[test]
    fn personal_sections_match_their_routes() {
        assert_eq!(
            PersonalSection::from_path("/account"),
            Some(PersonalSection::Overview)
        );
        assert_eq!(
            PersonalSection::from_path("/account/profile"),
            Some(PersonalSection::PersonalInfo)
        );
        assert_eq!(
            PersonalSection::from_path("/account/security"),
            Some(PersonalSection::Security)
        );
        assert_eq!(
            PersonalSection::from_path("/account/apps"),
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
        assert_eq!(PersonalSection::from_path("/console/applications"), None);
    }

    #[test]
    fn header_breadcrumbs_reflect_personal_and_administration_hierarchies() {
        assert_eq!(header_breadcrumbs("/account"), ["Account", "Overview"]);
        assert_eq!(
            header_breadcrumbs("/account/privacy"),
            ["Account", "Data & privacy"]
        );
        assert_eq!(
            header_breadcrumbs("/console/applications/app-id/clients/client-id"),
            ["Admin", "Applications", "Application", "Clients", "Client"]
        );
        assert_eq!(
            header_breadcrumbs("/console/applications/app-id/machines/machine-id"),
            [
                "Admin",
                "Applications",
                "Application",
                "Machines",
                "Machine"
            ]
        );
        assert_eq!(
            header_breadcrumbs("/console/applications/app-id/people"),
            ["Admin", "Applications", "Application", "Who can sign in"]
        );
        assert_eq!(
            header_breadcrumbs("/console/applications/new"),
            ["Admin", "Applications", "Create"]
        );
        assert_eq!(
            header_breadcrumbs("/console/providers/new"),
            ["Admin", "Sign-in providers", "Add a server"]
        );
        assert_eq!(
            header_breadcrumbs("/console/providers/oidc_linden"),
            ["Admin", "Sign-in providers", "Edit server"]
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
        assert_eq!(profile_title, "Name and public profile");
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
