use super::handlers::{
    MAX_WEBAUTHN_JSON_BYTES, activity, auth, authorize, health, me, me_webauthn, orgs,
    public_profile, token, userinfo, users,
};
use super::state::AppState;
use axum::extract::DefaultBodyLimit;
use utoipa::openapi::security::{
    ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme,
};
use utoipa::openapi::{Contact, InfoBuilder, License, OpenApiBuilder, Tag};
use utoipa_axum::{router::OpenApiRouter, routes};

/// Name of the session cookie scheme in the generated document.
const SESSION_SCHEME: &str = "session_cookie";
/// Name of the authorization browser-binding cookie scheme in the generated document.
const BROWSER_SCHEME: &str = "authorization_browser_cookie";

#[must_use]
pub fn openapi() -> utoipa::openapi::OpenApi {
    // Reuse the same router wiring and only return the generated OpenAPI spec, with the
    // shared JSON error envelope documented on every error response that has no body.
    let (_router, mut openapi) = api_router().split_for_parts();
    service_utils::api_error::document_error_envelope(&mut openapi);
    openapi
}

/// Largest request body a route reads unless it sets its own limit. The biggest ordinary
/// request is a full redirect allow-list (100 entries of 2,048 bytes); Axum's own default of 2 MiB would let every small
/// JSON endpoint, signup and login included, buffer and parse that much per request.
pub(super) const MAX_JSON_BODY_BYTES: usize = 256 * 1024;

/// Build the router that also drives the `OpenAPI` document.
///
/// Add new endpoints here via `.routes(routes!(...))` so they are both served
/// and included in the generated `OpenAPI` spec.
/// Routes added outside (like `/` or `OPTIONS /health`) are intentionally not documented.
pub(crate) fn api_router() -> OpenApiRouter<AppState> {
    main_router().merge(public_avatar_routes())
}

/// Every documented route except public avatar delivery, for the main host of a split
/// deployment.
pub(crate) fn main_router() -> OpenApiRouter<AppState> {
    let mut router = OpenApiRouter::with_openapi(cargo_openapi())
        .merge(oauth_router())
        .routes(routes!(health::live))
        .routes(routes!(health::ready))
        .routes(routes!(health::health))
        .routes(routes!(auth::opaque::signup::opaque_signup_start))
        .routes(routes!(auth::opaque::signup::opaque_signup_finish))
        .routes(routes!(auth::opaque::login::opaque_login_start))
        .routes(routes!(auth::opaque::login::opaque_login_finish))
        .routes(routes!(auth::passkeys::passkey_login_start))
        .merge(webauthn_finish_routes())
        .routes(routes!(auth::opaque::reauth::opaque_reauth_start))
        .routes(routes!(auth::opaque::reauth::opaque_reauth_finish))
        .routes(routes!(auth::opaque::password::opaque_password_start))
        .routes(routes!(auth::opaque::password::opaque_password_finish))
        .routes(routes!(auth::opaque::reset::settings))
        .routes(routes!(auth::opaque::reset::request))
        .routes(routes!(auth::opaque::reset::start))
        .routes(routes!(auth::opaque::reset::finish))
        .routes(routes!(auth::mfa::mfa_recovery))
        .routes(routes!(auth::mfa::totp_enroll_start))
        .routes(routes!(auth::mfa::totp_enroll_finish))
        .routes(routes!(auth::mfa::totp_verify))
        .routes(routes!(auth::mfa::webauthn::register_start))
        .routes(routes!(auth::mfa::webauthn::authenticate_start))
        .routes(routes!(auth::verification::verify_email))
        .routes(routes!(auth::verification::resend_verification))
        .routes(routes!(auth::session::session))
        .routes(routes!(auth::session::logout))
        .routes(routes!(auth::admin::admin_status))
        .routes(routes!(auth::admin::admin_infra))
        .merge(
            OpenApiRouter::new()
                .routes(routes!(auth::admin::admin_bootstrap))
                .routes(routes!(auth::admin::admin_elevate))
                .layer(DefaultBodyLimit::max(auth::admin::MAX_BODY_BYTES)),
        )
        .routes(routes!(
            auth::admin_user_images::get_user_images,
            auth::admin_user_images::set_user_images
        ))
        .routes(routes!(
            auth::admin_human_check::get_human_check,
            auth::admin_human_check::set_human_check
        ))
        .merge(network_limit_routes())
        .routes(routes!(
            auth::admin_avatar_moderation::get_avatar_moderation,
            auth::admin_avatar_moderation::moderate_avatar
        ))
        .routes(routes!(
            auth::admin_username::get_username_moderation,
            auth::admin_username::withdraw_username
        ))
        .routes(routes!(me::get_me))
        .routes(routes!(me::patch_me))
        .routes(routes!(me::list_sessions))
        .routes(routes!(me::revoke_session))
        .merge(public_identity_routes())
        .merge(
            OpenApiRouter::new()
                .routes(routes!(me::grants::list_grants))
                .routes(routes!(me::grants::revoke_grant))
                .layer(axum::middleware::map_response(me::grants::prevent_cache)),
        )
        .merge(activity_routes())
        .routes(routes!(me::disable_totp))
        .routes(routes!(me::list_security_keys))
        .routes(routes!(auth::mfa::webauthn::delete_key))
        .routes(routes!(me_webauthn::register_options))
        .routes(routes!(me_webauthn::list_credentials))
        .routes(routes!(me_webauthn::delete_credential))
        .routes(routes!(me::regenerate_recovery_codes))
        .routes(routes!(users::list_users))
        .routes(routes!(users::get_user))
        .routes(routes!(users::patch_user))
        .routes(routes!(users::delete_user))
        .routes(routes!(users::set_user_role))
        .merge(user_lifecycle_routes())
        .merge(tenant_routes())
        .merge(admin_tenant_routes())
        .routes(routes!(orgs::oauth::clients::create_client))
        .routes(routes!(orgs::oauth::clients::list_clients))
        .routes(routes!(orgs::oauth::clients::get_client))
        .routes(routes!(orgs::oauth::clients::patch_client))
        .routes(routes!(orgs::oauth::clients::delete_client))
        .routes(routes!(orgs::oauth::clients::get_redirects))
        .routes(routes!(orgs::oauth::clients::replace_redirects))
        .routes(routes!(orgs::oauth::clients::get_client_scopes))
        .routes(routes!(orgs::oauth::clients::replace_client_scopes))
        .routes(routes!(orgs::oauth::scopes::create_scope))
        .routes(routes!(orgs::oauth::scopes::list_scopes))
        .routes(routes!(orgs::oauth::scopes::patch_scope))
        .routes(routes!(orgs::oauth::scopes::delete_scope));

    router.get_openapi_mut().tags = Some(openapi_tags());
    register_access_token_scheme(&mut router);
    document_session_cookie(router.get_openapi_mut());
    // Outermost, so routes that need more (avatar uploads) or less still set their own.
    router.layer(DefaultBodyLimit::max(MAX_JSON_BODY_BYTES))
}

fn openapi_tags() -> Vec<Tag> {
    let tagged = |name: &str, desc: &str| {
        let mut tag = Tag::new(name);
        tag.description = Some(desc.to_string());
        tag
    };
    vec![
        tagged("permesi", "Identity and access management API"),
        tagged("auth", "Signup and email verification"),
        tagged("me", "Current user self-service endpoints"),
        tagged(
            "public-identity",
            "Optional public profiles and universal avatar endpoints",
        ),
        tagged("users", "Global user management"),
        tagged("orgs", "Organization endpoints"),
        tagged("projects", "Project endpoints"),
        tagged("environments", "Environment endpoints"),
        tagged("applications", "Application endpoints"),
        Tag::new("oauth-clients"),
        Tag::new("oauth-scopes"),
    ]
}

/// Requests for a higher network limit, and the operators' answers to them.
fn network_limit_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(
            auth::admin_network_limits::get_network_limits,
            auth::admin_network_limits::change_network_limits
        ))
        .routes(routes!(auth::network_limits::request_higher_limit))
        .layer(DefaultBodyLimit::max(auth::network_limits::MAX_BODY_BYTES))
}

/// Registers self-service and public unauthenticated identity/avatar endpoints.
fn public_identity_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(public_profile::get_my_public_profile))
        .routes(routes!(public_profile::update_my_public_profile))
        .routes(routes!(public_profile::check_username_available))
        .routes(routes!(public_profile::delete_my_avatar))
        .merge(
            OpenApiRouter::new()
                .routes(routes!(public_profile::upload_my_avatar))
                .layer(DefaultBodyLimit::max(
                    public_profile::MAX_AVATAR_ROUTE_BYTES,
                )),
        )
        .routes(routes!(public_profile::delivery::get_public_profile_json))
        .routes(routes!(public_profile::delivery::get_public_profile_vcard))
        .routes(routes!(public_profile::delivery::get_my_avatar))
        .merge(public_key_routes())
}

/// Public keys on profiles. `/{profile}.keys` and `/{profile}.gpg` are documented by hand,
/// because the router cannot match the end of a path segment: one route takes the whole segment.
fn public_key_routes() -> OpenApiRouter<AppState> {
    #[derive(utoipa::OpenApi)]
    #[openapi(paths(public_profile::keys::get_ssh_keys, public_profile::keys::get_gpg_keys))]
    struct KeyFiles;

    OpenApiRouter::with_openapi(<KeyFiles as utoipa::OpenApi>::openapi())
        .route(
            public_profile::keys::KEY_FILE_ROUTE,
            public_profile::keys::key_file_route(),
        )
        .routes(routes!(
            public_profile::keys::list_my_public_keys,
            public_profile::keys::add_my_public_key
        ))
        .routes(routes!(public_profile::keys::remove_my_public_key))
        .routes(routes!(public_profile::keys::publish_my_public_keys))
}

/// Public avatar images, the only routes a dedicated avatar host serves.
pub(crate) fn public_avatar_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(public_profile::delivery::get_avatar_by_public_id))
        .routes(routes!(
            public_profile::delivery::get_avatar_by_public_id_alias
        ))
}

/// Keep account and designation lifecycle routes in the generated live contract.
/// The `WebAuthn` finish endpoints take the browser credential through the `Json`
/// extractor, so the body is capped here before any parsing; the handlers map the
/// rejection to 413 or 400 at their usual place in the authorization order.
fn webauthn_finish_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(auth::passkeys::passkey_login_finish))
        .routes(routes!(auth::mfa::webauthn::register_finish))
        .routes(routes!(auth::mfa::webauthn::authenticate_finish))
        .routes(routes!(me_webauthn::register_finish))
        .layer(DefaultBodyLimit::max(MAX_WEBAUTHN_JSON_BYTES))
}

fn user_lifecycle_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(users::lifecycle::suspend))
        .routes(routes!(users::lifecycle::reactivate))
        .routes(routes!(users::operator::get_operator))
        .routes(routes!(users::operator::request_enable))
        .routes(routes!(users::operator::enable))
        .routes(routes!(users::operator::disable))
}

/// Documents the issued Bearer credential accepted by OIDC `UserInfo` only.
fn register_access_token_scheme(router: &mut OpenApiRouter<AppState>) {
    router
        .get_openapi_mut()
        .components
        .get_or_insert_with(Default::default)
        .add_security_scheme(
            "oidc_access_token",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .build(),
            ),
        );
}

/// `/v1` operations that work without a session. Everything else under `/v1` needs one.
const SESSION_FREE: [&str; 14] = [
    "/v1/auth/settings",
    "/v1/auth/opaque/signup/start",
    "/v1/auth/opaque/signup/finish",
    "/v1/auth/opaque/login/start",
    "/v1/auth/opaque/login/finish",
    "/v1/auth/opaque/password-reset/request",
    "/v1/auth/opaque/password-reset/start",
    "/v1/auth/opaque/password-reset/finish",
    "/v1/auth/passkey/login/start",
    "/v1/auth/passkey/login/finish",
    "/v1/auth/verify-email",
    "/v1/auth/resend-verification",
    // These accept the cookie but also answer without it.
    "/v1/auth/session",
    "/v1/auth/logout",
];

/// Documents the browser session cookie on every operation that requires it, including the
/// limited MFA sessions, which use the same cookie, and the cookie that binds an
/// authorization request to the browser that started it. A new `/v1` route counts as
/// session-authenticated unless it is listed in [`SESSION_FREE`]. This describes the
/// handlers' checks and authorizes nothing.
fn document_session_cookie(openapi: &mut utoipa::openapi::OpenApi) {
    let components = openapi.components.get_or_insert_with(Default::default);
    components.add_security_scheme(
        BROWSER_SCHEME,
        SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
            authorize::BROWSER_COOKIE,
            "Set by /authorize. Binds the request to the browser that started it.",
        ))),
    );
    components.add_security_scheme(
        SESSION_SCHEME,
        SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
            auth::session::HOST_SESSION_COOKIE_NAME,
            "Browser session set by sign-in. HttpOnly, so scripts cannot read it.",
        ))),
    );
    let session = SecurityRequirement::new(SESSION_SCHEME, Vec::<String>::new());
    let browser = SecurityRequirement::new(BROWSER_SCHEME, Vec::<String>::new());
    for (path, item) in &mut openapi.paths.paths {
        let requirement = match path.as_str() {
            // Resuming without a session leads to sign-in. Consent needs both cookies and
            // answers 400, not 401, without them.
            "/authorize/resume" => browser.clone(),
            "/authorize/consent" => session.clone().add(BROWSER_SCHEME, Vec::<String>::new()),
            path if path.starts_with("/v1/") && !SESSION_FREE.contains(&path) => session.clone(),
            _ => continue,
        };
        for operation in [
            &mut item.get,
            &mut item.post,
            &mut item.put,
            &mut item.patch,
            &mut item.delete,
        ]
        .into_iter()
        .flatten()
        {
            operation.security = Some(vec![requirement.clone()]);
        }
    }
}

/// Registers credential management and the implemented code/token protocol routes.
fn oauth_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .merge(
            OpenApiRouter::new()
                .routes(routes!(token::token))
                .routes(routes!(token::revoke))
                .layer(axum::middleware::map_response(token::prevent_cache)),
        )
        .merge(
            OpenApiRouter::new()
                .routes(routes!(userinfo::get))
                .routes(routes!(userinfo::post))
                .layer(axum::middleware::map_response(userinfo::prevent_cache)),
        )
        .routes(routes!(orgs::oauth::credentials::list_secrets))
        .routes(routes!(orgs::oauth::credentials::create_secret))
        .routes(routes!(orgs::oauth::credentials::rotate_secret))
        .routes(routes!(orgs::oauth::credentials::revoke_secret))
        .layer(axum::middleware::map_response(
            orgs::oauth::credentials::prevent_cache,
        ))
        .routes(routes!(authorize::discovery))
        .routes(routes!(authorize::authorization_server_metadata))
        .routes(routes!(authorize::well_known_jwks))
        .routes(routes!(authorize::jwks))
        .routes(routes!(authorize::authorize))
        .routes(routes!(authorize::resume))
        .routes(routes!(authorize::consent))
}

fn cargo_openapi() -> utoipa::openapi::OpenApi {
    // Use Cargo.toml metadata instead of the utoipa-axum crate info defaults.
    let mut info = InfoBuilder::new()
        .title(env!("CARGO_PKG_NAME"))
        .version(env!("CARGO_PKG_VERSION"))
        .description(optional_str(env!("CARGO_PKG_DESCRIPTION")))
        .build();

    info.contact = cargo_contact();
    info.license = cargo_license();

    OpenApiBuilder::new().info(info).build()
}

fn cargo_contact() -> Option<Contact> {
    // Cargo authors are `;` separated and may include "Name <email>".
    let authors = env!("CARGO_PKG_AUTHORS");
    let primary = authors.split(';').next().map(str::trim)?;
    if primary.is_empty() {
        return None;
    }

    let (name, email) = parse_author(primary);
    if name.is_none() && email.is_none() {
        return None;
    }

    let mut contact = Contact::new();
    contact.name = name.map(str::to_string);
    contact.email = email.map(str::to_string);
    Some(contact)
}

fn cargo_license() -> Option<License> {
    let identifier = optional_str(env!("CARGO_PKG_LICENSE"))?;
    let mut license = License::new(identifier);
    license.identifier = Some(identifier.to_string());
    Some(license)
}

fn optional_str(value: &'static str) -> Option<&'static str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn parse_author(author: &str) -> (Option<&str>, Option<&str>) {
    if let Some(start) = author.find('<') {
        let name = author[..start].trim();
        let email = author[start + 1..].trim_end_matches('>').trim();
        let name = if name.is_empty() { None } else { Some(name) };
        let email = if email.is_empty() { None } else { Some(email) };
        (name, email)
    } else {
        let name = author.trim();
        (if name.is_empty() { None } else { Some(name) }, None)
    }
}

/// Registers the three views of sign-in activity; errors are not cacheable either.
fn activity_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(activity::list_my_activity))
        .routes(routes!(activity::list_platform_activity))
        .routes(routes!(orgs::activity::list_organization_activity))
        .layer(axum::middleware::map_response(me::grants::prevent_cache))
}

/// Registers tenant management and its explicit bottom-up deletion endpoints.
/// Each handler enforces current session/tenant authority and soft-delete invariants.
fn tenant_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(orgs::capabilities::get_capabilities))
        .routes(routes!(orgs::organizations::create_org))
        .routes(routes!(orgs::organizations::list_orgs))
        .routes(routes!(orgs::organizations::get_org))
        .routes(routes!(orgs::organizations::patch_org))
        .routes(routes!(orgs::projects::create_project))
        .routes(routes!(orgs::projects::list_projects))
        .routes(routes!(orgs::projects::get_project))
        .routes(routes!(orgs::environments::create_environment))
        .routes(routes!(orgs::environments::list_environments))
        .routes(routes!(orgs::environments::get_environment))
        .routes(routes!(orgs::applications::create_application))
        .routes(routes!(orgs::applications::list_applications))
        .routes(routes!(orgs::applications::get_application))
        .routes(routes!(orgs::organizations::delete_org))
        .routes(routes!(orgs::projects::delete_project))
        .routes(routes!(orgs::environments::delete_environment))
        .routes(routes!(orgs::applications::delete_application))
}

/// Registers only read operations; tenant-management routes retain their membership boundary.
fn admin_tenant_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(orgs::admin::list_organizations))
        .routes(routes!(orgs::admin::get_organization))
        .routes(routes!(orgs::admin::list_projects))
        .routes(routes!(orgs::admin::get_project))
        .routes(routes!(orgs::admin::list_environments))
        .routes(routes!(orgs::admin::get_environment))
        .routes(routes!(orgs::admin::list_applications))
        .routes(routes!(orgs::admin::get_application))
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Context, Result};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    /// Generated clients name their functions after the operation ID.
    #[test]
    fn operation_ids_are_unique() -> Result<()> {
        let document = serde_json::to_value(openapi())?;
        let mut seen = std::collections::HashSet::new();
        for (path, item) in document
            .get("paths")
            .and_then(serde_json::Value::as_object)
            .context("OpenAPI paths")?
        {
            for operation in item.as_object().context("path item")?.values() {
                let id = operation
                    .get("operationId")
                    .and_then(serde_json::Value::as_str)
                    .context("operation ID")?;
                assert!(seen.insert(id.to_owned()), "{path} reuses {id}");
            }
        }
        Ok(())
    }

    /// The documented requirement matches the served router: without a cookie, operations
    /// that need no other valid input answer 401 exactly when the cookie is documented.
    #[tokio::test]
    async fn session_cookie_is_documented_where_the_server_requires_it() -> Result<()> {
        let document = serde_json::to_value(openapi())?;
        assert_eq!(
            document.pointer("/components/securitySchemes/session_cookie/name"),
            Some(&serde_json::json!("__Host-permesi_session"))
        );
        for (pointer, expected) in [
            ("/paths/~1authorize/get/security", None),
            (
                "/paths/~1authorize~1resume/get/security",
                Some(serde_json::json!([{"authorization_browser_cookie": []}])),
            ),
            (
                "/paths/~1authorize~1consent/post/security",
                Some(serde_json::json!([
                    {"authorization_browser_cookie": [], "session_cookie": []}
                ])),
            ),
        ] {
            assert_eq!(document.pointer(pointer), expected.as_ref(), "{pointer}");
        }
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(50))
            .connect_lazy("postgres://127.0.0.1:1/permesi")?;
        let app =
            crate::api::build_router(&AppState::for_tests(pool)?, crate::api::test_http_limits()?)?;
        let mut required = 0;
        for (path, item) in document
            .get("paths")
            .and_then(serde_json::Value::as_object)
            .context("OpenAPI paths")?
        {
            for (method, operation) in item.as_object().context("path item")? {
                let documented = operation.pointer("/security/0/session_cookie").is_some();
                // A body is validated before the session, so those would answer 400 or 415.
                if !path.starts_with("/v1/") || operation.get("requestBody").is_some() {
                    continue;
                }
                let target = path
                    .split('/')
                    .map(|part| match part {
                        "{org_slug}" | "{project_slug}" | "{env_slug}" => "sample",
                        part if part.starts_with('{') => "6f1c2b7e-0a4d-4c55-9a53-1f2f3c4d5e6f",
                        part => part,
                    })
                    .collect::<Vec<_>>()
                    .join("/")
                    .replace("username-available", "username-available?username=sample");
                let request = Request::builder()
                    .method(method.to_uppercase().as_str())
                    .uri(target)
                    .body(Body::empty())?;
                let status = app.clone().oneshot(request).await?.status();
                assert_eq!(
                    status == StatusCode::UNAUTHORIZED,
                    documented,
                    "{method} {path} answered {status}"
                );
                required += usize::from(documented);
            }
        }
        assert!(required > 30, "only {required} operations were checked");
        Ok(())
    }

    /// New inspection operations must not shadow identifiers used by existing generated clients.
    #[test]
    fn admin_inspection_operation_ids_do_not_shadow_tenant_operations() -> Result<()> {
        let document = serde_json::to_value(openapi())?;
        let paths = document
            .get("paths")
            .and_then(serde_json::Value::as_object)
            .context("OpenAPI paths")?;
        let mut identifiers = std::collections::HashMap::<&str, Vec<&str>>::new();
        for (path, item) in paths {
            for operation in item.as_object().context("path item")?.values() {
                if let Some(id) = operation
                    .get("operationId")
                    .and_then(serde_json::Value::as_str)
                {
                    identifiers.entry(id).or_default().push(path);
                }
            }
        }
        let inspection = paths
            .iter()
            .filter(|(path, _)| path.starts_with("/v1/admin/orgs"))
            .collect::<Vec<_>>();
        assert_eq!(inspection.len(), 8);
        for (path, item) in inspection {
            let id = item
                .get("get")
                .and_then(|operation| operation.get("operationId"))
                .and_then(serde_json::Value::as_str)
                .context("inspection operation ID")?;
            assert_eq!(
                identifiers.get(id).map(Vec::len),
                Some(1),
                "inspection operation {path} shadows {id}"
            );
        }
        for (path, expected) in [
            ("/v1/orgs/{org_slug}/projects", "list_projects"),
            (
                "/v1/orgs/{org_slug}/projects/{project_slug}/envs",
                "list_environments",
            ),
            (
                "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}/apps",
                "list_applications",
            ),
        ] {
            assert_eq!(
                paths
                    .get(path)
                    .and_then(|item| item.get("get"))
                    .and_then(|operation| operation.get("operationId"))
                    .and_then(serde_json::Value::as_str),
                Some(expected)
            );
        }
        Ok(())
    }

    #[test]
    fn openapi_info_from_cargo() {
        let spec = openapi();
        assert_eq!(spec.info.title, env!("CARGO_PKG_NAME"));
        assert_eq!(spec.info.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            spec.info.description.as_deref(),
            Some(env!("CARGO_PKG_DESCRIPTION"))
        );

        let contact = spec.info.contact;
        assert!(contact.is_some());
        if let Some(contact) = contact {
            assert_eq!(contact.name.as_deref(), Some("Team Permesi"));
            assert_eq!(contact.email.as_deref(), Some("team@permesi.dev"));
        }

        let license = spec.info.license;
        assert!(license.is_some());
        if let Some(license) = license {
            assert_eq!(license.name, "BSD-3-Clause");
            assert_eq!(license.identifier.as_deref(), Some("BSD-3-Clause"));
        }
    }

    /// Every actual lifecycle endpoint advertises success, session, isolation and conflict outcomes.
    #[test]
    fn tenant_deletion_openapi_describes_bottom_up_conflicts() -> Result<()> {
        let document = serde_json::to_value(openapi())?;
        for path in [
            "/v1/orgs/{org_slug}",
            "/v1/orgs/{org_slug}/projects/{project_slug}",
            "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}",
            "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}/apps/{app_id}",
        ] {
            let deletion = document
                .get("paths")
                .and_then(|paths| paths.get(path))
                .and_then(|operations| operations.get("delete"))
                .context("Missing DELETE endpoint")?;
            let responses = deletion.get("responses").context("Missing responses")?;
            for status in ["204", "401", "404", "409"] {
                assert!(responses.get(status).is_some(), "{path}: {status}");
            }
            assert!(
                deletion.get("requestBody").is_none(),
                "Deletion accepts no recursive options"
            );
        }
        Ok(())
    }

    /// Every implemented hierarchy write documents the actual generic transient error envelope.
    #[test]
    fn tenant_mutation_openapi_describes_deadlines_and_organization_conflicts() -> Result<()> {
        let document = serde_json::to_value(openapi())?;
        for (path, method) in [
            ("/v1/orgs", "post"),
            ("/v1/orgs/{org_slug}", "patch"),
            ("/v1/orgs/{org_slug}", "delete"),
            ("/v1/orgs/{org_slug}/projects", "post"),
            ("/v1/orgs/{org_slug}/projects/{project_slug}", "delete"),
            ("/v1/orgs/{org_slug}/projects/{project_slug}/envs", "post"),
            (
                "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}",
                "delete",
            ),
            (
                "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}/apps",
                "post",
            ),
            (
                "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}/apps/{app_id}",
                "delete",
            ),
        ] {
            let responses = document
                .get("paths")
                .and_then(|paths| paths.get(path))
                .and_then(|operations| operations.get(method))
                .and_then(|operation| operation.get("responses"))
                .context("Missing hierarchy mutation responses")?;
            let transient = responses.get("503").context("Missing transient response")?;
            assert_eq!(
                transient
                    .pointer("/content/application~1json/schema/$ref")
                    .and_then(serde_json::Value::as_str),
                Some("#/components/schemas/ErrorEnvelope"),
                "{method} {path}"
            );
            if method == "patch" || (method == "post" && path == "/v1/orgs") {
                let conflict = responses
                    .get("409")
                    .context("Missing organization conflict")?;
                assert_eq!(
                    conflict
                        .pointer("/content/application~1json/schema/$ref")
                        .and_then(serde_json::Value::as_str),
                    Some("#/components/schemas/ErrorEnvelope")
                );
            }
        }
        Ok(())
    }

    #[test]
    fn openapi_tags_and_paths() -> Result<()> {
        let spec = openapi();
        let tags = spec.tags.clone().unwrap_or_default();
        assert!(tags.iter().any(|tag| tag.name == "permesi"));
        assert!(tags.iter().any(|tag| tag.name == "auth"));
        assert!(spec.paths.paths.contains_key("/live"));
        assert!(spec.paths.paths.contains_key("/ready"));
        assert!(spec.paths.paths.contains_key("/health"));
        assert!(
            spec.paths
                .paths
                .contains_key("/v1/auth/opaque/signup/start")
        );
        assert!(
            spec.paths
                .paths
                .contains_key("/v1/auth/opaque/signup/finish")
        );
        assert!(spec.paths.paths.contains_key("/v1/auth/opaque/login/start"));
        assert!(
            spec.paths
                .paths
                .contains_key("/v1/auth/opaque/login/finish")
        );
        assert!(!spec.paths.paths.contains_key("/user/login"));
        assert!(!spec.paths.paths.contains_key("/user/register"));
        assert!(
            spec.paths
                .paths
                .contains_key("/v1/auth/resend-verification")
        );
        assert!(spec.paths.paths.contains_key("/v1/auth/mfa/recovery"));
        assert!(spec.paths.paths.contains_key("/v1/auth/session"));
        assert!(spec.paths.paths.contains_key("/v1/auth/logout"));
        assert!(spec.paths.paths.contains_key("/v1/auth/admin/status"));
        assert!(spec.paths.paths.contains_key("/v1/auth/admin/bootstrap"));
        assert!(spec.paths.paths.contains_key("/v1/auth/admin/elevate"));
        assert!(spec.paths.paths.contains_key("/v1/me"));
        assert!(spec.paths.paths.contains_key("/v1/me/sessions"));
        assert!(spec.paths.paths.contains_key("/v1/me/sessions/{sid}"));
        assert!(spec.paths.paths.contains_key("/v1/me/mfa/recovery-codes"));
        assert!(spec.paths.paths.contains_key("/v1/orgs"));
        assert!(spec.paths.paths.contains_key("/v1/orgs/{org_slug}"));
        assert!(
            spec.paths
                .paths
                .contains_key("/v1/orgs/{org_slug}/projects")
        );
        assert!(
            spec.paths
                .paths
                .contains_key("/v1/orgs/{org_slug}/projects/{project_slug}/envs")
        );
        assert!(
            spec.paths
                .paths
                .contains_key("/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}/apps")
        );

        let document = serde_json::to_string(&spec)?;
        assert!(!document.contains("\"UserLogin\""));
        assert!(!document.contains("\"UserRegister\""));
        Ok(())
    }

    #[tokio::test]
    async fn legacy_password_routes_are_not_registered() -> Result<()> {
        // The full router needs its state even though no handler runs for these paths.
        let pool =
            sqlx::postgres::PgPoolOptions::new().connect_lazy("postgres://localhost/permesi")?;
        let (router, _) = api_router().split_for_parts();
        let router = router.with_state(AppState::for_tests(pool)?);

        for path in ["/user/login", "/user/register"] {
            let response = router
                .clone()
                .oneshot(Request::post(path).body(Body::empty())?)
                .await?;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        }

        Ok(())
    }

    #[test]
    fn oauth_openapi_registers_only_implemented_protocol_endpoints() -> Result<()> {
        let spec = openapi();
        let base =
            "/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}/apps/{app_id}/oauth";
        for suffix in [
            "/clients",
            "/clients/{client_id}",
            "/clients/{client_id}/redirect-uris",
            "/clients/{client_id}/scopes",
            "/scopes",
            "/scopes/{scope_id}",
        ] {
            assert!(spec.paths.paths.contains_key(&format!("{base}{suffix}")));
        }
        for path in ["/introspect", "/jwks"] {
            assert!(!spec.paths.paths.contains_key(path));
        }
        for path in [
            "/token",
            "/revoke",
            "/userinfo",
            "/authorize",
            "/authorize/resume",
            "/authorize/consent",
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
            "/.well-known/jwks.json",
            "/jwks.json",
        ] {
            assert!(spec.paths.paths.contains_key(path));
        }
        let tags = spec.tags.as_ref().context("OpenAPI tags missing")?;
        for name in ["oauth-clients", "oauth-scopes"] {
            assert!(tags.iter().any(|tag| tag.name == name));
        }
        let document = serde_json::to_string(&spec)?;
        assert!(!document.contains("secret_hash"));
        let json = serde_json::to_value(&spec)?;
        assert_userinfo_contract(&json)?;
        let schemas = json
            .get("components")
            .and_then(|v| v.get("schemas"))
            .context("missing components")?
            .as_object()
            .context("missing schemas")?;
        for (name, schema) in schemas {
            assert_eq!(
                schema
                    .get("properties")
                    .and_then(|v| v.get("client_secret"))
                    .is_some(),
                name == "IssuedSecretResponse",
                "{name}"
            );
        }
        let issuance = "#/components/schemas/IssuedSecretResponse";
        let exposed: Vec<_> = json
            .get("paths")
            .context("missing paths")?
            .as_object()
            .context("missing paths")?
            .iter()
            .filter(|(_, value)| value.to_string().contains(issuance))
            .map(|(path, _)| path.as_str())
            .collect();
        assert_eq!(
            exposed,
            vec![
                format!("{base}/clients/{{client_id}}/secrets"),
                format!("{base}/clients/{{client_id}}/secrets/rotate")
            ]
        );
        let json = serde_json::to_value(&spec)?;
        let paths = json
            .get("paths")
            .and_then(serde_json::Value::as_object)
            .context("missing paths")?;
        for (path, methods) in paths.iter().filter(|(path, _)| path.starts_with(base)) {
            for (method, operation) in methods.as_object().context("missing methods")? {
                let responses = operation.get("responses").context("missing responses")?;
                if operation.get("requestBody").is_some() {
                    assert!(responses.get("415").is_some(), "{path} {method}");
                    assert!(responses.get("422").is_some(), "{path} {method}");
                } else {
                    assert!(responses.get("415").is_none(), "{path} {method}");
                    assert!(responses.get("422").is_none(), "{path} {method}");
                }
                if method == "get" || method == "delete" {
                    assert!(responses.get("409").is_none(), "{path} {method}");
                }
            }
        }
        assert_eq!(document, serde_json::to_string(&openapi())?);
        Ok(())
    }

    /// Checks the exact Bearer and error contract for both implemented `UserInfo` methods.
    fn assert_userinfo_contract(json: &serde_json::Value) -> Result<()> {
        assert_eq!(
            json.pointer("/components/securitySchemes/oidc_access_token/scheme"),
            Some(&serde_json::Value::String("bearer".into()))
        );
        for method in ["get", "post"] {
            let operation = json
                .pointer(&format!("/paths/~1userinfo/{method}"))
                .context("missing UserInfo operation")?;
            assert_eq!(
                operation.pointer("/security/0/oidc_access_token"),
                Some(&serde_json::json!([]))
            );
            for status in ["401", "429", "503"] {
                assert_eq!(
                    operation.pointer(&format!(
                        "/responses/{status}/content/application~1json/schema/$ref"
                    )),
                    Some(&serde_json::Value::String(
                        "#/components/schemas/ErrorEnvelope".into()
                    ))
                );
            }
        }
        Ok(())
    }
}
