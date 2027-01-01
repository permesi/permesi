use super::handlers::{
    MAX_WEBAUTHN_JSON_BYTES, activity, applications, auth, authorize, health, me, me_webauthn,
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
        .routes(routes!(auth::passkey_reauth::passkey_reauth_start))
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
        .merge(operator_routes())
        .merge(provider_routes())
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
        .routes(routes!(me::deletion::delete_me))
        .routes(routes!(me::list_sessions))
        .routes(routes!(me::sign_out::sign_out_everywhere_me))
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
        .routes(routes!(users::search::search_users))
        .routes(routes!(users::get_user))
        .routes(routes!(users::patch_user))
        .routes(routes!(users::delete_user))
        .routes(routes!(users::set_user_role))
        .merge(user_lifecycle_routes())
        .merge(application_routes());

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
        tagged("applications", "Applications and who may sign in to them"),
        Tag::new("oauth-clients"),
        tagged("machines", "Programs that get tokens for themselves"),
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
        .routes(routes!(auth::passkey_reauth::passkey_reauth_finish))
        .routes(routes!(auth::mfa::webauthn::register_finish))
        .routes(routes!(auth::mfa::webauthn::authenticate_finish))
        .routes(routes!(me_webauthn::register_finish))
        .layer(DefaultBodyLimit::max(MAX_WEBAUTHN_JSON_BYTES))
}

fn user_lifecycle_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(users::lifecycle::suspend))
        .routes(routes!(users::lifecycle::sign_out_person))
        .routes(routes!(users::lifecycle::reactivate))
        .routes(routes!(users::everybody::sign_everybody_out))
        .routes(routes!(users::operator::get_operator))
        .routes(routes!(users::operator::request_enable))
        .routes(routes!(users::operator::enable))
        .routes(routes!(users::operator::disable))
}

/// Register operator status, step-up and platform settings routes.
fn operator_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(auth::admin::admin_status))
        .routes(routes!(auth::admin::admin_infra))
        .routes(routes!(auth::admin_flow_check::flow_check))
        .merge(
            OpenApiRouter::new()
                .routes(routes!(auth::admin::admin_bootstrap))
                .routes(routes!(auth::admin::admin_elevate))
                .routes(routes!(auth::admin_passkey::operator_passkey_start))
                .routes(routes!(auth::admin_passkey::operator_passkey_elevate))
                .routes(routes!(
                    auth::admin_passkey_trust::operator_passkey_trust_start
                ))
                .routes(routes!(auth::admin_passkey_trust::operator_passkey_trust))
                .routes(routes!(auth::admin_passkey_trust::untrust_passkey))
                .routes(routes!(auth::admin_passkey::operator_link))
                .layer(DefaultBodyLimit::max(auth::admin::MAX_BODY_BYTES)),
        )
        .routes(routes!(
            auth::admin_user_images::get_user_images,
            auth::admin_user_images::set_user_images
        ))
        .routes(routes!(
            auth::admin_email_registration::get_email_registration,
            auth::admin_email_registration::set_email_registration
        ))
        .routes(routes!(
            auth::admin_human_check::get_human_check,
            auth::admin_human_check::set_human_check
        ))
        .routes(routes!(
            auth::admin_request_limits::get_request_limits,
            auth::admin_request_limits::set_request_limits
        ))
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
const SESSION_FREE: [&str; 17] = [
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
    "/v1/auth/providers",
    "/v1/auth/provider/{provider}/login",
    "/v1/auth/provider/{provider}/callback",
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
    // Used by a query parameter only, and those do not register their type.
    components.schemas.insert(
        <activity::ActivityOutcome as utoipa::ToSchema>::name().into_owned(),
        <activity::ActivityOutcome as utoipa::PartialSchema>::schema(),
    );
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
            "/authorize/resume"
            | "/v1/auth/authorization-provider"
            | "/v1/auth/authorization"
            | "/v1/auth/authorization/decline" => browser.clone(),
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
                .routes(routes!(token::introspect))
                .layer(axum::middleware::map_response(token::prevent_cache)),
        )
        .merge(
            OpenApiRouter::new()
                .routes(routes!(userinfo::get))
                .routes(routes!(userinfo::post))
                .layer(axum::middleware::map_response(userinfo::prevent_cache)),
        )
        .routes(routes!(applications::credentials::list_secrets))
        .routes(routes!(applications::credentials::create_secret))
        .routes(routes!(applications::credentials::rotate_secret))
        .routes(routes!(applications::credentials::revoke_secret))
        .layer(axum::middleware::map_response(
            applications::credentials::prevent_cache,
        ))
        .routes(routes!(authorize::discovery))
        .routes(routes!(authorize::authorization_server_metadata))
        .routes(routes!(authorize::well_known_jwks))
        .routes(routes!(authorize::jwks))
        .routes(routes!(authorize::authorize))
        .routes(routes!(authorize::resume))
        .routes(routes!(authorize::consent))
        .routes(routes!(
            authorize::provider_hint::get_choice,
            authorize::provider_hint::post_choice
        ))
        .routes(routes!(authorize::sign_in::get_pending))
        .routes(routes!(authorize::sign_in::post_decline))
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

/// Registers the two views of sign-in activity; errors are not cacheable either.
fn activity_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(activity::list_my_activity))
        .routes(routes!(activity::list_platform_activity))
        .layer(axum::middleware::map_response(me::grants::prevent_cache))
}

/// Registers signing in with an outside provider, connecting one, and its settings.
fn provider_routes() -> OpenApiRouter<AppState> {
    use auth::providers::{admin, connect, login, rules, servers};
    OpenApiRouter::new()
        .routes(routes!(login::list_providers))
        .routes(routes!(login::start_login))
        .routes(routes!(login::provider_callback))
        .routes(routes!(connect::list_my_providers))
        .routes(routes!(
            connect::connect_provider,
            connect::disconnect_provider
        ))
        .routes(routes!(admin::list_provider_settings))
        .routes(routes!(admin::put_provider_settings))
        .routes(routes!(servers::check_provider))
        .routes(routes!(servers::add_provider))
        .routes(routes!(servers::delete_provider))
        .routes(routes!(rules::list_provider_rules))
        .routes(routes!(rules::add_provider_rule))
        .routes(routes!(rules::delete_provider_rule))
}

/// Registers application management. Every handler requires an enabled platform operator.
fn application_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(applications::registry::create_application))
        .routes(routes!(applications::registry::list_applications))
        .routes(routes!(applications::registry::get_application))
        .routes(routes!(applications::registry::patch_application))
        .routes(routes!(applications::registry::delete_application))
        .routes(routes!(applications::people::list_application_users))
        .routes(routes!(
            applications::connections::list_application_connections
        ))
        .routes(routes!(applications::connections::list_user_applications))
        .routes(routes!(applications::people::add_application_user))
        .routes(routes!(applications::people::put_application_user))
        .routes(routes!(applications::people::delete_application_user))
        .routes(routes!(applications::rules::list_application_rules))
        .routes(routes!(applications::rules::add_application_rule))
        .routes(routes!(applications::rules::delete_application_rule))
        .routes(routes!(applications::clients::create_client))
        .routes(routes!(applications::clients::list_clients))
        .routes(routes!(applications::clients::get_client))
        .routes(routes!(applications::clients::patch_client))
        .routes(routes!(applications::clients::delete_client))
        .routes(routes!(applications::clients::get_redirects))
        .routes(routes!(applications::clients::replace_redirects))
        .routes(routes!(applications::clients::get_client_scopes))
        .routes(routes!(applications::clients::replace_client_scopes))
        .routes(routes!(applications::scopes::create_scope))
        .routes(routes!(applications::scopes::list_scopes))
        .routes(routes!(applications::scopes::patch_scope))
        .routes(routes!(applications::scopes::delete_scope))
        .merge(
            OpenApiRouter::new()
                .routes(routes!(applications::machines::list_machines))
                .routes(routes!(applications::machines::create_machine))
                .routes(routes!(applications::machines::get_machine))
                .routes(routes!(applications::machines::patch_machine))
                .routes(routes!(applications::machines::delete_machine))
                .routes(routes!(applications::machines::replace_machine_scopes))
                .routes(routes!(applications::machines::create_machine_secret))
                .routes(routes!(applications::machines::end_machine_secret))
                .layer(axum::middleware::map_response(
                    applications::machines::finish_response,
                )),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Context, Result};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use serde_json::Value;
    use tower::ServiceExt;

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
                        "{provider}" => "google",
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

    /// Generated clients name their functions after these identifiers.
    #[test]
    fn operation_ids_are_unique() -> Result<()> {
        let document = serde_json::to_value(openapi())?;
        let paths = document
            .get("paths")
            .and_then(serde_json::Value::as_object)
            .context("OpenAPI paths")?;
        let mut seen = std::collections::HashSet::new();
        for (path, item) in paths {
            for operation in item.as_object().context("path item")?.values() {
                let id = operation.get("operationId").and_then(|id| id.as_str());
                if let Some(id) = id {
                    assert!(seen.insert(id.to_owned()), "{path} repeats {id}");
                }
            }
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

    /// Every application write says who may call it and that a deadline can cut it short.
    #[test]
    fn application_writes_document_authority_and_deadlines() -> Result<()> {
        let document = serde_json::to_value(openapi())?;
        for (path, method) in [
            ("/v1/applications", "post"),
            ("/v1/applications/{app_id}", "patch"),
            ("/v1/applications/{app_id}", "delete"),
            ("/v1/applications/{app_id}/users", "post"),
            ("/v1/applications/{app_id}/users/{user_id}", "put"),
            ("/v1/applications/{app_id}/users/{user_id}", "delete"),
        ] {
            let responses = document
                .get("paths")
                .and_then(|paths| paths.get(path))
                .and_then(|operations| operations.get(method))
                .and_then(|operation| operation.get("responses"))
                .context("Missing application write")?;
            for status in ["401", "403", "503"] {
                assert_eq!(
                    responses
                        .get(status)
                        .and_then(|r| r.pointer("/content/application~1json/schema/$ref"))
                        .and_then(serde_json::Value::as_str),
                    Some("#/components/schemas/ErrorEnvelope"),
                    "{method} {path} {status}"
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
        assert!(spec.paths.paths.contains_key("/v1/applications"));
        // Removed in 0.7.0: no route may bring the old hierarchy back.
        assert!(!spec.paths.paths.keys().any(|path| path.contains("/orgs")));

        let document = serde_json::to_string(&spec)?;
        assert!(!document.contains("\"UserLogin\""));
        assert!(!document.contains("\"UserRegister\""));
        Ok(())
    }

    /// Secrets are only in the answers that make one, and only there.
    fn assert_secret_exposure(json: &serde_json::Value, base: &str) -> Result<()> {
        let schemas = json
            .get("components")
            .and_then(|v| v.get("schemas"))
            .context("missing components")?
            .as_object()
            .context("missing schemas")?;
        for (name, schema) in schemas {
            let secret = schema.pointer("/properties/client_secret");
            // Operators send the secret of a sign-in provider; no answer contains it.
            let only_sent = ["ProviderChange", "NewProvider"].contains(&name.as_str())
                && secret.and_then(|v| v.get("writeOnly")) == Some(&serde_json::json!(true));
            assert_eq!(
                secret.is_some(),
                ["IssuedSecretResponse", "IssuedMachineSecretResponse"].contains(&name.as_str())
                    || only_sent,
                "{name}"
            );
        }
        // A new machine comes with its first secret, inside CreatedMachineResponse.
        for (schemas, expected) in [
            (
                vec!["IssuedSecretResponse"],
                vec![
                    "/clients/{client_id}/secrets",
                    "/clients/{client_id}/secrets/rotate",
                ],
            ),
            (
                vec!["IssuedMachineSecretResponse", "CreatedMachineResponse"],
                vec!["/machines", "/machines/{machine_id}/secrets"],
            ),
        ] {
            let mut exposed = Vec::new();
            for (path, operations) in json
                .get("paths")
                .and_then(|paths| paths.as_object())
                .context("missing paths")?
            {
                for (method, operation) in operations.as_object().context("operations")? {
                    let text = operation.to_string();
                    if schemas
                        .iter()
                        .any(|name| text.contains(&format!("#/components/schemas/{name}\"")))
                    {
                        exposed.push(format!("{method} {path}"));
                    }
                }
            }
            let expected: Vec<_> = expected
                .iter()
                .map(|path| format!("post {base}{path}"))
                .collect();
            assert_eq!(exposed, expected, "{schemas:?}");
        }
        let holders: Vec<_> = schemas
            .iter()
            .filter(|(_, schema)| {
                schema
                    .to_string()
                    .contains("#/components/schemas/IssuedMachineSecretResponse\"")
            })
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(holders, ["CreatedMachineResponse"]);
        Ok(())
    }

    #[test]
    fn oauth_openapi_registers_only_implemented_protocol_endpoints() -> Result<()> {
        let spec = openapi();
        let base = "/v1/applications/{app_id}";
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
        assert!(!spec.paths.paths.contains_key("/jwks"));
        for path in [
            "/token",
            "/revoke",
            "/introspect",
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
        assert_secret_exposure(&json, base)?;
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

    #[test]
    fn openapi_references_point_to_something() -> Result<()> {
        fn walk<'a>(value: &'a Value, found: &mut Vec<&'a str>) {
            if let Some(reference) = value.get("$ref").and_then(Value::as_str) {
                found.push(reference);
            }
            match value {
                Value::Object(map) => map.values().for_each(|value| walk(value, found)),
                Value::Array(items) => items.iter().for_each(|value| walk(value, found)),
                _ => {}
            }
        }
        let document = serde_json::to_value(openapi())?;
        let mut references = Vec::new();
        walk(&document, &mut references);
        assert_ne!(references.len(), 0);
        for reference in references {
            let target = reference.trim_start_matches('#');
            assert!(document.pointer(target).is_some(), "{reference}");
        }
        Ok(())
    }
}
