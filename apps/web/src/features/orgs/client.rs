//! Client wrappers for organization-related API endpoints.

use crate::app_lib::{
    AppError, Page, get_json_with_credentials, post_json_with_headers_with_credentials_response,
};
use crate::features::oauth::paths::{ApplicationPaths, EnvironmentPaths, page_path, segment};
use crate::features::orgs::types::{
    ApplicationResponse, CreateApplicationRequest, CreateEnvironmentRequest, CreateOrgRequest,
    CreateProjectRequest, EnvironmentResponse, OrgCapabilities, OrgResponse, ProjectResponse,
};

/// Fetches one page of the organizations the current user belongs to.
pub async fn list_orgs(after: Option<&str>) -> Result<Page<OrgResponse>, AppError> {
    get_json_with_credentials(&page_path("/v1/orgs", after)).await
}

/// Loads one organization the current user belongs to.
pub async fn get_org(org_slug: &str) -> Result<OrgResponse, AppError> {
    get_json_with_credentials(&format!("/v1/orgs/{}", segment(org_slug))).await
}

/// Creates a new organization and assigns the creator as the owner.
pub async fn create_org(request: &CreateOrgRequest) -> Result<OrgResponse, AppError> {
    post_json_with_headers_with_credentials_response("/v1/orgs", request, &[]).await
}

/// Fetches one page of an organization's projects.
pub async fn list_projects(
    org_slug: &str,
    after: Option<&str>,
) -> Result<Page<ProjectResponse>, AppError> {
    let path = format!("/v1/orgs/{}/projects", segment(org_slug));
    get_json_with_credentials(&page_path(&path, after)).await
}

/// Loads one project of an organization.
pub async fn get_project(org_slug: &str, project_slug: &str) -> Result<ProjectResponse, AppError> {
    let path = format!(
        "/v1/orgs/{}/projects/{}",
        segment(org_slug),
        segment(project_slug)
    );
    get_json_with_credentials(&path).await
}

/// Creates a new project inside an organization.
pub async fn create_project(
    org_slug: &str,
    request: &CreateProjectRequest,
) -> Result<ProjectResponse, AppError> {
    let path = format!("/v1/orgs/{org_slug}/projects");
    post_json_with_headers_with_credentials_response(&path, request, &[]).await
}

/// Fetches one page of a project's environments.
pub async fn list_environments(
    org_slug: &str,
    project_slug: &str,
    after: Option<&str>,
) -> Result<Page<EnvironmentResponse>, AppError> {
    let path = format!(
        "/v1/orgs/{}/projects/{}/envs",
        segment(org_slug),
        segment(project_slug)
    );
    get_json_with_credentials(&page_path(&path, after)).await
}

/// Loads one environment by its full ancestry.
pub async fn get_environment(context: &EnvironmentPaths) -> Result<EnvironmentResponse, AppError> {
    get_json_with_credentials(&context.api()).await
}

/// Creates a new environment (e.g. Production, Staging) for a project.
pub async fn create_environment(
    org_slug: &str,
    project_slug: &str,
    request: &CreateEnvironmentRequest,
) -> Result<EnvironmentResponse, AppError> {
    let path = format!("/v1/orgs/{org_slug}/projects/{project_slug}/envs");
    post_json_with_headers_with_credentials_response(&path, request, &[]).await
}

/// Creates an application under the environment; backend org policy is authoritative.
pub async fn create_application(
    org_slug: &str,
    project_slug: &str,
    env_slug: &str,
    request: &CreateApplicationRequest,
) -> Result<ApplicationResponse, AppError> {
    let path = format!("/v1/orgs/{org_slug}/projects/{project_slug}/envs/{env_slug}/apps");
    post_json_with_headers_with_credentials_response(&path, request, &[]).await
}

/// Fetches one page of an environment's applications.
pub async fn list_applications(
    context: &EnvironmentPaths,
    after: Option<&str>,
) -> Result<Page<ApplicationResponse>, AppError> {
    get_json_with_credentials(&page_path(&context.applications_api(), after)).await
}

/// Loads one application by its full ancestry.
pub async fn get_application(context: &ApplicationPaths) -> Result<ApplicationResponse, AppError> {
    get_json_with_credentials(&context.api()).await
}

/// Soft-deletes an empty organization; the backend requires recent owner authentication.
pub async fn delete_organization(org_slug: &str, expected_id: &str) -> Result<(), AppError> {
    let path = format!("/v1/orgs/{}", segment(org_slug));
    crate::app_lib::delete_json_with_headers_with_credentials(
        &path,
        &[(
            "X-Permesi-Expected-Organization-Id".to_owned(),
            expected_id.to_owned(),
        )],
    )
    .await
}

/// Loads uncached, current full-session role eligibility without raw roles or platform scopes.
pub async fn capabilities(org_slug: &str) -> Result<OrgCapabilities, AppError> {
    let path = format!("/v1/orgs/{}/capabilities", segment(org_slug));
    get_json_with_credentials(&path).await
}

/// Soft-deletes a project only after all active environments have been removed.
pub async fn delete_project(org_slug: &str, project_slug: &str) -> Result<(), AppError> {
    let path = format!(
        "/v1/orgs/{}/projects/{}",
        segment(org_slug),
        segment(project_slug)
    );
    crate::app_lib::delete_json_with_headers_with_credentials(&path, &[]).await
}

/// Soft-deletes an empty environment under the selected complete ancestry.
pub async fn delete_environment(context: &EnvironmentPaths) -> Result<(), AppError> {
    crate::app_lib::delete_json_with_headers_with_credentials(&context.api(), &[]).await
}

/// Soft-deletes an application after its OAuth clients have been explicitly deleted.
pub async fn delete_application(context: &ApplicationPaths) -> Result<(), AppError> {
    crate::app_lib::delete_json_with_headers_with_credentials(&context.api(), &[]).await
}
