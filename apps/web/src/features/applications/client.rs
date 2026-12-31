//! Requests to the application endpoints. The server authorizes each one independently.

use super::types::{
    AddPersonRequest, ApplicationResponse, ApplicationUser, ConnectedPerson,
    CreateApplicationRequest, CreatedApplication, PatchApplicationRequest, PersonStatus,
    PutPersonRequest,
};
use crate::{
    app_lib::{
        AppError, Page,
        api::{patch_json_with_credentials, put_json_with_credentials},
        delete_json_with_headers_with_credentials, get_json_with_credentials,
        post_json_with_headers_with_credentials_response,
    },
    features::oauth::paths::{APPLICATIONS_API, ApplicationPaths, page_path},
};

/// Fetches one page of applications, newest first.
pub async fn list(after: Option<&str>) -> Result<Page<ApplicationResponse>, AppError> {
    get_json_with_credentials(&page_path(APPLICATIONS_API, after)).await
}

/// Creates an application with its first client. The answer has the only copy of the secret.
pub async fn create(request: &CreateApplicationRequest) -> Result<CreatedApplication, AppError> {
    post_json_with_headers_with_credentials_response(APPLICATIONS_API, request, &[]).await
}

pub async fn get(paths: &ApplicationPaths) -> Result<ApplicationResponse, AppError> {
    get_json_with_credentials(&paths.api()).await
}

/// Renames, disables or enables an application, or changes who may sign in.
pub async fn patch(
    paths: &ApplicationPaths,
    request: &PatchApplicationRequest,
) -> Result<ApplicationResponse, AppError> {
    patch_json_with_credentials(&paths.api(), request).await
}

/// Deletes an application with its clients, secrets and saved approvals.
pub async fn delete(paths: &ApplicationPaths) -> Result<(), AppError> {
    delete_json_with_headers_with_credentials(&paths.api(), &[]).await
}

/// Fetches one page of the people who are allowed or blocked individually.
pub async fn list_people(
    paths: &ApplicationPaths,
    after: Option<&str>,
) -> Result<Page<ApplicationUser>, AppError> {
    get_json_with_credentials(&page_path(&paths.people_api(), after)).await
}

/// Fetches one page of the people who are connected now.
pub async fn list_connections(
    paths: &ApplicationPaths,
    after: Option<&str>,
) -> Result<Page<ConnectedPerson>, AppError> {
    get_json_with_credentials(&page_path(&paths.connections_api(), after)).await
}

/// Allows or blocks the account with this e-mail address.
pub async fn add_person(
    paths: &ApplicationPaths,
    request: &AddPersonRequest,
) -> Result<ApplicationUser, AppError> {
    post_json_with_headers_with_credentials_response(&paths.people_api(), request, &[]).await
}

pub async fn put_person(
    paths: &ApplicationPaths,
    user_id: &str,
    status: PersonStatus,
) -> Result<ApplicationUser, AppError> {
    put_json_with_credentials(&paths.person_api(user_id), &PutPersonRequest { status }).await
}

/// Removes the exception, so that the rule of the application decides again.
pub async fn remove_person(paths: &ApplicationPaths, user_id: &str) -> Result<(), AppError> {
    delete_json_with_headers_with_credentials(&paths.person_api(user_id), &[]).await
}
