//! Requests to the machine endpoints. The server authorizes each one independently.

use super::types::{
    CreateMachineRequest, CreateMachineSecretRequest, CreatedMachine, IssuedMachineSecret, Machine,
    MachineDetail, MachineScopesRequest, PatchMachineRequest, Shown,
};
use crate::{
    app_lib::{
        AppError, Page,
        api::{patch_json_with_credentials, put_json_with_credentials},
        delete_json_with_headers_with_credentials, get_json_with_credentials,
        post_json_with_headers_with_credentials_response,
    },
    features::oauth::paths::ApplicationPaths,
};

/// Fetches one page of machines, newest first. `search` becomes part of the address, so it must
/// never be a secret.
pub async fn list(
    paths: &ApplicationPaths,
    search: &str,
    shown: Shown,
    after: Option<&str>,
) -> Result<Page<Machine>, AppError> {
    get_json_with_credentials(&paths.machines_page_api(search, shown.state(), after)).await
}

/// Adds a machine. The answer has the only copy of its secret.
pub async fn create(
    paths: &ApplicationPaths,
    request: &CreateMachineRequest,
) -> Result<CreatedMachine, AppError> {
    post_json_with_headers_with_credentials_response(&paths.machines_api(), request, &[]).await
}

pub async fn get(paths: &ApplicationPaths, id: &str) -> Result<MachineDetail, AppError> {
    get_json_with_credentials(&paths.machine_api(id)).await
}

/// Renames, stops or starts a machine.
pub async fn patch(
    paths: &ApplicationPaths,
    id: &str,
    request: &PatchMachineRequest,
) -> Result<Machine, AppError> {
    patch_json_with_credentials(&paths.machine_api(id), request).await
}

pub async fn delete(paths: &ApplicationPaths, id: &str) -> Result<(), AppError> {
    delete_json_with_headers_with_credentials(&paths.machine_api(id), &[]).await
}

/// Replaces the whole list of permissions.
pub async fn replace_scopes(
    paths: &ApplicationPaths,
    id: &str,
    request: &MachineScopesRequest,
) -> Result<Machine, AppError> {
    put_json_with_credentials(&paths.machine_scopes_api(id), request).await
}

/// Makes a new secret. The answer has its only copy, so nothing may repeat this by itself.
pub async fn create_secret(
    paths: &ApplicationPaths,
    id: &str,
    request: &CreateMachineSecretRequest,
) -> Result<IssuedMachineSecret, AppError> {
    post_json_with_headers_with_credentials_response(&paths.machine_secrets_api(id), request, &[])
        .await
}

/// Ends a secret at once.
pub async fn end_secret(paths: &ApplicationPaths, id: &str, secret: &str) -> Result<(), AppError> {
    delete_json_with_headers_with_credentials(&paths.machine_secret_api(id, secret), &[]).await
}
