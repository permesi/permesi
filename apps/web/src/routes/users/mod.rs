//! User route group re-exported by the top-level routing module.

mod applications;
mod detail;
mod list;
mod operator;
mod picture;
mod sign_out;
mod username;

pub(crate) use detail::UserDetailPage;
pub(crate) use list::UsersListPage;

use crate::{
    app_lib::AppError,
    features::auth::{state::AuthContext, types::AdminElevateResponse},
};

/// Drops the elevation a refused operator request was sent with, never a newer one. The page
/// then asks for a new step-up in place of its content, which `true` reports.
fn elevation_refused(
    auth: AuthContext,
    err: &AppError,
    used: Option<&AdminElevateResponse>,
) -> bool {
    let AppError::Http {
        status: status @ (401 | 403),
        ..
    } = err
    else {
        return false;
    };
    let replaced = auth.forget_rejected_elevation(used);
    if *status == 401 {
        auth.reconcile_session_after_refusal();
    }
    replaced
}
