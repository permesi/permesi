//! Applications: the list, creating one, and the pages of one application.
//!
//! Flow Overview: [`OperatorArea`] shows these pages only to platform operators. The list links
//! to an application, whose layout loads it once and gives it to its pages. Every page still
//! gets its answer from the server, which checks the operator again for each request; hiding a
//! page here protects nothing.

mod connections;
mod create;
mod deletion;
mod list;
mod machines;
mod overview;
mod people;

pub(crate) use create::CreateApplicationPage;
pub(crate) use list::{ApplicationsPage, PRIMARY_LINK};
pub(crate) use machines::{MachinePage, MachinesPage};
pub(crate) use overview::{ApplicationLayout, ApplicationOverviewPage};
pub(crate) use people::PeoplePage;

use crate::{
    components::{StatusBadge, StatusTone},
    features::{applications::types::ApplicationResponse, auth::RequireOperator},
};
use leptos::prelude::*;
use leptos_router::components::Outlet;

/// Keeps the application pages away from people who are not operators.
#[component]
pub(crate) fn OperatorArea() -> impl IntoView {
    view! { <RequireOperator children=move || view! { <Outlet /> } /> }
}

/// Says whether people can sign in to an application at all.
#[component]
fn ApplicationStatus(application: ApplicationResponse) -> impl IntoView {
    if application.disabled_at.is_some() {
        view! { <StatusBadge tone=StatusTone::Warning label="Paused" /> }
    } else {
        view! { <StatusBadge tone=StatusTone::Positive label="Active" /> }
    }
}
