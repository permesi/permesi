//! User detail route guarded by the auth gate. Copyable identifiers and readable
//! UTC metadata keep the profile inspectable; authorization remains with the API.

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Button, CopyValue, DateTime, EmptyValue, Icon, IconName, MetaItem,
        Spinner, icon_size,
    },
    features::{
        auth::RequireAdmin,
        users::{client, types::UserDetail},
    },
    routes::{
        oauth::reauth::{ReauthenticateDialog, needs_reauthentication},
        paths,
    },
};
use leptos::prelude::*;
use leptos_router::{components::A, hooks::use_params, params::Params};

/// Typed route params for `/users/:id`.
#[derive(Params, PartialEq, Clone)]
struct UserParams {
    id: Option<String>,
}

/// Renders the user detail view and fetches data by id.
#[component]
pub fn UserDetailPage() -> impl IntoView {
    let params = use_params::<UserParams>();
    let params_for_fetch = params;
    let role_message = RwSignal::new(String::new());
    let user = LocalResource::new(move || {
        let id = params_for_fetch
            .get()
            .ok()
            .and_then(|params| params.id)
            .unwrap_or_default();
        async move {
            if id.trim().is_empty() {
                return Err(AppError::Config("User id is required.".to_string()));
            }

            client::get_user(&id).await
        }
    });

    view! {
        <RequireAdmin children=move || view! {
            <div class="space-y-6">
                <div class="flex flex-wrap items-center gap-4">
                    <A
                        href={paths::USERS}
                        {..}
                        class="cursor-pointer p-2 text-gray-500 hover:text-gray-700 dark:hover:text-gray-300 rounded-lg hover:bg-gray-100 dark:hover:bg-gray-800 focus-visible:ring-2 focus-visible:ring-blue-500 transition-colors"
                        aria-label="Back to users"
                        title="Back to users"
                    >
                        <Icon name=IconName::Back size=icon_size::CONTROL />
                    </A>
                    <div class="min-w-0 flex-1 space-y-1">
                        <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">
                            "User Detail"
                        </h1>
                        <p class="text-sm text-gray-500 dark:text-gray-400">
                            "Viewing detailed profile and metadata for this user."
                        </p>
                    </div>
                    <button type="button" on:click=move |_| user.refetch()
                        class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-gray-300 px-3 py-2 text-sm text-gray-700 hover:bg-gray-50 focus-visible:ring-2 focus-visible:ring-blue-500 dark:border-gray-600 dark:text-gray-200 dark:hover:bg-gray-800">
                        <Icon name=IconName::Refresh size=icon_size::INLINE />
                        "Refresh"
                    </button>
                </div>

                <Suspense fallback=move || view! { <Spinner /> }.into_any()>
                    {move || match user.get() {
                        Some(Ok(detail)) => {
                            render_user_detail(detail, role_message, Callback::new(move |()| user.refetch())).into_any()
                        }
                        Some(Err(err)) => {
                            view! { <Alert kind=AlertKind::Error message=err.to_string() /> }.into_any()
                        }
                        None => view! { <Spinner /> }.into_any(),
                    }}
                </Suspense>
            </div>
        } />
    }
}

/// Displays a fetched user record and its platform-role action.
fn render_user_detail(
    detail: UserDetail,
    role_message: RwSignal<String>,
    on_success: Callback<()>,
) -> impl IntoView {
    let display_name = detail.display_name.clone();
    let locale = detail.locale.clone();
    let role = detail.role.clone().unwrap_or_else(|| "user".to_string());
    let operator_id = detail.id.clone();
    let operator_email = detail.email.clone();
    let copy_id = detail.id.clone();
    let activity_id = detail.id.clone();
    let picture_id = detail.id.clone();
    let username_id = detail.id.clone();
    let connected_id = detail.id.clone();
    let session_id = detail.id.clone();
    let session_email = detail.email.clone();

    view! {
        <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div class="min-w-0 lg:col-span-2 space-y-6">
                <div class="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 shadow-sm overflow-hidden">
                    <div class="px-6 py-4 border-b border-gray-100 dark:border-gray-700 bg-gray-50/50 dark:bg-gray-900/20">
                        <h2 class="text-sm font-semibold text-gray-900 dark:text-white">
                            "Profile Information"
                        </h2>
                    </div>
                    <div class="grid min-w-0 gap-4 p-6 xl:grid-cols-2">
                        <dl class="min-w-0">
                            <MetaItem icon=IconName::Mail label="Email Address">{detail.email}</MetaItem>
                            <MetaItem icon=IconName::Globe label="Locale">{locale.map_or_else(|| view! { <EmptyValue /> }.into_any(), IntoAny::into_any)}</MetaItem>
                        </dl>
                        <dl class="min-w-0">
                            <MetaItem icon=IconName::Person label="Display Name">{display_name.map_or_else(|| view! { <EmptyValue /> }.into_any(), IntoAny::into_any)}</MetaItem>
                        </dl>
                        <dl class="min-w-0 xl:col-span-2">
                            <MetaItem icon=IconName::Identifier label="Internal ID">
                                <CopyValue value=copy_id label="user ID" compact=true />
                            </MetaItem>
                        </dl>
                    </div>
                </div>

                <super::username::UsernameCard user_id=username_id />

                <super::picture::PictureCard user_id=picture_id />

                <super::applications::ConnectedApplications user_id=connected_id />

                <super::operator::OperatorManager user_id=operator_id email=operator_email />

                <div class="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 shadow-sm overflow-hidden">
                    <div class="px-6 py-4 border-b border-gray-100 dark:border-gray-700 bg-gray-50/50 dark:bg-gray-900/20">
                        <h2 class="text-sm font-semibold text-gray-900 dark:text-white">
                            "Platform Role"
                        </h2>
                    </div>
                    <div class="p-6">
                        <RoleManager
                            success=role_message
                            user_id=detail.id.clone()
                            current_role=role
                            on_success=on_success
                        />
                    </div>
                </div>
            </div>
            <div class="min-w-0 space-y-6">
                <div class="bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 shadow-sm overflow-hidden">
                    <div class="px-6 py-4 border-b border-gray-100 dark:border-gray-700 bg-gray-50/50 dark:bg-gray-900/20">
                        <h2 class="text-sm font-semibold text-gray-900 dark:text-white">
                            "Metadata"
                        </h2>
                    </div>
                    <dl class="p-6">
                        <MetaItem icon=IconName::Calendar label="Joined">
                            <DateTime value=detail.created_at with_time=true />
                        </MetaItem>
                        <MetaItem icon=IconName::Clock label="Last Updated">
                            <DateTime value=detail.updated_at with_time=true />
                        </MetaItem>
                        <MetaItem icon=IconName::SignIn label="Last Login">
                            {detail.last_login_at.map_or_else(
                                || view! { <EmptyValue text=if detail.login_tracking_complete == Some(true) { "Never" } else { "Not recorded" } /> }.into_any(),
                                |value| view! { <DateTime value with_time=true /> }.into_any(),
                            )}
                        </MetaItem>
                        {detail.came_with.map(|provider| view! {
                            <MetaItem icon=IconName::KeyRound label="Sign-in Provider">{provider}</MetaItem>
                        })}
                        {detail.company.map(|company| view! {
                            <MetaItem icon=IconName::Users label="Let In By">{company}</MetaItem>
                        })}
                    </dl>
                    <div class="px-6 pb-6">
                        <A
                            href=format!("{}?account={}", paths::ADMIN_ACTIVITY, activity_id)
                            attr:class="cursor-pointer rounded text-sm text-blue-600 hover:underline focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-blue-400"
                        >
                            "View sign-in activity"
                        </A>
                    </div>
                    <super::sign_out::SignOutPerson user_id=session_id email=session_email />
                </div>
            </div>
        </div>
    }
}

/// Edits the platform role with the existing server-authorized action.
#[component]
fn RoleManager(
    user_id: String,
    current_role: String,
    /// Belongs to the page: a change loads the person again and builds this part anew.
    success: RwSignal<String>,
    on_success: Callback<()>,
) -> impl IntoView {
    let (selected_role, set_selected_role) = signal(current_role.clone());
    let (error, set_error) = signal::<Option<AppError>>(None);
    let reauth = RwSignal::new(false);

    let update_action = Action::new_local(move |(id, role): &(String, String)| {
        let id = id.clone();
        let role = role.clone();
        async move { client::set_user_role(&id, &role).await }
    });

    Effect::new(move |_| {
        if let Some(result) = update_action.value().get() {
            match result {
                Ok(()) => {
                    set_error.set(None);
                    success.set("Platform role updated.".to_owned());
                    on_success.run(());
                }
                Err(err) if needs_reauthentication(&err) => {
                    success.set(String::new());
                    reauth.set(true);
                }
                Err(err) => {
                    success.set(String::new());
                    set_error.set(Some(err));
                }
            }
        }
    });

    let roles = vec!["owner", "admin", "editor", "member"];
    let role_label = current_role.clone();

    view! {
        <div class="space-y-4">
            <dl><MetaItem icon=IconName::Shield label="Current role">{role_label}</MetaItem></dl>
            <div class="space-y-2">
                <label for="user-platform-role" class="block text-sm font-medium text-gray-900 dark:text-white">
                    "Assign platform role"
                </label>
                <div class="flex flex-col sm:flex-row sm:items-center gap-4">
                    <select
                        id="user-platform-role"
                        class="bg-gray-50 border border-gray-300 text-gray-900 text-sm rounded-lg focus:ring-blue-500 focus:border-blue-500 block w-full sm:w-64 p-2.5 dark:bg-gray-700 dark:border-gray-600 dark:placeholder-gray-400 dark:text-white dark:focus:ring-blue-500 dark:focus:border-blue-500"
                        on:change=move |ev| {
                            set_selected_role.set(event_target_value(&ev));
                            success.set(String::new());
                        }
                    >
                        <option value="none" selected=move || selected_role.get() == "none" disabled=true>
                            "Select a role..."
                        </option>
                        <option value="user" selected=move || selected_role.get() == "user" disabled=true>"USER (default)"</option>
                        {roles.into_iter().map(|r| {
                            let r_val = r.to_string();
                            view! {
                                <option value=r_val.clone() selected=move || selected_role.get() == r_val>
                                    {r.to_uppercase()}
                                </option>
                            }
                        }).collect_view()}
                    </select>

                    <Button
                        disabled=move || update_action.pending().get() || selected_role.get() == current_role || selected_role.get() == "none"
                        on_click=move |_| {
                            set_error.set(None);
                            success.set(String::new());
                            update_action.dispatch((user_id.clone(), selected_role.get_untracked()));
                        }
                    >
                        {move || if update_action.pending().get() { "Updating…" } else { "Update Role" }}
                    </Button>
                </div>
            </div>

            <div aria-live="polite">
                {move || {
                    let msg = success.get();
                    (!msg.is_empty()).then(|| view! { <Alert kind=AlertKind::Success message=msg /> })
                }}
            </div>

            <Show when=move || error.get().is_some()>
                <Alert kind=AlertKind::Error message=error.get().map_or_else(String::new, |err| err.to_string()) />
            </Show>
            <ReauthenticateDialog id="role-reauth" error_id="role-reauth-error" open=reauth verified=move |()| {
                success.set("Confirmed. Press Update Role again.".to_owned());
            } />

            <p class="text-xs text-gray-500 dark:text-gray-400">
                "Warning: Changing platform roles affects global permissions for this user."
            </p>
        </div>
    }
}
