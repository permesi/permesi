//! Tells a signed-in person on the sign-in and sign-up pages who they are, and lets them leave.

use crate::{
    components::{Alert, AlertKind, Icon, IconName, icon_size},
    features::auth::state::use_auth,
    routes::paths,
};
use leptos::{prelude::*, task::spawn_local};
use leptos_router::components::A;

/// Said wherever signing out fails, because the session is still open then.
pub(crate) const SIGN_OUT_FAILED: &str =
    "We couldn't sign you out. You are still signed in; please try again.";

/// Renders the signed-in state for auth routes (login/signup).
#[component]
pub fn AlreadySignedInPanel() -> impl IntoView {
    let auth = use_auth();
    let failed = RwSignal::new(false);
    let user_email = Signal::derive(move || auth.session.get().map_or_default(|s| s.email));

    view! {
        <div class="max-w-sm mx-auto text-center space-y-6 py-8">
            <div class="flex justify-center">
                <div>
                    <Icon name=IconName::Account size=icon_size::EMPTY class="text-gray-400 dark:text-gray-500" />
                </div>
            </div>
            <div class="space-y-2">
                <h2 class="text-xl font-bold text-gray-900 dark:text-white">
                    "Already Signed In"
                </h2>
                <p class="text-gray-500 dark:text-gray-400">
                    "You are currently signed in as "
                    <span class="font-medium text-gray-900 dark:text-gray-200">
                        {move || user_email.get()}
                    </span> "."
                </p>
            </div>
            <div class="flex flex-col gap-3">
                <A
                    href={paths::ACCOUNT}
                    {..}
                    class="w-full inline-flex cursor-pointer justify-center items-center px-5 py-2.5 text-sm font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-all shadow-sm"
                >
                    "Go to My Account"
                </A>
                <button
                    on:click=move |_| {
                        failed.set(false);
                        spawn_local(async move {
                            if auth.sign_out().await.is_err() {
                                failed.set(true);
                                return;
                            }
                            if let Some(window) = web_sys::window() {
                                let _ = window.location().set_href("/");
                            }
                        });
                    }
                    class="w-full inline-flex cursor-pointer justify-center items-center px-5 py-2.5 text-sm font-medium text-gray-900 bg-white border border-gray-200 rounded-lg hover:bg-gray-100 hover:text-blue-700 dark:bg-gray-800 dark:text-gray-400 dark:border-gray-600 dark:hover:text-white dark:hover:bg-gray-700 transition-all"
                >
                    "Sign Out"
                </button>
                {move || failed.get().then(|| view! { <Alert kind=AlertKind::Error message=SIGN_OUT_FAILED.to_owned() /> })}
            </div>
        </div>
    }
}
