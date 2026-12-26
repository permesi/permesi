//! Organizations list route. Shows all tenants the user belongs to and allows
//! administrators to create new ones. Linked cards show wrapping slugs and readable
//! creation dates; identifiers remain on detail pages to avoid nested controls.

use crate::{
    app_lib::{AppError, Page},
    components::{
        Alert, AlertKind, Button, DateTime, EntityHeader, Icon, IconName, MetaItem, PageCursor,
        Pager, Spinner, icon_size, ui::Dialog,
    },
    features::orgs::{
        client,
        types::{CreateOrgRequest, OrgResponse},
    },
    routes::paths,
};
use leptos::prelude::*;
use leptos_router::components::A;

/// Renders the organizations list view.
#[component]
pub fn OrgsListPage() -> impl IntoView {
    let cursor = PageCursor::new();
    let orgs = LocalResource::new(move || {
        let after = cursor.after();
        async move { client::list_orgs(after.as_deref()).await }
    });
    let restart = move || {
        cursor.restart();
        orgs.refetch();
    };

    view! {
        <div class="space-y-6">
            <div class="flex flex-wrap items-start justify-between gap-4">
                <div class="min-w-0 space-y-1">
                    <p class="text-xs font-semibold uppercase tracking-wider text-gray-500 dark:text-gray-400">
                        "Developer Console"
                    </p>
                    <h1 class="text-2xl font-semibold text-gray-900 dark:text-white">
                        "Organizations"
                    </h1>
                    <p class="text-sm text-gray-500 dark:text-gray-400">
                        "Manage organizations, projects, environments, applications, and Sign in with Permesi integrations."
                    </p>
                </div>
                <div class="flex flex-wrap items-center gap-3">
                    <button
                        type="button"
                        on:click=move |_| restart()
                        class="inline-flex cursor-pointer items-center gap-1.5 rounded px-2 py-2 text-sm text-gray-500 hover:bg-gray-100 hover:text-gray-900 focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-gray-400 dark:hover:bg-gray-800 dark:hover:text-white"
                    >
                        <Icon name=IconName::Refresh size=icon_size::INLINE />
                        "Refresh"
                    </button>
                    <CreateOrgModal on_success=Callback::new(move |_| restart()) />
                </div>
            </div>

            <Suspense fallback=move || view! { <Spinner /> }>
                {move || match orgs.get() {
                    Some(Ok(page)) if cursor.nothing_listed(&page) => {
                        view! {
                            <div class="text-center py-12 bg-white dark:bg-gray-800 rounded-lg border border-dashed border-gray-300 dark:border-gray-700">
                                <Icon name=IconName::Organizations size=icon_size::EMPTY class="text-gray-400 dark:text-gray-500" />
                                <h3 class="mt-2 text-sm font-medium text-gray-900 dark:text-white">"No organizations"</h3>
                                <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">"Get started by creating a new organization."</p>
                            </div>
                        }.into_any()
                    }
                    Some(Ok(page)) => {
                        let Page { items: list, next_cursor } = page;
                        view! {
                            <div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
                                <For
                                    each=move || list.clone()
                                    key=|org| org.id.clone()
                                    children=|org| {
                                        view! {
                                            <A
                                                href={paths::org_detail(&org.slug)}
                                                {..}
                                                class="block min-w-0 cursor-pointer p-5 bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 hover:border-gray-400 dark:hover:border-gray-500 focus-visible:ring-2 focus-visible:ring-blue-500 transition-colors"
                                            >
                                                <EntityHeader icon=IconName::Organizations navigable=true>{org.name}</EntityHeader>
                                                <dl class="mt-3">
                                                    <MetaItem icon=IconName::Tag label="Slug" mono=true>{org.slug}</MetaItem>
                                                    <MetaItem icon=IconName::Calendar label="Created">
                                                        <DateTime value=org.created_at />
                                                    </MetaItem>
                                                </dl>
                                            </A>
                                        }
                                    }
                                />
                            </div>
                            <Pager cursor next=next_cursor />
                        }.into_any()
                    }
                    Some(Err(err)) => {
                        view! { <Alert kind=AlertKind::Error message=err.to_string() /> }.into_any()
                    }
                    None => view! { <Spinner /> }.into_any(),
                }}
            </Suspense>
        </div>
    }
}

/// Creates an organization using the shared native dialog and server validation.
#[component]
fn CreateOrgModal(on_success: Callback<OrgResponse>) -> impl IntoView {
    let is_open = RwSignal::new(false);
    let (name, set_name) = signal(String::new());
    let (slug, set_slug) = signal(String::new());
    let (error, set_error) = signal::<Option<AppError>>(None);

    let create_action = Action::new_local(move |req: &CreateOrgRequest| {
        let req = req.clone();
        async move { client::create_org(&req).await }
    });

    Effect::new(move |_| {
        if let Some(result) = create_action.value().get() {
            match result {
                Ok(org) => {
                    is_open.set(false);
                    set_name.set(String::new());
                    set_slug.set(String::new());
                    set_error.set(None);
                    on_success.run(org);
                }
                Err(err) => set_error.set(Some(err)),
            }
        }
    });

    let on_submit = StoredValue::new(move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if create_action.pending().get_untracked() {
            return;
        }
        let name_val = name.get_untracked().trim().to_string();
        let slug_val = slug.get_untracked().trim().to_string();

        if name_val.is_empty() {
            set_error.set(Some(AppError::Config("Name is required".to_string())));
            return;
        }

        set_error.set(None);
        create_action.dispatch(CreateOrgRequest {
            name: name_val,
            slug: if slug_val.is_empty() {
                None
            } else {
                Some(slug_val)
            },
        });
    });

    view! {
        <div>
            <Button on_click=move |_| { set_error.set(None); is_open.set(true); }>
                "New Organization"
            </Button>

            <Dialog id="create-organization" title="Create Organization" open=is_open busy=create_action.pending()>
                <form on:submit=move |ev| on_submit.with_value(|f| f(ev)) class="space-y-4" aria-describedby="organization-create-error">
                    <fieldset disabled=move || create_action.pending().get() class="space-y-4">
                        <legend class="sr-only">"Organization details"</legend>
                        <div>
                            <label for="org-name" class="block mb-2 text-sm font-medium text-gray-900 dark:text-white">"Organization Name"</label>
                            <input
                                id="org-name"
                                maxlength="255"
                                type="text"
                                required
                                autofocus
                                class="bg-gray-50 border border-gray-300 text-gray-900 text-sm rounded-lg focus:ring-blue-500 focus:border-blue-500 block w-full p-2.5 disabled:opacity-60 dark:bg-gray-700 dark:border-gray-600 dark:placeholder-gray-400 dark:text-white dark:focus:ring-blue-500 dark:focus:border-blue-500"
                                placeholder="Acme Corp"
                                on:input=move |ev| set_name.set(event_target_value(&ev))
                                prop:value=move || name.get()
                            />
                        </div>

                        <div>
                            <label for="org-slug" class="block mb-2 text-sm font-medium text-gray-900 dark:text-white">"Slug (optional)"</label>
                            <input
                                id="org-slug"
                                type="text"
                                class="bg-gray-50 border border-gray-300 text-gray-900 text-sm rounded-lg focus:ring-blue-500 focus:border-blue-500 block w-full p-2.5 disabled:opacity-60 dark:bg-gray-700 dark:border-gray-600 dark:placeholder-gray-400 dark:text-white dark:focus:ring-blue-500 dark:focus:border-blue-500 font-mono"
                                placeholder="acme-corp"
                                aria-describedby="org-slug-help"
                                on:input=move |ev| set_slug.set(event_target_value(&ev))
                                prop:value=move || slug.get()
                            />
                            <p id="org-slug-help" class="mt-1 text-xs text-gray-500 dark:text-gray-400">"Leave blank to auto-generate from name."</p>
                        </div>
                    </fieldset>

                    <div id="organization-create-error" aria-live="polite">
                        {move || error.get().map(|err| view! { <Alert kind=AlertKind::Error message=err.to_string() /> })}
                    </div>

                    <div class="pt-4 flex flex-col-reverse sm:flex-row gap-3 sm:justify-end">
                        <button
                            type="button"
                            disabled=move || create_action.pending().get()
                            on:click=move |_| is_open.set(false)
                            class="cursor-pointer disabled:cursor-not-allowed disabled:opacity-50 px-5 py-2.5 text-sm font-medium text-gray-700 bg-white border border-gray-300 rounded-lg hover:bg-gray-50 focus:ring-4 focus:ring-gray-100 dark:bg-gray-800 dark:text-gray-300 dark:border-gray-600 dark:hover:bg-gray-700 dark:focus:ring-gray-700"
                        >
                            "Cancel"
                        </button>
                        <Button button_type="submit" disabled=create_action.pending()>
                            {move || if create_action.pending().get() { "Creating…" } else { "Create Organization" }}
                        </Button>
                    </div>
                </form>
            </Dialog>
        </div>
    }
}
