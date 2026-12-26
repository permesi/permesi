//! Project detail route for independent sibling environments and their applications.
//!
//! The session-backed list supplies tier-selection hints only. Creation order is
//! unrestricted; org management authorization and the production limit remain server-side.
//! Project metadata comes from the project endpoint. Environments arrive one page at a time, so
//! the tier hint covers the page shown; the server refuses a second production tier. Environment
//! cards use neutral tier labels: classification is not a health or warning state.

use super::deletion::{DeleteResource, DeleteTarget};
use crate::features::oauth::paths::EnvironmentPaths;

use crate::{
    app_lib::{AppError, Page},
    components::{
        Alert, AlertKind, Breadcrumb, BreadcrumbItem, Button, CopyValue, DateTime, EmptyValue,
        EntityHeader, Icon, IconName, MetaItem, PageCursor, Pager, Spinner, icon_size, ui::Dialog,
    },
    features::orgs::{
        client,
        types::{
            CreateEnvironmentRequest, EnvironmentResponse, ProjectResponse, production_tier_present,
        },
    },
    routes::paths,
};
use leptos::prelude::*;
use leptos_router::{components::A, hooks::use_params, params::Params};

#[derive(Params, PartialEq, Clone)]
struct ProjectParams {
    slug: Option<String>,
    project_slug: Option<String>,
}

/// Renders project metadata and independent environment cards without changing tier rules.
#[component]
pub fn ProjectDetailPage() -> impl IntoView {
    let params = use_params::<ProjectParams>();
    let project = LocalResource::new(move || {
        let p = params.get().ok();
        let org_slug = p.as_ref().and_then(|p| p.slug.clone()).unwrap_or_default();
        let project_slug = p.and_then(|p| p.project_slug).unwrap_or_default();
        async move {
            if org_slug.is_empty() || project_slug.is_empty() {
                return Err(AppError::Config("Missing route parameters".to_string()));
            }
            client::get_project(&org_slug, &project_slug).await
        }
    });

    let cursor = PageCursor::new();
    let envs = LocalResource::new(move || {
        let after = cursor.after();
        let p = params.get().ok();
        let org_slug = p.as_ref().and_then(|p| p.slug.clone()).unwrap_or_default();
        let project_slug = p
            .as_ref()
            .and_then(|p| p.project_slug.clone())
            .unwrap_or_default();

        async move {
            if org_slug.is_empty() || project_slug.is_empty() {
                return Err(AppError::Config("Missing route parameters".to_string()));
            }
            client::list_environments(&org_slug, &project_slug, after.as_deref()).await
        }
    });

    let restart = Callback::new(move |()| {
        cursor.restart();
        envs.refetch();
    });

    view! {
        <div class="space-y-6">
            {move || params.get().ok().and_then(|p| p.slug.zip(p.project_slug)).map(|(org, project)| view! {
                <Breadcrumb items=vec![
                    BreadcrumbItem::link("Organizations", paths::ORGS),
                    BreadcrumbItem::link(org.clone(), paths::org_detail(&org)),
                    BreadcrumbItem::current(project),
                ] />
            })}
            <ProjectHeader project=project envs=envs restart=restart />

            <Suspense fallback=move || view! { <Spinner /> }>
                {move || match envs.get() {
                    Some(Ok(page)) if cursor.nothing_listed(&page) => {
                        view! {
                            <div class="text-center py-12 bg-white dark:bg-gray-800 rounded-lg border border-dashed border-gray-300 dark:border-gray-700">
                                <Icon name=IconName::Environments size=icon_size::EMPTY class="text-gray-400 dark:text-gray-500" />
                                <h3 class="mt-2 text-sm font-medium text-gray-900 dark:text-white">"No environments"</h3>
                                <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">"Create an environment to get started. Either tier can be created first."</p>
                            </div>
                        }.into_any()
                    }
                    Some(Ok(page)) => {
                        let Page { items: list, next_cursor } = page;
                        view! {
                            <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
                                <For
                                    each=move || list.clone()
                                    key=|env| env.id.clone()
                                    children=move |env| view! {
                                        <EnvironmentCard
                                            env=env
                                            org=params.get().ok().and_then(|p| p.slug).unwrap_or_default()
                                            project=params.get().ok().and_then(|p| p.project_slug).unwrap_or_default()
                                        />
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
            {move || params.get().ok().and_then(|p| p.project_slug).map(|slug| {
                let org = params.get().ok().and_then(|p| p.slug).unwrap_or_default();
                view! { <DeleteResource refresh=restart target=DeleteTarget::Project(org, slug.clone()) confirmation_name=slug blocked=Signal::derive(move || match envs.get() {
                    Some(Ok(page)) if cursor.nothing_listed(&page) => None,
                    Some(Ok(_)) => Some("Delete all environments before deleting this project.".to_owned()),
                    Some(Err(_)) => Some("Unable to verify active children. Reload this page before deleting.".to_owned()),
                    None => Some("Checking active children…".to_owned()),
                }) /> }
            })}
        </div>
    }
}

/// Links to one environment with its neutral tier label.
#[component]
fn EnvironmentCard(env: EnvironmentResponse, org: String, project: String) -> impl IntoView {
    let tier = if env.tier == "production" {
        "Production"
    } else {
        "Non-Production"
    };
    let href = EnvironmentPaths {
        org,
        project,
        environment: env.slug.clone(),
    }
    .console();
    view! {
        <A href attr:class="block min-w-0 cursor-pointer p-5 bg-white dark:bg-gray-800 rounded-lg border border-gray-200 dark:border-gray-700 hover:border-gray-400 dark:hover:border-gray-500 focus-visible:ring-2 focus-visible:ring-blue-500 transition-colors">
            <EntityHeader icon=IconName::Environments navigable=true>{env.name}</EntityHeader>
            <dl class="mt-3">
                <MetaItem icon=IconName::Tag label="Slug" mono=true>{env.slug}</MetaItem>
                <MetaItem icon=IconName::Environments label="Tier">{tier}</MetaItem>
                <MetaItem icon=IconName::Calendar label="Created"><DateTime value=env.created_at /></MetaItem>
            </dl>
        </A>
    }
}

/// Shows project metadata and environment actions without inferring tier authority.
#[component]
fn ProjectHeader(
    project: LocalResource<Result<ProjectResponse, AppError>>,
    envs: LocalResource<Result<Page<EnvironmentResponse>, AppError>>,
    restart: Callback<()>,
) -> impl IntoView {
    let params = use_params::<ProjectParams>();
    view! {
        <div class="flex flex-wrap items-start justify-between gap-4">
            <div class="min-w-0 w-full space-y-1 sm:w-auto sm:flex-1">
                <h1 class="break-words text-2xl font-semibold text-gray-900 dark:text-white">
                    {move || project.get().and_then(Result::ok).map_or_else(
                        || params.get().ok().and_then(|p| p.project_slug).unwrap_or_else(|| "Project".to_owned()),
                        |project| project.name,
                    )}
                </h1>
                <p class="text-sm text-gray-500 dark:text-gray-400">
                    "Manage environments and applications for this project."
                </p>
                <div class="min-h-24 pt-2" role="group" aria-label="Project metadata">
                    <Suspense fallback=move || view! { <Spinner /> }>
                        {move || match project.get() {
                            Some(Ok(project)) => view! {
                                <dl>
                                    <MetaItem icon=IconName::Tag label="Slug" mono=true>{project.slug}</MetaItem>
                                    <MetaItem icon=IconName::Identifier label="Project ID">
                                        <CopyValue value=project.id label="project ID" compact=true />
                                    </MetaItem>
                                    <MetaItem icon=IconName::Calendar label="Created"><DateTime value=project.created_at /></MetaItem>
                                </dl>
                            }.into_any(),
                            Some(Err(_)) => view! { <EmptyValue text="Unavailable" /> }.into_any(),
                            None => ().into_any(),
                        }}
                    </Suspense>
                </div>
            </div>
            <div class="flex flex-wrap items-center gap-3">
                <button type="button" on:click=move |_| { restart.run(()); project.refetch(); }
                    class="inline-flex cursor-pointer items-center gap-1.5 rounded px-2 py-2 text-sm text-gray-500 hover:bg-gray-100 hover:text-gray-900 focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-gray-400 dark:hover:bg-gray-800 dark:hover:text-white">
                    <Icon name=IconName::Refresh size=icon_size::INLINE />"Refresh"
                </button>
                <CreateEnvModal
                    org_slug=move || params.get().ok().and_then(|p| p.slug).unwrap_or_default()
                    project_slug=move || params.get().ok().and_then(|p| p.project_slug).unwrap_or_default()
                    production_exists=Signal::derive(move || envs.get().is_some_and(|result| result.is_ok_and(|page| production_tier_present(&page.items))))
                    on_success=Callback::new(move |_| restart.run(()))
                />
            </div>
        </div>
    }
}

/// Creates either tier without prerequisites, using the current list only to avoid
/// offering a second production tier. Server authorization and validation remain authoritative.
#[component]
fn CreateEnvModal<O, P>(
    org_slug: O,
    project_slug: P,
    #[prop(into)] production_exists: Signal<bool>,
    on_success: Callback<EnvironmentResponse>,
) -> impl IntoView
where
    O: Fn() -> String + Send + Sync + 'static,
    P: Fn() -> String + Send + Sync + 'static,
{
    let is_open = RwSignal::new(false);
    let (name, set_name) = signal(String::new());
    let (slug, set_slug) = signal(String::new());
    let (tier, set_tier) = signal("non_production".to_string());
    let (error, set_error) = signal::<Option<AppError>>(None);

    Effect::new(move |_| {
        if production_exists.get() && tier.get_untracked() == "production" {
            set_tier.set("non_production".to_owned());
        }
    });

    let create_action = Action::new_local(
        move |(o, p, req): &(String, String, CreateEnvironmentRequest)| {
            let o = o.clone();
            let p = p.clone();
            let req = req.clone();
            async move { client::create_environment(&o, &p, &req).await }
        },
    );

    Effect::new(move |_| {
        if let Some(result) = create_action.value().get() {
            match result {
                Ok(env) => {
                    is_open.set(false);
                    set_name.set(String::new());
                    set_slug.set(String::new());
                    set_error.set(None);
                    on_success.run(env);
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
        if production_exists.get_untracked() && tier.get_untracked() == "production" {
            set_error.set(Some(AppError::Config(
                "This project already has an active production environment.".to_owned(),
            )));
            return;
        }
        let name_val = name.get_untracked().trim().to_string();
        let slug_val = slug.get_untracked().trim().to_string();

        if name_val.is_empty() || slug_val.is_empty() {
            set_error.set(Some(AppError::Config(
                "Name and slug are required".to_string(),
            )));
            return;
        }

        create_action.dispatch((
            org_slug(),
            project_slug(),
            CreateEnvironmentRequest {
                name: name_val,
                slug: slug_val,
                tier: tier.get_untracked(),
            },
        ));
    });

    view! {
        <div>
            <Button on_click=move |_| { set_error.set(None); is_open.set(true); }>
                "New Environment"
            </Button>

            <Dialog id="create-environment" title="Create Environment" open=is_open busy=create_action.pending()>
                        <form on:submit=move |ev| on_submit.with_value(|f| f(ev)) class="space-y-4" aria-describedby="environment-error">
                            <fieldset disabled=move || create_action.pending().get() class="space-y-4"><legend class="sr-only">"Environment configuration"</legend>
                            <div>
                                <label for="environment-name" class="block mb-2 text-sm font-medium text-gray-900 dark:text-white">"Environment Name"</label>
                                <input
                                    id="environment-name"
                                    maxlength="255"
                                    type="text"
                                    required
                                    class="bg-gray-50 border border-gray-300 text-gray-900 text-sm rounded-lg focus:ring-blue-500 focus:border-blue-500 block w-full p-2.5 dark:bg-gray-700 dark:border-gray-600 dark:placeholder-gray-400 dark:text-white dark:focus:ring-blue-500 dark:focus:border-blue-500"
                                    placeholder="Development"
                                    on:input=move |ev| set_name.set(event_target_value(&ev))
                                    prop:value=move || name.get()
                                />
                            </div>

                            <div>
                                <label for="environment-slug" class="block mb-2 text-sm font-medium text-gray-900 dark:text-white">"Slug"</label>
                                <input
                                    id="environment-slug"
                                    type="text"
                                    required
                                    minlength="2"
                                    maxlength="32"
                                    class="bg-gray-50 border border-gray-300 text-gray-900 text-sm rounded-lg focus:ring-blue-500 focus:border-blue-500 block w-full p-2.5 dark:bg-gray-700 dark:border-gray-600 dark:placeholder-gray-400 dark:text-white dark:focus:ring-blue-500 dark:focus:border-blue-500 font-mono"
                                    placeholder="dev"
                                    on:input=move |ev| set_slug.set(event_target_value(&ev))
                                    prop:value=move || slug.get()
                                />
                            </div>

                            <div>
                                <label for="environment-tier" class="block mb-2 text-sm font-medium text-gray-900 dark:text-white">"Tier"</label>
                                <select
                                    id="environment-tier"
                                    aria-describedby="environment-tier-help"
                                    class="bg-gray-50 border border-gray-300 text-gray-900 text-sm rounded-lg focus:ring-blue-500 focus:border-blue-500 block w-full p-2.5 dark:bg-gray-700 dark:border-gray-600 dark:placeholder-gray-400 dark:text-white"
                                    on:change=move |ev| set_tier.set(event_target_value(&ev))
                                >
                                    <option value="production" disabled=move || production_exists.get() prop:selected=move || tier.get() == "production">"Production"</option>
                                    <option value="non_production" prop:selected=move || tier.get() == "non_production">"Non-Production"</option>
                                </select>
                                <p id="environment-tier-help" class="mt-2 text-xs text-gray-500 dark:text-gray-400">"Tier is a classification. Production: one active environment per project. Non-Production: development, testing, QA or staging."</p>
                                <Show when=move || production_exists.get()><p class="mt-1 text-xs text-gray-500 dark:text-gray-400">"This project already has an active production environment."</p></Show>
                            </div>
                            </fieldset>

                            <div id="environment-error" role="alert">{move || error.get().map(|error| view! { <Alert kind=AlertKind::Error message=error.to_string() /> })}</div>

                            <div class="pt-4 flex flex-col-reverse sm:flex-row gap-3 sm:justify-end">
                                <button
                                    type="button"
                                    disabled=move || create_action.pending().get()
                                    on:click=move |_| is_open.set(false)
                                    class="cursor-pointer px-5 py-2.5 text-sm font-medium text-gray-700 bg-white border border-gray-300 rounded-lg hover:bg-gray-50 focus:ring-4 focus:ring-gray-100 dark:bg-gray-800 dark:text-gray-300 dark:border-gray-600 dark:hover:bg-gray-700 dark:focus:ring-gray-700"
                                >
                                    "Cancel"
                                </button>
                                <Button button_type="submit" disabled=create_action.pending()>
                                    {move || if create_action.pending().get() { "Creating..." } else { "Create Environment" }}
                                </Button>
                            </div>
                        </form>
            </Dialog>
        </div>
    }
}
