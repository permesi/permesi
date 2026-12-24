//! Accessible in-page breadcrumb navigation shared across tenant and admin routes.
//!
//! Renders semantic `<nav aria-label="Breadcrumb"><ol>` markup with clickable ancestor
//! links and an explicit `aria-current="page"` terminal item. Navigation stays
//! client-side; target routes still enforce authorization on the server.

use leptos::prelude::*;
use leptos_router::components::A;

const CRUMB_LINK: &str = "cursor-pointer rounded text-blue-600 hover:text-blue-800 hover:underline focus-visible:ring-2 focus-visible:ring-blue-500 dark:text-blue-400 dark:hover:text-blue-300";

/// One segment in an ordered breadcrumb trail. Ancestors carry an internal route `href`;
/// the current page sets `href: None` and is announced via `aria-current="page"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreadcrumbItem {
    pub label: String,
    pub href: Option<String>,
}

impl BreadcrumbItem {
    /// Creates a navigable ancestor breadcrumb segment.
    #[must_use]
    pub fn link(label: impl Into<String>, href: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            href: Some(href.into()),
        }
    }

    /// Creates the terminal current-page breadcrumb segment.
    #[must_use]
    pub fn current(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            href: None,
        }
    }
}

/// Renders an accessible breadcrumb trail with `/` separators.
#[component]
pub fn Breadcrumb(items: Vec<BreadcrumbItem>) -> impl IntoView {
    let last_index = items.len().saturating_sub(1);
    view! {
        <nav aria-label="Breadcrumb">
            <ol class="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
                {items
                    .into_iter()
                    .enumerate()
                    .map(|(index, item)| {
                        let is_last = index == last_index;
                        view! {
                            <li class="inline-flex min-w-0 items-center gap-2">
                                {(index > 0).then(|| view! {
                                    <span class="text-gray-400 dark:text-gray-500" aria-hidden="true">"/"</span>
                                })}
                                {match item.href {
                                    Some(href) if !is_last => view! {
                                        <A href=href attr:class=CRUMB_LINK>{item.label}</A>
                                    }.into_any(),
                                    Some(href) => view! {
                                        <A href=href attr:class=CRUMB_LINK attr:aria-current="page">{item.label}</A>
                                    }.into_any(),
                                    None => view! {
                                        <span
                                            class="min-w-0 break-words font-medium text-gray-700 dark:text-gray-200"
                                            aria-current=is_last.then_some("page")
                                        >
                                            {item.label}
                                        </span>
                                    }.into_any(),
                                }}
                            </li>
                        }
                    })
                    .collect_view()}
            </ol>
        </nav>
    }
}
