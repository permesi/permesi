//! What changed lately, on the admin dashboard.
//!
//! Permesi remembers the changes that the answering replica noticed in the last hour, and this
//! page what the browser saw of Genesis since it was opened. Checks that go well are no events.
//! Both are forgotten: by a restart, and by leaving the page. The page says so, because an empty
//! list proves nothing about yesterday.

use super::admin_monitor::{AdminMonitor, InfraSnapshot};
use crate::{
    components::{Icon, IconName, StatusBadge, StatusTone, icon_size},
    features::genesis::monitor::format_elapsed_age,
};
use leptos::prelude::*;
use permesi_web::dashboard::{component_name, event_text};

/// Newest first, no more than fit without scrolling far.
const SHOWN: usize = 12;

const HOUR_MS: f64 = 3_600_000.0;

#[derive(Clone, Debug, PartialEq)]
struct Row {
    at_ms: f64,
    severity: String,
    component: &'static str,
    text: String,
    local: bool,
}

#[component]
pub(super) fn RecentEvents(monitor: AdminMonitor, infra: Signal<InfraSnapshot>) -> impl IntoView {
    let rows = Memo::new(move |_| {
        let mut rows: Vec<Row> = infra.with(|infra| {
            infra
                .last_good
                .as_ref()
                .and_then(|data| data.history.as_ref())
                .map_or_else(Vec::new, |history| {
                    // A quiet replica keeps older ones, and a dead clock drops none.
                    let now = js_sys::Date::parse(&history.now);
                    history
                        .events
                        .iter()
                        .filter(|event| {
                            now.is_nan() || now - js_sys::Date::parse(&event.at) <= HOUR_MS
                        })
                        .map(|event| Row {
                            at_ms: js_sys::Date::parse(&event.at),
                            severity: event.severity.clone(),
                            component: component_name(&event.component),
                            text: event_text(event),
                            local: false,
                        })
                        .collect()
                })
        });
        monitor.notes.with(|notes| {
            rows.extend(notes.iter().map(|note| Row {
                at_ms: note.at_ms,
                severity: note.severity.to_owned(),
                component: "Genesis",
                text: note.text.to_owned(),
                local: true,
            }));
        });
        rows.sort_by(|a, b| b.at_ms.total_cmp(&a.at_ms));
        rows.truncate(SHOWN);
        rows
    });
    let known = Memo::new(move |_| {
        infra.with(|infra| {
            !infra.is_stale()
                && infra
                    .last_good
                    .as_ref()
                    .is_some_and(|data| data.history.is_some())
        })
    });
    view! {
        <section
            id="admin-events"
            aria-labelledby="admin-events-heading"
            class="min-w-0 rounded-lg border border-gray-200 bg-white p-4 sm:p-5 dark:border-gray-700 dark:bg-gray-800"
        >
            <div class="mb-3 flex min-w-0 flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                <h2 id="admin-events-heading" class="flex items-center gap-2 text-base font-semibold text-gray-900 dark:text-white">
                    <Icon name=IconName::Clock size=icon_size::CONTROL class="text-gray-500 dark:text-gray-400" />
                    "Recent events"
                </h2>
                <p class="min-w-0 text-xs text-gray-500 dark:text-gray-400">
                    {move || if known.get() {
                        "Changes this replica noticed in the last hour, and what this page saw of Genesis since you opened it"
                    } else {
                        "Only what this page saw of Genesis since you opened it"
                    }}
                </p>
            </div>
            {move || {
                let rows = rows.get();
                if rows.is_empty() {
                    view! {
                        <p class="text-sm text-gray-600 dark:text-gray-300">
                            {if known.get() { "Nothing went wrong in this time." } else { "There is no current answer from Permesi about what happened." }}
                        </p>
                    }.into_any()
                } else {
                    view! {
                        <ul class="divide-y divide-gray-100 dark:divide-gray-700">
                            {rows.into_iter().map(|row| event_row(monitor, row)).collect_view()}
                        </ul>
                    }.into_any()
                }
            }}
        </section>
    }
}

fn event_row(monitor: AdminMonitor, row: Row) -> impl IntoView {
    let (tone, label) = match row.severity.as_str() {
        "error" => (StatusTone::Danger, "Problem"),
        "warning" => (StatusTone::Warning, "Warning"),
        _ => (StatusTone::Positive, "Resolved"),
    };
    let at = row.at_ms;
    view! {
        <li class="grid min-w-0 grid-cols-1 gap-x-4 gap-y-1 py-2 text-sm sm:grid-cols-[8.5rem_6rem_minmax(0,1fr)_auto] sm:items-center">
            <span class="text-xs tabular-nums text-gray-500 dark:text-gray-400">
                {move || format_elapsed_age(monitor.now_ms.get() - at)}
            </span>
            <span class="font-medium text-gray-900 dark:text-white">{row.component}</span>
            <span class="min-w-0 break-words text-gray-700 dark:text-gray-200">
                {row.text}
                {row.local.then_some(" (seen by this browser)")}
            </span>
            <span class="justify-self-start sm:justify-self-end"><StatusBadge tone label /></span>
        </li>
    }
}
