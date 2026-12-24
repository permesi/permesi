//! Accessible status badges pairing a decorative icon with explicit text.
//!
//! Status is never communicated by color alone: every tone pairs a distinct Lucide
//! glyph with readable high-contrast text in both light and dark themes.

use super::{Icon, IconName};
use leptos::prelude::*;

/// Semantic tone for a status indicator badge.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StatusTone {
    Positive,
    Danger,
}

/// Renders a compact inline status pill with icon + text reinforcement.
#[component]
pub fn StatusBadge(tone: StatusTone, #[prop(into)] label: String) -> impl IntoView {
    let (class, icon) = match tone {
        StatusTone::Positive => (
            "inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200",
            IconName::Success,
        ),
        StatusTone::Danger => (
            "inline-flex items-center gap-1 rounded-full border border-red-200 bg-red-50 px-2 py-0.5 text-xs font-medium text-red-800 dark:border-red-800 dark:bg-red-950/50 dark:text-red-200",
            IconName::Error,
        ),
    };
    view! {
        <span class=class>
            <Icon name=icon size=14 />
            <span>{label}</span>
        </span>
    }
}
