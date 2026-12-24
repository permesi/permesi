//! Centralized Permesi brand components using the canonical open-door SVG mark.
//!
//! The SVG geometry is intentionally version-controlled independently of Lucide
//! so upstream icon library updates never alter the Permesi brand identity.

use leptos::prelude::*;

/// Concise Permesi tagline displayed beneath the wordmark and on public cards.
pub(crate) const BRAND_TAGLINE: &str = "Your identity, everywhere.";

/// Full document `<title>` combining brand name and tagline where no adjacent wordmark appears.
pub(crate) const BRAND_PAGE_TITLE: &str = "Permesi — Your identity, everywhere.";

/// Renders the canonical monochromatic Permesi open-door brand mark inline.
///
/// The geometry is fixed: open door leaf on the left, frame on the right,
/// rounded caps/joins, inheriting stroke color from `currentColor`.
#[component]
pub(crate) fn BrandMark(
    #[prop(default = 28)] size: u32,
    #[prop(default = "")] class: &'static str,
    #[prop(optional)] title: Option<&'static str>,
) -> impl IntoView {
    let aria_hidden = title.is_none().then_some("true");
    let role = title.map(|_| "img");
    view! {
        <svg
            xmlns="http://www.w3.org/2000/svg"
            width=size
            height=size
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="2"
            stroke-linecap="round"
            stroke-linejoin="round"
            class=format!("shrink-0 {class}")
            aria-hidden=aria_hidden
            role=role
            aria-label=title
        >
            <path d="M13 4h3a2 2 0 0 1 2 2v14" />
            <path d="M2 20h3" />
            <path d="M13 20h9" />
            <path d="M10 12v.01" />
            <path d="M13 4.562v16.157a1 1 0 0 1-1.242.97L5 20V5.562a2 2 0 0 1 1.515-1.94l4-1A2 2 0 0 1 13 4.561Z" />
        </svg>
    }
}

/// Horizontal lockup pairing the canonical open-door mark with the Permesi wordmark.
/// Use on standalone surfaces without `AppShell` so the brand mark is not repeated.
#[component]
pub(crate) fn BrandWordmark(
    #[prop(default = 28)] mark_size: u32,
    #[prop(default = "text-base font-semibold tracking-tight")] text_class: &'static str,
    #[prop(default = "text-gray-900 dark:text-white")] color_class: &'static str,
    #[prop(default = "")] class: &'static str,
) -> impl IntoView {
    view! {
        <span class=format!("inline-flex shrink-0 items-center gap-2 {color_class} {class}")>
            <BrandMark size=mark_size />
            <span class=text_class>"Permesi"</span>
        </span>
    }
}
