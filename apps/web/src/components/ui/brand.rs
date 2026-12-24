//! Centralized Permesi brand components using the canonical open-door SVG mark.
//!
//! The SVG geometry is intentionally version-controlled independently of Lucide
//! so upstream icon library updates never alter the Permesi brand identity.

use leptos::prelude::*;

/// Canonical Permesi tagline used across landing, sharing, and public surfaces.
pub(crate) const BRAND_TAGLINE: &str = "Permesi — Your identity, everywhere.";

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

/// Visual tone for the reusable "Sign in with Permesi" button component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignInButtonTone {
    Light,
    Dark,
}

/// Reusable monochromatic "Sign in with Permesi" button following Permesi brand guidelines.
#[component]
pub(crate) fn SignInWithPermesiButton(
    #[prop(default = SignInButtonTone::Dark)] tone: SignInButtonTone,
    #[prop(default = "Sign in with Permesi")] label: &'static str,
    href: String,
    #[prop(default = "")] class: &'static str,
) -> impl IntoView {
    let tone_classes = match tone {
        SignInButtonTone::Dark => {
            "bg-gray-900 text-white hover:bg-gray-800 dark:bg-white dark:text-gray-900 dark:hover:bg-gray-100"
        }
        SignInButtonTone::Light => {
            "border border-gray-300 bg-white text-gray-900 hover:bg-gray-50 dark:border-gray-600 dark:bg-gray-900 dark:text-white dark:hover:bg-gray-800"
        }
    };
    view! {
        <a
            href=href
            class=format!("inline-flex cursor-pointer items-center justify-center gap-2.5 rounded-xl px-4 py-2.5 text-sm font-semibold shadow-sm transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 whitespace-nowrap {tone_classes} {class}")
        >
            <BrandMark size=18 />
            <span>{label}</span>
        </a>
    }
}
