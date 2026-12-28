use leptos::prelude::*;

/// The icon of a provider, always beside its name. Brands draw them for a white background, so
/// they get one in the dark theme too.
#[component]
pub(crate) fn ProviderIcon(
    /// From `Provider::icon`.
    icon: Option<String>,
    /// Size of the white circle.
    #[prop(default = "size-9 p-2")]
    size: &'static str,
) -> impl IntoView {
    view! {
        <span class=format!("flex shrink-0 items-center justify-center rounded-full border border-gray-200 bg-white dark:border-gray-600 {size}")>
            {icon.map(|icon| view! { <img src=icon alt="" class="size-full object-contain" /> })}
        </span>
    }
}
