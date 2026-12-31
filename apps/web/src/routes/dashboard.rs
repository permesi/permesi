//! Account home, the first page after signing in for every Permesi user.
//!
//! Most people come here rarely, to change one thing. The page is therefore their only
//! navigation: large entries that say what can be done behind each of them. The texts are fixed,
//! and only something that needs action stands out. Platform operators have the side navigation
//! as well, and a second list for administration where a phone hides it. On a server without an operator, a notice leads
//! to the page where the first one is set up; the server alone decides who may become one there.

use crate::{
    app_lib::AppError,
    components::{Icon, IconName, StatusBadge, StatusTone, icon_size},
    features::{
        auth::{client as auth_client, state::use_auth},
        me::{
            client,
            types::{MeProfile, MePublicProfileResponse, UserImagesState},
        },
    },
    routes::paths,
};
use leptos::prelude::*;
use leptos_router::components::A;

const ENTRY: &str = "group flex min-h-[72px] w-full min-w-0 cursor-pointer items-start gap-4 rounded-xl px-3 py-4 transition-colors hover:bg-gray-100 focus-visible:outline-2 focus-visible:outline-blue-600 dark:hover:bg-gray-800 dark:focus-visible:outline-blue-400";

/// Icon colour of an entry. Each one has a name of its own, so that people can find an entry and
/// tell each other about it by its colour.
#[derive(Clone, Copy)]
enum EntryColour {
    Green,
    Blue,
    Purple,
    Orange,
    Pink,
    Grey,
}

impl EntryColour {
    const fn classes(self) -> &'static str {
        match self {
            Self::Green => "bg-green-200 text-green-900 dark:bg-green-900 dark:text-green-100",
            Self::Blue => "bg-blue-200 text-blue-900 dark:bg-blue-900 dark:text-blue-100",
            Self::Purple => "bg-purple-200 text-purple-900 dark:bg-purple-900 dark:text-purple-100",
            Self::Orange => "bg-orange-200 text-orange-900 dark:bg-orange-900 dark:text-orange-100",
            Self::Pink => "bg-pink-200 text-pink-900 dark:bg-pink-900 dark:text-pink-100",
            Self::Grey => "bg-gray-200 text-gray-800 dark:bg-gray-700 dark:text-gray-100",
        }
    }
}

/// Renders the account home at `/account`.
#[component]
pub fn DashboardPage() -> impl IntoView {
    let auth = use_auth();
    let profile: LocalResource<Result<MeProfile, AppError>> =
        LocalResource::new(move || async move {
            let result = client::fetch_me().await;
            auth.reconcile_if_unauthorized(&result);
            result
        });
    let two_factor_missing =
        Signal::derive(move || matches!(profile.get(), Some(Ok(me)) if !me.mfa_enabled));

    view! {
        <div class="mx-auto w-full max-w-lg space-y-8 pt-2 sm:pt-8">
            <AccountHeader profile />
            <Show when=move || !auth.is_operator.get()><FirstOperatorNotice /></Show>

            <section aria-label="Account sections">
                <ul class="space-y-1">
                    <Entry href=paths::ACCOUNT_PROFILE icon=IconName::Identity colour=EntryColour::Green
                        title="Personal info" description="Your name and language" />
                    <Entry href=paths::ACCOUNT_SECURITY icon=IconName::Security colour=EntryColour::Blue
                        title="Security" description="Password, passkeys and devices"
                        action=("Add a second step to protect your account", two_factor_missing) />
                    <Entry href=paths::ACCOUNT_APPS icon=IconName::ConnectedApps colour=EntryColour::Purple
                        title="Connected apps" description="Apps you sign in to with Permesi" />
                    <Entry href=paths::ACCOUNT_PUBLIC icon=IconName::Globe colour=EntryColour::Orange
                        title="Public profile" description="What others can see about you" />
                    <Entry href=paths::ACCOUNT_PRIVACY icon=IconName::Shield colour=EntryColour::Pink
                        title="Data & privacy" description="What is stored and who can see it" />
                </ul>
            </section>

            <Show when=move || auth.is_operator.get()><AdministrationList /></Show>
        </div>
    }
}

/// Photo or initial, name and e-mail address of the account. The photo leads to where it is changed.
#[component]
fn AccountHeader(profile: LocalResource<Result<MeProfile, AppError>>) -> impl IntoView {
    let auth = use_auth();
    let public_profile: LocalResource<Result<MePublicProfileResponse, AppError>> =
        LocalResource::new(move || async move {
            let result = client::fetch_public_profile_settings().await;
            auth.reconcile_if_unauthorized(&result);
            result
        });
    let name = move || {
        profile
            .get()
            .and_then(Result::ok)
            .and_then(|me| me.display_name)
            .filter(|name| !name.trim().is_empty())
    };
    let email = move || {
        auth.session
            .get()
            .map_or_else(String::new, |session| session.email)
    };
    let photo = move || {
        public_profile
            .get()
            .and_then(Result::ok)
            .filter(|saved| saved.has_avatar && saved.user_images == UserImagesState::On)
            .map(|saved| client::owner_avatar_preview_url(saved.avatar_version.as_deref()))
    };
    let initial = move || initial(&name().unwrap_or_else(email));

    view! {
        <header class="flex min-w-0 flex-col items-center gap-1 text-center">
            <A href=paths::ACCOUNT_PUBLIC attr:aria-label="Change your photo"
                attr:class="group relative mb-3 inline-flex size-22 cursor-pointer rounded-full focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-blue-600 dark:focus-visible:outline-blue-400">
                {move || photo().map_or_else(
                    || view! {
                        <span class="flex size-full items-center justify-center rounded-full bg-gray-200 text-4xl font-semibold text-gray-800 dark:bg-gray-700 dark:text-gray-100" aria-hidden="true">
                            {initial}
                        </span>
                    }.into_any(),
                    |url| view! { <img src=url alt="" class="size-full rounded-full object-cover" /> }.into_any(),
                )}
                <span class="absolute -bottom-0.5 -right-0.5 flex size-8 items-center justify-center rounded-full border border-gray-300 bg-white text-gray-700 shadow-sm transition-colors group-hover:bg-gray-100 dark:border-gray-600 dark:bg-gray-800 dark:text-gray-100 dark:group-hover:bg-gray-700">
                    <Icon name=IconName::Edit size=icon_size::INLINE />
                </span>
            </A>
            <h1 class="max-w-full break-words text-3xl font-semibold text-gray-900 dark:text-white">
                {move || name().unwrap_or_else(|| "Welcome to your Permesi Account".to_owned())}
            </h1>
            <p class="max-w-full break-all text-gray-600 dark:text-gray-300">{email}</p>
        </header>
    }
}

/// First letter or digit for the place of a missing photo.
fn initial(name: &str) -> String {
    name.chars()
        .find(|character| character.is_alphanumeric())
        .map_or_else(String::new, |character| character.to_uppercase().collect())
}

/// Leads to the setup of the first operator while the server has none. Shows nothing when the
/// server has one or doesn't answer.
#[component]
fn FirstOperatorNotice() -> impl IntoView {
    let status = LocalResource::new(|| async { auth_client::admin_status().await });
    move || {
        matches!(status.get(), Some(Ok(status)) if status.bootstrap_open).then(|| {
            view! {
                <section id="first-operator" aria-labelledby="first-operator-heading"
                    class="space-y-3 rounded-xl border border-gray-200 bg-gray-50 p-5 dark:border-gray-700 dark:bg-gray-800">
                    <div class="space-y-1">
                        <h2 id="first-operator-heading" class="font-semibold text-gray-900 dark:text-white">
                            "This server has no administrator yet"
                        </h2>
                        <p class="text-sm text-gray-600 dark:text-gray-300">
                            "Did you receive a link to run this server? Open it. Otherwise you need the key from the server's installation."
                        </p>
                    </div>
                    <A href=paths::ADMIN_CLAIM
                        attr:class="inline-flex min-h-11 cursor-pointer items-center rounded-lg bg-blue-700 px-4 text-sm font-medium text-white hover:bg-blue-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600">
                        "Set up administration"
                    </A>
                </section>
            }
        })
    }
}

/// One large link to a section. `action` is shown while its signal is true.
#[component]
fn Entry(
    href: &'static str,
    icon: IconName,
    colour: EntryColour,
    title: &'static str,
    description: &'static str,
    #[prop(optional, into)] action: Option<(&'static str, Signal<bool>)>,
) -> impl IntoView {
    view! {
        <li class="min-w-0">
            <A href=href attr:class=ENTRY>
                <span class=format!("flex size-12 shrink-0 items-center justify-center rounded-full {}", colour.classes())>
                    <Icon name=icon size=icon_size::ENTRY />
                </span>
                <span class="min-w-0 flex-1">
                    <span class="block break-words text-lg font-semibold text-gray-900 dark:text-white">{title}</span>
                    <span class="block break-words text-gray-600 dark:text-gray-300">{description}</span>
                    {action.map(|(label, needed)| move || needed.get().then(|| view! {
                        <span class="mt-2 block"><StatusBadge tone=StatusTone::Warning label=label /></span>
                    }))}
                </span>
            </A>
        </li>
    }
}

/// The same kind of list for platform operators on a phone. Wider screens show the side navigation,
/// which has the same links.
#[component]
fn AdministrationList() -> impl IntoView {
    view! {
        <section aria-labelledby="administration-heading" class="space-y-2 md:hidden">
            <h2 id="administration-heading" class="px-3 text-sm font-semibold text-gray-600 dark:text-gray-300">
                "Administration"
            </h2>
            <ul class="space-y-1">
                <Entry href=paths::ADMIN icon=IconName::AdminPanel colour=EntryColour::Grey
                    title="Admin Overview" description="Whether this server is healthy, and its switches" />
                <Entry href=paths::APPLICATIONS icon=IconName::AppWindow colour=EntryColour::Grey
                    title="Applications" description="Websites and apps people sign in to" />
                <Entry href=paths::USERS icon=IconName::Users colour=EntryColour::Grey
                    title="Users" description="Everybody with an account here" />
                <Entry href=paths::SIGN_IN_PROVIDERS icon=IconName::KeyRound colour=EntryColour::Grey
                    title="Sign-in Providers" description="Google, Microsoft, GitHub and others" />
                <Entry href=paths::ADMIN_ACTIVITY icon=IconName::Health colour=EntryColour::Grey
                    title="Sign-in Activity" description="Recent sign-ins and refused attempts" />
                <Entry href=paths::ADMIN_TRAFFIC icon=IconName::Raise colour=EntryColour::Grey
                    title="Traffic & Limits" description="How busy this server is, and how much it accepts" />
                <Entry href=paths::ADMIN_NETWORK_LIMITS icon=IconName::Waiting colour=EntryColour::Grey
                    title="Network Limits" description="Blocked and banned networks" />
            </ul>
        </section>
    }
}

#[cfg(test)]
mod tests {
    use super::initial;

    #[test]
    fn initial_takes_the_first_letter_or_digit() {
        assert_eq!(initial("alice@example.test"), "A");
        assert_eq!(initial("  (Émile)"), "É");
        assert_eq!(initial("ßeta"), "SS");
        assert_eq!(initial("7up"), "7");
        assert_eq!(initial(" -"), "");
    }
}
