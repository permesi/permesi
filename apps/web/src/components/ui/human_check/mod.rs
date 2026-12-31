//! Asks a visitor to show that they are human when the server wants it.
//!
//! The server decides per request and answers `challenge_required`. Only then does a form show
//! this, so a visitor who is never asked loads nothing from the provider. The answer
//! brings the site key or a puzzle, which keeps the page and the server on the same check.
//!
//! A token works once. The form that gets one sends its request with it, and hides this before
//! it does; when the server refuses the token, showing this again starts a fresh check.

mod puzzle;

use super::Spinner;
use crate::app_lib::errors::{Challenge, ChallengeWidget};
use js_sys::{Function, Object, Promise, Reflect};
use leptos::{html::Div, prelude::*};
use puzzle::Puzzle;
use std::cell::RefCell;
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use wasm_bindgen_futures::JsFuture;

const SCRIPT: &str = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
const BUTTON: &str = "inline-flex cursor-pointer items-center justify-center gap-1.5 rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-100 focus-visible:ring-2 focus-visible:ring-blue-500 focus-visible:outline-none dark:border-gray-600 dark:bg-gray-700 dark:text-gray-200 dark:hover:bg-gray-600";
const NOT_LOADED: &str =
    "The check could not be loaded. Your browser or network may block challenges.cloudflare.com.";
/// This page is older than the server, or a proxy changed the answer. Loading again cannot help.
const NOT_KNOWN: &str =
    "This page cannot show the check the server asks for. Reload the page and try again.";
const NOT_FINISHED: &str = "The check did not finish. It tries again by itself. If it keeps failing, reload the page or use another network.";

thread_local! {
    /// The one load of the provider's script. A useless one is forgotten so that it can be tried again.
    static LOADED: RefCell<Option<Promise>> = const { RefCell::new(None) };
}

/// How long the browser may take to load the provider's script.
const LOAD_TIMEOUT_MS: i32 = 15_000;

/// Shows the check the server asks for and hands over its token. `action` names the form and must
/// be the one the server expects there. `working` tells the form that the browser is solving a
/// puzzle and will send the form by itself.
#[component]
pub fn HumanCheck(
    action: &'static str,
    challenge: Challenge,
    working: RwSignal<bool>,
    #[prop(into)] on_token: Callback<String>,
) -> impl IntoView {
    let Challenge { refused, widget } = challenge;
    match widget {
        Some(ChallengeWidget::ProofOfWork {
            puzzle,
            parts,
            bits,
        }) => view! { <Puzzle puzzle parts bits refused working on_token /> }.into_any(),
        Some(ChallengeWidget::Turnstile { site_key }) => {
            view! { <Turnstile action refused site_key=Some(site_key) on_token /> }.into_any()
        }
        None => view! { <Turnstile action refused site_key=None on_token /> }.into_any(),
    }
}

/// The widget of Cloudflare. Without a site key the page can only say that it is too old.
#[component]
fn Turnstile(
    action: &'static str,
    refused: bool,
    site_key: Option<String>,
    on_token: Callback<String>,
) -> impl IntoView {
    let place = NodeRef::<Div>::new();
    let problem = RwSignal::new(None::<&'static str>);
    let ready = RwSignal::new(false);
    let attempt = RwSignal::new(0_u32);
    let shown = StoredValue::new_local(None::<Widget>);

    Effect::new(move |_| {
        attempt.track();
        let Some(place) = place.get() else { return };
        let site_key = site_key.clone();
        leptos::task::spawn_local(async move {
            let widget = Widget::show(&place, site_key, action, on_token, problem).await;
            // Without this owner the visitor has already left the form.
            match widget {
                Ok(widget) => {
                    if shown.try_set_value(Some(widget)).is_none() {
                        ready.set(true);
                    }
                }
                Err(text) => {
                    let _ = problem.try_set(Some(text));
                }
            }
        });
    });
    on_cleanup(move || {
        shown.try_update_value(Option::take);
    });

    view! {
        <div class="human-check mt-4 rounded-lg border border-gray-200 bg-gray-50 px-4 py-3 dark:border-gray-700 dark:bg-gray-800">
            <p role="status" class="text-sm font-medium text-gray-900 dark:text-white">
                {if refused {
                    "The check was not accepted. Please do it once more."
                } else {
                    "Confirm that you are human to continue."
                }}
            </p>
            <div node_ref=place class="mt-3 min-h-16"></div>
            {move || match problem.get() {
                Some(text) => view! {
                    <p role="alert" class="text-sm text-red-700 dark:text-red-300">{text}</p>
                    <Show when=move || text == NOT_LOADED && !ready.get()>
                        <button
                            type="button"
                            class="mt-1 cursor-pointer text-sm font-medium text-blue-700 underline underline-offset-4 hover:decoration-2 focus-visible:outline-2 focus-visible:outline-blue-600 dark:text-blue-300"
                            on:click=move |_| {
                                problem.set(None);
                                attempt.update(|n| *n += 1);
                            }
                        >
                            "Try again"
                        </button>
                    </Show>
                }.into_any(),
                None if !ready.get() => view! { <Spinner /> }.into_any(),
                None => ().into_any(),
            }}
        </div>
    }
}

/// A widget on the page. Dropping it removes it, so its callbacks can go too.
struct Widget {
    api: JsValue,
    id: JsValue,
    _callbacks: [Closure<dyn FnMut(JsValue)>; 2],
}

impl Widget {
    async fn show(
        place: &web_sys::Element,
        site_key: Option<String>,
        action: &str,
        on_token: Callback<String>,
        problem: RwSignal<Option<&'static str>>,
    ) -> Result<Self, &'static str> {
        let failed = |_| {
            LOADED.set(None);
            NOT_LOADED
        };
        let site_key = site_key.ok_or(NOT_KNOWN)?;
        let loading = LOADED.with_borrow_mut(|loaded| loaded.get_or_insert_with(load).clone());
        JsFuture::from(loading).await.map_err(failed)?;
        // The visitor may have left meanwhile.
        if !place.is_connected() {
            return Err(failed(JsValue::NULL));
        }
        let api = js_sys::global();
        let api = Reflect::get(&api, &"turnstile".into()).map_err(failed)?;

        let solved = Closure::new(move |token: JsValue| {
            if let Some(token) = token.as_string() {
                on_token.try_run(token);
            }
        });
        let trouble = Closure::new(move |_: JsValue| {
            let _ = problem.try_set(Some(NOT_FINISHED));
        });
        let options = Object::new();
        for (name, value) in [
            ("sitekey", JsValue::from(site_key)),
            ("action", action.into()),
            ("size", "flexible".into()),
            ("callback", solved.as_ref().clone()),
            ("error-callback", trouble.as_ref().clone()),
        ] {
            Reflect::set(&options, &name.into(), &value).map_err(failed)?;
        }
        let id = method(&api, "render")
            .and_then(|render| render.call2(&api, place, &options))
            .map_err(failed)?;
        if id.is_undefined() || id.is_null() {
            return Err(failed(id));
        }
        Ok(Self {
            api,
            id,
            _callbacks: [solved, trouble],
        })
    }
}

impl Drop for Widget {
    fn drop(&mut self) {
        let _ = method(&self.api, "remove").and_then(|remove| remove.call1(&self.api, &self.id));
    }
}

fn method(object: &JsValue, name: &str) -> Result<Function, JsValue> {
    Reflect::get(object, &name.into())?.dyn_into()
}

/// Adds the provider's script to the page and settles when the browser has run or refused it, or
/// takes too long.
fn load() -> Promise {
    Promise::new(&mut |resolve, reject| {
        let added = document().create_element("script").and_then(|script| {
            script.set_attribute("src", SCRIPT)?;
            Reflect::set(&script, &"onload".into(), &resolve)?;
            Reflect::set(&script, &"onerror".into(), &reject)?;
            document()
                .head()
                .ok_or(JsValue::NULL)?
                .append_child(&script)?;
            window().set_timeout_with_callback_and_timeout_and_arguments_0(&reject, LOAD_TIMEOUT_MS)
        });
        if let Err(error) = added {
            let _ = reject.call1(&JsValue::NULL, &error);
        }
    })
}
