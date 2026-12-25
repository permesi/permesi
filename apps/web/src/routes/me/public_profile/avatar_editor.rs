//! Avatar upload, client-side square cropping, and deletion controls for `/account/public`.
//!
//! Any browser-supported image (PNG, JPEG, WebP, GIF) is loaded into an offscreen
//! `HTMLImageElement`, interactively framed with zoom/pan controls on an HTML `<canvas>`,
//! and exported as a clean 512×512 PNG uploaded to `PUT /v1/me/avatar`. The server
//! independently validates magic bytes, bounds dimensions, strips all metadata, and
//! produces the four bounded variants (`64`, `128`, `256`, `512`).

use crate::{
    app_lib::AppError,
    components::{
        Alert, AlertKind, Button, Icon, IconName, StatusBadge, StatusTone, icon_size, ui::Dialog,
    },
    features::{auth::state::use_auth, me::client},
    routes::oauth::common::{DESTRUCTIVE, SECONDARY},
};
use base64::Engine as _;
use leptos::prelude::*;
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{
    CanvasRenderingContext2d, HtmlCanvasElement, HtmlImageElement, HtmlInputElement, Url,
};

/// State transition emitted by avatar upload or removal without remounting unsaved form drafts.
#[derive(Clone, Debug)]
pub(super) struct AvatarUpdate {
    pub has_avatar: bool,
    pub avatar_version: Option<String>,
    pub profile_version: Option<i64>,
    pub message: String,
}

/// Manages the user's universal avatar with square preview/cropper and confirmed deletion.
#[component]
pub(super) fn AvatarEditorSection(
    has_avatar: RwSignal<bool>,
    avatar_version: RwSignal<Option<String>>,
    saved_avatar_public: RwSignal<bool>,
    images_on: bool,
    uploads_blocked: bool,
    photo_removed: bool,
    on_avatar_updated: Callback<AvatarUpdate>,
) -> impl IntoView {
    let auth = use_auth();
    let current_preview_url = Signal::derive(move || {
        (images_on && has_avatar.get()).then(|| {
            let ver = avatar_version.get();
            client::owner_avatar_preview_url(ver.as_deref())
        })
    });

    let selected_object_url: RwSignal<Option<String>> = RwSignal::new(None);
    let loaded_image: RwSignal<Option<HtmlImageElement>> = RwSignal::new(None);
    let zoom = RwSignal::new(1.0_f64);
    let offset_x = RwSignal::new(0.0_f64);
    let offset_y = RwSignal::new(0.0_f64);
    let error = RwSignal::new(String::new());
    let remove_open = RwSignal::new(false);

    on_cleanup(move || revoke_url(selected_object_url));

    let upload_action = Action::new_local(move |png_bytes: &Vec<u8>| {
        let bytes = png_bytes.clone();
        async move { client::upload_avatar_png(&bytes).await }
    });
    Effect::new(move |_| {
        if let Some(result) = upload_action.value().get() {
            match result {
                Ok(resp) => {
                    error.set(String::new());
                    revoke_url(selected_object_url);
                    loaded_image.set(None);
                    on_avatar_updated.run(AvatarUpdate {
                        has_avatar: true,
                        avatar_version: Some(resp.avatar_version),
                        profile_version: resp.profile_version,
                        message: "Avatar uploaded and resized.".to_owned(),
                    });
                }
                Err(AppError::Http { status: 401, .. }) => auth.reconcile_session_after_refusal(),
                Err(err) => error.set(err.friendly_message(
                    "We couldn't upload your avatar right now. Please try again in a moment.",
                )),
            }
        }
    });

    let on_file_change = move |ev: leptos::ev::Event| {
        load_selected_image(
            &ev,
            selected_object_url,
            loaded_image,
            zoom,
            offset_x,
            offset_y,
            error,
        );
    };

    view! {
        <section
            aria-labelledby="avatar-heading"
            class="min-w-0 rounded-lg border border-gray-200 bg-white p-6 dark:border-gray-700 dark:bg-gray-800 space-y-5"
        >
            <AvatarSectionHeader has_avatar saved_avatar_public images_on uploads_blocked photo_removed />
            <AvatarCurrentRow
                can_upload={images_on && !uploads_blocked}
                current_preview_url
                has_avatar
                on_file_change=Callback::new(on_file_change)
                on_request_remove=Callback::new(move |()| {
                    error.set(String::new());
                    remove_open.set(true);
                })
            />

            <Show when=move || loaded_image.get().is_some()>
                <AvatarCropperPanel
                    loaded_image
                    zoom
                    offset_x
                    offset_y
                    pending=upload_action.pending()
                    on_save=Callback::new(move |()| {
                        error.set(String::new());
                        if let Some(img) = loaded_image.get_untracked() {
                            match export_cropped_png(&img, zoom.get_untracked(), offset_x.get_untracked(), offset_y.get_untracked()) {
                                Ok(bytes) => {
                                    upload_action.dispatch(bytes);
                                }
                                Err(msg) => error.set(msg),
                            }
                        }
                    })
                    on_cancel=Callback::new(move |()| {
                        loaded_image.set(None);
                        revoke_url(selected_object_url);
                    })
                />
            </Show>

            <div aria-live="polite">
                {move || {
                    let msg = error.get();
                    (!msg.is_empty()).then(|| view! { <Alert kind=AlertKind::Error message=msg /> })
                }}
            </div>

            <RemoveAvatarDialog open=remove_open on_avatar_updated=on_avatar_updated />
        </section>
    }
}

/// What an operator's decision means for the owner; the reason stays with the operators.
const fn operator_notice(photo_removed: bool, uploads_blocked: bool) -> Option<&'static str> {
    match (photo_removed, uploads_blocked) {
        (true, true) => Some(
            "Your photo was removed by the people who run this server, and you can't upload another one for now. The rest of your account works as before. Contact them if you think this is a mistake.",
        ),
        (true, false) => Some(
            "Your photo was removed by the people who run this server. You can upload a different one.",
        ),
        (false, true) => Some(
            "The people who run this server have blocked photo uploads for this account. The rest of your account works as before. Contact them if you think this is a mistake.",
        ),
        (false, false) => None,
    }
}

#[component]
fn AvatarSectionHeader(
    has_avatar: RwSignal<bool>,
    saved_avatar_public: RwSignal<bool>,
    images_on: bool,
    uploads_blocked: bool,
    photo_removed: bool,
) -> impl IntoView {
    view! {
        <div class="space-y-1">
            <div class="flex flex-wrap items-center gap-2">
                <h2 id="avatar-heading" class="text-lg font-semibold text-gray-900 dark:text-white">
                    "Universal avatar"
                </h2>
                {move || if has_avatar.get() && saved_avatar_public.get() {
                    view! { <StatusBadge tone=StatusTone::Positive label="Published" /> }.into_any()
                } else if has_avatar.get() {
                    view! { <StatusBadge tone=StatusTone::Neutral label="Uploaded · Private" /> }.into_any()
                } else {
                    view! { <StatusBadge tone=StatusTone::Neutral label="Not uploaded" /> }.into_any()
                }}
            </div>
            <p class="text-xs text-gray-500 dark:text-gray-400">
                "Upload a square photo to use across Permesi and any app that embeds your Permesi avatar URL. EXIF metadata is removed automatically."
            </p>
            {(!images_on).then(|| view! {
                <Alert kind=AlertKind::Info message="Photos are turned off on this server right now. A photo you uploaded earlier is kept and returns when they are turned on again.".to_owned() />
            })}
            {operator_notice(photo_removed && !has_avatar.get_untracked(), uploads_blocked).map(|message| view! {
                <Alert kind=AlertKind::Info message=message.to_owned() />
            })}
        </div>
    }
}

#[component]
fn AvatarCurrentRow(
    can_upload: bool,
    current_preview_url: Signal<Option<String>>,
    has_avatar: RwSignal<bool>,
    on_file_change: Callback<leptos::ev::Event>,
    on_request_remove: Callback<()>,
) -> impl IntoView {
    view! {
        <div class="flex flex-wrap items-center gap-5">
            {move || match current_preview_url.get() {
                Some(url) => view! {
                    <img
                        src=url
                        alt="Current avatar"
                        width="80"
                        height="80"
                        class="size-20 rounded-full border border-gray-200 object-cover dark:border-gray-700"
                    />
                }.into_any(),
                None => view! {
                    <div class="flex size-20 items-center justify-center rounded-full border border-dashed border-gray-300 bg-gray-50 text-gray-400 dark:border-gray-600 dark:bg-gray-900/40 dark:text-gray-500">
                        <Icon name=IconName::Account size=36 />
                    </div>
                }.into_any(),
            }}
            <div class="flex flex-wrap items-center gap-3">
                {can_upload.then(|| view! { <label
                    for="avatar-file-input"
                    class="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-gray-300 bg-white px-3.5 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50 focus-within:ring-2 focus-within:ring-blue-500 dark:border-gray-600 dark:bg-gray-900 dark:text-gray-200 dark:hover:bg-gray-700"
                >
                    <Icon name=IconName::Edit size=icon_size::INLINE />
                    {move || if has_avatar.get() { "Replace photo" } else { "Upload photo" }}
                    <input
                        id="avatar-file-input"
                        type="file"
                        accept="image/png,image/jpeg,image/webp,image/gif"
                        class="sr-only"
                        on:change=move |ev| on_file_change.run(ev)
                    />
                </label> })}
                {move || has_avatar.get().then(|| view! {
                    <button
                        type="button"
                        class=DESTRUCTIVE
                        on:click=move |_| on_request_remove.run(())
                    >
                        <Icon name=IconName::Delete size=icon_size::INLINE />
                        "Remove avatar"
                    </button>
                })}
            </div>
        </div>
    }
}

#[component]
fn AvatarCropperPanel(
    loaded_image: RwSignal<Option<HtmlImageElement>>,
    zoom: RwSignal<f64>,
    offset_x: RwSignal<f64>,
    offset_y: RwSignal<f64>,
    pending: Memo<bool>,
    on_save: Callback<()>,
    on_cancel: Callback<()>,
) -> impl IntoView {
    let canvas_ref: NodeRef<leptos::html::Canvas> = NodeRef::new();
    Effect::new(move |_| {
        if let (Some(img), Some(canvas)) = (loaded_image.get(), canvas_ref.get()) {
            let _ = draw_cropped_square(&canvas, &img, zoom.get(), offset_x.get(), offset_y.get());
        }
    });

    view! {
        <div class="rounded-lg border border-gray-200 bg-gray-50 p-4 dark:border-gray-700 dark:bg-gray-900/50 space-y-4">
            <p class="text-sm font-medium text-gray-900 dark:text-white">
                "Crop & frame your avatar"
            </p>
            <div class="flex flex-wrap items-center gap-6">
                <canvas
                    node_ref=canvas_ref
                    width="160"
                    height="160"
                    role="img"
                    aria-label="Cropped avatar preview"
                    class="size-40 rounded-full border border-gray-300 bg-white shadow-sm dark:border-gray-600"
                />
                <div class="min-w-[14rem] flex-1 space-y-3">
                    <div>
                        <label for="avatar-zoom" class="block text-xs font-medium text-gray-700 dark:text-gray-300">
                            {move || format!("Zoom ({:.1}×)", zoom.get())}
                        </label>
                        <input
                            id="avatar-zoom"
                            type="range"
                            min="1"
                            max="3"
                            step="0.05"
                            prop:value=move || zoom.get().to_string()
                            on:input=move |ev| {
                                if let Ok(v) = event_target_value(&ev).parse::<f64>() {
                                    zoom.set(v);
                                }
                            }
                            class="mt-1 w-full cursor-pointer"
                        />
                    </div>
                    <div>
                        <label for="avatar-pan-x" class="block text-xs font-medium text-gray-700 dark:text-gray-300">
                            "Horizontal position"
                        </label>
                        <input
                            id="avatar-pan-x"
                            type="range"
                            min="-1"
                            max="1"
                            step="0.05"
                            prop:value=move || offset_x.get().to_string()
                            on:input=move |ev| {
                                if let Ok(v) = event_target_value(&ev).parse::<f64>() {
                                    offset_x.set(v);
                                }
                            }
                            class="mt-1 w-full cursor-pointer"
                        />
                    </div>
                    <div>
                        <label for="avatar-pan-y" class="block text-xs font-medium text-gray-700 dark:text-gray-300">
                            "Vertical position"
                        </label>
                        <input
                            id="avatar-pan-y"
                            type="range"
                            min="-1"
                            max="1"
                            step="0.05"
                            prop:value=move || offset_y.get().to_string()
                            on:input=move |ev| {
                                if let Ok(v) = event_target_value(&ev).parse::<f64>() {
                                    offset_y.set(v);
                                }
                            }
                            class="mt-1 w-full cursor-pointer"
                        />
                    </div>
                </div>
            </div>
            <div class="flex flex-wrap items-center gap-3">
                <Button disabled=pending on:click=move |_| on_save.run(())>
                    {move || if pending.get() { "Uploading…" } else { "Save cropped avatar" }}
                </Button>
                <button
                    type="button"
                    class=SECONDARY
                    disabled=move || pending.get()
                    on:click=move |_| on_cancel.run(())
                >
                    "Cancel"
                </button>
            </div>
        </div>
    }
}

#[component]
fn RemoveAvatarDialog(
    open: RwSignal<bool>,
    on_avatar_updated: Callback<AvatarUpdate>,
) -> impl IntoView {
    let auth = use_auth();
    let delete_error = RwSignal::new(String::new());
    Effect::new(move |_| {
        if open.get() {
            delete_error.set(String::new());
        }
    });
    let delete_action =
        Action::new_local(move |(): &()| async move { client::delete_avatar().await });
    Effect::new(move |_| {
        if let Some(result) = delete_action.value().get() {
            match result {
                Ok(()) => {
                    open.set(false);
                    delete_error.set(String::new());
                    on_avatar_updated.run(AvatarUpdate {
                        has_avatar: false,
                        avatar_version: None,
                        profile_version: None,
                        message: "Avatar removed.".to_owned(),
                    });
                }
                Err(AppError::Http { status: 401, .. }) => {
                    open.set(false);
                    auth.reconcile_session_after_refusal();
                }
                Err(err) => delete_error.set(err.friendly_message(
                    "We couldn't remove your avatar right now. Please try again in a moment.",
                )),
            }
        }
    });

    view! {
        <Dialog
            id="remove-avatar-dialog"
            title="Remove avatar"
            icon=IconName::Delete
            open=open
            busy=delete_action.pending()
        >
            <form
                class="space-y-4"
                on:submit=move |ev| {
                    ev.prevent_default();
                    if !delete_action.pending().get_untracked() {
                        delete_error.set(String::new());
                        delete_action.dispatch(());
                    }
                }
            >
                <p class="text-sm text-gray-700 dark:text-gray-200">
                    "Permanently delete your uploaded avatar and disable public avatar delivery? Apps embedding your avatar URL will receive a fallback avatar or 404 once caches expire."
                </p>
                <div aria-live="polite">
                    {move || {
                        let msg = delete_error.get();
                        (!msg.is_empty()).then(|| view! { <Alert kind=AlertKind::Error message=msg /> })
                    }}
                </div>
                <div class="flex flex-wrap justify-end gap-3">
                    <button
                        type="button"
                        class=SECONDARY
                        disabled=move || delete_action.pending().get()
                        on:click=move |_| open.set(false)
                    >
                        "Cancel"
                    </button>
                    <button
                        type="submit"
                        class=DESTRUCTIVE
                        disabled=move || delete_action.pending().get()
                    >
                        {move || if delete_action.pending().get() { "Removing…" } else { "Delete avatar" }}
                    </button>
                </div>
            </form>
        </Dialog>
    }
}

fn revoke_url(signal: RwSignal<Option<String>>) {
    if let Some(url) = signal.get_untracked() {
        let _ = Url::revoke_object_url(&url);
        signal.set(None);
    }
}

fn load_selected_image(
    ev: &leptos::ev::Event,
    selected_object_url: RwSignal<Option<String>>,
    loaded_image: RwSignal<Option<HtmlImageElement>>,
    zoom: RwSignal<f64>,
    offset_x: RwSignal<f64>,
    offset_y: RwSignal<f64>,
    error: RwSignal<String>,
) {
    error.set(String::new());
    let Some(target) = ev.target() else {
        return;
    };
    let Ok(input) = target.dyn_into::<HtmlInputElement>() else {
        return;
    };
    let Some(file) = input.files().and_then(|files| files.get(0)) else {
        return;
    };
    // Clear value so picking the same file again still triggers on:change.
    input.set_value("");
    if file.size() > 10.0 * 1024.0 * 1024.0 {
        error.set("Choose an image smaller than 10 MB.".to_owned());
        return;
    }
    let Ok(object_url) = Url::create_object_url_with_blob(&file) else {
        error.set("Unable to read the selected image file.".to_owned());
        return;
    };
    revoke_url(selected_object_url);
    selected_object_url.set(Some(object_url.clone()));
    zoom.set(1.0);
    offset_x.set(0.0);
    offset_y.set(0.0);

    let Ok(img) = HtmlImageElement::new() else {
        error.set("Browser image decoder unavailable.".to_owned());
        return;
    };
    let img_clone = img.clone();
    let onload = Closure::<dyn FnMut()>::new(move || {
        loaded_image.set(Some(img_clone.clone()));
    });
    let onerror = Closure::<dyn FnMut()>::new(move || {
        error.set("Could not decode that image file. Try a PNG, JPEG, or WebP photo.".to_owned());
        loaded_image.set(None);
    });
    img.set_onload(Some(onload.as_ref().unchecked_ref()));
    img.set_onerror(Some(onerror.as_ref().unchecked_ref()));
    onload.forget();
    onerror.forget();
    img.set_src(&object_url);
}

/// Draws the zoom/pan-cropped square region of `img` onto `canvas`.
fn draw_cropped_square(
    canvas: &HtmlCanvasElement,
    img: &HtmlImageElement,
    zoom: f64,
    offset_x: f64,
    offset_y: f64,
) -> Result<(), String> {
    let ctx = canvas
        .get_context("2d")
        .map_err(|_| "Canvas 2D context error".to_owned())?
        .ok_or_else(|| "Canvas 2D context unavailable".to_owned())?
        .dyn_into::<CanvasRenderingContext2d>()
        .map_err(|_| "Invalid 2D canvas context".to_owned())?;

    let w = f64::from(img.natural_width()).max(1.0);
    let h = f64::from(img.natural_height()).max(1.0);
    let base_side = w.min(h);
    let crop_side = (base_side / zoom.clamp(1.0, 3.0)).max(1.0);
    let max_shift_x = ((w - crop_side) / 2.0).max(0.0);
    let max_shift_y = ((h - crop_side) / 2.0).max(0.0);
    let sx =
        ((w - crop_side) / 2.0 + offset_x.clamp(-1.0, 1.0) * max_shift_x).clamp(0.0, w - crop_side);
    let sy =
        ((h - crop_side) / 2.0 + offset_y.clamp(-1.0, 1.0) * max_shift_y).clamp(0.0, h - crop_side);

    let dest_w = f64::from(canvas.width());
    let dest_h = f64::from(canvas.height());
    ctx.clear_rect(0.0, 0.0, dest_w, dest_h);
    ctx.draw_image_with_html_image_element_and_sw_and_sh_and_dx_and_dy_and_dw_and_dh(
        img, sx, sy, crop_side, crop_side, 0.0, 0.0, dest_w, dest_h,
    )
    .map_err(|_| "Failed to render cropped avatar preview.".to_owned())
}

/// Renders the crop onto an offscreen 512×512 canvas and returns raw PNG bytes.
fn export_cropped_png(
    img: &HtmlImageElement,
    zoom: f64,
    offset_x: f64,
    offset_y: f64,
) -> Result<Vec<u8>, String> {
    let document = web_sys::window()
        .and_then(|w| w.document())
        .ok_or_else(|| "Browser document unavailable.".to_owned())?;
    let canvas = document
        .create_element("canvas")
        .map_err(|_| "Unable to create offscreen canvas.".to_owned())?
        .dyn_into::<HtmlCanvasElement>()
        .map_err(|_| "Invalid canvas element.".to_owned())?;
    canvas.set_width(512);
    canvas.set_height(512);
    draw_cropped_square(&canvas, img, zoom, offset_x, offset_y)?;

    let data_url = canvas
        .to_data_url_with_type("image/png")
        .map_err(|_| "Failed to encode avatar as PNG.".to_owned())?;
    let encoded = data_url
        .strip_prefix("data:image/png;base64,")
        .ok_or_else(|| "Unexpected canvas data URL format.".to_owned())?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| "Failed to decode cropped PNG bytes.".to_owned())
}
