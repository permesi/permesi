//! The photo line of `/account/public`: upload with square cropping in the browser, removal, and
//! whether others can see it.
//!
//! Any browser-supported image (PNG, JPEG, WebP, GIF) is loaded into an offscreen
//! `HTMLImageElement`, interactively framed with zoom/pan controls on an HTML `<canvas>`,
//! and exported as a clean 512×512 PNG uploaded to `PUT /v1/me/avatar`. The server
//! independently validates magic bytes, bounds dimensions, strips all metadata, and
//! produces the four bounded variants (`64`, `128`, `256`, `512`).

use super::{
    editor::{Editor, Place},
    lines::{Audience, LINE, LINE_LABEL, LINE_NOTES, LINE_VALUE, Outcome, Toggle},
};
use crate::{
    app_lib::AppError,
    components::{Alert, AlertKind, Button, DateTime, Icon, IconName, icon_size, ui::Dialog},
    features::{
        auth::state::use_auth,
        me::{
            client,
            types::{AvatarUploadsState, UserImagesState, profile_fields::Field},
        },
    },
    routes::oauth::common::{DESTRUCTIVE, SECONDARY},
};
use base64::Engine as _;
use leptos::{prelude::*, task::spawn_local};
use wasm_bindgen::{JsCast, closure::Closure};
use web_sys::{
    CanvasRenderingContext2d, HtmlCanvasElement, HtmlImageElement, HtmlInputElement, Url,
};

/// What an upload or a removal changed.
struct PhotoChange {
    has_avatar: bool,
    avatar_version: Option<String>,
    profile_version: Option<i64>,
}

/// Shows the new photo at once and then takes over what the server has, because the upload also
/// changed the version that the next save is based on.
fn photo_changed(editor: Editor, change: PhotoChange) {
    editor.saved.update(|saved| {
        saved.has_avatar = change.has_avatar;
        saved.avatar_version = change.avatar_version;
        saved.avatar_public = saved.avatar_public && change.has_avatar;
        saved.profile_version = change.profile_version.unwrap_or(saved.profile_version);
    });
    editor.confirmed.set(Some(Place::Field(Field::Photo)));
    // Nothing else is saved meanwhile: it would be based on the version before this change.
    editor.busy.set(true);
    spawn_local(async move {
        editor.reload().await;
        editor.busy.try_set(false);
    });
}

/// The photo of the account: shown, cropped and uploaded, removed, and published.
#[component]
pub(super) fn PhotoLine(editor: Editor) -> impl IntoView {
    let auth = use_auth();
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
                    photo_changed(
                        editor,
                        PhotoChange {
                            has_avatar: true,
                            avatar_version: Some(resp.avatar_version),
                            profile_version: resp.profile_version,
                        },
                    );
                }
                Err(AppError::Http { status: 401, .. }) => auth.reconcile_session_after_refusal(),
                Err(err) => error.set(err.friendly_message(
                    "We couldn't upload your photo right now. Please try again in a moment.",
                )),
            }
        }
    });
    let save = Callback::new(move |()| {
        error.set(String::new());
        if let Some(img) = loaded_image.get_untracked() {
            match export_cropped_png(
                &img,
                zoom.get_untracked(),
                offset_x.get_untracked(),
                offset_y.get_untracked(),
            ) {
                Ok(bytes) => {
                    upload_action.dispatch(bytes);
                }
                Err(message) => error.set(message),
            }
        }
    });

    view! {
        <div id="line-photo" class=LINE>
            <p class=LINE_LABEL>"Photo"</p>
            <CurrentPhoto editor
                on_file_change=Callback::new(move |event: leptos::ev::Event| load_selected_image(
                    &event, selected_object_url, loaded_image, zoom, offset_x, offset_y, error,
                ))
                on_request_remove=Callback::new(move |()| { error.set(String::new()); remove_open.set(true); }) />
            <Audience editor field=Field::Photo />
            <div class=format!("space-y-3 {LINE_NOTES}")>
                <Show when=move || loaded_image.get().is_some()>
                    <AvatarCropperPanel loaded_image zoom offset_x offset_y pending=upload_action.pending() on_save=save
                        on_cancel=Callback::new(move |()| { loaded_image.set(None); revoke_url(selected_object_url); }) />
                </Show>
                <div aria-live="polite">
                    {move || {
                        let message = error.get();
                        (!message.is_empty()).then(|| view! { <Alert kind=AlertKind::Error message=message /> })
                    }}
                </div>
                <PhotoNotices editor />
                <PhotoElsewhere editor />
                <Outcome editor place=Place::Field(Field::Photo) />
            </div>
            <RemoveAvatarDialog open=remove_open editor />
        </div>
    }
}

/// What the people who run the server decided about photos.
#[component]
fn PhotoNotices(editor: Editor) -> impl IntoView {
    view! {
        {move || editor.saved.with(|saved| saved.user_images != UserImagesState::On).then(|| view! {
            <Alert kind=AlertKind::Info message="Photos are turned off on this server right now. A photo you uploaded earlier is kept and returns when they are turned on again.".to_owned() />
        })}
        {move || editor.saved.with(|saved| saved.avatar_removed_at.clone().filter(|_| !saved.has_avatar)).map(|at| view! {
            <p class="text-sm text-gray-700 dark:text-gray-200">
                "The people who run this server removed a photo of yours on "
                <DateTime value=at with_time=false />
                "."
            </p>
        })}
        {move || editor.saved.with(|saved| saved.avatar_uploads == AvatarUploadsState::Blocked).then(|| view! {
            <Alert kind=AlertKind::Info message="The people who run this server have blocked photo uploads for this account. The rest of your account works as before. Contact them if you think this is a mistake.".to_owned() />
        })}
    }
}

/// The address of a photo also works without the profile page, for other websites and apps.
#[component]
fn PhotoElsewhere(editor: Editor) -> impl IntoView {
    let shown = move || {
        editor
            .saved
            .with(|saved| saved.has_avatar && !saved.profile_public)
    };
    let on = Signal::derive(move || editor.saved.with(|saved| saved.avatar_public));
    let toggle = Callback::new(move |()| {
        let next = !on.get_untracked();
        spawn_local(async move {
            editor
                .change(Place::Field(Field::Photo), |request| {
                    request.avatar_public = next;
                })
                .await;
        });
    });
    view! {
        <Show when=shown>
            <div class="flex items-center justify-between gap-3 px-3 text-sm text-gray-700 dark:text-gray-200">
                <span>"Let other websites and apps show this photo"</span>
                <Toggle id="toggle-avatar-public" label="Let other websites and apps show this photo" on busy=editor.busy on_toggle=toggle />
            </div>
        </Show>
    }
}

/// The photo with the controls to replace or remove it.
#[component]
fn CurrentPhoto(
    editor: Editor,
    on_file_change: Callback<leptos::ev::Event>,
    on_request_remove: Callback<()>,
) -> impl IntoView {
    let has_avatar = Memo::new(move |_| editor.saved.with(|saved| saved.has_avatar));
    let can_upload = Memo::new(move |_| {
        editor.saved.with(|saved| {
            saved.user_images == UserImagesState::On
                && saved.avatar_uploads != AvatarUploadsState::Blocked
        })
    });
    let url = Memo::new(move |_| {
        editor.saved.with(|saved| {
            (saved.has_avatar && saved.user_images == UserImagesState::On)
                .then(|| client::owner_avatar_preview_url(saved.avatar_version.as_deref()))
        })
    });
    view! {
        <div class=format!("flex flex-wrap items-center gap-3 px-3 {LINE_VALUE}")>
            {move || url.get().map_or_else(
                || view! {
                    <span class="flex size-16 items-center justify-center rounded-full bg-gray-200 text-gray-500 dark:bg-gray-700 dark:text-gray-300">
                        <Icon name=IconName::Account size=icon_size::EMPTY />
                    </span>
                }.into_any(),
                |url| view! { <img src=url alt="Your photo" width="64" height="64" class="size-16 rounded-full object-cover" /> }.into_any(),
            )}
            <Show when=move || can_upload.get()>
                <label for="avatar-file-input" class=format!("{SECONDARY} focus-within:ring-2 focus-within:ring-blue-500")>
                    <Icon name=IconName::Edit />
                    {move || if has_avatar.get() { "Replace" } else { "Add" }}<span class="sr-only">" photo"</span>
                    <input id="avatar-file-input" type="file" accept="image/png,image/jpeg,image/webp,image/gif" class="sr-only"
                        on:change=move |event| on_file_change.run(event) />
                </label>
            </Show>
            <Show when=move || has_avatar.get()>
                <button type="button" class=SECONDARY on:click=move |_| on_request_remove.run(())>
                    <Icon name=IconName::Delete />"Remove"<span class="sr-only">" photo"</span>
                </button>
            </Show>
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
                "Choose the part to show"
            </p>
            <div class="flex flex-wrap items-center gap-6">
                <canvas
                    node_ref=canvas_ref
                    width="160"
                    height="160"
                    role="img"
                    aria-label="Preview of your photo"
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
                    {move || if pending.get() { "Uploading…" } else { "Save photo" }}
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
fn RemoveAvatarDialog(open: RwSignal<bool>, editor: Editor) -> impl IntoView {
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
                    photo_changed(
                        editor,
                        PhotoChange {
                            has_avatar: false,
                            avatar_version: None,
                            profile_version: None,
                        },
                    );
                }
                Err(AppError::Http { status: 401, .. }) => {
                    open.set(false);
                    auth.reconcile_session_after_refusal();
                }
                Err(err) => delete_error.set(err.friendly_message(
                    "We couldn't remove your photo right now. Please try again in a moment.",
                )),
            }
        }
    });

    view! {
        <Dialog
            id="remove-avatar-dialog"
            title="Remove photo"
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
                    "This deletes your photo. Websites and apps that show it get a placeholder instead, some of them only after a few minutes."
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
                        {move || if delete_action.pending().get() { "Removing…" } else { "Remove photo" }}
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
