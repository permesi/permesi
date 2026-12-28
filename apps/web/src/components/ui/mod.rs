//! Shared UI atoms such as buttons, alerts, and spinners.

mod alert;
mod brand;
mod breadcrumb;
mod button;
mod copy_value;
mod datetime;
mod dialog;
mod elevation_prompt;
mod empty_value;
mod entity_header;
mod human_check;
mod icon;
mod meta;
mod pager;
mod provider_icon;
mod spinner;
mod status_badge;
mod unsaved_changes;
mod wait_notice;

pub(crate) use alert::{Alert, AlertKind};
pub(crate) use brand::{BRAND_PAGE_TITLE, BRAND_TAGLINE, BrandMark, BrandWordmark};
pub(crate) use breadcrumb::{Breadcrumb, BreadcrumbItem};
pub(crate) use button::Button;
pub(crate) use copy_value::CopyValue;
pub(crate) use datetime::DateTime;
pub(crate) use dialog::Dialog;
pub(crate) use elevation_prompt::ElevationPrompt;
pub(crate) use empty_value::EmptyValue;
pub(crate) use entity_header::EntityHeader;
pub(crate) use human_check::HumanCheck;
pub(crate) use icon::{Icon, IconName, size as icon_size};
pub(crate) use meta::MetaItem;
pub(crate) use pager::{PageCursor, Pager};
pub(crate) use provider_icon::ProviderIcon;
pub(crate) use spinner::Spinner;
pub(crate) use status_badge::{StatusBadge, StatusTone};
pub(crate) use unsaved_changes::{
    DraftBadge, UnsavedChangesBanner, provide_history_guard, use_unsaved_changes_guard,
};
pub(crate) use wait_notice::{ErrorNotice, WaitNotice};
