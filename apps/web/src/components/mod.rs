//! Shared UI components exported for routes and features.

mod already_signed_in;
pub(crate) mod layout;
mod not_configured;
pub(crate) mod ui;
mod unreachable;

pub(crate) use already_signed_in::{AlreadySignedInPanel, SIGN_OUT_FAILED};
pub(crate) use not_configured::NotConfigured;
pub(crate) use ui::{
    Alert, AlertKind, BRAND_PAGE_TITLE, BRAND_TAGLINE, BrandMark, BrandWordmark, Breadcrumb,
    BreadcrumbItem, Button, CopyValue, DateTime, DraftBadge, EmptyValue, EntityHeader, ErrorNotice,
    HumanCheck, Icon, IconName, MetaItem, PageCursor, Pager, Spinner, StatusBadge, StatusTone,
    UnsavedChangesBanner, WaitNotice, icon_size, use_unsaved_changes_guard,
};
pub(crate) use unreachable::Unreachable;
