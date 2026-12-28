//! Rules of the public profile's fields: what each one stores, and who sees it.
//!
//! Free of browser code, so the rules that decide what a click publishes are tested on the host.

use super::{
    FieldVisibility, MePublicProfileResponse, MePublicProfileUpdateRequest, PublicProfileLink,
};

/// A field whose visibility the person chooses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Photo,
    Name,
    Headline,
    About,
    Location,
    Website,
    Links,
}

impl Field {
    pub const ALL: [Self; 7] = [
        Self::Photo,
        Self::Name,
        Self::Headline,
        Self::About,
        Self::Location,
        Self::Website,
        Self::Links,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Photo => "Photo",
            Self::Name => "Name",
            Self::Headline => "Headline",
            Self::About => "About",
            Self::Location => "Location",
            Self::Website => "Website",
            Self::Links => "Links",
        }
    }

    /// Stable name for element ids.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Photo => "photo",
            Self::Name => "name",
            Self::Headline => "headline",
            Self::About => "about",
            Self::Location => "location",
            Self::Website => "website",
            Self::Links => "links",
        }
    }

    /// The stored text, or the link labels; a photo has none.
    #[must_use]
    pub fn text(self, saved: &MePublicProfileResponse) -> Option<String> {
        match self {
            Self::Photo => None,
            Self::Name => saved.display_name.clone(),
            Self::Headline => saved.headline.clone(),
            Self::About => saved.bio.clone(),
            Self::Location => saved.location.clone(),
            Self::Website => saved.website_url.clone(),
            Self::Links => Some(
                saved
                    .links
                    .iter()
                    .map(|link| link.label.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        }
        .filter(|text| !text.trim().is_empty())
    }

    #[must_use]
    pub fn is_filled(self, saved: &MePublicProfileResponse) -> bool {
        match self {
            Self::Photo => saved.has_avatar,
            _ => self.text(saved).is_some(),
        }
    }

    /// Stores a text; empty clears it. Fields that are not one text ignore it.
    pub fn set_text(self, request: &mut MePublicProfileUpdateRequest, text: &str) {
        let text = Some(text.trim())
            .filter(|text| !text.is_empty())
            .map(str::to_owned);
        match self {
            Self::Headline => request.headline = text,
            Self::About => request.bio = text,
            Self::Location => request.location = text,
            Self::Website => request.website_url = text,
            Self::Photo | Self::Name | Self::Links => {}
        }
    }

    /// Whether others can see the field while the page is on. A photo counts as public as soon as
    /// its address works for everybody.
    #[must_use]
    pub const fn is_public(self, saved: &MePublicProfileResponse) -> bool {
        match self {
            Self::Photo => saved.avatar_public,
            Self::Name => saved.visibility.display_name.is_public(),
            Self::Headline => saved.visibility.headline.is_public(),
            Self::About => saved.visibility.bio.is_public(),
            Self::Location => saved.visibility.location.is_public(),
            Self::Website => saved.visibility.website.is_public(),
            Self::Links => saved.visibility.links.is_public(),
        }
    }

    /// Whether the field is ticked when the person is asked what to publish. The photo follows its
    /// setting for the page, because its address is still off then.
    #[must_use]
    pub const fn suggested(self, saved: &MePublicProfileResponse) -> bool {
        match self {
            Self::Photo => saved.visibility.avatar.is_public(),
            _ => self.is_public(saved),
        }
    }

    /// Publishes or hides the field. A photo changes on the page and at its own address together.
    pub const fn set_public(self, request: &mut MePublicProfileUpdateRequest, public: bool) {
        let visibility = FieldVisibility::from_bool(public);
        match self {
            Self::Photo => {
                request.visibility.avatar = visibility;
                request.avatar_public = public;
            }
            Self::Name => request.visibility.display_name = visibility,
            Self::Headline => request.visibility.headline = visibility,
            Self::About => request.visibility.bio = visibility,
            Self::Location => request.visibility.location = visibility,
            Self::Website => request.visibility.website = visibility,
            Self::Links => request.visibility.links = visibility,
        }
    }
}

/// A request that leaves the profile as it is.
#[must_use]
pub fn unchanged(saved: &MePublicProfileResponse) -> MePublicProfileUpdateRequest {
    MePublicProfileUpdateRequest {
        username: saved.username.clone(),
        profile_public: saved.profile_public,
        avatar_public: saved.avatar_public,
        headline: saved.headline.clone(),
        bio: saved.bio.clone(),
        location: saved.location.clone(),
        website_url: saved.website_url.clone(),
        links: saved.links.clone(),
        visibility: saved.visibility.clone(),
        expected_version: Some(saved.profile_version),
    }
}

/// Moves a typed link into the list; nothing typed is fine.
///
/// # Errors
///
/// Tells what is missing when only half of it was typed, or that the list is full.
pub fn take_typed_link(
    links: &mut Vec<PublicProfileLink>,
    label: &str,
    url: &str,
) -> Result<(), &'static str> {
    match (label.trim(), url.trim()) {
        ("", "") => Ok(()),
        ("", _) | (_, "") => Err("A link needs a name and an address that starts with https://."),
        _ if links.len() >= 8 => Err("You can have at most 8 links."),
        (label, url) => {
            links.push(PublicProfileLink {
                label: label.to_owned(),
                url: url.to_owned(),
            });
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> Result<MePublicProfileResponse, serde_json::Error> {
        serde_json::from_value(serde_json::json!({
            "state": "initialized", "user_images": "on", "avatar_uploads": "allowed",
            "public_id": null, "username": "alice", "profile_public": false, "avatar_public": false,
            "has_avatar": true, "avatar_version": null, "display_name": "Alice",
            "headline": "Engineer", "bio": "About me", "location": "Remote",
            "website_url": "https://alice.example", "links": [{"label": "Code", "url": "https://code.example"}],
            "visibility": {"display_name": "public", "avatar": "public", "headline": "private",
                "bio": "private", "location": "private", "website": "private", "links": "private"},
            "profile_version": 7, "username_quarantine_days": 90, "username_changed_at": null,
            "updated_at": "2026-01-01T00:00:00Z", "urls": null,
        }))
    }

    #[test]
    fn one_field_changes_and_the_rest_is_sent_as_it_was() -> Result<(), serde_json::Error> {
        let saved = profile()?;
        let mut request = unchanged(&saved);
        Field::Headline.set_text(&mut request, "  Designer ");
        let mut expected = unchanged(&saved);
        expected.headline = Some("Designer".to_owned());
        assert_eq!(request, expected);
        assert_eq!(request.expected_version, Some(7));
        Field::Headline.set_text(&mut request, "  ");
        assert_eq!(request.headline, None);
        Ok(())
    }

    #[test]
    fn publishing_one_field_publishes_no_other() -> Result<(), serde_json::Error> {
        for field in Field::ALL {
            let mut saved = profile()?;
            let mut request = unchanged(&saved);
            for other in Field::ALL {
                other.set_public(&mut request, other == field);
            }
            assert!(!request.profile_public);
            saved.visibility = request.visibility;
            saved.avatar_public = request.avatar_public;
            for other in Field::ALL {
                assert_eq!(
                    other.is_public(&saved),
                    other == field,
                    "{field:?} {other:?}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn photo_is_suggested_although_its_address_is_still_off() -> Result<(), serde_json::Error> {
        let saved = profile()?;
        assert!(!Field::Photo.is_public(&saved));
        assert!(Field::Photo.suggested(&saved));
        assert!(!Field::Headline.suggested(&saved));
        Ok(())
    }

    #[test]
    fn typed_link_is_added_only_when_complete() {
        let mut links = Vec::new();
        assert!(take_typed_link(&mut links, " ", "").is_ok());
        assert_eq!(links.len(), 0);
        assert!(take_typed_link(&mut links, "GitHub", "").is_err());
        assert!(take_typed_link(&mut links, "", "https://github.com/alice").is_err());
        assert_eq!(links.len(), 0);
        for _ in 0..8 {
            assert!(take_typed_link(&mut links, " GitHub ", "https://github.com/alice ").is_ok());
        }
        assert!(
            links
                .iter()
                .all(|link| link.label == "GitHub" && link.url == "https://github.com/alice")
        );
        assert!(take_typed_link(&mut links, "Ninth", "https://example.com").is_err());
        assert!(take_typed_link(&mut links, "", "").is_ok());
        assert_eq!(links.len(), 8);
    }
}
