//! Every entry has to be complete and harmless, whoever wrote it.

use super::*;
use std::collections::BTreeSet;

const DRAWING: [&str; 8] = [
    "svg", "g", "path", "circle", "ellipse", "rect", "polygon", "title",
];
const ATTRIBUTES: [&str; 26] = [
    "xmlns",
    "viewBox",
    "d",
    "fill",
    "fill-rule",
    "fill-opacity",
    "clip-rule",
    "opacity",
    "points",
    "transform",
    "cx",
    "cy",
    "r",
    "rx",
    "ry",
    "x",
    "y",
    "width",
    "height",
    "stroke",
    "stroke-width",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-miterlimit",
    "role",
    "aria-label",
];

/// An icon may only draw. Browsers run nothing in an image anyway; this keeps it that way if
/// somebody ever shows one differently.
fn only_draws(icon: &str) -> Result<(), String> {
    if icon.len() > 8 * 1024 || !icon.is_ascii() || icon.contains(['&', '\'', '\\']) {
        return Err("too long, or not plain ASCII with double quotes".into());
    }
    let mut rest = icon.trim();
    if !rest.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\"") || !rest.ends_with("</svg>") {
        return Err("no SVG".into());
    }
    if !rest.contains(" viewBox=\"") {
        return Err("no viewBox".into());
    }
    while let Some((_, tag)) = rest.split_once('<') {
        let (tag, after) = tag.split_once('>').ok_or("an open tag")?;
        rest = after;
        let tag = tag.strip_suffix('/').unwrap_or(tag);
        if let Some(name) = tag.strip_prefix('/') {
            if !DRAWING.contains(&name) {
                return Err(format!("</{name}>"));
            }
            continue;
        }
        let (name, mut attributes) = tag.split_once(' ').unwrap_or((tag, ""));
        if !DRAWING.contains(&name) {
            return Err(format!("<{name}>"));
        }
        while !attributes.trim().is_empty() {
            let (name, value) = attributes.trim().split_once("=\"").ok_or("an attribute")?;
            let (value, after) = value.split_once('"').ok_or("an open attribute")?;
            if !ATTRIBUTES.contains(&name)
                || (name != "xmlns" && (value.contains(':') || value.contains("url(")))
            {
                return Err(format!("{name}={value}"));
            }
            attributes = after;
        }
    }
    Ok(())
}

#[test]
fn icon_check_refuses_everything_but_drawing() {
    let icon = |inside: &str| {
        only_draws(&format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1 1\">{inside}</svg>"
        ))
    };
    assert_eq!(icon("<path fill=\"#fff\" d=\"M0 0h1\"/>"), Ok(()));
    for inside in [
        "<script>alert(1)</script>",
        "<path onload=\"x\"/>",
        "<path onload=x />",
        "<image href=\"https://example.test/a.png\"/>",
        "<path fill=\"url(https://example.test)\"/>",
        "<path fill=\"url(//example.test/a.svg#x)\"/>",
        "<path style=\"fill:red\"/>",
        "<style>path{}</style>",
        "<foreignObject></foreignObject>",
        "<!-- x -->",
        "<!DOCTYPE svg>",
        "&amp;",
        "<path",
    ] {
        assert!(icon(inside).is_err(), "{inside}");
    }
}

/// The client for entered servers checks where the name leads; the other one doesn't.
#[test]
fn entered_servers_get_the_guarded_client() {
    use super::super::wire::Destination;
    let entered = Some("https://sign-in.example.test");
    for entry in Description::all() {
        let expected = match entry.server {
            Server::Fixed { .. } => Destination::Known,
            Server::Operated { .. } | Server::Added { .. } => Destination::Entered,
        };
        let addresses = entry.addresses(entered);
        let destination = addresses.map(|addresses| addresses.destination);
        assert_eq!(destination, Some(expected), "{}", entry.id);
    }
}

#[test]
fn every_entry_is_complete() {
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for entry in Description::all() {
        let id = entry.id;
        assert!(ids.insert(id) && names.insert(entry.name), "{id} twice");
        assert!((2..=32).contains(&id.len()), "{id}");
        // Operators can add a server with every identifier behind this prefix.
        assert!(!id.starts_with(super::super::custom::PREFIX), "{id}");
        assert!(id.starts_with(|first: char| first.is_ascii_lowercase()));
        assert!(
            id.bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
            "{id}"
        );
        assert!(!entry.name.trim().is_empty() && !entry.summary.trim().is_empty());
        assert!((2..=8).contains(&entry.setup.len()), "{id}: steps");
        assert!(
            entry
                .setup
                .iter()
                .any(|step| step.contains("client ID") || step.contains("(client) ID")),
            "{id}: the steps say where the client ID is"
        );
        assert_eq!(only_draws(entry.icon), Ok(()), "{id}: icon");
    }
}

/// Every provider offers public signup, but only hosts can enable address or company rules.
#[test]
fn every_provider_has_the_expected_entry_modes() {
    use super::super::settings::NewPeople::{Anyone, Listed, Nobody};
    for provider in Description::all() {
        let modes: &[_] = if provider.id == "google" {
            &[Nobody, Listed, Anyone]
        } else {
            &[Nobody, Anyone]
        };
        assert_eq!(provider.entry_modes(), modes, "{}", provider.id);
        assert_eq!(provider.supports_rules(), provider.id == "google");
    }
}

#[test]
fn every_address_is_https_without_parameters() {
    let plain = |address: &str| {
        url::Url::parse(address).is_ok_and(|url| {
            url.scheme() == "https"
                && url.as_str().trim_end_matches('/') == address
                && url.query().is_none()
                && url.fragment().is_none()
                && url.username().is_empty()
                && url.port().is_none()
        })
    };
    for entry in Description::all() {
        let mut addresses = Vec::new();
        match entry.server {
            Server::Added { .. } => unreachable!("{} is written in the code", entry.id),
            Server::Fixed {
                ref issuer,
                authorize,
                token,
            } => {
                addresses.extend([authorize, token]);
                match *issuer {
                    Issuer::Is(issuer) | Issuer::IsOrBare(issuer) => addresses.push(issuer),
                    // Without the slash another host could begin with the same letters.
                    Issuer::PerTenant { before, .. } => {
                        assert!(before.starts_with("https://") && before.ends_with('/'));
                    }
                }
            }
            Server::Operated {
                usual,
                authorize_path,
                token_path,
            } => {
                addresses.extend(usual);
                for path in [authorize_path, token_path] {
                    assert!(path.starts_with('/') && !path.starts_with("//"), "{path}");
                    assert!(plain(&format!("https://example.test{path}")), "{path}");
                }
            }
        }
        if let Identity::UserEndpoint { address, .. } = entry.identity {
            addresses.push(address);
            // An access token must never go to an address that somebody entered.
            assert!(!entry.asks_address(), "{}", entry.id);
        }
        match entry.answers_for {
            AnswersFor::Verified(Proof::Primary { endpoint, .. }) => {
                assert!(!entry.asks_address());
                addresses.push(endpoint);
            }
            AnswersFor::Verified(Proof::UserInfo { path }) => {
                assert!(entry.asks_address());
                assert!(path.starts_with('/') && !path.starts_with("//"));
                assert!(plain(&format!("https://example.test{path}")));
            }
            _ => {}
        }
        addresses.extend(entry.console);
        for address in addresses {
            assert!(plain(address), "{address}");
        }
    }
}
