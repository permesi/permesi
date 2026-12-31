//! Identifiers of servers that operators add themselves, beside the built-in [`super::catalog`].
//!
//! Such an identifier has a prefix that no built-in provider may use, so a later one can never
//! collide with it. It is part of the return address registered at the server and of stored rows,
//! and therefore never changes.
//!
//! Security boundary: a well-formed identifier says nothing about whether the server exists. Only its
//! row in `identity_providers` does, and everything about the server comes from there. People can't
//! use one yet: [`super::Provider::find`] knows the catalog only, and
//! [`super::Provider::open_to_people`] keeps the stored ones out of every list.
//!
//! People decide by the name whether to type their password at the other server, so it can't look
//! like another provider or hide a part of itself.

use super::super::registration::parse_domain;

/// Starts the identifier of every server that is not built in.
pub(super) const PREFIX: &str = "oidc_";
/// Matches the database constraint.
const MAX_BYTES: usize = 32;
const NAME_BYTES: std::ops::RangeInclusive<usize> = 2..=MAX_BYTES - PREFIX.len();

/// A checked identifier, small enough to be copied like a built-in provider.
#[derive(Clone, Copy)]
pub(super) struct CustomId {
    /// Filled up with zeros, which no identifier contains.
    bytes: [u8; MAX_BYTES],
}

impl CustomId {
    /// Accepts the prefix and 2 to 27 lowercase letters, digits or `_`. It checks the form only.
    pub(super) fn parse(id: &str) -> Option<Self> {
        let name = id.strip_prefix(PREFIX)?;
        let plain = name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
        if !plain || !NAME_BYTES.contains(&name.len()) {
            return None;
        }
        let mut bytes = [0; MAX_BYTES];
        bytes.get_mut(..id.len())?.copy_from_slice(id.as_bytes());
        Some(Self { bytes })
    }

    pub(super) fn as_str(&self) -> &str {
        // Always ASCII. An empty one would match no row.
        std::str::from_utf8(&self.bytes)
            .unwrap_or_default()
            .trim_end_matches('\0')
    }
}

/// Matches the database constraint.
const MAX_NAME_CHARS: usize = 40;

/// Whether people can read all of this name: letters, digits and visible signs with single plain
/// spaces between them.
pub(super) fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_CHARS).contains(&name.chars().count())
        && !name.starts_with(' ')
        && !name.ends_with(' ')
        && !name.contains("  ")
        && name.chars().any(char::is_alphanumeric)
        && !name.chars().any(hidden)
}

/// Characters that show nothing, look like a space, or change the text around them.
fn hidden(character: char) -> bool {
    character.is_control()
        || (character.is_whitespace() && character != ' ')
        || matches!(character,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// What has to differ between two names: letters and digits, without capitals.
pub(super) fn name_key(name: &str) -> String {
    name.chars()
        .filter(|character| character.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Matches the database constraint.
const MAX_DOMAINS: usize = 50;

/// Where everybody can get an address. A server that confirms these would answer for strangers, so
/// they can't be entered. The list can't be complete: whoever enters a domain vouches for it.
const PUBLIC_DOMAINS: &[&str] = &[
    "126.com",
    "163.com",
    "aol.com",
    "att.net",
    "bluewin.ch",
    "bol.com.br",
    "comcast.net",
    "duck.com",
    "fastmail.com",
    "fastmail.fm",
    "free.fr",
    "freenet.de",
    "gmail.com",
    "gmx.at",
    "gmx.ch",
    "gmx.com",
    "gmx.de",
    "gmx.net",
    "googlemail.com",
    "hanmail.net",
    "hey.com",
    "hotmail.co.uk",
    "hotmail.com",
    "hotmail.de",
    "hotmail.es",
    "hotmail.fr",
    "hotmail.it",
    "hushmail.com",
    "icloud.com",
    "laposte.net",
    "libero.it",
    "live.com",
    "mac.com",
    "mail.com",
    "mail.de",
    "mail.ru",
    "me.com",
    "msn.com",
    "naver.com",
    "orange.fr",
    "outlook.com",
    "outlook.de",
    "outlook.es",
    "outlook.fr",
    "pm.me",
    "posteo.de",
    "proton.me",
    "protonmail.com",
    "qq.com",
    "rediffmail.com",
    "rocketmail.com",
    "seznam.cz",
    "t-online.de",
    "tuta.com",
    "tutanota.com",
    "verizon.net",
    "web.de",
    "wp.pl",
    "yahoo.co.jp",
    "yahoo.co.uk",
    "yahoo.com",
    "yahoo.de",
    "yandex.ru",
    "ymail.com",
];

/// Why a list of domains was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RefusedDomains {
    Invalid,
    Public,
}

/// Reads the domains whose addresses a server may confirm: lower case, each once, in this order.
pub(super) fn domains(entered: &[String]) -> Result<Vec<String>, RefusedDomains> {
    if entered.len() > MAX_DOMAINS {
        return Err(RefusedDomains::Invalid);
    }
    let mut list = Vec::with_capacity(entered.len());
    for domain in entered {
        let domain = parse_domain(domain).map_err(|_| RefusedDomains::Invalid)?;
        // No top-level domain is a number, and `10.1` is an IP address to many programs.
        let top = domain.rsplit('.').next().unwrap_or_default();
        if top.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(RefusedDomains::Invalid);
        }
        if PUBLIC_DOMAINS.contains(&domain.as_str()) {
            return Err(RefusedDomains::Public);
        }
        if !list.contains(&domain) {
            list.push(domain);
        }
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_id_has_the_prefix_and_a_plain_name() {
        let longest = format!("{PREFIX}{}", "a".repeat(27));
        for id in ["oidc_ab", "oidc_7_", "oidc_acme_2", &longest] {
            assert_eq!(
                CustomId::parse(id).as_ref().map(CustomId::as_str),
                Some(id),
                "{id}"
            );
        }
        let too_long = format!("{longest}a");
        for id in [
            "",
            "oidc",
            "oidc_",
            "oidc_a",
            "oidcab",
            "google",
            "check",
            "OIDC_ab",
            "oidc_Ab",
            "oidc_a-b",
            "oidc_a.b",
            "oidc_a/b",
            "oidc_a b",
            "oidc_ab\0",
            "oidc_\0\0",
            "oidc_äb",
            " oidc_ab",
            "oidc_ab\n",
            &too_long,
        ] {
            assert!(CustomId::parse(id).is_none(), "{id:?}");
        }
    }

    #[test]
    fn name_shows_all_of_itself() {
        for name in ["Acme", "Größe & Söhne", "株式会社", "Acme (staff) 2", "7"] {
            assert!(valid_name(name), "{name}");
        }
        assert!(valid_name(&"é".repeat(40)) && !valid_name(&"é".repeat(41)));
        for name in [
            "",
            " ",
            " Acme",
            "Acme ",
            "Ac  me",
            "...",
            "Acme\nx",
            "Acme\u{a0}x",
            "Go\u{200b}ogle",
            "\u{200b}",
            "\u{3164}",
            "\u{2800}",
            "Acme\u{202e}x",
            "Acme\u{2066}x",
            "Acme\u{feff}",
            "Ac\u{ad}me",
            "Acme\u{e0041}",
            "Acme\u{2028}x",
            "Acme\u{9b}x",
            "Acme\0",
        ] {
            assert!(!valid_name(name), "{name:?}");
        }
        for name in ["GOOGLE", "Google.", "G o o g l e", "google"] {
            assert_eq!(name_key(name), "google", "{name}");
        }
    }

    #[test]
    fn domains_are_exact_and_belong_to_somebody() {
        let read = |list: &[&str]| {
            let list: Vec<String> = list.iter().map(|&domain| domain.to_owned()).collect();
            domains(&list)
        };
        let accepted = read(&["Acme.Example", "a-b.example", "acme.example"]);
        assert_eq!(
            accepted,
            Ok(vec!["acme.example".into(), "a-b.example".into()])
        );
        assert_eq!(read(&[]), Ok(Vec::new()));
        let long = format!("{}.example", vec!["a".repeat(60); 5].join("."));
        for wrong in [
            "",
            "acme",
            "@acme.example",
            "*.acme.example",
            "-a.example",
            "a-.example",
            "a..example",
            ".example",
            "acme.example.",
            "1.2.3.4",
            "10.1",
            "acme.example ",
            "a b.example",
            "größe.example",
            "https://acme.example",
            "acme.example/x",
            "acme.example:443",
            &long,
        ] {
            assert_eq!(
                read(&["a.example", wrong]),
                Err(RefusedDomains::Invalid),
                "{wrong}"
            );
        }
        for public in PUBLIC_DOMAINS {
            assert_eq!(read(&[&public.to_uppercase()]), Err(RefusedDomains::Public));
        }
        assert_eq!(
            domains(&vec!["a.example".into(); 51]),
            Err(RefusedDomains::Invalid)
        );
    }
}
