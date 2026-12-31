//! What added servers are and what operators read about them, without the browser.
//!
//! Kept apart from requests and pages so that it can be tested on the host. Nothing here decides: the
//! server checks every value again.

use serde::Deserialize;

/// What [`Server::naming`] answers.
pub const NAMING: &str = "Names itself when it sends people back (iss)";
/// How many servers can be added.
pub const MAXIMUM: usize = 16;
/// Starts the identifier of every added server.
pub const PREFIX: &str = "oidc_";
const SLUG_LENGTH: std::ops::RangeInclusive<usize> = 2..=27;
const WELL_KNOWN: &str = "/.well-known/openid-configuration";

/// What only an added server has.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Custom {
    /// The email domains it may confirm.
    pub domains: Vec<Domain>,
    pub server: Server,
    /// It gives each client ID other identifiers for the same people.
    pub pairwise: bool,
    pub checked_at: String,
    /// People who connected it.
    pub connected: u64,
    /// Accounts that came from it.
    pub accounts: u64,
    /// Rules of the instance.
    pub rules: u64,
    /// Rules of applications.
    pub application_rules: u64,
    /// Names the stored settings. It goes back unchanged with a change.
    pub revision: String,
}

#[cfg(test)]
impl Custom {
    /// A server that nothing depends on.
    #[must_use]
    pub fn unused(server: Server) -> Self {
        Self {
            domains: Vec::new(),
            server,
            pairwise: false,
            checked_at: String::new(),
            connected: 0,
            accounts: 0,
            rules: 0,
            application_rules: 0,
            revision: String::new(),
        }
    }
}

/// A domain with what depends on it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Domain {
    #[serde(rename = "domain")]
    pub name: String,
    pub accounts: u64,
    pub rules: u64,
}

/// The addresses of a server and how this instance talks to it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Server {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: Option<String>,
    /// Hosts of the addresses that differ from the issuer's.
    pub other_hosts: Vec<String>,
    pub client_auth: String,
    /// It says who it is when it sends people back, and every answer has to.
    pub names_issuer: bool,
    pub address_proof: String,
}

impl Server {
    /// What each address is for, with the address. The first one is the issuer.
    #[must_use]
    pub fn addresses(&self) -> [(&'static str, Option<&str>); 5] {
        [
            ("Issuer", Some(self.issuer.as_str())),
            ("Sign-in page", Some(self.authorization_endpoint.as_str())),
            (
                "Token address (receives the client secret)",
                Some(self.token_endpoint.as_str()),
            ),
            ("Signing keys", Some(self.jwks_uri.as_str())),
            ("User details", self.userinfo_endpoint.as_deref()),
        ]
    }

    /// Whether an answer without its name is refused, in words.
    #[must_use]
    pub fn naming(&self) -> &'static str {
        if self.names_issuer {
            "Yes. Permesi refuses an answer without it."
        } else {
            "No"
        }
    }

    /// Whether it proves addresses with the claim of a Microsoft tenant.
    #[must_use]
    pub fn is_microsoft(&self) -> bool {
        self.address_proof == "xms_edov"
    }
}

/// Which identifiers a server gives to people.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Subjects {
    Public,
    Pairwise,
    /// It depends on the registration there.
    Both,
}

/// What a check found. Nothing of it is stored yet.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Checked {
    #[serde(flatten)]
    pub server: Server,
    pub subjects: Subjects,
    /// Names exactly these values when they are saved.
    pub digest: String,
}

impl Checked {
    /// Whether saving it would change nothing.
    #[must_use]
    pub fn matches(&self, stored: &Custom) -> bool {
        self.server == stored.server && (self.subjects == Subjects::Pairwise) == stored.pairwise
    }
}

/// The host of an HTTPS address, with its port.
#[must_use]
pub fn host(address: &str) -> &str {
    let rest = address.strip_prefix("https://").unwrap_or(address);
    rest.split('/').next().unwrap_or(rest)
}

/// The address without the document's own path, which providers often copy along.
#[must_use]
pub fn without_document(address: &str) -> Option<&str> {
    address
        .trim()
        .trim_end_matches('/')
        .strip_suffix(WELL_KNOWN)
}

/// Whether the address has the form of an issuer.
#[must_use]
pub fn is_address(address: &str) -> bool {
    let Some(rest) = address.strip_prefix("https://") else {
        return false;
    };
    let lower = rest.to_ascii_lowercase();
    !host(address).is_empty()
        && !rest
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '@' | '?' | '#' | '\\'))
        && !rest.split('/').any(|part| matches!(part, "." | ".."))
        && !["%2f", "%5c", "%2e"]
            .iter()
            .any(|code| lower.contains(code))
}

/// Whether this can follow [`PREFIX`].
#[must_use]
pub fn is_slug(slug: &str) -> bool {
    SLUG_LENGTH.contains(&slug.len())
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Suggests an identifier for a name. It is empty if the name has nothing usable.
#[must_use]
pub fn slug(name: &str) -> String {
    let mut slug = String::new();
    for character in name.chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('_') {
            slug.push('_');
        }
    }
    slug.truncate(*SLUG_LENGTH.end());
    slug.trim_end_matches('_').to_owned()
}

/// Whether a name can't be mistaken for an address. The server checks the rest.
#[must_use]
pub fn is_plain_name(name: &str) -> bool {
    !name.contains(['/', '\\', ':'])
}

/// Whether two names look the same to people: letters and digits without capitals.
#[must_use]
pub fn same_name(one: &str, other: &str) -> bool {
    let key = |name: &str| -> String {
        name.chars()
            .filter(|character| character.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect()
    };
    key(one) == key(other)
}

/// A domain as it is sent, without an `@` that somebody typed. None if it can't be one.
#[must_use]
pub fn domain(entered: &str) -> Option<String> {
    let entered = entered.trim();
    let domain = entered
        .strip_prefix('@')
        .unwrap_or(entered)
        .to_ascii_lowercase();
    let label = |part: &str| {
        !part.is_empty()
            && !part.starts_with('-')
            && !part.ends_with('-')
            && !part.chars().any(|c| {
                c.is_whitespace() || (c.is_ascii() && !c.is_ascii_alphanumeric() && c != '-')
            })
    };
    (domain.contains('.') && domain.split('.').all(label)).then_some(domain)
}

/// Says "1 account" or "3 accounts".
#[must_use]
pub fn count(number: u64, one: &str) -> String {
    if number == 1 {
        format!("1 {one}")
    } else {
        format!("{number} {one}s")
    }
}

/// Label, stored and found value. Values without an address are listed only if they differ.
#[must_use]
pub fn differences(stored: &Custom, found: &Checked) -> Vec<(&'static str, String, String)> {
    let text = |address: Option<&str>| address.unwrap_or("None").to_owned();
    let mut rows: Vec<_> = stored
        .server
        .addresses()
        .into_iter()
        .zip(found.server.addresses())
        .filter(|((_, now), (_, new))| now.is_some() || new.is_some())
        .map(|((label, now), (_, new))| (label, text(now), text(new)))
        .collect();
    let identifiers = |pairwise: bool| {
        if pairwise {
            "Its own for each client ID (pairwise)"
        } else {
            "The same for every client ID"
        }
        .to_owned()
    };
    rows.push((
        NAMING,
        stored.server.naming().to_owned(),
        found.server.naming().to_owned(),
    ));
    let others = [
        (
            "How the client secret is sent",
            stored.server.client_auth.clone(),
            found.server.client_auth.clone(),
        ),
        (
            "Claim that confirms an email address",
            stored.server.address_proof.clone(),
            found.server.address_proof.clone(),
        ),
        (
            "Identifiers of people",
            identifiers(stored.pairwise),
            identifiers(found.subjects == Subjects::Pairwise),
        ),
    ];
    rows.extend(others.into_iter().filter(|(_, now, new)| now != new));
    rows
}

/// The connected ones and the first of the others, up to `first` together, and what is left. No
/// connected one is ever left, and the order stays.
#[must_use]
pub fn split<T>(list: Vec<T>, first: usize, is_connected: impl Fn(&T) -> bool) -> (Vec<T>, Vec<T>) {
    let connected = list.iter().filter(|one| is_connected(one)).count();
    let mut free = first.saturating_sub(connected);
    list.into_iter().partition(|one| {
        if is_connected(one) {
            return true;
        }
        let shown = free > 0;
        free = free.saturating_sub(1);
        shown
    })
}

/// Everything that keeps the server from being removed, with what to do about it.
#[must_use]
pub fn obstacles(enabled: bool, custom: &Custom) -> Vec<String> {
    let mut list = Vec::new();
    if enabled {
        list.push("It is on. Untick “People can use it” and save first.".to_owned());
    }
    if custom.accounts > 0 {
        list.push(format!(
            "{} came from it. That stays, so turn the server off instead.",
            count(custom.accounts, "account")
        ));
    }
    if custom.connected > 0 {
        let people = if custom.connected == 1 {
            "1 person has".to_owned()
        } else {
            format!("{} people have", custom.connected)
        };
        list.push(format!(
            "{people} connected it. A personal account can disconnect it under Security, but a company account can't."
        ));
    }
    if custom.rules + custom.application_rules > 0 {
        let rules = custom.rules + custom.application_rules;
        list.push(format!(
            "{} {} it: {} on this page and {} under Applications, Who can sign in.",
            count(rules, "rule"),
            if rules == 1 { "names" } else { "name" },
            custom.rules,
            custom.application_rules
        ));
    }
    list
}

/// The text for a code of these requests.
#[must_use]
pub fn text(code: &str) -> Option<&'static str> {
    check_text(code).or_else(|| settings_text(code))
}

/// Why a server can't be used, with what to change.
fn check_text(code: &str) -> Option<&'static str> {
    Some(match code {
        "invalid_provider_address" => {
            "Enter an address that starts with https:// and has only the host and a path. A user name (@), a query (?), a #fragment, .. and encoded slashes are not allowed."
        }
        "unreachable" => {
            "We could not reach this server, or it took too long to answer. Check the address for typing mistakes, and make sure that Permesi may connect to that host on port 443."
        }
        "private_address" => {
            "This address leads to a private or internal network, which is blocked by default. If it is your own internal server, ask the person who runs Permesi to allow its exact host name with --provider-private-host."
        }
        "certificate" => {
            "The TLS certificate of this server could not be verified. Fix it on that server. If your company has its own certificate authority, ask the person who runs Permesi to add it with --provider-ca-file."
        }
        "document_not_found" => {
            "Nothing was found at /.well-known/openid-configuration below this address. Enter the address of the issuer, for example https://sso.example.com/realms/staff."
        }
        "not_a_document" => {
            "The server answered, but not with a valid OpenID Connect discovery document, or it sent us elsewhere. Enter the address of the issuer, not of a sign-in page."
        }
        "issuer_differs" => {
            "The server calls itself by another address than the one you entered. Open /.well-known/openid-configuration below it in your browser, copy the exact \"issuer\" value and enter it here."
        }
        "placeholder_issuer" => {
            "This address is for many organizations or for personal accounts, for example with a placeholder such as {tenantid}. Enter the address with the ID of your own tenant instead."
        }
        "own_issuer" => {
            "This is the address of this Permesi server. Enter the address of the other sign-in server."
        }
        "catalog_issuer" => {
            "This provider is built in already. Go back to Sign-in providers and set it up under Built-in providers."
        }
        "issuer_taken" => {
            "This server is set up here already. Use its entry under Sign-in providers: each server can have only one."
        }
        "no_code_flow" => {
            "This server does not offer the authorization code flow. Turn it on there (response_types_supported must include \"code\") and check again."
        }
        "no_algorithm" => {
            "This server does not offer a signature that we accept. Let it sign ID tokens with RS256, ES256 or PS256 and check again."
        }
        "no_client_method" => {
            "This server wants a client to prove itself in a way we do not support. Turn on client_secret_basic or client_secret_post there and check again."
        }
        "no_s256" => "This server offers PKCE without S256. Turn on S256 there and check again.",
        "no_keys" => {
            "We could not read a usable signing key (RSA with 2048 to 4096 bits, or P-256) from this server. Check that it has one and that its key address can be reached, then check again."
        }
        "provider_check_busy" => {
            "Other servers are being checked right now. Try again in a few seconds."
        }
        "rate_limited" => "You checked too often. Wait a moment and check again.",
        _ => return None,
    })
}

/// Why settings were not saved, with what to change.
fn settings_text(code: &str) -> Option<&'static str> {
    Some(match code {
        "invalid_provider_id" => {
            "The identifier needs 2 to 27 lowercase letters, digits or underscores."
        }
        "invalid_provider_name" => {
            "The name needs 1 to 40 visible characters, with single spaces between words. It can't contain /, \\ or :, or mix Latin letters with similar ones of another alphabet."
        }
        "invalid_provider_domains" => "Enter up to 50 domains such as example.com.",
        "public_domain" => {
            "Everybody can get an address at a public email domain, so it can't be added. Enter only domains of this organization."
        }
        "invalid_provider_settings" => {
            "Check the client ID and the client secret. They can't be empty, contain spaces or be longer than 255 characters."
        }
        "provider_confirms_no_addresses" => {
            "Add an email domain first. Without one, only people with an account here can use this server."
        }
        "invalid_company_hours" => "Enter 1 to 720 hours.",
        "invalid_entry_rule" => "Enter an email address, or a company such as @example.com.",
        "domain_not_confirmed" => {
            "This server is not set up to confirm that domain. Add the domain to the server first, or choose the provider that manages it."
        }
        "provider_id_taken" => {
            "Another server has this identifier. Choose a different one. The return address changes with it."
        }
        // The same code as the answer to a save.
        "provider_id_taken_on_save" => {
            "A server with this identifier exists now. It may be your own last save: look at the list under Sign-in providers first. Otherwise choose a different identifier."
        }
        "provider_name_taken" => {
            "Another provider has this name, or one that looks the same. Choose a different one so that people can tell them apart."
        }
        "too_many_providers" => {
            "16 servers are set up already. Turn an unused one off and remove it first."
        }
        "provider_document_changed" => {
            "The server's addresses changed since you looked at them. Check again, look at the addresses and save once more."
        }
        "provider_changed" | "provider_revision_required" => {
            "Somebody else, or your own last save, changed this server. Load it again."
        }
        // Not from the server: nothing arrived.
        "no_answer" => {
            "No answer arrived, so the server may have been added. Look at the list under Sign-in providers before you save again."
        }
        "account_exists" => {
            "One of these people has an account here already. They can connect this server under Security."
        }
        "too_many_entry_rules" => "The list of addresses and companies is full. Remove some first.",
        "dependency_unavailable" => {
            "Permesi can't store the settings right now. Try again in a moment."
        }
        "provider_address_fixed" => {
            "The address of a server can't change. Add the other server, then remove this one."
        }
        "not_found" => "This server does not exist any more. Go back to Sign-in providers.",
        "client_secret_required" => {
            "Enter the client secret again. The stored one belongs to the old client ID or token address and is sent nowhere else."
        }
        "provider_client_in_use" => {
            "The client ID can't change while people are connected, because this server gives each client ID other identifiers for the same people. A new client secret is fine."
        }
        "built_in_provider" => "A built-in provider can't be removed. Turn it off instead.",
        "provider_enabled" => {
            "This server is still on. Untick “People can use it”, save, and remove it then."
        }
        "provider_in_use" => {
            "This server can't be removed, because accounts, connections or rules still depend on it."
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODES: [&str; 44] = [
        "invalid_provider_address",
        "not_found",
        "issuer_taken",
        "unreachable",
        "private_address",
        "certificate",
        "document_not_found",
        "not_a_document",
        "issuer_differs",
        "placeholder_issuer",
        "own_issuer",
        "catalog_issuer",
        "no_code_flow",
        "no_algorithm",
        "no_client_method",
        "no_s256",
        "no_keys",
        "rate_limited",
        "provider_check_busy",
        "invalid_provider_id",
        "invalid_provider_name",
        "invalid_provider_domains",
        "public_domain",
        "invalid_provider_settings",
        "provider_confirms_no_addresses",
        "invalid_company_hours",
        "invalid_entry_rule",
        "domain_not_confirmed",
        "provider_id_taken",
        "provider_id_taken_on_save",
        "provider_name_taken",
        "too_many_providers",
        "provider_document_changed",
        "provider_changed",
        "no_answer",
        "account_exists",
        "too_many_entry_rules",
        "dependency_unavailable",
        "provider_address_fixed",
        "client_secret_required",
        "provider_client_in_use",
        "built_in_provider",
        "provider_enabled",
        "provider_in_use",
    ];

    #[test]
    fn explain_has_a_text_for_every_code() {
        let mut seen = std::collections::HashSet::new();
        for code in CODES {
            let message = text(code);
            assert!(message.is_some_and(|text| seen.insert(text)), "{code}");
        }
        assert_eq!(text("provider_revision_required"), text("provider_changed"));
        assert_eq!(text("something_new"), None);
    }

    #[test]
    fn address_accepts_only_an_issuer() {
        for address in [
            "https://sso.example.com",
            "https://sso.example.com:8443/realms/staff/",
        ] {
            assert!(is_address(address), "{address}");
        }
        for address in [
            "http://sso.example.com",
            "https://",
            "https:///realms",
            "https://user@sso.example.com",
            "https://sso.example.com/?a=b",
            "https://sso.example.com/#a",
            "https://sso.example.com/../a",
            "https://sso.example.com/a%2Fb",
            "sso.example.com",
        ] {
            assert!(!is_address(address), "{address}");
        }
        assert_eq!(
            without_document(" https://sso.example.com/a/.well-known/openid-configuration "),
            Some("https://sso.example.com/a")
        );
        assert_eq!(without_document("https://sso.example.com/a"), None);
        assert_eq!(
            host("https://sso.example.com:8443/a"),
            "sso.example.com:8443"
        );
    }

    #[test]
    fn slug_fits_behind_the_prefix() {
        assert_eq!(slug("  Linden Tools & Co. "), "linden_tools_co");
        assert_eq!(slug("Ünïcode"), "n_code");
        assert_eq!(slug("名前"), "");
        for name in ["Linden Tools", &"long name ".repeat(9)] {
            assert!(is_slug(&slug(name)), "{name}");
        }
        for wrong in ["a", "Aa", "a-b", "a b", &"a".repeat(28)] {
            assert!(!is_slug(wrong), "{wrong}");
        }
        assert!(is_plain_name("Linden & Co.") && !is_plain_name("https://a.example"));
        assert!(same_name("G o o-gle", "google") && !same_name("Google 2", "Google"));
    }

    #[test]
    fn domain_drops_the_at_sign_and_capitals() {
        assert_eq!(
            domain(" @Linden.Example "),
            Some("linden.example".to_owned())
        );
        for wrong in [
            "",
            "example",
            "a@example.com",
            "example..com",
            "https://example.com",
            "-a.com",
        ] {
            assert_eq!(domain(wrong), None, "{wrong}");
        }
    }

    fn server(token: &str) -> Server {
        Server {
            issuer: "https://sso.example.com".to_owned(),
            authorization_endpoint: "https://sso.example.com/auth".to_owned(),
            token_endpoint: token.to_owned(),
            jwks_uri: "https://sso.example.com/keys".to_owned(),
            userinfo_endpoint: None,
            other_hosts: Vec::new(),
            client_auth: "basic".to_owned(),
            names_issuer: true,
            address_proof: "email_verified".to_owned(),
        }
    }

    #[test]
    fn differences_name_every_value_that_a_save_changes() {
        let stored = Custom::unused(server("https://sso.example.com/token"));
        let mut found = Checked {
            server: stored.server.clone(),
            subjects: Subjects::Both,
            digest: String::new(),
        };
        let changed = |found: &Checked| -> Vec<&'static str> {
            differences(&stored, found)
                .into_iter()
                .filter(|(_, now, new)| now != new)
                .map(|(label, ..)| label)
                .collect()
        };
        assert!(found.matches(&stored) && changed(&found).is_empty());
        found.server.names_issuer = false;
        assert!(!found.matches(&stored));
        assert_eq!(changed(&found), [NAMING]);
        found.server.token_endpoint = "https://token.example.net".to_owned();
        found.server.userinfo_endpoint = Some("https://sso.example.com/me".to_owned());
        found.server.client_auth = "post".to_owned();
        found.server.address_proof = "xms_edov".to_owned();
        found.subjects = Subjects::Pairwise;
        assert!(!found.matches(&stored));
        assert_eq!(changed(&found).len(), 6);
    }

    #[test]
    fn split_hides_no_connected_provider() {
        let (first, rest) = split((0..10).collect(), 6, |one| *one >= 8);
        assert_eq!((first, rest), (vec![0, 1, 2, 3, 8, 9], vec![4, 5, 6, 7]));
        let (first, rest) = split((0..9).collect(), 6, |one| *one < 8);
        assert_eq!((first, rest), ((0..8).collect(), vec![8]));
    }

    #[test]
    fn obstacles_name_only_what_is_in_the_way() {
        let mut custom = Custom::unused(server(""));
        assert_eq!(obstacles(false, &custom), Vec::<String>::new());
        assert_eq!(obstacles(true, &custom).len(), 1);
        custom.connected = 1;
        custom.application_rules = 2;
        let list = obstacles(false, &custom).join("\n");
        assert!(list.contains("1 person has connected it"));
        assert!(list.contains("2 rules name it: 0 on this page and 2 under"));
        assert!(!list.contains("came from it"));
        custom.application_rules = 0;
        custom.rules = 1;
        assert!(
            obstacles(false, &custom)
                .join("\n")
                .contains("1 rule names it: 1 on")
        );
    }
}
