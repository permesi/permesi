//! HTTP clients for requests to servers that belong to somebody else: sign-in providers, and
//! applications that want to know when somebody's access ended.
//!
//! Security boundary: requests use verified TLS, follow no redirect and end after a short time. An
//! address that an operator entered could otherwise make this server reach services that only it can
//! reach, so its name must lead to public addresses only. That is checked when connecting and the
//! checked addresses are the ones used, because a name can change its address at any time. The
//! resolver never sees a plain IP address or a port: whoever stores an address or connects to one has
//! to refuse those, as [`named_origin`] and [`Reach::route`] do.
//!
//! Whoever runs the servers can name single hosts of their own network that operators may enter.
//! Operators can't, so somebody who takes over the console can't open the network.

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

/// A client for addresses written in the code.
pub(crate) fn client(timeout: Duration) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(timeout)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        // GitHub refuses requests without one.
        .user_agent("Permesi")
}

/// A client for addresses that operators enter. They lead to the public internet only, unless the
/// configuration allows private addresses for this purpose.
pub(crate) fn client_for_entered(
    timeout: Duration,
    private_addresses: bool,
) -> reqwest::ClientBuilder {
    if private_addresses {
        client(timeout)
    } else {
        checked_client(timeout, Checked::PUBLIC)
    }
}

/// A client for the hosts of [`PrivateHost`] only. Their names may also lead into a private network,
/// but never to this machine or its link.
pub(crate) fn client_for_listed(timeout: Duration) -> reqwest::ClientBuilder {
    checked_client(timeout, Checked::LISTED)
}

fn checked_client(timeout: Duration, resolver: Checked) -> reqwest::ClientBuilder {
    // A proxy would resolve the name itself.
    client(timeout).dns_resolver(Arc::new(resolver)).no_proxy()
}

/// A host of the own network: its exact name and one port, 443 unless another one is given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PrivateHost {
    name: String,
    port: u16,
}

impl FromStr for PrivateHost {
    type Err = String;

    /// Reads `login.corp.example` or `login.corp.example:8443`. Patterns, IP addresses in any
    /// notation and everything else that belongs to a URL are refused.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let refused = || "expected the exact name of a host, optionally with :port".to_owned();
        let (name, port) = match text.split_once(':') {
            Some((name, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => {
                (name, port.parse().map_err(|_| refused())?)
            }
            Some(_) => return Err(refused()),
            None => (text, 443),
        };
        let name = name.to_ascii_lowercase();
        let plain = name.len() <= 253
            && name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            });
        // `10.1` and `0x7f.1` are IP addresses in a URL.
        let named = url::Host::parse(&name)
            .is_ok_and(|host| matches!(host, url::Host::Domain(domain) if domain == name));
        if !plain || !named || port == 0 {
            return Err(refused());
        }
        Ok(Self { name, port })
    }
}

/// Where the addresses that operators enter may lead.
#[derive(Clone, Debug)]
pub(crate) enum Reach {
    /// To the public internet, and into the own network only for these hosts.
    Public(Vec<PrivateHost>),
    /// Everywhere, also to this machine. Nothing is checked.
    Anywhere,
}

/// Which client may connect to an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// The one of [`client_for_entered`].
    Entered,
    /// The one of [`client_for_listed`].
    Listed,
}

impl Reach {
    /// Decides whether this server may connect to an address that an operator entered or that such a
    /// server named, and how. Ask before every request: the clients check names, but neither ports
    /// nor plain IP addresses. A listed host counts only with exactly its port.
    pub(crate) fn route(&self, url: &url::Url) -> Option<Route> {
        let Self::Public(hosts) = self else {
            return Some(Route::Entered);
        };
        let Some(url::Host::Domain(name)) = url.host() else {
            return None;
        };
        let port = url.port_or_known_default();
        if hosts
            .iter()
            .any(|host| host.name == name && Some(host.port) == port)
        {
            return Some(Route::Listed);
        }
        named_origin(url).then_some(Route::Entered)
    }

    pub(crate) const fn is_anywhere(&self) -> bool {
        matches!(self, Self::Anywhere)
    }
}

/// Whether an address uses a name and the usual port, so that [`client_for_entered`] can check
/// where it leads. This authorizes nobody.
pub(crate) fn named_origin(url: &url::Url) -> bool {
    url.port().is_none() && matches!(url.host(), Some(url::Host::Domain(_)))
}

/// Resolves a name only if every address it has is allowed.
struct Checked {
    allowed: fn(IpAddr) -> bool,
    /// Where every name leads in a test, instead of asking for it.
    #[cfg(test)]
    leads_to: Option<IpAddr>,
}

impl Checked {
    const PUBLIC: Self = Self::new(is_public);
    const LISTED: Self = Self::new(|address| is_public(address) || is_own_network(address));

    const fn new(allowed: fn(IpAddr) -> bool) -> Self {
        Self {
            allowed,
            #[cfg(test)]
            leads_to: None,
        }
    }
}

/// The client of [`client_for_listed`] with a name service that knows one address only.
#[cfg(test)]
pub(crate) fn client_for_listed_at(timeout: Duration, address: IpAddr) -> reqwest::ClientBuilder {
    let resolver = Checked {
        leads_to: Some(address),
        ..Checked::LISTED
    };
    checked_client(timeout, resolver)
}

impl Resolve for Checked {
    fn resolve(&self, name: Name) -> Resolving {
        let allowed = self.allowed;
        #[cfg(test)]
        let leads_to = self.leads_to;
        #[cfg(not(test))]
        let leads_to = None;
        Box::pin(async move {
            let found: Vec<SocketAddr> = match leads_to {
                Some(address) => vec![SocketAddr::new(address, 0)],
                None => tokio::net::lookup_host((name.as_str(), 0)).await?.collect(),
            };
            require_all(found.iter().map(SocketAddr::ip), allowed)?;
            Ok::<Addrs, _>(Box::new(found.into_iter()))
        })
    }
}

/// Why a name was not used. The caller finds it in the error of the request with [`cause`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum NameRefused {
    #[error("the name has no address")]
    Unknown,
    #[error("the name leads to a private address")]
    Private,
}

fn require_all(
    addresses: impl Iterator<Item = IpAddr>,
    allowed: fn(IpAddr) -> bool,
) -> Result<(), NameRefused> {
    let mut addresses = addresses.peekable();
    if addresses.peek().is_none() {
        return Err(NameRefused::Unknown);
    }
    if addresses.all(allowed) {
        Ok(())
    } else {
        Err(NameRefused::Private)
    }
}

/// The error of type `T` that made a request fail, however deep it is. An I/O error doesn't name
/// the one inside of it as its source, so that one is looked at too.
pub(crate) fn cause<'a, T: std::error::Error + 'static>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a T> {
    let mut next = Some(error);
    while let Some(error) = next {
        if let Some(found) = error.downcast_ref() {
            return Some(found);
        }
        let inside = error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .map(|inside| -> &(dyn std::error::Error + 'static) { inside });
        next = inside.or_else(|| error.source());
    }
    None
}

/// Whether an address belongs to a network that organizations number themselves: RFC 1918, the
/// shared range of RFC 6598 and the unique local addresses of IPv6. Everything else that is not
/// public, such as loopback and link-local addresses, is not in it. Neither are the services that
/// clouds put into these ranges: they give credentials to whoever asks from the machine.
fn is_own_network(address: IpAddr) -> bool {
    let v4 = |address: Ipv4Addr| {
        let [a, b, ..] = address.octets();
        (address.is_private() || (a == 100 && (64..128).contains(&b)))
            && !CLOUD_SERVICES_V4.contains(&address)
    };
    match address {
        IpAddr::V4(address) => v4(address),
        IpAddr::V6(address) => address.to_ipv4_mapped().map_or_else(
            || address.is_unique_local() && !is_cloud_service_v6(address),
            v4,
        ),
    }
}

/// Alibaba Cloud and `BytePlus`, both in the shared range.
const CLOUD_SERVICES_V4: [Ipv4Addr; 2] = [
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(100, 96, 0, 96),
];

/// A public address that Azure answers inside of a machine.
/// <https://learn.microsoft.com/en-us/azure/virtual-network/what-is-ip-address-168-63-129-16>
const AZURE_PLATFORM: Ipv4Addr = Ipv4Addr::new(168, 63, 129, 16);

/// Where AWS (`fd00:ec2::/32`, with the metadata at `::254` and the credentials of pods at `::23`),
/// Oracle Cloud (`fd00:c1::/32`), Google Cloud (`fd20:ce::/64`) and Scaleway (`fd00:42::42`) answer
/// inside of a machine.
fn is_cloud_service_v6(address: Ipv6Addr) -> bool {
    matches!(
        address.segments(),
        [0xfd00, 0x0ec2 | 0x00c1, ..]
            | [0xfd20, 0x00ce, 0, 0, ..]
            | [0xfd00, 0x0042, 0, 0, 0, 0, 0, 0x0042]
    )
}

/// Whether an address belongs to the public internet. Special ranges of the IANA registries
/// count as private, and an IPv6 address that carries an IPv4 one is judged by it or refused.
fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => is_public_v6(address),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_documentation()
        || address == AZURE_PLATFORM
        || a == 0
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (18..20).contains(&b)))
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    if let Some(address) = address.to_ipv4_mapped() {
        return is_public_v4(address);
    }
    let [first, second, ..] = address.segments();
    // Only 2000::/3 is assigned to the public internet; Teredo, documentation and 6to4 are in it.
    first & 0xe000 == 0x2000
        && !(first == 0x2001 && (second < 0x0200 || second == 0x0db8))
        && first != 0x2002
        && !(first == 0x3fff && second < 0x1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn only_public_addresses_are_public() -> Result<()> {
        for address in [
            "8.8.8.8",
            "140.82.121.4",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public(address.parse()?), "{address}");
        }
        for address in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "168.63.129.16",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2002:7f00:1::1",
            "3fff::1",
        ] {
            assert!(!is_public(address.parse()?), "{address}");
        }
        Ok(())
    }

    #[test]
    fn one_private_address_refuses_the_name() -> Result<()> {
        let public: IpAddr = "8.8.8.8".parse()?;
        let check = |addresses: &[IpAddr], resolver: Checked| {
            require_all(addresses.iter().copied(), resolver.allowed).is_ok()
        };
        let private: IpAddr = "10.0.0.1".parse()?;
        let machine: IpAddr = "127.0.0.1".parse()?;
        assert!(check(&[public], Checked::PUBLIC));
        assert!(!check(&[public, private], Checked::PUBLIC));
        assert!(!check(&[], Checked::PUBLIC));
        assert!(check(&[public, private], Checked::LISTED));
        assert!(!check(&[private, machine], Checked::LISTED));
        assert!(!check(&[], Checked::LISTED));
        Ok(())
    }

    #[test]
    fn listed_host_leads_into_the_own_network_and_nowhere_else() -> Result<()> {
        for address in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "100.100.100.201",
            "fc00::1",
            "fdff::1",
            "fd00:ec3::254",
            "fd20:ce:1::254",
            "::ffff:10.0.0.1",
            "8.8.8.8",
            "2606:4700::1111",
        ] {
            assert!((Checked::LISTED.allowed)(address.parse()?), "{address}");
        }
        for address in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.169.254",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "100.100.100.200",
            "100.96.0.96",
            "168.63.129.16",
            "fd00:42::42",
            "::ffff:100.100.100.200",
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd00:c1::a9fe:a9fe",
            "fd20:ce::254",
            "::ffff:169.254.169.254",
            "64:ff9b::a00:1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "2002:a00:1::1",
        ] {
            assert!(!(Checked::LISTED.allowed)(address.parse()?), "{address}");
        }
        for next_to_it in ["172.32.0.1", "100.128.0.1", "11.0.0.1", "2606:4700::1111"] {
            assert!(!is_own_network(next_to_it.parse()?), "{next_to_it}");
        }
        Ok(())
    }

    #[test]
    fn private_host_is_an_exact_name_with_one_port() {
        for (text, name, port) in [
            ("login.corp.example", "login.corp.example", 443),
            ("Login.Corp.example:8443", "login.corp.example", 8443),
            ("keycloak:443", "keycloak", 443),
        ] {
            let expected = PrivateHost {
                name: name.to_owned(),
                port,
            };
            assert_eq!(text.parse(), Ok(expected), "{text}");
        }
        for text in [
            "",
            ":443",
            "corp.example:",
            "corp.example:0",
            "corp.example:65536",
            "corp.example:+443",
            "corp.example:443:1",
            "*.corp.example",
            "*",
            ".corp.example",
            "corp.example.",
            "corp..example",
            "-corp.example",
            "corp_x.example",
            "https://corp.example",
            "corp.example/path",
            "a@corp.example",
            " corp.example",
            "a.example,b.example",
            "10.0.0.1",
            "10.1",
            "0x7f.1",
            "2130706433",
            "[fd00::1]",
            "fd00::1",
            "büro.example",
        ] {
            assert!(text.parse::<PrivateHost>().is_err(), "{text}");
        }
    }

    #[test]
    fn route_needs_the_listed_name_and_port() -> Result<()> {
        let hosts = ["a.corp.example:8443", "b.corp.example"]
            .map(str::parse)
            .into_iter()
            .collect::<Result<Vec<PrivateHost>, _>>()
            .map_err(anyhow::Error::msg)?;
        let reach = Reach::Public(hosts);
        for (address, route) in [
            ("https://a.corp.example:8443/token", Some(Route::Listed)),
            ("https://A.corp.example:8443", Some(Route::Listed)),
            ("https://b.corp.example/x", Some(Route::Listed)),
            ("https://b.corp.example:443", Some(Route::Listed)),
            // Not this port, so only if it is public.
            ("https://a.corp.example", Some(Route::Entered)),
            ("https://c.corp.example", Some(Route::Entered)),
            ("https://b.corp.example.", Some(Route::Entered)),
            ("https://a.corp.example:8444", None),
            ("https://x.a.corp.example:8443", None),
            ("https://b.corp.example:8443", None),
            ("https://10.0.0.1", None),
            ("https://10.0.0.1:8443", None),
            ("https://[fd00::1]", None),
        ] {
            assert_eq!(reach.route(&address.parse()?), route, "{address}");
            let default = Reach::Public(Vec::new()).route(&address.parse()?);
            let unlisted = named_origin(&address.parse()?).then_some(Route::Entered);
            assert_eq!(default, unlisted, "{address}");
            let anywhere = Reach::Anywhere.route(&address.parse()?);
            assert_eq!(anywhere, Some(Route::Entered), "{address}");
        }
        Ok(())
    }
}
