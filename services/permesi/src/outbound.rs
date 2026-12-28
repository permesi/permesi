//! HTTP clients for requests to servers that belong to somebody else: sign-in providers, and
//! applications that want to know when somebody's access ended.
//!
//! Security boundary: requests use verified TLS, follow no redirect and end after a short time. An
//! address that an operator entered could otherwise make this server reach services that only it can
//! reach, so its name must lead to public addresses only. That is checked when connecting and the
//! checked addresses are the ones used, because a name can change its address at any time. The
//! resolver never sees a plain IP address: whoever stores an address has to refuse those, as
//! [`named_origin`] does.

use anyhow::{Result, ensure};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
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
        // A proxy would resolve the name itself.
        client(timeout)
            .dns_resolver(Arc::new(PublicOnly))
            .no_proxy()
    }
}

/// Whether an address uses a name and the usual port, so that [`client_for_entered`] can check
/// where it leads. This authorizes nobody.
pub(crate) fn named_origin(url: &url::Url) -> bool {
    url.port().is_none() && matches!(url.host(), Some(url::Host::Domain(_)))
}

/// Resolves a name only if every address it has is public.
struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            require_public(found.iter().map(SocketAddr::ip))?;
            Ok::<Addrs, _>(Box::new(found.into_iter()))
        })
    }
}

fn require_public(addresses: impl Iterator<Item = IpAddr>) -> Result<()> {
    let mut addresses = addresses.peekable();
    ensure!(addresses.peek().is_some(), "the name has no address");
    ensure!(
        addresses.all(is_public),
        "the name leads to a private address"
    );
    Ok(())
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
        assert!(require_public([public].into_iter()).is_ok());
        assert!(require_public([public, "10.0.0.1".parse()?].into_iter()).is_err());
        assert!(require_public(std::iter::empty()).is_err());
        Ok(())
    }
}
