//! Which proxies may say where a request comes from.
//!
//! Both services take the client address and country from headers, but only when the connection
//! comes from a configured proxy. Everything that is counted, limited or banned per address depends
//! on it, so both read the setting with the same rule.

use sqlx::types::ipnetwork::IpNetwork;

/// Parse one trusted proxy range. A prefix length of zero names every address of its
/// family, which would let any caller supply the client address and country again, so
/// it is refused instead of read as "trust everyone".
///
/// # Errors
/// Returns a message for a value that is not a CIDR range or that covers every address.
pub fn range(value: &str) -> Result<IpNetwork, String> {
    let range: IpNetwork = value
        .trim()
        .parse()
        .map_err(|_| "not an IP address or CIDR range".to_string())?;
    if range.prefix() == 0 {
        return Err("a range that covers every address would trust every caller".to_string());
    }
    Ok(range)
}

#[cfg(test)]
mod tests {
    /// The parser itself refuses a range of every address; dispatch checks again.
    #[test]
    fn range_refuses_a_range_of_every_address() {
        for value in [
            "0.0.0.0/0",
            "::/0",
            " 0.0.0.0/0 ",
            "attacker.example",
            "192.0.2.0/33",
        ] {
            assert!(super::range(value).is_err(), "{value:?}");
        }
        for value in [
            "192.0.2.0/24",
            "2001:db8::/32",
            "198.51.100.7",
            "10.0.0.0/1",
        ] {
            assert!(super::range(value).is_ok(), "{value:?}");
        }
    }
}
