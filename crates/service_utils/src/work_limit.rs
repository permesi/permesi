//! Per-replica entry limits bound downstream work before body processing and database access.
//!
//! ## Flow Overview
//! Reserve one in-flight slot, then charge the bucket of the client network and the shared
//! one. If any is exhausted, shed immediately. Dropping the permit releases capacity even on
//! cancellation.
//!
//! One client network refills at an eighth of the shared rate and may burst to a quarter of
//! the shared burst, so a single caller can't use up what everybody needs. An IPv6 `/48`,
//! which one customer can hold with its 65,536 networks, gets half of both. Many callers
//! together still can use up everything; that takes a limit in front of the service.

use anyhow::{Result, ensure};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, SemaphorePermit};

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    rate: u32,
    burst: u32,
    concurrent: u32,
}

impl Limits {
    /// Recheck deployment settings before allocating a bucket or semaphore.
    /// # Errors
    /// Each bound must be positive and concurrency must fit the semaphore.
    pub fn new(rate: u32, burst: u32, concurrent: u32) -> Result<Self> {
        ensure!(
            rate > 0
                && burst > 0
                && concurrent > 0
                && concurrent as usize <= Semaphore::MAX_PERMITS,
            "invalid public work limits"
        );
        Ok(Self {
            rate,
            burst,
            concurrent,
        })
    }
}

/// One request costs 1e9 units, so fractional refills survive frequent arrivals.
const REQUEST: u128 = 1_000_000_000;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    balance: u128,
    updated: Instant,
}

impl Bucket {
    fn full(burst: u32, now: Instant) -> Self {
        Self {
            balance: u128::from(burst) * REQUEST,
            updated: now,
        }
    }

    fn refilled(self, rate: u32, burst: u32, now: Instant) -> Self {
        let refill = now.saturating_duration_since(self.updated).as_nanos() * u128::from(rate);
        Self {
            balance: (self.balance + refill).min(u128::from(burst) * REQUEST),
            // Requests can reach the lock out of order; going back would refill a span twice.
            updated: self.updated.max(now),
        }
    }
}

/// Whom a bucket belongs to. The two never share a key, although both hold an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Client {
    Network(IpAddr),
    Site(IpAddr),
}

#[derive(Debug)]
struct Balances {
    shared: Bucket,
    /// Networks that used some of their share. A full bucket says nothing and is dropped; only
    /// admitted requests are remembered, so the shared rate bounds the number of entries.
    clients: HashMap<Client, Bucket>,
    swept: Instant,
}

#[derive(Debug)]
pub struct Budget {
    limits: Limits,
    slots: Semaphore,
    balances: Mutex<Balances>,
}

impl Budget {
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        let now = Instant::now();
        Self {
            limits,
            slots: Semaphore::new(limits.concurrent as usize),
            balances: Mutex::new(Balances {
                shared: Bucket::full(limits.burst, now),
                clients: HashMap::new(),
                swept: now,
            }),
        }
    }

    /// Acquire for a caller whose address is unknown; only the shared limits apply.
    pub fn enter(&self) -> Option<SemaphorePermit<'_>> {
        self.enter_for(None)
    }

    /// Acquire without queuing, within the share of the client's network. `client` must be the
    /// verified peer address. A refused request is charged to nobody.
    pub fn enter_for(&self, client: Option<IpAddr>) -> Option<SemaphorePermit<'_>> {
        self.enter_at(client, Instant::now())
    }

    fn enter_at(&self, client: Option<IpAddr>, now: Instant) -> Option<SemaphorePermit<'_>> {
        let permit = self.slots.try_acquire().ok()?;
        let mut balances = self.balances.lock().ok()?;
        if now.saturating_duration_since(balances.swept) >= Duration::from_mins(1) {
            balances.swept = now;
            balances.clients.retain(|client, bucket| {
                let (rate, burst) = self.share(*client);
                bucket.refilled(rate, burst, now).balance < u128::from(burst) * REQUEST
            });
        }
        let mut shared = balances
            .shared
            .refilled(self.limits.rate, self.limits.burst, now);
        shared.balance = shared.balance.checked_sub(REQUEST)?;
        let site = client.filter(|address| address.to_canonical().is_ipv6());
        let charged = client
            .map(|address| Client::Network(client_network(address)))
            .into_iter()
            .chain(site.map(|address| Client::Site(client_site(address))))
            .map(|client| Some((client, self.charge(&balances, client, now)?)))
            .collect::<Option<Vec<_>>>()?;
        // Nothing is stored until every bucket agreed, so a refusal costs nobody anything.
        balances.clients.extend(charged);
        balances.shared = shared;
        Some(permit)
    }

    /// Rate and burst that one client may use of the shared ones.
    fn share(&self, client: Client) -> (u32, u32) {
        let Limits { rate, burst, .. } = self.limits;
        match client {
            Client::Network(_) => ((rate / 8).max(1), (burst / 4).max(1)),
            Client::Site(_) => ((rate / 2).max(1), (burst / 2).max(1)),
        }
    }

    /// The client's bucket after one more request, or `None` when it is empty.
    fn charge(&self, balances: &Balances, client: Client, now: Instant) -> Option<Bucket> {
        let (rate, burst) = self.share(client);
        let mut own = balances.clients.get(&client).map_or_else(
            || Bucket::full(burst, now),
            |bucket| bucket.refilled(rate, burst, now),
        );
        own.balance = own.balance.checked_sub(REQUEST)?;
        Some(own)
    }
}

/// The address limits are counted for: an IPv6 customer normally holds a whole `/64`, so
/// its single addresses are as good as free. IPv4, also when mapped, stays exact.
#[must_use]
pub fn client_network(address: IpAddr) -> IpAddr {
    prefix(address, 64)
}

/// The `/48` an IPv6 address belongs to, the most that one customer usually gets. For limits
/// that must hold against someone who uses many `/64` networks. IPv4 stays exact.
#[must_use]
pub fn client_site(address: IpAddr) -> IpAddr {
    prefix(address, 48)
}

fn prefix(address: IpAddr, ipv6_bits: u32) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => {
            Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << (128 - ipv6_bits))).into()
        }
        v4 @ IpAddr::V4(_) => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_counts_an_ipv6_network_as_one_client() -> Result<()> {
        let budget = Budget::new(Limits::new(1, 16, 16)?);
        for host in 0..4 {
            let same_network = format!("2001:db8::{host:x}").parse()?;
            assert!(budget.enter_for(Some(same_network)).is_some());
        }
        assert!(budget.enter_for(Some("2001:db8::ffff".parse()?)).is_none());
        assert!(budget.enter_for(Some("2001:db8:0:1::1".parse()?)).is_some());
        assert!(budget.enter_for(Some("192.0.2.1".parse()?)).is_some());
        assert_eq!(
            client_network("::ffff:192.0.2.1".parse()?),
            "192.0.2.1".parse::<IpAddr>()?
        );
        Ok(())
    }

    #[test]
    fn budget_rejects_at_concurrency_and_burst_ceilings() -> Result<()> {
        let budget = Budget::new(Limits::new(1, 2, 1)?);
        let permit = budget.enter();
        assert!(permit.is_some());
        assert!(budget.enter().is_none());
        drop(permit);
        assert!(budget.enter().is_some());
        assert!(budget.enter().is_none());
        Ok(())
    }

    /// A client that never stops asking gets its burst and then an eighth of the rate, in every
    /// second; what it is refused costs the others nothing.
    #[test]
    fn budget_survives_a_flood_from_one_client() -> Result<()> {
        let budget = Budget::new(Limits::new(16, 16, 16)?);
        let (flood, other) = (Some("192.0.2.1".parse()?), Some("192.0.2.2".parse()?));
        let start = Instant::now();
        let mut admitted = 0;
        for tick in 0..10_000 {
            let now = start + Duration::from_millis(tick);
            admitted += usize::from(budget.enter_at(flood, now).is_some());
            if tick % 1_000 == 0 {
                assert!(
                    budget.enter_at(other, now).is_some(),
                    "refused at {tick} ms"
                );
            }
        }
        // A burst of 4, then 2 per second for ten seconds.
        assert!((22..=24).contains(&admitted), "{admitted}");
        Ok(())
    }

    /// Someone with a whole `/48` uses a new `/64` for every request and still leaves half.
    #[test]
    fn budget_survives_a_flood_from_one_ipv6_site() -> Result<()> {
        let budget = Budget::new(Limits::new(16, 16, 16)?);
        let other = Some("192.0.2.2".parse()?);
        let start = Instant::now();
        let mut admitted = 0;
        for tick in 0..10_000_u32 {
            let now = start + Duration::from_millis(tick.into());
            let flood = Some(format!("2001:db8:0:{tick:x}::1").parse()?);
            admitted += usize::from(budget.enter_at(flood, now).is_some());
            if tick % 1_000 == 0 {
                assert!(
                    budget.enter_at(other, now).is_some(),
                    "refused at {tick} ms"
                );
            }
        }
        // A burst of 8, then 8 per second for ten seconds.
        assert!((86..=88).contains(&admitted), "{admitted}");
        Ok(())
    }

    /// A request that read the clock earlier but got the lock later refills nothing twice.
    #[test]
    fn budget_refills_a_span_once_when_requests_arrive_out_of_order() -> Result<()> {
        let budget = Budget::new(Limits::new(1, 4, 16)?);
        let start = Instant::now();
        let later = start + Duration::from_secs(2);
        for _ in 0..4 {
            assert!(budget.enter_at(None, start).is_some());
        }
        assert!(budget.enter_at(None, later).is_some());
        assert!(budget.enter_at(None, start).is_some());
        assert!(budget.enter_at(None, later).is_none());
        Ok(())
    }

    #[test]
    fn budget_forgets_clients_whose_share_is_full_again() -> Result<()> {
        let budget = Budget::new(Limits::new(256, 256, 256)?);
        let start = Instant::now();
        for host in 0..200 {
            let client = Some(format!("192.0.2.{host}").parse()?);
            assert!(budget.enter_at(client, start).is_some());
        }
        let later = start + Duration::from_mins(2);
        assert!(budget.enter_at(None, later).is_some());
        let known = budget.balances.lock().map(|b| b.clients.len()).ok();
        assert_eq!(known, Some(0));
        Ok(())
    }
}
