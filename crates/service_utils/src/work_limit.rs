//! Per-replica entry limits bound downstream work before body processing and database access.
//!
//! ## Flow Overview
//! Reserve one in-flight slot and charge a shared token bucket. If either budget
//! is exhausted, shed immediately. Dropping the permit releases capacity even on cancellation.
//! Where one caller must not use up everybody's budget, [`ClientShare`] is asked first.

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

#[derive(Debug)]
pub struct Budget {
    limits: Limits,
    slots: Semaphore,
    // One token costs 1e9 units, so fractional refills survive frequent arrivals.
    balance: Mutex<(u128, Instant)>,
}

impl Budget {
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            slots: Semaphore::new(limits.concurrent as usize),
            balance: Mutex::new((u128::from(limits.burst) * 1_000_000_000, Instant::now())),
        }
    }

    /// Acquire without queuing. A full semaphore consumes no rate budget.
    pub fn enter(&self) -> Option<SemaphorePermit<'_>> {
        let permit = self.slots.try_acquire().ok()?;
        let mut bucket = self.balance.lock().ok()?;
        let now = Instant::now();
        let refill = now.duration_since(bucket.1).as_nanos() * u128::from(self.limits.rate);
        bucket.0 = (bucket.0 + refill).min(u128::from(self.limits.burst) * 1_000_000_000);
        bucket.1 = now;
        bucket.0 = bucket.0.checked_sub(1_000_000_000)?;
        Some(permit)
    }
}

/// The address limits are counted for: an IPv6 customer normally holds a whole `/64`, so
/// its single addresses are as good as free. IPv4, also when mapped, stays exact.
#[must_use]
pub fn client_network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64)).into(),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Lets one client network use at most a quarter of a budget's rate, counted per minute.
///
/// Only admitted requests are remembered, so the budget itself bounds the number of entries.
#[derive(Debug)]
pub struct ClientShare {
    per_minute: u32,
    admitted: Mutex<(Instant, HashMap<IpAddr, u32>)>,
}

impl ClientShare {
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        Self {
            per_minute: limits.rate.saturating_mul(15),
            admitted: Mutex::new((Instant::now(), HashMap::new())),
        }
    }

    /// Enter `budget` unless this client has used its share. An unknown address, as on a
    /// Unix socket without a trusted proxy header, has only the budget.
    pub fn enter<'a>(
        &self,
        client: Option<IpAddr>,
        budget: &'a Budget,
    ) -> Option<SemaphorePermit<'a>> {
        let Some(client) = client.map(client_network) else {
            return budget.enter();
        };
        let mut admitted = self.admitted.lock().ok()?;
        if admitted.0.elapsed() >= Duration::from_mins(1) {
            *admitted = (Instant::now(), HashMap::new());
        }
        let used = admitted.1.get(&client).copied().unwrap_or_default();
        if used >= self.per_minute {
            return None;
        }
        let permit = budget.enter()?;
        admitted.1.insert(client, used + 1);
        Some(permit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_share_leaves_budget_for_other_networks() -> Result<()> {
        let limits = Limits::new(1, 100, 100)?;
        let (budget, share) = (Budget::new(limits), ClientShare::new(limits));
        for host in 0..15 {
            let same_network = format!("2001:db8::{host:x}").parse()?;
            assert!(share.enter(Some(same_network), &budget).is_some());
        }
        assert!(
            share
                .enter(Some("2001:db8::ffff".parse()?), &budget)
                .is_none()
        );
        assert!(
            share
                .enter(Some("2001:db8:0:1::1".parse()?), &budget)
                .is_some()
        );
        assert!(share.enter(Some("192.0.2.1".parse()?), &budget).is_some());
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
}
