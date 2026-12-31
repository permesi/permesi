//! Per-replica entry limits bound downstream work before body processing and database access.
//!
//! ## Flow Overview
//! Reserve one in-flight slot, then charge the bucket of the client network and the shared
//! one. If a bucket is exhausted, shed immediately. Dropping the permit releases capacity even
//! on cancellation.
//!
//! A deployment can let a request wait a moment when only the slots are taken, so that a short
//! peak is not refused. The wait is bounded in time and in the number of waiting requests, and
//! one client gets a quarter of the places. Nothing is charged before a slot is there.
//!
//! One client network refills at an eighth of the shared rate and may burst to a quarter of
//! the shared burst, so a single caller can't use up what everybody needs. An IPv6 `/48`,
//! which one customer can hold with its 65,536 networks, gets half of both. Many callers
//! together still can use up everything; that takes a limit in front of the service.

use crate::counters::Series;
use anyhow::{Result, ensure};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    num::NonZeroU32,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, SemaphorePermit};

/// Requests that found every slot taken: `admitted` or `refused` after the wait, or `full` when no
/// waiting place was left. A caller that went away meanwhile is not counted.
pub static REQUEST_WAITS: Series<1> = Series::counter("request_waits_total", ["result"]);

/// Bounds of the waiting settings. The longest wait stays below the shortest request deadline, and
/// a waiting request keeps its body in memory. With four places, one client's quarter is one.
const MAX_WAIT: Duration = Duration::from_millis(500);
const WAITING_PLACES: std::ops::RangeInclusive<u32> = 4..=256;

/// How long a request may wait for a slot, and how many may do so at the same time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Waiting {
    time: Duration,
    places: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    rate: u32,
    burst: u32,
    concurrent: u32,
    waiting: Option<Waiting>,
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
            waiting: None,
        })
    }

    /// Let up to `places` requests wait at most `time` for a slot. No time means no waiting.
    /// # Errors
    /// Both must be within fixed bounds, also when the time is zero.
    pub fn with_waiting(self, time: Duration, places: u32) -> Result<Self> {
        ensure!(
            time <= MAX_WAIT && WAITING_PLACES.contains(&places),
            "invalid limits for waiting requests"
        );
        let waiting = (!time.is_zero()).then_some(Waiting { time, places });
        Ok(Self { waiting, ..self })
    }

    /// The same limits for work that should be refused at once when every slot is taken.
    #[must_use]
    pub const fn without_waiting(self) -> Self {
        Self {
            waiting: None,
            ..self
        }
    }

    /// Let requests wait for a slot as long, and as many, as `other` does.
    #[must_use]
    pub const fn with_waiting_of(self, other: Self) -> Self {
        Self {
            waiting: other.waiting,
            ..self
        }
    }

    /// Configured requests per second, before any runtime adjustment.
    #[must_use]
    pub const fn rate(self) -> u32 {
        self.rate
    }

    /// Configured maximum request burst.
    #[must_use]
    pub const fn burst(self) -> u32 {
        self.burst
    }

    /// Keep the configured burst-to-rate ratio, rounding down to at least one request.
    fn at_rate(self, rate: u32) -> Self {
        let burst = u64::from(self.burst) * u64::from(rate) / u64::from(self.rate);
        Self {
            rate,
            burst: u32::try_from(burst.max(1)).unwrap_or(u32::MAX),
            ..self
        }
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

    /// Settle credit at the old rate, then cap it at the new burst without adding credit.
    fn retuned(self, rate: u32, burst: u32, next_burst: u32, now: Instant) -> Self {
        let mut next = self.refilled(rate, burst, now);
        next.balance = next.balance.min(u128::from(next_burst) * REQUEST);
        next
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
    limits: Limits,
    shared: Bucket,
    /// Networks that used some of their share. A full bucket says nothing and is dropped; only
    /// admitted requests are remembered, so the shared rate bounds the number of entries.
    clients: HashMap<Client, Bucket>,
    swept: Instant,
}

#[derive(Debug)]
pub struct Budget {
    defaults: Limits,
    slots: Semaphore,
    balances: Mutex<Balances>,
    /// Waiting requests by client; an entry disappears with its last request.
    waiting: Mutex<HashMap<Option<IpAddr>, u32>>,
}

/// One waiting request. Dropping it, also on cancellation, gives the place back.
struct Place<'a> {
    budget: &'a Budget,
    client: Option<IpAddr>,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut waiting = self
            .budget
            .waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = waiting.get_mut(&self.client) {
            *count -= 1;
            if *count == 0 {
                waiting.remove(&self.client);
            }
        }
    }
}

impl Budget {
    #[must_use]
    pub fn new(limits: Limits) -> Self {
        let now = Instant::now();
        if limits.waiting.is_some() {
            for result in ["admitted", "refused", "full"] {
                REQUEST_WAITS.expect([result]);
            }
        }
        Self {
            defaults: limits,
            slots: Semaphore::new(limits.concurrent as usize),
            balances: Mutex::new(Balances {
                limits,
                shared: Bucket::full(limits.burst, now),
                clients: HashMap::new(),
                swept: now,
            }),
            waiting: Mutex::default(),
        }
    }

    /// Change the rate from this instant, or restore the deployment setting with `None`.
    /// Existing shared and client credits and all concurrency permits survive the change.
    /// Refill elapsed time using the previous policy before imposing the new burst ceiling.
    pub fn set_rate(&self, requested: Option<NonZeroU32>) {
        self.set_rate_with_clock(requested, Instant::now);
    }

    /// Apply the new rate at a time measured under the balances lock.
    fn set_rate_with_clock(&self, requested: Option<NonZeroU32>, clock: impl FnOnce() -> Instant) {
        let next = requested.map_or(self.defaults, |rate| self.defaults.at_rate(rate.get()));
        let Ok(mut balances) = self.balances.lock() else {
            return;
        };
        let current = balances.limits;
        if current == next {
            return;
        }
        let now = clock();
        balances.shared = balances
            .shared
            .retuned(current.rate, current.burst, next.burst, now);
        for (client, bucket) in &mut balances.clients {
            let (rate, burst) = Self::share(current, *client);
            *bucket = bucket.retuned(rate, burst, Self::share(next, *client).1, now);
        }
        balances.limits = next;
    }

    /// Whether the active rate is lower than the deployment's configured rate.
    #[must_use]
    pub fn reduced(&self) -> bool {
        self.balances
            .lock()
            .is_ok_and(|balances| balances.limits.rate < self.defaults.rate)
    }

    /// Acquire for a caller whose address is unknown; only the shared limits apply.
    pub fn enter(&self) -> Option<SemaphorePermit<'_>> {
        self.enter_for(None)
    }

    /// Acquire without queuing, within the share of the client's network. `client` must be the
    /// verified peer address. A refused request is charged to nobody.
    pub fn enter_for(&self, client: Option<IpAddr>) -> Option<SemaphorePermit<'_>> {
        self.enter_with_clock(client, Instant::now)
    }

    /// Like [`Self::enter_for`], but when only the slots are taken, wait for one as long as the
    /// deployment allows. A free slot goes to whoever waits longest. An exhausted rate, a client
    /// that used its share and a full waiting room are refused at once.
    pub async fn enter_or_wait(&self, client: Option<IpAddr>) -> Option<SemaphorePermit<'_>> {
        if let Ok(permit) = self.slots.try_acquire() {
            return self.charge(permit, client, Instant::now);
        }
        let waiting = self.defaults.waiting?;
        if !self.has_credit(client) {
            return None;
        }
        let Some(place) = self.take_place(waiting.places, client) else {
            REQUEST_WAITS.count(["full"]);
            return None;
        };
        let slot = tokio::time::timeout(waiting.time, self.slots.acquire()).await;
        drop(place);
        // Others may have used the credit meanwhile, so it is looked at again and charged here.
        let entered = match slot {
            Ok(Ok(permit)) => self.charge(permit, client, Instant::now),
            _ => None,
        };
        REQUEST_WAITS.count([if entered.is_some() {
            "admitted"
        } else {
            "refused"
        }]);
        entered
    }

    /// A place to wait, unless all are taken or this client has its quarter. An IPv6 customer
    /// counts as a whole, because the addresses are as good as free.
    fn take_place(&self, places: u32, client: Option<IpAddr>) -> Option<Place<'_>> {
        let client = client.map(client_site);
        let mut waiting = self.waiting.lock().ok()?;
        let own = waiting.get(&client).copied().unwrap_or_default();
        let share = if client.is_some() { places / 4 } else { places };
        if own >= share || waiting.values().sum::<u32>() >= places {
            return None;
        }
        waiting.insert(client, own + 1);
        drop(waiting);
        Some(Place {
            budget: self,
            client,
        })
    }

    /// Whether every bucket would accept one more request now. Charges nobody.
    fn has_credit(&self, client: Option<IpAddr>) -> bool {
        self.balances
            .lock()
            .is_ok_and(|balances| Self::bill(&balances, client, Instant::now()).is_some())
    }

    #[cfg(test)]
    fn enter_at(&self, client: Option<IpAddr>, now: Instant) -> Option<SemaphorePermit<'_>> {
        self.enter_with_clock(client, || now)
    }

    /// Read the clock after acquiring the same lock used to retune the bucket.
    fn enter_with_clock(
        &self,
        client: Option<IpAddr>,
        clock: impl FnOnce() -> Instant,
    ) -> Option<SemaphorePermit<'_>> {
        let permit = self.slots.try_acquire().ok()?;
        self.charge(permit, client, clock)
    }

    /// Charge every bucket for a request that has its slot, or give the slot back.
    fn charge<'a>(
        &self,
        permit: SemaphorePermit<'a>,
        client: Option<IpAddr>,
        clock: impl FnOnce() -> Instant,
    ) -> Option<SemaphorePermit<'a>> {
        let mut balances = self.balances.lock().ok()?;
        let now = clock();
        let limits = balances.limits;
        if now.saturating_duration_since(balances.swept) >= Duration::from_mins(1) {
            balances.swept = now;
            balances.clients.retain(|client, bucket| {
                let (rate, burst) = Self::share(limits, *client);
                bucket.refilled(rate, burst, now).balance < u128::from(burst) * REQUEST
            });
        }
        // Nothing is stored until every bucket agreed, so a refusal costs nobody anything.
        let (shared, charged) = Self::bill(&balances, client, now)?;
        balances.clients.extend(charged);
        balances.shared = shared;
        Some(permit)
    }

    /// The buckets after one more request, or `None` when one of them is empty.
    fn bill(
        balances: &Balances,
        client: Option<IpAddr>,
        now: Instant,
    ) -> Option<(Bucket, Vec<(Client, Bucket)>)> {
        let Limits { rate, burst, .. } = balances.limits;
        let mut shared = balances.shared.refilled(rate, burst, now);
        shared.balance = shared.balance.checked_sub(REQUEST)?;
        let site = client.filter(|address| address.to_canonical().is_ipv6());
        let charged = client
            .map(|address| Client::Network(client_network(address)))
            .into_iter()
            .chain(site.map(|address| Client::Site(client_site(address))))
            .map(|client| Some((client, Self::client_bucket(balances, client, now)?)))
            .collect::<Option<Vec<_>>>()?;
        Some((shared, charged))
    }

    /// Rate and burst that one client may use of the shared ones.
    fn share(limits: Limits, client: Client) -> (u32, u32) {
        let Limits { rate, burst, .. } = limits;
        match client {
            Client::Network(_) => ((rate / 8).max(1), (burst / 4).max(1)),
            Client::Site(_) => ((rate / 2).max(1), (burst / 2).max(1)),
        }
    }

    /// The client's bucket after one more request, or `None` when it is empty.
    fn client_bucket(balances: &Balances, client: Client, now: Instant) -> Option<Bucket> {
        let (rate, burst) = Self::share(balances.limits, client);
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
    use anyhow::Context;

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

    /// A rate change keeps the shared debt and the exact simultaneous ceiling.
    #[test]
    fn budget_reconfiguration_preserves_credit_and_in_flight_work() -> Result<()> {
        let budget = Budget::new(Limits::new(128, 2, 2)?);
        let start = Instant::now();
        let first = budget.enter_at(None, start).context("first permit")?;
        let second = budget.enter_at(None, start).context("second permit")?;
        budget.set_rate_with_clock(NonZeroU32::new(256), || start);
        let later = start + Duration::from_millis(8);
        assert!(
            budget.enter_at(None, later).is_none(),
            "both original permits still hold"
        );
        drop(first);
        assert!(
            budget.enter_at(None, start).is_none(),
            "raising the rate minted credit"
        );
        assert!(
            budget.enter_at(None, later).is_some(),
            "the new rate refills"
        );
        drop(second);
        budget.set_rate_with_clock(None, || later);
        assert!(budget.enter_at(None, later).is_some());
        assert!(
            budget.enter_at(None, later).is_none(),
            "reset minted credit"
        );
        Ok(())
    }

    /// Existing IPv6 network and site debt survive a change as well as shared debt.
    #[test]
    fn budget_reconfiguration_preserves_client_credit() -> Result<()> {
        let budget = Budget::new(Limits::new(128, 16, 8)?);
        let address = "2001:db8::1".parse()?;
        let other = "2001:db8:10::2".parse()?;
        let start = Instant::now();
        for _ in 0..4 {
            assert!(budget.enter_at(Some(address), start).is_some());
        }
        budget.set_rate_with_clock(NonZeroU32::new(64), || start);
        assert!(budget.enter_at(Some(address), start).is_none());
        assert!(budget.enter_at(Some(other), start).is_some());
        budget.set_rate_with_clock(NonZeroU32::new(256), || start);
        assert!(budget.enter_at(Some(address), start).is_none());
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

    const WAIT: Duration = Duration::from_millis(200);

    fn waiting_budget(rate: u32, burst: u32, slots: u32, places: u32) -> Result<Budget> {
        Ok(Budget::new(
            Limits::new(rate, burst, slots)?.with_waiting(WAIT, places)?,
        ))
    }

    fn waiting(budget: &Budget) -> u32 {
        budget.waiting.lock().map_or(0, |all| all.values().sum())
    }

    /// Spend nothing for those who wait in vain, and leave the slot and the place to others.
    #[tokio::test(start_paused = true)]
    async fn budget_wait_gets_a_freed_slot_or_ends_in_time() -> Result<()> {
        let budget = waiting_budget(1, 2, 1, 4)?;
        let held = budget.enter().context("the only slot")?;
        let started = tokio::time::Instant::now();
        assert!(budget.enter_or_wait(None).await.is_none());
        assert_eq!(started.elapsed(), WAIT);
        assert_eq!(waiting(&budget), 0);

        let release = async {
            tokio::time::sleep(WAIT / 2).await;
            assert_eq!(waiting(&budget), 1);
            drop(held);
        };
        let (entered, ()) = tokio::join!(budget.enter_or_wait(None), release);
        assert!(entered.is_some(), "the freed slot was not given on");
        assert_eq!(started.elapsed(), WAIT + WAIT / 2);
        assert_eq!(waiting(&budget), 0);
        Ok(())
    }

    /// Only the slots are worth waiting for: a wait does not refill what somebody used up.
    #[tokio::test(start_paused = true)]
    async fn budget_refuses_an_exhausted_rate_without_waiting() -> Result<()> {
        let started = tokio::time::Instant::now();
        let shared = waiting_budget(1, 1, 1, 4)?;
        let _held = shared.enter().context("the only slot")?;
        assert!(shared.enter_or_wait(None).await.is_none());

        // This client used its quarter of the burst; another one may still wait.
        let budget = waiting_budget(1, 8, 2, 4)?;
        let (own, other) = (Some("192.0.2.1".parse()?), Some("192.0.2.2".parse()?));
        let _first = budget.enter_for(own).context("first slot")?;
        let _second = budget.enter_for(own).context("second slot")?;
        assert!(budget.enter_or_wait(own).await.is_none());
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert!(budget.enter_or_wait(other).await.is_none());
        assert_eq!(started.elapsed(), WAIT);
        Ok(())
    }

    /// Two wait for the last credit. The one that comes too late is refused and holds no slot.
    #[tokio::test(start_paused = true)]
    async fn budget_checks_the_rate_again_after_the_wait() -> Result<()> {
        let budget = waiting_budget(1, 2, 1, 4)?;
        let held = budget.enter().context("the only slot")?;
        let one = async { budget.enter_or_wait(None).await.is_some() };
        let two = async { budget.enter_or_wait(None).await.is_some() };
        let release = async {
            tokio::time::sleep(WAIT / 2).await;
            drop(held);
        };
        let (first, second, ()) = tokio::join!(one, two, release);
        assert!(first && !second, "first: {first}, second: {second}");
        assert_eq!(budget.slots.available_permits(), 1);
        Ok(())
    }

    /// One client, also with a whole IPv6 `/48`, leaves places for others, and all together
    /// cannot take more than there are.
    #[tokio::test(start_paused = true)]
    async fn budget_wait_is_shared_between_clients() -> Result<()> {
        let budget = waiting_budget(1024, 1024, 1, 8)?;
        let _held = budget.enter().context("the only slot")?;
        for clients in [
            ["192.0.2.1", "192.0.2.1", "192.0.2.1"],
            ["2001:db8::1", "2001:db8:0:1::1", "2001:db8:0:2::1"],
        ] {
            let [first, second, third] = clients.map(str::parse::<IpAddr>);
            let started = tokio::time::Instant::now();
            let over = async {
                tokio::task::yield_now().await;
                assert_eq!(waiting(&budget), 2);
                assert!(budget.enter_or_wait(third.ok()).await.is_none());
                assert_eq!(started.elapsed(), Duration::ZERO, "a third place");
                assert!(
                    budget
                        .enter_or_wait("198.51.100.1".parse().ok())
                        .await
                        .is_none()
                );
                assert_eq!(started.elapsed(), WAIT, "no place for somebody else");
            };
            let (one, two, ()) = tokio::join!(
                budget.enter_or_wait(first.ok()),
                budget.enter_or_wait(second.ok()),
                over
            );
            assert!(one.is_none() && two.is_none());
        }
        let places = (0..8)
            .map(|host| budget.take_place(8, format!("192.0.2.{host}").parse().ok()))
            .collect::<Vec<_>>();
        assert!(places.iter().all(Option::is_some));
        let started = tokio::time::Instant::now();
        let late = budget.enter_or_wait("198.51.100.1".parse().ok()).await;
        assert!(late.is_none());
        assert_eq!(started.elapsed(), Duration::ZERO);
        drop(places);
        assert_eq!(waiting(&budget), 0);
        Ok(())
    }

    /// A caller that goes away gives its place back, and a slot freed later is not lost with it.
    #[tokio::test(start_paused = true)]
    async fn budget_wait_leaves_nothing_behind_when_cancelled() -> Result<()> {
        let budget = waiting_budget(1, 2, 1, 4)?;
        let held = budget.enter().context("the only slot")?;
        let gone = tokio::time::timeout(WAIT / 2, budget.enter_or_wait(None)).await;
        assert!(gone.is_err());
        assert_eq!(waiting(&budget), 0);
        drop(held);
        assert!(budget.enter().is_some(), "the cancelled wait cost credit");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn budget_without_waiting_refuses_at_once() -> Result<()> {
        let limits = Limits::new(8, 8, 1)?;
        let waits = limits.with_waiting(WAIT, 4)?;
        for limits in [
            limits,
            limits.with_waiting(Duration::ZERO, 4)?,
            waits.without_waiting(),
        ] {
            let budget = Budget::new(limits);
            let _held = budget.enter().context("the only slot")?;
            let started = tokio::time::Instant::now();
            assert!(budget.enter_or_wait(None).await.is_none());
            assert_eq!(started.elapsed(), Duration::ZERO);
        }
        for (time, places) in [(501, 4), (200, 3), (200, 257), (0, 0)] {
            let refused = limits.with_waiting(Duration::from_millis(time), places);
            assert!(refused.is_err(), "{time} ms, {places} places");
        }
        Ok(())
    }
}
