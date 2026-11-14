// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE INSTANCE: the handles (generation data), the token cache (outlives handles) and the
//! waiting tickets. The door is the SDK's safe outbound-auth kit (`lib.rs`), which keeps each
//! answer's envelope itself.

use foldhash::{HashMap, HashSet};
use std::borrow::Cow;
use std::hash::Hasher;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{
    Arc, LockResult, Mutex, MutexGuard, OnceLock, PoisonError, RwLock, RwLockWriteGuard,
};

use busbar_contract::abi::mechanism::ticket::Ticket;
use busbar_contract::abi::sdk::auth_outbound::Diags;
use busbar_contract::abi::sdk::conn::Host;
use busbar_contract::abi::sdk::hmac::hmac_sha256;
use busbar_contract::abi::sdk::life::Refusal;
use zeroize::Zeroizing;

use crate::mint::host_wire::HostWire;
use crate::mint::{Minted, Minter, Pause, Report, Wire, MIN_SLEEP_SECS};
use crate::stripes::Striped;
use crate::style::Binding;
use crate::OwnMap;

/// The index of each diagnostic id in the Statement (`crate::DIAG_IDS`).
pub(crate) mod diag {
    /// A minted token holds bytes invalid in a header value.
    pub const OAUTH_TOKEN_INVALID_BYTES: u32 = 0;
    /// A 200 with an empty access token.
    pub const OAUTH_EMPTY_TOKEN: u32 = 1;
    /// A mint failed.
    pub const OAUTH_MINT_FAILED: u32 = 2;
}

const WARN: u8 = 1;

/// The most scope cells one token-exchange binding keeps (O4): a request-stated scope past it
/// evicts the least recently used idle cell that no request waits on and that backs off no failure.
pub(crate) const MAX_SCOPE_CELLS: usize = 256;

/// Why a new scope is refused when every one of its binding's [`MAX_SCOPE_CELLS`] cells is busy.
pub(crate) const SCOPES_BUSY: &str = "the token exchange binding already holds its 256 scope \
     cells, each with an exchange in flight, a call waiting on it or a failure backing off; the \
     call is refused rather than made unauthenticated";

const _: () = assert!(MAX_SCOPE_CELLS == 256, "SCOPES_BUSY states the cell limit");

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// THE HASHER OF THE INSTANCE'S OWN KEYS: its handles (its own counter) and its token cells (a
/// keyed derivation under the instance's random secret, [`Oauth::key`] and
/// `ExchangeBinding::scope_key`). No caller chooses where such a key lands, so the maps need no
/// flood-resistant SipHash: each 8-byte word is mixed in with one multiply (FxHash's), and the
/// rotate brings the product's well-mixed high bits down to the low bits that pick the bucket.
#[derive(Default, Clone, Copy)]
pub(crate) struct OwnKeyHasher(u64);

impl OwnKeyHasher {
    const K: u64 = 0xf135_7aea_2e62_a9c5;

    fn add(&mut self, word: u64) {
        self.0 = self.0.wrapping_add(word).wrapping_mul(Self::K);
    }
}

impl Hasher for OwnKeyHasher {
    fn write(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks::<8>();
        for w in words {
            self.add(u64::from_le_bytes(*w));
        }
        if !rest.is_empty() {
            let mut last = [0_u8; 8];
            last[..rest.len()].copy_from_slice(rest);
            self.add(u64::from_le_bytes(last));
        }
    }

    fn write_u64(&mut self, n: u64) {
        self.add(n);
    }

    fn write_usize(&mut self, n: usize) {
        self.add(n as u64);
    }

    fn finish(&self) -> u64 {
        self.0.rotate_left(26)
    }
}

/// A list a request clears itself from on every answer, mostly empty.
pub(crate) trait Listed {
    /// Nothing is listed.
    fn is_empty(&self) -> bool;
}

impl Listed for HashSet<Ticket> {
    fn is_empty(&self) -> bool {
        HashSet::is_empty(self)
    }
}

/// THE TICKETS WAITING ON ON-DEMAND CELLS: by the cell's cache key, and by ticket, so a cancelled
/// or answered call is forgotten by its key and no sweep has to find it. The cache keys are the
/// instance's own ([`OwnMap`]); a ticket is the host's, so its map keeps the seeded hasher.
#[derive(Default)]
pub(crate) struct ExchangeWaiters {
    by_key: OwnMap<[u8; 32], HashSet<Ticket>>,
    by_ticket: HashMap<Ticket, [u8; 32]>,
}

impl ExchangeWaiters {
    /// `ticket` waits on the cell `key` (a ticket waits on one cell).
    fn park(&mut self, key: [u8; 32], ticket: Ticket) {
        if let Some(was) = self.by_ticket.insert(ticket, key) {
            if was != key {
                self.leave(&was, ticket);
            }
        }
        self.by_key.entry(key).or_default().insert(ticket);
    }

    /// `ticket` no longer waits at `key`.
    fn unpark_at(&mut self, key: &[u8; 32], ticket: Ticket) {
        if self.by_ticket.get(&ticket) == Some(key) {
            self.by_ticket.remove(&ticket);
        }
        self.leave(key, ticket);
    }

    /// `ticket` waits on no cell.
    fn forget(&mut self, ticket: Ticket) {
        if let Some(key) = self.by_ticket.remove(&ticket) {
            self.leave(&key, ticket);
        }
    }

    /// Every ticket waiting on `key`, no longer waiting.
    fn take(&mut self, key: &[u8; 32]) -> HashSet<Ticket> {
        let woken = self.by_key.remove(key).unwrap_or_default();
        for t in &woken {
            self.by_ticket.remove(t);
        }
        woken
    }

    /// Some ticket waits on `key`.
    fn waited(&self, key: &[u8; 32]) -> bool {
        self.by_key.get(key).is_some_and(|w| !w.is_empty())
    }

    /// A cell `key` has a waiting entry.
    #[cfg(test)]
    pub(crate) fn contains_key(&self, key: &[u8; 32]) -> bool {
        self.by_key.contains_key(key)
    }

    fn leave(&mut self, key: &[u8; 32], ticket: Ticket) {
        if let Some(set) = self.by_key.get_mut(key) {
            set.remove(&ticket);
            if set.is_empty() {
                self.by_key.remove(key);
            }
        }
    }
}

impl Listed for ExchangeWaiters {
    fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}

/// A TICKET LIST WHOSE EMPTINESS IS READ WITHOUT ITS LOCK: every guard records, as it is
/// released, whether it left the list empty, so a request that only clears itself from an empty
/// list (the steady state) takes no lock and writes no shared line. A ticket enters a waiting
/// list only through its own call (the call parks itself) and a failed list only before the
/// host is asked to wake it, so the call that clears it reads, after its own park or the wake, a
/// record no older than the entry: an empty record means its ticket is not listed.
pub(crate) struct Hinted<T: Listed> {
    list: Mutex<T>,
    occupied: AtomicBool,
}

/// A held [`Hinted`] list; releasing it records whether it is empty.
pub(crate) struct HintedGuard<'a, T: Listed> {
    guard: MutexGuard<'a, T>,
    occupied: &'a AtomicBool,
}

impl<T: Listed> Hinted<T> {
    fn new(list: T) -> Self {
        Self {
            occupied: AtomicBool::new(!list.is_empty()),
            list: Mutex::new(list),
        }
    }

    /// The list, locked (as [`Mutex::lock`]).
    pub(crate) fn lock(&self) -> LockResult<HintedGuard<'_, T>> {
        let occupied = &self.occupied;
        match self.list.lock() {
            Ok(guard) => Ok(HintedGuard { guard, occupied }),
            Err(poisoned) => Err(PoisonError::new(HintedGuard {
                guard: poisoned.into_inner(),
                occupied,
            })),
        }
    }

    /// The list, locked through a poisoning.
    fn held(&self) -> HintedGuard<'_, T> {
        self.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The last guard released left the list empty.
    fn surely_empty(&self) -> bool {
        !self.occupied.load(Ordering::Acquire)
    }
}

impl<T: Listed> Deref for HintedGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T: Listed> DerefMut for HintedGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

impl<T: Listed> Drop for HintedGuard<'_, T> {
    fn drop(&mut self) {
        self.occupied
            .store(!self.guard.is_empty(), Ordering::Release);
    }
}

/// The first use stamp a cell is given ([`Oauth::stamp`]); a cell never used holds `0`.
const FIRST_USE: u64 = 1;

/// One plugin instance: the SDK kit's [`OutboundPlugin`](busbar_contract::abi::sdk::auth_outbound::OutboundPlugin).
pub struct Oauth {
    /// A test's need double; production reaches its need through the host tables each `tick` and
    /// `drive` is handed.
    wire: Option<Box<dyn Wire>>,
    /// The instance's driver ticket, as its first `tick` names it: a binding opened, or a request
    /// waiting on a token, wakes it so a `drive` starts the mint at once.
    driver: Mutex<Ticket>,
    /// The completion handle count of the driver ticket ([`HostWire`]), carried through every
    /// `tick` and `drive` for that ticket's lifetime.
    issued: AtomicU32,
    /// The last `tick`'s clock (`TickIn::now_ns`) and the host's monotonic clock as it read then:
    /// a `drive` reads the tick clock from them (one host clock; the plugin reads none of its
    /// own).
    clock: Mutex<Option<(u64, Option<u64>)>>,
    /// The host's wall clock (epoch seconds) as it last read (`clock.now` at a `tick` or `drive`,
    /// or a call's own timestamp); `0` before the first reading.
    wall: AtomicU64,
    generation: AtomicU64,
    next_handle: AtomicU64,
    /// The handles, by handle: read by every request ([`Oauth::with_bound`]), so striped per
    /// thread ([`Striped`]); written as a binding opens and as a generation retires.
    handles: Striped<OwnMap<u64, (u64, Binding)>>,
    /// The token cells, by cache key: a call that finds its cell usable reads it under the read
    /// lock; every change (and every park) takes the write lock.
    cache: RwLock<OwnMap<[u8; 32], Arc<Minted>>>,
    /// The count each on-demand cell's use is stamped with ([`Minted::touch`]): the least recently
    /// used idle cell is the one evicted past [`MAX_SCOPE_CELLS`].
    uses: AtomicU64,
    waiters: Hinted<HashSet<Ticket>>,
    /// The tickets waiting on each on-demand cell's exchange (a token-exchange scope), by its cache
    /// key: woken when it lands, or failed when it fails. Taken after `cache` wherever both are.
    exchange_waiters: Hinted<ExchangeWaiters>,
    /// The tickets whose exchange failed: their resumed call answers FAILED (the attempt fails, as
    /// the previous release failed the call whose exchange the authorization server refused).
    exchange_failed: Hinted<HashSet<Ticket>>,
    /// The snapshot of the cache `advance` walks, kept between ticks so a tick refills it rather
    /// than allocating one (emptied before it is put back: it holds no cell between ticks).
    cells: Mutex<Vec<([u8; 32], Arc<Minted>)>>,
    /// The instance's own random key the token cache keys are derived under (HMAC-SHA-256), so no
    /// cache key is a plain digest of a credential; wiped on drop.
    cache_secret: Zeroizing<[u8; 32]>,
    /// A point a ticketed minted-style call passes between its first read and its park, where a
    /// race test holds the thread ([`Pause`]; set only by the side-file tests).
    pub(crate) before_mint_park: OnceLock<Pause>,
}

impl crate::style::TokenCache for Oauth {
    fn cell(&self, key: [u8; 32], minter: Minter, max: usize) -> Arc<Minted> {
        self.cache_mut()
            .entry(key)
            .or_insert_with(|| Arc::new(Minted::new(minter, max)))
            .clone()
    }

    fn key(&self, parts: &[&[u8]]) -> [u8; 32] {
        let len = parts.iter().map(|p| p.len() + 1).sum::<usize>();
        let mut joined = Zeroizing::new(Vec::with_capacity(len));
        for (i, part) in parts.iter().enumerate() {
            if i > 0 {
                joined.push(0);
            }
            joined.extend_from_slice(part);
        }
        *hmac_sha256(&self.cache_secret[..], &joined)
    }
}

/// A failed mint, logged ONCE (S4, S5): an outage of the token endpoint at WARN, a reply or a host
/// clock the mint cannot use at WARN (the operator's to see), any other failure (the endpoint
/// refused the credential, the configuration cannot mint) at INFO. The reason names
/// the status and at most the RFC 6749 error code, never a body or a secret.
fn logged_failure(cell: &Minted, why: &str) {
    if cell.outage() {
        tracing::warn!(
            module = "oauth",
            reason = why,
            "token endpoint outage: the OAuth mint failed and will retry"
        );
    } else if cell.unusable() {
        tracing::warn!(
            module = "oauth",
            reason = why,
            "the OAuth mint failed and will retry: what it got cannot be used"
        );
    } else {
        tracing::info!(
            module = "oauth",
            reason = why,
            "the OAuth mint was refused and will retry"
        );
    }
}

/// A fresh random key for an instance's token cache.
fn cache_secret() -> Result<Zeroizing<[u8; 32]>, Refusal> {
    use ring::rand::SecureRandom as _;
    let mut key = Zeroizing::new([0_u8; 32]);
    ring::rand::SystemRandom::new()
        .fill(&mut key[..])
        .map_err(|_| Refusal::failed("the system random source could not key the token cache"))?;
    Ok(key)
}

impl Oauth {
    /// The token cache, to change.
    fn cache_mut(&self) -> RwLockWriteGuard<'_, OwnMap<[u8; 32], Arc<Minted>>> {
        self.cache.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// An instance at `generation`; its need is the host's, reached through the tables each
    /// `tick` and `drive` is handed (none: no need was granted, and a minted style reports that
    /// no connection was).
    ///
    /// # Errors
    /// The system random source could not key its token cache.
    pub(crate) fn opened(generation: u64) -> Result<Self, Refusal> {
        Ok(Self::keyed(generation, None, cache_secret()?))
    }

    /// An instance at `generation` over `wire` (`None`: the host's need, as production opens it;
    /// the unit tests hand their double), its cache keyed by `cache_secret`.
    fn keyed(
        generation: u64,
        wire: Option<Box<dyn Wire>>,
        cache_secret: Zeroizing<[u8; 32]>,
    ) -> Self {
        Self {
            cache_secret,
            before_mint_park: OnceLock::new(),
            wire,
            driver: Mutex::new(Ticket::NONE),
            issued: AtomicU32::new(0),
            clock: Mutex::new(None),
            wall: AtomicU64::new(0),
            generation: AtomicU64::new(generation),
            next_handle: AtomicU64::new(1),
            handles: Striped::new(OwnMap::default()),
            cache: RwLock::new(OwnMap::default()),
            uses: AtomicU64::new(FIRST_USE),
            waiters: Hinted::new(HashSet::default()),
            exchange_waiters: Hinted::new(ExchangeWaiters::default()),
            exchange_failed: Hinted::new(HashSet::default()),
            cells: Mutex::new(Vec::new()),
        }
    }

    /// `refresh`: the generation later handles belong to.
    pub(crate) fn set_generation(&self, generation: u64) {
        self.generation.store(generation, Ordering::Release);
    }

    /// Keep `cell` under a new handle of the current generation.
    pub(crate) fn keep(&self, cell: Arc<Minted>) -> u64 {
        self.keep_binding(Binding::Minted(cell))
    }

    /// Keep `binding` under a new handle of the current generation.
    pub(crate) fn keep_binding(&self, binding: Binding) -> u64 {
        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let generation = self.generation.load(Ordering::Acquire);
        // The binding moves into its entry; each stripe holds a copy (a reference count moved).
        let entry = (generation, binding);
        self.handles.update(|h| {
            h.insert(handle, entry.clone());
        });
        handle
    }

    /// `f` over the binding behind `handle`, read under the handle table's lock (the binding is
    /// borrowed, not cloned: no reference count is moved on the request path).
    pub(crate) fn with_bound<T>(&self, handle: u64, f: impl FnOnce(Option<&Binding>) -> T) -> T {
        let handles = self.handles.read();
        f(handles.get(&handle).map(|(_, b)| b))
    }

    /// The binding behind `handle`.
    #[cfg(test)]
    pub(crate) fn bound(&self, handle: u64) -> Option<Binding> {
        self.handles.read().get(&handle).map(|(_, b)| b.clone())
    }

    /// [`Oauth::exchange_cell_with`], answering the cell itself.
    #[cfg(test)]
    pub(crate) fn exchange_cell(
        &self,
        key: [u8; 32],
        make: impl FnOnce() -> (Minter, usize),
        ticket: Ticket,
        usable: impl Fn(&Minted) -> bool,
        mine: impl Fn(&Minted) -> bool,
    ) -> Result<Arc<Minted>, Cow<'static, str>> {
        self.exchange_cell_with(key, make, ticket, usable, mine, Arc::clone)
    }

    /// THE CELL OF AN ON-DEMAND SCOPE, looked up (or made) and, for a call on `ticket` that will
    /// wait, that ticket parked on it, in ONE critical section with the cache: a tick that settles
    /// the cell either ran before (and the call finds or makes the cell anew) or after (and finds
    /// the ticket waiting, so it keeps the cell). `usable` says whether the call answers now (it
    /// would present the cell's token, or the cell backs off and the call fails at once); a ticket
    /// that would wait is parked BEFORE the token is read, so an exchange that lands meanwhile
    /// still finds it.
    ///
    /// A binding (`mine` says which cells are its) keeps at most [`MAX_SCOPE_CELLS`]: a new scope
    /// past it evicts the binding's least recently used cell that is idle, held by nothing else,
    /// waited on by no request and backing off no failure; when none is, the new scope is refused
    /// ([`SCOPES_BUSY`]). A new scope is not exchanged at all while another of the binding's cells
    /// backs off an outage of the token endpoint ([`Minted::outage_reason`]).
    ///
    /// # Errors
    /// [`SCOPES_BUSY`]: the binding's cells are all busy; or the outage refusal of a new scope.
    ///
    /// The cell is handed to `use_cell`: one the call finds usable is used under the cache's read
    /// lock (borrowed, not cloned: no reference count moved); one it makes or parks on, after
    /// the critical section that did.
    pub(crate) fn exchange_cell_with<T>(
        &self,
        key: [u8; 32],
        make: impl FnOnce() -> (Minter, usize),
        ticket: Ticket,
        usable: impl Fn(&Minted) -> bool,
        mine: impl Fn(&Minted) -> bool,
        use_cell: impl FnOnce(&Arc<Minted>) -> T,
    ) -> Result<T, Cow<'static, str>> {
        {
            let cache = self.cache.read().unwrap_or_else(PoisonError::into_inner);
            if let Some(cell) = cache.get(&key).filter(|c| ticket.is_none() || usable(c)) {
                self.stamp(cell);
                return Ok(use_cell(cell));
            }
        }
        let mut cache = self.cache_mut();
        if !cache.contains_key(&key) {
            let now = self.wall_secs();
            if let Some(why) = cache
                .values()
                .filter(|c| mine(c))
                .find_map(|c| c.outage_reason(now))
            {
                return Err(Cow::Owned(why));
            }
            self.make_room(&mut cache, &mine)?;
        }
        let cell = Arc::clone(cache.entry(key).or_insert_with(|| {
            let (minter, max) = make();
            Arc::new(Minted::new(minter, max))
        }));
        self.stamp(&cell);
        if !ticket.is_none() && !usable(&cell) {
            self.exchange_waiters.held().park(key, ticket);
        }
        drop(cache);
        Ok(use_cell(&cell))
    }

    /// A request uses `cell`: it takes the next use stamp, unless it already holds the latest one
    /// (the last use was its own), when a new stamp would leave every cell's order as it is. A
    /// scope used call after call so writes no shared counter.
    fn stamp(&self, cell: &Minted) {
        let next = self.uses.load(Ordering::Acquire);
        if next > FIRST_USE && cell.last_used() == next - 1 {
            return;
        }
        cell.touch(self.uses.fetch_add(1, Ordering::AcqRel));
    }

    /// Room in `cache` for one more of a binding's scope cells (`mine`): at [`MAX_SCOPE_CELLS`],
    /// the least recently used cell that is idle, unwaited and not backing off a failure (its
    /// back-off would go with it) leaves; short-lived tokens also retain their mint-rate floor.
    /// With none, the new scope is refused ([`SCOPES_BUSY`]).
    fn make_room(
        &self,
        cache: &mut OwnMap<[u8; 32], Arc<Minted>>,
        mine: &impl Fn(&Minted) -> bool,
    ) -> Result<(), Cow<'static, str>> {
        if cache.values().filter(|c| mine(c)).count() < MAX_SCOPE_CELLS {
            return Ok(());
        }
        let now = self.wall_secs();
        let waiting = self.exchange_waiters.held();
        let lru = cache
            .iter()
            .filter(|(k, c)| {
                mine(c)
                    && Arc::strong_count(c) == 1
                    && c.idle()
                    && !c.backing_off(now)
                    && !c.cooling_down(now)
                    && !waiting.waited(k)
            })
            .min_by_key(|(_, c)| c.last_used())
            .map(|(k, _)| *k)
            .ok_or(Cow::Borrowed(SCOPES_BUSY))?;
        drop(waiting);
        cache.remove(&lru);
        Ok(())
    }

    /// THE `ready` FACT of a token-exchange binding: not every scope it recently tried (its cells
    /// the cache still holds) is backing off after a failed exchange. One with no such cell is
    /// ready.
    pub(crate) fn exchange_ready(&self, binding: &crate::style::ExchangeBinding) -> bool {
        let now = self.wall_secs();
        let cache = self.cache.read().unwrap_or_else(PoisonError::into_inner);
        // busbar:expect(bp::state_scan, reason = "config: the readiness fact is read when the host reports a binding's status, never on a call's path")
        let mut tried = cache.values().filter(|c| binding.owns(c)).peekable();
        tried.peek().is_none() || tried.any(|c| !c.backing_off(now))
    }

    /// Forget `ticket` as waiting on the on-demand cell `key` (its call answered after all).
    pub(crate) fn unpark_exchange(&self, key: [u8; 32], ticket: Ticket) {
        if ticket.is_none() || self.exchange_waiters.surely_empty() {
            return;
        }
        self.exchange_waiters.held().unpark_at(&key, ticket);
    }

    /// Whether `ticket`'s exchange failed (forgotten once read: the call it serves answers FAILED).
    pub(crate) fn exchange_failed(&self, ticket: Ticket) -> bool {
        if self.exchange_failed.surely_empty() {
            return false;
        }
        self.exchange_failed.held().remove(&ticket)
    }

    /// `retire`: drop the handles opened at `generation`, then every token cell no handle holds AND
    /// nothing still needs. An on-demand exchange cell is held by no handle, so one with an exchange
    /// in flight (its connection open) or a ticket waiting on it stays: the cache outlives a handle
    /// (contract `abi/auth`), and a waiting ticket is woken when its exchange settles, never lost.
    /// Its tick drops it from the cache once it is idle and unwaited. So does a scope cell of a
    /// binding a live handle still holds (re-opened by the new generation with the same credential
    /// and settings): its token survives the reload as a scheduled style's does.
    pub(crate) fn retire(&self, generation: u64) {
        #[expect(
            clippy::disallowed_methods,
            reason = "config: retire runs when a configuration generation is replaced, never on a call's path"
        )]
        let live: Vec<[u8; 32]> = self.handles.update(|handles| {
            handles.retain(|_, (g, _)| *g != generation);
            handles
                .values()
                .filter_map(|(_, b)| match b {
                    Binding::Exchange(x) => Some(x.key()),
                    Binding::Minted(_) => None,
                })
                .collect()
        });

        let mut cache = self.cache_mut();
        let waiting = self.exchange_waiters.held();
        #[expect(
            clippy::disallowed_methods,
            reason = "config: retire runs when a configuration generation is replaced, never on a call's path"
        )]
        cache.retain(|key, c| {
            Arc::strong_count(c) > 1
                || !c.idle()
                || waiting.waited(key)
                || c.exchange().is_some_and(|x| live.contains(&x.binding()))
        });
    }

    /// Park `ticket` until a mint lands.
    pub(crate) fn park(&self, ticket: Ticket) {
        self.waiters.held().insert(ticket);
    }

    /// Forget `ticket` as waiting on a mint (its call answered after all).
    pub(crate) fn unpark_mint(&self, ticket: Ticket) {
        if ticket.is_none() || self.waiters.surely_empty() {
            return;
        }
        self.waiters.held().remove(&ticket);
    }

    /// `cancel`: forget `ticket`.
    pub(crate) fn unpark(&self, ticket: Ticket) {
        self.unpark_mint(ticket);

        self.exchange_waiters.held().forget(ticket);
        self.exchange_failed.held().remove(&ticket);
    }

    /// A mint is wanted now (a binding opened; a request waits on a token): wake the driver
    /// ticket, so a `drive` starts it without waiting for the next `tick`. Before the first `tick`
    /// nothing is woken: that tick, made at once, starts it.
    pub(crate) fn mint_soon(
        &self,
        host: Option<&Host<busbar_contract::plugin::markers::AuthKind>>,
    ) {
        let driver = *lock(&self.driver);
        if let (Some(h), false) = (host, driver.is_none()) {
            h.wake(driver);
        }
    }

    /// `tick` at tick-clock `now_ns` on the driver ticket `ticket`: a new cycle (its handle count
    /// carries on: the host may still keep the last cycle's answers), the refresh ahead of expiry,
    /// the wakes. Answers the next tick; an instance
    /// with no binding yet still asks for one ([`MIN_SLEEP_SECS`] on), never ending its schedule.
    pub(crate) fn tick(
        &self,
        now_ns: u64,
        ticket: Ticket,
        host: Option<&Host<busbar_contract::plugin::markers::AuthKind>>,
        diags: &mut Diags,
    ) -> u64 {
        if !ticket.is_none() {
            *lock(&self.driver) = ticket;
        }
        self.advance(Some(now_ns), ticket, host, diags)
            .unwrap_or_else(|| now_ns.saturating_add(MIN_SLEEP_SECS * crate::mint::NS))
    }

    /// `drive` on the driver ticket `ticket` (a wake: a read that pended, [`Oauth::mint_soon`], or
    /// the timer the last `drive` set): the cycle goes on, at the tick clock as it now reads. Answers
    /// when the earliest cell is next due, the instant the `drive` asks to be resumed at (a mint
    /// landed between ticks schedules its own refresh: the tick schedule was set before it), or
    /// `None` (no cell, or no `tick` yet).
    pub(crate) fn drive(
        &self,
        ticket: Ticket,
        host: Option<&Host<busbar_contract::plugin::markers::AuthKind>>,
        diags: &mut Diags,
    ) -> Option<u64> {
        self.advance(None, ticket, host, diags)
    }

    /// The host's wall clock (epoch seconds) as it last read; `0` before the first reading.
    pub(crate) fn wall_secs(&self) -> u64 {
        self.wall.load(Ordering::Acquire)
    }

    /// A reading of the host's wall clock (epoch seconds): a call's own timestamp, or a tick's or
    /// drive's `clock.now`. The clock only moves forward: a reading older than the newest (a call
    /// stamped before a tick that raced it) leaves the newest in place.
    ///
    /// A reading no newer than the newest (every call within the same second) is a plain load:
    /// no read-modify-write of the shared clock on the request path.
    pub(crate) fn saw_wall(&self, secs: u64) {
        if secs != 0 && secs > self.wall.load(Ordering::Acquire) {
            self.wall.fetch_max(secs, Ordering::AcqRel);
        }
    }

    /// Advance every token cell over the need on `ticket`, at the tick's `at` (a `tick`) or, on a
    /// `drive`, at the last tick's clock moved on by the host's monotonic time since it: when the
    /// next tick is wanted (`None`: no cell, or a `drive` before any `tick`).
    fn advance(
        &self,
        at: Option<u64>,
        ticket: Ticket,
        host: Option<&Host<busbar_contract::plugin::markers::AuthKind>>,
        diags: &mut Diags,
    ) -> Option<u64> {
        let host_wire = host
            .filter(|h| h.lends_connector())
            .map(|h| HostWire::new(h, ticket, &self.issued));
        let wire: Option<&dyn Wire> = match (&self.wire, &host_wire) {
            (Some(w), _) => Some(w.as_ref()),
            (None, Some(h)) => Some(h),
            (None, None) => None,
        };
        let reading = wire.and_then(|w| w.clock());
        if let Some(r) = reading {
            self.saw_wall(r.wall_secs);
        }
        let now_ns = match at {
            Some(now_ns) => {
                *lock(&self.clock) = Some((now_ns, reading.map(|r| r.mono_ns)));
                now_ns
            }
            None => {
                let (at, mono_at) = (*lock(&self.clock))?;
                match (mono_at, reading) {
                    (Some(then), Some(r)) => at.saturating_add(r.mono_ns.saturating_sub(then)),
                    _ => at,
                }
            }
        };
        let wall = self.wall_secs();
        let mut cells = std::mem::take(&mut *lock(&self.cells));
        cells.extend(
            self.cache
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .map(|(k, c)| (*k, Arc::clone(c))),
        );
        let mut next = u64::MAX;

        let mut settled = false;
        for (key, cell) in cells.drain(..) {
            let (due, report) = cell.tick(now_ns, wall, wire);
            if cell.on_demand() {
                next = next.min(due);
                self.settle_exchange(key, &cell, report, host, diags);
                continue;
            }
            settled |= report.is_some();
            match report {
                Some(Report::Minted) => {}
                Some(Report::TokenInvalidBytes) => {
                    tracing::warn!(
                        module = "oauth",
                        "the OAuth mint got a token with bytes invalid in a header value; it is \
                         not stored, and the mint retries"
                    );
                    diags.push(
                        diag::OAUTH_TOKEN_INVALID_BYTES,
                        WARN,
                        "minted an OAuth token with bytes invalid for an HTTP header value; it is \
                         not stored, a call with no token to present is refused rather than sent \
                         unauthenticated, and the mint retries",
                    );
                }
                Some(Report::EmptyToken) => {
                    tracing::warn!(
                        module = "oauth",
                        "the OAuth token endpoint returned 200 with an empty access_token; the \
                         mint retries"
                    );
                    diags.push(
                        diag::OAUTH_EMPTY_TOKEN,
                        WARN,
                        "OAuth token endpoint returned a 200 with an empty access_token; treating \
                         as a mint failure and will retry",
                    );
                }
                Some(Report::MintFailed(e)) => {
                    logged_failure(&cell, &e);
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "error: the failed mint's text is built once, on the mint's failure path"
                    )]
                    diags.push(
                        diag::OAUTH_MINT_FAILED,
                        WARN,
                        format!("OAuth token mint failed; will retry error={e}"),
                    );
                }
                None => {}
            }
            if !self.reap(key, &cell) {
                next = next.min(due);
            }
        }
        *lock(&self.cells) = cells;
        if settled {
            let woken = std::mem::take(&mut *self.waiters.held());
            if let Some(h) = host {
                for t in woken {
                    h.wake(t);
                }
            }
        }
        (next != u64::MAX).then_some(next)
    }

    /// A scheduled cell no handle holds leaves the cache once it is idle (what `retire`'s doc
    /// promises of a cell it kept for its mint): the cache's Arc and the tick's own are the only
    /// two, judged under the cache's lock. Whether it was dropped.
    fn reap(&self, key: [u8; 32], cell: &Arc<Minted>) -> bool {
        if Arc::strong_count(cell) != 2 || !cell.idle() {
            return false;
        }
        let mut cache = self.cache_mut();
        let orphan = Arc::strong_count(cell) == 2
            && cell.idle()
            && cache.get(&key).is_some_and(|c| Arc::ptr_eq(c, cell));
        if orphan {
            cache.remove(&key);
        }
        orphan
    }

    /// AN ON-DEMAND CELL'S TICK, settled: a landed exchange wakes the tickets waiting on it; a
    /// failed one fails them (each is woken, and its resumed call answers FAILED), naming why in
    /// the instance's log; a cell no request waits on, with nothing in flight, no token it would
    /// present, no short-token mint-rate floor and no negative-cache window running (a failed exchange's cell is kept for its
    /// window, so its scope's requests fail fast rather than re-hit the authorization server), is
    /// dropped from the cache (its scope's next request makes it again) — judged under the
    /// cache's lock, so a call looking the cell up and parking on it is never split from it.
    fn settle_exchange(
        &self,
        key: [u8; 32],
        cell: &Minted,
        report: Option<Report>,
        host: Option<&Host<busbar_contract::plugin::markers::AuthKind>>,
        diags: &mut Diags,
    ) {
        let failure = match report {
            None => None,
            Some(Report::Minted) => Some(false),
            Some(Report::TokenInvalidBytes) => {
                tracing::warn!(
                    module = "oauth",
                    "the RFC 8693 exchange got a token with bytes invalid in a header value; it is \
                     not stored, and the scope backs off"
                );
                diags.push(
                    diag::OAUTH_TOKEN_INVALID_BYTES,
                    WARN,
                    "the RFC 8693 exchange returned a token with bytes invalid for an HTTP header \
                     value; the call is refused rather than made unauthenticated",
                );
                Some(true)
            }
            Some(Report::EmptyToken) => {
                tracing::warn!(
                    module = "oauth",
                    "the RFC 8693 exchange returned 200 with an empty access_token; the scope \
                     backs off"
                );
                diags.push(
                    diag::OAUTH_EMPTY_TOKEN,
                    WARN,
                    "the RFC 8693 exchange returned 200 with no usable `access_token`; the call is \
                     refused rather than made unauthenticated",
                );
                Some(true)
            }
            Some(Report::MintFailed(e)) => {
                logged_failure(cell, &e);
                #[expect(
                    clippy::disallowed_methods,
                    reason = "error: the failed exchange's text is built once, on the exchange's failure path"
                )]
                diags.push(
                    diag::OAUTH_MINT_FAILED,
                    WARN,
                    format!("the RFC 8693 exchange failed; the call is refused error={e}"),
                );
                Some(true)
            }
        };
        if let Some(failed) = failure {
            let woken = {
                let mut waiting = self.exchange_waiters.held();
                let woken = waiting.take(&key);
                if failed {
                    self.exchange_failed.held().extend(woken.iter().copied());
                }
                woken
            };
            if let Some(h) = host {
                for t in woken {
                    h.wake(t);
                }
            }
        }
        let now = self.wall_secs();
        let spent = || {
            let waited = self.exchange_waiters.held().waited(&key);
            !waited
                && cell.idle()
                && !cell.usable(now)
                && !cell.backing_off(now)
                && !cell.cooling_down(now)
        };
        if !spent() {
            return;
        }
        let mut cache = self.cache_mut();
        if spent() {
            cache.remove(&key);
        }
    }
}

#[cfg(test)]
#[path = "tests/instance_tests.rs"]
mod tests;
