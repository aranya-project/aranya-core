//! Per-peer sync state and the caller-supplied storage it lives in.

use alloc::collections::BTreeMap;
use core::time::Duration;

use super::{HelloConfig, PeerConfig, PushConfig, SyncInstant};
use crate::{
    storage::GraphId,
    sync::{PeerCache, SyncRequester, responder::PushStream},
};

/// The caller-supplied [`SyncSlots`] have no room for another peer-graph
/// pair. Free a slot or supply larger storage; never returned through
/// [`HeapSlots`], which grows on demand.
#[derive(Copy, Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("out of syncer slots")]
pub struct OutOfSlots;

/// A poll request awaiting its replies.
#[derive(Debug)]
pub(crate) struct Inflight<T> {
    /// Decodes the replies.
    pub(crate) requester: SyncRequester,
    /// Matches each reply's [`Token`](super::Token) to this request.
    pub(crate) seq: u32,
    /// When the request counts as failed if no further reply has come;
    /// `None` if never.
    pub(crate) timeout_at: Option<T>,
    /// Commands the replies so far added to the graph.
    pub(crate) added: usize,
}

/// A peer that subscribed to our hellos.
#[derive(Copy, Clone, Debug)]
pub(crate) struct HelloSubscriber<T> {
    /// Minimum gap between change-triggered hellos.
    pub(crate) debounce: Duration,
    /// Keepalive cadence.
    pub(crate) schedule_delay: Duration,
    /// When the subscription lapses; `None` if never.
    pub(crate) expires_at: Option<T>,
    /// When the next hello goes out; `None` if none is scheduled.
    pub(crate) next_hello: Option<T>,
    /// When a local change may bring the next hello forward.
    pub(crate) change_gate: ChangeGate<T>,
}

impl<T: Copy + Ord> HelloSubscriber<T> {
    /// The subscriber's timer: the next hello or the lapse, whichever is
    /// sooner.
    pub(crate) fn timer(&self) -> Option<T> {
        [self.next_hello, self.expires_at]
            .into_iter()
            .flatten()
            .min()
    }

    /// Whether the subscription has lapsed at `now`.
    pub(crate) fn lapsed(&self, now: T) -> bool {
        self.expires_at.is_some_and(|at| at <= now)
    }
}

/// When a local change may bring a subscriber's next hello forward.
#[derive(Copy, Clone, Debug)]
pub(crate) enum ChangeGate<T> {
    /// No hello sent yet: a change notifies at once.
    Open,
    /// A change waits until this instant.
    After(T),
    /// The debounce runs past the clock's range: changes never bring a
    /// hello forward.
    Closed,
}

/// A hello subscription we hold, or are tearing down, with a peer.
#[derive(Copy, Clone, Debug)]
pub(crate) enum HelloRequest<T> {
    /// Subscribed; a `HelloSubscribe` goes out at `renew_at`, or never if
    /// `None`.
    Active {
        cfg: HelloConfig,
        renew_at: Option<T>,
    },
    /// One `HelloUnsubscribe` goes out at `due`, then the role is dropped.
    Cancel { due: T },
}

/// A peer that subscribed to our pushes.
#[derive(Debug)]
pub(crate) struct PushSubscriber<T> {
    /// When the subscription lapses; `None` if never.
    pub(crate) expires_at: Option<T>,
    /// Bytes we may still push; a push that does not fit ends the
    /// subscription.
    pub(crate) remaining: u64,
    /// When the next push goes out; `None` if none is due.
    pub(crate) next_push: Option<T>,
    /// What is being pushed, and what earlier pushes carried.
    pub(crate) stream: PushStream,
}

impl<T: Copy + Ord> PushSubscriber<T> {
    /// The subscriber's timer: the next push or the lapse, whichever is
    /// sooner.
    pub(crate) fn timer(&self) -> Option<T> {
        [self.next_push, self.expires_at]
            .into_iter()
            .flatten()
            .min()
    }

    /// Whether the subscription has lapsed at `now`.
    pub(crate) fn lapsed(&self, now: T) -> bool {
        self.expires_at.is_some_and(|at| at <= now)
    }
}

/// A push subscription we hold, or are tearing down, with a peer.
#[derive(Copy, Clone, Debug)]
pub(crate) enum PushRequest<T> {
    /// Subscribed; a `Subscribe` goes out at `renew_at`, or never if
    /// `None`.
    Active {
        cfg: PushConfig,
        renew_at: Option<T>,
    },
    /// One `Unsubscribe` goes out at `due`, then the role is dropped.
    Cancel { due: T },
}

/// Which timer fired.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum DueKind {
    Poll,
    PollTimeout,
    /// A hello to a subscriber is due, or its subscription lapsed.
    Hello,
    /// Our hello subscription is due to be sent or renewed.
    HelloSubscribe,
    /// Our hello unsubscribe is due.
    HelloUnsubscribe,
    /// A push to a subscriber is due, or its subscription lapsed.
    Push,
    /// Our push subscribe is due to be sent or renewed.
    PushSubscribe,
    /// Our push unsubscribe is due.
    PushUnsubscribe,
}

/// One peer-graph pair's sync state: an entry in the caller-supplied
/// [`SyncSlots`].
///
/// A slot holds the pair's poll schedule, the hello and push subscriptions
/// in each direction, and the [`PeerCache`] recording what the peer is
/// known to hold. A slot with nothing scheduled and no request in flight is not
/// polled. The contents are private; [`SyncSlots`]
/// implementations only construct empty slots ([`new`](Self::new)) and key
/// them by [`graph_id`](Self::graph_id) and [`peer`](Self::peer).
#[derive(Debug)]
pub struct SyncSlot<A, T> {
    graph_id: GraphId,
    peer: A,
    pub(crate) cache: PeerCache,
    pub(crate) config: PeerConfig,
    /// When the next poll is due. Disarmed while a request is in flight.
    pub(crate) next_at: Option<T>,
    /// Consecutive failed polls; drives backoff. Reset on success.
    pub(crate) failures: u8,
    pub(crate) inflight: Option<Inflight<T>>,
    /// The peer subscribed to our hellos.
    pub(crate) hello_sub: Option<HelloSubscriber<T>>,
    /// We subscribed to the peer's hellos.
    pub(crate) hello_req: Option<HelloRequest<T>>,
    /// The peer subscribed to our pushes.
    pub(crate) push_sub: Option<PushSubscriber<T>>,
    /// We subscribed to the peer's pushes.
    pub(crate) push_req: Option<PushRequest<T>>,
}

impl<A, T> SyncSlot<A, T> {
    /// Creates an empty slot for `(graph_id, peer)`, which is what
    /// [`SyncSlots::get_or_insert`] implementations insert on a miss.
    #[must_use]
    pub fn new(graph_id: GraphId, peer: A) -> Self {
        Self {
            graph_id,
            peer,
            cache: PeerCache::new(),
            config: PeerConfig::default(),
            next_at: None,
            failures: 0,
            inflight: None,
            hello_sub: None,
            hello_req: None,
            push_sub: None,
            push_req: None,
        }
    }

    /// Returns the graph this slot tracks.
    pub fn graph_id(&self) -> GraphId {
        self.graph_id
    }

    /// Returns the peer this slot tracks.
    pub fn peer(&self) -> &A {
        &self.peer
    }

    /// Whether a poll request is awaiting its reply.
    pub(crate) fn is_inflight(&self) -> bool {
        self.inflight.is_some()
    }

    /// The poll timer, if armed: the reply timeout while a request is in
    /// flight, otherwise the next scheduled poll.
    fn poll_timer(&self) -> Option<(T, DueKind)>
    where
        T: Copy,
    {
        match &self.inflight {
            Some(inflight) => inflight.timeout_at.map(|at| (at, DueKind::PollTimeout)),
            None => self.next_at.map(|at| (at, DueKind::Poll)),
        }
    }

    /// Every armed timer on the slot, one per role, in a fixed order that
    /// breaks ties between equal deadlines.
    pub(crate) fn timers(&self) -> impl Iterator<Item = (T, DueKind)>
    where
        T: Copy + Ord,
    {
        let hello_sub = self
            .hello_sub
            .and_then(|sub| sub.timer())
            .map(|at| (at, DueKind::Hello));
        let hello_req = self.hello_req.and_then(|req| match req {
            HelloRequest::Active { renew_at, .. } => {
                renew_at.map(|at| (at, DueKind::HelloSubscribe))
            }
            HelloRequest::Cancel { due } => Some((due, DueKind::HelloUnsubscribe)),
        });
        let push_sub = self
            .push_sub
            .as_ref()
            .and_then(PushSubscriber::timer)
            .map(|at| (at, DueKind::Push));
        let push_req = self.push_req.and_then(|req| match req {
            PushRequest::Active { renew_at, .. } => renew_at.map(|at| (at, DueKind::PushSubscribe)),
            PushRequest::Cancel { due } => Some((due, DueKind::PushUnsubscribe)),
        });
        [self.poll_timer(), hello_sub, hello_req, push_sub, push_req]
            .into_iter()
            .flatten()
    }
}

/// Backing memory for a [`Syncer`](super::Syncer)'s per-peer state, supplied
/// by the caller: one [`SyncSlot`] per peer-graph pair. Use [`FixedSlots`]
/// for inline storage without a heap, [`HeapSlots`] to grow on demand, or
/// implement the trait for your own storage.
///
/// # Contract
///
/// - At most one slot per `(graph_id, peer)` pair.
/// - [`iter`](Self::iter), [`iter_mut`](Self::iter_mut) and
///   [`retain`](Self::retain) visit slots in a stable, deterministic
///   order; equal deadlines fire in visit order.
/// - [`get_or_insert`](Self::get_or_insert) inserts [`SyncSlot::new`] on a
///   miss and fails with [`OutOfSlots`] only when no space remains.
pub trait SyncSlots {
    /// Identifies a peer.
    type Peer: Clone + Eq;
    /// The caller's clock.
    type Instant: SyncInstant;

    /// Returns the slot for `(graph_id, peer)`, if present.
    fn get(
        &self,
        graph_id: GraphId,
        peer: &Self::Peer,
    ) -> Option<&SyncSlot<Self::Peer, Self::Instant>>;

    /// Returns the slot for `(graph_id, peer)` mutably, if present.
    fn get_mut(
        &mut self,
        graph_id: GraphId,
        peer: &Self::Peer,
    ) -> Option<&mut SyncSlot<Self::Peer, Self::Instant>>;

    /// Returns the slot for `(graph_id, peer)`, inserting an empty one
    /// ([`SyncSlot::new`]) if absent.
    fn get_or_insert(
        &mut self,
        graph_id: GraphId,
        peer: &Self::Peer,
    ) -> Result<&mut SyncSlot<Self::Peer, Self::Instant>, OutOfSlots>;

    /// Removes the slot for `(graph_id, peer)`, if present.
    fn remove(&mut self, graph_id: GraphId, peer: &Self::Peer);

    /// Visits every slot in the table's stable order.
    fn iter(&self) -> impl Iterator<Item = &SyncSlot<Self::Peer, Self::Instant>>;

    /// Visits every slot mutably, in the same order as [`iter`](Self::iter).
    fn iter_mut(&mut self) -> impl Iterator<Item = &mut SyncSlot<Self::Peer, Self::Instant>>;

    /// Removes the slots for which `f` returns `false`.
    fn retain(&mut self, f: impl FnMut(&SyncSlot<Self::Peer, Self::Instant>) -> bool);
}

/// Locates `(graph_id, peer)` in a slice of slots by linear scan.
fn search_slots<A: Eq, T>(slots: &[SyncSlot<A, T>], graph_id: GraphId, peer: &A) -> Option<usize> {
    slots
        .iter()
        .position(|slot| slot.graph_id == graph_id && slot.peer == *peer)
}

/// [`SyncSlots`] with capacity for `N` peer-graph pairs, stored inline with
/// no allocation, for `no_std` callers without a heap. Slots are kept in
/// insertion order and looked up by linear scan.
///
/// When full, slot-creating calls fail with [`OutOfSlots`].
#[derive(Debug)]
pub struct FixedSlots<A, T, const N: usize> {
    slots: heapless::Vec<SyncSlot<A, T>, N>,
}

impl<A, T, const N: usize> FixedSlots<A, T, N> {
    /// Creates an empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: heapless::Vec::new(),
        }
    }
}

impl<A, T, const N: usize> Default for FixedSlots<A, T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Clone + Eq, T: SyncInstant, const N: usize> SyncSlots for FixedSlots<A, T, N> {
    type Peer = A;
    type Instant = T;

    fn get(&self, graph_id: GraphId, peer: &A) -> Option<&SyncSlot<A, T>> {
        let at = search_slots(&self.slots, graph_id, peer)?;
        self.slots.get(at)
    }

    fn get_mut(&mut self, graph_id: GraphId, peer: &A) -> Option<&mut SyncSlot<A, T>> {
        let at = search_slots(&self.slots, graph_id, peer)?;
        self.slots.get_mut(at)
    }

    fn get_or_insert(
        &mut self,
        graph_id: GraphId,
        peer: &A,
    ) -> Result<&mut SyncSlot<A, T>, OutOfSlots> {
        if let Some(at) = search_slots(&self.slots, graph_id, peer) {
            return self.slots.get_mut(at).ok_or(OutOfSlots);
        }
        self.slots
            .push(SyncSlot::new(graph_id, peer.clone()))
            .map_err(|_| OutOfSlots)?;
        self.slots.last_mut().ok_or(OutOfSlots)
    }

    fn remove(&mut self, graph_id: GraphId, peer: &A) {
        if let Some(at) = search_slots(&self.slots, graph_id, peer) {
            self.slots.remove(at);
        }
    }

    fn iter(&self) -> impl Iterator<Item = &SyncSlot<A, T>> {
        self.slots.iter()
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = &mut SyncSlot<A, T>> {
        self.slots.iter_mut()
    }

    fn retain(&mut self, f: impl FnMut(&SyncSlot<A, T>) -> bool) {
        self.slots.retain(f);
    }
}

/// [`SyncSlots`] that grow on demand (requires `alloc`), the default
/// storage; never [`OutOfSlots`]. Slots are ordered by graph, then peer,
/// and looked up in logarithmic time.
///
/// Answering a poll or accepting a hello subscribe creates a slot for the
/// asking peer, but only for a graph we hold, so the table is bounded by
/// peers × held graphs.
#[derive(Debug)]
pub struct HeapSlots<A, T> {
    graphs: BTreeMap<GraphId, BTreeMap<A, SyncSlot<A, T>>>,
}

impl<A, T> HeapSlots<A, T> {
    /// Creates an empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            graphs: BTreeMap::new(),
        }
    }
}

impl<A, T> Default for HeapSlots<A, T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Clone + Ord, T: SyncInstant> SyncSlots for HeapSlots<A, T> {
    type Peer = A;
    type Instant = T;

    fn get(&self, graph_id: GraphId, peer: &A) -> Option<&SyncSlot<A, T>> {
        self.graphs.get(&graph_id)?.get(peer)
    }

    fn get_mut(&mut self, graph_id: GraphId, peer: &A) -> Option<&mut SyncSlot<A, T>> {
        self.graphs.get_mut(&graph_id)?.get_mut(peer)
    }

    fn get_or_insert(
        &mut self,
        graph_id: GraphId,
        peer: &A,
    ) -> Result<&mut SyncSlot<A, T>, OutOfSlots> {
        let peers = self.graphs.entry(graph_id).or_default();
        // Looked up first so a hit does not clone `peer`.
        if peers.contains_key(peer) {
            return peers.get_mut(peer).ok_or(OutOfSlots);
        }
        Ok(peers
            .entry(peer.clone())
            .or_insert_with(|| SyncSlot::new(graph_id, peer.clone())))
    }

    fn remove(&mut self, graph_id: GraphId, peer: &A) {
        let Some(peers) = self.graphs.get_mut(&graph_id) else {
            return;
        };
        peers.remove(peer);
        if peers.is_empty() {
            self.graphs.remove(&graph_id);
        }
    }

    fn iter(&self) -> impl Iterator<Item = &SyncSlot<A, T>> {
        self.graphs.values().flat_map(BTreeMap::values)
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = &mut SyncSlot<A, T>> {
        self.graphs.values_mut().flat_map(BTreeMap::values_mut)
    }

    fn retain(&mut self, mut f: impl FnMut(&SyncSlot<A, T>) -> bool) {
        self.graphs.retain(|_, peers| {
            peers.retain(|_, slot| f(slot));
            !peers.is_empty()
        });
    }
}
