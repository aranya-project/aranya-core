//! A sans-I/O syncer state machine; see [`Syncer`].

use core::{fmt, marker::PhantomData};

use aranya_crypto::Csprng;
use buggy::{Bug, BugExt as _};

use crate::{
    Address, ClientError, ClientState, RuntimeBuffers,
    policy::{PolicyStore, Sink},
    storage::{GraphId, Spill, StorageError, StorageProvider},
    sync::{
        HelloNotification, HelloSubscribe, HelloUnsubscribe, PeerCache, PollIncoming, PushIncoming,
        SessionEnd, SubscribeIncoming, SubscribeResponse, SyncError, SyncHello, SyncIncoming,
        SyncRequester, SyncResponder,
    },
};

mod config;
mod replies;
mod schedule;
#[cfg(test)]
mod schedule_tests;
mod slots;
#[cfg(test)]
mod tests;
mod time;

pub use config::{HelloConfig, Limits, LimitsBuilder, PeerConfig, PushConfig};
pub use replies::{FixedReplySessions, HeapReplySessions, ReplySession, ReplySessions};
use schedule::{Action, Due, PollResult, Schedule, SubscriberLimitReached};
use slots::Inflight;
pub use slots::{FixedSlots, HeapSlots, OutOfSlots, SyncSlot, SyncSlots};
pub use time::{SyncInstant, Ticks};

/// What an [`Outbound`] message is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutboundKind {
    /// A poll request. Expects a reply: pass it to [`Syncer::handle_reply`].
    PollRequest,
    /// A request for the peer's hello notifications. No reply.
    HelloSubscribe,
    /// Cancels our hello subscription with the peer. No reply.
    HelloUnsubscribe,
    /// A hello notification carrying our current head. No reply.
    Hello,
    /// A request for the peer's pushes. Expects a reply: pass it to
    /// [`Syncer::handle_reply`].
    PushSubscribe,
    /// Cancels our push subscription with the peer. No reply.
    PushUnsubscribe,
    /// Commands pushed to a subscriber. No reply.
    Push,
}

impl OutboundKind {
    /// Whether the peer answers this message on the same connection.
    pub fn expects_reply(self) -> bool {
        match self {
            Self::PollRequest | Self::PushSubscribe => true,
            Self::HelloSubscribe
            | Self::HelloUnsubscribe
            | Self::Hello
            | Self::PushUnsubscribe
            | Self::Push => false,
        }
    }
}

/// Opaque handle tying a reply or failure back to the [`Outbound`] it
/// answers. Never travels over the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token<A> {
    graph_id: GraphId,
    peer: A,
    kind: OutboundKind,
    seq: u32,
}

impl<A> Token<A> {
    /// The graph the message concerns.
    pub fn graph_id(&self) -> GraphId {
        self.graph_id
    }

    /// The peer the message is addressed to.
    pub fn peer(&self) -> &A {
        &self.peer
    }

    /// What the message is.
    pub fn kind(&self) -> OutboundKind {
        self.kind
    }
}

/// A message the caller should send, already encoded into its buffer by
/// [`Syncer::next_outbound`]. If it [`expects_reply`](Self::expects_reply),
/// pass the peer's reply to [`Syncer::handle_reply`]. Report a message that
/// could not be sent, or whose reply never came, with [`Syncer::fail`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outbound<A> {
    token: Token<A>,
    len: usize,
}

impl<A> Outbound<A> {
    /// The peer to send to.
    pub fn peer(&self) -> &A {
        &self.token.peer
    }

    /// The graph the message concerns.
    pub fn graph_id(&self) -> GraphId {
        self.token.graph_id
    }

    /// What the message is.
    pub fn kind(&self) -> OutboundKind {
        self.token.kind
    }

    /// Whether to read a reply and pass it to [`Syncer::handle_reply`].
    pub fn expects_reply(&self) -> bool {
        self.token.kind.expects_reply()
    }

    /// Bytes written to the output buffer; send `out[..len]`.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Always false: an outbound with nothing to send is never produced.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The handle to pass to [`Syncer::handle_reply`] or
    /// [`Syncer::fail`].
    pub fn token(&self) -> Token<A>
    where
        A: Clone,
    {
        self.token.clone()
    }

    /// Consumes the outbound, yielding its token.
    pub fn into_token(self) -> Token<A> {
        self.token
    }
}

/// Result of applying an inbound message or reply.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Inbound {
    /// `out[..len]` holds a reply; send it back on the same connection. May
    /// be zero-length when the protocol has nothing to say. With `more`,
    /// pass it to [`Syncer::next_reply`] for the next reply on the same
    /// connection.
    Reply {
        len: usize,
        more: Option<MoreReplies>,
    },
    /// New commands were committed to the graph.
    Committed { count: usize },
    /// State was updated; nothing to send, nothing committed.
    Handled,
    /// The peer refused our push subscribe: it is at its subscriber limit.
    /// The next renewal tries again; call
    /// [`Syncer::push_unsubscribe`] to stop.
    Refused,
    /// Dropped without effect.
    Ignored(IgnoreReason),
}

/// A poll answer has more replies to send on the same connection; pass it
/// to [`Syncer::next_reply`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MoreReplies {
    graph_id: GraphId,
    /// Tells this answer from that of a later poll that replaced it.
    seq: u32,
}

/// Why an inbound message or reply was dropped.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IgnoreReason {
    /// The token does not name a request awaiting its reply: the request
    /// timed out, was reported failed, was answered already, or its peer
    /// was removed. A push subscribe's reply is stale once we cancel the
    /// subscription. For [`Syncer::next_reply`], the poll's answer ended
    /// or a later poll replaced it.
    StaleToken,
    /// The token names a message that expects no reply.
    NoReplyExpected,
    /// The message concerns a graph we do not hold, or the reply to our
    /// push subscribe says the peer does not hold it.
    UnknownGraph,
    /// A hello subscribe was refused: the subscriber cap or the slots are
    /// full. The protocol has no reply to say so. (A refused push subscribe
    /// is answered instead.)
    SubscriberLimit,
    /// A hello from a peer not registered with
    /// [`PeerConfig::sync_on_hello`], or a push from a peer we have not
    /// asked to push to us.
    NotSubscribed,
    /// A message kind the syncer does not handle yet.
    Unsupported,
}

/// Error from the syncer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SyncerError {
    /// A protocol primitive failed.
    #[error(transparent)]
    Sync(#[from] SyncError),
    /// Storage or policy rejected a commit.
    #[error(transparent)]
    Client(#[from] ClientError),
    /// The caller-supplied [`SyncSlots`] are full.
    #[error("out of syncer slots")]
    OutOfSlots,
}

impl From<OutOfSlots> for SyncerError {
    fn from(OutOfSlots: OutOfSlots) -> Self {
        Self::OutOfSlots
    }
}

impl From<StorageError> for SyncerError {
    fn from(err: StorageError) -> Self {
        Self::Client(ClientError::StorageError(err))
    }
}

/// Everything a call that touches storage needs, borrowed for the call.
pub struct SyncContext<'a, PS: PolicyStore, SP: StorageProvider, K, R, MS> {
    /// Graph storage and policy.
    pub client: &'a mut ClientState<PS, SP>,
    /// Receives the effects of committed commands.
    pub sink: &'a mut K,
    /// Scratch buffers for graph traversal and braiding.
    pub buffers: &'a mut RuntimeBuffers<SP::Segment>,
    /// Source of session ids and cache eviction.
    pub rng: &'a R,
    /// Creates overflow storage for a braid; see [`ClientState::commit`].
    pub make_spill: MS,
}

/// Records in `cache` that the peer holds `addrs`. A graph we do not hold
/// yet has nothing to record against; that is not an error.
fn record_heads<PS, SP, I>(
    client: &mut ClientState<PS, SP>,
    graph_id: GraphId,
    addrs: I,
    cache: &mut PeerCache,
    buffer: &mut crate::storage::TraversalBuffer,
    rng: &impl Csprng,
) -> Result<(), SyncerError>
where
    PS: PolicyStore,
    SP: StorageProvider,
    I: IntoIterator<Item = Address>,
    I::IntoIter: DoubleEndedIterator,
{
    match client.update_heads(graph_id, addrs, cache, buffer, rng) {
        Ok(()) | Err(ClientError::StorageError(StorageError::NoSuchStorage)) => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// What applying one poll reply did.
#[derive(Copy, Clone, Debug, Default)]
struct PollReply {
    /// Commands added to the graph.
    added: usize,
    /// The commit changed the graph.
    changed: bool,
}

/// Whether `session`'s answer has waited past its idle deadline for its
/// next reply to be asked for.
fn idle_past<A, T: SyncInstant>(session: &ReplySession<A, T>, now: T) -> bool {
    session.idle_at.is_some_and(|at| now >= at)
}

/// Whether we hold `graph_id`. Any error other than a missing graph is
/// treated as holding it, so the caller goes on to surface it.
fn holds_graph<PS: PolicyStore, SP: StorageProvider>(
    client: &mut ClientState<PS, SP>,
    graph_id: GraphId,
) -> bool {
    !matches!(
        client.provider().get_storage(graph_id),
        Err(StorageError::NoSuchStorage)
    )
}

/// Answers a poll with a cache that is dropped afterwards, for when the
/// slots are full. Kept out of line so the common path's stack frame does
/// not hold a [`PeerCache`].
#[inline(never)]
fn answer_with_fresh_cache<PS: PolicyStore, SP: StorageProvider, K, R: Csprng, MS>(
    responder: &mut SyncResponder,
    out: &mut [u8],
    cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
) -> Result<usize, SyncError> {
    responder.poll(
        out,
        cx.client.provider(),
        &mut PeerCache::new(),
        &mut cx.buffers.traversal,
        cx.rng,
    )
}

/// A sans-I/O syncer state machine.
///
/// [`Syncer`] decides when to poll which peer, sends poll requests, commits
/// what the replies carry, and answers peers' polls. It also runs the hello
/// protocol in both directions: it subscribes to peers' hellos and polls
/// when one announces a head we lack, and it sends hellos to peers
/// subscribed to us, on a keepalive schedule and after each change. It
/// subscribes to peers' pushes, and pushes to peers subscribed to us what
/// they lack, at once and after each change. It performs no I/O and reads
/// no clock: the caller supplies a transport (bytes in, bytes out, a
/// peer identity per connection), storage (a [`ClientState`] borrowed for
/// each call via [`SyncContext`]), and the current time (any
/// [`SyncInstant`]).
///
/// A poll is answered with a stream of replies on the same connection,
/// ending once the requester lacks nothing or the next reply would overrun
/// the poll's budget. Each reply is committed as it arrives. When the
/// budget ran out first, the next poll of that peer is due at once, so a
/// catch-up larger than the budget runs as back-to-back exchanges. Several
/// peers can be polled at once, up to
/// [`LimitsBuilder::max_inflight_polls`], and the polls being answered live
/// in caller-supplied [`ReplySessions`].
///
/// # Driving
///
/// ```ignore
/// loop {
///     let now = clock();
///     let mut cx = SyncContext { client, sink, buffers, rng, make_spill };
///
///     // Inbound: answer what peers sent on the same connection.
///     while let Some((peer, conn, frame)) = transport.try_recv() {
///         let mut inbound = syncer.handle_incoming(peer, frame, now, &mut cx, out)?;
///         while let Inbound::Reply { len, more } = inbound {
///             if let Err(err) = conn.reply(&out[..len]) {
///                 if let Some(more) = more {
///                     syncer.abandon_reply(&peer, more);
///                 }
///                 return Err(err);
///             }
///             let Some(more) = more else { break };
///             inbound = syncer.next_reply(&peer, more, now, &mut cx, out)?;
///         }
///     }
///
///     // Outbound: send what is due; hand replies and failures back.
///     while let Some(ob) = syncer.next_outbound(now, &mut cx, out)? {
///         let msg = &out[..ob.len()];
///         if !ob.expects_reply() {
///             if transport.send(ob.peer(), msg).is_err() {
///                 syncer.fail(ob.token(), now);
///             }
///             continue;
///         }
///         let token = ob.token();
///         let Ok(conn) = transport.request(ob.peer(), msg) else {
///             syncer.fail(token, now);
///             continue;
///         };
///         loop {
///             match conn.recv(reply) {
///                 Ok(n) => { syncer.handle_reply(token.clone(), &reply[..n], now, &mut cx)?; }
///                 Err(_) => { syncer.fail(token, now); break; }
///             }
///             if !syncer.awaits_reply(&token) { break; }
///         }
///     }
///
///     sleep_until(syncer.next_deadline(), transport.wake());
/// }
/// ```
///
/// After committing to a graph through anything other than the syncer
/// (an [`action`](ClientState::action), say), call
/// [`notify_local_change`](Self::notify_local_change) so subscribers hear
/// of it; commits the syncer makes notify them on their own.
///
/// Pushes are never acknowledged. Each subscriber's pushes carry only what
/// earlier pushes and the subscriber's confirmed holdings do not cover.
/// What was pushed is forgotten when the subscriber confirms what it holds
/// (on renewing, or polling us with a reset) or a push is reported with
/// [`fail`](Self::fail), so a lost push is resent from then on.
///
/// A transport that waits for replies asynchronously instead hands each
/// one to [`handle_reply`](Self::handle_reply) when it arrives; a poll
/// fails when [`LimitsBuilder::reply_timeout`] passes without its next
/// reply, and a push subscribe's is covered by its next renewal.
///
/// Per-peer state lives in caller-supplied [`SyncSlots`]: [`HeapSlots`]
/// grows on demand, [`FixedSlots`] is inline and allocation-free.
pub struct Syncer<A, T, S = HeapSlots<A, T>, P = HeapReplySessions<A, T>> {
    schedule: Schedule<S>,
    /// Polls being answered.
    replies: P,
    seq: u32,
    marker: PhantomData<(A, T)>,
}

impl<A, T, S, P> fmt::Debug for Syncer<A, T, S, P>
where
    A: fmt::Debug,
    T: fmt::Debug,
    S: fmt::Debug,
    P: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Syncer")
            .field("schedule", &self.schedule)
            .field("replies", &self.replies)
            .finish_non_exhaustive()
    }
}

impl<A, T> Syncer<A, T>
where
    A: Clone + Ord,
    T: SyncInstant,
{
    /// Creates a syncer with [`Limits::default`], backed by [`HeapSlots`]
    /// and [`HeapReplySessions`].
    #[must_use]
    pub fn new() -> Self {
        Self::new_in(HeapSlots::new(), HeapReplySessions::new())
    }

    /// Creates a syncer with the given limits, backed by [`HeapSlots`] and
    /// [`HeapReplySessions`].
    #[must_use]
    pub fn with_limits(limits: Limits) -> Self {
        Self::with_limits_in(limits, HeapSlots::new(), HeapReplySessions::new())
    }
}

impl<A, T, S, P> Default for Syncer<A, T, S, P>
where
    A: Clone + Eq,
    T: SyncInstant,
    S: SyncSlots<Peer = A, Instant = T> + Default,
    P: ReplySessions<Peer = A, Instant = T> + Default,
{
    fn default() -> Self {
        Self::new_in(S::default(), P::default())
    }
}

impl<A, T, S, P> Syncer<A, T, S, P>
where
    A: Clone + Eq,
    T: SyncInstant,
    S: SyncSlots<Peer = A, Instant = T>,
    P: ReplySessions<Peer = A, Instant = T>,
{
    /// Creates a syncer with [`Limits::default`], storing per-peer state in
    /// the caller-supplied `slots` and the polls it is answering in
    /// `replies`.
    #[must_use]
    pub fn new_in(slots: S, replies: P) -> Self {
        Self::with_limits_in(Limits::default(), slots, replies)
    }

    /// Creates a syncer with the given limits, storing per-peer state in the
    /// caller-supplied `slots` and the polls it is answering in `replies`.
    #[must_use]
    pub fn with_limits_in(limits: Limits, slots: S, replies: P) -> Self {
        Self {
            schedule: Schedule::new(limits, slots),
            replies,
            seq: 0,
            marker: PhantomData,
        }
    }

    /// The limits in force (after normalization).
    pub fn limits(&self) -> &Limits {
        self.schedule.limits()
    }

    // ---- control -----------------------------------------------------

    /// Registers (or reconfigures) `peer` for polling. With
    /// [`PeerConfig::sync_now`] the first poll is due immediately; otherwise
    /// one interval from `now`, if recurring.
    pub fn add_peer(
        &mut self,
        peer: A,
        graph_id: GraphId,
        cfg: PeerConfig,
        now: T,
    ) -> Result<(), OutOfSlots> {
        self.schedule.add_peer(peer, graph_id, cfg, now)
    }

    /// Forgets `peer`: its polling, its cache, any request in flight (whose
    /// reply is then ignored as [`IgnoreReason::StaleToken`]), any poll of
    /// ours being answered, and hello and push subscriptions in both
    /// directions. No unsubscribe is sent;
    /// to tell the peer, call [`hello_unsubscribe`](Self::hello_unsubscribe)
    /// or [`push_unsubscribe`](Self::push_unsubscribe) and drain first. Its
    /// subscription lapses on its own otherwise.
    pub fn remove_peer(&mut self, peer: &A, graph_id: GraphId) {
        self.schedule.remove_peer(peer, graph_id);
        self.replies.remove(graph_id, peer);
    }

    /// Schedules an immediate poll of `peer`, keeping any recurring
    /// interval. With a request in flight, the poll follows its reply. An
    /// unknown peer is polled once, as with [`PeerConfig::immediate`].
    pub fn sync_now(&mut self, peer: &A, graph_id: GraphId, now: T) -> Result<(), OutOfSlots> {
        self.schedule.sync_now(peer, graph_id, now)
    }

    /// Subscribes to `peer`'s hellos for `graph_id`. An
    /// [`OutboundKind::HelloSubscribe`] is due now and is renewed at half
    /// the lease until [`hello_unsubscribe`](Self::hello_unsubscribe).
    /// Register the peer with [`PeerConfig::sync_on_hello`] to poll when a
    /// hello announces something new.
    pub fn hello_subscribe(
        &mut self,
        peer: &A,
        graph_id: GraphId,
        cfg: HelloConfig,
        now: T,
    ) -> Result<(), OutOfSlots> {
        self.schedule.hello_subscribe(peer, graph_id, cfg, now)
    }

    /// Cancels our hello subscription with `peer`: renewals stop and one
    /// [`OutboundKind::HelloUnsubscribe`] is due now, even if nothing was
    /// tracked, so teardown is idempotent.
    pub fn hello_unsubscribe(
        &mut self,
        peer: &A,
        graph_id: GraphId,
        now: T,
    ) -> Result<(), OutOfSlots> {
        self.schedule.hello_unsubscribe(peer, graph_id, now)
    }

    /// Subscribes to `peer`'s pushes for `graph_id`. An
    /// [`OutboundKind::PushSubscribe`] is due now and is renewed at half
    /// the lease until [`push_unsubscribe`](Self::push_unsubscribe). Each
    /// subscribe carries a sample of our graph, so the peer pushes only
    /// what we lack.
    pub fn push_subscribe(
        &mut self,
        peer: &A,
        graph_id: GraphId,
        cfg: PushConfig,
        now: T,
    ) -> Result<(), OutOfSlots> {
        self.schedule.push_subscribe(peer, graph_id, cfg, now)
    }

    /// Cancels our push subscription with `peer`: renewals stop and one
    /// [`OutboundKind::PushUnsubscribe`] is due now, even if nothing was
    /// tracked, so teardown is idempotent.
    pub fn push_unsubscribe(
        &mut self,
        peer: &A,
        graph_id: GraphId,
        now: T,
    ) -> Result<(), OutOfSlots> {
        self.schedule.push_unsubscribe(peer, graph_id, now)
    }

    /// Tells the syncer `graph_id` changed outside it, e.g. after
    /// [`ClientState::action`]: a push to each push subscriber is due now,
    /// and a hello to each hello subscriber, now or once its debounce ends.
    /// Commits made by the syncer itself notify on their own.
    pub fn notify_local_change(&mut self, graph_id: GraphId, now: T) {
        self.schedule.notify_local_change(graph_id, now);
    }

    /// The [`PeerCache`] recording what `peer` is known to hold of
    /// `graph_id`, kept until [`remove_peer`](Self::remove_peer) or
    /// [`remove_graph`](Self::remove_graph).
    ///
    /// Polls in both directions use this cache, and code that exchanges
    /// other messages with the peer (subscribe, push) should use it too.
    pub fn peer_cache(
        &mut self,
        graph_id: GraphId,
        peer: &A,
    ) -> Result<&mut PeerCache, OutOfSlots> {
        self.schedule.cache_or_insert(graph_id, peer)
    }

    /// Drops all state for `graph_id`: registrations, caches, requests in
    /// flight, polls being answered, and hello and push subscriptions in
    /// both directions.
    pub fn remove_graph(&mut self, graph_id: GraphId) {
        self.schedule.remove_graph(graph_id);
        self.replies
            .retain(|session| session.graph_id() != graph_id);
    }

    /// Every peer with state in the syncer and its configuration, for
    /// callers that persist registrations themselves. Peers known only
    /// through [`peer_cache`](Self::peer_cache), by polling us, or through
    /// hello or push subscriptions have [`PeerConfig::default`].
    pub fn peers(&self) -> impl Iterator<Item = (GraphId, &A, PeerConfig)> {
        self.schedule.peers()
    }

    /// The earliest timer: when [`next_outbound`](Self::next_outbound) next
    /// has work. Sleep until then or until the transport has input.
    pub fn next_deadline(&self) -> Option<T> {
        self.schedule.next_deadline()
    }

    /// Reports that `token`'s message could not be sent, or its reply
    /// never came. A failed poll backs off; a failed hello or push
    /// subscribe is retried after the initial backoff. Failed hellos and
    /// unsubscribes are not retried: the next keepalive or the lease's
    /// lapse covers them. A failed push is not retried either; the
    /// subscriber's next push, after a change or its renewal, resends what
    /// the failed one carried. A stale poll token is ignored.
    pub fn fail(&mut self, token: Token<A>, now: T) {
        match token.kind {
            OutboundKind::PollRequest => {
                self.schedule
                    .fail_inflight(token.graph_id, &token.peer, token.seq, now);
            }
            OutboundKind::HelloSubscribe => {
                self.schedule
                    .hello_subscribe_failed(token.graph_id, &token.peer, now);
            }
            OutboundKind::PushSubscribe => {
                self.schedule
                    .push_subscribe_failed(token.graph_id, &token.peer, now);
            }
            OutboundKind::Push => {
                self.schedule.push_failed(token.graph_id, &token.peer);
            }
            OutboundKind::HelloUnsubscribe
            | OutboundKind::Hello
            | OutboundKind::PushUnsubscribe => {}
        }
    }

    /// Whether `token`'s message awaits a further reply: a poll stays in
    /// flight until its last reply. Read the next reply and pass it to
    /// [`handle_reply`](Self::handle_reply) while this holds.
    pub fn awaits_reply(&self, token: &Token<A>) -> bool {
        token.kind == OutboundKind::PollRequest
            && self
                .schedule
                .is_inflight(token.graph_id, &token.peer, token.seq)
    }

    /// Issues the token for a message of `kind` to `peer`.
    fn next_token(&mut self, graph_id: GraphId, peer: A, kind: OutboundKind) -> Token<A> {
        Token {
            graph_id,
            peer,
            kind,
            seq: self.next_seq(),
        }
    }

    /// Wraps: a `seq` only has to differ from the previous one it is
    /// checked against, not be unique forever.
    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn reply_deadline(&self, now: T) -> Option<T> {
        now.checked_add_duration(self.schedule.limits().reply_timeout)
    }
}

impl<A, T, S, P> Syncer<A, T, S, P>
where
    A: Clone + Eq,
    T: SyncInstant,
    S: SyncSlots<Peer = A, Instant = T>,
    P: ReplySessions<Peer = A, Instant = T>,
{
    /// Produces the next due outbound message, encoded into `out`, or `None`
    /// when nothing is due at `now`.
    ///
    /// Drain until `None`, performing each message's I/O, then sleep until
    /// [`next_deadline`](Self::next_deadline). `out` must hold at least
    /// [`MAX_SYNC_MESSAGE_SIZE`](crate::sync::MAX_SYNC_MESSAGE_SIZE) bytes.
    ///
    /// An error concerns one message, whose timer has already moved on
    /// (a failed poll backs off), and is safe to log and continue from.
    pub fn next_outbound<PS, SP, K, R, MS>(
        &mut self,
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
        out: &mut [u8],
    ) -> Result<Option<Outbound<A>>, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        R: Csprng,
    {
        loop {
            let Some(Due {
                graph_id,
                peer,
                action,
            }) = self.schedule.next_due(now)
            else {
                return Ok(None);
            };
            if let Some(outbound) = self.produce(graph_id, peer, action, now, cx, out)? {
                return Ok(Some(outbound));
            }
        }
    }

    /// Encodes the message `action` calls for, or returns `None` when there
    /// is nothing to send.
    fn produce<PS, SP, K, R, MS>(
        &mut self,
        graph_id: GraphId,
        peer: A,
        action: Action,
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
        out: &mut [u8],
    ) -> Result<Option<Outbound<A>>, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        R: Csprng,
    {
        let outbound = match action {
            Action::Poll => self.start_poll(graph_id, peer, now, cx, out)?,
            Action::Push => return self.emit_push(graph_id, peer, now, cx, out),
            Action::Hello => {
                let head = cx.client.hello_head(graph_id)?;
                let len = HelloNotification::new(graph_id, head).encode_to(out)?;
                self.emit(graph_id, peer, OutboundKind::Hello, len)
            }
            Action::HelloSubscribe(cfg) => {
                let len = HelloSubscribe::new(
                    graph_id,
                    cfg.graph_change_delay,
                    cfg.duration,
                    cfg.schedule_delay,
                )
                .encode_to(out)?;
                self.emit(graph_id, peer, OutboundKind::HelloSubscribe, len)
            }
            Action::HelloUnsubscribe => {
                let len = HelloUnsubscribe::new(graph_id).encode_to(out)?;
                self.emit(graph_id, peer, OutboundKind::HelloUnsubscribe, len)
            }
            Action::PushSubscribe(cfg) => {
                self.start_push_subscribe(graph_id, peer, cfg, now, cx, out)?
            }
            Action::PushUnsubscribe => {
                let len = SyncRequester::new(graph_id, cx.rng).unsubscribe(out)?;
                self.emit(graph_id, peer, OutboundKind::PushUnsubscribe, len)
            }
        };
        Ok(Some(outbound))
    }

    /// Wraps an encoded message that expects no reply.
    fn emit(&mut self, graph_id: GraphId, peer: A, kind: OutboundKind, len: usize) -> Outbound<A> {
        Outbound {
            token: self.next_token(graph_id, peer, kind),
            len,
        }
    }

    /// Applies a message received from `peer`. A reply, if the protocol
    /// calls for one, is encoded into `out`.
    ///
    /// `peer` is whatever identity the transport authenticated; the syncer
    /// keys all state by it. Decode failures leave no partial state.
    ///
    /// Answering a poll for a graph we hold keeps a cache for `peer` (see
    /// [`peer_cache`](Self::peer_cache)), so later replies skip what it is
    /// known to hold. When the slots are full, the reply is built from a
    /// fresh cache instead. A poll's answer may run to several replies:
    /// while [`Inbound::Reply`] says more follow, call
    /// [`next_reply`](Self::next_reply). A new poll from the same peer for
    /// the same graph replaces an answer in progress. When the
    /// [`ReplySessions`] are full, the poll is refused, and the requester
    /// backs off.
    ///
    /// A push subscribe is answered with whether it was accepted; one for
    /// a graph we do not hold gets an empty reply and keeps no state.
    ///
    /// A push from a peer we asked to push to us is committed, and our own
    /// subscribers hear of it. One that cannot be applied because an
    /// earlier push was lost is an error, and a poll of the peer, asking it
    /// to reset, becomes due to catch up.
    pub fn handle_incoming<PS, SP, K, R, F, MS>(
        &mut self,
        peer: A,
        data: &[u8],
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
        out: &mut [u8],
    ) -> Result<Inbound, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        K: Sink<PS::Effect>,
        R: Csprng,
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        match SyncIncoming::decode(data)? {
            SyncIncoming::Poll(poll) => self.answer_poll(peer, poll, now, cx, out),
            SyncIncoming::Hello(SyncHello::Subscribe(sub)) => {
                Ok(self.accept_hello_subscribe(peer, &sub, now, cx))
            }
            SyncIncoming::Hello(SyncHello::Unsubscribe(unsub)) => {
                self.schedule
                    .remove_hello_subscriber(&peer, unsub.graph_id());
                Ok(Inbound::Handled)
            }
            SyncIncoming::Hello(SyncHello::Hello(hello)) => {
                self.receive_hello(peer, &hello, now, cx)
            }
            SyncIncoming::Subscribe(sub) => self.accept_push_subscribe(peer, &sub, now, cx, out),
            SyncIncoming::Unsubscribe(unsub) => {
                self.schedule
                    .remove_push_subscriber(&peer, unsub.graph_id());
                Ok(Inbound::Handled)
            }
            SyncIncoming::Push(push) => self.receive_push(peer, push, now, cx),
        }
    }

    /// Applies the peer's reply to an [`Outbound`] that
    /// [`expects_reply`](Outbound::expects_reply).
    ///
    /// A poll reply's commands are committed, and hellos to our subscribers
    /// become due. The poll awaits further replies until the peer's last
    /// (see [`awaits_reply`](Self::awaits_reply)); when that says the
    /// peer's budget ran out first, its next poll is due at once. An error
    /// is a failed poll for the peer involved.
    ///
    /// A push subscribe's reply says whether the peer accepted it; a
    /// refusal is [`Inbound::Refused`]. Renewal goes on either way.
    pub fn handle_reply<PS, SP, K, R, F, MS>(
        &mut self,
        token: Token<A>,
        data: &[u8],
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
    ) -> Result<Inbound, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        K: Sink<PS::Effect>,
        R: Csprng,
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        let Token {
            graph_id,
            peer,
            kind,
            seq,
        } = token;
        match kind {
            OutboundKind::PollRequest => self.finish_poll(graph_id, peer, seq, data, now, cx),
            OutboundKind::PushSubscribe => self.finish_push_subscribe(graph_id, &peer, data, now),
            OutboundKind::HelloSubscribe
            | OutboundKind::HelloUnsubscribe
            | OutboundKind::Hello
            | OutboundKind::PushUnsubscribe
            | OutboundKind::Push => Ok(Inbound::Ignored(IgnoreReason::NoReplyExpected)),
        }
    }

    // ---- poll ----------------------------------------------------------

    /// Applies the reply to the poll request `seq` names.
    fn finish_poll<PS, SP, K, R, F, MS>(
        &mut self,
        graph_id: GraphId,
        peer: A,
        seq: u32,
        data: &[u8],
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
    ) -> Result<Inbound, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        K: Sink<PS::Effect>,
        R: Csprng,
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        let Some(mut inflight) = self.schedule.take_inflight(graph_id, &peer, seq) else {
            return Ok(Inbound::Ignored(IgnoreReason::StaleToken));
        };
        let reply = match self.apply_poll_reply(&mut inflight.requester, graph_id, &peer, data, cx)
        {
            Ok(reply) => reply,
            Err(err) => {
                self.schedule
                    .poll_finished(graph_id, &peer, PollResult::Failed, now);
                return Err(err);
            }
        };
        if reply.changed {
            self.schedule.notify_local_change(graph_id, now);
        }
        inflight.added = inflight
            .added
            .checked_add(reply.added)
            .assume("commands added fit in usize")
            .map_err(SyncError::from)?;
        // An empty reply says the peer does not hold the graph.
        let end = if data.is_empty() {
            Some(SessionEnd::Complete)
        } else {
            inflight.requester.session_end()
        };
        match end {
            None => {
                inflight.timeout_at = self.reply_deadline(now);
                self.schedule.poll_sent(graph_id, &peer, inflight);
            }
            Some(end) => {
                let result = match end {
                    // Asking again after a session that added nothing would
                    // send the same request, so a peer that keeps claiming
                    // more without sending anything new cannot keep us
                    // polling.
                    SessionEnd::Remaining if inflight.added > 0 => PollResult::More,
                    SessionEnd::Remaining | SessionEnd::Complete => PollResult::Done,
                    SessionEnd::Closed => PollResult::Failed,
                };
                self.schedule.poll_finished(graph_id, &peer, result, now);
            }
        }
        Ok(if reply.added > 0 {
            Inbound::Committed { count: reply.added }
        } else {
            Inbound::Handled
        })
    }

    /// Answers `peer`'s poll.
    fn answer_poll<PS: PolicyStore, SP: StorageProvider, K, R: Csprng, MS>(
        &mut self,
        peer: A,
        poll: PollIncoming,
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
        out: &mut [u8],
    ) -> Result<Inbound, SyncerError> {
        // Only a session-opening request names a graph, and the syncer's
        // polls always open one.
        let Some(graph_id) = poll.graph_id() else {
            return Ok(Inbound::Ignored(IgnoreReason::Unsupported));
        };
        // We do not hold the graph: an empty reply says so. Checked first so
        // a peer cannot make us keep state for any graph id.
        if !holds_graph(cx.client, graph_id) {
            return Ok(Inbound::Reply { len: 0, more: None });
        }
        // A requester asks for a reset when what it holds is not what we
        // think, as after a lost push, so what we pushed it is forgotten
        // too.
        if poll.requests_reset() {
            self.schedule.reset_push_stream(graph_id, &peer);
        }
        let seq = self.next_seq();
        self.replies.retain(|session| !idle_past(session, now));
        let Ok(session) = self.replies.get_or_insert(graph_id, &peer) else {
            // No room to answer: the requester backs off and asks again.
            let len = SyncResponder::refuse(poll.session_id(), out)?;
            return Ok(Inbound::Reply { len, more: None });
        };
        // A new poll from the pair replaces any answer in progress.
        session.seq = seq;
        session.responder = SyncResponder::new();
        if let Err(err) = session.responder.receive(poll) {
            self.replies.remove(graph_id, &peer);
            return Err(err.into());
        }
        self.send_reply(graph_id, &peer, now, cx, out)
    }

    /// Encodes the next reply of the poll `more` names into `out`, after
    /// [`Inbound::Reply`] said more follow. Send it on the same connection
    /// as the earlier replies; while it says more follow, call again.
    ///
    /// A poll whose answer ended, was replaced by a later poll from the
    /// same peer, or waited longer than [`LimitsBuilder::reply_timeout`]
    /// since its last reply, is [`IgnoreReason::StaleToken`]: stop sending.
    /// An error ends the answer.
    pub fn next_reply<PS, SP, K, R, MS>(
        &mut self,
        peer: &A,
        more: MoreReplies,
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
        out: &mut [u8],
    ) -> Result<Inbound, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        R: Csprng,
    {
        let MoreReplies { graph_id, seq } = more;
        let Some(session) = self.replies.get_mut(graph_id, peer) else {
            return Ok(Inbound::Ignored(IgnoreReason::StaleToken));
        };
        if session.seq != seq {
            return Ok(Inbound::Ignored(IgnoreReason::StaleToken));
        }
        if idle_past(session, now) {
            self.replies.remove(graph_id, peer);
            return Ok(Inbound::Ignored(IgnoreReason::StaleToken));
        }
        self.send_reply(graph_id, peer, now, cx, out)
    }

    /// Ends the answer `more` names without sending the rest, as when the
    /// connection it was going out on fails, freeing its reply session.
    /// Does nothing if the answer already ended or a later poll replaced
    /// it.
    pub fn abandon_reply(&mut self, peer: &A, more: MoreReplies) {
        let MoreReplies { graph_id, seq } = more;
        if self
            .replies
            .get_mut(graph_id, peer)
            .is_some_and(|session| session.seq == seq)
        {
            self.replies.remove(graph_id, peer);
        }
    }

    /// Encodes the next reply from `peer`'s reply session for `graph_id`,
    /// dropping the session once it has nothing more to send.
    fn send_reply<PS, SP, K, R, MS>(
        &mut self,
        graph_id: GraphId,
        peer: &A,
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
        out: &mut [u8],
    ) -> Result<Inbound, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        R: Csprng,
    {
        let idle_at = self.reply_deadline(now);
        let Some(session) = self.replies.get_mut(graph_id, peer) else {
            return Ok(Inbound::Ignored(IgnoreReason::StaleToken));
        };
        session.idle_at = idle_at;
        let result = match self.schedule.cache_or_insert(graph_id, peer) {
            Ok(cache) => session.responder.poll(
                out,
                cx.client.provider(),
                cache,
                &mut cx.buffers.traversal,
                cx.rng,
            ),
            Err(OutOfSlots) => answer_with_fresh_cache(&mut session.responder, out, cx),
        };
        let more = match result {
            Ok(_) if session.responder.ready() => Some(MoreReplies {
                graph_id,
                seq: session.seq,
            }),
            _ => None,
        };
        if more.is_none() {
            self.replies.remove(graph_id, peer);
        }
        Ok(Inbound::Reply { len: result?, more })
    }

    /// Encodes a poll request to `peer` and marks it in flight.
    fn start_poll<PS, SP, K, R, MS>(
        &mut self,
        graph_id: GraphId,
        peer: A,
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
        out: &mut [u8],
    ) -> Result<Outbound<A>, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        R: Csprng,
    {
        let mut requester = SyncRequester::new(graph_id, cx.rng);
        requester.set_max_bytes(self.schedule.poll_budget(graph_id, &peer));
        let encoded = match self.schedule.cache(graph_id, &peer) {
            Some(cache) => requester.poll(out, cx.client.provider(), cache.session_heads(), cx.rng),
            // A poll only comes due from a slot, which holds the cache.
            None => Err(Bug::new("a due poll has a slot").into()),
        };
        let len = match encoded {
            Ok((len, _)) => len,
            Err(err) => {
                self.schedule
                    .poll_finished(graph_id, &peer, PollResult::Failed, now);
                return Err(err.into());
            }
        };
        let token = self.next_token(graph_id, peer, OutboundKind::PollRequest);
        let timeout_at = self.reply_deadline(now);
        self.schedule.poll_sent(
            graph_id,
            &token.peer,
            Inflight {
                requester,
                seq: token.seq,
                timeout_at,
                added: 0,
            },
        );
        Ok(Outbound { token, len })
    }

    /// Commits one poll reply and records what it shows the peer holds.
    fn apply_poll_reply<PS, SP, K, R, F, MS>(
        &mut self,
        requester: &mut SyncRequester,
        graph_id: GraphId,
        peer: &A,
        data: &[u8],
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
    ) -> Result<PollReply, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        K: Sink<PS::Effect>,
        R: Csprng,
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        // The peer does not hold the graph.
        if data.is_empty() {
            return Ok(PollReply::default());
        }
        let Some(cache) = self.schedule.cache_mut(graph_id, peer) else {
            // The slot outlives its in-flight request, so this is
            // unreachable; a reply with nowhere to record it is stale.
            return Ok(PollReply::default());
        };
        let Some(reply) = requester.receive_with_end(data, cache)? else {
            return Ok(PollReply::default());
        };
        let mut added = 0;
        let mut changed = false;
        if !reply.commands().is_empty() {
            let mut trx = cx.client.transaction(graph_id);
            added = match cx.client.add_commands(
                &mut trx,
                cx.sink,
                reply.commands(),
                cx.buffers,
                &cx.make_spill,
            ) {
                Ok(added) => added,
                Err(err) => {
                    if matches!(err, ClientError::NoSuchParent(_)) {
                        cache.saw_missing_parent();
                    }
                    return Err(err.into());
                }
            };
            changed = cx.client.commit(trx, cx.sink, cx.buffers, &cx.make_spill)?;
        }
        record_heads(
            cx.client,
            graph_id,
            reply.addresses(),
            cache,
            &mut cx.buffers.traversal.primary,
            cx.rng,
        )?;
        Ok(PollReply { added, changed })
    }

    // ---- push: our subscriptions ----------------------------------------

    /// Encodes a push subscribe to `peer`, carrying a sample of our graph.
    fn start_push_subscribe<PS, SP, K, R, MS>(
        &mut self,
        graph_id: GraphId,
        peer: A,
        cfg: PushConfig,
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
        out: &mut [u8],
    ) -> Result<Outbound<A>, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        R: Csprng,
    {
        let mut requester = SyncRequester::new(graph_id, cx.rng);
        let encoded = match self.schedule.cache(graph_id, &peer) {
            Some(cache) => requester.subscribe(
                out,
                cx.client.provider(),
                cache,
                cx.rng,
                cfg.duration.as_secs(),
                cfg.max_bytes,
            ),
            // A subscribe only comes due from a slot, which holds the cache.
            None => Err(Bug::new("a due subscribe has a slot").into()),
        };
        match encoded {
            Ok(len) => Ok(self.emit(graph_id, peer, OutboundKind::PushSubscribe, len)),
            Err(err) => {
                self.schedule.push_subscribe_failed(graph_id, &peer, now);
                Err(err.into())
            }
        }
    }

    /// Applies the reply to a push subscribe. An empty reply means the
    /// peer does not hold the graph; one that cannot be decoded is a failed
    /// subscribe.
    fn finish_push_subscribe(
        &mut self,
        graph_id: GraphId,
        peer: &A,
        data: &[u8],
        now: T,
    ) -> Result<Inbound, SyncerError> {
        if !self.schedule.accepts_pushes_from(graph_id, peer) {
            return Ok(Inbound::Ignored(IgnoreReason::StaleToken));
        }
        if data.is_empty() {
            return Ok(Inbound::Ignored(IgnoreReason::UnknownGraph));
        }
        match SubscribeResponse::decode(data) {
            Ok(SubscribeResponse::Success) => Ok(Inbound::Handled),
            Ok(SubscribeResponse::TooManySubscriptions) => Ok(Inbound::Refused),
            Err(err) => {
                self.schedule.push_subscribe_failed(graph_id, peer, now);
                Err(err.into())
            }
        }
    }

    // ---- push: peers subscribed to us -----------------------------------

    /// Subscribes `peer` to our pushes, if we hold the graph and have room,
    /// and records the sample it sent as held. Encodes the reply.
    fn accept_push_subscribe<PS, SP, K, R, MS>(
        &mut self,
        peer: A,
        sub: &SubscribeIncoming,
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
        out: &mut [u8],
    ) -> Result<Inbound, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        R: Csprng,
    {
        let graph_id = sub.graph_id();
        // Checked first so a peer cannot make us keep state for any graph id.
        if !holds_graph(cx.client, graph_id) {
            return Ok(Inbound::Reply { len: 0, more: None });
        }
        let response = match self.schedule.add_push_subscriber(
            &peer,
            graph_id,
            sub.remain_open(),
            sub.max_bytes(),
            now,
        ) {
            Ok(()) => {
                if let Some(cache) = self.schedule.cache_mut(graph_id, &peer) {
                    record_heads(
                        cx.client,
                        graph_id,
                        sub.heads().iter(),
                        cache,
                        &mut cx.buffers.traversal.primary,
                        cx.rng,
                    )?;
                }
                SubscribeResponse::Success
            }
            Err(SubscriberLimitReached) => SubscribeResponse::TooManySubscriptions,
        };
        let len = response.encode_to(out)?;
        Ok(Inbound::Reply { len, more: None })
    }

    /// Encodes the next push to `peer`, or returns `None` when it needs
    /// nothing. A push the subscriber's byte budget cannot fit ends the
    /// subscription instead of going out. While the stream has more, the
    /// next push is due at once.
    fn emit_push<PS, SP, K, R, MS>(
        &mut self,
        graph_id: GraphId,
        peer: A,
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
        out: &mut [u8],
    ) -> Result<Option<Outbound<A>>, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        R: Csprng,
    {
        let Some((cache, sub)) = self.schedule.push_subscriber(graph_id, &peer) else {
            return Ok(None);
        };
        let len = match sub.stream.next(
            out,
            graph_id,
            cx.client.provider(),
            cache,
            &mut cx.buffers.traversal,
            cx.rng,
        ) {
            Ok(len) => len,
            // The graph is gone, and with it the subscription.
            Err(SyncError::Storage(StorageError::NoSuchStorage)) => {
                self.schedule.remove_push_subscriber(&peer, graph_id);
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        };
        if len == 0 {
            return Ok(None);
        }
        let bytes = u64::try_from(len)
            .assume("a message length fits in u64")
            .map_err(SyncError::from)?;
        let Some(remaining) = sub.remaining.checked_sub(bytes) else {
            self.schedule.remove_push_subscriber(&peer, graph_id);
            return Ok(None);
        };
        sub.remaining = remaining;
        if sub.stream.has_more() {
            sub.next_push = Some(now);
        }
        Ok(Some(self.emit(graph_id, peer, OutboundKind::Push, len)))
    }

    /// Commits a push from `peer`, if we asked it to push to us, and
    /// records what it shows the peer holds.
    fn receive_push<PS, SP, K, R, F, MS>(
        &mut self,
        peer: A,
        push: PushIncoming<'_>,
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
    ) -> Result<Inbound, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
        K: Sink<PS::Effect>,
        R: Csprng,
        F: Spill,
        MS: Fn() -> Result<F, StorageError>,
    {
        let graph_id = push.graph_id();
        if !self.schedule.accepts_pushes_from(graph_id, &peer) {
            return Ok(Inbound::Ignored(IgnoreReason::NotSubscribed));
        }
        let mut requester = SyncRequester::new_session_id(graph_id, push.session_id());
        let Some(reply) = requester.receive_push(push)? else {
            return Ok(Inbound::Handled);
        };
        if reply.commands().is_empty() {
            return Ok(Inbound::Handled);
        }
        let mut trx = cx.client.transaction(graph_id);
        let added = match cx.client.add_commands(
            &mut trx,
            cx.sink,
            reply.commands(),
            cx.buffers,
            &cx.make_spill,
        ) {
            Ok(added) => added,
            Err(err) => {
                if matches!(err, ClientError::NoSuchParent(_)) {
                    if let Some(cache) = self.schedule.cache_mut(graph_id, &peer) {
                        cache.saw_missing_parent();
                    }
                    self.schedule.sync_now(&peer, graph_id, now)?;
                }
                return Err(err.into());
            }
        };
        let changed = cx.client.commit(trx, cx.sink, cx.buffers, &cx.make_spill)?;
        if let Some(cache) = self.schedule.cache_mut(graph_id, &peer) {
            record_heads(
                cx.client,
                graph_id,
                reply.addresses(),
                cache,
                &mut cx.buffers.traversal.primary,
                cx.rng,
            )?;
        }
        if changed {
            self.schedule.notify_local_change(graph_id, now);
        }
        Ok(if added > 0 {
            Inbound::Committed { count: added }
        } else {
            Inbound::Handled
        })
    }

    // ---- hello ---------------------------------------------------------

    /// Subscribes `peer` to our hellos, if we hold the graph and have room.
    fn accept_hello_subscribe<PS: PolicyStore, SP: StorageProvider, K, R, MS>(
        &mut self,
        peer: A,
        sub: &HelloSubscribe,
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
    ) -> Inbound {
        let graph_id = sub.graph_id();
        // Checked first so a peer cannot make us keep state for any graph id.
        if !holds_graph(cx.client, graph_id) {
            return Inbound::Ignored(IgnoreReason::UnknownGraph);
        }
        match self.schedule.add_hello_subscriber(
            &peer,
            graph_id,
            sub.graph_change_delay(),
            sub.duration(),
            sub.schedule_delay(),
            now,
        ) {
            Ok(()) => Inbound::Handled,
            Err(SubscriberLimitReached) => Inbound::Ignored(IgnoreReason::SubscriberLimit),
        }
    }

    /// Polls `peer` if it is registered to be polled on hello and its hello
    /// announces a head we lack.
    fn receive_hello<PS, SP, K, R, MS>(
        &mut self,
        peer: A,
        hello: &HelloNotification,
        now: T,
        cx: &mut SyncContext<'_, PS, SP, K, R, MS>,
    ) -> Result<Inbound, SyncerError>
    where
        PS: PolicyStore,
        SP: StorageProvider,
    {
        let graph_id = hello.graph_id();
        if !self.schedule.polls_on_hello(graph_id, &peer) {
            return Ok(Inbound::Ignored(IgnoreReason::NotSubscribed));
        }
        if cx.client.should_sync_on_hello(
            graph_id,
            hello.head(),
            &mut cx.buffers.traversal.primary,
        )? {
            self.schedule.sync_now(&peer, graph_id, now)?;
        }
        Ok(Inbound::Handled)
    }
}
