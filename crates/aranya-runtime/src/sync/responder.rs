use alloc::vec;

use aranya_crypto::Csprng;
use buggy::{BugExt as _, bug};
use heapless::Vec;
use itertools::Itertools as _;
use serde::{Deserialize, Serialize};

use super::{
    COMMAND_RESPONSE_MAX, COMMAND_SAMPLE_MAX, MAX_SYNC_MESSAGE_SIZE, PollIncoming,
    SEGMENT_BUFFER_MAX, SyncError,
    requester::SyncRequestMessage,
    sample::{self, AtMerge, skip_jump},
    wire::{COMMAND_META_SERIALIZED_UPPER_BOUND, CommandMeta, SyncType},
};
use crate::{
    LocatedAddress, StorageError,
    command::{Address, CmdId, Command},
    storage::{
        GraphId, Location, MaxCut, Segment as _, Storage, StorageProvider, TraversalBuffer,
        TraversalBuffers,
    },
};

/// The maximum number of heads that will be stored for a peer.
const PEER_HEAD_MAX: usize = 100;

/// The committed commands a peer is known to hold, kept as the heads of
/// that set: no head is an ancestor of another.
#[derive(Debug)]
pub struct PeerCache {
    heads: Vec<LocatedAddress, PEER_HEAD_MAX>,
    /// No reply from the peer has arrived since this cache was created. A
    /// new cache may mean we lost storage the peer knows about.
    new: bool,
    /// A reply from the peer had a command whose parent we lack, and no
    /// reply has arrived since.
    missing_parent: bool,
}

impl Default for PeerCache {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerCache {
    pub const fn new() -> Self {
        Self {
            heads: Vec::new(),
            new: true,
            missing_parent: false,
        }
    }

    pub fn heads(&self) -> &[LocatedAddress] {
        &self.heads
    }

    /// Record that a reply from the peer failed with
    /// [`ClientError::NoSuchParent`](crate::ClientError::NoSuchParent). The
    /// peer's picture of what we hold is wrong, so the next request asks it
    /// to reset.
    pub fn saw_missing_parent(&mut self) {
        self.missing_parent = true;
    }

    /// Whether the next request should ask the peer to reset its cache for
    /// us.
    pub(super) fn needs_reset(&self) -> bool {
        self.new || self.missing_parent
    }

    /// Record that a reply from the peer arrived, so it received any reset
    /// we asked for.
    pub(super) fn reply_received(&mut self) {
        self.new = false;
        self.missing_parent = false;
    }

    /// Forget every head, after the peer asks us to reset.
    pub(super) fn clear(&mut self) {
        self.heads.clear();
    }

    /// Record that the peer holds `addr`. The location is derived here from
    /// committed storage (`get_location` traverses from committed heads
    /// only), so a command that is not committed on this node is silently
    /// ignored and can never enter the cache. When the cache is full, a
    /// random head is evicted.
    pub fn add_command<S>(
        &mut self,
        storage: &S,
        addr: Address,
        buffer: &mut TraversalBuffer,
        rng: impl Csprng,
    ) -> Result<(), StorageError>
    where
        S: Storage,
    {
        let Some(loc) = storage.get_location(addr, buffer)? else {
            return Ok(());
        };
        self.insert(storage, addr, loc, buffer, rng)
    }

    /// Record that the peer holds `addr`, which is committed at `loc`.
    fn insert<S>(
        &mut self,
        storage: &S,
        addr: Address,
        loc: Location,
        buffer: &mut TraversalBuffer,
        rng: impl Csprng,
    ) -> Result<(), StorageError>
    where
        S: Storage,
    {
        let new = LocatedAddress {
            id: addr.id,
            segment: loc.segment,
            max_cut: addr.max_cut,
        };

        // A storage error can leave some covered heads dropped, which is
        // safe: the cache only ever under-reports what the peer holds.
        let mut i = 0;
        while let Some(old) = self.heads.get(i) {
            if old.id == new.id || storage.is_ancestor(new.location(), old.location(), buffer)? {
                // The new command is already covered by this head. No
                // other head can be an ancestor of the new command, since
                // it would then be an ancestor of this head.
                return Ok(());
            } else if storage.is_ancestor(old.location(), new.location(), buffer)? {
                // The new command covers this head. Order doesn't matter,
                // and the swapped-in head is checked next.
                self.heads.swap_remove(i);
                continue;
            }
            i = i.checked_add(1).assume("index + 1 mustn't overflow")?;
        }

        if let Err(new) = self.heads.push(new) {
            // Full: evict a random head.
            let evict = sample::random_index(rng, self.heads.len())?;
            *self.heads.get_mut(evict).assume("index in range")? = new;
        }

        Ok(())
    }
}

/// An upper bound on the size of serialized [`SyncResponseMessage::SyncResponse`].
const SYNC_RESPONSE_SERIALIZED_UPPER_BOUND: usize = {
    let tag = 1;
    let session_id = size_of::<u128>() + 1; // varint
    let response_index = size_of::<u64>() + 1; // varint
    let command_length = COMMAND_RESPONSE_MAX.ilog2().div_ceil(8) as usize + 1; // varint
    let commands = command_length + COMMAND_RESPONSE_MAX * COMMAND_META_SERIALIZED_UPPER_BOUND; // sizeof(n) + n * sizeof(meta)
    tag + session_id + response_index + commands
};

// TODO: Use compile-time args. This initial definition results in this clippy warning:
// https://rust-lang.github.io/rust-clippy/master/index.html#large_enum_variant.
// As the buffer consts will be compile-time variables in the future, we will be
// able to tune these buffers for smaller footprints. Right now, this enum is not
// suitable for small devices (`SyncResponse` is 14448 bytes).
/// Messages sent from the responder to the requester.
#[derive(Serialize, Deserialize, Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum SyncResponseMessage {
    /// Sent in response to a `SyncRequest`
    SyncResponse {
        /// A random-value produced by a cryptographically secure RNG.
        session_id: u128,
        /// The responder sends `SyncResponse`s until the requester lacks
        /// nothing or the next would overrun `SyncRequest.max_bytes`. The
        /// first has an index of 0, and each following is incremented.
        response_index: u64,
        /// Commands that the responder believes the requester does not have.
        commands: Vec<CommandMeta, COMMAND_RESPONSE_MAX>,
    },

    /// End a sync session if `SyncRequest.max_bytes` has been reached or
    /// there are no remaining commands to send.
    SyncEnd {
        /// A random-value produced by a cryptographically secure RNG
        /// corresponding to the `session_id` in the initial `SyncRequest`.
        session_id: u128,
        /// How many `SyncResponse`s the session sent.
        max_index: u64,
        /// Set `true` if this message was sent due to reaching the `max_bytes`
        /// budget.
        remaining: bool,
        /// With `remaining`, a sample of the responder's graph, so the
        /// requester can tell it in its next request what it holds that its
        /// own sample missed. Empty otherwise.
        sample: Vec<Address, COMMAND_SAMPLE_MAX>,
    },

    /// Message sent by a responder after a sync has been completed, but before
    /// the session has ended, if it has new commands in it's graph. If a
    /// requester wishes to respond to this message, it should do so with a
    /// new `SyncRequest`. This message may use the existing `session_id`.
    Offer {
        /// A random-value produced by a cryptographically secure RNG
        /// corresponding to the `session_id` in the initial `SyncRequest`.
        session_id: u128,
        /// Head of the branch the responder wishes to send.
        head: CmdId,
    },

    /// Message sent by either requester or responder to indicate the session
    /// has been terminated or the `session_id` is no longer valid.
    EndSession { session_id: u128 },
}

impl SyncResponseMessage {
    pub(crate) fn session_id(&self) -> u128 {
        match self {
            Self::SyncResponse { session_id, .. } => *session_id,
            Self::SyncEnd { session_id, .. } => *session_id,
            Self::Offer { session_id, .. } => *session_id,
            Self::EndSession { session_id, .. } => *session_id,
        }
    }
}

#[derive(Debug, Default)]
enum SyncResponderState {
    #[default]
    New,
    Start,
    Send,
    Idle,
    Reset,
    Stopped,
}

#[derive(Debug)]
pub struct SyncResponder {
    session_id: Option<u128>,
    graph_id: Option<GraphId>,
    state: SyncResponderState,
    /// Message bytes the requester will still accept. The first reply goes
    /// out regardless.
    budget: u64,
    message_index: usize,
    has: Vec<Address, COMMAND_SAMPLE_MAX>,
    /// How many of the first commands in `has` are session heads.
    session_heads: usize,
    /// Whether the requester asked us to forget what we know it holds.
    reset: bool,
    /// The commands in `has` that we hold, resolved once the session
    /// starts.
    have: Vec<Location, COMMAND_SAMPLE_MAX>,
    stream: SegmentStream,
    /// The commands the last reply carried, left out of the closing
    /// sample.
    last_sent: Vec<CmdId, COMMAND_RESPONSE_MAX>,
}

impl Default for SyncResponder {
    fn default() -> Self {
        Self::new()
    }
}

/// Insert `loc` into a bounded vec that keeps the lowest `max_cut`
/// entries. If full, replaces the highest `max_cut` entry when the
/// new one is lower. Returns whether an entry was dropped.
fn push_bounded(v: &mut Vec<Location, SEGMENT_BUFFER_MAX>, loc: Location) -> bool {
    if v.push(loc).is_ok() {
        return false;
    }
    // Full — find the entry with the highest max_cut.
    let max_idx = v
        .iter()
        .position_max_by_key(|l| l.max_cut)
        .expect("non-empty");
    if loc.max_cut < v[max_idx].max_cut {
        v[max_idx] = loc;
    }
    true
}

impl SyncResponder {
    /// Create a new [`SyncResponder`].
    pub const fn new() -> Self {
        Self {
            session_id: None,
            graph_id: None,
            state: SyncResponderState::New,
            budget: 0,
            message_index: 0,
            has: Vec::new(),
            session_heads: 0,
            reset: false,
            have: Vec::new(),
            stream: SegmentStream::new(),
            last_sent: Vec::new(),
        }
    }

    /// Returns true if [`Self::poll`] would produce a message.
    pub fn ready(&self) -> bool {
        use SyncResponderState::*;
        match self.state {
            Reset | Start | Send => true,
            New | Idle | Stopped => false,
        }
    }

    /// Write a sync message in to the target buffer. Returns the number
    /// of bytes written.
    ///
    /// `response_cache` holds the commands the requester is known to have.
    /// It is cleared first if the request asks for a reset. The request's
    /// sample is added to it, and everything it covers is treated as held by
    /// the requester.
    pub fn poll(
        &mut self,
        target: &mut [u8],
        provider: &mut impl StorageProvider,
        response_cache: &mut PeerCache,
        buffers: &mut TraversalBuffers,
        rng: impl Csprng,
    ) -> Result<usize, SyncError> {
        // TODO(chip): return a status enum instead of usize
        use SyncResponderState as S;
        let length = match self.state {
            S::New | S::Idle | S::Stopped => {
                return Err(SyncError::NotReady); // TODO(chip): return Ok(NotReady)
            }
            S::Start => {
                let Some(graph_id) = self.graph_id else {
                    self.state = S::Reset;
                    bug!("poll called before graph_id was set");
                };

                let storage = match provider.get_storage(graph_id) {
                    Ok(s) => s,
                    Err(e) => {
                        self.state = S::Reset;
                        return Err(e.into());
                    }
                };

                self.state = S::Send;
                if self.reset {
                    response_cache.clear();
                }
                // Treat the resolved sample as held directly, since adding it
                // to a full cache can evict some of it. Session heads are
                // not committed by the requester, so they are not cached.
                self.have.clear();
                self.stream.reset();
                for (i, &command) in self.has.iter().enumerate() {
                    // Commands not in our graph are ignored.
                    let Some(loc) = storage.get_location(command, &mut buffers.primary)? else {
                        continue;
                    };
                    self.have
                        .push(loc)
                        .ok()
                        .assume("`have` holds as many as `has`")?;
                    if i >= self.session_heads {
                        response_cache.insert(storage, command, loc, &mut buffers.primary, &rng)?;
                    }
                }
                self.last_sent.clear();

                self.get_next(target, provider, response_cache, buffers, rng)?
            }
            S::Send => self.get_next(target, provider, response_cache, buffers, rng)?,
            S::Reset => {
                self.state = S::Stopped;
                let message = SyncResponseMessage::EndSession {
                    session_id: self.session_id()?,
                };
                Self::write(target, message)?
            }
        };

        Ok(length)
    }

    /// Writes an `EndSession` for `session_id`, refusing a poll we cannot
    /// answer.
    pub(crate) fn refuse(session_id: u128, target: &mut [u8]) -> Result<usize, SyncError> {
        Self::write(target, SyncResponseMessage::EndSession { session_id })
    }

    /// Receive a sync poll. Updates the responder's state for later polling.
    pub fn receive(&mut self, poll: PollIncoming) -> Result<(), SyncError> {
        self.dispatch(poll.message)
    }

    /// Begin a new session in-process, without going through the wire.
    ///
    /// Used by transports that need to push out an unsolicited update to a
    /// subscribed peer: instead of round-tripping a `SyncRequest` through the
    /// network, the transport seeds the responder directly with the heads it
    /// already knows about.
    pub fn start_session(
        &mut self,
        session_id: u128,
        graph_id: GraphId,
        max_bytes: u64,
        heads: impl IntoIterator<Item = Address>,
    ) -> Result<(), SyncError> {
        let mut commands: Vec<Address, COMMAND_SAMPLE_MAX> = Vec::new();
        heads
            .into_iter()
            .try_for_each(|head| commands.push(head).ok())
            .ok_or(SyncError::CommandOverflow)?;
        self.dispatch(SyncRequestMessage::SyncRequest {
            session_id,
            graph_id,
            max_bytes,
            commands,
            session_heads: 0,
            reset: false,
        })
    }

    fn dispatch(&mut self, message: SyncRequestMessage) -> Result<(), SyncError> {
        if self.session_id.is_none() {
            self.session_id = Some(message.session_id());
        }
        if self.session_id != Some(message.session_id()) {
            return Err(SyncError::SessionMismatch);
        }

        match message {
            SyncRequestMessage::SyncRequest {
                graph_id,
                max_bytes,
                commands,
                session_heads,
                reset,
                ..
            } => {
                self.state = SyncResponderState::Start;
                self.graph_id = Some(graph_id);
                self.budget = max_bytes;
                self.has = commands;
                self.session_heads = session_heads;
                self.reset = reset;
                return Ok(());
            }
            // Neither of these is implemented yet, and a peer can send either
            // at any point in a session. Reset the session and report the
            // error.
            SyncRequestMessage::RequestMissing { .. } | SyncRequestMessage::SyncResume { .. } => {
                self.state = SyncResponderState::Reset;
                return Err(SyncError::UnsupportedRequest);
            }
            SyncRequestMessage::EndSession { .. } => {
                self.state = SyncResponderState::Stopped;
            }
        }

        Ok(())
    }

    fn write(target: &mut [u8], msg: SyncResponseMessage) -> Result<usize, SyncError> {
        Ok(postcard::to_slice(&msg, target)?.len())
    }

    /// Returns segments (or partial segments) that the peer doesn't have,
    /// given the locations of commands it holds.
    ///
    /// Uses a single backward traversal with coverage propagation to
    /// eliminate all `is_ancestor()` calls. See
    /// `aranya-docs/docs/find-needed-segments-optimization.md`.
    fn find_needed_segments(
        mut have_locations: vec::Vec<Location>,
        storage: &impl Storage,
        buffers: &mut TraversalBuffers,
    ) -> Result<(Vec<Location, SEGMENT_BUFFER_MAX>, bool), SyncError> {
        // Whether any needed command was left out.
        let mut truncated = false;

        // Sort descending by max_cut so we can discard from the front as we
        // descend through the graph.
        have_locations.sort_by_key(|loc| core::cmp::Reverse(loc.max_cut));

        // Index into have_locations: everything before this has max_cut above
        // the current segment's longest_max_cut and can be skipped.
        let mut have_cursor: usize = 0;

        // heads queue: segments to process, popped by highest max_cut.
        let heads = buffers.primary.get_queue_with_coverage();

        // Jump from each head toward highest_have + SEGMENT_BUFFER_MAX before
        // starting the main traversal, so per-round cost is O(log n) instead
        // of O(n). The graph may be multi-head (lazy merges), so seed the
        // traversal from every head.
        let highest_have = have_locations
            .first()
            .map(|l| l.max_cut)
            .unwrap_or(MaxCut::new(0));
        let skip_target = highest_have
            .checked_add(SEGMENT_BUFFER_MAX as u64)
            .assume("skip target overflow")?;
        for head in storage.get_heads()?.iter() {
            let start = if head.max_cut <= skip_target {
                head.location()
            } else {
                skip_jump(storage, head.location(), skip_target, AtMerge::Stop)?
            };
            // Landing in the head's own segment still sends all of it, but
            // landing lower skips the segments in between.
            truncated |= start.segment != head.segment;
            heads.push_uncovered(start)?;
        }

        // pending queue: segments tentatively needed by the peer.
        let pending = buffers.secondary.get_queue_with_coverage();

        // Accumulate needed segments, keeping only the SEGMENT_BUFFER_MAX
        // entries with the lowest max_cut (ancestors first). When full,
        // the highest max_cut entry is replaced if the new one is lower.
        let mut collected: Vec<Location, SEGMENT_BUFFER_MAX> = Vec::new();
        let mut prev_max_cut: Option<MaxCut> = None;

        while let Some((head, covered)) = heads.pop_covered()? {
            // Flush pending entries whose shortest_max_cut (stored as max_cut)
            // is above the just-popped entry's longest_max_cut. No future
            // have_location can reach them since we process in descending order.
            if prev_max_cut != Some(head.max_cut) {
                pending.drain_above(head.max_cut, |loc| {
                    truncated |= push_bounded(&mut collected, loc);
                })?;
                prev_max_cut = Some(head.max_cut);
            }

            let segment = storage.get_segment(head)?;

            if covered {
                // Case 1: Covered — the peer has this segment up to
                // head.max_cut. Update pending to reflect partial or full
                // coverage so we don't send what the peer already has.
                let longest = segment.longest_max_cut()?;
                pending.cover_up_to(head.segment, head.max_cut, longest)?;
                // Propagate coverage to priors so they'll be processed as
                // covered if not yet visited.
                for prior in segment.prior() {
                    heads.push_covered(prior)?;
                }
                // Early termination: if all remaining heads are covered, stop.
                // Every remaining path leads to segments the peer already has.
                if heads.nontrivially_covered() {
                    break;
                }
                continue;
            }

            // Advance have_cursor past locations with max_cut above this
            // segment's longest_max_cut — they've already been passed.
            let longest = segment.longest_max_cut()?;
            while have_locations
                .get(have_cursor)
                .is_some_and(|h| h.max_cut > longest)
            {
                have_cursor = have_cursor
                    .checked_add(1)
                    .assume("index must not overflow")?;
            }

            // Look for a have_location in this segment: same SegmentIndex
            // with max_cut within shortest_max_cut..=longest_max_cut.
            let shortest = segment.shortest_max_cut();
            let mut best_have: Option<(usize, Location)> = None;
            for (scan, &hloc) in have_locations.iter().enumerate().skip(have_cursor) {
                if hloc.max_cut < shortest {
                    break; // rest are even lower, can't be in this segment
                }
                if hloc.segment == head.segment {
                    best_have = Some((scan, hloc));
                    break; // sorted in descending order, so first match is the highest max_cut
                }
            }

            if let Some((_idx, hloc)) = best_have {
                // Case 2: Contains a have_location. Push priors as
                // covered — the peer has at least part of this segment,
                // so its priors are reachable.
                for prior in segment.prior() {
                    heads.push_covered(prior)?;
                }

                // If the peer doesn't have the whole segment (have_location
                // is not at the segment head), add a partial entry to pending
                // starting from the command after the highest have_location.
                if hloc.max_cut < longest {
                    let next_max_cut = hloc
                        .max_cut
                        .checked_add(1)
                        .assume("command + 1 mustn't overflow")?;
                    let partial_loc = Location {
                        max_cut: next_max_cut,
                        segment: head.segment,
                    };
                    pending.push_uncovered(partial_loc)?;
                }
                // else: peer has the entire segment, nothing to send.
            } else {
                // Case 3: Uncovered, no have_location. Add to pending and
                // continue traversal through priors.
                pending.push_uncovered(segment.first_location())?;
                for prior in segment.prior() {
                    heads.push_uncovered(prior)?;
                }
            }

            // Early termination: if all remaining heads are covered, stop.
            // Every remaining path leads to segments the peer already has.
            if heads.nontrivially_covered() {
                break;
            }
        }

        // Flush remaining uncovered pending segments. Covered entries
        // are discarded — the peer already has them.
        pending.drain_all(|loc| truncated |= push_bounded(&mut collected, loc));

        // Sort to ensure causal order (parents before children).
        collected.sort();

        Ok((collected, truncated))
    }

    /// Writes the session's next reply: a [`SyncResponseMessage::SyncResponse`]
    /// with the next commands the requester lacks, or a
    /// [`SyncResponseMessage::SyncEnd`] once it lacks nothing or the next
    /// reply would overrun the budget.
    ///
    /// The session advances only once a reply is written, so a failed call
    /// can be retried, with a larger buffer, say.
    fn get_next(
        &mut self,
        target: &mut [u8],
        provider: &mut impl StorageProvider,
        response_cache: &PeerCache,
        buffers: &mut TraversalBuffers,
        rng: impl Csprng,
    ) -> Result<usize, SyncError> {
        let graph_id = self.graph_id.assume("graph_id is set")?;
        let session_id = self.session_id()?;
        let storage = provider.get_storage(graph_id)?;
        let first = self.message_index == 0;
        let budget = self.budget;
        let response_index = self.message_index as u64;
        let mut over_budget = false;

        let have = self
            .have
            .iter()
            .copied()
            .chain(response_cache.heads().iter().map(|h| h.location()));
        let last_sent = &mut self.last_sent;
        let written = self
            .stream
            .next(&*storage, have, buffers, |commands, command_data| {
                let ids: Vec<CmdId, COMMAND_RESPONSE_MAX> =
                    commands.iter().map(|meta| meta.id).collect();
                let message = SyncResponseMessage::SyncResponse {
                    session_id,
                    response_index,
                    commands,
                };
                let len = write_with_data(target, &message, command_data)?;
                let bytes = u64::try_from(len).assume("a message length fits in u64")?;
                if !first && bytes > budget {
                    over_budget = true;
                    return Ok(None);
                }
                *last_sent = ids;
                Ok(Some(len))
            })?;

        if let Some(len) = written {
            let bytes = u64::try_from(len).assume("a message length fits in u64")?;
            self.budget = self.budget.saturating_sub(bytes);
            self.message_index = self
                .message_index
                .checked_add(1)
                .assume("message_index overflow")?;
            return Ok(len);
        }

        // The requester will still lack commands, so sample our graph,
        // leaving out what the last reply carried.
        let mut sample = Vec::new();
        if over_budget {
            let heads: vec::Vec<Address> = storage
                .get_heads()?
                .iter()
                .map(LocatedAddress::address)
                .collect();
            (sample, _) =
                sample::build(&*storage, [&heads], response_cache.heads(), rng, |addr| {
                    self.last_sent.contains(&addr.id)
                })?;
        }
        self.state = SyncResponderState::Idle;
        let message = SyncResponseMessage::SyncEnd {
            session_id,
            max_index: self.message_index as u64,
            remaining: over_budget,
            sample,
        };
        Self::write(target, message)
    }

    /// Writes a sync push message to target for the peer. The message will
    /// contain any commands not covered by the session's heads or by
    /// `response_cache`, the commands the peer is known to have.
    pub fn push(
        &mut self,
        target: &mut [u8],
        provider: &mut impl StorageProvider,
        response_cache: &PeerCache,
        buffers: &mut TraversalBuffers,
    ) -> Result<usize, SyncError> {
        // `push` is public; calling it before a sync request set the graph
        // id is a usage error, not a bug.
        let Some(graph_id) = self.graph_id else {
            self.state = SyncResponderState::Reset;
            return Err(SyncError::NotReady);
        };
        let session_id = self.session_id()?;
        let storage = provider.get_storage(graph_id)?;
        let mut have: vec::Vec<Location> = response_cache
            .heads()
            .iter()
            .map(|h| h.location())
            .collect();
        for &addr in &self.has {
            if let Some(location) = storage.get_location(addr, &mut buffers.primary)? {
                have.push(location);
            }
        }
        // Each push computes what the peer lacks afresh.
        self.stream.reset();
        let response_index = self.message_index as u64;
        let written = self
            .stream
            .next(&*storage, have, buffers, |commands, command_data| {
                let message = SyncType::Push {
                    message: SyncResponseMessage::SyncResponse {
                        session_id,
                        response_index,
                        commands,
                    },
                    graph_id,
                };
                write_with_data(target, &message, command_data).map(Some)
            })?;
        let Some(len) = written else {
            return Ok(0);
        };
        self.message_index = self
            .message_index
            .checked_add(1)
            .assume("message_index increment overflow")?;
        Ok(len)
    }

    fn session_id(&self) -> Result<u128, SyncError> {
        Ok(self.session_id.assume("session id is set")?)
    }
}

/// The commands for one message, their data, and the index into the
/// segment list to resume from.
type CommandBatch = (
    Vec<CommandMeta, COMMAND_RESPONSE_MAX>,
    Vec<u8, COMMAND_DATA_BUF_SIZE>,
    usize,
);

/// Collects as many commands as fit in one message from `to_send`, starting
/// at `next_send`. When the message fills partway through a segment, that
/// entry is moved to the first command left out, so the returned index
/// resumes inside the segment.
fn collect_commands(
    storage: &impl Storage,
    to_send: &mut [Location],
    next_send: usize,
) -> Result<CommandBatch, SyncError> {
    let mut commands: Vec<CommandMeta, COMMAND_RESPONSE_MAX> = Vec::new();
    let mut command_data: Vec<u8, COMMAND_DATA_BUF_SIZE> = Vec::new();
    let mut index = next_send;
    for i in next_send..to_send.len() {
        if commands.is_full() {
            break;
        }
        let location = to_send.get_mut(i).assume("send index in range")?;
        let segment = storage.get_segment(*location)?;
        let found = segment.get_from(*location);

        let mut sent: usize = 0;
        for command in &found {
            if commands.is_full() {
                break;
            }

            let Ok(meta) = add_command_data(&mut command_data, command) else {
                break;
            };

            commands.push(meta).ok().assume("commands is not full")?;
            sent = sent.checked_add(1).assume("sent + 1 mustn't overflow")?;
        }

        if sent < found.len() {
            // A command's location within a segment advances one max_cut
            // per command.
            location.max_cut = location
                .max_cut
                .checked_add(sent as u64)
                .assume("max_cut + sent mustn't overflow")?;
            index = i;
            break;
        }

        index = i.checked_add(1).assume("index + 1 mustn't overflow")?;
    }
    Ok((commands, command_data, index))
}

/// Most locations a [`SegmentStream`] keeps in its record of what it sent.
const SENT_MAX: usize = SEGMENT_BUFFER_MAX;

/// Sends the commands a peer lacks, a batch of segments at a time, carrying
/// the batch across messages and starting the next batch without waiting
/// to hear from the peer.
///
/// The stream keeps its own record of what the peer holds once everything
/// it sent or has queued arrives, and computes each batch from that and
/// what the caller knows the peer holds, so a batch does not resend what
/// an earlier one carried. A lost message leaves the record claiming too
/// much: [`reset`](Self::reset) it when the peer confirms what it holds.
#[derive(Debug)]
pub(crate) struct SegmentStream {
    /// The batch being sent, oldest first; done once `next_send` reaches
    /// its end.
    to_send: Vec<Location, SEGMENT_BUFFER_MAX>,
    next_send: usize,
    /// The batch left out commands the peer needs, so another batch
    /// follows it.
    truncated: bool,
    /// Locations the peer holds once everything sent or queued arrives,
    /// beyond what the caller knows it holds. No location is an ancestor
    /// of another.
    sent: Vec<Location, SENT_MAX>,
}

impl Default for SegmentStream {
    fn default() -> Self {
        Self::new()
    }
}

impl SegmentStream {
    pub(crate) const fn new() -> Self {
        Self {
            to_send: Vec::new(),
            next_send: 0,
            truncated: false,
            sent: Vec::new(),
        }
    }

    /// Whether more can be sent without the graph changing: a batch is
    /// partly sent, or a truncated one has another after it.
    pub(crate) fn has_more(&self) -> bool {
        self.next_send < self.to_send.len() || self.truncated
    }

    /// Forgets the batch and the record of what was sent. The next batch
    /// starts from what the caller knows the peer holds.
    pub(crate) fn reset(&mut self) {
        *self = Self::new();
    }

    /// Collects the next message's commands, starting a batch if none is in
    /// progress, and hands them to `write`, which returns the message's
    /// length, or `None` to decline sending it. Returns `None`, without calling `write`, when the peer needs
    /// nothing beyond what `have` and earlier batches cover.
    ///
    /// `have` is what the peer is known to hold; it is read only when a
    /// batch starts. The stream advances only once `write` returns a
    /// length, so a declined or failed message can be retried.
    pub(crate) fn next<I, W>(
        &mut self,
        storage: &impl Storage,
        have: I,
        buffers: &mut TraversalBuffers,
        write: W,
    ) -> Result<Option<usize>, SyncError>
    where
        I: IntoIterator<Item = Location>,
        W: FnOnce(
            Vec<CommandMeta, COMMAND_RESPONSE_MAX>,
            &[u8],
        ) -> Result<Option<usize>, SyncError>,
    {
        if self.next_send >= self.to_send.len() {
            self.start_batch(storage, have, buffers)?;
        }
        if self.next_send >= self.to_send.len() {
            return Ok(None);
        }
        let (commands, command_data, next_send) =
            collect_commands(storage, &mut self.to_send, self.next_send)?;
        let Some(len) = write(commands, &command_data)? else {
            return Ok(None);
        };
        self.next_send = next_send;
        Ok(Some(len))
    }

    /// Computes the next batch from `have` and the record of what was sent,
    /// and extends the record to cover it.
    fn start_batch<I>(
        &mut self,
        storage: &impl Storage,
        have: I,
        buffers: &mut TraversalBuffers,
    ) -> Result<(), SyncError>
    where
        I: IntoIterator<Item = Location>,
    {
        let have: vec::Vec<Location> = have.into_iter().chain(self.sent.iter().copied()).collect();
        (self.to_send, self.truncated) =
            SyncResponder::find_needed_segments(have, storage, buffers)?;
        self.next_send = 0;
        if self.to_send.is_empty() {
            self.truncated = false;
            return Ok(());
        }
        if self.truncated {
            for i in 0..self.to_send.len() {
                let loc = *self.to_send.get(i).assume("index in range")?;
                let head = storage.get_segment(loc)?.head_location()?;
                self.record_sent(storage, head, &mut buffers.primary)?;
            }
        } else {
            // The batch is everything the peer lacks, so once it arrives
            // the peer holds all of the graph as it is now.
            self.sent.clear();
            for head in storage.get_heads()?.iter() {
                self.record_sent(storage, head.location(), &mut buffers.primary)?;
            }
        }
        Ok(())
    }

    /// Adds `loc` to the record, dropping the locations it covers. When the
    /// record is full, it keeps the higher of `loc` and its lowest entry:
    /// claiming less than was sent costs a resend, never a missed command.
    fn record_sent(
        &mut self,
        storage: &impl Storage,
        loc: Location,
        buffer: &mut TraversalBuffer,
    ) -> Result<(), StorageError> {
        let mut i: usize = 0;
        while let Some(&old) = self.sent.get(i) {
            if old == loc || storage.is_ancestor(loc, old, buffer)? {
                return Ok(());
            }
            if storage.is_ancestor(old, loc, buffer)? {
                self.sent.swap_remove(i);
                continue;
            }
            i = i.checked_add(1).assume("index + 1 mustn't overflow")?;
        }
        if let Err(loc) = self.sent.push(loc) {
            let lowest = self
                .sent
                .iter_mut()
                .min_by_key(|l| l.max_cut)
                .assume("a full record is not empty")?;
            if loc.max_cut > lowest.max_cut {
                *lowest = loc;
            }
        }
        Ok(())
    }
}

/// Pushes to one subscriber.
///
/// Pushes are never acknowledged, so the [`PeerCache`] (what the subscriber
/// confirmed holding) does not advance as they go out; the
/// [`SegmentStream`] records what was pushed beyond it.
#[derive(Debug, Default)]
pub(crate) struct PushStream {
    stream: SegmentStream,
}

impl PushStream {
    pub(crate) const fn new() -> Self {
        Self {
            stream: SegmentStream::new(),
        }
    }

    /// Whether more can be sent without the graph changing.
    pub(crate) fn has_more(&self) -> bool {
        self.stream.has_more()
    }

    /// Forgets the batch and the record of what was pushed. The next push
    /// starts from the subscriber's cache.
    pub(crate) fn reset(&mut self) {
        self.stream.reset();
    }

    /// Writes the next push for `graph_id` into `target` and returns its
    /// length. Returns 0 when the subscriber needs nothing beyond what
    /// `cache` and earlier pushes cover.
    ///
    /// On error the stream is [`reset`](Self::reset), since what it queued
    /// may not go out.
    pub(crate) fn next(
        &mut self,
        target: &mut [u8],
        graph_id: GraphId,
        provider: &mut impl StorageProvider,
        cache: &PeerCache,
        buffers: &mut TraversalBuffers,
        rng: impl Csprng,
    ) -> Result<usize, SyncError> {
        let result = Self::write_next(
            &mut self.stream,
            target,
            graph_id,
            provider,
            cache,
            buffers,
            rng,
        );
        if result.is_err() {
            self.reset();
        }
        result
    }

    fn write_next(
        stream: &mut SegmentStream,
        target: &mut [u8],
        graph_id: GraphId,
        provider: &mut impl StorageProvider,
        cache: &PeerCache,
        buffers: &mut TraversalBuffers,
        rng: impl Csprng,
    ) -> Result<usize, SyncError> {
        let storage = provider.get_storage(graph_id)?;
        let have = cache.heads().iter().map(|h| h.location());
        let written = stream.next(&*storage, have, buffers, |commands, command_data| {
            let mut id = [0u8; 16];
            rng.fill_bytes(&mut id);
            // Each push stands alone, so receivers that decode every push
            // with a fresh requester accept it.
            let message = SyncType::Push {
                message: SyncResponseMessage::SyncResponse {
                    session_id: u128::from_le_bytes(id),
                    response_index: 0,
                    commands,
                },
                graph_id,
            };
            write_with_data(target, &message, command_data).map(Some)
        })?;
        Ok(written.unwrap_or(0))
    }
}

/// Writes `message` followed by `command_data` into `target` and returns
/// the total length.
fn write_with_data(
    target: &mut [u8],
    message: &impl Serialize,
    command_data: &[u8],
) -> Result<usize, SyncError> {
    let length = postcard::to_slice(message, target)?.len();
    let total_length = length
        .checked_add(command_data.len())
        .assume("length + command_data_length mustn't overflow")?;
    target
        .get_mut(length..total_length)
        .ok_or(SyncError::BufferTooSmall)?
        .copy_from_slice(command_data);
    Ok(total_length)
}

/// Atomically add both the command policy and bytes.
fn add_command_data(
    buf: &mut Vec<u8, COMMAND_DATA_BUF_SIZE>,
    cmd: &impl Command,
) -> Result<CommandMeta, heapless::CapacityError> {
    let before = buf.len();

    if let Some(policy) = cmd.policy() {
        buf.extend_from_slice(policy)?;
    }

    buf.extend_from_slice(cmd.bytes()).inspect_err(|_| {
        buf.truncate(before);
    })?;

    Ok(CommandMeta {
        id: cmd.id(),
        parent: cmd.parent(),
        policy_length: cmd.policy().unwrap_or_default().len() as u32,
        length: cmd.bytes().len() as u32,
    })
}

/// Size of the buffer for storing the command data.
///
/// This is smaller than the max sync message size to account for the serialized
/// `SyncResponseMessage::SyncResponse` to ensure the response will always fit
/// within a supplied buffer of size `MAX_SYNC_MESSAGE_SIZE`.
const COMMAND_DATA_BUF_SIZE: usize = MAX_SYNC_MESSAGE_SIZE - SYNC_RESPONSE_SERIALIZED_UPPER_BOUND;

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use aranya_crypto::Rng;

    use super::*;
    use crate::{
        ClientState, RuntimeBuffers, Transaction, mem_spill,
        storage::linear::testing::MemStorageProvider,
        sync::{MAX_SYNC_MESSAGE_SIZE, SessionHeads, SyncIncoming, SyncRequester},
        testing::protocol::{TestActions, TestPolicyStore, TestSink},
    };

    type TestClient = ClientState<TestPolicyStore, MemStorageProvider>;

    fn new_client() -> TestClient {
        ClientState::new(
            TestPolicyStore::new(),
            MemStorageProvider::default(),
            Some(()),
        )
    }

    fn new_sink() -> TestSink {
        let mut sink = TestSink::new();
        sink.ignore_expectations(true);
        sink
    }

    /// What one session sent.
    #[derive(Debug, Default)]
    struct Session {
        /// New commands the requester accepted.
        received: usize,
        /// Commands the replies carried.
        carried: usize,
        /// The length of each `SyncResponse`.
        responses: vec::Vec<usize>,
        /// The `SyncEnd` said the budget ran out.
        remaining: bool,
        /// The size of the `SyncEnd`'s sample.
        end_sample: usize,
    }

    /// Runs one complete sync session from `source` (responder side) to
    /// `dest` (requester side) with no budget limit. Returns the number of
    /// new commands `dest` accepted.
    fn run_full_session(
        source: &mut TestClient,
        dest: &mut TestClient,
        graph_id: GraphId,
    ) -> usize {
        run_session(source, dest, graph_id, u64::MAX).received
    }

    /// Runs one sync session from `source` (responder side) to `dest`
    /// (requester side), asking for `max_bytes`, reusing a single
    /// `SyncResponder` and polling it until it reports `SyncEnd`, exactly
    /// like a production transport's poll loop.
    fn run_session(
        source: &mut TestClient,
        dest: &mut TestClient,
        graph_id: GraphId,
        max_bytes: u64,
    ) -> Session {
        let mut sink = new_sink();
        let mut rt_buffers = RuntimeBuffers::new();
        let mut req_cache = PeerCache::new();
        let mut resp_cache = PeerCache::new();

        let mut requester = SyncRequester::new(graph_id, Rng);
        requester.set_max_bytes(max_bytes);
        let mut responder = SyncResponder::new();

        let mut buffer = vec![0u8; MAX_SYNC_MESSAGE_SIZE];
        let (len, _sent) = requester
            .poll(&mut buffer, dest.provider(), req_cache.session_heads(), Rng)
            .expect("requester poll");

        match SyncIncoming::decode(&buffer[..len]).expect("decode") {
            SyncIncoming::Poll(poll) => responder.receive(poll).expect("responder receive"),
            _ => panic!("expected a poll message"),
        }

        let mut trx = dest.transaction(graph_id);
        let mut session = Session::default();
        let mut rounds = 0;
        while responder.ready() {
            rounds += 1;
            assert!(rounds <= 64, "sync session did not terminate");
            let len = responder
                .poll(
                    &mut buffer,
                    source.provider(),
                    &mut resp_cache,
                    &mut rt_buffers.traversal,
                    Rng,
                )
                .expect("responder poll");
            let (message, _): (SyncResponseMessage, _) =
                postcard::take_from_bytes(&buffer[..len]).expect("decode reply");
            if let SyncResponseMessage::SyncEnd {
                remaining, sample, ..
            } = message
            {
                session.remaining = remaining;
                session.end_sample = sample.len();
            }
            let Some(reply) = requester
                .receive(&buffer[..len], &mut req_cache)
                .expect("requester receive")
            else {
                break;
            };
            session.responses.push(len);
            session.carried += reply.commands().len();
            session.received += dest
                .add_commands(
                    &mut trx,
                    &mut sink,
                    reply.commands(),
                    &mut rt_buffers,
                    mem_spill,
                )
                .expect("add_commands");
        }
        assert!(!responder.ready(), "the session ends with SyncEnd");
        dest.commit(trx, &mut sink, &mut rt_buffers, mem_spill)
            .expect("commit");
        session
    }

    /// Builds a client whose graph is `2 * stage` commands arranged so a
    /// *second* client that syncs from it holds exactly two `stage`-command
    /// segments (the receiver batches each session's contiguous commands
    /// into one segment). Returns the second client.
    fn client_with_two_segments(stage: u64) -> (TestClient, GraphId) {
        let mut sink = new_sink();
        let mut rt_buffers = RuntimeBuffers::new();
        let mut a = new_client();
        let graph_id = a
            .new_graph(&0u64.to_be_bytes(), TestActions::Init(0), &mut sink)
            .expect("new_graph");
        // Stage 1: init + (stage - 1) actions = `stage` commands.
        for i in 1..stage {
            a.action(
                graph_id,
                &mut sink,
                TestActions::SetValue(i, i),
                &mut rt_buffers,
                mem_spill,
            )
            .expect("action");
        }
        let mut b = new_client();
        run_full_session(&mut a, &mut b, graph_id);
        assert_eq!(
            b.head_address(graph_id).expect("b head"),
            a.head_address(graph_id).expect("a head"),
            "stage 1 sync must fully transfer (below response limit)"
        );

        // Stage 2: `stage` more commands, transferred in a second session so
        // they land in a second segment on `b`.
        for i in stage..(2 * stage) {
            a.action(
                graph_id,
                &mut sink,
                TestActions::SetValue(i, i),
                &mut rt_buffers,
                mem_spill,
            )
            .expect("action");
        }
        run_full_session(&mut a, &mut b, graph_id);
        assert_eq!(
            b.head_address(graph_id).expect("b head"),
            a.head_address(graph_id).expect("a head"),
            "stage 2 sync must fully transfer (below response limit)"
        );

        (b, graph_id)
    }

    /// Harness soundness check: with two 40-command segments (80 total,
    /// under `COMMAND_RESPONSE_MAX`), a full session transfers everything.
    #[test]
    fn multi_round_session_below_response_max_converges() {
        let (mut b, graph_id) = client_with_two_segments(40);
        let mut c = new_client();
        let received = run_full_session(&mut b, &mut c, graph_id);
        assert_eq!(received, 80);
        assert_eq!(
            c.head_address(graph_id).expect("c head"),
            b.head_address(graph_id).expect("b head"),
        );
    }

    /// Reproduces S1: `get_commands` advances `next_send` past a segment
    /// *before* copying its commands, so when `COMMAND_RESPONSE_MAX` fills
    /// mid-segment the rest of that segment is never sent for the remainder
    /// of the session, which nonetheless ends with a clean
    /// `SyncEnd { remaining: false }`.
    ///
    /// Layout: two 60-command segments (120 commands). Round 1 sends 100
    /// commands (all of segment 1 + 40 of segment 2) but records both
    /// segments as fully sent; round 2 emits `SyncEnd`, silently dropping
    /// the last 20 commands.
    #[test]
    fn multi_round_session_drops_tail_of_straddling_segment() {
        let (mut b, graph_id) = client_with_two_segments(60);
        let mut c = new_client();
        let received = run_full_session(&mut b, &mut c, graph_id);
        assert_eq!(
            c.head_address(graph_id).expect("c head"),
            b.head_address(graph_id).expect("b head"),
            "session ended with SyncEnd but receiver is missing commands \
             (received {received} of 120)",
        );
    }

    /// Builds a client whose graph is a chain of `n` commands.
    fn client_with_commands(n: u64) -> (TestClient, GraphId) {
        let mut sink = new_sink();
        let mut client = new_client();
        let graph_id = client
            .new_graph(&0u64.to_be_bytes(), TestActions::Init(0), &mut sink)
            .expect("new_graph");
        extend_chain(&mut client, graph_id, 1..n);
        (client, graph_id)
    }

    /// Appends one action per value in `values` to `client`'s graph.
    fn extend_chain(client: &mut TestClient, graph_id: GraphId, values: core::ops::Range<u64>) {
        let mut sink = new_sink();
        let mut rt_buffers = RuntimeBuffers::new();
        for i in values {
            client
                .action(
                    graph_id,
                    &mut sink,
                    TestActions::SetValue(i, i),
                    &mut rt_buffers,
                    mem_spill,
                )
                .expect("action");
        }
    }

    /// The outcome of one request and its first reply.
    struct Exchange {
        /// Commands in the reply.
        sent: vec::Vec<CmdId>,
        /// How many of them the requester did not already hold.
        new: usize,
        /// The sample the session's `SyncEnd` carried.
        sample: vec::Vec<Address>,
    }

    /// Sends one request from `req` to `resp`, commits the first reply, and
    /// records it in `req_cache` the way a transport would.
    fn exchange(
        req: &mut TestClient,
        resp: &mut TestClient,
        graph_id: GraphId,
        req_cache: &mut PeerCache,
        resp_cache: &mut PeerCache,
    ) -> Exchange {
        let mut sink = new_sink();
        let mut rt_buffers = RuntimeBuffers::new();
        let mut requester = SyncRequester::new(graph_id, Rng);
        let mut responder = SyncResponder::new();

        let mut buffer = vec![0u8; MAX_SYNC_MESSAGE_SIZE];
        let (len, _) = requester
            .poll(&mut buffer, req.provider(), req_cache.session_heads(), Rng)
            .expect("requester poll");
        match SyncIncoming::decode(&buffer[..len]).expect("decode") {
            SyncIncoming::Poll(poll) => responder.receive(poll).expect("responder receive"),
            _ => panic!("expected a poll message"),
        }
        let len = responder
            .poll(
                &mut buffer,
                resp.provider(),
                resp_cache,
                &mut rt_buffers.traversal,
                Rng,
            )
            .expect("responder poll");
        let Some(reply) = requester
            .receive(&buffer[..len], req_cache)
            .expect("requester receive")
        else {
            return Exchange {
                sent: vec::Vec::new(),
                new: 0,
                sample: vec::Vec::new(),
            };
        };

        let mut trx = req.transaction(graph_id);
        let new = req
            .add_commands(
                &mut trx,
                &mut sink,
                reply.commands(),
                &mut rt_buffers,
                mem_spill,
            )
            .expect("add_commands");
        req.commit(trx, &mut sink, &mut rt_buffers, mem_spill)
            .expect("commit");
        req.update_heads(
            graph_id,
            reply.addresses(),
            req_cache,
            &mut rt_buffers.traversal.primary,
            &Rng,
        )
        .expect("update_heads");
        let sent = reply.commands().iter().map(Command::id).collect();
        drop(reply);

        // A budget of 0 gets one reply, then the `SyncEnd`, which carries
        // the sample when more remains.
        let len = responder
            .poll(
                &mut buffer,
                resp.provider(),
                resp_cache,
                &mut rt_buffers.traversal,
                Rng,
            )
            .expect("responder poll");
        let end = requester
            .receive_with_end(&buffer[..len], req_cache)
            .expect("requester receive")
            .expect("the session ends with a SyncEnd");
        assert!(end.commands().is_empty(), "the second reply is the end");
        req.update_heads(
            graph_id,
            end.addresses(),
            req_cache,
            &mut rt_buffers.traversal.primary,
            &Rng,
        )
        .expect("update_heads");

        Exchange {
            sent,
            new,
            sample: end.sample().collect(),
        }
    }

    /// Decodes the sample a request carries, given the requester's cache.
    fn request_sample(
        client: &mut TestClient,
        graph_id: GraphId,
        cache: &mut PeerCache,
    ) -> vec::Vec<Address> {
        let mut requester = SyncRequester::new(graph_id, Rng);
        let mut buffer = vec![0u8; MAX_SYNC_MESSAGE_SIZE];
        let (len, _) = requester
            .poll(&mut buffer, client.provider(), cache.session_heads(), Rng)
            .expect("requester poll");
        let SyncIncoming::Poll(poll) = SyncIncoming::decode(&buffer[..len]).expect("decode") else {
            panic!("expected a poll message");
        };
        let SyncRequestMessage::SyncRequest { commands, .. } = poll.message else {
            panic!("expected a sync request");
        };
        commands.to_vec()
    }

    /// On a 1000-command chain the sample is the head followed by random commands
    /// spaced `COMMAND_RESPONSE_MAX` apart, the first at least half a gap
    /// below the head, down to the root.
    #[test]
    fn request_random_commands_are_evenly_spaced() {
        let (mut a, graph_id) = client_with_commands(1000);
        for _ in 0..20 {
            let sample = request_sample(&mut a, graph_id, &mut PeerCache::new());
            let cuts: vec::Vec<u64> = sample.iter().map(|s| s.max_cut.get()).collect();
            assert_eq!(cuts[0], 999, "the head comes first: {cuts:?}");
            let random = &cuts[1..];
            assert!(
                (899..=949).contains(&random[0]),
                "first random command is 50 to 100 below the head: {cuts:?}"
            );
            for pair in random.windows(2) {
                assert_eq!(
                    pair[0] - pair[1],
                    100,
                    "random commands are one gap apart: {cuts:?}"
                );
            }
            assert!(
                *random.last().unwrap() <= 100,
                "random commands reach within one gap of the root: {cuts:?}"
            );
        }
    }

    /// A requester far ahead of the responder: the old tip-only sample
    /// found nothing, so the responder resent its whole graph. Random
    /// commands resolve in the shared history, so at most one gap is resent.
    #[test]
    fn requester_ahead_resends_less_than_one_gap() {
        let (mut a, graph_id) = client_with_commands(500);
        let mut b = new_client();
        for _ in 0..20 {
            if b.head_address(graph_id).ok() == a.head_address(graph_id).ok() {
                break;
            }
            run_full_session(&mut a, &mut b, graph_id);
        }
        assert_eq!(
            b.head_address(graph_id).expect("b head"),
            a.head_address(graph_id).expect("a head"),
        );
        extend_chain(&mut a, graph_id, 500..1000);

        let mut a_cache = PeerCache::new();
        let mut b_cache = PeerCache::new();
        let mut wasted = 0;
        for _ in 0..10 {
            let ex = exchange(&mut a, &mut b, graph_id, &mut a_cache, &mut b_cache);
            assert_eq!(ex.new, 0, "b has nothing a lacks");
            if ex.sent.is_empty() {
                break;
            }
            wasted += ex.sent.len();
        }
        assert!(
            wasted < COMMAND_RESPONSE_MAX,
            "resent {wasted} commands a already held"
        );
    }

    /// A reply carries a sample only when the uncovered region does not fit
    /// in it, and the sample leaves out commands the reply already carries.
    #[test]
    fn responder_sample_only_when_reply_overflows() {
        let (mut b, graph_id) = client_with_commands(300);
        let mut a = new_client();
        let ex = exchange(
            &mut a,
            &mut b,
            graph_id,
            &mut PeerCache::new(),
            &mut PeerCache::new(),
        );
        assert_eq!(ex.sent.len(), COMMAND_RESPONSE_MAX);
        assert!(!ex.sample.is_empty(), "a 300-command region needs a sample");
        assert!(
            ex.sample.len() <= COMMAND_SAMPLE_MAX,
            "sample fits its bound"
        );
        for addr in &ex.sample {
            assert!(
                !ex.sent.contains(&addr.id),
                "sample repeats a command in the reply: {addr:?}"
            );
        }

        let (mut c, graph_id) = client_with_commands(50);
        let mut d = new_client();
        let ex = exchange(
            &mut d,
            &mut c,
            graph_id,
            &mut PeerCache::new(),
            &mut PeerCache::new(),
        );
        assert_eq!(ex.sent.len(), 50);
        assert!(ex.sample.is_empty(), "a region that fits needs no sample");
    }

    /// A `to_send` cut short by the initial jump still gets a sample, even
    /// when what remains fits the reply exactly.
    #[test]
    fn responder_sample_when_jump_skips_segments() {
        // `b` holds three segments: 50 shared commands, then
        // `SEGMENT_BUFFER_MAX`, then 50. `a` holds only the first. The jump
        // lands at the top of the middle segment, skipping the last.
        let (mut src, graph_id) = client_with_commands(50);
        let mut a = new_client();
        let mut b = new_client();
        run_full_session(&mut src, &mut a, graph_id);
        run_full_session(&mut src, &mut b, graph_id);
        let mid = 50 + SEGMENT_BUFFER_MAX as u64;
        extend_chain(&mut src, graph_id, 50..mid);
        run_full_session(&mut src, &mut b, graph_id);
        extend_chain(&mut src, graph_id, mid..mid + 50);
        run_full_session(&mut src, &mut b, graph_id);
        assert_eq!(
            b.head_address(graph_id).expect("b head"),
            src.head_address(graph_id).expect("src head"),
        );

        let ex = exchange(
            &mut a,
            &mut b,
            graph_id,
            &mut PeerCache::new(),
            &mut PeerCache::new(),
        );
        assert_eq!(ex.sent.len(), COMMAND_RESPONSE_MAX);
        assert!(
            !ex.sample.is_empty(),
            "the last segment was skipped, so a sample is needed"
        );
    }

    /// A region that fills the reply exactly, with nothing left out, needs
    /// no sample.
    #[test]
    fn responder_no_sample_when_reply_fits_exactly() {
        let (mut b, graph_id) = client_with_commands(COMMAND_RESPONSE_MAX as u64);
        let mut a = new_client();
        let ex = exchange(
            &mut a,
            &mut b,
            graph_id,
            &mut PeerCache::new(),
            &mut PeerCache::new(),
        );
        assert_eq!(ex.sent.len(), COMMAND_RESPONSE_MAX);
        assert!(ex.sample.is_empty(), "nothing is left, so no sample");
    }

    /// The peer cache keeps at most `PEER_HEAD_MAX` concurrent heads, and a
    /// new head evicts an old one rather than being dropped.
    #[test]
    fn peer_cache_evicts_when_full() {
        let (mut root, graph_id) = client_with_commands(1);
        let mut branches = vec::Vec::new();
        for i in 0..PEER_HEAD_MAX as u64 + 5 {
            let mut branch = new_client();
            run_full_session(&mut root, &mut branch, graph_id);
            extend_chain(&mut branch, graph_id, 100 + i..101 + i);
            branches.push(branch);
        }
        let mut hub = new_client();
        let mut cache = PeerCache::new();
        let mut buffer = TraversalBuffer::new();
        for branch in &mut branches {
            run_full_session(branch, &mut hub, graph_id);
            let head = branch.head_address(graph_id).expect("branch head");
            let storage = hub.provider().get_storage(graph_id).expect("storage");
            cache
                .add_command(storage, head, &mut buffer, Rng)
                .expect("add_command");
            assert!(
                cache.heads().iter().any(|h| h.address() == head),
                "the new head is kept"
            );
        }
        assert_eq!(cache.heads().len(), PEER_HEAD_MAX);
    }

    /// Decodes whether a request asks the responder to reset.
    fn request_resets(client: &mut TestClient, graph_id: GraphId, heads: SessionHeads<'_>) -> bool {
        let mut requester = SyncRequester::new(graph_id, Rng);
        let mut buffer = vec![0u8; MAX_SYNC_MESSAGE_SIZE];
        let (len, _) = requester
            .poll(&mut buffer, client.provider(), heads, Rng)
            .expect("requester poll");
        let SyncIncoming::Poll(poll) = SyncIncoming::decode(&buffer[..len]).expect("decode") else {
            panic!("expected a poll message");
        };
        let SyncRequestMessage::SyncRequest { reset, .. } = poll.message else {
            panic!("expected a sync request");
        };
        reset
    }

    /// A request resets while the requester's cache is empty or after a
    /// missing parent, until a reply is committed.
    #[test]
    fn request_resets_until_reply_commits() {
        let (mut b, graph_id) = client_with_commands(10);
        let mut a = new_client();
        let mut a_cache = PeerCache::new();
        let mut b_cache = PeerCache::new();

        assert!(
            request_resets(&mut a, graph_id, a_cache.session_heads()),
            "a new cache resets"
        );
        exchange(&mut a, &mut b, graph_id, &mut a_cache, &mut b_cache);
        assert!(
            !request_resets(&mut a, graph_id, a_cache.session_heads()),
            "a populated cache does not reset"
        );

        a_cache.saw_missing_parent();
        assert!(request_resets(&mut a, graph_id, a_cache.session_heads()));
        let head = a.head_address(graph_id).expect("head");
        a.update_heads(
            graph_id,
            [head],
            &mut a_cache,
            &mut TraversalBuffer::new(),
            Rng,
        )
        .expect("update_heads");
        assert!(
            request_resets(&mut a, graph_id, a_cache.session_heads()),
            "the reset is sent again until a reply arrives"
        );
        exchange(&mut a, &mut b, graph_id, &mut a_cache, &mut b_cache);
        assert!(!request_resets(&mut a, graph_id, a_cache.session_heads()));

        // A cache that stays empty, because the peer has nothing to send,
        // resets only until the first reply.
        let mut empty = PeerCache::new();
        let ex = exchange(&mut a, &mut b, graph_id, &mut empty, &mut PeerCache::new());
        assert!(ex.sent.is_empty() && empty.heads().is_empty());
        assert!(!request_resets(&mut a, graph_id, empty.session_heads()));
    }

    /// Pulls one reply from `resp` into the open transaction `trx`, and
    /// flushes it so its heads can be advertised. Returns how many commands
    /// the reply carried.
    fn pull_into(
        trx: &mut Transaction<MemStorageProvider, TestPolicyStore>,
        req: &mut TestClient,
        resp: &mut TestClient,
        graph_id: GraphId,
        req_cache: &mut PeerCache,
        resp_cache: &mut PeerCache,
    ) -> usize {
        let mut rt_buffers = RuntimeBuffers::new();
        let mut requester = SyncRequester::new(graph_id, Rng);
        let mut responder = SyncResponder::new();
        let mut buffer = vec![0u8; MAX_SYNC_MESSAGE_SIZE];
        let (len, _) = requester
            .poll(
                &mut buffer,
                req.provider(),
                trx.session_heads(req_cache),
                Rng,
            )
            .expect("requester poll");
        let SyncIncoming::Poll(poll) = SyncIncoming::decode(&buffer[..len]).expect("decode") else {
            panic!("expected a poll message");
        };
        responder.receive(poll).expect("responder receive");
        let len = responder
            .poll(
                &mut buffer,
                resp.provider(),
                resp_cache,
                &mut rt_buffers.traversal,
                Rng,
            )
            .expect("responder poll");
        let Some(reply) = requester
            .receive(&buffer[..len], req_cache)
            .expect("requester receive")
        else {
            return 0;
        };
        req.add_commands(
            trx,
            &mut new_sink(),
            reply.commands(),
            &mut rt_buffers,
            mem_spill,
        )
        .expect("add_commands");
        trx.flush(req.provider().get_storage(graph_id).expect("storage"))
            .expect("flush");
        reply.commands().len()
    }

    /// Session heads cover a request but are not cached, so after their
    /// transaction is dropped the responder sends their commands again.
    #[test]
    fn session_heads_are_not_cached() {
        let (mut b, graph_id) = client_with_commands(10);
        let mut a = new_client();
        let mut a_cache = PeerCache::new();
        let mut b_cache = PeerCache::new();
        exchange(&mut a, &mut b, graph_id, &mut a_cache, &mut b_cache);
        extend_chain(&mut b, graph_id, 10..20);

        let mut trx = a.transaction(graph_id);
        let pulled = pull_into(
            &mut trx,
            &mut a,
            &mut b,
            graph_id,
            &mut a_cache,
            &mut b_cache,
        );
        assert_eq!(pulled, 10);
        let pulled = pull_into(
            &mut trx,
            &mut a,
            &mut b,
            graph_id,
            &mut a_cache,
            &mut b_cache,
        );
        assert_eq!(pulled, 0, "the session heads cover what a received");
        assert!(
            b_cache.heads().iter().all(|h| h.max_cut.get() < 10),
            "b did not cache a's uncommitted commands: {:?}",
            b_cache.heads()
        );

        drop(trx);
        let ex = exchange(&mut a, &mut b, graph_id, &mut a_cache, &mut b_cache);
        assert_eq!(ex.new, 10, "b sends the dropped commands again");
    }

    /// A reset makes the responder forget what it knew the requester held.
    #[test]
    fn responder_clears_cache_on_reset() {
        let (mut b, graph_id) = client_with_commands(300);
        let mut a = new_client();
        let stale = b.head_address(graph_id).expect("head");
        let mut b_cache = cache_holding(&mut b, graph_id, &[stale]);

        let ex = exchange(
            &mut a,
            &mut b,
            graph_id,
            &mut PeerCache::new(),
            &mut b_cache,
        );
        assert_eq!(
            ex.sent.len(),
            COMMAND_RESPONSE_MAX,
            "b resends from the root"
        );
        assert!(
            !b_cache.heads().iter().any(|h| h.address() == stale),
            "the stale head is gone"
        );
    }

    /// The responder's sample covers only the region above its floor for the
    /// requester.
    #[test]
    fn responder_sample_above_floor() {
        let (mut b, graph_id) = client_with_commands(1000);
        let mut a = new_client();
        let mut a_cache = PeerCache::new();
        let mut b_cache = PeerCache::new();
        for _ in 0..7 {
            exchange(&mut a, &mut b, graph_id, &mut a_cache, &mut b_cache);
        }
        let floor = a.head_address(graph_id).expect("a head").max_cut;
        assert!(floor.get() >= 600, "a holds most of the chain");

        let ex = exchange(&mut a, &mut b, graph_id, &mut a_cache, &mut b_cache);
        assert!(!ex.sample.is_empty(), "the rest does not fit in one reply");
        for addr in &ex.sample {
            assert!(
                addr.max_cut > floor,
                "sample command {addr:?} is at or below the floor {floor:?}"
            );
        }
    }

    /// Returns a cache recording that the peer holds `addrs`.
    fn cache_holding(client: &mut TestClient, graph_id: GraphId, addrs: &[Address]) -> PeerCache {
        let mut cache = PeerCache::new();
        let mut buffer = TraversalBuffer::new();
        let storage = client.provider().get_storage(graph_id).expect("storage");
        for &addr in addrs {
            cache
                .add_command(storage, addr, &mut buffer, Rng)
                .expect("add_command");
        }
        cache
    }

    /// A requester a few commands ahead of its cache head on a long chain:
    /// the floor is the cache head, so the sample is only the heads.
    #[test]
    fn floor_at_cache_head_sends_only_heads() {
        let (mut a, graph_id) = client_with_commands(1000);
        let held = a.head_address(graph_id).expect("head");
        extend_chain(&mut a, graph_id, 1000..1005);
        let mut cache = cache_holding(&mut a, graph_id, &[held]);

        let sample = request_sample(&mut a, graph_id, &mut cache);
        let head = a.head_address(graph_id).expect("head");
        assert_eq!(sample, [held, head]);
    }

    /// Two writers each add a command on the same parent. After the
    /// requester receives the other's command it has two heads, their LCA
    /// is the shared parent, and that is the floor: only heads.
    #[test]
    fn floor_below_sibling_heads_sends_only_heads() {
        let (mut a, graph_id) = client_with_commands(1000);
        let mut b = new_client();
        for _ in 0..20 {
            if b.head_address(graph_id).ok() == a.head_address(graph_id).ok() {
                break;
            }
            run_full_session(&mut a, &mut b, graph_id);
        }
        let parent = a.head_address(graph_id).expect("head");
        extend_chain(&mut a, graph_id, 2000..2001);
        extend_chain(&mut b, graph_id, 3000..3001);
        let mine = a.head_address(graph_id).expect("a head");
        let theirs = b.head_address(graph_id).expect("b head");

        let mut a_cache = PeerCache::new();
        let ex = exchange(
            &mut a,
            &mut b,
            graph_id,
            &mut a_cache,
            &mut PeerCache::new(),
        );
        assert_eq!(ex.new, 1, "a receives b's command");

        let storage = a.provider().get_storage(graph_id).expect("storage");
        let heads = storage.get_heads().expect("heads");
        assert_eq!(heads.len(), 2, "a holds both siblings as heads");
        assert_eq!(heads.lca().max_cut, parent.max_cut, "LCA is the parent");

        let mut cache = cache_holding(&mut a, graph_id, &[theirs]);
        let mut sample = request_sample(&mut a, graph_id, &mut cache);
        sample.sort();
        let mut expected = vec![mine, theirs];
        expected.sort();
        assert_eq!(sample, expected, "heads only");
    }

    /// A branch from near the root that the peer has never seen: the heads'
    /// LCA is near the root, so random commands cover the whole graph even
    /// though the cache head is the main line's tip.
    #[test]
    fn unknown_branch_puts_floor_at_root() {
        let (mut a, graph_id) = client_with_commands(1);
        let mut b = new_client();
        run_full_session(&mut a, &mut b, graph_id);
        extend_chain(&mut a, graph_id, 1..1000);
        extend_chain(&mut b, graph_id, 5000..5500);
        let main_tip = a.head_address(graph_id).expect("a head");
        for _ in 0..20 {
            let ex = exchange(
                &mut a,
                &mut b,
                graph_id,
                &mut PeerCache::new(),
                &mut PeerCache::new(),
            );
            if ex.sent.is_empty() {
                break;
            }
        }
        let storage = a.provider().get_storage(graph_id).expect("storage");
        assert_eq!(storage.get_heads().expect("heads").len(), 2);

        let mut cache = cache_holding(&mut a, graph_id, &[main_tip]);
        let sample = request_sample(&mut a, graph_id, &mut cache);
        let lowest = sample.iter().map(|s| s.max_cut.get()).min().unwrap();
        assert!(
            sample.len() > 3 && lowest <= 100,
            "random commands reach within one gap of the root: {:?}",
            sample
                .iter()
                .map(|s| s.max_cut.get())
                .collect::<vec::Vec<_>>()
        );
    }

    /// Drives `stream` from `source` until it has nothing more to push,
    /// committing each push to `dest` the way a subscriber does. Returns the
    /// ids of the pushed commands, in order.
    fn push_until_done(
        stream: &mut PushStream,
        source: &mut TestClient,
        dest: &mut TestClient,
        graph_id: GraphId,
        cache: &PeerCache,
    ) -> vec::Vec<CmdId> {
        let mut sink = new_sink();
        let mut rt_buffers = RuntimeBuffers::new();
        let mut buffer = vec![0u8; MAX_SYNC_MESSAGE_SIZE];
        let mut sent = vec::Vec::new();
        for _ in 0..200 {
            let len = stream
                .next(
                    &mut buffer,
                    graph_id,
                    source.provider(),
                    cache,
                    &mut rt_buffers.traversal,
                    Rng,
                )
                .expect("push");
            if len == 0 {
                assert!(!stream.has_more(), "an empty push ends the stream");
                return sent;
            }
            let SyncIncoming::Push(push) = SyncIncoming::decode(&buffer[..len]).expect("decode")
            else {
                panic!("expected a push");
            };
            let mut requester = SyncRequester::new_session_id(graph_id, push.session_id());
            let reply = requester
                .receive_push(push)
                .expect("receive push")
                .expect("a push carries commands");
            let mut trx = dest.transaction(graph_id);
            dest.add_commands(
                &mut trx,
                &mut sink,
                reply.commands(),
                &mut rt_buffers,
                mem_spill,
            )
            .expect("add_commands");
            dest.commit(trx, &mut sink, &mut rt_buffers, mem_spill)
                .expect("commit");
            sent.extend(reply.commands().iter().map(Command::id));
        }
        panic!("push stream did not finish");
    }

    fn assert_unique(ids: &[CmdId]) {
        let distinct: alloc::collections::BTreeSet<_> = ids.iter().collect();
        assert_eq!(distinct.len(), ids.len(), "a command was pushed twice");
    }

    /// A chain too long for one batch is pushed across several, each
    /// command once. After it, a push carries only what was added since,
    /// though the subscriber never confirmed the catch-up.
    #[test]
    fn push_stream_pushes_only_new_commands() {
        let (mut a, graph_id) = client_with_commands(350);
        let mut b = new_client();
        let cache = PeerCache::new();
        let mut stream = PushStream::new();
        let sent = push_until_done(&mut stream, &mut a, &mut b, graph_id, &cache);
        assert_eq!(sent.len(), 350);
        assert_unique(&sent);

        let none = push_until_done(&mut stream, &mut a, &mut b, graph_id, &cache);
        assert!(none.is_empty(), "nothing changed, nothing to push");

        extend_chain(&mut a, graph_id, 350..355);
        let new = push_until_done(&mut stream, &mut a, &mut b, graph_id, &cache);
        assert_eq!(new.len(), 5);
        assert_eq!(
            b.head_address(graph_id).expect("b head"),
            a.head_address(graph_id).expect("a head"),
        );
    }

    /// A reset stream forgets what it pushed and starts again from the
    /// cache.
    #[test]
    fn push_stream_resends_after_reset() {
        let (mut a, graph_id) = client_with_commands(350);
        let mut b = new_client();
        let cache = PeerCache::new();
        let mut stream = PushStream::new();
        push_until_done(&mut stream, &mut a, &mut b, graph_id, &cache);

        stream.reset();
        let again = push_until_done(&mut stream, &mut a, &mut b, graph_id, &cache);
        assert_eq!(again.len(), 350);
    }

    /// Commands the cache records the subscriber holding are not pushed.
    #[test]
    fn push_stream_skips_what_the_cache_holds() {
        let (mut a, graph_id) = client_with_commands(50);
        let mut b = new_client();
        run_full_session(&mut a, &mut b, graph_id);
        let tip = a.head_address(graph_id).expect("a head");
        extend_chain(&mut a, graph_id, 50..60);
        let cache = cache_holding(&mut a, graph_id, &[tip]);
        let mut stream = PushStream::new();
        let sent = push_until_done(&mut stream, &mut a, &mut b, graph_id, &cache);
        assert_eq!(sent.len(), 10);
    }

    /// Two long branches are pushed in truncated batches without either
    /// being sent again.
    #[test]
    fn push_stream_pushes_branches_once() {
        let (mut a, graph_id) = client_with_commands(1);
        let mut b = new_client();
        run_full_session(&mut a, &mut b, graph_id);
        extend_chain(&mut a, graph_id, 1..300);
        extend_chain(&mut b, graph_id, 5000..5300);
        for _ in 0..20 {
            let ex = exchange(
                &mut a,
                &mut b,
                graph_id,
                &mut PeerCache::new(),
                &mut PeerCache::new(),
            );
            if ex.sent.is_empty() {
                break;
            }
        }
        let storage = a.provider().get_storage(graph_id).expect("storage");
        assert_eq!(storage.get_heads().expect("heads").len(), 2);

        let mut c = new_client();
        let mut stream = PushStream::new();
        let sent = push_until_done(&mut stream, &mut a, &mut c, graph_id, &PeerCache::new());
        assert_eq!(sent.len(), 600);
        assert_unique(&sent);
    }

    /// A budget of 0 gets one reply, and the `SyncEnd` says more remains.
    #[test]
    fn zero_budget_sends_one_response() {
        let (mut a, graph_id) = client_with_commands(300);
        let mut b = new_client();
        let session = run_session(&mut a, &mut b, graph_id, 0);
        assert_eq!(session.responses.len(), 1);
        assert_eq!(session.received, COMMAND_RESPONSE_MAX);
        assert!(session.remaining);
        assert!(session.end_sample > 0, "more remains, so the end samples");
    }

    /// With room in the budget, one request streams the whole graph.
    #[test]
    fn full_budget_streams_whole_graph() {
        let (mut a, graph_id) = client_with_commands(300);
        let mut b = new_client();
        let session = run_session(&mut a, &mut b, graph_id, u64::MAX);
        assert!(session.responses.len() > 1);
        assert_eq!(session.received, 300);
        assert!(!session.remaining);
        assert_eq!(session.end_sample, 0, "nothing remains to sample for");
        assert_eq!(
            b.head_address(graph_id).expect("b head"),
            a.head_address(graph_id).expect("a head"),
        );
    }

    /// The session stops before the reply that would overrun the budget,
    /// and the next session picks up where it stopped.
    #[test]
    fn budget_stops_between_responses() {
        let (mut a, graph_id) = client_with_commands(300);
        let lens = run_session(&mut a, &mut new_client(), graph_id, u64::MAX).responses;
        assert!(lens.len() >= 3);

        // The random session id's encoding varies a few bytes in length;
        // the slack covers that and is far short of a third reply.
        let mut b = new_client();
        let budget = (lens[0] + lens[1] + 64) as u64;
        let session = run_session(&mut a, &mut b, graph_id, budget);
        assert_eq!(session.responses.len(), 2);
        assert!(session.remaining);

        let rest = run_session(&mut a, &mut b, graph_id, u64::MAX);
        assert_eq!(session.received + rest.received, 300);
        assert!(!rest.remaining);
        assert_eq!(
            b.head_address(graph_id).expect("b head"),
            a.head_address(graph_id).expect("a head"),
        );
    }

    /// A graph with more segments than one batch holds streams across
    /// batches in one session, each command once.
    #[test]
    fn full_budget_streams_across_batches() {
        let (mut a, graph_id) = client_with_commands(1);
        let mut b = new_client();
        run_full_session(&mut a, &mut b, graph_id);
        extend_chain(&mut a, graph_id, 1..300);
        extend_chain(&mut b, graph_id, 5000..5300);
        for _ in 0..20 {
            let ex = exchange(
                &mut a,
                &mut b,
                graph_id,
                &mut PeerCache::new(),
                &mut PeerCache::new(),
            );
            if ex.sent.is_empty() {
                break;
            }
        }

        let mut c = new_client();
        let session = run_session(&mut a, &mut c, graph_id, u64::MAX);
        assert_eq!(session.received, 600);
        assert_eq!(session.carried, 600, "a command was sent twice");
        assert!(!session.remaining);
        let heads = |client: &mut TestClient| {
            let storage = client.provider().get_storage(graph_id).expect("storage");
            let mut heads: vec::Vec<CmdId> = storage
                .get_heads()
                .expect("heads")
                .iter()
                .map(|h| h.id)
                .collect();
            heads.sort();
            heads
        };
        let a_heads = heads(&mut a);
        assert_eq!(a_heads.len(), 2);
        assert_eq!(heads(&mut c), a_heads);
    }
}
