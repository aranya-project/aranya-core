//! Interface for syncing state between clients.
//!
//! Transports decode incoming bytes into a [`SyncIncoming`] and dispatch on
//! its variants; the on-wire postcard layout is hidden behind that
//! enumeration so it can evolve without breaking consumers.

use core::time::Duration;

use buggy::Bug;
use heapless::Vec;
use postcard::Error as PostcardError;
use serde::{Deserialize, Serialize};

use crate::{
    Address, Prior,
    command::{CmdId, Command, CommandExt as _},
    storage::{GraphId, LocatedAddress, Location, MAX_COMMAND_LENGTH, StorageError},
    util::mem_usage,
};

mod requester;
mod responder;
mod sample;
mod syncer;
pub(crate) mod wire;

pub use requester::SyncRequester;
pub(crate) use requester::{SessionEnd, SyncRequestMessage};
use responder::SyncResponseMessage;
pub use responder::{PeerCache, SyncResponder};
pub use syncer::{
    FixedReplySessions, FixedSlots, HeapReplySessions, HeapSlots, HelloConfig, IgnoreReason,
    Inbound, Limits, LimitsBuilder, MoreReplies, OutOfSlots, Outbound, OutboundKind, PeerConfig,
    PushConfig, ReplySession, ReplySessions, SyncContext, SyncInstant, SyncSlot, SyncSlots, Syncer,
    SyncerError, Ticks, Token,
};
use wire::{SubscribeResult, SyncHelloType, SyncType};

/// The frontier a requester advertises during a sync session: committed
/// commands the peer is known to have ([`PeerCache`]) plus, when a
/// transaction is open, its uncommitted heads. Construct with
/// [`PeerCache::session_heads`] or `Transaction::session_heads`. Borrowing
/// the transaction keeps uncommitted heads from outliving it: `commit`
/// consumes the transaction, so they can never be held across a commit or
/// persisted.
pub struct SessionHeads<'a> {
    pub(crate) cache: &'a PeerCache,
    pub(crate) session: Option<&'a alloc::collections::BTreeMap<CmdId, Location>>,
}

impl SessionHeads<'_> {
    /// The open transaction's uncommitted frontier, if any.
    pub(crate) fn session_iter(&self) -> impl Iterator<Item = LocatedAddress> + '_ {
        self.session
            .into_iter()
            .flatten()
            .map(|(id, loc)| LocatedAddress {
                id: *id,
                segment: loc.segment,
                max_cut: loc.max_cut,
            })
    }
}

impl PeerCache {
    /// The frontier to advertise to a sync peer when no transaction is open.
    pub fn session_heads(&self) -> SessionHeads<'_> {
        SessionHeads {
            cache: self,
            session: None,
        }
    }
}

// TODO: These should all be compile time parameters

/// The maximum number of samples in a request
const COMMAND_SAMPLE_MAX: usize = mem_usage(20, 100);

/// The maximum number of missing segments that can be requested
/// in a single message
const REQUEST_MISSING_MAX: usize = mem_usage(1, 100);

/// The maximum number of commands in a response
pub const COMMAND_RESPONSE_MAX: usize = mem_usage(5, 100);

/// The maximum number of segments which can be stored to send
const SEGMENT_BUFFER_MAX: usize = mem_usage(10, 100);

/// The maximum size of a sync message
// TODO: Use postcard to calculate max size (which accounts for overhead)
// https://docs.rs/postcard/latest/postcard/experimental/max_size/index.html
pub const MAX_SYNC_MESSAGE_SIZE: usize = 1024 + MAX_COMMAND_LENGTH * COMMAND_RESPONSE_MAX;

/// An error returned by the syncer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SyncError {
    #[error("sync session ID does not match")]
    SessionMismatch,
    #[error("missing sync response")]
    MissingSyncResponse,
    #[error("syncer state not valid for this message")]
    SessionState,
    #[error("syncer not ready for operation")]
    NotReady,
    #[error("too many commands sent")]
    CommandOverflow,
    #[error("target buffer too small for sync message")]
    BufferTooSmall,
    #[error("malformed sync response")]
    MalformedResponse,
    #[error("unsupported sync request")]
    UnsupportedRequest,
    #[error("sync response exceeds the requested max_bytes")]
    OverBudget,
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("serialize error: {0}")]
    Serialize(#[from] PostcardError),
    #[error(transparent)]
    Bug(#[from] Bug),
}

/// Sync command to be committed to graph.
#[derive(Serialize, Deserialize, Debug)]
pub struct SyncCommand<'a> {
    id: CmdId,
    parent: Prior<Address>,
    policy: Option<&'a [u8]>,
    data: &'a [u8],
}

impl<'a> Command for SyncCommand<'a> {
    fn id(&self) -> CmdId {
        self.id
    }

    fn parent(&self) -> Prior<Address> {
        self.parent
    }

    fn policy(&self) -> Option<&'a [u8]> {
        self.policy
    }

    fn bytes(&self) -> &'a [u8] {
        self.data
    }
}

/// The contents of a sync reply: commands to add, and a sample of the
/// responder's graph.
///
/// After committing the commands, pass [`Self::addresses`] to
/// [`ClientState::update_heads`](crate::ClientState::update_heads) so the
/// peer cache records the commands and every sample command this side holds.
#[derive(Debug)]
pub struct SyncReply<'a> {
    commands: Vec<SyncCommand<'a>, COMMAND_RESPONSE_MAX>,
    sample: Vec<Address, COMMAND_SAMPLE_MAX>,
}

impl<'a> SyncReply<'a> {
    /// The commands the responder believes this side does not have, in
    /// ancestor-first order.
    pub fn commands(&self) -> &[SyncCommand<'a>] {
        &self.commands
    }

    /// A sample of the responder's graph. Empty unless the responder had
    /// more to send than fit in this reply.
    pub fn sample(&self) -> impl DoubleEndedIterator<Item = Address> + '_ {
        self.sample.iter().copied()
    }

    /// The addresses of the sample and the commands, to record in the peer
    /// cache once the commands are committed.
    pub fn addresses(&self) -> impl DoubleEndedIterator<Item = Address> + '_ {
        self.sample
            .iter()
            .copied()
            .chain(self.commands.iter().filter_map(|cmd| cmd.address().ok()))
    }
}

/// A decoded incoming sync message.
///
/// Transports decode the raw bytes received over the network with
/// [`SyncIncoming::decode`] and then dispatch on the returned variant.
/// The on-wire postcard layout is encapsulated by this enum and the
/// associated helper types — consumers don't depend on the wire
/// representation directly.
#[allow(clippy::large_enum_variant)]
pub enum SyncIncoming<'a> {
    /// A sync poll. Hand to [`SyncResponder::receive`].
    Poll(PollIncoming),
    /// A subscription request from a peer.
    Subscribe(SubscribeIncoming),
    /// An unsubscribe request from a peer.
    Unsubscribe(UnsubscribeIncoming),
    /// A push from a subscribed peer. Hand to [`SyncRequester::receive_push`].
    Push(PushIncoming<'a>),
    /// A subscription-control hello message.
    Hello(SyncHello),
}

impl<'a> SyncIncoming<'a> {
    /// Decode an incoming sync message from raw bytes.
    pub fn decode(data: &'a [u8]) -> Result<Self, SyncError> {
        let (sync_type, remaining) = postcard::take_from_bytes::<SyncType>(data)?;
        Ok(match sync_type {
            SyncType::Poll { request } => Self::Poll(PollIncoming {
                session_id: request.session_id(),
                message: request,
            }),
            SyncType::Subscribe {
                remain_open,
                max_bytes,
                commands,
                graph_id,
            } => Self::Subscribe(SubscribeIncoming {
                graph_id,
                remain_open,
                max_bytes,
                heads: SyncHeads { inner: commands },
            }),
            SyncType::Unsubscribe { graph_id } => {
                Self::Unsubscribe(UnsubscribeIncoming { graph_id })
            }
            SyncType::Push { message, graph_id } => Self::Push(PushIncoming {
                graph_id,
                session_id: message.session_id(),
                message,
                command_data: remaining,
            }),
            SyncType::Hello(hello) => Self::Hello(hello.into()),
        })
    }
}

/// A peer's sample of known graph heads, carried in [`SyncIncoming::Subscribe`].
pub struct SyncHeads {
    inner: Vec<Address, COMMAND_SAMPLE_MAX>,
}

impl SyncHeads {
    /// Returns the heads as a slice.
    pub fn as_slice(&self) -> &[Address] {
        &self.inner
    }

    /// Iterates over the heads.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Address> + ExactSizeIterator + '_ {
        self.inner.iter().copied()
    }
}

/// A subscription-control message: subscribe, unsubscribe, or hello.
#[derive(Debug)]
pub enum SyncHello {
    /// Subscribe to receive hello notifications from this peer.
    Subscribe(HelloSubscribe),
    /// Unsubscribe from hello notifications.
    Unsubscribe(HelloUnsubscribe),
    /// Notification message sent to subscribers.
    Hello(HelloNotification),
}

impl From<SyncHelloType> for SyncHello {
    fn from(t: SyncHelloType) -> Self {
        match t {
            SyncHelloType::Subscribe {
                graph_id,
                graph_change_delay,
                duration,
                schedule_delay,
            } => Self::Subscribe(HelloSubscribe {
                graph_id,
                graph_change_delay,
                duration,
                schedule_delay,
            }),
            SyncHelloType::Unsubscribe { graph_id } => {
                Self::Unsubscribe(HelloUnsubscribe { graph_id })
            }
            SyncHelloType::Hello { graph_id, head } => {
                Self::Hello(HelloNotification { graph_id, head })
            }
        }
    }
}

/// A hello-protocol subscribe request: build one with [`HelloSubscribe::new`]
/// and send it with [`HelloSubscribe::encode_to`], or receive one through
/// [`SyncIncoming::decode`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HelloSubscribe {
    graph_id: GraphId,
    graph_change_delay: Duration,
    duration: Duration,
    schedule_delay: Duration,
}

impl HelloSubscribe {
    /// Creates a request to receive hello notifications for `graph_id`: on
    /// graph change (at most every `graph_change_delay`) and every
    /// `schedule_delay` regardless, for `duration`.
    pub fn new(
        graph_id: GraphId,
        graph_change_delay: Duration,
        duration: Duration,
        schedule_delay: Duration,
    ) -> Self {
        Self {
            graph_id,
            graph_change_delay,
            duration,
            schedule_delay,
        }
    }

    /// Encode into `target`. Returns the number of bytes written.
    pub fn encode_to(&self, target: &mut [u8]) -> Result<usize, SyncError> {
        encode_hello(
            SyncHelloType::Subscribe {
                graph_id: self.graph_id,
                graph_change_delay: self.graph_change_delay,
                duration: self.duration,
                schedule_delay: self.schedule_delay,
            },
            target,
        )
    }

    /// Returns the graph being subscribed to.
    pub fn graph_id(&self) -> GraphId {
        self.graph_id
    }

    /// Returns the delay between notifications when the graph changes (rate limiting).
    pub fn graph_change_delay(&self) -> Duration {
        self.graph_change_delay
    }

    /// Returns how long the subscription should last.
    pub fn duration(&self) -> Duration {
        self.duration
    }

    /// Returns the schedule-based hello sending delay.
    pub fn schedule_delay(&self) -> Duration {
        self.schedule_delay
    }
}

/// A hello-protocol unsubscribe request: build one with
/// [`HelloUnsubscribe::new`] and send it with [`HelloUnsubscribe::encode_to`],
/// or receive one through [`SyncIncoming::decode`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HelloUnsubscribe {
    graph_id: GraphId,
}

impl HelloUnsubscribe {
    /// Creates an unsubscribe from `graph_id` hello notifications.
    pub fn new(graph_id: GraphId) -> Self {
        Self { graph_id }
    }

    /// Encode into `target`. Returns the number of bytes written.
    pub fn encode_to(&self, target: &mut [u8]) -> Result<usize, SyncError> {
        encode_hello(
            SyncHelloType::Unsubscribe {
                graph_id: self.graph_id,
            },
            target,
        )
    }

    /// Returns the graph being unsubscribed from.
    pub fn graph_id(&self) -> GraphId {
        self.graph_id
    }
}

/// A hello notification sent to subscribers: build one with
/// [`HelloNotification::new`] and send it with
/// [`HelloNotification::encode_to`], or receive one through
/// [`SyncIncoming::decode`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HelloNotification {
    graph_id: GraphId,
    head: Address,
}

impl HelloNotification {
    /// Creates a notification carrying our current `head` of `graph_id`
    /// (see [`ClientState::hello_head`]).
    ///
    /// [`ClientState::hello_head`]: crate::ClientState::hello_head
    pub fn new(graph_id: GraphId, head: Address) -> Self {
        Self { graph_id, head }
    }

    /// Encode into `target`. Returns the number of bytes written.
    pub fn encode_to(&self, target: &mut [u8]) -> Result<usize, SyncError> {
        encode_hello(
            SyncHelloType::Hello {
                graph_id: self.graph_id,
                head: self.head,
            },
            target,
        )
    }

    /// Returns the graph this notification is for.
    pub fn graph_id(&self) -> GraphId {
        self.graph_id
    }

    /// Returns the current head of the sender's graph.
    pub fn head(&self) -> Address {
        self.head
    }
}

/// An opaque container for a received poll message. Hand to
/// [`SyncResponder::receive`] to update the responder's state.
pub struct PollIncoming {
    session_id: u128,
    pub(crate) message: SyncRequestMessage,
}

impl PollIncoming {
    /// Returns the sender's session identifier.
    pub fn session_id(&self) -> u128 {
        self.session_id
    }

    /// Returns the graph being polled, when the message names one (only a
    /// session-opening request does).
    pub fn graph_id(&self) -> Option<GraphId> {
        self.message.graph_id()
    }

    /// Whether the requester asks us to forget what we know it holds.
    pub(crate) fn requests_reset(&self) -> bool {
        matches!(
            self.message,
            SyncRequestMessage::SyncRequest { reset: true, .. }
        )
    }
}

/// An opaque container for a received subscribe message.
pub struct SubscribeIncoming {
    graph_id: GraphId,
    remain_open: u64,
    max_bytes: u64,
    heads: SyncHeads,
}

impl SubscribeIncoming {
    /// Returns the graph being subscribed to.
    pub fn graph_id(&self) -> GraphId {
        self.graph_id
    }

    /// Returns how long the subscription should remain open.
    pub fn remain_open(&self) -> Duration {
        Duration::from_secs(self.remain_open)
    }

    /// Returns the maximum number of bytes the responder may push.
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Returns the peer's known graph heads.
    pub fn heads(&self) -> &SyncHeads {
        &self.heads
    }
}

/// An opaque container for a received unsubscribe message.
pub struct UnsubscribeIncoming {
    graph_id: GraphId,
}

impl UnsubscribeIncoming {
    /// Returns the graph being unsubscribed from.
    pub fn graph_id(&self) -> GraphId {
        self.graph_id
    }
}

/// An opaque container for a received push message. Hand to
/// [`SyncRequester::receive_push`] to extract the contained commands.
pub struct PushIncoming<'a> {
    graph_id: GraphId,
    session_id: u128,
    pub(crate) message: SyncResponseMessage,
    pub(crate) command_data: &'a [u8],
}

impl PushIncoming<'_> {
    /// Returns the graph this push targets.
    pub fn graph_id(&self) -> GraphId {
        self.graph_id
    }

    /// Returns the sender's session identifier.
    pub fn session_id(&self) -> u128 {
        self.session_id
    }
}

/// The result of a [`SyncIncoming::Subscribe`] dispatch, sent back to the
/// requester so it knows whether the subscription was accepted.
#[derive(Debug)]
pub enum SubscribeResponse {
    /// The subscription was accepted.
    Success,
    /// The responder is at its subscription limit.
    TooManySubscriptions,
}

impl SubscribeResponse {
    /// Encode into `target`. Returns the number of bytes written.
    pub fn encode_to(self, target: &mut [u8]) -> Result<usize, SyncError> {
        let inner = match self {
            Self::Success => SubscribeResult::Success,
            Self::TooManySubscriptions => SubscribeResult::TooManySubscriptions,
        };
        Ok(postcard::to_slice(&inner, target)?.len())
    }

    /// Decode from raw bytes.
    pub fn decode(data: &[u8]) -> Result<Self, SyncError> {
        let inner: SubscribeResult = postcard::from_bytes(data)?;
        Ok(match inner {
            SubscribeResult::Success => Self::Success,
            SubscribeResult::TooManySubscriptions => Self::TooManySubscriptions,
        })
    }
}

fn encode_hello(msg: SyncHelloType, target: &mut [u8]) -> Result<usize, SyncError> {
    Ok(postcard::to_slice(&SyncType::Hello(msg), target)?.len())
}

#[cfg(test)]
mod tests {
    use core::assert_matches;

    use super::*;
    use crate::MaxCut;

    fn graph_id() -> GraphId {
        GraphId::from_bytes([7; 32])
    }

    #[test]
    fn hello_subscribe_round_trips() {
        let msg = HelloSubscribe::new(
            graph_id(),
            Duration::from_secs(3),
            Duration::from_secs(600),
            Duration::from_millis(4500),
        );
        let mut buf = [0u8; 128];
        let n = msg.encode_to(&mut buf).expect("encode");
        let SyncIncoming::Hello(SyncHello::Subscribe(got)) =
            SyncIncoming::decode(&buf[..n]).expect("decode")
        else {
            panic!("expected a hello subscribe");
        };
        assert_eq!(got, msg);
    }

    #[test]
    fn hello_unsubscribe_round_trips() {
        let msg = HelloUnsubscribe::new(graph_id());
        let mut buf = [0u8; 128];
        let n = msg.encode_to(&mut buf).expect("encode");
        let SyncIncoming::Hello(SyncHello::Unsubscribe(got)) =
            SyncIncoming::decode(&buf[..n]).expect("decode")
        else {
            panic!("expected a hello unsubscribe");
        };
        assert_eq!(got, msg);
    }

    #[test]
    fn hello_notification_round_trips() {
        let head = Address {
            id: CmdId::from_bytes([9; 32]),
            max_cut: MaxCut::new(42),
        };
        let msg = HelloNotification::new(graph_id(), head);
        let mut buf = [0u8; 128];
        let n = msg.encode_to(&mut buf).expect("encode");
        let SyncIncoming::Hello(SyncHello::Hello(got)) =
            SyncIncoming::decode(&buf[..n]).expect("decode")
        else {
            panic!("expected a hello notification");
        };
        assert_eq!(got, msg);
    }

    fn meta(policy_length: u32, length: u32) -> wire::CommandMeta {
        wire::CommandMeta {
            id: CmdId::default(),
            parent: Prior::None,
            policy_length,
            length,
        }
    }

    /// A peer that claims longer commands than it actually sent must not
    /// panic the requester.
    #[test]
    fn truncated_sync_response_is_rejected() {
        let session_id = 42;
        let mut commands: Vec<wire::CommandMeta, COMMAND_RESPONSE_MAX> = Vec::new();
        // Claims 4 KiB of payload, but no command bytes follow the message.
        commands.push(meta(0, 4096)).expect("push meta");
        let message = SyncResponseMessage::SyncResponse {
            session_id,
            response_index: 0,
            commands,
        };
        let mut buf = [0u8; MAX_SYNC_MESSAGE_SIZE];
        let len = postcard::to_slice(&message, &mut buf)
            .expect("serialize")
            .len();

        let mut requester = SyncRequester::new_session_id(GraphId::default(), session_id);
        let err = requester
            .receive(&buf[..len], &mut PeerCache::new())
            .expect_err("must not panic");
        assert_matches!(err, SyncError::MalformedResponse);
    }

    /// Same, but the policy length is the one that overruns.
    #[test]
    fn truncated_policy_is_rejected() {
        let session_id = 43;
        let mut commands: Vec<wire::CommandMeta, COMMAND_RESPONSE_MAX> = Vec::new();
        commands.push(meta(4096, 0)).expect("push meta");
        let message = SyncResponseMessage::SyncResponse {
            session_id,
            response_index: 0,
            commands,
        };
        let mut buf = [0u8; MAX_SYNC_MESSAGE_SIZE];
        let len = postcard::to_slice(&message, &mut buf)
            .expect("serialize")
            .len();

        let mut requester = SyncRequester::new_session_id(GraphId::default(), session_id);
        let err = requester
            .receive(&buf[..len], &mut PeerCache::new())
            .expect_err("must not panic");
        assert_matches!(err, SyncError::MalformedResponse);
    }

    fn poll_bytes(request: SyncRequestMessage, buf: &mut [u8]) -> usize {
        postcard::to_slice(&SyncType::Poll { request }, buf)
            .expect("serialize")
            .len()
    }

    /// Unimplemented request messages must be rejected, not panic the
    /// responder.
    #[test]
    fn unimplemented_requests_are_rejected() {
        let session_id = 44;
        let unsupported = [
            SyncRequestMessage::RequestMissing {
                session_id,
                indexes: Vec::new(),
            },
            SyncRequestMessage::SyncResume {
                session_id,
                response_index: 0,
                max_bytes: 0,
            },
        ];

        for request in unsupported {
            let mut buf = [0u8; MAX_SYNC_MESSAGE_SIZE];
            let len = poll_bytes(request, &mut buf);
            let SyncIncoming::Poll(poll) = SyncIncoming::decode(&buf[..len]).expect("decode")
            else {
                panic!("expected a poll");
            };

            let mut responder = SyncResponder::new();
            let err = responder.receive(poll).expect_err("must not panic");
            assert_matches!(err, SyncError::UnsupportedRequest);
            // The session is torn down, so the next poll sends `EndSession`.
            assert!(responder.ready());
        }
    }
}
