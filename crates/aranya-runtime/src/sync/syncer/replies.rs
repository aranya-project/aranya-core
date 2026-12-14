//! Polls being answered and the caller-supplied storage they live in.

use alloc::collections::BTreeMap;

use super::OutOfSlots;
use crate::{storage::GraphId, sync::SyncResponder};

/// A poll being answered for one peer-graph pair: an entry in the
/// caller-supplied [`ReplySessions`]. The responder streams the poll's
/// replies across calls until its session ends.
///
/// The contents are private; [`ReplySessions`] implementations only
/// construct empty sessions ([`new`](Self::new)) and key them by
/// [`graph_id`](Self::graph_id) and [`peer`](Self::peer).
#[derive(Debug)]
pub struct ReplySession<A> {
    graph_id: GraphId,
    peer: A,
    /// Tells this session's replies from those of a poll that replaced it.
    pub(crate) seq: u32,
    pub(crate) responder: SyncResponder,
}

impl<A> ReplySession<A> {
    /// Creates an empty session for `(graph_id, peer)`, which is what
    /// [`ReplySessions::get_or_insert`] implementations insert on a miss.
    #[must_use]
    pub fn new(graph_id: GraphId, peer: A) -> Self {
        Self {
            graph_id,
            peer,
            seq: 0,
            responder: SyncResponder::new(),
        }
    }

    /// Returns the graph this session answers for.
    pub fn graph_id(&self) -> GraphId {
        self.graph_id
    }

    /// Returns the peer this session answers.
    pub fn peer(&self) -> &A {
        &self.peer
    }
}

/// Backing memory for the polls a [`Syncer`](super::Syncer) is answering,
/// supplied by the caller: one [`ReplySession`] per peer-graph pair. Use
/// [`FixedReplySessions`] for inline storage without a heap,
/// [`HeapReplySessions`] to grow on demand, or implement the trait for
/// your own storage.
///
/// # Contract
///
/// - At most one session per `(graph_id, peer)` pair.
/// - [`get_or_insert`](Self::get_or_insert) inserts [`ReplySession::new`]
///   on a miss and fails with [`OutOfSlots`] only when no space remains.
pub trait ReplySessions {
    /// Identifies a peer.
    type Peer: Clone + Eq;

    /// Returns the session for `(graph_id, peer)` mutably, if present.
    fn get_mut(
        &mut self,
        graph_id: GraphId,
        peer: &Self::Peer,
    ) -> Option<&mut ReplySession<Self::Peer>>;

    /// Returns the session for `(graph_id, peer)`, inserting an empty one
    /// ([`ReplySession::new`]) if absent.
    fn get_or_insert(
        &mut self,
        graph_id: GraphId,
        peer: &Self::Peer,
    ) -> Result<&mut ReplySession<Self::Peer>, OutOfSlots>;

    /// Removes the session for `(graph_id, peer)`, if present.
    fn remove(&mut self, graph_id: GraphId, peer: &Self::Peer);

    /// Removes the sessions for which `f` returns `false`.
    fn retain(&mut self, f: impl FnMut(&ReplySession<Self::Peer>) -> bool);
}

/// Locates `(graph_id, peer)` in a slice of sessions by linear scan.
fn search<A: Eq>(sessions: &[ReplySession<A>], graph_id: GraphId, peer: &A) -> Option<usize> {
    sessions
        .iter()
        .position(|s| s.graph_id == graph_id && s.peer == *peer)
}

/// [`ReplySessions`] with room to answer `N` polls at once, stored inline
/// with no allocation, for `no_std` callers without a heap. Sessions are
/// looked up by linear scan.
///
/// When full, a poll from a pair without a session is refused.
#[derive(Debug)]
pub struct FixedReplySessions<A, const N: usize> {
    sessions: heapless::Vec<ReplySession<A>, N>,
}

impl<A, const N: usize> FixedReplySessions<A, N> {
    /// Creates an empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sessions: heapless::Vec::new(),
        }
    }
}

impl<A, const N: usize> Default for FixedReplySessions<A, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Clone + Eq, const N: usize> ReplySessions for FixedReplySessions<A, N> {
    type Peer = A;

    fn get_mut(&mut self, graph_id: GraphId, peer: &A) -> Option<&mut ReplySession<A>> {
        let at = search(&self.sessions, graph_id, peer)?;
        self.sessions.get_mut(at)
    }

    fn get_or_insert(
        &mut self,
        graph_id: GraphId,
        peer: &A,
    ) -> Result<&mut ReplySession<A>, OutOfSlots> {
        if let Some(at) = search(&self.sessions, graph_id, peer) {
            return self.sessions.get_mut(at).ok_or(OutOfSlots);
        }
        self.sessions
            .push(ReplySession::new(graph_id, peer.clone()))
            .map_err(|_| OutOfSlots)?;
        self.sessions.last_mut().ok_or(OutOfSlots)
    }

    fn remove(&mut self, graph_id: GraphId, peer: &A) {
        if let Some(at) = search(&self.sessions, graph_id, peer) {
            self.sessions.swap_remove(at);
        }
    }

    fn retain(&mut self, f: impl FnMut(&ReplySession<A>) -> bool) {
        self.sessions.retain(f);
    }
}

/// [`ReplySessions`] that grow on demand (requires `alloc`), the default
/// storage; never [`OutOfSlots`]. A session exists only while a poll for
/// a graph we hold is being answered, so the table is bounded by peers ×
/// held graphs.
#[derive(Debug)]
pub struct HeapReplySessions<A> {
    sessions: BTreeMap<(GraphId, A), ReplySession<A>>,
}

impl<A> HeapReplySessions<A> {
    /// Creates an empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
        }
    }
}

impl<A> Default for HeapReplySessions<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Clone + Ord> ReplySessions for HeapReplySessions<A> {
    type Peer = A;

    fn get_mut(&mut self, graph_id: GraphId, peer: &A) -> Option<&mut ReplySession<A>> {
        self.sessions.get_mut(&(graph_id, peer.clone()))
    }

    fn get_or_insert(
        &mut self,
        graph_id: GraphId,
        peer: &A,
    ) -> Result<&mut ReplySession<A>, OutOfSlots> {
        Ok(self
            .sessions
            .entry((graph_id, peer.clone()))
            .or_insert_with(|| ReplySession::new(graph_id, peer.clone())))
    }

    fn remove(&mut self, graph_id: GraphId, peer: &A) {
        self.sessions.remove(&(graph_id, peer.clone()));
    }

    fn retain(&mut self, mut f: impl FnMut(&ReplySession<A>) -> bool) {
        self.sessions.retain(|_, session| f(session));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(n: u8) -> GraphId {
        GraphId::from_bytes([n; 32])
    }

    /// The contract every implementation keeps.
    fn exercise(sessions: &mut impl ReplySessions<Peer = u8>) {
        let s = sessions.get_or_insert(graph(1), &1).expect("room");
        s.seq = 7;
        assert_eq!((s.graph_id(), *s.peer()), (graph(1), 1));
        assert_eq!(
            sessions.get_or_insert(graph(1), &1).expect("hit").seq,
            7,
            "a hit returns the existing session"
        );
        sessions.get_or_insert(graph(2), &1).expect("room");
        assert_eq!(sessions.get_mut(graph(2), &1).expect("present").seq, 0);
        assert!(sessions.get_mut(graph(1), &2).is_none());

        sessions.remove(graph(1), &1);
        assert!(sessions.get_mut(graph(1), &1).is_none());
        assert!(sessions.get_mut(graph(2), &1).is_some());

        sessions.retain(|s| s.graph_id() != graph(2));
        assert!(sessions.get_mut(graph(2), &1).is_none());
    }

    #[test]
    fn heap_sessions_keep_the_contract() {
        exercise(&mut HeapReplySessions::new());
    }

    #[test]
    fn fixed_sessions_keep_the_contract() {
        exercise(&mut FixedReplySessions::<u8, 2>::new());
    }

    #[test]
    fn fixed_sessions_refuse_when_full() {
        let mut sessions = FixedReplySessions::<u8, 1>::new();
        sessions.get_or_insert(graph(1), &1).expect("room");
        assert_eq!(
            sessions.get_or_insert(graph(1), &2).map(|_| ()),
            Err(OutOfSlots)
        );
        assert!(
            sessions.get_or_insert(graph(1), &1).is_ok(),
            "a full table still finds its sessions"
        );
        sessions.remove(graph(1), &1);
        assert!(sessions.get_or_insert(graph(1), &2).is_ok());
    }
}
