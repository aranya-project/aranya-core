#![cfg(test)]
#![allow(clippy::arithmetic_side_effects)]

//! End-to-end tests: several `Syncer`s over in-memory storage and a loopback
//! transport that delivers each outbound to its peer and carries the reply
//! back, exactly as a real driver loop would.

use alloc::{collections::BTreeSet, vec, vec::Vec};
use core::time::Duration;

use aranya_crypto::Rng;

use super::*;
use crate::{
    CmdId, MemSpill,
    storage::linear::testing::MemStorageProvider,
    sync::{HelloUnsubscribe, MAX_SYNC_MESSAGE_SIZE, SubscribeResponse, SyncIncoming},
    testing::protocol::{TestActions, TestPolicyStore, TestSink},
};

type Peer = &'static str;
type Client = ClientState<TestPolicyStore, MemStorageProvider>;
type Segment = <MemStorageProvider as StorageProvider>::Segment;
type Machine<S = HeapSlots<Peer, Ticks>, P = HeapReplySessions<Peer, Ticks>> =
    Syncer<Peer, Ticks, S, P>;

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn at(n: u64) -> Ticks {
    Ticks::from_epoch(secs(n))
}

fn spill() -> Result<MemSpill, StorageError> {
    Ok(MemSpill::new())
}

/// One participant: storage, syncer, and a log of what it sent and got.
struct Node<
    S: SyncSlots<Peer = Peer, Instant = Ticks> = HeapSlots<Peer, Ticks>,
    P: ReplySessions<Peer = Peer, Instant = Ticks> = HeapReplySessions<Peer, Ticks>,
> {
    name: Peer,
    client: Client,
    sink: TestSink,
    buffers: RuntimeBuffers<Segment>,
    syncer: Machine<S, P>,
    out: Vec<u8>,
    /// Every outbound this node emitted: (kind, destination).
    sent: Vec<(OutboundKind, Peer)>,
    /// Every `Inbound` this node produced for a message or reply.
    got: Vec<Inbound>,
    /// The commands in every push this node emitted, in order.
    pushed: Vec<CmdId>,
}

impl<S: SyncSlots<Peer = Peer, Instant = Ticks>, P: ReplySessions<Peer = Peer, Instant = Ticks>>
    Node<S, P>
{
    fn with_syncer(name: Peer, syncer: Machine<S, P>) -> Self {
        let mut sink = TestSink::new();
        sink.ignore_expectations(true);
        Self {
            name,
            client: ClientState::new(
                TestPolicyStore::new(),
                MemStorageProvider::default(),
                Some(()),
            ),
            sink,
            buffers: RuntimeBuffers::new(),
            syncer,
            out: vec![0u8; MAX_SYNC_MESSAGE_SIZE],
            sent: Vec::new(),
            got: Vec::new(),
            pushed: Vec::new(),
        }
    }

    fn next_outbound(&mut self, now: Ticks) -> Result<Option<Outbound<Peer>>, SyncerError> {
        let rng = Rng;
        let mut cx = SyncContext {
            client: &mut self.client,
            sink: &mut self.sink,
            buffers: &mut self.buffers,
            rng: &rng,
            make_spill: spill,
        };
        let ob = self.syncer.next_outbound(now, &mut cx, &mut self.out)?;
        if let Some(ob) = &ob {
            assert!(!ob.is_empty(), "empty outbound");
            self.sent.push((ob.kind(), *ob.peer()));
            if ob.kind() == OutboundKind::Push {
                let SyncIncoming::Push(push) = SyncIncoming::decode(&self.out[..ob.len()])? else {
                    panic!("a push outbound holds a push");
                };
                let mut requester = SyncRequester::new_session_id(ob.graph_id(), push.session_id());
                let reply = requester
                    .receive_push(push)?
                    .expect("a push carries commands");
                self.pushed
                    .extend(reply.commands().iter().map(crate::Command::id));
            }
        }
        Ok(ob)
    }

    fn handle_incoming(
        &mut self,
        peer: Peer,
        data: &[u8],
        now: Ticks,
    ) -> Result<Inbound, SyncerError> {
        let rng = Rng;
        let mut cx = SyncContext {
            client: &mut self.client,
            sink: &mut self.sink,
            buffers: &mut self.buffers,
            rng: &rng,
            make_spill: spill,
        };
        let inbound = self
            .syncer
            .handle_incoming(peer, data, now, &mut cx, &mut self.out)?;
        self.got.push(inbound);
        Ok(inbound)
    }

    fn next_reply(
        &mut self,
        peer: Peer,
        more: MoreReplies,
        now: Ticks,
    ) -> Result<Inbound, SyncerError> {
        let rng = Rng;
        let mut cx = SyncContext {
            client: &mut self.client,
            sink: &mut self.sink,
            buffers: &mut self.buffers,
            rng: &rng,
            make_spill: spill,
        };
        let inbound = self
            .syncer
            .next_reply(&peer, more, now, &mut cx, &mut self.out)?;
        self.got.push(inbound);
        Ok(inbound)
    }

    /// Applies `frames`, the replies to `token`'s message, while the
    /// syncer awaits them.
    fn handle_replies(&mut self, token: &Token<Peer>, frames: &[Vec<u8>], now: Ticks) {
        for frame in frames {
            if !self.syncer.awaits_reply(token) && token.kind() == OutboundKind::PollRequest {
                break;
            }
            self.handle_reply(token.clone(), frame, now)
                .expect("handle_reply");
        }
    }

    fn handle_reply(
        &mut self,
        token: Token<Peer>,
        data: &[u8],
        now: Ticks,
    ) -> Result<Inbound, SyncerError> {
        let rng = Rng;
        let mut cx = SyncContext {
            client: &mut self.client,
            sink: &mut self.sink,
            buffers: &mut self.buffers,
            rng: &rng,
            make_spill: spill,
        };
        let inbound = self.syncer.handle_reply(token, data, now, &mut cx)?;
        self.got.push(inbound);
        Ok(inbound)
    }

    fn new_graph(&mut self) -> GraphId {
        self.client
            .new_graph(&0u64.to_be_bytes(), TestActions::Init(0), &mut self.sink)
            .expect("new_graph")
    }

    fn action(&mut self, graph_id: GraphId, key: u64) {
        self.client
            .action(
                graph_id,
                &mut self.sink,
                TestActions::SetValue(key, key),
                &mut self.buffers,
                spill,
            )
            .expect("action");
    }

    fn head(&mut self, graph_id: GraphId) -> Option<Address> {
        self.client.head_address(graph_id).ok()
    }

    fn polls_sent(&self) -> usize {
        self.sent_of(OutboundKind::PollRequest)
    }

    fn sent_of(&self, kind: OutboundKind) -> usize {
        self.sent.iter().filter(|&&(k, _)| k == kind).count()
    }
}

impl Node {
    fn new(name: Peer) -> Self {
        Self::with_syncer(name, Syncer::new())
    }

    fn with_limits(name: Peer, limits: Limits) -> Self {
        Self::with_syncer(name, Syncer::with_limits(limits))
    }
}

/// A loopback network of nodes addressed by name.
struct Net {
    nodes: Vec<Node>,
    /// Peers that cannot be reached: sends to them fail.
    down: BTreeSet<Peer>,
}

impl Net {
    fn new(names: &[Peer]) -> Self {
        Self {
            nodes: names.iter().map(|n| Node::new(n)).collect(),
            down: BTreeSet::new(),
        }
    }

    fn idx(&self, name: Peer) -> usize {
        self.nodes
            .iter()
            .position(|n| n.name == name)
            .unwrap_or_else(|| panic!("no node {name}"))
    }

    fn node(&mut self, name: Peer) -> &mut Node {
        let i = self.idx(name);
        &mut self.nodes[i]
    }

    /// Delivers `bytes` from `src` to `dst` and returns every reply frame
    /// it sends back; a message without a reply gets one empty frame.
    fn deliver(&mut self, src: Peer, dst: Peer, bytes: &[u8], now: Ticks) -> Vec<Vec<u8>> {
        let j = self.idx(dst);
        let mut inbound = self.nodes[j]
            .handle_incoming(src, bytes, now)
            .expect("handle_incoming");
        let mut frames = Vec::new();
        loop {
            let Inbound::Reply { len, more } = inbound else {
                if frames.is_empty() {
                    frames.push(Vec::new());
                }
                return frames;
            };
            frames.push(self.nodes[j].out[..len].to_vec());
            let Some(more) = more else {
                return frames;
            };
            inbound = self.nodes[j]
                .next_reply(src, more, now)
                .expect("next_reply");
        }
    }

    /// Lets every node send everything due at `now`, delivering each message
    /// and its reply, until the network is quiet. Returns the number of
    /// messages delivered.
    fn settle(&mut self, now: Ticks) -> usize {
        let mut total = 0;
        loop {
            let mut progressed = false;
            for i in 0..self.nodes.len() {
                while let Some(ob) = self.nodes[i].next_outbound(now).expect("next_outbound") {
                    progressed = true;
                    total += 1;
                    assert!(total < 2000, "network did not settle");
                    let src = self.nodes[i].name;
                    let dst = *ob.peer();
                    if self.down.contains(&dst) {
                        self.nodes[i].syncer.fail(ob.token(), now);
                        continue;
                    }
                    let bytes = self.nodes[i].out[..ob.len()].to_vec();
                    let frames = self.deliver(src, dst, &bytes, now);
                    if !ob.expects_reply() {
                        continue;
                    }
                    self.nodes[i].handle_replies(&ob.token(), &frames, now);
                }
            }
            if !progressed {
                return total;
            }
        }
    }

    fn assert_same_head(&mut self, graph_id: GraphId, a: Peer, b: Peer) {
        let ha = self.node(a).head(graph_id);
        let hb = self.node(b).head(graph_id);
        assert!(ha.is_some(), "{a} has no graph");
        assert_eq!(ha, hb, "{a} and {b} differ");
    }
}

/// A node with a graph of `1 + actions` commands.
fn seeded(net: &mut Net, name: Peer, actions: u64) -> GraphId {
    let node = net.node(name);
    let graph_id = node.new_graph();
    for i in 1..=actions {
        node.action(graph_id, i);
    }
    graph_id
}

#[test]
fn periodic_poll_picks_up_later_changes() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 3);
    net.node("b")
        .syncer
        .add_peer("a", g, PeerConfig::periodic(secs(30)), at(0))
        .unwrap();
    net.settle(at(0));
    net.assert_same_head(g, "a", "b");

    net.node("a").action(g, 100);
    assert_eq!(net.settle(at(10)), 0);
    assert_eq!(net.node("b").syncer.next_deadline(), Some(at(30)));
    net.settle(at(30));
    net.assert_same_head(g, "a", "b");
    assert_eq!(net.node("b").polls_sent(), 2);
}

#[test]
fn up_to_date_poll_commits_nothing() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    net.node("b")
        .syncer
        .add_peer("a", g, PeerConfig::immediate(), at(0))
        .unwrap();
    net.settle(at(0));
    net.node("b").got.clear();
    net.node("b").syncer.sync_now(&"a", g, at(1)).unwrap();
    net.settle(at(1));
    assert_eq!(net.node("b").got, [Inbound::Handled]);
}

#[test]
fn poll_of_a_peer_without_the_graph_is_handled() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    // "a" polls "b", which has never seen the graph.
    net.node("a")
        .syncer
        .add_peer("b", g, PeerConfig::immediate(), at(0))
        .unwrap();
    net.settle(at(0));
    assert_eq!(net.node("a").got, [Inbound::Handled]);
    assert_eq!(net.node("b").got, [Inbound::Reply { len: 0, more: None }]);
}

#[test]
fn failed_poll_backs_off_then_recovers() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    net.node("b")
        .syncer
        .add_peer("a", g, PeerConfig::periodic(secs(60)), at(0))
        .unwrap();
    net.down.insert("a");

    net.settle(at(0));
    assert_eq!(net.node("b").syncer.next_deadline(), Some(at(1)));
    net.settle(at(1));
    assert_eq!(net.node("b").syncer.next_deadline(), Some(at(3)));
    assert!(net.node("b").head(g).is_none());

    net.down.clear();
    net.settle(at(3));
    net.assert_same_head(g, "a", "b");
    // Back on the regular interval after success.
    assert_eq!(net.node("b").syncer.next_deadline(), Some(at(63)));
}

#[test]
fn reply_timeout_fails_the_request_and_backs_off() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    let b = net.node("b");
    b.syncer
        .add_peer("a", g, PeerConfig::periodic(secs(60)), at(0))
        .unwrap();
    let ob = b.next_outbound(at(0)).unwrap().expect("poll request");
    // Waiting on the reply: nothing else fires, not even the interval.
    assert_eq!(b.syncer.next_deadline(), Some(at(30)));
    assert!(b.next_outbound(at(29)).unwrap().is_none());
    // Timeout: the request is gone and the peer is backed off.
    assert!(b.next_outbound(at(30)).unwrap().is_none());
    assert_eq!(b.syncer.next_deadline(), Some(at(31)));
    assert_eq!(
        b.handle_reply(ob.token(), &[], at(30)).unwrap(),
        Inbound::Ignored(IgnoreReason::StaleToken)
    );
    let retry = b.next_outbound(at(31)).unwrap().expect("retry");
    assert_ne!(retry.token(), ob.token());
}

#[test]
fn polls_to_different_peers_overlap() {
    let mut net = Net::new(&["a", "b", "c"]);
    let g = seeded(&mut net, "a", 2);
    let b = net.node("b");
    b.syncer
        .add_peer("a", g, PeerConfig::immediate(), at(0))
        .unwrap();
    b.syncer
        .add_peer("c", g, PeerConfig::immediate(), at(0))
        .unwrap();
    let first = b.next_outbound(at(0)).unwrap().expect("first");
    // A slow first peer does not hold up the second.
    let second = b.next_outbound(at(0)).unwrap().expect("second");
    assert_ne!(second.peer(), first.peer());
    // Replies may come back in either order.
    let bytes = b.out[..second.len()].to_vec();
    let frames = net.deliver("b", second.peer(), &bytes, at(0));
    net.node("b")
        .handle_replies(&second.token(), &frames, at(0));
    net.node("b").syncer.fail(first.token(), at(0));
    assert_eq!(net.node("b").syncer.next_deadline(), Some(at(1)));
}

#[test]
fn inflight_cap_limits_concurrent_polls() {
    let mut b = Node::with_limits("b", Limits::builder().max_inflight_polls(1).build());
    let g = GraphId::from_bytes([1; 32]);
    b.syncer
        .add_peer("a", g, PeerConfig::immediate(), at(0))
        .unwrap();
    b.syncer
        .add_peer("c", g, PeerConfig::immediate(), at(0))
        .unwrap();
    let first = b.next_outbound(at(0)).unwrap().expect("first");
    assert!(b.next_outbound(at(0)).unwrap().is_none());
    // The held-back poll is not a deadline: sleep until the timeout.
    assert_eq!(b.syncer.next_deadline(), Some(at(30)));
    b.syncer.fail(first.token(), at(0));
    let second = b.next_outbound(at(0)).unwrap().expect("second");
    assert_ne!(second.peer(), first.peer());
}

#[test]
fn removing_a_peer_mid_poll_frees_its_seat() {
    let mut b = Node::with_limits("b", Limits::builder().max_inflight_polls(1).build());
    let g = GraphId::from_bytes([1; 32]);
    b.syncer
        .add_peer("a", g, PeerConfig::immediate(), at(0))
        .unwrap();
    b.syncer
        .add_peer("c", g, PeerConfig::immediate(), at(0))
        .unwrap();
    let first = b.next_outbound(at(0)).unwrap().expect("first");
    b.syncer.remove_peer(first.peer(), g);
    // The other peer is not stuck behind the removed one.
    let second = b.next_outbound(at(0)).unwrap().expect("second");
    assert_ne!(second.peer(), first.peer());
    assert_eq!(
        b.handle_reply(first.token(), &[], at(0)).unwrap(),
        Inbound::Ignored(IgnoreReason::StaleToken)
    );
}

#[test]
fn stale_poll_reply_is_ignored() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    let b = net.node("b");
    b.syncer
        .add_peer("a", g, PeerConfig::immediate(), at(0))
        .unwrap();
    let ob = b.next_outbound(at(0)).unwrap().expect("poll");
    b.handle_reply(ob.token(), &[], at(0)).unwrap();
    assert_eq!(
        b.handle_reply(ob.token(), &[], at(0)).unwrap(),
        Inbound::Ignored(IgnoreReason::StaleToken)
    );
}

#[test]
fn remove_graph_drops_the_request_in_flight() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    let b = net.node("b");
    b.syncer
        .add_peer("a", g, PeerConfig::periodic(secs(10)), at(0))
        .unwrap();
    let ob = b.next_outbound(at(0)).unwrap().expect("poll");
    b.syncer.remove_graph(g);
    assert_eq!(
        b.handle_reply(ob.token(), &[], at(0)).unwrap(),
        Inbound::Ignored(IgnoreReason::StaleToken)
    );
    assert_eq!(b.syncer.next_deadline(), None);
}

#[test]
fn answering_keeps_a_cache_for_the_peer() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 3);
    net.node("b")
        .syncer
        .add_peer("a", g, PeerConfig::immediate(), at(0))
        .unwrap();
    net.settle(at(0));
    // Once "b" holds the graph, its next poll's sample tells "a" what it has.
    net.node("a").action(g, 100);
    net.node("b").syncer.sync_now(&"a", g, at(1)).unwrap();
    net.settle(at(1));
    // "a" never polls "b", but kept what answering taught it.
    let a = net.node("a");
    assert_eq!(a.syncer.next_deadline(), None);
    assert!(!a.syncer.peer_cache(g, &"b").unwrap().heads().is_empty());
    // Removing the peer forgets the cache.
    a.syncer.remove_peer(&"b", g);
    assert_eq!(a.syncer.schedule.slot_count(), 0);
}

#[test]
fn polls_for_a_graph_we_lack_keep_no_state() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    net.node("a")
        .syncer
        .add_peer("b", g, PeerConfig::immediate(), at(0))
        .unwrap();
    net.settle(at(0));
    assert_eq!(net.node("b").got, [Inbound::Reply { len: 0, more: None }]);
    assert_eq!(net.node("b").syncer.schedule.slot_count(), 0);
}

#[test]
fn full_slots_still_answer_polls() {
    type One = FixedSlots<Peer, Ticks, 1>;
    let mut net = Net::new(&["b"]);
    let mut a: Node<One> =
        Node::with_syncer("a", Syncer::new_in(One::new(), HeapReplySessions::new()));
    let g = a.new_graph();
    a.action(g, 1);
    // "a" spends its only slot on polling "c".
    a.syncer
        .add_peer("c", g, PeerConfig::periodic(secs(60)), at(0))
        .unwrap();
    let b = net.node("b");
    b.syncer
        .add_peer("a", g, PeerConfig::immediate(), at(0))
        .unwrap();
    let ob = b.next_outbound(at(0)).unwrap().expect("poll");
    let request = b.out[..ob.len()].to_vec();
    let mut inbound = a.handle_incoming("b", &request, at(0)).unwrap();
    loop {
        let Inbound::Reply { len, more } = inbound else {
            panic!("poll not answered");
        };
        let reply = a.out[..len].to_vec();
        net.node("b")
            .handle_reply(ob.token(), &reply, at(0))
            .unwrap();
        let Some(more) = more else {
            break;
        };
        inbound = a.next_reply("b", more, at(0)).unwrap();
    }
    assert_eq!(net.node("b").head(g), a.head(g));
}

#[test]
fn sync_now_registers_an_unknown_peer() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    net.node("b").syncer.sync_now(&"a", g, at(0)).unwrap();
    net.settle(at(0));
    net.assert_same_head(g, "a", "b");
    assert_eq!(net.node("b").syncer.peers().count(), 1);
}

#[test]
fn claiming_more_without_progress_ends_the_catch_up() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    let head = net.node("a").head(g).expect("head");
    let b = net.node("b");
    b.syncer.sync_now(&"a", g, at(0)).unwrap();
    // "a" ends the session at once, saying it stopped at the budget, with
    // only a sample: it claims more but sends nothing.
    let mut first = true;
    while let Some(ob) = b.next_outbound(at(0)).unwrap() {
        assert!(first, "polled again after a session that added nothing");
        first = false;
        let Ok(SyncIncoming::Poll(poll)) = SyncIncoming::decode(&b.out[..ob.len()]) else {
            panic!("not a poll");
        };
        let mut sample = heapless::Vec::new();
        sample.push(head).unwrap();
        let message = crate::sync::SyncResponseMessage::SyncEnd {
            session_id: poll.session_id(),
            max_index: 0,
            remaining: true,
            sample,
        };
        let mut reply = [0u8; MAX_SYNC_MESSAGE_SIZE];
        let len = postcard::to_slice(&message, &mut reply).unwrap().len();
        assert_eq!(
            b.handle_reply(ob.token(), &reply[..len], at(0)).unwrap(),
            Inbound::Handled
        );
    }
    assert!(!first);
}

#[test]
fn unsupported_messages_are_ignored() {
    let mut a = Node::new("a");
    let mut msg = [0u8; 64];
    let len = SubscribeResponse::Success.encode_to(&mut msg).unwrap();
    // Not a sync message at all.
    assert!(a.handle_incoming("b", &msg[..len], at(0)).is_err());
    // A poll that opens no session names no graph.
    let poll = crate::sync::wire::SyncType::Poll {
        request: crate::sync::SyncRequestMessage::EndSession { session_id: 1 },
    };
    let len = postcard::to_slice(&poll, &mut msg).unwrap().len();
    assert_eq!(
        a.handle_incoming("b", &msg[..len], at(0)).unwrap(),
        Inbound::Ignored(IgnoreReason::Unsupported)
    );
}

#[test]
fn fixed_slots_drive_the_machine() {
    type Fixed = FixedSlots<Peer, Ticks, 2>;
    let mut net = Net::new(&["a", "c"]);
    let g = seeded(&mut net, "a", 3);
    let mut b: Node<Fixed> =
        Node::with_syncer("b", Syncer::new_in(Fixed::new(), HeapReplySessions::new()));
    b.syncer
        .add_peer("a", g, PeerConfig::immediate(), at(0))
        .unwrap();
    b.syncer
        .add_peer("c", g, PeerConfig::immediate(), at(0))
        .unwrap();
    assert_eq!(
        b.syncer.add_peer("d", g, PeerConfig::immediate(), at(0)),
        Err(OutOfSlots)
    );

    // Drive "b" by hand against the network.
    while let Some(ob) = b.next_outbound(at(0)).unwrap() {
        let bytes = b.out[..ob.len()].to_vec();
        let frames = net.deliver("b", ob.peer(), &bytes, at(0));
        b.handle_replies(&ob.token(), &frames, at(0));
    }
    assert_eq!(b.head(g), net.node("a").head(g));
}

#[test]
fn same_script_yields_the_same_traffic() {
    fn run() -> Vec<(OutboundKind, Peer)> {
        let mut net = Net::new(&["a", "b", "c"]);
        let g = seeded(&mut net, "a", 5);
        net.node("b")
            .syncer
            .add_peer("a", g, PeerConfig::periodic(secs(10)), at(0))
            .unwrap();
        net.node("c")
            .syncer
            .add_peer("b", g, PeerConfig::periodic(secs(7)), at(0))
            .unwrap();
        for t in [0, 3, 7, 10, 14, 20] {
            if t == 3 {
                net.node("a").action(g, 100);
            }
            net.settle(at(t));
        }
        let mut all = Vec::new();
        for node in &net.nodes {
            all.extend(node.sent.iter().copied());
        }
        all
    }
    assert_eq!(run(), run());
}

// ---- hello ---------------------------------------------------------------

/// A `HelloSubscribe` for `g`, as a peer would send it.
fn hello_subscribe_msg(g: GraphId) -> Vec<u8> {
    let mut msg = vec![0u8; 128];
    let len = HelloSubscribe::new(g, secs(5), secs(100), secs(10))
        .encode_to(&mut msg)
        .unwrap();
    msg.truncate(len);
    msg
}

#[test]
fn subscriber_gets_keepalives_and_change_hellos() {
    let mut net = Net::new(&["a"]);
    let g = seeded(&mut net, "a", 2);
    let a = net.node("a");
    assert_eq!(
        a.handle_incoming("b", &hello_subscribe_msg(g), at(0))
            .unwrap(),
        Inbound::Handled
    );
    // The first keepalive is one schedule_delay out.
    assert_eq!(a.syncer.next_deadline(), Some(at(10)));
    let ob = a.next_outbound(at(10)).unwrap().expect("keepalive");
    assert_eq!((ob.kind(), *ob.peer()), (OutboundKind::Hello, "b"));
    assert!(!ob.expects_reply());
    assert_eq!(
        a.handle_reply(ob.token(), &[], at(10)).unwrap(),
        Inbound::Ignored(IgnoreReason::NoReplyExpected)
    );

    // A change past the debounce notifies at once.
    a.action(g, 100);
    a.syncer.notify_local_change(g, at(16));
    let ob = a.next_outbound(at(16)).unwrap().expect("change hello");
    assert_eq!(ob.kind(), OutboundKind::Hello);
    assert_eq!(a.syncer.next_deadline(), Some(at(26)));
}

#[test]
fn hello_unsubscribe_stops_hellos() {
    let mut net = Net::new(&["a"]);
    let g = seeded(&mut net, "a", 2);
    let a = net.node("a");
    a.handle_incoming("b", &hello_subscribe_msg(g), at(0))
        .unwrap();
    let mut msg = [0u8; 64];
    let len = HelloUnsubscribe::new(g).encode_to(&mut msg).unwrap();
    assert_eq!(
        a.handle_incoming("b", &msg[..len], at(1)).unwrap(),
        Inbound::Handled
    );
    assert_eq!(a.syncer.next_deadline(), None);
}

#[test]
fn hello_subscribe_for_a_graph_we_lack_keeps_no_state() {
    let mut a = Node::new("a");
    let mut msg = [0u8; 128];
    let len = HelloSubscribe::new(GraphId::from_bytes([1; 32]), secs(1), secs(100), secs(10))
        .encode_to(&mut msg)
        .unwrap();
    assert_eq!(
        a.handle_incoming("b", &msg[..len], at(0)).unwrap(),
        Inbound::Ignored(IgnoreReason::UnknownGraph)
    );
    assert_eq!(a.syncer.peers().count(), 0);
}

fn hello_cfg() -> HelloConfig {
    HelloConfig {
        graph_change_delay: secs(5),
        duration: secs(100),
        schedule_delay: secs(10),
    }
}

/// Polled only when a hello announces something new.
fn on_hello() -> PeerConfig {
    PeerConfig {
        sync_on_hello: true,
        ..PeerConfig::default()
    }
}

/// `sub` polls `publisher` on hello and is subscribed to its hellos.
fn subscribe_on_hello(net: &mut Net, sub: Peer, publisher: Peer, g: GraphId, now: Ticks) {
    let node = net.node(sub);
    node.syncer.add_peer(publisher, g, on_hello(), now).unwrap();
    node.syncer
        .hello_subscribe(&publisher, g, hello_cfg(), now)
        .unwrap();
    net.settle(now);
}

#[test]
fn hello_announcing_a_change_drives_a_poll() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    subscribe_on_hello(&mut net, "b", "a", g, at(0));
    assert_eq!(net.node("b").sent_of(OutboundKind::HelloSubscribe), 1);
    assert_eq!(net.node("b").polls_sent(), 0);

    net.node("a").action(g, 100);
    net.node("a").syncer.notify_local_change(g, at(1));
    net.settle(at(1));
    assert_eq!(net.node("a").sent_of(OutboundKind::Hello), 1);
    net.assert_same_head(g, "a", "b");
}

#[test]
fn keepalive_for_a_known_head_does_not_poll() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    subscribe_on_hello(&mut net, "b", "a", g, at(0));
    // The first keepalive: "b" lacks the graph, so it polls.
    net.settle(at(10));
    net.assert_same_head(g, "a", "b");
    let polls = net.node("b").polls_sent();

    // The next one announces a head "b" already holds.
    net.settle(at(20));
    assert_eq!(net.node("a").sent_of(OutboundKind::Hello), 2);
    assert_eq!(net.node("b").polls_sent(), polls);
}

#[test]
fn committing_a_poll_reply_notifies_subscribers() {
    // "c" hears of "a"'s change through "b", which polls "a".
    let mut net = Net::new(&["a", "b", "c"]);
    let g = seeded(&mut net, "a", 2);
    net.node("b")
        .syncer
        .add_peer("a", g, PeerConfig::periodic(secs(30)), at(0))
        .unwrap();
    net.settle(at(0));
    subscribe_on_hello(&mut net, "c", "b", g, at(0));

    net.node("a").action(g, 100);
    net.settle(at(30));
    assert_eq!(net.node("b").sent_of(OutboundKind::Hello), 1);
    net.assert_same_head(g, "a", "c");
}

#[test]
fn hello_subscribe_renews_until_unsubscribed() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    subscribe_on_hello(&mut net, "b", "a", g, at(0));
    // Renewed at half the 100 s lease.
    assert_eq!(net.node("b").syncer.next_deadline(), Some(at(50)));
    net.settle(at(50));
    assert_eq!(net.node("b").sent_of(OutboundKind::HelloSubscribe), 2);

    net.node("b")
        .syncer
        .hello_unsubscribe(&"a", g, at(51))
        .unwrap();
    net.settle(at(51));
    assert_eq!(net.node("b").sent_of(OutboundKind::HelloUnsubscribe), 1);
    assert_eq!(net.node("b").syncer.next_deadline(), None);
    // "a" stopped sending hellos.
    let hellos = net.node("a").sent_of(OutboundKind::Hello);
    net.settle(at(90));
    assert_eq!(net.node("a").sent_of(OutboundKind::Hello), hellos);
}

#[test]
fn hello_from_a_peer_not_polled_on_hello_is_ignored() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    // "b" subscribes but registers "a" for periodic polls only.
    net.node("b")
        .syncer
        .add_peer("a", g, PeerConfig::periodic(secs(1000)), at(0))
        .unwrap();
    net.node("b")
        .syncer
        .hello_subscribe(&"a", g, hello_cfg(), at(0))
        .unwrap();
    net.settle(at(0));
    net.node("b").got.clear();
    net.settle(at(10));
    assert_eq!(
        net.node("b").got,
        [Inbound::Ignored(IgnoreReason::NotSubscribed)]
    );
}

#[test]
fn hello_tokens_take_no_reply() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    let b = net.node("b");
    b.syncer
        .hello_subscribe(&"a", g, hello_cfg(), at(0))
        .unwrap();
    let ob = b.next_outbound(at(0)).unwrap().unwrap();
    assert_eq!(ob.kind(), OutboundKind::HelloSubscribe);
    assert!(!ob.expects_reply());
    assert_eq!(
        b.handle_reply(ob.token(), &[], at(0)).unwrap(),
        Inbound::Ignored(IgnoreReason::NoReplyExpected)
    );
}

#[test]
fn failed_hello_subscribe_is_retried_after_backoff() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 2);
    net.down.insert("a");
    net.node("b")
        .syncer
        .hello_subscribe(&"a", g, hello_cfg(), at(0))
        .unwrap();
    net.settle(at(0));
    // Retried after the initial backoff (min_delay), not half the lease.
    assert_eq!(net.node("b").syncer.next_deadline(), Some(at(1)));
    net.down.clear();
    net.settle(at(1));
    assert_eq!(net.node("b").sent_of(OutboundKind::HelloSubscribe), 2);
    assert_eq!(net.node("b").syncer.next_deadline(), Some(at(51)));
}

fn push_cfg() -> PushConfig {
    PushConfig {
        duration: secs(60),
        max_bytes: 1 << 20,
    }
}

fn subscribe_reply(resp: SubscribeResponse) -> Vec<u8> {
    let mut buf = [0u8; 16];
    let len = resp.encode_to(&mut buf).unwrap();
    buf[..len].to_vec()
}

/// Sends `b`'s due push subscribe and returns its outbound and what it
/// asked for: `(remain_open, max_bytes)`.
fn send_push_subscribe(b: &mut Node, now: Ticks) -> (Outbound<Peer>, Duration, u64) {
    let ob = b.next_outbound(now).unwrap().expect("a subscribe is due");
    assert_eq!(ob.kind(), OutboundKind::PushSubscribe);
    assert!(ob.expects_reply());
    let SyncIncoming::Subscribe(sub) = SyncIncoming::decode(&b.out[..ob.len()]).unwrap() else {
        panic!("expected a push subscribe");
    };
    (ob, sub.remain_open(), sub.max_bytes())
}

#[test]
fn push_subscribe_renews_at_half_the_lease() {
    let mut b = Node::new("b");
    let g = GraphId::from_bytes([1; 32]);
    b.syncer.push_subscribe(&"a", g, push_cfg(), at(0)).unwrap();
    let (ob, remain_open, max_bytes) = send_push_subscribe(&mut b, at(0));
    assert_eq!((remain_open, max_bytes), (secs(60), 1 << 20));
    assert_eq!(b.syncer.next_deadline(), Some(at(30)));
    let reply = subscribe_reply(SubscribeResponse::Success);
    assert_eq!(
        b.handle_reply(ob.token(), &reply, at(0)).unwrap(),
        Inbound::Handled
    );
    assert!(b.next_outbound(at(29)).unwrap().is_none());
    send_push_subscribe(&mut b, at(30));

    // The lease goes out in whole seconds, at least one.
    for (millis, want) in [(2500, 2), (200, 1)] {
        let cfg = PushConfig {
            duration: Duration::from_millis(millis),
            max_bytes: 10,
        };
        b.syncer.push_subscribe(&"a", g, cfg, at(31)).unwrap();
        let (_, remain_open, _) = send_push_subscribe(&mut b, at(31));
        assert_eq!(remain_open, secs(want));
    }
}

#[test]
fn refused_push_subscribe_is_retried_at_renewal() {
    let mut b = Node::new("b");
    let g = GraphId::from_bytes([1; 32]);
    b.syncer.push_subscribe(&"a", g, push_cfg(), at(0)).unwrap();
    let (ob, ..) = send_push_subscribe(&mut b, at(0));
    let reply = subscribe_reply(SubscribeResponse::TooManySubscriptions);
    assert_eq!(
        b.handle_reply(ob.token(), &reply, at(0)).unwrap(),
        Inbound::Refused
    );
    assert_eq!(b.syncer.next_deadline(), Some(at(30)));
}

#[test]
fn failed_push_subscribe_is_retried_after_backoff() {
    let mut b = Node::new("b");
    let g = GraphId::from_bytes([1; 32]);
    b.syncer.push_subscribe(&"a", g, push_cfg(), at(0)).unwrap();
    let (ob, ..) = send_push_subscribe(&mut b, at(0));
    b.syncer.fail(ob.token(), at(0));
    assert_eq!(b.syncer.next_deadline(), Some(at(1)));
    send_push_subscribe(&mut b, at(1));
}

#[test]
fn push_unsubscribe_stops_renewals() {
    let mut b = Node::new("b");
    let g = GraphId::from_bytes([1; 32]);
    b.syncer.push_subscribe(&"a", g, push_cfg(), at(0)).unwrap();
    let (ob, ..) = send_push_subscribe(&mut b, at(0));
    b.syncer.push_unsubscribe(&"a", g, at(10)).unwrap();
    let un = b
        .next_outbound(at(10))
        .unwrap()
        .expect("an unsubscribe is due");
    assert_eq!(un.kind(), OutboundKind::PushUnsubscribe);
    assert!(!un.expects_reply());
    assert!(matches!(
        SyncIncoming::decode(&b.out[..un.len()]).unwrap(),
        SyncIncoming::Unsubscribe(_)
    ));
    assert_eq!(b.syncer.next_deadline(), None);
    // The subscribe's reply arriving after the cancel is stale.
    let reply = subscribe_reply(SubscribeResponse::Success);
    assert_eq!(
        b.handle_reply(ob.token(), &reply, at(10)).unwrap(),
        Inbound::Ignored(IgnoreReason::StaleToken)
    );
}

fn push_subscribe(
    net: &mut Net,
    sub: Peer,
    publisher: Peer,
    g: GraphId,
    cfg: PushConfig,
    now: Ticks,
) {
    net.node(sub)
        .syncer
        .push_subscribe(&publisher, g, cfg, now)
        .unwrap();
}

fn assert_unique(ids: &[CmdId]) {
    let distinct: BTreeSet<_> = ids.iter().collect();
    assert_eq!(distinct.len(), ids.len(), "a command was pushed twice");
}

#[test]
fn push_subscriber_catches_up_then_gets_each_change() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 3);
    push_subscribe(&mut net, "b", "a", g, push_cfg(), at(0));
    net.settle(at(0));
    assert!(net.node("b").got.contains(&Inbound::Handled));
    assert_eq!(net.node("a").pushed.len(), 4);

    assert_eq!(net.settle(at(1)), 0, "nothing changed, nothing pushed");

    net.node("a").action(g, 10);
    net.node("a").syncer.notify_local_change(g, at(2));
    net.settle(at(2));
    assert_eq!(net.node("a").pushed.len(), 5);
    assert_unique(&net.node("a").pushed);
}

#[test]
fn long_catch_up_is_pushed_back_to_back() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 300);
    push_subscribe(&mut net, "b", "a", g, push_cfg(), at(0));
    net.settle(at(0));
    net.assert_same_head(g, "a", "b");
    let a = net.node("a");
    assert_eq!(a.pushed.len(), 301);
    assert_unique(&a.pushed);
    assert!(a.sent_of(OutboundKind::Push) > 1);
}

#[test]
fn push_subscribe_sample_is_not_pushed() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 3);
    net.node("b")
        .syncer
        .add_peer("a", g, PeerConfig::immediate(), at(0))
        .unwrap();
    net.settle(at(0));
    net.assert_same_head(g, "a", "b");

    push_subscribe(&mut net, "b", "a", g, push_cfg(), at(1));
    net.settle(at(1));
    assert!(net.node("a").pushed.is_empty());
}

#[test]
fn push_over_the_byte_budget_ends_the_subscription() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 3);
    let cfg = PushConfig {
        duration: secs(60),
        max_bytes: 100,
    };
    push_subscribe(&mut net, "b", "a", g, cfg, at(0));
    net.settle(at(0));
    assert_eq!(net.node("a").sent_of(OutboundKind::Push), 0);

    net.node("a").action(g, 10);
    net.node("a").syncer.notify_local_change(g, at(1));
    net.settle(at(1));
    assert_eq!(net.node("a").sent_of(OutboundKind::Push), 0);
}

#[test]
fn unsubscribed_or_lapsed_push_subscriber_is_not_pushed() {
    let mut net = Net::new(&["a", "b", "c"]);
    let g = seeded(&mut net, "a", 3);
    let cfg = PushConfig {
        duration: secs(10),
        max_bytes: 1 << 20,
    };
    push_subscribe(&mut net, "b", "a", g, cfg, at(0));
    push_subscribe(&mut net, "c", "a", g, push_cfg(), at(0));
    net.settle(at(0));
    // Stop renewing, so b's lease lapses at 10; c's would last to 60.
    net.node("b").syncer.remove_peer(&"a", g);
    net.node("c")
        .syncer
        .push_unsubscribe(&"a", g, at(1))
        .unwrap();
    net.settle(at(1));
    let pushes = net.node("a").sent_of(OutboundKind::Push);

    net.node("a").action(g, 10);
    net.node("a").syncer.notify_local_change(g, at(11));
    net.settle(at(11));
    assert_eq!(net.node("a").sent_of(OutboundKind::Push), pushes);
}

#[test]
fn push_subscriber_cap_refuses_new_subscribers() {
    let mut net = Net::new(&["a", "b", "c"]);
    let i = net.idx("a");
    net.nodes[i] = Node::with_limits("a", Limits::builder().max_push_subs(1).build());
    let g = seeded(&mut net, "a", 3);
    push_subscribe(&mut net, "b", "a", g, push_cfg(), at(0));
    push_subscribe(&mut net, "c", "a", g, push_cfg(), at(0));
    net.settle(at(0));
    assert!(net.node("b").got.contains(&Inbound::Handled));
    assert!(net.node("c").got.contains(&Inbound::Refused));

    // Renewing does not count against the cap.
    net.node("b").got.clear();
    net.settle(at(30));
    assert!(net.node("b").got.contains(&Inbound::Handled));
}

#[test]
fn failed_push_is_resent() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 3);
    push_subscribe(&mut net, "b", "a", g, push_cfg(), at(0));
    net.settle(at(0));

    net.down.insert("b");
    net.node("a").action(g, 10);
    net.node("a").syncer.notify_local_change(g, at(1));
    net.settle(at(1));
    net.down.clear();

    // With what was pushed forgotten, the next push carries everything
    // since the subscriber's confirmed sample, which was empty.
    let before = net.node("a").pushed.len();
    net.node("a").action(g, 11);
    net.node("a").syncer.notify_local_change(g, at(2));
    net.settle(at(2));
    assert_eq!(net.node("a").pushed.len() - before, 6);
}

#[test]
fn failed_catch_up_push_is_not_retried_in_a_loop() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 3);
    let cfg = PushConfig {
        duration: secs(60),
        max_bytes: u64::MAX,
    };
    push_subscribe(&mut net, "b", "a", g, cfg, at(0));
    net.settle(at(0));

    // A catch-up too long for one push, to a subscriber that cannot be
    // reached: one push fails and no more follow.
    net.down.insert("b");
    for i in 10..310 {
        net.node("a").action(g, i);
    }
    net.node("a").syncer.notify_local_change(g, at(1));
    let pushes = net.node("a").sent_of(OutboundKind::Push);
    net.settle(at(1));
    assert_eq!(net.node("a").sent_of(OutboundKind::Push), pushes + 1);
    net.down.clear();

    // The next change pushes again.
    net.node("a").action(g, 310);
    net.node("a").syncer.notify_local_change(g, at(2));
    net.settle(at(2));
    assert!(net.node("a").sent_of(OutboundKind::Push) > pushes + 2);
    net.assert_same_head(g, "a", "b");
}

#[test]
fn renewal_resends_a_lost_push() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 3);
    push_subscribe(&mut net, "b", "a", g, push_cfg(), at(0));
    net.settle(at(0));

    // The push of command 10 goes out but never arrives.
    net.node("a").action(g, 10);
    net.node("a").syncer.notify_local_change(g, at(1));
    let lost = net.node("a").next_outbound(at(1)).unwrap().expect("a push");
    assert_eq!(lost.kind(), OutboundKind::Push);
    assert_eq!(net.settle(at(1)), 0);

    // The renewal's sample lacks it, and what was pushed is forgotten.
    let before = net.node("a").pushed.len();
    net.settle(at(30));
    assert!(net.node("a").pushed.len() > before);
    net.assert_same_head(g, "a", "b");
}

#[test]
fn push_subscribe_for_a_graph_we_lack_keeps_no_state() {
    let mut net = Net::new(&["a", "b"]);
    let g = GraphId::from_bytes([7; 32]);
    push_subscribe(&mut net, "b", "a", g, push_cfg(), at(0));
    net.settle(at(0));
    assert_eq!(net.node("a").got, [Inbound::Reply { len: 0, more: None }]);
    assert!(
        net.node("b")
            .got
            .contains(&Inbound::Ignored(IgnoreReason::UnknownGraph))
    );
    assert_eq!(net.node("a").syncer.schedule.slot_count(), 0);
}

#[test]
fn pushes_bring_the_subscriber_up_to_date() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 3);
    push_subscribe(&mut net, "b", "a", g, push_cfg(), at(0));
    net.settle(at(0));
    net.assert_same_head(g, "a", "b");
    assert!(net.node("b").got.contains(&Inbound::Committed { count: 4 }));

    net.node("a").action(g, 10);
    net.node("a").syncer.notify_local_change(g, at(1));
    net.settle(at(1));
    net.assert_same_head(g, "a", "b");
    assert_eq!(net.node("b").polls_sent(), 0);
}

#[test]
fn push_from_a_peer_we_did_not_subscribe_to_is_ignored() {
    let mut a = Node::new("a");
    let g = a.new_graph();
    a.action(g, 1);
    let mut c = Node::new("c");
    c.syncer.push_subscribe(&"a", g, push_cfg(), at(0)).unwrap();
    let (ob, ..) = send_push_subscribe(&mut c, at(0));
    let subscribe = c.out[..ob.len()].to_vec();
    assert!(matches!(
        a.handle_incoming("c", &subscribe, at(0)).unwrap(),
        Inbound::Reply { .. }
    ));
    let push = a.next_outbound(at(0)).unwrap().expect("a push is due");
    assert_eq!(push.kind(), OutboundKind::Push);
    let push = a.out[..push.len()].to_vec();

    let mut b = Node::new("b");
    assert_eq!(
        b.handle_incoming("a", &push, at(0)).unwrap(),
        Inbound::Ignored(IgnoreReason::NotSubscribed)
    );
    assert!(b.head(g).is_none());
    // The subscriber takes it, even before its subscribe's reply arrives.
    assert_eq!(
        c.handle_incoming("a", &push, at(0)).unwrap(),
        Inbound::Committed { count: 2 }
    );
}

#[test]
fn lost_push_is_recovered_by_a_poll() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 3);
    push_subscribe(&mut net, "b", "a", g, push_cfg(), at(0));
    net.settle(at(0));
    // A first poll, so b's cache of a no longer asks for a reset.
    net.node("b").syncer.sync_now(&"a", g, at(0)).unwrap();
    net.settle(at(0));

    // The push of command 10 goes out but never arrives.
    net.node("a").action(g, 10);
    net.node("a").syncer.notify_local_change(g, at(1));
    let lost = net.node("a").next_outbound(at(1)).unwrap().expect("a push");
    assert_eq!(lost.kind(), OutboundKind::Push);

    // The next push builds on it, so the subscriber cannot apply it.
    net.node("a").action(g, 11);
    net.node("a").syncer.notify_local_change(g, at(2));
    let next = net.node("a").next_outbound(at(2)).unwrap().expect("a push");
    let next = net.node("a").out[..next.len()].to_vec();
    assert!(matches!(
        net.node("b").handle_incoming("a", &next, at(2)),
        Err(SyncerError::Client(ClientError::NoSuchParent(_)))
    ));

    // The missing parent makes it poll a, asking for a reset, and catch
    // up; a forgets what it pushed.
    net.settle(at(2));
    net.assert_same_head(g, "a", "b");
    assert_eq!(net.node("b").polls_sent(), 2);
    let before = net.node("a").pushed.len();
    net.node("a").action(g, 12);
    net.node("a").syncer.notify_local_change(g, at(3));
    net.settle(at(3));
    net.assert_same_head(g, "a", "b");
    assert!(net.node("a").pushed.len() - before > 1);
}

#[test]
fn pushed_commands_are_not_pushed_back() {
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 3);
    push_subscribe(&mut net, "b", "a", g, push_cfg(), at(0));
    net.settle(at(0));
    push_subscribe(&mut net, "a", "b", g, push_cfg(), at(1));
    net.settle(at(1));
    assert!(net.node("b").pushed.is_empty());

    net.node("a").action(g, 10);
    net.node("a").syncer.notify_local_change(g, at(2));
    net.settle(at(2));
    net.assert_same_head(g, "a", "b");
    assert!(net.node("b").pushed.is_empty(), "b pushed a's command back");
}

#[test]
fn pushed_commands_are_pushed_on_to_our_subscribers() {
    let mut net = Net::new(&["a", "b", "c"]);
    let g = seeded(&mut net, "a", 3);
    push_subscribe(&mut net, "b", "a", g, push_cfg(), at(0));
    net.settle(at(0));
    push_subscribe(&mut net, "c", "b", g, push_cfg(), at(1));
    net.settle(at(1));
    net.assert_same_head(g, "a", "c");

    net.node("a").action(g, 10);
    net.node("a").syncer.notify_local_change(g, at(2));
    net.settle(at(2));
    net.assert_same_head(g, "a", "c");
}

/// `requester` sends `responder` the poll due now and returns it with its
/// bytes.
fn send_poll<S, P>(requester: &mut Node<S, P>, now: Ticks) -> (Outbound<Peer>, Vec<u8>)
where
    S: SyncSlots<Peer = Peer, Instant = Ticks>,
    P: ReplySessions<Peer = Peer, Instant = Ticks>,
{
    let ob = requester
        .next_outbound(now)
        .unwrap()
        .expect("a poll is due");
    assert_eq!(ob.kind(), OutboundKind::PollRequest);
    let bytes = requester.out[..ob.len()].to_vec();
    (ob, bytes)
}

/// The reply in `out` and whether more follow it.
fn reply_of<S, P>(node: &Node<S, P>, inbound: Inbound) -> (Vec<u8>, Option<MoreReplies>)
where
    S: SyncSlots<Peer = Peer, Instant = Ticks>,
    P: ReplySessions<Peer = Peer, Instant = Ticks>,
{
    let Inbound::Reply { len, more } = inbound else {
        panic!("expected a reply, got {inbound:?}");
    };
    (node.out[..len].to_vec(), more)
}

#[test]
fn poll_answer_streams_to_the_end() {
    let mut a = Node::new("a");
    let g = a.new_graph();
    a.action(g, 1);
    a.action(g, 2);
    let mut b = Node::new("b");
    b.syncer.sync_now(&"a", g, at(0)).unwrap();
    let (ob, request) = send_poll(&mut b, at(0));

    let inbound = a.handle_incoming("b", &request, at(0)).unwrap();
    let (reply, more) = reply_of(&a, inbound);
    let more = more.expect("a SyncEnd follows the commands");
    assert_eq!(
        b.handle_reply(ob.token(), &reply, at(5)).unwrap(),
        Inbound::Committed { count: 3 }
    );
    assert!(b.syncer.awaits_reply(&ob.token()));
    // The reply timeout restarts with each reply.
    assert_eq!(b.syncer.next_deadline(), Some(at(35)));

    let inbound = a.next_reply("b", more, at(0)).unwrap();
    let (end, more_after_end) = reply_of(&a, inbound);
    assert!(more_after_end.is_none());
    assert_eq!(
        b.handle_reply(ob.token(), &end, at(5)).unwrap(),
        Inbound::Handled
    );
    assert!(!b.syncer.awaits_reply(&ob.token()));
    assert_eq!(b.head(g), a.head(g));
    // The answer is over.
    assert_eq!(
        a.next_reply("b", more, at(0)).unwrap(),
        Inbound::Ignored(IgnoreReason::StaleToken)
    );
}

#[test]
fn later_poll_replaces_answer_in_progress() {
    let mut a = Node::new("a");
    let g = a.new_graph();
    a.action(g, 1);
    let mut b = Node::new("b");
    b.syncer.sync_now(&"a", g, at(0)).unwrap();
    let (first, request) = send_poll(&mut b, at(0));
    let inbound = a.handle_incoming("b", &request, at(0)).unwrap();
    let (_, first_more) = reply_of(&a, inbound);
    let first_more = first_more.expect("more follow");

    // "b" gives up on the first poll and asks again.
    b.syncer.fail(first.token(), at(0));
    b.syncer.sync_now(&"a", g, at(0)).unwrap();
    let (_, request) = send_poll(&mut b, at(0));
    let inbound = a.handle_incoming("b", &request, at(0)).unwrap();
    let (_, second_more) = reply_of(&a, inbound);
    let second_more = second_more.expect("more follow");

    assert_eq!(
        a.next_reply("b", first_more, at(0)).unwrap(),
        Inbound::Ignored(IgnoreReason::StaleToken)
    );
    assert!(matches!(
        a.next_reply("b", second_more, at(0)).unwrap(),
        Inbound::Reply { more: None, .. }
    ));
}

#[test]
fn full_reply_sessions_refuse_polls() {
    type OneReply = FixedReplySessions<Peer, Ticks, 1>;
    let mut a: Node<HeapSlots<Peer, Ticks>, OneReply> =
        Node::with_syncer("a", Syncer::new_in(HeapSlots::new(), OneReply::new()));
    let g = a.new_graph();
    a.action(g, 1);

    // "c" holds the only reply session.
    let mut c = Node::new("c");
    c.syncer.sync_now(&"a", g, at(0)).unwrap();
    let (_, request) = send_poll(&mut c, at(0));
    let inbound = a.handle_incoming("c", &request, at(0)).unwrap();
    assert!(reply_of(&a, inbound).1.is_some());

    let mut b = Node::new("b");
    b.syncer
        .add_peer("a", g, PeerConfig::periodic(secs(60)), at(0))
        .unwrap();
    let (ob, request) = send_poll(&mut b, at(0));
    let inbound = a.handle_incoming("b", &request, at(0)).unwrap();
    let (refusal, more) = reply_of(&a, inbound);
    assert!(more.is_none());
    assert_eq!(
        b.handle_reply(ob.token(), &refusal, at(0)).unwrap(),
        Inbound::Handled
    );
    // The refusal fails the poll, which backs off.
    assert!(!b.syncer.awaits_reply(&ob.token()));
    assert_eq!(b.syncer.next_deadline(), Some(at(1)));
    assert!(b.head(g).is_none());
}

#[test]
fn abandoning_an_answer_frees_its_session() {
    type OneReply = FixedReplySessions<Peer, Ticks, 1>;
    let mut a: Node<HeapSlots<Peer, Ticks>, OneReply> =
        Node::with_syncer("a", Syncer::new_in(HeapSlots::new(), OneReply::new()));
    let g = a.new_graph();
    a.action(g, 1);

    // "c" holds the only reply session, then polls again.
    let mut c = Node::new("c");
    c.syncer.sync_now(&"a", g, at(0)).unwrap();
    let (_, request) = send_poll(&mut c, at(0));
    let inbound = a.handle_incoming("c", &request, at(0)).unwrap();
    let old = reply_of(&a, inbound).1.expect("more follow");
    let inbound = a.handle_incoming("c", &request, at(0)).unwrap();
    let new = reply_of(&a, inbound).1.expect("more follow");

    // Abandoning the replaced answer leaves the later one going.
    a.syncer.abandon_reply(&"c", old);
    let mut b = Node::new("b");
    b.syncer.sync_now(&"a", g, at(0)).unwrap();
    let (_, request) = send_poll(&mut b, at(0));
    let inbound = a.handle_incoming("b", &request, at(0)).unwrap();
    assert!(reply_of(&a, inbound).1.is_none(), "still full");

    // Abandoning the current answer frees the session for "b".
    a.syncer.abandon_reply(&"c", new);
    assert_eq!(
        a.next_reply("c", new, at(0)).unwrap(),
        Inbound::Ignored(IgnoreReason::StaleToken)
    );
    let inbound = a.handle_incoming("b", &request, at(0)).unwrap();
    assert!(reply_of(&a, inbound).1.is_some());
}

#[test]
fn idle_answer_expires_after_the_reply_timeout() {
    let mut a = Node::new("a");
    let g = a.new_graph();
    a.action(g, 1);
    let mut b = Node::new("b");

    // Asked for within the reply timeout, the answer goes on.
    b.syncer.sync_now(&"a", g, at(0)).unwrap();
    let (ob, request) = send_poll(&mut b, at(0));
    let inbound = a.handle_incoming("b", &request, at(0)).unwrap();
    let more = reply_of(&a, inbound).1.expect("more follow");
    assert!(matches!(
        a.next_reply("b", more, at(29)).unwrap(),
        Inbound::Reply { .. }
    ));

    // Left longer, it is dropped.
    b.syncer.fail(ob.token(), at(29));
    b.syncer.sync_now(&"a", g, at(29)).unwrap();
    let (_, request) = send_poll(&mut b, at(29));
    let inbound = a.handle_incoming("b", &request, at(29)).unwrap();
    let more = reply_of(&a, inbound).1.expect("more follow");
    assert_eq!(
        a.next_reply("b", more, at(59)).unwrap(),
        Inbound::Ignored(IgnoreReason::StaleToken)
    );
}

#[test]
fn idle_answers_make_room_for_new_polls() {
    type OneReply = FixedReplySessions<Peer, Ticks, 1>;
    let mut a: Node<HeapSlots<Peer, Ticks>, OneReply> =
        Node::with_syncer("a", Syncer::new_in(HeapSlots::new(), OneReply::new()));
    let g = a.new_graph();
    a.action(g, 1);

    // "c" holds the only reply session and stops asking for replies.
    let mut c = Node::new("c");
    c.syncer.sync_now(&"a", g, at(0)).unwrap();
    let (_, request) = send_poll(&mut c, at(0));
    let inbound = a.handle_incoming("c", &request, at(0)).unwrap();
    let more = reply_of(&a, inbound).1.expect("more follow");

    let mut b = Node::new("b");
    b.syncer.sync_now(&"a", g, at(0)).unwrap();
    let (_, request) = send_poll(&mut b, at(0));
    let inbound = a.handle_incoming("b", &request, at(29)).unwrap();
    assert!(reply_of(&a, inbound).1.is_none(), "still full");
    let inbound = a.handle_incoming("b", &request, at(30)).unwrap();
    assert!(reply_of(&a, inbound).1.is_some());
    assert_eq!(
        a.next_reply("c", more, at(30)).unwrap(),
        Inbound::Ignored(IgnoreReason::StaleToken)
    );
}

#[test]
fn removing_a_peer_ends_its_answer() {
    let mut a = Node::new("a");
    let g = a.new_graph();
    a.action(g, 1);
    let mut b = Node::new("b");
    b.syncer.sync_now(&"a", g, at(0)).unwrap();
    let (_, request) = send_poll(&mut b, at(0));
    let inbound = a.handle_incoming("b", &request, at(0)).unwrap();
    let more = reply_of(&a, inbound).1.expect("more follow");
    a.syncer.remove_peer(&"b", g);
    assert_eq!(
        a.next_reply("b", more, at(0)).unwrap(),
        Inbound::Ignored(IgnoreReason::StaleToken)
    );
}

#[test]
fn budget_streams_a_catch_up_in_one_poll() {
    let mut net = Net::new(&["a", "b", "c"]);
    let g = seeded(&mut net, "a", 300);
    // "b" asks for one reply per poll, "c" for as many as it takes.
    net.node("b")
        .syncer
        .add_peer("a", g, PeerConfig::immediate(), at(0))
        .unwrap();
    net.node("c")
        .syncer
        .add_peer(
            "a",
            g,
            PeerConfig::immediate().with_max_bytes(u64::MAX),
            at(0),
        )
        .unwrap();
    net.settle(at(0));
    net.assert_same_head(g, "a", "b");
    net.assert_same_head(g, "a", "c");
    assert!(net.node("b").polls_sent() > 1);
    assert_eq!(net.node("c").polls_sent(), 1);
}

#[test]
fn budget_overrun_polls_again_at_once() {
    // Measure the replies an unlimited budget gets.
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 300);
    net.node("b")
        .syncer
        .add_peer(
            "a",
            g,
            PeerConfig::immediate().with_max_bytes(u64::MAX),
            at(0),
        )
        .unwrap();
    net.settle(at(0));
    let lens: Vec<usize> = net
        .node("a")
        .got
        .iter()
        .filter_map(|inbound| match inbound {
            Inbound::Reply { len, more: Some(_) } => Some(*len),
            _ => None,
        })
        .collect();
    assert_eq!(lens.len(), 4, "three full replies, one partial");

    // Room for two replies a poll: the first poll stops short of the
    // third, and the next, due at once, brings the rest.
    let mut net = Net::new(&["a", "b"]);
    let g = seeded(&mut net, "a", 300);
    // The random session id's encoding varies a few bytes in length; the
    // slack covers that and is far short of a third reply.
    let budget = (lens[0] + lens[1] + 64) as u64;
    net.node("b")
        .syncer
        .add_peer(
            "a",
            g,
            PeerConfig::immediate().with_max_bytes(budget),
            at(0),
        )
        .unwrap();
    net.settle(at(0));
    net.assert_same_head(g, "a", "b");
    assert_eq!(net.node("b").polls_sent(), 2);
}

/// `request`, a poll, asking for `budget` bytes instead.
fn with_max_bytes(request: &[u8], budget: u64) -> Vec<u8> {
    use crate::sync::{SyncRequestMessage, wire::SyncType};
    let mut poll: SyncType = postcard::from_bytes(request).unwrap();
    let SyncType::Poll {
        request: SyncRequestMessage::SyncRequest { max_bytes, .. },
    } = &mut poll
    else {
        panic!("expected a sync request");
    };
    *max_bytes = budget;
    let mut buf = vec![0u8; MAX_SYNC_MESSAGE_SIZE];
    let len = postcard::to_slice(&poll, &mut buf).unwrap().len();
    buf.truncate(len);
    buf
}

#[test]
fn replies_past_the_budget_fail_the_poll() {
    let mut a = Node::new("a");
    let g = a.new_graph();
    for i in 1..=300 {
        a.action(g, i);
    }
    let mut b = Node::new("b");
    b.syncer
        .add_peer("a", g, PeerConfig::immediate(), at(0))
        .unwrap();
    let (ob, request) = send_poll(&mut b, at(0));
    // "b" asks for one reply; "a" answers as if asked for all.
    let request = with_max_bytes(&request, u64::MAX);
    let inbound = a.handle_incoming("b", &request, at(0)).unwrap();
    let (first, more) = reply_of(&a, inbound);
    assert!(matches!(
        b.handle_reply(ob.token(), &first, at(0)),
        Ok(Inbound::Committed { .. })
    ));
    let inbound = a
        .next_reply("b", more.expect("more follow"), at(0))
        .unwrap();
    let (second, _) = reply_of(&a, inbound);
    assert!(matches!(
        b.handle_reply(ob.token(), &second, at(0)),
        Err(SyncerError::Sync(SyncError::OverBudget))
    ));
    assert!(!b.syncer.awaits_reply(&ob.token()));
    assert_eq!(b.syncer.next_deadline(), Some(at(1)));
}
