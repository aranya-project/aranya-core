//! A minimal TCP syncer implementation.
//!
//! This is a simple and minimal example of syncer implementation. It does not represent best
//! practice and omits encryption and authorization.
//!
//! Each connection carries one message from the peer that opened it,
//! prefixed with its return address, and then its replies, if it expects
//! any: a poll is answered with as many as its budget allows. Every message
//! is a frame: its length as a little-endian `u32`, then its bytes.

#![warn(missing_docs)]

use std::{
    io::{ErrorKind, Read as _, Write as _},
    net::{SocketAddr, TcpListener, TcpStream},
    ops::DerefMut as _,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, bail};
use aranya_crypto::Rng;
use aranya_runtime::{
    ClientState, Inbound, LibcSpill, Limits, MAX_SYNC_MESSAGE_SIZE, MoreReplies, PushConfig,
    RuntimeBuffers, SyncContext, SyncError, SyncIncoming,
    policy::{PolicyStore, Sink},
    storage::{GraphId, StorageProvider},
};
use buggy::BugExt as _;
use tracing::error;

/// Runs polls, push subscriptions in both directions, and the peer caches
/// every message type shares.
type Poller = aranya_runtime::Syncer<SocketAddr, Instant>;

/// Runs a server listening for sync requests from other peers.
pub fn run_syncer<PS, SP, S>(
    syncer: Arc<Mutex<Syncer<PS, SP, S>>>,
    server: TcpListener,
    receiver: mpsc::Receiver<GraphId>,
) where
    PS: PolicyStore,
    SP: StorageProvider,
    S: Sink<<PS as PolicyStore>::Effect>,
    Syncer<PS, SP, S>: Send,
{
    std::thread::scope(|s| {
        let syncer = &syncer;
        s.spawn(move || {
            while let Ok(graph_id) = receiver.recv() {
                if let Err(e) = syncer.lock().expect("poisoned").send_push(graph_id) {
                    error!(cause = ?e, "send push error");
                }
            }
        });
        while let Ok((stream, addr)) = server.accept() {
            if let Err(e) = handle_request(stream, addr, Arc::clone(syncer)) {
                error!(cause = ?e, "sync error");
            }
        }
    });
}

fn handle_request<PS, SP, S>(
    mut stream: TcpStream,
    _addr: SocketAddr,
    syncer: Arc<Mutex<Syncer<PS, SP, S>>>,
) -> Result<()>
where
    PS: PolicyStore,
    SP: StorageProvider,
    S: Sink<<PS as PolicyStore>::Effect>,
{
    set_timeouts(&stream)?;
    let Some(req) = read_frame(&mut stream, MAX_REQUEST_SIZE)? else {
        bail!("connection closed before a request");
    };
    let (peer_address, req) = postcard::take_from_bytes::<SocketAddr>(&req)?;
    let mut buffer = vec![0u8; MAX_SYNC_MESSAGE_SIZE];
    let mut inbound = syncer
        .lock()
        .expect("poisoned")
        .dispatch(peer_address, req, &mut buffer)?;
    // The lock is not held while a reply is written.
    while let Inbound::Reply { len, more } = inbound {
        if let Err(err) = write_frame(&mut stream, &[&buffer[..len]]) {
            if let Some(more) = more {
                syncer
                    .lock()
                    .expect("poisoned")
                    .abandon_reply(peer_address, more);
            }
            return Err(err);
        }
        let Some(more) = more else {
            break;
        };
        inbound = syncer
            .lock()
            .expect("poisoned")
            .next_reply(peer_address, more, &mut buffer)?;
    }
    Ok(())
}

/// What one run of [`Syncer::drive`] did.
#[derive(Default)]
struct Driven {
    /// Commands committed from replies.
    committed: usize,
    /// A peer refused our push subscribe.
    refused: bool,
}

/// A TCP syncer client
pub struct Syncer<PS, SP, S>
where
    PS: PolicyStore,
    SP: StorageProvider,
    S: Sink<<PS as PolicyStore>::Effect>,
{
    poller: Poller,
    sender: mpsc::Sender<GraphId>,
    client_state: Arc<Mutex<ClientState<PS, SP>>>,
    sink: Arc<Mutex<S>>,
    return_address: Vec<u8>,
    rt_buffers: RuntimeBuffers<SP::Segment>,
    /// Directory where braid/convergence spill files are created.
    spill_dir: std::path::PathBuf,
}

impl<PS, SP, S> Syncer<PS, SP, S>
where
    PS: PolicyStore,
    SP: StorageProvider,
    S: Sink<<PS as PolicyStore>::Effect>,
{
    /// Create a sync client with the given certificate chain.
    ///
    /// `spill_dir` is the directory where braid/convergence spill files
    /// are created when in-memory capacity overflows.
    pub fn new(
        client_state: Arc<Mutex<ClientState<PS, SP>>>,
        sink: Arc<Mutex<S>>,
        sender: mpsc::Sender<GraphId>,
        return_address: SocketAddr,
        spill_dir: &std::path::Path,
    ) -> Result<Self> {
        let return_address = postcard::to_allocvec(&return_address)?;
        Ok(Self {
            // `sync` reports a failure to its caller rather than retrying.
            poller: Poller::with_limits(Limits::builder().max_one_shot_retries(0).build()),
            sender,
            client_state,
            sink,
            return_address,
            rt_buffers: RuntimeBuffers::new(),
            spill_dir: spill_dir.to_path_buf(),
        })
    }

    /// Sync the specified graph with a peer at the given address, polling
    /// until the peer has nothing more to send. Returns the number of
    /// commands added.
    ///
    /// The sync will update your storage, not the peer's.
    pub fn sync(
        &mut self,
        client: &mut ClientState<PS, SP>,
        peer_address: SocketAddr,
        sink: &mut S,
        graph_id: GraphId,
    ) -> Result<usize> {
        self.poller
            .sync_now(&peer_address, graph_id, Instant::now())?;
        let received = self.drive(client, sink)?.committed;
        if received > 0 {
            self.push(graph_id)?;
        }
        Ok(received)
    }

    /// Subscribe the specified graph to a peer at the given address.
    ///
    /// This will tell the peer to send new commands to us for
    /// `remain_open` seconds, up to `max_bytes` bytes. The subscription is
    /// renewed whenever this syncer sends after half of `remain_open` has
    /// passed.
    pub fn subscribe(
        &mut self,
        client: &mut ClientState<PS, SP>,
        graph_id: GraphId,
        remain_open: u64,
        max_bytes: u64,
        peer_addr: SocketAddr,
    ) -> Result<()> {
        let cfg = PushConfig {
            duration: Duration::from_secs(remain_open),
            max_bytes,
        };
        self.poller
            .push_subscribe(&peer_addr, graph_id, cfg, Instant::now())?;
        let sink = Arc::clone(&self.sink);
        let mut sink = sink.lock().expect("poisoned");
        if self.drive(client, sink.deref_mut())?.refused {
            bail!("{peer_addr} refused the push subscription");
        }
        Ok(())
    }

    /// Unsubscribe the specified graph to a peer at the given address.
    pub fn unsubscribe(&mut self, graph_id: GraphId, peer_addr: SocketAddr) -> Result<()> {
        self.poller
            .push_unsubscribe(&peer_addr, graph_id, Instant::now())?;
        let (client, sink) = (Arc::clone(&self.client_state), Arc::clone(&self.sink));
        let mut client = client.lock().expect("poisoned");
        let mut sink = sink.lock().expect("poisoned");
        self.drive(client.deref_mut(), sink.deref_mut())?;
        Ok(())
    }

    /// Dispatch handles the sync request based on the sync type of the request
    /// and write the response to target. An [`Inbound::Reply`] says to send
    /// `target[..len]`, and with `more`, to call
    /// [`next_reply`](Self::next_reply) for the next.
    pub fn dispatch(
        &mut self,
        peer_address: SocketAddr,
        data: &[u8],
        target: &mut [u8],
    ) -> Result<Inbound> {
        // A subscriber is due a push at once, a committed push may be due to
        // our own subscribers, and a push that could not be applied makes a
        // poll due.
        let wakes = match SyncIncoming::decode(data)? {
            SyncIncoming::Subscribe(sub) => Some(sub.graph_id()),
            SyncIncoming::Push(push) => Some(push.graph_id()),
            SyncIncoming::Poll(_) | SyncIncoming::Unsubscribe(_) | SyncIncoming::Hello(_) => None,
        };
        let inbound = {
            let mut client = self.client_state.lock().expect("poisoned");
            let mut sink = self.sink.lock().expect("poisoned");
            let spill_dir = self.spill_dir.as_path();
            let mut cx = SyncContext {
                client: &mut client,
                sink: sink.deref_mut(),
                buffers: &mut self.rt_buffers,
                rng: &Rng,
                make_spill: || LibcSpill::new(spill_dir),
            };
            self.poller
                .handle_incoming(peer_address, data, Instant::now(), &mut cx, target)
        };
        if let Some(graph_id) = wakes {
            self.push(graph_id)?;
        }
        Ok(inbound?)
    }

    /// Writes the next reply to `peer_address`'s poll into `target`, after
    /// [`dispatch`](Self::dispatch) or an earlier call said more follow.
    pub fn next_reply(
        &mut self,
        peer_address: SocketAddr,
        more: MoreReplies,
        target: &mut [u8],
    ) -> Result<Inbound> {
        let mut client = self.client_state.lock().expect("poisoned");
        let mut sink = self.sink.lock().expect("poisoned");
        let spill_dir = self.spill_dir.as_path();
        let mut cx = SyncContext {
            client: &mut client,
            sink: sink.deref_mut(),
            buffers: &mut self.rt_buffers,
            rng: &Rng,
            make_spill: || LibcSpill::new(spill_dir),
        };
        Ok(self
            .poller
            .next_reply(&peer_address, more, Instant::now(), &mut cx, target)?)
    }

    /// Ends `peer_address`'s poll answer that `more` names without sending
    /// the rest, as when its connection fails.
    pub fn abandon_reply(&mut self, peer_address: SocketAddr, more: MoreReplies) {
        self.poller.abandon_reply(&peer_address, more);
    }

    /// Notes that `graph_id` changed and sends what is due, pushes to
    /// subscribers among it.
    fn send_push(&mut self, graph_id: GraphId) -> Result<()> {
        self.poller.notify_local_change(graph_id, Instant::now());
        let (client, sink) = (Arc::clone(&self.client_state), Arc::clone(&self.sink));
        let mut client = client.lock().expect("poisoned");
        let mut sink = sink.lock().expect("poisoned");
        self.drive(client.deref_mut(), sink.deref_mut())?;
        Ok(())
    }

    /// Sends every message due now, handing each reply back to the poller.
    /// A message that cannot be sent, or whose reply cannot be applied, is
    /// reported to the poller and the rest still go out. The first failed
    /// request or reply is returned once nothing more is due.
    fn drive(&mut self, client: &mut ClientState<PS, SP>, sink: &mut S) -> Result<Driven> {
        let spill_dir = self.spill_dir.as_path();
        let make_spill = || LibcSpill::new(spill_dir);
        let mut buffer = vec![0u8; MAX_SYNC_MESSAGE_SIZE];
        let mut driven = Driven::default();
        let mut first_err = None;
        let mut cx = SyncContext {
            client,
            sink,
            buffers: &mut self.rt_buffers,
            rng: &Rng,
            make_spill,
        };
        while let Some(outbound) =
            self.poller
                .next_outbound(Instant::now(), &mut cx, &mut buffer)?
        {
            let message = &buffer[..outbound.len()];
            if !outbound.expects_reply() {
                if let Err(err) = send(*outbound.peer(), &self.return_address, message) {
                    error!(cause = ?err, peer = %outbound.peer(), "send error");
                    self.poller.fail(outbound.into_token(), Instant::now());
                }
                continue;
            }
            let token = outbound.into_token();
            let peer = *token.peer();
            let mut stream = match request(peer, &self.return_address, message) {
                Ok(stream) => stream,
                Err(err) => {
                    error!(cause = ?err, %peer, "request error");
                    self.poller.fail(token, Instant::now());
                    first_err.get_or_insert(err);
                    continue;
                }
            };
            // A poll is answered with replies until the syncer has its
            // last; anything else with one.
            loop {
                let reply = match read_reply(&mut stream, peer) {
                    Ok(reply) => reply,
                    Err(err) => {
                        error!(cause = ?err, %peer, "request error");
                        self.poller.fail(token, Instant::now());
                        first_err.get_or_insert(err);
                        break;
                    }
                };
                match self
                    .poller
                    .handle_reply(token.clone(), &reply, Instant::now(), &mut cx)
                {
                    Ok(Inbound::Committed { count }) => {
                        driven.committed = driven
                            .committed
                            .checked_add(count)
                            .assume("must not overflow")?;
                    }
                    Ok(Inbound::Refused) => driven.refused = true,
                    Ok(_) => {}
                    Err(err) => {
                        error!(cause = ?err, %peer, "reply error");
                        first_err.get_or_insert(err.into());
                    }
                }
                if !self.poller.awaits_reply(&token) {
                    break;
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(driven),
        }
    }

    /// pushes commands to all subscribed peers.
    pub fn push(&mut self, graph_id: GraphId) -> Result<(), SyncError> {
        if let Err(e) = self.sender.send(graph_id) {
            error!(cause = ?e, "push error");
        }
        Ok(())
    }
}

/// The largest request frame: a message and the return address before it.
const MAX_REQUEST_SIZE: usize = MAX_SYNC_MESSAGE_SIZE + 64;

/// Writes one frame holding `parts` back to back.
fn write_frame(stream: &mut TcpStream, parts: &[&[u8]]) -> Result<()> {
    let len = parts
        .iter()
        .try_fold(0usize, |len, part| len.checked_add(part.len()))
        .assume("frame length must not overflow")?;
    let len = u32::try_from(len)?;
    stream.write_all(&len.to_le_bytes())?;
    for part in parts {
        stream.write_all(part)?;
    }
    Ok(())
}

/// Reads one frame of at most `max` bytes. Returns `None` if the peer
/// closed the connection before a frame began.
fn read_frame(stream: &mut TcpStream, max: usize) -> Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match stream.read_exact(&mut len) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let len = usize::try_from(u32::from_le_bytes(len))?;
    if len > max {
        bail!("frame of {len} bytes exceeds {max}");
    }
    let mut frame = vec![0u8; len];
    stream.read_exact(&mut frame)?;
    Ok(Some(frame))
}

/// Sends `message` to `peer` without waiting for a reply.
fn send(peer: SocketAddr, return_address: &[u8], message: &[u8]) -> Result<()> {
    let mut stream = TcpStream::connect(peer)?;
    set_timeouts(&stream)?;
    write_frame(&mut stream, &[return_address, message])
}

/// How long a connection waits for each read or write. The push thread
/// makes requests while holding the syncer's lock, so two peers waiting on
/// each other give up rather than deadlock, and the server answers one
/// connection at a time, so a peer that stops reading or writing cannot
/// stall it.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Bounds each read and write on `stream` by [`IO_TIMEOUT`].
fn set_timeouts(stream: &TcpStream) -> Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    Ok(())
}

/// Sends `message` to `peer` and returns the connection its replies
/// arrive on.
fn request(peer: SocketAddr, return_address: &[u8], message: &[u8]) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(peer)?;
    set_timeouts(&stream)?;
    write_frame(&mut stream, &[return_address, message])?;
    Ok(stream)
}

/// Reads the next reply from `peer` on `stream`.
fn read_reply(stream: &mut TcpStream, peer: SocketAddr) -> Result<Vec<u8>> {
    read_frame(stream, MAX_SYNC_MESSAGE_SIZE)?
        .ok_or_else(|| anyhow!("{peer} closed the connection before its last reply"))
}
