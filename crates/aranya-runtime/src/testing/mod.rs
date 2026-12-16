//! Runtime testing support.

#![cfg(any(test, feature = "testing"))]

pub mod braid;
pub mod dsl;
pub mod protocol;
pub mod vm;

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString as _},
    vec,
    vec::Vec,
};
use core::cell::RefCell;

use aranya_crypto::Rng;
use buggy::Bug;

use crate::{
    ClientState, CmdId, GraphId, MAX_SYNC_MESSAGE_SIZE, MemSpill, RuntimeBuffers, StorageError,
    StorageProvider, SyncError, mem_spill,
    policy::{PolicyStore, Sink},
    sync::{Inbound, PeerConfig, SyncContext, Syncer, SyncerError, Ticks},
};

/// The clock for [`pull_in_process`]. It never advances: every pull is due at
/// once, and nothing times out.
pub const IN_PROCESS_NOW: Ticks = Ticks::ZERO;

/// One side of a [`pull_in_process`]: a peer id, its syncer, and its client.
pub type Side<'a, A, PS, SP> = (A, &'a mut Syncer<A, Ticks>, &'a mut ClientState<PS, SP>);

/// `requester` pulls `graph_id` from `responder` within one process: each
/// request goes straight to the responder's syncer and the reply straight
/// back, until the responder has nothing more to send or `max_exchanges`
/// have run. `on_request` sees each encoded request.
///
/// Both syncers keep their caches for the pair, so later pulls in either
/// direction build on this one. Returns the number of commands committed.
pub fn pull_in_process<A, PS, SP, K>(
    graph_id: GraphId,
    requester: Side<'_, A, PS, SP>,
    responder: Side<'_, A, PS, SP>,
    sink: &mut K,
    buffers: &mut RuntimeBuffers<SP::Segment>,
    max_exchanges: u64,
    on_request: impl FnMut(&[u8]),
) -> Result<usize, SyncerError>
where
    A: Clone + Ord,
    PS: PolicyStore,
    SP: StorageProvider,
    K: Sink<PS::Effect>,
{
    let mut held = Vec::new();
    let received = pull_at(
        IN_PROCESS_NOW,
        graph_id,
        requester,
        responder,
        sink,
        buffers,
        max_exchanges,
        on_request,
        &mut held,
    )?;
    if !held.is_empty() {
        return Err(bug("only the responder is due"));
    }
    Ok(received)
}

/// [`pull_in_process`] at `now`. Messages without replies that come due
/// meanwhile, such as hellos announcing what the pull committed, are
/// pushed onto `held` for [`settle`] to deliver.
#[allow(clippy::too_many_arguments)]
pub fn pull_at<A, PS, SP, K>(
    now: Ticks,
    graph_id: GraphId,
    (requester, request_syncer, request_client): Side<'_, A, PS, SP>,
    (responder, response_syncer, response_client): Side<'_, A, PS, SP>,
    sink: &mut K,
    buffers: &mut RuntimeBuffers<SP::Segment>,
    max_exchanges: u64,
    mut on_request: impl FnMut(&[u8]),
    held: &mut Vec<Held<A>>,
) -> Result<usize, SyncerError>
where
    A: Clone + Ord,
    PS: PolicyStore,
    SP: StorageProvider,
    K: Sink<PS::Effect>,
{
    let (mut request, mut reply) = (
        vec![0u8; MAX_SYNC_MESSAGE_SIZE],
        vec![0u8; MAX_SYNC_MESSAGE_SIZE],
    );

    request_syncer.sync_now(&responder, graph_id, now)?;

    let mut received = 0usize;
    let mut exchanges = 0;
    while exchanges < max_exchanges {
        let cx = &mut context(request_client, sink, buffers);
        let Some(outbound) = request_syncer.next_outbound(now, cx, &mut request)? else {
            break;
        };
        let request = request
            .get(..outbound.len())
            .ok_or_else(|| bug("request fits its buffer"))?;
        if !outbound.expects_reply() {
            held.push(Held {
                from: requester.clone(),
                to: outbound.peer().clone(),
                bytes: request.to_vec(),
            });
            continue;
        }
        if *outbound.peer() != responder {
            return Err(bug("only the responder is due"));
        }
        exchanges = exchanges.saturating_add(1);
        on_request(request);

        let cx = &mut context(response_client, sink, buffers);
        let mut inbound =
            response_syncer.handle_incoming(requester.clone(), request, now, cx, &mut reply)?;
        let token = outbound.into_token();
        loop {
            let Inbound::Reply { len, more } = inbound else {
                return Err(bug("a poll is answered"));
            };
            let bytes = reply
                .get(..len)
                .ok_or_else(|| bug("reply fits its buffer"))?;
            let cx = &mut context(request_client, sink, buffers);
            if let Inbound::Committed { count } =
                request_syncer.handle_reply(token.clone(), bytes, now, cx)?
            {
                received = received
                    .checked_add(count)
                    .ok_or_else(|| bug("count fits"))?;
            }
            let Some(more) = more else {
                break;
            };
            let cx = &mut context(response_client, sink, buffers);
            inbound = response_syncer.next_reply(&requester, more, now, cx, &mut reply)?;
        }
    }
    // Leave nothing due, so a pull cut short by `max_exchanges` does not
    // resume in a later pull with another peer. Keep polling on hello.
    let sync_on_hello = request_syncer
        .peers()
        .any(|(id, peer, cfg)| id == graph_id && *peer == responder && cfg.sync_on_hello);
    let cfg = PeerConfig {
        sync_on_hello,
        ..PeerConfig::default()
    };
    request_syncer.add_peer(responder, graph_id, cfg, now)?;
    Ok(received)
}

/// A message without a reply, held for delivery.
#[derive(Debug)]
pub struct Held<A> {
    from: A,
    to: A,
    bytes: Vec<u8>,
}

/// Delivers `held`, then every message due at `now` between `syncers`,
/// polls with their replies, until nothing is due.
pub fn settle<A, PS, SP, K>(
    clients: &BTreeMap<A, RefCell<ClientState<PS, SP>>>,
    syncers: &BTreeMap<A, RefCell<Syncer<A, Ticks>>>,
    sink: &mut K,
    buffers: &mut RuntimeBuffers<SP::Segment>,
    now: Ticks,
    held: &mut Vec<Held<A>>,
) -> Result<(), SyncerError>
where
    A: Clone + Ord,
    PS: PolicyStore,
    SP: StorageProvider,
    K: Sink<PS::Effect>,
{
    let node = |id: &A| match (clients.get(id), syncers.get(id)) {
        (Some(client), Some(syncer)) => Ok((syncer.borrow_mut(), client.borrow_mut())),
        _ => Err(bug("message for a known node")),
    };
    let (mut out, mut reply) = (
        vec![0u8; MAX_SYNC_MESSAGE_SIZE],
        vec![0u8; MAX_SYNC_MESSAGE_SIZE],
    );
    for msg in held.drain(..) {
        let (mut syncer, mut client) = node(&msg.to)?;
        let cx = &mut context(&mut client, sink, buffers);
        syncer.handle_incoming(msg.from, &msg.bytes, now, cx, &mut reply)?;
    }
    // A drain at a fixed `now` terminates; this bounds a bug that loops.
    for _ in 0..MAX_SETTLE_ROUNDS {
        let mut quiet = true;
        for id in syncers.keys() {
            let (mut syncer, mut client) = node(id)?;
            loop {
                let cx = &mut context(&mut client, sink, buffers);
                let Some(outbound) = syncer.next_outbound(now, cx, &mut out)? else {
                    break;
                };
                quiet = false;
                let msg = out
                    .get(..outbound.len())
                    .ok_or_else(|| bug("message fits its buffer"))?;
                let (mut peer_syncer, mut peer_client) = node(outbound.peer())?;
                let cx = &mut context(&mut peer_client, sink, buffers);
                let mut inbound =
                    peer_syncer.handle_incoming(id.clone(), msg, now, cx, &mut reply)?;
                if !outbound.expects_reply() {
                    continue;
                }
                let token = outbound.into_token();
                loop {
                    let Inbound::Reply { len, more } = inbound else {
                        return Err(bug("a poll is answered"));
                    };
                    let bytes = reply
                        .get(..len)
                        .ok_or_else(|| bug("reply fits its buffer"))?;
                    let cx = &mut context(&mut client, sink, buffers);
                    syncer.handle_reply(token.clone(), bytes, now, cx)?;
                    let Some(more) = more else {
                        break;
                    };
                    let cx = &mut context(&mut peer_client, sink, buffers);
                    inbound = peer_syncer.next_reply(id, more, now, cx, &mut reply)?;
                }
            }
        }
        if quiet {
            return Ok(());
        }
    }
    Err(bug("nodes settle"))
}

/// Rounds after which [`settle`] gives up.
const MAX_SETTLE_ROUNDS: usize = 10_000;

/// A [`Bug`] in an in-process exchange.
fn bug(msg: &'static str) -> SyncerError {
    SyncError::from(Bug::new(msg)).into()
}

/// The spill an in-process syncer braids with.
type MakeSpill = fn() -> Result<MemSpill, StorageError>;

/// The [`SyncContext`] for an in-process syncer.
fn context<'a, PS: PolicyStore, SP: StorageProvider, K>(
    client: &'a mut ClientState<PS, SP>,
    sink: &'a mut K,
    buffers: &'a mut RuntimeBuffers<SP::Segment>,
) -> SyncContext<'a, PS, SP, K, Rng, MakeSpill> {
    SyncContext {
        client,
        sink,
        buffers,
        rng: &Rng,
        make_spill: mem_spill,
    }
}

/// Derives a [`CmdId`] from some data.
pub fn hash_for_testing_only(data: &[u8]) -> CmdId {
    use aranya_crypto::dangerous::spideroak_crypto::{hash::Hash as _, rust::Sha256};
    Sha256::hash(data).into_array().0.into()
}

pub fn short_b58(id: CmdId) -> String {
    #![allow(clippy::arithmetic_side_effects)]
    let b58 = id.to_string();
    let trimmed = b58.trim_start_matches('1');
    let len = trimmed.len();
    if len == 0 {
        "1".into()
    } else if len > 8 {
        format!("..{}", &trimmed[len - 6..])
    } else {
        trimmed.into()
    }
}
