//! Timer bookkeeping over the slot table.
//!
//! The schedule knows nothing about storage or the wire format. It owns the
//! slots, decides which timer fires next, and reschedules or clears every
//! timer it fires *before* reporting it, so a drain at a fixed `now`
//! terminates: every timer it fires is cleared or moved to at least
//! `min_delay` past `now`. The [`Syncer`](super::Syncer) drives it and does
//! the protocol work each [`Due`] item calls for.

use core::time::Duration;

use super::{
    HelloConfig, Limits, OutOfSlots, PeerConfig, PushConfig, SyncInstant, SyncSlot, SyncSlots,
    slots::{
        ChangeGate, DueKind, HelloRequest, HelloSubscriber, Inflight, PushRequest, PushSubscriber,
    },
};
use crate::{
    storage::GraphId,
    sync::{PeerCache, responder::PushStream},
};

/// A message that is due: the syncer should encode and emit it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Due<A> {
    pub(crate) graph_id: GraphId,
    pub(crate) peer: A,
    pub(crate) action: Action,
}

/// What a [`Due`] item asks the syncer to send.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    /// A poll request.
    Poll,
    /// A hello notification to a subscriber.
    Hello,
    /// Our hello subscribe, first or renewal.
    HelloSubscribe(HelloConfig),
    /// Our hello unsubscribe.
    HelloUnsubscribe,
    /// A push to a subscriber.
    Push,
    /// Our push subscribe, first or renewal.
    PushSubscribe(PushConfig),
    /// Our push unsubscribe.
    PushUnsubscribe,
}

/// A remote hello or push subscribe was refused: the subscriber cap or the
/// slots are full.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct SubscriberLimitReached;

/// How a poll exchange ended.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum PollResult {
    /// The peer has nothing more for us.
    Done,
    /// The peer had more than fit in its reply; poll again now.
    More,
    /// The request or its reply failed.
    Failed,
}

/// Applies one failed poll to `slot`: bumps the failure count and
/// reschedules with backoff, or stops polling a one-shot peer that is out
/// of retries.
fn fail_poll<A, T: SyncInstant>(slot: &mut SyncSlot<A, T>, limits: &Limits, now: T) {
    slot.inflight = None;
    slot.failures = slot.failures.saturating_add(1);
    if slot.config.interval.is_none() && slot.failures > limits.max_one_shot_retries {
        slot.failures = 0;
        slot.next_at = None;
        return;
    }
    slot.next_at = now.checked_add_duration(limits.backoff(slot.failures, slot.config.interval));
}

#[derive(Debug)]
pub(crate) struct Schedule<S> {
    slots: S,
    limits: Limits,
}

impl<S: SyncSlots> Schedule<S> {
    pub(crate) fn new(limits: Limits, slots: S) -> Self {
        Self {
            slots,
            limits: limits.normalized(),
        }
    }

    pub(crate) fn limits(&self) -> &Limits {
        &self.limits
    }

    // ---- slot plumbing ---------------------------------------------------

    fn slot(&self, graph_id: GraphId, peer: &S::Peer) -> Option<&SyncSlot<S::Peer, S::Instant>> {
        self.slots.get(graph_id, peer)
    }

    // ---- polling ---------------------------------------------------------

    /// Registers (or reconfigures) `peer` for polling. A request already in
    /// flight on the pair is kept.
    pub(crate) fn add_peer(
        &mut self,
        peer: S::Peer,
        graph_id: GraphId,
        cfg: PeerConfig,
        now: S::Instant,
    ) -> Result<(), OutOfSlots> {
        let config = PeerConfig {
            interval: cfg.interval.map(|iv| self.limits.clamp_delay(iv)),
            ..cfg
        };
        let next_at = if config.sync_now {
            Some(now)
        } else {
            config.interval.and_then(|iv| now.checked_add_duration(iv))
        };
        let slot = self.slots.get_or_insert(graph_id, &peer)?;
        slot.config = config;
        slot.next_at = next_at;
        slot.failures = 0;
        Ok(())
    }

    /// Forgets `peer`: its schedule, any request in flight, and its cache.
    pub(crate) fn remove_peer(&mut self, peer: &S::Peer, graph_id: GraphId) {
        self.slots.remove(graph_id, peer);
    }

    /// Schedules an immediate poll, keeping any recurring interval and
    /// creating the slot on a miss. With a request in flight, the poll
    /// follows its reply.
    pub(crate) fn sync_now(
        &mut self,
        peer: &S::Peer,
        graph_id: GraphId,
        now: S::Instant,
    ) -> Result<(), OutOfSlots> {
        self.slots.get_or_insert(graph_id, peer)?.next_at = Some(now);
        Ok(())
    }

    /// A poll request went out; `inflight` awaits its reply.
    pub(crate) fn poll_sent(
        &mut self,
        graph_id: GraphId,
        peer: &S::Peer,
        inflight: Inflight<S::Instant>,
    ) {
        if let Some(slot) = self.slots.get_mut(graph_id, peer) {
            slot.inflight = Some(inflight);
        }
    }

    /// Takes the request `seq` names, if it is still the one in flight.
    /// The poll timer stays disarmed until [`poll_sent`](Self::poll_sent)
    /// puts it back to await more replies or
    /// [`poll_finished`](Self::poll_finished).
    pub(crate) fn take_inflight(
        &mut self,
        graph_id: GraphId,
        peer: &S::Peer,
        seq: u32,
    ) -> Option<Inflight<S::Instant>> {
        let slot = self.slots.get_mut(graph_id, peer)?;
        if slot.inflight.as_ref().is_none_or(|i| i.seq != seq) {
            return None;
        }
        slot.inflight.take()
    }

    /// Whether the request `seq` names is still in flight.
    pub(crate) fn is_inflight(&self, graph_id: GraphId, peer: &S::Peer, seq: u32) -> bool {
        self.slot(graph_id, peer)
            .and_then(|slot| slot.inflight.as_ref())
            .is_some_and(|i| i.seq == seq)
    }

    /// Fails the request `seq` names, if it is still the one in flight.
    /// Returns whether it was.
    pub(crate) fn fail_inflight(
        &mut self,
        graph_id: GraphId,
        peer: &S::Peer,
        seq: u32,
        now: S::Instant,
    ) -> bool {
        let limits = self.limits;
        let Some(slot) = self.slots.get_mut(graph_id, peer) else {
            return false;
        };
        let matches = slot.inflight.as_ref().is_some_and(|i| i.seq == seq);
        if matches {
            fail_poll(slot, &limits, now);
        }
        matches
    }

    /// Records how a poll exchange ended. Success resets backoff and keeps
    /// the interval reschedule made when the poll fired; `More` makes the
    /// next poll due now; failure applies backoff.
    pub(crate) fn poll_finished(
        &mut self,
        graph_id: GraphId,
        peer: &S::Peer,
        result: PollResult,
        now: S::Instant,
    ) {
        let limits = self.limits;
        let Some(slot) = self.slots.get_mut(graph_id, peer) else {
            return;
        };
        match result {
            PollResult::Done | PollResult::More => {
                slot.inflight = None;
                slot.failures = 0;
                if result == PollResult::More {
                    slot.next_at = Some(now);
                }
            }
            PollResult::Failed => fail_poll(slot, &limits, now),
        }
    }

    // ---- hello: our subscriptions -----------------------------------------

    /// Subscribes to `peer`'s hellos; the first `HelloSubscribe` is due now
    /// and is renewed at half the lease.
    pub(crate) fn hello_subscribe(
        &mut self,
        peer: &S::Peer,
        graph_id: GraphId,
        cfg: HelloConfig,
        now: S::Instant,
    ) -> Result<(), OutOfSlots> {
        let cfg = HelloConfig {
            graph_change_delay: self.limits.clamp_delay(cfg.graph_change_delay),
            duration: self.limits.clamp_lifetime(cfg.duration),
            schedule_delay: self.limits.clamp_delay(cfg.schedule_delay),
        };
        self.slots.get_or_insert(graph_id, peer)?.hello_req = Some(HelloRequest::Active {
            cfg,
            renew_at: Some(now),
        });
        Ok(())
    }

    /// Cancels our hello subscription with `peer`; one `HelloUnsubscribe`
    /// is due now, even if none was tracked.
    pub(crate) fn hello_unsubscribe(
        &mut self,
        peer: &S::Peer,
        graph_id: GraphId,
        now: S::Instant,
    ) -> Result<(), OutOfSlots> {
        self.slots.get_or_insert(graph_id, peer)?.hello_req =
            Some(HelloRequest::Cancel { due: now });
        Ok(())
    }

    /// A `HelloSubscribe` could not be sent: retry after the initial
    /// backoff rather than waiting out half the lease.
    pub(crate) fn hello_subscribe_failed(
        &mut self,
        graph_id: GraphId,
        peer: &S::Peer,
        now: S::Instant,
    ) {
        let limits = self.limits;
        if let Some(slot) = self.slots.get_mut(graph_id, peer)
            && let Some(HelloRequest::Active { cfg, renew_at }) = &mut slot.hello_req
        {
            let retry = limits.backoff(1, Some(limits.renew_period(cfg.duration)));
            *renew_at = now.checked_add_duration(retry);
        }
    }

    /// Whether a hello from `peer` should trigger a poll.
    pub(crate) fn polls_on_hello(&self, graph_id: GraphId, peer: &S::Peer) -> bool {
        self.slot(graph_id, peer)
            .is_some_and(|slot| slot.config.sync_on_hello)
    }

    // ---- push: our subscriptions ------------------------------------------

    /// Subscribes to `peer`'s pushes; the first `Subscribe` is due now and
    /// is renewed at half the lease.
    pub(crate) fn push_subscribe(
        &mut self,
        peer: &S::Peer,
        graph_id: GraphId,
        cfg: PushConfig,
        now: S::Instant,
    ) -> Result<(), OutOfSlots> {
        let cfg = PushConfig {
            duration: self.limits.push_lease(cfg.duration),
            ..cfg
        };
        self.slots.get_or_insert(graph_id, peer)?.push_req = Some(PushRequest::Active {
            cfg,
            renew_at: Some(now),
        });
        Ok(())
    }

    /// Cancels our push subscription with `peer`; one `Unsubscribe` is due
    /// now, even if none was tracked.
    pub(crate) fn push_unsubscribe(
        &mut self,
        peer: &S::Peer,
        graph_id: GraphId,
        now: S::Instant,
    ) -> Result<(), OutOfSlots> {
        self.slots.get_or_insert(graph_id, peer)?.push_req = Some(PushRequest::Cancel { due: now });
        Ok(())
    }

    /// A push subscribe failed; it is retried after the initial backoff.
    pub(crate) fn push_subscribe_failed(
        &mut self,
        graph_id: GraphId,
        peer: &S::Peer,
        now: S::Instant,
    ) {
        let limits = self.limits;
        if let Some(slot) = self.slots.get_mut(graph_id, peer)
            && let Some(PushRequest::Active { cfg, renew_at }) = &mut slot.push_req
        {
            let retry = limits.backoff(1, Some(limits.renew_period(cfg.duration)));
            *renew_at = now.checked_add_duration(retry);
        }
    }

    /// Whether we asked `peer` to push `graph_id` to us and have not
    /// cancelled it.
    pub(crate) fn accepts_pushes_from(&self, graph_id: GraphId, peer: &S::Peer) -> bool {
        self.slot(graph_id, peer)
            .is_some_and(|slot| matches!(slot.push_req, Some(PushRequest::Active { .. })))
    }

    // ---- push: peers subscribed to us ------------------------------------

    /// Subscribes `peer` to our pushes, replacing any earlier subscription
    /// and what was pushed under it. A push is due now, so the subscriber
    /// catches up at once.
    pub(crate) fn add_push_subscriber(
        &mut self,
        peer: &S::Peer,
        graph_id: GraphId,
        duration: Duration,
        max_bytes: u64,
        now: S::Instant,
    ) -> Result<(), SubscriberLimitReached> {
        let replacing = self
            .slot(graph_id, peer)
            .is_some_and(|slot| slot.push_sub.is_some());
        if !replacing && self.live_push_subs(now) >= self.limits.max_push_subs {
            return Err(SubscriberLimitReached);
        }
        let sub = PushSubscriber {
            expires_at: now.checked_add_duration(self.limits.clamp_lifetime(duration)),
            remaining: max_bytes,
            next_push: Some(now),
            stream: PushStream::new(),
        };
        let slot = self
            .slots
            .get_or_insert(graph_id, peer)
            .map_err(|OutOfSlots| SubscriberLimitReached)?;
        slot.push_sub = Some(sub);
        Ok(())
    }

    /// Ends `peer`'s subscription to our pushes.
    pub(crate) fn remove_push_subscriber(&mut self, peer: &S::Peer, graph_id: GraphId) {
        if let Some(slot) = self.slots.get_mut(graph_id, peer) {
            slot.push_sub = None;
        }
    }

    /// Subscribers whose lease has not lapsed. A lapsed one keeps its role
    /// until its timer fires, but no longer counts against the cap.
    fn live_push_subs(&self, now: S::Instant) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.push_sub.as_ref().is_some_and(|sub| !sub.lapsed(now)))
            .count()
    }

    /// `peer`'s push subscription and the cache of what it confirmed
    /// holding.
    pub(crate) fn push_subscriber(
        &mut self,
        graph_id: GraphId,
        peer: &S::Peer,
    ) -> Option<(&PeerCache, &mut PushSubscriber<S::Instant>)> {
        let slot = self.slots.get_mut(graph_id, peer)?;
        Some((&slot.cache, slot.push_sub.as_mut()?))
    }

    /// Forgets what was pushed to `peer`: a push may have been lost, or
    /// the peer confirmed what it holds.
    pub(crate) fn reset_push_stream(&mut self, graph_id: GraphId, peer: &S::Peer) {
        if let Some(slot) = self.slots.get_mut(graph_id, peer)
            && let Some(sub) = &mut slot.push_sub
        {
            sub.stream.reset();
        }
    }

    /// A push to `peer` failed: what was pushed is forgotten, and nothing
    /// more is pushed until the next change or renewal, so a subscriber
    /// that cannot be reached is not retried in a loop.
    pub(crate) fn push_failed(&mut self, graph_id: GraphId, peer: &S::Peer) {
        if let Some(slot) = self.slots.get_mut(graph_id, peer)
            && let Some(sub) = &mut slot.push_sub
        {
            sub.stream.reset();
            sub.next_push = None;
        }
    }

    // ---- hello: peers subscribed to us -----------------------------------

    /// Subscribes `peer` to our hellos, replacing any earlier subscription.
    /// The first keepalive is one `schedule_delay` out; the first local
    /// change notifies at once.
    pub(crate) fn add_hello_subscriber(
        &mut self,
        peer: &S::Peer,
        graph_id: GraphId,
        graph_change_delay: Duration,
        duration: Duration,
        schedule_delay: Duration,
        now: S::Instant,
    ) -> Result<(), SubscriberLimitReached> {
        let replacing = self
            .slot(graph_id, peer)
            .is_some_and(|slot| slot.hello_sub.is_some());
        if !replacing && self.live_hello_subs(now) >= self.limits.max_hello_subs {
            return Err(SubscriberLimitReached);
        }
        let schedule_delay = self.limits.clamp_delay(schedule_delay);
        let sub = HelloSubscriber {
            debounce: self.limits.clamp_delay(graph_change_delay),
            schedule_delay,
            expires_at: now.checked_add_duration(self.limits.clamp_lifetime(duration)),
            next_hello: now.checked_add_duration(schedule_delay),
            change_gate: ChangeGate::Open,
        };
        let slot = self
            .slots
            .get_or_insert(graph_id, peer)
            .map_err(|OutOfSlots| SubscriberLimitReached)?;
        slot.hello_sub = Some(sub);
        Ok(())
    }

    /// Ends `peer`'s subscription to our hellos.
    pub(crate) fn remove_hello_subscriber(&mut self, peer: &S::Peer, graph_id: GraphId) {
        if let Some(slot) = self.slots.get_mut(graph_id, peer) {
            slot.hello_sub = None;
        }
    }

    /// Subscribers whose lease has not lapsed. A lapsed one keeps its role
    /// until its timer fires, but no longer counts against the cap.
    fn live_hello_subs(&self, now: S::Instant) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.hello_sub.is_some_and(|sub| !sub.lapsed(now)))
            .count()
    }

    /// `graph_id` changed: a push to each subscriber is due now, and each
    /// hello subscriber's hello comes forward, to `now` or to the end of its
    /// debounce. Repeating is idempotent.
    pub(crate) fn notify_local_change(&mut self, graph_id: GraphId, now: S::Instant) {
        for slot in self.slots.iter_mut() {
            if slot.graph_id() != graph_id {
                continue;
            }
            if let Some(sub) = &mut slot.push_sub {
                sub.next_push = Some(now);
            }
            if let Some(sub) = &mut slot.hello_sub {
                let at = match sub.change_gate {
                    ChangeGate::Open => now,
                    ChangeGate::After(at) => at.max(now),
                    ChangeGate::Closed => continue,
                };
                sub.next_hello = Some(sub.next_hello.map_or(at, |next| next.min(at)));
            }
        }
    }

    // ---- graph-wide ------------------------------------------------------

    /// Drops every slot of `graph_id`.
    pub(crate) fn remove_graph(&mut self, graph_id: GraphId) {
        self.slots.retain(|slot| slot.graph_id() != graph_id);
    }

    /// Every peer with a slot, and its configuration.
    pub(crate) fn peers(&self) -> impl Iterator<Item = (GraphId, &S::Peer, PeerConfig)> {
        self.slots
            .iter()
            .map(|slot| (slot.graph_id(), slot.peer(), slot.config))
    }

    pub(crate) fn cache(&self, graph_id: GraphId, peer: &S::Peer) -> Option<&PeerCache> {
        self.slot(graph_id, peer).map(|slot| &slot.cache)
    }

    pub(crate) fn cache_mut(
        &mut self,
        graph_id: GraphId,
        peer: &S::Peer,
    ) -> Option<&mut PeerCache> {
        self.slots
            .get_mut(graph_id, peer)
            .map(|slot| &mut slot.cache)
    }

    /// The bytes of replies each poll of `peer` asks for.
    pub(crate) fn poll_budget(&self, graph_id: GraphId, peer: &S::Peer) -> u64 {
        self.slot(graph_id, peer)
            .map_or(0, |slot| slot.config.max_bytes)
    }

    /// The cache for `(graph_id, peer)`, creating its slot on a miss.
    pub(crate) fn cache_or_insert(
        &mut self,
        graph_id: GraphId,
        peer: &S::Peer,
    ) -> Result<&mut PeerCache, OutOfSlots> {
        Ok(&mut self.slots.get_or_insert(graph_id, peer)?.cache)
    }

    // ---- timers ----------------------------------------------------------

    /// Whether the in-flight cap holds back due polls.
    fn at_inflight_cap(&self) -> bool {
        self.slots.iter().filter(|slot| slot.is_inflight()).count()
            >= self.limits.max_inflight_polls
    }

    /// The earliest timer that can fire. While the in-flight cap is
    /// reached, poll timers are skipped: they wait on a reply or timeout,
    /// not on the clock.
    pub(crate) fn next_deadline(&self) -> Option<S::Instant> {
        let polls_allowed = !self.at_inflight_cap();
        self.slots
            .iter()
            .flat_map(SyncSlot::timers)
            .filter(|&(_, kind)| polls_allowed || kind != DueKind::Poll)
            .map(|(at, _)| at)
            .min()
    }

    /// Returns the earliest message due at `now`, having rescheduled or
    /// cleared its timer. Timers that send nothing (timeouts, lapsed
    /// subscriptions) are settled along the way.
    ///
    /// Terminates: each pass fires one timer at or before `now` and moves
    /// it past `now` or clears it, so the timers at or before `now` run out.
    pub(crate) fn next_due(&mut self, now: S::Instant) -> Option<Due<S::Peer>> {
        loop {
            let (kind, graph_id, peer) = self.select(now)?;
            if let Some(due) = self.fire(kind, graph_id, peer, now) {
                return Some(due);
            }
        }
    }

    /// Finds the earliest timer at or before `now` that may fire. Slot
    /// order, then the slot's role order, breaks exact ties.
    fn select(&self, now: S::Instant) -> Option<(DueKind, GraphId, S::Peer)> {
        let polls_allowed = !self.at_inflight_cap();
        let mut best: Option<(S::Instant, DueKind, &_)> = None;
        for slot in self.slots.iter() {
            for (at, kind) in slot.timers() {
                if at > now || (kind == DueKind::Poll && !polls_allowed) {
                    continue;
                }
                if best.as_ref().is_none_or(|&(b, ..)| at < b) {
                    best = Some((at, kind, slot));
                }
            }
        }
        best.map(|(_, kind, slot)| (kind, slot.graph_id(), slot.peer().clone()))
    }

    /// Reschedules or clears the fired timer. Returns the message to send,
    /// or `None` for a timer settled here, which is also gone so a rescan
    /// cannot select it again.
    fn fire(
        &mut self,
        kind: DueKind,
        graph_id: GraphId,
        peer: S::Peer,
        now: S::Instant,
    ) -> Option<Due<S::Peer>> {
        let limits = self.limits;
        let slot = self.slots.get_mut(graph_id, &peer)?;
        let action = match kind {
            DueKind::Poll => {
                slot.next_at = slot
                    .config
                    .interval
                    .and_then(|iv| now.checked_add_duration(iv));
                Action::Poll
            }
            DueKind::PollTimeout => {
                fail_poll(slot, &limits, now);
                return None;
            }
            DueKind::Hello => {
                let sub = slot.hello_sub.as_mut()?;
                if sub.lapsed(now) {
                    slot.hello_sub = None;
                    return None;
                }
                // Any hello serves as the keepalive, so both timers restart.
                sub.change_gate = now
                    .checked_add_duration(sub.debounce)
                    .map_or(ChangeGate::Closed, ChangeGate::After);
                sub.next_hello = now.checked_add_duration(sub.schedule_delay);
                Action::Hello
            }
            DueKind::HelloSubscribe => {
                let Some(HelloRequest::Active { cfg, renew_at }) = &mut slot.hello_req else {
                    return None;
                };
                *renew_at = now.checked_add_duration(limits.renew_period(cfg.duration));
                Action::HelloSubscribe(*cfg)
            }
            DueKind::HelloUnsubscribe => {
                slot.hello_req = None;
                Action::HelloUnsubscribe
            }
            DueKind::Push => {
                let sub = slot.push_sub.as_mut()?;
                if sub.lapsed(now) {
                    slot.push_sub = None;
                    return None;
                }
                sub.next_push = None;
                Action::Push
            }
            DueKind::PushSubscribe => {
                let Some(PushRequest::Active { cfg, renew_at, .. }) = &mut slot.push_req else {
                    return None;
                };
                *renew_at = now.checked_add_duration(limits.renew_period(cfg.duration));
                Action::PushSubscribe(*cfg)
            }
            DueKind::PushUnsubscribe => {
                slot.push_req = None;
                Action::PushUnsubscribe
            }
        };
        Some(Due {
            graph_id,
            peer,
            action,
        })
    }

    /// Number of slots in the table.
    #[cfg(test)]
    pub(crate) fn slot_count(&self) -> usize {
        self.slots.iter().count()
    }

    /// Number of requests awaiting a reply.
    #[cfg(test)]
    pub(crate) fn inflight_count(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_inflight()).count()
    }
}
