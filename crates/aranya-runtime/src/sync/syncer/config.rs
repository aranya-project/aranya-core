//! Poll, hello and push configuration, and the syncer's limits.

use core::time::Duration;

/// How and when to poll a peer.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerConfig {
    /// Recurring poll interval, floored at [`LimitsBuilder::min_delay`].
    /// `None`: do not poll on a schedule.
    pub interval: Option<Duration>,
    /// Poll once as soon as registered.
    pub sync_now: bool,
    /// Poll when this peer sends a hello announcing a head we lack. Pair
    /// with [`Syncer::hello_subscribe`](super::Syncer::hello_subscribe) so
    /// the peer sends them.
    pub sync_on_hello: bool,
    /// Message bytes each poll asks the peer to answer with, beyond its
    /// first reply, which is always sent. The peer streams replies until
    /// we lack nothing or the next would overrun this; when it overran,
    /// the next poll is due at once. 0, the default, asks for one reply
    /// per poll.
    pub max_bytes: u64,
}

impl PeerConfig {
    /// Polls immediately, then every `interval`.
    #[must_use]
    pub const fn periodic(interval: Duration) -> Self {
        Self {
            interval: Some(interval),
            sync_now: true,
            sync_on_hello: false,
            max_bytes: 0,
        }
    }

    /// Polls once, immediately, with no recurring schedule.
    #[must_use]
    pub const fn immediate() -> Self {
        Self {
            interval: None,
            sync_now: true,
            sync_on_hello: false,
            max_bytes: 0,
        }
    }

    /// Asks the peer to answer each poll with up to `max_bytes` of
    /// replies; see [`max_bytes`](Self::max_bytes).
    #[must_use]
    pub const fn with_max_bytes(self, max_bytes: u64) -> Self {
        Self { max_bytes, ..self }
    }
}

/// Parameters of a hello subscription we request from a peer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct HelloConfig {
    /// Minimum gap between hellos sent because the peer's graph changed.
    pub graph_change_delay: Duration,
    /// Lease length; renewed at half-life.
    pub duration: Duration,
    /// Cadence of keepalive hellos, sent whether or not the graph changed.
    pub schedule_delay: Duration,
}

/// Parameters of a push subscription we request from a peer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PushConfig {
    /// Lease length; renewed at half-life. Sent in whole seconds, at least
    /// one.
    pub duration: Duration,
    /// Bytes the peer may push to us before the subscription ends. Each
    /// renewal grants a fresh budget.
    pub max_bytes: u64,
}

pub(crate) const DEFAULT_MIN_DELAY: Duration = Duration::from_secs(1);
pub(crate) const DEFAULT_REPLY_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(5 * 60);
pub(crate) const DEFAULT_MAX_ONE_SHOT_RETRIES: u8 = 3;
pub(crate) const DEFAULT_MAX_INFLIGHT_POLLS: usize = 8;
pub(crate) const DEFAULT_MAX_HELLO_SUBS: usize = 64;
pub(crate) const DEFAULT_MAX_PUSH_SUBS: usize = 64;
pub(crate) const DEFAULT_MAX_SUB_DURATION: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Caps and clamps on syncer state.
///
/// Every duration a remote peer supplies is clamped before it can drive a
/// timer, so remote input cannot stall or flood the machine. Durations are
/// clamped rather than rejected because the hello protocol has no negative
/// reply. The subscriber caps bound how many slots remote peers can occupy.
///
/// Build with [`Limits::builder`]; [`Default`] is the all-defaults value.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub(crate) min_delay: Duration,
    pub(crate) reply_timeout: Duration,
    pub(crate) initial_backoff: Option<Duration>,
    pub(crate) max_backoff: Duration,
    pub(crate) max_one_shot_retries: u8,
    pub(crate) max_inflight_polls: usize,
    pub(crate) max_hello_subs: usize,
    pub(crate) max_push_subs: usize,
    pub(crate) max_sub_duration: Duration,
}

impl Limits {
    /// Starts a [`LimitsBuilder`] seeded with the defaults.
    pub fn builder() -> LimitsBuilder {
        LimitsBuilder {
            limits: Self::default(),
        }
    }

    /// Floors `min_delay` at 1 ns so drain termination cannot be configured
    /// away, keeps the other delays consistent with it, and allows at least
    /// one poll in flight.
    pub(crate) fn normalized(mut self) -> Self {
        self.min_delay = self.min_delay.max(Duration::from_nanos(1));
        self.max_backoff = self.max_backoff.max(self.min_delay);
        self.reply_timeout = self.reply_timeout.max(self.min_delay);
        self.max_inflight_polls = self.max_inflight_polls.max(1);
        self
    }

    /// Floors a recurring or debounce delay at `min_delay`.
    pub(crate) fn clamp_delay(&self, d: Duration) -> Duration {
        d.max(self.min_delay)
    }

    /// Caps a subscription lifetime at `max_sub_duration`.
    pub(crate) fn clamp_lifetime(&self, d: Duration) -> Duration {
        d.min(self.max_sub_duration)
    }

    /// The lease of a push subscription we request: capped like any
    /// lifetime, then cut to the whole seconds the wire carries, at least
    /// one.
    pub(crate) fn push_lease(&self, d: Duration) -> Duration {
        Duration::from_secs(self.clamp_lifetime(d).as_secs().max(1))
    }

    /// When to renew a subscription of `lifetime`: at half-life, floored at
    /// `min_delay`.
    pub(crate) fn renew_period(&self, lifetime: Duration) -> Duration {
        // Dividing by a nonzero constant cannot fail.
        let half = lifetime.checked_div(2).unwrap_or(lifetime);
        half.max(self.min_delay)
    }

    /// Delay before the next poll attempt after `failures` consecutive
    /// failures (`failures >= 1`): exponential from `initial_backoff`,
    /// capped at `max_backoff` and at the peer's own `interval`.
    pub(crate) fn backoff(&self, failures: u8, interval: Option<Duration>) -> Duration {
        let base = self
            .initial_backoff
            .unwrap_or(self.min_delay)
            .max(self.min_delay);
        let shift = u32::from(failures.saturating_sub(1)).min(16);
        let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        let mut d = base.checked_mul(factor).unwrap_or(self.max_backoff);
        d = d.min(self.max_backoff);
        if let Some(iv) = interval {
            d = d.min(iv);
        }
        d.max(self.min_delay)
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            min_delay: DEFAULT_MIN_DELAY,
            reply_timeout: DEFAULT_REPLY_TIMEOUT,
            initial_backoff: None,
            max_backoff: DEFAULT_MAX_BACKOFF,
            max_one_shot_retries: DEFAULT_MAX_ONE_SHOT_RETRIES,
            max_inflight_polls: DEFAULT_MAX_INFLIGHT_POLLS,
            max_hello_subs: DEFAULT_MAX_HELLO_SUBS,
            max_push_subs: DEFAULT_MAX_PUSH_SUBS,
            max_sub_duration: DEFAULT_MAX_SUB_DURATION,
        }
    }
}

/// Method-chain builder for [`Limits`]. Every field has a default, so
/// [`build`](Self::build) is infallible.
#[derive(Copy, Clone, Debug)]
pub struct LimitsBuilder {
    limits: Limits,
}

impl LimitsBuilder {
    /// Floor for every recurring or debounce delay, local or remote; itself
    /// floored at 1 ns. Default 1 s.
    #[must_use]
    pub fn min_delay(mut self, d: Duration) -> Self {
        self.limits.min_delay = d;
        self
    }

    /// How long a poll request may wait for its reply before it counts as
    /// failed. Default 30 s.
    #[must_use]
    pub fn reply_timeout(mut self, d: Duration) -> Self {
        self.limits.reply_timeout = d;
        self
    }

    /// First retry delay after a failed poll. Default: `min_delay`.
    #[must_use]
    pub fn initial_backoff(mut self, d: Duration) -> Self {
        self.limits.initial_backoff = Some(d);
        self
    }

    /// Backoff ceiling; a peer's own `interval` also caps it. Default 5 min.
    #[must_use]
    pub fn max_backoff(mut self, d: Duration) -> Self {
        self.limits.max_backoff = d;
        self
    }

    /// A peer with no recurring interval stops being polled after this many
    /// consecutive failures; its cache is kept. Default 3.
    #[must_use]
    pub fn max_one_shot_retries(mut self, n: u8) -> Self {
        self.limits.max_one_shot_retries = n;
        self
    }

    /// Max poll requests awaiting a reply at once, across all peers and
    /// graphs; floored at 1. A due poll waits while the cap is reached.
    /// Default 8.
    #[must_use]
    pub fn max_inflight_polls(mut self, n: usize) -> Self {
        self.limits.max_inflight_polls = n;
        self
    }

    /// Max peers subscribed to our hellos at once, across all graphs.
    /// Further subscribes are ignored. Default 64.
    #[must_use]
    pub fn max_hello_subs(mut self, n: usize) -> Self {
        self.limits.max_hello_subs = n;
        self
    }

    /// Max peers subscribed to our pushes at once, across all graphs.
    /// Further subscribes are refused. Default 64.
    #[must_use]
    pub fn max_push_subs(mut self, n: usize) -> Self {
        self.limits.max_push_subs = n;
        self
    }

    /// Ceiling on every subscription lifetime, inbound or outbound. Default
    /// 365 days.
    #[must_use]
    pub fn max_sub_duration(mut self, d: Duration) -> Self {
        self.limits.max_sub_duration = d;
        self
    }

    /// Finishes building.
    #[must_use]
    pub fn build(self) -> Limits {
        self.limits
    }
}
