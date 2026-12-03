//! Caller-supplied monotonic time.

use core::time::Duration;

/// A monotonic point in time supplied by the caller.
///
/// The syncer never reads a clock: every entry point that schedules takes
/// `now: T`. It only orders instants and adds [`Duration`]s to them. `now`
/// must be non-decreasing across calls.
pub trait SyncInstant: Copy + Ord {
    /// Returns `self + d`, or `None` if that is not representable.
    ///
    /// The syncer treats `None` as a deadline that never arrives.
    #[must_use]
    fn checked_add_duration(self, d: Duration) -> Option<Self>;
}

/// A [`SyncInstant`] measured as time elapsed since an arbitrary,
/// caller-chosen epoch: for clocks other than [`std::time::Instant`], such
/// as an embedded tick counter or a simulation.
///
/// A distinct type, so an instant cannot be passed where a [`Duration`] is
/// expected or the reverse.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ticks(Duration);

impl Ticks {
    /// The epoch.
    pub const ZERO: Self = Self(Duration::ZERO);

    /// The instant `elapsed` after the epoch.
    #[must_use]
    pub const fn from_epoch(elapsed: Duration) -> Self {
        Self(elapsed)
    }

    /// Time elapsed since the epoch.
    #[must_use]
    pub const fn since_epoch(self) -> Duration {
        self.0
    }
}

impl SyncInstant for Ticks {
    fn checked_add_duration(self, d: Duration) -> Option<Self> {
        self.0.checked_add(d).map(Self)
    }
}

#[cfg(feature = "std")]
impl SyncInstant for std::time::Instant {
    fn checked_add_duration(self, d: Duration) -> Option<Self> {
        self.checked_add(d)
    }
}
