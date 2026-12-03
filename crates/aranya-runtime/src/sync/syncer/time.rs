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

/// Ticks since an arbitrary epoch.
impl SyncInstant for Duration {
    fn checked_add_duration(self, d: Duration) -> Option<Self> {
        self.checked_add(d)
    }
}

#[cfg(feature = "std")]
impl SyncInstant for std::time::Instant {
    fn checked_add_duration(self, d: Duration) -> Option<Self> {
        self.checked_add(d)
    }
}
