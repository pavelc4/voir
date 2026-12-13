use std::num::{NonZeroU32, NonZeroU64};

use crate::engine::scheduler;

/// Scheduler classification for one observed task interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SchedulerState {
    /// State is not known from the available scheduler events.
    Unknown,
    /// The task was resident on this CPU; this can include interrupt time.
    Scheduled { cpu: u32 },
    /// The task was eligible to run but was not resident on a CPU.
    Runnable,
    /// The task was sleeping or blocked according to the reported kernel state.
    SleepingOrBlocked { reported_state: u64 },
    /// The task was stopped or in another kernel-reported state.
    StoppedOrOther { reported_state: u64 },
}

/// Session-scoped identity for one observed thread lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct TaskKey {
    pub(crate) epoch: NonZeroU64,
    pub(crate) tid: NonZeroU32,
    pub(crate) incarnation: NonZeroU64,
}

impl TaskKey {
    /// Returns the capture epoch that scopes this identity.
    #[must_use]
    pub const fn session_epoch(self) -> u64 {
        self.epoch.get()
    }

    /// Returns the thread ID.
    #[must_use]
    pub const fn tid(self) -> u32 {
        self.tid.get()
    }

    /// Returns this TID's generation within the session.
    #[must_use]
    pub const fn incarnation(self) -> u64 {
        self.incarnation.get()
    }
}

/// A scheduler interval emitted from ordered, validated capture records or a snapshot query.
///
/// Intervals are partial observations. Missing time does not establish idle state
/// or complete coverage. Snapshot intervals may be provisional while the state is open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskInterval {
    pub(crate) key: TaskKey,
    pub(crate) interval: scheduler::Interval,
}

impl TaskInterval {
    /// Returns the identity of the observed thread lifetime.
    #[must_use]
    pub const fn key(&self) -> TaskKey {
        self.key
    }

    /// Returns the inclusive start boundary in kernel-monotonic nanoseconds.
    #[must_use]
    pub const fn start_ns(&self) -> u64 {
        self.interval.start_ns
    }

    /// Returns the exclusive end boundary in kernel-monotonic nanoseconds.
    #[must_use]
    pub const fn end_ns(&self) -> u64 {
        self.interval.end_ns
    }

    /// Returns the scheduler state observed during this interval.
    #[must_use]
    pub const fn state(&self) -> SchedulerState {
        self.interval.state
    }

    /// Returns whether a snapshot clipped this interval from an active open state.
    #[must_use]
    pub const fn is_provisional(&self) -> bool {
        self.interval.provisional
    }
}
