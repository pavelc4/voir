use std::num::{NonZeroU32, NonZeroU64};

use crate::engine::scheduler;

/// Final validation requires stopped hooks, an empty ring and a flushed reorder queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Integrity {
    Live,
    Draining,
    Finalized,
    Invalid,
}

/// Cumulative scheduler diagnostics. Live counters are sampled separately across CPUs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Quality {
    pub integrity: Integrity,
    pub attempted: u64,
    pub submitted: u64,
    pub ring_losses: u64,
    pub read_failures: u64,
    pub map_failures: u64,
    pub invalid_fields: u64,
    pub identity_failures: u64,
    pub decoder_errors: u64,
    pub rejected_reentry: u64,
    pub pending_records: usize,
    /// Sampled thread identities still lacking an unambiguous event match.
    pub unresolved_samples: usize,
    /// Threads that disappeared during the initial proc enumeration.
    pub vanished: u32,
}

/// Intervals clipped to a requested half-open monotonic window. Gaps remain unknown.
#[derive(Debug)]
#[non_exhaustive]
pub struct Snapshot {
    pub window: std::ops::Range<u64>,
    /// Oldest permitted history time. This cutoff alone establishes no coverage.
    pub retained_from_ns: u64,
    pub intervals: Vec<TaskInterval>,
    pub quality: Quality,
}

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
