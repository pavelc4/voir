use std::{
    collections::BTreeMap,
    fmt,
    num::{NonZeroU32, NonZeroU64},
};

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

impl Snapshot {
    /// Aggregates interval durations per task lifetime in `(epoch, tid, incarnation)` order.
    ///
    /// Gaps outside `self.intervals` are excluded and remain unknown.
    #[must_use]
    pub fn summarize(&self) -> Vec<TaskSummary> {
        let mut by_key = BTreeMap::<(u64, u32, u64), TaskSummary>::new();
        for interval in &self.intervals {
            let key = interval.key();
            let order = (key.session_epoch(), key.tid(), key.incarnation());
            let entry = by_key.entry(order).or_insert(TaskSummary {
                key,
                scheduled_ns: 0,
                runnable_ns: 0,
                sleeping_ns: 0,
                stopped_ns: 0,
                unknown_ns: 0,
                has_provisional: false,
            });
            let duration = interval.duration_ns();
            match interval.state() {
                SchedulerState::Scheduled { .. } => {
                    entry.scheduled_ns = entry.scheduled_ns.saturating_add(duration);
                }
                SchedulerState::Runnable => {
                    entry.runnable_ns = entry.runnable_ns.saturating_add(duration);
                }
                SchedulerState::SleepingOrBlocked { .. } => {
                    entry.sleeping_ns = entry.sleeping_ns.saturating_add(duration);
                }
                SchedulerState::StoppedOrOther { .. } => {
                    entry.stopped_ns = entry.stopped_ns.saturating_add(duration);
                }
                SchedulerState::Unknown => {
                    entry.unknown_ns = entry.unknown_ns.saturating_add(duration);
                }
            }
            entry.has_provisional |= interval.is_provisional();
        }
        by_key.into_values().collect()
    }
}

/// Per-lifetime totals aggregated from a [`Snapshot`]'s intervals.
///
/// Gaps outside the snapshot's intervals are not included and remain unknown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskSummary {
    pub key: TaskKey,
    pub scheduled_ns: u64,
    pub runnable_ns: u64,
    pub sleeping_ns: u64,
    pub stopped_ns: u64,
    pub unknown_ns: u64,
    pub has_provisional: bool,
}

impl TaskSummary {
    /// Returns the total duration covered by intervals for this lifetime.
    #[must_use]
    pub const fn observed_ns(&self) -> u64 {
        self.scheduled_ns
            .saturating_add(self.runnable_ns)
            .saturating_add(self.sleeping_ns)
            .saturating_add(self.stopped_ns)
            .saturating_add(self.unknown_ns)
    }
}

impl fmt::Display for TaskSummary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} scheduled={}ns runnable={}ns sleeping={}ns stopped={}ns unknown={}ns",
            self.key,
            self.scheduled_ns,
            self.runnable_ns,
            self.sleeping_ns,
            self.stopped_ns,
            self.unknown_ns,
        )?;
        if self.has_provisional {
            formatter.write_str(" provisional")?;
        }
        Ok(())
    }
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

    /// Returns the interval length in nanoseconds.
    #[must_use]
    pub const fn duration_ns(&self) -> u64 {
        self.interval.end_ns.saturating_sub(self.interval.start_ns)
    }
}

impl Quality {
    /// Returns whether capture recorded any integrity failure, drop, mismatch, or error.
    #[must_use]
    pub const fn has_loss_or_error(&self) -> bool {
        matches!(self.integrity, Integrity::Invalid)
            || self.attempted != self.submitted
            || self.ring_losses > 0
            || self.read_failures > 0
            || self.map_failures > 0
            || self.invalid_fields > 0
            || self.identity_failures > 0
            || self.decoder_errors > 0
            || self.rejected_reentry > 0
    }
}

impl fmt::Display for Integrity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Live => "live",
            Self::Draining => "draining",
            Self::Finalized => "finalized",
            Self::Invalid => "invalid",
        })
    }
}

impl fmt::Display for Quality {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "integrity={} attempted={} submitted={} ring_losses={} read_failures={} map_failures={} invalid_fields={} identity_failures={} decoder_errors={} rejected_reentry={} pending={} unresolved_samples={} vanished={}",
            self.integrity,
            self.attempted,
            self.submitted,
            self.ring_losses,
            self.read_failures,
            self.map_failures,
            self.invalid_fields,
            self.identity_failures,
            self.decoder_errors,
            self.rejected_reentry,
            self.pending_records,
            self.unresolved_samples,
            self.vanished,
        )
    }
}

impl fmt::Display for SchedulerState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => formatter.write_str("unknown"),
            Self::Scheduled { cpu } => write!(formatter, "scheduled(cpu={cpu})"),
            Self::Runnable => formatter.write_str("runnable"),
            Self::SleepingOrBlocked { reported_state } => {
                write!(formatter, "sleeping(state={reported_state})")
            }
            Self::StoppedOrOther { reported_state } => {
                write!(formatter, "stopped(state={reported_state})")
            }
        }
    }
}

impl fmt::Display for TaskKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "epoch={} tid={} inc={}",
            self.session_epoch(),
            self.tid(),
            self.incarnation(),
        )
    }
}

impl fmt::Display for TaskInterval {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} [{}, {}) {}",
            self.key(),
            self.start_ns(),
            self.end_ns(),
            self.state(),
        )?;
        if self.is_provisional() {
            formatter.write_str(" provisional")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
