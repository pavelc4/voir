use std::{
    error::Error,
    fmt,
    num::{NonZeroU64, NonZeroUsize},
    ops::Range,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use super::{SessionConfig, runtime};
use crate::{Event, Quality, Snapshot, TaskInterval, support::CheckStage};

static NEXT_SESSION_EPOCH: AtomicU64 = AtomicU64::new(1);

/// A live, caller-driven scheduler observation session.
pub struct Session {
    core: runtime::SessionCore,
}

/// Errors produced while opening or operating a scheduler session.
#[derive(Debug)]
pub struct SessionError(runtime::Error);

impl SessionError {
    /// Returns the backend operation that failed, if the error came from capture.
    #[must_use]
    pub const fn operation(&self) -> Option<CheckStage> {
        match &self.0 {
            runtime::Error::Backend(error) => Some(error.operation),
            runtime::Error::Stream(_)
            | runtime::Error::OutputCapacity { .. }
            | runtime::Error::OutputAllocation(_)
            | runtime::Error::InvalidTimeout
            | runtime::Error::InvalidConfig(_)
            | runtime::Error::NoCpuCounters
            | runtime::Error::SessionEpochExhausted => None,
        }
    }
}

impl fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Error for SessionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0)
    }
}

/// Results produced by one bounded call to [`Session::try_drain`] or [`Session::poll`].
#[derive(Debug)]
pub struct SessionTurn {
    records_consumed: usize,
    records_delivered: usize,
    events: Vec<Event>,
    intervals: Vec<TaskInterval>,
    capture_budget_exhausted: bool,
    stream_pending: bool,
    finalized: bool,
}

impl From<runtime::Turn> for SessionTurn {
    fn from(turn: runtime::Turn) -> Self {
        Self {
            records_consumed: turn.capture.consumed,
            records_delivered: turn.capture.delivered,
            events: turn.events,
            intervals: turn.intervals,
            capture_budget_exhausted: turn.capture.budget_exhausted,
            stream_pending: turn.stream_pending,
            finalized: turn.finalized,
        }
    }
}

impl SessionTurn {
    /// Ordered events reduced this turn, including events buffered on earlier turns.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// Returns the number of raw ring records consumed in this turn.
    #[must_use]
    pub const fn records_consumed(&self) -> usize {
        self.records_consumed
    }

    /// Returns the number of validated records delivered to the scheduler stream.
    #[must_use]
    pub const fn records_delivered(&self) -> usize {
        self.records_delivered
    }

    /// Returns closed intervals produced in this turn.
    #[must_use]
    pub fn intervals(&self) -> &[TaskInterval] {
        &self.intervals
    }

    /// Returns whether capture reached its record budget; call drain again without waiting.
    #[must_use]
    pub const fn capture_budget_exhausted(&self) -> bool {
        self.capture_budget_exhausted
    }

    /// Returns whether timestamp-ready records remain in the scheduler stream.
    #[must_use]
    pub const fn stream_pending(&self) -> bool {
        self.stream_pending
    }

    /// Returns whether clean stop and final-health validation completed.
    #[must_use]
    pub const fn finalized(&self) -> bool {
        self.finalized
    }
}

impl Session {
    /// Opens capture for the configured target and owns its maps, links, and ring.
    ///
    /// # Errors
    ///
    /// Returns a [`SessionError`] if capture setup, bootstrap, or stream allocation fails.
    pub fn open(config: SessionConfig) -> Result<Self, SessionError> {
        let epoch = next_epoch().map_err(SessionError)?;
        let core = runtime::SessionCore::open(config, epoch).map_err(SessionError)?;
        Ok(Self { core })
    }

    /// Stops kernel hooks while leaving the ring available for draining.
    ///
    /// # Errors
    ///
    /// Returns a [`SessionError`] if a capture hook cannot be disabled or detached.
    pub fn stop(&mut self) -> Result<(), SessionError> {
        self.core.stop().map_err(SessionError)
    }

    /// Drains and reduces bounded work using the caller's exclusive kernel-time watermark.
    ///
    /// The watermark is in kernel-monotonic nanoseconds and must never move
    /// backward. It is not inferred from userspace time. Continue without
    /// waiting when [`SessionTurn::capture_budget_exhausted`] or
    /// [`SessionTurn::stream_pending`] is true.
    ///
    /// # Errors
    ///
    /// Returns a [`SessionError`] if capture, ordering, reconstruction, or output allocation fails.
    pub fn try_drain(
        &mut self,
        before_ns: u64,
        budget: NonZeroUsize,
    ) -> Result<SessionTurn, SessionError> {
        self.core
            .try_drain(before_ns, budget)
            .map(Into::into)
            .map_err(SessionError)
    }

    /// Waits up to `timeout` for capture readiness, then processes bounded work.
    ///
    /// The timeout controls only userspace waiting. `before_ns` remains the
    /// caller's exclusive kernel-monotonic watermark and is never inferred from
    /// userspace time. Capture-budget exhaustion or pending stream output causes
    /// an immediate turn; continue without waiting while either is reported.
    /// OS scheduling and timer granularity may delay return past the timeout.
    ///
    /// # Errors
    ///
    /// Returns a [`SessionError`] if the timeout is outside the platform time
    /// range or capture, ordering, reconstruction, or output allocation fails.
    pub fn poll(
        &mut self,
        timeout: Duration,
        before_ns: u64,
        budget: NonZeroUsize,
    ) -> Result<SessionTurn, SessionError> {
        self.core
            .poll(timeout, before_ns, budget)
            .map(Into::into)
            .map_err(SessionError)
    }

    /// Polls with a 200 µs cross-CPU reorder allowance on `CLOCK_MONOTONIC`.
    /// The earliest queued record and one-second target check also bound the wait.
    /// A full drain budget defers advancement until the ring has been drained.
    /// After stopping, keep polling until finalized with no pending output.
    ///
    /// # Errors
    /// Returns a [`SessionError`] on clock, target, capture, ordering or allocation failure.
    pub fn poll_live(
        &mut self,
        timeout: Duration,
        budget: NonZeroUsize,
    ) -> Result<SessionTurn, SessionError> {
        self.core
            .poll_live(timeout, budget)
            .map(Into::into)
            .map_err(SessionError)
    }

    /// Reads cumulative counters, including after an epoch has been invalidated.
    ///
    /// # Errors
    /// Returns a [`SessionError`] if a health map cannot be read.
    pub fn quality(&self) -> Result<Quality, SessionError> {
        self.core.quality().map_err(SessionError)
    }

    /// Queries the same retained intervals as [`Self::snapshot`] with cutoff and diagnostics.
    ///
    /// # Errors
    /// Returns a [`SessionError`] for an invalidated stream, allocation or map read failure.
    pub fn snapshot_with_quality(&self, window: Range<u64>) -> Result<Snapshot, SessionError> {
        self.core
            .snapshot_with_quality(window)
            .map_err(SessionError)
    }

    /// Queries retained intervals clipped to a kernel-monotonic range.
    ///
    /// The exclusive range end is the requested read boundary. Output does not
    /// advance past the latest caller watermark or reduced event time.
    /// Active intervals are clipped to the latest caller watermark or reduced
    /// event time and marked provisional. Omitted time and
    /// [`crate::SchedulerState::Unknown`] are not evidence of idle state or
    /// complete coverage. Open intervals are omitted while ordered records remain
    /// pending or the requested boundary precedes the latest reduced event.
    ///
    /// # Errors
    ///
    /// Returns a [`SessionError`] if the stream has been invalidated.
    pub fn snapshot(&self, window: Range<u64>) -> Result<Vec<TaskInterval>, SessionError> {
        self.core.snapshot(window).map_err(SessionError)
    }

    /// Stops capture and releases all owned resources, returning cleanup failures.
    ///
    /// # Errors
    ///
    /// Returns a [`SessionError`] if capture stop or reactor deregistration fails.
    pub fn close(self) -> Result<(), SessionError> {
        self.core.close().map_err(SessionError)
    }
}

fn next_epoch() -> Result<NonZeroU64, runtime::Error> {
    let mut epoch = NEXT_SESSION_EPOCH.load(Ordering::Relaxed);
    loop {
        if epoch == 0 {
            return Err(runtime::Error::SessionEpochExhausted);
        }
        let next = epoch.checked_add(1).unwrap_or(0);
        match NEXT_SESSION_EPOCH.compare_exchange_weak(
            epoch,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return NonZeroU64::new(epoch).ok_or(runtime::Error::SessionEpochExhausted),
            Err(actual) => epoch = actual,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::next_epoch;

    #[test]
    fn each_session_gets_a_fresh_nonzero_epoch() {
        let first = next_epoch().unwrap();
        let second = next_epoch().unwrap();
        assert!(second > first);
    }
}
