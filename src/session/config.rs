use std::time::Duration;

use super::Target;
use crate::Error;

/// A process target and numeric resource limits for an observation session.
///
/// Defaults are 128 threads, a 2 MiB ring buffer, two seconds of retention, 4096
/// pending records, and 8192 retained intervals. These are initial settings,
/// not measured capacities. Construction allocates no collector resources and
/// does not check device support or page alignment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionConfig {
    target: Target,
    max_threads: u32,
    ring_buffer_bytes: u32,
    retention: Duration,
    max_pending_records: usize,
    max_retained_intervals: usize,
    include_waking: bool,
}

impl SessionConfig {
    /// Uses the initial resource limits for the supplied target.
    #[must_use]
    pub const fn new(target: Target) -> Self {
        Self {
            target,
            max_threads: 128,
            ring_buffer_bytes: 2 * 1024 * 1024,
            retention: Duration::from_secs(2),
            max_pending_records: 4096,
            max_retained_intervals: 8192,
            include_waking: false,
        }
    }

    /// Sets the maximum number of tracked threads.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidThreadLimit`] when `max_threads` is zero.
    pub fn with_max_threads(mut self, max_threads: u32) -> Result<Self, Error> {
        if max_threads == 0 {
            return Err(Error::InvalidThreadLimit(max_threads));
        }
        self.max_threads = max_threads;
        Ok(self)
    }

    /// Sets ring buffer capacity in bytes.
    ///
    /// Device page-size and allocation constraints require separate validation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidRingBufferSize`] unless `bytes` is a power of two
    /// of at least 4096 bytes.
    pub fn with_ring_buffer_bytes(mut self, bytes: u32) -> Result<Self, Error> {
        if bytes < 4096 || !bytes.is_power_of_two() {
            return Err(Error::InvalidRingBufferSize(bytes));
        }
        self.ring_buffer_bytes = bytes;
        Ok(self)
    }

    /// Sets the duration of retained history.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidRetention`] when `retention` is zero or cannot
    /// be represented as a `u64` count of nanoseconds.
    pub fn with_retention(mut self, retention: Duration) -> Result<Self, Error> {
        if retention.is_zero() || retention.as_nanos() > u128::from(u64::MAX) {
            return Err(Error::InvalidRetention(retention));
        }
        self.retention = retention;
        Ok(self)
    }

    /// Sets the maximum number of records held for timestamp ordering.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPendingRecordLimit`] when `limit` is zero.
    pub fn with_max_pending_records(mut self, limit: usize) -> Result<Self, Error> {
        if limit == 0 {
            return Err(Error::InvalidPendingRecordLimit(limit));
        }
        self.max_pending_records = limit;
        Ok(self)
    }

    /// Sets the maximum number of closed intervals retained for snapshot queries.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidRetainedIntervalLimit`] when `limit` is zero.
    pub fn with_max_retained_intervals(mut self, limit: usize) -> Result<Self, Error> {
        if limit == 0 {
            return Err(Error::InvalidRetainedIntervalLimit(limit));
        }
        self.max_retained_intervals = limit;
        Ok(self)
    }

    /// Controls whether the `sched_waking` raw tracepoint is attached.
    ///
    /// Disabled by default to avoid its overhead; scheduler state transitions
    /// rely on `sched_wakeup`, `sched_wakeup_new`, and `sched_switch`.
    #[must_use]
    pub const fn with_waking(mut self, enabled: bool) -> Self {
        self.include_waking = enabled;
        self
    }

    /// Returns whether `sched_waking` attachment is enabled.
    #[must_use]
    pub const fn include_waking(&self) -> bool {
        self.include_waking
    }

    /// Returns the selected process target.
    #[must_use]
    pub const fn target(&self) -> Target {
        self.target
    }

    /// Returns the maximum number of tracked threads.
    #[must_use]
    pub const fn max_threads(&self) -> u32 {
        self.max_threads
    }

    /// Returns ring buffer capacity in bytes.
    #[must_use]
    pub const fn ring_buffer_bytes(&self) -> u32 {
        self.ring_buffer_bytes
    }

    /// Returns the duration of retained history.
    #[must_use]
    pub const fn retention(&self) -> Duration {
        self.retention
    }

    /// Returns the maximum number of records held for timestamp ordering.
    #[must_use]
    pub const fn max_pending_records(&self) -> usize {
        self.max_pending_records
    }

    /// Returns the maximum number of closed intervals retained for snapshots.
    #[must_use]
    pub const fn max_retained_intervals(&self) -> usize {
        self.max_retained_intervals
    }
}

#[cfg(test)]
mod tests;
