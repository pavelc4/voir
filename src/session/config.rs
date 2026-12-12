use std::time::Duration;

use super::Target;
use crate::Error;

/// A process target and numeric resource limits for an observation session.
///
/// Defaults are 128 threads, a 2 MiB ring buffer, and two seconds of retention.
/// These are initial settings, not measured capacities. Construction allocates
/// no collector resources and does not check device support or page alignment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionConfig {
    target: Target,
    max_threads: u32,
    ring_buffer_bytes: u32,
    retention: Duration,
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
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::SessionConfig;
    use crate::{Error, Target};

    fn config() -> SessionConfig {
        SessionConfig::new(Target::process(42).unwrap())
    }

    #[test]
    fn new_preserves_target_and_sets_initial_limits() {
        let config = config();
        assert_eq!(config.target().pid(), 42);
        assert_eq!(config.max_threads(), 128);
        assert_eq!(config.ring_buffer_bytes(), 2 * 1024 * 1024);
        assert_eq!(config.retention(), Duration::from_secs(2));
    }

    #[test]
    fn valid_limits_can_be_combined_without_replacing_the_target() {
        let config = config()
            .with_max_threads(1)
            .unwrap()
            .with_ring_buffer_bytes(4096)
            .unwrap()
            .with_retention(Duration::from_nanos(1))
            .unwrap();
        assert_eq!(config.target().pid(), 42);
        assert_eq!(config.max_threads(), 1);
        assert_eq!(config.ring_buffer_bytes(), 4096);
        assert_eq!(config.retention(), Duration::from_nanos(1));
    }

    #[test]
    fn zero_thread_limit_preserves_the_rejected_value() {
        assert_eq!(
            config().with_max_threads(0),
            Err(Error::InvalidThreadLimit(0))
        );
    }

    #[test]
    fn ring_size_rejects_zero_small_non_power_of_two_and_overflow_values() {
        for bytes in [0, 1, 2048, 4095, 4097, 12288, u32::MAX] {
            assert_eq!(
                config().with_ring_buffer_bytes(bytes),
                Err(Error::InvalidRingBufferSize(bytes))
            );
        }
    }

    #[test]
    fn representable_numeric_limits_do_not_claim_allocation_support() {
        let config = config()
            .with_max_threads(u32::MAX)
            .unwrap()
            .with_ring_buffer_bytes(1 << 31)
            .unwrap()
            .with_retention(Duration::from_nanos(u64::MAX))
            .unwrap();
        assert_eq!(config.max_threads(), u32::MAX);
        assert_eq!(config.ring_buffer_bytes(), 1 << 31);
        assert_eq!(config.retention(), Duration::from_nanos(u64::MAX));
    }

    #[test]
    fn zero_or_unrepresentable_retention_is_rejected() {
        for retention in [
            Duration::ZERO,
            Duration::from_nanos(u64::MAX) + Duration::from_nanos(1),
            Duration::MAX,
        ] {
            assert_eq!(
                config().with_retention(retention),
                Err(Error::InvalidRetention(retention))
            );
        }
    }
}
