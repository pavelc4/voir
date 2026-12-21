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
    assert_eq!(config.max_pending_records(), 4096);
    assert_eq!(config.max_retained_intervals(), 8192);
    assert!(!config.include_waking());
    assert!(config.with_waking(true).include_waking());
}

#[test]
fn valid_limits_can_be_combined_without_replacing_the_target() {
    let config = config()
        .with_max_threads(1)
        .unwrap()
        .with_ring_buffer_bytes(4096)
        .unwrap()
        .with_retention(Duration::from_nanos(1))
        .unwrap()
        .with_max_pending_records(10)
        .unwrap()
        .with_max_retained_intervals(20)
        .unwrap();
    assert_eq!(config.target().pid(), 42);
    assert_eq!(config.max_threads(), 1);
    assert_eq!(config.ring_buffer_bytes(), 4096);
    assert_eq!(config.retention(), Duration::from_nanos(1));
    assert_eq!(config.max_pending_records(), 10);
    assert_eq!(config.max_retained_intervals(), 20);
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

#[test]
fn pending_record_and_retained_interval_limits_reject_zero() {
    assert_eq!(
        config().with_max_pending_records(0),
        Err(Error::InvalidPendingRecordLimit(0))
    );
    assert_eq!(
        config().with_max_retained_intervals(0),
        Err(Error::InvalidRetainedIntervalLimit(0))
    );
}
