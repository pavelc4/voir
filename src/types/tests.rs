use std::num::{NonZeroU32, NonZeroU64};

use super::*;

#[test]
fn quality_reports_loss_or_error_and_formats_for_logging() {
    let clean = Quality {
        integrity: Integrity::Finalized,
        attempted: 10,
        submitted: 10,
        ring_losses: 0,
        read_failures: 0,
        map_failures: 0,
        invalid_fields: 0,
        identity_failures: 0,
        decoder_errors: 0,
        rejected_reentry: 0,
        pending_records: 0,
        unresolved_samples: 1,
        vanished: 2,
    };
    assert!(!clean.has_loss_or_error());
    assert!(clean.to_string().contains("integrity=finalized"));
    assert!(clean.to_string().contains("unresolved_samples=1"));

    let mut invalid = clean;
    invalid.integrity = Integrity::Invalid;
    assert!(invalid.has_loss_or_error());

    let mut mismatch = clean;
    mismatch.submitted = 9;
    assert!(mismatch.has_loss_or_error());

    let mut dropped = clean;
    dropped.ring_losses = 1;
    assert!(dropped.has_loss_or_error());
}

#[test]
fn interval_reports_duration_and_formats_provisional_marker() {
    let interval = TaskInterval {
        key: TaskKey {
            epoch: NonZeroU64::new(3).unwrap(),
            tid: NonZeroU32::new(42).unwrap(),
            incarnation: NonZeroU64::new(2).unwrap(),
        },
        interval: scheduler::Interval {
            start_ns: 100,
            end_ns: 350,
            state: SchedulerState::Scheduled { cpu: 5 },
            provisional: true,
        },
    };
    assert_eq!(interval.duration_ns(), 250);
    assert_eq!(
        interval.to_string(),
        "epoch=3 tid=42 inc=2 [100, 350) scheduled(cpu=5) provisional"
    );
}
