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

#[test]
fn snapshot_summarizes_per_lifetime_in_deterministic_order() {
    let key_a = TaskKey {
        epoch: NonZeroU64::new(1).unwrap(),
        tid: NonZeroU32::new(10).unwrap(),
        incarnation: NonZeroU64::new(1).unwrap(),
    };
    let key_b = TaskKey {
        epoch: NonZeroU64::new(1).unwrap(),
        tid: NonZeroU32::new(20).unwrap(),
        incarnation: NonZeroU64::new(2).unwrap(),
    };
    let make = |key, start_ns, end_ns, state, provisional| TaskInterval {
        key,
        interval: scheduler::Interval {
            start_ns,
            end_ns,
            state,
            provisional,
        },
    };
    let snapshot = Snapshot {
        window: 0..1_000,
        retained_from_ns: 0,
        intervals: vec![
            make(key_b, 100, 300, SchedulerState::Runnable, false),
            make(key_a, 0, 50, SchedulerState::Scheduled { cpu: 1 }, false),
            make(
                key_a,
                50,
                150,
                SchedulerState::SleepingOrBlocked { reported_state: 1 },
                false,
            ),
            make(
                key_a,
                150,
                200,
                SchedulerState::StoppedOrOther { reported_state: 4 },
                true,
            ),
            make(key_a, 200, 225, SchedulerState::Unknown, false),
        ],
        quality: Quality {
            integrity: Integrity::Live,
            attempted: 5,
            submitted: 5,
            ring_losses: 0,
            read_failures: 0,
            map_failures: 0,
            invalid_fields: 0,
            identity_failures: 0,
            decoder_errors: 0,
            rejected_reentry: 0,
            pending_records: 0,
            unresolved_samples: 0,
            vanished: 0,
        },
    };
    let summaries = snapshot.summarize();
    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].key, key_a);
    assert_eq!(summaries[0].scheduled_ns, 50);
    assert_eq!(summaries[0].runnable_ns, 0);
    assert_eq!(summaries[0].sleeping_ns, 100);
    assert_eq!(summaries[0].stopped_ns, 50);
    assert_eq!(summaries[0].unknown_ns, 25);
    assert_eq!(summaries[0].observed_ns(), 225);
    assert!(summaries[0].has_provisional);
    assert_eq!(
        summaries[0].to_string(),
        "epoch=1 tid=10 inc=1 scheduled=50ns runnable=0ns sleeping=100ns stopped=50ns unknown=25ns provisional"
    );
    assert_eq!(summaries[1].key, key_b);
    assert_eq!(summaries[1].runnable_ns, 200);
    assert!(!summaries[1].has_provisional);
}
