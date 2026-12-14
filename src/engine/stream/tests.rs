use super::*;
use crate::observation::{
    Event, TaskIdentity,
    health::{CpuHealth, Health},
};

pub(super) fn task(tid: u32, birth: u64) -> TaskIdentity {
    TaskIdentity::Thread {
        tid: tid.try_into().unwrap(),
        tgid: Some(42.try_into().unwrap()),
        start_boottime_ns: Some(birth.try_into().unwrap()),
    }
}

pub(super) fn fork(epoch: u64, sequence: u64, time: u64, cpu: u32) -> Record {
    Record {
        meta: Meta {
            ktime_ns: time,
            sequence: sequence.try_into().unwrap(),
            session_epoch: epoch.try_into().unwrap(),
            cpu,
        },
        event: Event::Fork {
            parent: task(42, 100),
            child: task(43, 200),
        },
    }
}

pub(super) fn exit(epoch: u64, sequence: u64, time: u64, cpu: u32) -> Record {
    Record {
        meta: Meta {
            ktime_ns: time,
            sequence: sequence.try_into().unwrap(),
            session_epoch: epoch.try_into().unwrap(),
            cpu,
        },
        event: Event::Exit {
            task: task(43, 200),
        },
    }
}

pub(super) fn health(epoch: u64, cpus: &[(u64, u64)]) -> Health {
    Health {
        epoch: epoch.try_into().unwrap(),
        finalized: true,
        per_cpu: cpus
            .iter()
            .map(|&(attempted, submitted)| CpuHealth {
                counters: [attempted, submitted, 0, 0, 0, 0, 0, 0],
                ..CpuHealth::default()
            })
            .collect(),
        decoder_errors: 0,
        identity_errors: 0,
    }
}

pub(super) fn stream(cpus: usize) -> Stream {
    Stream::new(
        42.try_into().unwrap(),
        7.try_into().unwrap(),
        8.try_into().unwrap(),
        cpus.try_into().unwrap(),
        8.try_into().unwrap(),
        32.try_into().unwrap(),
        100.try_into().unwrap(),
    )
    .unwrap()
}

#[test]
fn quality_distinguishes_unresolved_samples_pending_output_and_loss() {
    let mut stream = stream(2);
    let mut snapshot = super::bootstrap::snapshot(&[(42, 10), (44, 20)], 1);
    snapshot.threads[0].read_ns = (1, 5);
    stream.bootstrap(&snapshot, 10.try_into().unwrap()).unwrap();
    let mut counters = health(7, &[(1, 1), (1, 1)]);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.observe(exit(7, 1, 20, 1)).unwrap();
    let live = stream.quality(&counters, false);
    assert_eq!(live.integrity, Integrity::Live);
    assert_eq!(
        (live.vanished, live.unresolved_samples, live.pending_records),
        (1, 2, 2)
    );
    stream.finish(&counters).unwrap();
    stream.next().unwrap().unwrap();
    assert_eq!(
        stream.quality(&counters, true).integrity,
        Integrity::Draining
    );
    stream.next().unwrap().unwrap();
    let clean = stream.quality(&counters, true);
    assert_eq!(clean.integrity, Integrity::Finalized);
    assert_eq!(
        (clean.attempted, clean.submitted, clean.ring_losses),
        (2, 2, 0)
    );
    assert_eq!((clean.unresolved_samples, clean.pending_records), (1, 0));
    counters.epoch = stream.restart().unwrap();
    counters.per_cpu[1].counters[STAT_RESERVATION_FAILED] = 2;
    counters.per_cpu[0].counters[STAT_MAP_FAILED] = 3;
    assert!(stream.finish(&counters).is_err());
    let failed = stream.quality(&counters, true);
    assert_eq!(failed.integrity, Integrity::Invalid);
    assert_eq!((failed.ring_losses, failed.map_failures), (2, 3));
    assert!(stream.snapshot(0..100).is_err());
}

#[test]
fn budget_exhaustion_defers_release_until_the_ring_has_been_drained() {
    let mut stream = stream(2);
    let birth = fork(7, 1, 10, 0);
    let death = exit(7, 1, 20, 1);
    stream.observe(death).unwrap();
    stream.after_drain(30, true).unwrap();
    assert!(stream.next_event().unwrap().is_none());
    stream.observe(birth).unwrap();
    stream.after_drain(31, false).unwrap();
    assert_eq!(stream.next_event().unwrap().unwrap().0, birth);
    let (record, intervals) = stream.next_event().unwrap().unwrap();
    assert_eq!(record, death);
    assert_eq!(intervals[0].unwrap().start_ns(), 10);
    assert!(matches!(
        stream.after_drain(29, true),
        Err(Error::Reorder(reorder::Error::Watermark { .. }))
    ));
    assert!(stream.snapshot(0..100).is_err());
}

#[test]
fn live_deadline_tracks_the_oldest_record_and_the_exclusive_boundary() {
    let mut stream = stream(2);
    assert_eq!(stream.release_in(0), None);
    stream.observe(exit(7, 1, 20, 1)).unwrap();
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    assert_eq!(stream.release_in(10 + REORDER_NS), Some(1));
    assert_eq!(stream.release_in(11 + REORDER_NS), Some(0));
    stream.after_drain(11, false).unwrap();
    stream.next().unwrap().unwrap();
    assert_eq!(stream.release_in(11 + REORDER_NS), Some(10));
    stream.after_drain(21, false).unwrap();
    stream.next().unwrap().unwrap();
    assert_eq!(stream.release_in(u64::MAX), None);
}

#[test]
fn ordered_records_on_each_cpu_finish_with_clean_health() {
    let mut stream = stream(2);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.observe(exit(7, 1, 20, 1)).unwrap();
    stream.finish(&health(7, &[(1, 1), (1, 1)])).unwrap();
    while stream.next().unwrap().is_some() {}
    assert!(stream.registry().entries().unwrap().any(|entry| {
        matches!(entry.status, registry::Status::Active { key, .. } if key.epoch.get() == 7)
    }));
}

#[test]
fn retained_snapshot_clips_closed_intervals_and_ignores_out_of_range_windows() {
    let mut stream = stream(2);
    stream
        .observe(fork(7, 1, 10, 0))
        .expect("first record is valid");
    stream
        .observe(exit(7, 1, 20, 1))
        .expect("second CPU sequence is valid");
    stream
        .finish(&health(7, &[(1, 1), (1, 1)]))
        .expect("final health matches the records");
    while stream.next().unwrap().is_some() {}

    let clipped = stream.snapshot(0..15).unwrap();
    assert_eq!(clipped.len(), 1);
    assert_eq!(
        (clipped[0].interval.start_ns, clipped[0].interval.end_ns),
        (10, 15)
    );
    assert_eq!(stream.snapshot(20..30).unwrap(), []);
}

#[test]
fn snapshot_keeps_unknown_coverage_and_clips_provisional_open_intervals() {
    let mut stream = stream(2);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.observe(exit(7, 1, 20, 1)).unwrap();
    stream.advance(30).unwrap();

    assert!(stream.next().unwrap().is_some());
    assert_eq!(stream.snapshot(12..15).unwrap(), []);
    assert!(stream.next().unwrap().is_some());
    assert!(stream.next().unwrap().is_none());

    let clipped = stream.snapshot(12..15).unwrap();
    assert_eq!(clipped.len(), 1);
    assert_eq!((clipped[0].start_ns(), clipped[0].end_ns()), (12, 15));
    assert!(!clipped[0].is_provisional());
    assert_eq!(clipped[0].state(), crate::SchedulerState::Unknown);

    let bounded = stream.snapshot(5..100).unwrap();
    let open = bounded
        .iter()
        .find(|interval| interval.is_provisional())
        .expect("active task state remains available provisionally");
    assert_eq!((open.start_ns(), open.end_ns()), (10, 30));
}

#[test]
fn snapshot_omits_open_intervals_while_finalized_records_are_pending() {
    let mut stream = stream(2);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.observe(exit(7, 1, 20, 1)).unwrap();
    stream.advance(15).unwrap();
    assert!(stream.next().unwrap().is_some());
    stream.finish(&health(7, &[(1, 1), (1, 1)])).unwrap();

    assert_eq!(stream.snapshot(10..25).unwrap(), []);
    assert!(stream.next().unwrap().is_some());
    assert!(stream.next().unwrap().is_none());

    let snapshot = stream.snapshot(10..25).unwrap();
    assert_eq!(snapshot.len(), 2);
    assert_eq!(
        snapshot
            .iter()
            .filter(|interval| interval.is_provisional())
            .count(),
        1
    );
}

#[test]
fn a_sequence_gap_invalidates_before_registry_processing() {
    let mut stream = stream(1);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    assert!(matches!(
        stream.observe(exit(7, 3, 20, 0)),
        Err(Error::Sequence {
            cpu: 0,
            expected: 2,
            actual: 3
        })
    ));
    assert!(matches!(
        stream.registry().entries(),
        Err(registry::Error::Invalidated)
    ));
}

#[test]
fn final_health_catches_a_lost_last_record_without_a_following_gap() {
    let mut stream = stream(1);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    assert!(matches!(
        stream.finish(&health(7, &[(2, 1)])),
        Err(Error::FinalSequence {
            cpu: 0,
            observed: 1,
            attempted: 2,
            submitted: 1
        })
    ));
    assert!(matches!(
        stream.registry().entries(),
        Err(registry::Error::Invalidated)
    ));
}

#[test]
fn restart_after_loss_allocates_a_new_epoch_and_resets_sequences() {
    let mut stream = stream(1);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.advance(11).unwrap();
    stream.next().unwrap().unwrap();
    let registry::Status::Active { key: old_key, .. } =
        stream.registry().entries().unwrap().next().unwrap().status
    else {
        panic!("missing active lifetime");
    };
    assert!(stream.finish(&health(7, &[(2, 1)])).is_err());
    assert_eq!(stream.restart().unwrap().get(), 8);
    stream.observe(fork(8, 1, 30, 0)).unwrap();
    stream.finish(&health(8, &[(1, 1)])).unwrap();
    stream.next().unwrap().unwrap();
    assert!(stream.registry().entries().unwrap().all(|entry| {
        matches!(entry.status, registry::Status::Active { key, .. } if key.epoch.get() == 8)
    }));
    let registry::Status::Active { key: new_key, .. } =
        stream.registry().entries().unwrap().next().unwrap().status
    else {
        panic!("missing recovered lifetime");
    };
    assert_eq!(old_key.tid, new_key.tid);
    assert_eq!(old_key.incarnation, new_key.incarnation);
    assert_ne!(old_key, new_key);
}

#[test]
fn nonzero_failure_counters_invalidate_final_health() {
    let mut stream = stream(1);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    let mut final_health = health(7, &[(1, 1)]);
    final_health.per_cpu[0].counters[STAT_RESERVATION_FAILED] = 1;
    assert!(matches!(
        stream.finish(&final_health),
        Err(Error::Counter { cpu: 0, .. })
    ));
}

#[test]
fn a_finished_stream_rejects_more_records() {
    let mut stream = stream(1);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.finish(&health(7, &[(1, 1)])).unwrap();
    assert!(matches!(
        stream.observe(exit(7, 2, 20, 0)),
        Err(Error::Finished)
    ));
}

#[test]
fn leading_gaps_duplicates_and_regressions_are_rejected_per_cpu() {
    for (first, next, expected) in [(0, 2, 1), (1, 1, 2), (2, 1, 3), (1, 3, 2)] {
        let mut continuity = Continuity::new(7.try_into().unwrap(), 2.try_into().unwrap()).unwrap();
        for sequence in 1..=first {
            continuity.observe(fork(7, sequence, 10, 0).meta).unwrap();
        }
        assert!(matches!(
            continuity.observe(fork(7, next, 20, 0).meta),
            Err(Error::Sequence { cpu: 0, expected: value, actual }) if value == expected && actual == next
        ));
        assert_eq!(continuity.last[0].0, first);
        assert!(matches!(
            continuity.observe(fork(7, 1, 20, 1).meta),
            Err(Error::Invalidated)
        ));
    }
}

#[test]
fn wrong_epoch_or_cpu_cannot_seed_a_registry_slot() {
    let mut wrong_epoch = stream(1);
    assert!(matches!(
        wrong_epoch.observe(fork(6, 1, 10, 0)),
        Err(Error::Epoch {
            expected: 7,
            actual: 6
        })
    ));
    let mut wrong_cpu = stream(1);
    assert!(matches!(
        wrong_cpu.observe(fork(7, 1, 10, u32::MAX)),
        Err(Error::Cpu {
            actual: u32::MAX,
            count: 1
        })
    ));
    assert_eq!(wrong_cpu.continuity.last, [(0, 0)]);
    assert!(matches!(
        wrong_cpu.registry().entries(),
        Err(registry::Error::Invalidated)
    ));
}

#[test]
fn final_health_requires_the_same_epoch_cpu_inventory_and_a_completed_drain() {
    let mut wrong_epoch = stream(1);
    assert!(matches!(
        wrong_epoch.finish(&health(6, &[(0, 0)])),
        Err(Error::Epoch {
            expected: 7,
            actual: 6
        })
    ));
    for count in [0, 2] {
        let mut stream = stream(1);
        assert!(
            matches!(stream.finish(&health(7, &vec![(0, 0); count])), Err(Error::CpuCount { expected: 1, actual }) if actual == count)
        );
    }
    let mut stream = stream(1);
    let mut live = health(7, &[(8, 6)]);
    live.finalized = false;
    assert!(matches!(stream.finish(&live), Err(Error::NotFinal)));
    assert!(matches!(
        stream.finish(&health(7, &[(0, 0)])),
        Err(Error::Invalidated)
    ));
}

#[test]
fn empty_cpus_and_filtered_records_do_not_imply_missing_target_events() {
    let mut stream = stream(2);
    let mut final_health = health(7, &[(0, 0), (0, 0)]);
    final_health.per_cpu[1].counters[voir_wire::STAT_FILTERED] = u64::MAX;
    stream.finish(&final_health).unwrap();
    assert_eq!(stream.registry().entries().unwrap().len(), 0);
}

#[test]
fn all_producer_failures_including_presequence_errors_invalidate_the_epoch() {
    for index in [
        STAT_RESERVATION_FAILED,
        STAT_READ_FAILED,
        STAT_INVALID_FIELDS,
        STAT_IDENTITY_FAILED,
        STAT_MAP_FAILED,
    ] {
        let mut stream = stream(2);
        stream.observe(fork(7, 1, 10, 0)).unwrap();
        let mut final_health = health(7, &[(1, 1), (0, 0)]);
        final_health.per_cpu[1].counters[index] = u64::MAX;
        assert!(
            matches!(stream.finish(&final_health), Err(Error::Counter { cpu: 1, index: actual, count: u64::MAX }) if actual == index)
        );
        assert!(matches!(
            stream.registry().open_interval(42.try_into().unwrap(), 20),
            Err(registry::Error::Invalidated)
        ));
    }
}

#[test]
fn reader_errors_busy_guards_and_each_reentry_kind_prevent_finalization() {
    for (decoder, identity) in [(1, 0), (0, 1), (u64::MAX, u64::MAX)] {
        let mut stream = stream(1);
        let mut final_health = health(7, &[(0, 0)]);
        final_health.decoder_errors = decoder;
        final_health.identity_errors = identity;
        assert!(
            matches!(stream.finish(&final_health), Err(Error::ReaderErrors { decoder: actual_decoder, identity: actual_identity }) if actual_decoder == decoder && actual_identity == identity)
        );
    }
    let mut stream = stream(1);
    let mut final_health = health(7, &[(0, 0)]);
    final_health.per_cpu[0].busy = true;
    assert!(matches!(
        stream.finish(&final_health),
        Err(Error::Busy { cpu: 0 })
    ));
    for kind in 1..=voir_wire::HOOK_COUNT {
        let mut stream = self::stream(1);
        let mut final_health = health(7, &[(0, 0)]);
        final_health.per_cpu[0].rejected_reentry[kind - 1] = 3;
        assert!(
            matches!(stream.finish(&final_health), Err(Error::Reentry { cpu: 0, kind: actual, count: 3, wakeup: None }) if actual == kind)
        );
    }
}

#[test]
fn wakeup_attribution_describes_loss_without_permitting_a_partial_snapshot() {
    use voir_wire::{KIND_EXIT, KIND_FORK, KIND_WAKEUP, KIND_WAKING};

    for (hook, target, unknown, lost) in [
        (KIND_WAKEUP, 1, 0, 1),
        (KIND_WAKING, 0, 2, 2),
        (KIND_WAKEUP, u64::MAX, 1, u64::MAX),
    ] {
        let mut stream = stream(1);
        stream.observe(fork(7, 1, 10, 0)).unwrap();
        let mut final_health = health(7, &[(1, 1)]);
        let cpu = &mut final_health.per_cpu[0];
        cpu.rejected_reentry[usize::from(hook) - 1] = lost;
        let wakes = if hook == KIND_WAKEUP {
            &mut cpu.wakeups
        } else {
            &mut cpu.wakings
        };
        wakes[usize::from(KIND_FORK) - 1].other = 1;
        let rejected = &mut wakes[usize::from(KIND_EXIT) - 1];
        rejected.target = target;
        rejected.other = 1;
        rejected.unknown = unknown;
        assert!(matches!(
            stream.finish(&final_health),
            Err(Error::Reentry { cpu: 0, kind, count, wakeup: Some((6, detail)) })
                if kind == usize::from(hook) && count == lost && detail.target == target
                    && detail.other == 1 && detail.unknown == unknown
        ));
        assert!(matches!(stream.history(), Err(Error::Invalidated)));
    }
}

#[test]
fn unrelated_nested_wakeups_allow_a_complete_snapshot() {
    let mut stream = stream(1);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    let mut final_health = health(7, &[(1, 1)]);
    final_health.per_cpu[0].wakeups[usize::from(voir_wire::KIND_FORK) - 1].other = 1;
    final_health.per_cpu[0].wakings[usize::from(voir_wire::KIND_FORK) - 1].other = 1;
    stream.finish(&final_health).unwrap();
    assert!(stream.history().is_ok());
}

#[test]
fn undelivered_submissions_missing_last_attempts_and_counter_resets_are_detected() {
    for (attempted, submitted) in [(2, 2), (2, 1), (1, 2), (0, 1), (0, 0)] {
        let mut stream = stream(1);
        stream.observe(fork(7, 1, 10, 0)).unwrap();
        assert!(
            matches!(stream.finish(&health(7, &[(attempted, submitted)])), Err(Error::FinalSequence { cpu: 0, observed: 1, attempted: actual_attempted, submitted: actual_submitted }) if actual_attempted == attempted && actual_submitted == submitted)
        );
    }
    let mut stream = stream(1);
    assert!(matches!(
        stream.finish(&health(7, &[(1, 1)])),
        Err(Error::FinalSequence {
            observed: 0,
            attempted: 1,
            submitted: 1,
            ..
        })
    ));
}

#[test]
fn exhausted_sequences_and_epochs_never_wrap_or_reopen_the_same_epoch() {
    let mut continuity = Continuity::new(7.try_into().unwrap(), 1.try_into().unwrap()).unwrap();
    continuity.last[0].0 = u64::MAX - 1;
    continuity.observe(fork(7, u64::MAX, 10, 0).meta).unwrap();
    assert!(matches!(
        continuity.observe(fork(7, 1, 20, 0).meta),
        Err(Error::SequenceExhausted { cpu: 0 })
    ));
    let mut stream = stream(1);
    assert!(matches!(
        stream.finish(&health(7, &[(u64::MAX, u64::MAX)])),
        Err(Error::SequenceExhausted { cpu: 0 })
    ));
    stream.continuity.epoch = NonZeroU64::MAX;
    assert!(matches!(stream.restart(), Err(Error::EpochExhausted)));
    assert_eq!(stream.continuity.epoch, NonZeroU64::MAX);
    assert!(matches!(
        stream.observe(fork(u64::MAX, 1, 10, 0)),
        Err(Error::Invalidated)
    ));
}

#[test]
fn restart_requires_an_ended_epoch_and_rejects_old_records_and_health() {
    let mut stream = stream(1);
    assert!(matches!(stream.restart(), Err(Error::StillOpen)));
    stream.finish(&health(7, &[(0, 0)])).unwrap();
    assert_eq!(stream.restart().unwrap().get(), 8);
    assert!(matches!(
        stream.observe(fork(7, 1, 10, 0)),
        Err(Error::Epoch {
            expected: 8,
            actual: 7
        })
    ));
    assert_eq!(stream.restart().unwrap().get(), 9);
    assert!(matches!(
        stream.finish(&health(8, &[(0, 0)])),
        Err(Error::Epoch {
            expected: 9,
            actual: 8
        })
    ));
    assert_eq!(stream.restart().unwrap().get(), 10);
}

#[test]
fn seed_candidates_and_registry_failures_share_stream_invalidation() {
    let mut stream = stream(1);
    let snapshot = super::bootstrap::snapshot(&[(42, 10)], 0);
    stream.bootstrap(&snapshot, 10.try_into().unwrap()).unwrap();
    assert!(matches!(
        stream.registry().entries().unwrap().next().unwrap().status,
        registry::Status::Candidate
    ));
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.advance(11).unwrap();
    stream.next().unwrap().unwrap();
    assert!(matches!(
        stream.bootstrap(&snapshot, 10.try_into().unwrap()),
        Err(Error::Registry(registry::Error::SamplesAfterEvents))
    ));
    assert!(matches!(
        stream.observe(exit(7, 2, 20, 0)),
        Err(Error::Invalidated)
    ));
    stream.restart().unwrap();
    assert_eq!(stream.registry().entries().unwrap().len(), 0);
    stream.observe(fork(8, 1, 30, 0)).unwrap();
    assert!(matches!(
        stream.observe(exit(8, 2, 20, 0)),
        Err(Error::CpuTime {
            cpu: 0,
            last_ns: 30,
            actual_ns: 20
        })
    ));
    assert!(matches!(
        stream.finish(&health(8, &[(2, 2)])),
        Err(Error::Invalidated)
    ));
}

#[test]
fn impossible_cpu_reservation_keeps_the_allocation_error() {
    let error = Continuity::new(7.try_into().unwrap(), NonZeroUsize::MAX)
        .err()
        .unwrap();
    let Error::Allocation(source) = error else {
        panic!("expected allocation failure")
    };
    assert_ne!(source.to_string(), "");
}

#[test]
fn decoded_wire_records_cannot_cross_a_transport_gap_into_the_registry() {
    let mut stream = stream(1);
    let mut bytes = [0_u8; voir_wire::FORK_SIZE as usize];
    bytes[0..2].copy_from_slice(&voir_wire::VERSION.to_le_bytes());
    bytes[2..4].copy_from_slice(&voir_wire::FORK_SIZE.to_le_bytes());
    bytes[4..6].copy_from_slice(&voir_wire::KIND_FORK.to_le_bytes());
    bytes[8..16].copy_from_slice(&10_u64.to_le_bytes());
    bytes[16..24].copy_from_slice(&1_u64.to_le_bytes());
    bytes[24..32].copy_from_slice(&7_u64.to_le_bytes());
    for (offset, tid, birth) in [(40, 42_u32, 100_u64), (56, 43, 200)] {
        bytes[offset..offset + 4].copy_from_slice(&tid.to_le_bytes());
        bytes[offset + 4..offset + 8].copy_from_slice(&42_u32.to_le_bytes());
        bytes[offset + 8..offset + 16].copy_from_slice(&birth.to_le_bytes());
    }
    stream
        .observe(crate::backend::decoder::decode(&bytes).unwrap())
        .unwrap();
    bytes[16..24].copy_from_slice(&3_u64.to_le_bytes());
    assert!(matches!(
        stream.observe(crate::backend::decoder::decode(&bytes).unwrap()),
        Err(Error::Sequence {
            expected: 2,
            actual: 3,
            ..
        })
    ));
    assert!(matches!(
        stream.registry().entries(),
        Err(registry::Error::Invalidated)
    ));
}
