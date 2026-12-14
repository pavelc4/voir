use std::time::Instant;

use super::*;
use crate::{
    engine::scheduler::{Interval, State},
    observation::{Meta, WakeKind},
};

pub(super) fn task(tid: u32, process: u32, birth: u64) -> TaskIdentity {
    TaskIdentity::Thread {
        tid: tid.try_into().unwrap(),
        tgid: Some(process.try_into().unwrap()),
        start_boottime_ns: Some(birth.try_into().unwrap()),
    }
}

pub(super) fn registry(limit: usize) -> Registry {
    Registry::new(
        42.try_into().unwrap(),
        7.try_into().unwrap(),
        limit.try_into().unwrap(),
    )
    .unwrap()
}

pub(super) fn record(time: u64, event: Event) -> Record {
    Record {
        meta: Meta {
            ktime_ns: time,
            sequence: 1.try_into().unwrap(),
            session_epoch: 7.try_into().unwrap(),
            cpu: 3,
        },
        event,
    }
}

pub(super) fn wake(time: u64, task: TaskIdentity) -> Record {
    record(
        time,
        Event::Wake {
            task,
            target_cpu: 3,
            kind: WakeKind::Wakeup,
        },
    )
}

pub(super) fn fork(time: u64, parent: TaskIdentity, child: TaskIdentity) -> Record {
    record(time, Event::Fork { parent, child })
}

pub(super) fn switch(time: u64, prev: TaskIdentity, next: TaskIdentity) -> Record {
    record(
        time,
        Event::Switch {
            prev,
            next,
            prev_state: 0,
        },
    )
}

pub(super) fn exit(time: u64, task: TaskIdentity) -> Record {
    record(time, Event::Exit { task })
}

fn sample(ticks: u64) -> BirthSample {
    BirthSample::new(ticks, 10.try_into().unwrap(), Instant::now()).unwrap()
}

fn entries(registry: &Registry) -> Vec<Entry> {
    registry.entries().unwrap().collect()
}

fn interval(
    tid: u32,
    generation: u64,
    start_ns: u64,
    end_ns: u64,
    state: State,
    provisional: bool,
) -> TaskInterval {
    TaskInterval {
        key: Key {
            epoch: 7.try_into().unwrap(),
            tid: tid.try_into().unwrap(),
            incarnation: generation.try_into().unwrap(),
        },
        interval: Interval {
            start_ns,
            end_ns,
            state,
            provisional,
        },
    }
}

fn assert_invalidated(registry: &mut Registry) {
    assert!(registry.invalidated);
    assert!(registry.threads.iter().all(|thread| thread.key().is_none()));
    assert!(matches!(registry.entries(), Err(Error::Invalidated)));
    assert!(matches!(
        registry.open_interval(42.try_into().unwrap(), u64::MAX),
        Err(Error::Invalidated)
    ));
    assert!(matches!(
        registry.seed(99.try_into().unwrap(), sample(1)),
        Err(Error::Invalidated)
    ));
    assert!(matches!(
        registry.observe(wake(u64::MAX, task(42, 42, 500))),
        Err(Error::Invalidated)
    ));
}

#[test]
fn samples_stay_sorted_candidates_without_keys_or_scheduler_coverage() {
    let mut registry = registry(3);
    let first = sample(50);
    let second = sample(100);
    registry.seed(43.try_into().unwrap(), second).unwrap();
    registry.seed(42.try_into().unwrap(), first).unwrap();
    assert_eq!(
        entries(&registry),
        [
            Entry {
                tid: 42.try_into().unwrap(),
                sample: Some(first),
                sampled_incarnation: None,
                status: Status::Candidate,
            },
            Entry {
                tid: 43.try_into().unwrap(),
                sample: Some(second),
                sampled_incarnation: None,
                status: Status::Candidate,
            },
        ]
    );
    for tid in [42, 43, 99] {
        assert!(
            registry
                .open_interval(tid.try_into().unwrap(), u64::MAX)
                .unwrap()
                .is_none()
        );
    }
    assert!(registry.last_ns.is_none());
    registry.observe(wake(10, task(90, 90, 100))).unwrap();
    assert!(
        registry
            .entries()
            .unwrap()
            .all(|entry| entry.status == Status::Candidate)
    );
    assert!(
        registry
            .open_interval(42.try_into().unwrap(), 20)
            .unwrap()
            .is_none()
    );
}

#[test]
fn exact_admission_keeps_sample_matches_and_mismatches_as_metadata() {
    let mut registry = registry(2);
    for tid in [42, 43] {
        registry.seed(tid.try_into().unwrap(), sample(50)).unwrap();
    }
    registry.observe(wake(10, task(42, 42, 502))).unwrap();
    registry.observe(wake(20, task(43, 42, 600))).unwrap();
    for (entry, matches) in registry.entries().unwrap().zip([true, false]) {
        assert!(
            matches!(entry.status, Status::Active { key, sample_match: Some(value) }
            if key.tid == entry.tid && key.incarnation.get() == 1 && value == matches)
        );
    }
    assert_eq!(
        registry.open_interval(43.try_into().unwrap(), 30).unwrap(),
        Some(interval(43, 1, 20, 30, State::Runnable, true))
    );
}

#[test]
fn one_switch_closes_both_target_threads_in_participant_order() {
    let mut registry = registry(2);
    let first = task(43, 42, 600);
    let second = task(42, 42, 500);
    registry.observe(wake(10, first)).unwrap();
    registry.observe(wake(10, second)).unwrap();
    registry
        .observe(switch(20, TaskIdentity::Idle { cpu: 3 }, first))
        .unwrap();
    assert_eq!(
        registry.observe(switch(30, first, second)).unwrap(),
        [
            Some(interval(43, 1, 20, 30, State::Scheduled { cpu: 3 }, false)),
            Some(interval(42, 1, 10, 30, State::Runnable, false)),
        ]
    );
    assert_eq!(
        registry.open_interval(43.try_into().unwrap(), 40).unwrap(),
        Some(interval(43, 1, 30, 40, State::Runnable, true))
    );
    assert_eq!(
        registry.open_interval(42.try_into().unwrap(), 40).unwrap(),
        Some(interval(42, 1, 30, 40, State::Scheduled { cpu: 3 }, true))
    );
}

#[test]
fn fork_admits_both_selected_participants_and_excludes_child_processes() {
    let mut registry = registry(3);
    let parent = task(42, 42, 500);
    let child = task(43, 42, 600);
    assert_eq!(
        registry.observe(fork(10, parent, child)).unwrap(),
        [None; 2]
    );
    for tid in [42, 43] {
        assert_eq!(
            registry.open_interval(tid.try_into().unwrap(), 20).unwrap(),
            Some(interval(tid, 1, 10, 20, State::Unknown, true))
        );
    }
    registry
        .observe(fork(20, parent, task(44, 44, 700)))
        .unwrap();
    assert_eq!(registry.entries().unwrap().len(), 2);
    assert!(
        registry
            .open_interval(44.try_into().unwrap(), 30)
            .unwrap()
            .is_none()
    );
}

#[test]
fn foreign_tasks_and_idle_never_consume_slots_or_claim_state() {
    let mut registry = registry(1);
    registry.observe(wake(0, task(90, 90, 100))).unwrap();
    registry
        .observe(switch(1, TaskIdentity::Idle { cpu: 3 }, task(90, 90, 100)))
        .unwrap();
    assert_eq!(entries(&registry), []);
    registry.observe(wake(2, task(42, 42, 500))).unwrap();
    let foreign = TaskIdentity::Thread {
        tid: 90.try_into().unwrap(),
        tgid: Some(90.try_into().unwrap()),
        start_boottime_ns: None,
    };
    assert_eq!(registry.observe(wake(3, foreign)).unwrap(), [None; 2]);
    assert_eq!(registry.entries().unwrap().len(), 1);
}

#[test]
fn exited_slots_keep_generations_at_capacity_through_repeated_lifetimes() {
    let mut registry = registry(2);
    let parent = task(42, 42, 500);
    let first = task(43, 42, 1002);
    registry.seed(43.try_into().unwrap(), sample(100)).unwrap();
    registry.observe(fork(10, parent, first)).unwrap();
    registry.observe(exit(20, first)).unwrap();
    assert_eq!(entries(&registry)[1].status, Status::Exited);
    assert!(
        registry
            .open_interval(43.try_into().unwrap(), 25)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        registry
            .observe(switch(25, first, TaskIdentity::Idle { cpu: 3 }))
            .unwrap(),
        [None; 2]
    );
    let second = task(43, 42, 1004);
    registry.observe(fork(30, parent, second)).unwrap();
    assert_eq!(registry.entries().unwrap().len(), 2);
    assert_eq!(
        registry.open_interval(43.try_into().unwrap(), 40).unwrap(),
        Some(interval(43, 2, 30, 40, State::Unknown, true))
    );
    assert!(matches!(
        entries(&registry)[1].status,
        Status::Active {
            sample_match: Some(true),
            ..
        }
    ));
}

#[test]
fn capacity_failure_never_evicts_an_exited_slot_or_accepts_half_a_record() {
    let mut registry = registry(1);
    registry.observe(wake(0, task(42, 42, 500))).unwrap();
    registry.observe(exit(1, task(42, 42, 500))).unwrap();
    assert!(matches!(
        registry.observe(fork(2, task(42, 42, 500), task(43, 42, 600))),
        Err(Error::Capacity { limit: 1 })
    ));
    assert_eq!(registry.threads.len(), 1);
    assert_eq!(registry.threads[0].generation, 1);
    assert_invalidated(&mut registry);

    let mut registry = self::registry(1);
    assert!(matches!(
        registry.observe(switch(0, task(42, 42, 500), task(43, 42, 600))),
        Err(Error::Capacity { limit: 1 })
    ));
    assert!(registry.threads.is_empty());
    assert_invalidated(&mut registry);
}

#[test]
fn duplicate_over_capacity_and_late_samples_fail_explicitly() {
    for case in 0..3 {
        let mut registry = registry(1);
        registry.seed(42.try_into().unwrap(), sample(50)).unwrap();
        let result = match case {
            0 => registry.seed(42.try_into().unwrap(), sample(60)),
            1 => registry.seed(43.try_into().unwrap(), sample(60)),
            _ => {
                registry.observe(wake(0, task(42, 42, 500))).unwrap();
                registry.seed(43.try_into().unwrap(), sample(60))
            }
        };
        match case {
            0 => assert!(matches!(result, Err(Error::DuplicateSample { tid }) if tid.get() == 42)),
            1 => assert!(matches!(result, Err(Error::Capacity { limit: 1 }))),
            _ => assert!(matches!(result, Err(Error::SamplesAfterEvents))),
        }
        assert_invalidated(&mut registry);
    }
}

#[test]
fn incomplete_or_changed_metadata_invalidates_all_active_threads() {
    let leader = task(42, 42, 500);
    for rejected in [
        TaskIdentity::Thread {
            tid: 99.try_into().unwrap(),
            tgid: None,
            start_boottime_ns: Some(900.try_into().unwrap()),
        },
        TaskIdentity::Thread {
            tid: 43.try_into().unwrap(),
            tgid: Some(42.try_into().unwrap()),
            start_boottime_ns: None,
        },
        task(42, 99, 500),
        task(42, 42, 501),
    ] {
        let mut registry = registry(3);
        registry.observe(wake(0, leader)).unwrap();
        registry.observe(wake(0, task(43, 42, 600))).unwrap();
        let Err(Error::Thread { tid, source }) = registry.observe(wake(10, rejected)) else {
            panic!("identity metadata must fail");
        };
        assert!([42, 43, 99].contains(&tid.get()));
        assert!(matches!(
            source,
            super::super::Error::UnverifiedTask
                | super::super::Error::Identity
                | super::super::Error::MissingExit
        ));
        assert_invalidated(&mut registry);
    }
}

#[test]
fn same_tid_in_both_participants_cannot_be_applied_twice() {
    let task = task(42, 42, 500);
    for event in [switch(1, task, task), fork(1, task, task)] {
        let mut registry = registry(2);
        assert!(
            matches!(registry.observe(event), Err(Error::Thread { tid, source: super::super::Error::Identity }) if tid.get() == 42)
        );
        assert!(registry.threads.is_empty());
        assert_invalidated(&mut registry);
    }
}

#[test]
fn unrelated_switches_still_detect_a_missing_switch_out_on_the_owned_cpu() {
    let mut registry = registry(3);
    let first = task(42, 42, 500);
    registry
        .observe(switch(0, TaskIdentity::Idle { cpu: 3 }, first))
        .unwrap();
    let mut other_cpu = switch(10, TaskIdentity::Idle { cpu: 4 }, task(90, 90, 900));
    other_cpu.meta.cpu = 4;
    registry.observe(other_cpu).unwrap();
    assert!(matches!(
        registry.observe(switch(20, task(43, 42, 600), task(90, 90, 900))),
        Err(Error::Thread { tid, source: super::super::Error::Scheduler(scheduler::Error::InconsistentSwitch) }) if tid.get() == 42
    ));
    assert_invalidated(&mut registry);
}

#[test]
fn a_second_participant_error_discards_the_first_participants_interval() {
    let mut registry = registry(2);
    let outgoing = task(42, 42, 500);
    let incoming = task(43, 42, 600);
    let mut sleeping = switch(0, incoming, TaskIdentity::Idle { cpu: 4 });
    sleeping.meta.cpu = 4;
    let Event::Switch { prev_state, .. } = &mut sleeping.event else {
        unreachable!();
    };
    *prev_state = 1;
    registry.observe(sleeping).unwrap();
    registry
        .observe(switch(1, TaskIdentity::Idle { cpu: 3 }, outgoing))
        .unwrap();
    assert!(matches!(
        registry.observe(switch(10, outgoing, incoming)),
        Err(Error::Thread { tid, source: super::super::Error::Scheduler(scheduler::Error::InconsistentSwitch) }) if tid.get() == 43
    ));
    assert_invalidated(&mut registry);
}

#[test]
fn stale_lifetimes_and_missing_fork_boundaries_invalidate_the_whole_registry() {
    let parent = task(42, 42, 500);
    let old = task(43, 42, 600);
    let new = task(43, 42, 601);
    for stale_after_fork in [false, true] {
        let mut registry = registry(2);
        registry.observe(fork(0, parent, old)).unwrap();
        registry.observe(exit(1, old)).unwrap();
        let rejected = if stale_after_fork {
            registry.observe(fork(2, parent, new)).unwrap();
            wake(3, old)
        } else {
            wake(2, new)
        };
        let expected = if stale_after_fork {
            super::super::Error::MissingExit
        } else {
            super::super::Error::MissingFork
        };
        assert!(
            matches!(registry.observe(rejected), Err(Error::Thread { tid, source }) if tid.get() == 43 && source == expected)
        );
        assert_invalidated(&mut registry);
    }
}

#[test]
fn epoch_and_global_order_checks_apply_before_any_slot_exists() {
    for wrong_epoch in [true, false] {
        let mut registry = registry(1);
        registry.observe(wake(20, task(90, 90, 900))).unwrap();
        let mut rejected = wake(10, task(42, 42, 500));
        if wrong_epoch {
            rejected.meta.ktime_ns = 30;
            rejected.meta.session_epoch = 8.try_into().unwrap();
        }
        let result = registry.observe(rejected);
        if wrong_epoch {
            assert!(matches!(
                result,
                Err(Error::Stream(scheduler::Error::Epoch {
                    expected: 7,
                    actual: 8
                }))
            ));
        } else {
            assert!(matches!(
                result,
                Err(Error::Stream(scheduler::Error::OutOfOrder {
                    last_ns: 20,
                    actual_ns: 10
                }))
            ));
        }
        assert!(registry.threads.is_empty());
        assert_invalidated(&mut registry);
    }
}

#[test]
fn equal_times_are_ordered_and_future_queries_do_not_advance_event_time() {
    let mut registry = registry(2);
    let first = task(42, 42, 500);
    let second = task(43, 42, 600);
    registry.observe(fork(10, first, second)).unwrap();
    registry.observe(wake(10, second)).unwrap();
    assert_eq!(
        registry.open_interval(43.try_into().unwrap(), 10).unwrap(),
        None
    );
    let expected = Some(interval(43, 1, 10, 100, State::Runnable, true));
    for _ in 0..2 {
        assert_eq!(
            registry.open_interval(43.try_into().unwrap(), 100).unwrap(),
            expected
        );
    }
    assert!(matches!(
        registry.open_interval(99.try_into().unwrap(), 9),
        Err(Error::Stream(scheduler::Error::OutOfOrder {
            last_ns: 10,
            actual_ns: 9
        }))
    ));
    assert_eq!(
        registry
            .observe(switch(20, TaskIdentity::Idle { cpu: 3 }, second))
            .unwrap()[1],
        Some(interval(43, 1, 10, 20, State::Runnable, false))
    );
}

#[test]
fn impossible_reservation_returns_its_original_allocation_error() {
    let result = Registry::new(
        42.try_into().unwrap(),
        7.try_into().unwrap(),
        NonZeroUsize::MAX,
    );
    let Err(Error::Allocation(source)) = result else {
        panic!("the slot reservation must reject capacity overflow");
    };
    assert_ne!(source.to_string(), "");
}

fn wire_task(bytes: &mut [u8], offset: usize, tid: u32, process: u32, birth: u64) {
    bytes[offset..offset + 4].copy_from_slice(&tid.to_le_bytes());
    bytes[offset + 4..offset + 8].copy_from_slice(&process.to_le_bytes());
    bytes[offset + 8..offset + 16].copy_from_slice(&birth.to_le_bytes());
}

#[test]
fn production_decoder_routes_both_switch_participants_and_lifecycle_reuse() {
    let mut registry = registry(2);
    let mut bytes = [0_u8; 80];
    bytes[0..2].copy_from_slice(&voir_wire::VERSION.to_le_bytes());
    bytes[24..32].copy_from_slice(&7_u64.to_le_bytes());
    bytes[32..36].copy_from_slice(&3_u32.to_le_bytes());
    for (step, kind, size) in [
        (1_u64, voir_wire::KIND_FORK, voir_wire::FORK_SIZE),
        (2, voir_wire::KIND_SWITCH, voir_wire::SWITCH_SIZE),
        (3, voir_wire::KIND_EXIT, voir_wire::EXIT_SIZE),
        (4, voir_wire::KIND_FORK, voir_wire::FORK_SIZE),
    ] {
        bytes[2..4].copy_from_slice(&size.to_le_bytes());
        bytes[4..6].copy_from_slice(&kind.to_le_bytes());
        bytes[8..16].copy_from_slice(&(step * 10).to_le_bytes());
        bytes[16..24].copy_from_slice(&step.to_le_bytes());
        if kind == voir_wire::KIND_EXIT {
            wire_task(&mut bytes, 40, 43, 42, 600);
        } else {
            wire_task(&mut bytes, 40, 42, 42, 500);
            wire_task(&mut bytes, 56, 43, 42, if step == 4 { 601 } else { 600 });
        }
        let decoded = crate::backend::decoder::decode(&bytes[..usize::from(size)]).unwrap();
        let output = registry.observe(decoded).unwrap();
        if kind == voir_wire::KIND_SWITCH {
            assert_eq!(
                output,
                [
                    Some(interval(42, 1, 10, 20, State::Unknown, false)),
                    Some(interval(43, 1, 10, 20, State::Unknown, false)),
                ]
            );
        }
        if kind == voir_wire::KIND_EXIT {
            assert_eq!(
                output,
                [
                    Some(interval(43, 1, 20, 30, State::Scheduled { cpu: 3 }, false)),
                    None
                ]
            );
        }
    }
    assert_eq!(
        registry.open_interval(43.try_into().unwrap(), 50).unwrap(),
        Some(interval(43, 2, 40, 50, State::Unknown, true))
    );
}
