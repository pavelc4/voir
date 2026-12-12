use super::*;
use crate::observation::{Meta, WakeKind};
use scheduler::{Interval, State};

pub(super) fn task(birth: u64) -> TaskIdentity {
    TaskIdentity::Thread {
        tid: 43.try_into().unwrap(),
        tgid: Some(42.try_into().unwrap()),
        start_boottime_ns: Some(birth.try_into().unwrap()),
    }
}

fn parent() -> TaskIdentity {
    TaskIdentity::Thread {
        tid: 42.try_into().unwrap(),
        tgid: Some(42.try_into().unwrap()),
        start_boottime_ns: Some(500.try_into().unwrap()),
    }
}

pub(super) fn thread(sample: Option<BirthSample>) -> Thread {
    Thread::new(
        43.try_into().unwrap(),
        42.try_into().unwrap(),
        7.try_into().unwrap(),
        sample,
    )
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

pub(super) fn fork(time: u64, birth: u64) -> Record {
    record(
        time,
        Event::Fork {
            parent: parent(),
            child: task(birth),
        },
    )
}

pub(super) fn wake(time: u64, birth: u64, kind: WakeKind) -> Record {
    record(
        time,
        Event::Wake {
            task: task(birth),
            target_cpu: 5,
            kind,
        },
    )
}

pub(super) fn switch(time: u64, birth: u64, incoming: bool) -> Record {
    let idle = TaskIdentity::Idle { cpu: 3 };
    record(
        time,
        Event::Switch {
            prev: if incoming { idle } else { task(birth) },
            next: if incoming { task(birth) } else { idle },
            prev_state: 1,
        },
    )
}

pub(super) fn exit(time: u64, birth: u64) -> Record {
    record(time, Event::Exit { task: task(birth) })
}

fn interval(
    incarnation: u64,
    start_ns: u64,
    end_ns: u64,
    state: State,
    provisional: bool,
) -> TaskInterval {
    TaskInterval {
        key: Key {
            epoch: 7.try_into().unwrap(),
            tid: 43.try_into().unwrap(),
            incarnation: incarnation.try_into().unwrap(),
        },
        interval: Interval {
            start_ns,
            end_ns,
            state,
            provisional,
        },
    }
}

fn assert_invalidated(thread: &mut Thread, record: Record, expected: Error) {
    assert_eq!(thread.observe(record), Err(expected));
    assert!(thread.key().is_none());
    assert_eq!(thread.open_interval(u64::MAX), Err(Error::Invalidated));
    assert_eq!(
        thread.observe(fork(u64::MAX, 9000)),
        Err(Error::Invalidated)
    );
}

#[test]
fn coarse_sample_is_half_open_checked_and_retains_its_own_clock() {
    let read_at = Instant::now();
    let sample = BirthSample::new(123, 10_000_000.try_into().unwrap(), read_at).unwrap();
    assert_eq!(sample.sampled_at, read_at);
    for (birth, expected) in [
        (1_229_999_999, false),
        (1_230_000_000, true),
        (1_239_999_999, true),
        (1_240_000_000, false),
    ] {
        assert_eq!(sample.contains(birth.try_into().unwrap()), expected);
    }
    for (ticks, tick_ns) in [(u64::MAX, 1), (u64::MAX / 2, 3)] {
        assert_eq!(
            BirthSample::new(ticks, tick_ns.try_into().unwrap(), read_at),
            Err(Error::InvalidSample)
        );
    }
    let zero = BirthSample::new(0, 10.try_into().unwrap(), read_at).unwrap();
    assert!(zero.contains(1.try_into().unwrap()));
    assert!(!zero.contains(10.try_into().unwrap()));
}

#[test]
fn bootstrap_candidate_waits_for_exact_event_and_never_backdates_coverage() {
    let sample = BirthSample::new(100, 10.try_into().unwrap(), Instant::now()).unwrap();
    let mut thread = thread(Some(sample));
    assert!(thread.key().is_none());
    assert_eq!(thread.sample_match(), None);
    assert_eq!(thread.open_interval(100), Ok(None));
    thread
        .observe(record(2, Event::Exit { task: parent() }))
        .unwrap();
    assert!(thread.key().is_none());
    thread.observe(wake(10, 1002, WakeKind::Waking)).unwrap();
    assert_eq!(thread.sample_match(), Some(true));
    assert_eq!(
        thread.open_interval(20),
        Ok(Some(interval(1, 10, 20, State::Unknown, true)))
    );
    assert_eq!(
        thread.observe(wake(30, 1002, WakeKind::Wakeup)),
        Ok(Some(interval(1, 10, 30, State::Unknown, false)))
    );
    assert_eq!(
        thread.open_interval(40),
        Ok(Some(interval(1, 30, 40, State::Runnable, true)))
    );
}

#[test]
fn sample_mismatch_is_metadata_and_does_not_reject_an_older_buffered_lifetime() {
    let sample = BirthSample::new(300, 10.try_into().unwrap(), Instant::now()).unwrap();
    let mut thread = thread(Some(sample));
    thread.observe(fork(10, 1002)).unwrap();
    assert_eq!(thread.sample_match(), Some(false));
    thread.observe(exit(20, 1002)).unwrap();
    thread.observe(fork(30, 3004)).unwrap();
    assert_eq!(thread.sample_match(), Some(true));
    assert_eq!(
        thread.open_interval(40),
        Ok(Some(interval(2, 30, 40, State::Unknown, true)))
    );
}

#[test]
fn same_tick_reuse_has_a_new_key_unknown_state_and_an_uncovered_exit_gap() {
    let sample = BirthSample::new(100, 10.try_into().unwrap(), Instant::now()).unwrap();
    let mut thread = thread(Some(sample));
    let mut intervals = Vec::new();
    for event in [
        fork(10, 1002),
        wake(20, 1002, WakeKind::WakeupNew),
        switch(30, 1002, true),
        exit(40, 1002),
    ] {
        intervals.extend(thread.observe(event).unwrap());
    }
    assert!(thread.key().is_none());
    assert_eq!(thread.open_interval(50), Ok(None));
    thread.observe(switch(45, 1002, false)).unwrap();
    assert!(thread.key().is_none());
    thread.observe(fork(60, 1004)).unwrap();
    assert_eq!(thread.sample_match(), Some(true));
    intervals.extend(thread.observe(switch(70, 1004, true)).unwrap());
    intervals.extend(thread.open_interval(80).unwrap());
    assert_eq!(
        intervals,
        [
            interval(1, 10, 20, State::Unknown, false),
            interval(1, 20, 30, State::Runnable, false),
            interval(1, 30, 40, State::Scheduled { cpu: 3 }, false),
            interval(2, 60, 70, State::Unknown, false),
            interval(2, 70, 80, State::Scheduled { cpu: 3 }, true),
        ]
    );
    assert!(intervals.windows(2).all(|pair| {
        pair[0].interval.end_ns <= pair[1].interval.start_ns
            && pair[0].key.incarnation <= pair[1].key.incarnation
    }));
}

#[test]
fn fork_parent_metadata_can_admit_but_does_not_establish_scheduler_state() {
    let mut thread = thread(None);
    thread
        .observe(record(
            10,
            Event::Fork {
                parent: task(1002),
                child: parent(),
            },
        ))
        .unwrap();
    assert_eq!(thread.sample_match(), None);
    assert_eq!(
        thread.open_interval(20),
        Ok(Some(interval(1, 10, 20, State::Unknown, true)))
    );
}

#[test]
fn first_exit_and_equal_timestamp_reuse_cannot_create_zero_length_intervals() {
    let mut thread = thread(None);
    assert_eq!(thread.observe(exit(10, 1002)), Ok(None));
    assert!(thread.key().is_none());
    assert_eq!(thread.observe(fork(10, 1004)), Ok(None));
    assert_eq!(thread.observe(switch(10, 1004, true)), Ok(None));
    assert_eq!(
        thread.open_interval(11),
        Ok(Some(interval(2, 10, 11, State::Scheduled { cpu: 3 }, true)))
    );
}

#[test]
fn incomplete_or_changed_metadata_invalidates_before_it_can_join_histories() {
    let identities = [
        TaskIdentity::Thread {
            tid: 43.try_into().unwrap(),
            tgid: None,
            start_boottime_ns: Some(1002.try_into().unwrap()),
        },
        TaskIdentity::Thread {
            tid: 43.try_into().unwrap(),
            tgid: Some(42.try_into().unwrap()),
            start_boottime_ns: None,
        },
        TaskIdentity::Thread {
            tid: 43.try_into().unwrap(),
            tgid: Some(99.try_into().unwrap()),
            start_boottime_ns: Some(1002.try_into().unwrap()),
        },
    ];
    for (index, task) in identities.into_iter().enumerate() {
        for admit_first in [false, true] {
            let mut thread = thread(None);
            if admit_first {
                thread.observe(fork(1, 1002)).unwrap();
            }
            assert_invalidated(
                &mut thread,
                record(2, Event::Exit { task }),
                if index == 2 {
                    Error::Identity
                } else {
                    Error::UnverifiedTask
                },
            );
        }
    }
}

#[test]
fn missing_exit_fork_or_reused_birth_invalidates_instead_of_recovering_silently() {
    for event in [fork(20, 1004), wake(20, 1004, WakeKind::Wakeup)] {
        let mut thread = thread(None);
        thread.observe(fork(10, 1002)).unwrap();
        assert_invalidated(&mut thread, event, Error::MissingExit);
    }
    for (event, expected) in [
        (wake(30, 1004, WakeKind::Wakeup), Error::MissingFork),
        (fork(30, 1002), Error::ReusedBirth),
        (fork(30, 1001), Error::ReusedBirth),
    ] {
        let mut thread = thread(None);
        thread.observe(exit(20, 1002)).unwrap();
        assert_invalidated(&mut thread, event, expected);
    }
    let mut thread = thread(None);
    thread.observe(fork(10, 1002)).unwrap();
    assert_invalidated(&mut thread, fork(20, 1002), Error::ReusedBirth);
}

#[test]
fn stale_lifetime_cannot_modify_a_new_generation() {
    let mut thread = thread(None);
    thread.observe(exit(10, 1002)).unwrap();
    thread.observe(fork(20, 1004)).unwrap();
    assert_invalidated(&mut thread, switch(30, 1002, false), Error::MissingExit);
}

#[test]
fn unrelated_switch_on_the_owned_cpu_reaches_the_single_scheduler_state_machine() {
    let mut thread = thread(None);
    thread.observe(switch(10, 1002, true)).unwrap();
    let idle = TaskIdentity::Idle { cpu: 3 };
    assert_invalidated(
        &mut thread,
        record(
            20,
            Event::Switch {
                prev: idle,
                next: parent(),
                prev_state: 0,
            },
        ),
        Error::Scheduler(scheduler::Error::InconsistentSwitch),
    );
}

#[test]
fn one_record_cannot_name_two_lifetimes_for_the_same_tid() {
    for event in [
        Event::Switch {
            prev: task(1002),
            next: task(1004),
            prev_state: 0,
        },
        Event::Fork {
            parent: task(1002),
            child: task(1004),
        },
    ] {
        let mut thread = thread(None);
        assert_invalidated(&mut thread, record(10, event), Error::Identity);
    }
}

#[test]
fn epochs_order_and_generation_exhaustion_are_checked_even_between_lifetimes() {
    let mut wrong_epoch = fork(20, 1004);
    wrong_epoch.meta.session_epoch = 8.try_into().unwrap();
    for (event, expected) in [
        (
            wrong_epoch,
            Error::Scheduler(scheduler::Error::Epoch {
                expected: 7,
                actual: 8,
            }),
        ),
        (
            fork(9, 1004),
            Error::Scheduler(scheduler::Error::OutOfOrder {
                last_ns: 10,
                actual_ns: 9,
            }),
        ),
    ] {
        let mut thread = thread(None);
        thread.observe(exit(10, 1002)).unwrap();
        assert_invalidated(&mut thread, event, expected);
    }
    let mut thread = thread(None);
    thread.generation = u64::MAX;
    assert_invalidated(&mut thread, fork(1, 1002), Error::GenerationExhausted);
}

#[test]
fn provisional_queries_do_not_advance_lifecycle_time_or_reset_state() {
    let mut thread = thread(None);
    thread.observe(fork(10, 1002)).unwrap();
    assert!(thread.open_interval(u64::MAX).unwrap().is_some());
    assert_eq!(thread.open_interval(10), Ok(None));
    assert_eq!(
        thread.open_interval(9),
        Err(Error::Scheduler(scheduler::Error::OutOfOrder {
            last_ns: 10,
            actual_ns: 9,
        }))
    );
    assert_eq!(
        thread.observe(wake(20, 1002, WakeKind::Wakeup)),
        Ok(Some(interval(1, 10, 20, State::Unknown, false)))
    );
    let last = thread.open_interval(u64::MAX).unwrap().unwrap();
    assert_eq!(
        last.interval.clip(25..30),
        Some(Interval {
            start_ns: 25,
            end_ns: 30,
            state: State::Runnable,
            provisional: true,
        })
    );
    thread.observe(exit(30, 1002)).unwrap();
    assert_eq!(thread.open_interval(u64::MAX), Ok(None));
}

#[test]
fn production_decoder_lifecycle_stream_uses_the_same_identity_and_scheduler_owner() {
    let mut thread = thread(None);
    let mut bytes = [0_u8; 72];
    bytes[0..2].copy_from_slice(&voir_wire::VERSION.to_le_bytes());
    bytes[2..4].copy_from_slice(&72_u16.to_le_bytes());
    bytes[24..32].copy_from_slice(&7_u64.to_le_bytes());
    bytes[32..36].copy_from_slice(&3_u32.to_le_bytes());
    for (sequence, (time, birth)) in [(10_u64, 1002_u64), (20, 1004)].into_iter().enumerate() {
        let generation = u64::try_from(sequence).unwrap() + 1;
        bytes[4..6].copy_from_slice(&voir_wire::KIND_FORK.to_le_bytes());
        bytes[8..16].copy_from_slice(&time.to_le_bytes());
        bytes[16..24].copy_from_slice(&(generation * 2 - 1).to_le_bytes());
        bytes[40..44].copy_from_slice(&42_u32.to_le_bytes());
        bytes[44..48].copy_from_slice(&42_u32.to_le_bytes());
        bytes[48..56].copy_from_slice(&500_u64.to_le_bytes());
        bytes[56..60].copy_from_slice(&43_u32.to_le_bytes());
        bytes[60..64].copy_from_slice(&42_u32.to_le_bytes());
        bytes[64..72].copy_from_slice(&birth.to_le_bytes());
        let event = crate::backend::decoder::decode(&bytes).unwrap();
        thread.observe(event).unwrap();
        assert_eq!(
            thread.open_interval(time + 1),
            Ok(Some(interval(
                generation,
                time,
                time + 1,
                State::Unknown,
                true
            )))
        );
        let mut exit_bytes = [0_u8; 56];
        exit_bytes[..40].copy_from_slice(&bytes[..40]);
        exit_bytes[2..4].copy_from_slice(&voir_wire::EXIT_SIZE.to_le_bytes());
        exit_bytes[4..6].copy_from_slice(&voir_wire::KIND_EXIT.to_le_bytes());
        exit_bytes[8..16].copy_from_slice(&(time + 2).to_le_bytes());
        exit_bytes[16..24].copy_from_slice(&(generation * 2).to_le_bytes());
        exit_bytes[40..56].copy_from_slice(&bytes[56..72]);
        let exited = crate::backend::decoder::decode(&exit_bytes).unwrap();
        assert_eq!(
            thread.observe(exited),
            Ok(Some(interval(
                generation,
                time,
                time + 2,
                State::Unknown,
                false
            )))
        );
        assert!(thread.key().is_none());
    }
}
