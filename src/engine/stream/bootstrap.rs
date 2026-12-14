use std::time::{Duration, Instant};

use super::{tests::*, *};
use crate::{
    engine::{
        identity::{Error as IdentityError, snapshot::ThreadSnapshot},
        scheduler::State,
    },
    observation::{Event, WakeKind},
};

pub(super) fn snapshot(threads: &[(u32, u64)], vanished: u32) -> Snapshot {
    let started_at = Instant::now();
    Snapshot {
        process: 42,
        started_at,
        finished_at: started_at + Duration::from_secs(1),
        threads: threads
            .iter()
            .map(|&(tid, start_ticks)| ThreadSnapshot {
                tid,
                start_ticks,
                sampled_at: started_at + Duration::from_millis(1),
                read_ns: (0, u64::MAX),
            })
            .collect(),
        vanished,
    }
}

fn entries(stream: &Stream) -> Vec<registry::Entry> {
    stream.registry().entries().unwrap().collect()
}

#[test]
fn read_bounds_disambiguate_same_tick_reuse_without_backdating() {
    for (read_ns, matched) in [
        ((11, 19), Some(1)),
        ((20, 30), None),
        ((25, 35), None),
        ((31, 39), Some(2)),
    ] {
        let mut stream = stream(2);
        let mut snapshot = snapshot(&[(42, 10), (43, 20)], 0);
        snapshot.threads[1].read_ns = read_ns;
        let mut reuse = fork(7, 2, 30, 0);
        reuse.event = Event::Fork {
            parent: task(42, 100),
            child: task(43, 201),
        };
        let mut end = exit(7, 2, 40, 1);
        end.event = Event::Exit {
            task: task(43, 201),
        };
        for record in [fork(7, 1, 10, 0), reuse, exit(7, 1, 20, 1), end] {
            stream.observe(record).unwrap();
        }
        stream.bootstrap(&snapshot, 10.try_into().unwrap()).unwrap();
        stream.finish(&health(7, &[(2, 2), (2, 2)])).unwrap();
        while stream.next().unwrap().is_some() {}
        assert_eq!(
            entries(&stream)[1].sampled_incarnation.map(NonZeroU64::get),
            matched
        );
        let intervals = stream.snapshot(0..100).unwrap();
        assert_eq!(intervals.iter().filter(|i| !i.is_provisional()).count(), 2);
        assert!(
            intervals
                .iter()
                .all(|i| i.end_ns() <= 20 || i.start_ns() >= 30 || i.key().tid() == 42)
        );
    }
}

#[test]
fn contradictory_post_read_birth_invalidates_instead_of_joining_histories() {
    for record in [exit(7, 1, 30, 0), fork(7, 1, 30, 0)] {
        let mut stream = stream(1);
        let mut snapshot = snapshot(&[(42, 10), (43, 99)], 0);
        snapshot.threads[1].read_ns = (10, 20);
        stream.bootstrap(&snapshot, 10.try_into().unwrap()).unwrap();
        stream.observe(record).unwrap();
        stream.advance(31).unwrap();
        assert!(matches!(
            stream.next(),
            Err(Error::Registry(registry::Error::Thread {
                source: IdentityError::SnapshotConflict,
                ..
            }))
        ));
        assert_invalidated(&mut stream);
    }
}

#[test]
fn a_reversed_read_window_invalidates_the_entire_bootstrap() {
    let mut stream = stream(1);
    let mut snapshot = snapshot(&[(42, 10), (43, 20)], 0);
    snapshot.threads[1].read_ns = (20, 19);
    assert!(matches!(
        stream.bootstrap(&snapshot, 10.try_into().unwrap()),
        Err(Error::Registry(registry::Error::Thread {
            source: IdentityError::InvalidSample,
            ..
        }))
    ));
    assert_invalidated(&mut stream);
}

fn assert_invalidated(stream: &mut Stream) {
    assert!(stream.bootstrap_info().is_err());
    assert!(stream.bootstrap.is_none());
    assert!(stream.registry().entries().is_err());
    assert!(stream.history().is_err());
    assert_eq!(stream.history.iter(0..u64::MAX).count(), 0);
    assert_eq!(stream.queue.len(), 0);
    assert!(matches!(stream.next(), Err(Error::Invalidated)));
}

#[test]
fn non_atomic_samples_keep_timing_and_omissions_without_keys_or_intervals() {
    let mut stream = stream(1);
    let snapshot = snapshot(&[(44, 30), (42, 10), (43, 20)], 2);
    stream.bootstrap(&snapshot, 10.try_into().unwrap()).unwrap();
    let info = stream.bootstrap_info().unwrap().unwrap();
    assert_eq!(info.started_at, snapshot.started_at);
    assert_eq!(info.finished_at, snapshot.finished_at);
    assert_eq!((info.sampled, info.vanished), (3, 2));
    assert_eq!(stream.next().unwrap(), None);
    assert_eq!(stream.history().unwrap().iter(0..u64::MAX).count(), 0);
    for (entry, tid) in entries(&stream).iter().zip([42, 43, 44]) {
        assert_eq!(entry.tid.get(), tid);
        assert_eq!(entry.status, registry::Status::Candidate);
        assert_eq!(
            entry.sample.unwrap().sampled_at,
            snapshot.threads[0].sampled_at
        );
        assert!(
            stream
                .registry()
                .open_interval(entry.tid, u64::MAX)
                .unwrap()
                .is_none()
        );
    }
    stream.finish(&health(7, &[(0, 0)])).unwrap();
    assert_eq!(stream.bootstrap_info().unwrap(), Some(info));
    stream.restart().unwrap();
    assert_eq!(stream.bootstrap_info().unwrap(), None);
    assert_eq!(entries(&stream), []);
}

#[test]
fn queued_events_reconcile_matching_mismatching_and_event_only_identities() {
    let mut stream = stream(2);
    let snapshot = snapshot(&[(42, 10), (43, 99), (45, 1)], 1);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.observe(exit(7, 1, 20, 1)).unwrap();
    stream.bootstrap(&snapshot, 10.try_into().unwrap()).unwrap();
    assert!(
        entries(&stream)
            .iter()
            .all(|entry| entry.status == registry::Status::Candidate)
    );
    stream.advance(21).unwrap();
    assert_eq!(stream.next().unwrap(), Some([None; 2]));
    let entries = entries(&stream);
    assert!(matches!(
        entries[0].status,
        registry::Status::Active {
            sample_match: Some(true),
            ..
        }
    ));
    assert!(matches!(
        entries[1].status,
        registry::Status::Active {
            sample_match: Some(false),
            ..
        }
    ));
    assert_eq!(entries[2].status, registry::Status::Candidate);
    let open = stream
        .registry()
        .open_interval(43.try_into().unwrap(), 15)
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            open.interval.start_ns,
            open.interval.state,
            open.interval.provisional
        ),
        (10, State::Unknown, true)
    );
    let output = stream.next().unwrap().unwrap()[0].unwrap();
    assert_eq!((output.interval.start_ns, output.interval.end_ns), (10, 20));
    assert_eq!(output.interval.state, State::Unknown);
    assert_eq!(
        stream.registry().entries().unwrap().nth(1).unwrap().status,
        registry::Status::Exited
    );
    let mut wake = fork(7, 2, 30, 0);
    wake.event = Event::Wake {
        task: task(44, 300),
        target_cpu: 0,
        kind: WakeKind::Wakeup,
    };
    stream.observe(wake).unwrap();
    stream.advance(31).unwrap();
    stream.next().unwrap().unwrap();
    let entry = stream
        .registry()
        .entries()
        .unwrap()
        .find(|entry| entry.tid.get() == 44)
        .unwrap();
    assert_eq!(entry.sample, None);
    assert!(matches!(
        entry.status,
        registry::Status::Active {
            sample_match: None,
            ..
        }
    ));
    stream.finish(&health(7, &[(2, 2), (1, 1)])).unwrap();
}

#[test]
fn samples_never_join_reused_lifetimes_even_with_the_same_coarse_tick() {
    for sampled_tick in [0, 1, 999] {
        let mut stream = stream(1);
        let snapshot = snapshot(&[(42, 0), (43, sampled_tick)], 0);
        let mut second = fork(7, 3, 30, 0);
        second.event = Event::Fork {
            parent: task(42, 100),
            child: task(43, 201),
        };
        let mut death = exit(7, 4, 40, 0);
        death.event = Event::Exit {
            task: task(43, 201),
        };
        for record in [fork(7, 1, 10, 0), exit(7, 2, 20, 0), second, death] {
            stream.observe(record).unwrap();
        }
        stream
            .bootstrap(&snapshot, 1_000.try_into().unwrap())
            .unwrap();
        stream.finish(&health(7, &[(4, 4)])).unwrap();
        while stream.next().unwrap().is_some() {}
        let history: Vec<_> = stream.history().unwrap().iter(0..100).collect();
        assert_eq!(history.len(), 2);
        for (entry, (generation, start, end)) in history.iter().zip([(1, 10, 20), (2, 30, 40)]) {
            assert_eq!(entry.key.incarnation.get(), generation);
            assert_eq!(
                (entry.interval.start_ns, entry.interval.end_ns),
                (start, end)
            );
            assert_eq!(entry.interval.state, State::Unknown);
        }
        assert_eq!(entries(&stream)[1].status, registry::Status::Exited);
    }
}

#[test]
fn snapshot_metadata_does_not_change_ordered_event_output() {
    let snapshot = snapshot(&[(42, 10), (43, 20), (44, 99)], 1);
    let mut seeded = stream(2);
    let mut reference = stream(2);
    for stream in [&mut seeded, &mut reference] {
        stream.observe(exit(7, 1, 20, 1)).unwrap();
        stream.observe(fork(7, 1, 10, 0)).unwrap();
    }
    seeded.bootstrap(&snapshot, 10.try_into().unwrap()).unwrap();
    for stream in [&mut seeded, &mut reference] {
        stream.finish(&health(7, &[(1, 1), (1, 1)])).unwrap();
    }
    loop {
        let output = seeded.next().unwrap();
        assert_eq!(output, reference.next().unwrap());
        if output.is_none() {
            break;
        }
    }
    assert!(
        seeded
            .history()
            .unwrap()
            .iter(0..100)
            .eq(reference.history().unwrap().iter(0..100))
    );
    assert_eq!(entries(&seeded)[2].status, registry::Status::Candidate);
}

#[test]
fn malformed_snapshots_invalidate_the_queued_epoch_without_partial_candidates() {
    for case in 0..10 {
        let mut stream = stream(1);
        stream.observe(fork(7, 1, 10, 0)).unwrap();
        let mut snapshot = snapshot(&[(42, 10), (43, 20)], 0);
        match case {
            0 => snapshot.process = 99,
            1 => {
                snapshot.finished_at = snapshot
                    .started_at
                    .checked_sub(Duration::from_nanos(1))
                    .unwrap();
            }
            2 => {
                snapshot.threads[1].sampled_at = snapshot
                    .started_at
                    .checked_sub(Duration::from_nanos(1))
                    .unwrap();
            }
            3 => snapshot.threads[1].sampled_at = snapshot.finished_at + Duration::from_nanos(1),
            4 => snapshot.threads[1].tid = 0,
            5 => snapshot.threads[1].tid = u32::MAX,
            6 => snapshot.threads[1].tid = 42,
            7 => snapshot.threads[1].start_ticks = u64::MAX,
            8 => snapshot.threads.clear(),
            9 => snapshot.vanished = u32::MAX,
            _ => unreachable!(),
        }
        let result = stream.bootstrap(&snapshot, 10.try_into().unwrap());
        match case {
            0 => assert!(matches!(
                result,
                Err(Error::Bootstrap(SnapshotError::Process {
                    expected: 42,
                    actual: 99
                }))
            )),
            1 => assert!(matches!(
                result,
                Err(Error::Bootstrap(SnapshotError::TimeRange))
            )),
            2 | 3 => assert!(matches!(
                result,
                Err(Error::Bootstrap(SnapshotError::SampleTime { tid: 43 }))
            )),
            4 | 5 => assert!(matches!(
                result,
                Err(Error::Bootstrap(SnapshotError::Tid { .. }))
            )),
            6 => assert!(matches!(
                result,
                Err(Error::Registry(registry::Error::DuplicateSample { .. }))
            )),
            7 => assert!(matches!(
                result,
                Err(Error::Registry(registry::Error::Thread {
                    source: IdentityError::InvalidSample,
                    ..
                }))
            )),
            8 => assert!(matches!(
                result,
                Err(Error::Bootstrap(SnapshotError::MissingLeader))
            )),
            9 => assert!(matches!(
                result,
                Err(Error::Registry(registry::Error::Capacity { limit: 8 }))
            )),
            _ => unreachable!(),
        }
        assert_invalidated(&mut stream);
        assert_eq!(stream.restart().unwrap().get(), 8);
        stream
            .bootstrap(&self::snapshot(&[(42, 10)], 0), 10.try_into().unwrap())
            .unwrap();
        assert_eq!(entries(&stream).len(), 1);
    }
}

#[test]
fn snapshot_and_event_discovery_share_the_same_epoch_capacity() {
    let mut stream = stream(1);
    let snapshot = snapshot(
        &[
            (42, 10),
            (44, 1),
            (45, 1),
            (46, 1),
            (47, 1),
            (48, 1),
            (49, 1),
            (50, 1),
        ],
        0,
    );
    stream.bootstrap(&snapshot, 10.try_into().unwrap()).unwrap();
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.advance(11).unwrap();
    assert!(matches!(
        stream.next(),
        Err(Error::Registry(registry::Error::Capacity { limit: 8 }))
    ));
    assert_invalidated(&mut stream);
}

#[test]
fn bootstrap_is_once_per_open_epoch_and_cannot_follow_reduction() {
    for reduced in [false, true] {
        let mut stream = stream(1);
        let snapshot = snapshot(&[(42, 10)], 0);
        stream.bootstrap(&snapshot, 10.try_into().unwrap()).unwrap();
        if reduced {
            stream.observe(fork(7, 1, 10, 0)).unwrap();
            stream.observe(exit(7, 2, 20, 0)).unwrap();
            stream.advance(21).unwrap();
            while stream.next().unwrap().is_some() {}
            assert_eq!(stream.history().unwrap().iter(0..100).count(), 1);
        }
        let result = stream.bootstrap(&snapshot, 10.try_into().unwrap());
        if reduced {
            assert!(matches!(
                result,
                Err(Error::Registry(registry::Error::SamplesAfterEvents))
            ));
        } else {
            assert!(matches!(
                result,
                Err(Error::Bootstrap(SnapshotError::AlreadySeeded))
            ));
        }
        assert_invalidated(&mut stream);
    }
    let mut stream = stream(1);
    stream.finish(&health(7, &[(0, 0)])).unwrap();
    assert!(matches!(
        stream.bootstrap(&snapshot(&[(42, 10)], 0), 10.try_into().unwrap()),
        Err(Error::Finished)
    ));
    assert_invalidated(&mut stream);
}

#[test]
fn final_loss_clears_bootstrap_and_history_then_restart_accepts_a_fresh_snapshot() {
    let mut stream = stream(1);
    let snapshot = snapshot(&[(42, 10)], 0);
    stream.bootstrap(&snapshot, 10.try_into().unwrap()).unwrap();
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.observe(exit(7, 2, 20, 0)).unwrap();
    stream.advance(21).unwrap();
    while stream.next().unwrap().is_some() {}
    assert!(stream.finish(&health(7, &[(3, 3)])).is_err());
    assert_invalidated(&mut stream);
    assert_eq!(stream.restart().unwrap().get(), 8);
    stream.bootstrap(&snapshot, 10.try_into().unwrap()).unwrap();
    stream.observe(fork(8, 1, 30, 0)).unwrap();
    stream.finish(&health(8, &[(1, 1)])).unwrap();
    stream.next().unwrap().unwrap();
    assert!(
        matches!(entries(&stream)[0].status, registry::Status::Active { key, .. } if key.epoch.get() == 8)
    );
    assert_eq!(stream.history().unwrap().iter(0..100).count(), 0);
}
