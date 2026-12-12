use super::*;
use crate::engine::{
    identity::Key,
    scheduler::{Interval, State},
};

fn history(limit: usize, retention: u64) -> History {
    History::new(limit.try_into().unwrap(), retention.try_into().unwrap()).unwrap()
}

fn entry(tid: u32, generation: u64, start_ns: u64, end_ns: u64) -> TaskInterval {
    TaskInterval {
        key: Key {
            epoch: 7.try_into().unwrap(),
            tid: tid.try_into().unwrap(),
            incarnation: generation.try_into().unwrap(),
        },
        interval: Interval {
            start_ns,
            end_ns,
            state: State::Unknown,
            provisional: false,
        },
    }
}

#[test]
fn queries_clip_closed_intervals_and_preserve_unknown_and_participant_order() {
    let mut history = history(2, 100);
    assert_eq!(history.since_ns(), 0);
    assert_eq!(history.iter(0..100).count(), 0);
    let first = entry(43, 2, 10, 40);
    let second = entry(42, 1, 5, 40);
    history.retain(40, [Some(first), Some(second)]).unwrap();
    let clipped = [first, second].map(|entry| TaskInterval {
        interval: entry.interval.clip(20..30).unwrap(),
        ..entry
    });
    assert!(history.iter(20..30).eq(clipped));
    assert!(history.iter(0..100).eq([first, second]));
    for window in [0..5, 40..50, 30..30, Range { start: 30, end: 20 }] {
        assert_eq!(history.iter(window).count(), 0);
    }
}

#[test]
fn expiry_removes_ended_intervals_and_clips_long_spans_without_changing_storage() {
    let mut history = history(3, 10);
    let ended = entry(42, 1, 1, 10);
    let long = entry(43, 1, 0, 15);
    history.retain(10, [Some(ended), None]).unwrap();
    history.retain(15, [Some(long), None]).unwrap();
    history.expire(20);
    assert_eq!(history.since_ns(), 10);
    assert!(history.iter(0..100).eq([TaskInterval {
        interval: long.interval.clip(10..100).unwrap(),
        ..long
    }]));
    assert_eq!(history.intervals.front(), Some(&long));
    history.expire(25);
    assert!(history.intervals.is_empty());
}

#[test]
fn watermark_expiry_can_precede_reduction_and_never_moves_backwards() {
    let mut history = history(1, 10);
    history.expire(100);
    history
        .retain(20, [Some(entry(42, 1, 0, 20)), None])
        .unwrap();
    assert_eq!(history.since_ns(), 90);
    assert!(history.intervals.is_empty());
    let long = entry(42, 1, 20, 95);
    history.retain(95, [Some(long), None]).unwrap();
    assert!(history.iter(0..100).eq([TaskInterval {
        interval: long.interval.clip(90..100).unwrap(),
        ..long
    }]));
}

#[test]
fn full_capacity_rejects_both_participants_without_a_partial_append() {
    let mut history = history(2, 100);
    let existing = entry(42, 1, 0, 10);
    history.retain(10, [Some(existing), None]).unwrap();
    assert!(matches!(
        history.retain(20, [Some(entry(42, 1, 10, 20)), Some(entry(43, 1, 0, 20))]),
        Err(Error::Capacity { limit: 2 })
    ));
    assert!(history.iter(0..100).eq([existing]));
    history.expire(110);
    history
        .retain(111, [Some(entry(42, 1, 10, 111)), None])
        .unwrap();
    assert_eq!(history.intervals.len(), 1);
}

#[test]
fn wrapped_storage_matches_unbounded_reference_across_generations_and_windows() {
    let mut history = history(6, 25);
    let mut reference = Vec::new();
    for generation in 1..=100 {
        let end = generation * 10;
        let output = [
            Some(entry(42, generation, end - 9, end)),
            Some(entry(43, generation, end - 5, end)),
        ];
        reference.extend(output.into_iter().flatten());
        history.retain(end, output).unwrap();
        for window in [0..end + 1, end - 4..end, 0..1, end..end + 10] {
            let clipped = reference.iter().filter_map(move |entry| {
                entry
                    .interval
                    .clip(window.start.max(end.saturating_sub(25))..window.end)
                    .map(|interval| TaskInterval { interval, ..*entry })
            });
            assert!(history.iter(window).eq(clipped));
        }
        assert!(history.intervals.len() <= 6);
    }
}

#[test]
fn timestamp_extremes_and_reset_preserve_bounds_and_reserved_capacity() {
    let mut history = history(1, u64::MAX);
    let capacity = history.intervals.capacity();
    let span = entry(42, 1, 0, u64::MAX);
    history.retain(u64::MAX, [Some(span), None]).unwrap();
    assert_eq!(history.since_ns(), 0);
    assert!(history.iter(0..u64::MAX).eq([span]));
    history.reset();
    assert_eq!(history.since_ns(), 0);
    assert!(history.intervals.is_empty());
    assert_eq!(history.intervals.capacity(), capacity);
    let mut narrow = self::history(1, 1);
    narrow.retain(u64::MAX, [Some(span), None]).unwrap();
    assert_eq!(narrow.since_ns(), u64::MAX - 1);
    assert_eq!(
        narrow.iter(0..u64::MAX).next().unwrap().interval.start_ns,
        u64::MAX - 1
    );
}

#[test]
fn impossible_reservation_preserves_the_allocation_error() {
    let error = History::new(NonZeroUsize::MAX, NonZeroU64::MIN)
        .err()
        .unwrap();
    let Error::Allocation(source) = error else {
        panic!("expected reservation failure");
    };
    assert_ne!(source.to_string(), "");
}
