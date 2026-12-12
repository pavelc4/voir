use super::*;
use crate::observation::{Event, Meta, TaskIdentity};

fn record(time: u64, sequence: u64) -> Record {
    Record {
        meta: Meta {
            ktime_ns: time,
            sequence: sequence.try_into().unwrap(),
            session_epoch: 7.try_into().unwrap(),
            cpu: 0,
        },
        event: Event::Exit {
            task: TaskIdentity::Idle { cpu: 0 },
        },
    }
}

#[test]
fn every_small_permutation_matches_stable_timestamp_order() {
    let records = [record(20, 1), record(10, 2), record(20, 3), record(0, 4)];
    let mut cases = 0;
    for a in 0..4 {
        for b in (0..4).filter(|&i| i != a) {
            for c in (0..4).filter(|&i| i != a && i != b) {
                let d = (0..4).find(|&i| i != a && i != b && i != c).unwrap();
                let mut expected = [records[a], records[b], records[c], records[d]];
                let mut queue = Queue::new(4.try_into().unwrap()).unwrap();
                for record in expected {
                    queue.push(record).unwrap();
                    assert_eq!(queue.pop_ready(), None);
                }
                expected.sort_by_key(|record| record.meta.ktime_ns);
                queue.advance(21).unwrap();
                for record in expected {
                    assert_eq!(queue.pop_ready(), Some(record));
                }
                assert_eq!(queue.pop_ready(), None);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 24);
}

#[test]
fn exclusive_watermark_keeps_equal_timestamps_until_the_next_boundary() {
    let mut queue = Queue::new(2.try_into().unwrap()).unwrap();
    queue.advance(10).unwrap();
    queue.push(record(10, 1)).unwrap();
    assert_eq!(queue.pop_ready(), None);
    queue.advance(10).unwrap();
    queue.push(record(10, 2)).unwrap();
    queue.advance(11).unwrap();
    assert_eq!(queue.pop_ready(), Some(record(10, 1)));
    assert_eq!(queue.pop_ready(), Some(record(10, 2)));
}

#[test]
fn empty_watermark_and_full_queue_never_silently_drop_records() {
    let mut queue = Queue::new(1.try_into().unwrap()).unwrap();
    queue.advance(10).unwrap();
    assert!(matches!(
        queue.push(record(9, 1)),
        Err(Error::Late {
            before_ns: 10,
            actual_ns: 9
        })
    ));
    queue.push(record(10, 1)).unwrap();
    assert!(matches!(
        queue.push(record(11, 2)),
        Err(Error::Capacity { limit: 1 })
    ));
    assert_eq!(queue.len(), 1);
    assert!(matches!(
        queue.advance(9),
        Err(Error::Watermark {
            before_ns: 10,
            actual_ns: 9
        })
    ));
    queue.advance(11).unwrap();
    assert_eq!(queue.pop_ready(), Some(record(10, 1)));
}

#[test]
fn reset_clears_pending_data_and_the_watermark_without_shrinking_storage() {
    let mut queue = Queue::new(2.try_into().unwrap()).unwrap();
    queue.advance(50).unwrap();
    queue.push(record(u64::MAX, 1)).unwrap();
    let capacity = queue.records.capacity();
    queue.reset();
    assert_eq!(queue.len(), 0);
    assert_eq!(queue.records.capacity(), capacity);
    queue.push(record(0, 1)).unwrap();
    assert_eq!(queue.pop_ready(), None);
    queue.advance(1).unwrap();
    assert_eq!(queue.pop_ready(), Some(record(0, 1)));
}

#[test]
fn maximum_timestamp_requires_final_flushing_without_arithmetic_wrap() {
    let mut queue = Queue::new(1.try_into().unwrap()).unwrap();
    queue.push(record(u64::MAX, 1)).unwrap();
    queue.advance(u64::MAX).unwrap();
    assert_eq!(queue.pop_ready(), None);
    assert_eq!(queue.pop(), Some(record(u64::MAX, 1)));
}

#[test]
fn impossible_record_reservation_keeps_the_original_allocation_error() {
    let error = Queue::new(NonZeroUsize::MAX).err().unwrap();
    let Error::Allocation(source) = error else {
        panic!("expected reservation failure");
    };
    assert_ne!(source.to_string(), "");
}
