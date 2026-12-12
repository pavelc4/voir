use super::{tests::*, *};
use crate::{
    engine::scheduler::State,
    observation::{Event, WakeKind},
};

fn retaining(limit: usize, retention: u64) -> Stream {
    Stream::new(
        42.try_into().unwrap(),
        7.try_into().unwrap(),
        8.try_into().unwrap(),
        2.try_into().unwrap(),
        16.try_into().unwrap(),
        limit.try_into().unwrap(),
        retention.try_into().unwrap(),
    )
    .unwrap()
}

fn wake(sequence: u64, time: u64) -> Record {
    let mut record = exit(7, sequence, time, 0);
    record.event = Event::Wake {
        task: task(43, 200),
        target_cpu: 1,
        kind: WakeKind::Wakeup,
    };
    record
}

fn switch(sequence: u64, time: u64) -> Record {
    let mut record = fork(7, sequence, time, 0);
    record.event = Event::Switch {
        prev: task(42, 100),
        next: task(43, 200),
        prev_state: 0,
    };
    record
}

#[test]
fn history_follows_reduced_prefix_and_keeps_open_state_provisional() {
    let mut stream = retaining(4, 100);
    stream.observe(exit(7, 1, 40, 1)).unwrap();
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.observe(wake(2, 20)).unwrap();
    stream.observe(switch(3, 30)).unwrap();
    assert_eq!(stream.history().unwrap().iter(0..100).count(), 0);
    stream.advance(41).unwrap();
    assert_eq!(stream.next().unwrap(), Some([None, None]));
    let unknown = stream.next().unwrap().unwrap()[0].unwrap();
    assert_eq!(unknown.interval.state, State::Unknown);
    assert!(stream.history().unwrap().iter(0..100).eq([unknown]));
    let paired = stream.next().unwrap().unwrap();
    assert!(paired.iter().all(Option::is_some));
    let open = stream
        .registry()
        .open_interval(43.try_into().unwrap(), 35)
        .unwrap()
        .unwrap();
    assert!(open.interval.provisional);
    assert_eq!(open.interval.state, State::Scheduled { cpu: 0 });
    let ended = stream.next().unwrap().unwrap()[0].unwrap();
    assert_eq!(stream.next().unwrap(), None);
    let expected = [Some(unknown), paired[0], paired[1], Some(ended)]
        .into_iter()
        .flatten();
    assert!(stream.history().unwrap().iter(0..100).eq(expected));
    assert!(stream.history().unwrap().iter(15..35).all(|entry| {
        entry.interval.start_ns >= 15 && entry.interval.end_ns <= 35 && !entry.interval.provisional
    }));
    stream.finish(&health(7, &[(3, 3), (1, 1)])).unwrap();
}

#[test]
fn watermark_expires_idle_history_before_buffered_records_are_reduced() {
    let mut stream = retaining(1, 10);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.observe(wake(2, 20)).unwrap();
    stream.observe(exit(7, 1, 40, 1)).unwrap();
    stream.advance(41).unwrap();
    assert_eq!(stream.history().unwrap().since_ns(), 31);
    while stream.next().unwrap().is_some() {}
    let retained = stream.history().unwrap().iter(0..100).next().unwrap();
    assert_eq!(
        (retained.interval.start_ns, retained.interval.end_ns),
        (31, 40)
    );
    assert_eq!(retained.interval.state, State::Runnable);
    stream.advance(50).unwrap();
    assert_eq!(stream.history().unwrap().since_ns(), 40);
    assert_eq!(stream.history().unwrap().iter(0..100).count(), 0);
    assert_eq!(stream.next().unwrap(), None);
    stream.finish(&health(7, &[(2, 2), (1, 1)])).unwrap();
}

#[test]
fn capacity_failure_discards_prior_history_and_both_participants_then_recovers() {
    let mut stream = retaining(2, 100);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.observe(wake(2, 20)).unwrap();
    stream.observe(switch(3, 30)).unwrap();
    stream.observe(exit(7, 1, 40, 1)).unwrap();
    stream.advance(41).unwrap();
    stream.next().unwrap().unwrap();
    stream.next().unwrap().unwrap();
    assert_eq!(stream.history().unwrap().iter(0..100).count(), 1);
    assert!(matches!(
        stream.next(),
        Err(Error::History(history::Error::Capacity { limit: 2 }))
    ));
    assert_eq!(stream.queue.len(), 0);
    assert_eq!(stream.history.iter(0..100).count(), 0);
    assert!(matches!(stream.history(), Err(Error::Invalidated)));
    assert!(stream.registry().entries().is_err());
    assert_eq!(stream.restart().unwrap().get(), 8);
    assert_eq!(stream.history().unwrap().since_ns(), 0);
    stream.observe(fork(8, 1, 0, 0)).unwrap();
    stream.observe(exit(8, 2, 10, 0)).unwrap();
    stream.finish(&health(8, &[(2, 2), (0, 0)])).unwrap();
    while stream.next().unwrap().is_some() {}
    let recovered = stream.history().unwrap().iter(0..100).next().unwrap();
    assert_eq!(recovered.key.epoch.get(), 8);
    assert_eq!(recovered.key.incarnation.get(), 1);
    stream.restart().unwrap();
    assert_eq!(stream.history().unwrap().iter(0..100).count(), 0);
}

#[test]
fn ingress_order_health_and_reconstruction_failures_clear_retained_data() {
    for failure in 0..7 {
        let mut stream = retaining(4, 100);
        stream.observe(fork(7, 1, 10, 0)).unwrap();
        stream.observe(wake(2, 20)).unwrap();
        stream.advance(21).unwrap();
        while stream.next().unwrap().is_some() {}
        assert_eq!(stream.history().unwrap().iter(0..100).count(), 1);
        let error = match failure {
            0 => stream.observe(exit(7, 4, 30, 0)),
            1 => stream.observe(exit(7, 1, 20, 1)),
            2 => stream.advance(20),
            3 => stream.finish(&health(7, &[(3, 2), (0, 0)])),
            4 => {
                stream.observe(wake(3, 30)).unwrap();
                stream.observe(switch(4, 40)).unwrap();
                stream.observe(switch(5, 50)).unwrap();
                stream.finish(&health(7, &[(5, 5), (0, 0)])).unwrap();
                stream.next().unwrap().unwrap();
                stream.next().unwrap().unwrap();
                stream.next().map(|_| ())
            }
            5 => stream.observe(exit(8, 3, 30, 0)),
            _ => {
                for sequence in 3..=18 {
                    stream.observe(wake(sequence, sequence * 10)).unwrap();
                }
                stream.observe(wake(19, 190))
            }
        };
        assert!(
            matches!(
                (failure, error),
                (0, Err(Error::Sequence { .. }))
                    | (1, Err(Error::Reorder(reorder::Error::Late { .. })))
                    | (2, Err(Error::Reorder(reorder::Error::Watermark { .. })))
                    | (3, Err(Error::FinalSequence { .. }))
                    | (4, Err(Error::Registry(_)))
                    | (5, Err(Error::Epoch { .. }))
                    | (6, Err(Error::Reorder(reorder::Error::Capacity { .. })))
            ),
            "failure={failure}"
        );
        assert!(matches!(stream.history(), Err(Error::Invalidated)));
        assert_eq!(stream.history.iter(0..u64::MAX).count(), 0);
        assert_eq!(stream.queue.len(), 0);
        assert!(stream.registry().entries().is_err());
    }
}

#[test]
fn generations_remain_distinct_and_final_flush_expires_without_a_watermark() {
    let mut stream = retaining(4, 100);
    for (sequence, record) in [
        fork(7, 1, 0, 0),
        exit(7, 2, 10, 0),
        fork(7, 3, 20, 0),
        exit(7, 4, 30, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let mut record = record;
        if sequence >= 2 {
            record.event = match record.event {
                Event::Fork { parent, .. } => Event::Fork {
                    parent,
                    child: task(43, 300),
                },
                _ => Event::Exit {
                    task: task(43, 300),
                },
            };
        }
        stream.observe(record).unwrap();
    }
    stream.finish(&health(7, &[(4, 4), (0, 0)])).unwrap();
    assert!(matches!(stream.restart(), Err(Error::Pending { count: 4 })));
    while stream.next().unwrap().is_some() {}
    let entries: Vec<_> = stream.history().unwrap().iter(0..100).collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].key.incarnation.get(), 1);
    assert_eq!(entries[1].key.incarnation.get(), 2);
    assert_eq!(
        (entries[1].interval.start_ns, entries[1].interval.end_ns),
        (20, 30)
    );
    let mut extreme = retaining(1, 1);
    extreme.observe(fork(7, 1, 0, 0)).unwrap();
    extreme.observe(exit(7, 2, u64::MAX, 0)).unwrap();
    extreme.finish(&health(7, &[(2, 2), (0, 0)])).unwrap();
    while extreme.next().unwrap().is_some() {}
    assert_eq!(extreme.history().unwrap().since_ns(), u64::MAX - 1);
    assert_eq!(
        extreme
            .history()
            .unwrap()
            .iter(0..u64::MAX)
            .next()
            .unwrap()
            .interval
            .start_ns,
        u64::MAX - 1
    );
}

#[test]
fn clean_final_health_still_requires_history_capacity_during_flush() {
    let mut stream = retaining(1, 100);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.observe(wake(2, 20)).unwrap();
    stream.observe(exit(7, 1, 30, 1)).unwrap();
    stream.finish(&health(7, &[(2, 2), (1, 1)])).unwrap();
    stream.next().unwrap().unwrap();
    let retained = stream.next().unwrap().unwrap()[0].unwrap();
    assert!(matches!(stream.restart(), Err(Error::Pending { count: 1 })));
    assert!(stream.history().unwrap().iter(0..100).eq([retained]));
    assert!(matches!(
        stream.next(),
        Err(Error::History(history::Error::Capacity { limit: 1 }))
    ));
    assert!(matches!(stream.history(), Err(Error::Invalidated)));
    assert!(stream.registry().entries().is_err());
    assert_eq!(stream.queue.len(), 0);
    assert_eq!(stream.restart().unwrap().get(), 8);
}

#[test]
fn history_allocation_failure_keeps_its_original_source() {
    let result = Stream::new(
        42.try_into().unwrap(),
        7.try_into().unwrap(),
        1.try_into().unwrap(),
        1.try_into().unwrap(),
        1.try_into().unwrap(),
        NonZeroUsize::MAX,
        NonZeroU64::MIN,
    );
    assert!(matches!(
        result,
        Err(Error::History(history::Error::Allocation(_)))
    ));
}
