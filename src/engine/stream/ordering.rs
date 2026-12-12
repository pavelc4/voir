use super::{tests::*, *};
use crate::observation::{Event, WakeKind};

#[test]
fn cross_cpu_arrival_order_is_reconstructed_in_timestamp_order() {
    let mut stream = stream(2);
    stream.observe(exit(7, 1, 30, 1)).unwrap();
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    let mut wake = exit(7, 2, 20, 0);
    wake.event = Event::Wake {
        task: task(43, 200),
        target_cpu: 1,
        kind: WakeKind::Wakeup,
    };
    stream.observe(wake).unwrap();
    assert_eq!(stream.registry().entries().unwrap().len(), 0);
    assert_eq!(stream.next().unwrap(), None);
    stream.advance(31).unwrap();
    assert_eq!(stream.next().unwrap(), Some([None, None]));
    let wake_interval = stream.next().unwrap().unwrap()[0].unwrap();
    let exit_interval = stream.next().unwrap().unwrap()[0].unwrap();
    assert_eq!(
        (
            wake_interval.interval.start_ns,
            wake_interval.interval.end_ns
        ),
        (10, 20)
    );
    assert_eq!(
        (
            exit_interval.interval.start_ns,
            exit_interval.interval.end_ns
        ),
        (20, 30)
    );
    assert_eq!(wake_interval.key, exit_interval.key);
    assert_eq!(stream.next().unwrap(), None);
    stream.finish(&health(7, &[(2, 2), (1, 1)])).unwrap();
}

#[test]
fn same_cpu_time_regression_invalidates_before_sorting_can_hide_it() {
    let mut stream = stream(1);
    stream.observe(fork(7, 1, 20, 0)).unwrap();
    assert!(matches!(
        stream.observe(exit(7, 2, 10, 0)),
        Err(Error::CpuTime {
            cpu: 0,
            last_ns: 20,
            actual_ns: 10
        })
    ));
    assert_eq!(stream.queue.len(), 0);
    assert!(matches!(stream.next(), Err(Error::Invalidated)));
    assert!(stream.registry().entries().is_err());
}

#[test]
fn arrival_sequence_regression_is_rejected_even_if_timestamp_sorting_could_fix_it() {
    let mut stream = stream(1);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    stream.observe(exit(7, 2, 30, 0)).unwrap();
    assert!(matches!(
        stream.observe(exit(7, 1, 20, 0)),
        Err(Error::Sequence {
            cpu: 0,
            expected: 3,
            actual: 1
        })
    ));
    assert_eq!(stream.queue.len(), 0);
    assert!(stream.registry().entries().is_err());
}

#[test]
fn late_event_invalidates_already_emitted_state_and_all_pending_records() {
    let mut stream = stream(2);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    let mut wake = exit(7, 2, 15, 0);
    wake.event = Event::Wake {
        task: task(43, 200),
        target_cpu: 1,
        kind: WakeKind::Wakeup,
    };
    stream.observe(wake).unwrap();
    stream.observe(exit(7, 3, 30, 0)).unwrap();
    stream.advance(20).unwrap();
    stream.next().unwrap().unwrap();
    let interval = stream.next().unwrap().unwrap()[0].unwrap();
    assert_eq!(
        (interval.interval.start_ns, interval.interval.end_ns),
        (10, 15)
    );
    assert_eq!(stream.queue.len(), 1);
    assert!(matches!(
        stream.observe(exit(7, 1, 19, 1)),
        Err(Error::Reorder(reorder::Error::Late {
            before_ns: 20,
            actual_ns: 19
        }))
    ));
    assert_eq!(stream.queue.len(), 0);
    assert!(stream.registry().entries().is_err());
    assert!(matches!(stream.next(), Err(Error::Invalidated)));
}

#[test]
fn advancing_an_empty_stream_still_rejects_late_input_and_backward_watermarks() {
    let mut late = stream(1);
    late.advance(20).unwrap();
    assert!(matches!(
        late.observe(fork(7, 1, 19, 0)),
        Err(Error::Reorder(reorder::Error::Late {
            before_ns: 20,
            actual_ns: 19
        }))
    ));
    let mut backwards = stream(1);
    backwards.advance(20).unwrap();
    assert!(matches!(
        backwards.advance(19),
        Err(Error::Reorder(reorder::Error::Watermark {
            before_ns: 20,
            actual_ns: 19
        }))
    ));
    assert!(backwards.registry().entries().is_err());
}

#[test]
fn capacity_failure_discards_the_entire_epoch_without_eviction() {
    let mut stream = Stream::new(
        42.try_into().unwrap(),
        7.try_into().unwrap(),
        8.try_into().unwrap(),
        1.try_into().unwrap(),
        1.try_into().unwrap(),
        32.try_into().unwrap(),
        100.try_into().unwrap(),
    )
    .unwrap();
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    assert!(matches!(
        stream.observe(exit(7, 2, 20, 0)),
        Err(Error::Reorder(reorder::Error::Capacity { limit: 1 }))
    ));
    assert_eq!(stream.queue.len(), 0);
    assert!(stream.registry().entries().is_err());
    assert_eq!(stream.restart().unwrap().get(), 8);
    stream.observe(fork(8, 1, 0, 0)).unwrap();
    stream.finish(&health(8, &[(1, 1)])).unwrap();
    assert!(stream.next().unwrap().is_some());
    assert_eq!(stream.next().unwrap(), None);
}

#[test]
fn final_health_checks_arrivals_before_flushing_and_restart_waits_for_pending_work() {
    let mut stream = stream(2);
    stream.observe(exit(7, 1, u64::MAX, 1)).unwrap();
    stream.observe(fork(7, 1, 0, 0)).unwrap();
    stream.finish(&health(7, &[(1, 1), (1, 1)])).unwrap();
    assert!(matches!(stream.restart(), Err(Error::Pending { count: 2 })));
    assert!(stream.next().unwrap().is_some());
    assert!(matches!(stream.restart(), Err(Error::Pending { count: 1 })));
    assert!(stream.next().unwrap().is_some());
    assert_eq!(stream.next().unwrap(), None);
    assert_eq!(stream.restart().unwrap().get(), 8);
    stream.observe(fork(8, 1, 0, 0)).unwrap();
    assert_eq!(stream.next().unwrap(), None);
}

#[test]
fn trailing_loss_discards_pending_records_before_any_final_output() {
    let mut stream = stream(1);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    assert!(matches!(
        stream.finish(&health(7, &[(2, 1)])),
        Err(Error::FinalSequence { .. })
    ));
    assert_eq!(stream.queue.len(), 0);
    assert!(matches!(stream.next(), Err(Error::Invalidated)));
    assert!(stream.registry().entries().is_err());
}

#[test]
fn equal_timestamps_keep_cross_cpu_lifecycle_arrival_order() {
    let mut stream = stream(2);
    stream.observe(fork(7, 1, 10, 1)).unwrap();
    stream.observe(exit(7, 1, 10, 0)).unwrap();
    stream.advance(10).unwrap();
    assert_eq!(stream.next().unwrap(), None);
    stream.advance(11).unwrap();
    assert_eq!(stream.next().unwrap(), Some([None, None]));
    assert_eq!(stream.next().unwrap(), Some([None, None]));
    stream.finish(&health(7, &[(1, 1), (1, 1)])).unwrap();
    let mut same_cpu = self::stream(1);
    same_cpu.observe(fork(7, 1, 10, 0)).unwrap();
    same_cpu.observe(exit(7, 2, 10, 0)).unwrap();
    same_cpu.finish(&health(7, &[(2, 2)])).unwrap();
    assert_eq!(same_cpu.next().unwrap(), Some([None, None]));
    assert_eq!(same_cpu.next().unwrap(), Some([None, None]));
    assert_eq!(same_cpu.next().unwrap(), None);
}

#[test]
fn clean_transport_does_not_hide_reconstruction_failure_during_final_flush() {
    let mut stream = stream(1);
    stream.observe(fork(7, 1, 10, 0)).unwrap();
    let mut invalid = exit(7, 2, 20, 0);
    invalid.event = Event::Exit {
        task: crate::observation::TaskIdentity::Thread {
            tid: 43.try_into().unwrap(),
            tgid: None,
            start_boottime_ns: None,
        },
    };
    stream.observe(invalid).unwrap();
    stream.finish(&health(7, &[(2, 2)])).unwrap();
    stream.next().unwrap().unwrap();
    assert!(matches!(stream.next(), Err(Error::Registry(_))));
    assert!(stream.registry().entries().is_err());
    assert_eq!(stream.queue.len(), 0);
    assert_eq!(stream.restart().unwrap().get(), 8);
}
