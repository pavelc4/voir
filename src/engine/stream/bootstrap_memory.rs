use super::{bootstrap::snapshot, tests::*, *};

#[test]
fn queued_bootstrap_reconciliation_reuses_reserved_storage_during_churn_and_restart() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let snapshot = snapshot(
        &[
            (42, 10),
            (43, 20),
            (44, 1),
            (45, 1),
            (46, 1),
            (47, 1),
            (48, 1),
            (49, 1),
        ],
        0,
    );
    let mut stream = Stream::new(
        42.try_into().unwrap(),
        7.try_into().unwrap(),
        8.try_into().unwrap(),
        1.try_into().unwrap(),
        2.try_into().unwrap(),
        8.try_into().unwrap(),
        20.try_into().unwrap(),
    )
    .unwrap();
    let mut health = health(7, &[(20_000, 20_000)]);
    let setup = dhat::HeapStats::get();
    dhat::assert_eq!(setup.total_blocks, 6);
    churn(&mut stream, &snapshot, 7);
    stream.finish(&health).unwrap();
    let steady = dhat::HeapStats::get();
    dhat::assert_eq!(steady.total_blocks, setup.total_blocks);
    dhat::assert_eq!(steady.curr_bytes, setup.curr_bytes);
    dhat::assert_eq!(steady.max_bytes, setup.curr_bytes);
    assert_eq!(stream.restart().unwrap().get(), 8);
    assert_eq!(stream.bootstrap_info().unwrap(), None);
    churn(&mut stream, &snapshot, 8);
    health.epoch = 8.try_into().unwrap();
    stream.finish(&health).unwrap();
    let restarted = dhat::HeapStats::get();
    dhat::assert_eq!(restarted.total_blocks, setup.total_blocks + 1);
    dhat::assert_eq!(restarted.curr_bytes, setup.curr_bytes);
    assert_eq!(stream.restart().unwrap().get(), 9);
    stream.bootstrap(&snapshot, 10.try_into().unwrap()).unwrap();
    assert!(matches!(
        stream.bootstrap(&snapshot, 10.try_into().unwrap()),
        Err(Error::Bootstrap(SnapshotError::AlreadySeeded))
    ));
    assert!(stream.bootstrap_info().is_err());
    assert_eq!(stream.queue.len(), 0);
    let invalidated = dhat::HeapStats::get();
    dhat::assert_eq!(invalidated.total_blocks, setup.total_blocks + 2);
    dhat::assert_eq!(invalidated.curr_bytes, setup.curr_bytes);
    drop(stream);
    drop(snapshot);
    drop(health);
    let after_drop = dhat::HeapStats::get();
    dhat::assert_eq!(after_drop.curr_bytes, 0);
    println!(
        "bootstrap allocation: slots=8, queue=2, history=8, epochs=2, records=40000, lifetimes=20000, setup_blocks={}, reserved_bytes={}, steady_blocks=0, steady_peak_bytes={}, restart_blocks=2, restart_peak_bytes={}, after_drop_bytes={}",
        setup.total_blocks,
        setup.curr_bytes,
        steady.max_bytes,
        invalidated.max_bytes,
        after_drop.curr_bytes,
    );
}

fn churn(stream: &mut Stream, snapshot: &Snapshot, epoch: u64) {
    for generation in 0..10_000 {
        let mut birth = fork(epoch, generation * 2 + 1, generation * 10, 0);
        birth.event = crate::observation::Event::Fork {
            parent: task(42, 100),
            child: task(43, 200 + generation),
        };
        let mut death = exit(epoch, generation * 2 + 2, generation * 10 + 5, 0);
        death.event = crate::observation::Event::Exit {
            task: task(43, 200 + generation),
        };
        stream.observe(std::hint::black_box(birth)).unwrap();
        stream.observe(std::hint::black_box(death)).unwrap();
        if generation == 0 {
            stream.bootstrap(snapshot, 10.try_into().unwrap()).unwrap();
            assert!(
                stream
                    .registry()
                    .entries()
                    .unwrap()
                    .all(|entry| entry.status == registry::Status::Candidate)
            );
        }
        stream.advance(generation * 10 + 6).unwrap();
        assert_eq!(stream.next().unwrap(), Some([None; 2]));
        let interval = stream.next().unwrap().unwrap()[0].unwrap();
        assert_eq!(interval.key.incarnation.get(), generation + 1);
        assert_eq!(
            (interval.interval.start_ns, interval.interval.end_ns),
            (generation * 10, generation * 10 + 5)
        );
        assert_eq!(stream.next().unwrap(), None);
        assert_eq!(stream.bootstrap_info().unwrap().unwrap().sampled, 8);
        assert_eq!(stream.registry().entries().unwrap().len(), 8);
        assert!(stream.history().unwrap().iter(0..u64::MAX).count() <= 2);
    }
}
