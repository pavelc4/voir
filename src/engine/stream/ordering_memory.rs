use super::{tests::*, *};

#[test]
fn full_reorder_batches_and_capacity_recovery_reuse_reserved_storage() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let mut stream = Stream::new(
        42.try_into().unwrap(),
        7.try_into().unwrap(),
        8.try_into().unwrap(),
        8.try_into().unwrap(),
        16.try_into().unwrap(),
        8.try_into().unwrap(),
        80.try_into().unwrap(),
    )
    .unwrap();
    let mut final_health = health(7, &[(0, 0); 8]);
    let setup = dhat::HeapStats::get();
    dhat::assert_eq!(setup.total_blocks, 5);
    let mut sequences = [0; 8];
    let mut intervals = 0;
    for batch in 0..1_250_u64 {
        intervals += full_batch(&mut stream, &mut sequences, batch);
    }
    assert_eq!(intervals, 10_000);
    for (health, sequence) in final_health.per_cpu.iter_mut().zip(sequences) {
        health.counters[STAT_ATTEMPTED] = sequence;
        health.counters[STAT_SUBMITTED] = sequence;
    }
    stream.finish(&final_health).unwrap();
    let steady = dhat::HeapStats::get();
    dhat::assert_eq!(steady.total_blocks, setup.total_blocks);
    dhat::assert_eq!(steady.curr_bytes, setup.curr_bytes);
    dhat::assert_eq!(steady.max_bytes, setup.curr_bytes);
    assert_eq!(stream.restart().unwrap().get(), 8);
    for sequence in 1..=16 {
        stream.observe(fork(8, sequence, sequence, 0)).unwrap();
    }
    let restarted = dhat::HeapStats::get();
    dhat::assert_eq!(restarted.total_blocks, setup.total_blocks + 1);
    dhat::assert_eq!(restarted.curr_bytes, setup.curr_bytes);
    assert!(matches!(
        stream.observe(fork(8, 17, 17, 0)),
        Err(Error::Reorder(reorder::Error::Capacity { limit: 16 }))
    ));
    assert_eq!(stream.queue.len(), 0);
    let invalidated = dhat::HeapStats::get();
    dhat::assert_eq!(invalidated.total_blocks, restarted.total_blocks);
    dhat::assert_eq!(invalidated.curr_bytes, setup.curr_bytes);
    assert_eq!(stream.restart().unwrap().get(), 9);
    for generation in 0..=8 {
        let mut birth = fork(9, generation * 2 + 1, generation * 2, 0);
        birth.event = crate::observation::Event::Fork {
            parent: task(42, 100),
            child: task(43, 200 + generation),
        };
        let mut death = exit(9, generation * 2 + 2, generation * 2 + 1, 0);
        death.event = crate::observation::Event::Exit {
            task: task(43, 200 + generation),
        };
        stream.observe(birth).unwrap();
        stream.observe(death).unwrap();
        stream.advance(generation * 2 + 2).unwrap();
        stream.next().unwrap().unwrap();
        let result = stream.next();
        if generation < 8 {
            assert!(result.unwrap().is_some());
        } else {
            assert!(matches!(
                result,
                Err(Error::History(history::Error::Capacity { limit: 8 }))
            ));
        }
    }
    assert!(stream.history().is_err());
    assert_eq!(stream.history.iter(0..u64::MAX).count(), 0);
    let capacity_failure = dhat::HeapStats::get();
    dhat::assert_eq!(capacity_failure.total_blocks, setup.total_blocks + 2);
    dhat::assert_eq!(capacity_failure.curr_bytes, setup.curr_bytes);
    assert_eq!(stream.restart().unwrap().get(), 10);
    stream.observe(fork(10, 1, 0, 0)).unwrap();
    stream.observe(exit(10, 2, 1, 0)).unwrap();
    stream.advance(2).unwrap();
    stream.next().unwrap().unwrap();
    stream.next().unwrap().unwrap();
    assert_eq!(stream.history().unwrap().iter(0..u64::MAX).count(), 1);
    let recovered = dhat::HeapStats::get();
    dhat::assert_eq!(recovered.total_blocks, setup.total_blocks + 3);
    dhat::assert_eq!(recovered.curr_bytes, setup.curr_bytes);
    drop(stream);
    drop(final_health);
    let after_drop = dhat::HeapStats::get();
    dhat::assert_eq!(after_drop.curr_bytes, 0);
    println!(
        "reorder/history allocation: cpus=8, slots=8, queue=16, history=8, batches=1250, records=20000, lifetimes=10000, setup_blocks={}, reserved_bytes={}, steady_blocks=0, steady_peak_bytes={}, restart_blocks=3, restart_peak_bytes={}, after_drop_bytes={}",
        setup.total_blocks,
        setup.curr_bytes,
        steady.max_bytes,
        recovered.max_bytes,
        after_drop.curr_bytes
    );
}

fn full_batch(stream: &mut Stream, sequences: &mut [u64; 8], batch: u64) -> u64 {
    for lane in (0..8).rev() {
        let generation = batch * 8 + u64::try_from(lane).unwrap();
        let cpu = u32::try_from(lane).unwrap();
        sequences[lane] += 1;
        let mut birth = fork(7, sequences[lane], generation * 10, cpu);
        birth.event = crate::observation::Event::Fork {
            parent: task(42, 100),
            child: task(43, 200 + generation),
        };
        stream.observe(std::hint::black_box(birth)).unwrap();
        sequences[lane] += 1;
        let mut death = exit(7, sequences[lane], generation * 10 + 5, cpu);
        death.event = crate::observation::Event::Exit {
            task: task(43, 200 + generation),
        };
        stream.observe(std::hint::black_box(death)).unwrap();
    }
    assert_eq!(stream.queue.len(), 16);
    assert_eq!(stream.next().unwrap(), None);
    stream.advance((batch + 1) * 80).unwrap();
    let mut intervals = 0;
    while let Some(output) = std::hint::black_box(stream.next()).unwrap() {
        for interval in output.into_iter().flatten() {
            intervals += 1;
            assert_eq!(interval.interval.end_ns - interval.interval.start_ns, 5);
            assert_eq!(interval.key.incarnation.get(), batch * 8 + intervals);
        }
    }
    assert_eq!(stream.queue.len(), 0);
    let retained = stream.history().unwrap();
    assert_eq!(retained.since_ns(), batch * 80);
    assert_eq!(retained.iter(0..u64::MAX).count(), 8);
    assert!(retained.iter(batch * 80 + 4..batch * 80 + 75).all(|entry| {
        entry.interval.start_ns >= batch * 80 + 4
            && entry.interval.end_ns <= batch * 80 + 75
            && !entry.interval.provisional
    }));
    intervals
}
