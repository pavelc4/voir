use super::{tests::*, *};

#[test]
fn continuity_and_registry_keep_reserved_memory_during_churn_and_invalidation() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let mut stream = stream(8);
    let mut final_health = health(7, &[(0, 0); 8]);
    let setup = dhat::HeapStats::get();
    dhat::assert_eq!(setup.total_blocks, 5);
    let mut sequences = [0; 8];
    for generation in 0..10_000_u64 {
        let cpu = usize::try_from(generation % 8).unwrap();
        sequences[cpu] += 1;
        let mut birth = fork(
            7,
            sequences[cpu],
            generation * 10,
            u32::try_from(cpu).unwrap(),
        );
        birth.event = crate::observation::Event::Fork {
            parent: task(42, 100),
            child: task(43, 200 + generation),
        };
        stream.observe(std::hint::black_box(birth)).unwrap();
        stream.advance(generation * 10 + 1).unwrap();
        let output = std::hint::black_box(stream.next()).unwrap().unwrap();
        for interval in output.into_iter().flatten() {
            assert!(interval.interval.start_ns < interval.interval.end_ns);
        }
        sequences[cpu] += 1;
        let mut death = exit(
            7,
            sequences[cpu],
            generation * 10 + 5,
            u32::try_from(cpu).unwrap(),
        );
        death.event = crate::observation::Event::Exit {
            task: task(43, 200 + generation),
        };
        stream.observe(std::hint::black_box(death)).unwrap();
        stream.advance(generation * 10 + 6).unwrap();
        let output = std::hint::black_box(stream.next()).unwrap().unwrap();
        let interval = output[0].unwrap();
        assert_eq!(interval.key.incarnation.get(), generation + 1);
        assert_eq!(interval.interval.end_ns - interval.interval.start_ns, 5);
    }
    for (health, sequence) in final_health.per_cpu.iter_mut().zip(sequences) {
        health.counters[STAT_ATTEMPTED] = sequence;
        health.counters[STAT_SUBMITTED] = sequence;
    }
    stream.finish(&final_health).unwrap();
    let steady = dhat::HeapStats::get();
    dhat::assert_eq!(steady.total_blocks, setup.total_blocks);
    dhat::assert_eq!(steady.total_bytes, setup.total_bytes);
    dhat::assert_eq!(steady.curr_bytes, setup.curr_bytes);
    dhat::assert_eq!(steady.max_bytes, setup.curr_bytes);
    assert_eq!(stream.restart().unwrap().get(), 8);
    stream.observe(fork(8, 1, 100_001, 0)).unwrap();
    let recovered = dhat::HeapStats::get();
    dhat::assert_eq!(recovered.total_blocks, setup.total_blocks + 1);
    dhat::assert_eq!(recovered.curr_bytes, setup.curr_bytes);
    assert!(matches!(
        stream.observe(exit(8, 3, 100_002, 0)),
        Err(Error::Sequence {
            expected: 2,
            actual: 3,
            ..
        })
    ));
    let invalidated = dhat::HeapStats::get();
    dhat::assert_eq!(invalidated.total_blocks, recovered.total_blocks);
    dhat::assert_eq!(invalidated.curr_bytes, setup.curr_bytes);
    drop(stream);
    drop(final_health);
    let after_drop = dhat::HeapStats::get();
    dhat::assert_eq!(after_drop.curr_bytes, 0);
    println!(
        "stream allocation: cpus=8, slots=8, records=20000, lifetimes=10000, setup_blocks={}, reserved_bytes={}, steady_blocks=0, steady_peak_bytes={}, restart_blocks=1, restart_peak_bytes={}, after_drop_bytes={}",
        setup.total_blocks,
        setup.curr_bytes,
        steady.max_bytes,
        recovered.max_bytes,
        after_drop.curr_bytes
    );
}
