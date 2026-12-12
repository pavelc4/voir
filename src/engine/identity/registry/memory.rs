use super::tests::*;

#[test]
fn bounded_registry_churn_retains_only_reserved_slots_and_drop_releases_them() {
    let _profiler = dhat::Profiler::builder().testing().build();
    let mut registry = registry(128);
    let reserved_bytes = registry.threads.capacity() * size_of::<super::Thread>();
    let setup = dhat::HeapStats::get();
    dhat::assert_eq!(setup.total_blocks, 1);
    dhat::assert_eq!(setup.total_bytes, u64::try_from(reserved_bytes).unwrap());
    dhat::assert_eq!(setup.curr_bytes, reserved_bytes);
    let parent = task(42, 42, 500);
    for tid in 43..170 {
        let child = task(tid, 42, 1000);
        registry.observe(fork(0, parent, child)).unwrap();
        registry.observe(exit(0, child)).unwrap();
    }
    let discovered = dhat::HeapStats::get();
    dhat::assert_eq!(discovered.total_blocks, setup.total_blocks);
    for generation in 1..=100 {
        for stage in 0..6 {
            let time = generation * 100 + stage;
            for tid in 43..170 {
                let child = task(tid, 42, 1000 + generation);
                let cpu = tid - 43;
                let idle = super::TaskIdentity::Idle { cpu };
                let mut record = match stage {
                    0 => fork(time, parent, child),
                    1 => wake(time, child),
                    2 => switch(time, idle, child),
                    3 | 5 => switch(time, child, idle),
                    _ => exit(time, child),
                };
                record.meta.cpu = cpu;
                for interval in std::hint::black_box(registry.observe(std::hint::black_box(record)))
                    .unwrap()
                    .into_iter()
                    .flatten()
                {
                    assert_eq!(interval.key.incarnation.get(), generation + 1);
                    assert!(std::hint::black_box(interval.interval.clip(0..u64::MAX)).is_some());
                }
            }
        }
        for entry in registry.entries().unwrap() {
            if entry.tid.get() != 42 {
                assert_eq!(entry.status, super::Status::Exited);
                assert!(
                    registry
                        .open_interval(entry.tid, generation * 100 + 6)
                        .unwrap()
                        .is_none()
                );
            }
        }
    }
    assert_eq!(registry.entries().unwrap().len(), 128);
    assert!(
        registry
            .threads
            .iter()
            .skip(1)
            .all(|thread| thread.generation == 101)
    );
    let steady = dhat::HeapStats::get();
    dhat::assert_eq!(steady.total_blocks, setup.total_blocks);
    dhat::assert_eq!(steady.total_bytes, setup.total_bytes);
    dhat::assert_eq!(steady.max_bytes, reserved_bytes);
    dhat::assert_eq!(steady.curr_bytes, reserved_bytes);
    assert!(matches!(
        registry.observe(wake(10_006, task(170, 42, 2000))),
        Err(super::Error::Capacity { limit: 128 })
    ));
    let invalidated = dhat::HeapStats::get();
    dhat::assert_eq!(invalidated.total_blocks, setup.total_blocks);
    dhat::assert_eq!(invalidated.curr_bytes, reserved_bytes);
    drop(registry);
    let after = dhat::HeapStats::get();
    dhat::assert_eq!(after.curr_bytes, 0);
    println!(
        "registry allocation: slots=128, records=76200, lifetimes=12700, setup_blocks={}, reserved_bytes={}, steady_blocks=0, peak_bytes={}, after_drop_bytes={}",
        setup.total_blocks, reserved_bytes, steady.max_bytes, after.curr_bytes
    );
}
