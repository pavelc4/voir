use super::{tests::*, *};

#[test]
fn steady_state_reduction_and_clipping_allocate_and_retain_nothing() {
    let mut reducer = scheduler();
    reducer.observe(wake(0, 0, 1, WakeKind::Wakeup)).unwrap();
    reducer.observe(switch(0, 1, true, 0)).unwrap();
    reducer.observe(switch(0, 1, false, 1)).unwrap();
    reducer.open_interval(1).unwrap();
    let _profiler = dhat::Profiler::builder().testing().build();
    for index in 0..10_000 {
        let offset = index * 100;
        for event in [
            wake(offset + 10, 0, 1, WakeKind::Wakeup),
            switch(offset + 20, 1, true, 0),
            switch(offset + 30, 1, false, voir_wire::SWITCH_PREEMPTED),
            wake(offset + 35, 0, 2, WakeKind::Wakeup),
            switch(offset + 40, 2, true, 0),
            switch(offset + 50, 2, false, 1),
        ] {
            if let Some(interval) =
                std::hint::black_box(reducer.observe(std::hint::black_box(event))).unwrap()
            {
                assert!(std::hint::black_box(interval.clip(0..u64::MAX)).is_some());
            }
        }
        assert!(
            std::hint::black_box(reducer.open_interval(offset + 60))
                .unwrap()
                .is_some()
        );
    }
    let steady = dhat::HeapStats::get();
    dhat::assert_eq!(steady.total_blocks, 0);
    dhat::assert_eq!(steady.total_bytes, 0);
    for _ in 0..10_000 {
        let mut reducer = scheduler();
        reducer.observe(switch(10, 0, true, 0)).unwrap();
        std::hint::black_box(reducer);
    }
    let stats = dhat::HeapStats::get();
    dhat::assert_eq!(stats.total_blocks, 0);
    dhat::assert_eq!(stats.total_bytes, 0);
    dhat::assert_eq!(stats.max_bytes, 0);
    dhat::assert_eq!(stats.curr_bytes, 0);
    println!(
        "scheduler allocation: events=60000, lifetimes=10000, blocks={}, bytes={}, peak_bytes={}, retained_bytes={}",
        stats.total_blocks, stats.total_bytes, stats.max_bytes, stats.curr_bytes
    );
}
