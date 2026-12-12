use super::tests::*;
use crate::observation::WakeKind;

#[test]
fn repeated_lifetimes_reduce_without_allocations_or_retained_heap() {
    let mut thread = thread(None);
    thread.observe(fork(0, 1000)).unwrap();
    thread.observe(exit(0, 1000)).unwrap();
    let _profiler = dhat::Profiler::builder().testing().build();
    for index in 1..=10_000 {
        let time = index * 100;
        let birth = 1000 + index;
        for event in [
            fork(time, birth),
            wake(time + 1, birth, WakeKind::WakeupNew),
            switch(time + 2, birth, true),
            switch(time + 3, birth, false),
            exit(time + 4, birth),
            switch(time + 5, birth, false),
        ] {
            if let Some(interval) =
                std::hint::black_box(thread.observe(std::hint::black_box(event))).unwrap()
            {
                assert_eq!(interval.key.incarnation.get(), index + 1);
                assert!(std::hint::black_box(interval.interval.clip(0..u64::MAX)).is_some());
            }
        }
        assert!(thread.key().is_none());
        assert!(thread.open_interval(time + 6).unwrap().is_none());
    }
    std::hint::black_box(thread);
    let stats = dhat::HeapStats::get();
    dhat::assert_eq!(stats.total_blocks, 0);
    dhat::assert_eq!(stats.total_bytes, 0);
    dhat::assert_eq!(stats.max_bytes, 0);
    dhat::assert_eq!(stats.curr_bytes, 0);
    println!(
        "identity allocation: events=60000, lifetimes=10000, blocks={}, bytes={}, peak_bytes={}, retained_bytes={}",
        stats.total_blocks, stats.total_bytes, stats.max_bytes, stats.curr_bytes
    );
}
