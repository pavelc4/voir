use super::{Reader, tests::exit};
use std::num::NonZeroU64;

#[test]
fn valid_stream_decoding_allocates_nothing_and_repeated_errors_retain_nothing() {
    let bytes = exit(7);
    let mut reader = Reader::new(NonZeroU64::new(7).unwrap());
    let _profiler = dhat::Profiler::builder().testing().build();
    for _ in 0..100_000 {
        assert!(std::hint::black_box(reader.decode(std::hint::black_box(&bytes))).is_ok());
    }
    let valid = dhat::HeapStats::get();
    dhat::assert_eq!(valid.total_blocks, 0);
    dhat::assert_eq!(valid.total_bytes, 0);
    for _ in 0..10_000 {
        let _ = std::hint::black_box(reader.decode(std::hint::black_box(&[])));
    }
    let failed = dhat::HeapStats::get();
    dhat::assert!(failed.total_blocks > 0);
    dhat::assert!(failed.max_bytes <= 128);
    dhat::assert_eq!(failed.curr_bytes, 0);
    assert_eq!(reader.errors, 10_000);
}
