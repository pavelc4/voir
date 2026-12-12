use super::{decode, tests::fixture};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

#[test]
fn decoding_valid_and_invalid_records_does_not_allocate_or_retain_heap() {
    let mut records: Vec<_> = (1..=6).map(fixture).collect();
    let mut invalid = fixture(1);
    invalid[6] = 1;
    records.push(invalid);
    for bytes in &records {
        let _ = std::hint::black_box(decode(bytes));
    }

    let _profiler = dhat::Profiler::builder().testing().build();
    for _ in 0..10_000 {
        for bytes in &records {
            let _ = std::hint::black_box(decode(std::hint::black_box(bytes)));
        }
    }
    let stats = dhat::HeapStats::get();
    dhat::assert_eq!(stats.total_blocks, 0);
    dhat::assert_eq!(stats.total_bytes, 0);
    dhat::assert_eq!(stats.max_bytes, 0);
    dhat::assert_eq!(stats.curr_bytes, 0);
}
