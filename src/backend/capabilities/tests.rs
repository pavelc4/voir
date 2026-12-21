use super::*;
use std::error::Error as _;

#[test]
fn adapter_and_ring_page_failures_preserve_values_and_their_stage() {
    kernel_release("6.6.144-Chandelier-prjkt\n").unwrap();
    for release in [
        "",
        "6.1.0",
        "6.60.1",
        "6.12.1",
        "6.6.",
        "6.6.invalid",
        "6.6.144\nbogus",
    ] {
        let error = kernel_release(release).unwrap_err();
        assert_eq!(error.operation, Operation::KernelRelease);
        assert_eq!(
            error.source().unwrap().downcast_ref::<BackendFailure>(),
            Some(&BackendFailure::Kernel(release.to_owned()))
        );
    }
    for page in [4096, 16384, 65536] {
        ring_capacity(page, page).unwrap();
        ring_capacity(2 * 1024 * 1024, page).unwrap();
    }
    for (bytes, page_size) in [
        (4096, 16384),
        (4096, 0),
        (8192, 6000),
        (12288, 4096),
        (0, 4096),
    ] {
        let error = ring_capacity(bytes, page_size).unwrap_err();
        assert_eq!(error.operation, Operation::RingCapacity);
        assert_eq!(
            error.source().unwrap().downcast_ref::<BackendFailure>(),
            Some(&BackendFailure::RingCapacity { bytes, page_size })
        );
    }
}
