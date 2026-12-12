use crate::error::{BackendError, BackendFailure, Operation};

pub(super) fn kernel_release(release: &str) -> Result<(), BackendError> {
    let version = release.trim().split(['-', '+']).next().unwrap_or("");
    if !version
        .strip_prefix("6.6.")
        .is_some_and(|patch| !patch.is_empty() && patch.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(BackendError::new(
            Operation::KernelRelease,
            BackendFailure::Kernel(release.trim().to_owned()),
        ));
    }
    Ok(())
}

pub(super) fn ring_capacity(bytes: u32, page_size: u32) -> Result<(), BackendError> {
    if !page_size.is_power_of_two()
        || !bytes.is_power_of_two()
        || bytes < page_size
        || !bytes.is_multiple_of(page_size)
    {
        return Err(BackendError::new(
            Operation::RingCapacity,
            BackendFailure::RingCapacity { bytes, page_size },
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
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
}
