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
mod tests;
