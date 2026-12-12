use crate::{SessionConfig, error::BackendError};

use super::{CheckScope, CheckStage, SupportError, SupportReport, SupportStatus};

/// Checks scheduler attachment using temporary resources in the caller's execution context.
///
/// On Android arm64 with `ebpf`, this validates the target and device layouts,
/// allocates maps and the configured ring, and loads and attaches all six hooks.
/// Capture stays disabled; all temporary resources are released before returning.
/// It does not enumerate threads, test event delivery, or open a persistent session.
/// Callers must repeat the check after changing credentials, target, or device state.
#[must_use]
pub fn check_support(config: &SessionConfig) -> SupportReport {
    SupportReport {
        config: *config,
        scheduler: match check(config) {
            Ok(()) => SupportStatus::Available(CheckScope::Attachment),
            Err(error) => SupportStatus::Unavailable(SupportError(error)),
        },
    }
}

fn check(config: &SessionConfig) -> Result<(), BackendError> {
    if !cfg!(feature = "ebpf") {
        return Err(BackendError::new(
            CheckStage::Backend,
            "the ebpf feature is disabled",
        ));
    }
    #[cfg(all(
        feature = "ebpf",
        target_os = "android",
        target_arch = "aarch64",
        target_endian = "little"
    ))]
    {
        crate::backend::capture::Capture::check_support(config)
    }
    #[cfg(not(all(
        feature = "ebpf",
        target_os = "android",
        target_arch = "aarch64",
        target_endian = "little"
    )))]
    {
        let _ = config;
        Err(BackendError::new(
            CheckStage::Platform,
            "the backend requires little-endian Android arm64",
        ))
    }
}
