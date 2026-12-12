use std::{error::Error, fmt};

use crate::{Collector, SessionConfig, error::BackendError};

use super::CheckStage;

/// What a successful check established in the calling process's execution context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CheckScope {
    /// Maps and ring mapping worked; all required programs loaded, attached, and detached.
    /// Capture stayed disabled, so event delivery and measurement accuracy were not tested.
    Attachment,
}

/// A collector's observed support, including checks that have not run.
#[derive(Debug)]
#[non_exhaustive]
pub enum SupportStatus {
    /// No operation has established availability or failure.
    NotChecked,
    /// The operations described by this scope succeeded.
    Available(CheckScope),
    /// A required operation failed; the error retains its stage and source.
    Unavailable(SupportError),
}

/// Results for the supplied target and resource settings, valid only at check time.
#[derive(Debug)]
pub struct SupportReport {
    pub(crate) config: SessionConfig,
    pub(crate) scheduler: SupportStatus,
}

impl SupportReport {
    /// The configuration used for these checks; this does not reserve its resources.
    #[must_use]
    pub const fn config(&self) -> &SessionConfig {
        &self.config
    }

    /// Returns the result for a collector without inferring support for other collectors.
    #[must_use]
    pub const fn collector(&self, collector: Collector) -> &SupportStatus {
        match collector {
            Collector::Scheduler => &self.scheduler,
        }
    }
}

/// A failed support operation with its original error chain.
#[derive(Debug)]
pub struct SupportError(pub(crate) BackendError);

impl SupportError {
    /// Identifies the failed operation, including its program, hook, or map when applicable.
    #[must_use]
    pub const fn stage(&self) -> CheckStage {
        self.0.operation
    }
}

impl fmt::Display for SupportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl Error for SupportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.source()
    }
}
