//! Device checks with explicit scope and original failure sources.

mod check;
mod report;

pub use crate::error::Operation as CheckStage;
pub use check::check_support;
pub use report::{CheckScope, SupportError, SupportReport, SupportStatus};

#[cfg(test)]
mod tests;
