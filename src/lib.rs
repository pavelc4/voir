//! Android workload observation through eBPF.
//!
//! Target/configuration validation and collector support checks are available.
//! Native tests exercise the internal Android capture backend; a public session remains pending.

mod collectors;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "The portable reducer precedes the session owner")
)]
mod engine;
mod error;
mod session;

pub mod support;

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "The internal capture backend precedes its public Session caller"
    )
)]
mod backend;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Internal capture records precede the public Session"
    )
)]
mod observation;

pub use collectors::Collector;
pub use error::Error;
pub use session::{SessionConfig, Target};
pub use support::check_support;
