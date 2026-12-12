//! Android workload observation through eBPF.
//!
//! Process target and resource-limit validation are available. A scheduler probe
//! is verified by native tests; a public observation session remains pending.

mod error;
mod session;

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "The validated decoder precedes its live backend caller in P0-04"
    )
)]
mod backend;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Internal observation values are consumed by decoder tests until live capture exists"
    )
)]
mod observation;

pub use error::Error;
pub use session::{SessionConfig, Target};
