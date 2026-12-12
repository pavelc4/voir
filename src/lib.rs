//! Android workload observation through eBPF.
//!
//! Process target and resource-limit validation are available. Native tests
//! exercise the internal Android capture backend; a public session remains pending.

mod error;
mod session;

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
        reason = "Internal capture records precede the scheduler engine and public Session"
    )
)]
mod observation;

pub use error::Error;
pub use session::{SessionConfig, Target};
