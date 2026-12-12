//! Android workload observation through eBPF.
//!
//! Process target and resource-limit validation are available; collectors are
//! not implemented yet.

mod error;
mod session;

pub use error::Error;
pub use session::{SessionConfig, Target};
