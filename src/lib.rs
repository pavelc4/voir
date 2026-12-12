//! Android workload observation through eBPF.
//!
//! A caller-driven scheduler session is available on Android arm64 with the `ebpf` feature.
//! Other builds expose target/configuration validation and collector support checks only.

mod collectors;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "The reducer includes helpers outside the public Session API"
    )
)]
mod engine;
mod error;
mod session;
mod types;

pub mod support;

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Backend fault-injection helpers remain native-test-only"
    )
)]
mod backend;
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "Normalized capture records remain private to the backend and engine"
    )
)]
mod observation;

pub use collectors::Collector;
pub use error::Error;
pub use session::{SessionConfig, Target};
pub use support::check_support;
pub use types::{SchedulerState, TaskInterval, TaskKey};

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
pub use session::{Session, SessionError, SessionTurn};
