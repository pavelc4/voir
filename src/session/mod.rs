mod config;
#[cfg(any(
    all(test, any(target_os = "linux", target_os = "android")),
    all(
        feature = "ebpf",
        target_os = "android",
        target_arch = "aarch64",
        target_endian = "little"
    )
))]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "The Mio reactor precedes the public Session")
)]
mod reactor;
mod target;

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "The private core precedes the public Session API")
)]
mod runtime;

#[cfg(all(
    test,
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
pub(crate) use reactor::CapturePump;

#[cfg(any(
    all(test, any(target_os = "linux", target_os = "android")),
    all(
        feature = "ebpf",
        target_os = "android",
        target_arch = "aarch64",
        target_endian = "little"
    )
))]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "Bootstrap metadata precedes the scheduler engine")
)]
pub(crate) mod bootstrap;

pub use config::SessionConfig;
pub use target::Target;
