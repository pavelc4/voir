pub(crate) mod decoder;
mod layout;

#[cfg(test)]
mod task_layout;

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
pub(crate) const PROBE_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/voir-ebpf.bpf.o"));

#[cfg(all(
    test,
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
mod probe_tests;
