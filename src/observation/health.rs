use std::num::NonZeroU64;

use voir_wire::{HOOK_COUNT, STAT_COUNT};

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Health {
    pub(crate) epoch: NonZeroU64,
    /// All hooks stopped successfully and the reader subsequently found the ring empty.
    pub(crate) finalized: bool,
    /// Live map reads are separate observations, not a coherent snapshot while hooks run.
    pub(crate) per_cpu: Vec<CpuHealth>,
    pub(crate) decoder_errors: u64,
    pub(crate) identity_errors: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CpuHealth {
    pub(crate) counters: [u64; STAT_COUNT],
    pub(crate) rejected_reentry: [u64; HOOK_COUNT],
    pub(crate) wakeups: [RejectedWakeups; HOOK_COUNT],
    pub(crate) wakings: [RejectedWakeups; HOOK_COUNT],
    pub(crate) busy: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct RejectedWakeups {
    pub(crate) target: u64,
    pub(crate) other: u64,
    pub(crate) unknown: u64,
}
