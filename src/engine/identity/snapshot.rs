use std::{num::NonZeroU64, time::Instant};

use super::{BirthSample, Error};

#[derive(Debug)]
pub(crate) struct ThreadSnapshot {
    pub(crate) tid: u32,
    /// A coarse boot-time identity sample; it is not an exact kernel birth or scheduler state.
    pub(crate) start_ticks: u64,
    pub(crate) sampled_at: Instant,
}

impl ThreadSnapshot {
    pub(crate) fn birth_sample(&self, tick_ns: NonZeroU64) -> Result<BirthSample, Error> {
        BirthSample::new(self.start_ticks, tick_ns, self.sampled_at)
    }
}

#[derive(Debug)]
pub(crate) struct Snapshot {
    pub(crate) process: u32,
    pub(crate) started_at: Instant,
    pub(crate) finished_at: Instant,
    pub(crate) threads: Vec<ThreadSnapshot>,
    pub(crate) vanished: u32,
}

/// Read timing and omissions describe a non-atomic enumeration, never scheduler coverage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Bootstrap {
    pub(crate) started_at: Instant,
    pub(crate) finished_at: Instant,
    pub(crate) sampled: usize,
    pub(crate) vanished: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SnapshotError {
    AlreadySeeded,
    MissingLeader,
    Process { expected: u32, actual: u32 },
    TimeRange,
    Tid { actual: u32 },
    SampleTime { tid: u32 },
}
