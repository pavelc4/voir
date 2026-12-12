use std::{collections::TryReserveError, num::NonZeroUsize};

use crate::observation::Record;

#[derive(Debug)]
pub(crate) enum Error {
    Allocation(TryReserveError),
    Capacity { limit: usize },
    Late { before_ns: u64, actual_ns: u64 },
    Watermark { before_ns: u64, actual_ns: u64 },
}

pub(crate) struct Queue {
    records: Vec<Record>,
    limit: NonZeroUsize,
    before_ns: Option<u64>,
}

impl Queue {
    pub(crate) fn new(limit: NonZeroUsize) -> Result<Self, Error> {
        let mut records = Vec::new();
        records
            .try_reserve_exact(limit.get())
            .map_err(Error::Allocation)?;
        Ok(Self {
            records,
            limit,
            before_ns: None,
        })
    }

    pub(crate) fn push(&mut self, record: Record) -> Result<(), Error> {
        if let Some(before_ns) = self.before_ns
            && record.meta.ktime_ns < before_ns
        {
            return Err(Error::Late {
                before_ns,
                actual_ns: record.meta.ktime_ns,
            });
        }
        if self.records.len() == self.limit.get() {
            return Err(Error::Capacity {
                limit: self.limit.get(),
            });
        }
        // Descending timestamps make pops constant-time; equal timestamps retain arrival order.
        let index = self
            .records
            .partition_point(|queued| queued.meta.ktime_ns > record.meta.ktime_ns);
        self.records.insert(index, record);
        Ok(())
    }

    /// The caller closes timestamps strictly below this kernel-monotonic boundary, even when empty.
    pub(crate) fn advance(&mut self, actual_ns: u64) -> Result<(), Error> {
        if let Some(before_ns) = self.before_ns
            && actual_ns < before_ns
        {
            return Err(Error::Watermark {
                before_ns,
                actual_ns,
            });
        }
        self.before_ns = Some(actual_ns);
        Ok(())
    }

    pub(crate) fn pop_ready(&mut self) -> Option<Record> {
        let before_ns = self.before_ns?;
        if self.records.last()?.meta.ktime_ns < before_ns {
            self.pop()
        } else {
            None
        }
    }

    pub(crate) fn pop(&mut self) -> Option<Record> {
        self.records.pop()
    }

    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }

    #[cfg(all(
        feature = "ebpf",
        target_os = "android",
        target_arch = "aarch64",
        target_endian = "little"
    ))]
    pub(crate) fn has_ready(&self) -> bool {
        self.before_ns.is_some_and(|before_ns| {
            self.records
                .last()
                .is_some_and(|record| record.meta.ktime_ns < before_ns)
        })
    }

    pub(crate) fn reset(&mut self) {
        self.records.clear();
        self.before_ns = None;
    }
}

#[cfg(test)]
mod tests;
