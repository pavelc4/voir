use std::{
    collections::{TryReserveError, VecDeque},
    num::{NonZeroU64, NonZeroUsize},
    ops::Range,
};

use super::identity::TaskInterval;

#[derive(Debug)]
pub(crate) enum Error {
    Allocation(TryReserveError),
    Capacity { limit: usize },
}

/// Closed Registry output in nondecreasing end-time order; omissions do not establish idle time.
pub(crate) struct History {
    intervals: VecDeque<TaskInterval>,
    limit: NonZeroUsize,
    retention_ns: NonZeroU64,
    since_ns: u64,
}

impl History {
    pub(crate) fn new(limit: NonZeroUsize, retention_ns: NonZeroU64) -> Result<Self, Error> {
        let mut intervals = VecDeque::new();
        intervals
            .try_reserve_exact(limit.get())
            .map_err(Error::Allocation)?;
        Ok(Self {
            intervals,
            limit,
            retention_ns,
            since_ns: 0,
        })
    }

    pub(crate) fn expire(&mut self, time_ns: u64) {
        self.since_ns = self
            .since_ns
            .max(time_ns.saturating_sub(self.retention_ns.get()));
        while self
            .intervals
            .front()
            .is_some_and(|entry| entry.interval.end_ns <= self.since_ns)
        {
            self.intervals.pop_front();
        }
    }

    pub(crate) fn retain(
        &mut self,
        time_ns: u64,
        output: [Option<TaskInterval>; 2],
    ) -> Result<(), Error> {
        self.expire(time_ns);
        let retained = output
            .into_iter()
            .flatten()
            .filter(|entry| entry.interval.end_ns > self.since_ns);
        if retained.clone().count() > self.limit.get() - self.intervals.len() {
            return Err(Error::Capacity {
                limit: self.limit.get(),
            });
        }
        self.intervals.extend(retained);
        Ok(())
    }

    /// A retention cutoff in kernel-monotonic nanoseconds, not a coverage or completeness bound.
    pub(crate) fn since_ns(&self) -> u64 {
        self.since_ns
    }

    pub(crate) fn iter(&self, mut window: Range<u64>) -> impl Iterator<Item = TaskInterval> + '_ {
        window.start = window.start.max(self.since_ns);
        self.intervals.iter().filter_map(move |entry| {
            entry
                .interval
                .clip(window.clone())
                .map(|interval| TaskInterval { interval, ..*entry })
        })
    }

    pub(crate) fn snapshot(&self, window: Range<u64>) -> Result<Vec<TaskInterval>, Error> {
        let mut intervals = Vec::new();
        intervals
            .try_reserve_exact(self.intervals.len())
            .map_err(Error::Allocation)?;
        intervals.extend(self.iter(window));
        Ok(intervals)
    }

    pub(crate) fn reset(&mut self) {
        self.intervals.clear();
        self.since_ns = 0;
    }
}

#[cfg(test)]
mod tests;
