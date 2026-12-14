use std::{
    collections::TryReserveError,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
};

use crate::{
    engine::scheduler,
    observation::{Event, Record, TaskIdentity},
};

use super::{BirthSample, Key, TaskInterval, Thread};

#[derive(Debug)]
pub(crate) enum Error {
    Allocation(TryReserveError),
    Capacity {
        limit: usize,
    },
    DuplicateSample {
        tid: NonZeroU32,
    },
    SamplesAfterEvents,
    Stream(scheduler::Error),
    Thread {
        tid: NonZeroU32,
        source: super::Error,
    },
    Invalidated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Status {
    Candidate,
    Active {
        key: Key,
        sample_match: Option<bool>,
    },
    Exited,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Entry {
    pub(crate) tid: NonZeroU32,
    pub(crate) sample: Option<BirthSample>,
    pub(crate) sampled_incarnation: Option<NonZeroU64>,
    pub(crate) status: Status,
}

/// Slots count against the epoch's limit after exit, so TID reuse keeps its generation counter.
pub(crate) struct Registry {
    process: NonZeroU32,
    epoch: NonZeroU64,
    limit: NonZeroUsize,
    threads: Vec<Thread>,
    last_ns: Option<u64>,
    invalidated: bool,
}

impl Registry {
    pub(crate) fn new(
        process: NonZeroU32,
        epoch: NonZeroU64,
        limit: NonZeroUsize,
    ) -> Result<Self, Error> {
        let mut threads = Vec::new();
        threads
            .try_reserve_exact(limit.get())
            .map_err(Error::Allocation)?;
        Ok(Self {
            process,
            epoch,
            limit,
            threads,
            last_ns: None,
            invalidated: false,
        })
    }

    fn index(&self, tid: NonZeroU32) -> Result<usize, usize> {
        self.threads.binary_search_by_key(&tid, |thread| thread.tid)
    }

    pub(crate) fn invalidate(&mut self) {
        self.invalidated = true;
        for thread in &mut self.threads {
            thread.invalidate();
        }
    }

    pub(crate) fn can_seed(&self) -> Result<(), Error> {
        if self.invalidated {
            return Err(Error::Invalidated);
        }
        if self.last_ns.is_some() {
            return Err(Error::SamplesAfterEvents);
        }
        Ok(())
    }

    pub(crate) fn seed(&mut self, tid: NonZeroU32, sample: BirthSample) -> Result<(), Error> {
        let result = (|| {
            self.can_seed()?;
            let index = self
                .index(tid)
                .err()
                .ok_or(Error::DuplicateSample { tid })?;
            if self.threads.len() == self.limit.get() {
                return Err(Error::Capacity {
                    limit: self.limit.get(),
                });
            }
            self.threads.insert(
                index,
                Thread::new(tid, self.process, self.epoch, Some(sample)),
            );
            Ok(())
        })();
        if result.is_err() {
            self.invalidate();
        }
        result
    }

    fn check_time(&self, time_ns: u64) -> Result<(), Error> {
        if self.invalidated {
            return Err(Error::Invalidated);
        }
        if let Some(last_ns) = self.last_ns
            && time_ns < last_ns
        {
            return Err(Error::Stream(scheduler::Error::OutOfOrder {
                last_ns,
                actual_ns: time_ns,
            }));
        }
        Ok(())
    }

    fn selected(&self, task: TaskIdentity) -> Result<Option<NonZeroU32>, Error> {
        let TaskIdentity::Thread {
            tid,
            tgid,
            start_boottime_ns,
        } = task
        else {
            return Ok(None);
        };
        let source = if tgid.is_none() {
            Some(super::Error::UnverifiedTask)
        } else if tgid != Some(self.process) {
            return if self.index(tid).is_ok() {
                Err(Error::Thread {
                    tid,
                    source: super::Error::Identity,
                })
            } else {
                Ok(None)
            };
        } else if start_boottime_ns.is_none() {
            Some(super::Error::UnverifiedTask)
        } else {
            None
        };
        match source {
            Some(source) => Err(Error::Thread { tid, source }),
            None => Ok(Some(tid)),
        }
    }

    fn apply(&mut self, record: Record) -> Result<[Option<TaskInterval>; 2], Error> {
        self.check_time(record.meta.ktime_ns)?;
        if record.meta.session_epoch != self.epoch {
            return Err(Error::Stream(scheduler::Error::Epoch {
                expected: self.epoch.get(),
                actual: record.meta.session_epoch.get(),
            }));
        }
        let (first, second) = match record.event {
            Event::Switch { prev, next, .. } => (prev, Some(next)),
            Event::Fork { parent, child } => (parent, Some(child)),
            Event::Wake { task, .. } | Event::Exit { task } => (task, None),
        };
        let selected = [
            self.selected(first)?,
            second
                .map(|task| self.selected(task))
                .transpose()?
                .flatten(),
        ];
        if let [Some(first), Some(second)] = selected
            && first == second
        {
            return Err(Error::Thread {
                tid: first,
                source: super::Error::Identity,
            });
        }
        let needed = selected
            .iter()
            .flatten()
            .filter(|tid| self.index(**tid).is_err())
            .count();
        if needed > self.limit.get() - self.threads.len() {
            return Err(Error::Capacity {
                limit: self.limit.get(),
            });
        }
        for tid in selected.into_iter().flatten() {
            if let Err(index) = self.index(tid) {
                self.threads
                    .insert(index, Thread::new(tid, self.process, self.epoch, None));
            }
        }
        let mut intervals = [None; 2];
        for thread in &mut self.threads {
            let interval = thread.observe(record).map_err(|source| Error::Thread {
                tid: thread.tid,
                source,
            })?;
            for (tid, output) in selected.into_iter().zip(&mut intervals) {
                if tid == Some(thread.tid) {
                    *output = interval;
                }
            }
        }
        Ok(intervals)
    }

    /// Output positions follow event participants; an error returns no partial intervals.
    pub(crate) fn observe(&mut self, record: Record) -> Result<[Option<TaskInterval>; 2], Error> {
        let result = self.apply(record);
        if result.is_err() {
            self.invalidate();
        } else {
            self.last_ns = Some(record.meta.ktime_ns);
        }
        result
    }

    pub(crate) fn entries(&self) -> Result<impl ExactSizeIterator<Item = Entry> + '_, Error> {
        if self.invalidated {
            return Err(Error::Invalidated);
        }
        Ok(self.threads.iter().map(|thread| Entry {
            tid: thread.tid,
            sample: thread.sample,
            sampled_incarnation: thread.reconciled,
            status: match thread.key() {
                Some(key) => Status::Active {
                    key,
                    sample_match: thread.sample_match(),
                },
                None if thread.exited.is_some() => Status::Exited,
                None => Status::Candidate,
            },
        }))
    }

    pub(crate) fn open_interval(
        &self,
        tid: NonZeroU32,
        end_ns: u64,
    ) -> Result<Option<TaskInterval>, Error> {
        self.check_time(end_ns)?;
        let Ok(index) = self.index(tid) else {
            return Ok(None);
        };
        self.threads[index]
            .open_interval(end_ns)
            .map_err(|source| Error::Thread { tid, source })
    }

    pub(crate) fn last_ns(&self) -> Option<u64> {
        self.last_ns
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, voir_dhat, not(target_os = "android")))]
mod memory;
