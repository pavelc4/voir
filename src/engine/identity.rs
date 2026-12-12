use std::{
    num::{NonZeroU32, NonZeroU64},
    time::Instant,
};

use crate::observation::{Event, Record, TaskIdentity};

use super::scheduler::{self, Scheduler};

pub(crate) mod registry;
pub(crate) mod snapshot;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Key {
    pub(crate) epoch: NonZeroU64,
    pub(crate) tid: NonZeroU32,
    pub(crate) incarnation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BirthSample {
    min_ns: u64,
    max_ns: u64,
    pub(crate) sampled_at: Instant,
}

impl BirthSample {
    pub(crate) fn new(
        start_ticks: u64,
        tick_ns: NonZeroU64,
        sampled_at: Instant,
    ) -> Result<Self, Error> {
        let min_ns = start_ticks.checked_mul(tick_ns.get());
        let max_ns = start_ticks
            .checked_add(1)
            .and_then(|ticks| ticks.checked_mul(tick_ns.get()));
        match (min_ns, max_ns) {
            (Some(min_ns), Some(max_ns)) => Ok(Self {
                min_ns,
                max_ns,
                sampled_at,
            }),
            _ => Err(Error::InvalidSample),
        }
    }

    /// Matching a coarse tick does not prove which lifetime the proc read observed.
    pub(crate) fn contains(self, birth_ns: NonZeroU64) -> bool {
        (self.min_ns..self.max_ns).contains(&birth_ns.get())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    InvalidSample,
    UnverifiedTask,
    Identity,
    MissingExit,
    MissingFork,
    ReusedBirth,
    GenerationExhausted,
    Scheduler(scheduler::Error),
    Invalidated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TaskInterval {
    pub(crate) key: Key,
    pub(crate) interval: scheduler::Interval,
}

struct Lifetime {
    key: Key,
    task: TaskIdentity,
    scheduler: Scheduler,
}

/// One TID slot; its owner must retain the slot after exit and supply ordered, loss-free input.
pub(crate) struct Thread {
    tid: NonZeroU32,
    tgid: NonZeroU32,
    epoch: NonZeroU64,
    sample: Option<BirthSample>,
    generation: u64,
    active: Option<Lifetime>,
    exited: Option<TaskIdentity>,
    last_ns: Option<u64>,
    invalidated: bool,
}

impl Thread {
    pub(crate) fn new(
        tid: NonZeroU32,
        process: NonZeroU32,
        epoch: NonZeroU64,
        sample: Option<BirthSample>,
    ) -> Self {
        Self {
            tid,
            tgid: process,
            epoch,
            sample,
            generation: 0,
            active: None,
            exited: None,
            last_ns: None,
            invalidated: false,
        }
    }

    pub(crate) fn key(&self) -> Option<Key> {
        self.active.as_ref().map(|lifetime| lifetime.key)
    }

    pub(crate) fn sample_match(&self) -> Option<bool> {
        let TaskIdentity::Thread {
            start_boottime_ns: Some(birth),
            ..
        } = self.active.as_ref()?.task
        else {
            return None;
        };
        Some(self.sample?.contains(birth))
    }

    fn selected(&self, task: TaskIdentity) -> bool {
        matches!(task, TaskIdentity::Thread { tid, .. } if tid == self.tid)
    }

    fn birth(&self, task: TaskIdentity) -> Result<NonZeroU64, Error> {
        match task {
            TaskIdentity::Thread {
                tgid: Some(tgid),
                start_boottime_ns: Some(birth),
                ..
            } if tgid == self.tgid => Ok(birth),
            TaskIdentity::Thread { tgid: None, .. }
            | TaskIdentity::Thread {
                start_boottime_ns: None,
                ..
            } => Err(Error::UnverifiedTask),
            _ => Err(Error::Identity),
        }
    }

    fn participant(&self, event: Event) -> Result<Option<(TaskIdentity, bool)>, Error> {
        let (first, second, fork_child) = match event {
            Event::Switch { prev, next, .. } => (prev, Some(next), false),
            Event::Fork { parent, child } => (parent, Some(child), true),
            Event::Wake { task, .. } | Event::Exit { task } => (task, None, false),
        };
        let first = self.selected(first).then_some((first, false));
        let second = second
            .filter(|task| self.selected(*task))
            .map(|task| (task, fork_child));
        if first.is_some() && second.is_some() {
            return Err(Error::Identity);
        }
        Ok(first.or(second))
    }

    fn admit(&mut self, task: TaskIdentity, time_ns: u64) -> Result<(), Error> {
        let incarnation = self
            .generation
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::GenerationExhausted)?;
        let scheduler = Scheduler::new(task, self.epoch, time_ns).map_err(Error::Scheduler)?;
        self.active = Some(Lifetime {
            key: Key {
                epoch: self.epoch,
                tid: self.tid,
                incarnation,
            },
            task,
            scheduler,
        });
        self.generation = incarnation.get();
        Ok(())
    }

    fn apply(&mut self, record: Record) -> Result<Option<TaskInterval>, Error> {
        if let Some((task, fork_child)) = self.participant(record.event)? {
            let birth = self.birth(task)?;
            if let Some(active) = &self.active {
                if active.task != task {
                    return Err(Error::MissingExit);
                }
                if fork_child {
                    return Err(Error::ReusedBirth);
                }
            } else {
                if let Some(exited) = self.exited {
                    let previous_birth = self.birth(exited)?;
                    if task == exited && !fork_child {
                        return Ok(None);
                    }
                    if birth <= previous_birth {
                        return Err(Error::ReusedBirth);
                    }
                    if !fork_child {
                        return Err(Error::MissingFork);
                    }
                }
                self.admit(task, record.meta.ktime_ns)?;
            }
        }
        let Some(active) = &mut self.active else {
            return Ok(None);
        };
        let interval = active
            .scheduler
            .observe(record)
            .map_err(Error::Scheduler)?
            .map(|interval| TaskInterval {
                key: active.key,
                interval,
            });
        if matches!(record.event, Event::Exit { task } if task == active.task) {
            self.exited = Some(active.task);
            self.active = None;
        }
        Ok(interval)
    }

    pub(crate) fn observe(&mut self, record: Record) -> Result<Option<TaskInterval>, Error> {
        if self.invalidated {
            return Err(Error::Invalidated);
        }
        let result = if record.meta.session_epoch != self.epoch {
            Err(Error::Scheduler(scheduler::Error::Epoch {
                expected: self.epoch.get(),
                actual: record.meta.session_epoch.get(),
            }))
        } else if let Some(last_ns) = self.last_ns
            && record.meta.ktime_ns < last_ns
        {
            Err(Error::Scheduler(scheduler::Error::OutOfOrder {
                last_ns,
                actual_ns: record.meta.ktime_ns,
            }))
        } else {
            self.apply(record)
        };
        if result.is_err() {
            self.invalidate();
        }
        self.last_ns = Some(record.meta.ktime_ns);
        result
    }

    fn invalidate(&mut self) {
        self.active = None;
        self.invalidated = true;
    }

    pub(crate) fn open_interval(&self, end_ns: u64) -> Result<Option<TaskInterval>, Error> {
        if self.invalidated {
            return Err(Error::Invalidated);
        }
        if let Some(last_ns) = self.last_ns
            && end_ns < last_ns
        {
            return Err(Error::Scheduler(scheduler::Error::OutOfOrder {
                last_ns,
                actual_ns: end_ns,
            }));
        }
        let Some(active) = &self.active else {
            return Ok(None);
        };
        active
            .scheduler
            .open_interval(end_ns)
            .map(|interval| {
                interval.map(|interval| TaskInterval {
                    key: active.key,
                    interval,
                })
            })
            .map_err(Error::Scheduler)
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, voir_dhat, not(target_os = "android")))]
mod memory;
