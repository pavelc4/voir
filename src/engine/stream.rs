use std::{
    collections::TryReserveError,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
};

use voir_wire::{
    STAT_ATTEMPTED, STAT_IDENTITY_FAILED, STAT_INVALID_FIELDS, STAT_MAP_FAILED, STAT_READ_FAILED,
    STAT_RESERVATION_FAILED, STAT_SUBMITTED,
};

use crate::observation::{
    Meta, Record,
    health::{Health, RejectedWakeups},
};
use crate::{Integrity, Quality};

use super::{
    history::{self, History},
    identity::{
        TaskInterval,
        registry::{self, Registry},
        snapshot::{Bootstrap, Snapshot, SnapshotError},
    },
    reorder::{self, Queue},
};

/// Initial cross-CPU reorder allowance for live polling, in monotonic nanoseconds.
pub(crate) const REORDER_NS: u64 = 200_000;
type Reduction = (Record, [Option<TaskInterval>; 2]);

#[derive(Debug)]
pub(crate) enum Error {
    Allocation(TryReserveError),
    Epoch {
        expected: u64,
        actual: u64,
    },
    Cpu {
        actual: u32,
        count: usize,
    },
    Sequence {
        cpu: u32,
        expected: u64,
        actual: u64,
    },
    SequenceExhausted {
        cpu: usize,
    },
    CpuTime {
        cpu: u32,
        last_ns: u64,
        actual_ns: u64,
    },
    CpuCount {
        expected: usize,
        actual: usize,
    },
    NotFinal,
    ReaderErrors {
        decoder: u64,
        identity: u64,
    },
    Busy {
        cpu: usize,
    },
    Reentry {
        cpu: usize,
        kind: usize,
        count: u64,
        wakeup: Option<(usize, RejectedWakeups)>,
    },
    Counter {
        cpu: usize,
        index: usize,
        count: u64,
    },
    FinalSequence {
        cpu: usize,
        observed: u64,
        attempted: u64,
        submitted: u64,
    },
    Registry(registry::Error),
    Reorder(reorder::Error),
    History(history::Error),
    Bootstrap(SnapshotError),
    Pending {
        count: usize,
    },
    StillOpen,
    EpochExhausted,
    Finished,
    Invalidated,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Open,
    Finished,
    Invalidated,
}

pub(crate) struct Continuity {
    epoch: NonZeroU64,
    last: Vec<(u64, u64)>,
    phase: Phase,
}

impl Continuity {
    pub(crate) fn new(epoch: NonZeroU64, cpus: NonZeroUsize) -> Result<Self, Error> {
        let mut last = Vec::new();
        last.try_reserve_exact(cpus.get())
            .map_err(Error::Allocation)?;
        last.resize(cpus.get(), (0, 0));
        Ok(Self {
            epoch,
            last,
            phase: Phase::Open,
        })
    }

    fn open(&self) -> Result<(), Error> {
        match self.phase {
            Phase::Open => Ok(()),
            Phase::Finished => Err(Error::Finished),
            Phase::Invalidated => Err(Error::Invalidated),
        }
    }

    fn epoch(&self, actual: NonZeroU64) -> Result<(), Error> {
        if actual == self.epoch {
            Ok(())
        } else {
            Err(Error::Epoch {
                expected: self.epoch.get(),
                actual: actual.get(),
            })
        }
    }

    fn invalidate<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        if result.is_err() {
            self.phase = Phase::Invalidated;
        }
        result
    }

    pub(crate) fn observe(&mut self, meta: Meta) -> Result<(), Error> {
        let result = (|| {
            self.open()?;
            self.epoch(meta.session_epoch)?;
            let count = self.last.len();
            let cpu = usize::try_from(meta.cpu).map_err(|_| Error::Cpu {
                actual: meta.cpu,
                count,
            })?;
            let last = self.last.get_mut(cpu).ok_or(Error::Cpu {
                actual: meta.cpu,
                count,
            })?;
            let expected = last
                .0
                .checked_add(1)
                .ok_or(Error::SequenceExhausted { cpu })?;
            if meta.sequence.get() != expected {
                return Err(Error::Sequence {
                    cpu: meta.cpu,
                    expected,
                    actual: meta.sequence.get(),
                });
            }
            if meta.ktime_ns < last.1 {
                return Err(Error::CpuTime {
                    cpu: meta.cpu,
                    last_ns: last.1,
                    actual_ns: meta.ktime_ns,
                });
            }
            *last = (expected, meta.ktime_ns);
            Ok(())
        })();
        self.invalidate(result)
    }

    pub(crate) fn finish(&mut self, health: &Health) -> Result<(), Error> {
        let result = (|| {
            self.open()?;
            self.epoch(health.epoch)?;
            if !health.finalized {
                return Err(Error::NotFinal);
            }
            if health.per_cpu.len() != self.last.len() {
                return Err(Error::CpuCount {
                    expected: self.last.len(),
                    actual: health.per_cpu.len(),
                });
            }
            if health.decoder_errors != 0 || health.identity_errors != 0 {
                return Err(Error::ReaderErrors {
                    decoder: health.decoder_errors,
                    identity: health.identity_errors,
                });
            }
            for (cpu, (health, &(observed, _))) in health.per_cpu.iter().zip(&self.last).enumerate()
            {
                if health.busy {
                    return Err(Error::Busy { cpu });
                }
                for (index, &count) in health.rejected_reentry.iter().enumerate() {
                    if count != 0 {
                        let kind = index + 1;
                        let wakes = if kind == usize::from(voir_wire::KIND_WAKEUP) {
                            Some(&health.wakeups)
                        } else if kind == usize::from(voir_wire::KIND_WAKING) {
                            Some(&health.wakings)
                        } else {
                            None
                        };
                        let wakeup = wakes.and_then(|slots| {
                            slots
                                .iter()
                                .copied()
                                .enumerate()
                                .find(|(_, counts)| counts.target != 0 || counts.unknown != 0)
                                .map(|(outer, counts)| (outer + 1, counts))
                        });
                        return Err(Error::Reentry {
                            cpu,
                            kind,
                            count,
                            wakeup,
                        });
                    }
                }
                for index in [
                    STAT_RESERVATION_FAILED,
                    STAT_READ_FAILED,
                    STAT_INVALID_FIELDS,
                    STAT_IDENTITY_FAILED,
                    STAT_MAP_FAILED,
                ] {
                    let count = health.counters[index];
                    if count != 0 {
                        return Err(Error::Counter { cpu, index, count });
                    }
                }
                let attempted = health.counters[STAT_ATTEMPTED];
                let submitted = health.counters[STAT_SUBMITTED];
                if attempted == u64::MAX {
                    return Err(Error::SequenceExhausted { cpu });
                }
                if observed != attempted || observed != submitted {
                    return Err(Error::FinalSequence {
                        cpu,
                        observed,
                        attempted,
                        submitted,
                    });
                }
            }
            Ok(())
        })();
        self.invalidate(result)?;
        self.phase = Phase::Finished;
        Ok(())
    }
}

/// Discard all epoch output if input, ordering, reconstruction or final health fails.
pub(crate) struct Stream {
    process: NonZeroU32,
    thread_limit: NonZeroUsize,
    continuity: Continuity,
    queue: Queue,
    registry: Registry,
    history: History,
    bootstrap: Option<Bootstrap>,
    watermark_ns: Option<u64>,
}

impl Stream {
    pub(crate) fn new(
        process: NonZeroU32,
        epoch: NonZeroU64,
        thread_limit: NonZeroUsize,
        cpus: NonZeroUsize,
        record_limit: NonZeroUsize,
        interval_limit: NonZeroUsize,
        retention_ns: NonZeroU64,
    ) -> Result<Self, Error> {
        Ok(Self {
            process,
            thread_limit,
            continuity: Continuity::new(epoch, cpus)?,
            queue: Queue::new(record_limit).map_err(Error::Reorder)?,
            registry: Registry::new(process, epoch, thread_limit).map_err(Error::Registry)?,
            history: History::new(interval_limit, retention_ns).map_err(Error::History)?,
            bootstrap: None,
            watermark_ns: None,
        })
    }

    fn accept<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        if result.is_err() {
            self.invalidate();
        }
        result
    }

    pub(crate) fn invalidate(&mut self) {
        self.continuity.phase = Phase::Invalidated;
        self.registry.invalidate();
        self.queue.reset();
        self.history.reset();
        self.bootstrap = None;
    }

    /// Queue ingress may precede bootstrap; reduction must wait until samples have been installed.
    pub(crate) fn bootstrap(
        &mut self,
        snapshot: &Snapshot,
        tick_ns: NonZeroU64,
    ) -> Result<(), Error> {
        let result = self.continuity.open().and_then(|()| {
            self.registry.can_seed().map_err(Error::Registry)?;
            if self.bootstrap.is_some() {
                return Err(Error::Bootstrap(SnapshotError::AlreadySeeded));
            }
            if snapshot.process != self.process.get() {
                return Err(Error::Bootstrap(SnapshotError::Process {
                    expected: self.process.get(),
                    actual: snapshot.process,
                }));
            }
            if snapshot.started_at > snapshot.finished_at {
                return Err(Error::Bootstrap(SnapshotError::TimeRange));
            }
            if !snapshot
                .threads
                .iter()
                .any(|thread| thread.tid == snapshot.process)
            {
                return Err(Error::Bootstrap(SnapshotError::MissingLeader));
            }
            if snapshot
                .threads
                .len()
                .saturating_add(snapshot.vanished as usize)
                > self.thread_limit.get()
            {
                return Err(Error::Registry(registry::Error::Capacity {
                    limit: self.thread_limit.get(),
                }));
            }
            for thread in &snapshot.threads {
                let tid = NonZeroU32::new(thread.tid)
                    .filter(|tid| tid.get() <= i32::MAX.unsigned_abs())
                    .ok_or(Error::Bootstrap(SnapshotError::Tid { actual: thread.tid }))?;
                if !(snapshot.started_at..=snapshot.finished_at).contains(&thread.sampled_at) {
                    return Err(Error::Bootstrap(SnapshotError::SampleTime {
                        tid: thread.tid,
                    }));
                }
                let sample = thread
                    .birth_sample(tick_ns)
                    .map_err(|source| Error::Registry(registry::Error::Thread { tid, source }))?;
                self.registry.seed(tid, sample).map_err(Error::Registry)?;
            }
            Ok(())
        });
        self.accept(result)?;
        self.bootstrap = Some(Bootstrap {
            started_at: snapshot.started_at,
            finished_at: snapshot.finished_at,
            sampled: snapshot.threads.len(),
            vanished: snapshot.vanished,
        });
        Ok(())
    }

    pub(crate) fn bootstrap_info(&self) -> Result<Option<Bootstrap>, Error> {
        if self.continuity.phase == Phase::Invalidated {
            return Err(Error::Invalidated);
        }
        Ok(self.bootstrap)
    }

    pub(crate) fn observe(&mut self, record: Record) -> Result<(), Error> {
        let result = self
            .continuity
            .observe(record.meta)
            .and_then(|()| self.queue.push(record).map_err(Error::Reorder));
        self.accept(result)
    }

    /// Caller policy in kernel-monotonic nanoseconds; drain ready work even without new I/O.
    pub(crate) fn advance(&mut self, before_ns: u64) -> Result<(), Error> {
        let result = self
            .continuity
            .open()
            .and_then(|()| self.queue.advance(before_ns).map_err(Error::Reorder));
        self.accept(result)?;
        self.watermark_ns = Some(before_ns);
        self.history.expire(before_ns);
        Ok(())
    }

    pub(crate) fn after_drain(&mut self, before_ns: u64, exhausted: bool) -> Result<(), Error> {
        // An unread ring record can still precede every record in the timestamp queue.
        if exhausted
            && self
                .watermark_ns
                .is_none_or(|previous| previous <= before_ns)
        {
            return Ok(());
        }
        self.advance(before_ns)
    }

    pub(crate) fn release_in(&self, now_ns: u64) -> Option<u64> {
        self.queue
            .oldest_ns()
            .map(|time| time.saturating_add(REORDER_NS + 1).saturating_sub(now_ns))
    }

    pub(crate) fn next(&mut self) -> Result<Option<[Option<TaskInterval>; 2]>, Error> {
        Ok(self.next_event()?.map(|(_, intervals)| intervals))
    }

    /// One record per call bounds work; None leaves records at or beyond the watermark pending.
    pub(crate) fn next_event(&mut self) -> Result<Option<Reduction>, Error> {
        let record = match self.continuity.phase {
            Phase::Open => self.queue.pop_ready(),
            Phase::Finished => self.queue.pop(),
            Phase::Invalidated => return Err(Error::Invalidated),
        };
        let result = record
            .map(|record| {
                let time_ns = record.meta.ktime_ns;
                let output = self.registry.observe(record).map_err(Error::Registry)?;
                self.history
                    .retain(time_ns, output)
                    .map_err(Error::History)?;
                Ok((record, output))
            })
            .transpose();
        self.accept(result)
    }

    /// Clean stopped/drained transport permits flushing all queued records through `next()`.
    pub(crate) fn finish(&mut self, health: &Health) -> Result<(), Error> {
        let result = self.continuity.finish(health);
        self.accept(result)
    }

    /// Only the reduced prefix is visible; open-interval queries remain provisional.
    pub(crate) fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Closed intervals from the reduced prefix only; open state remains in the Registry.
    pub(crate) fn history(&self) -> Result<&History, Error> {
        if self.continuity.phase == Phase::Invalidated {
            return Err(Error::Invalidated);
        }
        Ok(&self.history)
    }

    /// Returns retained closed intervals and active intervals clipped to a read boundary.
    ///
    /// Open intervals are provisional; missing intervals and
    /// [`crate::SchedulerState::Unknown`] do not establish idle time or complete
    /// coverage. The read boundary is limited to the latest caller watermark or
    /// reduced event time. Open intervals are omitted while ordered records remain
    /// pending or the requested boundary precedes the latest reduced event.
    pub(crate) fn snapshot(
        &self,
        window: std::ops::Range<u64>,
    ) -> Result<Vec<TaskInterval>, Error> {
        let history = self.history()?;
        let retained_from_ns = history.since_ns();
        let mut intervals = history.snapshot(window.clone()).map_err(Error::History)?;
        if self.has_ready() {
            return Ok(intervals);
        }
        let Some(end_ns) = self
            .watermark_ns
            .into_iter()
            .chain(self.registry.last_ns())
            .max()
            .map(|end_ns| end_ns.min(window.end))
        else {
            return Ok(intervals);
        };
        if self
            .registry
            .last_ns()
            .is_some_and(|last_ns| end_ns < last_ns)
        {
            return Ok(intervals);
        }
        let open_window = window.start.max(retained_from_ns)..end_ns;
        if open_window.start >= open_window.end {
            return Ok(intervals);
        }

        let active_count = self
            .registry
            .entries()
            .map_err(Error::Registry)?
            .filter(|entry| matches!(entry.status, registry::Status::Active { .. }))
            .count();
        intervals
            .try_reserve(active_count)
            .map_err(|error| Error::History(history::Error::Allocation(error)))?;
        for entry in self.registry.entries().map_err(Error::Registry)? {
            if !matches!(entry.status, registry::Status::Active { .. }) {
                continue;
            }
            let Some(open) = self
                .registry
                .open_interval(entry.tid, end_ns)
                .map_err(Error::Registry)?
            else {
                continue;
            };
            if let Some(interval) = open.interval.clip(open_window.clone()) {
                intervals.push(TaskInterval { interval, ..open });
            }
        }
        Ok(intervals)
    }

    pub(crate) fn quality(&self, health: &Health, stopped: bool) -> Quality {
        let sum = |index: usize| {
            health
                .per_cpu
                .iter()
                .fold(0u64, |total, cpu| total.saturating_add(cpu.counters[index]))
        };
        let rejected_reentry = health
            .per_cpu
            .iter()
            .flat_map(|cpu| cpu.rejected_reentry)
            .fold(0u64, u64::saturating_add);
        let unresolved_samples = self.registry.entries().map_or(0, |entries| {
            entries
                .filter(|entry| entry.sample.is_some() && entry.sampled_incarnation.is_none())
                .count()
        });
        let integrity = match self.continuity.phase {
            Phase::Invalidated => Integrity::Invalid,
            Phase::Finished if self.queue.len() == 0 => Integrity::Finalized,
            Phase::Finished => Integrity::Draining,
            Phase::Open if stopped => Integrity::Draining,
            Phase::Open => Integrity::Live,
        };
        Quality {
            integrity,
            attempted: sum(STAT_ATTEMPTED),
            submitted: sum(STAT_SUBMITTED),
            ring_losses: sum(STAT_RESERVATION_FAILED),
            read_failures: sum(STAT_READ_FAILED),
            map_failures: sum(STAT_MAP_FAILED),
            invalid_fields: sum(STAT_INVALID_FIELDS),
            identity_failures: sum(STAT_IDENTITY_FAILED).saturating_add(health.identity_errors),
            decoder_errors: health.decoder_errors,
            rejected_reentry,
            pending_records: self.queue.len(),
            unresolved_samples,
            vanished: self.bootstrap.map_or(0, |b| b.vanished),
        }
    }

    pub(crate) fn has_ready(&self) -> bool {
        if self.continuity.phase == Phase::Finished {
            self.queue.len() != 0
        } else {
            self.queue.has_ready()
        }
    }

    /// The caller must stop and drain the old capture, then use fresh producer maps for this epoch.
    pub(crate) fn restart(&mut self) -> Result<NonZeroU64, Error> {
        if self.continuity.phase == Phase::Open {
            return Err(Error::StillOpen);
        }
        if self.queue.len() != 0 {
            return Err(Error::Pending {
                count: self.queue.len(),
            });
        }
        let epoch = self
            .continuity
            .epoch
            .checked_add(1)
            .ok_or(Error::EpochExhausted)?;
        let registry =
            Registry::new(self.process, epoch, self.thread_limit).map_err(Error::Registry)?;
        self.registry = registry;
        self.queue.reset();
        self.history.reset();
        self.bootstrap = None;
        self.watermark_ns = None;
        self.continuity.last.fill((0, 0));
        self.continuity.epoch = epoch;
        self.continuity.phase = Phase::Open;
        Ok(epoch)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ordering;

#[cfg(test)]
mod retention;

#[cfg(test)]
mod bootstrap;

#[cfg(all(test, voir_dhat, not(target_os = "android")))]
mod bootstrap_memory;

#[cfg(all(test, voir_dhat, not(target_os = "android")))]
mod memory;

#[cfg(all(test, voir_dhat, not(target_os = "android")))]
mod ordering_memory;
