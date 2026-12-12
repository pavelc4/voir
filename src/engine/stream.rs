use std::{
    collections::TryReserveError,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
};

use voir_wire::{
    STAT_ATTEMPTED, STAT_IDENTITY_FAILED, STAT_INVALID_FIELDS, STAT_MAP_FAILED, STAT_READ_FAILED,
    STAT_RESERVATION_FAILED, STAT_SUBMITTED,
};

use crate::observation::{Meta, Record, health::Health};

use super::identity::{
    BirthSample, TaskInterval,
    registry::{self, Registry},
};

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
    last: Vec<u64>,
    phase: Phase,
}

impl Continuity {
    pub(crate) fn new(epoch: NonZeroU64, cpus: NonZeroUsize) -> Result<Self, Error> {
        let mut last = Vec::new();
        last.try_reserve_exact(cpus.get())
            .map_err(Error::Allocation)?;
        last.resize(cpus.get(), 0);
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
                .checked_add(1)
                .ok_or(Error::SequenceExhausted { cpu })?;
            if meta.sequence.get() != expected {
                return Err(Error::Sequence {
                    cpu: meta.cpu,
                    expected,
                    actual: meta.sequence.get(),
                });
            }
            *last = expected;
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
            for (cpu, (health, &observed)) in health.per_cpu.iter().zip(&self.last).enumerate() {
                if health.busy {
                    return Err(Error::Busy { cpu });
                }
                for (kind, &count) in health.rejected_reentry.iter().enumerate() {
                    if count != 0 {
                        return Err(Error::Reentry {
                            cpu,
                            kind: kind + 1,
                            count,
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

/// Requires timestamp-ordered input; discard all epoch output if continuity or final health fails.
pub(crate) struct Stream {
    process: NonZeroU32,
    thread_limit: NonZeroUsize,
    continuity: Continuity,
    registry: Registry,
}

impl Stream {
    pub(crate) fn new(
        process: NonZeroU32,
        epoch: NonZeroU64,
        thread_limit: NonZeroUsize,
        cpus: NonZeroUsize,
    ) -> Result<Self, Error> {
        Ok(Self {
            process,
            thread_limit,
            continuity: Continuity::new(epoch, cpus)?,
            registry: Registry::new(process, epoch, thread_limit).map_err(Error::Registry)?,
        })
    }

    fn accept<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        if result.is_err() {
            self.continuity.phase = Phase::Invalidated;
            self.registry.invalidate();
        }
        result
    }

    pub(crate) fn seed(&mut self, tid: NonZeroU32, sample: BirthSample) -> Result<(), Error> {
        let result = self
            .continuity
            .open()
            .and_then(|()| self.registry.seed(tid, sample).map_err(Error::Registry));
        self.accept(result)
    }

    pub(crate) fn observe(&mut self, record: Record) -> Result<[Option<TaskInterval>; 2], Error> {
        let result = self
            .continuity
            .observe(record.meta)
            .and_then(|()| self.registry.observe(record).map_err(Error::Registry));
        self.accept(result)
    }

    pub(crate) fn finish(&mut self, health: &Health) -> Result<(), Error> {
        let result = self.continuity.finish(health);
        self.accept(result)
    }

    pub(crate) fn registry(&self) -> &Registry {
        &self.registry
    }

    /// The caller must stop and drain the old capture, then use fresh producer maps for this epoch.
    pub(crate) fn restart(&mut self) -> Result<NonZeroU64, Error> {
        if self.continuity.phase == Phase::Open {
            return Err(Error::StillOpen);
        }
        let epoch = self
            .continuity
            .epoch
            .checked_add(1)
            .ok_or(Error::EpochExhausted)?;
        let registry =
            Registry::new(self.process, epoch, self.thread_limit).map_err(Error::Registry)?;
        self.registry = registry;
        self.continuity.last.fill(0);
        self.continuity.epoch = epoch;
        self.continuity.phase = Phase::Open;
        Ok(epoch)
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, voir_dhat, not(target_os = "android")))]
mod memory;
