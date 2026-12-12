use std::{num::NonZeroU64, ops::Range};

use crate::observation::{Event, Record, TaskIdentity, WakeKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum State {
    Unknown,
    /// Switch residency can include interrupt time.
    Scheduled {
        cpu: u32,
    },
    Runnable,
    SleepingOrBlocked {
        reported_state: u64,
    },
    StoppedOrOther {
        reported_state: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Interval {
    pub(crate) start_ns: u64,
    pub(crate) end_ns: u64,
    pub(crate) state: State,
    pub(crate) provisional: bool,
}

impl Interval {
    pub(crate) fn clip(self, window: Range<u64>) -> Option<Self> {
        let start_ns = self.start_ns.max(window.start);
        let end_ns = self.end_ns.min(window.end);
        (start_ns < end_ns).then_some(Self {
            start_ns,
            end_ns,
            ..self
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    UnverifiedTask,
    Epoch { expected: u64, actual: u64 },
    OutOfOrder { last_ns: u64, actual_ns: u64 },
    Identity,
    InconsistentSwitch,
    Invalidated,
}

/// One exact lifetime; the owner must order records and replace the reducer after loss.
pub(crate) struct Scheduler {
    task: TaskIdentity,
    epoch: NonZeroU64,
    state: State,
    since_ns: u64,
    last_ns: u64,
    ended: bool,
    invalidated: bool,
}

impl Scheduler {
    pub(crate) fn new(task: TaskIdentity, epoch: NonZeroU64, start_ns: u64) -> Result<Self, Error> {
        if !matches!(
            task,
            TaskIdentity::Thread {
                tgid: Some(_),
                start_boottime_ns: Some(_),
                ..
            }
        ) {
            return Err(Error::UnverifiedTask);
        }
        Ok(Self {
            task,
            epoch,
            state: State::Unknown,
            since_ns: start_ns,
            last_ns: start_ns,
            ended: false,
            invalidated: false,
        })
    }

    fn matches(&self, task: TaskIdentity) -> Result<bool, Error> {
        if let (
            TaskIdentity::Thread { tid: expected, .. },
            TaskIdentity::Thread { tid: actual, .. },
        ) = (self.task, task)
            && expected == actual
        {
            return if self.task == task {
                Ok(true)
            } else {
                Err(Error::Identity)
            };
        }
        Ok(false)
    }

    fn transition(&self, record: Record) -> Result<Option<State>, Error> {
        match record.event {
            Event::Switch {
                prev,
                next,
                prev_state,
            } => {
                let outgoing = self.matches(prev)?;
                let incoming = self.matches(next)?;
                if (outgoing && incoming)
                    || (!outgoing
                        && !incoming
                        && self.state
                            == (State::Scheduled {
                                cpu: record.meta.cpu,
                            }))
                {
                    return Err(Error::InconsistentSwitch);
                }
                if incoming {
                    if !matches!(self.state, State::Unknown | State::Runnable) {
                        return Err(Error::InconsistentSwitch);
                    }
                    return Ok(Some(State::Scheduled {
                        cpu: record.meta.cpu,
                    }));
                }
                if outgoing {
                    if !matches!(self.state, State::Unknown)
                        && self.state
                            != (State::Scheduled {
                                cpu: record.meta.cpu,
                            })
                    {
                        return Err(Error::InconsistentSwitch);
                    }
                    return Ok(Some(match prev_state {
                        0 | voir_wire::SWITCH_PREEMPTED => State::Runnable,
                        1 | 2 | 0x80 => State::SleepingOrBlocked {
                            reported_state: prev_state,
                        },
                        _ => State::StoppedOrOther {
                            reported_state: prev_state,
                        },
                    }));
                }
            }
            Event::Wake { task, kind, .. } => {
                if self.matches(task)?
                    && kind != WakeKind::Waking
                    && !matches!(self.state, State::Runnable | State::Scheduled { .. })
                {
                    return Ok(Some(State::Runnable));
                }
            }
            Event::Fork { .. } | Event::Exit { .. } => {}
        }
        Ok(None)
    }

    /// The first switch-out leaves prior coverage unknown; errors require a new reducer.
    pub(crate) fn observe(&mut self, record: Record) -> Result<Option<Interval>, Error> {
        if self.invalidated {
            return Err(Error::Invalidated);
        }
        let result = (|| {
            if record.meta.session_epoch != self.epoch {
                return Err(Error::Epoch {
                    expected: self.epoch.get(),
                    actual: record.meta.session_epoch.get(),
                });
            }
            self.check_time(record.meta.ktime_ns)?;
            if self.ended {
                return Ok(None);
            }
            if let Event::Exit { task } = record.event
                && self.matches(task)?
            {
                self.ended = true;
                return Ok(Some(self.state));
            }
            self.transition(record)
        })();
        let next = match result {
            Ok(next) => next,
            Err(error) => {
                self.invalidated = true;
                return Err(error);
            }
        };
        self.last_ns = record.meta.ktime_ns;
        let Some(next) = next else {
            return Ok(None);
        };
        let interval = Interval {
            start_ns: self.since_ns,
            end_ns: self.last_ns,
            state: self.state,
            provisional: false,
        };
        self.since_ns = self.last_ns;
        self.state = next;
        Ok((interval.start_ns < interval.end_ns).then_some(interval))
    }

    fn check_time(&self, time_ns: u64) -> Result<(), Error> {
        if time_ns < self.last_ns {
            return Err(Error::OutOfOrder {
                last_ns: self.last_ns,
                actual_ns: time_ns,
            });
        }
        Ok(())
    }

    pub(crate) fn open_interval(&self, end_ns: u64) -> Result<Option<Interval>, Error> {
        if self.invalidated {
            return Err(Error::Invalidated);
        }
        self.check_time(end_ns)?;
        Ok((!self.ended && self.since_ns < end_ns).then_some(Interval {
            start_ns: self.since_ns,
            end_ns,
            state: self.state,
            provisional: true,
        }))
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, voir_dhat, not(target_os = "android")))]
mod memory;
