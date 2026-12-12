use std::{
    collections::TryReserveError,
    fmt,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    ops::Range,
    time::{Duration, Instant},
};

use crate::{
    SessionConfig,
    backend::capture::{Capture, Drain},
    engine::{
        identity::{TaskInterval, snapshot::Bootstrap},
        stream::{self, Stream},
    },
    error::BackendError,
    session::reactor::CapturePump,
};

#[derive(Debug)]
pub(crate) enum Error {
    Backend(BackendError),
    Stream(stream::Error),
    OutputCapacity { budget: usize },
    OutputAllocation(TryReserveError),
    InvalidTimeout,
    InvalidConfig(&'static str),
    NoCpuCounters,
    SessionEpochExhausted,
}

impl From<BackendError> for Error {
    fn from(error: BackendError) -> Self {
        Self::Backend(error)
    }
}

impl From<stream::Error> for Error {
    fn from(error: stream::Error) -> Self {
        Self::Stream(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(error) => write!(formatter, "session backend: {error}"),
            Self::Stream(error) => write!(formatter, "session stream: {error:?}"),
            Self::OutputCapacity { budget } => {
                write!(
                    formatter,
                    "session output capacity overflows for budget {budget}"
                )
            }
            Self::OutputAllocation(error) => {
                write!(formatter, "session output allocation: {error}")
            }
            Self::InvalidTimeout => {
                formatter.write_str("session poll timeout exceeds the platform time range")
            }
            Self::InvalidConfig(field) => write!(formatter, "invalid session {field}"),
            Self::NoCpuCounters => formatter.write_str("capture reports no CPU counters"),
            Self::SessionEpochExhausted => formatter.write_str("session epoch space exhausted"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Backend(error) => Some(error),
            Self::Stream(_)
            | Self::OutputCapacity { .. }
            | Self::OutputAllocation(_)
            | Self::InvalidTimeout
            | Self::InvalidConfig(_)
            | Self::NoCpuCounters
            | Self::SessionEpochExhausted => None,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Turn {
    pub(crate) capture: Drain,
    pub(crate) intervals: Vec<TaskInterval>,
    pub(crate) finalized: bool,
    pub(crate) stream_pending: bool,
}

pub(crate) struct SessionCore {
    pump: CapturePump,
    stream: Stream,
    stopped: bool,
    finished: bool,
}

impl SessionCore {
    pub(crate) fn open(config: SessionConfig, epoch: NonZeroU64) -> Result<Self, Error> {
        let record_limit = NonZeroUsize::new(config.max_pending_records())
            .ok_or(Error::InvalidConfig("maximum pending records"))?;
        let interval_limit = NonZeroUsize::new(config.max_retained_intervals())
            .ok_or(Error::InvalidConfig("maximum retained intervals"))?;
        let capture = Capture::open(&config, epoch)?;
        let mut pump = CapturePump::new(capture)?;
        let (snapshot, tick_ns) = pump.take_bootstrap()?;
        let health = pump.health()?;
        let cpus = NonZeroUsize::new(health.per_cpu.len()).ok_or(Error::NoCpuCounters)?;
        let process = NonZeroU32::new(config.target().pid().unsigned_abs())
            .ok_or(Error::InvalidConfig("target process ID"))?;
        let thread_limit = NonZeroUsize::new(config.max_threads() as usize)
            .ok_or(Error::InvalidConfig("thread limit"))?;
        let retention_ns = u64::try_from(config.retention().as_nanos())
            .ok()
            .and_then(NonZeroU64::new)
            .ok_or(Error::InvalidConfig("retention"))?;
        let mut stream = Stream::new(
            process,
            epoch,
            thread_limit,
            cpus,
            record_limit,
            interval_limit,
            retention_ns,
        )?;
        stream.bootstrap(&snapshot, tick_ns)?;
        Ok(Self {
            pump,
            stream,
            stopped: false,
            finished: false,
        })
    }

    pub(crate) fn stop(&mut self) -> Result<(), Error> {
        self.stopped = true;
        self.pump.stop().map_err(Error::Backend)
    }

    /// Drain without waiting, then apply the caller's exclusive kernel-time watermark.
    pub(crate) fn try_drain(
        &mut self,
        before_ns: u64,
        budget: NonZeroUsize,
    ) -> Result<Turn, Error> {
        self.drain_until(Instant::now(), before_ns, budget)
    }

    pub(crate) fn poll(
        &mut self,
        timeout: Duration,
        before_ns: u64,
        budget: NonZeroUsize,
    ) -> Result<Turn, Error> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(Error::InvalidTimeout)?;
        let deadline = if self.stream.has_ready() {
            Instant::now()
        } else {
            deadline
        };
        self.drain_until(deadline, before_ns, budget)
    }

    fn drain_until(
        &mut self,
        deadline: Instant,
        before_ns: u64,
        budget: NonZeroUsize,
    ) -> Result<Turn, Error> {
        let output_limit = budget.get().checked_mul(2).ok_or(Error::OutputCapacity {
            budget: budget.get(),
        })?;
        let mut intervals = Vec::new();
        intervals
            .try_reserve_exact(output_limit)
            .map_err(Error::OutputAllocation)?;

        let stream = &mut self.stream;
        let mut capture_error = None;
        let mut stream_error = None;
        let capture = match self
            .pump
            .poll_until(Some(deadline), budget, |record| match record {
                Ok(record) if stream_error.is_none() => {
                    if let Err(error) = stream.observe(record) {
                        stream_error = Some(error);
                    }
                }
                Ok(_) => {}
                Err(error) => {
                    capture_error.get_or_insert(error);
                }
            }) {
            Ok(capture) => capture,
            Err(error) => {
                stream.invalidate();
                return Err(Error::Backend(error));
            }
        };
        if let Some(error) = capture_error {
            stream.invalidate();
            return Err(Error::Backend(error));
        }
        if let Some(error) = stream_error {
            return Err(Error::Stream(error));
        }

        if !self.finished {
            if let Err(error) = stream.advance(before_ns) {
                return Err(Error::Stream(error));
            }
            if self.stopped {
                let health = match self.pump.health() {
                    Ok(health) => health,
                    Err(error) => {
                        stream.invalidate();
                        return Err(Error::Backend(error));
                    }
                };
                if health.finalized {
                    if let Err(error) = stream.finish(&health) {
                        return Err(Error::Stream(error));
                    }
                    self.finished = true;
                }
            }
        }

        for _ in 0..budget.get() {
            let Some(output) = stream.next()? else {
                break;
            };
            intervals.extend(output.into_iter().flatten());
        }

        Ok(Turn {
            capture,
            intervals,
            finalized: self.finished,
            stream_pending: stream.has_ready(),
        })
    }

    pub(crate) fn bootstrap_info(&self) -> Result<Option<Bootstrap>, Error> {
        self.stream.bootstrap_info().map_err(Error::Stream)
    }

    pub(crate) fn snapshot(&self, window: Range<u64>) -> Result<Vec<TaskInterval>, Error> {
        self.stream.snapshot(window).map_err(Error::Stream)
    }

    pub(crate) fn close(self) -> Result<(), Error> {
        self.pump.close().map_err(Error::Backend)
    }
}

#[cfg(test)]
mod tests;
