use std::{
    io,
    num::NonZeroUsize,
    os::fd::{AsRawFd, BorrowedFd},
    time::Instant,
};

use mio::{Events, Interest, Poll, Token, unix::SourceFd};

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
use std::os::fd::AsFd;

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
use std::num::NonZeroU64;

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
use crate::{
    backend::capture::{Capture, Drain},
    error::{BackendError, Operation},
    observation::Record,
};

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
const CAPTURE_TOKEN: Token = Token(0);

fn wait_until(
    deadline: Option<Instant>,
    mut poll: impl FnMut(Option<std::time::Duration>) -> io::Result<()>,
) -> io::Result<()> {
    loop {
        let timeout = deadline.map(|at| at.saturating_duration_since(Instant::now()));
        match poll(timeout) {
            Err(error)
                if error.kind() == io::ErrorKind::Interrupted
                    && deadline.is_none_or(|at| Instant::now() < at) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return Ok(()),
            result => return result,
        }
    }
}

pub(crate) struct Reactor {
    poll: Poll,
    events: Events,
}

impl Reactor {
    pub(crate) fn new(event_capacity: NonZeroUsize) -> io::Result<Self> {
        Ok(Self {
            poll: Poll::new()?,
            events: Events::with_capacity(event_capacity.get()),
        })
    }

    pub(crate) fn register(&self, fd: BorrowedFd<'_>, token: Token) -> io::Result<()> {
        let raw_fd = fd.as_raw_fd();
        self.poll
            .registry()
            .register(&mut SourceFd(&raw_fd), token, Interest::READABLE)
    }

    pub(crate) fn deregister(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        let raw_fd = fd.as_raw_fd();
        self.poll.registry().deregister(&mut SourceFd(&raw_fd))
    }

    pub(crate) fn poll_until(&mut self, deadline: Option<Instant>) -> io::Result<&Events> {
        wait_until(deadline, |timeout| {
            self.events.clear();
            // Mio rounds positive epoll timeouts up to milliseconds. Wait on the
            // same selector for shorter deadlines, then let Mio consume readiness.
            if let Some(t) = timeout.filter(|t| !t.is_zero() && t.as_millis() == 0) {
                let mut fd = libc::pollfd {
                    fd: self.poll.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                let ts = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: t.subsec_nanos().into(),
                };
                // SAFETY: ppoll borrows one writable pollfd and the timeout for this call only.
                match unsafe { libc::ppoll(&raw mut fd, 1, &raw const ts, std::ptr::null()) } {
                    -1 => return Err(io::Error::last_os_error()),
                    0 => return Ok(()),
                    _ => {
                        return self
                            .poll
                            .poll(&mut self.events, Some(std::time::Duration::ZERO));
                    }
                }
            }
            self.poll.poll(&mut self.events, timeout)
        })?;
        Ok(&self.events)
    }

    pub(crate) fn poll_token_until(
        &mut self,
        deadline: Option<Instant>,
        token: Token,
    ) -> io::Result<bool> {
        Ok(self
            .poll_until(deadline)?
            .iter()
            .any(|event| event.token() == token))
    }
}

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
pub(crate) struct CapturePump {
    reactor: Reactor,
    capture: Capture,
    pending: bool,
    state: PumpState,
}

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
#[derive(Clone, Copy, Eq, PartialEq)]
enum PumpState {
    Active,
    Stopped,
    Closed,
}

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
impl CapturePump {
    pub(crate) fn new(mut capture: Capture) -> Result<Self, BackendError> {
        let reactor = match Reactor::new(NonZeroUsize::MIN) {
            Ok(reactor) => reactor,
            Err(error) => {
                let _ = capture.stop();
                return Err(BackendError::new(Operation::CreateReactor, error));
            }
        };
        if let Err(error) = reactor.register(capture.as_fd(), CAPTURE_TOKEN) {
            let _ = capture.stop();
            return Err(BackendError::new(Operation::RegisterRing, error));
        }
        Ok(Self {
            reactor,
            capture,
            pending: false,
            state: PumpState::Active,
        })
    }

    #[cfg(test)]
    pub(crate) fn poll_until(
        &mut self,
        deadline: Option<Instant>,
        budget: NonZeroUsize,
        consume: impl FnMut(Result<Record, BackendError>),
    ) -> Result<Drain, BackendError> {
        self.wait(deadline)?;
        Ok(self.drain(budget, consume))
    }

    pub(crate) fn wait(&mut self, deadline: Option<Instant>) -> Result<(), BackendError> {
        if !self.pending && self.state == PumpState::Active {
            self.reactor
                .poll_token_until(deadline, CAPTURE_TOKEN)
                .map_err(|error| BackendError::new(Operation::PollRing, error))?;
        }
        Ok(())
    }

    pub(crate) fn drain(
        &mut self,
        budget: NonZeroUsize,
        consume: impl FnMut(Result<Record, BackendError>),
    ) -> Drain {
        let report = self.capture.drain(budget, consume);
        self.pending = report.budget_exhausted;
        report
    }

    pub(crate) fn verify_target(&self) -> Result<(), BackendError> {
        self.capture.verify_target()
    }

    pub(crate) fn take_bootstrap(
        &mut self,
    ) -> Result<(crate::engine::identity::snapshot::Snapshot, NonZeroU64), BackendError> {
        self.capture.take_bootstrap()
    }

    pub(crate) fn stop(&mut self) -> Result<(), BackendError> {
        if self.state == PumpState::Stopped {
            return Ok(());
        }
        let result = self.capture.stop();
        if self.capture.is_stopped() {
            self.state = PumpState::Stopped;
        }
        result
    }

    pub(crate) fn health(&self) -> Result<crate::observation::health::Health, BackendError> {
        self.capture.health()
    }

    pub(crate) fn close(mut self) -> Result<(), BackendError> {
        self.close_inner()
    }

    fn close_inner(&mut self) -> Result<(), BackendError> {
        if self.state == PumpState::Closed {
            return Ok(());
        }
        let stop = self.stop();
        let deregister = self
            .reactor
            .deregister(self.capture.as_fd())
            .map_err(|error| BackendError::new(Operation::DeregisterRing, error));
        self.state = PumpState::Closed;
        stop.and(deregister)
    }
}

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
impl Drop for CapturePump {
    fn drop(&mut self) {
        let _ = self.close_inner();
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{self, Read, Write},
        os::fd::AsFd,
        os::unix::net::UnixStream,
        time::{Duration, Instant},
    };

    use mio::Token;

    use super::{Reactor, wait_until};

    #[test]
    fn interrupted_wait_retries_and_recomputes_the_timeout() {
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut calls = 0;
        let mut first_timeout = None;

        wait_until(Some(deadline), |timeout| {
            calls += 1;
            if calls == 1 {
                first_timeout = timeout;
                std::thread::sleep(Duration::from_millis(1));
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                assert!(timeout.unwrap() <= first_timeout.unwrap());
                Ok(())
            }
        })
        .unwrap();

        assert_eq!(calls, 2);
    }

    #[test]
    fn interrupted_wait_after_deadline_returns_without_restarting_the_timeout() {
        let mut calls = 0;
        wait_until(Some(Instant::now()), |_| {
            calls += 1;
            Err(io::Error::from(io::ErrorKind::Interrupted))
        })
        .unwrap();
        assert_eq!(calls, 1);
    }

    #[test]
    fn readiness_reports_token_and_deregister_prevents_later_notifications() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        let mut reactor = Reactor::new(8.try_into().unwrap()).unwrap();
        let token = Token(7);
        reactor.register(reader.as_fd(), token).unwrap();

        assert!(reactor.poll_until(Some(Instant::now())).unwrap().is_empty());
        writer.write_all(b"a").unwrap();
        let events = reactor
            .poll_until(Some(Instant::now() + Duration::from_secs(1)))
            .unwrap();
        assert_eq!(events.iter().count(), 1);
        assert_eq!(
            events.iter().next().map(mio::event::Event::token),
            Some(token)
        );
        assert!(
            events
                .iter()
                .next()
                .is_some_and(mio::event::Event::is_readable)
        );
        let mut byte = [0];
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(byte, *b"a");

        reactor.deregister(reader.as_fd()).unwrap();
        writer.write_all(b"b").unwrap();
        assert!(
            reactor
                .poll_until(Some(Instant::now() + Duration::from_millis(20)))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn unmatched_readiness_does_not_report_the_capture_token() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        let mut reactor = Reactor::new(1.try_into().unwrap()).unwrap();
        reactor.register(reader.as_fd(), Token(7)).unwrap();
        writer.write_all(b"ready").unwrap();

        assert!(
            !reactor
                .poll_token_until(Some(Instant::now() + Duration::from_secs(1)), Token(0))
                .unwrap()
        );
    }

    #[test]
    fn submillisecond_wait_returns_readiness_then_expires_without_stale_events() {
        let (mut reader, mut writer) = UnixStream::pair().unwrap();
        let mut reactor = Reactor::new(1.try_into().unwrap()).unwrap();
        reactor.register(reader.as_fd(), Token(7)).unwrap();
        writer.write_all(b"a").unwrap();
        let delay = Duration::from_micros(500);
        assert!(
            reactor
                .poll_token_until(Some(Instant::now() + delay), Token(7))
                .unwrap()
        );
        reader.read_exact(&mut [0]).unwrap();
        let deadline = Instant::now() + delay;
        assert!(reactor.poll_until(Some(deadline)).unwrap().is_empty());
        assert!(Instant::now() >= deadline);
    }

    #[test]
    fn deadline_expires_when_no_descriptor_becomes_ready() {
        let (reader, _writer) = UnixStream::pair().unwrap();
        let mut reactor = Reactor::new(1.try_into().unwrap()).unwrap();
        reactor.register(reader.as_fd(), Token(1)).unwrap();
        let deadline = Instant::now() + Duration::from_millis(40);
        let started = Instant::now();

        assert!(reactor.poll_until(Some(deadline)).unwrap().is_empty());
        assert!(started.elapsed() >= Duration::from_millis(30));
    }
}
