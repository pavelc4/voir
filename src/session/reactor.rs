use std::{
    io,
    num::NonZeroUsize,
    os::fd::{AsRawFd, BorrowedFd},
    time::Instant,
};

use mio::{Events, Interest, Poll, Token, unix::SourceFd};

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
            self.poll.poll(&mut self.events, timeout)
        })?;
        Ok(&self.events)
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
