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
