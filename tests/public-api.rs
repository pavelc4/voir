use std::error::Error as _;
use std::time::Duration;

use voir::support::{CheckScope, CheckStage, SupportStatus};
use voir::{Collector, Error, SessionConfig, Target, check_support};

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
use std::num::NonZeroUsize;

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
use voir::{SchedulerState, Session};

#[test]
fn consumer_can_inspect_scheduler_support_and_its_check_scope() {
    let config =
        SessionConfig::new(Target::process(i32::try_from(std::process::id()).unwrap()).unwrap());
    let report = check_support(&config);
    assert_eq!(report.config(), &config);
    let android_backend = cfg!(all(
        feature = "ebpf",
        target_os = "android",
        target_arch = "aarch64",
        target_endian = "little"
    ));
    match (report.collector(Collector::Scheduler), android_backend) {
        (SupportStatus::Available(scope), true) => {
            assert_eq!(*scope, CheckScope::Attachment);
        }
        (SupportStatus::Unavailable(error), false) => {
            assert_eq!(
                error.stage(),
                if cfg!(feature = "ebpf") {
                    CheckStage::Platform
                } else {
                    CheckStage::Backend
                }
            );
            assert!(error.source().is_some());
        }
        (status, _) => panic!("unexpected collector support result: {status:?}"),
    }
}

#[test]
fn consumer_can_construct_a_target_and_inspect_its_error() {
    let target = Target::process(123).expect("positive PID is valid");
    assert_eq!(target.pid(), 123);

    let error = Target::process(-1).expect_err("negative PID is invalid");
    assert_eq!(error, Error::InvalidProcessId(-1));
    assert_eq!(
        error.to_string(),
        "invalid process ID -1: expected a positive PID"
    );
    assert!(error.source().is_none());
}

#[test]
fn consumer_can_configure_limits_and_match_validation_errors() {
    let target = Target::process(123).unwrap();
    let config = SessionConfig::new(target)
        .with_max_threads(16)
        .unwrap()
        .with_ring_buffer_bytes(1024 * 1024)
        .unwrap()
        .with_retention(Duration::from_millis(500))
        .unwrap()
        .with_max_pending_records(32)
        .unwrap()
        .with_max_retained_intervals(64)
        .unwrap();
    assert_eq!(config.target(), target);
    assert_eq!(config.max_threads(), 16);
    assert_eq!(config.ring_buffer_bytes(), 1024 * 1024);
    assert_eq!(config.retention(), Duration::from_millis(500));
    assert_eq!(config.max_pending_records(), 32);
    assert_eq!(config.max_retained_intervals(), 64);

    let cases = [
        (
            config.with_max_threads(0),
            Error::InvalidThreadLimit(0),
            "invalid thread limit 0: expected a positive count",
        ),
        (
            config.with_ring_buffer_bytes(7),
            Error::InvalidRingBufferSize(7),
            "invalid ring buffer size 7: expected a power of two of at least 4096 bytes",
        ),
        (
            config.with_retention(Duration::ZERO),
            Error::InvalidRetention(Duration::ZERO),
            "invalid retention 0ns: expected 1..=18446744073709551615 nanoseconds",
        ),
        (
            config.with_max_pending_records(0),
            Error::InvalidPendingRecordLimit(0),
            "invalid pending record limit 0: expected a positive count",
        ),
        (
            config.with_max_retained_intervals(0),
            Error::InvalidRetainedIntervalLimit(0),
            "invalid retained interval limit 0: expected a positive count",
        ),
    ];
    for (result, expected, message) in cases {
        let error = result.unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(error.to_string(), message);
        assert!(error.source().is_none());
    }
}

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
#[test]
fn consumer_can_open_stop_drain_query_and_close_a_session() -> Result<(), Box<dyn std::error::Error>>
{
    let target = Target::process(i32::try_from(std::process::id())?)?;
    let config = SessionConfig::new(target)
        .with_max_threads(256)?
        .with_max_pending_records(256)?
        .with_max_retained_intervals(512)?;
    let mut session = Session::open(config)?;
    let budget = NonZeroUsize::new(1).unwrap();
    assert!(
        session
            .poll(Duration::MAX, 0, budget)
            .unwrap_err()
            .operation()
            .is_none()
    );

    for _ in 0..8 {
        std::thread::spawn(|| std::thread::sleep(Duration::from_millis(2)))
            .join()
            .unwrap();
    }

    let first = session.poll(Duration::from_secs(2), 0, budget)?;
    assert_eq!(first.records_consumed(), budget.get());
    assert!(first.capture_budget_exhausted());

    let started = std::time::Instant::now();
    let pending = session.poll(Duration::from_secs(2), 0, budget)?;
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(pending.records_consumed() <= budget.get());

    session.stop()?;

    let mut intervals = Vec::new();
    let mut finalized = false;
    for _ in 0..16_384 {
        let turn = session.poll(Duration::from_secs(2), 0, budget)?;
        assert!(turn.records_consumed() <= budget.get());
        assert!(turn.records_delivered() <= turn.records_consumed());
        intervals.extend_from_slice(turn.intervals());
        finalized = turn.finalized();
        if finalized && !turn.capture_budget_exhausted() && !turn.stream_pending() {
            break;
        }
    }

    assert!(finalized);
    assert_ne!(intervals, []);
    let snapshot = session.snapshot(0..u64::MAX)?;
    assert_eq!(snapshot, intervals);
    for interval in snapshot {
        let key = interval.key();
        assert_ne!(key.session_epoch(), 0);
        assert_ne!(key.tid(), 0);
        assert_ne!(key.incarnation(), 0);
        assert!(interval.start_ns() < interval.end_ns());
        let _: SchedulerState = interval.state();
    }

    session.close()?;
    Ok(())
}

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
#[test]
fn consumer_can_drop_a_session() -> Result<(), Box<dyn std::error::Error>> {
    let target = Target::process(i32::try_from(std::process::id())?)?;
    let session = Session::open(SessionConfig::new(target))?;
    drop(session);
    Ok(())
}
