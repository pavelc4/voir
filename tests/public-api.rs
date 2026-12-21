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
use voir::{
    Event, EventKind, Integrity, Quality, SchedulerState, Session, Snapshot, TaskIdentity, WakeKind,
};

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
    assert!(!config.include_waking());
    assert!(config.with_waking(true).include_waking());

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
    let mut events = Vec::<Event>::new();
    let mut finalized = false;
    for _ in 0..16_384 {
        let turn = session.poll(Duration::from_secs(2), 0, budget)?;
        assert!(turn.records_consumed() <= budget.get());
        assert!(turn.records_delivered() <= turn.records_consumed());
        assert!(turn.events().len() <= budget.get());
        events.extend_from_slice(turn.events());
        intervals.extend_from_slice(turn.intervals());
        finalized = turn.finalized();
        if finalized && !turn.capture_budget_exhausted() && !turn.stream_pending() {
            break;
        }
    }

    assert!(finalized);
    assert_ne!(intervals, []);
    let measured: Snapshot = session.snapshot_with_quality(0..u64::MAX)?;
    let quality: Quality = measured.quality;
    assert_eq!(quality.integrity, Integrity::Finalized);
    assert_eq!(quality.pending_records, 0);
    assert_eq!(quality.attempted, quality.submitted);
    assert_eq!(quality.submitted, u64::try_from(events.len())?);
    assert_eq!(quality.ring_losses, 0);
    assert!(
        events
            .windows(2)
            .all(|pair| pair[0].time_ns() <= pair[1].time_ns())
    );
    assert!(events.iter().all(
        |event| event.session_epoch() == intervals[0].key().session_epoch() && event.sequence() > 0
    ));
    assert!(events.iter().any(|event| matches!(
        event.kind(),
        EventKind::Wake {
            task: TaskIdentity::Thread { .. },
            kind: WakeKind::WakeupNew,
            ..
        }
    )));
    let snapshot = session.snapshot(0..u64::MAX)?;
    assert_eq!(snapshot, measured.intervals);
    assert_eq!(
        snapshot
            .iter()
            .filter(|interval| !interval.is_provisional())
            .copied()
            .collect::<Vec<_>>(),
        intervals
    );
    for interval in snapshot {
        let key = interval.key();
        assert_ne!(key.session_epoch(), 0);
        assert_ne!(key.tid(), 0);
        assert_ne!(key.incarnation(), 0);
        assert!(interval.start_ns() < interval.end_ns());
        assert_eq!(
            interval.duration_ns(),
            interval.end_ns() - interval.start_ns()
        );
        let _: SchedulerState = interval.state();
        assert!(interval.to_string().contains(&key.to_string()));
    }
    assert!(!quality.has_loss_or_error());
    assert!(quality.to_string().contains("integrity=finalized"));
    assert!(events[0].to_string().contains("seq="));
    let summaries: Vec<voir::TaskSummary> = measured.summarize();
    assert_ne!(summaries, []);
    assert!(summaries.iter().all(|s| s.observed_ns() > 0));

    session.close()?;
    Ok(())
}

#[test]
fn consumer_can_format_public_types_for_logging() {
    assert_eq!(
        voir::SchedulerState::Scheduled { cpu: 3 }.to_string(),
        "scheduled(cpu=3)"
    );
    assert_eq!(
        voir::SchedulerState::SleepingOrBlocked { reported_state: 1 }.to_string(),
        "sleeping(state=1)"
    );
    assert_eq!(
        voir::TaskIdentity::Idle { cpu: 2 }.to_string(),
        "idle(cpu=2)"
    );
    assert_eq!(voir::WakeKind::WakeupNew.to_string(), "wakeup_new");
    assert_eq!(voir::Integrity::Finalized.to_string(), "finalized");
}

#[cfg(all(
    feature = "ebpf",
    target_os = "android",
    target_arch = "aarch64",
    target_endian = "little"
))]
mod idle_poll_measurement {
    use super::{Duration, NonZeroUsize, Session, SessionConfig, Target};
    use std::{
        fs,
        process::{Child, Command},
        time::Instant,
    };

    const IDLE_POLL_CHILD: &str = "VOIR_IDLE_POLL_CHILD";

    struct IdleTarget(Child);

    impl Drop for IdleTarget {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn live_poll_reports_a_dead_target_and_invalidates_coverage()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut target = IdleTarget(Command::new("/system/bin/sleep").arg("30").spawn()?);
        let mut session = Session::open(SessionConfig::new(Target::process(i32::try_from(
            target.0.id(),
        )?)?))?;
        target.0.kill()?;
        target.0.wait()?;
        let started = Instant::now();
        let error = loop {
            if let Err(error) =
                session.poll_live(Duration::from_secs(5), NonZeroUsize::new(64).unwrap())
            {
                break error;
            }
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "dead target went unnoticed"
            );
        };
        assert_eq!(
            error.operation(),
            Some(voir::support::CheckStage::VerifyTarget)
        );
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(session.quality()?.integrity, voir::Integrity::Invalid);
        assert!(session.snapshot(0..u64::MAX).is_err());
        session.close()?;
        Ok(())
    }

    fn process_cpu_ticks() -> Result<u64, Box<dyn std::error::Error>> {
        let stat = fs::read_to_string("/proc/self/stat")?;
        let fields = stat
            .rsplit_once(')')
            .ok_or("missing process stat command delimiter")?
            .1
            .split_whitespace();
        let mut cpu_fields = fields.skip(11);
        let user: u64 = cpu_fields.next().ok_or("missing user CPU ticks")?.parse()?;
        let system: u64 = cpu_fields
            .next()
            .ok_or("missing system CPU ticks")?
            .parse()?;
        Ok(user + system)
    }

    fn clock_ticks_per_second() -> Result<u64, Box<dyn std::error::Error>> {
        let output = Command::new("/system/bin/getconf")
            .arg("CLK_TCK")
            .output()?;
        assert!(output.status.success());
        let ticks = String::from_utf8(output.stdout)?.trim().parse()?;
        assert!(ticks > 0);
        Ok(ticks)
    }

    #[test]
    fn consumer_poll_waits_for_an_idle_target_without_busy_spinning()
    -> Result<(), Box<dyn std::error::Error>> {
        if std::env::var_os(IDLE_POLL_CHILD).is_some() {
            return measure_idle_poll();
        }

        let output = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "idle_poll_measurement::consumer_poll_waits_for_an_idle_target_without_busy_spinning",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(IDLE_POLL_CHILD, "1")
            .output()?;
        let stdout = String::from_utf8(output.stdout)?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(
            stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;"),
            "{stdout}"
        );
        let evidence = stdout
            .lines()
            .find_map(|line| {
                line.split_once("idle poll measurement:")
                    .map(|(_, measurement)| format!("idle poll measurement:{measurement}"))
            })
            .ok_or("missing idle poll measurement")?;
        println!("{evidence}");
        Ok(())
    }

    fn measure_idle_poll() -> Result<(), Box<dyn std::error::Error>> {
        const POLL_COUNT: usize = 6;
        const TIMEOUT: Duration = Duration::from_millis(200);

        let child = Command::new("/system/bin/sleep").arg("30").spawn()?;
        let target = IdleTarget(child);
        let pid = i32::try_from(target.0.id())?;
        let config = SessionConfig::new(Target::process(pid)?);
        let mut session = Session::open(config)?;
        let budget = NonZeroUsize::new(16).unwrap();

        let warmup = session.poll(Duration::from_millis(50), 0, budget)?;
        assert_eq!(warmup.records_consumed(), 0);
        let ticks_per_second = clock_ticks_per_second()?;
        let cpu_before = process_cpu_ticks()?;
        let total_started = Instant::now();
        let mut samples_us = Vec::with_capacity(POLL_COUNT);

        for _ in 0..POLL_COUNT {
            let started = Instant::now();
            let turn = session.poll(TIMEOUT, 0, budget)?;
            let elapsed = started.elapsed();
            assert_eq!(turn.records_consumed(), 0);
            assert!(!turn.capture_budget_exhausted());
            assert!(!turn.stream_pending());
            assert!(
                elapsed >= Duration::from_millis(180),
                "poll returned early: {elapsed:?}"
            );
            assert!(
                elapsed < Duration::from_secs(2),
                "poll exceeded scheduling bound: {elapsed:?}"
            );
            samples_us.push(elapsed.as_micros());
        }

        let wall = total_started.elapsed();
        let cpu_ticks = process_cpu_ticks()?
            .checked_sub(cpu_before)
            .ok_or("CPU ticks moved backward")?;
        let cpu_ns = u128::from(cpu_ticks) * 1_000_000_000 / u128::from(ticks_per_second);
        assert!(
            cpu_ns < wall.as_nanos() / 10,
            "idle poll used too much CPU: cpu={cpu_ns}ns, wall={}ns",
            wall.as_nanos()
        );

        println!(
            "idle poll measurement: polls={POLL_COUNT}, timeout_us={}, samples_us={samples_us:?}, wall_ns={}, cpu_ticks={cpu_ticks}, clock_ticks_per_second={ticks_per_second}, cpu_ns={cpu_ns}",
            TIMEOUT.as_micros(),
            wall.as_nanos()
        );
        session.close()?;
        drop(target);
        Ok(())
    }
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
