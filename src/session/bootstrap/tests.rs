use super::*;
use std::{
    error::Error,
    sync::atomic::{AtomicU64, Ordering},
};

fn stat(tid: u32, name: &[u8], state: u8, ticks: &str) -> Vec<u8> {
    let mut bytes = format!("{tid} (").into_bytes();
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(
        format!(
            ") {} {} {ticks} 0 0\n",
            char::from(state),
            ["0"; 18].join(" ")
        )
        .as_bytes(),
    );
    bytes
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "voir-proc-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::create_dir(path.join("task")).unwrap();
        fs::write(path.join("stat"), stat(42, b"leader", b'S', "123")).unwrap();
        fs::write(path.join("status"), b"Name:\tleader\nTgid:\t42\n").unwrap();
        let fixture = Self(path);
        fixture.thread(42, "123");
        fixture
    }

    fn thread(&self, tid: u32, ticks: &str) {
        let path = self.0.join("task").join(tid.to_string());
        fs::create_dir(&path).unwrap();
        fs::write(path.join("stat"), stat(tid, b"worker", b'S', ticks)).unwrap();
    }

    fn process(&self) -> Result<Process, TargetFailure> {
        Process::from_directory(
            File::open(&self.0).unwrap(),
            42,
            NonZeroU64::new(10_000_000).unwrap(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn stat_parses_field_22_without_splitting_the_comm() {
    for name in [b"worker".as_slice(), b"a ) ( worker\n)", b"\xff\xfe ) name"] {
        assert_eq!(
            parse_stat(&stat(42, name, b'S', "12345"), 42).unwrap(),
            Stat {
                tid: 42,
                state: b'S',
                start_ticks: 12345,
            }
        );
    }
    assert_eq!(
        parse_stat(&stat(42, b"", b'R', "0"), 42)
            .unwrap()
            .start_ticks,
        0
    );
}

#[test]
fn malformed_and_overflowing_stat_fields_are_rejected() {
    for bytes in [
        b"".to_vec(),
        b"42 name S 0".to_vec(),
        b"42 (name) ".to_vec(),
        stat(43, b"name", b'S', "123"),
        stat(42, b"name", b'?', "123"),
        stat(42, b"name", b'S', "-1"),
        stat(42, b"name", b'S', "+1"),
        stat(42, b"name", b'S', "18446744073709551616"),
    ] {
        assert!(matches!(
            parse_stat(&bytes, 42),
            Err(TargetFailure::Invalid { pid: 42, .. })
        ));
    }
    let mut truncated = stat(42, b"name", b'S', "123");
    truncated.truncate(truncated.len() - 9);
    assert!(parse_stat(&truncated, 42).is_err());
}

#[test]
fn status_requires_one_positive_tgid() {
    assert_eq!(
        parse_tgid(b"Name:\t\xff\nTgid:\t42\nUid:\t0\n", 42).unwrap(),
        42
    );
    for bytes in [
        b"Name: x\n".as_slice(),
        b"Tgid:\n",
        b"Tgid: 0\n",
        b"Tgid: -1\n",
        b"Tgid: +1\n",
        b"Tgid: 4294967296\n",
        b"Tgid: 42 43\n",
        b"Tgid: 42\nTgid: 42\n",
    ] {
        assert!(matches!(
            parse_tgid(bytes, 42),
            Err(TargetFailure::Invalid {
                field: "status Tgid",
                ..
            })
        ));
    }
}

#[test]
fn birth_comparison_uses_the_complete_tick_window_and_checks_overflow() {
    let fixture = Fixture::new();
    let mut process = fixture.process().unwrap();
    assert_eq!(tick_ns(100).unwrap().get(), 10_000_000);
    for hz in [-1, 0, 3, 1_000_000_001] {
        assert!(tick_ns(hz).is_err());
    }
    assert_eq!(
        process.birth_window().unwrap(),
        [1_230_000_000, 1_240_000_000]
    );
    for ns in [1_230_000_000, 1_239_999_999] {
        process.verify_birth(ns).unwrap();
    }
    for ns in [0, 1_229_999_999, 1_240_000_000, u64::MAX] {
        assert!(matches!(
            process.verify_birth(ns),
            Err(TargetFailure::Changed { .. })
        ));
    }
    process.start_ticks = u64::MAX;
    assert!(process.birth_window().is_err());
}

#[test]
fn bootstrap_samples_threads_with_explicit_time_bounds_and_capacity() {
    let fixture = Fixture::new();
    fixture.thread(43, "124");
    let process = fixture.process().unwrap();
    let before = super::monotonic_ns().unwrap();
    let snapshot = process.snapshot(2).unwrap();
    let after = super::monotonic_ns().unwrap();
    assert_eq!(snapshot.threads.len(), 2);
    assert_eq!(snapshot.vanished, 0);
    for thread in &snapshot.threads {
        let (start, end) = thread.read_ns;
        assert!(before <= start && start <= end && end <= after);
        assert!(
            snapshot.started_at <= thread.sampled_at && thread.sampled_at <= snapshot.finished_at
        );
        assert_eq!(thread.start_ticks, if thread.tid == 42 { 123 } else { 124 });
    }
    let error = process.snapshot(1).unwrap_err();
    assert_eq!(error.operation, Operation::Bootstrap);
    assert!(matches!(
        error.source().unwrap().downcast_ref(),
        Some(TargetFailure::ThreadLimit(1))
    ));
}

#[test]
fn vanished_threads_are_counted_and_other_read_failures_remain_errors() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.0.join("task/43")).unwrap();
    let process = fixture.process().unwrap();
    let snapshot = process.snapshot(2).unwrap();
    assert_eq!(snapshot.threads.len(), 1);
    assert_eq!(snapshot.vanished, 1);
    fs::write(fixture.0.join("task/43/stat"), b"malformed").unwrap();
    assert!(matches!(
        process
            .snapshot(2)
            .unwrap_err()
            .source()
            .unwrap()
            .downcast_ref(),
        Some(TargetFailure::Invalid { pid: 43, .. })
    ));
}

#[test]
fn nonleaders_zombies_changed_births_and_disappeared_targets_fail() {
    let fixture = Fixture::new();
    let process = fixture.process().unwrap();
    fs::write(fixture.0.join("status"), b"Tgid: 1\n").unwrap();
    assert!(matches!(
        fixture.process(),
        Err(TargetFailure::NotProcess { pid: 42, tgid: 1 })
    ));
    fs::write(fixture.0.join("stat"), stat(42, b"leader", b'S', "124")).unwrap();
    assert!(matches!(
        process
            .verify()
            .unwrap_err()
            .source()
            .unwrap()
            .downcast_ref(),
        Some(TargetFailure::Changed {
            expected_ticks: 123,
            actual_ticks: 124,
            ..
        })
    ));
    for state in *b"ZXx" {
        fs::write(fixture.0.join("stat"), stat(42, b"leader", state, "123")).unwrap();
        assert!(matches!(
            process.verify_inner(),
            Err(TargetFailure::Lost { source: None, .. })
        ));
    }
    fs::remove_file(fixture.0.join("stat")).unwrap();
    let error = process.verify().unwrap_err();
    assert_eq!(error.operation, Operation::VerifyTarget);
    let source = error
        .source()
        .unwrap()
        .downcast_ref::<TargetFailure>()
        .unwrap();
    assert!(matches!(source, TargetFailure::Lost { pid: 42, .. }));
    assert_eq!(
        source
            .source()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap()
            .kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn proc_reads_are_bounded_and_preserve_permission_sources() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("stat"), vec![b'x'; 4097]).unwrap();
    assert!(matches!(
        fixture.process(),
        Err(TargetFailure::Invalid { field: "stat", .. })
    ));
    let error = read_error(42, "status", io::Error::from_raw_os_error(13));
    assert!(matches!(error, TargetFailure::Read { file: "status", .. }));
    assert_eq!(
        error
            .source()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap()
            .raw_os_error(),
        Some(13)
    );
}

#[test]
fn open_directory_does_not_follow_a_replacement_at_the_same_path() {
    let fixture = Fixture::new();
    let process = fixture.process().unwrap();
    let moved = fixture.0.join("original");
    let original_stat = fixture.0.join("stat");
    fs::rename(&original_stat, &moved).unwrap();
    fs::write(&original_stat, stat(42, b"leader", b'S', "124")).unwrap();
    assert!(matches!(
        process.verify_inner(),
        Err(TargetFailure::Changed { .. })
    ));
    let replacement = fixture.0.with_extension("replacement");
    fs::rename(&fixture.0, &replacement).unwrap();
    fs::create_dir(&fixture.0).unwrap();
    fs::write(original_stat, stat(42, b"replacement", b'S', "123")).unwrap();
    assert!(matches!(
        process.verify_inner(),
        Err(TargetFailure::Changed {
            actual_ticks: 124,
            ..
        })
    ));
    fs::remove_dir_all(replacement).unwrap();
}

#[test]
fn current_process_opens_and_live_snapshot_has_the_leader() {
    let target = Target::process(i32::try_from(std::process::id()).unwrap()).unwrap();
    let process = Process::open(target, NonZeroU64::new(10_000_000).unwrap()).unwrap();
    process.verify().unwrap();
    let snapshot = process.snapshot(1024).unwrap();
    assert!(
        snapshot
            .threads
            .iter()
            .any(|thread| thread.tid == process.pid)
    );
}

#[test]
fn bootstrap_sample_enters_the_portable_identity_owner_without_inventing_state() {
    use crate::{
        engine::{identity::Thread, scheduler::State},
        observation::{Event, Meta, Record, TaskIdentity, WakeKind},
    };

    let fixture = Fixture::new();
    let snapshot = fixture.process().unwrap().snapshot(2).unwrap();
    let sample = &snapshot.threads[0];
    let birth = sample.birth_sample(10_000_000.try_into().unwrap()).unwrap();
    assert_eq!(birth.sampled_at, sample.sampled_at);
    let epoch = 7.try_into().unwrap();
    let mut thread = Thread::new(
        sample.tid.try_into().unwrap(),
        42.try_into().unwrap(),
        epoch,
        Some(birth),
    );
    assert!(thread.open_interval(1).unwrap().is_none());
    thread
        .observe(Record {
            meta: Meta {
                ktime_ns: 10,
                sequence: 1.try_into().unwrap(),
                session_epoch: epoch,
                cpu: 0,
            },
            event: Event::Wake {
                task: TaskIdentity::Thread {
                    tid: sample.tid.try_into().unwrap(),
                    tgid: Some(42.try_into().unwrap()),
                    start_boottime_ns: Some(1_230_000_004.try_into().unwrap()),
                },
                target_cpu: 1,
                kind: WakeKind::Waking,
            },
        })
        .unwrap();
    assert_eq!(thread.sample_match(), Some(true));
    let interval = thread.open_interval(20).unwrap().unwrap();
    assert_eq!(interval.interval.start_ns, 10);
    assert_eq!(interval.interval.state, State::Unknown);
    assert!(interval.interval.provisional);
}

#[test]
fn proc_snapshot_reconciles_with_queued_events_without_inventing_coverage() {
    use crate::{
        engine::{identity::registry::Status, scheduler::State, stream::Stream},
        observation::{Event, Meta, Record, TaskIdentity, WakeKind},
    };

    let fixture = Fixture::new();
    let snapshot = fixture.process().unwrap().snapshot(2).unwrap();
    let mut stream = Stream::new(
        42.try_into().unwrap(),
        7.try_into().unwrap(),
        2.try_into().unwrap(),
        4.try_into().unwrap(),
        2.try_into().unwrap(),
        4.try_into().unwrap(),
        100.try_into().unwrap(),
    )
    .unwrap();
    let sample = &snapshot.threads[0];
    stream
        .observe(Record {
            meta: Meta {
                ktime_ns: 10,
                sequence: 1.try_into().unwrap(),
                session_epoch: 7.try_into().unwrap(),
                cpu: 0,
            },
            event: Event::Wake {
                task: TaskIdentity::Thread {
                    tid: sample.tid.try_into().unwrap(),
                    tgid: Some(42.try_into().unwrap()),
                    start_boottime_ns: Some(
                        (sample.start_ticks * 10_000_000 + 1).try_into().unwrap(),
                    ),
                },
                target_cpu: 1,
                kind: WakeKind::Waking,
            },
        })
        .unwrap();
    stream
        .bootstrap(&snapshot, 10_000_000.try_into().unwrap())
        .unwrap();
    assert_eq!(
        stream.bootstrap_info().unwrap().unwrap().sampled,
        snapshot.threads.len()
    );
    assert_eq!(
        stream.registry().entries().unwrap().len(),
        snapshot.threads.len()
    );
    for entry in stream.registry().entries().unwrap() {
        assert_eq!(entry.status, Status::Candidate);
        let sample = snapshot
            .threads
            .iter()
            .find(|sample| sample.tid == entry.tid.get())
            .unwrap();
        assert_eq!(entry.sample.unwrap().sampled_at, sample.sampled_at);
        assert!(
            stream
                .registry()
                .open_interval(entry.tid, u64::MAX)
                .unwrap()
                .is_none()
        );
    }
    stream.advance(11).unwrap();
    stream.next().unwrap().unwrap();
    for entry in stream.registry().entries().unwrap() {
        if entry.tid.get() == sample.tid {
            assert!(matches!(
                entry.status,
                Status::Active {
                    sample_match: Some(true),
                    ..
                }
            ));
            let interval = stream
                .registry()
                .open_interval(entry.tid, 20)
                .unwrap()
                .unwrap();
            assert_eq!(interval.interval.start_ns, 10);
            assert_eq!(interval.interval.state, State::Unknown);
            assert!(interval.interval.provisional);
        } else {
            assert_eq!(entry.status, Status::Candidate);
            assert!(
                stream
                    .registry()
                    .open_interval(entry.tid, 20)
                    .unwrap()
                    .is_none()
            );
        }
    }
}
