use super::*;
use crate::backend::probe_tests::{
    assert_lifetime, check_accounting, descriptors, ring_mappings, workload,
};
use crate::observation::{Event, WakeKind};
use std::io;
use std::{
    error::Error,
    os::fd::AsRawFd,
    thread,
    time::{Duration, Instant},
};
use voir_wire::{PER_CPU_STATE_COUNT, STAT_COUNT};

use crate::session::CapturePump;

mod reconciliation;
mod resources;

fn config() -> Result<SessionConfig, Box<dyn Error>> {
    Ok(SessionConfig::new(crate::Target::process(i32::try_from(
        std::process::id(),
    )?)?))
}

fn epoch() -> NonZeroU64 {
    NonZeroU64::new(0x1234_5678).unwrap()
}

#[test]
fn support_attachment_keeps_capture_disabled_through_a_known_workload() -> Result<(), Box<dyn Error>>
{
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut capture = Capture::attached(&config()?, epoch())?;
    assert_eq!(capture.links.len(), HOOKS.len() - 1);
    assert!(capture.bootstrap.is_none());
    let enabled = Array::<_, u64>::try_from(capture.bpf.map(EPOCH_MAP).unwrap())?;
    assert_eq!(enabled.get(&0, 0)?, 0);
    thread::spawn(workload).join().unwrap();
    assert_eq!(
        capture.drain(NonZeroUsize::new(1).unwrap(), |_| {
            panic!("support check activated event delivery")
        }),
        Drain::default()
    );
    assert!(
        capture
            .health()?
            .per_cpu
            .iter()
            .all(|cpu| cpu.counters == [0; STAT_COUNT])
    );
    capture.verify_target()?;
    capture.stop()?;
    drop(capture);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn prepared_capture_has_a_borrowable_fd_and_empty_draining_consumes_nothing()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut capture = Capture::prepared(&config()?, epoch())?;
    let fd = capture.as_fd();
    assert!(
        fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))?
            .to_string_lossy()
            .contains("bpf")
    );
    for _ in 0..3 {
        assert_eq!(
            capture.drain(NonZeroUsize::new(1).unwrap(), |_| panic!(
                "empty ring delivered data"
            )),
            Drain::default()
        );
    }
    assert!(
        capture
            .health()?
            .per_cpu
            .iter()
            .all(|cpu| cpu.counters == [0; STAT_COUNT])
    );
    capture.stop()?;
    capture.stop()?;
    drop(capture);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn production_capture_drains_in_bounded_batches_then_stops_and_releases_resources()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut capture = Capture::open(&config()?.with_waking(true), epoch())?;
    let (tid, ticks) = thread::spawn(workload).join().unwrap();
    capture.stop()?;
    let before_drain = capture.health()?;
    assert!(!before_drain.finalized);
    let mut records = Vec::new();
    let first = capture.drain(NonZeroUsize::new(1).unwrap(), |record| records.push(record));
    assert_eq!(
        (first.consumed, first.delivered, first.budget_exhausted),
        (1, 1, true)
    );
    assert!(!capture.health()?.finalized);
    for _ in 0..4096 {
        let report = capture.drain(NonZeroUsize::new(7).unwrap(), |record| records.push(record));
        assert!(report.consumed <= 7);
        assert_eq!(report.consumed, report.delivered);
        if !report.budget_exhausted {
            break;
        }
    }
    assert_eq!(
        capture.drain(NonZeroUsize::new(1).unwrap(), |_| panic!(
            "drain failed to finish"
        )),
        Drain::default()
    );
    let records = records.into_iter().collect::<Result<Vec<_>, _>>()?;
    let health = capture.health()?;
    assert!(health.finalized);
    assert_eq!(health.epoch, epoch());
    assert_eq!(health.per_cpu, before_drain.per_cpu);
    let stats: Vec<_> = health.per_cpu.iter().map(|cpu| cpu.counters).collect();
    check_accounting(&records, &stats);
    let mut continuity =
        crate::engine::stream::Continuity::new(epoch(), health.per_cpu.len().try_into()?).unwrap();
    for record in &records {
        continuity.observe(record.meta).unwrap();
    }
    continuity.finish(&health).unwrap();
    check_reordering(&records, &health);
    check_history(&records, &health);
    reconciliation::check(
        capture.bootstrap.as_ref().unwrap(),
        &records,
        &health,
        capture.target.birth_window()?,
    );
    assert_lifetime(&records, tid, ticks);
    for expected in [WakeKind::Wakeup, WakeKind::WakeupNew, WakeKind::Waking] {
        assert!(
            records
                .iter()
                .any(|record| matches!(record.event, Event::Wake { kind, .. } if kind == expected))
        );
    }
    assert!(
        health
            .per_cpu
            .iter()
            .all(|cpu| !cpu.busy && cpu.rejected_reentry == [0; voir_wire::HOOK_COUNT])
    );
    assert_eq!(health.decoder_errors, 0);
    assert_eq!(health.identity_errors, 0);
    thread::sleep(Duration::from_millis(20));
    assert_eq!(capture.health()?, health);
    println!(
        "production capture: decoded={}, health={health:?}",
        records.len()
    );
    drop(capture);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn reactor_drains_pending_capture_records_without_a_second_readiness_edge()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let capture = Capture::open(&config()?, epoch())?;
    let mut pump = CapturePump::new(capture)?;
    for _ in 0..8 {
        thread::spawn(workload).join().unwrap();
    }

    let mut records = Vec::new();
    let budget = NonZeroUsize::new(1).unwrap();
    let first = pump.poll_until(
        Some(Instant::now() + Duration::from_secs(2)),
        budget,
        |record| records.push(record),
    )?;
    assert_eq!(first.consumed, 1);
    assert!(first.budget_exhausted);

    let next = pump.poll_until(Some(Instant::now()), budget, |record| records.push(record))?;
    assert_eq!(next.consumed, 1);
    let mut pending_drained = false;
    for _ in 0..4096 {
        if !pump
            .poll_until(
                Some(Instant::now()),
                NonZeroUsize::new(7).unwrap(),
                |record| {
                    records.push(record);
                },
            )?
            .budget_exhausted
        {
            pending_drained = true;
            break;
        }
    }
    assert!(pending_drained);
    assert!(records.len() > 1);

    pump.stop()?;
    let mut drained = false;
    for _ in 0..4096 {
        if !pump
            .poll_until(
                Some(Instant::now()),
                NonZeroUsize::new(7).unwrap(),
                |record| {
                    records.push(record);
                },
            )?
            .budget_exhausted
        {
            drained = true;
            break;
        }
    }
    assert!(drained);
    assert!(pump.health()?.finalized);
    let records = records.into_iter().collect::<Result<Vec<_>, _>>()?;
    assert!(records.len() > 1);
    pump.close()?;
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn reactor_drop_cleans_up_a_registered_capture_after_an_idle_deadline() -> Result<(), Box<dyn Error>>
{
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let capture = Capture::prepared(&config()?, epoch())?;
    let mut pump = CapturePump::new(capture)?;
    let started = Instant::now();
    assert_eq!(
        pump.poll_until(
            Some(started + Duration::from_millis(40)),
            NonZeroUsize::MIN,
            |_| panic!("inactive capture delivered data"),
        )?,
        Drain::default()
    );
    assert!(started.elapsed() >= Duration::from_millis(30));
    drop(pump);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

fn check_history(records: &[Record], health: &Health) {
    use crate::engine::stream::Stream;

    let mut stream = Stream::new(
        std::process::id().try_into().unwrap(),
        health.epoch,
        128.try_into().unwrap(),
        health.per_cpu.len().try_into().unwrap(),
        records.len().try_into().unwrap(),
        (records.len() * 2).try_into().unwrap(),
        NonZeroU64::MAX,
    )
    .unwrap();
    for cpu in (0..health.per_cpu.len()).rev() {
        for &record in records
            .iter()
            .filter(|record| usize::try_from(record.meta.cpu) == Ok(cpu))
        {
            stream.observe(record).unwrap();
        }
    }
    stream.finish(health).unwrap();
    let mut expected = Vec::new();
    while let Some(output) = stream.next().unwrap() {
        expected.extend(output.into_iter().flatten());
    }
    assert_ne!(expected, []);
    assert!(expected.iter().all(|entry| !entry.interval.provisional));
    assert!(
        stream
            .history()
            .unwrap()
            .iter(0..u64::MAX)
            .eq(expected.iter().copied())
    );
    for entry in &expected {
        let same_task: Vec<_> = expected
            .iter()
            .filter(|other| other.key == entry.key)
            .collect();
        assert!(
            same_task
                .windows(2)
                .all(|pair| pair[0].interval.end_ns <= pair[1].interval.start_ns)
        );
    }
    let intervals = expected.len();
    stream.restart().unwrap();
    assert_eq!(stream.history().unwrap().iter(0..u64::MAX).count(), 0);
    println!(
        "history replay: records={}, intervals={intervals}, nonoverlap=ok, final_health=ok, restart=empty",
        records.len()
    );
}

fn check_reordering(records: &[Record], health: &Health) {
    use crate::engine::{
        reorder::Queue,
        stream::{Continuity, Error, Stream},
    };

    let mut queue = Queue::new(records.len().try_into().unwrap()).unwrap();
    let mut arrival =
        Continuity::new(health.epoch, health.per_cpu.len().try_into().unwrap()).unwrap();
    let mut last_arrival = 0;
    let mut inversions = 0;
    for cpu in (0..health.per_cpu.len()).rev() {
        for &record in records
            .iter()
            .filter(|record| usize::try_from(record.meta.cpu) == Ok(cpu))
        {
            inversions += usize::from(record.meta.ktime_ns < last_arrival);
            last_arrival = record.meta.ktime_ns;
            arrival.observe(record.meta).unwrap();
            queue.push(record).unwrap();
        }
    }
    assert_eq!(queue.len(), records.len());
    assert_eq!(queue.pop_ready(), None);
    arrival.finish(health).unwrap();
    let mut output =
        Continuity::new(health.epoch, health.per_cpu.len().try_into().unwrap()).unwrap();
    let mut last_ns = 0;
    let mut emitted = 0;
    while let Some(record) = queue.pop() {
        assert!(record.meta.ktime_ns >= last_ns);
        last_ns = record.meta.ktime_ns;
        output.observe(record.meta).unwrap();
        emitted += 1;
    }
    assert_eq!(emitted, records.len());
    output.finish(health).unwrap();

    let new_stream = || {
        Stream::new(
            std::process::id().try_into().unwrap(),
            health.epoch,
            128.try_into().unwrap(),
            health.per_cpu.len().try_into().unwrap(),
            1.try_into().unwrap(),
            32.try_into().unwrap(),
            100.try_into().unwrap(),
        )
        .unwrap()
    };
    let mut full = new_stream();
    full.observe(records[0]).unwrap();
    assert!(matches!(
        full.observe(records[1]),
        Err(Error::Reorder(crate::engine::reorder::Error::Capacity {
            limit: 1
        }))
    ));
    assert!(full.registry().entries().is_err());
    let mut late = new_stream();
    let before_ns = records[0].meta.ktime_ns.checked_add(1).unwrap();
    late.advance(before_ns).unwrap();
    assert!(matches!(
        late.observe(records[0]),
        Err(Error::Reorder(crate::engine::reorder::Error::Late { .. }))
    ));
    assert!(late.registry().entries().is_err());
    println!(
        "reorder capture: records={emitted}, cpu_group_inversions={inversions}, timestamp_regressions=0, per_cpu_order=ok, capacity=invalidated, late=invalidated"
    );
}

fn wake_while_fork_guard_is_held(mut capture: Capture) -> Result<Health, Box<dyn Error>> {
    use aya::maps::PerCpuValues;

    let anchor = confirm_anchor(&capture.bpf, &capture.target)?;
    let mut guards = PerCpuArray::<_, [u64; PER_CPU_STATE_COUNT]>::try_from(
        capture.bpf.map_mut("SCHED_STATS").unwrap(),
    )?;
    let mut held = guards.get(&0, 0)?.to_vec();
    for guard in &mut held {
        guard[STAT_COUNT] = u64::from(voir_wire::KIND_FORK);
    }
    guards.set(0, PerCpuValues::try_from(held)?, 0)?;
    capture.attach("voir_sched_wakeup", "sched_wakeup")?;
    capture.attach("voir_sched_waking", "sched_waking")?;
    capture.activate(epoch())?;
    thread::spawn(workload).join().unwrap();
    capture.stop()?;
    assert_eq!(confirm_anchor(&capture.bpf, &capture.target)?, anchor);

    let mut guards = PerCpuArray::<_, [u64; PER_CPU_STATE_COUNT]>::try_from(
        capture.bpf.map_mut("SCHED_STATS").unwrap(),
    )?;
    let mut released = guards.get(&0, 0)?.to_vec();
    for guard in &mut released {
        assert_eq!(guard[STAT_COUNT], u64::from(voir_wire::KIND_FORK));
        guard[STAT_COUNT] = 0;
    }
    guards.set(0, PerCpuValues::try_from(released)?, 0)?;
    assert_eq!(
        capture.drain(NonZeroUsize::MIN, |_| panic!("nested wake delivered")),
        Drain::default()
    );
    Ok(capture.health()?)
}

#[test]
fn nested_wakeups_keep_target_loss_fail_closed_and_filter_unrelated_tasks()
-> Result<(), Box<dyn Error>> {
    use crate::engine::stream::{Continuity, Error as StreamError};
    use voir_wire::{KIND_FORK, KIND_WAKEUP, KIND_WAKING};

    #[derive(Debug)]
    enum Case {
        Unanchored,
        Unreadable,
        Target,
        Other,
    }

    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let fork = usize::from(KIND_FORK);
    for case in [
        Case::Unanchored,
        Case::Unreadable,
        Case::Target,
        Case::Other,
    ] {
        let mut capture = Capture::prepared(&config()?, epoch())?;
        match case {
            Case::Unanchored => {}
            Case::Unreadable => {
                let mut offsets = Array::<_, [u64; TASK_OFFSET_COUNT]>::try_from(
                    capture.bpf.map_mut(OFFSET_MAP).unwrap(),
                )?;
                let mut invalid = offsets.get(&0, 0)?;
                invalid[voir_wire::TASK_TGID] = u64::MAX;
                offsets.set(0, &invalid, 0)?;
            }
            Case::Target => {
                let mut seed = Capture::open(&config()?, epoch())?;
                thread::spawn(workload).join().unwrap();
                seed.stop()?;
                let start = confirm_anchor(&seed.bpf, &seed.target)?.unwrap();
                HashMap::<_, u32, u64>::try_from(capture.bpf.map_mut("TARGET_START").unwrap())?
                    .insert(&0, &start, 0)?;
            }
            Case::Other => {
                Array::<_, u32>::try_from(capture.bpf.map_mut(TGID_MAP).unwrap())?.set(
                    0,
                    &u32::MAX,
                    0,
                )?;
            }
        }
        let health = wake_while_fork_guard_is_held(capture)?;
        assert!(health.finalized);
        for kind in [KIND_WAKEUP, KIND_WAKING] {
            let mut seen = false;
            for cpu in &health.per_cpu {
                assert!(!cpu.busy);
                assert_eq!(cpu.counters, [0; STAT_COUNT]);
                let rejected = if kind == KIND_WAKEUP {
                    cpu.wakeups[fork - 1]
                } else {
                    cpu.wakings[fork - 1]
                };
                assert_eq!(
                    cpu.rejected_reentry[usize::from(kind) - 1],
                    rejected.target.saturating_add(rejected.unknown)
                );
                seen |= match case {
                    Case::Target => rejected.target > 0,
                    Case::Other => rejected.other > 0,
                    Case::Unanchored | Case::Unreadable => {
                        assert_eq!(rejected.target, 0);
                        rejected.unknown > 0
                    }
                };
            }
            assert!(seen, "missing {case:?} wake kind {kind}");
        }
        let mut continuity = Continuity::new(epoch(), health.per_cpu.len().try_into()?).unwrap();
        let result = continuity.finish(&health);
        if matches!(case, Case::Other) {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(StreamError::Reentry {
                kind, wakeup: Some((outer, _)), ..
            }) if (kind == usize::from(KIND_WAKEUP) || kind == usize::from(KIND_WAKING)) && outer == fork));
        }
        assert_eq!(descriptors()?, baseline);
        assert_eq!(ring_mappings()?, mappings);
    }
    Ok(())
}

#[test]
fn final_health_rejects_failed_wakes_with_no_delivered_or_following_record()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut capture = Capture::prepared(&config()?, epoch())?;
    let mut offsets =
        Array::<_, [u64; TASK_OFFSET_COUNT]>::try_from(capture.bpf.map_mut(OFFSET_MAP).unwrap())?;
    let mut invalid = offsets.get(&0, 0)?;
    invalid[voir_wire::TASK_CPU] = u64::MAX;
    offsets.set(0, &invalid, 0)?;
    capture.attach("voir_sched_waking", "sched_waking")?;
    capture.activate(epoch())?;
    thread::spawn(workload).join().unwrap();
    capture.stop()?;
    assert!(!capture.health()?.finalized);
    assert_eq!(
        capture.drain(NonZeroUsize::new(1).unwrap(), |_| panic!(
            "failed wake delivered"
        )),
        Drain::default()
    );
    let health = capture.health()?;
    assert!(health.finalized);
    assert!(
        health
            .per_cpu
            .iter()
            .any(|cpu| cpu.counters[voir_wire::STAT_READ_FAILED] > 0)
    );
    for cpu in &health.per_cpu {
        assert_eq!(cpu.counters[voir_wire::STAT_SUBMITTED], 0);
        assert_eq!(
            cpu.counters[voir_wire::STAT_ATTEMPTED],
            cpu.counters[voir_wire::STAT_READ_FAILED]
        );
    }
    let mut continuity =
        crate::engine::stream::Continuity::new(epoch(), health.per_cpu.len().try_into()?).unwrap();
    let error = continuity.finish(&health).unwrap_err();
    assert!(matches!(
        error,
        crate::engine::stream::Error::Counter {
            index: voir_wire::STAT_READ_FAILED,
            ..
        }
    ));
    println!("final-only wake loss: decoded=0, finalized=true, rejection={error:?}");
    drop(capture);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn dropping_live_capture_detaches_and_missing_health_maps_return_typed_errors()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut capture = Capture::open(&config()?.with_waking(true), epoch())?;
    let stats = PerCpuArray::<_, [u64; PER_CPU_STATE_COUNT]>::try_from(
        capture.bpf.take_map("SCHED_STATS").unwrap(),
    )?;
    let error = capture.health().unwrap_err();
    assert_eq!(error.operation, Operation::Health("SCHED_STATS"));
    assert_eq!(
        error.source().unwrap().downcast_ref::<BackendFailure>(),
        Some(&BackendFailure::Missing("SCHED_STATS"))
    );
    drop(capture);
    let before = stats.get(&0, 0)?;
    thread::spawn(workload).join().unwrap();
    assert_eq!(&*before, &*stats.get(&0, 0)?);
    drop(stats);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn failure_at_the_first_middle_or_last_hook_keeps_the_source_and_cleans_up()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    for fail_at in [0, 2, 5] {
        let result = (|| -> Result<Capture, BackendError> {
            let mut capture = Capture::prepared(&config().unwrap(), epoch())?;
            for (name, hook) in HOOKS.into_iter().take(fail_at) {
                capture.attach(name, hook)?;
            }
            capture.attach(HOOKS[fail_at].0, "voir_missing_hook")?;
            Ok(capture)
        })();
        let error = result.err().expect("missing hook attached");
        assert_eq!(error.operation, Operation::Attach("voir_missing_hook"));
        assert!(error.source().unwrap().is::<aya::programs::ProgramError>());
        let error = crate::support::SupportError(error);
        assert_eq!(error.stage(), Operation::Attach("voir_missing_hook"));
        assert!(error.source().unwrap().is::<aya::programs::ProgramError>());
        assert_eq!(descriptors()?, baseline);
        assert_eq!(ring_mappings()?, mappings);
    }
    Ok(())
}

#[test]
fn invalid_objects_preserve_the_loader_error_without_resources() -> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let error = load_object(b"invalid object", 4096).expect_err("invalid object loaded");
    assert_eq!(error.operation, Operation::LoadObject);
    assert!(error.source().unwrap().is::<aya::EbpfError>());
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn stop_still_detaches_every_hook_when_disabling_the_epoch_fails() -> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut capture = Capture::open(&config()?.with_waking(true), epoch())?;
    let epoch_map = capture.bpf.take_map(EPOCH_MAP).unwrap();
    let error = capture.stop().unwrap_err();
    assert_eq!(error.operation, Operation::Configure("SESSION_EPOCH"));
    let before = capture.health()?;
    assert!(!before.finalized);
    thread::spawn(workload).join().unwrap();
    assert_eq!(capture.health()?, before);
    assert_eq!(capture.links.len(), 0);
    for _ in 0..4096 {
        if !capture
            .drain(NonZeroUsize::new(16).unwrap(), |_| {})
            .budget_exhausted
        {
            break;
        }
    }
    assert!(!capture.health()?.finalized);
    drop(epoch_map);
    assert!(capture.stop().is_err());
    assert!(!capture.health()?.finalized);
    drop(capture);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn production_reader_and_health_expose_saturation_including_trailing_loss()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let config = config()?.with_ring_buffer_bytes(4096)?;
    let mut capture = Capture::open(&config, epoch())?;
    for _ in 0..32 {
        thread::spawn(workload).join().unwrap();
    }
    capture.stop()?;
    let before_drain = capture.health()?;
    assert!(!before_drain.finalized);
    assert!(
        before_drain
            .per_cpu
            .iter()
            .any(|cpu| cpu.counters[voir_wire::STAT_RESERVATION_FAILED] > 0)
    );
    let mut records = Vec::new();
    for _ in 0..4096 {
        let report = capture.drain(NonZeroUsize::new(3).unwrap(), |record| records.push(record));
        assert!(report.consumed <= 3);
        if !report.budget_exhausted {
            break;
        }
    }
    assert_eq!(
        capture.drain(NonZeroUsize::new(1).unwrap(), |_| panic!(
            "ring still has data"
        )),
        Drain::default()
    );
    let records = records.into_iter().collect::<Result<Vec<_>, _>>()?;
    let health = capture.health()?;
    assert!(health.finalized);
    let stats: Vec<_> = health.per_cpu.iter().map(|cpu| cpu.counters).collect();
    check_accounting(&records, &stats);
    let mut last = vec![0; stats.len()];
    for record in &records {
        last[usize::try_from(record.meta.cpu)?] = record.meta.sequence.get();
    }
    assert!(
        stats
            .iter()
            .zip(&last)
            .any(|(cpu, last)| cpu[voir_wire::STAT_ATTEMPTED] > *last)
    );
    assert_eq!(health.decoder_errors, 0);
    assert_eq!(health.identity_errors, 0);
    let mut continuity =
        crate::engine::stream::Continuity::new(epoch(), health.per_cpu.len().try_into()?).unwrap();
    let mut first_error = None;
    for record in &records {
        if let Err(error) = continuity.observe(record.meta) {
            first_error = Some(error);
            break;
        }
    }
    if let Some(error) = first_error {
        assert!(matches!(
            error,
            crate::engine::stream::Error::Sequence { .. }
        ));
    } else {
        assert!(matches!(
            continuity.finish(&health),
            Err(crate::engine::stream::Error::Counter {
                index: voir_wire::STAT_RESERVATION_FAILED,
                ..
            })
        ));
    }
    let mut tail =
        crate::engine::stream::Continuity::new(epoch(), health.per_cpu.len().try_into()?).unwrap();
    let mut prefix = vec![0; health.per_cpu.len()];
    for record in &records {
        let cpu = usize::try_from(record.meta.cpu)?;
        if record.meta.sequence.get() == prefix[cpu] + 1 {
            tail.observe(record.meta).unwrap();
            prefix[cpu] += 1;
        }
    }
    let tail_error = tail.finish(&health).unwrap_err();
    assert!(matches!(
        tail_error,
        crate::engine::stream::Error::Counter {
            index: voir_wire::STAT_RESERVATION_FAILED,
            ..
        }
    ));
    println!(
        "production saturation: decoded={}, per_cpu={stats:?}",
        records.len()
    );
    drop(capture);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

struct Child(std::process::Child);

impl Child {
    fn start() -> io::Result<Self> {
        std::process::Command::new("/system/bin/sleep")
            .arg("30")
            .spawn()
            .map(Self)
    }

    fn config(&self) -> SessionConfig {
        SessionConfig::new(crate::Target::process(i32::try_from(self.0.id()).unwrap()).unwrap())
    }

    fn terminate(&mut self) -> io::Result<()> {
        self.0.kill()?;
        self.0.wait()?;
        Ok(())
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn startup_rejects_an_exited_target_and_death_after_attachment_cleans_up()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut child = Child::start()?;
    let config = child.config();
    let mut capture = Capture::prepared(&config, epoch())?;
    for (name, hook) in HOOKS {
        capture.attach(name, hook)?;
    }
    child.terminate()?;
    let error = capture.activate(epoch()).unwrap_err();
    assert_eq!(error.operation, Operation::VerifyTarget);
    assert!(matches!(
        error.source().unwrap().downcast_ref(),
        Some(crate::error::TargetFailure::Lost { .. })
    ));
    assert!(
        capture
            .health()?
            .per_cpu
            .iter()
            .all(|cpu| cpu.counters == [0; STAT_COUNT])
    );
    drop(capture);
    let error = Capture::open(&config, epoch())
        .err()
        .expect("dead target opened");
    assert_eq!(error.operation, Operation::OpenTarget);
    assert!(matches!(
        error.source().unwrap().downcast_ref(),
        Some(crate::error::TargetFailure::Lost { .. })
    ));
    drop(child);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn a_live_capture_reports_target_death_through_the_pinned_proc_directory()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut child = Child::start()?;
    let mut capture = Capture::open(&child.config(), epoch())?;
    capture.verify_target()?;
    child.terminate()?;
    let error = capture.verify_target().unwrap_err();
    assert_eq!(error.operation, Operation::VerifyTarget);
    assert!(matches!(
        error.source().unwrap().downcast_ref(),
        Some(crate::error::TargetFailure::Lost { .. })
    ));
    capture.stop()?;
    drop(capture);
    drop(child);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn a_nonleader_thread_cannot_be_opened_as_a_process_target() -> Result<(), Box<dyn Error>> {
    use std::sync::mpsc;
    let baseline = descriptors()?;
    thread::scope(|scope| -> Result<(), Box<dyn Error>> {
        let (ready, ids) = mpsc::channel();
        let (release, wait) = mpsc::channel::<()>();
        scope.spawn(move || {
            ready.send(workload().0).unwrap();
            let _ = wait.recv();
        });
        let tid = ids.recv()?;
        let config = SessionConfig::new(crate::Target::process(i32::try_from(tid)?)?);
        let error = Capture::open(&config, epoch())
            .err()
            .expect("nonleader target opened");
        assert_eq!(error.operation, Operation::OpenTarget);
        assert!(matches!(error.source().unwrap().downcast_ref(),
            Some(crate::error::TargetFailure::NotProcess { pid, tgid })
            if *pid == tid && *tgid == std::process::id()));
        drop(release);
        Ok(())
    })?;
    assert_eq!(descriptors()?, baseline);
    Ok(())
}

#[test]
fn bootstrap_capacity_failure_detaches_the_already_active_hooks() -> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let error = Capture::open(&config()?.with_max_threads(1)?, epoch())
        .err()
        .expect("test process has a libtest main and worker thread");
    assert_eq!(error.operation, Operation::Bootstrap);
    assert!(matches!(
        error.source().unwrap().downcast_ref(),
        Some(crate::error::TargetFailure::ThreadLimit(1))
    ));
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn birth_range_rejects_a_target_before_the_first_event_without_creating_an_anchor()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut capture = Capture::prepared(&config()?, epoch())?;
    Array::<_, [u64; 2]>::try_from(capture.bpf.map_mut("TARGET_START_RANGE").unwrap())?.set(
        0,
        &[0, 1],
        0,
    )?;
    for (name, hook) in HOOKS {
        capture.attach(name, hook)?;
    }
    capture.activate(epoch())?;
    thread::spawn(workload).join().unwrap();
    capture.stop()?;
    assert_eq!(confirm_anchor(&capture.bpf, &capture.target)?, None);
    assert!(
        capture
            .health()?
            .per_cpu
            .iter()
            .all(|cpu| cpu.counters[voir_wire::STAT_ATTEMPTED] == 0)
    );
    assert_eq!(
        capture.drain(NonZeroUsize::new(1).unwrap(), |_| panic!(
            "wrong birth selected"
        )),
        Drain::default()
    );
    drop(capture);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn unconfirmed_kernel_birth_is_rejected_before_any_record_is_delivered()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut capture = Capture::prepared(&config()?, epoch())?;
    for (name, hook) in HOOKS {
        capture.attach(name, hook)?;
    }
    capture.activate(epoch())?;
    thread::spawn(workload).join().unwrap();
    capture.stop()?;
    let operation = Operation::VerifyTarget;
    HashMap::<_, u32, u64>::try_from(capture.bpf.map_mut("TARGET_START").unwrap())?.insert(
        &0,
        &u64::MAX,
        0,
    )?;
    let mut errors = 0;
    let report = capture.drain(NonZeroUsize::new(4096).unwrap(), |record| {
        let error = record.expect_err("unverified record delivered");
        assert_eq!(error.operation, operation);
        assert!(matches!(
            error.source().unwrap().downcast_ref(),
            Some(crate::error::TargetFailure::Changed { .. })
        ));
        errors += 1;
    });
    assert!(errors > 0);
    assert_eq!(report.delivered, 0);
    assert_eq!(capture.health()?.identity_errors, errors);
    drop(capture);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn bootstrap_keeps_preexisting_threads_and_events_during_concurrent_thread_churn()
-> Result<(), Box<dyn Error>> {
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let barrier = Arc::new(Barrier::new(9));
    let (sender, receiver) = mpsc::channel();
    let mut workers = Vec::new();
    for _ in 0..8 {
        let barrier = Arc::clone(&barrier);
        let sender = sender.clone();
        workers.push(thread::spawn(move || {
            sender.send(workload()).unwrap();
            drop(sender);
            barrier.wait();
        }));
    }
    drop(sender);
    let identities: Vec<_> = receiver.iter().collect();
    let running = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&running);
    let churn = thread::spawn(move || {
        while flag.load(Ordering::Relaxed) {
            thread::spawn(workload).join().unwrap();
        }
    });
    let result = Capture::open(&config()?, epoch());
    running.store(false, Ordering::Relaxed);
    barrier.wait();
    for worker in workers {
        worker.join().unwrap();
    }
    churn.join().unwrap();
    let mut capture = result?;
    capture.stop()?;
    let snapshot = capture.bootstrap.take().unwrap();
    for (tid, ticks) in &identities {
        let sample = snapshot
            .threads
            .iter()
            .find(|sample| sample.tid == *tid)
            .expect("preexisting blocked thread absent from snapshot");
        assert_eq!(sample.start_ticks, *ticks);
        assert!(
            snapshot.started_at <= sample.sampled_at && sample.sampled_at <= snapshot.finished_at
        );
    }
    let mut records = Vec::new();
    let report = capture.drain(NonZeroUsize::new(30_000).unwrap(), |record| {
        records.push(record);
    });
    assert!(!report.budget_exhausted);
    let records = records.into_iter().collect::<Result<Vec<_>, _>>()?;
    for (tid, ticks) in &identities {
        assert!(records.iter().any(|record| matches!(record.event,
            Event::Exit { task: crate::observation::TaskIdentity::Thread { tid: observed, start_boottime_ns: Some(start), .. } }
                if observed.get() == *tid && start.get() / 10_000_000 == *ticks)));
    }
    let health = capture.health()?;
    let stats: Vec<_> = health.per_cpu.iter().map(|cpu| cpu.counters).collect();
    check_accounting(&records, &stats);
    assert_eq!(health.identity_errors, 0);
    reconciliation::check(&snapshot, &records, &health, capture.target.birth_window()?);
    println!(
        "bootstrap: threads={}, vanished={}, records={}, range={:?}",
        snapshot.threads.len(),
        snapshot.vanished,
        records.len(),
        capture.target.birth_window()?
    );
    drop(capture);
    drop(receiver);
    drop(identities);
    drop(barrier);
    drop(running);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}
