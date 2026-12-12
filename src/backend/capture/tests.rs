use super::*;
use crate::backend::probe_tests::{
    assert_lifetime, check_accounting, descriptors, ring_mappings, workload,
};
use crate::observation::{Event, WakeKind};
use std::{error::Error, os::fd::AsRawFd, thread, time::Duration};
use voir_wire::STAT_COUNT;

fn config() -> Result<SessionConfig, Box<dyn Error>> {
    Ok(SessionConfig::new(crate::Target::process(i32::try_from(
        std::process::id(),
    )?)?))
}

fn epoch() -> NonZeroU64 {
    NonZeroU64::new(0x1234_5678).unwrap()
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
    let mut capture = Capture::open(&config()?, epoch())?;
    let (tid, ticks) = thread::spawn(workload).join().unwrap();
    capture.stop()?;
    let health = capture.health()?;
    let mut records = Vec::new();
    let first = capture.drain(NonZeroUsize::new(1).unwrap(), |record| records.push(record));
    assert_eq!(
        (first.consumed, first.delivered, first.budget_exhausted),
        (1, 1, true)
    );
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
    let stats: Vec<_> = health.per_cpu.iter().map(|cpu| cpu.counters).collect();
    check_accounting(&records, &stats);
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
            .all(|cpu| !cpu.busy && cpu.rejected_reentry == [0; GUARD_COUNT - 1])
    );
    assert_eq!(health.decoder_errors, 0);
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
fn dropping_live_capture_detaches_and_missing_health_maps_return_typed_errors()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut capture = Capture::open(&config()?, epoch())?;
    let stats = PerCpuArray::<_, [u64; STAT_COUNT]>::try_from(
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
    let mut capture = Capture::open(&config()?, epoch())?;
    let epoch_map = capture.bpf.take_map("SESSION_EPOCH").unwrap();
    let error = capture.stop().unwrap_err();
    assert_eq!(error.operation, Operation::Configure("SESSION_EPOCH"));
    let before = capture.health()?;
    thread::spawn(workload).join().unwrap();
    assert_eq!(capture.health()?, before);
    assert_eq!(capture.links.len(), 0);
    drop(capture);
    drop(epoch_map);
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
    let health = capture.health()?;
    assert!(
        health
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
    println!(
        "production saturation: decoded={}, per_cpu={stats:?}",
        records.len()
    );
    drop(capture);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}
