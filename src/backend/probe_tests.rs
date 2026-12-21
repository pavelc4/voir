use aya::{
    Ebpf,
    maps::{Array, HashMap, MapData, PerCpuArray, PerCpuValues, RingBuf},
    programs::{RawTracePoint, raw_trace_point::RawTracePointLinkId},
};
use std::{collections::BTreeSet, error::Error, fs, thread, time::Duration};
use voir_wire::{
    PER_CPU_STATE_COUNT, STAT_ATTEMPTED, STAT_COUNT, STAT_FILTERED, STAT_IDENTITY_FAILED,
    STAT_INVALID_FIELDS, STAT_MAP_FAILED, STAT_READ_FAILED, STAT_RESERVATION_FAILED,
    STAT_SUBMITTED, TASK_OFFSET_COUNT,
};

use crate::observation::{Event, Record, TaskIdentity};

mod wake;
use super::capture::{EPOCH_MAP, HOOKS, OFFSET_MAP, TGID_MAP};

const EPOCH: u64 = 0x1234_5678;
type Stats = [u64; STAT_COUNT];

pub(crate) fn descriptors() -> Result<BTreeSet<String>, Box<dyn Error>> {
    Ok(fs::read_dir("/proc/self/fd")?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?)
}

pub(crate) fn ring_mappings() -> Result<BTreeSet<String>, Box<dyn Error>> {
    Ok(fs::read_to_string("/proc/self/maps")?
        .lines()
        .filter(|line| line.contains("bpf"))
        .map(str::to_owned)
        .collect())
}

fn load_probe(ring_bytes: u32) -> Result<Ebpf, Box<dyn Error>> {
    let status = fs::read_to_string("/proc/self/status")?;
    let uid = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .ok_or("missing test UID")?;
    assert_eq!(uid.split_whitespace().nth(2), Some("0"));
    let target = crate::Target::process(i32::try_from(std::process::id())?)?;
    let config = crate::SessionConfig::new(target).with_ring_buffer_bytes(ring_bytes)?;
    let target = super::capture::target(&config)?;
    Ok(super::capture::prepare(&config, &target)?)
}

fn enable(bpf: &mut Ebpf) -> Result<(), Box<dyn Error>> {
    Array::<_, u64>::try_from(bpf.map_mut(EPOCH_MAP).ok_or("missing epoch")?)?.set(0, &EPOCH, 0)?;
    Ok(())
}

fn program(bpf: &mut Ebpf) -> Result<&mut RawTracePoint, Box<dyn Error>> {
    Ok(bpf
        .program_mut("voir_sched_switch")
        .ok_or("missing probe")?
        .try_into()?)
}

fn attach(bpf: &mut Ebpf) -> Result<RawTracePointLinkId, Box<dyn Error>> {
    Ok(program(bpf)?.attach("sched_switch")?)
}

fn attach_all(bpf: &mut Ebpf) -> Result<Vec<RawTracePointLinkId>, Box<dyn Error>> {
    HOOKS
        .into_iter()
        .map(|(name, event)| {
            let program: &mut RawTracePoint =
                bpf.program_mut(name).ok_or("missing probe")?.try_into()?;
            Ok(program.attach(event)?)
        })
        .collect()
}

fn detach_all(bpf: &mut Ebpf, links: Vec<RawTracePointLinkId>) -> Result<(), Box<dyn Error>> {
    for ((name, _), link) in HOOKS.into_iter().zip(links) {
        let program: &mut RawTracePoint =
            bpf.program_mut(name).ok_or("missing probe")?.try_into()?;
        program.detach(link)?;
    }
    Ok(())
}

fn counters(bpf: &Ebpf) -> Result<Vec<Stats>, Box<dyn Error>> {
    Ok(PerCpuArray::<_, [u64; PER_CPU_STATE_COUNT]>::try_from(
        bpf.map("SCHED_STATS").ok_or("missing counters")?,
    )?
    .get(&0, 0)?
    .iter()
    .map(|slot| slot[..STAT_COUNT].try_into().unwrap())
    .collect())
}

fn take_ring(bpf: &mut Ebpf) -> Result<RingBuf<MapData>, Box<dyn Error>> {
    Ok(RingBuf::try_from(
        bpf.take_map("EVENTS").ok_or("missing ring")?,
    )?)
}

fn drain(ring: &mut RingBuf<MapData>, budget: usize) -> Result<Vec<Record>, Box<dyn Error>> {
    let mut records = Vec::new();
    for _ in 0..budget {
        let Some(item) = ring.next() else { break };
        records.push(super::decoder::decode(&item)?);
    }
    Ok(records)
}

pub(super) fn check_accounting(records: &[Record], stats: &[Stats]) -> u64 {
    let mut last = vec![0; stats.len()];
    let mut times = vec![0; stats.len()];
    let mut submitted = vec![0; stats.len()];
    let mut gaps = vec![0; stats.len()];
    for record in records {
        assert_eq!(record.meta.session_epoch.get(), EPOCH);
        let cpu = usize::try_from(record.meta.cpu).unwrap();
        let sequence = record.meta.sequence.get();
        assert!(sequence > last[cpu]);
        gaps[cpu] += sequence - last[cpu] - 1;
        last[cpu] = sequence;
        assert!(record.meta.ktime_ns >= times[cpu]);
        assert_ne!(record.meta.ktime_ns, 0);
        times[cpu] = record.meta.ktime_ns;
        submitted[cpu] += 1;
        let tasks = match record.event {
            Event::Switch { prev, next, .. } => vec![prev, next],
            Event::Fork { parent, child } => vec![parent, child],
            Event::Exit { task } | Event::Wake { task, .. } => vec![task],
        };
        for task in tasks {
            match task {
                TaskIdentity::Idle { cpu: idle_cpu } => assert_eq!(idle_cpu, record.meta.cpu),
                TaskIdentity::Thread {
                    tgid,
                    start_boottime_ns,
                    ..
                } => {
                    assert!(tgid.is_some());
                    assert!(start_boottime_ns.is_some());
                }
            }
        }
    }
    for (cpu, stats) in stats.iter().enumerate() {
        assert_eq!(submitted[cpu], stats[STAT_SUBMITTED]);
        assert_eq!(stats[STAT_READ_FAILED], 0);
        assert_eq!(stats[STAT_INVALID_FIELDS], 0);
        assert_eq!(stats[STAT_IDENTITY_FAILED], 0);
        assert_eq!(stats[STAT_MAP_FAILED], 0);
        assert_eq!(
            stats[STAT_ATTEMPTED],
            stats[STAT_SUBMITTED] + stats[STAT_RESERVATION_FAILED]
        );
        let trailing = stats[STAT_ATTEMPTED] - last[cpu];
        assert_eq!(gaps[cpu] + trailing, stats[STAT_RESERVATION_FAILED]);
    }
    gaps.iter().sum()
}

#[test]
fn switch_records_decode_known_sleep_and_resume_and_release_resources() -> Result<(), Box<dyn Error>>
{
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let tid: u32 = fs::read_to_string("/proc/thread-self/stat")?
        .split_whitespace()
        .next()
        .ok_or("missing workload TID")?
        .parse()?;
    let mut bpf = load_probe(2 * 1024 * 1024)?;
    let mut ring = take_ring(&mut bpf)?;
    assert!(ring_mappings()?.len() > mappings.len());
    assert!(ring.next().is_none());
    enable(&mut bpf)?;
    let link = attach(&mut bpf)?;
    thread::sleep(Duration::from_millis(20));
    program(&mut bpf)?.detach(link)?;
    let stats = counters(&bpf)?;
    let records = drain(&mut ring, 30_000)?;
    assert_ne!(records.len(), 0);
    assert!(ring.next().is_none());
    check_accounting(&records, &stats);
    let is_workload =
        |task| matches!(task, TaskIdentity::Thread { tid: observed, .. } if observed.get() == tid);
    assert!(records.iter().any(|record| matches!(record.event, Event::Switch { prev, prev_state, .. } if is_workload(prev) && prev_state & 1 != 0)));
    assert!(
        records
            .iter()
            .any(|record| matches!(record.event, Event::Switch { next, .. } if is_workload(next)))
    );
    thread::sleep(Duration::from_millis(20));
    assert_eq!(counters(&bpf)?, stats);
    assert!(ring.next().is_none());
    drop(ring);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn a_full_ring_exposes_loss_sequences_and_resumes_after_bounded_draining()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut bpf = load_probe(4096)?;
    let mut ring = take_ring(&mut bpf)?;
    enable(&mut bpf)?;
    let link = attach(&mut bpf)?;
    for _ in 0..100 {
        thread::sleep(Duration::from_millis(1));
    }
    let full = counters(&bpf)?;
    assert!(full.iter().any(|stats| stats[STAT_RESERVATION_FAILED] > 0));
    let mut records = drain(&mut ring, 1)?;
    assert_eq!(records.len(), 1);
    records.extend(drain(&mut ring, 8192)?);
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(1));
        records.extend(drain(&mut ring, 256)?);
    }
    program(&mut bpf)?.detach(link)?;
    records.extend(drain(&mut ring, 8192)?);
    assert!(ring.next().is_none());
    let stats = counters(&bpf)?;
    assert!(
        stats
            .iter()
            .zip(&full)
            .any(|(after, before)| after[STAT_SUBMITTED] > before[STAT_SUBMITTED])
    );
    assert!(check_accounting(&records, &stats) > 0);
    println!(
        "saturated ring: decoded={}, per_cpu={stats:?}",
        records.len()
    );
    drop(ring);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn an_unconfigured_probe_emits_nothing_and_a_later_epoch_enables_capture()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mut bpf = load_probe(4096)?;
    let mut ring = take_ring(&mut bpf)?;
    let links = attach_all(&mut bpf)?;
    thread::spawn(workload).join().unwrap();
    detach_all(&mut bpf, links)?;
    assert!(
        counters(&bpf)?
            .iter()
            .all(|stats| *stats == [0; STAT_COUNT])
    );
    assert!(ring.next().is_none());
    enable(&mut bpf)?;
    let links = attach_all(&mut bpf)?;
    thread::spawn(workload).join().unwrap();
    detach_all(&mut bpf, links)?;
    let records = drain(&mut ring, 8192)?;
    assert_ne!(records.len(), 0);
    check_accounting(&records, &counters(&bpf)?);
    drop(ring);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    Ok(())
}

#[test]
fn dropping_an_attached_probe_detaches_and_failed_attachment_releases_descriptors()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut bpf = load_probe(4096)?;
    let ring = take_ring(&mut bpf)?;
    enable(&mut bpf)?;
    attach_all(&mut bpf)?;
    let counter: PerCpuArray<_, [u64; PER_CPU_STATE_COUNT]> =
        PerCpuArray::try_from(bpf.take_map("SCHED_STATS").ok_or("missing counters")?)?;
    drop(bpf);
    let detached = counter.get(&0, 0)?;
    thread::sleep(Duration::from_millis(20));
    assert_eq!(&*detached, &*counter.get(&0, 0)?);
    drop(counter);
    drop(ring);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);

    let mut bpf = load_probe(4096)?;
    let ring = take_ring(&mut bpf)?;
    enable(&mut bpf)?;
    attach_all(&mut bpf)?;
    assert!(program(&mut bpf)?.attach("voir_missing_event").is_err());
    drop(ring);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn no_target_disables_every_hook_even_with_an_enabled_epoch() -> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut bpf = load_probe(4096)?;
    let mut ring = take_ring(&mut bpf)?;
    Array::<_, u32>::try_from(bpf.map_mut(TGID_MAP).ok_or("missing target")?)?.set(0, &0, 0)?;
    enable(&mut bpf)?;
    attach_all(&mut bpf)?;
    thread::spawn(workload).join().unwrap();
    assert!(
        counters(&bpf)?
            .iter()
            .all(|stats| *stats == [0; STAT_COUNT])
    );
    assert!(ring.next().is_none());
    drop(ring);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn early_filter_distinguishes_foreign_tasks_from_unreadable_tgids() -> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    for (name, event) in [HOOKS[0], HOOKS[3], HOOKS[5]] {
        for field in [voir_wire::TASK_PID, voir_wire::TASK_TGID] {
            let mut bpf = load_probe(4096)?;
            let mut ring = take_ring(&mut bpf)?;
            Array::<_, u32>::try_from(bpf.map_mut(TGID_MAP).ok_or("missing target")?)?.set(
                0,
                &u32::MAX,
                0,
            )?;
            let mut offsets = Array::<_, [u64; TASK_OFFSET_COUNT]>::try_from(
                bpf.map_mut(OFFSET_MAP).ok_or("missing offsets")?,
            )?;
            let mut invalid = offsets.get(&0, 0)?;
            invalid[field] = u64::MAX;
            offsets.set(0, &invalid, 0)?;
            enable(&mut bpf)?;
            let probe: &mut RawTracePoint =
                bpf.program_mut(name).ok_or("missing probe")?.try_into()?;
            let link = probe.attach(event)?;
            thread::sleep(Duration::from_millis(20));
            probe.detach(link)?;

            let stats = counters(&bpf)?;
            let failed = field == voir_wire::TASK_TGID;
            assert_eq!(
                stats.iter().any(|cpu| cpu[STAT_IDENTITY_FAILED] > 0),
                failed,
                "{name}"
            );
            assert_eq!(
                stats.iter().any(|cpu| cpu[STAT_FILTERED] > 0),
                !failed,
                "{name}"
            );
            assert!(stats.iter().all(|cpu| cpu[STAT_ATTEMPTED] == 0));
            assert!(ring.next().is_none());
        }
    }
    assert_eq!(descriptors()?, baseline);
    Ok(())
}

#[test]
fn failed_kernel_identity_reads_are_visible_without_selecting_an_unverified_target()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut bpf = load_probe(4096)?;
    let mut ring = take_ring(&mut bpf)?;
    let mut offsets = Array::<_, [u64; TASK_OFFSET_COUNT]>::try_from(
        bpf.map_mut(OFFSET_MAP).ok_or("missing offsets")?,
    )?;
    let mut invalid = offsets.get(&0, 0)?;
    // Fault injection: a boot timestamp cannot be a valid kernel group-leader pointer.
    invalid[voir_wire::TASK_GROUP_LEADER] = invalid[voir_wire::TASK_START];
    offsets.set(0, &invalid, 0)?;
    enable(&mut bpf)?;
    let links = attach_all(&mut bpf)?;
    thread::spawn(workload).join().unwrap();
    detach_all(&mut bpf, links)?;
    let stats = counters(&bpf)?;
    assert!(stats.iter().any(|cpu| cpu[STAT_IDENTITY_FAILED] > 0));
    assert!(stats.iter().all(|cpu| cpu[STAT_ATTEMPTED] == 0
        && cpu[STAT_SUBMITTED] == 0
        && cpu[STAT_MAP_FAILED] == 0));
    assert!(ring.next().is_none());
    assert!(
        HashMap::<_, u32, u64>::try_from(bpf.map("TARGET_START").ok_or("missing anchor")?)?
            .iter()
            .next()
            .is_none()
    );
    println!("identity helper failure: per_cpu={stats:?}");
    drop(ring);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn sequence_exhaustion_stops_capture_without_zero_or_repeated_sequences()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut bpf = load_probe(4096)?;
    let mut ring = take_ring(&mut bpf)?;
    let cpu_count = counters(&bpf)?.len();
    let mut initial = [0; PER_CPU_STATE_COUNT];
    initial[STAT_ATTEMPTED] = u64::MAX - 1;
    PerCpuArray::<_, [u64; PER_CPU_STATE_COUNT]>::try_from(
        bpf.map_mut("SCHED_STATS").ok_or("missing counters")?,
    )?
    .set(0, PerCpuValues::try_from(vec![initial; cpu_count])?, 0)?;
    enable(&mut bpf)?;
    let link = attach(&mut bpf)?;
    for _ in 0..20 {
        thread::sleep(Duration::from_millis(1));
    }
    program(&mut bpf)?.detach(link)?;
    let records = drain(&mut ring, 8192)?;
    assert_ne!(records.len(), 0);
    assert!(ring.next().is_none());
    let mut seen = BTreeSet::new();
    for record in &records {
        assert_eq!(record.meta.session_epoch.get(), EPOCH);
        assert_eq!(record.meta.sequence.get(), u64::MAX);
        assert!(seen.insert(record.meta.cpu));
    }
    for (cpu, stats) in counters(&bpf)?.iter().enumerate() {
        assert!(stats[STAT_ATTEMPTED] >= u64::MAX - 1);
        assert_eq!(stats[STAT_READ_FAILED], 0);
        assert_eq!(stats[STAT_INVALID_FIELDS], 0);
        assert_eq!(stats[STAT_RESERVATION_FAILED], 0);
        assert_eq!(
            stats[STAT_SUBMITTED],
            u64::from(seen.contains(&u32::try_from(cpu)?))
        );
    }
    drop(ring);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

pub(super) fn workload() -> (u32, u64) {
    let stat = fs::read_to_string("/proc/thread-self/stat").unwrap();
    let tid = stat.split_whitespace().next().unwrap().parse().unwrap();
    let (_, fields) = stat.rsplit_once(") ").unwrap();
    let start_ticks = fields.split_whitespace().nth(19).unwrap().parse().unwrap();
    thread::sleep(Duration::from_millis(2));
    (tid, start_ticks)
}

fn task_tid(task: TaskIdentity) -> u32 {
    match task {
        TaskIdentity::Thread { tid, .. } => tid.get(),
        TaskIdentity::Idle { .. } => 0,
    }
}

fn is_target(task: TaskIdentity) -> bool {
    matches!(task, TaskIdentity::Thread { tgid: Some(tgid), .. } if tgid.get() == std::process::id())
}

pub(super) fn assert_lifetime(records: &[Record], tid: u32, start_ticks: u64) {
    let child = records
        .iter()
        .find_map(|record| match record.event {
            Event::Fork { parent, child } if task_tid(child) == tid => {
                assert!(is_target(parent));
                assert!(is_target(child));
                Some(child)
            }
            _ => None,
        })
        .expect("missing thread birth");
    let TaskIdentity::Thread {
        start_boottime_ns: Some(start),
        ..
    } = child
    else {
        panic!("missing kernel lifetime metadata");
    };
    assert_eq!(start.get() / 10_000_000, start_ticks);
    assert!(
        records
            .iter()
            .any(|record| matches!(record.event, Event::Exit { task } if task == child))
    );
    assert!(
        records
            .iter()
            .any(|record| matches!(record.event, Event::Switch { next, .. } if next == child))
    );
    for record in records {
        if let Event::Switch { prev, next, .. } = record.event {
            for task in [prev, next] {
                if task_tid(task) == tid {
                    assert_eq!(task, child);
                }
            }
        }
    }
}

#[test]
fn lifecycle_churn_preserves_identity_and_does_not_follow_child_processes()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut bpf = load_probe(2 * 1024 * 1024)?;
    let mut ring = take_ring(&mut bpf)?;
    enable(&mut bpf)?;
    let links = attach_all(&mut bpf)?;
    let mut workers = Vec::new();
    for _ in 0..16 {
        workers.push(thread::spawn(workload).join().unwrap());
    }
    let mut child = std::process::Command::new("/system/bin/sleep")
        .arg("0.02")
        .spawn()?;
    let child_pid = child.id();
    assert!(child.wait()?.success());
    detach_all(&mut bpf, links)?;
    let records = drain(&mut ring, 30_000)?;
    assert!(ring.next().is_none());
    let stats = counters(&bpf)?;
    check_accounting(&records, &stats);
    assert!(stats.iter().all(|cpu| cpu[STAT_RESERVATION_FAILED] == 0));
    assert!(stats.iter().any(|cpu| cpu[STAT_FILTERED] > 0));
    for (tid, ticks) in workers {
        assert_lifetime(&records, tid, ticks);
    }
    assert!(records.iter().any(
        |record| matches!(record.event, Event::Fork { parent, child }
        if is_target(parent) && task_tid(child) == child_pid && !is_target(child))
    ));
    for record in &records {
        match record.event {
            Event::Switch { prev, next, .. } => {
                assert!(is_target(prev) || is_target(next));
            }
            Event::Fork { parent, child } => assert!(is_target(parent) || is_target(child)),
            Event::Exit { task } | Event::Wake { task, .. } => assert!(is_target(task)),
        }
    }
    let anchor =
        HashMap::<_, u32, u64>::try_from(bpf.map("TARGET_START").ok_or("missing process anchor")?)?;
    assert_eq!(anchor.iter().collect::<Result<Vec<_>, _>>()?.len(), 1);
    println!(
        "target lifecycle: decoded={}, per_cpu={stats:?}",
        records.len()
    );
    drop(ring);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn a_different_process_birth_or_full_anchor_map_cannot_select_the_same_pid()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    for full in [false, true] {
        let mut bpf = load_probe(4096)?;
        let mut ring = take_ring(&mut bpf)?;
        HashMap::<_, u32, u64>::try_from(
            bpf.map_mut("TARGET_START")
                .ok_or("missing process anchor")?,
        )?
        .insert(&u32::from(full), &u64::MAX, 0)?;
        enable(&mut bpf)?;
        let links = attach_all(&mut bpf)?;
        thread::spawn(workload).join().unwrap();
        detach_all(&mut bpf, links)?;
        let stats = counters(&bpf)?;
        assert!(ring.next().is_none());
        assert!(stats.iter().all(|cpu| cpu[STAT_ATTEMPTED] == 0
            && cpu[STAT_SUBMITTED] == 0
            && cpu[STAT_IDENTITY_FAILED] == 0));
        assert_eq!(stats.iter().any(|cpu| cpu[STAT_MAP_FAILED] > 0), full);
        assert!(stats.iter().any(|cpu| cpu[STAT_FILTERED] > 0));
        let anchor = HashMap::<_, u32, u64>::try_from(
            bpf.map("TARGET_START").ok_or("missing process anchor")?,
        )?;
        assert_eq!(anchor.get(&u32::from(full), 0)?, u64::MAX);
        assert_eq!(anchor.iter().collect::<Result<Vec<_>, _>>()?.len(), 1);
        println!("rejected anchor (full={full}): per_cpu={stats:?}");
        drop(ring);
        drop(bpf);
        assert_eq!(descriptors()?, baseline);
        assert_eq!(ring_mappings()?, mappings);
    }
    Ok(())
}

#[test]
fn lifecycle_loss_stays_visible_and_new_threads_resume_after_draining() -> Result<(), Box<dyn Error>>
{
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut bpf = load_probe(4096)?;
    let mut ring = take_ring(&mut bpf)?;
    enable(&mut bpf)?;
    let links = attach_all(&mut bpf)?;
    for _ in 0..32 {
        thread::spawn(workload).join().unwrap();
    }
    let full = counters(&bpf)?;
    assert!(full.iter().any(|cpu| cpu[STAT_RESERVATION_FAILED] > 0));
    let mut records = drain(&mut ring, 8192)?;
    let (tid, ticks) = thread::spawn(workload).join().unwrap();
    detach_all(&mut bpf, links)?;
    records.extend(drain(&mut ring, 8192)?);
    assert!(ring.next().is_none());
    check_accounting(&records, &counters(&bpf)?);
    assert_lifetime(&records, tid, ticks);
    drop(ring);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn target_death_stops_delivery_while_other_processes_keep_running() -> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut bpf = load_probe(2 * 1024 * 1024)?;
    let mut ring = take_ring(&mut bpf)?;
    let mut child = std::process::Command::new("/system/bin/sleep")
        .arg("0.2")
        .spawn()?;
    let pid = child.id();
    Array::<_, u32>::try_from(bpf.map_mut(TGID_MAP).ok_or("missing target")?)?.set(0, &pid, 0)?;
    let config = crate::SessionConfig::new(crate::Target::process(i32::try_from(pid)?)?);
    let target = super::capture::target(&config)?;
    Array::<_, [u64; 2]>::try_from(
        bpf.map_mut("TARGET_START_RANGE")
            .ok_or("missing birth range")?,
    )?
    .set(0, &target.birth_window()?, 0)?;
    drop(target);
    enable(&mut bpf)?;
    let links = attach_all(&mut bpf)?;
    assert!(child.wait()?.success());
    // `wait()` may return before the exiting task's final sched_switch hook.
    thread::sleep(Duration::from_millis(20));
    let dead = counters(&bpf)?;
    thread::sleep(Duration::from_millis(20));
    detach_all(&mut bpf, links)?;
    let stats = counters(&bpf)?;
    for (before, after) in dead.iter().zip(&stats) {
        assert_eq!(before[STAT_ATTEMPTED], after[STAT_ATTEMPTED]);
        assert_eq!(before[STAT_SUBMITTED], after[STAT_SUBMITTED]);
    }
    let records = drain(&mut ring, 30_000)?;
    check_accounting(&records, &stats);
    assert!(
        records
            .iter()
            .any(|record| matches!(record.event, Event::Exit { task } if task_tid(task) == pid))
    );
    assert!(ring.next().is_none());
    drop(ring);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}
