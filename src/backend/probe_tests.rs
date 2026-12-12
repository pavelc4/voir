use aya::{
    Ebpf, EbpfLoader,
    maps::{Array, MapData, PerCpuArray, PerCpuValues, RingBuf},
    programs::{TracePoint, trace_point::TracePointLinkId},
};
use std::{collections::BTreeSet, error::Error, fs, thread, time::Duration};
use voir_wire::{
    STAT_ATTEMPTED, STAT_COUNT, STAT_INVALID_FIELDS, STAT_READ_FAILED, STAT_RESERVATION_FAILED,
    STAT_SUBMITTED,
};

use crate::observation::{Event, Record, TaskIdentity};

const EPOCH: u64 = 0x1234_5678;
type Stats = [u64; STAT_COUNT];

fn descriptors() -> Result<BTreeSet<String>, Box<dyn Error>> {
    Ok(fs::read_dir("/proc/self/fd")?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?)
}

fn ring_mappings() -> Result<BTreeSet<String>, Box<dyn Error>> {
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
    super::layout::validate_switch_format(&fs::read_to_string(
        "/sys/kernel/tracing/events/sched/sched_switch/format",
    )?)?;
    let mut bpf = EbpfLoader::new()
        .map_max_entries("EVENTS", ring_bytes)
        .load(super::PROBE_OBJECT)?;
    let program: &mut TracePoint = bpf
        .program_mut("voir_sched_switch")
        .ok_or("missing probe")?
        .try_into()?;
    program.load()?;
    Ok(bpf)
}

fn enable(bpf: &mut Ebpf) -> Result<(), Box<dyn Error>> {
    Array::<_, u64>::try_from(bpf.map_mut("SESSION_EPOCH").ok_or("missing epoch")?)?
        .set(0, &EPOCH, 0)?;
    Ok(())
}

fn program(bpf: &mut Ebpf) -> Result<&mut TracePoint, Box<dyn Error>> {
    Ok(bpf
        .program_mut("voir_sched_switch")
        .ok_or("missing probe")?
        .try_into()?)
}

fn attach(bpf: &mut Ebpf) -> Result<TracePointLinkId, Box<dyn Error>> {
    Ok(program(bpf)?.attach("sched", "sched_switch")?)
}

fn counters(bpf: &Ebpf) -> Result<Vec<Stats>, Box<dyn Error>> {
    Ok(
        PerCpuArray::<_, Stats>::try_from(bpf.map("SCHED_STATS").ok_or("missing counters")?)?
            .get(&0, 0)?
            .to_vec(),
    )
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

fn check_accounting(records: &[Record], stats: &[Stats]) -> u64 {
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
        let Event::Switch { prev, next, .. } = record.event else {
            panic!("unexpected scheduler event");
        };
        for task in [prev, next] {
            match task {
                TaskIdentity::Idle { cpu: idle_cpu } => assert_eq!(idle_cpu, record.meta.cpu),
                TaskIdentity::Thread {
                    tgid,
                    start_boottime_ns,
                    ..
                } => {
                    assert_eq!(tgid, None);
                    assert_eq!(start_boottime_ns, None);
                }
            }
        }
    }
    for (cpu, stats) in stats.iter().enumerate() {
        assert_eq!(submitted[cpu], stats[STAT_SUBMITTED]);
        assert_eq!(stats[STAT_READ_FAILED], 0);
        assert_eq!(stats[STAT_INVALID_FIELDS], 0);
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
    let link = attach(&mut bpf)?;
    thread::sleep(Duration::from_millis(20));
    program(&mut bpf)?.detach(link)?;
    assert!(
        counters(&bpf)?
            .iter()
            .all(|stats| *stats == [0; STAT_COUNT])
    );
    assert!(ring.next().is_none());
    enable(&mut bpf)?;
    let link = attach(&mut bpf)?;
    thread::sleep(Duration::from_millis(20));
    program(&mut bpf)?.detach(link)?;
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
    attach(&mut bpf)?;
    let counter: PerCpuArray<_, Stats> =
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
    attach(&mut bpf)?;
    assert!(
        program(&mut bpf)?
            .attach("voir_missing_category", "voir_missing_event")
            .is_err()
    );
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
    let mut initial = [0; STAT_COUNT];
    initial[STAT_ATTEMPTED] = u64::MAX - 1;
    PerCpuArray::<_, Stats>::try_from(bpf.map_mut("SCHED_STATS").ok_or("missing counters")?)?.set(
        0,
        PerCpuValues::try_from(vec![initial; cpu_count])?,
        0,
    )?;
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
