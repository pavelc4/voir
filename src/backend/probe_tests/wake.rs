use super::*;
use crate::observation::WakeKind;
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    sync::mpsc,
    time::Instant,
};
use voir_wire::{GUARD_COUNT, TASK_CPU};

unsafe extern "C" {
    fn sched_getaffinity(pid: i32, size: usize, mask: *mut u64) -> i32;
    fn sched_setaffinity(pid: i32, size: usize, mask: *const u64) -> i32;
}

struct Affinity([u64; 16]);

impl Affinity {
    fn current() -> io::Result<[u64; 16]> {
        let mut mask = [0; 16];
        // SAFETY: Bionic accepts this aligned 128-byte cpu_set_t buffer; PID zero is this thread.
        if unsafe { sched_getaffinity(0, size_of_val(&mask), mask.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(mask)
    }

    fn pin(cpu: u32) -> io::Result<Self> {
        let previous = Self::current()?;
        let mut mask = [0_u64; 16];
        mask[usize::try_from(cpu / 64).unwrap()] = 1 << (cpu % 64);
        Self::apply(&mask)?;
        Ok(Self(previous))
    }

    fn apply(mask: &[u64; 16]) -> io::Result<()> {
        // SAFETY: The initialized mask stays live for the call and changes only this test thread.
        if unsafe { sched_setaffinity(0, size_of_val(mask), mask.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Affinity {
    fn drop(&mut self) {
        Self::apply(&self.0).expect("restore test thread affinity");
    }
}

fn wait_until_sleeping(tid: u32) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let status = fs::read_to_string(format!("/proc/self/task/{tid}/status"))?;
        if status.lines().any(|line| line.starts_with("State:\tS")) {
            return Ok(());
        }
        assert!(Instant::now() < deadline, "worker never blocked");
        thread::sleep(Duration::from_millis(1));
    }
}

fn exchange_wakes(
    tid: u32,
    mut release: io::PipeWriter,
    mut replies: UnixStream,
) -> Result<(), Box<dyn Error>> {
    replies.set_read_timeout(Some(Duration::from_secs(2)))?;
    for round in 0..16 {
        wait_until_sleeping(tid)?;
        release.write_all(&[round])?;
        let mut reply = [0];
        replies.read_exact(&mut reply)?;
        assert_eq!(reply, [round]);
    }
    Ok(())
}

fn drain_until_exit(
    ring: &mut RingBuf<MapData>,
    records: &mut Vec<Record>,
    tid: u32,
) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let start = records.len();
        records.extend(drain(ring, 30_000 - start)?);
        if records[start..]
            .iter()
            .any(|record| matches!(record.event, Event::Exit { task } if task_tid(task) == tid))
        {
            return Ok(());
        }
        assert!(
            records.len() < 30_000 && Instant::now() < deadline,
            "missing worker exit"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn known_wakes_preserve_kind_lifetime_and_distinct_source_and_target_cpus()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let allowed = Affinity::current()?;
    let mut cpus = (0..1024)
        .filter(|cpu| allowed[usize::try_from(cpu / 64).unwrap()] & (1 << (cpu % 64)) != 0);
    let (Some(source), Some(target)) = (cpus.next(), cpus.next()) else {
        return Err("cross-CPU wake test requires two allowed CPUs".into());
    };
    let original = Affinity::pin(source)?;
    let mut bpf = load_probe(2 * 1024 * 1024)?;
    let mut ring = take_ring(&mut bpf)?;
    enable(&mut bpf)?;
    let links = attach_all(&mut bpf)?;
    let (ready_tx, ready_rx) = mpsc::channel();
    let (mut wait, release) = io::pipe()?;
    let (replies, mut ack) = UnixStream::pair()?;
    // Inherit the destination from fork through exit, including libc startup wakes.
    let spawning = Affinity::pin(target)?;
    let worker_mask = Affinity::current()?;
    let worker = thread::spawn(move || {
        assert_eq!(Affinity::current().unwrap(), worker_mask);
        let stat = fs::read_to_string("/proc/thread-self/stat").unwrap();
        let tid: u32 = stat.split_whitespace().next().unwrap().parse().unwrap();
        let (_, fields) = stat.rsplit_once(") ").unwrap();
        let ticks: u64 = fields.split_whitespace().nth(19).unwrap().parse().unwrap();
        ready_tx.send((tid, ticks)).unwrap();
        let mut byte = [0];
        for _ in 0..16 {
            if wait.read_exact(&mut byte).is_err() || ack.write_all(&byte).is_err() {
                return;
            }
        }
    });
    drop(spawning);
    let (tid, ticks) = ready_rx.recv_timeout(Duration::from_secs(2))?;
    wait_until_sleeping(tid)?;
    let mut records = drain(&mut ring, 30_000)?;
    let initial_records = records.len();
    exchange_wakes(tid, release, replies)?;
    worker.join().unwrap();
    drain_until_exit(&mut ring, &mut records, tid)?;
    detach_all(&mut bpf, links)?;
    records.extend(drain(&mut ring, 30_000)?);
    assert!(ring.next().is_none());
    let stats = counters(&bpf)?;
    check_accounting(&records, &stats);
    assert!(stats.iter().all(|cpu| cpu[STAT_RESERVATION_FAILED] == 0));
    assert_lifetime(&records, tid, ticks);
    let birth = records
        .iter()
        .find_map(|record| match record.event {
            Event::Fork { child, .. } if task_tid(child) == tid => Some(child),
            _ => None,
        })
        .unwrap();
    let mut counts = [0; 3];
    for (index, record) in records.iter().enumerate() {
        if let Event::Wake {
            task,
            kind,
            target_cpu,
        } = record.event
        {
            assert!(is_target(task));
            assert!(usize::try_from(target_cpu)? < stats.len());
            if task_tid(task) != tid {
                continue;
            }
            assert_eq!(task, birth);
            match kind {
                WakeKind::WakeupNew => counts[0] += 1,
                WakeKind::Waking => {
                    assert_eq!(target_cpu, target);
                    if index >= initial_records {
                        assert_eq!(record.meta.cpu, source);
                        counts[1] += 1;
                    }
                }
                WakeKind::Wakeup => {
                    assert_eq!(target_cpu, target);
                    if index >= initial_records {
                        counts[2] += 1;
                    }
                }
            }
        }
    }
    assert_eq!(counts, [1, 16, 16]);
    println!(
        "known wakes: new/waking/wakeup={counts:?}, source={source}, target={target}, decoded={}, per_cpu={stats:?}",
        records.len()
    );
    drop(ring);
    drop(bpf);
    drop(original);
    assert_eq!(Affinity::current()?, allowed);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn wake_payload_failures_consume_sequences_and_recover_after_reconfiguration()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut bpf = load_probe(2 * 1024 * 1024)?;
    let mut ring = take_ring(&mut bpf)?;
    let valid = Array::<_, [u64; TASK_OFFSET_COUNT]>::try_from(
        bpf.map(OFFSET_MAP).ok_or("missing offsets")?,
    )?
    .get(&0, 0)?;
    enable(&mut bpf)?;
    let mut records = Vec::new();
    // Fault injection: an overflowing address, then the high word of a kernel pointer as a CPU.
    for (offset, counter) in [
        (u64::MAX, STAT_READ_FAILED),
        (valid[voir_wire::TASK_GROUP_LEADER] + 4, STAT_INVALID_FIELDS),
    ] {
        let mut invalid = valid;
        invalid[TASK_CPU] = offset;
        Array::<_, [u64; TASK_OFFSET_COUNT]>::try_from(
            bpf.map_mut(OFFSET_MAP).ok_or("missing offsets")?,
        )?
        .set(0, &invalid, 0)?;
        let links = attach_all(&mut bpf)?;
        thread::spawn(workload).join().unwrap();
        detach_all(&mut bpf, links)?;
        assert!(counters(&bpf)?.iter().any(|cpu| cpu[counter] > 0));
        records.extend(drain(&mut ring, 30_000)?);
    }
    let failed = counters(&bpf)?;
    assert!(
        !records
            .iter()
            .any(|record| matches!(record.event, Event::Wake { .. }))
    );
    Array::<_, [u64; TASK_OFFSET_COUNT]>::try_from(
        bpf.map_mut(OFFSET_MAP).ok_or("missing offsets")?,
    )?
    .set(0, &valid, 0)?;
    let links = attach_all(&mut bpf)?;
    let (tid, _) = thread::spawn(workload).join().unwrap();
    detach_all(&mut bpf, links)?;
    records.extend(drain(&mut ring, 30_000)?);
    assert!(ring.next().is_none());
    let stats = counters(&bpf)?;
    let mut last = vec![0; stats.len()];
    let mut submitted = vec![0; stats.len()];
    for record in &records {
        let cpu = usize::try_from(record.meta.cpu)?;
        assert!(record.meta.sequence.get() > last[cpu]);
        last[cpu] = record.meta.sequence.get();
        submitted[cpu] += 1;
    }
    for (cpu, stats) in stats.iter().enumerate() {
        assert_eq!(
            stats[STAT_ATTEMPTED],
            stats[STAT_SUBMITTED] + stats[STAT_READ_FAILED] + stats[STAT_INVALID_FIELDS]
        );
        assert_eq!(stats[STAT_SUBMITTED], submitted[cpu]);
        assert_eq!(stats[STAT_IDENTITY_FAILED] + stats[STAT_MAP_FAILED], 0);
        assert!(stats[STAT_ATTEMPTED] >= last[cpu]);
    }
    for (before, after) in failed.iter().zip(&stats) {
        assert_eq!(before[STAT_READ_FAILED], after[STAT_READ_FAILED]);
        assert_eq!(before[STAT_INVALID_FIELDS], after[STAT_INVALID_FIELDS]);
    }
    assert!(
        records.iter().any(
            |record| matches!(record.event, Event::Wake { task, .. } if task_tid(task) == tid)
        )
    );
    println!(
        "wake payload failure/recovery: decoded={}, per_cpu={stats:?}",
        records.len()
    );
    let guards = PerCpuArray::<_, [u64; PER_CPU_STATE_COUNT]>::try_from(
        bpf.map("SCHED_STATS").ok_or("missing stats")?,
    )?
    .get(&0, 0)?;
    assert!(
        guards
            .iter()
            .all(|cpu| cpu[STAT_COUNT..] == [0; GUARD_COUNT])
    );
    drop(ring);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn reentry_is_counted_before_aliasing_stats_and_capture_resumes_when_released()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut bpf = load_probe(2 * 1024 * 1024)?;
    let mut ring = take_ring(&mut bpf)?;
    let cpus = counters(&bpf)?.len();
    let mut initial = [0; PER_CPU_STATE_COUNT];
    initial[STAT_COUNT] = 1;
    PerCpuArray::<_, [u64; PER_CPU_STATE_COUNT]>::try_from(
        bpf.map_mut("SCHED_STATS").ok_or("missing stats")?,
    )?
    .set(0, PerCpuValues::try_from(vec![initial; cpus])?, 0)?;
    enable(&mut bpf)?;
    let links = attach_all(&mut bpf)?;
    thread::spawn(workload).join().unwrap();
    detach_all(&mut bpf, links)?;
    let rejected = PerCpuArray::<_, [u64; PER_CPU_STATE_COUNT]>::try_from(
        bpf.map("SCHED_STATS").ok_or("missing stats")?,
    )?
    .get(&0, 0)?;
    assert!(rejected.iter().all(|cpu| cpu[STAT_COUNT] == 1));
    for kind in 1..=voir_wire::HOOK_COUNT {
        assert!(
            rejected.iter().any(|cpu| cpu[STAT_COUNT + kind] > 0),
            "hook kind {kind} never rejected"
        );
    }
    assert!(
        rejected
            .iter()
            .all(|cpu| cpu[..STAT_COUNT] == [0; STAT_COUNT])
    );
    assert!(ring.next().is_none());
    println!("injected reentry: per_cpu={:?}", *rejected);
    PerCpuArray::<_, [u64; PER_CPU_STATE_COUNT]>::try_from(
        bpf.map_mut("SCHED_STATS").ok_or("missing stats")?,
    )?
    .set(
        0,
        PerCpuValues::try_from(vec![[0; PER_CPU_STATE_COUNT]; cpus])?,
        0,
    )?;
    let links = attach_all(&mut bpf)?;
    thread::spawn(workload).join().unwrap();
    detach_all(&mut bpf, links)?;
    let records = drain(&mut ring, 30_000)?;
    assert_ne!(records.len(), 0);
    assert!(ring.next().is_none());
    check_accounting(&records, &counters(&bpf)?);
    drop(ring);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}
