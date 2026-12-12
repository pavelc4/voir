use aya::{Ebpf, maps::PerCpuArray, programs::TracePoint};
use std::{collections::BTreeSet, error::Error, fs, thread, time::Duration};

fn descriptors() -> Result<BTreeSet<String>, Box<dyn Error>> {
    Ok(fs::read_dir("/proc/self/fd")?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()?)
}

#[test]
fn minimum_probe_loads_counts_switches_detaches_and_releases_descriptors()
-> Result<(), Box<dyn Error>> {
    let status = fs::read_to_string("/proc/self/status")?;
    let uid = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .ok_or("missing test UID")?;
    assert_eq!(uid.split_whitespace().nth(2), Some("0"));
    let baseline = descriptors()?;
    let mut bpf = Ebpf::load(super::PROBE_OBJECT)?;
    let program: &mut TracePoint = bpf
        .program_mut("voir_sched_switch")
        .ok_or("missing probe")?
        .try_into()?;
    program.load()?;
    let link = program.attach("sched", "sched_switch")?;
    let counter: PerCpuArray<_, u64> =
        PerCpuArray::try_from(bpf.map("SCHED_SWITCHES").ok_or("missing counter")?)?;
    let before = counter.get(&0, 0)?;
    thread::sleep(Duration::from_millis(20));
    let after = counter.get(&0, 0)?;
    assert!(
        before
            .iter()
            .zip(after.iter())
            .any(|(before, after)| after > before)
    );
    let program: &mut TracePoint = bpf
        .program_mut("voir_sched_switch")
        .ok_or("missing probe")?
        .try_into()?;
    program.detach(link)?;
    let counter: PerCpuArray<_, u64> =
        PerCpuArray::try_from(bpf.map("SCHED_SWITCHES").ok_or("missing counter")?)?;
    let detached = counter.get(&0, 0)?;
    thread::sleep(Duration::from_millis(20));
    assert_eq!(&*detached, &*counter.get(&0, 0)?);
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    Ok(())
}

#[test]
fn dropping_an_attached_probe_detaches_and_failed_attachment_releases_descriptors()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mut bpf = Ebpf::load(super::PROBE_OBJECT)?;
    let program: &mut TracePoint = bpf
        .program_mut("voir_sched_switch")
        .ok_or("missing probe")?
        .try_into()?;
    program.load()?;
    program.attach("sched", "sched_switch")?;
    let counter: PerCpuArray<_, u64> =
        PerCpuArray::try_from(bpf.take_map("SCHED_SWITCHES").ok_or("missing counter")?)?;
    drop(bpf);
    let detached = counter.get(&0, 0)?;
    thread::sleep(Duration::from_millis(20));
    assert_eq!(&*detached, &*counter.get(&0, 0)?);
    drop(counter);
    assert_eq!(descriptors()?, baseline);

    let mut bpf = Ebpf::load(super::PROBE_OBJECT)?;
    let program: &mut TracePoint = bpf
        .program_mut("voir_sched_switch")
        .ok_or("missing probe")?
        .try_into()?;
    program.load()?;
    assert!(
        program
            .attach("voir_missing_category", "voir_missing_event")
            .is_err()
    );
    drop(bpf);
    assert_eq!(descriptors()?, baseline);
    Ok(())
}
