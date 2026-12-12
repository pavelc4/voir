use super::*;
use crate::engine::{identity::registry::Status, stream::Stream};

pub(super) fn check(
    snapshot: &Snapshot,
    records: &[Record],
    health: &Health,
    birth_window: [u64; 2],
) {
    let new_stream = || {
        Stream::new(
            snapshot.process.try_into().unwrap(),
            health.epoch,
            128.try_into().unwrap(),
            health.per_cpu.len().try_into().unwrap(),
            records.len().try_into().unwrap(),
            (records.len() * 2).try_into().unwrap(),
            NonZeroU64::MAX,
        )
        .unwrap()
    };
    let mut stream = new_stream();
    let mut reference = new_stream();
    for &record in records {
        stream.observe(record).unwrap();
        reference.observe(record).unwrap();
    }
    let tick_ns = (birth_window[1] - birth_window[0]).try_into().unwrap();
    stream.bootstrap(snapshot, tick_ns).unwrap();
    let info = stream.bootstrap_info().unwrap().unwrap();
    assert_eq!(
        (info.started_at, info.finished_at),
        (snapshot.started_at, snapshot.finished_at)
    );
    assert_eq!(
        (info.sampled, info.vanished),
        (snapshot.threads.len(), snapshot.vanished)
    );
    for entry in stream.registry().entries().unwrap() {
        assert_eq!(entry.status, Status::Candidate);
        assert!(
            stream
                .registry()
                .open_interval(entry.tid, u64::MAX)
                .unwrap()
                .is_none()
        );
    }
    stream.finish(health).unwrap();
    reference.finish(health).unwrap();
    let mut intervals = 0;
    loop {
        let output = stream.next().unwrap();
        assert_eq!(output, reference.next().unwrap());
        let Some(output) = output else { break };
        intervals += output.into_iter().flatten().count();
    }
    assert!(intervals > 0);
    assert!(
        stream
            .history()
            .unwrap()
            .iter(0..u64::MAX)
            .eq(reference.history().unwrap().iter(0..u64::MAX))
    );
    let mut matching = 0;
    let mut candidates = 0;
    let entries: Vec<_> = stream.registry().entries().unwrap().collect();
    for entry in &entries {
        if let Some(sample) = entry.sample {
            let raw = snapshot
                .threads
                .iter()
                .find(|thread| thread.tid == entry.tid.get())
                .unwrap();
            assert_eq!(sample, raw.birth_sample(tick_ns).unwrap());
            if let Status::Active { sample_match, .. } = entry.status {
                assert_eq!(sample_match, Some(true));
                matching += 1;
            }
        }
        candidates += usize::from(entry.status == Status::Candidate);
    }
    assert!(matching > 0);
    for sampled in &snapshot.threads {
        assert!(entries.iter().any(|entry| entry.tid.get() == sampled.tid));
    }
    stream.restart().unwrap();
    assert_eq!(stream.bootstrap_info().unwrap(), None);
    assert_eq!(stream.registry().entries().unwrap().len(), 0);
    println!(
        "bootstrap reconciliation: sampled={}, vanished={}, records={}, intervals={intervals}, active_matches={matching}, candidates={candidates}, event_output=unchanged, final_health=ok, restart=empty",
        info.sampled,
        info.vanished,
        records.len(),
    );
}
