use std::{
    error::Error,
    num::{NonZeroU64, NonZeroUsize},
    thread,
    time::Duration,
};

use super::SessionCore;
use crate::{
    SessionConfig, Target,
    backend::probe_tests::{descriptors, ring_mappings},
};

fn config() -> Result<SessionConfig, Box<dyn Error>> {
    Ok(
        SessionConfig::new(Target::process(i32::try_from(std::process::id())?)?)
            .with_max_threads(256)?
            .with_retention(Duration::from_secs(60))?,
    )
}

fn open() -> Result<SessionCore, Box<dyn Error>> {
    Ok(SessionCore::open(
        config()?,
        NonZeroU64::new(0xfeed_beef).unwrap(),
    )?)
}

#[test]
fn private_session_core_reconciles_bootstrap_drains_final_health_and_queries_history()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let mut session = open()?;
    let bootstrap = session.bootstrap_info()?.expect("bootstrap was installed");
    assert!(bootstrap.sampled > 0);
    assert!(bootstrap.started_at <= bootstrap.finished_at);

    for _ in 0..8 {
        thread::spawn(|| thread::sleep(Duration::from_millis(2)))
            .join()
            .unwrap();
    }
    session.stop()?;

    let budget = NonZeroUsize::new(1).unwrap();
    let mut consumed = 0;
    let mut intervals = Vec::new();
    let mut finalized = false;
    for _ in 0..16_384 {
        let turn = session.try_drain(0, budget)?;
        assert!(turn.capture.consumed <= budget.get());
        consumed += turn.capture.consumed;
        intervals.extend(turn.intervals);
        finalized = turn.finalized;
        if finalized && !turn.capture.budget_exhausted && !turn.stream_pending {
            break;
        }
    }
    assert!(finalized);
    assert!(consumed > 0);

    let snapshot = session.snapshot(0..u64::MAX)?;
    assert_ne!(intervals, []);
    assert_eq!(
        snapshot
            .iter()
            .filter(|interval| !interval.is_provisional())
            .copied()
            .collect::<Vec<_>>(),
        intervals
    );
    for interval in snapshot {
        assert!(interval.start_ns() < interval.end_ns());
    }
    session.close()?;
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}

#[test]
fn dropping_private_session_core_releases_capture_and_reactor_resources()
-> Result<(), Box<dyn Error>> {
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    drop(open()?);
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    Ok(())
}
