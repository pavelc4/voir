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

#[test]
fn slow_reader_exposes_loss_then_repeated_live_sessions_recover() -> Result<(), Box<dyn Error>> {
    use crate::{Integrity, Session};
    let baseline = descriptors()?;
    let mappings = ring_mappings()?;
    let budget = NonZeroUsize::new(16).unwrap();
    let mut session = Session::open(config()?.with_ring_buffer_bytes(4096)?)?;
    for _ in 0..96 {
        thread::sleep(Duration::from_millis(1));
    }
    session.stop()?;
    let health = session.quality()?;
    assert!(health.ring_losses > 0);
    assert_eq!(health.attempted, health.submitted + health.ring_losses);
    let mut failed = false;
    for _ in 0..128 {
        if session.poll_live(Duration::ZERO, budget).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed);
    assert_eq!(session.quality()?.integrity, Integrity::Invalid);
    assert!(session.snapshot_with_quality(0..u64::MAX).is_err());
    session.close()?;
    assert_eq!(descriptors()?, baseline);
    assert_eq!(ring_mappings()?, mappings);
    println!("slow reader: {health:?}, cleanup=ok");

    for cycle in 0..3 {
        let mut session = Session::open(config()?.with_retention(Duration::from_millis(50))?)?;
        let mut delivered = 0;
        let mut reduced = 0;
        for _ in 0..64 {
            thread::sleep(Duration::from_millis(2));
            let turn = session.poll_live(Duration::from_millis(5), budget)?;
            assert!(turn.records_consumed() <= budget.get());
            assert!(turn.events().len() <= budget.get());
            delivered += turn.records_delivered();
            reduced += turn.events().len();
        }
        assert!(reduced > 64);
        let live = session.snapshot_with_quality(0..u64::MAX)?;
        assert_eq!(live.quality.integrity, Integrity::Live);
        assert_ne!(live.intervals, []);
        assert!(
            live.intervals
                .iter()
                .all(|i| i.start_ns() >= live.retained_from_ns)
        );
        session.stop()?;
        for _ in 0..1024 {
            let turn = session.poll_live(Duration::ZERO, budget)?;
            delivered += turn.records_delivered();
            reduced += turn.events().len();
            if turn.finalized() && !turn.stream_pending() {
                break;
            }
        }
        let quality = session.quality()?;
        assert_eq!(quality.integrity, Integrity::Finalized);
        assert_eq!(quality.ring_losses, 0);
        assert_eq!(quality.attempted, u64::try_from(delivered)?);
        assert_eq!(delivered, reduced);
        if cycle == 1 {
            drop(session);
        } else {
            session.close()?;
        }
        assert_eq!(descriptors()?, baseline);
        assert_eq!(ring_mappings()?, mappings);
        println!(
            "live recovery: cycle={cycle}, delivered={delivered}, reduced={reduced}, cleanup=ok"
        );
    }
    Ok(())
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
