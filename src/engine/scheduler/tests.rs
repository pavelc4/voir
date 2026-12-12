use super::*;
use crate::observation::Meta;

pub(super) fn task(tid: u32) -> TaskIdentity {
    TaskIdentity::Thread {
        tid: tid.try_into().unwrap(),
        tgid: Some(42.try_into().unwrap()),
        start_boottime_ns: Some((1000 + u64::from(tid)).try_into().unwrap()),
    }
}

pub(super) fn scheduler() -> Scheduler {
    Scheduler::new(task(42), 7.try_into().unwrap(), 0).unwrap()
}

pub(super) fn record(time: u64, cpu: u32, event: Event) -> Record {
    Record {
        meta: Meta {
            ktime_ns: time,
            sequence: 1.try_into().unwrap(),
            session_epoch: 7.try_into().unwrap(),
            cpu,
        },
        event,
    }
}

pub(super) fn wake(time: u64, cpu: u32, target_cpu: u32, kind: WakeKind) -> Record {
    record(
        time,
        cpu,
        Event::Wake {
            task: task(42),
            target_cpu,
            kind,
        },
    )
}

pub(super) fn switch(time: u64, cpu: u32, incoming: bool, prev_state: u64) -> Record {
    let idle = TaskIdentity::Idle { cpu };
    record(
        time,
        cpu,
        Event::Switch {
            prev: if incoming { idle } else { task(42) },
            next: if incoming { task(42) } else { idle },
            prev_state,
        },
    )
}

fn interval(start_ns: u64, end_ns: u64, state: State, provisional: bool) -> Interval {
    Interval {
        start_ns,
        end_ns,
        state,
        provisional,
    }
}

fn replay(records: &[Record], end_ns: u64) -> Vec<Interval> {
    let mut reducer = scheduler();
    let mut intervals: Vec<_> = records
        .iter()
        .filter_map(|&record| reducer.observe(record).unwrap())
        .collect();
    intervals.extend(reducer.open_interval(end_ns).unwrap());
    let mut boundary = 0;
    for entry in &intervals {
        assert_eq!(entry.start_ns, boundary);
        assert!(entry.start_ns < entry.end_ns);
        boundary = entry.end_ns;
    }
    intervals
}

#[test]
fn wakeup_switch_in_and_sleep_partition_unknown_and_observed_time() {
    assert_eq!(
        replay(
            &[
                wake(10, 1, 3, WakeKind::Wakeup),
                switch(20, 3, true, 0),
                switch(35, 3, false, 1),
                wake(50, 2, 0, WakeKind::Wakeup),
                switch(60, 0, true, 0),
            ],
            70,
        ),
        [
            interval(0, 10, State::Unknown, false),
            interval(10, 20, State::Runnable, false),
            interval(20, 35, State::Scheduled { cpu: 3 }, false),
            interval(
                35,
                50,
                State::SleepingOrBlocked { reported_state: 1 },
                false
            ),
            interval(50, 60, State::Runnable, false),
            interval(60, 70, State::Scheduled { cpu: 0 }, true),
        ]
    );
}

#[test]
fn preemption_and_yield_start_runnable_wait_without_a_wakeup() {
    for prev_state in [0, voir_wire::SWITCH_PREEMPTED] {
        assert_eq!(
            replay(
                &[
                    switch(10, 0, true, 0),
                    switch(20, 0, false, prev_state),
                    switch(50, 2, true, 0),
                ],
                60,
            ),
            [
                interval(0, 10, State::Unknown, false),
                interval(10, 20, State::Scheduled { cpu: 0 }, false),
                interval(20, 50, State::Runnable, false),
                interval(50, 60, State::Scheduled { cpu: 2 }, true),
            ]
        );
    }
}

#[test]
fn repeated_wakeups_and_cpu_placement_changes_preserve_the_runnable_start() {
    let records = [
        wake(10, 0, 1, WakeKind::Waking),
        wake(20, 0, 2, WakeKind::WakeupNew),
        wake(30, 1, 3, WakeKind::Wakeup),
        wake(40, 2, 4, WakeKind::WakeupNew),
        switch(50, 5, true, 0),
        wake(55, 3, 1, WakeKind::Wakeup),
        wake(56, 2, 3, WakeKind::Waking),
        switch(60, 5, false, 2),
        wake(65, 0, 1, WakeKind::Waking),
    ];
    assert_eq!(
        replay(&records, 70),
        [
            interval(0, 20, State::Unknown, false),
            interval(20, 50, State::Runnable, false),
            interval(50, 60, State::Scheduled { cpu: 5 }, false),
            interval(60, 70, State::SleepingOrBlocked { reported_state: 2 }, true),
        ]
    );
}

#[test]
fn first_switch_out_does_not_backfill_scheduled_time() {
    for (reported_state, expected) in [
        (0, State::Runnable),
        (voir_wire::SWITCH_PREEMPTED, State::Runnable),
        (1, State::SleepingOrBlocked { reported_state: 1 }),
        (2, State::SleepingOrBlocked { reported_state: 2 }),
        (
            0x80,
            State::SleepingOrBlocked {
                reported_state: 0x80,
            },
        ),
        (4, State::StoppedOrOther { reported_state: 4 }),
        (8, State::StoppedOrOther { reported_state: 8 }),
        (
            0x10,
            State::StoppedOrOther {
                reported_state: 0x10,
            },
        ),
        (
            0x20,
            State::StoppedOrOther {
                reported_state: 0x20,
            },
        ),
        (
            0x40,
            State::StoppedOrOther {
                reported_state: 0x40,
            },
        ),
        (
            0xff,
            State::StoppedOrOther {
                reported_state: 0xff,
            },
        ),
    ] {
        assert_eq!(
            replay(&[switch(10, 3, false, reported_state)], 20),
            [
                interval(0, 10, State::Unknown, false),
                interval(10, 20, expected, true),
            ]
        );
    }
}

#[test]
fn empty_streams_and_unrelated_tasks_do_not_establish_state() {
    let intervals = replay(
        &[
            record(
                5,
                1,
                Event::Wake {
                    task: task(43),
                    target_cpu: 2,
                    kind: WakeKind::Wakeup,
                },
            ),
            record(
                10,
                1,
                Event::Fork {
                    parent: task(42),
                    child: task(43),
                },
            ),
            record(15, 1, Event::Exit { task: task(43) }),
            record(
                20,
                2,
                Event::Switch {
                    prev: task(44),
                    next: task(43),
                    prev_state: 1,
                },
            ),
        ],
        30,
    );
    assert_eq!(intervals, [interval(0, 30, State::Unknown, true)]);
    assert_eq!(replay(&[], 30), intervals);
    assert_eq!(replay(&[], 0), []);
}

#[test]
fn query_windows_clip_without_mutating_the_open_state() {
    let records = [
        wake(10, 1, 2, WakeKind::Wakeup),
        switch(20, 2, true, 0),
        switch(40, 2, false, 1),
    ];
    let intervals = replay(&records, 60);
    for start in 0..=60 {
        for end in start..=60 {
            let clipped: Vec<_> = intervals
                .iter()
                .filter_map(|entry| entry.clip(start..end))
                .collect();
            let mut boundary = start;
            let mut total = 0;
            for entry in clipped {
                assert_eq!(entry.start_ns, boundary);
                assert!(entry.end_ns <= end);
                boundary = entry.end_ns;
                total += entry.end_ns - entry.start_ns;
            }
            assert_eq!(boundary, end);
            assert_eq!(total, end - start);
        }
    }
    let mut reducer = scheduler();
    for event in records {
        reducer.observe(event).unwrap();
    }
    assert_eq!(
        reducer.open_interval(50).unwrap().unwrap().clip(45..55),
        Some(interval(
            45,
            50,
            State::SleepingOrBlocked { reported_state: 1 },
            true
        ))
    );
    assert_eq!(
        reducer.open_interval(60).unwrap(),
        intervals.last().copied()
    );
    assert!(intervals[1].clip(Range { start: 20, end: 10 }).is_none());
    assert!(intervals[1].clip(60..70).is_none());
}

#[test]
fn equal_timestamps_keep_event_order_without_zero_length_intervals() {
    assert_eq!(
        replay(
            &[
                wake(0, 1, 2, WakeKind::Wakeup),
                switch(0, 2, true, 0),
                switch(10, 2, false, 0),
                switch(10, 3, true, 0)
            ],
            20
        ),
        [
            interval(0, 10, State::Scheduled { cpu: 2 }, false),
            interval(10, 20, State::Scheduled { cpu: 3 }, true)
        ]
    );
}

#[test]
fn exit_ends_this_lifetime_without_extending_state_to_later_records() {
    let mut reducer = scheduler();
    reducer.observe(switch(10, 1, true, 0)).unwrap();
    assert_eq!(
        reducer
            .observe(record(20, 1, Event::Exit { task: task(42) }))
            .unwrap(),
        Some(interval(10, 20, State::Scheduled { cpu: 1 }, false))
    );
    assert!(reducer.open_interval(30).unwrap().is_none());
    assert!(
        reducer
            .observe(switch(25, 1, false, 0x10))
            .unwrap()
            .is_none()
    );
    assert!(reducer.open_interval(40).unwrap().is_none());
}

#[test]
fn contradictory_switches_invalidate_observation_instead_of_extending_history() {
    let cases = [
        vec![switch(10, 0, true, 0), switch(20, 1, true, 0)],
        vec![switch(10, 0, true, 0), switch(20, 1, false, 0)],
        vec![wake(10, 0, 1, WakeKind::Wakeup), switch(20, 1, false, 0)],
        vec![switch(10, 0, false, 1), switch(20, 0, true, 0)],
        vec![
            switch(10, 0, true, 0),
            record(
                20,
                0,
                Event::Switch {
                    prev: task(43),
                    next: task(44),
                    prev_state: 0,
                },
            ),
        ],
        vec![record(
            10,
            0,
            Event::Switch {
                prev: task(42),
                next: task(42),
                prev_state: 0,
            },
        )],
    ];
    for events in cases {
        let mut reducer = scheduler();
        for &event in &events[..events.len() - 1] {
            reducer.observe(event).unwrap();
        }
        assert_eq!(
            reducer.observe(*events.last().unwrap()),
            Err(Error::InconsistentSwitch)
        );
        assert_eq!(reducer.open_interval(30), Err(Error::Invalidated));
        assert_eq!(
            reducer.observe(switch(40, 0, true, 0)),
            Err(Error::Invalidated)
        );
    }
}

#[test]
fn incomplete_or_reused_identities_and_old_epochs_cannot_join_history() {
    for identity in [
        TaskIdentity::Idle { cpu: 0 },
        TaskIdentity::Thread {
            tid: 42.try_into().unwrap(),
            tgid: None,
            start_boottime_ns: None,
        },
    ] {
        assert!(matches!(
            Scheduler::new(identity, 7.try_into().unwrap(), 0),
            Err(Error::UnverifiedTask)
        ));
    }
    for identity in [
        TaskIdentity::Thread {
            tid: 42.try_into().unwrap(),
            tgid: None,
            start_boottime_ns: None,
        },
        TaskIdentity::Thread {
            tid: 42.try_into().unwrap(),
            tgid: Some(43.try_into().unwrap()),
            start_boottime_ns: Some(1042.try_into().unwrap()),
        },
        TaskIdentity::Thread {
            tid: 42.try_into().unwrap(),
            tgid: Some(42.try_into().unwrap()),
            start_boottime_ns: Some(2042.try_into().unwrap()),
        },
    ] {
        let mut reducer = scheduler();
        assert_eq!(
            reducer.observe(record(
                10,
                0,
                Event::Wake {
                    task: identity,
                    target_cpu: 1,
                    kind: WakeKind::Wakeup
                }
            )),
            Err(Error::Identity)
        );
        assert_eq!(reducer.open_interval(20), Err(Error::Invalidated));
    }
    let mut event = switch(10, 1, true, 0);
    event.meta.session_epoch = 6.try_into().unwrap();
    assert_eq!(
        scheduler().observe(event),
        Err(Error::Epoch {
            expected: 7,
            actual: 6
        })
    );
}

#[test]
fn backwards_records_are_rejected_and_timestamp_extremes_do_not_overflow() {
    let mut reducer = scheduler();
    reducer.observe(switch(20, 0, true, 0)).unwrap();
    assert_eq!(
        reducer.open_interval(19),
        Err(Error::OutOfOrder {
            last_ns: 20,
            actual_ns: 19
        })
    );
    assert!(reducer.open_interval(21).is_ok());
    assert_eq!(
        reducer.observe(wake(19, 1, 0, WakeKind::Wakeup)),
        Err(Error::OutOfOrder {
            last_ns: 20,
            actual_ns: 19
        })
    );
    assert_eq!(reducer.open_interval(30), Err(Error::Invalidated));
    let mut reducer = Scheduler::new(task(42), 7.try_into().unwrap(), u64::MAX - 2).unwrap();
    assert_eq!(
        reducer.observe(switch(u64::MAX - 1, 0, true, 0)).unwrap(),
        Some(interval(u64::MAX - 2, u64::MAX - 1, State::Unknown, false))
    );
    assert_eq!(
        reducer.open_interval(u64::MAX).unwrap(),
        Some(interval(
            u64::MAX - 1,
            u64::MAX,
            State::Scheduled { cpu: 0 },
            true
        ))
    );
}

#[test]
fn production_decoder_records_follow_the_same_scheduler_path() {
    let mut bytes = [0_u8; 80];
    bytes[0..2].copy_from_slice(&voir_wire::VERSION.to_le_bytes());
    bytes[2..4].copy_from_slice(&voir_wire::SWITCH_SIZE.to_le_bytes());
    bytes[4..6].copy_from_slice(&voir_wire::KIND_SWITCH.to_le_bytes());
    bytes[24..32].copy_from_slice(&7_u64.to_le_bytes());
    bytes[32..36].copy_from_slice(&3_u32.to_le_bytes());
    let mut reducer = scheduler();
    let mut intervals = Vec::new();
    for (sequence, (time, prev, next, state)) in [
        (10_u64, 0_u32, 42_u32, 0_u64),
        (20, 42, 0, voir_wire::SWITCH_PREEMPTED),
        (50, 0, 42, 0),
        (60, 42, 0, 2),
    ]
    .into_iter()
    .enumerate()
    {
        bytes[8..16].copy_from_slice(&time.to_le_bytes());
        bytes[16..24].copy_from_slice(&(u64::try_from(sequence).unwrap() + 1).to_le_bytes());
        for (offset, tid) in [(40, prev), (56, next)] {
            bytes[offset..offset + 4].copy_from_slice(&tid.to_le_bytes());
            bytes[offset + 4..offset + 8].copy_from_slice(&tid.to_le_bytes());
            bytes[offset + 8..offset + 16]
                .copy_from_slice(&(if tid == 0 { 0_u64 } else { 1042 }).to_le_bytes());
        }
        bytes[72..80].copy_from_slice(&state.to_le_bytes());
        let record = crate::backend::decoder::decode(&bytes).unwrap();
        intervals.extend(reducer.observe(record).unwrap());
    }
    intervals.extend(reducer.open_interval(70).unwrap());
    assert_eq!(
        intervals,
        [
            interval(0, 10, State::Unknown, false),
            interval(10, 20, State::Scheduled { cpu: 3 }, false),
            interval(20, 50, State::Runnable, false),
            interval(50, 60, State::Scheduled { cpu: 3 }, false),
            interval(60, 70, State::SleepingOrBlocked { reported_state: 2 }, true),
        ]
    );
}
