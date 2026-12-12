use super::*;
use crate::observation::{Event, TaskIdentity, WakeKind};

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

pub(super) fn fixture(kind: u16) -> Vec<u8> {
    let size = match kind {
        1 => 80_u16,
        2..=4 => 64,
        5 => 72,
        6 => 56,
        _ => panic!("unknown fixture kind"),
    };
    let mut bytes = vec![0; usize::from(size)];
    put16(&mut bytes, 0, 1);
    put16(&mut bytes, 2, size);
    put16(&mut bytes, 4, kind);
    put64(&mut bytes, 8, 0x0102_0304_0506_0708);
    put64(&mut bytes, 16, 0x1112_1314_1516_1718);
    put64(&mut bytes, 24, 0x2122_2324_2526_2728);
    put32(&mut bytes, 32, 3);
    put32(&mut bytes, 40, 41);
    put32(&mut bytes, 44, 40);
    put64(&mut bytes, 48, 123_456);
    match kind {
        1 | 5 => {
            put32(&mut bytes, 56, 43);
            if kind == 1 {
                put32(&mut bytes, 60, 40);
                put64(&mut bytes, 64, 543_210);
                put64(&mut bytes, 72, 0x100);
            }
        }
        2..=4 => put32(&mut bytes, 56, 7),
        _ => {}
    }
    bytes
}

#[test]
fn switch_preserves_source_clock_cpu_sequences_and_task_identity() {
    let record = decode(&fixture(1)).unwrap();
    assert_eq!(record.meta.ktime_ns, 0x0102_0304_0506_0708);
    assert_eq!(record.meta.sequence.get(), 0x1112_1314_1516_1718);
    assert_eq!(record.meta.session_epoch.get(), 0x2122_2324_2526_2728);
    assert_eq!(record.meta.cpu, 3);
    let Event::Switch {
        prev,
        next,
        prev_state,
    } = record.event
    else {
        panic!("expected a switch");
    };
    assert_eq!(prev_state, 0x100);
    assert_eq!(
        prev,
        TaskIdentity::Thread {
            tid: 41.try_into().unwrap(),
            tgid: Some(40.try_into().unwrap()),
            start_boottime_ns: Some(123_456.try_into().unwrap()),
        }
    );
    assert_eq!(
        next,
        TaskIdentity::Thread {
            tid: 43.try_into().unwrap(),
            tgid: Some(40.try_into().unwrap()),
            start_boottime_ns: Some(543_210.try_into().unwrap()),
        }
    );
}

#[test]
fn wakeup_kinds_preserve_target_cpu_separately_from_source_cpu() {
    for (kind, expected) in [
        (2, WakeKind::Wakeup),
        (3, WakeKind::WakeupNew),
        (4, WakeKind::Waking),
    ] {
        let record = decode(&fixture(kind)).unwrap();
        assert_eq!(record.meta.cpu, 3);
        assert!(
            matches!(record.event, Event::Wake { kind, target_cpu: 7, .. } if kind == expected)
        );
    }
}

#[test]
fn lifecycle_records_keep_unverified_child_metadata_unknown() {
    let fork = decode(&fixture(5)).unwrap();
    assert!(matches!(fork.event, Event::Fork {
        child: TaskIdentity::Thread { tid, tgid: None, start_boottime_ns: None }, ..
    } if tid.get() == 43));
    assert!(
        matches!(decode(&fixture(6)).unwrap().event, Event::Exit { task: TaskIdentity::Thread { tid, .. } } if tid.get() == 41)
    );
}

#[test]
fn partial_identity_is_preserved_without_defaulting_unknown_to_known() {
    let mut bytes = fixture(6);
    put32(&mut bytes, 44, 0);
    assert!(matches!(decode(&bytes).unwrap().event, Event::Exit {
        task: TaskIdentity::Thread { tgid: None, start_boottime_ns: Some(start), .. }
    } if start.get() == 123_456));
    put64(&mut bytes, 48, 0);
    assert!(matches!(
        decode(&bytes).unwrap().event,
        Event::Exit {
            task: TaskIdentity::Thread {
                tgid: None,
                start_boottime_ns: None,
                ..
            }
        }
    ));
}

#[test]
fn idle_identity_is_scoped_to_the_source_cpu_and_only_allowed_in_switches() {
    let mut bytes = fixture(1);
    bytes[40..56].fill(0);
    assert!(matches!(
        decode(&bytes).unwrap().event,
        Event::Switch {
            prev: TaskIdentity::Idle { cpu: 3 },
            ..
        }
    ));
    put32(&mut bytes, 32, 5);
    assert!(matches!(
        decode(&bytes).unwrap().event,
        Event::Switch {
            prev: TaskIdentity::Idle { cpu: 5 },
            ..
        }
    ));
    put32(&mut bytes, 44, 1);
    assert!(decode(&bytes).is_err());
    for kind in 2..=6 {
        let mut bytes = fixture(kind);
        bytes[40..56].fill(0);
        assert!(decode(&bytes).is_err(), "kind {kind} cannot target idle");
    }
}

#[test]
fn every_truncated_record_and_trailing_data_is_rejected() {
    for kind in 1..=6 {
        let mut bytes = fixture(kind);
        for len in 0..bytes.len() {
            assert!(
                matches!(decode(&bytes[..len]), Err(DecodeError::Length { .. })),
                "kind {kind}, length {len}"
            );
        }
        bytes.push(0);
        assert!(matches!(decode(&bytes), Err(DecodeError::Length { .. })));
    }
}

#[test]
fn header_version_kind_size_flags_and_reserved_values_are_checked() {
    for (offset, value) in [
        (0, 0),
        (0, 2),
        (2, 0),
        (2, 64),
        (4, 0),
        (4, 7),
        (4, u16::MAX),
        (6, 1),
        (6, u16::MAX),
    ] {
        let mut bytes = fixture(1);
        put16(&mut bytes, offset, value);
        assert!(decode(&bytes).is_err(), "offset {offset}, value {value}");
    }
    let mut bytes = fixture(1);
    put32(&mut bytes, 36, 1);
    assert!(decode(&bytes).is_err());
}

#[test]
fn invalid_numeric_metadata_and_payload_fields_are_rejected() {
    for offset in [16, 24] {
        let mut bytes = fixture(1);
        put64(&mut bytes, offset, 0);
        assert!(decode(&bytes).is_err());
    }
    for offset in [32, 40, 44, 56, 60] {
        let mut bytes = fixture(1);
        put32(&mut bytes, offset, u32::MAX);
        assert!(decode(&bytes).is_err());
    }
    let mut bytes = fixture(1);
    put64(&mut bytes, 72, 0x200);
    assert!(decode(&bytes).is_err());
    for (offset, value) in [(56, u32::MAX), (60, 1)] {
        let mut bytes = fixture(2);
        put32(&mut bytes, offset, value);
        assert!(decode(&bytes).is_err());
    }
}

#[test]
fn preemption_cannot_also_encode_a_sleeping_state() {
    let mut bytes = fixture(1);
    for state in [0x101, 0x102, 0x1ff] {
        put64(&mut bytes, 72, state);
        assert!(decode(&bytes).is_err());
    }
    for state in [0, 1, 2, 0x80, 0xff, 0x100] {
        put64(&mut bytes, 72, state);
        assert!(
            matches!(decode(&bytes).unwrap().event, Event::Switch { prev_state, .. } if prev_state == state)
        );
    }
}

#[test]
fn maximum_wire_values_are_preserved_without_narrowing() {
    let mut bytes = fixture(6);
    for offset in [8, 16, 24, 48] {
        put64(&mut bytes, offset, u64::MAX);
    }
    for offset in [32, 40, 44] {
        put32(&mut bytes, offset, 0x7fff_ffff);
    }
    let record = decode(&bytes).unwrap();
    assert_eq!(record.meta.ktime_ns, u64::MAX);
    assert_eq!(record.meta.sequence.get(), u64::MAX);
    assert_eq!(record.meta.session_epoch.get(), u64::MAX);
    assert_eq!(record.meta.cpu, 0x7fff_ffff);
    assert!(matches!(record.event, Event::Exit {
        task: TaskIdentity::Thread { tid, tgid: Some(process), start_boottime_ns: Some(start) }
    } if tid.get() == 0x7fff_ffff && process.get() == 0x7fff_ffff && start.get() == u64::MAX));
}

#[test]
fn a_zero_monotonic_timestamp_is_a_valid_clock_value() {
    let mut bytes = fixture(1);
    put64(&mut bytes, 8, 0);
    assert_eq!(decode(&bytes).unwrap().meta.ktime_ns, 0);
}

#[test]
fn valid_records_decode_equally_from_unaligned_slices() {
    for kind in 1..=6 {
        let bytes = fixture(kind);
        for offset in 1..=7 {
            let mut unaligned = vec![0; offset];
            unaligned.extend_from_slice(&bytes);
            assert_eq!(decode(&unaligned[offset..]), decode(&bytes));
        }
    }
}

#[test]
fn bounded_mutation_smoke_preserves_alignment_independence_without_panics() {
    for kind in 1..=6 {
        let original = fixture(kind);
        let mut bytes = original.clone();
        let mut unaligned = vec![0; bytes.len() + 1];
        for index in 0..bytes.len() {
            for value in 0..=u8::MAX {
                bytes[index] = value;
                unaligned[1..].copy_from_slice(&bytes);
                assert_eq!(decode(&bytes), decode(&unaligned[1..]));
            }
            bytes[index] = original[index];
        }
    }
}

#[test]
fn seeded_random_smoke_rejects_arbitrary_lengths_without_panicking() {
    let mut state = 0x05ee_da11_u64;
    let mut bytes = [0; 128];
    for round in 0..20_000 {
        for byte in &mut bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state.to_le_bytes()[0];
        }
        let len = round % (bytes.len() + 1);
        let _ = decode(&bytes[..len]);
    }
}

#[test]
fn errors_identify_the_rejected_operation_or_field() {
    let mut bytes = fixture(1);
    put16(&mut bytes, 0, 9);
    let error = decode(&bytes).unwrap_err();
    assert_eq!(error, DecodeError::Version(9));
    assert_eq!(error.to_string(), "unsupported wire version 9");
    assert!(std::error::Error::source(&error).is_none());
}
