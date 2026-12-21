//! Internal version-one scheduler transport. This is not Voir's public API.
//!
//! Scalars are little-endian. These `repr(C)` types contain only integers and
//! explicit reserved storage, with no implicit padding on supported little-endian 64-bit
//! targets. Producers must initialize every field; consumers validate bytes
//! before constructing domain values. `flags` and reserved fields are zero in v1.
//!
//! `ktime_ns` uses kernel monotonic time (excluding suspend). Task start times
//! use boot time (including suspend) and serve only as identity metadata; never
//! subtract them from event timestamps. Missing TGID/start metadata is encoded
//! as zero and must remain unverified. Idle TID zero is meaningful only per CPU.

#![no_std]
#![forbid(unsafe_code)]

pub const VERSION: u16 = 1;
pub const HEADER_SIZE: u16 = 40;
pub const SWITCH_SIZE: u16 = 80;
pub const WAKE_SIZE: u16 = 64;
pub const FORK_SIZE: u16 = 72;
pub const EXIT_SIZE: u16 = 56;

pub const KIND_SWITCH: u16 = 1;
pub const KIND_WAKEUP: u16 = 2;
pub const KIND_WAKEUP_NEW: u16 = 3;
pub const KIND_WAKING: u16 = 4;
pub const KIND_FORK: u16 = 5;
pub const KIND_EXIT: u16 = 6;

/// Canonical reported scheduler state bits accepted by version one.
pub const SWITCH_STATE_MASK: u64 = 0x1ff;
/// The preemption marker, exclusive of all other reported state bits.
pub const SWITCH_PREEMPTED: u64 = 0x100;

/// Offsets for the `sched_switch` adapter; validate the tracefs format before use.
pub const SWITCH_PREV_TID_OFFSET: usize = 24;
pub const SWITCH_PREV_STATE_OFFSET: usize = 32;
pub const SWITCH_NEXT_TID_OFFSET: usize = 56;

/// Indices in the per-CPU `SCHED_STATS` array; attempted is also the sequence.
pub const STAT_ATTEMPTED: usize = 0;
pub const STAT_SUBMITTED: usize = 1;
pub const STAT_RESERVATION_FAILED: usize = 2;
pub const STAT_READ_FAILED: usize = 3;
pub const STAT_INVALID_FIELDS: usize = 4;
/// Health counters before target selection; these do not consume record sequences.
pub const STAT_IDENTITY_FAILED: usize = 5;
pub const STAT_MAP_FAILED: usize = 6;
pub const STAT_FILTERED: usize = 7;
pub const STAT_COUNT: usize = 8;

/// Guard slots stored after the stats counters in the per-CPU `SCHED_STATS` array.
/// Slot zero holds the active hook kind (zero when idle), then rejections by incoming kind.
pub const HOOK_COUNT: usize = KIND_EXIT as usize;
/// Rejected wake counts by enclosing kind, indexed by `kind - 1` in each group.
pub const GUARD_WAKE_TARGET: usize = 1 + HOOK_COUNT;
pub const GUARD_WAKE_OTHER: usize = GUARD_WAKE_TARGET + HOOK_COUNT;
pub const GUARD_WAKE_UNKNOWN: usize = GUARD_WAKE_OTHER + HOOK_COUNT;
/// `sched_waking` uses its own slots so it cannot alias an interrupted `sched_wakeup`.
pub const GUARD_WAKE_STRIDE: usize = 3 * HOOK_COUNT;
pub const GUARD_COUNT: usize = GUARD_WAKE_TARGET + 2 * GUARD_WAKE_STRIDE;
/// Combined per-CPU `SCHED_STATS` layout: stats counters followed by guard slots.
pub const PER_CPU_STATE_COUNT: usize = STAT_COUNT + GUARD_COUNT;

/// Loader-validated `task_struct` offsets in the `.data.offsets` section.
pub const TASK_PID: usize = 0;
pub const TASK_TGID: usize = 1;
pub const TASK_START: usize = 2;
pub const TASK_GROUP_LEADER: usize = 3;
pub const TASK_EXIT_STATE: usize = 4;
pub const TASK_CPU: usize = 5;
pub const TASK_OFFSET_COUNT: usize = 6;

/// Linux 6.6 scheduler reporting, gated by the verified adapter and raw prototype.
#[must_use]
pub fn reported_switch_state(preempt: u64, state: u32, exit_state: u32) -> Option<u64> {
    if preempt > 1 {
        return None;
    }
    if preempt == 1 {
        return Some(SWITCH_PREEMPTED);
    }
    let mut reported = (state | exit_state) & 0x7f;
    if state & 0x402 == 0x402 {
        reported = 0x80;
    }
    if state & 0x1000 != 0 {
        reported = 2;
    }
    for bit in [0x80, 0x40, 0x20, 0x10, 8, 4, 2, 1] {
        if reported & bit != 0 {
            return Some(u64::from(bit));
        }
    }
    Some(0)
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub version: u16,
    pub size: u16,
    pub kind: u16,
    pub flags: u16,
    pub ktime_ns: u64,
    /// Per-source-CPU attempt sequence, starting at one before delivery.
    pub sequence: u64,
    /// Nonzero identifier chosen for one observation session.
    pub session_epoch: u64,
    pub cpu: u32,
    pub reserved: u32,
}

impl Header {
    #[must_use]
    pub const fn new(
        kind: u16,
        size: u16,
        ktime_ns: u64,
        sequence: u64,
        session_epoch: u64,
        cpu: u32,
    ) -> Self {
        Self {
            version: VERSION,
            size,
            kind,
            flags: 0,
            ktime_ns,
            sequence,
            session_epoch,
            cpu,
            reserved: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Task {
    pub tid: u32,
    pub tgid: u32,
    pub start_boottime_ns: u64,
}

impl Task {
    /// Records a TID without inventing process or lifetime metadata.
    #[must_use]
    pub const fn unverified(tid: u32) -> Self {
        Self {
            tid,
            tgid: 0,
            start_boottime_ns: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SwitchRecord {
    pub header: Header,
    pub prev: Task,
    pub next: Task,
    pub prev_state: u64,
}

impl SwitchRecord {
    /// Rejects invalid signed TIDs and state bits without inventing task metadata.
    #[must_use]
    pub fn from_tracepoint(header: Header, prev: i32, next: i32, prev_state: u64) -> Option<Self> {
        if prev_state & !SWITCH_STATE_MASK != 0
            || (prev_state & SWITCH_PREEMPTED != 0 && prev_state != SWITCH_PREEMPTED)
        {
            return None;
        }
        Some(Self {
            header,
            prev: Task::unverified(prev.try_into().ok()?),
            next: Task::unverified(next.try_into().ok()?),
            prev_state,
        })
    }
}

/// Payload shared by wakeup, wakeup-new, and waking; kind preserves semantics.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WakeRecord {
    pub header: Header,
    pub task: Task,
    /// `task_cpu` at this hook, independent of the header's probe/source CPU.
    /// Waking precedes CPU selection, so its value may change before wakeup.
    pub target_cpu: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForkRecord {
    pub header: Header,
    pub parent: Task,
    pub child: Task,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExitRecord {
    pub header: Header,
    pub task: Task,
}

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;

    #[test]
    fn header_offsets_preserve_the_version_one_abi() {
        assert_eq!(size_of::<Header>(), 40);
        assert_eq!(align_of::<Header>(), 8);
        assert_eq!(offset_of!(Header, version), 0);
        assert_eq!(offset_of!(Header, size), 2);
        assert_eq!(offset_of!(Header, kind), 4);
        assert_eq!(offset_of!(Header, flags), 6);
        assert_eq!(offset_of!(Header, ktime_ns), 8);
        assert_eq!(offset_of!(Header, sequence), 16);
        assert_eq!(offset_of!(Header, session_epoch), 24);
        assert_eq!(offset_of!(Header, cpu), 32);
        assert_eq!(offset_of!(Header, reserved), 36);
    }

    #[test]
    fn task_offsets_keep_start_time_in_its_declared_clock_domain() {
        assert_eq!(size_of::<Task>(), 16);
        assert_eq!(align_of::<Task>(), 8);
        assert_eq!(offset_of!(Task, tid), 0);
        assert_eq!(offset_of!(Task, tgid), 4);
        assert_eq!(offset_of!(Task, start_boottime_ns), 8);
        assert_eq!(Task::unverified(42).tid, 42);
        assert_eq!(Task::unverified(42).tgid, 0);
        assert_eq!(Task::unverified(42).start_boottime_ns, 0);
    }

    #[test]
    fn records_have_no_implicit_padding_between_fields() {
        assert_eq!(size_of::<SwitchRecord>(), 80);
        assert_eq!(offset_of!(SwitchRecord, prev), 40);
        assert_eq!(offset_of!(SwitchRecord, next), 56);
        assert_eq!(offset_of!(SwitchRecord, prev_state), 72);
        assert_eq!(size_of::<WakeRecord>(), 64);
        assert_eq!(offset_of!(WakeRecord, task), 40);
        assert_eq!(offset_of!(WakeRecord, target_cpu), 56);
        assert_eq!(offset_of!(WakeRecord, reserved), 60);
        assert_eq!(size_of::<ForkRecord>(), 72);
        assert_eq!(offset_of!(ForkRecord, parent), 40);
        assert_eq!(offset_of!(ForkRecord, child), 56);
        assert_eq!(size_of::<ExitRecord>(), 56);
        assert_eq!(offset_of!(ExitRecord, task), 40);
    }

    #[test]
    fn header_constructor_initializes_flags_and_reserved_storage() {
        let header = Header::new(KIND_SWITCH, SWITCH_SIZE, 7, 11, 13, 3);
        assert_eq!(header.version, VERSION);
        assert_eq!(header.size, SWITCH_SIZE);
        assert_eq!(header.kind, KIND_SWITCH);
        assert_eq!(header.flags, 0);
        assert_eq!(header.reserved, 0);
        assert_eq!(header.ktime_ns, 7);
        assert_eq!(header.sequence, 11);
        assert_eq!(header.session_epoch, 13);
        assert_eq!(header.cpu, 3);
    }

    #[test]
    fn tracepoint_conversion_preserves_idle_unknown_metadata_and_reported_state() {
        let header = Header::new(KIND_SWITCH, SWITCH_SIZE, 7, 11, 13, 3);
        for (prev, next) in [(0, 42), (42, 0), (i32::MAX, i32::MAX)] {
            for state in [0, 1, 2, 0xff, SWITCH_PREEMPTED] {
                let record = SwitchRecord::from_tracepoint(header, prev, next, state).unwrap();
                assert_eq!(record.header, header);
                assert_eq!(record.prev, Task::unverified(prev.try_into().unwrap()));
                assert_eq!(record.next, Task::unverified(next.try_into().unwrap()));
                assert_eq!(record.prev_state, state);
            }
        }
        for (prev, next, state) in [
            (-1, 1, 0),
            (1, i32::MIN, 0),
            (1, 2, SWITCH_PREEMPTED | 1),
            (1, 2, SWITCH_STATE_MASK + 1),
            (1, 2, u64::MAX),
        ] {
            assert!(SwitchRecord::from_tracepoint(header, prev, next, state).is_none());
        }
    }

    #[test]
    fn raw_switch_states_match_the_linux_6_6_reporting_rules() {
        for (state, exit, expected) in [
            (0, 0, 0),
            (1, 0, 1),
            (2, 0, 2),
            (3, 0, 2),
            (0x104, 0, 4),
            (0, 0x10, 0x10),
            (1, 0x20, 0x20),
            (0x40, 0, 0x40),
            (0x80, 0, 0),
            (0x402, 0, 0x80),
            (0x2402, 0, 0x80),
            (0x1000, 0, 2),
            (0x1402, 0x20, 2),
        ] {
            assert_eq!(reported_switch_state(0, state, exit), Some(expected));
            assert_eq!(
                reported_switch_state(1, state, exit),
                Some(SWITCH_PREEMPTED)
            );
        }
        assert_eq!(reported_switch_state(2, 0, 0), None);
        assert_eq!(reported_switch_state(u64::MAX, 0, 0), None);
    }
}
