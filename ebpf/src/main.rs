#![no_std]
#![no_main]

use core::{
    ops::{Deref, DerefMut},
    ptr::{read_volatile, write_volatile},
    sync::atomic::{Ordering, compiler_fence},
};

use aya_ebpf::{
    Global,
    bindings::BPF_NOEXIST,
    helpers::{bpf_get_smp_processor_id, bpf_ktime_get_ns, bpf_probe_read_kernel},
    macros::{map, raw_tracepoint},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::RawTracePointContext,
};
use voir_wire::{
    EXIT_SIZE, ExitRecord, FORK_SIZE, ForkRecord, GUARD_WAKE_OTHER, GUARD_WAKE_STRIDE,
    GUARD_WAKE_TARGET, GUARD_WAKE_UNKNOWN, HOOK_COUNT, Header, KIND_EXIT, KIND_FORK, KIND_SWITCH,
    KIND_WAKEUP, KIND_WAKEUP_NEW, KIND_WAKING, PER_CPU_STATE_COUNT, STAT_ATTEMPTED, STAT_COUNT,
    STAT_FILTERED, STAT_IDENTITY_FAILED, STAT_INVALID_FIELDS, STAT_MAP_FAILED, STAT_READ_FAILED,
    STAT_RESERVATION_FAILED, STAT_SUBMITTED, SWITCH_SIZE, SwitchRecord, TASK_CPU, TASK_EXIT_STATE,
    TASK_GROUP_LEADER, TASK_OFFSET_COUNT, TASK_PID, TASK_START, TASK_TGID, Task, WAKE_SIZE,
    WakeRecord, reported_switch_state,
};

type Stats = [u64; STAT_COUNT];

#[map]
static SCHED_STATS: PerCpuArray<[u64; PER_CPU_STATE_COUNT]> = PerCpuArray::with_max_entries(1, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(2 * 1024 * 1024, 0);

// Aya maps each section directly, avoiding three lookups on every system event.
// SAFETY: Only the aligned u64 epoch changes while the hooks are attached.
#[unsafe(link_section = ".data.epoch")]
static SESSION_EPOCH: Global<u64> = Global::new(0);

// SAFETY: The loader writes one u32 before attachment.
#[unsafe(link_section = ".data.tgid")]
static TARGET_TGID: Global<u32> = Global::new(0);

#[map]
static TARGET_START_RANGE: Array<[u64; 2]> = Array::with_max_entries(1, 0);

// SAFETY: The loader writes the BTF-validated u64 array before attachment.
#[unsafe(link_section = ".data.offsets")]
static TASK_OFFSETS: [Global<u64>; TASK_OFFSET_COUNT] =
    [const { Global::new(0) }; TASK_OFFSET_COUNT];

#[map]
static TARGET_START: HashMap<u32, u64> = HashMap::with_max_entries(1, 0);

fn configuration() -> Option<(u64, u32)> {
    let epoch = SESSION_EPOCH.load();
    let tgid = TARGET_TGID.load();
    (epoch != 0 && tgid != 0).then_some((epoch, tgid))
}

struct StatsGuard {
    active: *mut u64,
    value: &'static mut Stats,
}

impl Deref for StatsGuard {
    type Target = Stats;

    fn deref(&self) -> &Stats {
        self.value
    }
}

impl DerefMut for StatsGuard {
    fn deref_mut(&mut self) -> &mut Stats {
        self.value
    }
}

impl Drop for StatsGuard {
    fn drop(&mut self) {
        compiler_fence(Ordering::Release);
        // SAFETY: The map slot remains live on this CPU; no stats access follows the release.
        unsafe { write_volatile(self.active, 0) };
    }
}

fn stats(kind: u16, wakeup: Option<(u64, u32)>) -> Option<StatsGuard> {
    let base = SCHED_STATS.get_ptr_mut(0)?.cast::<u64>();
    // SAFETY: The per-CPU slot has STAT_COUNT + GUARD_COUNT u64 elements.
    let guard = unsafe { base.add(STAT_COUNT) };
    // SAFETY: Aligned map slot remains live; migration is disabled by the raw tracepoint wrapper.
    let outer = unsafe { read_volatile(guard) };
    if outer != 0 {
        let outer_index = match outer {
            1 => 0,
            2 => 1,
            3 => 2,
            4 => 3,
            5 => 4,
            6 => 5,
            _ => HOOK_COUNT,
        };
        if matches!(kind, KIND_WAKEUP | KIND_WAKING) && outer_index < HOOK_COUNT {
            let offset = if kind == KIND_WAKING {
                GUARD_WAKE_STRIDE
            } else {
                0
            };
            let relation = wakeup.and_then(|(task, target)| wakeup_target(task, target));
            let base = match relation {
                Some(true) => GUARD_WAKE_TARGET,
                Some(false) => GUARD_WAKE_OTHER,
                None => GUARD_WAKE_UNKNOWN,
            };
            // SAFETY: Each wake hook owns disjoint per-CPU slots. The outer index is bounded.
            let count = unsafe { &mut *guard.add(offset + base + outer_index) };
            *count = count.saturating_add(1);
            if relation == Some(false) {
                return None;
            }
        }
        // SAFETY: Kinds are 1..=6; Linux's per-program guard excludes same-kind recursion.
        let rejected = unsafe { &mut *guard.add(usize::from(kind)) };
        *rejected = rejected.saturating_add(1);
        return None;
    }
    // A nested IRQ before this store finishes and releases its guard before this hook resumes.
    // SAFETY: Only this CPU accesses the slot; IRQs after the store reject reentry.
    unsafe { write_volatile(guard, u64::from(kind)) };
    compiler_fence(Ordering::Acquire);
    // SAFETY: CPU migration is disabled; the guard excludes interrupting hooks until Drop.
    // The stats slice [0..STAT_COUNT] is disjoint from the guard slots [STAT_COUNT..].
    Some(StatsGuard {
        active: guard,
        value: unsafe { &mut *base.cast::<Stats>() },
    })
}

fn read<T: Copy>(task: u64, offset: u64) -> Result<T, ()> {
    let address = task.checked_add(offset).ok_or(())?;
    // SAFETY: Validated BTF supplies the field type/offset; the helper checks kernel memory.
    unsafe { bpf_probe_read_kernel(address as *const T).map_err(|_| ()) }
}

fn identity(pointer: u64) -> Result<Task, ()> {
    let process_id: i32 = read(pointer, TASK_OFFSETS[TASK_TGID].load())?;
    task_identity(pointer, process_id)
}

fn task_identity(pointer: u64, process_id: i32) -> Result<Task, ()> {
    let tid: i32 = read(pointer, TASK_OFFSETS[TASK_PID].load())?;
    if tid == 0 {
        return Ok(Task::unverified(0));
    }
    let start_boottime_ns: u64 = read(pointer, TASK_OFFSETS[TASK_START].load())?;
    if tid < 0 || process_id <= 0 || start_boottime_ns == 0 {
        return Err(());
    }
    Ok(Task {
        tid: u32::try_from(tid).map_err(|_| ())?,
        tgid: u32::try_from(process_id).map_err(|_| ())?,
        start_boottime_ns,
    })
}

fn leader_start(pointer: u64) -> Option<u64> {
    let leader = read::<u64>(pointer, TASK_OFFSETS[TASK_GROUP_LEADER].load()).ok()?;
    read::<u64>(leader, TASK_OFFSETS[TASK_START].load())
        .ok()
        .filter(|start| *start != 0)
}

// A rejected hook may consult an existing anchor, but must never establish one.
fn wakeup_target(pointer: u64, target: u32) -> Option<bool> {
    let task = identity(pointer).ok()?;
    if task.tgid == 0 {
        return None;
    }
    if task.tgid != target {
        return Some(false);
    }
    let start = leader_start(pointer)?;
    let range = TARGET_START_RANGE.get(0)?;
    if start < range[0] || start >= range[1] {
        return Some(false);
    }
    // SAFETY: Anchor values are immutable after insertion and never deleted during capture.
    unsafe { TARGET_START.get(&0) }.map(|recorded| *recorded == start)
}

fn selected(pointer: u64, task_tgid: u32, target: u32, stats: &mut Stats) -> bool {
    if task_tgid != target {
        return false;
    }
    let Some(start) = leader_start(pointer) else {
        stats[STAT_IDENTITY_FAILED] = stats[STAT_IDENTITY_FAILED].saturating_add(1);
        return false;
    };
    let Some(range) = TARGET_START_RANGE.get(0) else {
        stats[STAT_MAP_FAILED] = stats[STAT_MAP_FAILED].saturating_add(1);
        return false;
    };
    if start < range[0] || start >= range[1] {
        return false;
    }
    // SAFETY: Anchor values are immutable after insertion and are never deleted during capture.
    if let Some(recorded) = unsafe { TARGET_START.get(&0) }.copied() {
        return recorded == start;
    }
    let result = TARGET_START.insert(&0, &start, u64::from(BPF_NOEXIST));
    // SAFETY: Concurrent first observations can insert only the same immutable anchor key.
    if let Some(recorded) = unsafe { TARGET_START.get(&0) }.copied() {
        return recorded == start;
    }
    if result.is_err() {
        stats[STAT_MAP_FAILED] = stats[STAT_MAP_FAILED].saturating_add(1);
    }
    false
}

fn clock() -> (u64, u32) {
    // SAFETY: Both helpers take no pointers and are available to raw tracepoints.
    unsafe { (bpf_ktime_get_ns(), bpf_get_smp_processor_id()) }
}

fn header(kind: u16, size: u16, epoch: u64, time: (u64, u32), stats: &mut Stats) -> Option<Header> {
    let sequence = stats[STAT_ATTEMPTED].checked_add(1)?;
    stats[STAT_ATTEMPTED] = sequence;
    Some(Header::new(kind, size, time.0, sequence, epoch, time.1))
}

fn submit<T: 'static>(record: T, stats: &mut Stats) {
    if let Some(mut entry) = EVENTS.reserve::<T>(0) {
        entry.write(record);
        entry.submit(0);
        stats[STAT_SUBMITTED] += 1;
    } else {
        stats[STAT_RESERVATION_FAILED] += 1;
    }
}

#[raw_tracepoint(tracepoint = "sched_switch")]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Aya constructs the tracepoint context by value"
)]
pub fn voir_sched_switch(context: RawTracePointContext) -> u32 {
    let Some((epoch, target)) = configuration() else {
        return 0;
    };
    let Some(mut stats) = stats(KIND_SWITCH, None) else {
        return 0;
    };
    let prev_pointer = context.arg::<u64>(1);
    let next_pointer = context.arg::<u64>(2);
    // Most switches are unrelated. Read both full identities only for candidate pairs.
    let tgid_offset = TASK_OFFSETS[TASK_TGID].load();
    let (Ok(prev_tgid), Ok(next_tgid)) = (
        read::<i32>(prev_pointer, tgid_offset),
        read::<i32>(next_pointer, tgid_offset),
    ) else {
        stats[STAT_IDENTITY_FAILED] = stats[STAT_IDENTITY_FAILED].saturating_add(1);
        return 0;
    };
    if prev_tgid >= 0
        && next_tgid >= 0
        && prev_tgid.unsigned_abs() != target
        && next_tgid.unsigned_abs() != target
    {
        stats[STAT_FILTERED] = stats[STAT_FILTERED].saturating_add(1);
        return 0;
    }
    let time = clock();
    let (Ok(prev), Ok(next)) = (
        task_identity(prev_pointer, prev_tgid),
        task_identity(next_pointer, next_tgid),
    ) else {
        stats[STAT_IDENTITY_FAILED] = stats[STAT_IDENTITY_FAILED].saturating_add(1);
        return 0;
    };
    if !selected(prev_pointer, prev.tgid, target, &mut stats)
        && !selected(next_pointer, next.tgid, target, &mut stats)
    {
        stats[STAT_FILTERED] = stats[STAT_FILTERED].saturating_add(1);
        return 0;
    }
    let Some(header) = header(KIND_SWITCH, SWITCH_SIZE, epoch, time, &mut stats) else {
        return 0;
    };
    let Ok(exit_state) = read::<u32>(prev_pointer, TASK_OFFSETS[TASK_EXIT_STATE].load()) else {
        stats[STAT_READ_FAILED] += 1;
        return 0;
    };
    let Some(prev_state) = reported_switch_state(context.arg(0), context.arg(3), exit_state) else {
        stats[STAT_INVALID_FIELDS] += 1;
        return 0;
    };
    submit(
        SwitchRecord {
            header,
            prev,
            next,
            prev_state,
        },
        &mut stats,
    );
    0
}

#[raw_tracepoint(tracepoint = "sched_process_fork")]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Aya constructs the context by value"
)]
pub fn voir_sched_fork(context: RawTracePointContext) -> u32 {
    let Some((epoch, target)) = configuration() else {
        return 0;
    };
    let Some(mut stats) = stats(KIND_FORK, None) else {
        return 0;
    };
    let time = clock();
    let parent_pointer = context.arg::<u64>(0);
    let child_pointer = context.arg::<u64>(1);
    let (Ok(parent), Ok(child)) = (identity(parent_pointer), identity(child_pointer)) else {
        stats[STAT_IDENTITY_FAILED] = stats[STAT_IDENTITY_FAILED].saturating_add(1);
        return 0;
    };
    if !selected(parent_pointer, parent.tgid, target, &mut stats)
        && !selected(child_pointer, child.tgid, target, &mut stats)
    {
        stats[STAT_FILTERED] = stats[STAT_FILTERED].saturating_add(1);
        return 0;
    }
    if let Some(header) = header(KIND_FORK, FORK_SIZE, epoch, time, &mut stats) {
        submit(
            ForkRecord {
                header,
                parent,
                child,
            },
            &mut stats,
        );
    }
    0
}

#[raw_tracepoint(tracepoint = "sched_process_exit")]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Aya constructs the context by value"
)]
pub fn voir_sched_exit(context: RawTracePointContext) -> u32 {
    let Some((epoch, target)) = configuration() else {
        return 0;
    };
    let Some(mut stats) = stats(KIND_EXIT, None) else {
        return 0;
    };
    let time = clock();
    let pointer = context.arg::<u64>(0);
    let Ok(task) = identity(pointer) else {
        stats[STAT_IDENTITY_FAILED] = stats[STAT_IDENTITY_FAILED].saturating_add(1);
        return 0;
    };
    if !selected(pointer, task.tgid, target, &mut stats) {
        stats[STAT_FILTERED] = stats[STAT_FILTERED].saturating_add(1);
        return 0;
    }
    if let Some(header) = header(KIND_EXIT, EXIT_SIZE, epoch, time, &mut stats) {
        submit(ExitRecord { header, task }, &mut stats);
    }
    0
}

fn wake(context: &RawTracePointContext, kind: u16) -> u32 {
    let Some((epoch, target)) = configuration() else {
        return 0;
    };
    let pointer = context.arg::<u64>(0);
    let Some(mut stats) = stats(kind, Some((pointer, target))) else {
        return 0;
    };
    let Ok(tgid) = read::<i32>(pointer, TASK_OFFSETS[TASK_TGID].load()) else {
        stats[STAT_IDENTITY_FAILED] = stats[STAT_IDENTITY_FAILED].saturating_add(1);
        return 0;
    };
    if tgid > 0 && tgid.unsigned_abs() != target {
        stats[STAT_FILTERED] = stats[STAT_FILTERED].saturating_add(1);
        return 0;
    }
    let time = clock();
    let Ok(task) = task_identity(pointer, tgid) else {
        stats[STAT_IDENTITY_FAILED] = stats[STAT_IDENTITY_FAILED].saturating_add(1);
        return 0;
    };
    if !selected(pointer, task.tgid, target, &mut stats) {
        stats[STAT_FILTERED] = stats[STAT_FILTERED].saturating_add(1);
        return 0;
    }
    let Some(header) = header(kind, WAKE_SIZE, epoch, time, &mut stats) else {
        return 0;
    };
    let Ok(target_cpu) = read::<u32>(pointer, TASK_OFFSETS[TASK_CPU].load()) else {
        stats[STAT_READ_FAILED] += 1;
        return 0;
    };
    if target_cpu > i32::MAX as u32 {
        stats[STAT_INVALID_FIELDS] += 1;
        return 0;
    }
    submit(
        WakeRecord {
            header,
            task,
            target_cpu,
            reserved: 0,
        },
        &mut stats,
    );
    0
}

#[raw_tracepoint(tracepoint = "sched_wakeup")]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Aya constructs the context by value"
)]
pub fn voir_sched_wakeup(context: RawTracePointContext) -> u32 {
    wake(&context, KIND_WAKEUP)
}

#[raw_tracepoint(tracepoint = "sched_wakeup_new")]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Aya constructs the context by value"
)]
pub fn voir_sched_wakeup_new(context: RawTracePointContext) -> u32 {
    wake(&context, KIND_WAKEUP_NEW)
}

#[raw_tracepoint(tracepoint = "sched_waking")]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Aya constructs the context by value"
)]
pub fn voir_sched_waking(context: RawTracePointContext) -> u32 {
    wake(&context, KIND_WAKING)
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
