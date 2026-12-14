#![no_std]
#![no_main]

use core::{
    ops::{Deref, DerefMut},
    ptr::{read_volatile, write_volatile},
    sync::atomic::{Ordering, compiler_fence},
};

use aya_ebpf::{
    bindings::BPF_NOEXIST,
    helpers::{bpf_get_smp_processor_id, bpf_ktime_get_ns, bpf_probe_read_kernel},
    macros::{map, raw_tracepoint},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::RawTracePointContext,
};
use voir_wire::{
    EXIT_SIZE, ExitRecord, FORK_SIZE, ForkRecord, GUARD_COUNT, GUARD_WAKE_OTHER, GUARD_WAKE_STRIDE,
    GUARD_WAKE_TARGET, GUARD_WAKE_UNKNOWN, HOOK_COUNT, Header, KIND_EXIT, KIND_FORK, KIND_SWITCH,
    KIND_WAKEUP, KIND_WAKEUP_NEW, KIND_WAKING, STAT_ATTEMPTED, STAT_COUNT, STAT_FILTERED,
    STAT_IDENTITY_FAILED, STAT_INVALID_FIELDS, STAT_MAP_FAILED, STAT_READ_FAILED,
    STAT_RESERVATION_FAILED, STAT_SUBMITTED, SWITCH_SIZE, SwitchRecord, TASK_CPU, TASK_EXIT_STATE,
    TASK_GROUP_LEADER, TASK_OFFSET_COUNT, TASK_PID, TASK_START, TASK_TGID, Task, WAKE_SIZE,
    WakeRecord, reported_switch_state,
};

type Stats = [u64; STAT_COUNT];
type Offsets = [u64; TASK_OFFSET_COUNT];

#[map]
static SCHED_STATS: PerCpuArray<[u64; STAT_COUNT]> = PerCpuArray::with_max_entries(1, 0);

#[map]
static SCHED_GUARD: PerCpuArray<[u64; GUARD_COUNT]> = PerCpuArray::with_max_entries(1, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(2 * 1024 * 1024, 0);

#[map]
static SESSION_EPOCH: Array<u64> = Array::with_max_entries(1, 0);

#[map]
static TARGET_TGID: Array<u32> = Array::with_max_entries(1, 0);

#[map]
static TARGET_START_RANGE: Array<[u64; 2]> = Array::with_max_entries(1, 0);

#[map]
static TASK_OFFSETS: Array<Offsets> = Array::with_max_entries(1, 0);

#[map]
static TARGET_START: HashMap<u32, u64> = HashMap::with_max_entries(1, 0);

fn configuration() -> Option<(u64, u32, Offsets)> {
    let epoch = SESSION_EPOCH.get(0).copied().filter(|value| *value != 0)?;
    let tgid = TARGET_TGID.get(0).copied().filter(|value| *value != 0)?;
    Some((epoch, tgid, *TASK_OFFSETS.get(0)?))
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

fn stats(kind: u16, wakeup: Option<(u64, u32, &Offsets)>) -> Option<StatsGuard> {
    let pointer = SCHED_STATS.get_ptr_mut(0)?;
    let guard = SCHED_GUARD.get_ptr_mut(0)?.cast::<u64>();
    // SAFETY: Aligned map slots remain live; migration is disabled by the raw tracepoint wrapper.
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
            let relation =
                wakeup.and_then(|(task, target, offsets)| wakeup_target(task, target, offsets));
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
    Some(StatsGuard {
        active: guard,
        value: unsafe { &mut *pointer },
    })
}

fn read<T: Copy>(task: u64, offset: u64) -> Result<T, ()> {
    let address = task.checked_add(offset).ok_or(())?;
    // SAFETY: Validated BTF supplies the field type/offset; the helper checks kernel memory.
    unsafe { bpf_probe_read_kernel(address as *const T).map_err(|_| ()) }
}

fn identity(pointer: u64, offsets: &Offsets) -> Result<Task, ()> {
    let tid: i32 = read(pointer, offsets[TASK_PID])?;
    let process_id: i32 = read(pointer, offsets[TASK_TGID])?;
    if tid == 0 {
        return Ok(Task::unverified(0));
    }
    let start_boottime_ns: u64 = read(pointer, offsets[TASK_START])?;
    if tid < 0 || process_id <= 0 || start_boottime_ns == 0 {
        return Err(());
    }
    Ok(Task {
        tid: u32::try_from(tid).map_err(|_| ())?,
        tgid: u32::try_from(process_id).map_err(|_| ())?,
        start_boottime_ns,
    })
}

fn leader_start(pointer: u64, offsets: &Offsets) -> Option<u64> {
    let leader = read::<u64>(pointer, offsets[TASK_GROUP_LEADER]).ok()?;
    read::<u64>(leader, offsets[TASK_START])
        .ok()
        .filter(|start| *start != 0)
}

// A rejected hook may consult an existing anchor, but must never establish one.
fn wakeup_target(pointer: u64, target: u32, offsets: &Offsets) -> Option<bool> {
    let task = identity(pointer, offsets).ok()?;
    if task.tgid == 0 {
        return None;
    }
    if task.tgid != target {
        return Some(false);
    }
    let start = leader_start(pointer, offsets)?;
    let range = TARGET_START_RANGE.get(0)?;
    if start < range[0] || start >= range[1] {
        return Some(false);
    }
    // SAFETY: Anchor values are immutable after insertion and never deleted during capture.
    unsafe { TARGET_START.get(&0) }.map(|recorded| *recorded == start)
}

#[expect(
    clippy::inline_always,
    reason = "LLVM argument promotion exceeds BPF's five-register ABI unless this helper is inlined"
)]
#[inline(always)]
fn selected(
    pointer: u64,
    task_tgid: u32,
    target: u32,
    offsets: &Offsets,
    stats: &mut Stats,
) -> bool {
    if task_tgid != target {
        return false;
    }
    let Some(start) = leader_start(pointer, offsets) else {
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
    let Some((epoch, target, offsets)) = configuration() else {
        return 0;
    };
    let Some(mut stats) = stats(KIND_SWITCH, None) else {
        return 0;
    };
    let time = clock();
    let prev_pointer = context.arg::<u64>(1);
    let next_pointer = context.arg::<u64>(2);
    let (Ok(prev), Ok(next)) = (
        identity(prev_pointer, &offsets),
        identity(next_pointer, &offsets),
    ) else {
        stats[STAT_IDENTITY_FAILED] = stats[STAT_IDENTITY_FAILED].saturating_add(1);
        return 0;
    };
    if !selected(prev_pointer, prev.tgid, target, &offsets, &mut stats)
        && !selected(next_pointer, next.tgid, target, &offsets, &mut stats)
    {
        stats[STAT_FILTERED] = stats[STAT_FILTERED].saturating_add(1);
        return 0;
    }
    let Some(header) = header(KIND_SWITCH, SWITCH_SIZE, epoch, time, &mut stats) else {
        return 0;
    };
    let Ok(exit_state) = read::<u32>(prev_pointer, offsets[TASK_EXIT_STATE]) else {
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
    let Some((epoch, target, offsets)) = configuration() else {
        return 0;
    };
    let Some(mut stats) = stats(KIND_FORK, None) else {
        return 0;
    };
    let time = clock();
    let parent_pointer = context.arg::<u64>(0);
    let child_pointer = context.arg::<u64>(1);
    let (Ok(parent), Ok(child)) = (
        identity(parent_pointer, &offsets),
        identity(child_pointer, &offsets),
    ) else {
        stats[STAT_IDENTITY_FAILED] = stats[STAT_IDENTITY_FAILED].saturating_add(1);
        return 0;
    };
    if !selected(parent_pointer, parent.tgid, target, &offsets, &mut stats)
        && !selected(child_pointer, child.tgid, target, &offsets, &mut stats)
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
    let Some((epoch, target, offsets)) = configuration() else {
        return 0;
    };
    let Some(mut stats) = stats(KIND_EXIT, None) else {
        return 0;
    };
    let time = clock();
    let pointer = context.arg::<u64>(0);
    let Ok(task) = identity(pointer, &offsets) else {
        stats[STAT_IDENTITY_FAILED] = stats[STAT_IDENTITY_FAILED].saturating_add(1);
        return 0;
    };
    if !selected(pointer, task.tgid, target, &offsets, &mut stats) {
        stats[STAT_FILTERED] = stats[STAT_FILTERED].saturating_add(1);
        return 0;
    }
    if let Some(header) = header(KIND_EXIT, EXIT_SIZE, epoch, time, &mut stats) {
        submit(ExitRecord { header, task }, &mut stats);
    }
    0
}

fn wake(context: &RawTracePointContext, kind: u16) -> u32 {
    let Some((epoch, target, offsets)) = configuration() else {
        return 0;
    };
    let pointer = context.arg::<u64>(0);
    let Some(mut stats) = stats(kind, Some((pointer, target, &offsets))) else {
        return 0;
    };
    let time = clock();
    let Ok(task) = identity(pointer, &offsets) else {
        stats[STAT_IDENTITY_FAILED] = stats[STAT_IDENTITY_FAILED].saturating_add(1);
        return 0;
    };
    if !selected(pointer, task.tgid, target, &offsets, &mut stats) {
        stats[STAT_FILTERED] = stats[STAT_FILTERED].saturating_add(1);
        return 0;
    }
    let Some(header) = header(kind, WAKE_SIZE, epoch, time, &mut stats) else {
        return 0;
    };
    let Ok(target_cpu) = read::<u32>(pointer, offsets[TASK_CPU]) else {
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
