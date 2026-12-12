#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_smp_processor_id, bpf_ktime_get_ns},
    macros::{map, tracepoint},
    maps::{Array, PerCpuArray, RingBuf},
    programs::TracePointContext,
};
use voir_wire::{
    Header, KIND_SWITCH, STAT_ATTEMPTED, STAT_COUNT, STAT_INVALID_FIELDS, STAT_READ_FAILED,
    STAT_RESERVATION_FAILED, STAT_SUBMITTED, SWITCH_NEXT_TID_OFFSET, SWITCH_PREV_STATE_OFFSET,
    SWITCH_PREV_TID_OFFSET, SWITCH_SIZE, SwitchRecord,
};

#[map]
static SCHED_STATS: PerCpuArray<[u64; STAT_COUNT]> = PerCpuArray::with_max_entries(1, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(2 * 1024 * 1024, 0);

#[map]
static SESSION_EPOCH: Array<u64> = Array::with_max_entries(1, 0);

#[tracepoint(category = "sched", name = "sched_switch")]
#[expect(
    clippy::needless_pass_by_value,
    reason = "Aya constructs the tracepoint context by value"
)]
pub fn voir_sched_switch(context: TracePointContext) -> u32 {
    let Some(epoch) = SESSION_EPOCH.get(0).copied().filter(|epoch| *epoch != 0) else {
        return 0;
    };
    let Some(stats) = SCHED_STATS.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: The map value is initialized and aligned; sched_switch is serialized per CPU.
    let stats = unsafe { &mut *stats };
    let Some(sequence) = stats[STAT_ATTEMPTED].checked_add(1) else {
        return 0;
    };
    stats[STAT_ATTEMPTED] = sequence;
    // SAFETY: Both helpers take no pointers and are available to tracepoint programs.
    let (ktime_ns, cpu) = unsafe { (bpf_ktime_get_ns(), bpf_get_smp_processor_id()) };
    let header = Header::new(KIND_SWITCH, SWITCH_SIZE, ktime_ns, sequence, epoch, cpu);
    // SAFETY: The loader validates these field offsets/types before enabling this adapter.
    let fields = unsafe {
        (
            context.read_at::<i32>(SWITCH_PREV_TID_OFFSET),
            context.read_at::<i32>(SWITCH_NEXT_TID_OFFSET),
            context.read_at::<u64>(SWITCH_PREV_STATE_OFFSET),
        )
    };
    let (Ok(prev), Ok(next), Ok(reported_state)) = fields else {
        stats[STAT_READ_FAILED] += 1;
        return 0;
    };
    let Some(record) = SwitchRecord::from_tracepoint(header, prev, next, reported_state) else {
        stats[STAT_INVALID_FIELDS] += 1;
        return 0;
    };
    if let Some(mut entry) = EVENTS.reserve::<SwitchRecord>(0) {
        entry.write(record);
        entry.submit(0);
        stats[STAT_SUBMITTED] += 1;
    } else {
        stats[STAT_RESERVATION_FAILED] += 1;
    }
    0
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
