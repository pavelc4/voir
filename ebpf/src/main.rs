#![no_std]
#![no_main]

use aya_ebpf::{
    macros::{map, tracepoint},
    maps::PerCpuArray,
    programs::TracePointContext,
};

#[map]
static SCHED_SWITCHES: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[tracepoint(category = "sched", name = "sched_switch")]
pub fn voir_sched_switch(_context: TracePointContext) -> u32 {
    if let Some(count) = SCHED_SWITCHES.get_ptr_mut(0) {
        // SAFETY: The checked pointer is aligned, initialized, and valid for this
        // invocation. sched_switch cannot run concurrently on the same CPU.
        unsafe { *count = (*count).wrapping_add(1) };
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
