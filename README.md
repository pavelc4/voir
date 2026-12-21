# voir

[![License](https://img.shields.io/badge/license-GPLv3-blue?style=flat-square)](#license)

Per-process scheduler and lifecycle observation library for 64-bit Android,
using eBPF raw tracepoints (`sched_switch`, `sched_wakeup`, `sched_wakeup_new`,
`sched_process_fork`, `sched_process_exit`, and optional `sched_waking`). Voir
records timestamped transitions into a bounded BPF ring buffer and reconstructs
ordered events, per-thread state intervals, and capture quality metadata.

```rust
use std::{num::NonZeroUsize, time::Duration};
use voir::{
    Collector, Session, SessionConfig, Target, check_support,
    support::SupportStatus,
};

let target = Target::process(1234)?; // PID of the target process
let config = SessionConfig::new(target);

let support = check_support(&config);
if let SupportStatus::Unavailable(error) = support.collector(Collector::Scheduler) {
    eprintln!("scheduler probe unavailable at {:?}: {error}", error.stage());
    return Ok(());
}

let mut session = Session::open(config)?;
let budget = NonZeroUsize::new(64).unwrap();

// Caller-driven polling loop (no background thread or executor inside voir).
let turn = session.poll_live(Duration::from_millis(250), budget)?;
for event in turn.events() {
    println!("{event}");
}

session.stop()?;
loop {
    let turn = session.poll_live(Duration::ZERO, budget)?;
    if turn.finalized() && !turn.capture_budget_exhausted() && !turn.stream_pending() {
        break;
    }
}

let snapshot = session.snapshot_with_quality(0..u64::MAX)?;
println!("{}", snapshot.quality);
for summary in snapshot.summarize() {
    println!("{summary}");
}

session.close()?;
```

## Features

* **Target validation & identity anchoring**: validates a positive leader PID,
  pins `/proc/<pid>` to guard against PID reuse, checks the leader's boot-time
  birth interval, and anchors the exact kernel birth timestamp on the first
  selected event.
* **Bounded capture & ordering**: fixed-size BPF ring buffer (default `2 MiB`),
  combined per-CPU stats and reentry guard array (`SCHED_STATS`), and a
  fixed-capacity reorder queue with a `200 µs` cross-CPU allowance in
  `poll_live`.
* **State reconstruction**: tracks per-TID incarnations across fork/exit and
  emits clipped `TaskInterval` entries (`Scheduled`, `Runnable`,
  `SleepingOrBlocked`, `StoppedOrOther`, `Unknown`), marking open intervals as
  provisional.
* **Snapshot aggregation**: `snapshot.summarize()` returns deterministic
  per-lifetime `TaskSummary` totals (`scheduled_ns`, `runnable_ns`,
  `sleeping_ns`, `stopped_ns`, `unknown_ns`, `observed_ns()`). Gaps outside
  retained intervals stay unknown rather than being counted as idle.
* **Preflight checks**: `check_support(&config)` validates target identity,
  kernel/BTF layouts, map/ring allocation, and temporary hook attachment with
  capture disabled, releasing all resources before returning.
* **Consumer-owned logging**: `Display` is implemented for `Event`, `EventKind`,
  `TaskIdentity`, `WakeKind`, `TaskKey`, `TaskInterval`, `TaskSummary`,
  `SchedulerState`, `Integrity`, and `Quality`. Voir does not print or
  initialize a logger.
* **Explicit loss & health reporting**: `Quality` exposes attempted/submitted
  counts, ring losses, read/map/field/identity/decoder errors, reentry
  rejections, pending records, unresolved samples, and vanished threads.
  `quality.has_loss_or_error()` flags any integrity or transport failure.

## Configuration

`SessionConfig::new(target)` uses conservative initial defaults:

| Option | Method | Default |
| --- | --- | --- |
| Tracked threads | `with_max_threads(u32)` | `128` |
| Ring buffer bytes | `with_ring_buffer_bytes(u32)` | `2 MiB` (power of two, `>= 4096`) |
| Retained history | `with_retention(Duration)` | `2s` |
| Reorder queue limit | `with_max_pending_records(usize)` | `4096` |
| Retained interval limit | `with_max_retained_intervals(usize)` | `8192` |
| Attach `sched_waking` | `with_waking(bool)` | `false` |

`sched_waking` is disabled by default because scheduler state transitions rely
on `sched_wakeup`, `sched_wakeup_new`, and `sched_switch`; enabling it adds
extra raw tracepoint overhead for wake-attempt metadata only.

## Cargo features

* `ebpf` (default): enables the Android arm64 Aya loader and embedded BPF
  program.
* `--no-default-features`: builds only the portable types, configuration
  validation, and support-check contracts (useful on non-Android hosts).

## Requirements

* 64-bit Android arm64 (`aarch64-linux-android`) with Linux kernel `6.6` and
  BTF + BPF ring-buffer support.
* Root privileges (`CAP_SYS_ADMIN` / `CAP_BPF`) to load and attach raw
  tracepoints.
* Host builds expose validation and `check_support()` only (returning
  `CheckStage::Platform`).

## How it works

The eBPF probes read the session epoch, target TGID, and BTF-validated
`task_struct` offsets directly from BPF data sections, check target membership
before reading full task identities, and submit validated little-endian records
to the ring buffer using kernel-monotonic timestamps (`bpf_ktime_get_ns()`).

Userspace drives capture on a single caller-owned thread via `mio` (with
`ppoll` for sub-millisecond deadlines). Records pass through per-CPU sequence
continuity checks, timestamp reordering, lifetime tracking, and a bounded
interval history. Always check `Quality` alongside snapshots — missing time
does not establish idle state.

## Measurement scope

* **What Voir observes**: thread scheduler state transitions (`scheduled`,
  `runnable`, `sleeping`, `stopped`, `unknown`), wake kinds, CPU residency, and
  fork/exit lifecycle for a single target process.
* **What Voir does not observe**: waker identity, IRQ/softirq attribution
  (time inside `Scheduled` can include interrupt time), frame presentation
  deadlines, futex wait reasons, or cross-process Binder dependencies.

## License

Licensed under the [GPL-3.0 license](https://www.gnu.org/licenses/gpl-3.0.html).
