# Voir

A Rust library project for observing Android workloads through eBPF.

`voir::Target::process(pid)` validates a positive process ID and returns
`voir::Error::InvalidProcessId(pid)` for zero or negative values. It does not
check process existence or attachment permissions. `Target::pid()` returns the
validated ID. Target/configuration validation uses only the standard library.

`voir::SessionConfig::new(target)` selects 128 threads, a 2 MiB ring buffer,
and two seconds of retained history. The `with_max_threads`,
`with_ring_buffer_bytes`, and `with_retention` methods validate numeric limits
and return typed errors with rejected values. Device page-size compatibility,
resource allocation, and collector support are not checked by configuration.
The defaults are initial settings, not measured capacities.

`voir::check_support(&config)` returns a `voir::support::SupportReport` for
the supplied configuration. Inspect
`report.collector(voir::Collector::Scheduler)` for `SupportStatus::NotChecked`,
`Available(scope)`, or `Unavailable(error)`. An unavailable result retains its
`CheckStage` and original error chain through `std::error::Error::source`.
Host builds report `CheckStage::Platform`; builds without `ebpf` report
`CheckStage::Backend` before attempting device access.

On Android arm64, a successful `CheckScope::Attachment` check validates the
original target identity and device layouts, allocates the configured maps/ring,
and loads, attaches, and detaches all six scheduler hooks. Capture stays disabled.
The check releases its temporary resources before returning and reserves nothing
for a later session. It does not enumerate threads or test event delivery,
bootstrap capacity, reconstruction, or measurement accuracy. Results describe the
calling process's credentials and device state at check time; repeat the check
after either changes. Scheduler is the only implemented collector.

The internal Android backend loads switch, wakeup, wakeup-new, waking, fork,
and exit probes into a bounded ring buffer. It checks the Linux 6.6 adapter,
ring/page compatibility, switch format, all six raw prototypes, and consumed
task fields against device BTF. It indexes type offsets and follows the switch
prototype to the kernel's `task_struct`. The probes read the epoch, target TGID
and task offsets directly from BPF data sections. The build checks that each
section has the expected size and starts at zero. The loader enables capture
by setting the epoch after all six hooks attach.
Switch and wake probes check TGIDs before reading full task identities. A failed
TGID read counts as an identity failure.

One caller owns the backend, ring mapping, maps, and links. Draining has an
explicit record budget and passes validated records or typed errors directly
to the caller. A budget exhausted result requests continuation without claiming
that another record exists. The backend adds no event queue, thread, or executor.
`Session::poll_live` waits for ring readiness through Mio and releases ordered
events after a 200 µs reorder allowance. For deadlines under a millisecond,
`ppoll` waits on Mio's epoll descriptor to avoid rounding the timeout up to 1 ms.
The caller's polling cadence and scheduling delays also affect delivery time.

Wake records preserve their hook kind and `task_cpu` independently of the source
CPU. Waking happens before CPU selection, so its reported CPU can change before
wakeup; wakeup-new records the initial placement of a new task. Wakeup may run
outside the context that initiated the wake. These records carry no waker
identity or IRQ/softirq context and do not establish a relationship to a waker.

The internal `voir-wire` workspace crate defines version-one little-endian
scheduler/lifecycle records. A private decoder validates their bytes before
constructing observation values. `SessionTurn::events()` exposes the normalized
events. Records preserve source monotonic time, CPU, attempt sequence, epoch,
and task TID/TGID/boot-time birth metadata. Idle remains scoped to its source CPU.

The backend opens and retains the target's `/proc` directory before loading,
checks its TGID and birth, and verifies it again after attachment and before
activation. A nonleader TID, exiting target, changed birth, malformed proc data,
or read failure returns an internal typed error. Later checks use the retained
directory so a reused numeric PID cannot redirect them to a replacement.

The target filter first checks the leader's boot-time birth against the full
tick interval from `/proc/<pid>/stat`, using Bionic's clock tick rate. It then
anchors the exact nanosecond birth at the first selected event. The backend
confirms that anchor before delivering records. An unconfirmed anchor whose
original process has already died produces identity errors and no accepted
records. Once confirmed, the immutable anchor rejects later process lifetimes.
Task identities come directly from the kernel without a thread membership map.
A fork record can include a child process without extending selection to it;
switch records can include the other scheduled task. Idle TID 0 is per CPU.

After activation, bootstrap enumerates `/proc/<pid>/task` while lifecycle records
remain in the bounded ring. Each sample has a coarse start tick and read time,
with overall enumeration bounds and a count of threads that vanished. The thread
limit bounds directory entries examined, including vanished entries; exceeding it
fails startup and releases the capture resources. Snapshot identities do not
establish scheduler state or an atomic view. The private identity owner retains
the sample's tick range and read time as metadata. The session checks the target
again during polling and reports unresolved samples in `Quality`.

The private portable reducer reconstructs one exact thread lifetime from ordered,
validated records. Initial time stays unknown; wakeups establish runnable time,
and preemption starts another runnable interval without requiring a wakeup.
Repeated wakeups and placement changes preserve its start. Switch residency
retains its CPU and can include interrupt time. Closed intervals can be clipped
to a query window; the open interval is provisional. Contradictory switches,
changed identities, old epochs, and backwards records invalidate the reducer.
Exit ends its observation without claiming completion of the kernel exit path.
One private TID slot owns that reducer and labels intervals with session epoch,
TID, and incarnation. A coarse bootstrap sample creates only a candidate; the
first exact event admits a lifetime and starts coverage at that event. A matching
tick range does not prove that the proc read saw this lifetime. Exit releases the
reducer and keeps the last exact identity; a later fork with a newer birth creates
a fresh incarnation in Unknown state. Final records from an exited lifetime do
not reopen it. Missing fork/exit, changed or incomplete identity, backwards
records, and scheduler contradictions invalidate the slot. The private registry
owns one slot per TID for the whole epoch, including after exit. Its limit counts
all distinct TIDs seen during that epoch; it never evicts a slot to make room.
The registry reserves its slot storage with a fallible allocation at creation.
Bootstrap samples are seeded before event processing and remain candidates
without keys or scheduler intervals until exact admission. Entries distinguish
candidates, active lifetimes with sample compatibility, and exited slots.

Both target participants in a switch or fork use the same identity/scheduler
path. Foreign processes and idle tasks do not gain slots; incomplete membership
metadata fails rather than guessing. Every slot sees each record, preserving
the scheduler's check for missing switch-outs on its CPU. A record returns up
to two closed intervals in participant order after all slots accept it. Capacity,
identity, ordering, or scheduler errors invalidate the whole registry and clear
active reducers, returning no partial result. Queries then fail explicitly.
The registry retains its generation counters and allocation until drop. It
requires ordered, loss-free input. The session bounds both the reorder queue and
retained history. Registry work per record scales with its slot count.

Per-CPU counters distinguish submitted records, reservation failures, field-read
failures, and invalid fields. Sequences advance after target selection and before
payload reads and delivery. Identity failures before selection, rejected system
events, and anchor map insertion failures have separate health counters;
at sequence exhaustion capture stops on that CPU without reusing a sequence.
A per-CPU guard rejects a raw hook that interrupts another hook. For nested
`sched_waking` and `sched_wakeup` events, it checks the task without creating
a process birth anchor. It counts wakeups known to be outside the target
separately by enclosing hook. Those wakeups do not invalidate the capture.
Rejected target wakeups, uncertain identities, and all other rejected hook
kinds cause finalization to fail with `Reentry`. The backend cannot yet report
same-program recursion suppressed by the kernel.
Health reads expose these counters, decoder/epoch failures, and rejected identity
confirmations. Reads while hooks run are separate observations; stop capture
before reconciling final counters.
Stopping attempts every detachment even if disabling the epoch fails. Dropping
the owner releases its resources, including after partial initialization failure.
See the wire crate's rustdoc for field and clock semantics.

The default `ebpf` feature prepares an object only for little-endian Android
arm64 consumers. Host builds and `--no-default-features` skip the kernel build.
The Android backend uses Aya to load probes. Voir reads the kernel's BTF directly.
In a checkout, root `build.rs` invokes the separate `ebpf/` workspace with its
own lockfile and `nightly-2026-11-16`, strips inherited userspace build settings,
and builds offline into `OUT_DIR/bpf-target`. Install the prerequisites and fetch
the pinned dependencies before the first Android source build:

```sh
rustup toolchain install nightly-2026-11-16 --profile minimal --component rust-src
cargo install bpf-linker --version 0.13.0 --locked
cargo fetch --manifest-path ebpf/Cargo.toml --locked
cargo fetch --locked
```

`bpf-linker 0.13.0` uses LLVM 23 by default; its installation needs a compatible
LLVM development environment. The build script requires that exact linker
version, validates the ELF64 BPF program, and stages `OUT_DIR/voir-ebpf.bpf.o`.
Failed source builds do not fall back to a bundled object. With `ebpf/` absent,
the same script validates `assets/voir-ebpf.bpf.o`; missing or invalid objects
fail the Android build. Both packages remain unpublished. A release package
must stage the freshly built object before packaging; no object is checked in.

Host development checks:

```sh
cargo fmt --all -- --check
cargo test --locked --offline
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
python3 .cargo/test-adb-runner.py
cargo fmt --manifest-path ebpf/Cargo.toml -- --check
```

`cargo test` includes both default workspace members. After changing dependency
versions, run `cargo fetch --locked` before the offline checks. Decode allocation
testing uses a separate optimized process and host-only DHAT dependency:

```sh
RUSTFLAGS="--cfg voir_dhat" cargo test -p voir --lib --release --locked --offline backend::decoder::memory:: -- --test-threads=1
RUSTFLAGS="--cfg voir_dhat" cargo test -p voir --lib --release --locked --offline backend::reader::memory:: -- --test-threads=1
RUSTFLAGS="--cfg voir_dhat" cargo test -p voir --lib --release --locked --offline engine::scheduler::memory:: -- --test-threads=1
RUSTFLAGS="--cfg voir_dhat" cargo test -p voir --lib --release --locked --offline engine::identity::memory:: -- --test-threads=1
RUSTFLAGS="--cfg voir_dhat" cargo test -p voir --lib --release --locked --offline engine::identity::registry::memory:: -- --test-threads=1
```

The decoder tests include exhaustive single-byte mutations and deterministic
random input. These bounded smoke tests do not claim coverage-guided fuzzing.
DHAT checks allocation in the decoder, valid stream reader, scheduler reducer,
TID slot, and registry, plus retention after reader errors and lifetime cleanup.
The identity check processes repeated fork/wakeup/switch/exit and final-switch
records on the same slot. The reducers emit intervals without retaining history.
The registry check measures its reserved storage, churn within that capacity,
capacity rejection, and release on drop. These checks do not measure history,
reorder storage, loader setup, kernel maps, ring mappings, or device RSS. Run
the instrumented suites separately.

Native tests require a physical Android arm64 device, adb, Python 3, an installed
Rust `aarch64-linux-android` target, and an Android NDK. Select the NDK path for
your machine and export its linker explicitly; the repository does not set a
default build target or an absolute NDK path:

```sh
export ANDROID_NDK_HOME=/path/to/android-ndk
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang"
export ANDROID_SERIAL=dc9358e0
export VOIR_ANDROID_DEVICE=marble
cargo test --workspace --target aarch64-linux-android --lib --tests --locked --offline -- --test-threads=1
```

The Cargo runner verifies device identity and `su` access, then checks UID 0 in
the context launching each test. It deploys into a unique temporary directory,
preserves arguments and exit status, and removes only its own files. Missing
hardware/root, emulator targets, incomplete status, and suites with no executed
tests fail. The runner is for libtest binaries; it does not run examples.
Root execution does not establish BPF loading or attachment support.
With the default feature, the native library suite loads the actual embedded
probe and validates identities across all six hooks and thread churn. A controlled
park/unpark workload checks waking on one CPU and wakeup on a thread pinned to
another CPU; the test restores its threads' original affinity. Tests also check
child-process exclusion, target death, mismatched birth metadata, a full anchor
map, ring saturation/recovery, and per-CPU loss accounting. Native fault injection
covers identity helper failure, overflowing payload addresses, invalid CPU fields,
and guard rejection/recovery; it does not force actual nested interrupts. Tests
verify disabled capture, detachment, Drop, and FD/mapping cleanup after successful
and partial failed attachment. Additional backend tests verify borrowed descriptor
ownership, empty drains, continuation after a drain budget, final loss counters,
repeated stop, missing health maps, and attachment failures at the first, middle,
or last hook. Stop failure also verifies that every hook detaches. Bootstrap cases
exercise concurrent thread churn, preexisting thread identities, target death
before activation, bounded enumeration failure, and rejected birth ranges/anchors.
Host fixtures cover malformed proc data, unusual names, truncation, overflow,
coarse birth bounds, vanished threads, and typed read failures. Support tests
verify repeated temporary attachment cleanup, disabled delivery during a known
workload, dead targets, and a deliberate UID-2000 child that reports its actual
permission-denial stage. The parent native suite still runs as verified UID 0.
Portable scheduler and identity replay tests run in the same native suite,
including the adapter from timestamped bootstrap samples. Live reconstruction
and the public session remain pending.
These tests require working BPF permissions and fail if loading or attachment
fails. `--no-default-features` tests only the portable contracts.
