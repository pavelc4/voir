use std::{
    fs,
    io::{self, Read},
    num::{NonZeroU64, NonZeroUsize},
    os::fd::{AsFd, BorrowedFd},
};

use aya::{
    Ebpf, EbpfLoader,
    maps::{Array, HashMap, MapData, MapError, PerCpuArray, RingBuf},
    programs::{RawTracePoint, raw_trace_point::RawTracePointLinkId},
};
use voir_wire::{
    GUARD_COUNT, GUARD_WAKE_OTHER, GUARD_WAKE_STRIDE, GUARD_WAKE_TARGET, GUARD_WAKE_UNKNOWN,
    STAT_COUNT, TASK_OFFSET_COUNT,
};

use super::{capabilities, reader::Reader};
use crate::{
    SessionConfig,
    engine::identity::snapshot::Snapshot,
    error::{BackendError, BackendFailure, Operation},
    observation::{
        Record,
        health::{CpuHealth, Health, RejectedWakeups},
    },
    session::bootstrap::{self, Process},
};

pub(super) const EPOCH_MAP: &str = ".data.epoch";
pub(super) const TGID_MAP: &str = ".data.tgid";
pub(super) const OFFSET_MAP: &str = ".data.offsets";

pub(super) const HOOKS: [(&str, &str); 6] = [
    ("voir_sched_switch", "sched_switch"),
    ("voir_sched_fork", "sched_process_fork"),
    ("voir_sched_exit", "sched_process_exit"),
    ("voir_sched_wakeup", "sched_wakeup"),
    ("voir_sched_wakeup_new", "sched_wakeup_new"),
    ("voir_sched_waking", "sched_waking"),
];

unsafe extern "C" {
    fn getpagesize() -> i32;
    fn sysconf(name: std::ffi::c_int) -> std::ffi::c_long;
}

fn missing(operation: Operation, name: &'static str) -> BackendError {
    BackendError::new(operation, BackendFailure::Missing(name))
}

pub(super) fn target(config: &SessionConfig) -> Result<Process, BackendError> {
    // SAFETY: Bionic defines _SC_CLK_TCK as 6; sysconf takes no pointers or ownership.
    let tick_ns = bootstrap::tick_ns(unsafe { sysconf(6) })?;
    Process::open(config.target(), tick_ns)
}

pub(super) fn prepare(config: &SessionConfig, target: &Process) -> Result<Ebpf, BackendError> {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map_err(|error| BackendError::new(Operation::KernelRelease, error))?;
    capabilities::kernel_release(&release)?;
    // SAFETY: Bionic's getpagesize has no arguments and no ownership or pointer requirements.
    let page_size = u32::try_from(unsafe { getpagesize() })
        .map_err(|error| BackendError::new(Operation::PageSize, error))?;
    capabilities::ring_capacity(config.ring_buffer_bytes(), page_size)?;
    let format = fs::read_to_string("/sys/kernel/tracing/events/sched/sched_switch/format")
        .map_err(|error| BackendError::new(Operation::ReadSwitchFormat, error))?;
    super::layout::validate_switch_format(&format)
        .map_err(|error| BackendError::new(Operation::SwitchLayout, error))?;
    let mut btf = Vec::new();
    fs::File::open("/sys/kernel/btf/vmlinux")
        .and_then(|file| file.take(64 * 1024 * 1024 + 1).read_to_end(&mut btf))
        .map_err(|error| BackendError::new(Operation::ReadTaskBtf, error))?;
    let offsets = super::task_layout::validate(&btf)
        .map_err(|error| BackendError::new(Operation::TaskLayout, error))?;
    let mut bpf = load_object(super::PROBE_OBJECT, config.ring_buffer_bytes())?;
    let operation = Operation::Configure("TASK_OFFSETS");
    Array::<_, [u64; TASK_OFFSET_COUNT]>::try_from(
        bpf.map_mut(OFFSET_MAP)
            .ok_or_else(|| missing(operation, OFFSET_MAP))?,
    )
    .and_then(|mut map| map.set(0, &offsets, 0))
    .map_err(|error| BackendError::new(operation, error))?;
    let operation = Operation::Configure("TARGET_TGID");
    Array::<_, u32>::try_from(
        bpf.map_mut(TGID_MAP)
            .ok_or_else(|| missing(operation, TGID_MAP))?,
    )
    .and_then(|mut map| map.set(0, &config.target().pid().unsigned_abs(), 0))
    .map_err(|error| BackendError::new(operation, error))?;
    let operation = Operation::Configure("TARGET_START_RANGE");
    let range = target
        .birth_window()
        .map_err(|error| BackendError::new(operation, error))?;
    Array::<_, [u64; 2]>::try_from(
        bpf.map_mut("TARGET_START_RANGE")
            .ok_or_else(|| missing(operation, "TARGET_START_RANGE"))?,
    )
    .and_then(|mut map| map.set(0, &range, 0))
    .map_err(|error| BackendError::new(operation, error))?;
    for (name, _) in HOOKS {
        let operation = Operation::LoadProgram(name);
        let program: &mut RawTracePoint = bpf
            .program_mut(name)
            .ok_or_else(|| missing(operation, name))?
            .try_into()
            .map_err(|error| BackendError::new(operation, error))?;
        program
            .load()
            .map_err(|error| BackendError::new(operation, error))?;
    }
    Ok(bpf)
}

fn load_object(bytes: &[u8], capacity: u32) -> Result<Ebpf, BackendError> {
    EbpfLoader::new()
        .map_max_entries("EVENTS", capacity)
        .load(bytes)
        .map_err(|error| BackendError::new(Operation::LoadObject, error))
}

fn map_ring(bpf: &mut Ebpf) -> Result<RingBuf<MapData>, BackendError> {
    let map = bpf
        .take_map("EVENTS")
        .ok_or_else(|| missing(Operation::Ring, "EVENTS"))?;
    RingBuf::try_from(map).map_err(|error| BackendError::new(Operation::Ring, error))
}

fn confirm_anchor(bpf: &Ebpf, target: &Process) -> Result<Option<u64>, BackendError> {
    let operation = Operation::VerifyTarget;
    let anchor = HashMap::<_, u32, u64>::try_from(
        bpf.map("TARGET_START")
            .ok_or_else(|| missing(operation, "TARGET_START"))?,
    )
    .and_then(|map| map.get(&0, 0));
    let start = match anchor {
        Ok(start) => start,
        Err(MapError::KeyNotFound) => return Ok(None),
        Err(error) => return Err(BackendError::new(operation, error)),
    };
    target
        .verify_birth(start)
        .map_err(|error| BackendError::new(operation, error))?;
    target.verify()?;
    Ok(Some(start))
}

#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct Drain {
    pub(crate) consumed: usize,
    pub(crate) delivered: usize,
    /// The caller must continue draining; this does not assert that another record exists.
    pub(crate) budget_exhausted: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    Active,
    Stopped,
    Drained,
    StopFailed,
}

pub(crate) struct Capture {
    bpf: Ebpf,
    ring: RingBuf<MapData>,
    reader: Reader,
    links: Vec<(&'static str, RawTracePointLinkId)>,
    target: Process,
    anchor_verified: bool,
    identity_errors: u64,
    state: State,
    pub(crate) bootstrap: Option<Snapshot>,
}

impl Capture {
    pub(crate) fn check_support(config: &SessionConfig) -> Result<(), BackendError> {
        let mut capture = Self::attached(config, NonZeroU64::MIN)?;
        capture.verify_target()?;
        capture.stop()
    }

    pub(crate) fn open(config: &SessionConfig, epoch: NonZeroU64) -> Result<Self, BackendError> {
        let mut capture = Self::attached(config, epoch)?;
        capture.activate(epoch)?;
        capture.bootstrap = Some(capture.target.snapshot(config.max_threads())?);
        capture.anchor_verified = confirm_anchor(&capture.bpf, &capture.target)?.is_some();
        Ok(capture)
    }

    fn attached(config: &SessionConfig, epoch: NonZeroU64) -> Result<Self, BackendError> {
        let mut capture = Self::prepared(config, epoch)?;
        for (name, hook) in HOOKS {
            capture.attach(name, hook)?;
        }
        Ok(capture)
    }

    fn prepared(config: &SessionConfig, epoch: NonZeroU64) -> Result<Self, BackendError> {
        let target = target(config)?;
        let mut bpf = prepare(config, &target)?;
        let ring = map_ring(&mut bpf)?;
        Ok(Self {
            bpf,
            ring,
            reader: Reader::new(epoch),
            links: Vec::with_capacity(HOOKS.len()),
            target,
            anchor_verified: false,
            identity_errors: 0,
            state: State::Active,
            bootstrap: None,
        })
    }

    pub(crate) fn verify_target(&self) -> Result<(), BackendError> {
        self.target.verify()
    }

    pub(crate) fn take_bootstrap(&mut self) -> Result<(Snapshot, NonZeroU64), BackendError> {
        self.bootstrap
            .take()
            .map(|snapshot| (snapshot, self.target.tick_ns()))
            .ok_or_else(|| {
                BackendError::new(Operation::Bootstrap, BackendFailure::MissingBootstrap)
            })
    }

    fn activate(&mut self, epoch: NonZeroU64) -> Result<(), BackendError> {
        self.target.verify()?;
        self.state = State::Active;
        self.epoch(epoch.get())
    }

    fn attach(&mut self, name: &'static str, hook: &'static str) -> Result<(), BackendError> {
        let operation = Operation::Attach(hook);
        let program: &mut RawTracePoint = self
            .bpf
            .program_mut(name)
            .ok_or_else(|| missing(operation, name))?
            .try_into()
            .map_err(|error| BackendError::new(operation, error))?;
        let link = program
            .attach(hook)
            .map_err(|error| BackendError::new(operation, error))?;
        self.links.push((name, link));
        Ok(())
    }

    fn epoch(&mut self, epoch: u64) -> Result<(), BackendError> {
        let operation = Operation::Configure("SESSION_EPOCH");
        Array::<_, u64>::try_from(
            self.bpf
                .map_mut(EPOCH_MAP)
                .ok_or_else(|| missing(operation, EPOCH_MAP))?,
        )
        .and_then(|mut map| map.set(0, &epoch, 0))
        .map_err(|error| BackendError::new(operation, error))
    }

    pub(crate) fn stop(&mut self) -> Result<(), BackendError> {
        let mut failed = self.epoch(0).err();
        for (name, link) in self.links.drain(..) {
            let operation = Operation::Detach(name);
            let result = (|| {
                let program: &mut RawTracePoint = self
                    .bpf
                    .program_mut(name)
                    .ok_or_else(|| missing(operation, name))?
                    .try_into()
                    .map_err(|error| BackendError::new(operation, error))?;
                program
                    .detach(link)
                    .map_err(|error| BackendError::new(operation, error))
            })();
            if let Err(error) = result {
                failed.get_or_insert(error);
            }
        }
        if failed.is_some() || self.state == State::StopFailed {
            self.state = State::StopFailed;
        } else {
            self.state = State::Stopped;
        }
        failed.map_or(Ok(()), Err)
    }

    pub(crate) fn is_stopped(&self) -> bool {
        matches!(self.state, State::Stopped | State::Drained)
    }

    pub(crate) fn drain(
        &mut self,
        budget: NonZeroUsize,
        mut consume: impl FnMut(Result<Record, BackendError>),
    ) -> Drain {
        if self.state == State::Drained {
            self.state = State::Stopped;
        }
        let mut report = Drain::default();
        for _ in 0..budget.get() {
            let Some(item) = self.ring.next() else {
                if self.state == State::Stopped {
                    self.state = State::Drained;
                }
                return report;
            };
            let mut record = self.reader.decode(&item);
            if record.is_ok() && !self.anchor_verified {
                match confirm_anchor(&self.bpf, &self.target) {
                    Ok(Some(_)) => self.anchor_verified = true,
                    result => {
                        self.identity_errors = self.identity_errors.saturating_add(1);
                        record = Err(result.err().unwrap_or_else(|| {
                            missing(Operation::VerifyTarget, "TARGET_START anchor")
                        }));
                    }
                }
            }
            report.consumed += 1;
            report.delivered += usize::from(record.is_ok());
            consume(record);
        }
        report.budget_exhausted = true;
        report
    }

    pub(crate) fn health(&self) -> Result<Health, BackendError> {
        let operation = Operation::Health("SCHED_STATS");
        let stats = PerCpuArray::<_, [u64; STAT_COUNT]>::try_from(
            self.bpf
                .map("SCHED_STATS")
                .ok_or_else(|| missing(operation, "SCHED_STATS"))?,
        )
        .and_then(|map| map.get(&0, 0))
        .map_err(|error| BackendError::new(operation, error))?;
        let operation = Operation::Health("SCHED_GUARD");
        let guards = PerCpuArray::<_, [u64; GUARD_COUNT]>::try_from(
            self.bpf
                .map("SCHED_GUARD")
                .ok_or_else(|| missing(operation, "SCHED_GUARD"))?,
        )
        .and_then(|map| map.get(&0, 0))
        .map_err(|error| BackendError::new(operation, error))?;
        if stats.len() != guards.len() {
            return Err(BackendError::new(
                operation,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "counter and guard CPU counts differ",
                ),
            ));
        }
        let per_cpu = stats
            .iter()
            .zip(guards.iter())
            .map(|(stats, guard)| {
                let wakes = |offset: usize| {
                    std::array::from_fn(|index| RejectedWakeups {
                        target: guard[offset + GUARD_WAKE_TARGET + index],
                        other: guard[offset + GUARD_WAKE_OTHER + index],
                        unknown: guard[offset + GUARD_WAKE_UNKNOWN + index],
                    })
                };
                CpuHealth {
                    counters: *stats,
                    rejected_reentry: std::array::from_fn(|index| guard[index + 1]),
                    wakeups: wakes(0),
                    wakings: wakes(GUARD_WAKE_STRIDE),
                    busy: guard[0] != 0,
                }
            })
            .collect();
        Ok(Health {
            epoch: self.reader.epoch(),
            finalized: self.state == State::Drained,
            per_cpu,
            decoder_errors: self.reader.errors,
            identity_errors: self.identity_errors,
        })
    }
}

impl AsFd for Capture {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.ring.as_fd()
    }
}

#[cfg(test)]
mod tests;
