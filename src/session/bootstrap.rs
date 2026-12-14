use std::{
    fs::{self, File},
    io::{self, Read},
    num::NonZeroU64,
    os::fd::{AsRawFd, RawFd},
    path::PathBuf,
    time::Instant,
};

use crate::{
    Target,
    engine::identity::snapshot::{Snapshot, ThreadSnapshot},
    error::{BackendError, Operation, TargetFailure},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stat {
    tid: u32,
    state: u8,
    start_ticks: u64,
}

fn invalid(pid: u32, field: &'static str) -> TargetFailure {
    TargetFailure::Invalid { pid, field }
}

fn decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0_u64, |value, byte| {
        byte.is_ascii_digit()
            .then_some(u64::from(byte.wrapping_sub(b'0')))
            .and_then(|digit| value.checked_mul(10)?.checked_add(digit))
    })
}

fn parse_stat(bytes: &[u8], expected: u32) -> Result<Stat, TargetFailure> {
    let open = bytes.iter().position(|byte| *byte == b'(');
    let close = bytes.iter().rposition(|byte| *byte == b')');
    let (Some(open), Some(close)) = (open, close) else {
        return Err(invalid(expected, "stat comm"));
    };
    if open < 2 || close < open || bytes.get(close + 1) != Some(&b' ') {
        return Err(invalid(expected, "stat comm"));
    }
    if bytes[open - 1] != b' ' || decimal(&bytes[..open - 1]) != Some(u64::from(expected)) {
        return Err(invalid(expected, "stat pid"));
    }
    let mut fields = bytes[close + 2..]
        .split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty());
    let state = fields
        .next()
        .ok_or_else(|| invalid(expected, "stat state"))?;
    if state.len() != 1 || !state[0].is_ascii_alphabetic() {
        return Err(invalid(expected, "stat state"));
    }
    let start_ticks = fields
        .nth(18)
        .and_then(decimal)
        .ok_or_else(|| invalid(expected, "stat starttime"))?;
    Ok(Stat {
        tid: expected,
        state: state[0],
        start_ticks,
    })
}

fn parse_tgid(bytes: &[u8], pid: u32) -> Result<u32, TargetFailure> {
    let mut found = None;
    for line in bytes.split(|byte| *byte == b'\n') {
        if let Some(value) = line.strip_prefix(b"Tgid:") {
            let mut fields = value
                .split(u8::is_ascii_whitespace)
                .filter(|field| !field.is_empty());
            let tgid = fields
                .next()
                .and_then(decimal)
                .and_then(|value| u32::try_from(value).ok());
            if found.is_some() || tgid == Some(0) || tgid.is_none() || fields.next().is_some() {
                return Err(invalid(pid, "status Tgid"));
            }
            found = tgid;
        }
    }
    found.ok_or_else(|| invalid(pid, "status Tgid"))
}

fn gone(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(3)
}

fn read_error(pid: u32, file: &'static str, source: io::Error) -> TargetFailure {
    if gone(&source) {
        TargetFailure::Lost {
            pid,
            source: Some(source),
        }
    } else {
        TargetFailure::Read { pid, file, source }
    }
}

fn proc_path(fd: RawFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{fd}"))
}

fn read(
    path: PathBuf,
    pid: u32,
    file: &'static str,
    limit: usize,
) -> Result<Vec<u8>, TargetFailure> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| read_error(pid, file, error))?;
    if bytes.len() > limit {
        return Err(invalid(pid, file));
    }
    Ok(bytes)
}

fn alive(stat: Stat) -> Result<Stat, TargetFailure> {
    if matches!(stat.state, b'Z' | b'X' | b'x') {
        return Err(TargetFailure::Lost {
            pid: stat.tid,
            source: None,
        });
    }
    Ok(stat)
}

pub(crate) fn monotonic_ns() -> io::Result<u64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: now is a writable timespec for this platform and is only borrowed for this call.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now) } != 0 {
        return Err(io::Error::last_os_error());
    }
    u64::try_from(now.tv_sec)
        .ok()
        .and_then(|s| s.checked_mul(1_000_000_000))
        .and_then(|s| s.checked_add(u64::try_from(now.tv_nsec).ok()?))
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

pub(crate) fn tick_ns(ticks: i64) -> Result<NonZeroU64, BackendError> {
    let hz = u64::try_from(ticks)
        .ok()
        .filter(|hz| *hz != 0 && 1_000_000_000_u64.is_multiple_of(*hz));
    hz.and_then(|hz| NonZeroU64::new(1_000_000_000 / hz))
        .ok_or_else(|| BackendError::new(Operation::ClockTicks, TargetFailure::ClockTicks(ticks)))
}

pub(crate) struct Process {
    directory: File,
    pub(crate) pid: u32,
    start_ticks: u64,
    tick_ns: NonZeroU64,
}

impl Process {
    pub(crate) fn open(target: Target, tick_ns: NonZeroU64) -> Result<Self, BackendError> {
        let pid = target.pid().unsigned_abs();
        let directory = File::open(format!("/proc/{pid}")).map_err(|error| {
            BackendError::new(Operation::OpenTarget, read_error(pid, "", error))
        })?;
        Self::from_directory(directory, pid, tick_ns)
            .map_err(|error| BackendError::new(Operation::OpenTarget, error))
    }

    fn from_directory(
        directory: File,
        pid: u32,
        tick_ns: NonZeroU64,
    ) -> Result<Self, TargetFailure> {
        let path = proc_path(directory.as_raw_fd());
        let before = alive(parse_stat(
            &read(path.join("stat"), pid, "stat", 4096)?,
            pid,
        )?)?;
        let tgid = parse_tgid(&read(path.join("status"), pid, "status", 64 * 1024)?, pid)?;
        if tgid != pid {
            return Err(TargetFailure::NotProcess { pid, tgid });
        }
        let process = Self {
            directory,
            pid,
            start_ticks: before.start_ticks,
            tick_ns,
        };
        process.verify_inner()?;
        process.birth_window()?;
        Ok(process)
    }

    pub(crate) fn birth_window(&self) -> Result<[u64; 2], TargetFailure> {
        let min = self.start_ticks.checked_mul(self.tick_ns.get());
        let max = self
            .start_ticks
            .checked_add(1)
            .and_then(|ticks| ticks.checked_mul(self.tick_ns.get()));
        match (min, max) {
            (Some(min), Some(max)) if min < max => Ok([min, max]),
            _ => Err(invalid(self.pid, "starttime range")),
        }
    }

    pub(crate) fn verify_birth(&self, start_ns: u64) -> Result<(), TargetFailure> {
        let [min, max] = self.birth_window()?;
        if start_ns == 0 || start_ns < min || start_ns >= max {
            return Err(TargetFailure::Changed {
                pid: self.pid,
                expected_ticks: self.start_ticks,
                actual_ticks: start_ns / self.tick_ns,
            });
        }
        Ok(())
    }

    fn verify_inner(&self) -> Result<(), TargetFailure> {
        // The open proc directory keeps later reads bound to the original process after PID reuse.
        let path = proc_path(self.directory.as_raw_fd()).join("stat");
        let current = alive(parse_stat(&read(path, self.pid, "stat", 4096)?, self.pid)?)?;
        if current.start_ticks != self.start_ticks {
            return Err(TargetFailure::Changed {
                pid: self.pid,
                expected_ticks: self.start_ticks,
                actual_ticks: current.start_ticks,
            });
        }
        Ok(())
    }

    pub(crate) fn verify(&self) -> Result<(), BackendError> {
        self.verify_inner()
            .map_err(|error| BackendError::new(Operation::VerifyTarget, error))
    }

    #[cfg_attr(
        not(all(
            feature = "ebpf",
            target_os = "android",
            target_arch = "aarch64",
            target_endian = "little"
        )),
        expect(
            dead_code,
            reason = "Live capture uses the clock to reconcile bootstrap samples"
        )
    )]
    pub(crate) const fn tick_ns(&self) -> NonZeroU64 {
        self.tick_ns
    }

    pub(crate) fn snapshot(&self, max_threads: u32) -> Result<Snapshot, BackendError> {
        let snapshot = || -> Result<Snapshot, TargetFailure> {
            self.verify_inner()?;
            let started_at = Instant::now();
            let task = proc_path(self.directory.as_raw_fd()).join("task");
            let entries =
                fs::read_dir(&task).map_err(|error| read_error(self.pid, "task", error))?;
            let mut threads = Vec::new();
            let mut vanished = 0;
            for (index, entry) in entries.enumerate() {
                if index >= max_threads as usize {
                    return Err(TargetFailure::ThreadLimit(max_threads));
                }
                let entry = entry.map_err(|error| read_error(self.pid, "task", error))?;
                let name = entry.file_name();
                let tid = name
                    .to_str()
                    .and_then(|name| decimal(name.as_bytes()))
                    .and_then(|tid| u32::try_from(tid).ok())
                    .filter(|tid| *tid != 0 && *tid <= i32::MAX.unsigned_abs())
                    .ok_or_else(|| invalid(self.pid, "task tid"))?;
                let clock = || monotonic_ns().map_err(|e| read_error(tid, "CLOCK_MONOTONIC", e));
                let before = clock()?;
                let stat = read(entry.path().join("stat"), tid, "task stat", 4096)
                    .and_then(|bytes| parse_stat(&bytes, tid))
                    .and_then(alive);
                match stat {
                    Ok(stat) => threads.push(ThreadSnapshot {
                        tid,
                        start_ticks: stat.start_ticks,
                        read_ns: (before, clock()?),
                        sampled_at: Instant::now(),
                    }),
                    Err(TargetFailure::Lost { .. }) => vanished += 1,
                    Err(error) => return Err(error),
                }
            }
            self.verify_inner()?;
            if !threads.iter().any(|thread| thread.tid == self.pid) {
                return Err(TargetFailure::Lost {
                    pid: self.pid,
                    source: None,
                });
            }
            Ok(Snapshot {
                process: self.pid,
                started_at,
                finished_at: Instant::now(),
                threads,
                vanished,
            })
        };
        snapshot().map_err(|error| BackendError::new(Operation::Bootstrap, error))
    }
}

#[cfg(test)]
mod tests;
