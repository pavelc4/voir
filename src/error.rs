use std::fmt;
use std::time::Duration;

/// An error returned by Voir.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A process ID was zero or negative. Contains the rejected value.
    InvalidProcessId(i32),
    /// The maximum number of tracked threads was zero.
    InvalidThreadLimit(u32),
    /// Ring capacity was too small or was not a power of two, in bytes.
    InvalidRingBufferSize(u32),
    /// Retention was zero or exceeded a `u64` count of nanoseconds.
    InvalidRetention(Duration),
    /// The maximum number of pending timestamp-ordered records was zero.
    InvalidPendingRecordLimit(usize),
    /// The maximum number of retained closed intervals was zero.
    InvalidRetainedIntervalLimit(usize),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProcessId(pid) => {
                write!(
                    formatter,
                    "invalid process ID {pid}: expected a positive PID"
                )
            }
            Self::InvalidThreadLimit(count) => {
                write!(
                    formatter,
                    "invalid thread limit {count}: expected a positive count"
                )
            }
            Self::InvalidRingBufferSize(bytes) => write!(
                formatter,
                "invalid ring buffer size {bytes}: expected a power of two of at least 4096 bytes"
            ),
            Self::InvalidRetention(retention) => write!(
                formatter,
                "invalid retention {retention:?}: expected 1..={} nanoseconds",
                u64::MAX
            ),
            Self::InvalidPendingRecordLimit(limit) => write!(
                formatter,
                "invalid pending record limit {limit}: expected a positive count"
            ),
            Self::InvalidRetainedIntervalLimit(limit) => write!(
                formatter,
                "invalid retained interval limit {limit}: expected a positive count"
            ),
        }
    }
}

impl std::error::Error for Error {}

/// The operation where a support check or backend observation failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Operation {
    /// The backend was disabled at compile time.
    Backend,
    /// The build's operating system, architecture, or byte order is unsupported.
    Platform,
    /// Read or validate the platform's process clock tick rate.
    ClockTicks,
    /// Read the monotonic event clock.
    MonotonicClock,
    /// Open and validate the original process directory.
    OpenTarget,
    /// Recheck the retained process identity or its exact kernel birth.
    VerifyTarget,
    /// Sample existing threads under the configured capacity.
    Bootstrap,
    /// Read or validate the kernel adapter version.
    KernelRelease,
    /// Read the runtime page size.
    PageSize,
    /// Validate ring capacity against the runtime page size.
    RingCapacity,
    /// Read the scheduler switch format from tracefs.
    ReadSwitchFormat,
    /// Validate switch layout and state semantics.
    SwitchLayout,
    /// Read kernel BTF.
    ReadTaskBtf,
    /// Validate hook prototypes and consumed kernel fields.
    TaskLayout,
    /// Load the embedded object and allocate its maps.
    LoadObject,
    /// Set a named configuration map.
    Configure(&'static str),
    /// Load and verify a named kernel program.
    LoadProgram(&'static str),
    /// Attach to a named hook.
    Attach(&'static str),
    /// Detach a named program's link.
    Detach(&'static str),
    /// Open the userspace ring mapping.
    Ring,
    /// Create the readiness reactor.
    CreateReactor,
    /// Register the capture ring for readiness.
    RegisterRing,
    /// Wait for capture ring readiness.
    PollRing,
    /// Deregister the capture ring from the readiness reactor.
    DeregisterRing,
    /// Read a named health map.
    Health(&'static str),
    /// Validate a delivered record.
    Decode,
}

#[derive(Debug)]
pub(crate) struct BackendError {
    pub(crate) operation: Operation,
    source: Box<dyn std::error::Error + Send + Sync>,
}

impl BackendError {
    pub(crate) fn new(
        operation: Operation,
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Self {
        Self {
            operation,
            source: source.into(),
        }
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "capture {:?}: {}", self.operation, self.source)
    }
}

impl std::error::Error for BackendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum BackendFailure {
    Kernel(String),
    RingCapacity {
        bytes: u32,
        page_size: u32,
    },
    #[cfg_attr(
        not(all(
            feature = "ebpf",
            target_os = "android",
            target_arch = "aarch64",
            target_endian = "little"
        )),
        expect(
            dead_code,
            reason = "Embedded object members are checked by the Android backend"
        )
    )]
    Missing(&'static str),
    #[cfg_attr(
        not(all(
            feature = "ebpf",
            target_os = "android",
            target_arch = "aarch64",
            target_endian = "little"
        )),
        expect(
            dead_code,
            reason = "A live session consumes its one bootstrap snapshot"
        )
    )]
    MissingBootstrap,
    Epoch {
        expected: u64,
        actual: u64,
    },
}

impl fmt::Display for BackendFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kernel(release) => write!(
                formatter,
                "unsupported kernel {release:?}: expected the Linux 6.6 adapter"
            ),
            Self::RingCapacity { bytes, page_size } => write!(
                formatter,
                "ring capacity {bytes} is incompatible with page size {page_size}"
            ),
            Self::Missing(name) => write!(formatter, "missing embedded object member {name}"),
            Self::MissingBootstrap => formatter.write_str("capture has no bootstrap snapshot"),
            Self::Epoch { expected, actual } => write!(
                formatter,
                "record epoch {actual} does not match capture epoch {expected}"
            ),
        }
    }
}

impl std::error::Error for BackendFailure {}

#[cfg(any(
    test,
    all(
        feature = "ebpf",
        target_os = "android",
        target_arch = "aarch64",
        target_endian = "little"
    )
))]
#[derive(Debug)]
pub(crate) enum TargetFailure {
    Lost {
        pid: u32,
        source: Option<std::io::Error>,
    },
    Read {
        pid: u32,
        file: &'static str,
        source: std::io::Error,
    },
    Invalid {
        pid: u32,
        field: &'static str,
    },
    NotProcess {
        pid: u32,
        tgid: u32,
    },
    Changed {
        pid: u32,
        expected_ticks: u64,
        actual_ticks: u64,
    },
    ThreadLimit(u32),
    ClockTicks(i64),
}

#[cfg(any(
    test,
    all(
        feature = "ebpf",
        target_os = "android",
        target_arch = "aarch64",
        target_endian = "little"
    )
))]
impl fmt::Display for TargetFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lost { pid, .. } => write!(formatter, "target process {pid} is gone or exiting"),
            Self::Read { pid, file, source } => {
                write!(formatter, "read /proc/{pid}/{file}: {source}")
            }
            Self::Invalid { pid, field } => write!(formatter, "invalid /proc/{pid} {field}"),
            Self::NotProcess { pid, tgid } => {
                write!(formatter, "target {pid} is a thread of process {tgid}")
            }
            Self::Changed {
                pid,
                expected_ticks,
                actual_ticks,
            } => write!(
                formatter,
                "target {pid} birth changed from tick {expected_ticks} to {actual_ticks}"
            ),
            Self::ThreadLimit(limit) => {
                write!(formatter, "bootstrap exceeds the {limit} thread limit")
            }
            Self::ClockTicks(ticks) => {
                write!(formatter, "unsupported clock ticks per second: {ticks}")
            }
        }
    }
}

#[cfg(any(
    test,
    all(
        feature = "ebpf",
        target_os = "android",
        target_arch = "aarch64",
        target_endian = "little"
    )
))]
impl std::error::Error for TargetFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Lost {
                source: Some(source),
                ..
            }
            | Self::Read { source, .. } => Some(source),
            _ => None,
        }
    }
}
