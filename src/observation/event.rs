use std::{
    fmt,
    num::{NonZeroU32, NonZeroU64},
};

/// Validated task metadata; presence does not by itself establish continuity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskIdentity {
    Idle {
        cpu: u32,
    },
    Thread {
        tid: NonZeroU32,
        tgid: Option<NonZeroU32>,
        /// Boot-time identity metadata, not the monotonic event clock.
        start_boottime_ns: Option<NonZeroU64>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Meta {
    /// Kernel monotonic nanoseconds, excluding suspend.
    pub(crate) ktime_ns: u64,
    pub(crate) sequence: NonZeroU64,
    pub(crate) session_epoch: NonZeroU64,
    pub(crate) cpu: u32,
}

/// A successful wake, first activation, or wake attempt respectively.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeKind {
    Wakeup,
    WakeupNew,
    Waking,
}

/// Scheduler or lifecycle transition, including both sides of switches and forks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Event {
    Switch {
        prev: TaskIdentity,
        next: TaskIdentity,
        prev_state: u64,
    },
    Wake {
        task: TaskIdentity,
        target_cpu: u32,
        kind: WakeKind,
    },
    Fork {
        parent: TaskIdentity,
        child: TaskIdentity,
    },
    Exit {
        task: TaskIdentity,
    },
}

/// A validated event in reduction order. Identity continuity depends on session quality.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    pub(crate) meta: Meta,
    pub(crate) event: Event,
}

impl Record {
    /// Source time in kernel monotonic nanoseconds, excluding suspend.
    #[must_use]
    pub const fn time_ns(self) -> u64 {
        self.meta.ktime_ns
    }

    /// CPU running the hook, which can differ from a wake's destination.
    #[must_use]
    pub const fn cpu(self) -> u32 {
        self.meta.cpu
    }

    /// Per-CPU attempt sequence within the capture epoch.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.meta.sequence.get()
    }

    /// Epoch shared with task keys from this session.
    #[must_use]
    pub const fn session_epoch(self) -> u64 {
        self.meta.session_epoch.get()
    }

    /// Validated scheduler payload.
    #[must_use]
    pub const fn kind(self) -> Event {
        self.event
    }
}

impl fmt::Display for TaskIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Idle { cpu } => write!(formatter, "idle(cpu={cpu})"),
            Self::Thread {
                tid,
                tgid: Some(tgid),
                ..
            } => write!(formatter, "tid={tid} tgid={tgid}"),
            Self::Thread {
                tid, tgid: None, ..
            } => write!(formatter, "tid={tid}"),
        }
    }
}

impl fmt::Display for WakeKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Wakeup => "wakeup",
            Self::WakeupNew => "wakeup_new",
            Self::Waking => "waking",
        })
    }
}

impl fmt::Display for Event {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Switch {
                prev,
                next,
                prev_state,
            } => write!(
                formatter,
                "switch prev=({prev}) next=({next}) prev_state={prev_state}"
            ),
            Self::Wake {
                task,
                target_cpu,
                kind,
            } => write!(formatter, "{kind} task=({task}) target_cpu={target_cpu}"),
            Self::Fork { parent, child } => {
                write!(formatter, "fork parent=({parent}) child=({child})")
            }
            Self::Exit { task } => write!(formatter, "exit task=({task})"),
        }
    }
}

impl fmt::Display for Record {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "t={} cpu={} seq={} epoch={} {}",
            self.time_ns(),
            self.cpu(),
            self.sequence(),
            self.session_epoch(),
            self.kind(),
        )
    }
}
