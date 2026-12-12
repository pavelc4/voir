use std::num::{NonZeroU32, NonZeroU64};

/// Validated task metadata; presence does not by itself establish continuity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TaskIdentity {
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WakeKind {
    Wakeup,
    WakeupNew,
    Waking,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Event {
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Record {
    pub(crate) meta: Meta,
    pub(crate) event: Event,
}
