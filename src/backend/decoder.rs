use std::fmt;
use std::num::{NonZeroU32, NonZeroU64};

use voir_wire::{
    EXIT_SIZE, FORK_SIZE, HEADER_SIZE, KIND_EXIT, KIND_FORK, KIND_SWITCH, KIND_WAKEUP,
    KIND_WAKEUP_NEW, KIND_WAKING, SWITCH_PREEMPTED, SWITCH_SIZE, SWITCH_STATE_MASK, VERSION,
    WAKE_SIZE,
};

use crate::observation::{Event, Meta, Record, TaskIdentity, WakeKind};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DecodeError {
    Length { expected: usize, actual: usize },
    Version(u16),
    Kind(u16),
    Field { name: &'static str, value: u64 },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length { expected, actual } => {
                write!(
                    formatter,
                    "invalid wire length {actual}: expected {expected} bytes"
                )
            }
            Self::Version(version) => write!(formatter, "unsupported wire version {version}"),
            Self::Kind(kind) => write!(formatter, "unknown wire record kind {kind}"),
            Self::Field { name, value } => write!(formatter, "invalid wire field {name}: {value}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Validates exactly one little-endian record, without alignment or heap needs.
pub(crate) fn decode(bytes: &[u8]) -> Result<Record, DecodeError> {
    if bytes.len() < usize::from(HEADER_SIZE) {
        return Err(DecodeError::Length {
            expected: usize::from(HEADER_SIZE),
            actual: bytes.len(),
        });
    }
    let version = u16_at(bytes, 0)?;
    if version != VERSION {
        return Err(DecodeError::Version(version));
    }
    let kind = u16_at(bytes, 4)?;
    let expected = match kind {
        KIND_SWITCH => SWITCH_SIZE,
        KIND_WAKEUP | KIND_WAKEUP_NEW | KIND_WAKING => WAKE_SIZE,
        KIND_FORK => FORK_SIZE,
        KIND_EXIT => EXIT_SIZE,
        _ => return Err(DecodeError::Kind(kind)),
    };
    if bytes.len() != usize::from(expected) {
        return Err(DecodeError::Length {
            expected: usize::from(expected),
            actual: bytes.len(),
        });
    }
    let size = u16_at(bytes, 2)?;
    if size != expected {
        return Err(DecodeError::Field {
            name: "size",
            value: u64::from(size),
        });
    }
    zero("flags", u64::from(u16_at(bytes, 6)?))?;
    zero("header.reserved", u64::from(u32_at(bytes, 36)?))?;
    let cpu = signed_range("cpu", u32_at(bytes, 32)?)?;
    let meta = Meta {
        ktime_ns: u64_at(bytes, 8)?,
        sequence: nonzero("sequence", u64_at(bytes, 16)?)?,
        session_epoch: nonzero("session_epoch", u64_at(bytes, 24)?)?,
        cpu,
    };
    let event = match kind {
        KIND_SWITCH => {
            let prev_state = u64_at(bytes, 72)?;
            if prev_state & !SWITCH_STATE_MASK != 0
                || (prev_state & SWITCH_PREEMPTED != 0 && prev_state != SWITCH_PREEMPTED)
            {
                return Err(DecodeError::Field {
                    name: "prev_state",
                    value: prev_state,
                });
            }
            Event::Switch {
                prev: task(bytes, 40, cpu, true)?,
                next: task(bytes, 56, cpu, true)?,
                prev_state,
            }
        }
        KIND_WAKEUP | KIND_WAKEUP_NEW | KIND_WAKING => {
            zero("wake.reserved", u64::from(u32_at(bytes, 60)?))?;
            Event::Wake {
                task: task(bytes, 40, cpu, false)?,
                target_cpu: signed_range("target_cpu", u32_at(bytes, 56)?)?,
                kind: match kind {
                    KIND_WAKEUP => WakeKind::Wakeup,
                    KIND_WAKEUP_NEW => WakeKind::WakeupNew,
                    _ => WakeKind::Waking,
                },
            }
        }
        KIND_FORK => Event::Fork {
            parent: task(bytes, 40, cpu, false)?,
            child: task(bytes, 56, cpu, false)?,
        },
        KIND_EXIT => Event::Exit {
            task: task(bytes, 40, cpu, false)?,
        },
        _ => return Err(DecodeError::Kind(kind)),
    };
    Ok(Record { meta, event })
}

fn task(
    bytes: &[u8],
    offset: usize,
    cpu: u32,
    allow_idle: bool,
) -> Result<TaskIdentity, DecodeError> {
    let tid = signed_range("tid", u32_at(bytes, offset)?)?;
    let process_id = signed_range("tgid", u32_at(bytes, offset + 4)?)?;
    let start = u64_at(bytes, offset + 8)?;
    let Some(tid) = NonZeroU32::new(tid) else {
        if !allow_idle {
            return Err(DecodeError::Field {
                name: "tid",
                value: 0,
            });
        }
        zero("idle.tgid", u64::from(process_id))?;
        zero("idle.start_boottime_ns", start)?;
        return Ok(TaskIdentity::Idle { cpu });
    };
    Ok(TaskIdentity::Thread {
        tid,
        tgid: NonZeroU32::new(process_id),
        start_boottime_ns: NonZeroU64::new(start),
    })
}

fn zero(name: &'static str, value: u64) -> Result<(), DecodeError> {
    if value != 0 {
        return Err(DecodeError::Field { name, value });
    }
    Ok(())
}

fn signed_range(name: &'static str, value: u32) -> Result<u32, DecodeError> {
    if i32::try_from(value).is_err() {
        return Err(DecodeError::Field {
            name,
            value: u64::from(value),
        });
    }
    Ok(value)
}

fn nonzero(name: &'static str, value: u64) -> Result<NonZeroU64, DecodeError> {
    NonZeroU64::new(value).ok_or(DecodeError::Field { name, value })
}

fn read<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], DecodeError> {
    bytes
        .get(offset..offset + N)
        .and_then(|slice| slice.try_into().ok())
        .ok_or(DecodeError::Length {
            expected: offset + N,
            actual: bytes.len(),
        })
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, DecodeError> {
    Ok(u16::from_le_bytes(read(bytes, offset)?))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, DecodeError> {
    Ok(u32::from_le_bytes(read(bytes, offset)?))
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64, DecodeError> {
    Ok(u64::from_le_bytes(read(bytes, offset)?))
}

#[cfg(test)]
mod tests;

#[cfg(all(test, voir_dhat, not(target_os = "android")))]
mod memory;
