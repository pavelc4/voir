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
        }
    }
}

impl std::error::Error for Error {}
