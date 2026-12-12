use std::fmt;

/// An error returned by Voir.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A process ID was zero or negative. Contains the rejected value.
    InvalidProcessId(i32),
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
        }
    }
}

impl std::error::Error for Error {}
