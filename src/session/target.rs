use crate::Error;

/// A process target with a positive process ID (TGID).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    pid: i32,
}

impl Target {
    /// Constructs a target from a process ID.
    ///
    /// This validates only the numeric ID. Process existence, identity, and
    /// attachment permissions are not checked.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidProcessId`] if `pid` is zero or negative.
    pub fn process(pid: i32) -> Result<Self, Error> {
        if pid <= 0 {
            return Err(Error::InvalidProcessId(pid));
        }

        Ok(Self { pid })
    }

    /// Returns the validated process ID (TGID).
    #[must_use]
    pub const fn pid(&self) -> i32 {
        self.pid
    }
}

#[cfg(test)]
mod tests {
    use super::Target;
    use crate::Error;

    #[test]
    fn process_accepts_positive_pids() {
        for pid in [1, 42, i32::MAX] {
            let target = Target::process(pid).expect("positive PID is valid");
            assert_eq!(target.pid(), pid);
        }
    }

    #[test]
    fn process_rejects_zero() {
        assert_eq!(Target::process(0), Err(Error::InvalidProcessId(0)));
    }

    #[test]
    fn process_rejects_negative_pids() {
        for pid in [i32::MIN, -42, -1] {
            assert_eq!(Target::process(pid), Err(Error::InvalidProcessId(pid)));
        }
    }
}
