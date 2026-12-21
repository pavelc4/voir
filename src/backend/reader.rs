use std::num::NonZeroU64;

use crate::{
    error::{BackendError, BackendFailure, Operation},
    observation::Record,
};

pub(super) struct Reader {
    epoch: NonZeroU64,
    pub(super) errors: u64,
}

impl Reader {
    pub(super) fn new(epoch: NonZeroU64) -> Self {
        Self { epoch, errors: 0 }
    }

    pub(super) fn epoch(&self) -> NonZeroU64 {
        self.epoch
    }

    pub(super) fn decode(&mut self, bytes: &[u8]) -> Result<Record, BackendError> {
        let result = super::decoder::decode(bytes)
            .map_err(|error| BackendError::new(Operation::Decode, error))
            .and_then(|record| {
                if record.meta.session_epoch == self.epoch {
                    Ok(record)
                } else {
                    Err(BackendError::new(
                        Operation::Decode,
                        BackendFailure::Epoch {
                            expected: self.epoch.get(),
                            actual: record.meta.session_epoch.get(),
                        },
                    ))
                }
            });
        if result.is_err() {
            self.errors = self.errors.saturating_add(1);
        }
        result
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, voir_dhat, not(target_os = "android")))]
mod memory;
